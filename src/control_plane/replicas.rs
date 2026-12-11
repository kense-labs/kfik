//! Publish exact snapshots and ordered revocations through the gateway Node API.

use crate::control_plane::{
    json::{canonical_string, default_sorted},
    maas_releases::Releases,
    registry::{sha256_hex, Registry},
    state::State,
    util::{self, field, isoformat, parse_time, timestamp, Stop},
    Error, Result,
};
use reqwest::{blocking::Client, redirect::Policy, Certificate, Identity};
use serde_json::{json, Map, Value};
use std::{
    collections::BTreeSet, io::Read as _, net::IpAddr, path::Path, time::Duration as StdDuration,
};
use time::Duration;
use url::Url;
use uuid::Uuid;

const SNAPSHOT_SCHEMA: &str = "kgateway.managed-snapshot.v1";
const POLICY_SCHEMA: &str = "kgateway.platform-policy.v1";

#[derive(Clone)]
pub struct Replica {
    pub id: String,
    endpoint: String,
    token: String,
    pub acl: String,
    pub signer: Value,
    client: Client,
}

pub trait Node {
    fn id(&self) -> &str;
    fn get(&self, path: &str) -> Result<Value>;
}

impl Node for Replica {
    fn id(&self) -> &str {
        &self.id
    }

    fn get(&self, path: &str) -> Result<Value> {
        self.request(path, None)
    }
}

impl Replica {
    pub fn from_config(entry: &Value, directory: &Path) -> Result<Self> {
        let id = Uuid::parse_str(&util::string(entry, "id")?)?.to_string();
        let endpoint = util::string(entry, "node_api")?
            .trim_end_matches('/')
            .to_owned();
        let url = Url::parse(&endpoint)?;
        if url.host_str().is_none()
            || !url.username().is_empty()
            || url.password().is_some()
            || url.query().is_some()
            || url.fragment().is_some()
        {
            return Err(Error::configuration("invalid replica Node API endpoint"));
        }
        let token_env = util::string(entry, "node_token_env")?;
        let usage_token_env = util::string(entry, "usage_token_env")?;
        if std::env::var(&token_env).unwrap_or_default().is_empty()
            || std::env::var(&usage_token_env)
                .unwrap_or_default()
                .is_empty()
        {
            return Err(Error::configuration(
                "replica Node API and usage credentials must be configured",
            ));
        }
        let token = util::secret(&token_env)?;
        let mut builder = Client::builder()
            .redirect(Policy::none())
            .timeout(StdDuration::from_secs(8))
            .no_proxy();
        match url.scheme() {
            "https" => {
                if let Some(ca) = entry.get("node_ca") {
                    let bytes = std::fs::read(
                        directory.join(
                            ca.as_str()
                                .ok_or_else(|| Error::configuration("invalid node CA"))?,
                        ),
                    )?;
                    let certificate = Certificate::from_pem(&bytes)
                        .map_err(|error| Error::configuration(error.to_string()))?;
                    builder = builder
                        .add_root_certificate(certificate)
                        .tls_built_in_root_certs(false);
                }
                if let Some(cert) = entry.get("node_client_cert") {
                    let cert = directory.join(
                        cert.as_str()
                            .ok_or_else(|| Error::configuration("invalid client certificate"))?,
                    );
                    let key = directory.join(util::string(entry, "node_client_key")?);
                    let mut pem = std::fs::read(cert)?;
                    pem.extend(std::fs::read(key)?);
                    let identity = Identity::from_pem(&pem)
                        .map_err(|error| Error::configuration(error.to_string()))?;
                    builder = builder.identity(identity);
                }
            }
            "http" => {
                let loopback = url
                    .host_str()
                    .and_then(|host| host.parse::<IpAddr>().ok())
                    .is_some_and(|address| address.is_loopback());
                if !loopback {
                    return Err(Error::configuration(
                        "replica Node API requires TLS outside loopback",
                    ));
                }
            }
            _ => return Err(Error::configuration("invalid replica Node API endpoint")),
        }
        let client = builder
            .build()
            .map_err(|error| Error::configuration(error.to_string()))?;
        let acl = std::fs::read_to_string(directory.join(util::string(entry, "snapshot_acl")?))?;
        if acl.trim().is_empty() || acl.contains('\0') {
            return Err(Error::configuration("invalid replica snapshot ACL"));
        }
        Ok(Self {
            id,
            endpoint,
            token,
            acl,
            signer: field(entry, "signer")?.clone(),
            client,
        })
    }

    pub fn request(&self, path: &str, value: Option<&Value>) -> Result<Value> {
        let request = match value {
            Some(value) => self
                .client
                .post(format!("{}{}", self.endpoint, path))
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(default_sorted(value)),
            None => self.client.get(format!("{}{}", self.endpoint, path)),
        };
        let response = request
            .bearer_auth(&self.token)
            .send()
            .map_err(|error| Error::Unavailable(error.to_string()))?;
        let status = response.status();
        let mut raw = Vec::new();
        response.take(65537).read_to_end(&mut raw)?;
        if status != reqwest::StatusCode::OK || raw.len() > 65536 {
            return Err(Error::conflict(format!(
                "replica returned HTTP {status} for {path}"
            )));
        }
        let data: Value = serde_json::from_slice(&raw)?;
        if data.get("gateway_id").and_then(Value::as_str) != Some(self.id.as_str()) {
            return Err(Error::conflict(
                "Node API reported a different replica identity",
            ));
        }
        Ok(data)
    }
}

pub struct Publisher {
    state: State,
    replica: Replica,
    registry: Registry,
    releases: Releases,
    budgets: Vec<Value>,
    window_seconds: i64,
    last_revision: Option<i64>,
    last_policy_digest: Option<Vec<u8>>,
}

impl Publisher {
    pub fn new(
        state: State,
        replica: Replica,
        registry: Registry,
        releases: Releases,
        budgets: Vec<Value>,
        window_seconds: i64,
    ) -> Self {
        Self {
            state,
            replica,
            registry,
            releases,
            budgets,
            window_seconds,
            last_revision: None,
            last_policy_digest: None,
        }
    }

    pub fn run(mut self, stop: &Stop) {
        while !stop.is_set() {
            let mut more = false;
            let result = (|| -> Result<()> {
                more = self.publish_revocations()?;
                if !more {
                    self.publish_policy()?;
                }
                Ok(())
            })();
            if let Err(error) = result {
                tracing::warn!(replica = %self.replica.id, error = %error, "replica synchronization failed");
            }
            stop.wait(if more {
                StdDuration::ZERO
            } else {
                StdDuration::from_secs(5)
            });
        }
    }

    fn publish_revocations(&self) -> Result<bool> {
        let status = self.replica.request("/platform/revocations", None)?;
        let update = self.state.revocation_update(
            &self.replica.id,
            util::integer(&status, "sequence")?,
            timestamp(),
        )?;
        let result = self
            .replica
            .request("/platform/revocations", Some(&update))?;
        if result.get("sequence") != update.get("sequence")
            || result.get("fresh").and_then(Value::as_bool)
                == update.get("more").and_then(Value::as_bool)
        {
            return Err(Error::conflict(
                "replica did not confirm the exact revocation cursor",
            ));
        }
        Ok(update.get("more").and_then(Value::as_bool) == Some(true))
    }

    fn publish_policy(&mut self) -> Result<()> {
        let now = timestamp();
        let status = self.replica.request("/snapshots/status", None)?;
        let active = status.get("applied").filter(|active| !active.is_null());
        let last_revision = active
            .and_then(|active| active.get("revision"))
            .and_then(Value::as_i64);
        let mut credentials = self.state.credentials(now)?;
        let available = &self.registry.grants;
        for credential in credentials.values_mut() {
            let mut grants = Map::new();
            if let Some(existing) = credential.get("grants").and_then(Value::as_object) {
                for (operation, resources) in existing {
                    let Some(available) = available.get(operation) else {
                        continue;
                    };
                    let resources: BTreeSet<String> = resources
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter_map(Value::as_str)
                        .filter(|resource| available.contains(*resource))
                        .map(str::to_owned)
                        .collect();
                    if !resources.is_empty() {
                        grants.insert(operation.clone(), json!(resources));
                    }
                }
            }
            if let Some(credential) = credential.as_object_mut() {
                credential.insert("grants".into(), Value::Object(grants));
            }
        }
        let (release_revision, routes) = self.releases.policy_routes(&self.registry.routes)?;
        let mut policy = json!({
            "schema": POLICY_SCHEMA,
            "signer": self.replica.signer,
            "credentials": credentials,
            "routes": routes,
            "leases": self.state.leases(&self.replica.id, &self.budgets, now, self.window_seconds)?,
        });
        let fingerprint = sha256_hex(default_sorted(&json!([release_revision, policy])).as_bytes());
        if let Some(active) = active {
            if self.last_revision == last_revision
                && self.last_policy_digest.as_deref() == Some(fingerprint.as_bytes())
                && active
                    .get("expires_at")
                    .and_then(Value::as_str)
                    .and_then(|value| parse_time(value).ok())
                    .is_some_and(|expiry| expiry > now + Duration::seconds(30))
            {
                let query = url::form_urlencoded::Serializer::new(String::new());
                let query = ["gateway_id", "revision", "snapshot_digest"]
                    .iter()
                    .fold(query, |mut query, key| {
                        query.append_pair(key, active[key].to_string().trim_matches('"'));
                        query
                    })
                    .finish();
                if self
                    .replica
                    .request(&format!("/snapshots/status?{query}"), None)?
                    .get("ready")
                    .and_then(Value::as_bool)
                    == Some(true)
                {
                    return Ok(());
                }
            }
        }
        let authorized_until =
            parse_time(&util::string(&self.replica.signer, "authorized_until")?)?;
        let expiry = (now + Duration::seconds(110)).min(authorized_until);
        if expiry <= now + Duration::seconds(30) {
            return Err(Error::conflict("replica signing authority needs renewal"));
        }
        policy["expires_at"] = json!(isoformat(expiry));
        let quoted = canonical_string(&Value::String(canonical_string(&policy)));
        let mut acl = self.replica.acl.clone();
        if !self.registry.routers.is_empty() {
            acl.push('\n');
            acl.push_str(&self.registry.routers);
        }
        acl.push_str(&format!("\nplatform_policy {{ json = {quoted} }}\n"));
        let digest = format!("sha256:{}", sha256_hex(acl.as_bytes()));
        let revision = last_revision.unwrap_or(0) + 1;
        let envelope = json!({
            "schema": SNAPSHOT_SCHEMA, "gateway_id": self.replica.id,
            "revision": revision, "expected_revision": last_revision,
            "snapshot_digest": digest, "acl": acl,
            "issued_at": isoformat(now), "expires_at": isoformat(expiry),
        });
        let result = self.replica.request("/snapshots/apply", Some(&envelope))?;
        let applied = result.get("applied").cloned().unwrap_or_else(|| json!({}));
        if result.get("ready").and_then(Value::as_bool) != Some(true)
            || applied.get("revision").and_then(Value::as_i64) != Some(revision)
            || applied.get("snapshot_digest").and_then(Value::as_str) != Some(digest.as_str())
        {
            return Err(Error::conflict(
                "replica did not confirm the exact snapshot",
            ));
        }
        self.releases
            .published(&self.replica.id, release_revision, revision, &digest)?;
        self.last_revision = Some(revision);
        self.last_policy_digest = Some(fingerprint.into_bytes());
        Ok(())
    }
}
