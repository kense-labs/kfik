//! Kense platform control-plane configuration, HTTP API, and process lifecycle.

use crate::control_plane::{
    audit, audit_anchor, batch_reports, delegation, maas_releases,
    registry::Registry,
    replicas::{Publisher, Replica},
    state::{fenced_file, primary_lock, restore_file, State},
    usage, util, vault, Error, Result,
};
use crate::protocol_name;
use axum::{
    body::{to_bytes, Body, Bytes},
    extract::State as AxumState,
    http::{header, HeaderMap, Method, StatusCode, Uri},
    response::Response,
    routing::any,
    Router,
};
use regex::Regex;
use serde_json::{json, Map, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

const MAX_BODY: usize = 8 * 1024 * 1024;

#[derive(Clone)]
pub struct ControlPlane {
    admin_token: String,
    maas_release_token: Option<String>,
    pub replicas: BTreeMap<String, Replica>,
    usage_tokens: BTreeMap<String, String>,
    maas_token: Option<String>,
    audit_token: Option<String>,
    vault_token: Option<String>,
    vault_consumers: BTreeMap<String, String>,
    audit_witness: Option<audit_anchor::AnchorClient>,
    registry: Registry,
    operations: BTreeMap<String, Value>,
    delegation: Option<delegation::Exchange>,
    delegation_clients: BTreeMap<String, String>,
    budgets: Vec<Value>,
    budget_scopes: BTreeSet<audit::BudgetScope>,
    window_seconds: i64,
    state: State,
    releases: maas_releases::Releases,
    bind: IpAddr,
    port: u16,
    tls: Option<TlsConfig>,
}

#[derive(Clone)]
struct TlsConfig {
    cert: PathBuf,
    key: PathBuf,
}

impl ControlPlane {
    pub fn new(configuration: &Path, config: &Value) -> Result<Self> {
        let directory = configuration.parent().unwrap_or_else(|| Path::new("."));
        let admin_token = util::secret(&util::string(config, "admin_token_env")?)?;
        let mut known_tokens = BTreeSet::from([admin_token.clone()]);
        let maas_release_token = config
            .get("maas_release_token_env")
            .map(|value| {
                value
                    .as_str()
                    .ok_or_else(|| Error::configuration("invalid release token environment"))
                    .and_then(util::secret)
            })
            .transpose()?;
        if let Some(token) = &maas_release_token {
            if !known_tokens.insert(token.clone()) {
                return Err(Error::configuration(
                    "MaaS release operator must have a separate credential",
                ));
            }
        }
        let mut replicas = BTreeMap::new();
        let mut usage_tokens = BTreeMap::new();
        for entry in util::field(config, "replicas")?
            .as_array()
            .ok_or_else(|| Error::configuration("replicas must be an array"))?
        {
            let replica = Replica::from_config(entry, directory)?;
            let token = util::secret(&util::string(entry, "usage_token_env")?)?;
            let node_token = util::secret(&util::string(entry, "node_token_env")?)?;
            if replicas.contains_key(&replica.id)
                || token == node_token
                || known_tokens.contains(&token)
                || known_tokens.contains(&node_token)
            {
                return Err(Error::configuration(
                    "replica IDs and service credentials must be unique",
                ));
            }
            known_tokens.extend([token.clone(), node_token]);
            usage_tokens.insert(replica.id.clone(), token);
            replicas.insert(replica.id.clone(), replica);
        }
        if replicas.is_empty() {
            return Err(Error::configuration(
                "configure at least one gateway replica",
            ));
        }
        let maas_token = optional_secret(config, "maas_usage_token_env")?;
        if maas_token
            .as_ref()
            .is_some_and(|token| known_tokens.contains(token))
        {
            return Err(Error::configuration(
                "MaaS metering producer must have a separate credential",
            ));
        }
        let audit_token = optional_secret(config, "audit_token_env")?;
        if audit_token
            .as_ref()
            .is_some_and(|token| known_tokens.contains(token) || maas_token.as_ref() == Some(token))
        {
            return Err(Error::configuration(
                "auditor must have a separate credential",
            ));
        }
        let vault_token = optional_secret(config, "vault_operator_token_env")?;
        if vault_token.as_ref().is_some_and(|token| {
            known_tokens.contains(token)
                || maas_token.as_ref() == Some(token)
                || audit_token.as_ref() == Some(token)
        }) {
            return Err(Error::configuration(
                "vault operator must have a separate credential",
            ));
        }
        for token in [&maas_token, &audit_token, &vault_token]
            .into_iter()
            .flatten()
        {
            known_tokens.insert(token.clone());
        }
        let mut vault_consumers = BTreeMap::new();
        if let Some(consumers) = config.get("vault_consumers") {
            for (audience, env) in util::object(consumers)? {
                let credential =
                    util::secret(env.as_str().ok_or_else(|| {
                        Error::configuration("invalid vault consumer environment")
                    })?)?;
                if vault_token.is_none()
                    || !util::valid_id(audience)
                    || known_tokens.contains(&credential)
                {
                    return Err(Error::configuration(
                        "Vault consumers require distinct audience credentials and an operator",
                    ));
                }
                known_tokens.insert(credential.clone());
                vault_consumers.insert(audience.clone(), credential);
            }
        }
        let audit_witness = if let Some(witness) = config.get("audit_witness") {
            let token = util::secret(&util::string(witness, "token_env")?)?;
            if known_tokens.contains(&token) {
                return Err(Error::configuration(
                    "audit witness writer must have a separate credential",
                ));
            }
            known_tokens.insert(token.clone());
            Some(audit_anchor::AnchorClient::new(witness, directory, token)?)
        } else {
            None
        };
        let registry = Registry::new(util::field(config, "routes")?)?;
        let operations = registry
            .routes
            .values()
            .map(|route| Ok((util::string(route, "operation")?, route.clone())))
            .collect::<Result<BTreeMap<_, _>>>()?;
        let mut delegation_exchange = None;
        let mut delegation_clients = BTreeMap::new();
        if let Some(exchange) = config.get("delegation") {
            delegation_exchange = Some(delegation::Exchange::new(
                &directory.join(util::string(exchange, "signing_key_file")?),
                operations.clone(),
            )?);
            for (audience, env) in util::object(util::field(exchange, "client_token_env")?)? {
                let token = util::secret(
                    env.as_str()
                        .ok_or_else(|| Error::configuration("invalid delegation environment"))?,
                )?;
                if !util::valid_id(audience) || known_tokens.contains(&token) {
                    return Err(Error::configuration(
                        "delegation workloads require distinct audience credentials",
                    ));
                }
                known_tokens.insert(token.clone());
                delegation_clients.insert(audience.clone(), token);
            }
        }
        delegation::verify_targets(&operations, &delegation_clients)?;
        for route in registry.routes.values() {
            if let Some(provider) = route.get("vault_provider") {
                if vault_token.is_none()
                    || provider
                        .as_str()
                        .is_none_or(|provider| !util::valid_id(provider))
                    || route.get("requires_audit_receipt").and_then(Value::as_bool) != Some(true)
                    || route.get("audience").and_then(Value::as_str)
                        == Some(maas_releases::AUDIENCE)
                    || route
                        .get("audience")
                        .and_then(Value::as_str)
                        .is_none_or(|audience| !vault_consumers.contains_key(audience))
                {
                    return Err(Error::configuration(
                        "Vault route requires an audited operation for its credential-consuming service",
                    ));
                }
            }
        }
        let budgets = util::field(config, "budgets")?
            .as_array()
            .ok_or_else(|| Error::configuration("budgets must be an array"))?
            .clone();
        let mut scopes = BTreeSet::new();
        for budget in &budgets {
            util::exact_fields(
                budget,
                &["tenant", "operation", "requests", "replicas"],
                &["project", "env"],
            )?;
            let tenant = util::identifier(util::field(budget, "tenant")?)?;
            let operation = util::string(budget, "operation")?;
            let project = budget.get("project").map(util::identifier).transpose()?;
            let env = budget.get("env").map(util::identifier).transpose()?;
            let scope = (tenant, operation.clone(), project.clone(), env.clone());
            let limits = util::object(util::field(budget, "replicas")?)?;
            let requests = util::integer(budget, "requests")?;
            let sum = limits.values().try_fold(0_i64, |sum, value| {
                value
                    .as_i64()
                    .filter(|value| *value >= 1)
                    .and_then(|value| sum.checked_add(value))
                    .ok_or_else(|| Error::configuration("invalid replica allowance"))
            })?;
            if scopes.contains(&scope)
                || !registry.grants.contains_key(&operation)
                || (env.is_some() && project.is_none())
                || limits.is_empty()
                || limits.keys().any(|replica| !replicas.contains_key(replica))
                || sum == 0
                || sum > requests
                || requests == i64::MAX
            {
                return Err(Error::configuration(
                    "budgets require unique registered scopes and replica allowances within the hard cap",
                ));
            }
            scopes.insert(scope);
        }
        for (tenant, operation, project, env) in &scopes {
            if let Some(project) = project {
                let parent = if env.is_some() {
                    Some(project.clone())
                } else {
                    None
                };
                if !scopes.contains(&(tenant.clone(), operation.clone(), parent, None)) {
                    return Err(Error::configuration(
                        "project and environment budgets require a parent budget",
                    ));
                }
            }
        }
        let window_seconds = match config.get("budget_window_seconds") {
            Some(value) => value
                .as_i64()
                .ok_or_else(|| Error::configuration("invalid budget window"))?,
            None => 3600,
        };
        if !(60..=86400).contains(&window_seconds) {
            return Err(Error::configuration(
                "budget window must be between 60 and 86400 seconds",
            ));
        }
        let state = State::new(
            directory.join(util::string(config, "state_db")?),
            window_seconds,
        )?;
        let releases = maas_releases::Releases::new(state.clone(), &registry)?;
        let bind: IpAddr = util::string(config, "bind")?
            .parse()
            .map_err(|_| Error::configuration("invalid control-plane bind address"))?;
        let port: u16 = util::integer(config, "port")?
            .try_into()
            .map_err(|_| Error::configuration("invalid control-plane port"))?;
        let tls = if let Some(tls) = config.get("tls") {
            Some(TlsConfig {
                cert: directory.join(util::string(tls, "cert")?),
                key: directory.join(util::string(tls, "key")?),
            })
        } else {
            None
        };
        if tls.is_none() && !bind.is_loopback() {
            return Err(Error::configuration(
                "control plane requires TLS outside loopback",
            ));
        }
        Ok(Self {
            admin_token,
            maas_release_token,
            replicas,
            usage_tokens,
            maas_token,
            audit_token,
            vault_token,
            vault_consumers,
            audit_witness,
            operations,
            delegation: delegation_exchange,
            delegation_clients,
            budgets,
            budget_scopes: scopes,
            window_seconds,
            releases,
            registry,
            state,
            bind,
            port,
            tls,
        })
    }

    pub fn publisher(&self, replica: Replica) -> Publisher {
        Publisher::new(
            self.state.clone(),
            replica,
            self.registry.clone(),
            self.releases.clone(),
            self.budgets.clone(),
            self.window_seconds,
        )
    }

    fn create_key(&self, entry: &Value) -> Result<Value> {
        util::exact_fields(
            entry,
            &["tenant", "project", "env", "org", "grants", "ttl_seconds"],
            &[],
        )?;
        let mut identity = Map::new();
        for field in ["tenant", "project", "env", "org"] {
            identity.insert(
                field.into(),
                json!(util::identifier(util::field(entry, field)?)?),
            );
        }
        let ttl = util::integer(entry, "ttl_seconds")?;
        if !(60..=90 * 86400).contains(&ttl) {
            return Err(Error::contract(
                "key validity must be between 60 seconds and 90 days",
            ));
        }
        let grants = util::object(util::field(entry, "grants")?)?;
        if grants.is_empty() {
            return Err(Error::contract("key requires registered grants"));
        }
        for (operation, resources) in grants {
            let resources = resources
                .as_array()
                .ok_or_else(|| Error::contract("invalid key grants"))?;
            if resources.is_empty()
                || resources.iter().any(|resource| {
                    resource.as_str().is_none_or(|resource| {
                        self.registry
                            .grants
                            .get(operation)
                            .is_none_or(|grants| !grants.contains(resource))
                    })
                })
            {
                return Err(Error::contract(
                    "key grant exceeds the registered operation scope",
                ));
            }
        }
        let expiry = util::isoformat(util::timestamp() + time::Duration::seconds(ttl));
        self.state
            .create_key(&identity, &Value::Object(grants.clone()), &expiry)
    }

    fn release_authorized(&self, headers: &HeaderMap) -> bool {
        util::bearer_matches(headers, &self.admin_token)
            || self
                .maas_release_token
                .as_ref()
                .is_some_and(|token| util::bearer_matches(headers, token))
    }
}

fn optional_secret(config: &Value, name: &str) -> Result<Option<String>> {
    config
        .get(name)
        .map(|value| {
            value
                .as_str()
                .ok_or_else(|| Error::configuration("invalid token environment"))
                .and_then(util::secret)
        })
        .transpose()
}

pub async fn run(config_path: &Path) -> Result<()> {
    let path = config_path.canonicalize()?;
    let config = util::load_json(&path)?;
    let lock = primary_lock(
        &path
            .parent()
            .unwrap()
            .join(util::string(&config, "state_db")?),
    )?;
    if fenced_file(lock.path()).exists() {
        return Err(Error::configuration(
            "control-plane state was fenced by a recovery checkpoint",
        ));
    }
    if restore_file(lock.path()).exists() {
        return Err(Error::configuration(
            "control-plane state has an incomplete recovery",
        ));
    }
    let plane = tokio::task::spawn_blocking(move || ControlPlane::new(&path, &config))
        .await
        .map_err(|error| Error::Unavailable(error.to_string()))??;
    serve(plane).await
}

pub async fn serve(plane: ControlPlane) -> Result<()> {
    rustls::crypto::ring::default_provider()
        .install_default()
        .ok();
    let plane = Arc::new(plane);
    let app = Router::new()
        .fallback(any(handle))
        .with_state(plane.clone());
    let stop = Arc::new(util::Stop::new());
    let mut workers = Vec::new();
    for replica in plane.replicas.values().cloned() {
        let publisher = plane.publisher(replica);
        let stop = stop.clone();
        workers.push(std::thread::spawn(move || publisher.run(&stop)));
    }
    if let Some(witness) = plane.audit_witness.clone() {
        let state = plane.state.clone();
        let stop = stop.clone();
        workers.push(std::thread::spawn(move || witness.run(state, &stop)));
    }
    let address = SocketAddr::new(plane.bind, plane.port);
    let handle = axum_server::Handle::new();
    let shutdown_handle = handle.clone();
    let shutdown_stop = stop.clone();
    tokio::spawn(async move {
        shutdown_signal().await;
        shutdown_stop.set();
        shutdown_handle.graceful_shutdown(Some(Duration::from_secs(9)));
    });
    let result = if let Some(tls) = &plane.tls {
        let tls = axum_server::tls_rustls::RustlsConfig::from_pem_file(&tls.cert, &tls.key)
            .await
            .map_err(|error| Error::configuration(error.to_string()))?;
        axum_server::bind_rustls(address, tls)
            .handle(handle)
            .serve(app.into_make_service())
            .await
    } else {
        axum_server::bind(address)
            .handle(handle)
            .serve(app.into_make_service())
            .await
    };
    stop.set();
    for worker in workers {
        let _ = worker.join();
    }
    result.map_err(|error| Error::Unavailable(error.to_string()))
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut terminate = signal(SignalKind::terminate()).ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {},
            _ = async {
                if let Some(signal) = &mut terminate {
                    signal.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {},
        }
    }
    #[cfg(not(unix))]
    let _ = tokio::signal::ctrl_c().await;
}

async fn handle(
    AxumState(plane): AxumState<Arc<ControlPlane>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Body,
) -> Response {
    let body = if method == Method::POST {
        match to_bytes(body, MAX_BODY + 1).await {
            Ok(body) => body,
            Err(_) => {
                return reply(
                    StatusCode::BAD_REQUEST,
                    &json!({"error": "request does not match the API contract"}),
                );
            }
        }
    } else {
        Bytes::new()
    };
    tokio::task::spawn_blocking(move || dispatch(&plane, method, uri, headers, body))
        .await
        .unwrap_or_else(|_| {
            reply(
                StatusCode::SERVICE_UNAVAILABLE,
                &json!({"error": "request execution unavailable"}),
            )
        })
}

fn dispatch(
    plane: &ControlPlane,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let result = match method {
        Method::GET => get(plane, &uri, &headers),
        Method::POST => post(plane, &uri, &headers, &body),
        Method::DELETE => delete(plane, &uri, &headers),
        _ => Ok((StatusCode::NOT_FOUND, json!({"error": "unknown route"}))),
    };
    match result {
        Ok((status, value)) => reply(status, &value),
        Err(Error::Conflict(message)) => reply(StatusCode::CONFLICT, &json!({"error": message})),
        Err(Error::State(error)) => {
            tracing::error!(error = %error, "control-plane state operation failed");
            reply(
                StatusCode::SERVICE_UNAVAILABLE,
                &json!({"error": "durable state is unavailable"}),
            )
        }
        Err(Error::Unavailable(message)) => {
            reply(StatusCode::SERVICE_UNAVAILABLE, &json!({"error": message}))
        }
        Err(error) => {
            tracing::debug!(error = %error, "request rejected by API contract");
            reply(
                StatusCode::BAD_REQUEST,
                &json!({"error": "request does not match the API contract"}),
            )
        }
    }
}

fn get(plane: &ControlPlane, uri: &Uri, headers: &HeaderMap) -> Result<(StatusCode, Value)> {
    if uri.path() == "/healthz" && uri.query().is_none() {
        return Ok((StatusCode::OK, json!({"ok": true})));
    }
    if [maas_releases::PATH, maas_releases::READINESS_PATH].contains(&uri.path()) {
        if !plane.release_authorized(headers) {
            return Ok((
                StatusCode::UNAUTHORIZED,
                json!({"error": "release operator credential required"}),
            ));
        }
        let wanted = match uri.query() {
            None => None,
            Some(query) => {
                let (key, value) = query
                    .split_once('=')
                    .filter(|(key, value)| {
                        *key == "revision"
                            && Regex::new(r"^(0|[1-9][0-9]{0,15})$")
                                .unwrap()
                                .is_match(value)
                    })
                    .ok_or_else(|| Error::contract("invalid MaaS release query"))?;
                let _ = key;
                Some(maas_releases::revision(
                    value
                        .parse()
                        .map_err(|_| Error::contract("invalid revision"))?,
                )?)
            }
        };
        let value = if uri.path() == maas_releases::READINESS_PATH {
            let wanted = wanted
                .ok_or_else(|| Error::contract("MaaS release readiness requires a revision"))?;
            plane.releases.readiness(&plane.replicas, wanted)?
        } else {
            plane.releases.status(&plane.replicas, wanted)?
        };
        return Ok((StatusCode::OK, value));
    }
    if uri.path() == "/v1/registry/openapi.json" && uri.query().is_none() {
        if !util::bearer_matches(headers, &plane.admin_token) {
            return Ok((
                StatusCode::UNAUTHORIZED,
                json!({"error": "operator credential required"}),
            ));
        }
        return Ok((StatusCode::OK, plane.registry.open_api()?));
    }
    if let Some(tenant) = uri.path().strip_prefix("/v1/audit/") {
        let Some(token) = &plane.audit_token else {
            return Ok((StatusCode::NOT_FOUND, json!({"error": "unknown route"})));
        };
        if !util::bearer_matches(headers, token) {
            return Ok((
                StatusCode::UNAUTHORIZED,
                json!({"error": "auditor credential required"}),
            ));
        }
        let tenant = util::identifier(&json!(tenant))?;
        let query = util::parse_query(uri.query().unwrap_or_default(), 2, true)?;
        if query
            .keys()
            .any(|key| !["after", "limit"].contains(&key.as_str()))
            || query.values().any(|values| values.len() != 1)
        {
            return Err(Error::contract("invalid audit cursor query"));
        }
        let after = query
            .get("after")
            .map(|value| value[0].parse::<i64>())
            .transpose()
            .map_err(|_| Error::contract("invalid audit cursor"))?
            .unwrap_or(0);
        let limit = query
            .get("limit")
            .map(|value| value[0].parse::<i64>())
            .transpose()
            .map_err(|_| Error::contract("invalid audit limit"))?
            .unwrap_or(128);
        if !(0..i64::MAX).contains(&after) || !(1..=256).contains(&limit) {
            return Err(Error::contract("audit cursor and limit are out of range"));
        }
        return Ok((
            StatusCode::OK,
            audit::read_page(&plane.state, &tenant, after, limit)?,
        ));
    }
    Ok((StatusCode::NOT_FOUND, json!({"error": "unknown route"})))
}

fn post(
    plane: &ControlPlane,
    uri: &Uri,
    headers: &HeaderMap,
    body: &[u8],
) -> Result<(StatusCode, Value)> {
    if uri.query().is_some() {
        return Ok((StatusCode::NOT_FOUND, json!({"error": "unknown route"})));
    }
    if uri.path() == "/v1/keys" {
        if !util::bearer_matches(headers, &plane.admin_token) {
            return Ok((
                StatusCode::UNAUTHORIZED,
                json!({"error": "operator credential required"}),
            ));
        }
        return Ok((
            StatusCode::CREATED,
            plane.create_key(&read_json(headers, body, MAX_BODY)?)?,
        ));
    }
    if uri.path() == maas_releases::PATH
        || uri.path() == format!("{}/rollback", maas_releases::PATH)
    {
        if !plane.release_authorized(headers) {
            return Ok((
                StatusCode::UNAUTHORIZED,
                json!({"error": "release operator credential required"}),
            ));
        }
        let mut keys = headers.get_all("Idempotency-Key").iter();
        let key = keys
            .next()
            .map(|key| {
                key.to_str()
                    .map_err(|_| Error::contract("invalid idempotency key"))
            })
            .transpose()?;
        if keys.next().is_some() {
            return Err(Error::contract("MaaS release accepts one idempotency key"));
        }
        let rollback = uri.path().ends_with("/rollback");
        let value = plane
            .releases
            .commit(&read_json(headers, body, MAX_BODY)?, rollback, key)?;
        return Ok((StatusCode::CREATED, value));
    }
    if uri.path() == "/v1/delegations/exchange" {
        if let Some(exchange) = &plane.delegation {
            let actor = plane
                .delegation_clients
                .iter()
                .find(|(_, token)| util::bearer_matches(headers, token))
                .map(|(audience, _)| audience.clone());
            let Some(actor) = actor else {
                return Ok((
                    StatusCode::UNAUTHORIZED,
                    json!({"error": "delegation workload credential required"}),
                ));
            };
            let value = exchange.exchange(
                &plane.state,
                &actor,
                &read_json(headers, body, MAX_BODY)?,
                plane.audit_witness.is_some(),
            )?;
            return Ok((StatusCode::OK, value));
        }
    }
    if let Some(action) = uri.path().strip_prefix("/v1/api/__local/vault/") {
        if ["materialize", "apply", "revoke"].contains(&action) {
            if let Some(token) = &plane.vault_token {
                if !util::bearer_matches(headers, token) {
                    return Ok((
                        StatusCode::UNAUTHORIZED,
                        json!({"error": "vault operator credential required"}),
                    ));
                }
                let value =
                    vault::update(&plane.state, action, &read_json(headers, body, MAX_BODY)?)?;
                return Ok((
                    if action == "materialize" {
                        StatusCode::CREATED
                    } else {
                        StatusCode::OK
                    },
                    value,
                ));
            }
        }
    }
    if uri.path() == "/v1/api/__local/vault/redeem" && !plane.vault_consumers.is_empty() {
        let audience = plane
            .vault_consumers
            .iter()
            .find(|(_, token)| util::bearer_matches(headers, token))
            .map(|(audience, _)| audience.clone());
        let Some(audience) = audience else {
            return Ok((
                StatusCode::UNAUTHORIZED,
                json!({"error": "vault consumer credential required"}),
            ));
        };
        return Ok((
            StatusCode::OK,
            vault::redeem(
                &plane.state,
                &audience,
                &read_json(headers, body, MAX_BODY)?,
                plane.audit_witness.is_some(),
            )?,
        ));
    }
    if ["/v1/usage", "/v1/audit/admissions"].contains(&uri.path()) {
        let replica = plane
            .usage_tokens
            .iter()
            .find(|(_, token)| util::bearer_matches(headers, token))
            .map(|(replica, _)| replica.clone());
        let Some(replica) = replica else {
            return Ok((
                StatusCode::UNAUTHORIZED,
                json!({"error": "producer credential required"}),
            ));
        };
        let event = read_json(headers, body, MAX_BODY)?;
        let value = if uri.path() == "/v1/audit/admissions" {
            let receipt = audit::confirm_admission(
                &plane.state,
                &replica,
                &event,
                &plane.operations,
                &plane.budget_scopes,
                plane.delegation.is_some(),
            )?;
            if let Some(witness) = &plane.audit_witness {
                witness.confirm(&plane.state, &util::string(&event, "tenant")?, &receipt)?;
            }
            receipt
        } else {
            usage::ingest(&plane.state, &replica, &event)?
        };
        return Ok((StatusCode::OK, value));
    }
    if uri.path() == "/v1/maas-usage" {
        let Some(token) = &plane.maas_token else {
            return Ok((StatusCode::NOT_FOUND, json!({"error": "unknown route"})));
        };
        if !util::bearer_matches(headers, token) {
            return Ok((
                StatusCode::UNAUTHORIZED,
                json!({"error": "MaaS producer credential required"}),
            ));
        }
        let event = read_json(headers, body, MAX_BODY)?;
        let value = if protocol_name::matches(
            event.get("schema").and_then(Value::as_str),
            batch_reports::SCHEMA,
        ) {
            batch_reports::ingest_report(&plane.state, &event)?
        } else {
            usage::ingest_maas(&plane.state, &event)?
        };
        return Ok((StatusCode::OK, value));
    }
    Ok((StatusCode::NOT_FOUND, json!({"error": "unknown route"})))
}

fn delete(plane: &ControlPlane, uri: &Uri, headers: &HeaderMap) -> Result<(StatusCode, Value)> {
    if uri.query().is_some() || !uri.path().starts_with("/v1/keys/") {
        return Ok((StatusCode::NOT_FOUND, json!({"error": "unknown route"})));
    }
    if !util::bearer_matches(headers, &plane.admin_token) {
        return Ok((
            StatusCode::UNAUTHORIZED,
            json!({"error": "operator credential required"}),
        ));
    }
    let subject = util::canonical_uuid_str(&uri.path()["/v1/keys/".len()..])?;
    if plane.state.revoke_key(&subject)? {
        Ok((StatusCode::OK, json!({"subject": subject, "revoked": true})))
    } else {
        Ok((StatusCode::NOT_FOUND, json!({"error": "unknown subject"})))
    }
}

fn read_json(headers: &HeaderMap, body: &[u8], limit: usize) -> Result<Value> {
    let mut lengths = headers.get_all(header::CONTENT_LENGTH).iter();
    let length = lengths
        .next()
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<usize>().ok());
    if lengths.next().is_some()
        || headers.contains_key(header::TRANSFER_ENCODING)
        || length.is_none_or(|length| length == 0 || length > limit || length != body.len())
    {
        return Err(Error::contract("request requires exact content length"));
    }
    let value: Value = serde_json::from_slice(body)?;
    if !value.is_object() {
        return Err(Error::contract("request body must be a JSON object"));
    }
    Ok(value)
}

fn reply(status: StatusCode, value: &Value) -> Response {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::CACHE_CONTROL, "no-store")
        .body(Body::from(crate::control_plane::json::canonical(value)))
        .unwrap()
}
