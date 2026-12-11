//! Project registered gateway operations into routing and public contracts.

use crate::control_plane::{
    json::{canonical_string, pretty_bytes},
    util::{object, valid_id},
    Error, Result,
};
use regex::Regex;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write as _,
    fs,
    path::Path,
    sync::LazyLock,
};

static PATH: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^/(?:[A-Za-z0-9._~:-]+|\{id\})?(?:/(?:[A-Za-z0-9._~:-]+|\{id\}))*/?$").unwrap()
});
const METHODS: &[&str] = &["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"];
const POLICY_FIELDS: &[&str] = &[
    "method",
    "path",
    "audience",
    "operation",
    "resource",
    "requires_audit_receipt",
    "vault_provider",
    "accept_delegation",
    "delegate_to",
];
const CONTRACT_FIELDS: &[&str] = &[
    "summary",
    "slo",
    "protocol",
    "metering_units",
    "quota_dimensions",
    "parameters",
    "request_body",
    "responses",
];
const MODEL_USAGE: &[&str] = &[
    "maas.chat.create",
    "maas.completions.create",
    "maas.embeddings.create",
    "maas.batches.create",
];
const QUOTA_DIMENSIONS: &[&str] = &["tenant", "project", "env"];

#[derive(Clone)]
pub struct Registry {
    pub routes: BTreeMap<String, Value>,
    pub grants: BTreeMap<String, BTreeSet<String>>,
    pub bindings: BTreeMap<String, Value>,
    pub contracts: BTreeMap<String, Value>,
    pub routers: String,
}

impl Registry {
    pub fn new(routes: &Value) -> Result<Self> {
        let definitions = object(routes)?;
        if definitions.is_empty() {
            return Err(Error::contract("configure at least one registered route"));
        }
        let mut registry = Self {
            routes: BTreeMap::new(),
            grants: BTreeMap::new(),
            bindings: BTreeMap::new(),
            contracts: BTreeMap::new(),
            routers: String::new(),
        };
        for (name, definition) in definitions {
            let definition = object(definition)?;
            if !valid_id(name)
                || definition.keys().any(|key| {
                    !POLICY_FIELDS.contains(&key.as_str()) && key != "routing" && key != "contract"
                })
            {
                return Err(Error::contract("invalid registered route fields"));
            }
            let route = Value::Object(
                definition
                    .iter()
                    .filter(|(key, _)| POLICY_FIELDS.contains(&key.as_str()))
                    .map(|(key, value)| (key.clone(), value.clone()))
                    .collect(),
            );
            let operation = crate::control_plane::util::string(&route, "operation")?;
            if !valid_id(&operation) || registry.grants.contains_key(&operation) {
                return Err(Error::contract(
                    "registry operation IDs must be unique identifiers",
                ));
            }
            registry
                .grants
                .insert(operation, granted_resources(&route)?);
            if let Some(binding) = definition.get("routing") {
                registry.bindings.insert(name.clone(), binding.clone());
            }
            registry.contracts.insert(
                name.clone(),
                definition
                    .get("contract")
                    .cloned()
                    .unwrap_or_else(|| json!({})),
            );
            registry.routes.insert(name.clone(), route);
        }
        if !registry.bindings.is_empty() && registry.bindings.keys().ne(registry.routes.keys()) {
            return Err(Error::contract(
                "registry routing requires bindings for every route",
            ));
        }
        registry.routers = registry.render_routers()?;
        if !registry.routers.is_empty() {
            registry.open_api()?;
        }
        Ok(registry)
    }

    fn render_routers(&self) -> Result<String> {
        let mut blocks = Vec::new();
        for (name, binding) in &self.bindings {
            let binding = object(binding)?;
            if binding.len() != 2
                || !binding.contains_key("service")
                || !binding.contains_key("entrypoints")
            {
                return Err(Error::contract(
                    "registry routing requires a service and unique entrypoints",
                ));
            }
            let service =
                crate::control_plane::util::string(&Value::Object(binding.clone()), "service")?;
            let entrypoints = binding["entrypoints"]
                .as_array()
                .ok_or_else(|| Error::contract("invalid registry entrypoints"))?;
            let mut seen = BTreeSet::new();
            if !valid_id(&service)
                || entrypoints.is_empty()
                || entrypoints.iter().any(|entry| {
                    entry
                        .as_str()
                        .is_none_or(|entry| !valid_id(entry) || !seen.insert(entry))
                })
            {
                return Err(Error::contract(
                    "registry routing requires a service and unique entrypoints",
                ));
            }
            let route = &self.routes[name];
            validate_target(route)?;
            let matcher = if path_parameter(route)?.is_some() {
                "PathTemplate"
            } else {
                "Path"
            };
            let rule = format!(
                "{matcher}(`{}`) && Method(`{}`)",
                crate::control_plane::util::string(route, "path")?,
                crate::control_plane::util::string(route, "method")?
            );
            blocks.push(format!(
                "routers {} {{\n  rule = {}\n  service = {}\n  entrypoints = {}\n}}\n",
                canonical_string(&json!(name)),
                canonical_string(&json!(rule)),
                canonical_string(&json!(service)),
                canonical_string(&Value::Array(entrypoints.clone())),
            ));
        }
        Ok(blocks.join("\n"))
    }

    pub fn open_api(&self) -> Result<Value> {
        let mut paths = Map::new();
        let mut rust_names = BTreeSet::new();
        let mut go_names = BTreeSet::new();
        for (name, route) in &self.routes {
            validate_target(route)?;
            let path = crate::control_plane::util::string(route, "path")?;
            let method = crate::control_plane::util::string(route, "method")?.to_lowercase();
            let (rust, go) = method_name(&crate::control_plane::util::string(route, "operation")?);
            let item = paths.entry(path).or_insert_with(|| json!({}));
            let item = object(item)?;
            if item.contains_key(&method) || !rust_names.insert(rust) || !go_names.insert(go) {
                return Err(Error::contract(
                    "registry HTTP targets and SDK operation names must be unique",
                ));
            }
            let description = self.describe(name, route)?;
            object_mut(
                paths
                    .get_mut(&crate::control_plane::util::string(route, "path")?)
                    .unwrap(),
            )?
            .insert(method, description);
        }
        Ok(json!({
            "openapi": "3.1.0",
            "info": {"title": "kgateway registered API", "version": "1.0.0"},
            "paths": Value::Object(paths),
            "components": {"securitySchemes": {
                "KenseKey": {"type": "http", "scheme": "bearer", "bearerFormat": "Kense Key"},
                "KenseDelegation": {"type": "http", "scheme": "bearer", "bearerFormat": "Kense delegation ticket"}
            }}
        }))
    }

    fn describe(&self, name: &str, route: &Value) -> Result<Value> {
        let contract = object(&self.contracts[name])?;
        if contract
            .keys()
            .any(|key| !CONTRACT_FIELDS.contains(&key.as_str()))
        {
            return Err(Error::contract("invalid public route contract fields"));
        }
        let protocol = protocol_for(route)?;
        let units = metering_for(route)?;
        if !["rest", "openai", "mcp", "a2a"].contains(&protocol.as_str()) {
            return Err(Error::contract("unknown registered protocol"));
        }
        let expected = json!({
            "protocol": protocol,
            "metering_units": units,
            "quota_dimensions": QUOTA_DIMENSIONS,
        });
        for (key, value) in object(&expected)? {
            if contract.get(key).unwrap_or(value) != value {
                return Err(Error::contract(
                    "route contract disagrees with enforced protocol, metering or quota dimensions",
                ));
            }
        }
        if self.bindings.contains_key(name)
            && ["slo", "protocol", "metering_units", "quota_dimensions"]
                .iter()
                .any(|key| !contract.contains_key(*key))
        {
            return Err(Error::contract(
                "generated routes require protocol, metering, quota dimensions and an SLO",
            ));
        }
        let mut metadata = Map::new();
        metadata.insert("protocol".into(), json!(protocol));
        metadata.insert(
            "resourceUrns".into(),
            json!(
                self.grants[&crate::control_plane::util::string(route, "operation")?]
                    .iter()
                    .collect::<Vec<_>>()
            ),
        );
        metadata.insert("meteringUnits".into(), json!(units));
        metadata.insert("quotaDimensions".into(), json!(QUOTA_DIMENSIONS));
        metadata.insert(
            "audit".into(),
            json!(if route
                .get("requires_audit_receipt")
                .and_then(Value::as_bool)
                .unwrap_or(false)
            {
                "receipt"
            } else {
                "async"
            }),
        );
        if let Some(slo) = contract.get("slo") {
            let availability = slo.get("availability").and_then(Value::as_f64);
            let p99 = slo.get("p99_ms").and_then(Value::as_i64);
            if object(slo)?.len() != 2
                || availability.is_none_or(|value| !(0.0 < value && value <= 1.0))
                || p99.is_none_or(|value| value <= 0)
            {
                return Err(Error::contract(
                    "registry SLO requires an availability fraction and positive p99 milliseconds",
                ));
            }
            metadata.insert("slo".into(), slo.clone());
        }
        let resource = crate::control_plane::util::field(route, "resource")?;
        if resource.get("kind").and_then(Value::as_str) == Some("rpc") {
            let policy = crate::control_plane::util::field(resource, "policy")?;
            metadata.insert(
                "rpcMethods".into(),
                crate::control_plane::util::field(policy, "methods")?.clone(),
            );
            if let Some(tools) = policy.get("tools") {
                metadata.insert("tools".into(), tools.clone());
            }
        }
        if let Some(limit) = resource.get("batch_max_requests") {
            metadata.insert("reservedRequests".into(), limit.clone());
        }
        let mut parameters = match contract.get("parameters") {
            None => Vec::new(),
            Some(Value::Array(parameters)) => parameters.clone(),
            Some(_) => return Err(Error::contract("invalid contract parameters")),
        };
        if parameters.iter().any(|parameter| {
            object(parameter).is_err()
                || !["query", "header", "cookie"].contains(
                    &parameter
                        .get("in")
                        .and_then(Value::as_str)
                        .unwrap_or_default(),
                )
        }) {
            return Err(Error::contract(
                "contract parameters must declare query, header or cookie input",
            ));
        }
        if let Some(prefix) = path_parameter(route)? {
            parameters.push(json!({
                "name": "id", "in": "path", "required": true,
                "schema": {"type": "string", "pattern": format!("^{prefix}[0-9a-f]{{24}}$")}
            }));
        }
        let mut responses = Map::new();
        responses.insert(
            "401".into(),
            json!({"description": "Invalid or expired Kense credential"}),
        );
        responses.insert(
            "403".into(),
            json!({"description": "Credential scope does not allow the operation"}),
        );
        responses.insert(
            "429".into(),
            json!({"description": "Request allowance exhausted"}),
        );
        responses.insert(
            "503".into(),
            json!({"description": "Admission or upstream unavailable"}),
        );
        let default_responses = json!({"2XX": {"description": "Registered service response"}});
        let declared = contract.get("responses").unwrap_or(&default_responses);
        let declared = object(declared)?;
        if declared.is_empty() || declared.values().any(|value| !value.is_object()) {
            return Err(Error::contract(
                "contract responses require a non-empty mapping",
            ));
        }
        responses.extend(declared.clone());
        let mut security = vec![json!({"KenseKey": []})];
        if route
            .get("accept_delegation")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        {
            security.push(json!({"KenseDelegation": []}));
        }
        let mut result = Map::new();
        result.insert(
            "operationId".into(),
            crate::control_plane::util::field(route, "operation")?.clone(),
        );
        result.insert("responses".into(), Value::Object(responses));
        result.insert("security".into(), json!(security));
        result.insert("x-kense".into(), Value::Object(metadata));
        if !parameters.is_empty() {
            result.insert("parameters".into(), json!(parameters));
        }
        if let Some(summary) = contract.get("summary") {
            if !summary.is_string() {
                return Err(Error::contract("contract summary has an invalid type"));
            }
            result.insert("summary".into(), summary.clone());
        }
        if let Some(body) = contract.get("request_body") {
            if !body.is_object() {
                return Err(Error::contract("contract request body has an invalid type"));
            }
            result.insert("requestBody".into(), body.clone());
        }
        Ok(Value::Object(result))
    }

    pub fn write_artifacts(&self, output: &Path) -> Result<()> {
        let spec = pretty_bytes(&self.open_api()?);
        let digest = sha256_hex(&spec);
        let mut files = BTreeMap::new();
        files.insert("openapi.json".to_owned(), spec);
        for language in ["rs", "go"] {
            let template = match language {
                "rs" => include_str!("sdk/client.rs.in"),
                "go" => include_str!("sdk/client.go.in"),
                _ => unreachable!(),
            };
            let methods = sdk_methods(&self.routes, language)?;
            files.insert(
                format!("client.{language}"),
                template
                    .replace("@CONTRACT_SHA256@", &digest)
                    .replace("@METHODS@", &methods)
                    .into_bytes(),
            );
        }
        if !self.routers.is_empty() {
            files.insert("routers.acl".into(), self.routers.as_bytes().to_vec());
        }
        let hashes: Map<String, Value> = files
            .iter()
            .map(|(name, content)| (name.clone(), json!(sha256_hex(content))))
            .collect();
        let manifest = pretty_bytes(&json!({
            "schema": "kgateway.registry-artifacts.v1", "sha256": Value::Object(hashes)
        }));
        fs::create_dir_all(output)?;
        for (name, content) in files {
            fs::write(output.join(name), content)?;
        }
        fs::write(output.join("manifest.json"), manifest)?;
        Ok(())
    }
}

fn object_mut(value: &mut Value) -> Result<&mut Map<String, Value>> {
    value
        .as_object_mut()
        .ok_or_else(|| Error::contract("expected object"))
}

fn granted_resources(route: &Value) -> Result<BTreeSet<String>> {
    let resource = crate::control_plane::util::field(route, "resource")?;
    let mut choices = BTreeSet::new();
    if let Some(targets) = resource.get("targets").and_then(Value::as_object) {
        for alias in targets.keys() {
            choices.insert(format!("urn:plat:maas:model:{alias}"));
        }
    }
    if let Some(urn) = resource.get("urn").and_then(Value::as_str) {
        choices.insert(urn.to_owned());
    }
    if resource.get("kind").and_then(Value::as_str) == Some("rpc") {
        let policy = crate::control_plane::util::field(resource, "policy")?;
        for urn in object(crate::control_plane::util::field(policy, "methods")?)?.values() {
            choices.insert(
                urn.as_str()
                    .ok_or_else(|| Error::contract("invalid RPC URN"))?
                    .to_owned(),
            );
        }
        if let Some(tools) = policy.get("tools") {
            for tool in object(tools)?.values() {
                choices.insert(crate::control_plane::util::string(tool, "urn")?);
            }
        }
    }
    Ok(choices)
}

fn protocol_for(route: &Value) -> Result<String> {
    let resource = crate::control_plane::util::field(route, "resource")?;
    let kind = resource
        .get("kind")
        .and_then(Value::as_str)
        .unwrap_or_default();
    Ok(match kind {
        "rpc" => crate::control_plane::util::string(
            crate::control_plane::util::field(resource, "policy")?,
            "protocol",
        )?,
        "mcp-session" => "mcp".into(),
        "model" | "model-list" | "maas-asset" => "openai".into(),
        _ => "rest".into(),
    })
}

fn metering_for(route: &Value) -> Result<Vec<&'static str>> {
    let mut units = vec!["requests", "egress_bytes"];
    if route.get("audience").and_then(Value::as_str) == Some("urn:plat:maas:kstack")
        && MODEL_USAGE.contains(
            &route
                .get("operation")
                .and_then(Value::as_str)
                .unwrap_or_default(),
        )
    {
        units.extend(["prompt_tokens", "completion_tokens"]);
    }
    Ok(units)
}

pub fn method_name(operation: &str) -> (String, String) {
    let words: Vec<_> = operation
        .split(['.', '_', ':', '-'])
        .filter(|word| !word.is_empty())
        .map(str::to_lowercase)
        .collect();
    if words.is_empty() {
        return (String::new(), String::new());
    }
    let go = words
        .iter()
        .map(|word| {
            let mut characters = word.chars();
            let first = characters.next().unwrap();
            if first.is_alphabetic() {
                first.to_uppercase().collect::<String>() + characters.as_str()
            } else {
                format!("_{word}")
            }
        })
        .collect();
    (words.join("_"), go)
}

pub fn path_parameter(route: &Value) -> Result<Option<&'static str>> {
    let path = crate::control_plane::util::string(route, "path")?;
    if !path.contains("{id}") {
        return Ok(None);
    }
    let resource = crate::control_plane::util::field(route, "resource")?;
    if resource.get("kind").and_then(Value::as_str) != Some("maas-asset") {
        return Err(Error::contract(
            "registry path template requires a MaaS asset route",
        ));
    }
    match resource.get("urn").and_then(Value::as_str) {
        Some("urn:plat:maas:files") => Ok(Some("file-")),
        Some("urn:plat:maas:batches") => Ok(Some("batch_")),
        _ => Err(Error::contract(
            "registry path template requires a MaaS file or batch resource",
        )),
    }
}

pub fn validate_target(route: &Value) -> Result<()> {
    let method = crate::control_plane::util::string(route, "method")?;
    let path = crate::control_plane::util::string(route, "path")?;
    if !METHODS.contains(&method.as_str())
        || path.len() > 256
        || !PATH.is_match(&path)
        || path.contains("//")
        || path
            .split('/')
            .any(|segment| segment == "." || segment == "..")
        || path.matches("{id}").count() > 1
    {
        return Err(Error::contract(
            "registry route requires an exact HTTP method and canonical absolute path",
        ));
    }
    Ok(())
}

pub fn sdk_methods(routes: &BTreeMap<String, Value>, language: &str) -> Result<String> {
    let mut routes: Vec<_> = routes.values().collect();
    routes.sort_by_key(|route| {
        route
            .get("operation")
            .and_then(Value::as_str)
            .unwrap_or_default()
    });
    let mut methods = Vec::new();
    for route in routes {
        let operation = crate::control_plane::util::string(route, "operation")?;
        let (rust, go) = method_name(&operation);
        if rust.is_empty() {
            return Err(Error::contract(
                "registry operation needs an alphanumeric SDK name",
            ));
        }
        let path = crate::control_plane::util::string(route, "path")?;
        let verb = crate::control_plane::util::string(route, "method")?;
        let prefix = path_parameter(route)?;
        if language == "rs" {
            let parameter = if prefix.is_some() { ", id: &str" } else { "" };
            let id_arg = prefix
                .map(|prefix| format!("Some((id, \"{prefix}\"))"))
                .unwrap_or_else(|| "None".into());
            methods.push(format!(
                "    pub fn request_{rust}(&self{parameter}) -> Result<reqwest::RequestBuilder> {{\n        self.request(reqwest::Method::{verb}, \"{path}\", {id_arg})\n    }}"
            ));
        } else {
            let parameter = if prefix.is_some() { ", id string" } else { "" };
            let id_args = prefix
                .map(|prefix| format!("id, \"{prefix}\""))
                .unwrap_or_else(|| "\"\", \"\"".into());
            let go_verb = {
                let mut chars = verb.chars();
                chars.next().unwrap().to_uppercase().collect::<String>()
                    + &chars.as_str().to_lowercase()
            };
            methods.push(format!(
                "func (client *Client) Request{go}(ctx context.Context{parameter}, body io.Reader) (*http.Request, error) {{\n\treturn client.request(ctx, http.Method{go_verb}, \"{path}\", {id_args}, body)\n}}"
            ));
        }
    }
    Ok(methods.join("\n\n"))
}

pub fn sha256_hex(content: &[u8]) -> String {
    let digest = Sha256::digest(content);
    digest
        .iter()
        .fold(String::with_capacity(64), |mut output, byte| {
            write!(output, "{byte:02x}").unwrap();
            output
        })
}
