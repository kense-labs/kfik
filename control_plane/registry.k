namespace kgateway;

import std;
import os;
import json;

fn registry_is_policy_field(k: const u8[:]) -> bool {
    bytes_eq(k, "method") || bytes_eq(k, "path") || bytes_eq(k, "audience")
        || bytes_eq(k, "operation") || bytes_eq(k, "resource")
        || bytes_eq(k, "requires_audit_receipt") || bytes_eq(k, "vault_provider")
        || bytes_eq(k, "accept_delegation") || bytes_eq(k, "delegate_to")
}

fn registry_is_contract_field(k: const u8[:]) -> bool {
    bytes_eq(k, "summary") || bytes_eq(k, "slo") || bytes_eq(k, "protocol")
        || bytes_eq(k, "metering_units") || bytes_eq(k, "quota_dimensions")
        || bytes_eq(k, "parameters") || bytes_eq(k, "request_body")
        || bytes_eq(k, "responses")
}

fn registry_is_model_usage_op(op: const u8[:]) -> bool {
    bytes_eq(op, "maas.chat.create") || bytes_eq(op, "maas.completions.create")
        || bytes_eq(op, "maas.embeddings.create") || bytes_eq(op, "maas.batches.create")
}

fn registry_validate_target(route: json::Node&, out_err: u8[>..]&) -> bool {
    let method, mok = json::as_string(json::member(route, "method"));
    let path, pok = json::as_string(json::member(route, "path"));
    if !mok || !pok || !valid_http_method(method) || path.len > 256 || !valid_route_path(path) {
        out_err.append("registry route requires an exact HTTP method and canonical absolute path");
        return false;
    }
    var id_count: i64 = 0;
    var pos: i64 = 0;
    loop {
        let idx = find_bytes(path, "{id}", pos);
        if idx < 0 { break; }
        id_count++;
        pos = idx + 4;
    }
    if id_count > 1 {
        out_err.append("registry route path may contain at most one {id} template parameter");
        return false;
    }
    return true;
}

fn registry_path_param_prefix(route: json::Node&, out_err: u8[>..]&) -> const u8[:], bool, bool {
    let path, _ = json::as_string(json::member(route, "path"));
    if find_bytes(path, "{id}") < 0 { return "", false, true; }
    let res = json::member(route, "resource");
    if !res {
        out_err.append("registry route missing resource");
        return "", false, false;
    }
    let kind, _ = json::as_string(json::member(res, "kind"));
    if !bytes_eq(kind, "maas-asset") {
        out_err.append("registry path template requires a MaaS asset route");
        return "", false, false;
    }
    let urn, _ = json::as_string(json::member(res, "urn"));
    if bytes_eq(urn, "urn:plat:maas:files") { return "file-", true, true; }
    if bytes_eq(urn, "urn:plat:maas:batches") { return "batch_", true, true; }
    out_err.append("registry path template requires a MaaS file or batch resource");
    return "", false, false;
}

fn registry_method_names(operation: const u8[:], out_rust: u8[>..]&, out_go: u8[>..]&) {
    var i: i64 = 0;
    var first_word = true;
    while i < operation.len {
        while i < operation.len && (operation[i] == '.' || operation[i] == '_' || operation[i] == ':' || operation[i] == '-') {
            i++;
        }
        if i >= operation.len { break; }
        let start = i;
        while i < operation.len && !(operation[i] == '.' || operation[i] == '_' || operation[i] == ':' || operation[i] == '-') {
            i++;
        }
        let word = operation[start..i];
        if !first_word { out_rust.push('_'); }
        first_word = false;
        to_ascii_lower(word, out_rust);

        var c0 = word[0];
        if c0 >= 'a' && c0 <= 'z' {
            out_go.push(c0 - 32);
            to_ascii_lower(word[1..], out_go);
        } else if c0 >= 'A' && c0 <= 'Z' {
            out_go.push(c0);
            to_ascii_lower(word[1..], out_go);
        } else {
            out_go.push('_');
            to_ascii_lower(word, out_go);
        }
    }
}

fn registry_unique_methods(routes: json::Node&, out_err: u8[>..]&) -> bool {
    var names: u8[>..] = [];
    var operations: Span[>..] = [];
    var rust: Span[>..] = [];
    var go: Span[>..] = [];
    var route = routes.first;
    while route {
        let operation, valid = json::as_string(json::member(route, "operation"));
        if !valid || !valid_id(operation) {
            out_err.append("registry operation IDs must be identifiers");
            return false;
        }
        var rs: u8[>..] = [];
        var gs: u8[>..] = [];
        registry_method_names(operation, rs, gs);
        if rs.len == 0 || gs.len == 0 {
            out_err.append("operation has no client method name");
            return false;
        }
        for i in operations.len {
            if bytes_eq(span_slice(names, rust[i]), rs) || bytes_eq(span_slice(names, go[i]), gs) {
                out_err.append("conflicting SDK method names for operations ");
                out_err.append(span_slice(names, operations[i]));
                out_err.append(" and ");
                out_err.append(operation);
                return false;
            }
        }
        operations.push(arena_push(names, operation));
        rust.push(arena_push(names, rs));
        go.push(arena_push(names, gs));
        route .= route.next;
    }
    return true;
}

fn registry_exact_dimensions(list: json::Node?, expected: const u8[:][:]) -> bool {
    if !list { return false; }
    match list.val {
        Arr items => { if items.count != expected.len { return false; } },
        _ => { return false; },
    }
    for key in expected {
        var item = list.first;
        var found = false;
        while item {
            let value, valid = json::as_string(item);
            if !valid { return false; }
            if bytes_eq(value, key) { found = true; break; }
            item .= item.next;
        }
        if !found { return false; }
    }
    return true;
}

fn registry_protocol_for(route: json::Node&, out_proto: u8[>..]&, out_err: u8[>..]&) -> bool {
    let res = json::member(route, "resource");
    if !res { out_err.append("route missing resource"); return false; }
    let kind, _ = json::as_string(json::member(res, "kind"));
    if bytes_eq(kind, "rpc") {
        let pol = json::member(res, "policy");
        let prot, ok = json::as_string(json::member(pol, "protocol"));
        if !ok { out_err.append("rpc resource policy missing protocol"); return false; }
        out_proto.append(prot);
        return true;
    }
    if bytes_eq(kind, "mcp-session") { out_proto.append("mcp"); return true; }
    if bytes_eq(kind, "model") || bytes_eq(kind, "model-list") || bytes_eq(kind, "maas-asset") {
        out_proto.append("openai");
        return true;
    }
    out_proto.append("rest");
    return true;
}

fn registry_append_unique_sorted_urns(route: json::Node&, out_json: u8[>..]&, out_err: u8[>..]&) -> bool {
    var raw_buf: u8[>..] = [];
    var spans: Span[>..] = [];

    fn add_urn(buf: u8[>..]&, sps: Span[>..]&, u: const u8[:]) {
        for s in sps {
            if bytes_eq(span_slice(buf, s), u) { return; }
        }
        sps.push(arena_push(buf, u));
    }

    let res = json::member(route, "resource");
    if !res { out_err.append("missing route resource"); return false; }
    let targets = json::member(res, "targets");
    if targets {
        var tc = targets.first;
        while tc {
            var u: u8[>..] = [];
            u.append("urn:plat:maas:model:");
            u.append(tc.key);
            add_urn(raw_buf, spans, u);
            tc .= tc.next;
        }
    }
    let urn_s, uok = json::as_string(json::member(res, "urn"));
    if uok { add_urn(raw_buf, spans, urn_s); }

    let kind, _ = json::as_string(json::member(res, "kind"));
    if bytes_eq(kind, "rpc") {
        let pol = json::member(res, "policy");
        let methods = json::member(pol, "methods");
        if methods {
            var mc = methods.first;
            while mc {
                let mu, mok = json::as_string(mc);
                if !mok { out_err.append("invalid RPC URN"); return false; }
                add_urn(raw_buf, spans, mu);
                mc .= mc.next;
            }
        }
        let tools = json::member(pol, "tools");
        if tools {
            var tlc = tools.first;
            while tlc {
                let tu, tok = json::as_string(json::member(tlc, "urn"));
                if !tok { out_err.append("invalid RPC tool URN"); return false; }
                add_urn(raw_buf, spans, tu);
                tlc .= tlc.next;
            }
        }
    }

    // Insertion sort spans lexicographically
    for i in 1..spans.len {
        var j = i;
        while j > 0 && bytes_lt(span_slice(raw_buf, spans[j]), span_slice(raw_buf, spans[j - 1])) {
            let tmp = spans[j];
            spans[j] = spans[j - 1];
            spans[j - 1] = tmp;
            j--;
        }
    }
    out_json.push('[');
    for i in spans.len {
        if i != 0 { out_json.push(','); }
        write_json_string(out_json, span_slice(raw_buf, spans[i]));
    }
    out_json.push(']');
    return true;
}

fn registry_append_describe_op(
    route_def: json::Node&,
    has_routing: bool,
    out_json: u8[>..]&,
    out_err: u8[>..]&,
) -> bool {
    let op, op_ok = json::as_string(json::member(route_def, "operation"));
    if !op_ok || !valid_id(op) {
        out_err.append("registry operation IDs must be identifiers");
        return false;
    }
    let aud, _ = json::as_string(json::member(route_def, "audience"));
    var proto: u8[>..] = [];
    if !registry_protocol_for(route_def, proto, out_err) { return false; }
    if !bytes_eq(proto, "rest") && !bytes_eq(proto, "openai") && !bytes_eq(proto, "mcp") && !bytes_eq(proto, "a2a") {
        out_err.append("unknown registered protocol");
        return false;
    }

    let model_usage = bytes_eq(aud, "urn:plat:maas:kstack") && registry_is_model_usage_op(op);
    let contract = json::member(route_def, "contract");
    if contract {
        var cc = contract.first;
        while cc {
            if !registry_is_contract_field(cc.key) {
                out_err.append("invalid public route contract fields");
                return false;
            }
            cc .= cc.next;
        }
        let cp, cpok = json::as_string(json::member(contract, "protocol"));
        if json::member(contract, "protocol") && (!cpok || !bytes_eq(cp, proto)) {
            out_err.append("route contract protocol disagrees with enforced resource protocol");
            return false;
        }
        let units = json::member(contract, "metering_units");
        let dimensions = json::member(contract, "quota_dimensions");
        if units {
            let valid = if model_usage {
                registry_exact_dimensions(units, ["requests", "egress_bytes", "prompt_tokens", "completion_tokens"])
            } else { registry_exact_dimensions(units, ["requests", "egress_bytes"]) };
            if !valid {
                out_err.append("route metering_units disagree with the enforced resource");
                return false;
            }
        }
        if dimensions && !registry_exact_dimensions(dimensions, ["tenant", "project", "env"]) {
            out_err.append("route quota_dimensions must include exactly tenant, project and env");
            return false;
        }
        if has_routing {
            if !json::member(contract, "slo") || !json::member(contract, "protocol")
                || !json::member(contract, "metering_units") || !json::member(contract, "quota_dimensions")
            {
                out_err.append("generated routes require protocol, metering, quota dimensions and an SLO");
                return false;
            }
        }
    } else if has_routing {
        out_err.append("generated routes require contract metadata");
        return false;
    }

    var x_kense: u8[>..] = [];
    x_kense.append("{\"protocol\":");
    write_json_string(x_kense, proto);
    x_kense.append(",\"resourceUrns\":");
    if !registry_append_unique_sorted_urns(route_def, x_kense, out_err) { return false; }
    x_kense.append(",\"meteringUnits\":[\"requests\",\"egress_bytes\"");
    if model_usage { x_kense.append(",\"prompt_tokens\",\"completion_tokens\""); }
    x_kense.append("],\"quotaDimensions\":[\"tenant\",\"project\",\"env\"],\"audit\":");
    let req_aud, ra_ok = json::as_bool(json::member(route_def, "requires_audit_receipt"));
    write_json_string(x_kense, if ra_ok && req_aud { "receipt" } else { "async" });
    if contract {
        let slo = json::member(contract, "slo");
        if slo {
            let av, av_ok = json::as_f64(json::member(slo, "availability"));
            let p99, p99_ok = json::as_i64(json::member(slo, "p99_ms"));
            if !av_ok || av <= 0.0 || av > 1.0 || !p99_ok || p99 <= 0 {
                out_err.append("registry SLO requires availability fraction in (0,1] and positive p99_ms");
                return false;
            }
            x_kense.append(",\"slo\":");
            write_json_node(x_kense, slo, JsonStyle.Compact, 0);
        }
    }
    let res = json::member(route_def, "resource");
    let rkind, _ = json::as_string(json::member(res, "kind"));
    if bytes_eq(rkind, "rpc") {
        let pol = json::member(res, "policy");
        let ms = json::member(pol, "methods");
        if ms {
            x_kense.append(",\"rpcMethods\":");
            write_json_node(x_kense, ms, JsonStyle.Compact, 0);
        }
        let tls = json::member(pol, "tools");
        if tls {
            x_kense.append(",\"tools\":");
            write_json_node(x_kense, tls, JsonStyle.Compact, 0);
        }
    }
    let bmax = json::member(res, "batch_max_requests");
    if bmax {
        x_kense.append(",\"reservedRequests\":");
        write_json_node(x_kense, bmax, JsonStyle.Compact, 0);
    }
    x_kense.push('}');

    // Responses: 401, 403, 429, 503 + declared contract responses
    var resp_json: u8[>..] = [];
    resp_json.append("{\"401\":{\"description\":\"Invalid or expired Kense credential\"}");
    resp_json.append(",\"403\":{\"description\":\"Credential scope does not allow the operation\"}");
    resp_json.append(",\"429\":{\"description\":\"Request allowance exhausted\"}");
    resp_json.append(",\"503\":{\"description\":\"Admission or upstream unavailable\"}");
    let decl_resps = if contract { json::member(contract, "responses") } else { null };
    if decl_resps {
        var rc = decl_resps.first;
        while rc {
            resp_json.push(',');
            write_json_string(resp_json, rc.key);
            resp_json.push(':');
            write_json_node(resp_json, rc, JsonStyle.Compact, 0);
            rc .= rc.next;
        }
    } else {
        resp_json.append(",\"2XX\":{\"description\":\"Registered service response\"}");
    }
    resp_json.push('}');

    // Parameters
    let id_prefix, has_id_param, pid_ok = registry_path_param_prefix(route_def, out_err);
    if !pid_ok { return false; }
    var params_json: u8[>..] = [];
    var param_count: i64 = 0;
    params_json.push('[');
    if contract {
        let decl_params = json::member(contract, "parameters");
        if decl_params {
            var pc = decl_params.first;
            while pc {
                if param_count != 0 { params_json.push(','); }
                write_json_node(params_json, pc, JsonStyle.Compact, 0);
                param_count++;
                pc .= pc.next;
            }
        }
    }
    if has_id_param {
        if param_count != 0 { params_json.push(','); }
        params_json.append("{\"name\":\"id\",\"in\":\"path\",\"required\":true,\"schema\":{\"type\":\"string\",\"pattern\":\"^");
        params_json.append(id_prefix);
        params_json.append("[0-9a-f]{24}$\"}}");
        param_count++;
    }
    params_json.push(']');

    out_json.append("{\"operationId\":");
    write_json_string(out_json, op);
    out_json.append(",\"responses\":");
    out_json.append(resp_json);
    out_json.append(",\"security\":[{\"KenseKey\":[]}");
    let acc_del, ad_ok = json::as_bool(json::member(route_def, "accept_delegation"));
    if ad_ok && acc_del {
        out_json.append(",{\"KenseDelegation\":[]}");
    }
    out_json.push(']');
    out_json.append(",\"x-kense\":");
    out_json.append(x_kense);
    if param_count > 0 {
        out_json.append(",\"parameters\":");
        out_json.append(params_json);
    }
    if contract {
        let summ, sok = json::as_string(json::member(contract, "summary"));
        if sok {
            out_json.append(",\"summary\":");
            write_json_string(out_json, summ);
        }
        let rbody = json::member(contract, "request_body");
        if rbody {
            out_json.append(",\"requestBody\":");
            write_json_node(out_json, rbody, JsonStyle.Compact, 0);
        }
    }
    out_json.push('}');
    return true;
}

fn registry_sdk_emit_sorted(routes: json::Node&, is_go: bool, out: u8[>..]&) {
    var prev_op: json::Node? = null;
    var count: i64 = 0;
    var cnt_c = routes.first;
    while cnt_c { count++; cnt_c .= cnt_c.next; }

    for idx in count {
        var best: json::Node? = null;
        var cur = routes.first;
        while cur {
            let cop, _ = json::as_string(json::member(cur, "operation"));
            var after_prev = true;
            if prev_op {
                let pop, _ = json::as_string(json::member(prev_op, "operation"));
                if !bytes_lt(pop, cop) { after_prev = false; }
            }
            if after_prev {
                var better = !best;
                if best {
                    let bop, _ = json::as_string(json::member(best, "operation"));
                    if bytes_lt(cop, bop) { better = true; }
                }
                if better {
                    best .= cur;
                }
            }
            cur .= cur.next;
        }
        if best {
            if idx != 0 { out.append("\n\n"); }
            let op, _ = json::as_string(json::member(best, "operation"));
            let path, _ = json::as_string(json::member(best, "path"));
            let verb, _ = json::as_string(json::member(best, "method"));
            var rust_n: u8[>..] = [];
            var go_n: u8[>..] = [];
            registry_method_names(op, rust_n, go_n);
            var perr: u8[>..] = [];
            let pfx, has_p, _ = registry_path_param_prefix(best, perr);
            if !is_go {
                out.append("    pub fn request_");
                out.append(rust_n);
                out.append("(&self");
                if has_p { out.append(", id: &str"); }
                out.append(") -> Result<reqwest::RequestBuilder> {\n        self.request(reqwest::Method::");
                out.append(verb);
                out.append(", \"");
                out.append(path);
                out.append("\", ");
                if has_p {
                    out.append("Some((id, \"");
                    out.append(pfx);
                    out.append("\"))");
                } else {
                    out.append("None");
                }
                out.append(")\n    }");
            } else {
                var go_verb: u8[>..] = [];
                if verb.len > 0 {
                    go_verb.push(verb[0]);
                    to_ascii_lower(verb[1..], go_verb);
                }
                out.append("func (client *Client) Request");
                out.append(go_n);
                out.append("(ctx context.Context");
                if has_p { out.append(", id string"); }
                out.append(", body io.Reader) (*http.Request, error) {\n\treturn client.request(ctx, http.Method");
                out.append(go_verb);
                out.append(", \"");
                out.append(path);
                out.append("\", ");
                if has_p {
                    out.append("id, \"");
                    out.append(pfx);
                    out.append("\"");
                } else {
                    out.append("\"\", \"\"");
                }
                out.append(", body)\n}");
            }
            prev_op .= best;
        }
    }
}

fn registry_build_rust_sdk(routes: json::Node&, contract_sha: const u8[:], out: u8[>..]&, product: const u8[:]) -> bool {
    out.append(str(
        "// Generated by the ", product, " URN registry. Edit the registration to change the client.\n",
        "use reqwest::{header, ClientBuilder, Method, RequestBuilder, Url};\n",
        "use std::{error::Error, io, net::IpAddr};\n\n",
        "pub const API_CONTRACT_SHA256: &str =\n",
        "    \"",
    ));
    out.append(contract_sha);
    out.append(str(
        "\";\n",
        "pub type Result<T> = std::result::Result<T, Box<dyn Error + Send + Sync>>;\n\n",
        "pub struct Client {\n",
        "    base: Url,\n",
        "    transport: reqwest::Client,\n",
        "    authorization: header::HeaderValue,\n",
        "}\n\n",
        "impl Client {\n",
        "    pub fn new(base: &str, key: &str) -> Result<Self> {\n",
        "        Self::with_builder(base, key, reqwest::Client::builder())\n",
        "    }\n\n",
        "    pub fn with_builder(base: &str, key: &str, builder: ClientBuilder) -> Result<Self> {\n",
        "        let base = Url::parse(base)?;\n",
        "        let loopback = base.host_str().is_some_and(|host| {\n",
        "            host.trim_matches(['[', ']'])\n",
        "                .parse::<IpAddr>()\n",
        "                .is_ok_and(|address| address.is_loopback())\n",
        "        });\n",
        "        if base.host().is_none()\n",
        "            || (base.scheme() != \"https\" && !(base.scheme() == \"http\" && loopback))\n",
        "            || !base.username().is_empty()\n",
        "            || base.password().is_some()\n",
        "            || base.path() != \"/\"\n",
        "            || base.query().is_some()\n",
        "            || base.fragment().is_some()\n",
        "        {\n",
        "            return Err(invalid(\n",
        "                \"expected a gateway HTTPS origin or loopback HTTP origin\",\n",
        "            ));\n",
        "        }\n",
        "        if key.is_empty() || !key.bytes().all(|byte| byte.is_ascii_graphic()) {\n",
        "            return Err(invalid(\"invalid Kense bearer credential\"));\n",
        "        }\n",
        "        let mut authorization = header::HeaderValue::from_str(&format!(\"Bearer {key}\"))?;\n",
        "        authorization.set_sensitive(true);\n",
        "        Ok(Self {\n",
        "            base,\n",
        "            transport: builder\n",
        "                .redirect(reqwest::redirect::Policy::none())\n",
        "                .build()?,\n",
        "            authorization,\n",
        "        })\n",
        "    }\n\n",
        "    fn request(\n",
        "        &self,\n",
        "        method: Method,\n",
        "        path: &str,\n",
        "        id: Option<(&str, &str)>,\n",
        "    ) -> Result<RequestBuilder> {\n",
        "        let mut url = self.base.clone();\n",
        "        if let Some((id, prefix)) = id {\n",
        "            let valid = id.strip_prefix(prefix).is_some_and(|suffix| {\n",
        "                suffix.len() == 24\n",
        "                    && suffix\n",
        "                        .bytes()\n",
        "                        .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))\n",
        "            });\n",
        "            if !valid {\n",
        "                return Err(invalid(\"invalid MaaS resource ID\"));\n",
        "            }\n",
        "            url.set_path(&path.replace(\"{id}\", id));\n",
        "        } else {\n",
        "            url.set_path(path);\n",
        "        }\n",
        "        Ok(self\n",
        "            .transport\n",
        "            .request(method, url)\n",
        "            .header(header::AUTHORIZATION, self.authorization.clone()))\n",
        "    }\n\n",
    ));
    registry_sdk_emit_sorted(routes, false, out);
    out.append("\n}\n\nfn invalid(message: &'static str) -> Box<dyn Error + Send + Sync> {\n    io::Error::new(io::ErrorKind::InvalidInput, message).into()\n}\n");
    return true;
}

fn registry_build_go_sdk(routes: json::Node&, contract_sha: const u8[:], out: u8[>..]&, product: const u8[:]) -> bool {
    out.append(str(
        "// Code generated by the ", product, " URN registry. DO NOT EDIT.\n",
        "package ", product, "\n\n",
        "import (\n\t\"context\"\n\t\"errors\"\n\t\"io\"\n\t\"net/http\"\n\t\"net/netip\"\n\t\"net/url\"\n\t\"strings\"\n)\n\n",
        "const APIContractSHA256 = \"",
    ));
    out.append(contract_sha);
    out.append(str(
        "\"\n\n",
        "type Client struct {\n\tbase          url.URL\n\ttransport     http.Client\n\tauthorization string\n}\n\n",
        "// NewClient accepts an HTTPS origin or an HTTP origin at a loopback IP address.\n",
        "// The transport can supply private CA roots and timeouts. Redirects are returned to the caller.\n",
        "func NewClient(baseURL, key string, transport *http.Client) (*Client, error) {\n",
        "\tbase, err := url.Parse(baseURL)\n",
        "\tif err != nil {\n",
        "\t\treturn nil, errors.New(\"invalid gateway origin\")\n",
        "\t}\n",
        "\taddress, addrErr := netip.ParseAddr(base.Hostname())\n",
        "\tloopback := addrErr == nil && address.IsLoopback()\n",
        "\tif base.Hostname() == \"\" || (base.Scheme != \"https\" && !(base.Scheme == \"http\" && loopback)) ||\n",
        "\t\tbase.User != nil || (base.EscapedPath() != \"\" && base.EscapedPath() != \"/\") ||\n",
        "\t\tbase.RawQuery != \"\" || base.ForceQuery || strings.Contains(baseURL, \"#\") {\n",
        "\t\treturn nil, errors.New(\"expected a gateway HTTPS origin or loopback HTTP origin\")\n",
        "\t}\n",
        "\tif key == \"\" || strings.IndexFunc(key, func(r rune) bool { return r < 33 || r > 126 }) >= 0 {\n",
        "\t\treturn nil, errors.New(\"invalid Kense bearer credential\")\n",
        "\t}\n",
        "\tif transport == nil {\n",
        "\t\ttransport = http.DefaultClient\n",
        "\t}\n",
        "\tclient := *transport\n",
        "\tclient.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }\n",
        "\treturn &Client{base: *base, transport: client, authorization: \"Bearer \" + key}, nil\n",
        "}\n\n",
        "// Do sends a generated request. The caller owns the response body, including streams.\n",
        "func (client *Client) Do(request *http.Request) (*http.Response, error) {\n",
        "\treturn client.transport.Do(request)\n",
        "}\n\n",
        "func (client *Client) request(ctx context.Context, method, path, id, prefix string, body io.Reader) (*http.Request, error) {\n",
        "\tif prefix != \"\" {\n",
        "\t\tsuffix, ok := strings.CutPrefix(id, prefix)\n",
        "\t\tif !ok || len(suffix) != 24 || strings.IndexFunc(suffix, func(r rune) bool {\n",
        "\t\t\treturn !(r >= '0' && r <= '9') && !(r >= 'a' && r <= 'f')\n",
        "\t\t}) >= 0 {\n",
        "\t\t\treturn nil, errors.New(\"invalid MaaS resource ID\")\n",
        "\t\t}\n",
        "\t\tpath = strings.Replace(path, \"{id}\", id, 1)\n",
        "\t}\n",
        "\tendpoint := client.base\n",
        "\tendpoint.Path = path\n",
        "\trequest, err := http.NewRequestWithContext(ctx, method, endpoint.String(), body)\n",
        "\tif err != nil {\n",
        "\t\treturn nil, err\n",
        "\t}\n",
        "\trequest.Header.Set(\"Authorization\", client.authorization)\n",
        "\treturn request, nil\n",
        "}\n\n",
    ));
    registry_sdk_emit_sorted(routes, true, out);
    out.push('\n');
    return true;
}

fn registry_generate_openapi_bytes(config_json: const u8[:], out_openapi: u8[>..]&, out_err: u8[>..]&) -> bool {
    var doc: json::Node[>..] = [];
    var decoded: u8[>..] = [];
    let root, perr = json::parse(config_json, doc, decoded);
    if !root { out_err.append(perr); return false; }
    let routes = json::member(root, "routes");
    if !routes { out_err.append("control configuration missing routes object"); return false; }
    if !registry_unique_methods(routes, out_err) { return false; }
    var has_any_routing = false;
    var c = routes.first;
    while c {
        if !registry_validate_target(c, out_err) { return false; }
        if json::member(c, "routing") { has_any_routing = true; }
        c .= c.next;
    }
    var raw_paths: u8[>..] = [];
    raw_paths.push('{');
    var p_idx: i64 = 0;
    var rc1 = routes.first;
    while rc1 {
        let cur_path, _ = json::as_string(json::member(rc1, "path"));
        var already = false;
        var prev_c = routes.first;
        while prev_c {
            if bytes_eq(prev_c.key, rc1.key) { break; }
            let pp, _ = json::as_string(json::member(prev_c, "path"));
            if bytes_eq(pp, cur_path) { already = true; break; }
            prev_c .= prev_c.next;
        }
        if !already {
            if p_idx != 0 { raw_paths.push(','); }
            write_json_string(raw_paths, cur_path);
            raw_paths.append(":{");
            var m_idx: i64 = 0;
            var scan = routes.first;
            while scan {
                let spath, _ = json::as_string(json::member(scan, "path"));
                if bytes_eq(spath, cur_path) {
                    let smeth, _ = json::as_string(json::member(scan, "method"));
                    var low_m: u8[>..] = [];
                    to_ascii_lower(smeth, low_m);
                    if m_idx != 0 { raw_paths.push(','); }
                    write_json_string(raw_paths, low_m);
                    raw_paths.push(':');
                    if !registry_append_describe_op(scan, has_any_routing, raw_paths, out_err) { return false; }
                    m_idx++;
                }
                scan .= scan.next;
            }
            raw_paths.push('}');
            p_idx++;
        }
        rc1 .= rc1.next;
    }
    raw_paths.push('}');
    var raw_oa: u8[>..] = [];
    raw_oa.append(str(
        "{\"components\":{\"securitySchemes\":{",
        "\"KenseDelegation\":{\"bearerFormat\":\"Kense delegation ticket\",\"scheme\":\"bearer\",\"type\":\"http\"},",
        "\"KenseKey\":{\"bearerFormat\":\"Kense Key\",\"scheme\":\"bearer\",\"type\":\"http\"}",
        "}},\"info\":{\"title\":\"kfik registered API\",\"version\":\"1.0.0\"},",
        "\"openapi\":\"3.1.0\",\"paths\":",
    ));
    raw_oa.append(raw_paths);
    raw_oa.push('}');
    return pretty_json(raw_oa, out_openapi);
}

fn registry_append_router_acl(route: json::Node&, routers_acl: u8[>..]&, out_err: u8[>..]&) -> bool {
    let routing = json::member(route, "routing");
    if routing {
        let service, sok = json::as_string(json::member(routing, "service"));
        let eps = json::member(routing, "entrypoints");
        if !sok || !valid_id(service) || !eps {
            out_err.append("registry routing requires service and entrypoints");
            return false;
        }
        let rpath, _ = json::as_string(json::member(route, "path"));
        let rmeth, _ = json::as_string(json::member(route, "method"));
        var rule: u8[>..] = [];
        rule.append(if find_bytes(rpath, "{id}") >= 0 { "PathTemplate(`" } else { "Path(`" });
        rule.append(rpath);
        rule.append("`) && Method(`");
        rule.append(rmeth);
        rule.append("`)");

        if routers_acl.len > 0 { routers_acl.push('\n'); }
        routers_acl.append("routers ");
        write_json_string(routers_acl, route.key);
        routers_acl.append(" {\n  rule = ");
        write_json_string(routers_acl, rule);
        routers_acl.append("\n  service = ");
        write_json_string(routers_acl, service);
        routers_acl.append("\n  entrypoints = ");
        write_json_node(routers_acl, eps, JsonStyle.Compact, 0);
        routers_acl.append("\n}\n");
    }
    return true;
}

fn registry_compile_and_write(config_json: const u8[:], out_dir: const u8[:], out_err: u8[>..]&, legacy: bool = false) -> bool {
    let product = if legacy { "kgateway" } else { "kfik" };
    var doc: json::Node[>..] = [];
    var decoded: u8[>..] = [];
    let root, perr = json::parse(config_json, doc, decoded);
    if !root {
        out_err.append(perr);
        return false;
    }
    let routes = json::member(root, "routes");
    if !routes {
        out_err.append("control configuration missing routes object");
        return false;
    }

    var routers_acl: u8[>..] = [];
    if !registry_unique_methods(routes, out_err) { return false; }
    var has_any_routing = false;
    var routing_count: i64 = 0;
    var total_routes: i64 = 0;

    var rc_chk = routes.first;
    while rc_chk {
        total_routes++;
        if !valid_id(rc_chk.key) {
            out_err.append("invalid registered route ID");
            return false;
        }
        var fc = rc_chk.first;
        while fc {
            if !registry_is_policy_field(fc.key) && !bytes_eq(fc.key, "routing") && !bytes_eq(fc.key, "contract") {
                out_err.append("invalid registered route fields");
                return false;
            }
            fc .= fc.next;
        }
        if !registry_validate_target(rc_chk, out_err) { return false; }
        if json::member(rc_chk, "routing") {
            has_any_routing = true;
            routing_count++;
        }
        rc_chk .= rc_chk.next;
    }
    if total_routes == 0 {
        out_err.append("configure at least one registered route");
        return false;
    }
    if has_any_routing && routing_count != total_routes {
        out_err.append("registry routing requires bindings for every route");
        return false;
    }

    // Group routes by path into `paths` object in compact JSON, then run `pretty_json`
    // so key ordering and 2-space formatting match `openapi.json` byte-for-byte.
    var raw_paths: u8[>..] = [];
    raw_paths.push('{');
    var p_idx: i64 = 0;
    var rc1 = routes.first;
    while rc1 {
        let cur_path, _ = json::as_string(json::member(rc1, "path"));
        // Skip duplicate path if already emitted in earlier pass
        var already = false;
        var prev_c = routes.first;
        while prev_c {
            if bytes_eq(prev_c.key, rc1.key) { break; }
            let prev_path, _ = json::as_string(json::member(prev_c, "path"));
            if bytes_eq(prev_path, cur_path) { already = true; break; }
            prev_c .= prev_c.next;
        }
        if !already {
            if p_idx != 0 { raw_paths.push(','); }
            write_json_string(raw_paths, cur_path);
            raw_paths.append(":{");
            var m_idx: i64 = 0;
            var scan = routes.first;
            while scan {
                let spath, _ = json::as_string(json::member(scan, "path"));
                if bytes_eq(spath, cur_path) {
                    let smeth, _ = json::as_string(json::member(scan, "method"));
                    var low_m: u8[>..] = [];
                    to_ascii_lower(smeth, low_m);
                    if m_idx != 0 { raw_paths.push(','); }
                    write_json_string(raw_paths, low_m);
                    raw_paths.push(':');
                    if !registry_append_describe_op(scan, has_any_routing, raw_paths, out_err) { return false; }
                    m_idx++;
                }
                scan .= scan.next;
            }
            raw_paths.push('}');
            p_idx++;
        }

        if !registry_append_router_acl(rc1, routers_acl, out_err) { return false; }
        rc1 .= rc1.next;
    }
    raw_paths.push('}');

    var raw_openapi: u8[>..] = [];
    raw_openapi.append(str(
        "{\"components\":{\"securitySchemes\":{",
        "\"KenseDelegation\":{\"bearerFormat\":\"Kense delegation ticket\",\"scheme\":\"bearer\",\"type\":\"http\"},",
        "\"KenseKey\":{\"bearerFormat\":\"Kense Key\",\"scheme\":\"bearer\",\"type\":\"http\"}",
        "}},\"info\":{\"title\":\"", product, " registered API\",\"version\":\"1.0.0\"},",
        "\"openapi\":\"3.1.0\",\"paths\":",
    ));
    raw_openapi.append(raw_paths);
    raw_openapi.push('}');

    var openapi_bytes: u8[>..] = [];
    if !pretty_json(raw_openapi, openapi_bytes) {
        out_err.append("failed to format openapi.json");
        return false;
    }
    var oa_sha: u8[>..] = [];
    let _ = sha256_hex(openapi_bytes, oa_sha);

    var rs_sdk: u8[>..] = [];
    let _ = registry_build_rust_sdk(routes, oa_sha, rs_sdk, product);
    var go_sdk: u8[>..] = [];
    let _ = registry_build_go_sdk(routes, oa_sha, go_sdk, product);

    var rs_sha: u8[>..] = [];
    var go_sha: u8[>..] = [];
    var acl_sha: u8[>..] = [];
    let _ = sha256_hex(rs_sdk, rs_sha);
    let _ = sha256_hex(go_sdk, go_sha);
    let _ = sha256_hex(routers_acl, acl_sha);

    var raw_manifest: u8[>..] = [];
    raw_manifest.append(str("{\"schema\":\"", product, ".registry-artifacts.v1\",\"sha256\":{"));
    raw_manifest.append("\"client.go\":");
    write_json_string(raw_manifest, go_sha);
    raw_manifest.append(",\"client.rs\":");
    write_json_string(raw_manifest, rs_sha);
    raw_manifest.append(",\"openapi.json\":");
    write_json_string(raw_manifest, oa_sha);
    if routers_acl.len > 0 {
        raw_manifest.append(",\"routers.acl\":");
        write_json_string(raw_manifest, acl_sha);
    }
    raw_manifest.append("}}");
    var manifest_bytes: u8[>..] = [];
    let _ = pretty_json(raw_manifest, manifest_bytes);

    let _ = make_dir(out_dir);
    if !write_file_atomic(str(out_dir, "/openapi.json"), openapi_bytes) { out_err.append("failed writing openapi.json"); return false; }
    if !write_file_atomic(str(out_dir, "/client.rs"), rs_sdk) { out_err.append("failed writing client.rs"); return false; }
    if !write_file_atomic(str(out_dir, "/client.go"), go_sdk) { out_err.append("failed writing client.go"); return false; }
    if routers_acl.len > 0 {
        if !write_file_atomic(str(out_dir, "/routers.acl"), routers_acl) { out_err.append("failed writing routers.acl"); return false; }
    }
    if !write_file_atomic(str(out_dir, "/manifest.json"), manifest_bytes) { out_err.append("failed writing manifest.json"); return false; }
    return true;
}
