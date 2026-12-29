namespace kgateway;

import std;
import os;
import json;

let KUBE_ACCOUNT = "/var/run/secrets/kubernetes.io/serviceaccount";

root struct KubernetesClient {
    server: u8[>..] = [],
    ca: u8[>..] = [],
    client_cert: u8[>..] = [],
    client_key: u8[>..] = [],
    tls_name: u8[>..] = [],
    token: u8[>..] = [],
    inline_bearer: bool = false,
    token_file: u8[>..] = [],
    provider_expiry: i64 = 0,
    gcp_command_config: u8[>..] = [],
    gcp_command_ready: bool = false,
    temporary: u8[>..] = [],
    basic_auth: u8[>..] = [],
    exec_spec: u8[>..] = [],
    exec_info: u8[>..] = [],
    exec_ready: bool = false,
    exec_expiry: i64 = 0,
    insecure: bool = false,
}

fn kube_client_close(client: KubernetesClient&) {
    if client.temporary.len == 0 { return; }
    for name in ["ca", "certificate", "key", "exec-cert", "exec-key"] {
        let _ = delete_file(str(client.temporary, "/", name));
    }
    let _ = delete_dir(client.temporary);
}

fn kube_config_document(filename: const u8[:], out: u8[>..]&) -> bool {
    let size = stat_size(filename, true);
    var yaml: u8[>..] = [];
    return size > 0 && size <= 4 * 1024 * 1024 && stat_kind(filename, true) == 1 &&
        read_file(filename, yaml) && kubeconfig_json(yaml, out);
}

fn kube_config_lookup(
    search: const u8[:], collection: const u8[:], name: const u8[:], field: const u8[:], out: u8[>..]&, origin: u8[>..]&,
) -> bool {
    var offset = 0;
    while offset < search.len {
        let delimiter = find_byte(search, ':', offset);
        let end = if delimiter < 0 { search.len } else { delimiter };
        let filename = search[offset..end];
        offset = end + 1;
        if filename.len == 0 || stat_kind(filename, true) == 0 { continue; }
        var raw: u8[>..] = [];
        if !kube_config_document(filename, raw) { return false; }
        var doc: json::Node[>..] = [];
        var strings: u8[>..] = [];
        let config, _ = json::parse(raw, doc, strings);
        if !config { return false; }
        if collection.len == 0 {
            let context = managed_control_string(config, "current-context");
            if context.len > 0 { out.append(context); return true; }
        } else {
            let entries = json::member(config, collection);
            if entries && platform_array(entries) {
                var entry = entries.first;
                while entry {
                    if bytes_eq(name, managed_control_string(entry, "name")) {
                        let selected = json::member(entry, field);
                        if !selected || !platform_object(selected) { return false; }
                        write_json_node(out, selected, JsonStyle.Compact, 0);
                        origin.append(filename);
                        return true;
                    }
                    entry .= entry.next;
                }
            }
        }
    }
    return false;
}

fn kube_material(
    config: json::Node?, origin: const u8[:], prefix: const u8[:], name: const u8[:], temporary: u8[>..]&,
    out: u8[>..]&,
) -> bool {
    let encoded = managed_control_string(config, str(prefix, "-data"));
    let filename = managed_control_string(config, prefix);
    if encoded.len == 0 {
        if filename.len > 0 { witness_resolve_path(origin, filename, out); }
        return true;
    }
    if temporary.len == 0 {
        var parent: u8[>..] = [];
        if !temp_dir(parent) || !make_private_temp_dir(parent, temporary) { return false; }
    }
    var pem: u8[>..] = [];
    if !b64_decode(encoded, pem) || pem.len == 0 { return false; }
    let staged = str(temporary, "/", name);
    let writer = private_writer_open(staged);
    if writer == 0 { return false; }
    let written = private_writer_write(writer, pem);
    let closed = private_writer_close(writer, false);
    if !written || !closed { return false; }
    out.append(staged);
    return true;
}

fn kube_client_url(server: const u8[:], out: u8[>..]&) -> bool {
    if !starts_with(server, "https://") && !starts_with(server, "http://") { return false; }
    for byte in server {
        if byte <= ' ' || byte >= 127 || byte == '#' || byte == '?' || byte == '@' { return false; }
    }
    let _, host, port, _ = parse_url_parts(server);
    if host.len == 0 || port <= 0 { return false; }
    var end = server.len;
    while end > 0 && server[end - 1] == '/' { end--; }
    out.append(server[..end]);
    return true;
}

fn kube_auth_provider_configure(client: KubernetesClient&, provider: json::Node&) -> bool {
    let name = managed_control_string(provider, "name");
    let gcp = bytes_eq(name, "gcp");
    if !gcp && !bytes_eq(name, "oidc") { return false; }
    let config = json::member(provider, "config");
    let id_token, has_id = json::as_string(json::member(config, "id-token"));
    client.inline_bearer = true;
    if has_id {
        client.token.append(id_token);
        return true;
    }
    return gcp && kube_gcp_configure(client, config);
}

fn kube_client_auth(auth: json::Node?, origin: const u8[:], cluster: json::Node?, client: KubernetesClient&) -> bool {
    let provider = json::member(auth, "auth-provider");
    if provider { return kube_auth_provider_configure(client, provider); }
    let username, has_username = json::as_string(json::member(auth, "username"));
    let password, has_password = json::as_string(json::member(auth, "password"));
    if has_username && has_password {
        if find_byte(username, ':') >= 0 { return false; }
        b64_encode(str(username, ":", password), client.basic_auth);
        return true;
    }
    let token, has_token = json::as_string(json::member(auth, "token"));
    if has_token {
        client.token.append(token);
        client.inline_bearer = true;
        return true;
    }
    let token_file, has_file = json::as_string(json::member(auth, "tokenFile"));
    if has_file {
        if token_file.len == 0 { return false; }
        witness_resolve_path(origin, token_file, client.token_file);
        return true;
    }
    let command = json::member(auth, "exec");
    return !command || kube_exec_configure(client, command, cluster);
}

fn kube_client_kubeconfig(search: const u8[:], client: KubernetesClient&) -> bool {
    var selected: u8[>..] = [];
    var context_origin: u8[>..] = [];
    if !kube_config_lookup(search, "", "", "", selected, context_origin) { return false; }
    var context_raw: u8[>..] = [];
    if !kube_config_lookup(search, "contexts", selected, "context", context_raw, context_origin) { return false; }
    var context_doc: json::Node[>..] = [];
    var context_strings: u8[>..] = [];
    let context, _ = json::parse(context_raw, context_doc, context_strings);
    let cluster_name = managed_control_string(context, "cluster");
    let user = managed_control_string(context, "user");
    var cluster_raw: u8[>..] = [];
    var cluster_file: u8[>..] = [];
    if cluster_name.len == 0 || !kube_config_lookup(search, "clusters", cluster_name, "cluster", cluster_raw, cluster_file) {
        return false;
    }
    var cluster_doc: json::Node[>..] = [];
    var cluster_strings: u8[>..] = [];
    let cluster, _ = json::parse(cluster_raw, cluster_doc, cluster_strings);
    if !kube_client_url(managed_control_string(cluster, "server"), client.server) ||
        !kube_material(cluster, cluster_file, "certificate-authority", "ca", client.temporary, client.ca) {
        return false;
    }
    let tls_name = managed_control_string(cluster, "tls-server-name");
    for byte in tls_name {
        if byte <= ' ' || byte >= 127 { return false; }
    }
    client.tls_name.append(tls_name);
    client.insecure = bytes_eq(managed_control_string(cluster, "insecure-skip-tls-verify"), "true");
    var proxy: u8[>..] = [];
    if managed_control_string(cluster, "proxy-url").len > 0 ||
        (env("HTTPS_PROXY", proxy) && proxy.len > 0) ||
        (env("https_proxy", proxy) && proxy.len > 0) { return false; }
    if user.len == 0 { return true; }
    var user_raw: u8[>..] = [];
    var user_file: u8[>..] = [];
    if !kube_config_lookup(search, "users", user, "user", user_raw, user_file) { return false; }
    var user_doc: json::Node[>..] = [];
    var user_strings: u8[>..] = [];
    let auth, _ = json::parse(user_raw, user_doc, user_strings);
    if !kube_client_auth(auth, user_file, cluster, client) { return false; }
    if client.exec_spec.len > 0 { return true; }
    return kube_material(auth, user_file, "client-certificate", "certificate", client.temporary, client.client_cert) &&
        kube_material(auth, user_file, "client-key", "key", client.temporary, client.client_key) &&
        (client.client_cert.len > 0) == (client.client_key.len > 0);
}

fn kube_client_load(client: KubernetesClient&) -> bool {
    var search: u8[>..] = [];
    if env("KUBECONFIG", search) && search.len > 0 { return kube_client_kubeconfig(search, client); }
    var home: u8[>..] = [];
    if env("HOME", home) && home.len > 0 {
        let filename = str(home, "/.kube/config");
        if stat_kind(filename, true) == 1 { return kube_client_kubeconfig(filename, client); }
    }
    var host: u8[>..] = [];
    var port: u8[>..] = [];
    if !env("KUBERNETES_SERVICE_HOST", host) || !env("KUBERNETES_SERVICE_PORT", port) {
        return false;
    }
    let bracket = find_byte(host, ':') >= 0 && host[0] != '[';
    let server = if bracket { str("https://[", host, "]:", port) } else { str("https://", host, ":", port) };
    if !kube_client_url(server, client.server) { return false; }
    client.ca.append(str(KUBE_ACCOUNT, "/ca.crt"));
    client.token_file.append(str(KUBE_ACCOUNT, "/token"));
    return stat_kind(client.ca, true) == 1 && stat_kind(client.token_file, true) == 1;
}

fn kube_request(
    client: KubernetesClient&, method: const u8[:], path: const u8[:], body: const u8[:],
    timeout: i64, response: HttpMessage&,
) -> bool {
    if !kube_gcp_refresh(client, timeout) || !kube_exec_refresh(client) { return false; }
    var token: u8[>..] = [];
    if client.token_file.len > 0 && client.exec_spec.len == 0 {
        let size = stat_size(client.token_file, true);
        if size <= 0 || size > 65536 || stat_kind(client.token_file, true) != 1 ||
            !read_file(client.token_file, token) { return false; }
    } else {
        token.append(client.token);
    }
    let bearer = if client.inline_bearer { token } else { trim_ascii(token) };
    var headers: u8[>..] = [];
    if client.inline_bearer || bearer.len > 0 {
        for byte in bearer {
            let invalid = if client.inline_bearer { (byte < ' ' && byte != '\t') || byte == 127 }
                else { byte <= ' ' || byte >= 127 };
            if invalid { return false; }
        }
        headers.append("Authorization: Bearer ");
        headers.append(bearer);
        headers.append("\r\n");
    } else if client.basic_auth.len > 0 {
        headers.append("Authorization: Basic ");
        headers.append(client.basic_auth);
        headers.append("\r\n");
    }
    if body.len > 0 { headers.append("Content-Type: application/merge-patch+json\r\n"); }
    let received = http_client_request_timeout(method, str(client.server, path), headers, body,
        client.ca, client.client_cert, client.client_key, timeout, response, client.tls_name, 8 * 1024 * 1024, client.insecure);
    if received && response.status_code == 401 { client.exec_ready = false; }
    return received;
}

fn kube_dns_name(name: const u8[:], dotted: bool) -> bool {
    if name.len == 0 || name.len > (if dotted { 253 } else { 63 }) { return false; }
    var label = 0;
    for i in name.len {
        let c = name[i];
        if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') {
            label++;
        } else if c == '-' && label > 0 && i + 1 < name.len && name[i + 1] != '.' {
            label++;
        } else if dotted && c == '.' && label > 0 && i + 1 < name.len {
            label = 0;
        } else {
            return false;
        }
        if label > 63 { return false; }
    }
    return true;
}

fn kube_scale_path(ns: const u8[:], service: const u8[:], out: u8[>..]&) {
    out.append(str("/apis/apps/v1/namespaces/", ns, "/deployments/", service, "/scale"));
}

fn kube_scale_response(response: HttpMessage&, state: BoxReplicaState&) -> bool {
    if response.status_code != 200 || response.body.len > 1024 * 1024 { return false; }
    var doc: json::Node[>..] = [];
    var strings: u8[>..] = [];
    let data, _ = json::parse(msg_str(response, response.body), doc, strings);
    let meta = json::member(data, "metadata");
    let spec = json::member(data, "spec");
    let revision = managed_control_string(meta, "resourceVersion");
    let count = json::member(spec, "replicas");
    // The API server omits a zero-valued spec.replicas when serializing Scale.
    var replicas: i64 = 0;
    if count {
        let value, valid = json::as_i64(count);
        if !valid { return false; }
        replicas = value;
    }
    if !platform_object(spec) || !bytes_eq(managed_control_string(data, "kind"), "Scale") ||
        !bytes_eq(managed_control_string(data, "apiVersion"), "autoscaling/v1") ||
        replicas < 0 || replicas > 2147483647 || revision.len > 512 || trim_ascii(revision).len == 0 {
        return false;
    }
    state.replicas = replicas;
    // Scale.spec is desired capacity. Only report explicit ready counts.
    let ready_node = json::member(json::member(data, "status"), "readyReplicas");
    // A nonempty deployment can have no ready pods, or readiness may be
    // inaccessible. Preserve that distinction through the status API.
    let actual, known = json::as_i64(json::member(json::member(data, "status"), "replicas"));
    state.ready_replicas = if known && actual == 0 { 0 } else { -1 };
    if ready_node {
        let ready, valid = json::as_i64(ready_node);
        if !valid || ready < 0 || ready > 2147483647 { return false; }
        state.ready_replicas = ready;
    }
    state.has_revision = true;
    state.revision = arena_push(state.buf, revision);
    return true;
}

fn kube_observe_ready(client: KubernetesClient&, scale_path: const u8[:], timeout: i64, state: BoxReplicaState&) {
    // Scale.status.replicas also includes unready pods. Deployment.status
    // supplies the ready count when the service account can read it.
    if state.ready_replicas >= 0 { return; }
    var response = HttpMessage { .. };
    if !kube_request(client, "GET", scale_path[..scale_path.len - 6], "", timeout, response) ||
        response.status_code != 200 || response.body.len > 1048576 { return; }
    var doc: json::Node[>..] = []; var strings: u8[>..] = [];
    let item, _ = json::parse(msg_str(response, response.body), doc, strings);
    let status = json::member(item, "status");
    if !platform_object(status) { return; }
    let count = json::member(status, "readyReplicas");
    if !count { state.ready_replicas = 0; return; }
    let ready, ok = json::as_i64(count);
    if ok && ready >= 0 && ready <= 2147483647 { state.ready_replicas = ready; }
}

fn kube_scale_get(
    client: KubernetesClient&, ns: const u8[:], service: const u8[:], timeout: i64, state: BoxReplicaState&,
) -> bool {
    var response = HttpMessage { .. };
    var path: u8[>..] = [];
    kube_scale_path(ns, service, path);
    if !kube_request(client, "GET", path, "", timeout, response) || !kube_scale_response(response, state) { return false; }
    kube_observe_ready(client, path, timeout, state);
    return true;
}

fn kube_scale_patch(
    client: KubernetesClient&, ns: const u8[:], service: const u8[:], timeout: i64,
    current: BoxReplicaState&, desired: i64, observed: BoxReplicaState&,
) -> bool {
    if !current.has_revision || desired < 0 || desired > 2147483647 { return false; }
    var patch: u8[>..] = [];
    patch.append("{\"metadata\":{\"resourceVersion\":");
    write_json_string(patch, span_slice(current.buf, current.revision));
    patch.append("},\"spec\":{\"replicas\":");
    format(patch, desired);
    patch.append("}}");
    var response = HttpMessage { .. };
    var path: u8[>..] = [];
    kube_scale_path(ns, service, path);
    if !kube_request(client, "PATCH", path, patch, timeout, response) ||
        !kube_scale_response(response, observed) || observed.replicas != desired { return false; }
    kube_observe_ready(client, path, timeout, observed);
    return true;
}

fn kube_namespace(cfg: GatewayConfig&) -> const u8[:] {
    let configured = cfg_str(cfg, cfg.kubernetes_namespace);
    return if configured.len == 0 { "default" } else { configured };
}

fn kube_client_prepare(client: KubernetesClient&) -> bool {
    if client.server.len > 0 { return true; }
    if kube_client_load(client) { return true; }
    kube_client_close(client);
    client.server.clear();
    client.ca.clear();
    client.client_cert.clear();
    client.client_key.clear();
    client.tls_name.clear();
    client.token.clear();
    client.inline_bearer = false;
    client.token_file.clear();
    client.provider_expiry = 0;
    client.gcp_command_config.clear();
    client.gcp_command_ready = false;
    client.temporary.clear();
    client.basic_auth.clear();
    client.exec_spec.clear();
    client.exec_info.clear();
    client.exec_ready = false;
    client.exec_expiry = 0;
    client.insecure = false;
    return false;
}

fn kube_activation(cfg: GatewayConfig&, overlay: u8[>..]&, err: u8[>..]&) -> bool {
    var client = KubernetesClient { .. };
    defer kube_client_close(client);
    let ns = kube_namespace(cfg);
    for service in cfg.services {
        if service.container_concurrency <= 0 || !bytes_eq(cfg_str(cfg, service.scale_executor), "k8s") { continue; }
        if !kube_client_prepare(client) {
            err.append("Kubernetes scale executor could not load the kubeconfig or service-account credentials");
            return false;
        }
        let name = cfg_str(cfg, service.name);
        var path: u8[>..] = [];
        kube_scale_path(ns, name, path);
        var response = HttpMessage { .. };
        var observed = BoxReplicaState { .. };
        if !kube_request(client, "GET", path, "", service.scale_executor_timeout_secs * 1000, response) ||
            !kube_scale_response(response, observed) {
            err.append("Kubernetes scale executor cannot activate for Deployment ");
            err.append(name);
            err.append(" in namespace ");
            err.append(ns);
            if response.status_code > 0 {
                err.append(" (HTTP ");
                format(err, response.status_code);
                err.push(')');
            } else {
                let description = last_error();
                if description.len > 0 {
                    err.append(". ");
                    err.append(description);
                }
            }
            return false;
        }
    }
    if cfg.kubernetes_enabled && (!kube_client_prepare(client) || !kube_ingress_poll(cfg, client, overlay)) {
        err.append("Kubernetes provider cannot activate against the configured Ingress and ConfigMap list APIs");
        return false;
    }
    return true;
}
