namespace kgateway;

import std;
import os;
import json;

fn kube_exec_configure(client: KubernetesClient&, config: json::Node&, cluster: json::Node?) -> bool {
    let command = managed_control_string(config, "command");
    let version = managed_control_string(config, "apiVersion");
    let mode = managed_control_string(config, "interactiveMode");
    if command.len == 0 || find_byte(command, 0) >= 0 ||
        !(bytes_eq(version, "client.authentication.k8s.io/v1") ||
            bytes_eq(version, "client.authentication.k8s.io/v1beta1")) ||
        !(mode.len == 0 || bytes_eq(mode, "Never") || bytes_eq(mode, "IfAvailable")) { return false; }
    write_json_node(client.exec_spec, config, JsonStyle.Compact, 0);
    client.exec_info.append("{\"kind\":\"ExecCredential\",\"apiVersion\":");
    write_json_string(client.exec_info, version);
    client.exec_info.append(",\"spec\":{\"interactive\":false");
    if bytes_eq(managed_control_string(config, "provideClusterInfo"), "true") {
        client.exec_info.append(",\"cluster\":{\"server\":");
        write_json_string(client.exec_info, client.server);
        if client.tls_name.len > 0 {
            client.exec_info.append(",\"tls-server-name\":");
            write_json_string(client.exec_info, client.tls_name);
        }
        if client.insecure { client.exec_info.append(",\"insecure-skip-tls-verify\":true"); }
        let supplied = managed_control_string(cluster, "certificate-authority-data");
        if supplied.len > 0 || client.ca.len > 0 {
            client.exec_info.append(",\"certificate-authority-data\":");
            var encoded: u8[>..] = [];
            if supplied.len > 0 { encoded.append(supplied); }
            else {
                var contents: u8[>..] = [];
                if stat_size(client.ca, true) > 1024 * 1024 || !read_file(client.ca, contents) { return false; }
                b64_encode(contents, encoded);
            }
            write_json_string(client.exec_info, encoded);
        }
        client.exec_info.push('}');
    }
    client.exec_info.append("}}");
    return true;
}

fn kube_exec_capture(argv: const u8[:], environment: const u8[:], out: u8[>..]&,
    inherit_env: bool = true, deadline_ns: i64 = 0,
) -> bool {
    let deadline = if deadline_ns > 0 { deadline_ns } else { timeout_deadline_ns(clock_ns(), 30000) };
    if clock_ns() >= deadline { return false; }
    let child = proc_spawn_ex(argv, "", environment, inherit_env, "", true, true);
    if child <= 0 { return false; }
    var done = false;
    defer {
        if !done { let _ = proc_kill(child, 9); }
        proc_close(child);
    };
    var out_eof = false;
    var err_eof = false;
    while !stop_requested() {
        let remaining = deadline - clock_ns();
        if remaining <= 0 { break; }
        let ready = proc_poll(child, min(50, (remaining + 999999) / 1000000) as! i32);
        if ready < 0 { return false; }
        if !out_eof && (ready & 1) != 0 {
            let size = proc_read_out(child, out, 65536);
            if size == -1 || out.len > 1024 * 1024 { return false; }
            out_eof = size == 0;
        }
        if !err_eof && (ready & 2) != 0 {
            var unused: u8[>..] = [];
            let size = proc_read_err(child, unused, 65536);
            if size == -1 { return false; }
            err_eof = size == 0;
        }
        if (ready & 4) != 0 && out_eof && err_eof {
            done = true;
            return proc_wait(child) == 0 && clock_ns() < deadline;
        }
    }
    return false;
}

fn kube_exec_identity(client: KubernetesClient&, cert: const u8[:], key: const u8[:]) -> bool {
    if cert.len == 0 || key.len == 0 { return false; }
    if client.temporary.len == 0 {
        var parent: u8[>..] = [];
        if !temp_dir(parent) || !make_private_temp_dir(parent, client.temporary) { return false; }
    }
    let cert_file = str(client.temporary, "/exec-cert");
    var key_file: u8[>..] = [];
    key_file.append(str(client.temporary, "/exec-key"));
    if write_private_state(cert_file, cert) != 1 || write_private_state(key_file, key) != 1 { return false; }
    client.client_cert.clear();
    client.client_cert.append(cert_file);
    client.client_key.clear();
    client.client_key.append(key_file);
    return true;
}

fn kube_exec_refresh(client: KubernetesClient&) -> bool {
    if client.exec_spec.len == 0 || (client.exec_ready &&
        (client.exec_expiry == 0 || client.exec_expiry > now_unix_us())) { return true; }
    var doc: json::Node[>..] = [];
    var strings: u8[>..] = [];
    let config, _ = json::parse(client.exec_spec, doc, strings);
    let command = managed_control_string(config, "command");
    if command.len == 0 { return false; }
    var argv: u8[>..] = [];
    argv.append(command);
    argv.push(0);
    let args = json::member(config, "args");
    if args {
        if !platform_array(args) { return false; }
        var arg = args.first;
        while arg {
            let value, known = json::as_string(arg);
            if !known || value.len == 0 || find_byte(value, 0) >= 0 { return false; }
            argv.append(value);
            argv.push(0);
            arg .= arg.next;
        }
    }
    argv.push(0);
    var environment: u8[>..] = [];
    let overrides = json::member(config, "env");
    if overrides {
        if !platform_array(overrides) { return false; }
        var entry = overrides.first;
        while entry {
            let name = managed_control_string(entry, "name");
            let value, known = json::as_string(json::member(entry, "value"));
            if !known || !valid_env_var_name(name) || find_byte(value, 0) >= 0 ||
                bytes_eq(name, "KUBERNETES_EXEC_INFO") { return false; }
            environment.append(str(name, "=", value));
            environment.push(0);
            entry .= entry.next;
        }
    }
    environment.append("KUBERNETES_EXEC_INFO=");
    environment.append(client.exec_info);
    environment.push(0);
    var raw: u8[>..] = [];
    if !kube_exec_capture(argv, environment, raw) { return false; }
    var reply_doc: json::Node[>..] = [];
    var reply_strings: u8[>..] = [];
    let reply, _ = json::parse(raw, reply_doc, reply_strings);
    let status = json::member(reply, "status");
    if !platform_object(status) || !bytes_eq(managed_control_string(reply, "kind"), "ExecCredential") ||
        !bytes_eq(managed_control_string(reply, "apiVersion"), managed_control_string(config, "apiVersion")) {
        return false;
    }
    var token: u8[>..] = [];
    token.append(managed_control_string(status, "token"));
    let cert = managed_control_string(status, "clientCertificateData");
    let key = managed_control_string(status, "clientKeyData");
    var expiry: i64 = 0;
    let expires = json::member(status, "expirationTimestamp");
    let certificate = cert.len > 0 || key.len > 0;
    if (expires && (!platform_json_timestamp(expires, expiry) || expiry <= now_unix_us())) ||
        (certificate && !kube_exec_identity(client, cert, key)) ||
        (token.len == 0 && cert.len == 0) { return false; }
    if !certificate {
        client.client_cert.clear();
        client.client_key.clear();
    }
    client.token.clear();
    client.token.append(token);
    client.exec_expiry = expiry;
    client.exec_ready = true;
    return true;
}
