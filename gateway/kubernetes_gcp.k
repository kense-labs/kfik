namespace kgateway;

import std;
import os;
import json;

let KUBE_GCP_REFRESH_US = 60000000;

fn kube_gcp_configure(client: KubernetesClient&, config: json::Node?) -> bool {
    if !config { return false; }
    let command = json::member(config, "cmd-path");
    if command { write_json_node(client.gcp_command_config, config, JsonStyle.Compact, 0); }
    let token, cached = json::as_string(json::member(config, "access-token"));
    let expires = json::member(config, "expiry");
    if cached && expires {
        var expiry: i64 = 0;
        if !platform_json_timestamp(expires, expiry) { return false; }
        if expiry > now_unix_us() + KUBE_GCP_REFRESH_US {
            client.token.append(token);
            client.provider_expiry = expiry;
            client.gcp_command_ready = true;
            return true;
        }
    }
    return command != null;
}

fn kube_gcp_command_environment(drop: const u8[:], environment: u8[>..]&) -> bool {
    var inherited: u8[>..] = [];
    if !env_all(inherited) { return false; }
    let dropped = split(trim_ascii(drop), ' ');
    for entry in split(inherited, 0) {
        if entry.len == 0 { continue; }
        let name, _, found = split_once(entry, '=');
        var omit = false;
        if found {
            for candidate in dropped {
                if bytes_eq(name, candidate) {
                    omit = true;
                    break;
                }
            }
        }
        if !omit {
            environment.append(entry);
            environment.push(0);
        }
    }
    return true;
}

fn kube_gcp_command(client: KubernetesClient&, deadline: i64, require_expiry: bool) -> bool {
    var config_nodes: json::Node[>..] = [];
    var config_strings: u8[>..] = [];
    let config, _ = json::parse(client.gcp_command_config, config_nodes, config_strings);
    let command = managed_control_string(config, "cmd-path");
    if command.len == 0 || find_byte(command, 0) >= 0 { return false; }
    var argv: u8[>..] = [];
    argv.append(command);
    argv.push(0);
    let args = trim_ascii(managed_control_string(config, "cmd-args"));
    for arg in split(args, ' ') {
        if find_byte(arg, 0) >= 0 { return false; }
        argv.append(arg);
        argv.push(0);
    }
    argv.push(0);

    let drop = managed_control_string(config, "cmd-drop-env");
    var environment: u8[>..] = [];
    if drop.len > 0 && !kube_gcp_command_environment(drop, environment) { return false; }
    var raw: u8[>..] = [];
    if !kube_exec_capture(argv, environment, raw, drop.len == 0, deadline) { return false; }
    var utf8: u8[>..] = [];
    each_utf8(raw) { push_utf8(utf8, it); };
    if !bytes_eq(raw, utf8) { return false; }

    let token_path, has_token_path = json::as_string(json::member(config, "token-key"));
    var token: u8[>..] = [];
    var expiry: i64 = 0;
    if has_token_path {
        var result_nodes: json::Node[>..] = [];
        var result_strings: u8[>..] = [];
        let result, _ = json::parse(raw, result_nodes, result_strings);
        if !result { return false; }
        let value, present = json::as_string(kube_gcp_path_first(result, token_path));
        if !present { return false; }
        token.append(value);
        let expiry_path, has_expiry_path = json::as_string(json::member(config, "expiry-key"));
        if has_expiry_path &&
            (!platform_json_timestamp(kube_gcp_path_first(result, expiry_path), expiry) || expiry == 0) { return false; }
    } else {
        token.append(raw);
    }
    if require_expiry && expiry == 0 { return false; }
    client.token.clear();
    client.token.append(token);
    client.provider_expiry = expiry;
    client.gcp_command_ready = true;
    return true;
}

fn kube_gcp_refresh(client: KubernetesClient&, timeout: i64) -> bool {
    if client.gcp_command_config.len == 0 {
        return client.provider_expiry == 0 || client.provider_expiry > now_unix_us() + KUBE_GCP_REFRESH_US;
    }
    let deadline = timeout_deadline_ns(clock_ns(), clamp(timeout, 100, 30000));
    if !client.gcp_command_ready && !kube_gcp_command(client, deadline, false) { return false; }
    if client.provider_expiry != 0 && client.provider_expiry <= now_unix_us() + KUBE_GCP_REFRESH_US {
        return kube_gcp_command(client, deadline, true);
    }
    return true;
}
