import kgateway from "..";
import std;
import os;

fn print_usage() {
    print("kfik ", kgateway::KGW_VERSION, " (pure-K DDD gateway & control plane)\n",
          "Usage:\n",
          "  kfik [--config <path>]                  Run edge gateway + optional Node API\n",
          "  kfik validate --config <path>           Validate gateway .acl / .json config\n",
          "  kfik config --config <path> [summary|entrypoints|routes|services|middlewares|providers|json]\n",
          "                                          Inspect configuration in human or JSON form\n",
          "  kfik control --config <path> [--port N] Run integrated control plane HTTP server\n",
          "  kfik registry --config <path> --out <dir> [--legacy-registry] Compile OpenAPI 3.1, ACL routers, SDKs\n",
          "  kfik witness --config <path>            Run independent audit witness\n",
          "  kfik witness --db <path> [--bind H] [--port N] [--token-env E]\n",
          "  kfik recovery handoff --config <file> --archive <file> --recipients <file>\n",
          "  kfik recovery restore --config <file> --archive <file> --identity <file> --witness-reader-env <name>\n",
          "  kfik recovery handoff --db <path> --out <dir> --recipient <age1...> --signing-key <pem>\n",
          "  kfik recovery restore --bundle <dir> --db <path> --identity <AGE-SECRET-KEY-1...> --verify-key <pub.pem>\n",
          "  kfik update                             Install the latest verified Linux release\n",
          "  kfik --version | --help\n");
    if kgateway::wire_available() {
        print("  kfik wire --upstream URL [--listen HOST:PORT] [--sentry-config ACL-or-path]");
    }
}

fn find_flag(argv: u8[:][>..]& , flag: const u8[:], out: u8[>..]&) -> bool {
    var i: i64 = 1;
    while i + 1 < argv.len {
        if kgateway::bytes_eq(argv[i], flag) {
            out.append(argv[i + 1]);
            return true;
        }
        i++;
    }
    return false;
}

fn has_flag(argv: u8[:][>..]& , flag: const u8[:]) -> bool {
    for i in 1..argv.len {
        if kgateway::bytes_eq(argv[i], flag) { return true; }
    }
    return false;
}

fn cmd_wire(argv: u8[:][>..]&) -> i32 {
    var upstream: const u8[:] = "";
    var listen: const u8[:] = "127.0.0.1:9877";
    var policy: const u8[:] = "";
    var seen = 0;
    var i = 2;
    while i < argv.len {
        let arg = argv[i];
        let equals = kgateway::find_byte(arg, '=');
        let flag = if equals >= 0 { arg[..equals] } else { arg };
        let option = if kgateway::bytes_eq(flag, "--upstream") { 1 }
            else if kgateway::bytes_eq(flag, "--listen") { 2 }
            else if kgateway::bytes_eq(flag, "--sentry-config") { 4 }
            else { 0 };
        if option == 0 || (seen & option) != 0 {
            write_stderr("kgateway wire: unexpected or repeated option\n");
            return 2;
        }
        seen |= option;
        i++;
        var value: const u8[:] = "";
        if equals >= 0 { value = arg[equals + 1..]; }
        else {
            if i >= argv.len || kgateway::starts_with(argv[i], "-") {
                write_stderr(str("kgateway wire: missing value for ", flag, "\n"));
                return 2;
            }
            value = argv[i];
            i++;
        }
        if option == 1 { upstream = value; }
        else if option == 2 { listen = value; }
        else { policy = value; }
    }
    if upstream.len == 0 {
        write_stderr("kgateway wire: --upstream is required\n");
        return 2;
    }
    var error: u8[>..] = [];
    if !kgateway::serve_wire(listen, upstream, policy, error) {
        write_stderr(str("kgateway wire: ", error, "\n"));
        return 1;
    }
    return 0;
}

fn cmd_gateway(argv: u8[:][>..]& ) -> i32 {
    var cfg_path: u8[>..] = [];
    if !find_flag(argv, "--config", cfg_path) {
        cfg_path.append("gateway.acl");
    }
    var raw: u8[>..] = [];
    var merge_err: u8[>..] = [];
    if !kgateway::load_merged_config_text(cfg_path, raw, merge_err) {
        write_stderr(str("kgateway: ", merge_err, "\n"));
        return 1;
    }
    var cfg = kgateway::GatewayConfig { .. };
    var err: u8[>..] = [];
    if !kgateway::parse_and_validate_gateway_config(raw, cfg, err) {
        write_stderr(str("kgateway: invalid config: ", err, "\n"));
        return 1;
    }
    var kube_overlay: u8[>..] = [];
    if !kgateway::kube_activation(cfg, kube_overlay, err) {
        write_stderr(str("kgateway: ", err, "\n"));
        return 1;
    }
    if kube_overlay.len > 0 {
        var rendered: u8[>..] = [];
        kgateway::acl_replace_marked_block(raw, kgateway::disc_begin_mark(), kgateway::disc_end_mark(), kube_overlay, rendered);
        kgateway::gateway_config_reset(cfg);
        if !kgateway::parse_and_validate_gateway_config(rendered, cfg, err) {
            write_stderr(str("kgateway: invalid Kubernetes routes: ", err, "\n"));
            return 1;
        }
        raw.clear();
        raw.append(rendered);
    }
    if cfg.docker_enabled {
        var derr: u8[>..] = [];
        if !kgateway::docker_probe_activation(cfg, derr) {
            write_stderr(str("kgateway: ", derr, "\n"));
            return 1;
        }
    }
    var snap = kgateway::ManagedSnapshotStore { .. };
    if !kgateway::snapshot_initialize_v1(snap, cfg, err) {
        write_stderr(str("kgateway: ", err, "\n"));
        return 1;
    }
    let sf = kgateway::cfg_str(cfg, cfg.state_file);
    if sf.len > 0 && !snap.controller_managed {
        let _ = kgateway::snapshot_load(snap, sf, cfg);
    }
    var spool = kgateway::UsageSpool { .. };
    if snap.controller_managed {
        var ingest_token: u8[>..] = [];
        if !kgateway::usage_validate_cloud_transport(cfg, ingest_token) || !kgateway::platform_audit_config_valid(cfg) {
            write_stderr("kgateway: invalid managed Cloud usage transport\n");
            return 1;
        }
        if !kgateway::managed_usage_open(cfg, spool) {
            write_stderr("kgateway: could not recover managed usage spool\n");
            return 1;
        }
    } else {
        let _ = kgateway::usage_spool_init(spool, kgateway::cfg_str(cfg, cfg.usage_dir));
    }
    defer kgateway::flock_close(spool.managed_guard);

    var pa = kgateway::PlatformAdmission { .. };
    if !kgateway::revocation_initialize(pa, cfg, snap.controller_managed) {
        write_stderr("kgateway: could not open managed platform budget ledger\n");
        return 1;
    }
    defer kgateway::flock_close(pa.managed_budget_lock);
    let skf = kgateway::cfg_str(cfg, cfg.signing_key_file);
    if skf.len > 0 && file_exists(skf) {
        var sk_pem: u8[>..] = [];
        if read_file(skf, sk_pem) {
            let kid = kgateway::cfg_str(cfg, cfg.signing_kid);
            let iss = kgateway::cfg_str(cfg, cfg.issuer);
            kgateway::admission_set_signer(pa, sk_pem, if kid.len > 0 { kid } else { "gateway-1" }, if iss.len > 0 { iss } else { "urn:plat:identity:kense" });
        }
    }
    let bsf = kgateway::cfg_str(cfg, cfg.budget_state_file);
    if !snap.controller_managed && bsf.len > 0 && file_exists(bsf) {
        var pol_raw: u8[>..] = [];
        if read_file(bsf, pol_raw) {
            let _ = kgateway::admission_load_policy_json(pa, pol_raw);
        }
    }
    if cfg.revocation_max_age_sec > 0 {
        pa.max_revocation_age_us = cfg.revocation_max_age_sec * 1000000;
    }
    var unused_port: i32 = 0;
    return kgateway::run_gateway_server_full(cfg_path, raw, cfg, snap, spool, pa, unused_port);
}

fn find_config_subcommand(argv: u8[:][>..]& , out: u8[>..]&) -> bool {
    var i: i64 = 2;
    while i < argv.len {
        let a = argv[i];
        if kgateway::bytes_eq(a, "--config") || kgateway::bytes_eq(a, "-c") {
            i += 2;
            continue;
        }
        if kgateway::starts_with(a, "-") {
            i++;
            continue;
        }
        out.append(a);
        return true;
    }
    return false;
}

fn cmd_validate_or_config(argv: u8[:][>..]& , dump_json: bool) -> i32 {
    var cfg_path: u8[>..] = [];
    if !find_flag(argv, "--config", cfg_path) && !find_flag(argv, "-c", cfg_path) {
        write_stderr("kgateway: --config <path> is required\n");
        return 1;
    }
    var raw: u8[>..] = [];
    var merge_err: u8[>..] = [];
    if !kgateway::load_merged_config_text(cfg_path, raw, merge_err) {
        write_stderr(str("kgateway: ", merge_err, "\n"));
        return 1;
    }
    var cfg = kgateway::GatewayConfig { .. };
    var err: u8[>..] = [];
    if !kgateway::parse_and_validate_gateway_config(raw, cfg, err) {
        write_stderr(str("kgateway: validation failed: ", err, "\n"));
        return 1;
    }
    if !dump_json && !kgateway::acme_validate_config_activation(cfg, err) {
        write_stderr(str("kgateway: validation failed: ", err, "\n"));
        return 1;
    }
    if !dump_json && kgateway::bytes_eq(kgateway::cfg_str(cfg, cfg.mode_kind), "cloud-managed") {
        var ingest_token: u8[>..] = [];
        if !kgateway::usage_validate_cloud_transport(cfg, ingest_token) || !kgateway::platform_audit_config_valid(cfg) {
            write_stderr("kgateway: invalid managed Cloud usage transport\n");
            return 1;
        }
    }
    if dump_json {
        var sub: u8[>..] = [];
        let has_sub = find_config_subcommand(argv, sub);
        var out: u8[>..] = [];
        if !has_sub || kgateway::bytes_eq(sub, "json") {
            kgateway::dump_gateway_config_json(cfg, out);
        } else if kgateway::bytes_eq(sub, "summary") {
            kgateway::render_config_summary(cfg, out);
        } else if kgateway::bytes_eq(sub, "entrypoints") {
            kgateway::render_config_entrypoints(cfg, out);
        } else if kgateway::bytes_eq(sub, "routes") {
            kgateway::render_config_routes(cfg, out);
        } else if kgateway::bytes_eq(sub, "services") {
            kgateway::render_config_services(cfg, out);
        } else if kgateway::bytes_eq(sub, "middlewares") {
            kgateway::render_config_middlewares(cfg, out);
        } else if kgateway::bytes_eq(sub, "providers") {
            kgateway::render_config_providers(cfg, out);
        } else {
            write_stderr(str("kgateway config: unknown subcommand ", sub, "\n"));
            return 1;
        }
        write_stdout(out);
    } else {
        var snap = kgateway::ManagedSnapshotStore { .. };
        if !kgateway::snapshot_initialize_v1(snap, cfg, err) {
            write_stderr(str("kgateway: validation failed: ", err, "\n"));
            return 1;
        }
        if snap.controller_managed && cfg.management_enabled && cfg.management_tls_configured {
            let tls = kgateway::node_api_build_tls_ctx(cfg);
            if tls == 0 {
                write_stderr("kgateway: validation failed: invalid Node API TLS material\n");
                return 1;
            }
            kgateway::tls_ctx_free(tls);
        }
        var kube_overlay: u8[>..] = [];
        if !kgateway::kube_activation(cfg, kube_overlay, err) {
            write_stderr(str("kgateway: ", err, "\n"));
            return 1;
        }
        if kube_overlay.len > 0 {
            var rendered: u8[>..] = [];
            kgateway::acl_replace_marked_block(raw, kgateway::disc_begin_mark(), kgateway::disc_end_mark(), kube_overlay, rendered);
            var staged = kgateway::GatewayConfig { .. };
            if !kgateway::parse_and_validate_gateway_config(rendered, staged, err) {
                write_stderr(str("kgateway: invalid Kubernetes routes: ", err, "\n"));
                return 1;
            }
        }
        if cfg.docker_enabled {
            var derr: u8[>..] = [];
            if !kgateway::docker_probe_activation(cfg, derr) {
                write_stderr(str("kgateway: ", derr, "\n"));
                return 1;
            }
        }
        print("OK: valid gateway configuration (", cfg.entrypoints.len, " entrypoints, ",
              cfg.routers.len, " routers, ", cfg.services.len, " services)");
    }
    return 0;
}

fn cmd_registry(argv: u8[:][>..]& ) -> i32 {
    var cfg_path: u8[>..] = [];
    var out_dir: u8[>..] = [];
    let has_out = find_flag(argv, "--output", out_dir) || find_flag(argv, "--out", out_dir);
    if !find_flag(argv, "--config", cfg_path) || !has_out {
        write_stderr("kgateway registry: --config <path> and --output/--out <dir> are required\n");
        return 1;
    }
    var raw: u8[>..] = [];
    if !read_file(cfg_path, raw) {
        write_stderr("kgateway registry: cannot read config file\n");
        return 1;
    }
    var err: u8[>..] = [];
    if !kgateway::registry_compile_and_write(raw, out_dir, err, has_flag(argv, "--legacy-registry")) {
        write_stderr(str("kgateway registry: ", err, "\n"));
        return 1;
    }
    return 0;
}

fn read_port_override(argv: u8[:][>..]&, port: i32&) -> bool {
    var value: const u8[:] = "";
    var seen = false;
    for i in 2..argv.len {
        let arg = argv[i];
        if kgateway::bytes_eq(arg, "--port") {
            if seen || i + 1 >= argv.len { return false; }
            value = argv[i + 1];
        } else if kgateway::starts_with(arg, "--port=") {
            if seen { return false; }
            value = arg[7..];
        } else { continue; }
        seen = true;
    }
    if !seen { return true; }
    if value.len == 0 || value.len > 5 { return false; }
    for ch in value { if ch < '0' || ch > '9' { return false; } }
    let number, ok = kgateway::parse_i64_slice(value);
    if !ok || number < 1 || number > 65535 { return false; }
    port = number as! i32;
    return true;
}

fn cmd_control(argv: u8[:][>..]& ) -> i32 {
    var cfg_path: u8[>..] = [];
    if !find_flag(argv, "--config", cfg_path) {
        write_stderr("kgateway control: --config <path> is required\n");
        return 1;
    }
    var raw: u8[>..] = [];
    if !read_file(cfg_path, raw) {
        write_stderr("kgateway control: cannot read config file\n");
        return 1;
    }
    var port_ovr: i32 = 0;
    if !read_port_override(argv, port_ovr) { write_stderr("control --port requires 1..65535\n"); return 1; }
    return kgateway::run_control_server_from_config(raw, port_ovr, cfg_path);
}

fn cmd_witness(argv: u8[:][>..]& ) -> i32 {
    var port: i32 = 0;
    if !read_port_override(argv, port) { write_stderr("witness --port requires 1..65535\n"); return 1; }
    var config: u8[>..] = [];
    if has_flag(argv, "--config") {
        if port != 0 { write_stderr("witness --port cannot override --config\n"); return 1; }
        if !find_flag(argv, "--config", config) {
            write_stderr("kgateway witness: --config requires a file\n");
            return 1;
        }
        return kgateway::witness_run_config(config);
    }
    if port == 0 { port = 9446; }
    var db_path: u8[>..] = [];
    if !find_flag(argv, "--db", db_path) { db_path.append("/tmp/kgateway-witness.sqlite"); }
    var bind_h: u8[>..] = [];
    if !find_flag(argv, "--bind", bind_h) { bind_h.append("127.0.0.1"); }
    var tok_env: u8[>..] = [];
    var token: u8[>..] = [];
    if find_flag(argv, "--token-env", tok_env) {
        let _ = env(tok_env, token);
    }
    var sk_path: u8[>..] = [];
    var priv_pem: u8[>..] = [];
    if find_flag(argv, "--signing-key", sk_path) {
        if !read_file(sk_path, priv_pem) {
            write_stderr("kgateway witness: cannot read signing key\n");
            return 1;
        }
    }
    var cert_f: u8[>..] = [];
    var key_f: u8[>..] = [];
    var ca_f: u8[>..] = [];
    let _ = find_flag(argv, "--cert", cert_f);
    let _ = find_flag(argv, "--key", key_f);
    let _ = find_flag(argv, "--client-ca", ca_f);
    return kgateway::run_witness_server_tls(bind_h, port, db_path, priv_pem, token, cert_f, key_f, ca_f);
}

fn cmd_recovery(argv: u8[:][>..]& ) -> i32 {
    if argv.len < 3 {
        write_stderr("kgateway recovery: expected 'handoff' or 'restore'\n");
        return 1;
    }
    let op = argv[2];
    if has_flag(argv, "--config") {
        var config: u8[>..] = [];
        var archive: u8[>..] = [];
        var key: u8[>..] = [];
        var reader_env: u8[>..] = [];
        let handoff = kgateway::bytes_eq(op, "handoff");
        let restore = kgateway::bytes_eq(op, "restore");
        if !(handoff || restore) || argv.len != (if handoff { 9 } else { 11 }) ||
            !find_flag(argv, "--config", config) || !find_flag(argv, "--archive", archive) ||
            !find_flag(argv, if handoff { "--recipients" } else { "--identity" }, key) ||
            (restore && (!find_flag(argv, "--witness-reader-env", reader_env) || reader_env.len == 0)) {
            write_stderr("usage: kgateway recovery handoff --config FILE --archive FILE --recipients FILE\n");
            write_stderr("       kgateway recovery restore --config FILE --archive FILE --identity FILE --witness-reader-env NAME\n");
            return 1;
        }
        var result: u8[>..] = [];
        var err: u8[>..] = [];
        if !kgateway::managed_control_recovery(config, archive, key, reader_env, result, err) {
            write_stderr(str("kgateway recovery ", op, ": ", err, "\n"));
            return 1;
        }
        write_stdout(result);
        write_stdout("\n");
        return 0;
    }
    if kgateway::bytes_eq(op, "handoff") {
        var db_p: u8[>..] = [];
        var out_d: u8[>..] = [];
        var rec: u8[>..] = [];
        var sk_p: u8[>..] = [];
        let has_out = find_flag(argv, "--output", out_d) || find_flag(argv, "--out", out_d);
        if !find_flag(argv, "--db", db_p) || !has_out
            || !find_flag(argv, "--recipient", rec) || !find_flag(argv, "--signing-key", sk_p)
        {
            write_stderr("kgateway recovery handoff: --db, --output/--out, --recipient, --signing-key required\n");
            return 1;
        }
        var sk_pem: u8[>..] = [];
        if !read_file(sk_p, sk_pem) {
            write_stderr("kgateway recovery handoff: cannot read signing key\n");
            return 1;
        }
        var err: u8[>..] = [];
        if !kgateway::recovery_handoff(db_p, out_d, rec, sk_pem, err) {
            write_stderr(str("kgateway recovery handoff: ", err, "\n"));
            return 1;
        }
        print("OK: sealed recovery bundle at ", out_d);
        return 0;
    }
    if kgateway::bytes_eq(op, "restore") {
        var bdir: u8[>..] = [];
        var db_p: u8[>..] = [];
        var id_age: u8[>..] = [];
        var vk_p: u8[>..] = [];
        if !find_flag(argv, "--bundle", bdir) || !find_flag(argv, "--db", db_p)
            || !find_flag(argv, "--identity", id_age) || !find_flag(argv, "--verify-key", vk_p)
        {
            write_stderr("kgateway recovery restore: --bundle, --db, --identity, --verify-key required\n");
            return 1;
        }
        var vk_pem: u8[>..] = [];
        if !read_file(vk_p, vk_pem) {
            write_stderr("kgateway recovery restore: cannot read verify key\n");
            return 1;
        }
        var err: u8[>..] = [];
        if !kgateway::recovery_restore(bdir, db_p, id_age, vk_pem, err) {
            write_stderr(str("kgateway recovery restore: ", err, "\n"));
            return 1;
        }
        print("OK: restored state database at ", db_p);
        return 0;
    }
    write_stderr("kfik recovery: unknown subcommand\n");
    return 1;
}

fn main() {
    var argv = args();
    if has_flag(argv, "--version") || has_flag(argv, "-V") {
        let revision = embed_file("release-revision.txt");
        if revision.len > 0 {
            print("kfik ", kgateway::KGW_VERSION, " ", revision);
        } else {
            print("kfik ", kgateway::KGW_VERSION);
        }
        return;
    }
    if has_flag(argv, "--help") || has_flag(argv, "-h") {
        print_usage();
        return;
    }
    var code: i32 = 0;
    if argv.len <= 1 || kgateway::starts_with(argv[1], "-") {
        code = cmd_gateway(argv);
    } else if kgateway::bytes_eq(argv[1], "validate") {
        code = cmd_validate_or_config(argv, false);
    } else if kgateway::bytes_eq(argv[1], "config") {
        code = cmd_validate_or_config(argv, true);
    } else if kgateway::bytes_eq(argv[1], "registry") {
        code = cmd_registry(argv);
    } else if kgateway::bytes_eq(argv[1], "control") {
        code = cmd_control(argv);
    } else if kgateway::bytes_eq(argv[1], "witness") {
        code = cmd_witness(argv);
    } else if kgateway::bytes_eq(argv[1], "wire") {
        code = cmd_wire(argv);
    } else if kgateway::bytes_eq(argv[1], "recovery") {
        code = cmd_recovery(argv);
    } else if kgateway::bytes_eq(argv[1], "update") && argv.len == 2 {
        var err: u8[>..] = [];
        if !kgateway::gateway_update(argv[0], err) {
            write_stderr(str("kfik update: ", err, "\n"));
            code = 1;
        }
    } else {
        write_stderr(str("kfik: unknown command ", argv[1], "\n"));
        print_usage();
        code = 1;
    }
    if code != 0 { exit(code); }
}
