import kgateway from "..";
import std;
import os;

fn make_u64(hi: u64, lo: u64) -> u64 {
    return (hi << 32) | lo;
}

fn build_sched_acl(out: u8[>..]&, w_a_act: i64, w_a_lim: i64, w_b_act: i64, w_c_act: i64, ready_all: bool) {
    out.clear();
    out.append("entrypoints \"http\" { address = \"127.0.0.1:18080\" protocol = \"http\" }\n");
    out.append("services \"llm\" {\n");
    out.append("  load_balancer {\n");
    out.append("    servers = [\n");
    out.append("      { url = \"http://127.0.0.1:19101\" target = { target_id = \"11111111-1111-4111-8111-111111111111\" unit_id = \"unit-a\" generation = 1 } }\n");
    out.append("      { url = \"http://127.0.0.1:19102\" target = { target_id = \"11111111-1111-4111-8111-111111111111\" unit_id = \"unit-b\" generation = 1 } }\n");
    out.append("      { url = \"http://127.0.0.1:19103\" target = { target_id = \"11111111-1111-4111-8111-111111111111\" unit_id = \"unit-c\" generation = 1 } }\n");
    out.append("    ]\n  }\n");
    out.append("  inference_scheduling {\n");
    out.append("    target_id = \"11111111-1111-4111-8111-111111111111\"\n");
    out.append("    phase = \"aggregated\"\n");
    out.append("    max_concurrent_requests = 4\n");
    out.append("    max_queued_requests = 2\n");
    out.append("    queue_timeout_ms = 500\n");
    out.append("    prompt_cache_affinity = true\n");
    out.append("  }\n}\n");
    out.append("routers \"r-llm\" { rule = \"PathPrefix(`/v1`)\" entrypoints = [\"http\"] service = \"llm\" }\n");
    out.append("inference {\n");
    let units = ["unit-a", "unit-b", "unit-c"];
    let epochs = [
        "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
        "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
        "cccccccc-cccc-4ccc-8ccc-cccccccccccc",
    ];
    let acts = [w_a_act, w_b_act, w_c_act];
    for i in 3 {
        out.append("  workers \"");
        out.append(units[i]);
        out.append("\" {\n");
        out.append("    target_id = \"11111111-1111-4111-8111-111111111111\"\n");
        out.append("    generation = 1\n");
        out.append("    schema = \"a3s.power.worker-observation.v1\"\n");
        out.append("    worker_epoch = \"");
        out.append(epochs[i]);
        out.append("\"\n");
        out.append("    observation_generation = 1\n");
        out.append("    observed_at = \"2098-12-31T23:56:40Z\"\n");
        out.append("    expires_at = \"2099-01-01T00:00:00Z\"\n");
        out.append("    phases = [\"aggregated\"]\n");
        out.append("    ready_phases = ");
        out.append(if ready_all { "[\"aggregated\"]\n" } else { "[]\n" });
        out.append("    prompt_cache_capable = true\n");
        out.append("    state_transfer_capable = false\n");
        if i == 0 && w_a_lim > 0 {
            out.append("    active_limit = ");
            format(out, w_a_lim);
            out.push('\n');
        } else {
            out.append("    active_limit = 8\n");
        }
        out.append("    active = ");
        format(out, acts[i]);
        out.push('\n');
        out.append("    waiting = 0\n");
        out.append("    prompt_cache_supported = true\n");
        out.append("    prompt_cache_entries = 10\n");
        out.append("    prompt_cache_capacity = 100\n");
        out.append("    prompt_cache_pressure_basis_points = 1000\n");
        out.append("    transfer_health = \"unsupported\"\n");
        out.append("  }\n");
    }
    out.append("}\n");
}

fn test_rendezvous_and_selection() {
    let tid = "11111111-1111-4111-8111-111111111111";
    assert(kgateway::inference_rendezvous_rank("req-1", tid, "unit-a", 1) == make_u64(0xc2acb6f4, 0x7f98453d));
    assert(kgateway::inference_rendezvous_rank("req-1", tid, "unit-b", 1) == make_u64(0x76f783c3, 0x4fa40c3b));
    assert(kgateway::inference_rendezvous_rank("req-1", tid, "unit-c", 1) == make_u64(0xaf4c61a9, 0x8e2c6be1));

    assert(kgateway::inference_rendezvous_rank("cache-xyz", tid, "unit-a", 1) == make_u64(0x3119373c, 0x85611de2));
    assert(kgateway::inference_rendezvous_rank("cache-xyz", tid, "unit-b", 1) == make_u64(0x48e5936b, 0x489a1da5));
    assert(kgateway::inference_rendezvous_rank("cache-xyz", tid, "unit-c", 1) == make_u64(0x3c5aaa3b, 0x1381eb0c));

    var test_now_us: i64 = 0;
    assert(kgateway::parse_rfc3339("2098-12-31T23:58:20Z", test_now_us));

    // Equal load -> req-1 picks unit-a (0); affinity cache-xyz -> unit-b (1)
    var acl1: u8[>..] = [];
    build_sched_acl(acl1, 0, 8, 0, 0, true);
    var cfg1 = kgateway::GatewayConfig { .. };
    var err1: u8[>..] = [];
    assert(kgateway::parse_and_validate_gateway_config(acl1, cfg1, err1));
    var bal1 = kgateway::BalancerPool { .. };
    kgateway::balancer_sync_with_config(bal1, cfg1);

    assert(kgateway::inference_select_worker(cfg1, bal1, 0, test_now_us, "req-1", "") == 0);
    assert(kgateway::inference_select_worker(cfg1, bal1, 0, test_now_us, "req-1", "cache-xyz") == 1);

    // Unhealthy server 1 -> cache-xyz falls back to next highest (unit-c = 2)
    bal1.services[0].backends[1].healthy = false;
    assert(kgateway::inference_select_worker(cfg1, bal1, 0, test_now_us, "req-1", "cache-xyz") == 2);
    bal1.services[0].backends[1].healthy = true;

    // Expired worker unit-a -> ineligible; req-1 picks unit-c (2)
    let saved_exp = cfg1.inference_workers[0].expires_at_us;
    cfg1.inference_workers[0].expires_at_us = test_now_us - 1;
    assert(kgateway::inference_select_worker(cfg1, bal1, 0, test_now_us, "req-1", "") == 2);
    cfg1.inference_workers[0].expires_at_us = saved_exp;

    // Empty ready_phases -> ineligible (-1)
    var acl_empty: u8[>..] = [];
    build_sched_acl(acl_empty, 0, 8, 0, 0, false);
    var cfg_empty = kgateway::GatewayConfig { .. };
    var err_empty: u8[>..] = [];
    assert(kgateway::parse_and_validate_gateway_config(acl_empty, cfg_empty, err_empty));
    var bal_empty = kgateway::BalancerPool { .. };
    kgateway::balancer_sync_with_config(bal_empty, cfg_empty);
    assert(kgateway::inference_select_worker(cfg_empty, bal_empty, 0, test_now_us, "req-1", "") == -1);

    // unit-a active=4/8 while b & c idle -> picks unit-c (tie between b and c -> c has higher rank)
    var acl2: u8[>..] = [];
    build_sched_acl(acl2, 4, 8, 0, 0, true);
    var cfg2 = kgateway::GatewayConfig { .. };
    var err2: u8[>..] = [];
    assert(kgateway::parse_and_validate_gateway_config(acl2, cfg2, err2));
    var bal2 = kgateway::BalancerPool { .. };
    kgateway::balancer_sync_with_config(bal2, cfg2);
    assert(kgateway::inference_select_worker(cfg2, bal2, 0, test_now_us, "req-1", "") == 2);

    // active == active_limit -> unit-a saturated -> never picked; all saturated -> -1
    var acl_sat: u8[>..] = [];
    build_sched_acl(acl_sat, 8, 8, 8, 8, true);
    var cfg_sat = kgateway::GatewayConfig { .. };
    var err_sat: u8[>..] = [];
    assert(kgateway::parse_and_validate_gateway_config(acl_sat, cfg_sat, err_sat));
    var bal_sat = kgateway::BalancerPool { .. };
    kgateway::balancer_sync_with_config(bal_sat, cfg_sat);
    assert(kgateway::inference_select_worker(cfg_sat, bal_sat, 0, test_now_us, "req-1", "") == -1);
}

fn test_pair_and_validation_negatives() {
    var test_now_us: i64 = 0;
    assert(kgateway::parse_rfc3339("2098-12-31T23:58:20Z", test_now_us));
    let prof = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    var d_acl: u8[>..] = [];
    d_acl.append("entrypoints \"http\" { address = \"127.0.0.1:18080\" protocol = \"http\" }\n");
    d_acl.append("services \"llm\" {\n  load_balancer {\n    servers = [\n");
    d_acl.append("      { url = \"http://127.0.0.1:19201\" target = { target_id = \"22222222-2222-4222-8222-222222222222\" unit_id = \"unit-p\" generation = 1 } }\n");
    d_acl.append("      { url = \"http://127.0.0.1:19202\" target = { target_id = \"22222222-2222-4222-8222-222222222222\" unit_id = \"unit-d\" generation = 1 } }\n");
    d_acl.append("    ]\n  }\n");
    d_acl.append("  inference_scheduling {\n    target_id = \"22222222-2222-4222-8222-222222222222\"\n    phase = \"decode\"\n    max_concurrent_requests = 4\n    max_queued_requests = 2\n    queue_timeout_ms = 1000\n    prompt_cache_affinity = false\n    distributed_api_key_env = \"POWER_KEY\"\n    distributed_execution_timeout_ms = 5000\n  }\n}\n");
    d_acl.append("routers \"r\" { rule = \"PathPrefix(`/v1`)\" service = \"llm\" }\n");
    d_acl.append("inference {\n");
    d_acl.append("  workers \"unit-p\" {\n    target_id = \"22222222-2222-4222-8222-222222222222\"\n    generation = 1\n    schema = \"a3s.power.worker-observation.v1\"\n    worker_epoch = \"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa\"\n    execution_profile_sha256 = \"");
    d_acl.append(prof);
    d_acl.append("\"\n    observation_generation = 1\n    observed_at = \"2098-12-31T23:56:40Z\"\n    expires_at = \"2099-01-01T00:00:00Z\"\n    phases = [\"prefill\"]\n    ready_phases = [\"prefill\"]\n    prompt_cache_capable = false\n    state_transfer_capable = true\n    active_limit = 8\n    active = 0\n    waiting = 0\n    prompt_cache_supported = false\n    prompt_cache_entries = 0\n    prompt_cache_capacity = 0\n    prompt_cache_pressure_basis_points = 0\n    transfer_health = \"ready\"\n  }\n");
    d_acl.append("  workers \"unit-d\" {\n    target_id = \"22222222-2222-4222-8222-222222222222\"\n    generation = 1\n    schema = \"a3s.power.worker-observation.v1\"\n    worker_epoch = \"bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb\"\n    execution_profile_sha256 = \"");
    d_acl.append(prof);
    d_acl.append("\"\n    observation_generation = 1\n    observed_at = \"2098-12-31T23:56:40Z\"\n    expires_at = \"2099-01-01T00:00:00Z\"\n    phases = [\"decode\"]\n    ready_phases = [\"decode\"]\n    prompt_cache_capable = false\n    state_transfer_capable = true\n    active_limit = 8\n    active = 0\n    waiting = 0\n    prompt_cache_supported = false\n    prompt_cache_entries = 0\n    prompt_cache_capacity = 0\n    prompt_cache_pressure_basis_points = 0\n    transfer_health = \"ready\"\n  }\n}\n");

    var dcfg = kgateway::GatewayConfig { .. };
    var derr: u8[>..] = [];
    assert(kgateway::parse_and_validate_gateway_config(d_acl, dcfg, derr));
    var dbal = kgateway::BalancerPool { .. };
    kgateway::balancer_sync_with_config(dbal, dcfg);
    var p_bi: i64 = -1;
    var d_bi: i64 = -1;
    assert(kgateway::inference_select_worker_pair(dcfg, dbal, 0, test_now_us, "req-p", "", p_bi, d_bi));
    assert(p_bi == 0 && d_bi == 1);

    // Validation negative cases
    var base_hdr: u8[>..] = [];
    base_hdr.append("entrypoints \"http\" { address = \"127.0.0.1:18080\" protocol = \"http\" }\n");

    // 1. single unit having both prefill and decode fails ("distinct prefill and decode")
    var neg_pair: u8[>..] = [];
    neg_pair.append(base_hdr);
    neg_pair.append("services \"llm\" {\n  load_balancer { servers = [{ url = \"http://127.0.0.1:19201\" target = { target_id = \"22222222-2222-4222-8222-222222222222\" unit_id = \"u1\" generation = 1 } }] }\n  inference_scheduling { target_id = \"22222222-2222-4222-8222-222222222222\" phase = \"decode\" max_concurrent_requests = 1 max_queued_requests = 0 queue_timeout_ms = 100 distributed_api_key_env = \"K\" distributed_execution_timeout_ms = 1000 }\n}\n");
    neg_pair.append("inference { workers \"u1\" { target_id = \"22222222-2222-4222-8222-222222222222\" generation = 1 schema = \"a3s.power.worker-observation.v1\" worker_epoch = \"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa\" execution_profile_sha256 = \"");
    neg_pair.append(prof);
    neg_pair.append("\" observation_generation = 1 observed_at = \"2098-12-31T23:56:40Z\" expires_at = \"2099-01-01T00:00:00Z\" phases = [\"prefill\",\"decode\"] ready_phases = [\"prefill\",\"decode\"] prompt_cache_capable = false state_transfer_capable = true active = 0 waiting = 0 prompt_cache_supported = false prompt_cache_entries = 0 prompt_cache_capacity = 0 prompt_cache_pressure_basis_points = 0 transfer_health = \"ready\" } }\n");
    var c_np = kgateway::GatewayConfig { .. };
    var e_np: u8[>..] = [];
    assert(!kgateway::parse_and_validate_gateway_config(neg_pair, c_np, e_np));

    // 2. phase = prefill, 3. max_concurrent=0, 4. server without target, 5. gen mismatch,
    // 6. bad schema, 7. bad pressure, 8. unsupported + state_transfer_capable=true,
    // 9. decode without api_key_env, 10. scheduling + sticky_cookie
    let neg_cases = [
        "services \"llm\" { load_balancer { servers = [{ url = \"http://127.0.0.1:19101\" target = { target_id = \"11111111-1111-4111-8111-111111111111\" unit_id = \"u\" generation = 1 } }] } inference_scheduling { target_id = \"11111111-1111-4111-8111-111111111111\" phase = \"prefill\" max_concurrent_requests = 1 max_queued_requests = 0 queue_timeout_ms = 100 } } inference { workers \"u\" { target_id = \"11111111-1111-4111-8111-111111111111\" generation = 1 schema = \"a3s.power.worker-observation.v1\" worker_epoch = \"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa\" observation_generation = 1 observed_at = \"2098-12-31T23:56:40Z\" expires_at = \"2099-01-01T00:00:00Z\" phases = [\"prefill\"] ready_phases = [\"prefill\"] prompt_cache_capable = false state_transfer_capable = false active = 0 waiting = 0 prompt_cache_supported = false prompt_cache_entries = 0 prompt_cache_capacity = 0 prompt_cache_pressure_basis_points = 0 transfer_health = \"unsupported\" } }",
        "services \"llm\" { load_balancer { servers = [{ url = \"http://127.0.0.1:19101\" target = { target_id = \"11111111-1111-4111-8111-111111111111\" unit_id = \"u\" generation = 1 } }] } inference_scheduling { target_id = \"11111111-1111-4111-8111-111111111111\" phase = \"aggregated\" max_concurrent_requests = 0 max_queued_requests = 0 queue_timeout_ms = 100 } } inference { workers \"u\" { target_id = \"11111111-1111-4111-8111-111111111111\" generation = 1 schema = \"a3s.power.worker-observation.v1\" worker_epoch = \"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa\" observation_generation = 1 observed_at = \"2098-12-31T23:56:40Z\" expires_at = \"2099-01-01T00:00:00Z\" phases = [\"aggregated\"] ready_phases = [\"aggregated\"] prompt_cache_capable = false state_transfer_capable = false active = 0 waiting = 0 prompt_cache_supported = false prompt_cache_entries = 0 prompt_cache_capacity = 0 prompt_cache_pressure_basis_points = 0 transfer_health = \"unsupported\" } }",
        "services \"llm\" { load_balancer { servers = [{ url = \"http://127.0.0.1:19101\" }] } inference_scheduling { target_id = \"11111111-1111-4111-8111-111111111111\" phase = \"aggregated\" max_concurrent_requests = 1 max_queued_requests = 0 queue_timeout_ms = 100 } }",
        "services \"llm\" { load_balancer { servers = [{ url = \"http://127.0.0.1:19101\" target = { target_id = \"11111111-1111-4111-8111-111111111111\" unit_id = \"u\" generation = 2 } }] } inference_scheduling { target_id = \"11111111-1111-4111-8111-111111111111\" phase = \"aggregated\" max_concurrent_requests = 1 max_queued_requests = 0 queue_timeout_ms = 100 } } inference { workers \"u\" { target_id = \"11111111-1111-4111-8111-111111111111\" generation = 1 schema = \"a3s.power.worker-observation.v1\" worker_epoch = \"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa\" observation_generation = 1 observed_at = \"2098-12-31T23:56:40Z\" expires_at = \"2099-01-01T00:00:00Z\" phases = [\"aggregated\"] ready_phases = [\"aggregated\"] prompt_cache_capable = false state_transfer_capable = false active = 0 waiting = 0 prompt_cache_supported = false prompt_cache_entries = 0 prompt_cache_capacity = 0 prompt_cache_pressure_basis_points = 0 transfer_health = \"unsupported\" } }",
        "inference { workers \"u\" { target_id = \"11111111-1111-4111-8111-111111111111\" generation = 1 schema = \"bad.schema\" worker_epoch = \"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa\" observation_generation = 1 observed_at = \"2098-12-31T23:56:40Z\" expires_at = \"2099-01-01T00:00:00Z\" phases = [\"aggregated\"] ready_phases = [\"aggregated\"] prompt_cache_capable = false state_transfer_capable = false active = 0 waiting = 0 prompt_cache_supported = false prompt_cache_entries = 0 prompt_cache_capacity = 0 prompt_cache_pressure_basis_points = 0 transfer_health = \"unsupported\" } }",
        "inference { workers \"u\" { target_id = \"11111111-1111-4111-8111-111111111111\" generation = 1 schema = \"a3s.power.worker-observation.v1\" worker_epoch = \"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa\" observation_generation = 1 observed_at = \"2098-12-31T23:56:40Z\" expires_at = \"2099-01-01T00:00:00Z\" phases = [\"aggregated\"] ready_phases = [\"aggregated\"] prompt_cache_capable = true state_transfer_capable = false active = 0 waiting = 0 prompt_cache_supported = true prompt_cache_entries = 10 prompt_cache_capacity = 100 prompt_cache_pressure_basis_points = 999 transfer_health = \"unsupported\" } }",
        "inference { workers \"u\" { target_id = \"11111111-1111-4111-8111-111111111111\" generation = 1 schema = \"a3s.power.worker-observation.v1\" worker_epoch = \"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa\" observation_generation = 1 observed_at = \"2098-12-31T23:56:40Z\" expires_at = \"2099-01-01T00:00:00Z\" phases = [\"aggregated\"] ready_phases = [\"aggregated\"] prompt_cache_capable = false state_transfer_capable = true active = 0 waiting = 0 prompt_cache_supported = false prompt_cache_entries = 0 prompt_cache_capacity = 0 prompt_cache_pressure_basis_points = 0 transfer_health = \"unsupported\" } }",
        "services \"llm\" { load_balancer { servers = [{ url = \"http://127.0.0.1:19101\" target = { target_id = \"11111111-1111-4111-8111-111111111111\" unit_id = \"u\" generation = 1 } }] } inference_scheduling { target_id = \"11111111-1111-4111-8111-111111111111\" phase = \"decode\" max_concurrent_requests = 1 max_queued_requests = 0 queue_timeout_ms = 100 distributed_execution_timeout_ms = 1000 } }",
        "services \"llm\" { load_balancer { sticky_cookie = \"sid\" servers = [{ url = \"http://127.0.0.1:19101\" target = { target_id = \"11111111-1111-4111-8111-111111111111\" unit_id = \"u\" generation = 1 } }] } inference_scheduling { target_id = \"11111111-1111-4111-8111-111111111111\" phase = \"aggregated\" max_concurrent_requests = 1 max_queued_requests = 0 queue_timeout_ms = 100 } } inference { workers \"u\" { target_id = \"11111111-1111-4111-8111-111111111111\" generation = 1 schema = \"a3s.power.worker-observation.v1\" worker_epoch = \"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa\" observation_generation = 1 observed_at = \"2098-12-31T23:56:40Z\" expires_at = \"2099-01-01T00:00:00Z\" phases = [\"aggregated\"] ready_phases = [\"aggregated\"] prompt_cache_capable = false state_transfer_capable = false active = 0 waiting = 0 prompt_cache_supported = false prompt_cache_entries = 0 prompt_cache_capacity = 0 prompt_cache_pressure_basis_points = 0 transfer_health = \"unsupported\" } }",
    ];
    for i in neg_cases.len {
        var cc = kgateway::GatewayConfig { .. };
        var ce: u8[>..] = [];
        assert(!kgateway::parse_and_validate_gateway_config(neg_cases[i], cc, ce));
    }
}

fn test_json_roundtrip_pool_and_renderers() {
    // JSON parse + round-trip via render_inference_workers_acl
    let wjson = "{\"unit-x\":{\"target\":{\"target_id\":\"11111111-1111-4111-8111-111111111111\",\"unit_id\":\"unit-x\",\"generation\":3},\"schema\":\"a3s.power.worker-observation.v1\",\"worker_epoch\":\"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa\",\"observation_generation\":5,\"observed_at\":\"2098-12-31T23:56:40Z\",\"expires_at\":\"2099-01-01T00:00:00Z\",\"phases\":[\"aggregated\"],\"ready_phases\":[\"aggregated\"],\"prompt_cache_capable\":false,\"state_transfer_capable\":false,\"active_limit\":12,\"active\":2,\"waiting\":1,\"prompt_cache_supported\":false,\"prompt_cache_entries\":0,\"prompt_cache_capacity\":0,\"prompt_cache_pressure_basis_points\":0,\"transfer_health\":\"unsupported\",\"certified_latency_ms\":25}}";
    var tmp_cfg = kgateway::GatewayConfig { .. };
    var werr: u8[>..] = [];
    {
        var doc: json::Node[>..] = [];
        var dec: u8[>..] = [];
        let root, _ = json::parse(wjson, doc, dec);
        assert(kgateway::parse_inference_workers_json_map(tmp_cfg, root, werr));
    }
    assert(tmp_cfg.inference_workers.len == 1);
    var rt_acl: u8[>..] = [];
    kgateway::render_inference_workers_acl(tmp_cfg, rt_acl);
    var cfg_rt = kgateway::GatewayConfig { .. };
    var rt_err: u8[>..] = [];
    assert(kgateway::parse_and_validate_gateway_config(rt_acl, cfg_rt, rt_err));
    assert(cfg_rt.inference_workers.len == 1);
    assert(cfg_rt.inference_workers[0].generation == 3);
    assert(cfg_rt.inference_workers[0].observation_generation == 5);
    assert(cfg_rt.inference_workers[0].active_limit == 12);
    assert(cfg_rt.inference_workers[0].certified_latency_ms == 25);

    // Mismatched unit key rejected
    let bad_key = "{\"wrong\":{\"target\":{\"target_id\":\"11111111-1111-4111-8111-111111111111\",\"unit_id\":\"unit-x\",\"generation\":1},\"schema\":\"a3s.power.worker-observation.v1\",\"worker_epoch\":\"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa\",\"observation_generation\":1,\"observed_at\":\"2098-12-31T23:56:40Z\",\"expires_at\":\"2099-01-01T00:00:00Z\",\"phases\":[\"aggregated\"],\"ready_phases\":[\"aggregated\"],\"prompt_cache_capable\":false,\"state_transfer_capable\":false,\"active\":0,\"waiting\":0,\"prompt_cache_supported\":false,\"prompt_cache_entries\":0,\"prompt_cache_capacity\":0,\"prompt_cache_pressure_basis_points\":0,\"transfer_health\":\"unsupported\"}}";
    {
        var doc: json::Node[>..] = [];
        var dec: u8[>..] = [];
        let root, _ = json::parse(bad_key, doc, dec);
        var tc2 = kgateway::GatewayConfig { .. };
        var te2: u8[>..] = [];
        assert(!kgateway::parse_inference_workers_json_map(tc2, root, te2));
    }

    // Freshness check rejects expired worker
    var far_future_now: i64 = 0;
    assert(kgateway::parse_rfc3339("2099-01-02T00:00:00Z", far_future_now));
    var f_err: u8[>..] = [];
    assert(!kgateway::validate_inference_worker(cfg_rt, cfg_rt.inference_workers[0], true, far_future_now, f_err));

    // Pool admission (in-memory)
    var ms = kgateway::MiddlewareState { .. };
    assert(kgateway::inference_pool_admit(ms, "llm", 1, 0, 100) == 0);
    assert(kgateway::inference_pool_admit(ms, "llm", 1, 0, 100) == 1);
    kgateway::inference_pool_release(ms, "llm");
    assert(kgateway::inference_pool_admit(ms, "llm", 1, 0, 100) == 0);
    assert(kgateway::inference_pool_admit(ms, "llm", 1, 1, 50) == 2);
    kgateway::inference_pool_release(ms, "llm");

    // Config renderers on tests/fixtures/providers/root.acl
    var merged: u8[>..] = [];
    var merr: u8[>..] = [];
    assert(kgateway::load_merged_config_text("tests/fixtures/providers/root.acl", merged, merr));
    var rcfg = kgateway::GatewayConfig { .. };
    var rerr: u8[>..] = [];
    assert(kgateway::parse_and_validate_gateway_config(merged, rcfg, rerr));

    var sum_out: u8[>..] = [];
    kgateway::render_config_summary(rcfg, sum_out);
    assert(kgateway::find_bytes(sum_out, "  Services:    3\n") >= 0);
    assert(kgateway::find_bytes(sum_out, "  Providers:   file\n") >= 0);

    var rts_out: u8[>..] = [];
    kgateway::render_config_routes(rcfg, rts_out);
    assert(kgateway::find_bytes(rts_out, "r-a\tservice=svc-a\trule=PathPrefix(`/a`)\tentrypoints=http\n") >= 0);

    var prov_out: u8[>..] = [];
    kgateway::render_config_providers(rcfg, prov_out);
    assert(kgateway::bytes_eq(prov_out, "file\n"));

    var ep_out: u8[>..] = [];
    kgateway::render_config_entrypoints(rcfg, ep_out);
    assert(kgateway::bytes_eq(ep_out, "http\t127.0.0.1:18080\tHttp\n"));
}

fn main() {
    test_rendezvous_and_selection();
    test_pair_and_validation_negatives();
    test_json_roundtrip_pool_and_renderers();
    write_stdout("inference_sched_test: ALL PASSED\n");
}
