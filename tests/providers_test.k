import kgateway from "..";
import std;
import os;

fn test_providers_config_and_validation() {
    var acl: u8[>..] = [];
    acl.append("entrypoint \"http\" { address = \"127.0.0.1:8080\" protocol = \"http\" }\n");
    acl.append("providers {\n");
    acl.append("    file { directory = \"tests/fixtures/providers/conf.d\" watch = false }\n");
    acl.append("    discovery {\n");
    acl.append("        seeds = [{ url = \"http://127.0.0.1:1\" }]\n");
    acl.append("        seed { url = \"http://127.0.0.1:2\" }\n");
    acl.append("        poll_interval_secs = 7\n");
    acl.append("        timeout_secs = 3\n");
    acl.append("    }\n");
    acl.append("}\n");
    acl.append("service \"box-svc\" {\n");
    acl.append("    load_balancer { servers = [{ url = \"http://127.0.0.1:19001\" }] }\n");
    acl.append("    scaling { min_replicas = 1 max_replicas = 2 executor = \"box\" executor_endpoint = \"http://127.0.0.1:9\" }\n");
    acl.append("}\n");

    var cfg = kgateway::GatewayConfig { .. };
    var err: u8[>..] = [];
    assert(kgateway::parse_and_validate_gateway_config(acl, cfg, err));
    assert(!cfg.file_provider_watch);
    assert(cfg.discovery_seed_count == 2);
    assert(cfg.discovery_poll_interval_secs == 7);
    assert(cfg.discovery_timeout_secs == 3);
    assert(kgateway::bytes_eq(kgateway::cfg_str(cfg, cfg.discovery_seeds[0]), "http://127.0.0.1:1"));
    assert(kgateway::bytes_eq(kgateway::cfg_str(cfg, cfg.discovery_seeds[1]), "http://127.0.0.1:2"));
    assert(kgateway::bytes_eq(kgateway::cfg_str(cfg, cfg.services[0].scale_executor), "box"));

    // Invalid poll_interval_secs = 0
    var bad1: u8[>..] = [];
    bad1.append("providers { discovery { poll_interval_secs = 0 } }\n");
    var c1 = kgateway::GatewayConfig { .. };
    var e1: u8[>..] = [];
    assert(!kgateway::parse_and_validate_gateway_config(bad1, c1, e1));

    // Invalid seed ftp://x
    var bad2: u8[>..] = [];
    bad2.append("providers { discovery { seeds = [\"ftp://x\"] } }\n");
    var c2 = kgateway::GatewayConfig { .. };
    var e2: u8[>..] = [];
    assert(!kgateway::parse_and_validate_gateway_config(bad2, c2, e2));

    // Invalid executor = box without endpoint
    var bad3: u8[>..] = [];
    bad3.append("service \"s\" { load_balancer { servers = [{ url = \"http://127.0.0.1:9\" }] } scaling { executor = \"box\" } }\n");
    var c3 = kgateway::GatewayConfig { .. };
    var e3: u8[>..] = [];
    assert(!kgateway::parse_and_validate_gateway_config(bad3, c3, e3));

    // Invalid executor = bogus
    var bad4: u8[>..] = [];
    bad4.append("service \"s\" { load_balancer { servers = [{ url = \"http://127.0.0.1:9\" }] } scaling { executor = \"bogus\" } }\n");
    var c4 = kgateway::GatewayConfig { .. };
    var e4: u8[>..] = [];
    assert(!kgateway::parse_and_validate_gateway_config(bad4, c4, e4));
}

fn test_file_provider_merge_and_markers() {
    var merged: u8[>..] = [];
    var err: u8[>..] = [];
    assert(kgateway::load_merged_config_text("tests/fixtures/providers/root.acl", merged, err));

    let pa = kgateway::find_bytes(merged, "svc-a");
    let pb = kgateway::find_bytes(merged, "svc-b");
    let pc = kgateway::find_bytes(merged, "svc-c");
    assert(pa >= 0);
    assert(pb > pa);
    assert(pc > pb);
    assert(kgateway::find_bytes(merged, "IGNORE_MARKER_TEXT") < 0);

    var cfg = kgateway::GatewayConfig { .. };
    var perr: u8[>..] = [];
    assert(kgateway::parse_and_validate_gateway_config(merged, cfg, perr));
    assert(cfg.services.len == 3);
    assert(cfg.routers.len == 3);

    var m_fail: u8[>..] = [];
    var f_err: u8[>..] = [];
    assert(!kgateway::load_merged_config_text("tests/fixtures/providers/missing_dir.acl", m_fail, f_err));

    // acl_replace_marked_block: insert, replace, remove
    var b1: u8[>..] = [];
    kgateway::acl_replace_marked_block("base = 1\n", "# BEGIN D", "# END D", "body1", b1);
    assert(kgateway::find_bytes(b1, "body1") >= 0);
    assert(kgateway::find_bytes(b1, "# BEGIN D") >= 0);

    var b2: u8[>..] = [];
    kgateway::acl_replace_marked_block(b1, "# BEGIN D", "# END D", "body2", b2);
    assert(kgateway::find_bytes(b2, "body1") < 0);
    assert(kgateway::find_bytes(b2, "body2") >= 0);

    var b3: u8[>..] = [];
    kgateway::acl_replace_marked_block(b2, "# BEGIN D", "# END D", "", b3);
    assert(kgateway::find_bytes(b3, "# BEGIN D") < 0);
    assert(kgateway::find_bytes(b3, "body2") < 0);
    assert(kgateway::find_bytes(b3, "base = 1") >= 0);
}

fn add_disc_slot(
    st: kgateway::DiscoveryState&,
    idx: i64,
    healthy: bool,
    seed_url: const u8[:],
    name: const u8[:],
    rule: const u8[:],
) {
    st.slots[idx].active = true;
    st.slots[idx].healthy = healthy;
    st.slots[idx].seed_url = kgateway::arena_push(st.buf, seed_url);
    st.slots[idx].name = kgateway::arena_push(st.buf, name);
    st.slots[idx].version = kgateway::arena_push(st.buf, "1.0.0");
    st.slots[idx].health_path = kgateway::arena_push(st.buf, "/health");
    st.slots[idx].weight = 1;
    st.slots[idx].route_count = 1;
    st.slots[idx].routes[0] = kgateway::DiscRouteRec {
        rule: kgateway::arena_push(st.buf, rule),
        priority: 10,
        middlewares_nl: kgateway::Span { .. },
    };
}

fn test_discovery_metadata_and_render() {
    var mbuf: u8[>..] = [];
    var mslot = kgateway::DiscSeedSlot { .. };
    assert(kgateway::discovery_parse_metadata_json(
        "http://127.0.0.1:9001",
        "{\"name\":\"svc\",\"version\":\"1\",\"routes\":[{\"rule\":\"PathPrefix(`/v1`)\"}]}",
        mbuf,
        mslot,
    ));
    assert(mslot.weight == 1);
    assert(kgateway::bytes_eq(kgateway::span_slice(mbuf, mslot.health_path), "/health"));

    // Reject weight 0, //health, empty name, empty rule
    var b1 = kgateway::DiscSeedSlot { .. };
    var t1: u8[>..] = [];
    assert(!kgateway::discovery_parse_metadata_json("http://127.0.0.1:9001", "{\"name\":\"s\",\"version\":\"1\",\"weight\":0}", t1, b1));
    var b2 = kgateway::DiscSeedSlot { .. };
    var t2: u8[>..] = [];
    assert(!kgateway::discovery_parse_metadata_json("http://127.0.0.1:9001", "{\"name\":\"s\",\"version\":\"1\",\"health_path\":\"//x\"}", t2, b2));
    var b3 = kgateway::DiscSeedSlot { .. };
    var t3: u8[>..] = [];
    assert(!kgateway::discovery_parse_metadata_json("http://127.0.0.1:9001", "{\"name\":\"\",\"version\":\"1\"}", t3, b3));
    var b4 = kgateway::DiscSeedSlot { .. };
    var t4: u8[>..] = [];
    assert(!kgateway::discovery_parse_metadata_json("http://127.0.0.1:9001", "{\"name\":\"s\",\"version\":\"1\",\"routes\":[{\"rule\":\"\"}]}", t4, b4));

    var static_cfg = kgateway::GatewayConfig { .. };
    var perr: u8[>..] = [];
    assert(kgateway::parse_and_validate_gateway_config("entrypoint \"http\" { address = \"127.0.0.1:8080\" protocol = \"http\" }\n", static_cfg, perr));

    // Two healthy slots with matching routes
    var ds = kgateway::DiscoveryState { .. };
    ds.slot_count = 2;
    add_disc_slot(ds, 0, true, "http://127.0.0.1:9101", "svc", "PathPrefix(`/s`)");
    add_disc_slot(ds, 1, true, "http://127.0.0.1:9102", "svc", "PathPrefix(`/s`)");
    var r1: u8[>..] = [];
    kgateway::discovery_render_block(ds, static_cfg, r1);
    assert(kgateway::find_bytes(r1, "services \"svc\"") >= 0);
    assert(kgateway::find_bytes(r1, "http://127.0.0.1:9101") >= 0);
    assert(kgateway::find_bytes(r1, "http://127.0.0.1:9102") >= 0);
    assert(kgateway::find_bytes(r1, "routers \"discovered-svc\"") >= 0);

    // Differing routes -> service emitted, router withheld
    var ds2 = kgateway::DiscoveryState { .. };
    ds2.slot_count = 2;
    add_disc_slot(ds2, 0, true, "http://127.0.0.1:9101", "svc", "PathPrefix(`/a`)");
    add_disc_slot(ds2, 1, true, "http://127.0.0.1:9102", "svc", "PathPrefix(`/b`)");
    var r2: u8[>..] = [];
    kgateway::discovery_render_block(ds2, static_cfg, r2);
    assert(kgateway::find_bytes(r2, "services \"svc\"") >= 0);
    assert(kgateway::find_bytes(r2, "routers \"discovered-svc\"") < 0);

    // Static collision skips dynamic service
    var sc2 = kgateway::GatewayConfig { .. };
    var e_sc2: u8[>..] = [];
    assert(kgateway::parse_and_validate_gateway_config(
        "entrypoints \"http\" { address = \"127.0.0.1:8080\" protocol = \"http\" }\nservices \"svc\" { load_balancer { servers = [{ url = \"http://127.0.0.1:9999\" }] } }\n",
        sc2,
        e_sc2,
    ));
    var r3: u8[>..] = [];
    kgateway::discovery_render_block(ds, sc2, r3);
    assert(kgateway::find_bytes(r3, "services \"svc\"") < 0);
    assert(kgateway::find_bytes(r3, "routers \"discovered-svc\"") >= 0);

    // Unhealthy slot emits nothing
    var ds3 = kgateway::DiscoveryState { .. };
    ds3.slot_count = 1;
    add_disc_slot(ds3, 0, false, "http://127.0.0.1:9101", "svc", "PathPrefix(`/s`)");
    var r4: u8[>..] = [];
    kgateway::discovery_render_block(ds3, static_cfg, r4);
    assert(r4.len == 0);
}

fn test_box_scale_helpers_and_persistence() {
    var op1: u8[>..] = [];
    kgateway::scale_operation_id("box-svc", "", false, 0, 1, op1);
    assert(kgateway::bytes_eq(op1, "scale-v1-cac80ba0e04a40395759655ba83baee0e3ca346cb21b6583595741047e27d4b0"));

    var op2: u8[>..] = [];
    kgateway::scale_operation_id("box-svc", "rev-7", true, 2, 1, op2);
    assert(kgateway::bytes_eq(op2, "scale-v1-1745a7475bc7e0f9e5472c42f71f8658bc9a1e937512c29bc29436fba4d0bbb6"));

    assert(kgateway::box_service_path_ok("box-svc"));
    assert(!kgateway::box_service_path_ok(""));
    assert(!kgateway::box_service_path_ok("a/b"));
    assert(!kgateway::box_service_path_ok("a?b"));

    // Unsorted endpoints sorted by slot ascending
    var rs = kgateway::BoxReplicaState { .. };
    assert(kgateway::box_parse_replica_state(
        "{\"replicas\":2,\"ready_replicas\":2,\"revision\":\"rev-2\",\"endpoints\":[{\"instance_id\":\"i1\",\"slot\":1,\"url\":\"http://127.0.0.1:9002\"},{\"instance_id\":\"i0\",\"slot\":0,\"url\":\"http://127.0.0.1:9001\"}]}",
        rs,
    ));
    assert(rs.replicas == 2);
    assert(rs.has_revision);
    assert(kgateway::bytes_eq(kgateway::span_slice(rs.buf, rs.endpoints_nl), "http://127.0.0.1:9001\nhttp://127.0.0.1:9002"));

    var dj: u8[>..] = [];
    kgateway::box_build_decision_json("box-svc", op1, "", false, 0, 1, "scale up", dj);
    assert(kgateway::find_bytes(dj, "\"expected_revision\":null") >= 0);
    assert(kgateway::find_bytes(dj, "\"direction\":\"Up\"") >= 0);

    // acl_rewrite_service_servers
    var src_acl: u8[>..] = [];
    src_acl.append("entrypoint \"http\" { address = \"127.0.0.1:8080\" protocol = \"http\" }\n");
    src_acl.append("service \"box-svc\" {\n    load_balancer {\n        strategy = \"round_robin\"\n        servers = [\n            { url = \"http://127.0.0.1:18001\" weight = 1 }\n        ]\n    }\n    scaling { min_replicas = 1 max_replicas = 2 executor = \"box\" executor_endpoint = \"http://127.0.0.1:18099\" }\n}\n");
    src_acl.append("service \"other\" {\n    load_balancer { servers = [{ url = \"http://127.0.0.1:18009\" weight = 1 }] }\n}\n");

    var rw_ok: u8[>..] = [];
    assert(kgateway::acl_rewrite_service_servers(src_acl, "box-svc", "http://127.0.0.1:18002", rw_ok));
    assert(kgateway::find_bytes(rw_ok, "http://127.0.0.1:18002") >= 0);
    assert(kgateway::find_bytes(rw_ok, "http://127.0.0.1:18001") < 0);
    assert(kgateway::find_bytes(rw_ok, "http://127.0.0.1:18009") >= 0);

    var rw_cfg = kgateway::GatewayConfig { .. };
    var rw_err: u8[>..] = [];
    assert(kgateway::parse_and_validate_gateway_config(rw_ok, rw_cfg, rw_err));
    assert(kgateway::bytes_eq(kgateway::cfg_str(rw_cfg, rw_cfg.services[0].servers[0].url), "http://127.0.0.1:18002"));

    var rw_empty: u8[>..] = [];
    assert(!kgateway::acl_rewrite_service_servers(src_acl, "box-svc", "", rw_empty));
    assert(kgateway::bytes_eq(rw_empty, src_acl));

    // In-memory observation upsert & query
    var ms_mem = kgateway::MiddlewareState { .. };
    assert(kgateway::scale_obs_upsert(ms_mem, "box-svc", 1, 1, "rev-1", op1, 12345));
    var qr: i64 = 0;
    var qrr: i64 = 0;
    var qrev: u8[>..] = [];
    var qop: u8[>..] = [];
    var qts: i64 = 0;
    assert(kgateway::scale_obs_query(ms_mem, "box-svc", qr, qrr, qrev, qop, qts));
    assert(qr == 1 && qrr == 1 && qts == 12345);
    assert(kgateway::bytes_eq(qrev, "rev-1"));
    assert(kgateway::bytes_eq(qop, op1));

    for tick in 1000 {
        assert(kgateway::scale_obs_upsert(ms_mem, "box-svc", 1, 1, "rev-2", "", 12346 + tick));
    }
    assert(ms_mem.scale_obs_buf.len == op1.len + 5);
    assert(kgateway::scale_obs_query(ms_mem, "box-svc", qr, qrr, qrev, qop, qts));
    assert(kgateway::bytes_eq(qop, op1) && kgateway::bytes_eq(qrev, "rev-2"));

    // SQLite observation upsert & scaling JSON
    var scratch: u8[>..] = [];
    assert(os::create_temp_dir("kfik-test-", scratch));
    defer assert(os::remove_dir_all(scratch));
    let db_path = str(scratch, "/kgw_providers_test.sqlite");
    let _ = delete_file(db_path);
    var ms_db = kgateway::MiddlewareState { .. };
    assert(kgateway::middleware_open_rl_db(ms_db, db_path));
    assert(kgateway::scale_obs_upsert(ms_db, "box-svc", 1, 1, "rev-1", op1, 99999));

    var dr: i64 = 0;
    var drr: i64 = 0;
    var drev: u8[>..] = [];
    var dop: u8[>..] = [];
    var dts: i64 = 0;
    assert(kgateway::scale_obs_query(ms_db, "box-svc", dr, drr, drev, dop, dts));
    assert(dr == 1 && drr == 1 && dts == 99999);
    assert(kgateway::bytes_eq(dop, op1));

    assert(kgateway::scale_obs_upsert(ms_db, "box-svc", 1, 1, "rev-2", "", 100000));
    var sjson: u8[>..] = [];
    kgateway::format_scaling_status_json(rw_cfg, ms_db, 100000, sjson);
    assert(kgateway::find_bytes(sjson, "\"executor\":\"box\"") >= 0);
    assert(kgateway::find_bytes(sjson, "\"observed_replicas\":1") >= 0);
    assert(kgateway::find_bytes(sjson, "\"last_operation_id\":\"scale-v1-cac80ba0e04a40395759655ba83baee0e3ca346cb21b6583595741047e27d4b0\"") >= 0);

    kgateway::middleware_close_rl_db(ms_db);
    let _ = delete_file(db_path);
}

fn accepted(text: const u8[:]) -> bool {
    var cfg = kgateway::GatewayConfig { .. }; var err: u8[>..] = [];
    return kgateway::parse_and_validate_gateway_config(text, cfg, err);
}

fn test_overlay_and_capacity() {
    let overlay_acl = "services \"dynamic\" { load_balancer { servers = [\"http://app:80\"] } }";
    let docker = str("\n", kgateway::docker_begin_mark(), "\n", overlay_acl, "\n", kgateway::docker_end_mark());
    let disc = str("\n", kgateway::disc_begin_mark(), "\n", overlay_acl, "\n", kgateway::disc_end_mark());
    assert(accepted(str("{\"providers\":{\"docker\":{}}}", docker)));
    assert(accepted(str("{\"providers\":{\"discovery\":{}}}", disc)));
    assert(accepted(str("{\"providers\":{\"kubernetes\":{}}}", disc)));
    assert(!accepted(str("{}", disc)));
    assert(!accepted(str("{\"providers\":{\"discovery\":{}}}", docker)));
    var restored = kgateway::GatewayConfig { .. };
    var error: u8[>..] = []; var found: u8[>..] = []; var containers: u8[>..] = [];
    let snapshot = str("{\"providers\":{\"discovery\":{},\"docker\":{}}}", disc, "\n",
        kgateway::docker_begin_mark(), "\nservices \"other\" { load_balancer { servers = [\"http://other:80\"] } }\n",
        kgateway::docker_end_mark());
    assert(kgateway::parse_and_validate_gateway_config(snapshot, restored, error));
    kgateway::providers_restore_blocks(restored, snapshot, found, containers);
    assert(kgateway::bytes_eq(found, str(overlay_acl, "\n")));
    assert(kgateway::find_bytes(containers, "http://other:80") >= 0);
    kgateway::providers_restore_blocks(restored, "{}", found, containers);
    assert(found.len == 0 && containers.len == 0);
    var acl: u8[>..] = []; var js: u8[>..] = [];
    for i in 17 {
        if i > 0 { acl.push(','); js.push(','); }
        acl.append("{ url = \"http://app:80\" }");
        js.append("{\"url\":\"http://app:80\"}");
        if i >= 15 {
            assert(accepted(str("services \"svc\" { load_balancer { servers = [", acl, "] } }")) == (i == 15));
            assert(accepted(str("{\"services\":{\"svc\":{\"servers\":[", js, "]}}}")) == (i == 15));
        }
    }
    assert(!accepted("service \"a\" { load_balancer { servers = [{}, {url = \"http://a:80\"}] } }"));
    assert(!accepted("{\"services\":{\"a\":{\"servers\":[{},{\"url\":\"http://a:80\"}]}}}"));
    var names: u8[>..] = []; var revisions: u8[>..] = []; var json_revs: u8[>..] = [];
    for i in 17 {
        if i > 0 { names.push(','); }
        names.append("\"model-"); format(names, i); names.push('"');
        if i >= 15 {
            assert(accepted(str("service \"a\" { allowed_models = [", names, "] load_balancer { servers = [\"http://a:80\"] } }")) == (i == 15));
            assert(accepted(str("{\"services\":{\"a\":{\"allowed_models\":[", names, "],\"servers\":[{\"url\":\"http://a:80\"}]}}}")) == (i == 15));
        }
        if i < 9 {
            if i > 0 { json_revs.push(','); }
            revisions.append("{ name = \"r"); format(revisions, i); revisions.append("\" service = \"a\" traffic_percent = 1 }");
            json_revs.append("{\"name\":\"r"); format(json_revs, i); json_revs.append("\",\"service\":\"a\",\"traffic_percent\":1}");
            if i >= 7 {
                assert(accepted(str("service \"a\" { load_balancer { servers = [\"http://a:80\"] } } service \"b\" { revisions = [", revisions, "] }")) == (i == 7));
                assert(accepted(str("{\"services\":{\"a\":{\"servers\":[{\"url\":\"http://a:80\"}]},\"b\":{\"revisions\":[", json_revs, "]}}}")) == (i == 7));
            }
        }
    }
    var external: u8[>..] = [];
    for i in 17 {
        external.append("service \"svc-"); format(external, i);
        if i % 2 == 0 {
            external.append("\" { load_balancer { servers = [\"http://a:80\"] } scaling { min_replicas = 1 max_replicas = 2 executor = \"box\" executor_endpoint = \"http://127.0.0.1:18099\" } }\n");
        } else {
            external.append("\" { load_balancer { servers = [\"http://a:80\"] } scaling { container_concurrency = 2 executor = \"k8s\" } }\n");
        }
        if i >= 15 { assert(accepted(external) == (i == 15)); }
    }
}

fn test_managed_commit() {
    var store = kgateway::ManagedServiceStore { .. }; var staged = kgateway::ManagedServiceStore { .. };
    var cfg = kgateway::GatewayConfig { .. }; var snap = kgateway::ManagedSnapshotStore { .. };
    var err: u8[>..] = []; var replayed = false;
    snap.state_file.append("/dev/null/not-a-file");
    kgateway::managed_services_copy(store, staged);
    assert(kgateway::managed_services_upsert(staged, "abc", "/a", "http://app:80", false, replayed, err));
    assert(!kgateway::managed_services_publish(store, staged, snap, cfg, err));
    assert(store.items.len == 0 && snap.generation == 0);
    snap.state_file.clear(); err.clear();
    kgateway::managed_services_copy(store, staged);
    assert(kgateway::managed_services_upsert(staged, "abc", "/a", "http://app:80", false, replayed, err));
    assert(!replayed && kgateway::managed_services_publish(store, staged, snap, cfg, err));
    assert(store.items.len == 1 && snap.generation == 1);
    kgateway::managed_services_copy(store, staged);
    assert(kgateway::managed_services_delete(staged, "abc"));
    staged.state_file.append("/dev/null/not-a-file");
    assert(!kgateway::managed_services_publish(store, staged, snap, cfg, err));
    assert(store.items[0].active && snap.generation == 1);

    var scratch: u8[>..] = [];
    assert(os::create_temp_dir("kfik-test-", scratch));
    defer assert(os::remove_dir_all(scratch));
    let state_path = str(scratch, "/bindings.json");
    store.state_file.append(state_path);
    // Simulate interruption just before the snapshot rename for a deletion.
    kgateway::managed_services_copy(store, staged);
    assert(kgateway::managed_services_delete(staged, "abc"));
    var previous: u8[>..] = [];
    kgateway::managed_services_list_json(store, previous);
    assert(kgateway::managed_services_save(staged, 2, previous));
    var recovered = kgateway::ManagedServiceStore { .. };
    assert(kgateway::managed_services_init(recovered, state_path, 1));
    assert(recovered.items.len == 1 && recovered.items[0].active);
    assert(kgateway::managed_services_init(recovered, state_path, 2));
    assert(recovered.items.len == 1);
    // The same disk image belongs to the new revision once the CAS commits.
    assert(kgateway::managed_services_save(staged, 2, previous));
    assert(kgateway::managed_services_init(recovered, state_path, 2));
    assert(recovered.items.len == 0);
}

fn test_route_and_scaler_limits() {
    var cfg = kgateway::GatewayConfig { .. };
    var err: u8[>..] = [];
    let routes = "services \"pool\" { # { ignored\n load_balancer { strategy = \"random\" servers = [\"http://a:80\", // } ] \"\n \"http://b:80\"] } }\nrouters \"r\" { service = \"pool\" rule = \"Host(`a.test`) || (!(Host(`excluded.test`) || Host(`ignore.test`)) && !!Host(`b.test`))\" }";
    assert(kgateway::parse_and_validate_gateway_config(routes, cfg, err));
    assert(cfg.services[0].strategy_kind == 3);
    var domains: u8[>..] = [];
    assert(kgateway::acme_domains_from_routes(cfg, domains));
    assert(kgateway::bytes_eq(domains, "a.test\nb.test\n"));
    var pool = kgateway::BalancerPool { .. };
    kgateway::balancer_sync_with_config(pool, cfg);
    pool.services[0].backends[0].healthy = false;
    assert(kgateway::balancer_pick(pool, cfg, 0) == 1);
    var list: u8[>..] = [];
    var eps: u8[>..] = [];
    for i in 16 {
        eps.append("entrypoints \"e"); format(eps, i); eps.append("\" { address = \"127.0.0.1:"); format(eps, 21000 + i); eps.append("\" }\n");
        if i > 0 { list.append(", "); }
        list.append("\"e"); format(list, i); list.push('"');
        if i >= 7 {
            assert(accepted(str(eps, routes, "\nrouters \"bound\" { rule = \"Path(`/test`)\" service = \"pool\" entrypoints = [", list, "] }")));
        }
    }
    var checks: u8[>..] = [];
    var checks_json: u8[>..] = [];
    for i in 65 {
        if i > 0 { checks_json.push(','); }
        checks_json.append("\"s"); format(checks_json, i);
        checks_json.append("\":{\"load_balancer\":{\"servers\":[{\"url\":\"http://app:80\"}],\"health_path\":\"/ready\"}}");
        if i >= 63 { assert(accepted(str("{\"services\":{", checks_json, "}}")) == (i == 63)); }
        checks.append("services \"s"); format(checks, i);
        checks.append("\" { load_balancer { health_path = \"/ready\" servers = [\"http://app:80\"] } }\n");
        if i >= 63 { assert(accepted(checks) == (i == 63)); }
    }
    var reply = kgateway::HttpMessage { .. };
    reply.status_code = 200;
    reply.body = kgateway::arena_push(reply.buf, "{\"apiVersion\":\"autoscaling/v1\",\"kind\":\"Scale\",\"metadata\":{\"resourceVersion\":\"23\"},\"spec\":{\"replicas\":3},\"status\":{\"replicas\":1}}");
    var observed = kgateway::BoxReplicaState { .. };
    assert(kgateway::kube_scale_response(reply, observed));
    assert(observed.replicas == 3 && observed.ready_replicas == -1);
    reply.body = kgateway::arena_push(reply.buf, "{\"apiVersion\":\"autoscaling/v1\",\"kind\":\"Scale\",\"metadata\":{\"resourceVersion\":\"24\"},\"spec\":{\"replicas\":0},\"status\":{\"replicas\":2,\"readyReplicas\":1}}");
    assert(kgateway::kube_scale_response(reply, observed));
    assert(observed.replicas == 0 && observed.ready_replicas == 1);
    assert(kgateway::box_set_backends(cfg, pool, 0, "http://first:80"));
    let initial = cfg.buf.len;
    var labels: u8[>..] = [];
    var spans: kgateway::Span[16] = [kgateway::Span { .. }; 16];
    for i in 1000 {
        var url: u8[>..] = []; url.append("http://server"); format(url, i); url.append(":80");
        assert(kgateway::box_set_backends(cfg, pool, 0, url));
        assert(kgateway::bytes_eq(kgateway::cfg_str(cfg, cfg.services[0].servers[0].url), url));
        kgateway::scale_replace_text(labels, spans, i % 16, url);
    }
    assert(cfg.buf.len == initial && labels.len <= 16 * 32);
}

fn test_json_and_pressure() {
    assert(kgateway::cache_pressure_bp(0, 0) == 0);
    assert(kgateway::cache_pressure_bp(9007199254740991, 9007199254740991) == 10000);
    assert(kgateway::cache_pressure_bp(9007199254740990, 9007199254740991) == 9999);
    assert(kgateway::cache_pressure_bp(1, 3) == 3333);
    var body: u8[>..] = [];
    body.append("{\"mo\\u0064el\":\"abc\",\"str\\u0065am\":true,\"prompt_cache_k\\u0065y\":\"cache\",\"padding\":\"");
    body.append("\"}");
    for size in [65536, 65537] {
        body.resize(size, ' ');
        var op: u8[>..] = []; var model: u8[>..] = []; var cache: u8[>..] = []; var err: u8[>..] = []; var stream = false;
        assert(kgateway::openai_inspect_request_ex("POST", "/v1/chat/completions", body, op, model, stream, cache, err) == 200);
        assert(stream && kgateway::bytes_eq(model, "abc") && kgateway::bytes_eq(cache, "cache"));
    }
}

fn main() {
    test_route_and_scaler_limits();
    test_json_and_pressure();
    test_overlay_and_capacity();
    test_managed_commit();
    test_providers_config_and_validation();
    test_file_provider_merge_and_markers();
    test_discovery_metadata_and_render();
    test_box_scale_helpers_and_persistence();
    write_stdout("providers_test: ALL PASSED\n");
}
