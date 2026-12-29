import kgateway from "..";
import std;
import os;

fn test_pure_ddd_aggregates() {
    // 1. VaultProviderAggregate
    var va = kgateway::VaultProviderAggregate { .. };
    var err: u8[>..] = [];
    assert(kgateway::vault_register(va, "vp-1", "t1", "https://vault.internal:8200", "urn:plat:vault:secret:openai-prod", "transit/k1", "admin", "2026-12-05T00:00:00+00:00", err));
    assert(va.version == 1 && va.pending_events.len == 1);
    assert(kgateway::vault_rotate(va, "urn:plat:vault:secret:openai-prod-v2", "", "admin", "2026-12-05T00:01:00+00:00", err));
    assert(va.version == 2 && va.pending_events.len == 2);
    assert(kgateway::vault_revoke(va, "admin", "2026-12-05T00:02:00+00:00", err));
    assert(va.version == 3);
    assert(!kgateway::vault_rotate(va, "urn:plat:vault:secret:bad", "", "admin", "2026-12-05T00:03:00+00:00", err));

    // 2. MaasReleaseAggregate
    var ra = kgateway::MaasReleaseAggregate { .. };
    let d1 = "sha256:0000000000000000000000000000000000000000000000000000000000000001";
    let d2 = "sha256:0000000000000000000000000000000000000000000000000000000000000002";
    let d_ov = "sha256:0000000000000000000000000000000000000000000000000000000000000099";
    assert(kgateway::maas_publish(ra, "qwen-72b", 10, d1, "admin", "2026-12-05T00:00:00+00:00", err));
    assert(kgateway::maas_publish(ra, "qwen-72b", 11, d2, "admin", "2026-12-05T00:01:00+00:00", err));
    assert(kgateway::maas_set_tenant_override(ra, "t-vip", d_ov, "admin", "2026-12-05T00:02:00+00:00", err));
    assert(kgateway::bytes_eq(kgateway::maas_effective_digest(ra, "t-vip"), d_ov));
    assert(kgateway::bytes_eq(kgateway::maas_effective_digest(ra, "t-other"), d2));
    assert(kgateway::maas_rollback(ra, "admin", "2026-12-05T00:03:00+00:00", err));
    assert(kgateway::bytes_eq(kgateway::maas_effective_digest(ra, "t-other"), d1));

    // 3. BatchReportAggregate
    var ba = kgateway::BatchReportAggregate { .. };
    assert(kgateway::batch_submit(ba, "batch_0123456789abcdef01234567", "t1", 100, "admin", "2026-12-05T00:00:00+00:00", err));
    assert(kgateway::batch_reconcile(ba, 40, 2, kgateway::BatchStatus.Running, "admin", "2026-12-05T00:01:00+00:00", err));
    // Non-monotonic decreasing must fail
    assert(!kgateway::batch_reconcile(ba, 10, 2, kgateway::BatchStatus.Running, "admin", "2026-12-05T00:02:00+00:00", err));
    assert(kgateway::batch_reconcile(ba, 98, 2, kgateway::BatchStatus.Completed, "admin", "2026-12-05T00:03:00+00:00", err));
    assert(!kgateway::batch_reconcile(ba, 98, 2, kgateway::BatchStatus.Completed, "admin", "2026-12-05T00:04:00+00:00", err));

    // 4. A2A Delegation
    var priv: u8[>..] = [];
    var pub_pem: u8[>..] = [];
    assert(kgateway::ed25519_keygen(priv, pub_pem));
    let now_s: i64 = 1800000000;
    var ticket1: u8[>..] = [];
    assert(kgateway::delegation_issue_ticket(priv, kgateway::DelegationRequest {
        subject: "agent-a",
        delegate: "agent-b",
        tenant: "t1",
        operation: "maas.chat.create",
        resource: "urn:plat:maas:model:qwen",
        ttl_sec: 300,
        depth: 1,
    }, now_s, ticket1, err));
    var claims: u8[>..] = [];
    assert(kgateway::delegation_verify_ticket(pub_pem, ticket1, "maas.chat.create", "urn:plat:maas:model:qwen", now_s + 10, claims, err));
    var claims_bad: u8[>..] = [];
    assert(!kgateway::delegation_verify_ticket(pub_pem, ticket1, "other.op", "urn:plat:maas:model:qwen", now_s + 10, claims_bad, err));

    var ticket2: u8[>..] = [];
    assert(kgateway::delegation_attenuate(priv, pub_pem, ticket1, "agent-c", 120, now_s + 10, ticket2, err));
    var claims2: u8[>..] = [];
    assert(kgateway::delegation_verify_ticket(pub_pem, ticket2, "maas.chat.create", "urn:plat:maas:model:qwen", now_s + 20, claims2, err));
    assert(kgateway::find_bytes(claims2, "\"depth\":2") >= 0);
}

fn test_age_v1_and_go_interop() {
    var stream_nonce: u8[12] = [0; 12];
    kgateway::age_make_chunk_nonce(0x0102030405060708, true, stream_nonce);
    assert(kgateway::bytes_eq(stream_nonce, "\x00\x00\x00\x01\x02\x03\x04\x05\x06\x07\x08\x01"));

    // 1. Decrypt exact Go age v1.3.2 interop vector from Rust age_v1.rs lines 550-564
    let id_str = "AGE-SECRET-KEY-1R7G7V8J5PZHXRESCP9GP8TMW2A3QJAKNL02P8L7SX92PMEAAEQHQ5EH0U8";
    let ct_b64 = "YWdlLWVuY3J5cHRpb24ub3JnL3YxCi0+IFgyNTUxOSAydm9CZ3RzVHpDVkZ3RERhQ1pJdGh0Sk4vd3RIOWtEZ1J3U0Jjc0FBMDFrClFNcUN5Skl6K1ByMHZKeW1zQmxLMURyYlF3MUMxZWZuSjNBdE12bFFWU3cKLS0tIGl1UlU2UDZXbS9aTnpZOElIbEpRQzFRRUs1S0xkdEFyOVF2Q0xESHRKdDQKIJMcMQKhVg82H1W8S5uoMXanOFbtD5TyfPylZPJgyHRmtzHMQqMql6bxTY3hlCWbMh3P4za8QPTJrPimMoJubPy3bpiY";
    var ct_go: u8[>..] = [];
    assert(kgateway::b64_decode(ct_b64, ct_go));
    var pt_go: u8[>..] = [];
    var err: u8[>..] = [];
    assert(kgateway::age_decrypt(id_str, ct_go, pt_go, err));
    assert(kgateway::bytes_eq(pt_go, "kcontrol-go-age-v1.3.2-interop-vector"));

    // 2. Roundtrip encrypt/decrypt with fresh X25519 keypair + Bech32 encoding
    var sec1: u8[>..] = [];
    var pub1: u8[>..] = [];
    assert(kgateway::x25519_keygen(sec1, pub1));
    var age_id: u8[>..] = [];
    var age_rec: u8[>..] = [];
    assert(kgateway::bech32_encode("age-secret-key-", sec1, true, age_id));
    assert(kgateway::bech32_encode("age", pub1, false, age_rec));

    var sealed: u8[>..] = [];
    assert(kgateway::age_encrypt(age_rec, "kgateway-klang-backup-payload-12345", sealed, err));
    var opened: u8[>..] = [];
    assert(kgateway::age_decrypt(age_id, sealed, opened, err));
    assert(kgateway::bytes_eq(opened, "kgateway-klang-backup-payload-12345"));

    // Tamper fails
    sealed[sealed.len - 1] = sealed[sealed.len - 1] ^ 0x01;
    var bad_open: u8[>..] = [];
    assert(!kgateway::age_decrypt(age_id, sealed, bad_open, err));
}

fn test_repos_audit_recovery_and_registry() {
    var scratch: u8[>..] = [];
    assert(os::create_temp_dir("kfik-test-", scratch));
    defer assert(os::remove_dir_all(scratch));
    let dir = str(scratch, "/kgw_test_m5");
    let _ = make_dir(dir);
    let _ = kgateway::chmod_private(dir);
    let db_path = str(scratch, "/kgw_test_m5/control.sqlite");
    let bak_dir = str(scratch, "/kgw_test_m5/bundle");
    let restored_db = str(scratch, "/kgw_test_m5/restored.sqlite");
    let _ = delete_file(db_path);
    let _ = delete_file(str(scratch, "/kgw_test_m5/control.sqlite-wal"));
    let _ = delete_file(str(scratch, "/kgw_test_m5/control.sqlite-shm"));
    let _ = delete_file(restored_db);

    var priv: u8[>..] = [];
    var pub_pem: u8[>..] = [];
    assert(kgateway::ed25519_keygen(priv, pub_pem));

    let db = kgateway::db_open(db_path);
    assert(db != 0);
    assert(kgateway::control_init_schemas(db));
    assert(kgateway::witness_init_schema(db));

    // Identity + Budgets + Vault + Releases + Batch
    var kid: u8[>..] = [];
    var ktok: u8[>..] = [];
    var err: u8[>..] = [];
    assert(kgateway::identity_issue_key(db, "ktest", "t1", "p1", "prod", "org1", "tenant", "*", 0, kid, ktok, err));
    assert(kgateway::budgets_set(db, "tenant", "t1", "maas.chat.create", 100));

    var va = kgateway::VaultProviderAggregate { .. };
    assert(kgateway::vault_register(va, "vp-db", "t1", "https://vault.local:8200", "urn:plat:vault:secret:k1", "transit/k1", "admin", "2026-12-05T00:00:00+00:00", err));
    assert(kgateway::vault_save_aggregate(db, priv, va));

    var va_loaded = kgateway::VaultProviderAggregate { .. };
    let vfound, vqok = kgateway::vault_load_aggregate(db, "vp-db", va_loaded);
    assert(vfound && vqok && va_loaded.version == 1);

    var ra = kgateway::MaasReleaseAggregate { .. };
    assert(kgateway::maas_publish(ra, "model-a", 7, "sha256:0000000000000000000000000000000000000000000000000000000000000007", "admin", "2026-12-05T00:00:00+00:00", err));
    assert(kgateway::releases_save_aggregate(db, priv, ra));

    var audit_cnt: i64 = 0;
    assert(kgateway::audit_verify_chain(db, pub_pem, audit_cnt));
    assert(audit_cnt == 2);

    var w_json: u8[>..] = [];
    assert(kgateway::witness_append_anchor(db, priv, "sha256:0000000000000000000000000000000000000000000000000000000000000007", w_json));
    kgateway::db_close(db);

    // Recovery handoff -> restore
    var sec: u8[>..] = [];
    var pub_x: u8[>..] = [];
    assert(kgateway::x25519_keygen(sec, pub_x));
    var age_id: u8[>..] = [];
    var age_rec: u8[>..] = [];
    assert(kgateway::bech32_encode("age-secret-key-", sec, true, age_id));
    assert(kgateway::bech32_encode("age", pub_x, false, age_rec));

    assert(kgateway::recovery_handoff(db_path, bak_dir, age_rec, priv, err));
    let lock = kgateway::flock_open(str(restored_db, ".lock"));
    assert(lock > 0);
    assert(!kgateway::recovery_restore(bak_dir, restored_db, age_id, pub_pem, err));
    kgateway::flock_close(lock);
    assert(!file_exists(restored_db));
    for suffix in ["-wal", "-shm", "-journal"] {
        let sidecar = str(restored_db, suffix);
        assert(write_file_atomic(sidecar, "retain"));
        var sidecar_err: u8[>..] = [];
        assert(!kgateway::recovery_restore(bak_dir, restored_db, age_id, pub_pem, sidecar_err));
        var contents: u8[>..] = [];
        assert(!file_exists(restored_db) && read_file(sidecar, contents) && kgateway::bytes_eq(contents, "retain"));
        assert(delete_file(sidecar));
    }
    err.clear();
    assert(kgateway::recovery_restore(bak_dir, restored_db, age_id, pub_pem, err));
    var before: u8[>..] = [];
    var after: u8[>..] = [];
    assert(read_file(restored_db, before));
    assert(!kgateway::recovery_restore(bak_dir, restored_db, age_id, pub_pem, err));
    assert(read_file(restored_db, after) && kgateway::bytes_eq(before, after));
    print("PASS restore rejects writer lock, sidecars and existing state without overwriting");

    // A competing file appearing after the check must survive publication.
    assert(!kgateway::managed_recovery_publish(db_path, restored_db));
    var unchanged: u8[>..] = [];
    assert(read_file(restored_db, unchanged) && kgateway::bytes_eq(unchanged, before));
    print("PASS failed publish leaves competing target unchanged");

    // On POSIX, a write/execute-only directory permits staging and linking
    // but prevents the final read-open for directory sync as an ordinary user.
    if getuid() > 0 {
        var staging: u8[>..] = [];
        assert(kgateway::make_private_temp_dir(dir, staging));
        defer { let _ = delete_dir(staging); };
        let target = str(staging, "/new.sqlite");
        defer {
            let _ = delete_file(target);
            let _ = delete_file(str(target, ".lock"));
        };
        if chmod(staging, 192) {
            defer { let _ = chmod(staging, 448); };
            if !kgateway::sync_path(staging) {
                var sync_err: u8[>..] = [];
                assert(!kgateway::recovery_restore(bak_dir, target, age_id, pub_pem, sync_err));
                assert(file_exists(target) && kgateway::find_bytes(sync_err, "publish or sync") >= 0);
                print("PASS publish reports final directory sync failure");
            }
        }
    }

    let rdb = kgateway::db_open_readonly(restored_db);
    assert(rdb != 0);
    var r_cnt: i64 = 0;
    assert(kgateway::audit_verify_chain(rdb, pub_pem, r_cnt) && r_cnt == 2);
    kgateway::db_close(rdb);

    // Registry artifact generation from kstack control.json
    var ctrl_json: u8[>..] = [];
    if !read_file("deploy/kstack/control.json", ctrl_json) {
        var rust_repo: u8[>..] = [];
        if !env("RUST_REPO", rust_repo) || rust_repo.len == 0 { rust_repo.append("../kfik"); }
        assert(read_file(str(rust_repo, "/deploy/kstack/control.json"), ctrl_json));
    }
    let reg_out = str(scratch, "/kgw_test_m5/registry_out");
    assert(kgateway::registry_compile_and_write(ctrl_json, reg_out, err));
    assert(file_exists(str(scratch, "/kgw_test_m5/registry_out/openapi.json")));
    assert(file_exists(str(scratch, "/kgw_test_m5/registry_out/routers.acl")));
    assert(file_exists(str(scratch, "/kgw_test_m5/registry_out/client.rs")));
    assert(file_exists(str(scratch, "/kgw_test_m5/registry_out/client.go")));
    assert(file_exists(str(scratch, "/kgw_test_m5/registry_out/manifest.json")));
}

fn test_usage_ingest_and_persistent_keys() {
    var scratch: u8[>..] = [];
    assert(os::create_temp_dir("kfik-test-", scratch));
    defer assert(os::remove_dir_all(scratch));
    let dir = str(scratch, "/kgw_test_m5_p");
    let _ = make_dir(dir);
    let _ = kgateway::chmod_private(dir);
    let key_file = str(scratch, "/kgw_test_m5_p/audit.ed25519.pem");
    let db_path = str(scratch, "/kgw_test_m5_p/state.sqlite");
    let _ = delete_file(key_file);
    let _ = delete_file(db_path);

    var p1: u8[>..] = [];
    var pub1: u8[>..] = [];
    assert(kgateway::load_or_create_ed25519_keypair(key_file, p1, pub1));
    var p2: u8[>..] = [];
    var pub2: u8[>..] = [];
    assert(kgateway::load_or_create_ed25519_keypair(key_file, p2, pub2));
    assert(kgateway::bytes_eq(p1, p2) && kgateway::bytes_eq(pub1, pub2));

    let db = kgateway::db_open(db_path);
    assert(db != 0);
    assert(kgateway::control_init_schemas(db));
    var acc: i64 = 0;
    assert(kgateway::usage_ingest_batch(db, "/v1/usage", "{\"records_jsonl\":\"{\\\"tenant\\\":\\\"t1\\\",\\\"operation\\\":\\\"maas.chat.create\\\",\\\"requests\\\":1,\\\"egress_bytes\\\":128}\\n\"}", acc));
    assert(acc == 1);
    var sum: u8[>..] = [];
    assert(kgateway::usage_ingest_summary_json(db, sum));
    assert(kgateway::find_bytes(sum, "\"total_egress_bytes\":128") >= 0);
    kgateway::db_close(db);
}

fn main() {
    test_pure_ddd_aggregates();
    test_age_v1_and_go_interop();
    test_repos_audit_recovery_and_registry();
    test_usage_ingest_and_persistent_keys();
    print("PASS: control_plane_test");
}
