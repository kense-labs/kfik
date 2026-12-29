import kgateway from "..";
import std;
import os;

fn b64url_val(c: u8) -> i32 {
    if c >= 'A' && c <= 'Z' { return (c - 'A') as i32; }
    if c >= 'a' && c <= 'z' { return 26 + ((c - 'a') as i32); }
    if c >= '0' && c <= '9' { return 52 + ((c - '0') as i32); }
    if c == '-' || c == '+' { return 62; }
    if c == '_' || c == '/' { return 63; }
    return -1;
}

fn b64url_decode(src: const u8[:], out: u8[>..]&) -> bool {
    var acc: u32 = 0;
    var bits: i32 = 0;
    for i in src.len {
        let c = src[i];
        if c == '=' { break; }
        let v = b64url_val(c);
        if v < 0 { return false; }
        acc = (acc << 6) | (v as u32);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xFF) as! u8);
        }
    }
    return true;
}

fn bytes_eq(a: const u8[:], b: const u8[:]) -> bool {
    if a.len != b.len { return false; }
    for i in a.len {
        if a[i] != b[i] { return false; }
    }
    return true;
}

fn test_hash_and_kdf() {
    var h_empty: u8[>..] = [];
    assert(kgateway::sha256_hex("", h_empty));
    assert(bytes_eq(h_empty, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"));

    var h_abc: u8[>..] = [];
    assert(kgateway::sha256_hex("abc", h_abc));
    assert(bytes_eq(h_abc, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));

    var mac1: u8[>..] = [];
    var mac2: u8[>..] = [];
    assert(kgateway::hmac_sha256("secret", "message", mac1));
    assert(kgateway::hmac_sha256("secret", "message", mac2));
    assert(mac1.len == 32);
    assert(kgateway::ct_eq(mac1, mac2));
    assert(!kgateway::ct_eq(mac1, "00000000000000000000000000000000"));

    var okm: u8[>..] = [];
    assert(kgateway::hkdf_sha256_32("ikm-material", "salt", "info", okm));
    assert(okm.len == 32);

    var rnd: u8[>..] = [];
    assert(kgateway::random_bytes(32, rnd));
    assert(rnd.len == 32);
}

fn test_ed25519_and_fixture() {
    var priv_pem: u8[>..] = [];
    var pub_pem: u8[>..] = [];
    assert(kgateway::ed25519_keygen(priv_pem, pub_pem));
    var pub2: u8[>..] = [];
    assert(kgateway::ed25519_pubkey_from_priv_pem(priv_pem, pub2));
    assert(bytes_eq(pub_pem, pub2));

    var sig: u8[>..] = [];
    assert(kgateway::ed25519_sign_pem(priv_pem, "hello kgateway", sig));
    assert(sig.len == 64);
    assert(kgateway::ed25519_verify_pem(pub_pem, "hello kgateway", sig));
    assert(!kgateway::ed25519_verify_pem(pub_pem, "tampered", sig));

    // Verify exact Ed25519 signature from Rust contracts/fixtures/signed-service-token-v1.json
    let pub_b64u = "GX9rI-FshTLGq8g4-s1ep4m-DHaykgM0A5v6iz02jWE";
    let hdr_payload = "eyJ0eXAiOiJKV1QiLCJhbGciOiJFZERTQSIsImtpZCI6InRlc3Qta2V5In0.eyJ2IjoxLCJpc3MiOiJ1cm46cGxhdDppZGVudGl0eTppbnRlZ3JhdGlvbiIsImF1ZCI6InVybjpwbGF0Om1hYXM6a3N0YWNrIiwic3ViIjoia2V5LTIxIiwiaWF0IjoxNzk1NTY0ODAwLCJleHAiOjE3OTU1NjUxMDAsInRlbmFudCI6InRlbmFudC0xIiwicHJvamVjdCI6InByb2plY3QtMSIsImVudiI6InByb2QiLCJvcmciOiJvcmctMSIsInBsYW5lIjoidGVuYW50IiwidXJuIjoidXJuOnBsYXQ6bWFhczptb2RlbDp0ZXN0LW1vZGVsIiwib3BlcmF0aW9uIjoibWFhcy5jaGF0LmNyZWF0ZSIsIm1ldGhvZCI6IlBPU1QiLCJwYXRoIjoiL3YxL2NoYXQvY29tcGxldGlvbnMiLCJyZXF1ZXN0X2lkIjoiMWQ0ZTJkYjctZWNhNi00MGFkLTk4MjMtNDYxMDIzMjU3MjlhIiwidHJhY2VfaWQiOiJkZDg3OWRlOThiNzg0YmJkOWFjMjU4NzIxZDNkNTU5NSIsInJlc2VydmF0aW9uX2lkIjoiNDJjYzcwYWItNDQxYy00OWJmLWJiOGItNDAzZGZkZWJmY2FkIiwiZGVwbG95bWVudHMiOlt7ImlkIjoxNywidmVyc2lvbiI6InNoYTI1NjpiMWExNTFhNzJiODViNTgyMjZlYzAzNGNjOWRjMGU2Mjg3ODgwYWI3YzYyODU2YTc4MzRmYzZhNjE1YWJlZDVhIn1dfQ";
    let sig_b64u = "i0Lr61aLjB2hm7BjaTdP8D_l78hSRjetX5APc_J6LKhBhTIwn4Lkk_k8pECbvSR4XXWnhahpXPlS_28SPvzvBA";

    var raw_pub: u8[>..] = [];
    assert(b64url_decode(pub_b64u, raw_pub));
    assert(raw_pub.len == 32);

    // X.509 SPKI DER header for Ed25519 (RFC 8410)
    var spki: u8[>..] = [];
    let prefix: u8[12] = [0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00];
    spki.append(prefix);
    spki.append(raw_pub);

    var fixture_pub_pem: u8[>..] = [];
    assert(kgateway::ed25519_pubkey_from_der(spki, fixture_pub_pem));

    var fixture_sig: u8[>..] = [];
    assert(b64url_decode(sig_b64u, fixture_sig));
    assert(fixture_sig.len == 64);
    assert(kgateway::ed25519_verify_pem(fixture_pub_pem, hdr_payload, fixture_sig));
}

fn test_x25519_aead_argon2() {
    var sec_a: u8[>..] = [];
    var pub_a: u8[>..] = [];
    assert(kgateway::x25519_keygen(sec_a, pub_a));
    assert(sec_a.len == 32 && pub_a.len == 32);

    var pub_a2: u8[>..] = [];
    assert(kgateway::x25519_pub(sec_a, pub_a2));
    assert(bytes_eq(pub_a, pub_a2));

    var sec_b: u8[>..] = [];
    var pub_b: u8[>..] = [];
    assert(kgateway::x25519_keygen(sec_b, pub_b));

    var sh1: u8[>..] = [];
    var sh2: u8[>..] = [];
    assert(kgateway::x25519_dh(sec_a, pub_b, sh1));
    assert(kgateway::x25519_dh(sec_b, pub_a, sh2));
    assert(sh1.len == 32 && bytes_eq(sh1, sh2));

    let nonce: u8[12] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    var ct: u8[>..] = [];
    assert(kgateway::chacha20_poly1305_seal(sh1, nonce, "secret-payload", ct));
    assert(ct.len == 14 + 16);

    var pt: u8[>..] = [];
    assert(kgateway::chacha20_poly1305_open(sh2, nonce, ct, pt));
    assert(bytes_eq(pt, "secret-payload"));

    ct[0] = ct[0] ^ 1;
    var bad_pt: u8[>..] = [];
    assert(!kgateway::chacha20_poly1305_open(sh2, nonce, ct, bad_pt));

    var phc: u8[>..] = [];
    assert(kgateway::argon2id_hash("kk_test_secret_123456", phc));
    assert(kgateway::argon2id_verify("kk_test_secret_123456", phc));
    assert(!kgateway::argon2id_verify("kk_test_wrong", phc));
}

fn test_time_uuid() {
    let now = kgateway::now_unix_us();
    assert(now > 1700000000000000);
    var ts: u8[>..] = [];
    kgateway::format_rfc3339(1735689600123456, ts);
    var parsed: i64 = 0;
    assert(kgateway::parse_rfc3339(ts, parsed));
    assert(parsed == 1735689600123456);
    assert(kgateway::parse_rfc3339("1970-01-01T08:00:00.123456789+08:00",parsed) && parsed==123456);
    assert(kgateway::parse_rfc3339("1969-12-31t23:59:59.9z",parsed) && parsed== -100000);
    assert(kgateway::parse_rfc3339("2000-02-29T00:00:00-01:30",parsed) && parsed==951787800000000);
    for bad in ["1900-02-29T00:00:00Z","2025-01-01 00:00:00Z","1999-12-31T23:59:60Z",
                "2025-01-01T00:00:00.Z","2025-01-01T00:00:00+24:00"] {
        assert(!kgateway::parse_rfc3339(bad,parsed));
    }

    var u1: u8[>..] = [];
    var u2: u8[>..] = [];
    assert(kgateway::uuid_v4(u1));
    assert(kgateway::uuid_v4(u2));
    assert(u1.len == 36 && !bytes_eq(u1, u2));
    assert(u1[14] == '4');

    var v5a: u8[>..] = [];
    var v5b: u8[>..] = [];
    assert(kgateway::uuid_v5("6ba7b810-9dad-11d1-80b4-00c04fd430c8", "example.com", v5a));
    assert(kgateway::uuid_v5("6ba7b810-9dad-11d1-80b4-00c04fd430c8", "example.com", v5b));
    assert(v5a.len == 36 && bytes_eq(v5a, v5b) && v5a[14] == '5');
}

fn test_sqlite_and_flock() {
    var scratch: u8[>..] = [];
    assert(os::create_temp_dir("kfik-test-", scratch));
    defer assert(os::remove_dir_all(scratch));
    let dir = str(scratch, "/kgw_test_m2");
    let _ = make_dir(dir);
    let db_path = str(scratch, "/kgw_test_m2/test.db");
    let bak_path = str(scratch, "/kgw_test_m2/test.bak.db");
    let lock_path = str(scratch, "/kgw_test_m2/test.lock");
    let _ = delete_file(db_path);
    let _ = delete_file(str(scratch, "/kgw_test_m2/test.db-wal"));
    let _ = delete_file(str(scratch, "/kgw_test_m2/test.db-shm"));
    let _ = delete_file(bak_path);
    let _ = delete_file(lock_path);

    let db = kgateway::db_open(db_path);
    assert(db != 0);
    assert(kgateway::db_exec(db, "CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT NOT NULL, data BLOB, note TEXT);"));

    let ins = kgateway::stmt_prepare(db, "INSERT INTO items (id, name, data, note) VALUES (?1, ?2, ?3, ?4);");
    assert(ins != 0);
    assert(kgateway::stmt_bind_i64(ins, 1, 42));
    assert(kgateway::stmt_bind_text(ins, 2, "alpha"));
    assert(kgateway::stmt_bind_blob(ins, 3, "raw-bytes"));
    assert(kgateway::stmt_bind_null(ins, 4));
    assert(kgateway::stmt_step(ins) == 0);
    kgateway::stmt_finalize(ins);
    assert(kgateway::db_changes(db) == 1);

    let sel = kgateway::stmt_prepare(db, "SELECT id, name, data, note FROM items WHERE id = ?1;");
    assert(sel != 0);
    assert(kgateway::stmt_bind_i64(sel, 1, 42));
    assert(kgateway::stmt_step(sel) == 1);
    assert(kgateway::stmt_col_i64(sel, 0) == 42);
    var name: u8[>..] = [];
    var blob: u8[>..] = [];
    assert(kgateway::stmt_col_text(sel, 1, name) && bytes_eq(name, "alpha"));
    assert(kgateway::stmt_col_blob(sel, 2, blob) && bytes_eq(blob, "raw-bytes"));
    assert(kgateway::stmt_col_is_null(sel, 3));
    assert(kgateway::stmt_step(sel) == 0);
    kgateway::stmt_finalize(sel);

    assert(kgateway::db_backup(db_path, bak_path));
    kgateway::db_close(db);

    let ro = kgateway::db_open_readonly(bak_path);
    assert(ro != 0);
    let rsel = kgateway::stmt_prepare(ro, "SELECT name FROM items WHERE id = 42;");
    assert(rsel != 0 && kgateway::stmt_step(rsel) == 1);
    var rname: u8[>..] = [];
    assert(kgateway::stmt_col_text(rsel, 0, rname) && bytes_eq(rname, "alpha"));
    kgateway::stmt_finalize(rsel);
    kgateway::db_close(ro);

    let l1 = kgateway::flock_open(lock_path);
    assert(l1 > 0);
    let l2 = kgateway::flock_open(lock_path);
    assert(l2 < 0);
    kgateway::flock_close(l1);
    let l3 = kgateway::flock_open(lock_path);
    assert(l3 > 0);
    kgateway::flock_close(l3);
}

fn main() {
    test_hash_and_kdf();
    test_ed25519_and_fixture();
    test_x25519_aead_argon2();
    test_time_uuid();
    test_sqlite_and_flock();
    print("PASS: crypto_sqlite_test");
}
