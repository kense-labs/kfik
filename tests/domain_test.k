import kgateway from "..";
import std;
import os;

fn main() {
    // 1. Hex, Base64, Base64URL, Bech32
    var hx: u8[>..] = [];
    kgateway::hex_encode("\x0f\xa5\xff", hx);
    assert(kgateway::bytes_eq(hx, "0fa5ff"));
    var hdec: u8[>..] = [];
    assert(kgateway::hex_decode("0FA5ff", hdec) && hdec.len == 3 && hdec[1] == 0xa5);

    var b64: u8[>..] = [];
    kgateway::b64_encode("hello!", b64);
    assert(kgateway::bytes_eq(b64, "aGVsbG8h"));
    var b64d: u8[>..] = [];
    assert(kgateway::b64_decode("aGVsbG8h", b64d) && kgateway::bytes_eq(b64d, "hello!"));

    var b64u: u8[>..] = [];
    kgateway::b64url_encode("\xfb\xff\x00", b64u);
    assert(kgateway::bytes_eq(b64u, "-_8A"));
    var b64ud: u8[>..] = [];
    assert(kgateway::b64url_decode("-_8A", b64ud) && b64ud.len == 3 && b64ud[0] == 0xfb);

    // Bech32 roundtrip using exact age identity from Rust age_v1.rs test
    var sec_raw: u8[>..] = [];
    assert(kgateway::bech32_decode(
        "AGE-SECRET-KEY-1R7G7V8J5PZHXRESCP9GP8TMW2A3QJAKNL02P8L7SX92PMEAAEQHQ5EH0U8",
        "AGE-SECRET-KEY-", true, false, sec_raw));
    assert(sec_raw.len == 32);
    var re_sec: u8[>..] = [];
    assert(kgateway::bech32_encode("age-secret-key-", sec_raw, true, re_sec));
    assert(kgateway::bytes_eq(re_sec, "AGE-SECRET-KEY-1R7G7V8J5PZHXRESCP9GP8TMW2A3QJAKNL02P8L7SX92PMEAAEQHQ5EH0U8"));
    // Mixed case must be rejected
    var bad_b32: u8[>..] = [];
    assert(!kgateway::bech32_decode(
        "age-SECRET-KEY-1R7G7V8J5PZHXRESCP9GP8TMW2A3QJAKNL02P8L7SX92PMEAAEQHQ5EH0U8",
        "AGE-SECRET-KEY-", true, false, bad_b32));

    // 2. Domain validators
    assert(kgateway::valid_id("maas.chat.create"));
    assert(!kgateway::valid_id("bad/id"));
    assert(kgateway::valid_urn("urn:plat:maas:model:test-model"));
    assert(!kgateway::valid_urn("not-a-urn"));
    assert(kgateway::valid_sha256_digest("sha256:b1a151a72b85b58226ec034cc9dc0e6287880ab7c62856a7834fc6a615abed5a"));
    assert(!kgateway::valid_sha256_digest("sha256:ABCD"));
    assert(kgateway::valid_secret_ref("urn:plat:vault:secret:openai-prod"));
    assert(!kgateway::valid_secret_ref("urn:plat:vault:secret:bad/slash"));
    assert(kgateway::valid_route_path("/v1/batches/{id}"));
    assert(!kgateway::valid_route_path("/v1//bad"));
    var uuid_norm: u8[>..] = [];
    assert(kgateway::canonical_uuid_str("1D4E2DB7-ECA6-40AD-9823-46102325729A", uuid_norm));
    assert(kgateway::bytes_eq(uuid_norm, "1d4e2db7-eca6-40ad-9823-46102325729a"));
    var uuid_nil: u8[>..] = [];
    assert(!kgateway::canonical_uuid_str("00000000-0000-0000-0000-000000000000", uuid_nil));

    // 3. Canonical JSON parity with src/control_plane/json.rs unit tests
    var c1: u8[>..] = [];
    assert(kgateway::canonicalize_json("{\"z\": [1, true], \"a\": \"Kense😀\\n\"}", c1));
    assert(kgateway::bytes_eq(c1, "{\"a\":\"Kense\\ud83d\\ude00\\n\",\"z\":[1,true]}"));

    var d1: u8[>..] = [];
    assert(kgateway::default_sorted_json("{\"b\": 2, \"a\": [1, 2]}", d1));
    assert(kgateway::bytes_eq(d1, "{\"a\": [1, 2], \"b\": 2}"));

    var p1: u8[>..] = [];
    assert(kgateway::pretty_json("{\"a\": [1]}", p1));
    assert(kgateway::bytes_eq(p1, "{\n  \"a\": [\n    1\n  ]\n}\n"));

    // 4. Domain events
    let ev = kgateway::DomainEvent {
        kind: kgateway::DomainEventKind.VaultProviderRegistered,
        aggregate_type: "vault_provider",
        aggregate_id: "vp-1",
        actor: "admin-key",
        occurred_at: "2026-12-05T00:00:00+00:00",
        detail_json: "{\"tenant\":\"t1\",\"status\":\"active\"}",
    };
    var ev_json: u8[>..] = [];
    assert(kgateway::domain_event_to_audit_json(ev, ev_json));
    assert(kgateway::find_bytes(ev_json, "\"event_type\":\"vault.provider.registered\"") >= 0);

    print("PASS: domain_test");
}
