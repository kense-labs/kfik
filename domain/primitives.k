namespace kgateway;

import std;

let KGW_VERSION: const u8[:] = "1.3.0";
let MAX_SAFE_INT: i64 = 9007199254740991;
let VAULT_SECRET_PREFIX: const u8[:] = "urn:plat:vault:secret:";

fn is_ascii_alnum(c: u8) -> bool {
    (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
}

fn is_lower_hex(c: u8) -> bool {
    (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')
}

// Canonical identifier: 1..=128 ASCII [A-Za-z0-9._:-]
fn valid_id(value: const u8[:]) -> bool {
    if value.len < 1 || value.len > 128 { return false; }
    for i in value.len {
        let c = value[i];
        if !is_ascii_alnum(c) && c != '.' && c != '_' && c != ':' && c != '-' {
            return false;
        }
    }
    return true;
}

fn valid_tenant(value: const u8[:]) -> bool {
    valid_id(value)
}

fn valid_scope_segment(value: const u8[:]) -> bool {
    if value.len < 1 || value.len > 64 { return false; }
    for i in value.len {
        let c = value[i];
        if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_') {
            return false;
        }
    }
    return true;
}

// Strict platform URN validator: "urn:<nid>:<nss>" with safe characters
fn valid_urn(value: const u8[:]) -> bool {
    if value.len < 7 || value.len > 256 { return false; }
    if !starts_with(value, "urn:") { return false; }
    for i in value.len {
        let c = value[i];
        if !is_ascii_alnum(c) && c != ':' && c != '.' && c != '_' && c != '-' {
            return false;
        }
    }
    let rest = value[4..];
    let sep = find_byte(rest, ':');
    return sep > 0 && sep + 1 < rest.len;
}

// Canonical MaaS deployment digest: "sha256:" + 64 lowercase hex digits
fn valid_sha256_digest(value: const u8[:]) -> bool {
    if value.len != 71 || !starts_with(value, "sha256:") { return false; }
    for i in 7..71 {
        if !is_lower_hex(value[i]) { return false; }
    }
    return true;
}

// Canonical Vault secret reference: "urn:plat:vault:secret:<identifier>"
fn valid_secret_ref(value: const u8[:]) -> bool {
    if !starts_with(value, VAULT_SECRET_PREFIX) { return false; }
    return valid_id(value[VAULT_SECRET_PREFIX.len..]);
}

// Canonical KMS / Transit key identifier: 1..=512 ASCII [A-Za-z0-9._:/-]
fn valid_vault_key_id(value: const u8[:]) -> bool {
    if value.len < 1 || value.len > 512 { return false; }
    for i in value.len {
        let c = value[i];
        if !is_ascii_alnum(c) && c != '.' && c != '_' && c != ':' && c != '/' && c != '-' {
            return false;
        }
    }
    return true;
}

// Canonical trace ID: 32 lowercase hex digits
fn valid_trace_id(value: const u8[:]) -> bool {
    if value.len != 32 { return false; }
    for i in 32 {
        if !is_lower_hex(value[i]) { return false; }
    }
    return true;
}

// Canonical MaaS batch ID: "batch_" + 24 lowercase hex digits
fn valid_batch_id(value: const u8[:]) -> bool {
    if value.len != 30 || !starts_with(value, "batch_") { return false; }
    for i in 6..30 {
        if !is_lower_hex(value[i]) { return false; }
    }
    return true;
}

fn valid_provider_url(value: const u8[:]) -> bool {
    if value.len < 9 || value.len > 512 { return false; }
    if !starts_with(value, "https://") && !starts_with(value, "http://") {
        return false;
    }
    for i in value.len {
        let c = value[i];
        if c <= 0x20 || c >= 0x7f { return false; }
    }
    return true;
}

fn valid_http_method(value: const u8[:]) -> bool {
    bytes_eq(value, "GET") || bytes_eq(value, "HEAD") || bytes_eq(value, "POST")
        || bytes_eq(value, "PUT") || bytes_eq(value, "PATCH")
        || bytes_eq(value, "DELETE") || bytes_eq(value, "OPTIONS")
}

// Validates paths like "/", "/v1/chat/completions", "/v1/batches/{id}"
fn valid_route_path(value: const u8[:]) -> bool {
    if value.len < 1 || value.len > 512 || value[0] != '/' { return false; }
    if value.len == 1 { return true; }
    var pos: i64 = 1;
    while pos < value.len {
        if value[pos] == '/' {
            // Trailing slash allowed only at end; no "//"
            return pos == value.len - 1;
        }
        var next = find_byte(value, '/', pos);
        if next < 0 { next = value.len; }
        let seg = value[pos..next];
        if seg.len == 0 { return false; }
        if !bytes_eq(seg, "{id}") {
            for j in seg.len {
                let c = seg[j];
                if !is_ascii_alnum(c) && c != '.' && c != '_' && c != '~' && c != ':' && c != '-' {
                    return false;
                }
            }
        }
        pos = next + 1;
    }
    return true;
}

fn validate_secret_payload(value: const u8[:]) -> bool {
    if value.len < 1 || value.len > 65536 { return false; }
    for i in value.len {
        let c = value[i];
        if c == 0 { return false; }
        if c < 0x20 && c != '\n' && c != '\r' && c != '\t' { return false; }
    }
    return true;
}

// Parses and lowercases a canonical non-nil hyphenated RFC4122 UUID.
fn canonical_uuid_str(value: const u8[:], out: u8[>..]&) -> bool {
    if value.len != 36 { return false; }
    var all_zero = true;
    for i in 36 {
        let c = value[i];
        if i == 8 || i == 13 || i == 18 || i == 23 {
            if c != '-' { return false; }
        } else {
            let n = hex_nibble(c);
            if n < 0 { return false; }
            if n != 0 { all_zero = false; }
        }
    }
    if all_zero { return false; }
    to_ascii_lower(value, out);
    return true;
}

fn valid_identifier(subject: const u8[:]) -> bool {
    if subject.len == 0 || subject.len > 128 { return false; }
    for c in subject {
        if !is_ascii_alnum(c) && c != '.' && c != '_' && c != ':' && c != '-' { return false; }
    }
    return true;
}

