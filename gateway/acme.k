namespace kgateway;

import std;
import os;
import json;

let ACME_CHALLENGE_PATH = "/.well-known/acme-challenge/";
let ACME_RENEW_BEFORE_SEC: i64 = 30 * 86400;

root struct AcmePlan {
    email: u8[>..] = [],
    domains: u8[>..] = [],
    storage: u8[>..] = [],
    directory: u8[>..] = [],
    ca_file: u8[>..] = [],
    fingerprint: u8[>..] = [],
}

root struct AcmeCertificate {
    cert: u8[>..] = [],
    key: u8[>..] = [],
    expires_at: i64 = 0,
    issued_at: i64 = 0,
}

fn acme_domain_valid(domain: const u8[:]) -> bool {
    if domain.len == 0 || domain.len > 253 { return false; }
    var label = 0;
    var last: u8 = '.';
    for c in domain {
        if c == '.' {
            if label == 0 || last == '-' { return false; }
            label = 0;
        } else {
            if !is_ascii_alnum(c) && c != '-' { return false; }
            if (label == 0 && c == '-') || label >= 63 { return false; }
            label++;
        }
        last = c;
    }
    return label > 0 && last != '-';
}

// Walk the router's postfix expression backwards. Negation applies to a
// complete subexpression, not just the first Host inside its parentheses.
fn acme_rule_hosts(rule: const u8[:], hosts: Span[>..]&) {
    var ops: RouterRuleOp[>..] = [];
    var pos: i64 = 0;
    if !compile_rule_or(rule, 0, pos, ops) || skip_rule_ws(rule, pos) != rule.len { return; }
    var positive: bool[>..] = [true];
    var i = ops.len;
    while i > 0 && positive.len > 0 {
        i--;
        let op = ops[i];
        let sign = positive[positive.len - 1];
        if op.kind == ROUTER_OP_NOT { positive[positive.len - 1] = !sign; }
        else if op.kind == ROUTER_OP_OR || op.kind == ROUTER_OP_AND { positive.push(sign); }
        else {
            if sign && op.kind == ROUTER_OP_HOST { hosts.push(op.arg1); }
            positive.pop();
        }
    }
}

fn acme_rule_host(rule: const u8[:]) -> const u8[:] {
    var hosts: Span[>..] = [];
    acme_rule_hosts(rule, hosts);
    return if hosts.len > 0 { span_slice(rule, hosts[hosts.len - 1]) } else { "" };
}

fn acme_name_less(left: const u8[:], right: const u8[:]) -> bool {
    for i in min(left.len, right.len) {
        if left[i] != right[i] { return left[i] < right[i]; }
    }
    return left.len < right.len;
}

fn acme_domains_from_routes(cfg: GatewayConfig&, out: u8[>..]&) -> bool {
    var previous: i64 = -1;
    for _ in cfg.routers.len {
        var next: i64 = -1;
        for i in cfg.routers.len {
            let name = cfg_str(cfg, cfg.routers[i].name);
            if (previous < 0 || acme_name_less(cfg_str(cfg, cfg.routers[previous].name), name)) &&
                (next < 0 || acme_name_less(name, cfg_str(cfg, cfg.routers[next].name))) {
                next = i;
            }
        }
        if next < 0 { break; }
        previous = next;
        let rule = cfg_str(cfg, cfg.routers[next].rule);
        var hosts: Span[>..] = [];
        acme_rule_hosts(rule, hosts);
        var cursor = hosts.len;
        while cursor > 0 {
            cursor--;
            let domain = trim_ascii(span_slice(rule, hosts[cursor]));
            if !acme_domain_valid(domain) { return false; }
            var pos = 0;
            var exists = false;
            while pos < out.len {
                let stop = find_byte(out, '\n', pos);
                if ascii_eq_ignore_case(out[pos..stop], domain) { exists = true; break; }
                pos = stop + 1;
            }
            if !exists { out.append(domain); out.push('\n'); }
        }
    }
    return out.len > 0;
}

fn acme_storage_path_valid(path: const u8[:]) -> bool {
    if path.len < 2 || path.len > 3500 || path[0] != '/' || find_byte(path, 0) >= 0 { return false; }
    var pos = 1;
    while pos < path.len {
        var end = find_byte(path, '/', pos);
        if end < 0 { end = path.len; }
        let part = path[pos..end];
        if part.len == 0 || bytes_eq(part, ".") || bytes_eq(part, "..") { return false; }
        pos = end + 1;
    }
    return true;
}

fn acme_local_http(url: const u8[:]) -> bool {
    let _, host, port, _ = parse_url_parts(url);
    return starts_with(url, "http://") && port > 0 && (bytes_eq(host, "127.0.0.1") || bytes_eq(host, "localhost"));
}

fn acme_load_plan(cfg: GatewayConfig&, plan: AcmePlan&, err: u8[>..]&) -> bool {
    plan.email.clear();
    plan.domains.clear();
    plan.storage.clear();
    plan.directory.clear();
    plan.ca_file.clear();
    plan.fingerprint.clear();
    var staging = false;
    for ep in cfg.entrypoints {
        if ep.acme {
            let email = trim_ascii(cfg_str(cfg, ep.acme_email));
            let storage = cfg_str(cfg, ep.acme_storage_path);
            if email.len == 0 || ep.cert_file.len == 0 || ep.key_file.len == 0 ||
                !bytes_eq(cfg_str(cfg, ep.protocol), "http") {
                err.append("ACME requires an HTTP entrypoint with cert_file, key_file and acme_email");
                return false;
            }
            if storage.len > 0 && !acme_storage_path_valid(storage) {
                err.append("ACME acme_storage_path must be an absolute normalized directory path");
                return false;
            }
            if plan.email.len == 0 {
                staging = ep.acme_staging;
                plan.email.append(email);
                plan.storage.append(if storage.len > 0 { storage } else { "/etc/gateway/acme" });
                plan.domains.append(cfg_str(cfg, ep.acme_domains));
                if plan.domains.len == 0 && !acme_domains_from_routes(cfg, plan.domains) {
                    err.append("ACME requires DNS domains from acme_domains or Host routers");
                    return false;
                }
                if plan.domains.len > 32768 { err.append("ACME domain set is too large"); return false; }
                let _ = env("KGATEWAY_ACME_DIRECTORY", plan.directory);
                if plan.directory.len == 0 {
                    plan.directory.append(if ep.acme_staging { "https://acme-staging-v02.api.letsencrypt.org/directory" }
                        else { "https://acme-v02.api.letsencrypt.org/directory" });
                }
                if !starts_with(plan.directory, "https://") && !acme_local_http(plan.directory) {
                    err.append("ACME directory must use HTTPS or a loopback HTTP authority");
                    return false;
                }
                let _ = env("KGATEWAY_ACME_CA_FILE", plan.ca_file);
            } else {
                var domains: u8[>..] = [];
                domains.append(cfg_str(cfg, ep.acme_domains));
                if domains.len == 0 && !acme_domains_from_routes(cfg, domains) { return false; }
                if !bytes_eq(plan.email, email) || !bytes_eq(plan.domains, domains) || staging != ep.acme_staging ||
                    !bytes_eq(plan.storage, if storage.len > 0 { storage } else { "/etc/gateway/acme" }) {
                    err.append("ACME entrypoints must share email, domain set, directory and storage"); return false;
                }
            }
        }
    }
    if plan.email.len > 0 {
        var identity: u8[>..] = [];
        write_json_string(identity, plan.email);
        write_json_string(identity, plan.storage);
        write_json_string(identity, plan.domains);
        write_json_string(identity, plan.directory);
        write_json_string(identity, plan.ca_file);
        return sha256_hex(identity, plan.fingerprint);
    }
    return true;
}

fn acme_storage_path(storage: const u8[:], name: const u8[:], suffix: const u8[:] = "") -> u8[>..] {
    var path: u8[>..] = [];
    path.append(storage);
    if !ends_with(path, "/") { path.push('/'); }
    path.append(name);
    path.append(suffix);
    return path;
}

fn acme_first_domain(domains: const u8[:]) -> const u8[:] {
    let end = find_byte(domains, '\n');
    return if end >= 0 { domains[..end] } else { domains };
}

fn acme_read_certificate(storage: const u8[:], domain: const u8[:], out: AcmeCertificate&) -> i32 {
    out.cert.clear();
    out.key.clear();
    var path = acme_storage_path(storage, domain, ".json");
    var raw: u8[>..] = [];
    let rc = acme_read_state(path, 512 * 1024, raw);
    if rc < 0 { return -1; }
    if rc == 0 {
        var crt = acme_storage_path(storage, domain, ".crt");
        var key = acme_storage_path(storage, domain, ".key");
        return if stat_kind(crt, false) != 0 || stat_kind(key, false) != 0 { -1 } else { 0 };
    }
    var doc: json::Node[>..] = [];
    var dec: u8[>..] = [];
    let root, _ = json::parse(raw, doc, dec);
    let saved, saved_ok = json::as_string(json::member(root, "domain"));
    let cert, cert_ok = json::as_string(json::member(root, "cert_pem"));
    let key, key_ok = json::as_string(json::member(root, "key_pem"));
    let issued, issued_ok = json::as_i64(json::member(root, "issued_at"));
    let expires, expires_ok = json::as_i64(json::member(root, "expires_at"));
    if !saved_ok || !bytes_eq(saved, domain) || !cert_ok || !key_ok || !issued_ok || !expires_ok || issued <= 0 || expires <= issued {
        return -1;
    }
    let actual = acme_certificate_expiry(cert, key, "");
    if actual == 0 { return -1; }
    out.cert.append(cert);
    out.key.append(key);
    out.issued_at = issued;
    out.expires_at = min(expires, actual);
    return 1;
}

fn acme_save_certificate(storage: const u8[:], domain: const u8[:], cert: AcmeCertificate&) -> bool {
    var meta: u8[>..] = [];
    meta.append("{\"domain\":"); write_json_string(meta, domain);
    meta.append(",\"issued_at\":"); format(meta, cert.issued_at);
    meta.append(",\"expires_at\":"); format(meta, cert.expires_at);
    meta.append(",\"cert_pem\":"); write_json_string(meta, cert.cert);
    meta.append(",\"key_pem\":"); write_json_string(meta, cert.key);
    meta.push('}');
    var path = acme_storage_path(storage, domain, ".json");
    var crt = acme_storage_path(storage, domain, ".crt");
    var key = acme_storage_path(storage, domain, ".key");
    // Publish the authoritative bundle before the interoperability copies on first issuance.
    let first = stat_kind(path, false) == 0;
    if first && acme_write_state(path, meta) != 1 { return false; }
    if acme_write_state(crt, cert.cert) != 1 || acme_write_state(key, cert.key) != 1 { return false; }
    return first || acme_write_state(path, meta) == 1;
}

fn acme_save_certificate_set(plan: AcmePlan&, cert: AcmeCertificate&) -> bool {
    let primary = acme_first_domain(plan.domains);
    var pos = primary.len + 1;
    while pos < plan.domains.len {
        let end = find_byte(plan.domains, '\n', pos);
        if !acme_save_certificate(plan.storage, plan.domains[pos..end], cert) { return false; }
        pos = end + 1;
    }
    return acme_save_certificate(plan.storage, primary, cert);
}

fn acme_storage_prepare(path: const u8[:]) -> bool {
    var pos = 1;
    while pos <= path.len {
        var end = find_byte(path, '/', pos);
        if end < 0 { end = path.len; }
        let dir = path[..end];
        let existed = stat_kind(dir, end != path.len);
        if existed == 0 {
            if !make_dir(dir) || !chmod_private(dir) { return false; }
        } else if existed != 2 { return false; }
        if end == path.len { break; }
        pos = end + 1;
    }
    var probe: u8[>..] = [];
    if !make_private_temp_dir(path, probe) { return false; }
    return delete_dir(probe);
}

fn acme_validate_activation(plan: AcmePlan&, err: u8[>..]&) -> bool {
    if plan.email.len == 0 { return true; }
    if !acme_storage_prepare(plan.storage) {
        err.append("ACME storage path must be a writable directory");
        return false;
    }
    var account = acme_storage_path(plan.storage, "account.key");
    var der: u8[>..] = [];
    let read = acme_read_state(account, 8192, der);
    if read < 0 { err.append("ACME account key is unreadable"); return false; }
    if read > 0 {
        var xy: u8[>..] = [];
        let handle = acme_account_open(der, xy);
        if handle == 0 { err.append("ACME account key is unusable PKCS#8"); return false; }
        acme_account_close(handle);
    }
    var pos = 0;
    while pos < plan.domains.len {
        let end = find_byte(plan.domains, '\n', pos);
        var certificate = AcmeCertificate { .. };
        if acme_read_certificate(plan.storage, plan.domains[pos..end], certificate) < 0 {
            err.append("ACME stored certificate is unreadable or has an unusable key");
            return false;
        }
        pos = end + 1;
    }
    return true;
}

fn acme_validate_config_activation(cfg: GatewayConfig&, err: u8[>..]&) -> bool {
    var plan = AcmePlan { .. };
    return acme_load_plan(cfg, plan, err) && acme_validate_activation(plan, err);
}

fn acme_validate_transition(current: GatewayConfig&, candidate: GatewayConfig&, err: u8[>..]&) -> bool {
    var old = AcmePlan { .. };
    var next = AcmePlan { .. };
    if !acme_load_plan(candidate, next, err) { return false; }
    if next.email.len == 0 { return true; }
    var ignored: u8[>..] = [];
    if acme_load_plan(current, old, ignored) && bytes_eq(old.fingerprint, next.fingerprint) { return true; }
    return acme_validate_activation(next, err);
}

struct AcmeWork {
    epoch: i64 = 0,
    directory: u8[] = [],
    ca_file: u8[] = [],
    email: u8[] = [],
    storage: u8[] = [],
    domains: u8[] = [],
}

struct AcmeIssued {
    epoch: i64,
    cert: u8[],
    key: u8[],
    issued_at: i64,
    expires_at: i64,
}

root struct AcmeSession {
    key: u64 = 0,
    runtime: u64 = 0,
    epoch: i64 = 0,
    directory: const u8[:] = "",
    ca_file: const u8[:] = "",
    jwk: u8[>..] = [],
    thumbprint: u8[>..] = [],
    nonce: u8[>..] = [],
    nonce_url: u8[>..] = [],
    account_url: u8[>..] = [],
    order_url: u8[>..] = [],
    kid: u8[>..] = [],
}

fn acme_running(session: AcmeSession&) -> bool {
    return !stop_requested() && acme_challenges_epoch(session.runtime) == session.epoch;
}

fn acme_wait(session: AcmeSession&, ms: i64) -> bool {
    let until = timeout_deadline_ns(clock_ns(), ms);
    while clock_ns() < until {
        if !acme_running(session) { return false; }
        sleep_ms(min(100, max(1, (until - clock_ns()) / 1000000)) as! i32);
    }
    return acme_running(session);
}

fn acme_allowed_url(session: AcmeSession&, url: const u8[:]) -> bool {
    if url.len == 0 || url.len > 4096 { return false; }
    for byte in url { if byte <= 32 || byte >= 127 || byte == '#' { return false; } }
    return starts_with(url, "https://") || (acme_local_http(session.directory) && acme_local_http(url));
}

fn acme_http(
    session: AcmeSession&, method: const u8[:], url: const u8[:], body: const u8[:], response: HttpMessage&,
) -> bool {
    if !acme_running(session) || !acme_allowed_url(session, url) { return false; }
    let headers = if bytes_eq(method, "POST") { "Content-Type: application/jose+json\r\n" } else { "" };
    if !http_client_request_timeout(method, url, headers, body, session.ca_file, "", "", 5000, response,
        "", 512 * 1024, false, true) { return false; }
    let nonce, has_nonce = msg_header(response, "Replay-Nonce");
    if has_nonce && nonce.len <= 256 {
        session.nonce.clear();
        session.nonce.append(nonce);
    }
    return acme_running(session);
}

fn acme_make_jwk(session: AcmeSession&, xy: const u8[:]) -> bool {
    if xy.len != 64 { return false; }
    session.jwk.append("{\"crv\":\"P-256\",\"kty\":\"EC\",\"x\":\"");
    b64url_encode(xy[..32], session.jwk);
    session.jwk.append("\",\"y\":\"");
    b64url_encode(xy[32..], session.jwk);
    session.jwk.append("\"}");
    var digest: u8[>..] = [];
    if !sha256_raw(session.jwk, digest) { return false; }
    b64url_encode(digest, session.thumbprint);
    return true;
}

fn acme_jws(session: AcmeSession&, url: const u8[:], payload: const u8[:], out: u8[>..]&) -> bool {
    var protected: u8[>..] = [];
    protected.append("{\"alg\":\"ES256\",\"nonce\":"); write_json_string(protected, session.nonce);
    protected.append(",\"url\":"); write_json_string(protected, url);
    if session.kid.len == 0 {
        protected.append(",\"jwk\":"); protected.append(session.jwk);
    } else {
        protected.append(",\"kid\":"); write_json_string(protected, session.kid);
    }
    protected.push('}');
    var signing: u8[>..] = [];
    b64url_encode(protected, signing);
    let separator = signing.len;
    signing.push('.');
    b64url_encode(payload, signing);
    var signature: u8[>..] = [];
    if !acme_account_sign(session.key, signing, signature) { return false; }
    out.append("{\"protected\":\""); out.append(signing[..separator]);
    out.append("\",\"payload\":\""); out.append(signing[separator + 1..]);
    out.append("\",\"signature\":\""); b64url_encode(signature, out);
    out.append("\"}");
    return true;
}

fn acme_bad_nonce(response: HttpMessage&) -> bool {
    if response.status_code != 400 { return false; }
    var doc: json::Node[>..] = [];
    var decoded: u8[>..] = [];
    let root, _ = json::parse(msg_str(response, response.body), doc, decoded);
    let problem, _ = json::as_string(json::member(root, "type"));
    return bytes_eq(problem, "urn:ietf:params:acme:error:badNonce");
}

fn acme_signed_post(session: AcmeSession&, url: const u8[:], payload: const u8[:], response: HttpMessage&) -> bool {
    for _ in 3 {
        if session.nonce.len == 0 {
            var nonce_reply = HttpMessage { .. };
            if !acme_http(session, "HEAD", session.nonce_url, "", nonce_reply) || session.nonce.len == 0 ||
                nonce_reply.status_code < 200 || nonce_reply.status_code >= 300 { return false; }
        }
        var envelope: u8[>..] = [];
        if !acme_jws(session, url, payload, envelope) { return false; }
        session.nonce.clear();
        if !acme_http(session, "POST", url, envelope, response) { return false; }
        if !acme_bad_nonce(response) { return response.status_code >= 200 && response.status_code < 300; }
    }
    return false;
}

fn acme_fetch_directory(session: AcmeSession&) -> bool {
    var response = HttpMessage { .. };
    if !acme_http(session, "GET", session.directory, "", response) || response.status_code != 200 { return false; }
    var doc: json::Node[>..] = [];
    var decoded: u8[>..] = [];
    let root, _ = json::parse(msg_str(response, response.body), doc, decoded);
    let nonce, _ = json::as_string(json::member(root, "newNonce"));
    let account, _ = json::as_string(json::member(root, "newAccount"));
    let order, _ = json::as_string(json::member(root, "newOrder"));
    if !acme_allowed_url(session, nonce) || !acme_allowed_url(session, account) || !acme_allowed_url(session, order) { return false; }
    session.nonce_url.append(nonce);
    session.account_url.append(account);
    session.order_url.append(order);
    return true;
}

fn acme_register_account(session: AcmeSession&, email: const u8[:]) -> bool {
    var contact: u8[>..] = [];
    if !starts_with(email, "mailto:") { contact.append("mailto:"); }
    contact.append(email);
    var body: u8[>..] = [];
    body.append("{\"termsOfServiceAgreed\":true,\"contact\":[");
    write_json_string(body, contact);
    body.append("]}");
    var response = HttpMessage { .. };
    if !acme_signed_post(session, session.account_url, body, response) { return false; }
    let kid, _ = msg_header(response, "Location");
    if !acme_allowed_url(session, kid) { return false; }
    session.kid.append(kid);
    return true;
}

fn acme_poll(session: AcmeSession&, url: const u8[:], ready: const u8[:], response: HttpMessage&) -> bool {
    let timeout = timeout_deadline_ns(clock_ns(), 120000);
    while clock_ns() < timeout {
        if !acme_signed_post(session, url, "", response) { return false; }
        var doc: json::Node[>..] = [];
        var decoded: u8[>..] = [];
        let root, _ = json::parse(msg_str(response, response.body), doc, decoded);
        let status, _ = json::as_string(json::member(root, "status"));
        if bytes_eq(status, ready) { return true; }
        if !bytes_eq(status, "pending") && !bytes_eq(status, "processing") &&
            !(bytes_eq(status, "ready") && bytes_eq(ready, "valid")) { return false; }
        let retry, _ = msg_header(response, "Retry-After");
        let delay, valid = parse_uint(trim_ascii(retry));
        let ms = if valid { (min(delay, 30) as! i64) * 1000 } else { 1000 };
        if !acme_wait(session, max(200, ms)) { return false; }
    }
    return false;
}

fn acme_token_valid(token: const u8[:]) -> bool {
    if token.len == 0 || token.len > 256 { return false; }
    for byte in token { if !is_ascii_alnum(byte) && byte != '-' && byte != '_' { return false; } }
    return true;
}

fn acme_find_challenge(response: HttpMessage&, token: u8[>..]&, endpoint: u8[>..]&) -> i32 {
    var doc: json::Node[>..] = [];
    var decoded: u8[>..] = [];
    let root, _ = json::parse(msg_str(response, response.body), doc, decoded);
    let status, _ = json::as_string(json::member(root, "status"));
    if bytes_eq(status, "valid") { return 1; }
    if !bytes_eq(status, "pending") { return -1; }
    let challenges = json::member(root, "challenges");
    if !challenges { return -1; }
    var elem = challenges.first;
    while elem {
        let kind, _ = json::as_string(json::member(elem, "type"));
        if bytes_eq(kind, "http-01") {
            let value, _ = json::as_string(json::member(elem, "token"));
            let address, _ = json::as_string(json::member(elem, "url"));
            if !acme_token_valid(value) { return -1; }
            token.append(value);
            endpoint.append(address);
            return 0;
        }
        elem .= elem.next;
    }
    return -1;
}

fn acme_authorize(session: AcmeSession&, url: const u8[:]) -> bool {
    var response = HttpMessage { .. };
    if !acme_signed_post(session, url, "", response) { return false; }
    var token: u8[>..] = [];
    var endpoint: u8[>..] = [];
    let state = acme_find_challenge(response, token, endpoint);
    if state != 0 { return state == 1; }
    var auth: u8[>..] = [];
    auth.append(token); auth.push('.'); auth.append(session.thumbprint);
    if !acme_challenge_set(session.runtime, session.epoch, token, auth) { return false; }
    defer { let _ = acme_challenge_set(session.runtime, session.epoch, "", ""); }
    return acme_signed_post(session, endpoint, "{}", response) && acme_poll(session, url, "valid", response);
}

fn acme_order_details(order: HttpMessage&, finalize: u8[>..]&, auth_urls: u8[>..]&) -> bool {
    var doc: json::Node[>..] = [];
    var decoded: u8[>..] = [];
    let root, _ = json::parse(msg_str(order, order.body), doc, decoded);
    let final_url, _ = json::as_string(json::member(root, "finalize"));
    let auths = json::member(root, "authorizations");
    if !auths || final_url.len == 0 { return false; }
    finalize.append(final_url);
    var elem = auths.first;
    while elem {
        let auth, _ = json::as_string(elem);
        if auth.len == 0 || find_byte(auth, '\n') >= 0 { return false; }
        auth_urls.append(auth);
        auth_urls.push('\n');
        elem .= elem.next;
    }
    return true;
}

fn acme_issue_order(session: AcmeSession&, domains: const u8[:], cert: AcmeCertificate&) -> bool {
    var body: u8[>..] = [];
    body.append("{\"identifiers\":[");
    var pos = 0;
    while pos < domains.len {
        let end = find_byte(domains, '\n', pos);
        if end < 0 { return false; }
        if pos > 0 { body.push(','); }
        body.append("{\"type\":\"dns\",\"value\":");
        write_json_string(body, domains[pos..end]);
        body.push('}');
        pos = end + 1;
    }
    body.append("]}");
    var order = HttpMessage { .. };
    if !acme_signed_post(session, session.order_url, body, order) || order.status_code != 201 { return false; }
    let order_location, _ = msg_header(order, "Location");
    var final_url: u8[>..] = [];
    var auth_urls: u8[>..] = [];
    if !acme_order_details(order, final_url, auth_urls) || !acme_allowed_url(session, order_location) ||
        !acme_allowed_url(session, final_url) { return false; }
    pos = 0;
    while pos < auth_urls.len {
        let end = find_byte(auth_urls, '\n', pos);
        if !acme_authorize(session, auth_urls[pos..end]) { return false; }
        pos = end + 1;
    }
    var final_reply = HttpMessage { .. };
    if !acme_poll(session, order_location, "ready", final_reply) { return false; }
    var csr: u8[>..] = [];
    if !acme_csr(domains, csr, cert.key) { return false; }
    body.clear();
    body.append("{\"csr\":\""); b64url_encode(csr, body); body.append("\"}");
    if !acme_signed_post(session, final_url, body, final_reply) ||
        !acme_poll(session, order_location, "valid", final_reply) { return false; }
    var final_doc: json::Node[>..] = [];
    var final_decoded: u8[>..] = [];
    let final_root, _ = json::parse(msg_str(final_reply, final_reply.body), final_doc, final_decoded);
    let url, _ = json::as_string(json::member(final_root, "certificate"));
    var cert_url: u8[>..] = [];
    cert_url.append(url);
    var pem_reply = HttpMessage { .. };
    if !acme_signed_post(session, cert_url, "", pem_reply) { return false; }
    cert.cert.append(msg_str(pem_reply, pem_reply.body));
    cert.expires_at = acme_certificate_expiry(cert.cert, cert.key, domains);
    cert.issued_at = now_unix_us() / 1000000;
    return cert.expires_at > cert.issued_at;
}

fn acme_read_or_create_account(storage: const u8[:], der: u8[>..]&) -> bool {
    var path = acme_storage_path(storage, "account.key");
    let read = acme_read_state(path, 8192, der);
    if read != 0 { return read == 1; }
    var staging: u8[>..] = [];
    if !make_private_temp_dir(storage, staging) { return false; }
    defer { let _ = delete_dir(staging); }
    var pending = acme_storage_path(staging, "account.key");
    defer { let _ = delete_file(pending); }
    if !acme_account_keygen(der) || write_private_state(pending, der) != 1 { return false; }
    if hard_link(pending, path) { return sync_path(storage); }
    der.clear();
    return acme_read_state(path, 8192, der) == 1;
}

fn acme_issue(work: AcmePlan&, epoch: i64, runtime: u64, cert: AcmeCertificate&) -> bool {
    var der: u8[>..] = [];
    if !acme_read_or_create_account(work.storage, der) { return false; }
    var xy: u8[>..] = [];
    let key = acme_account_open(der, xy);
    if key == 0 { return false; }
    defer acme_account_close(key);
    var session = AcmeSession { key: key, runtime: runtime, epoch: epoch, directory: work.directory, ca_file: work.ca_file, .. };
    return acme_make_jwk(session, xy) && acme_fetch_directory(session) &&
        acme_register_account(session, work.email) && acme_issue_order(session, work.domains, cert);
}

thread_fn acme_worker(runtime: u64) {
    defer tls_thread_stop();
    var work = AcmePlan { .. };
    var epoch: i64 = 0;
    var due: i64 = 0;
    while !stop_requested() {
        loop {
            let next, ok = qpoll<AcmeWork>();
            if !ok { break; }
            epoch = next.epoch;
            work.directory.clear(); work.directory.append(next.directory);
            work.ca_file.clear(); work.ca_file.append(next.ca_file);
            work.email.clear(); work.email.append(next.email);
            work.storage.clear(); work.storage.append(next.storage);
            work.domains.clear(); work.domains.append(next.domains);
            due = 0;
        }
        if epoch > 0 && epoch == acme_challenges_epoch(runtime) && clock_ns() >= due {
            var stored = AcmeCertificate { .. };
            let read = acme_read_certificate(work.storage, acme_first_domain(work.domains), stored);
            let now = now_unix_us() / 1000000;
            let fresh = read > 0 && stored.expires_at - now > ACME_RENEW_BEFORE_SEC &&
                acme_certificate_expiry(stored.cert, stored.key, work.domains) > now;
            if fresh {
                let later = min(12 * 3600000, (stored.expires_at - now - ACME_RENEW_BEFORE_SEC) * 1000);
                due = timeout_deadline_ns(clock_ns(), later);
            } else {
                var issued = AcmeCertificate { .. };
                if read >= 0 && acme_issue(work, epoch, runtime, issued) && epoch == acme_challenges_epoch(runtime) {
                    let _ = qput(AcmeIssued { epoch: epoch, cert: copy(issued.cert), key: copy(issued.key),
                        issued_at: issued.issued_at, expires_at: issued.expires_at });
                    due = timeout_deadline_ns(clock_ns(), 12 * 3600000);
                } else {
                    if epoch == acme_challenges_epoch(runtime) { write_stderr("kgateway: ACME issuance failed; retry scheduled\n"); }
                    due = timeout_deadline_ns(clock_ns(), 60000);
                }
            }
        }
        sleep_ms(150);
    }
}

fn acme_schedule(plan: AcmePlan&, runtime: u64, epoch: i64) {
    acme_challenges_reset(runtime, if plan.email.len > 0 { epoch } else { 0 });
    let _ = qput(AcmeWork {
        epoch: if plan.email.len > 0 { epoch } else { 0 },
        directory: copy(plan.directory), ca_file: copy(plan.ca_file), email: copy(plan.email), storage: copy(plan.storage),
        domains: copy(plan.domains),
    });
}
