namespace kgateway;

import std;
import net;

// Parses redis://[user:pass@]host[:port][/db].
fn parse_redis_url(url: const u8[:], out_host: u8[>..]&, out_port: i32&, out_pass: u8[>..]&, out_db: i64&) -> bool {
    var user: u8[>..] = [];
    return parse_redis_endpoint(url, out_host, out_port, user, out_pass, out_db);
}

fn parse_redis_endpoint(
    url: const u8[:],
    out_host: u8[>..]&,
    out_port: i32&,
    out_user: u8[>..]&,
    out_pass: u8[>..]&,
    out_db: i64&,
) -> bool {
    out_host.clear();
    out_user.clear();
    out_pass.clear();
    out_port = 6379;
    out_db = 0;

    var rest: const u8[:] = url;
    if starts_with(url, "redis://") {
        rest = url[8..];
    } else {
        return false;
    }

    let slash = find_byte(rest, '/');
    let auth_host = if slash >= 0 { rest[..slash] } else { rest };
    if slash >= 0 && slash + 1 < rest.len {
        let db_s = trim_ascii(rest[slash + 1..]);
        let dbv, ok = parse_i64_slice(db_s);
        if !ok || dbv < 0 { return false; }
        out_db = dbv;
    }

    let at = find_byte(auth_host, '@');
    var host_port = auth_host;
    if at >= 0 {
        let auth = auth_host[..at];
        let colon = find_byte(auth, ':');
        if colon >= 0 {
            out_user.append(auth[..colon]);
            out_pass.append(auth[colon + 1..]);
        } else {
            out_pass.append(auth);
        }
        host_port = auth_host[at + 1..];
    }

    let hp_colon = find_byte(host_port, ':');
    if hp_colon >= 0 {
        out_host.append(host_port[..hp_colon]);
        let pv, pok = parse_i64_slice(host_port[hp_colon + 1..]);
        if !pok || pv <= 0 || pv > 65535 { return false; }
        out_port = pv as! i32;
    } else {
        out_host.append(host_port);
    }
    return out_host.len > 0;
}

fn resp_append_bulk(buf: u8[>..]&, s: const u8[:]) {
    buf.push('$');
    format(buf, s.len);
    buf.append("\r\n");
    buf.append(s);
    buf.append("\r\n");
}

fn resp_read_line(t: Transport, buf: u8[>..]&, off: i64&, out_line: u8[>..]&) -> bool {
    out_line.clear();
    loop {
        let crlf = find_bytes(buf, "\r\n", off);
        if crlf >= off {
            out_line.append(buf[off..crlf]);
            off = crlf + 2;
            return true;
        }
        if buf.len > 65536 { return false; }
        let n = transport_read(t, buf, 4096);
        if n <= 0 { return false; }
    }
}

// Atomic Lua token bucket identical to Rust kgateway `TOKEN_BUCKET_LUA`.
fn redis_append_token_bucket_lua(out: u8[>..]&) {
    out.append("local key = KEYS[1]\n");
    out.append("local rate = tonumber(ARGV[1])\n");
    out.append("local burst = tonumber(ARGV[2])\n");
    out.append("local now = tonumber(ARGV[3])\n");
    out.append("local data = redis.call('HMGET', key, 'tokens', 'last_refill')\n");
    out.append("local tokens = tonumber(data[1])\n");
    out.append("local last_refill = tonumber(data[2])\n");
    out.append("if tokens == nil then\n");
    out.append("    tokens = burst\n");
    out.append("    last_refill = now\n");
    out.append("end\n");
    out.append("local elapsed = math.max(0, now - last_refill)\n");
    out.append("tokens = math.min(burst, tokens + elapsed * rate)\n");
    out.append("if tokens >= 1 then\n");
    out.append("    tokens = tokens - 1\n");
    out.append("    redis.call('HMSET', key, 'tokens', tokens, 'last_refill', now)\n");
    out.append("    redis.call('EXPIRE', key, math.ceil(burst / rate) + 10)\n");
    out.append("    return 1\n");
    out.append("else\n");
    out.append("    redis.call('HMSET', key, 'tokens', tokens, 'last_refill', now)\n");
    out.append("    redis.call('EXPIRE', key, math.ceil(burst / rate) + 10)\n");
    out.append("    return 0\n");
    out.append("end\n");
}

// Returns HTTP-style decision:
//   200 -> allowed
//   429 -> rate limit exceeded
//   503 -> Redis unavailable & fail_open == false
fn redis_rate_limit_check(
    redis_url: const u8[:],
    key_prefix: const u8[:],
    router: const u8[:],
    client_ip: const u8[:],
    rate: i64,
    burst: i64,
    now_us: i64,
    fail_open: bool,
) -> i32 {
    if rate <= 0 || burst < 0 || client_ip.len == 0 { return 503; }
    let eff_burst = if burst > 0 { burst } else { rate };
    var host: u8[>..] = [];
    var pass: u8[>..] = [];
    var port: i32 = 6379;
    var db_num: i64 = 0;
    var user: u8[>..] = [];
    if !parse_redis_endpoint(redis_url, host, port, user, pass, db_num) {
        return if fail_open { 200 } else { 503 };
    }

    let fd = net_connect_tcp(host, port, 1500);
    if fd <= 0 {
        return if fail_open { 200 } else { 503 };
    }
    let _ = net_set_timeout(fd, 1500, 1500);
    let t = Transport { net_fd: fd, tls_ssl: 0 };
    defer transport_close(t);

    var rbuf: u8[>..] = [];
    var roff: i64 = 0;
    var rline: u8[>..] = [];

    if user.len > 0 || pass.len > 0 {
        var acmd: u8[>..] = [];
        acmd.append(if user.len > 0 { "*3\r\n" } else { "*2\r\n" });
        resp_append_bulk(acmd, "AUTH");
        if user.len > 0 { resp_append_bulk(acmd, user); }
        resp_append_bulk(acmd, pass);
        if !transport_write_all(t, acmd) || !resp_read_line(t, rbuf, roff, rline) || rline.len == 0 || rline[0] == '-' {
            return if fail_open { 200 } else { 503 };
        }
    }

    if db_num > 0 {
        var db_str: u8[>..] = [];
        format(db_str, db_num);
        var scmd: u8[>..] = [];
        scmd.append("*2\r\n");
        resp_append_bulk(scmd, "SELECT");
        resp_append_bulk(scmd, db_str);
        if !transport_write_all(t, scmd) || !resp_read_line(t, rbuf, roff, rline) || rline.len == 0 || rline[0] == '-' {
            return if fail_open { 200 } else { 503 };
        }
    }

    var lua: u8[>..] = [];
    redis_append_token_bucket_lua(lua);

    var rkey: u8[>..] = [];
    if key_prefix.len > 0 {
        rkey.append(key_prefix);
    } else {
        rkey.append("a3s:ratelimit:");
    }
    rkey.append(router);
    rkey.push(':');
    rkey.append(client_ip);

    var rate_s: u8[>..] = [];
    var burst_s: u8[>..] = [];
    var now_s: u8[>..] = [];
    format(rate_s, rate);
    format(burst_s, eff_burst);
    // Redis stores seconds as a Lua number. Preserve fractional refill
    // credit when Rust and K alternate requests in the same second.
    format(now_s, now_us / 1000000);
    now_s.push('.');
    var fraction: u8[>..] = [];
    format(fraction, 1000000 + now_us % 1000000);
    now_s.append(fraction[1..]);

    var ecmd: u8[>..] = [];
    ecmd.append("*7\r\n");
    resp_append_bulk(ecmd, "EVAL");
    resp_append_bulk(ecmd, lua);
    resp_append_bulk(ecmd, "1");
    resp_append_bulk(ecmd, rkey);
    resp_append_bulk(ecmd, rate_s);
    resp_append_bulk(ecmd, burst_s);
    resp_append_bulk(ecmd, now_s);

    if !transport_write_all(t, ecmd) || !resp_read_line(t, rbuf, roff, rline) {
        return if fail_open { 200 } else { 503 };
    }
    if rline.len < 2 || rline[0] != ':' {
        return if fail_open { 200 } else { 503 };
    }
    let val, vok = parse_i64_slice(rline[1..]);
    if !vok {
        return if fail_open { 200 } else { 503 };
    }
    return if val == 1 { 200 } else { 429 };
}
