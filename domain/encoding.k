namespace kgateway;

import std;
import time;

// Gateway timestamps use Unix microseconds. Keep the strict T separator
// and seconds 00..59, then truncate fractional digits beyond microseconds.
fn parse_rfc3339(text: const u8[:], out_us: i64&) -> bool {
    if text.len < 20 || (text[10] != 'T' && text[10] != 't') || text[17] > '5' { return false; }
    var seconds: i64 = 0;
    if !time::parse_rfc3339(text,seconds) { return false; }
    var micros: i64 = 0;
    if text[19] == '.' {
        var scale: i64 = 100000;
        var i: i64 = 20;
        while i < text.len && scale > 0 && text[i] >= '0' && text[i] <= '9' {
            micros += (text[i]-'0') * scale;
            scale /= 10;
            i++;
        }
    }
    out_us = seconds*1000000 + micros;
    return true;
}

let HEX_LOWER: const u8[:] = "0123456789abcdef";
let B64_STD: const u8[:] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
let B64_URL: const u8[:] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
let BECH32_CHARSET: const u8[:] = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";

fn bytes_eq(a: const u8[:], b: const u8[:]) -> bool {
    if a.len != b.len { return false; }
    for i in a.len {
        if a[i] != b[i] { return false; }
    }
    return true;
}

fn ascii_eq_ignore_case(a: const u8[:], b: const u8[:]) -> bool {
    if a.len != b.len { return false; }
    for i in a.len {
        var ca = a[i];
        var cb = b[i];
        if ca >= 'A' && ca <= 'Z' { ca += 32; }
        if cb >= 'A' && cb <= 'Z' { cb += 32; }
        if ca != cb { return false; }
    }
    return true;
}

fn starts_with(s: const u8[:], prefix: const u8[:]) -> bool {
    if s.len < prefix.len { return false; }
    return bytes_eq(s[..prefix.len], prefix);
}

fn ends_with(s: const u8[:], suffix: const u8[:]) -> bool {
    if s.len < suffix.len { return false; }
    return bytes_eq(s[(s.len - suffix.len)..], suffix);
}

fn find_byte(s: const u8[:], target: u8, from: i64 = 0) -> i64 {
    var i = from;
    while i < s.len {
        if s[i] == target { return i; }
        i++;
    }
    return -1;
}

fn find_bytes(haystack: const u8[:], needle: const u8[:], from: i64 = 0) -> i64 {
    if needle.len == 0 { return from; }
    if haystack.len < needle.len { return -1; }
    let limit = haystack.len - needle.len;
    var i = from;
    while i <= limit {
        if bytes_eq(haystack[i..i + needle.len], needle) { return i; }
        i++;
    }
    return -1;
}

fn trim_ascii(s: const u8[:]) -> const u8[:] {
    var start: i64 = 0;
    var end = s.len;
    while start < end && (s[start] == ' ' || s[start] == '\t' || s[start] == '\r' || s[start] == '\n') {
        start++;
    }
    while end > start && (s[end - 1] == ' ' || s[end - 1] == '\t' || s[end - 1] == '\r' || s[end - 1] == '\n') {
        end--;
    }
    return s[start..end];
}

fn to_ascii_lower(s: const u8[:], out: u8[>..]&) {
    for i in s.len {
        let c = s[i];
        out.push(if c >= 'A' && c <= 'Z' { c + 32 } else { c });
    }
}

fn to_ascii_upper(s: const u8[:], out: u8[>..]&) {
    for i in s.len {
        let c = s[i];
        out.push(if c >= 'a' && c <= 'z' { c - 32 } else { c });
    }
}

fn hex_nibble(c: u8) -> i32 {
    if c >= '0' && c <= '9' { return (c - '0') as i32; }
    if c >= 'a' && c <= 'f' { return 10 + ((c - 'a') as i32); }
    if c >= 'A' && c <= 'F' { return 10 + ((c - 'A') as i32); }
    return -1;
}

fn hex_encode(src: const u8[:], out: u8[>..]&) {
    for i in src.len {
        let b = src[i];
        out.push(HEX_LOWER[(b >> 4) & 0x0F]);
        out.push(HEX_LOWER[b & 0x0F]);
    }
}

fn hex_decode(src: const u8[:], out: u8[>..]&) -> bool {
    if (src.len % 2) != 0 { return false; }
    var i: i64 = 0;
    while i < src.len {
        let hi = hex_nibble(src[i]);
        let lo = hex_nibble(src[i + 1]);
        if hi < 0 || lo < 0 { return false; }
        out.push(((hi << 4) | lo) as! u8);
        i += 2;
    }
    return true;
}

fn b64_encode_impl(src: const u8[:], alphabet: const u8[:], with_pad: bool, out: u8[>..]&) {
    var i: i64 = 0;
    while i + 3 <= src.len {
        let n = ((src[i] as u32) << 16) | ((src[i + 1] as u32) << 8) | src[i + 2];
        out.push(alphabet[(n >> 18) & 63]);
        out.push(alphabet[(n >> 12) & 63]);
        out.push(alphabet[(n >> 6) & 63]);
        out.push(alphabet[n & 63]);
        i += 3;
    }
    let rem = src.len - i;
    if rem == 1 {
        let n = (src[i] as u32) << 16;
        out.push(alphabet[(n >> 18) & 63]);
        out.push(alphabet[(n >> 12) & 63]);
        if with_pad {
            out.push('=');
            out.push('=');
        }
    } else if rem == 2 {
        let n = ((src[i] as u32) << 16) | ((src[i + 1] as u32) << 8);
        out.push(alphabet[(n >> 18) & 63]);
        out.push(alphabet[(n >> 12) & 63]);
        out.push(alphabet[(n >> 6) & 63]);
        if with_pad {
            out.push('=');
        }
    }
}

fn b64_encode(src: const u8[:], out: u8[>..]&) {
    b64_encode_impl(src, B64_STD, true, out);
}

fn b64_nopad_encode(src: const u8[:], out: u8[>..]&) {
    b64_encode_impl(src, B64_STD, false, out);
}

fn b64url_encode(src: const u8[:], out: u8[>..]&) {
    b64_encode_impl(src, B64_URL, false, out);
}

fn b64_char_val(c: u8) -> i32 {
    if c >= 'A' && c <= 'Z' { return (c - 'A') as i32; }
    if c >= 'a' && c <= 'z' { return 26 + ((c - 'a') as i32); }
    if c >= '0' && c <= '9' { return 52 + ((c - '0') as i32); }
    if c == '+' || c == '-' { return 62; }
    if c == '/' || c == '_' { return 63; }
    return -1;
}

fn b64_decode(src: const u8[:], out: u8[>..]&) -> bool {
    var acc: u32 = 0;
    var bits: i32 = 0;
    var i: i64 = 0;
    while i < src.len {
        let c = src[i];
        if c == '=' {
            i++;
            continue;
        }
        if c == '\r' || c == '\n' || c == ' ' {
            i++;
            continue;
        }
        let v = b64_char_val(c);
        if v < 0 { return false; }
        acc = (acc << 6) | (v as u32);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xFF) as! u8);
        }
        i++;
    }
    return true;
}

fn b64url_decode(src: const u8[:], out: u8[>..]&) -> bool {
    var acc: u32 = 0;
    var bits: i32 = 0;
    for i in src.len {
        let c = src[i];
        if c == '=' { return false; }
        if c == '+' || c == '/' { return false; }
        let v = b64_char_val(c);
        if v < 0 { return false; }
        acc = (acc << 6) | (v as u32);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xFF) as! u8);
        }
    }
    if bits >= 6 { return false; }
    if bits > 0 && ((acc & ((1 << bits) - 1)) != 0) { return false; }
    return true;
}

fn bech32_polymod_step(chk: u32, v: u8) -> u32 {
    let top = chk >> 25;
    var c = ((chk & 0x1FFFFFF) << 5) ^ v;
    if (top & 1) != 0 { c ^= 0x3b6a57b2; }
    if (top & 2) != 0 { c ^= 0x26508e6d; }
    if (top & 4) != 0 { c ^= 0x1ea119fa; }
    if (top & 8) != 0 { c ^= 0x3d4233dd; }
    if (top & 16) != 0 { c ^= 0x2a1462b3; }
    return c;
}

fn bech32_hrp_expand_chk(hrp_lower: const u8[:]) -> u32 {
    var chk: u32 = 1;
    for i in hrp_lower.len {
        chk = bech32_polymod_step(chk, hrp_lower[i] >> 5);
    }
    chk = bech32_polymod_step(chk, 0);
    for i in hrp_lower.len {
        chk = bech32_polymod_step(chk, hrp_lower[i] & 31);
    }
    return chk;
}

fn bech32_val(c: u8) -> i32 {
    var lc = c;
    if lc >= 'A' && lc <= 'Z' { lc += 32; }
    for i in BECH32_CHARSET.len {
        if BECH32_CHARSET[i] == lc { return i as i32; }
    }
    return -1;
}

fn convert_bits(data: const u8[:], frombits: i32, tobits: i32, with_pad: bool, out: u8[>..]&) -> bool {
    var acc: u32 = 0;
    var bits: i32 = 0;
    let maxv: u32 = (1 << tobits) - 1;
    let max_acc: u32 = (1 << (frombits + tobits - 1)) - 1;
    for i in data.len {
        let value = data[i] as u32;
        if (value >> frombits) != 0 { return false; }
        acc = ((acc << frombits) | value) & max_acc;
        bits += frombits;
        while bits >= tobits {
            bits -= tobits;
            out.push(((acc >> bits) & maxv) as! u8);
        }
    }
    if with_pad {
        if bits > 0 {
            out.push(((acc << (tobits - bits)) & maxv) as! u8);
        }
    } else if bits >= frombits || ((acc << (tobits - bits)) & maxv) != 0 {
        return false;
    }
    return true;
}

fn bech32_encode(hrp: const u8[:], payload: const u8[:], uppercase: bool, out: u8[>..]&) -> bool {
    if hrp.len == 0 || hrp.len > 83 { return false; }
    var hrp_lower: u8[>..] = [];
    to_ascii_lower(hrp, hrp_lower);
    var words: u8[>..] = [];
    if !convert_bits(payload, 8, 5, true, words) { return false; }

    var chk = bech32_hrp_expand_chk(hrp_lower);
    for i in words.len {
        chk = bech32_polymod_step(chk, words[i]);
    }
    for _ in 6 {
        chk = bech32_polymod_step(chk, 0);
    }
    chk ^= 1;

    var raw: u8[>..] = [];
    raw.append(hrp_lower);
    raw.push('1');
    for i in words.len {
        raw.push(BECH32_CHARSET[words[i]]);
    }
    for i in 6 {
        let v = (chk >> (5 * (5 - i))) & 31;
        raw.push(BECH32_CHARSET[v]);
    }
    if uppercase {
        to_ascii_upper(raw, out);
    } else {
        out.append(raw);
    }
    return true;
}

fn bech32_decode(encoded: const u8[:], expect_hrp: const u8[:], require_upper: bool, require_lower: bool, out_payload: u8[>..]&) -> bool {
    if encoded.len < 8 || encoded.len > 1024 { return false; }
    var has_lower = false;
    var has_upper = false;
    var sep: i64 = -1;
    for i in encoded.len {
        let c = encoded[i];
        if c < 33 || c > 126 { return false; }
        if c >= 'a' && c <= 'z' { has_lower = true; }
        if c >= 'A' && c <= 'Z' { has_upper = true; }
        if c == '1' { sep = i; }
    }
    if has_lower && has_upper { return false; }
    if require_upper && has_lower { return false; }
    if require_lower && has_upper { return false; }
    if sep < 1 || sep + 7 > encoded.len { return false; }

    let hrp_slice = encoded[..sep];
    if !ascii_eq_ignore_case(hrp_slice, expect_hrp) { return false; }
    var hrp_lower: u8[>..] = [];
    to_ascii_lower(hrp_slice, hrp_lower);

    var words: u8[>..] = [];
    var chk = bech32_hrp_expand_chk(hrp_lower);
    for i in (sep + 1)..encoded.len {
        let d = bech32_val(encoded[i]);
        if d < 0 { return false; }
        chk = bech32_polymod_step(chk, d as! u8);
        words.push(d as! u8);
    }
    if chk != 1 { return false; }
    if words.len < 6 { return false; }
    return convert_bits(words[..(words.len - 6)], 5, 8, false, out_payload);
}

fn url_decode(src: const u8[:], plus_as_space: bool, out: u8[>..]&) -> bool {
    var i: i64 = 0;
    while i < src.len {
        let c = src[i];
        if plus_as_space && c == '+' {
            out.push(' ');
            i++;
        } else if c == '%' {
            if i + 2 >= src.len { return false; }
            let hi = hex_nibble(src[i + 1]);
            let lo = hex_nibble(src[i + 2]);
            if hi < 0 || lo < 0 { return false; }
            out.push(((hi << 4) | lo) as! u8);
            i += 3;
        } else {
            out.push(c);
            i++;
        }
    }
    return true;
}
