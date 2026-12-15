namespace kgateway;

import std;
import os;

let AGE_VERSION_LINE: const u8[:] = "age-encryption.org/v1\n";
let AGE_X25519_INFO: const u8[:] = "age-encryption.org/v1/X25519";
let AGE_CHUNK_SIZE: i64 = 65536;
let AGE_TAG_SIZE: i64 = 16;

fn is_all_zero_32(b: const u8[:]) -> bool {
    if b.len != 32 { return true; }
    var acc: u8 = 0;
    for i in 32 { acc |= b[i]; }
    return acc == 0;
}

fn age_make_chunk_nonce(counter: u64, is_final: bool, out_12: u8[12]&) {
    for i in 8 {
        out_12[10 - i] = ((counter >> (8 * i)) & 0xFF) as! u8;
    }
    out_12[11] = if is_final { 1 } else { 0 };
}

fn age_wrap_recipient(
    recipient_str: const u8[:], file_key: const u8[:], header: u8[>..]&, out_err: u8[>..]&,
) -> bool {
    var rec_pub: u8[>..] = [];
    if !bech32_decode(recipient_str, "age", false, true, rec_pub) || rec_pub.len != 32 {
        out_err.append("invalid age recipient");
        return false;
    }

    var eph_sec: u8[>..] = [];
    var eph_pub: u8[>..] = [];
    if !x25519_keygen(eph_sec, eph_pub) {
        out_err.append("age rng/keygen failed");
        return false;
    }
    var shared: u8[>..] = [];
    if !x25519_dh(eph_sec, rec_pub, shared) || is_all_zero_32(shared) {
        out_err.append("invalid X25519 shared secret");
        return false;
    }

    var salt: u8[>..] = [];
    salt.append(eph_pub);
    salt.append(rec_pub);
    var wrap_key: u8[>..] = [];
    if !hkdf_sha256_32(shared, salt, AGE_X25519_INFO, wrap_key) {
        out_err.append("hkdf failed");
        return false;
    }
    let zero_nonce: u8[12] = [0; 12];
    var wrapped_fk: u8[>..] = [];
    if !chacha20_poly1305_seal(wrap_key, zero_nonce, file_key, wrapped_fk) {
        out_err.append("failed wrapping file key");
        return false;
    }

    var eph_b64: u8[>..] = [];
    var wrap_b64: u8[>..] = [];
    b64_nopad_encode(eph_pub, eph_b64);
    b64_nopad_encode(wrapped_fk, wrap_b64);

    header.append("-> X25519 ");
    header.append(eph_b64);
    header.push('\n');
    header.append(wrap_b64);
    header.push('\n');
    return true;
}

fn age_encrypt_header(recipients: const u8[:], out: u8[>..]&, payload_key: u8[>..]&, out_err: u8[>..]&) -> bool {
    var file_key: u8[>..] = [];
    if !random_bytes(16, file_key) { out_err.append("age file key generation failed"); return false; }
    var header_no_mac: u8[>..] = [];
    header_no_mac.append(AGE_VERSION_LINE);
    var pos = 0;
    var count = 0;
    while pos < recipients.len {
        let newline = find_byte(recipients, '\n', pos);
        let end = if newline < 0 { recipients.len } else { newline };
        let line = trim_ascii(recipients[pos..end]);
        if line.len > 0 && line[0] != '#' {
            if !age_wrap_recipient(line, file_key, header_no_mac, out_err) { return false; }
            count++;
            if header_no_mac.len > 1024 * 1024 - 64 { out_err.append("age header is too large"); return false; }
        }
        pos = end + 1;
    }
    if count == 0 { out_err.append("at least one age recipient is required"); return false; }
    header_no_mac.append("---");

    var mac_key: u8[>..] = [];
    var mac: u8[>..] = [];
    if !hkdf_sha256_32(file_key, "", "header", mac_key) || !hmac_sha256(mac_key, header_no_mac, mac) {
        out_err.append("header MAC failed");
        return false;
    }
    var mac_b64: u8[>..] = [];
    b64_nopad_encode(mac, mac_b64);

    out.append(header_no_mac);
    out.push(' ');
    out.append(mac_b64);
    out.push('\n');

    var p_nonce: u8[>..] = [];
    if !random_bytes(16, p_nonce) || !hkdf_sha256_32(file_key, p_nonce, "payload", payload_key) {
        out_err.append("payload key derivation failed");
        return false;
    }
    out.append(p_nonce);
    return true;
}

fn age_encrypt(recipient_str: const u8[:], plaintext: const u8[:], out: u8[>..]&, out_err: u8[>..]&) -> bool {
    var payload_key: u8[>..] = [];
    if !age_encrypt_header(recipient_str, out, payload_key, out_err) { return false; }
    var chunk_idx: u64 = 0;
    var off: i64 = 0;
    loop {
        let rem = plaintext.len - off;
        let take = min(rem, AGE_CHUNK_SIZE);
        let is_final = (off + take) >= plaintext.len;
        var cnonce: u8[12] = [0; 12];
        age_make_chunk_nonce(chunk_idx, is_final, cnonce);
        var sealed_chunk: u8[>..] = [];
        if !chacha20_poly1305_seal(payload_key, cnonce, plaintext[off..off + take], sealed_chunk) {
            out_err.append("payload chunk encryption failed");
            return false;
        }
        out.append(sealed_chunk);
        off += take;
        chunk_idx++;
        if is_final { break; }
    }
    return true;
}

fn age_decrypt_header_identity(
    sec_raw: const u8[:], ciphertext: const u8[:], payload_key: u8[>..]&, offset: i64&, out_err: u8[>..]&,
) -> i32 {
    var id_pub: u8[>..] = [];
    if !x25519_pub(sec_raw, id_pub) {
        out_err.append("invalid age X25519 secret");
        return -1;
    }
    if !starts_with(ciphertext, AGE_VERSION_LINE) {
        out_err.append("invalid age header version");
        return -1;
    }

    // Parse header lines up to `--- <mac>\n`
    var pos: i64 = AGE_VERSION_LINE.len;
    var found_fk: u8[>..] = [];
    var has_fk = false;
    var mac_line_b64: u8[>..] = [];
    var header_mac_end: i64 = 0;
    var payload_off: i64 = 0;

    loop {
        let nl = find_byte(ciphertext, '\n', pos);
        if nl < 0 {
            out_err.append("unterminated age header");
            return -1;
        }
        let line = ciphertext[pos..nl];
        if starts_with(line, "--- ") {
            header_mac_end = pos + 3; // includes "---"
            mac_line_b64.append(line[4..]);
            payload_off = nl + 1;
            break;
        }
        if !starts_with(line, "-> ") {
            out_err.append("expected age stanza line");
            return -1;
        }
        let stanza_head = line[3..];
        let sp = find_byte(stanza_head, ' ');
        let kind = if sp >= 0 { stanza_head[..sp] } else { stanza_head };
        let arg = if sp >= 0 { stanza_head[sp + 1..] } else { "" };

        // Read wrapped stanza body lines (<= 64-char lines; short line terminates body)
        var body_b64: u8[>..] = [];
        pos = nl + 1;
        loop {
            let b_nl = find_byte(ciphertext, '\n', pos);
            if b_nl < 0 { out_err.append("unterminated age stanza body"); return -1; }
            let bline = ciphertext[pos..b_nl];
            pos = b_nl + 1;
            body_b64.append(bline);
            if bline.len < 64 { break; }
        }

        if bytes_eq(kind, "X25519") && !has_fk {
            var eph_pub: u8[>..] = [];
            var enc_fk: u8[>..] = [];
            if b64_decode(arg, eph_pub) && eph_pub.len == 32 && b64_decode(body_b64, enc_fk) {
                var shared: u8[>..] = [];
                if x25519_dh(sec_raw, eph_pub, shared) && !is_all_zero_32(shared) {
                    var salt: u8[>..] = [];
                    salt.append(eph_pub);
                    salt.append(id_pub);
                    var wrap_key: u8[>..] = [];
                    let zero_nonce: u8[12] = [0; 12];
                    if hkdf_sha256_32(shared, salt, AGE_X25519_INFO, wrap_key) {
                        var candidate_fk: u8[>..] = [];
                        if chacha20_poly1305_open(wrap_key, zero_nonce, enc_fk, candidate_fk) && candidate_fk.len == 16 {
                            found_fk.append(candidate_fk);
                            has_fk = true;
                        }
                    }
                }
            }
        }
    }

    if !has_fk {
        return 0;
    }

    // Verify header MAC
    var mac_key: u8[>..] = [];
    var calc_mac: u8[>..] = [];
    var expected_mac: u8[>..] = [];
    if !hkdf_sha256_32(found_fk, "", "header", mac_key)
        || !hmac_sha256(mac_key, ciphertext[..header_mac_end], calc_mac)
        || !b64_decode(mac_line_b64, expected_mac)
        || expected_mac.len != 32
        || !ct_eq(calc_mac, expected_mac)
    {
        out_err.append("invalid age header MAC");
        return -1;
    }

    if payload_off + 16 > ciphertext.len {
        out_err.append("truncated age payload");
        return -1;
    }
    let p_nonce = ciphertext[payload_off..payload_off + 16];
    if !hkdf_sha256_32(found_fk, p_nonce, "payload", payload_key) {
        out_err.append("payload key derivation failed");
        return -1;
    }

    offset = payload_off + 16;
    return 1;
}

fn age_decrypt_header(
    identities: const u8[:], ciphertext: const u8[:], payload_key: u8[>..]&, offset: i64&, out_err: u8[>..]&,
) -> bool {
    var pos = 0;
    var matched = false;
    while pos < identities.len {
        let newline = find_byte(identities, '\n', pos);
        let end = if newline < 0 { identities.len } else { newline };
        let line = trim_ascii(identities[pos..end]);
        if line.len > 0 && line[0] != '#' {
            var secret: u8[>..] = [];
            if !bech32_decode(line, "AGE-SECRET-KEY-", true, false, secret) || secret.len != 32 {
                out_err.append("invalid age identity");
                return false;
            }
            if !matched {
                let status = age_decrypt_header_identity(secret, ciphertext, payload_key, offset, out_err);
                if status < 0 { return false; }
                matched = status == 1;
            }
        }
        pos = end + 1;
    }
    if !matched { out_err.append("no identity matched recipient"); }
    return matched;
}

fn age_decrypt(identity_str: const u8[:], ciphertext: const u8[:], out: u8[>..]&, out_err: u8[>..]&) -> bool {
    var payload_key: u8[>..] = [];
    var p_pos: i64 = 0;
    if !age_decrypt_header(identity_str, ciphertext, payload_key, p_pos, out_err) { return false; }
    var chunk_idx: u64 = 0;
    let max_ct_chunk = AGE_CHUNK_SIZE + AGE_TAG_SIZE;
    loop {
        let rem = ciphertext.len - p_pos;
        if rem < AGE_TAG_SIZE {
            out_err.append("truncated age payload chunk");
            return false;
        }
        let ct_len = min(rem, max_ct_chunk);
        let is_final = (p_pos + ct_len) == ciphertext.len;
        if is_final && chunk_idx > 0 && ct_len == AGE_TAG_SIZE {
            out_err.append("unexpected empty final STREAM chunk");
            return false;
        }
        var cnonce: u8[12] = [0; 12];
        age_make_chunk_nonce(chunk_idx, is_final, cnonce);
        var pt_chunk: u8[>..] = [];
        if !chacha20_poly1305_open(payload_key, cnonce, ciphertext[p_pos..p_pos + ct_len], pt_chunk) {
            // Older legacy bundles could repeat the low counter bytes in positions 0–2.
            for i in 3 { cnonce[2 - i] = ((chunk_idx >> (8 * i)) & 0xFF) as! u8; }
            if !chacha20_poly1305_open(payload_key, cnonce, ciphertext[p_pos..p_pos + ct_len], pt_chunk) {
                out_err.append("age payload chunk authentication failed");
                return false;
            }
        }
        out.append(pt_chunk);
        p_pos += ct_len;
        chunk_idx++;
        if is_final { break; }
    }
    return true;
}

fn age_fill(reader: u64, out: u8[>..]&, length: i64) -> bool {
    while out.len < length {
        if os_reader::read(reader, out, length - out.len) <= 0 { return false; }
    }
    return true;
}

fn age_read_header(reader: u64, out: u8[>..]&) -> bool {
    var scan = 0;
    loop {
        let mac = find_bytes(out, "\n--- ", scan);
        if mac >= 0 {
            let end = find_byte(out, '\n', mac + 1);
            if end >= 0 {
                return end < 1024 * 1024 && age_fill(reader, out, end + 17);
            }
            scan = mac;
        } else {
            scan = max(0, out.len - 4);
        }
        if out.len >= 1024 * 1024 || os_reader::read(reader, out, 8192) <= 0 { return false; }
    }
}

fn age_stream_chunks(
    reader: u64, writer: i64, decrypt: bool, payload_key: const u8[:], prefix: const u8[:], length: i64,
) -> bool {
    var consumed: i64 = 0;
    var counter: u64 = 0;
    let maximum = if decrypt { AGE_CHUNK_SIZE + AGE_TAG_SIZE } else { AGE_CHUNK_SIZE };
    loop {
        let size = min(maximum, length - consumed);
        let final = consumed + size == length;
        if decrypt && (size < AGE_TAG_SIZE || (final && counter > 0 && size == AGE_TAG_SIZE)) { return false; }
        var chunk: u8[>..] = [];
        if consumed < prefix.len { chunk.append(prefix[consumed..min(prefix.len, consumed + size)]); }
        if !age_fill(reader, chunk, size) { return false; }
        var nonce: u8[12] = [0; 12];
        var output: u8[>..] = [];
        age_make_chunk_nonce(counter, final, nonce);
        let ok = if decrypt { chacha20_poly1305_open(payload_key, nonce, chunk, output) }
            else { chacha20_poly1305_seal(payload_key, nonce, chunk, output) };
        if !ok || !private_writer_write(writer, output) { return false; }
        if final { break; }
        consumed += size;
        counter++;
    }
    var extra: u8[>..] = [];
    return os_reader::read(reader, extra, 1) == 0;
}

fn age_transform_file(
    source: const u8[:], target: const u8[:], key_list: const u8[:], decrypt: bool, out_err: u8[>..]&,
) -> bool {
    let size = stat_size(source, false);
    if size < 0 || stat_kind(source, false) != 1 { out_err.append("invalid age input file"); return false; }
    let reader = os_reader::open(source);
    if reader == 0 { out_err.append("could not open age input"); return false; }
    defer os_reader::close(reader);
    let writer = private_writer_open(target);
    if writer == 0 { out_err.append("could not create private age output"); return false; }
    var closed = false;
    defer if !closed { let _ = private_writer_close(writer, false); };
    var header: u8[>..] = [];
    var payload_key: u8[>..] = [];
    var offset: i64 = 0;
    if decrypt {
        if !age_read_header(reader, header) { out_err.append("invalid age header"); return false; }
        if !age_decrypt_header(key_list, header, payload_key, offset, out_err) { return false; }
    } else {
        if !age_encrypt_header(key_list, header, payload_key, out_err) { return false; }
        if !private_writer_write(writer, header) { out_err.append("could not write age header"); return false; }
        offset = header.len;
    }
    let data_length = if decrypt { size - offset } else { size };
    if data_length < 0 || !age_stream_chunks(reader, writer, decrypt, payload_key, header[offset..], data_length) {
        out_err.append("age payload transformation failed");
        return false;
    }
    closed = true;
    if !private_writer_close(writer, true) { out_err.append("could not sync age output"); return false; }
    return true;
}
