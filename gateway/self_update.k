namespace kgateway;

import std;
import os;
import json;

fn update_version(value: const u8[:], parts: i64[3]&) -> bool {
    let version = if starts_with(value, "v") { value[1..] } else { value };
    var offset = 0;
    for i in 3 {
        let end_separator = find_byte(version, '.', offset);
        if (i < 2 && end_separator < 0) || (i == 2 && end_separator >= 0) { return false; }
        let end = if end_separator < 0 { version.len } else { end_separator };
        let piece = version[offset..end];
        if piece.len == 0 || piece.len > 9 || (piece.len > 1 && piece[0] == '0') { return false; }
        for c in piece { if c < '0' || c > '9' { return false; } }
        let number, valid = parse_i64_slice(piece);
        if !valid { return false; }
        parts[i] = number;
        offset = end + 1;
    }
    return true;
}

fn update_newer(candidate: i64[3], current: i64[3]) -> bool {
    for i in 3 {
        if candidate[i] != current[i] { return candidate[i] > current[i]; }
    }
    return false;
}

fn update_platform(out: u8[>..]&) -> bool {
    if (env("KFIK_PLATFORM", out) && out.len > 0) || (env("KGATEWAY_PLATFORM", out) && out.len > 0) {
        return bytes_eq(out, "linux-arm64") || bytes_eq(out, "linux-x86_64") ||
            bytes_eq(out, "linux-arm64-musl") || bytes_eq(out, "linux-x86_64-musl");
    }
    var osname: u8[>..] = [];
    var architecture: u8[>..] = [];
    if !host_os(osname) || !bytes_eq(osname, "linux") || !host_arch(architecture) { return false; }
    out.append("linux-");
    if bytes_eq(architecture, "arm64") || bytes_eq(architecture, "aarch64") { out.append("arm64"); }
    else if bytes_eq(architecture, "amd64") || bytes_eq(architecture, "x86_64") { out.append("x86_64"); }
    else { return false; }
    if linux_musl() { out.append("-musl"); }
    return true;
}

fn update_url_valid(url: const u8[:], fixture: bool) -> bool {
    if url.len == 0 || url.len > 8192 || find_byte(url, '@') >= 0 || find_byte(url, '#') >= 0 {
        return false;
    }
    for c in url { if c <= ' ' || c >= 127 { return false; } }
    let tls, host, port, _ = parse_url_parts(url);
    return host.len > 0 && port > 0 && ((tls && starts_with(url, "https://")) ||
        (fixture && starts_with(url, "http://") &&
            (bytes_eq(host, "127.0.0.1") || bytes_eq(host, "localhost") || bytes_eq(host, "::1"))));
}

fn update_download(
    url: const u8[:], fixture: bool, limit: i64, accept: const u8[:], out: u8[>..]&,
) -> bool {
    var current: u8[>..] = [];
    current.append(url);
    let headers = str("User-Agent: kfik-updater\r\nAccept: ", accept, "\r\n");
    for _ in 6 {
        if !update_url_valid(current, fixture) { return false; }
        var response = HttpMessage { .. };
        if !http_client_request_timeout("GET", current, headers, "", "", "", "", 30000, response, "", limit) {
            return false;
        }
        let status = response.status_code;
        if status == 200 {
            out.append(msg_str(response, response.body));
            return true;
        }
        if !(status == 301 || status == 302 || status == 303 || status == 307 || status == 308) { return false; }
        let target, found, unique = msg_unique_header(response, "Location");
        if !found || !unique || target.len == 0 || starts_with(target, "//") { return false; }
        var redirected: u8[>..] = [];
        if starts_with(target, "/") {
            let sep = find_bytes(current, "://");
            let end = find_byte(current, '/', sep + 3);
            redirected.append(if end < 0 { current[..] } else { current[..end] });
        }
        redirected.append(target);
        current.clear();
        current.append(redirected);
    }
    return false;
}

fn update_digest(sum_file: const u8[:], name: const u8[:], out: u8[>..]&) -> bool {
    var offset = 0;
    while offset < sum_file.len {
        let newline = find_byte(sum_file, '\n', offset);
        let end = if newline < 0 { sum_file.len } else { newline };
        let line = trim_ascii(sum_file[offset..end]);
        offset = end + 1;
        if line.len <= 65 || (line[64] != ' ' && line[64] != '\t') { continue; }
        let file = trim_ascii(line[64..]);
        let filename = if starts_with(file, "*") { file[1..] } else { file };
        if bytes_eq(filename, name) {
            if out.len > 0 || !witness_lower_hex(line[..64], 64) { return false; }
            out.append(line[..64]);
        }
    }
    return out.len == 64;
}

fn update_tar_number(raw: const u8[:], result: i64&) -> bool {
    var seen = false;
    for c in raw {
        if c == 0 || c == ' ' {
            if seen { break; }
        } else {
            if c < '0' || c > '7' || result > 32 * 1024 * 1024 { return false; }
            result = result * 8 + (c - '0');
            seen = true;
        }
    }
    return seen;
}

fn update_tar_entry(tar: const u8[:], name: const u8[:]) -> i64 {
    if tar.len < 512 || (tar[156] != 0 && tar[156] != '0') ||
        (tar[345] != 0 && tar[345] != ' ') { return -1; }
    let nul = find_byte(tar[..100], 0);
    if nul <= 0 || (!bytes_eq(tar[..nul], name) && !bytes_eq(tar[..nul], str("./", name))) { return -1; }
    var expected: i64 = 0;
    var size: i64 = 0;
    if !update_tar_number(tar[148..156], expected) || !update_tar_number(tar[124..136], size) { return -1; }
    var sum: i64 = 0;
    for i in 512 { sum += if i >= 148 && i < 156 { ' ' } else { tar[i] }; }
    if expected != sum { return -1; }
    return size;
}

fn update_tar_binary(tar: const u8[:], platform: const u8[:], out: u8[>..]&) -> bool {
    if tar.len < 512 || tar.len % 512 != 0 { return false; }
    var size = update_tar_entry(tar, "kfik");
    if size < 0 { size = update_tar_entry(tar, "kgateway"); }
    if size < 64 || size > tar.len - 512 - 1024 { return false; }
    let binary_end = 512 + size;
    let next_header = ((binary_end + 511) / 512) * 512;
    for byte in tar[binary_end..next_header] { if byte != 0 { return false; } }
    var end = next_header;
    if tar[next_header] != 0 {
        let license_size = update_tar_entry(tar[next_header..], "Unicode.LICENSE");
        if license_size <= 0 || license_size > tar.len - next_header - 512 - 1024 { return false; }
        end = next_header + 512 + license_size;
    }
    for byte in tar[end..] { if byte != 0 { return false; } }
    let binary = tar[512..binary_end];
    if !starts_with(binary, "\x7fELF\x02\x01\x01") ||
        (binary[16] != 2 && binary[16] != 3) || binary[17] != 0 || binary[19] != 0 ||
        binary[18] != (if starts_with(platform, "linux-arm64") { 183 } else { 62 }) { return false; }
    out.append(binary);
    return true;
}

fn update_executable_path(called: const u8[:], out: u8[>..]&) -> bool {
    if realpath("/proc/self/exe", out) || realpath(called, out) { return true; }
    if find_byte(called, '/') >= 0 { return false; }
    var search: u8[>..] = [];
    if !env("PATH", search) { return false; }
    var offset = 0;
    while offset < search.len {
        let separator = find_byte(search, ':', offset);
        let end = if separator < 0 { search.len } else { separator };
        if end > offset && realpath(str(search[offset..end], "/", called), out) { return true; }
        offset = end + 1;
    }
    return false;
}

fn update_install(binary: const u8[:], called: const u8[:]) -> bool {
    var executable: u8[>..] = [];
    if !update_executable_path(called, executable) || stat_kind(executable, false) != 1 { return false; }
    let lock = flock_open(str(executable, ".update.lock"));
    if lock <= 0 { return false; }
    defer flock_close(lock);
    let parent = managed_recovery_parent(executable);
    var staging: u8[>..] = [];
    if !make_private_temp_dir(parent, staging) { return false; }
    defer { let _ = delete_dir(staging); };
    let candidate = str(staging, "/kfik");
    let writer = private_writer_open(candidate);
    if writer == 0 { return false; }
    defer { let _ = delete_file(candidate); };
    let installed_mode = stat_mode(executable, false);
    let stored = installed_mode > 0 && private_writer_write(writer, binary) && chmod(candidate, installed_mode & 511);
    let closed = private_writer_close(writer, stored);
    return stored && closed && rename_file(candidate, executable) && sync_path(parent);
}

fn gateway_update(called: const u8[:], err: u8[>..]&) -> bool {
    var platform: u8[>..] = [];
    if !update_platform(platform) { return managed_recovery_error(err, "no release archives for this platform"); }
    var custom: u8[>..] = [];
    let configured = env("KFIK_GITHUB_API_BASE", custom) || env("KGATEWAY_GITHUB_API_BASE", custom) || env("A3S_UPDATER_GITHUB_API_BASE", custom);
    let base = if configured && custom.len > 0 { discovery_strip_trailing_slashes(custom) } else { "https://api.github.com" };
    var metadata: u8[>..] = [];
    if !update_download(str(base, "/repos/kense-labs/kfik/releases"), configured, 2 * 1024 * 1024,
        "application/vnd.github+json", metadata) { return managed_recovery_error(err, "could not download release metadata"); }
    var doc: json::Node[>..] = [];
    var strings: u8[>..] = [];
    let listing, _ = json::parse(metadata, doc, strings);
    if !listing || !platform_array(listing) { return managed_recovery_error(err, "malformed release metadata"); }
    var current: i64[3] = [0; 3];
    let suffix = find_byte(KGW_VERSION, '-');
    let version = if suffix < 0 { KGW_VERSION } else { KGW_VERSION[..suffix] };
    if !update_version(version, current) { return managed_recovery_error(err, "invalid installed build version"); }
    var best: i64[3] = [0; 3];
    var selected: json::Node? = null;
    var release = listing.first;
    while release {
        let draft, _ = json::as_bool(json::member(release, "draft"));
        let preview, _ = json::as_bool(json::member(release, "prerelease"));
        var next: i64[3] = [0; 3];
        if !draft && !preview && update_version(managed_control_string(release, "tag_name"), next) &&
            (!selected || update_newer(next, best)) {
            selected .= release;
            best = next;
        }
        release .= release.next;
    }
    if !selected { return managed_recovery_error(err, "no stable kfik release was found"); }
    if !update_newer(best, current) {
        print("Already up to date (v", version, ").");
        return true;
    }
    let tag = managed_control_string(selected, "tag_name");
    let release_version = if starts_with(tag, "v") { tag[1..] } else { tag };
    let archive_name = str("kfik-", release_version, "-", platform, ".tar.gz");
    let assets = json::member(selected, "assets");
    if !assets || !platform_array(assets) { return managed_recovery_error(err, "release is missing required assets"); }
    var archive_url: u8[>..] = [];
    var sums_url: u8[>..] = [];
    var asset = assets.first;
    while asset {
        let name = managed_control_string(asset, "name");
        let url = managed_control_string(asset, "browser_download_url");
        if bytes_eq(name, archive_name) {
            if archive_url.len > 0 { return managed_recovery_error(err, "release contains duplicate archives"); }
            archive_url.append(url);
        } else if bytes_eq(name, "SHA256SUMS") {
            if sums_url.len > 0 { return managed_recovery_error(err, "release contains duplicate checksums"); }
            sums_url.append(url);
        }
        asset .= asset.next;
    }
    var sums: u8[>..] = [];
    var expected: u8[>..] = [];
    if !update_download(sums_url, configured, 64 * 1024, "application/octet-stream", sums) ||
        !update_digest(sums, archive_name, expected) {
        return managed_recovery_error(err, "release checksum for this platform is missing or invalid");
    }
    var archive: u8[>..] = [];
    var calculated: u8[>..] = [];
    if !update_download(archive_url, configured, 32 * 1024 * 1024, "application/octet-stream", archive) ||
        !sha256_hex(archive, calculated) || !ct_eq(expected, calculated) {
        return managed_recovery_error(err, "release archive checksum verification failed");
    }
    var tar: u8[>..] = [];
    var binary: u8[>..] = [];
    if !zlib_decompress(archive, true, tar) || !update_tar_binary(tar, platform, binary) {
        return managed_recovery_error(err, "release archive does not contain the expected Linux executable");
    }
    if !update_install(binary, called) { return managed_recovery_error(err, "could not replace the installed executable"); }
    print("Updated kfik to v", release_version, ".");
    return true;
}
