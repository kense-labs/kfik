namespace kgateway;

import std;
import json;

let OPENAI_MAX_MODEL_LEN: i64 = 255;
let OPENAI_MAX_CACHE_KEY_LEN: i64 = 256;

fn openai_request_body_operation(method: const u8[:], path: const u8[:]) -> const u8[:] {
    if !bytes_eq(method, "POST") { return ""; }
    if bytes_eq(path, "/v1/chat/completions") { return "maas.chat.create"; }
    if bytes_eq(path, "/v1/completions") { return "maas.completions.create"; }
    if bytes_eq(path, "/v1/embeddings") { return "maas.embeddings.create"; }
    return "";
}

fn json_skip_ws(b: const u8[:], start: i64) -> i64 {
    var p = start;
    while p < b.len && (b[p] == ' ' || b[p] == '\t' || b[p] == '\r' || b[p] == '\n') { p++; }
    return p;
}

fn json_skip_string(b: const u8[:], start: i64) -> i64 {
    if start >= b.len || b[start] != '"' { return -1; }
    var p = start + 1;
    while p < b.len {
        let c = b[p];
        if c == '"' { return p + 1; }
        if c == '\\' {
            p += 2;
            continue;
        }
        p++;
    }
    return -1;
}

fn json_skip_value(b: const u8[:], start: i64) -> i64 {
    var p = json_skip_ws(b, start);
    if p >= b.len { return -1; }
    let c = b[p];
    if c == '"' { return json_skip_string(b, p); }
    if c == '{' || c == '[' {
        var depth: i64 = 1;
        p++;
        while p < b.len && depth > 0 {
            let ch = b[p];
            if ch == '"' {
                p = json_skip_string(b, p);
                if p < 0 { return -1; }
                continue;
            }
            if ch == '{' || ch == '[' { depth++; }
            else if ch == '}' || ch == ']' { depth--; }
            p++;
        }
        return if depth == 0 { p } else { -1 };
    }
    while p < b.len {
        let ch = b[p];
        if ch == ',' || ch == '}' || ch == ']' || ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n' { break; }
        p++;
    }
    return p;
}

// Zero-DOM top-level scanner for large (>64KB) multimodal/OCR OpenAI requests:
// avoids building a multi-MB JSON DOM over base64 image/PDF payloads.
fn openai_fast_scan_large_body(
    body: const u8[:],
    is_embeddings: bool,
    out_model: u8[>..]&,
    out_is_stream: bool&,
    out_cache_key: u8[>..]&,
    out_err: u8[>..]&,
) -> i32 {
    var p = json_skip_ws(body, 0);
    if p >= body.len || body[p] != '{' {
        out_err.append("OpenAI request body must be a JSON object");
        return 400;
    }
    p = json_skip_ws(body, p + 1);
    var found_model = false;
    while p < body.len && body[p] != '}' {
        if body[p] != '"' { return 0; }
        let kend = json_skip_string(body, p);
        if kend < 0 { return 0; }
        let key = body[p + 1..kend - 1];
        if find_byte(key, '\\') >= 0 { return 0; }
        p = json_skip_ws(body, kend);
        if p >= body.len || body[p] != ':' { return 0; }
        p = json_skip_ws(body, p + 1);
        if bytes_eq(key, "model") {
            if p >= body.len || body[p] != '"' { return 0; }
            let vend = json_skip_string(body, p);
            if vend < 0 { return 0; }
            let raw_m = body[p + 1..vend - 1];
            // Fall back to full JSON parser if model contains escape sequences.
            for i in raw_m.len {
                if raw_m[i] == '\\' { return 0; }
            }
            let tm = trim_ascii(raw_m);
            if tm.len == 0 || tm.len > OPENAI_MAX_MODEL_LEN {
                out_err.append("OpenAI request requires bounded non-empty 'model'");
                return 400;
            }
            out_model.clear();
            out_model.append(tm);
            found_model = true;
            p = vend;
        } else if bytes_eq(key, "stream") && !is_embeddings {
            let vend = json_skip_value(body, p);
            if vend < 0 { return 0; }
            let sv = body[p..vend];
            if bytes_eq(sv, "true") { out_is_stream = true; }
            else if bytes_eq(sv, "false") { out_is_stream = false; }
            p = vend;
        } else if bytes_eq(key, "prompt_cache_key") {
            if p >= body.len || body[p] != '"' { return 0; }
            let vend = json_skip_string(body, p);
            if vend < 0 { return 0; }
            let raw_k = body[p + 1..vend - 1];
            for i in raw_k.len {
                if raw_k[i] == '\\' { return 0; }
            }
            if raw_k.len > OPENAI_MAX_CACHE_KEY_LEN {
                out_err.append("OpenAI prompt_cache_key exceeds 256 bytes");
                return 400;
            }
            let tk = trim_ascii(raw_k);
            if tk.len > 0 {
                out_cache_key.clear();
                out_cache_key.append(tk);
            }
            p = vend;
        } else {
            p = json_skip_value(body, p);
            if p < 0 { return 0; }
        }
        p = json_skip_ws(body, p);
        if p < body.len && body[p] == ',' {
            p = json_skip_ws(body, p + 1);
            continue;
        }
        if p < body.len && body[p] == '}' { break; }
        return 0;
    }
    if p >= body.len || body[p] != '}' { return 0; }
    if !found_model {
        out_err.append("OpenAI request requires bounded non-empty 'model'");
        return 400;
    }
    return 200;
}

// Inspects closed OpenAI-compatible MaaS routes (`/v1/models`, `/v1/chat/completions`,
// `/v1/completions`, `/v1/embeddings`). Returns:
//   0   -> not an OpenAI MaaS endpoint
//   200 -> valid OpenAI MaaS request (`out_op`, `out_model`, `out_is_stream` populated)
//   400 -> malformed JSON or missing/invalid model / prompt_cache_key (`out_err` populated)
fn openai_inspect_request_ex(
    method: const u8[:],
    path: const u8[:],
    body: const u8[:],
    out_op: u8[>..]&,
    out_model: u8[>..]&,
    out_is_stream: bool&,
    out_cache_key: u8[>..]&,
    out_err: u8[>..]&,
) -> i32 {
    out_op.clear();
    out_model.clear();
    out_is_stream = false;
    out_cache_key.clear();
    out_err.clear();

    if bytes_eq(method, "GET") && bytes_eq(path, "/v1/models") {
        out_op.append("maas.models.list");
        return 200;
    }

    let operation = openai_request_body_operation(method, path);
    if operation.len == 0 { return 0; }
    out_op.append(operation);

    if body.len == 0 {
        out_err.append("OpenAI request requires JSON body");
        return 400;
    }
    if body.len > 65536 {
        let fast_rc = openai_fast_scan_large_body(body, bytes_eq(operation, "maas.embeddings.create"), out_model, out_is_stream, out_cache_key, out_err);
        if fast_rc != 0 { return fast_rc; }
        out_model.clear();
        out_cache_key.clear();
        out_err.clear();
        out_is_stream = false;
    }
    var doc: json::Node[>..] = [];
    var dec: u8[>..] = [];
    let root, _ = json::parse(body, doc, dec);
    if !root {
        out_err.append("OpenAI request body must be a JSON object");
        return 400;
    }
    match root.val {
        Obj => {},
        _ => {
            out_err.append("OpenAI request body must be a JSON object");
            return 400;
        },
    }

    let model, mok = json::as_string(json::member(root, "model"));
    let t_model = trim_ascii(model);
    if !mok || t_model.len == 0 || t_model.len > OPENAI_MAX_MODEL_LEN {
        out_err.append("OpenAI request requires bounded non-empty 'model'");
        return 400;
    }
    out_model.append(t_model);

    let pck, pck_ok = json::as_string(json::member(root, "prompt_cache_key"));
    if pck_ok {
        if pck.len > OPENAI_MAX_CACHE_KEY_LEN {
            out_err.append("OpenAI prompt_cache_key exceeds 256 bytes");
            return 400;
        }
        let tpck = trim_ascii(pck);
        if tpck.len > 0 { out_cache_key.append(tpck); }
    }

    if !bytes_eq(operation, "maas.embeddings.create") {
        let st, sok = json::as_bool(json::member(root, "stream"));
        if sok { out_is_stream = st; }
    }
    return 200;
}

fn openai_inspect_request(
    method: const u8[:],
    path: const u8[:],
    body: const u8[:],
    out_op: u8[>..]&,
    out_model: u8[>..]&,
    out_is_stream: bool&,
    out_err: u8[>..]&,
) -> i32 {
    var tmp_ck: u8[>..] = [];
    return openai_inspect_request_ex(method, path, body, out_op, out_model, out_is_stream, tmp_ck, out_err);
}

fn openai_read_usage_obj(root: json::Node&, out_prompt: i64&, out_completion: i64&) -> bool {
    let usage = json::member(root, "usage");
    if !usage { return false; }
    let pt, pok = json::as_i64(json::member(usage, "prompt_tokens"));
    let ct, cok = json::as_i64(json::member(usage, "completion_tokens"));
    let it, iok = json::as_i64(json::member(usage, "input_tokens"));
    let ot, ook = json::as_i64(json::member(usage, "output_tokens"));
    var found = false;
    if pok && pt >= 0 { out_prompt = pt; found = true; }
    else if iok && it >= 0 { out_prompt = it; found = true; }
    if cok && ct >= 0 { out_completion = ct; found = true; }
    else if ook && ot >= 0 { out_completion = ot; found = true; }
    return found;
}

// Extracts prompt and completion token counts from either a JSON completion body
// or SSE `data: {...}` stream lines containing a final `usage` object.
fn openai_extract_usage_tokens(resp_body: const u8[:], out_prompt: i64&, out_completion: i64&) -> bool {
    out_prompt = 0;
    out_completion = 0;
    let trimmed = trim_ascii(resp_body);
    if trimmed.len == 0 || find_bytes(trimmed, "\"usage\"") < 0 { return false; }

    if trimmed[0] == '{' {
        var doc: json::Node[>..] = [];
        var dec: u8[>..] = [];
        let root, _ = json::parse(trimmed, doc, dec);
        if root {
            return openai_read_usage_obj(root, out_prompt, out_completion);
        }
    }

    var found = false;
    var pos: i64 = 0;
    while pos < resp_body.len {
        var nl = find_byte(resp_body, '\n', pos);
        if nl < 0 { nl = resp_body.len; }
        let line = trim_ascii(resp_body[pos..nl]);
        pos = nl + 1;
        if !starts_with(line, "data:") { continue; }
        let payload = trim_ascii(line[5..]);
        if payload.len == 0 || bytes_eq(payload, "[DONE]") || find_bytes(payload, "\"usage\"") < 0 { continue; }
        var cdoc: json::Node[>..] = [];
        var cdec: u8[>..] = [];
        let croot, _ = json::parse(payload, cdoc, cdec);
        if croot {
            if openai_read_usage_obj(croot, out_prompt, out_completion) {
                found = true;
            }
        }
    }
    return found;
}

fn openai_estimate_request_tokens(body: const u8[:]) -> i64 {
    var est = max(1, body.len / 4);
    let trimmed = trim_ascii(body);
    if trimmed.len == 0 || trimmed[0] != '{' { return est; }
    var doc: json::Node[>..] = [];
    var dec: u8[>..] = [];
    let root, _ = json::parse(trimmed, doc, dec);
    if !root { return est; }
    let mct, mct_ok = json::as_i64(json::member(root, "max_completion_tokens"));
    if mct_ok && mct > 0 {
        est += clamp(mct, 0, 16384);
        return est;
    }
    let mt, mt_ok = json::as_i64(json::member(root, "max_tokens"));
    if mt_ok && mt > 0 {
        est += clamp(mt, 0, 16384);
    }
    return est;
}

let MANAGED_INFERENCE_TOKENIZER_REVISION = "a3s.gateway.tokenizer.v1";

fn inference_text_tokens(text: const u8[:]) -> i64 {
    var tokens = 0;
    var run_bytes = 0;
    each_utf8(text) { code =>
        let space = (code >= 9 && code <= 13) || code == 0x20 || code == 0x85 ||
            code == 0xa0 || code == 0x1680 || (code >= 0x2000 && code <= 0x200a) ||
            code == 0x2028 || code == 0x2029 || code == 0x202f || code == 0x205f || code == 0x3000;
        let cjk = (code >= 0x3400 && code <= 0x4dbf) || (code >= 0x4e00 && code <= 0x9fff) ||
            (code >= 0xf900 && code <= 0xfaff) || (code >= 0x3040 && code <= 0x30ff) ||
            (code >= 0x31f0 && code <= 0x31ff) || (code >= 0xac00 && code <= 0xd7af) ||
            (code >= 0x1100 && code <= 0x11ff);
        if space || cjk {
            tokens += (run_bytes + 3) / 4;
            run_bytes = 0;
            if cjk { tokens++; }
        } else {
            run_bytes += if code < 0x80 { 1 } else if code < 0x800 { 2 } else if code < 0x10000 { 3 } else { 4 };
        }
    };
    return tokens + (run_bytes + 3) / 4;
}

fn inference_json_text_tokens(node: json::Node?) -> i64 {
    if !node { return 0; }
    match node.val {
        Str s => { return inference_text_tokens(s.s); },
        Arr => {},
        _ => { return 0; },
    }
    var total = 0;
    var part = node.first;
    while part {
        let text, is_string = json::as_string(part);
        if is_string {
            total += inference_text_tokens(text);
        } else {
            let nested_text, has_text = json::as_string(json::member(part, "text"));
            if has_text { total += inference_text_tokens(nested_text); }
        }
        part .= part.next;
    }
    return total;
}

fn inference_completion_budget(body: const u8[:], key: const u8[:], node: json::Node?) -> i64 {
    if !node { return 1024; }
    let ordinary, integer = json::as_i64(node);
    if integer { return if ordinary >= 0 { ordinary } else { 1024 }; }
    var reader = json::reader(body);
    var budget: i64 = 1024;
    json::each_member(reader) { name =>
        let _ = json::peek(reader);
        let begin = reader.pos;
        json::skip(reader);
        if bytes_eq(name, key) {
            let value = body[begin..reader.pos];
            if value.len > 0 && value[0] >= '0' && value[0] <= '9' {
                let wide, valid = parse_uint(value);
                if valid { budget = min(wide, 9223372036854775807) as! i64; }
            }
        }
    };
    return budget;
}

fn managed_inference_reservation(body: const u8[:], operation: const u8[:]) -> i64 {
    if bytes_eq(operation, "maas.models.list") { return 0; }
    var doc: json::Node[>..] = [];
    var decoded: u8[>..] = [];
    let root, _ = json::parse(body, doc, decoded);
    if !root { return 1; }
    var total = inference_json_text_tokens(json::member(root, "prompt")) +
        inference_json_text_tokens(json::member(root, "input"));
    let messages = json::member(root, "messages");
    if messages {
        match messages.val {
            Arr => {
                var message = messages.first;
                while message {
                    total += inference_json_text_tokens(json::member(message, "content"));
                    let role, has_role = json::as_string(json::member(message, "role"));
                    if has_role { total += inference_text_tokens(role); }
                    message .= message.next;
                }
            },
            _ => {},
        }
    }
    if bytes_eq(operation, "maas.chat.create") || bytes_eq(operation, "maas.completions.create") {
        let key = if json::member(root, "max_completion_tokens") { "max_completion_tokens" } else { "max_tokens" };
        let completion = inference_completion_budget(body, key, json::member(root, key));
        total += min(completion, 9223372036854775807 - total);
    }
    return max(1, total);
}
