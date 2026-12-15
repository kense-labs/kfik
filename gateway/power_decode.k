namespace kgateway;

import std;
import json;

const POWER_LINE_LIMIT: i64 = 1024 * 1024;
const POWER_BUFFER_LIMIT: i64 = 16 * 1024 * 1024;
let POWER_PHASE_SCHEMA = "a3s.power.distributed-serving.v1";
let POWER_STREAM_SCHEMA = "a3s.power.distributed-serving-stream.v1";

fn power_shape(root: json::Node?, allowed: const u8[:][:]) -> bool {
    guard root else { return false; }
    match root.val {
        Obj _ => {},
        _ => { return false; },
    }
    var seen: i64 = 0;
    var field = root.first;
    while field {
        var pos: i64 = -1;
        for i in allowed.len {
            if bytes_eq(field.key, allowed[i]) { pos = i; break; }
        }
        if pos < 0 || (seen & (1 << pos)) != 0 { return false; }
        seen |= 1 << pos;
        field .= field.next;
    }
    return true;
}

fn power_string_is(root: json::Node?, key: const u8[:], expected: const u8[:]) -> bool {
    let value, valid = json::as_string(json::member(root, key));
    return valid && bytes_eq(value, expected);
}

fn power_binding(root: json::Node?, schema: const u8[:], execution: const u8[:], epoch: const u8[:], profile: const u8[:]) -> bool {
    return power_string_is(root, "schema", schema) && power_string_is(root, "execution_id", execution) &&
        power_string_is(root, "worker_epoch", epoch) && power_string_is(root, "execution_profile_sha256", profile);
}

fn power_optional(node: json::Node?) -> bool {
    guard node else { return true; }
    match node.val {
        Null => { return true; },
        _ => { return false; },
    }
}

fn power_uint(node: json::Node?, maximum: i64) -> bool {
    let value, valid = json::as_i64(node);
    return valid && value >= 0 && value <= maximum;
}

fn power_tool_calls(node: json::Node?, output: u8[>..]&) -> bool {
    guard node else { return true; }
    if power_optional(node) { return true; }
    match node.val {
        Arr _ => {},
        _ => { return false; },
    }
    var call = node.first;
    while call {
        let func = json::member(call, "function");
        let _, id_ok = json::as_string(json::member(call, "id"));
        let _, type_ok = json::as_string(json::member(call, "type"));
        let _, name_ok = json::as_string(json::member(func, "name"));
        let _, args_ok = json::as_string(json::member(func, "arguments"));
        let index = json::member(call, "index");
        if !power_shape(call, ["id", "type", "function", "index"]) ||
            !power_shape(func, ["name", "arguments"]) || !id_ok || !type_ok || !name_ok || !args_ok ||
            (!power_optional(index) && !power_uint(index, 4294967295)) { return false; }
        if output.len > 0 { output.push(','); }
        write_json_node(output, call, JsonStyle.Compact, 0);
        call .= call.next;
    }
    return true;
}

root struct PowerBody {
    wire: u8[>..] = [],
    offset: i64 = 0,
    remaining: i64 = -1,
    chunked: bool = false,
    chunk_remaining: i64 = 0,
    chunk_end: bool = false,
}

fn power_read_upstream(upstream: Transport, body: PowerBody&, deadline: i64, relay: DistributedRelay?) -> i64 {
    if relay && relay.enabled {
        return relay_upstream_read(upstream, relay.client, body.wire, 8192, deadline, relay.connection);
    }
    return upstream_read_until(upstream, body.wire, 8192, deadline);
}

fn power_http_piece(upstream: Transport, body: PowerBody&, out: u8[>..]&, deadline: i64, relay: DistributedRelay?) -> i64 {
    h2_compact_rx(body.wire, body.offset);
    if body.chunked {
        if body.chunk_end {
            while body.wire.len - body.offset < 2 {
                let n = power_read_upstream(upstream, body, deadline, relay);
                if n <= 0 { return min(-1, n); }
            }
            if !bytes_eq(body.wire[body.offset..body.offset + 2], "\r\n") { return -1; }
            body.offset += 2;
            body.chunk_end = false;
        }
        if body.chunk_remaining == 0 {
            var line_end = find_bytes(body.wire, "\r\n", body.offset);
            while line_end < 0 {
                if body.wire.len - body.offset > 8192 { return -1; }
                let n = power_read_upstream(upstream, body, deadline, relay);
                if n <= 0 { return min(-1, n); }
                line_end = find_bytes(body.wire, "\r\n", body.offset);
            }
            body.chunk_remaining = managed_sse_chunk_size(body.wire[body.offset..line_end]);
            body.offset = line_end + 2;
            if body.chunk_remaining < 0 { return -1; }
            if body.chunk_remaining == 0 {
                let connection = if relay { relay.connection } else { null };
                let client = if relay { relay.client } else { Transport { .. } };
                let end = drain_stream_trailers(upstream, client, body.wire, body.offset, deadline, connection);
                return if end >= 0 && end == body.wire.len { 0 } else { -1 };
            }
        }
    } else if body.remaining == 0 {
        return if body.wire.len == body.offset { 0 } else { -1 };
    }
    if body.offset == body.wire.len {
        let n = power_read_upstream(upstream, body, deadline, relay);
        if n <= 0 {
            return if n == 0 && (body.chunked || body.remaining > 0) { -1 } else { n };
        }
    }
    let left = body.wire.len - body.offset;
    let count = if body.chunked { min(left, body.chunk_remaining) }
        else if body.remaining >= 0 { min(left, body.remaining) } else { left };
    out.append(body.wire[body.offset..body.offset + count]);
    body.offset += count;
    if body.chunked {
        body.chunk_remaining -= count;
        body.chunk_end = body.chunk_remaining == 0;
    } else if body.remaining >= 0 { body.remaining -= count; }
    return count;
}

root struct PowerOpenAi {
    body: u8[>..] = [],
    reasoning: u8[>..] = [],
    tools: u8[>..] = [],
    finish: u8[>..] = [],
    created: i64,
    prompt_tokens: i64 = 0,
    completion_tokens: i64 = 0,
    seen_prompt: bool = false,
    chat: bool,
    stream: bool,
    sent_role: bool = false,
    ready: bool = false,
    completed: bool = false,
    sequence: i64 = 0,
}

fn power_openai_head(out: u8[>..]&, state: PowerOpenAi&, plan: const DistributedPlan&, is_stream: bool) {
    out.append("{\"id\":\"");
    out.append(if state.chat { "chatcmpl-" } else { "cmpl-" });
    for c in plan.execution_id { if c != '-' { out.push(c); } }
    out.append("\",\"object\":");
    write_json_string(out, if !state.chat { "text_completion" } else if is_stream { "chat.completion.chunk" } else { "chat.completion" });
    out.append(",\"created\":");
    format(out, state.created);
    out.append(",\"model\":");
    write_json_string(out, plan.external_model);
}

fn power_openai_usage(out: u8[>..]&, state: PowerOpenAi&) {
    out.append(",\"usage\":{\"prompt_tokens\":");
    format(out, state.prompt_tokens);
    out.append(",\"completion_tokens\":");
    format(out, state.completion_tokens);
    out.append(",\"total_tokens\":");
    format(out, state.prompt_tokens + state.completion_tokens);
    out.push('}');
}

fn power_emit_event(relay: DistributedRelay&, event: const u8[:], deadline: i64) -> bool {
    if !stream_body_emit(relay.client, relay.stream, event, false, relay.connection, deadline) { return false; }
    relay.sent += event.len;
    sse_tail_push(relay.tail, event);
    return true;
}

fn power_begin_stream(response: HttpMessage&, extra: const u8[:], relay: DistributedRelay&, deadline: i64) -> bool {
    msg_reset(response);
    response.status_code = 200;
    response.is_sse = true;
    response.h_names.push(arena_push(response.buf, "content-type"));
    response.h_vals.push(arena_push(response.buf, "text/event-stream"));
    var headers: u8[>..] = [];
    headers.append(extra);
    headers.append("Cache-Control: no-cache\r\nX-Accel-Buffering: no\r\n");
    relay.started = true;
    var head: u8[>..] = [];
    let conn = relay.connection;
    if conn {
        hpack_encode_response(response, headers, head, false);
        return h2_send_header_block_fc(relay.client, conn, head, false, deadline);
    }
    format_stream_response_head(response, head, headers, relay.keep_alive, false);
    return transport_write_all(relay.client, head);
}

fn power_chat_content(out: u8[>..]&, role: bool, buffered: bool,
    text: const u8[:], reasoning: const u8[:], tools: const u8[:],
) {
    var comma = role;
    out.push('{');
    if role { out.append("\"role\":\"assistant\""); }
    if text.len > 0 || buffered {
        if comma { out.push(','); }
        out.append("\"content\":");
        write_json_string(out, text);
        comma = true;
    }
    if reasoning.len > 0 {
        if comma { out.push(','); }
        out.append("\"reasoning_content\":");
        write_json_string(out, reasoning);
        comma = true;
    }
    if tools.len > 0 {
        if comma { out.push(','); }
        out.append("\"tool_calls\":[");
        out.append(tools);
        out.push(']');
    }
    out.push('}');
}

fn power_encode_chunk(state: PowerOpenAi&, plan: const DistributedPlan&, chunk: json::Node?, event: u8[>..]&) -> bool {
    let valid_shape = if state.chat {
        power_shape(chunk, ["content", "thinking_content", "done", "prompt_tokens", "done_reason", "prompt_eval_duration_ns", "tool_calls"])
    } else { power_shape(chunk, ["text", "done", "prompt_tokens", "done_reason", "prompt_eval_duration_ns", "token_id"]) };
    if !valid_shape { return false; }
    let text, text_valid = json::as_string(json::member(chunk, if state.chat { "content" } else { "text" }));
    let done, done_valid = json::as_bool(json::member(chunk, "done"));
    let reason_node = json::member(chunk, "done_reason");
    let reason, reason_valid = json::as_string(reason_node);
    let thinking_node = json::member(chunk, "thinking_content");
    let thinking, thinking_valid = json::as_string(thinking_node);
    let token_id = json::member(chunk, "token_id");
    let prompt = json::member(chunk, "prompt_tokens");
    let duration = json::member(chunk, "prompt_eval_duration_ns");
    var tools: u8[>..] = [];
    if !text_valid || !done_valid || (!power_optional(reason_node) && !reason_valid) ||
        (!power_optional(thinking_node) && !thinking_valid) ||
        (!power_optional(token_id) && !power_uint(token_id, 4294967295)) ||
        (!power_optional(prompt) && !power_uint(prompt, 4294967295)) ||
        (!power_optional(duration) && !power_uint(duration, 9223372036854775807)) ||
        !power_tool_calls(json::member(chunk, "tool_calls"), tools) { return false; }
    if !power_optional(prompt) {
        let count, _ = json::as_i64(prompt);
        state.prompt_tokens = count;
        state.seen_prompt = true;
    }
    if !done || text.len > 0 || thinking.len > 0 || tools.len > 0 || !power_optional(token_id) {
        state.completion_tokens = min(9223372036854775807 - state.prompt_tokens, state.completion_tokens + 1);
    }
    let finish = if reason_valid { reason } else { "stop" };
    if !state.stream {
        state.body.append(text);
        state.reasoning.append(thinking);
        if tools.len > 0 {
            if state.tools.len > 0 { state.tools.push(','); }
            state.tools.append(tools);
        }
        if done {
            state.finish.clear();
            write_json_string(state.finish, finish);
        }
        return true;
    }
    event.append("data: ");
    power_openai_head(event, state, plan, true);
    event.append(",\"choices\":[{\"index\":0,");
    if state.chat {
        event.append("\"delta\":");
        power_chat_content(event, !state.sent_role, false, text, thinking, tools);
        state.sent_role = true;
    } else {
        event.append("\"logprobs\":null,\"text\":");
        write_json_string(event, text);
    }
    event.append(",\"finish_reason\":");
    if done { write_json_string(event, finish); } else { event.append("null"); }
    event.append("}]}\n\n");
    return true;
}

fn power_decode_frame(line: const u8[:], state: PowerOpenAi&, plan: const DistributedPlan&, event: u8[>..]&) -> bool {
    if state.completed || line.len == 0 { return false; }
    var nodes: json::Node[>..] = [];
    var decoded: u8[>..] = [];
    let root, _ = json::parse(line, nodes, decoded);
    if !power_shape(root, ["schema", "execution_id", "worker_epoch", "execution_profile_sha256", "payload"]) ||
        !power_binding(root, POWER_STREAM_SCHEMA, plan.execution_id, plan.decode_epoch, plan.decode_profile) { return false; }
    let payload = json::member(root, "payload");
    let kind, valid = json::as_string(json::member(payload, "event"));
    if !valid { return false; }
    if bytes_eq(kind, "ready") {
        if state.ready || !power_shape(payload, ["event"]) { return false; }
        state.ready = true;
        return true;
    }
    let sequence, has_sequence = json::as_i64(json::member(payload, "sequence"));
    if !state.ready || !has_sequence || sequence != state.sequence { return false; }
    if bytes_eq(kind, "completed") {
        if !power_shape(payload, ["event", "sequence"]) { return false; }
        state.completed = true;
        return true;
    }
    if !bytes_eq(kind, "chunk") || !power_shape(payload, ["event", "sequence", "response"]) { return false; }
    let response = json::member(payload, "response");
    let endpoint: const u8[:] = if state.chat { "chat-completions" } else { "completions" };
    if !power_shape(response, ["endpoint", "chunk"]) || !power_string_is(response, "endpoint", endpoint) { return false; }
    state.sequence++;
    return power_encode_chunk(state, plan, json::member(response, "chunk"), event);
}

fn power_finish_openai(state: PowerOpenAi&, plan: const DistributedPlan&, out: u8[>..]&) {
    power_openai_head(out, state, plan, false);
    out.append(",\"choices\":[{\"index\":0,");
    if state.chat {
        out.append("\"message\":");
        power_chat_content(out, true, true, state.body, state.reasoning, state.tools);
    } else {
        out.append("\"logprobs\":null,\"text\":");
        write_json_string(out, state.body);
    }
    out.append(",\"finish_reason\":");
    out.append(if state.finish.len > 0 { state.finish } else { "\"stop\"" });
    out.append("}]");
    if state.seen_prompt || state.completion_tokens > 0 { power_openai_usage(out, state); }
    out.push('}');
}

fn power_translate_decode(upstream: Transport, body: PowerBody&, plan: const DistributedPlan&, chat: bool,
    response: HttpMessage&, extra: const u8[:], deadline: i64, relay: DistributedRelay?,
) -> i32 {
    let streaming = plan.openai_stream && relay && relay.enabled;
    var state = PowerOpenAi { created: max(0, now_unix_us() / 1000000), chat: chat, stream: streaming, .. };
    var incoming: u8[>..] = [];
    var offset: i64 = 0;
    var observed: i64 = 0;
    var event: u8[>..] = [];
    loop {
        let n = power_http_piece(upstream, body, incoming, deadline, relay);
        if n < 0 { return if n == -4 { 504 } else { 502 }; }
        if n == 0 { break; }
        observed += n;
        if (!state.ready && observed > POWER_LINE_LIMIT) || (!streaming && observed > POWER_BUFFER_LIMIT) { return 502; }
        var cut = find_byte(incoming, '\n', offset);
        var output: u8[>..] = [];
        while cut >= 0 {
            let end = if cut > offset && incoming[cut - 1] == '\r' { cut - 1 } else { cut };
            event.clear();
            if end - offset > POWER_LINE_LIMIT || !power_decode_frame(incoming[offset..end], state, plan, event) { return 502; }
            output.append(event);
            offset = cut + 1;
            cut = find_byte(incoming, '\n', offset);
        }
        if incoming.len - offset > POWER_LINE_LIMIT { return 502; }
        h2_compact_rx(incoming, offset);
        if streaming && relay && state.ready && !relay.started && !power_begin_stream(response, extra, relay, deadline) { return 502; }
        if streaming && relay && output.len > 0 && !power_emit_event(relay, output, deadline) { return 502; }
    }
    if !state.completed || incoming.len != offset { return 502; }
    if !streaming {
        var json_body: u8[>..] = [];
        power_finish_openai(state, plan, json_body);
        set_json_msg(response, 200, json_body);
        return 200;
    }

    guard relay else { return 502; }
    event.clear();
    if state.seen_prompt || state.completion_tokens > 0 {
        event.append("data: ");
        power_openai_head(event, state, plan, true);
        event.append(",\"choices\":[]");
        power_openai_usage(event, state);
        event.append("}\n\n");
    }
    event.append("data: [DONE]\n\n");
    return if power_emit_event(relay, event, deadline) { 200 } else { 502 };
}
