namespace kgateway;

import std;
import json;

fn a2a_method_needs_authority(method: const u8[:]) -> bool {
    return bytes_eq(method, "GetTask")
        || bytes_eq(method, "CancelTask")
        || bytes_eq(method, "SubscribeToTask")
        || bytes_eq(method, "SendMessage")
        || bytes_eq(method, "SendStreamingMessage");
}

fn a2a_verify_task_ticket(
    pub_pem: const u8[:],
    token: const u8[:],
    audience: const u8[:],
    tenant: const u8[:],
    project: const u8[:],
    env_name: const u8[:],
    subject: const u8[:],
    now_sec: i64,
    out_task: u8[>..]&,
    out_context: u8[>..]&,
    out_has_context: bool&,
    managed: bool = false,
) -> bool {
    out_task.clear();
    out_context.clear();
    out_has_context = false;
    if pub_pem.len == 0 || token.len == 0 || token.len > 4096 { return false; }

    let dot1 = find_byte(token, '.');
    if dot1 <= 0 { return false; }
    let dot2 = find_byte(token, '.', dot1 + 1);
    if dot2 <= dot1 + 1 || dot2 + 1 >= token.len { return false; }
    if find_byte(token, '.', dot2 + 1) >= 0 { return false; }

    var sig: u8[>..] = [];
    if !b64url_decode(token[dot2 + 1..], sig) { return false; }
    if !ed25519_verify_pem(pub_pem, token[..dot2], sig) { return false; }

    var hdr_bytes: u8[>..] = [];
    if !b64url_decode(token[..dot1], hdr_bytes) { return false; }
    var hdoc: json::Node[>..] = [];
    var hdec: u8[>..] = [];
    let hroot, _ = json::parse(hdr_bytes, hdoc, hdec);
    if !hroot { return false; }
    let alg, aok = json::as_string(json::member(hroot, "alg"));
    let typ, tok = json::as_string(json::member(hroot, "typ"));
    if !aok || !tok || !bytes_eq(alg, "EdDSA") || (!bytes_eq(typ, "kgateway-a2a-task") && !bytes_eq(typ, "kfik-a2a-task")) {
        return false;
    }

    var cbytes: u8[>..] = [];
    if !b64url_decode(token[dot1 + 1..dot2], cbytes) { return false; }
    var cdoc: json::Node[>..] = [];
    var cdec: u8[>..] = [];
    let croot, _ = json::parse(cbytes, cdoc, cdec);
    if !croot { return false; }
    if managed {
        let valid = if json::member(croot, "context") {
            json_exact_object_fields(croot, ["audience", "tenant", "project", "env", "subject", "task", "context", "exp"])
        } else {
            json_exact_object_fields(croot, ["audience", "tenant", "project", "env", "subject", "task", "exp"])
        };
        if !valid { return false; }
    }

    let exp, eok = json::as_i64(json::member(croot, "exp"));
    if !eok || now_sec >= exp { return false; }

    let c_aud, ok1 = json::as_string(json::member(croot, "audience"));
    let c_ten, ok2 = json::as_string(json::member(croot, "tenant"));
    let c_prj, ok3 = json::as_string(json::member(croot, "project"));
    let c_env, ok4 = json::as_string(json::member(croot, "env"));
    let c_sub, ok5 = json::as_string(json::member(croot, "subject"));
    let c_tsk, ok6 = json::as_string(json::member(croot, "task"));
    if !ok1 || !ok2 || !ok3 || !ok4 || !ok5 || !ok6 { return false; }
    if !bytes_eq(c_aud, audience)
        || !bytes_eq(c_ten, tenant)
        || !bytes_eq(c_prj, project)
        || !bytes_eq(c_env, env_name)
        || !bytes_eq(c_sub, subject)
        || !valid_id(c_tsk)
    {
        return false;
    }

    let ctx_node = json::member(croot, "context");
    if ctx_node {
        match ctx_node.val {
            Null => { if !managed { return false; } },
            _ => {
                let c_ctx, cok = json::as_string(ctx_node);
                if !cok || !valid_id(c_ctx) { return false; }
                out_context.append(c_ctx);
                out_has_context = true;
            },
        }
    }

    out_task.append(c_tsk);
    return true;
}

recursive fn a2a_write_rewritten_node(
    out: u8[>..]&,
    node: json::Node&,
    depth: i64,
    in_params: bool,
    in_message: bool,
    is_send_msg: bool,
    verified_task: const u8[:],
) {
    match node.val {
        Null => out.append("null"),
        Bool b => out.append(if b.v { "true" } else { "false" }),
        Int i => format(out, i.v),
        Num x => json::format_number(out, x.v),
        Str s => write_json_string(out, s.s),
        Arr _ => {
            out.push('[');
            var c = node.first;
            var first = true;
            while c {
                if !first { out.push(','); }
                first = false;
                a2a_write_rewritten_node(out, c, depth + 1, false, false, is_send_msg, verified_task);
                c .= c.next;
            }
            out.push(']');
        },
        Obj _ => {
            out.push('{');
            var c = node.first;
            var first = true;
            while c {
                if !first { out.push(','); }
                first = false;
                write_json_string(out, c.key);
                out.push(':');
                let child_params = depth == 0 && bytes_eq(c.key, "params");
                let child_msg = in_params && bytes_eq(c.key, "message");
                let replace_here = (is_send_msg && in_message && bytes_eq(c.key, "taskId"))
                    || (!is_send_msg && in_params && bytes_eq(c.key, "id"));
                if replace_here {
                    write_json_string(out, verified_task);
                } else {
                    a2a_write_rewritten_node(out, c, depth + 1, child_params, child_msg, is_send_msg, verified_task);
                }
                c .= c.next;
            }
            out.push('}');
        },
    }
}

// Authorizes A2A JSON-RPC task method tickets and rewrites inner taskId/id.
// Returns:
//   0   -> method requires no ticket authority or pass-through (new SendMessage)
//   200 -> ticket verified and `out_body` contains rewritten JSON-RPC request
//   400 -> malformed JSON-RPC params
//   403 -> invalid or cross-owner task ticket
//   503 -> A2A verification key unavailable
fn a2a_authorize_and_rewrite_body(
    pub_pem: const u8[:],
    body_json: const u8[:],
    audience: const u8[:],
    tenant: const u8[:],
    project: const u8[:],
    env_name: const u8[:],
    subject: const u8[:],
    now_sec: i64,
    out_body: u8[>..]&,
    out_err: u8[>..]&,
    managed: bool = false,
) -> i32 {
    out_body.clear();
    out_err.clear();
    var doc: json::Node[>..] = [];
    var dec: u8[>..] = [];
    let root, _ = json::parse(body_json, doc, dec);
    if !root { return 0; }
    let meth, mok = json::as_string(json::member(root, "method"));
    if !mok || !a2a_method_needs_authority(meth) { return 0; }

    let params = json::member(root, "params");
    if !params {
        out_err.append("a2a request missing params");
        return 400;
    }

    let is_send = bytes_eq(meth, "SendMessage") || bytes_eq(meth, "SendStreamingMessage");
    var tok_buf: u8[>..] = [];
    var has_ctx_req = false;
    var ctx_req_buf: u8[>..] = [];

    if is_send {
        let msg = json::member(params, "message");
        if !msg || (managed && !platform_object(msg)) {
            out_err.append("a2a message request missing params.message");
            return 400;
        }
        let ctx_node = json::member(msg, "contextId");
        if ctx_node {
            let cs, cok = json::as_string(ctx_node);
            if !cok {
                out_err.append("invalid a2a contextId");
                return 400;
            }
            has_ctx_req = true;
            ctx_req_buf.append(cs);
        }
        let tid_node = json::member(msg, "taskId");
        if !tid_node {
            if has_ctx_req {
                out_err.append("contextId requires an authorized taskId ticket");
                return 403;
            }
            return 0;
        }
        let ts, tok = json::as_string(tid_node);
        if !tok {
            out_err.append("invalid a2a taskId");
            return 400;
        }
        tok_buf.append(ts);
    } else {
        let id_node = json::member(params, "id");
        if !id_node {
            out_err.append("a2a task request missing params.id");
            return 400;
        }
        let ts, tok = json::as_string(id_node);
        if !tok {
            out_err.append("invalid a2a task id");
            return 400;
        }
        tok_buf.append(ts);
    }

    if pub_pem.len == 0 {
        out_err.append("a2a task verification key not configured");
        return 503;
    }

    var v_task: u8[>..] = [];
    var v_ctx: u8[>..] = [];
    var has_v_ctx = false;
    if !a2a_verify_task_ticket(pub_pem, tok_buf, audience, tenant, project, env_name, subject, now_sec,
        v_task, v_ctx, has_v_ctx, managed) {
        out_err.append("a2a task ticket denied");
        return 403;
    }
    if has_ctx_req {
        if !has_v_ctx || !bytes_eq(ctx_req_buf, v_ctx) {
            out_err.append("a2a task contextId scope mismatch");
            return 403;
        }
    }

    a2a_write_rewritten_node(out_body, root, 0, false, false, is_send, v_task);
    return 200;
}
