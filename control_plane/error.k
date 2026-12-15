namespace kgateway;

import std;

enum ControlErrCode {
    Invalid,
    Unauthorized,
    Forbidden,
    NotFound,
    Conflict,
    Contract,
    Internal,
}

fn control_err_status(c: ControlErrCode) -> i32 {
    match c {
        Invalid => 400,
        Unauthorized => 401,
        Forbidden => 403,
        NotFound => 404,
        Conflict => 409,
        Contract => 422,
        Internal => 500,
    }
}

fn control_err_slug(c: ControlErrCode) -> const u8[:] {
    match c {
        Invalid => "invalid_request",
        Unauthorized => "unauthorized",
        Forbidden => "forbidden",
        NotFound => "not_found",
        Conflict => "conflict",
        Contract => "contract_violation",
        Internal => "internal_error",
    }
}

fn format_control_error_json(c: ControlErrCode, msg: const u8[:], out: u8[>..]&) {
    out.append("{\"error\":{\"code\":");
    write_json_string(out, control_err_slug(c));
    out.append(",\"message\":");
    write_json_string(out, msg);
    out.append("}}");
}

fn send_control_error(t: Transport, c: ControlErrCode, msg: const u8[:], keep_alive: bool = true) -> bool {
    var body: u8[>..] = [];
    format_control_error_json(c, msg, body);
    return http_send_json(t, control_err_status(c), body, keep_alive);
}
