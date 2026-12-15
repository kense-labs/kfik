//! Narrow ABI for the shared Sentry policy engine. kgateway owns the proxy transport.

use a3s_sentry::{Direction, InlineDecision, Sentry};
use serde_json::json;
use std::collections::HashMap;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::ptr;
use std::slice;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Bytes {
    data: *const u8,
    len: i64,
}

impl Bytes {
    unsafe fn view(&self) -> Option<&[u8]> {
        if self.len == 0 {
            return Some(&[]);
        }
        if self.len < 0 || self.data.is_null() {
            return None;
        }
        Some(slice::from_raw_parts(self.data, self.len as usize))
    }

    unsafe fn text(&self) -> Option<&str> {
        std::str::from_utf8(self.view()?).ok()
    }
}

pub struct Engine {
    sentry: Option<Sentry>,
    error: String,
}

pub struct ResultBody {
    body: Vec<u8>,
    reason: String,
    trace: Vec<u8>,
    restores: HashMap<String, String>,
    blocked: bool,
}

#[no_mangle]
pub unsafe extern "C" fn kgw_sentry_open(config: Bytes) -> *mut Engine {
    let result = catch_unwind(AssertUnwindSafe(|| match config.text() {
        Some(text) => Sentry::create(text).map_err(|e| e.to_string()),
        None => Err("Sentry configuration is not UTF-8".into()),
    }));
    let engine = match result {
        Ok(Ok(sentry)) => Engine { sentry: Some(sentry), error: String::new() },
        Ok(Err(error)) => Engine { sentry: None, error },
        Err(_) => Engine { sentry: None, error: "Sentry configuration failed".into() },
    };
    Box::into_raw(Box::new(engine))
}

#[no_mangle]
pub unsafe extern "C" fn kgw_sentry_open_error(engine: *const Engine) -> Bytes {
    view((*engine).error.as_bytes())
}

#[no_mangle]
pub unsafe extern "C" fn kgw_sentry_close(engine: *mut Engine) {
    if !engine.is_null() {
        drop(Box::from_raw(engine));
    }
}

#[no_mangle]
pub unsafe extern "C" fn kgw_sentry_upstream(raw: Bytes) -> *mut ResultBody {
    let Some(text) = raw.text() else { return ptr::null_mut() };
    let Ok(url) = url::Url::parse(text) else { return ptr::null_mut() };
    if !matches!(url.scheme(), "http" | "https") || url.host_str().is_none() || url.port() == Some(0)
        || !url.username().is_empty() || url.password().is_some() || url.query().is_some()
        || url.fragment().is_some()
    {
        return ptr::null_mut();
    }
    let body = url.as_str().trim_end_matches('/').as_bytes().to_vec();
    Box::into_raw(Box::new(ResultBody {
        body, reason: String::new(), trace: Vec::new(), restores: HashMap::new(), blocked: false,
    }))
}

fn audit(decision: &InlineDecision, agent: &str, path: &str, direction: Direction) -> Vec<u8> {
    let blocked = decision.blocked();
    if direction == Direction::Response && !blocked && decision.redactions.is_empty() {
        return Vec::new();
    }
    json!({
        "agent": agent,
        "path": path,
        "direction": direction,
        "verdict": if blocked { "block" } else { "allow" },
        "tier": format!("{:?}", decision.decision.tier),
        "severity": format!("{:?}", decision.decision.severity),
        "reason": &decision.decision.reason,
        "redacted": decision.redactions.len(),
        "blocked": blocked,
    }).to_string().into_bytes()
}

fn inspect(sentry: &Sentry, prior: Option<&ResultBody>, agent: &str, path: &str, input: &[u8]) -> ResultBody {
    let Ok(text) = std::str::from_utf8(input) else {
        return ResultBody {
            body: input.to_vec(), reason: String::new(), trace: Vec::new(), restores: HashMap::new(), blocked: false,
        };
    };
    if let Some(request) = prior {
        let mut restored = text.to_owned();
        for (placeholder, value) in &request.restores {
            restored = restored.replace(placeholder, value);
        }
        let decision = sentry.inspect_wire(&restored, Direction::Response);
        let trace = audit(&decision, agent, path, Direction::Response);
        let blocked = decision.blocked();
        ResultBody {
            body: if blocked { Vec::new() } else { restored.into_bytes() },
            reason: decision.decision.reason, trace, restores: HashMap::new(), blocked,
        }
    } else {
        let decision = sentry.inspect_wire(text, Direction::Request);
        let trace = audit(&decision, agent, path, Direction::Request);
        let blocked = decision.blocked();
        let (masked, restores) = if blocked { (String::new(), HashMap::new()) } else { decision.apply(text) };
        ResultBody { body: masked.into_bytes(), reason: decision.decision.reason, trace, restores, blocked }
    }
}

#[no_mangle]
pub unsafe extern "C" fn kgw_sentry_inspect(
    engine: *const Engine, prior: *const ResultBody, agent: Bytes, path: Bytes, body: Bytes,
) -> *mut ResultBody {
    let Some(sentry) = engine.as_ref().and_then(|engine| engine.sentry.as_ref()) else { return ptr::null_mut() };
    let (Some(agent), Some(path), Some(body)) = (agent.text(), path.text(), body.view()) else { return ptr::null_mut() };
    match catch_unwind(AssertUnwindSafe(|| inspect(sentry, prior.as_ref(), agent, path, body))) {
        Ok(result) => Box::into_raw(Box::new(result)),
        Err(_) => ptr::null_mut(),
    }
}

fn view(bytes: &[u8]) -> Bytes {
    Bytes { data: bytes.as_ptr(), len: bytes.len() as i64 }
}

#[no_mangle]
pub unsafe extern "C" fn kgw_sentry_result_body(result: *const ResultBody) -> Bytes {
    view(&(*result).body)
}

#[no_mangle]
pub unsafe extern "C" fn kgw_sentry_result_reason(result: *const ResultBody) -> Bytes {
    view((*result).reason.as_bytes())
}

#[no_mangle]
pub unsafe extern "C" fn kgw_sentry_result_trace(result: *const ResultBody) -> Bytes {
    view(&(*result).trace)
}

#[no_mangle]
pub unsafe extern "C" fn kgw_sentry_result_blocked(result: *const ResultBody) -> u8 {
    u8::from((*result).blocked)
}

#[no_mangle]
pub unsafe extern "C" fn kgw_sentry_result_free(result: *mut ResultBody) {
    if !result.is_null() {
        drop(Box::from_raw(result));
    }
}
