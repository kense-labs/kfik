namespace kgateway;

import std;

let INFERENCE_USAGE_SCHEMA = "a3s.gateway.usage-lifecycle.v1";
let INFERENCE_TERMINAL_RESERVATION: i64 = 2 * MANAGED_USAGE_RECORD_LINE_LIMIT;

fn managed_inference_usage_evidence(
    cfg: GatewayConfig&, credential: ManagedInferenceCredential&, route: ManagedInferenceRoute&,
    model: ManagedInferenceModel&, request_id: const u8[:], endpoint: i64, out: u8[>..]&,
) {
    out.append("{\"request_id\":");
    write_json_string(out, request_id);
    out.append(",\"correlation_id\":");
    write_json_string(out, request_id);
    out.append(",\"environment_id\":");
    write_json_string(out, cfg_str(cfg, credential.environment_id));
    out.append(",\"credential_id\":");
    write_json_string(out, cfg_str(cfg, credential.id));
    out.append(",\"credential_generation\":");
    format(out, credential.generation);
    out.append(",\"route_id\":");
    write_json_string(out, cfg_str(cfg, route.id));
    out.append(",\"route_policy_revision\":");
    format(out, route.revision);
    out.append(",\"endpoint\":");
    write_json_string(out, if endpoint == 2 { "chat-completions" }
        else if endpoint == 4 { "completions" } else { "embeddings" });
    out.append(",\"model_alias\":");
    write_json_string(out, cfg_str(cfg, model.alias));
    out.append(",\"model_id\":");
    write_json_string(out, cfg_str(cfg, model.id));
    out.push('}');
}

fn managed_inference_usage_event(
    kind: const u8[:], evidence: const u8[:], target_id: const u8[:], attempt_id: const u8[:],
    outcome: const u8[:], status: i32, duration_ms: i64, tokens: i64, out: u8[>..]&,
) {
    out.append("{\"schema\":");
    write_json_string(out, INFERENCE_USAGE_SCHEMA);
    out.append(",\"kind\":");
    write_json_string(out, kind);
    out.append(",\"occurred_at\":");
    snapshot_write_time(out, now_unix_us());
    out.append(",\"request\":");
    out.append(evidence);
    if attempt_id.len > 0 {
        out.append(",\"attempt\":{\"attempt_id\":");
        write_json_string(out, attempt_id);
        out.append(",\"target_id\":");
        write_json_string(out, target_id);
        out.push('}');
    }
    if outcome.len > 0 {
        out.append(",\"outcome\":");
        write_json_string(out, outcome);
        if status >= 100 && status <= 599 {
            out.append(",\"http_status\":");
            format(out, status);
        }
        out.append(",\"duration_ms\":");
        format(out, duration_ms);
        out.append(",\"measurement_completeness\":");
        write_json_string(out, if tokens >= 0 { "upstream_usage" } else { "unknown" });
        if tokens >= 0 {
            out.append(",\"total_tokens\":");
            format(out, tokens);
        }
    }
    out.push('}');
}

fn managed_inference_usage_write(
    db: u64, gateway_id: const u8[:], evidence: const u8[:], target_id: const u8[:],
    attempt_id: const u8[:], outcome: const u8[:], status: i32, duration_ms: i64, tokens: i64,
    attempt_duration_ms: i64 = -1,
) -> bool {
    var request_id: u8[>..] = [];
    var terminal_attempt_id: u8[>..] = [];
    var request: u8[>..] = [];
    var attempt: u8[>..] = [];
    if !uuid_v4(request_id) || !uuid_v4(terminal_attempt_id) { return false; }
    let terminal = outcome.len > 0;
    managed_inference_usage_event(if terminal { "request_terminal" } else { "request_started" },
        evidence, "", "", outcome, status, duration_ms, tokens, request);
    managed_inference_usage_event(if terminal { "attempt_terminal" } else { "attempt_started" },
        evidence, target_id, attempt_id, outcome, status, if attempt_duration_ms < 0 { duration_ms } else { attempt_duration_ms },
        tokens, attempt);
    if terminal {
        return managed_usage_write_events(db, gateway_id, terminal_attempt_id, attempt,
            request_id, request, -INFERENCE_TERMINAL_RESERVATION);
    }
    return managed_usage_write_events(db, gateway_id, request_id, request,
        terminal_attempt_id, attempt, INFERENCE_TERMINAL_RESERVATION);
}

fn managed_inference_usage_next(db: u64, gateway_id: const u8[:], evidence: const u8[:],
    previous_target: const u8[:], previous_attempt: const u8[:], elapsed_ms: i64,
    target: const u8[:], attempt: const u8[:],
) -> bool {
    if evidence.len == 0 { return true; }
    var terminal_id: u8[>..] = [];
    var started_id: u8[>..] = [];
    if !uuid_v4(terminal_id) || !uuid_v4(started_id) { return false; }
    var terminal: u8[>..] = [];
    var started: u8[>..] = [];
    managed_inference_usage_event("attempt_terminal", evidence, previous_target, previous_attempt,
        "fallback", 0, elapsed_ms, -1, terminal);
    managed_inference_usage_event("attempt_started", evidence, target, attempt, "", 0, 0, -1, started);
    // Persist the boundary before sending the next attempt. The request keeps its terminal reservation.
    return managed_usage_write_events(db, gateway_id, terminal_id, terminal, started_id, started, 0);
}
