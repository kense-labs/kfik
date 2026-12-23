namespace kgateway;

import std;
import json;

fn managed_inference_error(
    client: Transport, capture: bool, req: HttpMessage&, response: HttpMessage&, status: i32,
    extra: u8[>..]&, stats: GatewayRuntimeStats&, started: i64, retry_seconds: i64 = 0,
) -> bool {
    var headers: u8[>..] = [];
    if status == 401 { headers.append("WWW-Authenticate: Bearer realm=\"a3s-inference\"\r\n"); }
    if retry_seconds > 0 {
        headers.append("Retry-After: ");
        format(headers, retry_seconds);
        headers.append("\r\n");
    }
    let body: const u8[:] = if status == 401 {
        "{\"error\":{\"message\":\"Invalid authentication credentials.\",\"type\":\"invalid_request_error\",\"param\":null,\"code\":\"invalid_api_key\"}}"
    } else if status == 404 {
        "{\"error\":{\"message\":\"The requested inference resource was not found.\",\"type\":\"invalid_request_error\",\"param\":null,\"code\":\"not_found\"}}"
    } else if status == 429 {
        "{\"error\":{\"message\":\"Inference request rate limit exceeded.\",\"type\":\"rate_limit_error\",\"param\":null,\"code\":\"rate_limit_exceeded\"}}"
    } else if status == 430 {
        "{\"error\":{\"message\":\"Inference concurrency limit exceeded.\",\"type\":\"rate_limit_error\",\"param\":null,\"code\":\"concurrency_limit_exceeded\"}}"
    } else if status == 400 {
        "{\"error\":{\"message\":\"Invalid inference request body.\",\"type\":\"invalid_request_error\",\"param\":null,\"code\":\"invalid_request\"}}"
    } else if status == 507 {
        "{\"error\":{\"message\":\"Durable inference usage is temporarily unavailable.\",\"type\":\"server_error\",\"param\":null,\"code\":\"usage_unavailable\"}}"
    } else {
        "{\"error\":{\"message\":\"Inference authorization is temporarily unavailable.\",\"type\":\"server_error\",\"param\":null,\"code\":\"authorization_unavailable\"}}"
    };
    extra.append(headers);
    stats.rejected_requests++;
    var sent: i32 = 0;
    let wire_status = if status == 430 { 429 } else if status == 507 { 503 } else { status };
    return respond_edge_json_hdrs(client, capture, req.keep_alive, wire_status,
        body, extra, response, sent, stats, started);
}

fn managed_inference_bearer(req: HttpMessage&) -> const u8[:] {
    let token = msg_single_bearer(req);
    if token.len > 512 || !starts_with(token, "a3s_inf_") { return ""; }
    for c in token {
        if !is_ascii_alnum(c) && c != '-' && c != '.' && c != '_' && c != '~' &&
            c != '+' && c != '/' && c != '=' { return ""; }
    }
    return token;
}

fn managed_inference_authenticate(cfg: GatewayConfig&, req: HttpMessage&) -> i64 {
    let token = managed_inference_bearer(req);
    if token.len == 0 { return -1; }
    let now = now_unix_us();
    for ci in cfg.managed_inference_credentials.len {
        let credential .= cfg.managed_inference_credentials[ci];
        let prefix = cfg_str(cfg, credential.prefix);
        if token.len <= prefix.len || !starts_with(token, prefix) { continue; }
        if credential.revoked || credential.expires_at <= now { return -1; }
        let result = verify_managed_inference_key(token, cfg_str(cfg, credential.verifier));
        if result < 0 { return -2; }
        return if result == 1 && credential.expires_at > now_unix_us() { ci } else { -1 };
    }
    return -1;
}

fn managed_inference_endpoint(method: const u8[:], path: const u8[:]) -> i64 {
    if bytes_eq(method, "GET") && bytes_eq(path, "/v1/models") { return 1; }
    if !bytes_eq(method, "POST") { return 0; }
    return if bytes_eq(path, "/v1/chat/completions") { 2 }
        else if bytes_eq(path, "/v1/completions") { 4 }
        else if bytes_eq(path, "/v1/embeddings") { 8 }
        else { 0 };
}

fn managed_inference_models(cfg: GatewayConfig&, grant: ManagedInferenceGrant&, out: u8[>..]&) {
    var ordered: Span[>..] = [];
    for i in grant.models_start..grant.models_end {
        let candidate = cfg.managed_inference_model_grants[i];
        let alias = cfg_str(cfg, candidate);
        var index = ordered.len;
        ordered.push(candidate);
        while index > 0 && bytes_lt(alias, cfg_str(cfg, ordered[index - 1])) {
            ordered[index] = ordered[index - 1];
            index--;
        }
        ordered[index] = candidate;
    }
    out.append("{\"data\":[");
    for i in ordered.len {
        let alias = cfg_str(cfg, ordered[i]);
        if i > 0 {
            if bytes_eq(alias, cfg_str(cfg, ordered[i - 1])) { continue; }
            out.push(',');
        }
        out.append("{\"created\":0,\"id\":");
        write_json_string(out, alias);
        out.append(",\"object\":\"model\",\"owned_by\":\"a3s\"}");
    }
    out.append("],\"object\":\"list\"}");
}

fn managed_inference_model_granted(cfg: GatewayConfig&, grant: ManagedInferenceGrant&, alias: const u8[:]) -> bool {
    for i in grant.models_start..grant.models_end {
        if bytes_eq(alias, cfg_str(cfg, cfg.managed_inference_model_grants[i])) { return true; }
    }
    return false;
}

fn managed_inference_routed_body(body: const u8[:], upstream_model: const u8[:], cache_key: const u8[:], out: u8[>..]&) -> bool {
    var nodes: json::Node[>..] = [];
    var decoded: u8[>..] = [];
    let root, _ = json::parse(body, nodes, decoded);
    if !root { return false; }
    out.append("{\"model\":");
    write_json_string(out, upstream_model);
    if cache_key.len > 0 {
        out.append(",\"prompt_cache_key\":");
        write_json_string(out, cache_key);
    }
    var node = root.first;
    while node {
        let name = node.key;
        if !bytes_eq(name, "model") && !bytes_eq(name, "prompt_cache_key") {
            out.push(',');
            write_json_string(out, name);
            out.push(':');
            write_json_node(out, node, JsonStyle.Compact, 0);
        }
        node .= node.next;
    }
    out.push('}');
    return true;
}

fn managed_inference_record_completion(mw: MiddlewareState&, stats: GatewayRuntimeStats&,
    gateway_id: const u8[:], evidence: const u8[:], target_id: const u8[:], attempt_id: const u8[:],
    started: i64, status: i32, terminal_status: i32, disconnected: bool,
    usage_found: bool, prompt: i64, completion: i64, failed_stream: bool = false, attempt_started: i64 = 0,
) -> i64 {
    var actual: i64 = -1;
    if status >= 200 && status < 300 && usage_found {
        actual = prompt + min(completion, INFERENCE_MAX_CREDIT - prompt);
        stats.llm_prompt_tokens += prompt;
        stats.llm_completion_tokens += completion;
    }
    if evidence.len > 0 {
        let outcome = if disconnected { "disconnected" }
            else if !failed_stream && status >= 200 && status < 300 { "succeeded" } else { "failed" };
        let now = now_unix_us();
        if !managed_inference_usage_write(mw.rl_db, gateway_id, evidence, target_id, attempt_id, outcome,
            terminal_status, max(0, (now - started) / 1000), actual,
            if attempt_started > 0 { max(0, (now - attempt_started) / 1000) } else { -1 }) {
            write_stderr("kgateway: failed committing managed inference usage terminal\n");
        }
    }
    stats.proxied_requests++;
    stats_record_response(stats, status, now_unix_us() - started);
    return actual;
}

fn managed_power_plan(cfg: GatewayConfig&, service: i64, prefill: i64, decode: i64,
    model: ManagedInferenceModel, attempt_id: const u8[:], stream: bool, key: const u8[:],
) -> DistributedPlan {
    if prefill < 0 || decode < 0 { return DistributedPlan { .. }; }
    let svc = cfg.services[service];
    let p = svc.servers[prefill];
    let d = svc.servers[decode];
    let pw = find_inference_worker_index(cfg, cfg_str(cfg, p.unit_id));
    let dw = find_inference_worker_index(cfg, cfg_str(cfg, d.unit_id));
    var authorization: u8[>..] = [];
    authorization.append("Authorization: Bearer ");
    authorization.append(key);
    authorization.append("\r\n");
    return DistributedPlan { prefill_url: h2_owned_bytes(cfg_str(cfg, p.url)), decode_url: h2_owned_bytes(cfg_str(cfg, d.url)),
        prefill_epoch: h2_owned_bytes(cfg_str(cfg, cfg.inference_workers[pw].worker_epoch)),
        decode_epoch: h2_owned_bytes(cfg_str(cfg, cfg.inference_workers[dw].worker_epoch)),
        prefill_profile: h2_owned_bytes(cfg_str(cfg, cfg.inference_workers[pw].profile_sha256)),
        decode_profile: h2_owned_bytes(cfg_str(cfg, cfg.inference_workers[dw].profile_sha256)),
        auth_headers: copy(authorization), ca_file: h2_owned_bytes(cfg_str(cfg, svc.tls_ca_file)),
        timeout_ms: model.scheduling.execution_timeout_ms, power: true, execution_id: h2_owned_bytes(attempt_id),
        external_model: h2_owned_bytes(cfg_str(cfg, model.alias)), openai_stream: stream, .. };
}

fn managed_inference_attempt_headers(request_id: const u8[:], attempt_id: const u8[:], headers: u8[>..]&) {
    headers.clear();
    headers.append("X-Request-Id: ");
    headers.append(request_id);
    headers.append("\r\nX-A3s-Attempt-Id: ");
    headers.append(attempt_id);
    headers.append("\r\n");
}

fn managed_inference_release_pair(balancer: BalancerPool&, attempt: ManagedInferenceAttempt) {
    if attempt.prefill >= 0 { h2_abandon_backend_lease(balancer, attempt.service, attempt.prefill); }
    if attempt.decode >= 0 { h2_abandon_backend_lease(balancer, attempt.service, attempt.decode); }
}

fn managed_inference_take_pair(cfg: GatewayConfig&, balancer: BalancerPool&, attempt: ManagedInferenceAttempt) -> bool {
    if attempt.prefill < 0 { return true; }
    if forward_pick_backend(cfg, balancer, attempt.service, attempt.prefill, true) < 0 { return false; }
    if forward_pick_backend(cfg, balancer, attempt.service, attempt.decode, true) >= 0 { return true; }
    h2_abandon_backend_lease(balancer, attempt.service, attempt.prefill);
    return false;
}

fn managed_pool_name(cfg: GatewayConfig&, route: ManagedInferenceRoute, model: ManagedInferenceModel, name: u8[>..]&) {
    name.append("managed/");
    name.append(cfg_str(cfg, route.id));
    name.push('/');
    name.append(cfg_str(cfg, model.id));
    for value in [model.scheduling.phase, model.scheduling.max_concurrent, model.scheduling.max_queued,
        model.scheduling.queue_timeout_ms, model.scheduling.execution_timeout_ms] {
        name.push('/');
        format(name, value);
    }
    name.push('/');
    name.append(cfg_str(cfg, model.scheduling.api_key_env));
    name.push(if model.scheduling.prompt_cache_affinity { '1' } else { '0' });
}

fn managed_pool_error(client: Transport, capture: bool, req: HttpMessage&, response: HttpMessage&, full: bool,
    extra: u8[>..]&, stats: GatewayRuntimeStats&, started: i64,
) -> bool {
    let body: const u8[:] = if full {
        "{\"error\":{\"message\":\"Inference pool queue is full.\",\"type\":\"rate_limit_error\",\"param\":null,\"code\":\"pool_queue_full\"}}"
    } else {
        "{\"error\":{\"message\":\"Inference pool queue deadline elapsed.\",\"type\":\"rate_limit_error\",\"param\":null,\"code\":\"pool_queue_timeout\"}}"
    };
    extra.append("Retry-After: 1\r\n");
    stats.rejected_requests++;
    var status: i32 = 0;
    return respond_edge_json_hdrs(client, capture, req.keep_alive, 429, body, extra, response, status, stats, started);
}

fn managed_inference_admit(
    client: Transport, capture: bool, req: HttpMessage&, cfg: GatewayConfig&, route_index: i64,
    balancer: BalancerPool&, mw: MiddlewareState&, stats: GatewayRuntimeStats&, response: HttpMessage&,
    extra_resp: u8[>..]&, stream_id: u64, streamed: bool&, pool: UpstreamPool&, started: i64,
    h2_conn: H2Connection? = null, queued_pool: const u8[:] = "", http1_relay: Http1Relay? = null,
) -> bool {
    var admitted_pool: u8[>..] = [];
    admitted_pool.append(queued_pool);
    var deferred_to_relay = false;
    defer if admitted_pool.len > 0 && !deferred_to_relay { inference_pool_release(mw, admitted_pool); };
    if !managed_http_protocol_allowed(req) {
        return managed_inference_error(client, capture, req, response, 404, extra_resp, stats, started);
    }
    if cfg.managed_inference_expiry <= now_unix_us() {
        return managed_inference_error(client, capture, req, response, 503, extra_resp, stats, started);
    }
    var path: u8[>..] = [];
    path.append(msg_str(req, req.path));
    let method = msg_str(req, req.method);
    let endpoint = managed_inference_endpoint(method, path);
    if endpoint == 0 {
        return managed_inference_error(client, capture, req, response, 404, extra_resp, stats, started);
    }
    let ci = managed_inference_authenticate(cfg, req);
    if ci < 0 {
        return managed_inference_error(client, capture, req, response, if ci == -2 { 503 } else { 401 },
            extra_resp, stats, started);
    }
    let route .= cfg.managed_inference_routes[route_index];
    let credential .= cfg.managed_inference_credentials[ci];
    var gi = -1;
    for i in route.grants_start..route.grants_end {
        if bytes_eq(cfg_str(cfg, credential.id), cfg_str(cfg, cfg.managed_inference_grants[i].credential_id)) {
            gi = i;
            break;
        }
    }
    if gi < 0 || (cfg.managed_inference_grants[gi].endpoints & endpoint) == 0 {
        return managed_inference_error(client, capture, req, response, 404, extra_resp, stats, started);
    }
    let grant .= cfg.managed_inference_grants[gi];
    var reservation = 0;
    var model_index = -1;
    var requested_stream = false;
    var cache_key: u8[>..] = [];
    if endpoint != 1 {
        let body = msg_str(req, req.body);
        var operation: u8[>..] = [];
        var model: u8[>..] = [];
        var problem: u8[>..] = [];
        if openai_inspect_request_ex(method, path, body, operation, model, requested_stream, cache_key, problem) != 200 {
            return managed_inference_error(client, capture, req, response, 400, extra_resp, stats, started);
        }
        let mi = managed_inference_model_index(cfg, route, model);
        if mi < 0 || !managed_inference_model_granted(cfg, grant, model) {
            return managed_inference_error(client, capture, req, response, 404, extra_resp, stats, started);
        }
        model_index = mi;
        reservation = managed_inference_reservation(body, operation);
    }
    if cfg.managed_inference_expiry <= now_unix_us() ||
        cfg.managed_snapshot_generation != snapshot_generation_get() {
        return managed_inference_error(client, capture, req, response, 503, extra_resp, stats, started);
    }
    if model_index >= 0 {
        let scheduled_model = cfg.managed_inference_models[model_index];
        let scheduling = scheduled_model.scheduling;
        if scheduling.phase != 0 {
            if endpoint != 2 && endpoint != 4 && scheduling.phase == 4 {
                return managed_inference_error(client, capture, req, response, 404, extra_resp, stats, started);
            }
            var name: u8[>..] = [];
            managed_pool_name(cfg, route, scheduled_model, name);
            if queued_pool.len > 0 && !bytes_eq(queued_pool, name) {
                return managed_inference_error(client, capture, req, response, 503, extra_resp, stats, started);
            }
            if queued_pool.len == 0 {
                var rc: i32 = 1;
                if h2_conn {
                    rc = inference_pool_begin(mw, name, scheduling.max_concurrent, scheduling.max_queued);
                    if rc == 2 {
                        if h2_park_admission(h2_conn, req, extra_resp, EdgeForwarding { started: started, .. },
                            EDGE_WAIT_MANAGED_INFERENCE, scheduling.queue_timeout_ms, name, route_index, scheduling.max_concurrent) {
                            return true;
                        }
                        inference_pool_release_queue(mw, name);
                        rc = 1;
                    }
                } else if http1_relay && !capture {
                    rc = inference_pool_begin(mw, name, scheduling.max_concurrent, scheduling.max_queued);
                    if rc == 2 {
                        http1_park_admission(http1_relay, req, name, EDGE_WAIT_MANAGED_INFERENCE,
                            scheduling.max_concurrent, scheduling.queue_timeout_ms, started, route_index);
                        return true;
                    }
                } else {
                    rc = inference_pool_admit(mw, name, scheduling.max_concurrent, scheduling.max_queued, scheduling.queue_timeout_ms);
                }
                if rc != 0 { return managed_pool_error(client, capture, req, response, rc == 1, extra_resp, stats, started); }
                admitted_pool.append(name);
            }
        }
    }
    var key: u8[>..] = [];
    key.append(cfg_str(cfg, route.id));
    key.push('/');
    format(key, route.revision);
    key.push('/');
    key.append(cfg_str(cfg, credential.id));
    key.push('/');
    format(key, credential.generation);
    for limit in [grant.concurrency, grant.rpm, grant.burst, grant.tpm] {
        key.push('/');
        format(key, limit);
    }
    var retry = 0;
    let permitted = inference_grant_budget(mw.rl_db, key, grant, reservation, -1, false, retry);
    if permitted != 200 {
        return managed_inference_error(client, capture, req, response, permitted, extra_resp, stats, started, retry);
    }
    var actual = -1;
    defer if !deferred_to_relay {
        var unused = 0;
        let _ = inference_grant_budget(mw.rl_db, key, grant, reservation, actual, true, unused);
    };
    var status: i32 = 0;
    if endpoint == 1 {
        var models: u8[>..] = [];
        managed_inference_models(cfg, grant, models);
        return respond_edge_json_metric(client, capture, req.keep_alive, 200, models, response, status, stats, started);
    }
    var request_id: u8[>..] = [];
    var attempt_id: u8[>..] = [];
    if !uuid_v4(request_id) || !uuid_v4(attempt_id) {
        return managed_inference_error(client, capture, req, response, 503, extra_resp, stats, started);
    }
    var evidence: u8[>..] = [];
    var gateway_id: u8[>..] = [];
    let model .= cfg.managed_inference_models[model_index];
    var power_key: u8[>..] = [];
    if (model.scheduling.phase == 4 && !power_api_key(cfg_str(cfg, model.scheduling.api_key_env), power_key)) ||
        !managed_inference_cache_key(msg_str(req, req.body), cfg_str(cfg, credential.id), cfg_str(cfg, model.id), endpoint, cache_key) {
        return managed_inference_error(client, capture, req, response, 503, extra_resp, stats, started);
    }
    var selection = ManagedInferenceSelection { route: route_index, model: model_index, credential: ci, .. };
    var attempt = managed_inference_select(cfg, balancer, mw, selection, req, request_id, cache_key);
    if attempt.target < 0 || !managed_inference_take_pair(cfg, balancer, attempt) {
        return managed_inference_error(client, capture, req, response, 503, extra_resp, stats, started);
    }
    let first_target_id = cfg_str(cfg, cfg.managed_inference_targets[attempt.target].id);
    var attempt_started = now_unix_us();
    if cfg.usage_dir.len > 0 {
        managed_inference_usage_evidence(cfg, credential, route, model, request_id, endpoint, evidence);
        if !snapshot_uuid(cfg_str(cfg, cfg.gateway_id), gateway_id) ||
            !managed_inference_usage_write(mw.rl_db, gateway_id, evidence, first_target_id, attempt_id, "", 0, 0, -1) {
            managed_inference_release_pair(balancer, attempt);
            return managed_inference_error(client, capture, req, response, 507, extra_resp, stats, started);
        }
    }
    extra_resp.append("X-Request-Id: ");
    extra_resp.append(request_id);
    extra_resp.append("\r\n");
    req.managed_inference_request = true;
    var headers: u8[>..] = [];
    var routed: u8[>..] = [];
    let original = req.body;
    if h2_conn {
        let state = h2_conn.state;
        let can_replay = model.scheduling.phase != 0 || model.targets_end - model.targets_start > 1;
        var replay = H2ManagedInferenceReplay { .. };
        if can_replay && h2_save_managed_inference(state, req, selection, request_id, cache_key, power_key, requested_stream, replay) {
            replay.active = true;
        }
        if (!can_replay || replay.active) && h2_relay_has_capacity(h2_conn) &&
            managed_inference_routed_body(msg_str(req, original), cfg_str(cfg, cfg.managed_inference_targets[attempt.target].upstream_model), cache_key, routed) {
            managed_inference_attempt_headers(request_id, attempt_id, headers);
            let distribution = managed_power_plan(cfg, attempt.service, attempt.prefill, attempt.decode, model, attempt_id, requested_stream, power_key);
            let deadline = timeout_deadline_ns(clock_ns(), distribution.timeout_ms);
            req.body = arena_push(req.buf, routed);
            let account = H2RequestAccounting { service: attempt.service, route: -1, start_us: started,
                concurrency_acquired: false, extra_headers: h2_store_request_bytes(state, extra_resp),
                managed_inference: ManagedInferenceRelayAccounting {
                    active: true, grant: copy(grant), reservation: reservation,
                    budget_key: h2_store_request_bytes(state, key), pool_key: h2_store_request_bytes(state, admitted_pool),
                    gateway_id: h2_store_request_bytes(state, gateway_id), evidence: h2_store_request_bytes(state, evidence),
                    target_id: h2_store_request_bytes(state, first_target_id), attempt_id: h2_store_request_bytes(state, attempt_id),
                    prefill: attempt.prefill, decode: attempt.decode, attempt_started: attempt_started, replay: replay,
                }, ..
            };
            if h2_start_http_exchange(h2_conn, attempt.service, account, req, path, headers, "",
                H2HttpRouteOptions { relay_http_body: false, meter_tokens: true, pinned_backend: attempt.backend, managed_inference: true, .. },
                H2McpSigning { .. }, copy(distribution), deadline) {
                deferred_to_relay = true;
                return true;
            }
            h2_relay_free_account(state, account);
        } else {
            h2_free_managed_inference(state, replay);
        }
        managed_inference_release_pair(balancer, attempt);
        actual = managed_inference_record_completion(mw, stats, gateway_id, evidence, first_target_id, attempt_id,
            started, 503, 503, false, false, 0, 0, false, attempt_started);
        return respond_edge_json(client, true, req.keep_alive, 503, forward_error_body(503, HTTP_EXCHANGE_NO_BACKEND), response, status);
    }

    var sse: u8[>..] = [];
    var stream_ok = false;
    var failed_stream = false;
    var retryable = false;
    loop {
        routed.clear();
        let target = cfg.managed_inference_targets[attempt.target];
        if !managed_inference_routed_body(msg_str(req, original), cfg_str(cfg, target.upstream_model), cache_key, routed) {
            managed_inference_release_pair(balancer, attempt);
            status = 503;
            set_json_msg(response, status, forward_error_body(status, HTTP_EXCHANGE_NO_BACKEND));
            break;
        }
        managed_inference_attempt_headers(request_id, attempt_id, headers);
        let distribution = managed_power_plan(cfg, attempt.service, attempt.prefill, attempt.decode, model, attempt_id, requested_stream, power_key);
        if distribution.power && http1_relay && !capture {
            if http1_start_distributed(http1_relay, client, distribution, path, routed, extra_resp, req.keep_alive) {
                http1_save_inference_account(http1_relay, grant, reservation, started, key, admitted_pool,
                    gateway_id, evidence, cfg_str(cfg, target.id), attempt_id, attempt_started);
                let power .= http1_relay.state.distributed;
                power.selection = selection;
                power.attempt = attempt;
                power.requested_stream = requested_stream;
                power.request_id = arena_push(http1_relay.metadata, request_id);
                power.cache_key = arena_push(http1_relay.metadata, cache_key);
                power.power_key = arena_push(http1_relay.metadata, power_key);
                power.path = arena_push(http1_relay.metadata, path);
                power.extras = arena_push(http1_relay.metadata, extra_resp);
                http1_relay.wire.append(msg_str(req, original));
                deferred_to_relay = true;
                return true;
            }
            status = 503;
            power_error_response(response, status);
        } else if distribution.power {
            let deadline = timeout_deadline_ns(clock_ns(), distribution.timeout_ms);
            var relay = DistributedRelay { client: client, stream: stream_id, tail: sse,
                enabled: !capture, keep_alive: req.keep_alive, .. };
            status = power_execute(distribution, path, routed, response, h2_owned_bytes(extra_resp), deadline, 0, relay);
            streamed = relay.started;
            retryable = !streamed && status == 503;
            stream_ok = status == 200;
            failed_stream = streamed && !stream_ok;
            if status != 200 && !streamed { power_error_response(response, status); }
        } else {
            var bytes: i64 = 0;
            var reused = false;
            var managed_http = ManagedHttpAttempt { stream: !capture, .. };
            var outgoing = HttpMessage { method: req.method, target: req.target, path: req.path,
                query: req.query, version: req.version, client_ip: req.client_ip, content_length: req.content_length,
                is_chunked: req.is_chunked, keep_alive: req.keep_alive, managed_inference_request: true, .. };
            outgoing.buf.append(req.buf);
            outgoing.h_names.append(req.h_names);
            outgoing.h_vals.append(req.h_vals);
            outgoing.body = arena_push(outgoing.buf, routed);
            if http1_relay && (!capture || http1_relay.h3_stream != 0) &&
                http1_start_upstream(http1_relay, client, outgoing, attempt.service, path, headers, "",
                H2HttpRouteOptions { relay_http_body: false, meter_tokens: true,
                    pinned_backend: attempt.backend, managed_inference: true, .. }, false) {
                http1_save_inference_account(http1_relay, grant, reservation, started, key, admitted_pool,
                    gateway_id, evidence, cfg_str(cfg, target.id), attempt_id, attempt_started);
                http1_relay.state.account.extra_headers = arena_push(http1_relay.metadata, extra_resp);
                if model.scheduling.phase != 0 || model.targets_end - model.targets_start > 1 {
                    http1_save_queued_request(req, http1_relay.replay_request);
                    http1_relay.state.inference_replay = Http1InferenceReplay { active: true, selection: selection,
                        request_id: arena_push(http1_relay.metadata, request_id), cache_key: arena_push(http1_relay.metadata, cache_key),
                        path: arena_push(http1_relay.metadata, path) };
                }
                deferred_to_relay = true;
                return true;
            }
            stream_ok = forward_request_impl_ex(cfg, balancer, attempt.service, outgoing, path, headers, extra_resp,
                client, true, response, status, bytes, stream_id, streamed, pool, "", sse, reused, false, null,
                attempt.backend, managed_http);
            retryable = managed_http.retryable;
            failed_stream = streamed && !response.sse_complete;
            if reused { stats.upstream_pool_hits++; }
        }
        managed_inference_release_pair(balancer, attempt);
        if !retryable || socket_peer_closed(client.net_fd) { break; }
        let next = managed_inference_select(cfg, balancer, mw, selection, req, request_id, cache_key);
        var next_id: u8[>..] = [];
        if next.target < 0 || !uuid_v4(next_id) || !managed_inference_take_pair(cfg, balancer, next) { break; }
        let next_target = cfg_str(cfg, cfg.managed_inference_targets[next.target].id);
        let boundary = now_unix_us();
        if !managed_inference_usage_next(mw.rl_db, gateway_id, evidence, cfg_str(cfg, target.id), attempt_id,
            max(0, (boundary - attempt_started) / 1000), next_target, next_id) {
            managed_inference_release_pair(balancer, next);
            break;
        }
        attempt = next;
        attempt_id.clear();
        attempt_id.append(next_id);
        attempt_started = boundary;
    }
    var pt: i64 = 0;
    var ct: i64 = 0;
    let usage = status >= 200 && status < 300 &&
        openai_extract_usage_tokens(if streamed { sse } else { msg_str(response, response.body) }, pt, ct);
    let disconnected = (streamed || retryable) && socket_peer_closed(client.net_fd);
    let target_id = cfg_str(cfg, cfg.managed_inference_targets[attempt.target].id);
    actual = managed_inference_record_completion(mw, stats, gateway_id, evidence, target_id, attempt_id,
        started, status, if streamed { response.status_code } else { status }, disconnected, usage, pt, ct, failed_stream, attempt_started);
    if streamed { return stream_ok && req.keep_alive; }
    return capture || (http_write_raw_response(client, response, extra_resp, req.keep_alive) && req.keep_alive);
}
