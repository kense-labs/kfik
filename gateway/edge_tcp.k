namespace kgateway;

import std;
import net;

const EDGE_TCP_SNI: i32 = 1;
const EDGE_TCP_BACKEND: i32 = 2;
const EDGE_TCP_DIAL: i32 = 3;
const EDGE_TCP_PREFIX: i32 = 4;
const EDGE_TCP_FORWARD: i32 = 5;

struct EdgeTcpRelay {
    phase: i32 = 0,
    service: i64 = -1,
    passthrough: bool = false,
    attempts: i64 = 0,
    prefix_sent: i64 = 0,
    deadline: i64 = 0,
}

fn edge_tcp_pick_service(tcp: EdgeTcpRelay&, cfg: GatewayConfig&, service: i64) -> bool {
    if service < 0 || service >= cfg.services.len || cfg.services[service].server_count <= 0 { return false; }
    tcp.service = service;
    tcp.attempts = clamp(cfg.services[service].server_count, 1, 16);
    tcp.phase = EDGE_TCP_BACKEND;
    return true;
}

fn edge_tcp_has_hello_prefix(raw: const u8[:]) -> bool {
    if raw.len == 0 { return false; }
    if raw[0] != 0x16 || (raw.len >= 2 && raw[1] != 0x03) { return true; }
    if raw.len < 5 { return false; }
    let length = ((raw[3] as i64) << 8) | raw[4];
    return length > 16384 || raw.len >= 5 + length;
}

fn edge_tcp_backend_failed(relay: Http1Relay&, cfg: GatewayConfig&, balancer: BalancerPool&, pool: UpstreamPool&) {
    let origin = relay.state.origin;
    let current = http_upstream_backend_current(cfg, balancer, origin);
    http1_release_origin(relay, cfg, balancer, pool, false, false);
    if current { balancer.services[origin.service].backends[origin.backend].healthy = false; }
    relay.state.tcp.phase = EDGE_TCP_BACKEND;
}

fn edge_drive_tcp(relay: Http1Relay&, client: Transport, cfg: GatewayConfig&, balancer: BalancerPool&, pool: UpstreamPool&,
    fallback: i64, entrypoint: const u8[:], stats: GatewayRuntimeStats&, closing: bool,
) -> i32 {
    let tcp .= relay.state.tcp;
    relay.state.active = true;
    relay.state.client_events = HTTP1_WATCH_DISCONNECT;
    relay.state.origin_events = 0;
    if closing || (stop_requested() && tcp.phase != EDGE_TCP_FORWARD) || relay.state.dial.cancelled {
        return if edge_wait_origin_dial(relay, true) { relay.state.client_events } else { 0 };
    }
    if tcp.phase == 0 {
        if !client.nonblocking && !net_raw_set_nonblock((client.net_fd - 1) as! u64, true) { return 0; }
        tls_resume_writes(client.tls_ssl);
        if client.tls_ssl == 0 && cfg_has_hostsni_routers(cfg, entrypoint) {
            tcp.phase = EDGE_TCP_SNI;
            tcp.deadline = clock_ns() + HTTP1_IDLE_TIMEOUT_NS;
        } else if !edge_tcp_pick_service(tcp, cfg, fallback) { return 0; }
    }
    for _ in 24 {
        if tcp.phase == EDGE_TCP_SNI {
            if clock_ns() >= tcp.deadline { return 0; }
            if !edge_tcp_has_hello_prefix(relay.request) {
                let count = net_read_some(client.net_fd, relay.request, 16389 - relay.request.len);
                if count == -2 {
                    relay.state.wake_at = tcp.deadline;
                    return 1;
                }
                if count <= 0 { return 0; }
                if !edge_tcp_has_hello_prefix(relay.request) { continue; }
            }
            var name: u8[>..] = [];
            let parsed = tls_parse_client_hello_sni(relay.request, name);
            let matched = match_tcp_sni_router(cfg, if parsed >= 0 { name } else { "" }, entrypoint);
            tcp.passthrough = relay.request.len >= 5 && relay.request[0] == 22 && matched >= 0;
            if !edge_tcp_pick_service(tcp, cfg, if matched >= 0 { matched } else { fallback }) { return 0; }
        }
        if tcp.phase == EDGE_TCP_BACKEND {
            if tcp.attempts == 0 { return 0; }
            let service = tcp.service;
            let backend = balancer_pick(balancer, cfg, service);
            if backend < 0 { return 0; }
            tcp.attempts--;
            let url = cfg_str(cfg, cfg.services[service].servers[backend].url);
            let use_tls, host, port, _ = parse_url_parts(url);
            let runtime = balancer.services[service].backends[backend];
            relay.state.origin = HttpUpstreamLease { service: service, backend: backend,
                url_hash: fnv1a_64(url), generation: runtime.generation, .. };
            relay.state.backend_state = runtime;
            tcp.deadline = timeout_deadline_ns(clock_ns(), cfg.services[service].request_timeout_ms);
            if port <= 0 || host.len == 0 ||
                !edge_start_origin_dial(relay.state.dial, h2_upstream_dial(cfg, service, use_tls && !tcp.passthrough, host, port),
                    tcp.deadline) {
                edge_tcp_backend_failed(relay, cfg, balancer, pool);
                continue;
            }
            tcp.phase = EDGE_TCP_DIAL;
        }
        if tcp.phase == EDGE_TCP_DIAL {
            if edge_wait_origin_dial(relay) { return HTTP1_WATCH_DISCONNECT as i32; }
            let result = edge_take_origin_dial(relay.state.dial);
            if !result.ok {
                edge_tcp_backend_failed(relay, cfg, balancer, pool);
                continue;
            }
            relay.state.origin.transport = result.transport;
            relay.state.origin.tls_ctx = result.tls_ctx;
            tls_resume_writes(result.transport.tls_ssl);
            tcp.prefix_sent = 0;
            tcp.phase = EDGE_TCP_PREFIX;
        }
        if tcp.phase == EDGE_TCP_PREFIX {
            if tcp.prefix_sent < relay.request.len {
                let origin = relay.state.origin.transport;
                let bytes = relay.request[tcp.prefix_sent..];
                let sent = if clock_ns() >= tcp.deadline { -1 }
                    else if origin.tls_ssl != 0 { tls_write_some(origin.tls_ssl, bytes) }
                    else { net_write_some(origin.net_fd, bytes) };
                if sent == -2 || sent == -3 || (sent == 0 && origin.tls_ssl == 0) {
                    relay.state.origin_events = if sent == -2 { 1 } else { 2 };
                    relay.state.wake_at = tcp.deadline;
                    return HTTP1_WATCH_DISCONNECT as i32;
                }
                if sent <= 0 {
                    edge_tcp_backend_failed(relay, cfg, balancer, pool);
                    continue;
                }
                tcp.prefix_sent += sent;
                if tcp.prefix_sent < relay.request.len { continue; }
                relay.request.clear();
            }
            tcp.phase = EDGE_TCP_FORWARD;
            stats.proxied_requests++;
            edge_begin_duplex(relay);
            // Transfer before consuming a queued FIN. The tunnel must drain the
            // reverse direction even when the initial request ends immediately.
            if client.tls_ssl == 0 && relay.state.origin.transport.tls_ssl == 0 {
                relay.state.client_events = 1;
                relay.state.origin_events = 1;
                relay.state.wake_at = relay.state.duplex.idle_deadline;
                return 1;
            }
        }
        if tcp.phase == EDGE_TCP_FORWARD {
            let result = edge_drive_duplex(relay, client);
            return if result == 0 { relay.state.client_events } else { 0 };
        }
    }
    relay.state.wake_at = clock_ns();
    return HTTP1_WATCH_DISCONNECT as i32;
}

fn edge_finish_tcp(relay: Http1Relay&, cfg: GatewayConfig&, balancer: BalancerPool&, pool: UpstreamPool&,
    stats: GatewayRuntimeStats&, closing: bool,
) {
    let forwarded = relay.state.tcp.phase == EDGE_TCP_FORWARD;
    edge_cancel_origin_dial(relay.state.dial);
    http1_release_origin(relay, cfg, balancer, pool, forwarded, false, !forwarded);
    if !forwarded && !closing { stats.upstream_errors++; }
}
