namespace kgateway;

import std;
import os;
import channel;
import dictionary;

struct UdpProxyArgs {
    listener_fd: i64,
    entrypoint: u8[],
    updates: channel::ByteChannel,
}

struct UdpSession {
    client: u8[..64] = [],
    upstream_fd: i64 = -1,
    upstream_host: u8[..256] = [],
    upstream_port: i32 = 0,
    backend: i64 = -1,
    last_reply_ms: i64 = 0,
}

root struct UdpSessions {
    items: UdpSession[>..<] = [],
    by_client: dictionary<u8[..64], i64> = dictionary<u8[..64], i64> {},
    max_sessions: u64 = UDP_DEFAULT_MAX_SESSIONS,
    timeout_ms: u64 = UDP_DEFAULT_TIMEOUT_MS,
}

fn udp_client_key(ip: const u8[:], port: i32) -> u8[..64] {
    var key: u8[..64] = [];
    key.append(ip);
    key.push(port as! u8);
    key.push((port >> 8) as! u8);
    return key;
}

fn udp_remove_session(sessions: UdpSessions&, ep: i64, slot: i64, balancer: BalancerPool&, service: i64, ok: bool) {
    if ep > 0 && sessions.items[slot].upstream_fd > 0 {
        let _ = epoll_ctl(ep, 3, sessions.items[slot].upstream_fd, 0, 0);
    }
    let session = swap_remove(sessions.items, slot);
    let _ = sessions.by_client.remove(session.client);
    if slot < sessions.items.len {
        let _ = sessions.by_client.insert(sessions.items[slot].client, slot);
        if ep > 0 && sessions.items[slot].upstream_fd > 0 {
            let _ = epoll_ctl(ep, 2, sessions.items[slot].upstream_fd, 1, slot);
        }
    }
    udp_close(session.upstream_fd);
    if session.backend >= 0 { balancer_release(balancer, service, session.backend, ok); }
}

fn udp_find_or_open_session(
    sessions: UdpSessions&, ep: i64, key: u8[..64], cfg: GatewayConfig&, balancer: BalancerPool&, service: i64, now_ms: i64,
) -> i64 {
    let existing = sessions.by_client.get(key);
    if existing { return existing; }

    // A full listener preserves the admitted clients. Only expired sessions
    // are removed, by the reply and expiry processing before accepting inputs.
    if (sessions.items.len as u64) >= sessions.max_sessions { return -1; }
    let backend = balancer_pick(balancer, cfg, service);
    if backend < 0 { return -1; }

    let _, host, port, _ = parse_url_parts(cfg_str(cfg, cfg.services[service].servers[backend].url));
    let upstream_fd = if port > 0 && host.len > 0 { udp_connect(host, port) } else { -1 };
    if upstream_fd <= 0 {
        balancer_release(balancer, service, backend, false);
        return -1;
    }

    var session = UdpSession {
        client: key, upstream_fd: upstream_fd, upstream_port: port,
        backend: backend, last_reply_ms: now_ms, ..
    };
    session.upstream_host.append(host);
    let slot = sessions.items.len;
    sessions.items.push(session);
    let _ = sessions.by_client.insert(key, slot);
    if ep > 0 {
        let _ = epoll_ctl(ep, 1, upstream_fd, 1, slot);
    }
    return slot;
}

fn udp_apply_session_policy(
    sessions: UdpSessions&, ep: i64, ep_cfg: EntrypointCfg, cfg: GatewayConfig&, balancer: BalancerPool&, service: i64,
) {
    let next_timeout = max(1000, ep_cfg.udp_session_timeout_ms);
    let keep_sessions = ep_cfg.udp_max_sessions == sessions.max_sessions && next_timeout == sessions.timeout_ms;
    balancer_sync_with_config(balancer, cfg);
    var i = sessions.items.len;
    while i > 0 {
        i--;
        let session .= sessions.items[i];
        session.backend = -1;
        if keep_sessions && service >= 0 {
            for backend in cfg.services[service].server_count {
                let _, host, port, _ = parse_url_parts(cfg_str(cfg, cfg.services[service].servers[backend].url));
                if port == session.upstream_port && bytes_eq(host, session.upstream_host) {
                    session.backend = backend;
                    balancer.services[service].backends[backend].active_conns++;
                    break;
                }
            }
        }
        if session.backend < 0 { udp_remove_session(sessions, ep, i, balancer, service, true); }
    }
    sessions.max_sessions = ep_cfg.udp_max_sessions;
    sessions.timeout_ms = next_timeout;
}

fn udp_relay_reply_session(batch: u64, listener: i64, session: UdpSession&, now_ms: i64) -> bool {
    let sent = udp_relay_reply_batch(batch, listener, session.upstream_fd, session.client);
    if sent < 0 { return false; }
    if sent > 0 { session.last_reply_ms = now_ms; }
    return true;
}

thread_fn udp_proxy_worker(args: UdpProxyArgs) {
    defer tls_thread_stop();
    defer udp_close(args.listener_fd);
    let batch = udp_batch_new();
    defer udp_batch_free(batch);
    let ep = epoll_new();
    defer if ep > 0 { epoll_close(ep); };
    if ep > 0 && args.listener_fd > 0 {
        let _ = epoll_ctl(ep, 1, args.listener_fd, 1, -1);
    }
    var cfg = GatewayConfig { .. };
    var balancer = BalancerPool { .. };
    var service: i64 = -1;
    var activated = false;
    var sessions = UdpSessions { .. };
    defer {
        while sessions.items.len > 0 {
            udp_remove_session(sessions, ep, sessions.items.len - 1, balancer, service, true);
        }
    }
    var ev_data: i64[256] = [0; 256];
    var ev_events: u8[256] = [0; 256];
    var handles: i64[>..] = [];
    var ready: u8[>..<] = [];
    var key_buf: u8[>..] = [];
    var dead_slots: i64[>..] = [];
    var config_text: u8[>..] = [];
    var now_ms = clock_ns() / 1000000;
    var next_sweep_ms = now_ms + 50;
    var sweep_ticks: i64 = 0;
    var prev_udp_ev = false;

    while !stop_requested() {
        if !activated || sweep_ticks == 0 {
            config_text.clear();
            let urc = channel::try_recv(args.updates, config_text);
            if urc < 0 { break; }
            if urc > 0 {
                var err: u8[>..] = [];
                gateway_config_reset(cfg);
                if !parse_and_validate_gateway_config(config_text, cfg, err) { break; }
                let ep_idx = find_entrypoint_index(cfg, args.entrypoint);
                if ep_idx < 0 { break; }
                let ep_cfg = cfg.entrypoints[ep_idx];
                service = l4_entrypoint_service(cfg, ep_cfg, true);
                udp_apply_session_policy(sessions, ep, ep_cfg, cfg, balancer, service);
                activated = true;
            }
            if !activated {
                sleep_ms(5);
                continue;
            }
        }

        if ep > 0 {
            let nev = epoll_wait_fast(ep, ev_data, ev_events, 10, if prev_udp_ev { 24 } else { 0 });
            prev_udp_ev = nev > 0;
            sweep_ticks++;
            if nev <= 0 || sweep_ticks >= 64 {
                now_ms = clock_ns() / 1000000;
                if now_ms >= next_sweep_ms {
                    next_sweep_ms = now_ms + 50;
                    sweep_ticks = 0;
                    var i = sessions.items.len;
                    while i > 0 {
                        i--;
                        if (max(0, now_ms - sessions.items[i].last_reply_ms) as u64) >= sessions.timeout_ms {
                            udp_remove_session(sessions, ep, i, balancer, service, true);
                        }
                    }
                } else {
                    sweep_ticks = 1;
                }
            }
            if nev < 0 {
                sleep_ms(1);
                continue;
            }
            if nev > 0 {
                var listener_ready = false;
                dead_slots.clear();
                for ei in nev {
                    let tag = ev_data[ei];
                    if tag < 0 {
                        listener_ready = true;
                        continue;
                    }
                    if tag >= 0 && tag < sessions.items.len {
                        if !udp_relay_reply_session(batch, args.listener_fd, sessions.items[tag], now_ms) {
                            dead_slots.push(tag);
                        }
                    }
                }
                if dead_slots.len > 0 {
                    // Remove in descending index order so swap_remove never shifts earlier dead slots.
                    for di in dead_slots.len {
                        var max_idx = di;
                        for dj in (di + 1)..dead_slots.len {
                            if dead_slots[dj] > dead_slots[max_idx] { max_idx = dj; }
                        }
                        let tmp = dead_slots[di];
                        dead_slots[di] = dead_slots[max_idx];
                        dead_slots[max_idx] = tmp;
                    }
                    var prev_removed: i64 = -1;
                    for slot in dead_slots {
                        if slot != prev_removed && slot >= 0 && slot < sessions.items.len {
                            udp_remove_session(sessions, ep, slot, balancer, service, false);
                            prev_removed = slot;
                        }
                    }
                }
                if listener_ready && !stop_requested() {
                    for _ in 4 {
                        if stop_requested() { break; }
                        let pkt_cnt = udp_batch_recv(batch, args.listener_fd);
                        if pkt_cnt <= 0 { break; }
                        let lim = udp_batch_limit(pkt_cnt, 64);
                        for pi in lim {
                            if stop_requested() { break; }
                            if service < 0 { continue; }
                            key_buf.clear();
                            if !udp_batch_key(batch, pi as! i32, key_buf) || key_buf.len == 0 { continue; }
                            var key: u8[..64] = [];
                            key.append(key_buf);
                            let slot = udp_find_or_open_session(sessions, ep, key, cfg, balancer, service, now_ms);
                            if slot >= 0 && udp_batch_send(batch, pi as! i32, sessions.items[slot].upstream_fd) < 0 {
                                udp_remove_session(sessions, ep, slot, balancer, service, false);
                            }
                        }
                        if pkt_cnt < 64 { break; }
                    }
                }
            }
            continue;
        }

        // Non-Linux poll fallback.
        sweep_ticks = 0;
        handles.clear();
        handles.push(args.listener_fd);
        for session in sessions.items { handles.push(session.upstream_fd); }
        ready.resize(handles.len, 0);
        if socket_poll_read_ready(handles, ready, 10) < 0 {
            sleep_ms(10);
            continue;
        }
        now_ms = clock_ns() / 1000000;
        var i = sessions.items.len;
        while i > 0 {
            i--;
            let session .= sessions.items[i];
            if ready[i + 1] != 0 && !udp_relay_reply_session(batch, args.listener_fd, session, now_ms) {
                udp_remove_session(sessions, ep, i, balancer, service, false);
            } else if (max(0, now_ms - session.last_reply_ms) as u64) >= sessions.timeout_ms {
                udp_remove_session(sessions, ep, i, balancer, service, true);
            }
        }
        if ready[0] == 0 || stop_requested() { continue; }
        for _ in 2 {
            if stop_requested() { break; }
            let pkt_cnt = udp_batch_recv(batch, args.listener_fd);
            if pkt_cnt <= 0 { break; }
            for pi in pkt_cnt {
                if stop_requested() { break; }
                if service < 0 { continue; }
                key_buf.clear();
                if !udp_batch_key(batch, pi, key_buf) || key_buf.len == 0 { continue; }
                var key: u8[..64] = [];
                key.append(key_buf);
                let slot = udp_find_or_open_session(sessions, ep, key, cfg, balancer, service, now_ms);
                if slot >= 0 && udp_batch_send(batch, pi, sessions.items[slot].upstream_fd) < 0 {
                    udp_remove_session(sessions, ep, slot, balancer, service, false);
                }
            }
            if pkt_cnt < 32 { break; }
        }
    }

    // Never read new client datagrams after shutdown. Existing, connected
    // upstream sockets may still return replies during a bounded tail.
    if stop_requested() && sessions.items.len > 0 {
        let started = clock_ns();
        handles.clear();
        for session in sessions.items { handles.push(session.upstream_fd); }
        ready.resize(handles.len, 0);
        while drain_udp_tail_open(started, clock_ns()) && drain_relay_open(true, stream_drain_deadline(), clock_ns()) {
            if socket_poll_read_ready(handles, ready, 10) < 0 { break; }
            for si in sessions.items.len {
                if ready[si] != 0 {
                    let _ = udp_relay_reply_session(batch, args.listener_fd, sessions.items[si], clock_ns() / 1000000);
                }
            }
        }
    }
}
