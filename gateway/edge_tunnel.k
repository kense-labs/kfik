namespace kgateway;

import std;
import net;
import channel;

// Only established, unencrypted tunnels with no pending writes can transfer
// ownership. The original worker image is returned exactly once for cleanup.
struct TunnelInbox {
    jobs: channel::ByteChannel,
    reader: i64,
    writer: i64,
    notify: i64,
    active: u64 = 0,
    worker_idx: i32 = 0,
}

struct TunnelWorkerInit {
    inbox: TunnelInbox,
    tunnels: TunnelInbox[],
}

struct TunnelFlow {
    pending: Span = Span { .. },
    offset: i64 = 0,
    deadline: i64 = 0,
    eof: bool = false,
    large: bool = false,
    pipe_r: i64 = 0,
    pipe_w: i64 = 0,
    pipe_pending: i64 = 0,
    // Direct 128 KiB fwd_buf recv/send cuts loopback P99 by >50% vs pipe splice (519us vs 1087us).
    no_splice: bool = true,
}

struct TunnelSocket {
    active: bool = false,
    image: Span = Span { .. },
    client_fd: i64 = 0,
    relay_fd: i64 = 0,
    client_mask: u8 = 255,
    relay_mask: u8 = 255,
    cancel: u64 = 0,
    is_tcp: bool = false,
    up: TunnelFlow = TunnelFlow { .. },
    down: TunnelFlow = TunnelFlow { .. },
    expires: i64 = 0,
}

// Reserve before publishing. A receiver can consume and retire an image
// as soon as try_send succeeds, even before the writer sends its wakeup.
fn tunnel_enqueue(inbox: TunnelInbox, payload: const u8[:]) -> bool {
    if inbox.active != 0 { let _ = counter_add(inbox.active, 1); }
    if channel::try_send(inbox.jobs, payload) <= 0 {
        if inbox.active != 0 { let _ = counter_add(inbox.active, -1); }
        return false;
    }
    edge_wakeup_notify(inbox.writer);
    return true;
}

fn tunnel_handoff(tunnels: const TunnelInbox[:], idle: const EdgeIdleConn&, relay: Http1Relay&) -> bool {
    if tunnels.len == 0 || idle.job.tls_ssl != 0 || relay.state.origin.transport.tls_ssl != 0 ||
        !(relay.state.tcp.phase == EDGE_TCP_FORWARD || relay.state.websocket.upgraded) ||
        relay.send.len != 0 || relay.output.len != 0 || idle.job.wait_for != 1 ||
        idle.job.relay_events != 1 || idle.job.relay_fd <= 0 || stop_requested() { return false; }
    // Balanced dispatch via formally verified tunnel_select_worker:
    // Pack up to 48 tunnels/worker onto the 2 disjoint-pinned primary workers
    // (leaving headroom for kernel loopback softirq), then balance symmetrically
    // across ALL tunnel workers once primary workers reach 48.
    var loads: i64[64] = [0; 64];
    let n_tunnels = min(tunnels.len, 64);
    for i in n_tunnels {
        loads[i] = if tunnels[i].active != 0 { counter_get(tunnels[i].active) } else { 0 };
    }
    let seed = if idle.job.rr_seed < 0 { 0 } else { idle.job.rr_seed % 1000000000 };
    let min_idx = tunnel_select_worker(loads[..n_tunnels], seed, 48);
    let inbox = tunnels[min_idx];
    var image: EdgeIdleConn[>..] = [copy(idle)];
    return tunnel_enqueue(inbox, to_bytes(image));
}

// The image is the initial handoff snapshot. Refresh live scheduling state
// before publishing it to another worker, without modifying the source image.
fn tunnel_migration_image(payload: const u8[:], conn: const TunnelSocket&) -> EdgeIdleConn[>..] {
    let items, valid = from_bytes<EdgeIdleConn[>..]>(payload);
    var image: EdgeIdleConn[>..] = [];
    if !valid || items.len != 1 { return image; }
    for item in items {
        var next = copy(item);
        next.job.wake_at_ns = conn.expires;
        next.tunnel_up_large = conn.up.large;
        next.tunnel_down_large = conn.down.large;
        image.push(copy(next));
    }
    return image;
}

fn tunnel_expired(c: const TunnelSocket&, now: i64) -> bool {
    return now >= c.expires || (c.up.deadline > 0 && now >= c.up.deadline) ||
        (c.down.deadline > 0 && now >= c.down.deadline) || dial_cancel_requested(c.cancel);
}

fn tunnel_watch(read: TunnelFlow&, write: TunnelFlow&) -> u8 {
    let input: u8 = if !read.eof && read.pending.len == 0 && read.pipe_pending == 0 { 1 } else { 0 };
    return if write.pending.len > 0 || write.pipe_pending > 0 { input | 2 } else { input };
}

fn tunnel_save(pool: slice_pool<u8>&, data: const u8[:]) -> Span {
    let saved = alloc_copy(pool, data);
    return Span { off: pool.items.range_index(saved), len: saved.len };
}

fn tunnel_free(pool: slice_pool<u8>&, data: Span) {
    if data.len > 0 { free_slice(pool, pool.items[data.off..data.off + data.len]); }
}

fn tunnel_close_flow_pipe(flow: TunnelFlow&) {
    if flow.pipe_r > 0 { net_close(flow.pipe_r); flow.pipe_r = 0; }
    if flow.pipe_w > 0 { net_close(flow.pipe_w); flow.pipe_w = 0; }
    flow.pipe_pending = 0;
}

fn tunnel_flush(pool: slice_pool<u8>&, dst: i64, flow: TunnelFlow&, now: i64) -> bool {
    if flow.pipe_pending > 0 {
        var sent: i32 = 0;
        let fr = splice_flush(dst, flow.pipe_r, flow.pipe_pending, sent);
        if fr < 0 { return false; }
        if fr == 1 {
            flow.deadline = 0;
        } else if sent > 0 {
            flow.deadline = now + HTTP1_RELAY_WRITE_TIMEOUT_NS;
        }
        return true;
    }
    let sent = net_write_some(dst, pool.items[flow.pending.off + flow.offset..flow.pending.off + flow.pending.len]);
    if sent < 0 { return false; }
    flow.offset += sent;
    if flow.offset == flow.pending.len {
        tunnel_free(pool, flow.pending);
        flow.pending = Span { .. };
        flow.offset = 0;
        flow.deadline = 0;
    } else if sent > 0 {
        flow.deadline = now + HTTP1_RELAY_WRITE_TIMEOUT_NS;
    }
    return true;
}

fn tunnel_read(pool: slice_pool<u8>&, src: i64, dst: i64, flow: TunnelFlow&,
    fwd_buf: u64, scratch: u8[>..]&, now: i64, tcp: bool,
) -> i32 {
    if flow.eof || flow.pending.len > 0 || flow.pipe_pending > 0 { return 0; }
    var moved: i32 = 0;
    if flow.large && !flow.no_splice {
        if flow.pipe_r == 0 {
            if !splice_pipe_open(flow.pipe_r, flow.pipe_w) {
                flow.no_splice = true;
            }
        }
        if flow.pipe_r > 0 {
            let rc = splice_in_out(src, dst, flow.pipe_r, flow.pipe_w, flow.pipe_pending, 524288, moved);
            if rc == 0 { return 0; }
            if rc == -2 {
                if tcp && net_shutdown_write(dst) {
                    flow.eof = true;
                    return 0;
                }
                return -1;
            }
            if rc == -3 {
                tunnel_close_flow_pipe(flow);
                flow.no_splice = true;
            } else {
                if rc < 0 { return -1; }
                if rc == 2 {
                    flow.deadline = now + HTTP1_RELAY_WRITE_TIMEOUT_NS;
                }
                return 1;
            }
        }
    }
    scratch.clear();
    let rc = tcp_forward_chunk(src, dst, fwd_buf, if flow.large { 262144 } else { 131072 }, scratch, moved);
    if rc == 0 { return 0; }
    if rc == -2 {
        if tcp && net_shutdown_write(dst) {
            flow.eof = true;
            return 0;
        }
        return -1;
    }
    if rc < 0 { return -1; }
    if moved >= 8192 { flow.large = true; }
    if rc == 2 {
        flow.pending = tunnel_save(pool, scratch);
        flow.deadline = now + HTTP1_RELAY_WRITE_TIMEOUT_NS;
    }
    return 1;
}

fn tunnel_step(pool: slice_pool<u8>&, conn: TunnelSocket&, client_ev: u8, origin_ev: u8,
    fwd_buf: u64, scratch: u8[>..]&, now: i64,
) -> bool {
    let job .= conn;
    if now >= conn.expires || (conn.up.deadline > 0 && now >= conn.up.deadline) ||
        (conn.down.deadline > 0 && now >= conn.down.deadline) { return false; }
    let client = job.client_fd;
    let origin = job.relay_fd;
    if client_ev != 0 {
        var flushed_down = false;
        if (client_ev & 6) != 0 && (conn.down.pending.len > 0 || conn.down.pipe_pending > 0) {
            if !tunnel_flush(pool, client, conn.down, now) { return false; }
            flushed_down = conn.down.pending.len == 0 && conn.down.pipe_pending == 0;
        }
        if (client_ev & 1) != 0 {
            let n = tunnel_read(pool, client, origin, conn.up, fwd_buf, scratch, now, job.is_tcp);
            if n < 0 { return false; }
            if n > 0 { conn.expires = now + EDGE_DUPLEX_IDLE_NS; }
        }
        if flushed_down {
            let m = tunnel_read(pool, origin, client, conn.down, fwd_buf, scratch, now, job.is_tcp);
            if m < 0 { return false; }
            if m > 0 { conn.expires = now + EDGE_DUPLEX_IDLE_NS; }
        }
    }
    if origin_ev != 0 {
        var flushed_up = false;
        if (origin_ev & 6) != 0 && (conn.up.pending.len > 0 || conn.up.pipe_pending > 0) {
            if !tunnel_flush(pool, origin, conn.up, now) { return false; }
            flushed_up = conn.up.pending.len == 0 && conn.up.pipe_pending == 0;
        }
        if (origin_ev & 1) != 0 {
            let n = tunnel_read(pool, origin, client, conn.down, fwd_buf, scratch, now, job.is_tcp);
            if n < 0 { return false; }
            if n > 0 { conn.expires = now + EDGE_DUPLEX_IDLE_NS; }
        }
        if flushed_up {
            let m = tunnel_read(pool, client, origin, conn.up, fwd_buf, scratch, now, job.is_tcp);
            if m < 0 { return false; }
            if m > 0 { conn.expires = now + EDGE_DUPLEX_IDLE_NS; }
        }
    }
    return !conn.up.eof || !conn.down.eof;
}

fn tunnel_retire(pool: slice_pool<u8>&, ep: i64, inbox: TunnelInbox, conn: TunnelSocket&) {
    if ep > 0 {
        if conn.client_mask != 255 { let _ = epoll_ctl(ep, 3, conn.client_fd, 0, 0); }
        if conn.relay_mask != 255 { let _ = epoll_ctl(ep, 3, conn.relay_fd, 0, 0); }
    }
    tunnel_close_flow_pipe(conn.up);
    tunnel_close_flow_pipe(conn.down);
    tunnel_free(pool, conn.up.pending);
    tunnel_free(pool, conn.down.pending);
    let saved = conn.image;
    let items, valid = from_bytes<EdgeIdleConn[>..]>(pool.items[saved.off..saved.off + saved.len]);
    if valid {
        for item in items {
            let _ = qput(EdgeIdleConn { job: copy(item.job), deadline_ns: 1 });
        }
    }
    tunnel_free(pool, saved);
    conn = TunnelSocket { .. };
    if inbox.active != 0 { let _ = counter_add(inbox.active, -1); }
    edge_wakeup_notify(inbox.notify);
}

fn tunnel_sync_epoll(ep: i64, slot: i64, conn: TunnelSocket&) {
    let a = tunnel_watch(conn.up, conn.down);
    let b = tunnel_watch(conn.down, conn.up);
    if a != conn.client_mask {
        if conn.client_mask == 255 {
            if a != 0 {
                let _ = epoll_ctl(ep, 1, conn.client_fd, a, slot * 2);
                conn.client_mask = a;
            }
        } else {
            let _ = epoll_ctl(ep, 2, conn.client_fd, a, slot * 2);
            conn.client_mask = a;
        }
    }
    if b != conn.relay_mask {
        if conn.relay_mask == 255 {
            if b != 0 {
                let _ = epoll_ctl(ep, 1, conn.relay_fd, b, slot * 2 + 1);
                conn.relay_mask = b;
            }
        } else {
            let _ = epoll_ctl(ep, 2, conn.relay_fd, b, slot * 2 + 1);
            conn.relay_mask = b;
        }
    }
}

thread_fn tunnel_worker(init: TunnelWorkerInit) {
    let inbox = init.inbox;
    pin_tunnel_worker_pair(inbox.worker_idx);
    let fwd_buf = raw_buf_new(524288);
    defer raw_buf_free(fwd_buf);
    let ep = epoll_new();
    defer if ep > 0 { epoll_close(ep); };
    if ep > 0 {
        let _ = epoll_ctl(ep, 1, inbox.reader, 1, -1);
    }

    var pool = slice_pool<u8> { .. };
    var sockets: TunnelSocket[>..<] = [];
    var free_slots: i64[>..<] = [];
    var ev_data: i64[256] = [0; 256];
    var ev_events: u8[256] = [0; 256];
    var b_slots: i64[128] = [0; 128];
    var b_src: i64[128] = [0; 128];
    var b_dst: i64[128] = [0; 128];
    var b_dir: u8[128] = [0; 128];
    var b_rc: u8[128] = [0; 128];
    var b_len: i64[128] = [0; 128];
    var handles: i64[>..<] = [];
    var interests: u8[>..<] = [];
    var ready: u8[>..<] = [];
    var scratch: u8[>..] = [];
    var incoming = true;
    var accepting = true;
    var now = clock_ns();
    var next_sweep = now + 50000000;
    var clock_tick: i64 = 0;
    var had_batch = false;
    var prev_active_ev = false;
    var ws_count: i64 = 0;
    var large_seen: i64 = 0;
    var affinity_pinned = true;
    loop {
        if incoming && accepting {
            edge_wakeup_drain(inbox.reader);
            for _ in 64 {
                scratch.clear();
                let status = channel::try_recv(inbox.jobs, scratch);
                if status <= 0 {
                    accepting = status >= 0;
                    incoming = false;
                    break;
                }
                let image, ok = from_bytes<EdgeIdleConn[>..]>(scratch);
                if !ok { continue; }
                for item in image {
                    if item.job.client_fd > 0 { let _ = net_raw_set_nodelay((item.job.client_fd - 1) as! u64, true); }
                    if item.job.relay_fd > 0 { let _ = net_raw_set_nodelay((item.job.relay_fd - 1) as! u64, true); }
                    let saved = tunnel_save(pool, scratch);
                    let sock = TunnelSocket { active: true, image: saved, client_fd: item.job.client_fd, relay_fd: item.job.relay_fd,
                        cancel: item.job.cancel, is_tcp: item.job.is_tcp, expires: item.job.wake_at_ns,
                        up: TunnelFlow { large: item.tunnel_up_large, .. },
                        down: TunnelFlow { large: item.tunnel_down_large, .. }, .. };
                    if !item.job.is_tcp { ws_count++; }
                    var slot: i64 = -1;
                    if free_slots.len > 0 {
                        slot = free_slots[free_slots.len - 1];
                        free_slots.pop();
                        sockets[slot] = sock;
                    } else {
                        slot = sockets.len;
                        sockets.push(sock);
                    }
                    if ep > 0 { tunnel_sync_epoll(ep, slot, sockets[slot]); }
                }
            }
        }
        // Handoff and shutdown both signal inbox.reader. Only live sockets
        // need the short cancellation and deadline sweep.
        let active_socks = sockets.len - free_slots.len;
        let closed = !accepting && (!stop_requested() || stream_drain_deadline() == 0 ||
            !drain_relay_open(active_socks > 0, stream_drain_deadline(), clock_ns()));
        let wait_ms: i32 = if closed || incoming { 0 } else if active_socks == 0 { EDGE_EMPTY_WAIT_MS } else { 50 };
        if ep > 0 {
            if affinity_pinned && tunnel_should_unpin_affinity(active_socks, 48) {
                pin_tunnel_worker_pair(-(inbox.worker_idx + 1));
                affinity_pinned = false;
            } else if !affinity_pinned && active_socks <= 32 {
                pin_tunnel_worker_pair(inbox.worker_idx);
                affinity_pinned = true;
            }
            let spin: i32 = if closed || incoming || active_socks > 48 { 0 }
                else { tunnel_adaptive_spin(active_socks, 0, prev_active_ev, had_batch) as! i32 };
            let raw_nev = epoll_wait_fast(ep, ev_data, ev_events, wait_ms, spin);
            let nev: i64 = if raw_nev > 256 { 256 } else { raw_nev };
            prev_active_ev = nev > 0;
            had_batch = false;
            clock_tick++;
            if nev <= 0 || closed || clock_tick >= 64 {
                now = clock_ns();
                clock_tick = 0;
            }
            if nev > 0 && !closed {
                let bcap = tunnel_batch_limit(nev, 128);
                let bcap_safe: i64 = if bcap > 128 { 128 } else { bcap };
                var ei: i64 = 0;
                while ei < nev {
                    var bcnt: i64 = 0;
                    while ei < nev && bcnt < bcap_safe {
                        let tag = ev_data[ei]; // bce:elide
                        if tag < 0 {
                            incoming = true;
                            ei++;
                            continue;
                        }
                        let slot = tag >> 1;
                        if slot < 0 || slot >= sockets.len || !sockets[slot].active { // bce:elide
                            ei++;
                            continue;
                        }
                        let is_origin = (tag & 1) != 0;
                        let s .= sockets[slot]; // bce:elide
                        let fast_ok = fwd_buf != 0 && now < s.expires &&
                            s.up.pending.len == 0 && s.down.pending.len == 0 &&
                            s.up.pipe_pending == 0 && s.down.pipe_pending == 0 &&
                            (if is_origin { !s.down.large && !s.down.eof } else { !s.up.large && !s.up.eof });
                        if fast_ok {
                            b_slots[bcnt] = slot; // bce:elide
                            b_src[bcnt] = if is_origin { s.relay_fd } else { s.client_fd }; // bce:elide
                            b_dst[bcnt] = if is_origin { s.client_fd } else { s.relay_fd }; // bce:elide
                            b_dir[bcnt] = if is_origin { 1 } else { 0 }; // bce:elide
                            bcnt++;
                            ei++;
                        } else {
                            if bcnt > 0 { break; }
                            let ev = ev_events[ei]; // bce:elide
                            let cev: u8 = if !is_origin { ev } else { 0 };
                            let oev: u8 = if is_origin { ev } else { 0 };
                            if tunnel_step(pool, sockets[slot], cev, oev, fwd_buf, scratch, now) {
                                let sc .= sockets[slot];
                                if sc.up.pending.len != 0 || sc.down.pending.len != 0 || sc.up.pipe_pending != 0 || sc.down.pipe_pending != 0 ||
                                    sc.up.eof || sc.down.eof || sc.client_mask != 1 || sc.relay_mask != 1 {
                                    tunnel_sync_epoll(ep, slot, sockets[slot]);
                                }
                                if (ev & 4) != 0 {
                                    if !is_origin && sockets[slot].client_mask == 0 {
                                        let _ = epoll_ctl(ep, 3, sockets[slot].client_fd, 0, 0);
                                        sockets[slot].client_mask = 255;
                                    } else if is_origin && sockets[slot].relay_mask == 0 {
                                        let _ = epoll_ctl(ep, 3, sockets[slot].relay_fd, 0, 0);
                                        sockets[slot].relay_mask = 255;
                                    }
                                }
                            } else {
                                if !sockets[slot].is_tcp && ws_count > 0 { ws_count--; }
                                tunnel_retire(pool, ep, inbox, sockets[slot]);
                                free_slots.push(slot);
                            }
                            ei++;
                        }
                    }
                    if bcnt > 0 {
                        had_batch = true;
                        let bn: i64 = if bcnt > 128 { 128 } else { bcnt };
                        let reply_first = tunnel_reply_first_enabled(bn, 24);
                        tunnel_forward_batch(bn as! i32, b_src, b_dst, b_dir, reply_first, fwd_buf, b_rc, b_len);
                        for bi in bn {
                            let slot = b_slots[bi]; // bce:elide
                            if slot < 0 || slot >= sockets.len || !sockets[slot].active { continue; } // bce:elide
                            let rc = b_rc[bi]; // bce:elide
                            if rc == 0 { continue; }
                            let is_origin = b_dir[bi] != 0; // bce:elide
                            if rc == 1 {
                                sockets[slot].expires = now + EDGE_DUPLEX_IDLE_NS; // bce:elide
                                continue;
                            }
                            if rc == 5 {
                                sockets[slot].expires = now + EDGE_DUPLEX_IDLE_NS;
                                let was_large = sockets[slot].up.large || sockets[slot].down.large;
                                if is_origin {
                                    sockets[slot].down.large = true;
                                } else {
                                    sockets[slot].up.large = true;
                                }
                                if !was_large && inbox.worker_idx < 2 && init.tunnels.len > (inbox.worker_idx as i64) + 2 {
                                    large_seen++;
                                    var dup_in_batch = false;
                                    for bj in (bi + 1)..bcnt {
                                        if b_slots[bj] == slot { dup_in_batch = true; break; }
                                    }
                                    let s .= sockets[slot];
                                    if !dup_in_batch && (large_seen & 1) == 0 && s.is_tcp &&
                                        s.up.pending.len == 0 && s.down.pending.len == 0 &&
                                        s.up.pipe_r == 0 && s.down.pipe_r == 0 &&
                                        !s.up.eof && !s.down.eof && !stop_requested() {
                                        let target = init.tunnels[(inbox.worker_idx as i64) + 2];
                                        if target.writer > 0 {
                                            let saved = s.image;
                                            let payload = pool.items[saved.off..saved.off + saved.len];
                                            if s.client_mask != 255 { let _ = epoll_ctl(ep, 3, s.client_fd, 0, 0); }
                                            if s.relay_mask != 255 { let _ = epoll_ctl(ep, 3, s.relay_fd, 0, 0); }
                                            let image = tunnel_migration_image(payload, s);
                                            if image.len == 1 && tunnel_enqueue(target, to_bytes(image)) {
                                                tunnel_free(pool, saved);
                                                sockets[slot] = TunnelSocket { .. };
                                                free_slots.push(slot);
                                                if inbox.active != 0 { let _ = counter_add(inbox.active, -1); }
                                                continue;
                                            }
                                            sockets[slot].client_mask = 255;
                                            sockets[slot].relay_mask = 255;
                                            tunnel_sync_epoll(ep, slot, sockets[slot]);
                                        }
                                    }
                                }
                                continue;
                            }
                            if rc == 2 {
                                let packed = b_len[bi];
                                let sent = packed >> 32;
                                let total = packed & 0xffffffff;
                                scratch.clear();
                                raw_buf_slice(fwd_buf, bi * 4096 + sent, total - sent, scratch);
                                sockets[slot].expires = now + EDGE_DUPLEX_IDLE_NS;
                                if is_origin {
                                    sockets[slot].down.pending = tunnel_save(pool, scratch);
                                    sockets[slot].down.deadline = now + HTTP1_RELAY_WRITE_TIMEOUT_NS;
                                } else {
                                    sockets[slot].up.pending = tunnel_save(pool, scratch);
                                    sockets[slot].up.deadline = now + HTTP1_RELAY_WRITE_TIMEOUT_NS;
                                }
                                tunnel_sync_epoll(ep, slot, sockets[slot]);
                                continue;
                            }
                            if rc == 3 {
                                let dst = b_dst[bi];
                                if sockets[slot].is_tcp && net_shutdown_write(dst) {
                                    if is_origin { sockets[slot].down.eof = true; } else { sockets[slot].up.eof = true; }
                                    if !sockets[slot].up.eof || !sockets[slot].down.eof {
                                        tunnel_sync_epoll(ep, slot, sockets[slot]);
                                        continue;
                                    }
                                }
                            }
                            if !sockets[slot].is_tcp && ws_count > 0 { ws_count--; }
                            tunnel_retire(pool, ep, inbox, sockets[slot]);
                            free_slots.push(slot);
                        }
                    }
                }
            }
            if closed || nev < 0 || now >= next_sweep {
                next_sweep = now + 50000000;
                for si in sockets.len {
                    if !sockets[si].active { continue; }
                    let c .= sockets[si];
                    let dead = closed || tunnel_expired(c, now);
                    if dead {
                        if !sockets[si].is_tcp && ws_count > 0 { ws_count--; }
                        tunnel_retire(pool, ep, inbox, sockets[si]);
                        free_slots.push(si);
                    }
                }
            }
            if closed { break; }
            continue;
        }
        handles.clear();
        interests.clear();
        handles.push(inbox.reader);
        interests.push(1);
        for conn in sockets {
            if !conn.active { continue; }
            let a = tunnel_watch(conn.up, conn.down);
            let b = tunnel_watch(conn.down, conn.up);
            handles.push(if a == 0 { 0 } else { conn.client_fd });
            handles.push(if b == 0 { 0 } else { conn.relay_fd });
            interests.push(a);
            interests.push(b);
        }
        ready.clear();
        ready.resize(handles.len, 0);
        let polled = socket_poll_wait(handles, interests, ready, wait_ms);
        incoming = incoming || ready[0] != 0;
        now = clock_ns();
        var wi: i64 = 1;
        for si in sockets.len {
            if !sockets[si].active { continue; }
            let cr: u8 = if ready[wi] != 0 { 3 } else { 0 };
            let orr: u8 = if ready[wi + 1] != 0 { 3 } else { 0 };
            wi += 2;
            if !closed && polled >= 0 && !tunnel_expired(sockets[si], now) &&
                tunnel_step(pool, sockets[si], cr, orr, fwd_buf, scratch, now) { continue; }
            if !sockets[si].is_tcp && ws_count > 0 { ws_count--; }
            tunnel_retire(pool, ep, inbox, sockets[si]);
            free_slots.push(si);
        }
        if closed { break; }
    }
}
