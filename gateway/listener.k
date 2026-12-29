namespace kgateway;

import std;
import net;
import channel;

fn find_entrypoint_index(cfg: GatewayConfig&, name: const u8[:]) -> i64 {
    for i in cfg.entrypoints.len {
        if bytes_eq(cfg_str(cfg, cfg.entrypoints[i].name), name) { return i; }
    }
    return -1;
}

fn build_entrypoint_tls_ctx(cfg: GatewayConfig&, ep: EntrypointCfg, is_tcp: bool, cert: AcmeCertificate? = null) -> u64 {
    let cert_f = cfg_str(cfg, ep.cert_file);
    let key_f = cfg_str(cfg, ep.key_file);
    let ca_f = cfg_str(cfg, ep.client_ca_file);
    if cert_f.len == 0 || key_f.len == 0 { return 0; }
    let ctx = if cert { tls_server_ctx_from_pem(cert.cert, cert.key, ca_f) } else { tls_server_ctx_new(cert_f, key_f, ca_f) };
    if ctx == 0 { return 0; }
    if ep.tls13 && !tls_ctx_require_tls13(ctx) { tls_ctx_free(ctx); return 0; }
    for si in ep.sni_cert_count {
        let sni_c = ep.sni_certs[si];
        if !tls_server_ctx_add_sni(
            ctx,
            cfg_str(cfg, sni_c.server_name),
            cfg_str(cfg, sni_c.cert_file),
            cfg_str(cfg, sni_c.key_file),
        ) {
            tls_ctx_free(ctx);
            return 0;
        }
    }
    if !is_tcp {
        tls_ctx_enable_h2_alpn(ctx);
    }
    return ctx;
}

fn build_entrypoint_quic_ctx(cfg: GatewayConfig&, ep: EntrypointCfg, cert: AcmeCertificate? = null) -> u64 {
    let cert_f = cfg_str(cfg, ep.cert_file);
    let key_f = cfg_str(cfg, ep.key_file);
    let ca_f = cfg_str(cfg, ep.client_ca_file);
    if cert_f.len == 0 || key_f.len == 0 { return 0; }
    let ctx = if cert { quic_server_ctx_from_pem(cert.cert, cert.key, ca_f) } else { quic_server_ctx_new(cert_f, key_f, ca_f) };
    if ctx == 0 { return 0; }
    for si in ep.sni_cert_count {
        let sni_c = ep.sni_certs[si];
        if !quic_server_ctx_add_sni(
            ctx,
            cfg_str(cfg, sni_c.server_name),
            cfg_str(cfg, sni_c.cert_file),
            cfg_str(cfg, sni_c.key_file),
        ) {
            tls_ctx_free(ctx);
            return 0;
        }
    }
    return ctx;
}

struct GatewayListener {
    name: u8[] = [],
    address: u8[] = [],
    fd: i64 = 0,
    id: i64 = -1,
    is_tcp: bool = false,
    is_udp: bool = false,
    is_http3: bool = false,
    http3_enabled: bool = false,
    active: i64 = 0,
    tls: u64 = 0,
    quic_ctx: u64 = 0,
    quic_listener: u64 = 0,
    udp_worker: i64 = -1,
    udp_updates: channel::ByteChannel = channel::ByteChannel { id: 0 },
    h3_workers: i64[8] = [-1; 8],
    h3_updates: channel::ByteChannel[8] = [channel::ByteChannel { id: 0 }; 8],
    h3_worker_count: i64 = 0,
}

root struct GatewayListeners {
    listeners: GatewayListener[>..] = [],
    next_id: i64 = 0,
    connections: GatewayConnection[>..<] = [],
    shared_stats: u64 = 0,
    shared_runtime_db: u64 = 0,
}

struct GatewayConnection {
    listener_id: i64,
    cancel: u64,
}

struct PreparedGatewayListener {
    listener: GatewayListener,
    new_tls: bool = false,
    new_quic: bool = false,
}

fn close_gateway_listener(listener: GatewayListener&) {
    if listener.h3_worker_count > 0 {
        for wi in listener.h3_worker_count {
            if listener.h3_workers[wi] >= 0 {
                channel::close(listener.h3_updates[wi]);
            }
        }
        for wi in listener.h3_worker_count {
            if listener.h3_workers[wi] >= 0 {
                let _ = thread_wait(listener.h3_workers[wi]);
                channel::release(listener.h3_updates[wi]);
                listener.h3_workers[wi] = -1;
            }
        }
        listener.h3_worker_count = 0;
        listener.quic_listener = 0;
    } else if listener.quic_listener != 0 {
        quic_listener_free(listener.quic_listener);
        listener.quic_listener = 0;
    }
    if listener.fd <= 0 { return; }
    if listener.udp_worker >= 0 {
        channel::close(listener.udp_updates);
        let _ = thread_wait(listener.udp_worker);
        channel::release(listener.udp_updates);
    } else if listener.is_udp {
        udp_close(listener.fd);
    } else {
        net_close(listener.fd);
    }
    listener.fd = 0;
}

fn discard_prepared_listeners(prepared: PreparedGatewayListener[>..]&) {
    for item in prepared {
        if item.listener.id < 0 { close_gateway_listener(item.listener); }
        if item.new_tls { tls_ctx_free(item.listener.tls); }
        if item.new_quic { tls_ctx_free(item.listener.quic_ctx); }
    }
    prepared.clear();
}

// Until the item is published to prepared, it owns its TLS context.
fn stage_listener_quic(item: PreparedGatewayListener&, qctx: u64) -> bool {
    if item.listener.http3_enabled && qctx == 0 {
        if item.new_tls {
            tls_ctx_free(item.listener.tls);
            item.listener.tls = 0;
            item.new_tls = false;
        }
        return false;
    }
    item.listener.quic_ctx = qctx;
    item.new_quic = qctx != 0;
    return true;
}

fn stage_gateway_listeners(
    live: GatewayListeners&,
    cfg: GatewayConfig&,
    prepared: PreparedGatewayListener[>..]&,
    err: u8[>..]&,
    initial_cert: AcmeCertificate? = null,
) -> bool {
    for i in max(1, cfg.entrypoints.len) {
        let fallback = cfg.entrypoints.len == 0;
        let ep = if fallback { EntrypointCfg { .. } } else { cfg.entrypoints[i] };
        let name = if fallback { "default" } else { cfg_str(cfg, ep.name) };
        let address = if fallback { "0.0.0.0:8080" } else { cfg_str(cfg, ep.address) };
        let proto = cfg_str(cfg, ep.protocol);
        let is_tcp = bytes_eq(proto, "tcp");
        let is_udp = bytes_eq(proto, "udp");
        let is_http3 = bytes_eq(proto, "http3");
        let http3_enabled = is_http3 || (!is_tcp && !is_udp && ep.http3);
        var name_bytes: u8[>..] = [];
        name_bytes.append(name);
        var address_bytes: u8[>..] = [];
        address_bytes.append(address);
        var item = PreparedGatewayListener { listener: GatewayListener {
            name: copy(name_bytes), address: copy(address_bytes), is_tcp: is_tcp, is_udp: is_udp,
            is_http3: is_http3, http3_enabled: http3_enabled, ..
        } };
        for previous in live.listeners {
            if previous.is_tcp == is_tcp && previous.is_udp == is_udp &&
                previous.is_http3 == is_http3 && previous.http3_enabled == http3_enabled &&
                bytes_eq(previous.name, name) && bytes_eq(previous.address, address) {
                item.listener.id = previous.id;
                item.listener.fd = previous.fd;
                item.listener.active = previous.active;
                item.listener.udp_worker = previous.udp_worker;
                item.listener.udp_updates = previous.udp_updates;
                item.listener.quic_listener = previous.quic_listener;
                item.listener.h3_worker_count = previous.h3_worker_count;
                for wi in previous.h3_worker_count {
                    item.listener.h3_workers[wi] = previous.h3_workers[wi];
                    item.listener.h3_updates[wi] = previous.h3_updates[wi];
                }
                break;
            }
        }
        var use_acme_cert = false;
        if initial_cert && ep.acme {
            var plan = AcmePlan { .. };
            if acme_load_plan(cfg, plan, err) && initial_cert.expires_at > now_unix_us() / 1000000 &&
                acme_certificate_expiry(initial_cert.cert, initial_cert.key, plan.domains) > now_unix_us() / 1000000 {
                use_acme_cert = true;
            }
        }
        if !is_udp && !is_http3 && ep.cert_file.len > 0 && ep.key_file.len > 0 {
            let tls = if use_acme_cert { build_entrypoint_tls_ctx(cfg, ep, is_tcp, initial_cert) }
                else { build_entrypoint_tls_ctx(cfg, ep, is_tcp) };
            if tls == 0 {
                err.append(str("failed configuring TLS for entrypoint ", name));
                return false;
            }
            item.listener.tls = tls;
            item.new_tls = true;
        } else {
            item.listener.tls = 0;
        }
        var qctx: u64 = 0;
        if http3_enabled && quic_supported() {
            qctx = if use_acme_cert { build_entrypoint_quic_ctx(cfg, ep, initial_cert) }
                else { build_entrypoint_quic_ctx(cfg, ep) };
        }
        if !stage_listener_quic(item, qctx) {
            if !quic_supported() { err.append(str("HTTP/3 QUIC requires OpenSSL 3.5+ for entrypoint ", name)); }
            else { err.append(str("failed configuring HTTP/3 QUIC TLS for entrypoint ", name)); }
            return false;
        }
        prepared.push(copy(item));
    }

    // Check same-address replacement before opening sockets. An existing socket may
    // only carry over when its name, address, and protocol agree.
    for item in prepared {
        if item.listener.id >= 0 { continue; }
        for previous in live.listeners {
            if !bytes_eq(previous.address, item.listener.address) { continue; }
            var retained = false;
            for other in prepared {
                if other.listener.id == previous.id { retained = true; break; }
            }
            if !retained {
                err.append(str("cannot atomically replace entrypoint on ", item.listener.address));
                return false;
            }
        }
        let listener .= item.listener;
        let host, port, _ = split_host_port(listener.address, 8080);
        if !listener.is_http3 {
            listener.fd = if listener.is_udp { udp_bind(host, port) } else { net_listen_tcp(host, port) };
            if listener.fd <= 0 {
                err.append(str("failed to bind entrypoint ", listener.name, " on ", listener.address));
                return false;
            }
        }
        if listener.is_udp {
            listener.udp_updates = channel::open_bytes(1, 0);
            if listener.udp_updates.id == 0 {
                err.append(str("failed to allocate UDP entrypoint control for ", listener.name));
                return false;
            }
            listener.udp_worker = thread_spawn_contained(udp_proxy_worker, UdpProxyArgs {
                listener_fd: listener.fd, entrypoint: copy(listener.name), updates: listener.udp_updates,
            });
            if listener.udp_worker < 0 {
                channel::release(listener.udp_updates);
                err.append(str("failed to start UDP entrypoint ", listener.name));
                return false;
            }
        }
        if listener.http3_enabled {
            var bind_port: i32 = if listener.fd > 0 && !listener.is_udp { net_local_port(listener.fd) }
                else { port };
            let target_workers = clamp(available_cpus(), 1, 8);
            for wi in target_workers {
                let ql = quic_listener_new(listener.quic_ctx, host, bind_port);
                if ql == 0 {
                    if wi == 0 {
                        err.append(str("failed to bind HTTP/3 QUIC entrypoint ", listener.name, " on ", listener.address));
                        return false;
                    }
                    break;
                }
                if wi == 0 {
                    listener.quic_listener = ql;
                    let bp = quic_listener_port(ql);
                    if bp > 0 { bind_port = bp; }
                }
                let ch = channel::open_bytes(1, 0);
                if ch.id == 0 {
                    quic_listener_free(ql);
                    if wi == 0 {
                        listener.quic_listener = 0;
                        err.append(str("failed to allocate HTTP/3 entrypoint control for ", listener.name));
                        return false;
                    }
                    break;
                }
                let wid = thread_spawn_contained(h3_proxy_worker, H3ProxyArgs {
                    quic_listener: ql,
                    entrypoint: copy(listener.name),
                    updates: ch,
                    shared_stats: live.shared_stats,
                    shared_runtime_db: live.shared_runtime_db,
                });
                if wid < 0 {
                    channel::release(ch);
                    quic_listener_free(ql);
                    if wi == 0 {
                        listener.quic_listener = 0;
                        err.append(str("failed to start HTTP/3 entrypoint ", listener.name));
                        return false;
                    }
                    break;
                }
                listener.h3_updates[wi] = ch;
                listener.h3_workers[wi] = wid;
                listener.h3_worker_count++;
            }
        }
    }
    return true;
}

fn update_gateway_udp(live: GatewayListeners&, config_text: const u8[:]) {
    for listener in live.listeners {
        if !listener.is_udp { continue; }
        let updates = listener.udp_updates;
        // Coalesce updates when the worker has not reached its next poll yet.
        var superseded: u8[>..] = [];
        let _ = channel::try_recv(updates, superseded);
        let _ = channel::try_send(updates, config_text);
    }
}

// Publish the same committed generation, expiry, policy and usage context
// as the TCP edge workers. A bare ACL cannot identify a managed generation.
fn update_gateway_h3(live: GatewayListeners&, cfg: GatewayConfig&, version: i64, config_text: const u8[:],
    pa: PlatformAdmission&, runtime_db_path: const u8[:], usage_dir: const u8[:],
) {
    var image: u8[>..] = [];
    for listener in live.listeners {
        if !listener.http3_enabled || listener.h3_worker_count <= 0 { continue; }
        if image.len == 0 {
            var rows: H3WorkerUpdate[>..] = [H3WorkerUpdate {
                config: EdgeJobConfig {
                    cfg_version: version,
                    managed_snapshot_generation: cfg.managed_snapshot_generation,
                    managed_snapshot_expiry: cfg.managed_snapshot_expiry,
                    cfg_text: h2_owned_bytes(config_text),
                    signing_priv: copy(pa.signing_priv_pem), signing_kid: copy(pa.signing_kid),
                    issuer: copy(pa.issuer), usage_dir: h2_owned_bytes(usage_dir),
                },
                policy_reader: pa.policy_writer, runtime_db_path: h2_owned_bytes(runtime_db_path),
            }];
            image.append(to_bytes(rows));
        }
        for wi in listener.h3_worker_count {
            if listener.h3_workers[wi] < 0 { continue; }
            let updates = listener.h3_updates[wi];
            var superseded: u8[>..] = [];
            let _ = channel::try_recv(updates, superseded);
            if channel::try_send(updates, image) <= 0 {
                write_stderr("kgateway: failed publishing HTTP/3 configuration\n");
            }
        }
    }
}

fn commit_gateway_listeners(
    live: GatewayListeners&, prepared: PreparedGatewayListener[>..]&, config_text: const u8[:],
) {
    for old in live.listeners {
        for item in prepared {
            if item.listener.id == old.id {
                if old.tls == item.listener.tls { old.tls = 0; }
                if old.quic_ctx != 0 && item.new_quic && old.quic_ctx != item.listener.quic_ctx {
                    // Every worker retains a reference to the original parent.
                    quic_ctx_replace(old.quic_ctx, item.listener.quic_ctx);
                    item.listener.quic_ctx = old.quic_ctx;
                }
                if old.quic_ctx == item.listener.quic_ctx { old.quic_ctx = 0; }
                old.fd = 0;
                old.h3_worker_count = 0;
                old.quic_listener = 0;
                break;
            }
        }
        if old.fd > 0 || old.h3_worker_count > 0 || old.quic_listener != 0 {
            for connection in live.connections {
                if connection.listener_id == old.id { dial_cancel_request(connection.cancel); }
            }
            close_gateway_listener(old);
        }
        tls_ctx_free(old.tls);
        tls_ctx_free(old.quic_ctx);
    }
    live.listeners.clear();
    for item in prepared {
        if item.listener.id < 0 {
            item.listener.id = live.next_id;
            live.next_id++;
        }
        live.listeners.push(copy(item.listener));
    }
    prepared.clear();
    update_gateway_udp(live, config_text);
}

fn snapshot_apply_gateway_listeners(
    snap: ManagedSnapshotStore&, cfg: GatewayConfig&, live: GatewayListeners&,
    expected_generation: i64, acl: const u8[:], err: u8[>..]&,
) -> bool {
    var candidate = GatewayConfig { .. };
    if !snapshot_validate_cas(snap, cfg, expected_generation, acl, candidate, err) { return false; }
    var prepared: PreparedGatewayListener[>..] = [];
    defer discard_prepared_listeners(prepared);
    if !stage_gateway_listeners(live, candidate, prepared, err) { return false; }
    if !snapshot_commit_cas(snap, cfg, candidate, acl, err) { return false; }
    commit_gateway_listeners(live, prepared, acl);
    return true;
}

fn install_acme_certificate(
    cfg: GatewayConfig&, plan: AcmePlan&, cert: AcmeCertificate&, save: bool,
    live: GatewayListeners&,
) -> bool {
    var replacement: u64[>..] = [];
    var quic: u64[>..] = [];
    defer {
        for ctx in quic { if ctx != 0 { tls_ctx_free(ctx); } }
        for ctx in replacement { if ctx != 0 { tls_ctx_free(ctx); } }
    }
    let now = now_unix_us() / 1000000;
    if cert.expires_at <= now || acme_certificate_expiry(cert.cert, cert.key, plan.domains) <= now { return false; }
    for listener, i in live.listeners {
        replacement.push(0);
        quic.push(0);
        if listener.is_udp || listener.is_tcp { continue; }
        let idx = find_entrypoint_index(cfg, listener.name);
        if idx >= 0 && cfg.entrypoints[idx].acme {
            if !listener.is_http3 {
                replacement[i] = build_entrypoint_tls_ctx(cfg, cfg.entrypoints[idx], false, cert);
                if replacement[i] == 0 { return false; }
            }
            if listener.http3_enabled {
                if listener.quic_ctx == 0 { return false; }
                quic[i] = build_entrypoint_quic_ctx(cfg, cfg.entrypoints[idx], cert);
                if quic[i] == 0 { return false; }
            }
        }
    }
    if save && !acme_save_certificate_set(plan, cert) { return false; }
    for listener, i in live.listeners {
        if quic[i] != 0 {
            quic_ctx_replace(listener.quic_ctx, quic[i]);
            quic[i] = 0;
        }
        if replacement[i] != 0 {
            tls_ctx_free(listener.tls);
            listener.tls = replacement[i];
            replacement[i] = 0;
        }
    }
    return true;
}

fn reload_gateway_management_tls(
    cfg: GatewayConfig&, listener: i64, tls: u64&,
) {
    if !cfg.management_enabled || listener <= 0 { return; }
    if cfg.management_cert_file.len > 0 && cfg.management_key_file.len > 0 {
        let next = node_api_build_tls_ctx(cfg);
        if next != 0 {
            tls_ctx_free(tls);
            tls = next;
        }
    }
}

