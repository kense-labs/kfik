namespace kgateway;

import std;

fn sort_index_by_span_names(cfg: GatewayConfig&, names: Span[>..]&, order: i64[>..]&) {
    for i in order.len {
        var j = i;
        while j > 0 {
            let a = cfg_str(cfg, names[order[j - 1]]);
            let b = cfg_str(cfg, names[order[j]]);
            if compare_bytes_lex(a, b) <= 0 { break; }
            let tmp = order[j - 1];
            order[j - 1] = order[j];
            order[j] = tmp;
            j--;
        }
    }
}

fn append_provider_names_joined(cfg: GatewayConfig&, sep: const u8[:], out: u8[>..]&) {
    var count: i64 = 0;
    if cfg.file_provider_enabled {
        out.append("file");
        count++;
    }
    if cfg.discovery_enabled {
        if count > 0 { out.append(sep); }
        out.append("discovery");
        count++;
    }
    if cfg.docker_enabled {
        if count > 0 { out.append(sep); }
        out.append("docker");
        count++;
    }
    if cfg.kubernetes_enabled {
        if count > 0 { out.append(sep); }
        out.append("kubernetes");
        count++;
    }
    if count == 0 {
        out.append("none");
    }
}

fn render_config_summary(cfg: GatewayConfig&, out: u8[>..]&) {
    out.append("Configuration summary\n");
    out.append("  Entrypoints: ");
    format(out, cfg.entrypoints.len);
    out.append("\n  Routers:     ");
    format(out, cfg.routers.len);
    out.append("\n  Services:    ");
    format(out, cfg.services.len);
    out.append("\n  Middlewares: ");
    format(out, cfg.middlewares.len);
    out.append("\n  Providers:   ");
    append_provider_names_joined(cfg, ", ", out);
    out.append("\n  Node API:    ");
    if cfg.management_enabled && cfg.management_address.len > 0 {
        out.append(cfg_str(cfg, cfg.management_address));
    } else {
        out.append("disabled");
    }
    out.push('\n');
}

fn render_config_entrypoints(cfg: GatewayConfig&, out: u8[>..]&) {
    var names: Span[>..] = [];
    var order: i64[>..] = [];
    for i in cfg.entrypoints.len {
        names.push(cfg.entrypoints[i].name);
        order.push(i);
    }
    sort_index_by_span_names(cfg, names, order);
    for idx in order {
        let ep .= cfg.entrypoints[idx];
        out.append(cfg_str(cfg, ep.name));
        out.push('\t');
        out.append(cfg_str(cfg, ep.address));
        out.push('\t');
        let proto = cfg_str(cfg, ep.protocol);
        if bytes_eq(proto, "tcp") {
            out.append("Tcp");
        } else if bytes_eq(proto, "udp") {
            out.append("Udp");
        } else {
            out.append("Http");
        }
        out.push('\n');
    }
}

fn render_config_routes(cfg: GatewayConfig&, out: u8[>..]&) {
    var names: Span[>..] = [];
    var order: i64[>..] = [];
    for i in cfg.routers.len {
        names.push(cfg.routers[i].name);
        order.push(i);
    }
    sort_index_by_span_names(cfg, names, order);
    for idx in order {
        let rt .= cfg.routers[idx];
        out.append(cfg_str(cfg, rt.name));
        out.append("\tservice=");
        out.append(cfg_str(cfg, rt.service));
        out.append("\trule=");
        out.append(cfg_str(cfg, rt.rule));
        out.append("\tentrypoints=");
        for ei in rt.entrypoint_count {
            if ei > 0 { out.push(','); }
            out.append(cfg_str(cfg, rt.entrypoints[ei]));
        }
        out.push('\n');
    }
}

fn render_config_services(cfg: GatewayConfig&, out: u8[>..]&) {
    var names: Span[>..] = [];
    var order: i64[>..] = [];
    for i in cfg.services.len {
        names.push(cfg.services[i].name);
        order.push(i);
    }
    sort_index_by_span_names(cfg, names, order);
    for idx in order {
        let svc .= cfg.services[idx];
        var rev_backends: i64 = 0;
        for ri in svc.revision_count {
            let t_idx = find_service_index(cfg, cfg_str(cfg, svc.revisions[ri].service));
            if t_idx >= 0 {
                rev_backends += cfg.services[t_idx].server_count;
            }
        }
        out.append(cfg_str(cfg, svc.name));
        out.append("\tbase_backends=");
        format(out, svc.server_count);
        out.append("\trevision_backends=");
        format(out, rev_backends);
        out.append("\tstrategy=");
        let strat = cfg_str(cfg, svc.strategy);
        if bytes_eq(strat, "weighted") {
            out.append("Weighted");
        } else if bytes_eq(strat, "least_conn") || bytes_eq(strat, "least_connections") {
            out.append("LeastConnections");
        } else if bytes_eq(strat, "random") {
            out.append("Random");
        } else {
            out.append("RoundRobin");
        }
        out.push('\n');
    }
}

fn render_config_middlewares(cfg: GatewayConfig&, out: u8[>..]&) {
    var names: Span[>..] = [];
    var order: i64[>..] = [];
    for i in cfg.middlewares.len {
        names.push(cfg.middlewares[i].name);
        order.push(i);
    }
    sort_index_by_span_names(cfg, names, order);
    for idx in order {
        out.append(cfg_str(cfg, cfg.middlewares[idx].name));
        out.push('\n');
    }
}

fn render_config_providers(cfg: GatewayConfig&, out: u8[>..]&) {
    append_provider_names_joined(cfg, "\n", out);
    out.push('\n');
}
