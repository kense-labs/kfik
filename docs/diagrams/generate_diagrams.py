#!/usr/bin/env python3
"""Generate crisp bilingual (EN / 简体中文) kfik architecture SVGs matching KUI palette."""
import html
import os

HERE = os.path.dirname(os.path.abspath(__file__))
SVG_EN = os.path.join(HERE, "svg")
SVG_ZH = os.path.join(HERE, "svg", "zh")

BG = "#F8F6F0"
CARD = "#FDFCF9"
BORDER = "#D4CDC0"
INK = "#141413"
MUTED = "#645F56"
ACCENT = "#394DF2"
LIGHT = "#FDFCF9"


def esc(s):
    return html.escape(s, quote=True)


def svg_wrap(w, h, title, desc, body):
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}" viewBox="0 0 {w} {h}" '
        'role="img" aria-labelledby="title description">\n'
        f'  <title id="title">{esc(title)}</title>\n'
        f'  <desc id="description">{esc(desc)}</desc>\n'
        f'  <rect width="{w}" height="{h}" rx="14" fill="{BG}"/>\n'
        '  <g font-family="Menlo, SFMono-Regular, Consolas, -apple-system, PingFang SC, sans-serif">\n'
        f'{body}'
        '  </g>\n'
        '</svg>\n'
    )


def header(title, subtitle, w=1000):
    return (
        f'    <rect x="36" y="24" width="{w - 72}" height="42" rx="8" fill="{INK}" stroke="none"/>\n'
        f'    <text x="54" y="51" fill="{LIGHT}" font-size="18.5" text-anchor="start" font-weight="700">{esc(title)}</text>\n'
        f'    <text x="36" y="90" fill="{MUTED}" font-size="14" text-anchor="start">{esc(subtitle)}</text>\n'
    )


def footer_banner(y, text, w=1000):
    return (
        f'    <rect x="36" y="{y}" width="{w - 72}" height="38" rx="8" fill="{ACCENT}" stroke="none"/>\n'
        f'    <text x="{w / 2:.1f}" y="{y + 24}" fill="{LIGHT}" font-size="13.5" text-anchor="middle" font-weight="600">{esc(text)}</text>\n'
    )


def box(x, y, w, h, title, lines=(), fill=CARD, stroke=BORDER, title_fill=INK, sub_fill=MUTED, title_size=14.5):
    cx = x + w / 2.0
    n = 1 + len(lines)
    top = y + (h - (n * 20)) / 2.0 + 15
    parts = [
        "    <g>",
        f'      <rect x="{x}" y="{y}" width="{w}" height="{h}" rx="8" fill="{fill}" stroke="{stroke}" stroke-width="1.2"/>',
        f'      <text x="{cx:.1f}" y="{top:.1f}" fill="{title_fill}" font-size="{title_size}" text-anchor="middle" font-weight="700">{esc(title)}</text>',
    ]
    for i, ln in enumerate(lines):
        parts.append(
            f'      <text x="{cx:.1f}" y="{top + 21 * (i + 1):.1f}" fill="{sub_fill}" font-size="12" text-anchor="middle">{esc(ln)}</text>'
        )
    parts.append("    </g>")
    return "\n".join(parts) + "\n"


def arrow_v(x, y1, y2, color=INK, dashed=False):
    dash = ' stroke-dasharray="7 5"' if dashed else ""
    d = 1 if y2 > y1 else -1
    ay = y2 - 7 * d
    return (
        f'    <path d="M{x} {y1}V{y2}" fill="none" stroke="{color}" stroke-width="1.6" stroke-linecap="round"{dash}/>\n'
        f'    <polyline points="{x - 4},{ay} {x},{y2} {x + 4},{ay}" fill="none" stroke="{color}" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"/>\n'
    )


def arrow_h(x1, x2, y, color=INK, dashed=False):
    dash = ' stroke-dasharray="7 5"' if dashed else ""
    d = 1 if x2 > x1 else -1
    ax = x2 - 7 * d
    return (
        f'    <path d="M{x1} {y}H{x2}" fill="none" stroke="{color}" stroke-width="1.6" stroke-linecap="round"{dash}/>\n'
        f'    <polyline points="{ax},{y - 4} {x2},{y} {ax},{y + 4}" fill="none" stroke="{color}" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"/>\n'
    )


def diagram_layered(zh):
    t = "KFIK · 纯 K 单二进制 DDD 分层与模块边界" if zh else "KFIK · PURE-K SINGLE-BINARY DDD ARCHITECTURE"
    sub = "klang v0.9.1+708db40 · 纯领域内核零副作用托底，向上编排 L4/L7 数据面与集成控制面" if zh else "klang v0.9.1+708db40 · side-effect-free domain kernel composing upward into data & control planes"
    body = header(t, sub)

    body += box(36, 114, 928, 72,
                "cmd/main.k & kgateway.k · Unified Single-Binary CLI" if not zh else "cmd/main.k & kgateway.k · 统一单二进制入口",
                ("kfik (edge) · validate · config · control · registry · witness · recovery · update",) if not zh else ("kfik 边缘数据面 · validate · config · control · registry · witness · recovery · update",),
                fill=INK, stroke=INK, title_fill=LIGHT, sub_fill="#D4CDC0")
    body += arrow_v(260, 186, 218)
    body += arrow_v(740, 186, 218, ACCENT)

    body += box(36, 218, 452, 146,
                "gateway/ · Concurrent Pure-K Edge Data Plane" if not zh else "gateway/ · 纯 K 并发边缘数据面",
                ("Sharded epoll workers · 16-shard keep-alive pool",
                 "Compiled O(1)/RPN router · HTTP/1.1 anti-smuggling",
                 "RFC 9113 HTTP/2 coalescing · 64-stream direct gRPC",
                 "4-worker L4 tunnel spill · 128 KiB splice · UDP64",
                 "OpenAI JSON/SSE metering · KV-cache & PD sched") if not zh else (
                 "多 Worker epoll 反应堆 · 16 分片 Keep-Alive 连接池",
                 "编译期 O(1)/RPN 路由 · HTTP/1.1 反走私守卫",
                 "RFC 9113 HTTP/2 单写合并 · 64 流直连 gRPC",
                 "4-Worker 均衡溢出 · 128 KiB Splice · UDP64",
                 "OpenAI JSON/SSE 计量 · KV-Cache 与 PD 推理调度"),
                stroke=INK)

    body += box(512, 218, 452, 146,
                "control_plane/ · Integrated SQLite WAL Plane" if not zh else "control_plane/ · 集成 SQLite WAL 控制面",
                ("Argon2id Kense Key admission · fail-closed revoke",
                 "3-tier Org/Team/Key TPM & USD budget ledgers",
                 "Monotonic delegation narrowing & policy sync",
                 "Ed25519 hash-chained audit & independent witness",
                 "OpenAPI/ACL/SDK registry & X25519 age_v1 recovery") if not zh else (
                 "Argon2id Kense Key 准入 · Fail-Closed 吊销时效",
                 "组织 / 团队 / 密钥三层 TPM 与费用预算账本",
                 "子令牌单调权限收窄与策略快照同步",
                 "Ed25519 哈希链审计日志与独立 witness 见证",
                 "OpenAPI/ACL/SDK 注册编译与 X25519 age_v1 灾备"),
                stroke=ACCENT)

    body += arrow_v(260, 364, 396)
    body += arrow_v(740, 364, 396)

    body += box(36, 396, 610, 108,
                "domain/ · Zero-I/O Verified Domain Kernel" if not zh else "domain/ · 零 I/O 形式化领域内核",
                ("verified_kernel.k: 118/118 native k verify --cross-check contracts (236 obligations)",
                 "Live CBMC 6.6.0 (244/244 PASS) · HTTP/3 QPACK · Framing & Window Math",
                 "Zero SQLite, TLS, socket, or filesystem side effects") if not zh else (
                 "verified_kernel.k：118/118 原生 k verify --cross-check 契约（236 证明义务）",
                 "实测 CBMC 6.6.0（244/244 通过）· HTTP/3 QPACK · 帧与流控数学不变量",
                 "零 SQLite、TLS、Socket 或文件系统副作用"),
                stroke=ACCENT)

    body += box(664, 396, 300, 108,
                "native/ · Minimal C11 Shims" if not zh else "native/ · 极简 C11 平台绑定",
                ("Linux epoll / splice / recvmmsg",
                 "OpenSSL 3.5+ TLS/mTLS & Argon2id",
                 "SQLite 3 · zlib · libyaml") if not zh else (
                 "Linux epoll / splice / recvmmsg",
                 "OpenSSL 3.5+ TLS/mTLS 与 Argon2id",
                 "SQLite 3 · zlib · libyaml"),
                stroke=BORDER)

    foot = "232/232 三引擎形式化验证 + CBMC 244/244 · 35/35 端到端测试 · 13/13 协议（含 HTTP/3）全面领先 Traefik 3.7.19" if zh else "232/232 triple-engine formal proofs + CBMC 244/244 · 35/35 live E2E suites · 13/13 protocols (incl. HTTP/3) lead Traefik 3.7.19"
    body += footer_banner(524, foot)
    return svg_wrap(1000, 582, t, sub, body)


def diagram_reactor(zh):
    t = "KFIK · 分片 EDGE REACTOR、编译期 RPN 路由与 16 分片连接池" if zh else "KFIK · SHARDED EDGE REACTOR, COMPILED ROUTER & 16-SHARD POOL"
    sub = "单请求零堆分配：批量 Accept → 反走私守卫 → O(1)/RPN 路由 → 线程本地优先连接复用" if zh else "Zero-alloc hot path: batched accept → anti-smuggling guard → O(1)/RPN router → sharded keep-alive"
    body = header(t, sub)

    body += box(36, 120, 175, 118,
                "Clients (L7)" if not zh else "客户端请求",
                ("HTTP/1.1 · TLS 1.3", "SSE · OpenAI", "c=64..1,024") if not zh else ("HTTP/1.1 · TLS 1.3", "SSE · OpenAI", "64–1,024 并发"),
                stroke=INK)
    body += arrow_h(211, 246, 179)

    body += box(246, 120, 215, 118,
                "1. Accept & Framing" if not zh else "1. 批量接收与帧守卫",
                ("SO_REUSEPORT epoll", "http1_framing_is_safe", "Blocks TE+CL / Dual CL") if not zh else ("SO_REUSEPORT epoll", "http1_framing_is_safe", "阻断 TE+CL 与双 CL"),
                stroke=ACCENT)
    body += arrow_h(461, 496, 179, ACCENT)

    body += box(496, 120, 215, 118,
                "2. Compiled Router" if not zh else "2. 编译期路由 VM",
                ("O(1) PathPrefix / Host", "Flat RPN bool[32] VM", "0 allocs · 0 recursion") if not zh else ("O(1) 前缀 / 主机快路径", "扁平 RPN bool[32] 栈", "零堆分配 · 零递归"),
                stroke=ACCENT)
    body += arrow_h(711, 746, 179, ACCENT)

    body += box(746, 120, 218, 118,
                "3. Middlewares & Pool" if not zh else "3. 中间件与 16 分片池",
                ("Breaker · Retry · RL", "Thread-local + 16 shards", "O(1) Balancer & Eject") if not zh else ("熔断 · 重试 · 限流", "线程本地 + 16 分片池", "O(1) 均衡与被动摘除"),
                stroke=INK)

    body += arrow_v(353, 238, 278, MUTED, dashed=True)
    body += arrow_v(603, 238, 278, MUTED, dashed=True)
    body += arrow_v(855, 238, 278, INK)

    body += box(36, 278, 595, 110,
                "Zero-Downtime SIGHUP & File-Watcher Hot Reload" if not zh else "SIGHUP 与文件监听零中断热重载",
                ("Atomic swap of compiled route table, weighted balancers & OpenSSL SSL_CTX",
                 "Measured: 0.89 ms P50 reload under 16 concurrent clients · 109,647 / 109,647 OK (0 errors)") if not zh else (
                 "原子替换编译路由表、权重均衡器与 OpenSSL SSL_CTX 证书上下文",
                 "实测：16 并发下 P50 重载仅 0.89 ms · 109,647 / 109,647 全成功（0 错误）"),
                stroke=BORDER)

    body += box(652, 278, 312, 110,
                "Upstream Backends" if not zh else "上游服务集群",
                ("Active Health Probes", "Persistent Keep-Alive", "c=256: 168.6k rps (0 err)") if not zh else ("主动健康探针", "长连接高复用", "c=256: 168.6k rps (0 错)"),
                fill=INK, stroke=INK, title_fill=LIGHT, sub_fill="#D4CDC0")

    foot = "http1-small 104.4k rps (2.16× Traefik) · https-http1 109.7k rps (2.15×) · 45m 压测 2.544 亿请求零泄漏" if zh else "http1-small 104.4k rps (2.16× Traefik) · https-http1 109.7k rps (2.15×) · 45m soak 254.4M reqs, 0 leaks"
    body += footer_banner(410, foot)
    return svg_wrap(1000, 468, t, sub, body)


def diagram_l4_tunnel(zh):
    t = "KFIK · L4 4-WORKER 均衡溢出、128 KiB SPLICE 与 UDP64 批转发" if zh else "KFIK · L4 4-WORKER BALANCED SPILL, 128 KiB SPLICE & UDP64 BATCH"
    sub = "小流奇偶绑核保持 L1 热态，超 primary_cap=48 均衡溢出；大流自动升级零拷贝 Linux splice" if zh else "Parity pinning keeps L1 hot; spills past primary_cap=48 across 4 workers; bulk flows use 128 KiB splice"
    body = header(t, sub)

    body += box(36, 118, 220, 126,
                "L4 Ingress & SNI" if not zh else "L4 入口与 SNI 识别",
                ("Raw TCP · WebSocket", "HostSNI TLS Passthrough", "(Zero-Decrypt Peek)") if not zh else ("原始 TCP · WebSocket", "HostSNI TLS 零解密透传", "ClientHello 首包嗅探"),
                stroke=INK)
    body += arrow_h(256, 294, 181)

    body += box(294, 118, 318, 126,
                "4-Worker Spill Dispatcher" if not zh else "4-Worker 均衡溢出调度",
                ("Primary Workers 0 & 1: cap = 48", "Overflow -> least-loaded of 0..3", "Reply-first L1-hot event batch") if not zh else ("主核心 Worker 0/1：上限 48", "溢出后自动分配 4 核最轻负载", "回复优先批处理降低尾延迟"),
                stroke=ACCENT)
    body += arrow_h(612, 650, 181, ACCENT)

    body += box(650, 118, 314, 126,
                "Adaptive Relay Engine" if not zh else "自适应零拷贝中继",
                ("Small frames: direct nonblocking rw", "Bulk TCP: 128 KiB Linux splice(2)", "tcp-large: 26.5k ops/s (2.41×)") if not zh else ("小包：无阻塞快速直接转发", "大流：128 KiB Linux splice 管道", "tcp-large 26.5k ops/s (2.41×)"),
                fill=INK, stroke=INK, title_fill=LIGHT, sub_fill="#D4CDC0")

    body += box(36, 274, 928, 112,
                "UDP64 Binary-Keyed NAT Relay (gateway/udp.k)" if not zh else "UDP64 二进制键 NAT 批量转发（gateway/udp.k）",
                ("Batch recvmmsg(2) / sendmmsg(2) syscalls · Lock-free 5-tuple binary session table · TTL eviction",
                 "Measured vs Traefik 3.7.19: 372,495 vs 183,222 ops/s (2.03×) · P99 446.3 vs 1,158.2 µs (-61.5%)") if not zh else (
                 "批量 recvmmsg(2) / sendmmsg(2) 系统调用 · 二进制五元组会话表 · 自动 TTL 过期回收",
                 "实测对比 Traefik 3.7.19：372,495 vs 183,222 ops/s（2.03×）· P99 446.3 vs 1,158.2 µs（-61.5%）"),
                stroke=ACCENT)

    foot = "tcp64 432k (1.54×) · tcp256 416k (1.64×) · ws64 428k (2.04×, P99 -65.4%) · udp64 372k (2.03×)" if zh else "tcp64 432k (1.54×) · tcp256 416k (1.64×) · ws64 428k (2.04×, P99 -65.4%) · udp64 372k (2.03×)"
    body += footer_banner(408, foot)
    return svg_wrap(1000, 466, t, sub, body)


def diagram_h2_grpc(zh):
    t = "KFIK · HTTP/2 单写合并、EDGELOCALH2 与 64 流直连 gRPC" if zh else "KFIK · HTTP/2 SINGLE-WRITE COALESCING & 64-STREAM DIRECT GRPC"
    sub = "RFC 9113 + HPACK · HEADERS + DATA + TRAILERS 单次 TLS 记录刷出，消除多余系统调用" if zh else "RFC 9113 + HPACK · coalesces HEADERS + DATA + TRAILERS into one TLS write with verified window math"
    body = header(t, sub)

    body += box(36, 118, 286, 134,
                "Client TLS + ALPN h2" if not zh else "客户端 TLS + ALPN h2",
                ("OpenSSL 3.5+ ALPN negotiation", "RFC 9113 stream state machine", "HPACK static + dynamic table") if not zh else ("OpenSSL 3.5+ ALPN 协商", "RFC 9113 流状态机", "HPACK 静态 + 动态压缩表"),
                stroke=INK)
    body += arrow_h(322, 358, 185)

    body += box(358, 118, 286, 134,
                "Single-Write Coalescer" if not zh else "单次写入合并引擎",
                ("Packs HEADERS + DATA + ES", "1 TLS write instead of 2–3", "Proved h2_window_deduct()") if not zh else ("合并 HEADERS + DATA + ES", "1 次 TLS 写替代 2–3 次写", "形式化证明流控窗口守恒"),
                stroke=ACCENT)
    body += arrow_h(644, 680, 185, ACCENT)

    body += box(680, 118, 284, 134,
                "EdgeLocalH2 & Direct gRPC" if not zh else "EdgeLocalH2 与直连 gRPC",
                ("Worker-local upstream H2 pool", "64 concurrent streams/conn", "Full gRPC trailers & h2c") if not zh else ("Worker 本地 H2 上游池", "单连接 64 并发流复用", "完整保留 gRPC Trailers"),
                fill=INK, stroke=INK, title_fill=LIGHT, sub_fill="#D4CDC0")

    body += box(36, 280, 452, 104,
                "https-http2 Measured Result" if not zh else "https-http2 实测表现",
                ("103,228 vs 39,339 rps (2.62× Traefik)", "P99 4.68 vs 7.42 ms (-37.0%) · 3/3 rounds won") if not zh else ("103,228 vs 39,339 rps（2.62× Traefik）", "P99 4.68 vs 7.42 ms（-37.0%）· 3/3 轮全胜"),
                stroke=ACCENT)
    body += box(512, 280, 452, 104,
                "grpc-unary Measured Result" if not zh else "grpc-unary 实测表现",
                ("38,699 vs 18,047 rps (2.14× Traefik)", "P99 7.21 vs 10.28 ms (-29.9%) · 3/3 rounds won") if not zh else ("38,699 vs 18,047 rps（2.14× Traefik）", "P99 7.21 vs 10.28 ms（-29.9%）· 3/3 轮全胜"),
                stroke=ACCENT)

    foot = "tests/h2_coalesced_and_flow_e2e.py · tests/multi_conn_direct_grpc.py · tests/grpc_bridge.py 全绿" if zh else "Verified live by tests/h2_coalesced_and_flow_e2e.py, multi_conn_direct_grpc.py & grpc_bridge.py"
    body += footer_banner(406, foot)
    return svg_wrap(1000, 464, t, sub, body)


def diagram_maas_cp(zh):
    t = "KFIK · AI / KENSE MAAS 网关与集成控制面拓扑" if zh else "KFIK · AI / KENSE MAAS GATEWAY & INTEGRATED CONTROL PLANE"
    sub = "OpenAI JSON/SSE 令牌计量 + KV-Cache 亲和 + Argon2id 准入 + Ed25519 哈希链审计见证" if zh else "OpenAI JSON/SSE token metering + KV-cache affinity + Argon2id admission + Ed25519 audit witness"
    body = header(t, sub)

    body += box(36, 118, 220, 128,
                "AI Apps & Agents" if not zh else "AI 应用与智能体",
                ("/v1/chat/completions", "OpenAI JSON & SSE", "MCP & A2A Protocols") if not zh else ("/v1/chat/completions", "OpenAI JSON / SSE 流", "MCP 与 A2A 协议"),
                stroke=INK)
    body += arrow_h(256, 294, 182)

    body += box(294, 118, 310, 128,
                "kfik Edge AI / MaaS Proxy" if not zh else "kfik 边缘 AI / MaaS 代理",
                ("Pre-flight TPM reservation", "SSE usage token extraction", "KV-cache prompt_cache_key", "3-phase Prefill-Decode sched") if not zh else ("请求前 TPM 原子预留", "SSE 流式令牌实时提取", "KV-Cache 亲和路由", "三阶段 Prefill-Decode 调度"),
                stroke=ACCENT)
    body += arrow_h(604, 642, 182, ACCENT)

    body += box(642, 118, 322, 128,
                "kstack / LLM GPU Backends" if not zh else "kstack / LLM 推理集群",
                ("Short-lived Ed25519 mTLS", "Token usage telemetry", "openai-json: 111.5k (2.57×)") if not zh else ("短生命周期 Ed25519 mTLS", "推理令牌用量回传", "openai-json 111.5k (2.57×)"),
                fill=INK, stroke=INK, title_fill=LIGHT, sub_fill="#D4CDC0")

    body += arrow_v(449, 246, 286, ACCENT)

    body += box(36, 286, 450, 122,
                "kfik control (SQLite WAL Control Plane)" if not zh else "kfik control（SQLite WAL 控制面）",
                ("Argon2id Kense Key verification & fail-closed revocation",
                 "3-tier Org / Team / Key budget conservation",
                 "Monotonic child delegation & OpenAPI/ACL registry") if not zh else (
                 "Argon2id Kense Key 校验与 Fail-Closed 吊销时效",
                 "组织 / 团队 / 密钥三层预算守恒账本",
                 "子令牌单调收窄与 OpenAPI/ACL 注册编译"),
                stroke=INK)
    body += arrow_h(486, 514, 347, ACCENT)

    body += box(514, 286, 450, 122,
                "kfik witness & recovery (Audit & DR)" if not zh else "kfik witness & recovery（审计与灾备）",
                ("Independent Ed25519 hash-chained audit receipts",
                 "flock-fenced X25519 age_v1 encrypted handoff/restore",
                 "Verified by control_plane_budget_delegation_e2e.py") if not zh else (
                 "独立 Ed25519 哈希链审计收据锚定",
                 "flock 围栏 X25519 age_v1 加密归档与恢复",
                 "经 control_plane_budget_delegation_e2e.py 实测"),
                stroke=ACCENT)

    foot = "openai-json 2.57× · sse-finite 2.34× · openai-stream 2.05× Traefik · 单二进制零外部依赖控制面" if zh else "openai-json 2.57× · sse-finite 2.34× · openai-stream 2.05× Traefik · zero-external-dep control plane"
    body += footer_banner(430, foot)
    return svg_wrap(1000, 488, t, sub, body)


def diagram_formal(zh):
    t = "KFIK · 232/232 三引擎形式化验证、实测 CBMC 6.6.0 与 BCE 门禁矩阵" if zh else "KFIK · 232/232 TRIPLE-ENGINE FORMAL VERIFICATION & LIVE CBMC 6.6.0 MATRIX"
    sub = "klang v0.9.1 原生双求解器交叉验证 + 实测 CBMC 6.6.0 (244/244) + 114 项 Z3/变异体杀伤 + 编译期越界消除" if zh else "klang v0.9.1 dual-solver cross-check + live CBMC 6.6.0 (244/244) + 114 Z3/mutant proofs + --bce-test"
    body = header(t, sub)

    body += box(36, 118, 452, 148,
                "Engine 1 · Native K Verification (118/118)" if not zh else "引擎 1 · K 语言原生证明（118/118）",
                ("domain/verified_kernel.k · 236 obligations",
                 "k verify --cross-check (builtin == Z3, 0 diff)",
                 "vacuous=0 · weak_spec=0 · assumed_ffi=[]",
                 "kfik.verify.lock freeze + kfik.cert.json cert") if not zh else (
                 "domain/verified_kernel.k · 236 项证明义务",
                 "k verify --cross-check（builtin == Z3，0 分歧）",
                 "vacuous=0 · weak_spec=0 · assumed_ffi=[]",
                 "kfik.verify.lock 冻结锁 + kfik.cert.json 证书"),
                stroke=ACCENT)

    body += box(512, 118, 452, 148,
                "Engine 2 · Z3 SMT & Mutation Proofs (114/114)" if not zh else "引擎 2 · Z3 SMT 与变异体杀伤（114/114）",
                ("verification/prove.py: 112 gateway/H3/CP invariants",
                 "verification/mutations.py: 112/112 mutants killed",
                 "scripts/prove-wire.py: 2/2 wire framing proofs",
                 "Covers H3/QUIC, H2 CVEs, WS, OpenAI & budgets") if not zh else (
                 "verification/prove.py：112 项网关/H3/控制面不变量",
                 "verification/mutations.py：112/112 变异体全捕获",
                 "scripts/prove-wire.py：2/2 线协议帧证明",
                 "覆盖 H3/QUIC、H2 CVE、WS、OpenAI 与三层预算"),
                stroke=INK)

    body += arrow_v(262, 266, 300, ACCENT)
    body += arrow_v(738, 266, 300, INK)

    body += box(36, 300, 452, 108,
                "Engine 3 · Live CBMC 6.6.0 (244/244 PASS)" if not zh else "引擎 3 · 实测 CBMC 6.6.0（244/244 通过）",
                ("make cbmc-verify -> 0 of 244 assertions failed",
                 "--signed-overflow --bounds --pointer --div-by-zero",
                 "--unwind 17 --unwinding-assertions · SARIF 2.1.0") if not zh else (
                 "make cbmc-verify -> 244/244 断言通过（0 失败）",
                 "溢出/越界/指针/除零全检查（--unwind 17）",
                 "完整循环展开断言通过 · 输出 SARIF 2.1.0"),
                stroke=BORDER)

    body += box(512, 300, 452, 108,
                "Compiler BCE & Runtime Gates" if not zh else "编译器 BCE 消除与运行时门禁",
                ("make bce-test (-O3 --lto --bce-test): ALL VERIFIED",
                 "17/17 K unit suites + 35/35 live E2E (incl. HTTP/3)",
                 "Fail-closed Enterprise GA gate verifier") if not zh else (
                 "make bce-test（-O3 --lto --bce-test）全通过",
                 "17/17 K 单元测试 + 35/35 端到端套件（含 HTTP/3）",
                 "Fail-Closed 企业 GA 门禁自动校验"),
                fill=INK, stroke=INK, title_fill=LIGHT, sub_fill="#D4CDC0")

    foot = "总计 232/232 数学证明 + 244/244 实测 CBMC · 0 跳过 · 每次 GitHub Actions CI 自动复核" if zh else "232/232 formal proofs + 244/244 live CBMC · 0 skipped · verified automatically on every CI run"
    body += footer_banner(430, foot)
    return svg_wrap(1000, 488, t, sub, body)


DIAGRAMS = [
    ("kfik-layered-architecture.svg", diagram_layered),
    ("edge-reactor-pipeline.svg", diagram_reactor),
    ("l4-tunnel-udp-pipeline.svg", diagram_l4_tunnel),
    ("h2-grpc-coalesce-pipeline.svg", diagram_h2_grpc),
    ("maas-control-plane.svg", diagram_maas_cp),
    ("formal-verification-matrix.svg", diagram_formal),
]


def main():
    os.makedirs(SVG_EN, exist_ok=True)
    os.makedirs(SVG_ZH, exist_ok=True)
    for fname, fn in DIAGRAMS:
        with open(os.path.join(SVG_EN, fname), "w", encoding="utf-8", newline="\n") as f:
            f.write(fn(False))
        with open(os.path.join(SVG_ZH, fname), "w", encoding="utf-8", newline="\n") as f:
            f.write(fn(True))
    print(f"Generated {len(DIAGRAMS)} EN + {len(DIAGRAMS)} ZH SVGs in {HERE}")


if __name__ == "__main__":
    main()
