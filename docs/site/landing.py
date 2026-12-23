"""Flagship KUI landing page generator for kfik (aligned with KBoot & klang scroll-morphing spotlight)."""
import html
import re


def _t(zh, zh_text, en_text):
    return zh_text if zh else en_text


_K_KEYWORDS = {
    "import", "namespace", "struct", "enum", "type", "fn", "export", "let",
    "var", "const", "if", "else", "while", "for", "in", "loop", "match",
    "return", "break", "continue", "as", "from", "defer", "errdefer", "using",
    "async", "await", "root", "inline", "checkfree", "abortfree", "nowrap",
    "total", "requires", "ensures", "invariant", "decorator", "test", "pub",
}
_K_TYPES = {
    "bool", "varint", "i8", "i16", "i32", "i64", "u8", "u16", "u32", "u64",
    "f32", "f64", "void",
}
_K_CONSTS = {"true", "false", "null", "self", "result"}

_K_TOKEN_RE = re.compile(
    r"(?P<co>//[^\n]*|/\*[\s\S]*?\*/)"
    r"|(?P<st>\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*')"
    r"|(?P<at>@[A-Za-z_][A-Za-z0-9_]*)"
    r"|(?P<dv>\b0[xX][0-9a-fA-F]+\b|\b[0-9]+(?:\.[0-9]+)?\b)"
    r"|(?P<id>\b[A-Za-z_][A-Za-z0-9_]*\b)"
    r"|(?P<op>::|->|=>|\.\.|[+\-*/%=&|^!<>~?:;,.])"
)

_KCL_KEYWORDS = {
    "entrypoints", "routers", "services", "middlewares", "load_balancer",
    "tls", "tcp", "udp", "openai", "maas", "providers", "package", "dependencies",
    "rate_limit", "circuit_breaker", "retry", "health_check", "passthrough",
}
_KCL_TOKEN_RE = re.compile(
    r"(?P<co>#[^\n]*|//[^\n]*)"
    r"|(?P<st>\"(?:\\.|[^\"\\])*\")"
    r"|(?P<dv>\b[0-9]+(?:\.[0-9]+)?\b)"
    r"|(?P<at>\b[A-Za-z_][A-Za-z0-9_.-]*(?=\s*=))"
    r"|(?P<id>\b[A-Za-z_][A-Za-z0-9_]*\b)"
    r"|(?P<op>[=:,])"
)


def _highlight_line(line, lang="k"):
    if lang == "kcl":
        out = []
        pos = 0
        for m in _KCL_TOKEN_RE.finditer(line):
            if m.start() > pos:
                out.append(html.escape(line[pos:m.start()]))
            kind = m.lastgroup
            tok = m.group(0)
            esc = html.escape(tok)
            if kind == "id":
                if tok in _KCL_KEYWORDS:
                    out.append(f'<span class="kw">{esc}</span>')
                elif tok in ("true", "false", "null"):
                    out.append(f'<span class="cn">{esc}</span>')
                else:
                    out.append(esc)
            else:
                out.append(f'<span class="{kind}">{esc}</span>')
            pos = m.end()
        if pos < len(line):
            out.append(html.escape(line[pos:]))
        return "".join(out)

    out = []
    pos = 0
    n = len(line)
    for m in _K_TOKEN_RE.finditer(line):
        if m.start() > pos:
            out.append(html.escape(line[pos:m.start()]))
        kind = m.lastgroup
        tok = m.group(0)
        esc = html.escape(tok)
        if kind == "id":
            if tok in _K_KEYWORDS:
                out.append(f'<span class="kw">{esc}</span>')
            elif tok in _K_TYPES:
                out.append(f'<span class="dt">{esc}</span>')
            elif tok in _K_CONSTS:
                out.append(f'<span class="cn">{esc}</span>')
            else:
                j = m.end()
                while j < n and line[j] == " ":
                    j += 1
                if j < n and line[j] == "(":
                    out.append(f'<span class="fu">{esc}</span>')
                elif tok[0].isupper():
                    out.append(f'<span class="dt">{esc}</span>')
                else:
                    out.append(esc)
        else:
            out.append(f'<span class="{kind}">{esc}</span>')
        pos = m.end()
    if pos < n:
        out.append(html.escape(line[pos:]))
    return "".join(out)


def _render_code_rows(code, lang="k", focus_lines=None, added_lines=None, callouts=None):
    lines = code.strip("\n").split("\n")
    focus_set = set(focus_lines or [])
    added_set = set(added_lines or [])
    callout_map = callouts or {}
    ann_index = {ln_no: i + 1 for i, ln_no in enumerate(sorted(callout_map.keys()))}
    has_focus = len(focus_set) > 0
    has_added = len(added_set) > 0
    rows = []
    for idx, ln in enumerate(lines, 1):
        hl = _highlight_line(ln, lang) if ln else " "
        cls_parts = ["kb-cl"]
        if has_focus:
            cls_parts.append("is-focus" if idx in focus_set else "is-dim")
        if idx in added_set:
            cls_parts.append("is-added")
        ann_attr = ""
        pin_html = ""
        if idx in ann_index:
            ann_no = ann_index[idx]
            c_tag = callout_map[idx][0]
            cls_parts.append("has-ann")
            ann_attr = f' data-ann-id="{ann_no}"'
            pin_html = (
                f'<button type="button" class="kb-ann-pin" data-ann-ref="{ann_no}" '
                f'aria-label="{html.escape(c_tag)}">{ann_no}</button>'
            )
        if has_added:
            gutter = (
                '<em class="kb-diff-mark" aria-hidden="true">+</em>'
                if idx in added_set
                else '<em class="kb-diff-mark is-empty" aria-hidden="true"></em>'
            )
        else:
            gutter = ""
        rows.append(
            f'<span class="{" ".join(cls_parts)}" data-ln="{idx}"{ann_attr}>'
            f'<i>{idx}</i>{gutter}<code>{hl}</code>{pin_html}</span>'
        )
    return "\n".join(rows)


def _render_margin_notes(callouts, zh=False):
    if not callouts:
        return ""
    ordered = sorted(callouts.items(), key=lambda kv: kv[0])
    cards = []
    for ann_no, (ln_no, (c_tag, c_text)) in enumerate(ordered, 1):
        esc_tag = html.escape(c_tag)
        cards.append(
            f'<article class="kb-margin-card" data-ann-id="{ann_no}" data-for-line="{ln_no}" tabindex="0">'
            f'<div class="kb-margin-card-top">'
            f'<span class="kb-margin-num" aria-hidden="true">{ann_no}</span>'
            f'<code class="kb-margin-tag" title="{esc_tag}">{esc_tag}</code>'
            f'<span class="kb-margin-ln">L{ln_no}</span>'
            f'</div>'
            f'<p class="kb-margin-msg">{html.escape(c_text)}</p>'
            f'</article>'
        )
    head_lbl = _t(zh, "批注", "Notes")
    return (
        f'<aside class="kb-margin-notes" aria-label="{head_lbl}">'
        f'<div class="kb-margin-head">'
        f'<span class="kb-margin-head-label">{head_lbl}</span>'
        f'<span class="kb-margin-count">{len(ordered):02d}</span>'
        f'</div>'
        f'<div class="kb-margin-list" data-margin-list>{"".join(cards)}</div>'
        f'</aside>'
    )


def _format_focus_range(focus_lines):
    if not focus_lines:
        return ""
    lo, hi = min(focus_lines), max(focus_lines)
    return f"L{lo}" if lo == hi else f"L{lo}–L{hi}"


def render_scrolly_walkthrough(root, zh, embedded=False):
    """Render the KUI Code Hike Spotlight & FLIP scroll-morphing walkthrough for kfik."""
    doc_base = f"{root}docs/zh/" if zh else f"{root}docs/"
    arch_href = f"{doc_base}architecture.html"

    scrolly_steps = [
        (
            "acl",
            "01",
            _t(zh, "声明式 ACL / JSON 全协议边缘配置", "Declarative ACL / JSON Edge Config"),
            _t(zh, "一份简洁的 gateway.acl 同时声明 HTTP/HTTPS 入口、SNI 透传、AI/MaaS 路由与加权健康检查上游；支持 SIGHUP 零中断热重载。", "Declare HTTP/HTTPS entrypoints, SNI passthrough, AI/MaaS routes, and health-checked backends in one gateway.acl with zero-downtime SIGHUP reload."),
            [
                _t(zh, "同时兼容 .acl 与 .json 配置，kfik validate 启动前严格校验", "Native .acl & .json parity validated ahead of rollout via kfik validate"),
                _t(zh, "SIGHUP 热重载 P50 仅 0.89 ms，109,647 并发请求零错误", "Zero-downtime SIGHUP reload in 0.89 ms P50 with 0 dropped requests"),
            ],
            "gateway.acl",
            "Configuration · Hot Reload",
            "kcl",
            f"{doc_base}configuration.html",
            f"{doc_base}quickstart.html",
            _t(zh, "第 1 步 · 入口、路由规则与健康检查服务声明", "Step 1 · Entrypoints, router rules & health-checked services"),
            _t(zh, "kfik validate -> 0 errors · SIGHUP 热重载 0.89 ms", "kfik validate -> 0 errors · SIGHUP hot reload 0.89 ms"),
            [1, 2, 5, 6, 7, 11, 12, 13],
            [5, 6, 7, 12],
            {
                6: (_t(zh, "rule = ...", "rule = ..."), _t(zh, "启动时预编译为 O(1) 快路径或扁平 RPN 字节码，无运行时字符串拆分", "Pre-compiled at load time into O(1) fast-path or flat RPN bytecode")),
                12: (_t(zh, "servers = [...]", "servers = [...]"), _t(zh, "接入 16-Shard 连接池、被动摘除与主动健康探测", "Backed by 16-shard keep-alive pool, passive ejection & active probes")),
            },
            """entrypoints "web" {
  address = "0.0.0.0:8080"
}

routers "openai_edge" {
  rule = "Host(`api.kense.ai`) && PathPrefix(`/v1/`)"
  service = "llm_pool"
  entrypoints = ["web"]
}

services "llm_pool" {
  load_balancer {
    servers = [{ url = "http://127.0.0.1:9000" }]
  }
}""",
        ),
        (
            "router",
            "02",
            _t(zh, "编译期 O(1) 快路径与扁平 RPN 布尔路由 VM", "Compiled O(1) Fast-Path & Flat RPN Router VM"),
            _t(zh, "路由加载时即完成规则编译：简单前缀直达 O(1) 字节比对，复杂布尔组合编译为固定深度扁平 RPN 指令数组，单请求零堆分配、零递归。", "Routes compile at config load: simple prefixes hit an O(1) matcher while compound boolean predicates compile into a flat RPN instruction tape with zero heap allocations."),
            [
                _t(zh, "消除每请求规则解析开销，http1-small 领先 Traefik 2.16×", "Eliminates per-request rule parsing — 2.16× faster than Traefik on http1-small"),
                _t(zh, "经 tests/compiled_router_and_smuggling.py 全链路实测", "Verified end-to-end by tests/compiled_router_and_smuggling.py"),
            ],
            "gateway/router.k",
            "gateway · Compiled Router",
            "k",
            f"{doc_base}architecture.html",
            f"{doc_base}interactive-labs.html",
            _t(zh, "第 2 步 · 零分配 RPN 字节码求值器", "Step 2 · Zero-allocation RPN bytecode evaluator"),
            _t(zh, "http1-small -> 104,441 rps (2.16× Traefik) · 0 allocs/req", "http1-small -> 104,441 rps (2.16× Traefik) · 0 allocs/req"),
            [3, 4, 7, 8, 9, 10, 11, 14, 15],
            [4, 7, 8, 9, 14],
            {
                4: (_t(zh, "fast_kind != 0", "fast_kind != 0"), _t(zh, "单条件 PathPrefix/Host 路由跳过 VM 栈，单次内存前缀比对即返回", "Single-predicate PathPrefix/Host bypasses the VM stack completely")),
                9: (_t(zh, "rpn_ops[pc]", "rpn_ops[pc]"), _t(zh, "定长栈 bool[32] 执行 AND/OR/NOT，零动态分配且受边界证明保护", "Fixed bool[32] stack evaluates AND/OR/NOT with zero allocation")),
            },
            """fn router_match_compiled(r: const CompiledRule&,
                         req: const HttpReqMeta&) -> bool {
    // 1. O(1) fast-path for common Host / PathPrefix rules
    if r.fast_kind != 0 {
        return eval_fast_predicate(r, req);
    }
    // 2. Flat RPN bytecode VM (no recursion, 0 heap allocs)
    var stack: bool[32] = [false; 32];
    var sp: i64 = 0;
    for pc in 0..r.op_count {
        sp = rpn_step(r.rpn_ops[pc], req, stack, sp);
    }
    return sp == 1 && stack[0];
}""",
        ),
        (
            "smuggle",
            "03",
            _t(zh, "经 k verify 证明的单遍 HTTP/1.1 反走私帧守卫", "k verify-Proved Single-Pass HTTP/1.1 Anti-Smuggling Guard"),
            _t(zh, "在连接进入路由与池化前，纯 K 验证内核以单遍扫描强制执行 RFC 9112 帧边界约束：杜绝 TE+CL 冲突、双不同 CL、非末尾 chunked 与 obs-fold。", "Before routing or connection pooling, our verified kernel enforces RFC 9112 framing invariants in one pass: blocking TE+CL, conflicting Content-Length, bad TE chains, and obs-fold."),
            [
                _t(zh, "118/118 原生 k verify --cross-check 契约（builtin == Z3，0 分歧）+ 实测 CBMC 6.6.0（244/244）", "118/118 native k verify --cross-check contracts (builtin == Z3, 0 diff) + live CBMC 6.6.0 (244/244)"),
                _t(zh, "同步生成 111 函数 C11 BMC 验证线束与离线证明证书", "Emits 111-fn C11 BMC harness & verifiable offline proof certificate"),
            ],
            "domain/verified_kernel.k",
            "domain · Formal Kernel",
            "k",
            f"{doc_base}formal-verification.html",
            f"{doc_base}interactive-labs.html",
            _t(zh, "第 3 步 · checkfree nowrap 反走私帧不变量", "Step 3 · checkfree nowrap anti-smuggling framing invariant"),
            _t(zh, "k verify --cross-check -> 118/118 PROVED · CBMC 244/244 PASS", "k verify --cross-check -> 118/118 PROVED · CBMC 244/244 PASS"),
            [1, 2, 3, 4, 7, 8, 9, 10, 11],
            [1, 2, 3, 7, 8, 9],
            {
                1: (_t(zh, "checkfree nowrap", "checkfree nowrap"), _t(zh, "编译器数学证明该函数零越界、零溢出、零隐式中止", "Compiler mathematically proves 0 OOB, 0 overflow & 0 aborts")),
                8: (_t(zh, "has_te && has_cl", "has_te && has_cl"), _t(zh, "同时存在 TE 与 CL 时强制返回 false，网关立刻回 400 并断连", "Simultaneous TE + CL forces immediate 400 Bad Request + socket close")),
            },
            """checkfree nowrap fn http1_framing_is_safe(
    has_te: bool, te_chunked_final: bool,
    has_cl: bool, cl_conflict: bool, has_obs_fold: bool
) -> bool
    ensures result == (!has_obs_fold && !(has_te && has_cl)
        && !cl_conflict && (!has_te || te_chunked_final))
{
    if has_obs_fold { return false; }
    if has_te && has_cl { return false; }
    if cl_conflict { return false; }
    if has_te && !te_chunked_final { return false; }
    return true;
}""",
        ),
        (
            "h2",
            "04",
            _t(zh, "HTTP/2 单次写入合并与 64 流直连 gRPC 多路复用", "HTTP/2 Single-Write Coalescing & 64-Stream Direct gRPC"),
            _t(zh, "将 HEADERS + DATA + TRAILERS 合并为单次 TLS 写缓冲并保持 Worker 本地 EdgeLocalH2 缓存，配合 64 流 H2DirectGrpc 实现全栈协议性能登顶。", "Coalesces HEADERS + DATA + TRAILERS into one TLS write with worker-local EdgeLocalH2 and 64-stream H2DirectGrpc multiplexing."),
            [
                _t(zh, "https-http2 达 103,228 rps（2.62× Traefik），P99 降 37.0%", "https-http2 reaches 103,228 rps (2.62× Traefik), -37.0% P99"),
                _t(zh, "grpc-unary 达 38,699 rps（2.14× Traefik），完整保留 Trailers", "grpc-unary hits 38,699 rps (2.14× Traefik) with full gRPC trailers"),
            ],
            "gateway/h2_relay.k",
            "gateway · H2 & gRPC",
            "k",
            f"{doc_base}protocols.html",
            f"{doc_base}benchmarks.html",
            _t(zh, "第 4 步 · 单次 TLS 记录装填与流控窗口守恒", "Step 4 · Single-record coalescing & RFC 9113 window guard"),
            _t(zh, "https-http2 -> 2.62× Traefik · grpc-unary -> 2.14× Traefik", "https-http2 -> 2.62× Traefik · grpc-unary -> 2.14× Traefik"),
            [3, 4, 5, 7, 8, 9, 10, 12],
            [4, 7, 8, 12],
            {
                4: (_t(zh, "h2_window_deduct", "h2_window_deduct"), _t(zh, "流级与连接级流控窗口扣减受 domain/verified_kernel.k 严格证明", "Stream & connection window deductions proved in verified_kernel.k")),
                12: (_t(zh, "tls_write_all_once", "tls_write_all_once"), _t(zh, "将 HEADERS+DATA+END_STREAM 一次刷出，系统调用减少 66%", "Flushes HEADERS+DATA+END_STREAM in 1 write — 66% fewer syscalls")),
            },
            """fn h2_flush_coalesced_reply(conn: H2Conn&, st: H2Stream&,
                            hdrs: const u8[:], body: const u8[:]) -> bool {
    let body_len = body.len as i64;
    if !h2_window_can_send(conn.send_win, st.send_win, body_len) {
        return false;
    }
    var out: u8[..16384] = [];
    h2_encode_headers_frame(out, st.id, hdrs, body_len == 0);
    if body_len > 0 {
        h2_encode_data_frame(out, st.id, body, true);
    }
    conn.send_win = h2_window_deduct(conn.send_win, body_len);
    return tls_write_all_once(conn.tls, out[..]);
}""",
        ),
        (
            "tunnel",
            "05",
            _t(zh, "L4 4-Worker 均衡溢出、128 KiB Splice 与 UDP64 批处理", "L4 4-Worker Balanced Spill, 128 KiB Splice & UDP64 Batch"),
            _t(zh, "小包 TCP/WS 奇偶绑核保持 L1 热态与回复优先批处理，超 primary_cap=48 自动均衡溢出至 4 核；大流升级 128 KiB 零拷贝 splice，UDP 采用 recvmmsg/sendmmsg 批转发。", "Parity-pinned L1-hot batching spills cleanly past primary_cap=48 across 4 workers; bulk TCP promotes to 128 KiB zero-copy splice while UDP64 batches via recvmmsg/sendmmsg."),
            [
                _t(zh, "tcp64 613k ops/s、websocket64 678k ops/s（P99 -43.0%）、tcp256 671k ops/s", "tcp64 613k ops/s · websocket64 678k ops/s (P99 -43.0%) · tcp256 671k ops/s"),
                _t(zh, "tcp-large 2.41× Traefik · udp64 372k ops/s（2.03× Traefik）", "tcp-large 2.41× Traefik · udp64 372k ops/s (2.03× Traefik)"),
            ],
            "gateway/edge_tunnel.k",
            "gateway · L4 TCP/WS/UDP",
            "k",
            f"{doc_base}protocols.html",
            f"{doc_base}benchmarks.html",
            _t(zh, "第 5 步 · primary_cap=48 溢出均衡与零拷贝 splice", "Step 5 · primary_cap=48 balanced spill & zero-copy splice"),
            _t(zh, "tcp-large -> 2.41× · ws64 -> 2.04× · udp64 -> 2.03× Traefik", "tcp-large -> 2.41× · ws64 -> 2.04× · udp64 -> 2.03× Traefik"),
            [2, 3, 4, 6, 7, 8, 10, 11],
            [3, 4, 7, 10],
            {
                3: (_t(zh, "PRIMARY_CAP = 48", "PRIMARY_CAP = 48"), _t(zh, "64 连接内保持双核 L1 亲和，256+ 连接无缝均衡扩展到全部 4 核", "Keeps L1 affinity at c<=64 while scaling evenly across all 4 cores at c=256+")),
                10: (_t(zh, "kgw_splice_pipe", "kgw_splice_pipe"), _t(zh, "128 KiB 内核管道零拷贝直通，彻底消除大包用户态内存拷贝", "128 KiB kernel pipe zero-copy relay eliminates userspace copies")),
            },
            """fn tunnel_pick_worker(loads: const i64[4], flow_id: i64) -> i64 {
    let primary = flow_id & 1;
    if loads[primary] < 48 { return primary; }
    var best: i64 = 0;
    for w in 1..4 {
        if loads[w] < loads[best] { best = w; }
    }
    return best;
}
// Bulk TCP flows auto-promote to 128 KiB Linux splice(2) pipe:
// kgw_splice_pipe(client_fd, upstream_fd, pipe_fds, 131072);""",
        ),
        (
            "maas",
            "06",
            _t(zh, "AI/MaaS Token 计量、三层预算与集成控制面", "AI/MaaS Token Metering, 3-Tier Budgets & Control Plane"),
            _t(zh, "同一原生可执行文件内置 OpenAI JSON/SSE 令牌计量、KV-Cache 亲和调度、SQLite WAL 控制面、Ed25519 哈希链审计见证与 X25519 age_v1 加密恢复。", "The same native executable embeds OpenAI JSON/SSE token metering, KV-cache affinity, SQLite WAL control plane, Ed25519 hash-chained audit witness, and X25519 age_v1 recovery."),
            [
                _t(zh, "openai-json 111.5k rps（2.57× Traefik）· openai-stream 91.9k rps（2.05×）", "openai-json 111.5k rps (2.57× Traefik) · openai-stream 91.9k rps (2.05×)"),
                _t(zh, "Argon2id Kense Key 鉴权 + Fail-Closed 吊销时效 + 单调委托收窄", "Argon2id Kense Key admission + fail-closed revocation + monotonic delegation"),
            ],
            "control_plane/budgets.k",
            "control_plane · AI / MaaS",
            "k",
            f"{doc_base}ai-maas.html",
            f"{doc_base}control-plane.html",
            _t(zh, "第 6 步 · 三层 TPM 原子预留与委托权限单调收窄", "Step 6 · Atomic 3-tier TPM reservation & monotonic delegation"),
            _t(zh, "openai-stream -> 2.46× · HTTP/3 -> 1.72× · 35/35 E2E · 232/232 Proofs + CBMC 244/244", "openai-stream -> 2.46× · HTTP/3 -> 1.72× · 35/35 E2E · 232/232 Proofs + CBMC 244/244"),
            [2, 3, 4, 6, 7, 8, 10, 11],
            [3, 4, 7, 10],
            {
                3: (_t(zh, "budget_can_reserve", "budget_can_reserve"), _t(zh, "组织/团队/密钥三层预算守恒经 Z3 与 k verify 双重证明，零透支", "Org/Team/Key conservation proved by both k verify and Z3 — zero overdraft")),
                7: (_t(zh, "delegation_is_narrower", "delegation_is_narrower"), _t(zh, "子令牌 TTL 与模型权限只能严格收窄，绝不可越权扩张", "Child delegation tokens can only narrow TTL and model scopes")),
            },
            """fn maas_admit_and_reserve(
    org: BudgetTier&, team: BudgetTier&, key: BudgetTier&,
    parent: const Delegation&, child: const Delegation&, req_tpm: i64
) -> i64 {
    if !delegation_is_narrower(parent, child) { return 403; }
    if !budget_can_reserve(org, team, key, req_tpm) { return 429; }
    budget_commit_reserve(org, team, key, req_tpm);
    return 200;
}""",
        ),
    ]

    scrolly_steps_html = []
    scrolly_frames_html = []
    scrolly_dots_html = []

    for idx, (
        sid, num, title, desc, bullets, fname, pkg_badge, lang,
        doc_link, ch_link, caption, status_line, focus_lines, added_lines, callouts, code
    ) in enumerate(scrolly_steps):
        active_cls = " is-active" if idx == 0 else ""
        bullets_html = "".join(f'<li>{html.escape(b)}</li>' for b in bullets)
        focus_lbl = _format_focus_range(focus_lines)
        scrolly_steps_html.append(
            f'<article class="kb-scrolly-step{active_cls}" data-scrolly-step="{idx}" data-scrolly-id="{sid}" tabindex="0">'
            f'<div class="kb-scrolly-step-meta">'
            f'<span class="kb-scrolly-num">{num}</span>'
            f'<span class="kb-chip-tag">{html.escape(pkg_badge)}</span>'
            f'</div>'
            f'<h3>{html.escape(title)}</h3>'
            f'<p>{html.escape(desc)}</p>'
            f'<ul class="kb-check-list">{bullets_html}</ul>'
            f'<div class="kb-tour-links">'
            f'<a class="kb-inline-link" href="{doc_link}">{_t(zh, "深入文档", "Read docs")} <span aria-hidden="true">→</span></a>'
            f'<a class="kb-inline-link kb-inline-link--muted" href="{ch_link}">{_t(zh, "关联专题", "Related guide")}</a>'
            f'</div></article>'
        )

        rows_html = _render_code_rows(
            code, lang=lang, focus_lines=focus_lines, added_lines=added_lines, callouts=callouts
        )
        notes_html = _render_margin_notes(callouts, zh=zh)
        scrolly_frames_html.append(
            f'<div class="kb-scrolly-frame{active_cls}" data-scrolly-frame="{idx}" '
            f'data-filename="{html.escape(fname)}" data-badge="{html.escape(pkg_badge)}" '
            f'data-caption="{html.escape(caption)}" data-focus-range="{html.escape(focus_lbl)}" '
            f'data-status="{html.escape(status_line)}" data-raw="{html.escape(code.strip())}"'
            f'{"" if idx == 0 else " hidden"}>'
            f'<div class="kb-scrolly-stage-split">'
            f'<div class="kb-scrolly-code-col">'
            f'<pre class="kb-code-pre kb-scrolly-pre"><code class="kb-code-lines" data-lang="{lang}">{rows_html}</code></pre>'
            f'</div>'
            f'<svg class="kb-ann-svg" aria-hidden="true"></svg>'
            f'{notes_html}'
            f'</div>'
            f'</div>'
        )

        scrolly_dots_html.append(
            f'<button type="button" class="kb-scrolly-dot{active_cls}" data-scrolly-jump="{idx}" '
            f'aria-label="{num} {html.escape(title)}" title="{num} {html.escape(title)}">{num}</button>'
        )

    first = scrolly_steps[0]
    first_focus = _format_focus_range(first[12])
    sec_cls = "kb-scrolly kb-scrolly--embedded" if embedded else "k-section k-bounds kb-scrolly"
    head_link = "" if embedded else f'<a class="k-more-link" href="{arch_href}">{_t(zh, "深入网关架构", "Read architecture")} <span aria-hidden="true">→</span></a>'
    return f"""<section class="{sec_cls}" data-kb-scrolly aria-label="{_t(zh, "滚动变幻代码导览", "Scroll-morphing architecture walkthrough")}">
    <div class="k-section-head">
      <div>
        <h2>{_t(zh, "向下滚动，透视纯 K 边缘网关的每一层核心路径", "Scroll through kfik — every hot path morphs line-by-line")}</h2>
        <p class="k-section-note">{_t(zh, "对齐 KUI Spotlight 聚光灯与 FLIP 逐行变形动效：滚动或点击左侧步骤，从 ACL 声明、编译期 RPN 路由、形式化反走私守卫到 H2 单写合并、128 KiB Splice 与 AI/MaaS 控制面一镜到底。", "KUI Spotlight & FLIP line-morphing walkthrough: scroll or click any step on the left to trace kfik from declarative ACL and compiled RPN routing through formal anti-smuggling, H2 coalescing, 128 KiB splice, and AI/MaaS budgets.")}</p>
      </div>
      {head_link}
    </div>

    <div class="kb-scrolly-layout">
      <div class="kb-scrolly-steps">
        {"".join(scrolly_steps_html)}
      </div>

      <div class="kb-scrolly-stage-col">
        <div class="kb-scrolly-sticky">
          <div class="kb-code-window kb-scrolly-window">
            <div class="kb-code-head">
              <div class="kb-code-file">
                <span class="kb-code-dots" aria-hidden="true"><i></i><i></i><i></i></span>
                <span data-scrolly-filename>{html.escape(first[5])}</span>
              </div>
              <div class="kb-code-actions">
                <span class="kb-code-badge" data-scrolly-badge>{html.escape(first[6])}</span>
                <button type="button" class="kb-code-copy" data-scrolly-copy data-kb-copy="{html.escape(first[15].strip())}" data-en="Copy" data-zh="复制">{_t(zh, "复制", "Copy")}</button>
              </div>
            </div>
            <div class="kb-scrolly-context">
              <span class="kb-scrolly-caption" data-scrolly-caption>{html.escape(first[10])}</span>
              <span class="kb-scrolly-focus-pill" data-scrolly-focus>{html.escape(first_focus)}</span>
            </div>
            <div class="kb-scrolly-progress" aria-hidden="true">
              <div class="kb-scrolly-progress-bar" data-scrolly-progress></div>
            </div>
            <div class="kb-scrolly-dots" role="tablist" aria-label="{_t(zh, "步骤快速跳转", "Step quick jump")}">
              {"".join(scrolly_dots_html)}
            </div>
            <div class="kb-scrolly-frames">
              <div class="kb-scrolly-live" data-scrolly-live></div>
              {"".join(scrolly_frames_html)}
            </div>
            <div class="kb-scrolly-status">
              <span class="kb-scrolly-led" aria-hidden="true"></span>
              <code data-scrolly-status>{html.escape(first[11])}</code>
            </div>
          </div>
        </div>
      </div>
    </div>
  </section>"""


def _render_code_card(filename, badge, code, lang="k", zh=False):
    joined_rows = _render_code_rows(code, lang=lang)
    copy_lbl = _t(zh, "复制", "Copy")
    return (
        f'<div class="kb-code-window">'
        f'<div class="kb-code-head">'
        f'<div class="kb-code-file"><span class="kb-code-dots" aria-hidden="true"><i></i><i></i><i></i></span>'
        f'<span>{html.escape(filename)}</span></div>'
        f'<div class="kb-code-actions">'
        f'<span class="kb-code-badge">{html.escape(badge)}</span>'
        f'<button type="button" class="kb-code-copy" data-kb-copy="{html.escape(code.strip())}" '
        f'data-en="Copy" data-zh="复制">{copy_lbl}</button>'
        f'</div></div>'
        f'<pre class="kb-code-pre"><code class="kb-code-lines" data-lang="{lang}">{joined_rows}</code></pre>'
        f'</div>'
    )


def render_landing(root, zh):
    install_cmd = "curl -fsSL https://kense-labs.github.io/kfik/install.sh | sh"
    run_cmd = "kfik validate --config gateway.acl && kfik --config gateway.acl"
    verify_cmd = "make verify-native && make cbmc-verify && make formal && make test"
    docker_cmd = "docker run --rm ghcr.io/kense-labs/kfik:1.5.0 --version"

    doc_base = f"{root}docs/zh/" if zh else f"{root}docs/"
    docs_href = f"{doc_base}index.html"
    qs_href = f"{doc_base}quickstart.html"
    proto_href = f"{doc_base}protocols.html"
    cfg_href = f"{doc_base}configuration.html"
    maas_href = f"{doc_base}ai-maas.html"
    cp_href = f"{doc_base}control-plane.html"
    fv_href = f"{doc_base}formal-verification.html"
    bench_href = f"{doc_base}benchmarks.html"
    diag_href = f"{doc_base}diagrams.html"
    labs_href = f"{doc_base}interactive-labs.html"
    ga_href = f"{doc_base}enterprise-ga.html"
    arch_href = f"{doc_base}architecture.html"

    hero_code = """# gateway.acl — Unified L4/L7 + AI/MaaS Edge Gateway
entrypoints "https" {
  address = "0.0.0.0:443"
  tls { acme_http01 = true }
}

routers "openai_maas" {
  rule = "Host(`api.kense.ai`) && PathPrefix(`/v1/`)"
  service = "kstack_llm"
  middlewares = ["kense_key_auth", "tpm_budget"]
  entrypoints = ["https"]
}

routers "grpc_mesh" {
  rule = "PathPrefix(`/grpc.`)"
  service = "grpc_backend"
  entrypoints = ["https"]
}

services "kstack_llm" {
  load_balancer {
    strategy = "kv_cache_affinity"
    servers = [
      { url = "https://gpu-node-01:8443" },
      { url = "https://gpu-node-02:8443" }
    ]
  }
}"""

    scrolly_html = render_scrolly_walkthrough(root, zh, embedded=False)

    subsystems = [
        ("edge-reactor", "dataplane", _t(zh, "Sharded Epoll", "Sharded Epoll"),
         _t(zh, "多 Worker 非阻塞批量 accept、16 分片无锁优先上游 Keep-Alive 池与零分配 O(1) 均衡器。", "Multi-worker nonblocking accept batching, thread-local-first 16-shard keep-alive pools & O(1) balancing."),
         "gateway/proxy.k · balancer.k", arch_href),
        ("compiled-router", "dataplane", _t(zh, "O(1) + RPN VM", "O(1) + RPN VM"),
         _t(zh, "加载期将 Host/PathPrefix/Header/Method 规则预编译为 O(1) 快路径与扁平 RPN 字节码。", "Pre-compiles Host/PathPrefix/Header/Method predicates into O(1) fast paths & flat RPN bytecode."),
         "gateway/router.k", arch_href),
        ("http1-guard", "protocols", _t(zh, "RFC 9112 Proved", "RFC 9112 Proved"),
         _t(zh, "单遍 HTTP/1.1 解析 + k verify 证明的反走私帧守卫，拦截 TE+CL、双 CL 与 obs-fold。", "Single-pass HTTP/1.1 parser + k verify-proved anti-smuggling guard blocking TE+CL, dual CL & obs-fold."),
         "gateway/http1_input.k", proto_href),
        ("http2-grpc", "protocols", _t(zh, "H2 2.80× · H3 1.72×", "H2 2.80× · H3 1.72×"),
         _t(zh, "RFC 9113 HTTP/2 + HPACK、纯 K RFC 9114 HTTP/3 (QUIC + QPACK) 与 64 流直连 gRPC。", "RFC 9113 HTTP/2 + HPACK, pure-K RFC 9114 HTTP/3 (QUIC + QPACK) & 64-stream direct gRPC."),
         "gateway/h2.k · h3.k · h2_relay.k", proto_href),
        ("l4-tunnel-udp", "protocols", _t(zh, "Splice & mmsg", "Splice & mmsg"),
         _t(zh, "4-Worker 均衡溢出（primary_cap=48）、128 KiB 零拷贝 splice、HostSNI 透传与 UDP64 recvmmsg。", "4-worker balanced spill (primary_cap=48), 128 KiB splice, HostSNI TLS passthrough & UDP64 recvmmsg."),
         "gateway/edge_tunnel.k · udp.k", proto_href),
        ("tls-sni-acme", "resilience", _t(zh, "OpenSSL 3.5+", "OpenSSL 3.5+"),
         _t(zh, "多租户 SNI、mTLS 双向校验、ACME HTTP-01 自动签发与 SIGHUP 零中断 SSL_CTX 热替换。", "Multi-tenant SNI, mTLS client auth, ACME HTTP-01 automation & zero-downtime SIGHUP SSL_CTX swap."),
         "gateway/tcp_sni.k · kgw_tls.c", cfg_href),
        ("resilience-rl", "resilience", _t(zh, "Circuit & Redis", "Circuit & Redis"),
         _t(zh, "被动摘除、主动健康探测、三态熔断器、重试、故障转移、流量镜像、会话粘滞与 Redis RESP2 限流。", "Passive ejection, active health probes, circuit breakers, retries, failover, mirroring & Redis RESP2 RL."),
         "gateway/resilience.k · middleware.k", cfg_href),
        ("openai-maas", "ai", _t(zh, "2.57× Traefik", "2.57× Traefik"),
         _t(zh, "OpenAI /v1/chat/completions JSON & SSE 令牌计量、预留 TPM、KV-Cache 亲和与 PD 分离调度。", "OpenAI JSON & SSE token metering, pre-flight TPM reservation, KV-cache affinity & PD inference scheduling."),
         "gateway/inference_sched.k", maas_href),
        ("mcp-a2a", "ai", _t(zh, "Agent Protocols", "Agent Protocols"),
         _t(zh, "原生 MCP 签名会话桥接与 A2A Ed25519 任务委托鉴权，安全连接智能体与算力池。", "Native MCP signed session proxying and A2A Ed25519 task authority for agentic workloads."),
         "control_plane/delegation.k", maas_href),
        ("control-plane", "control", _t(zh, "SQLite WAL", "SQLite WAL"),
         _t(zh, "内置多 Worker 控制面：Argon2id Kense Key、三层预算、快照发布与 OpenAPI/ACL/SDK Registry。", "Integrated SQLite WAL control plane: Argon2id Kense Keys, 3-tier budgets, policy sync & registry compiler."),
         "control_plane/budgets.k · identity.k", cp_href),
        ("witness-recovery", "control", _t(zh, "Ed25519 + age_v1", "Ed25519 + age_v1"),
         _t(zh, "独立 Ed25519 哈希链审计见证进程（kfik witness）与 flock 围栏 X25519 age_v1 加密灾备。", "Independent Ed25519 hash-chained audit witness and flock-fenced X25519 age_v1 encrypted recovery."),
         "control_plane/witness.k · recovery.k", cp_href),
        ("formal-kernel", "control", _t(zh, "232 Proofs + CBMC", "232 Proofs + CBMC"),
         _t(zh, "118 个原生 k verify --cross-check 契约 + 实测 CBMC 6.6.0（244/244）+ 114 项 Z3/变异体证明 + --bce-test。", "118 native k verify --cross-check contracts + live CBMC 6.6.0 (244/244) + 114 Z3/mutant proofs + --bce-test."),
         "domain/verified_kernel.k", fv_href),
    ]

    pkg_cards_html = "".join(
        f'<a class="kb-pkg-card" href="{href}" data-pkg-cat="{cat}">'
        f'<div class="kb-pkg-top"><strong>{html.escape(name)}</strong><span>{html.escape(layer)}</span></div>'
        f'<p>{html.escape(desc)}</p>'
        f'<code class="kb-pkg-api">{html.escape(api)}</code>'
        f'</a>'
        for name, cat, layer, desc, api, href in subsystems
    )

    deployments = [
        (
            "linux-static",
            _t(zh, "Linux 静态单二进制 · 零依赖部署", "Linux Static Binary · Zero-Dep Deploy"),
            _t(zh, "一键校验 SHA256SUMS 安装全静态 musl 二进制（AMD64 / ARM64），冷启动 P50 6.15 ms，支持 kfik update 原子自更新。", "Checksum-verified static musl binary (AMD64 / ARM64), 6.15 ms cold start, atomic kfik update self-updater."),
            ["Linux AMD64", "Linux ARM64", "Static musl"],
            "curl -fsSL https://kense-labs.github.io/kfik/install.sh | sh",
            qs_href,
            "./install.sh",
            _t(zh, "查看 install.sh", "Inspect install.sh"),
        ),
        (
            "tls-edge",
            _t(zh, "多租户 TLS / SNI 透传 + ACME 边缘", "Multi-Tenant TLS / SNI + ACME Edge"),
            _t(zh, "基于 OpenSSL 3.5+ 终结 TLS/mTLS 或零解密 HostSNI 透传，SIGHUP 平滑切换证书与路由零掉线。", "OpenSSL 3.5+ TLS/mTLS termination or zero-decrypt HostSNI passthrough with zero-drop SIGHUP reload."),
            ["OpenSSL 3.5+", "HostSNI", "SIGHUP"],
            "kfik validate --config edge.acl && kfik --config edge.acl",
            cfg_href,
            f"{root}gateway/tcp_sni.k.html",
            _t(zh, "浏览 tcp_sni.k 源码", "View tcp_sni.k source"),
        ),
        (
            "ai-maas",
            _t(zh, "Kense AI / MaaS 网关 + 集成控制面", "Kense AI / MaaS + Integrated Control Plane"),
            _t(zh, "联合运行 kfik control + kfik witness + 边缘数据面，实现 Kense Key 准入、OpenAI SSE 计量与 KV-Cache 调度。", "Pair kfik control + kfik witness with edge workers for Kense Key auth, OpenAI SSE metering & KV-cache routing."),
            ["OpenAI SSE", "KV-Cache", "SQLite WAL"],
            "kfik control --config deploy/kstack/control.json",
            maas_href,
            f"{root}deploy/kstack/index.html",
            _t(zh, "Paired 部署指南", "Paired deploy guide"),
        ),
        (
            "oci-helm",
            _t(zh, "多架构 scratch OCI 镜像 & Helm Chart", "Multi-Arch Scratch OCI & Helm Chart"),
            _t(zh, "GHCR 发布 linux/amd64 + linux/arm64 多架构镜像与 Helm Chart（v1.5.0），自带活跃与就绪探针。", "Multi-arch linux/amd64 + linux/arm64 GHCR OCI images and Helm chart (v1.5.0) with health probes."),
            ["GHCR OCI", "Helm v1.5.0", "K8s Ingress"],
            "docker run --rm ghcr.io/kense-labs/kfik:1.5.0 --version",
            qs_href,
            f"{root}k.kcl.html",
            _t(zh, "浏览 k.kcl 清单", "View k.kcl manifest"),
        ),
    ]

    projects_html = "".join(
        f'<article class="kb-proj-card">'
        f'<div class="kb-proj-head"><h3>{html.escape(title)}</h3>'
        f'<div class="kb-proj-tags">{"".join(f"<span>{html.escape(tag)}</span>" for tag in tags)}</div></div>'
        f'<p>{html.escape(desc)}</p>'
        f'<div class="kb-proj-cmd"><code>$ {html.escape(cmd)}</code></div>'
        f'<div class="kb-proj-links">'
        f'<a href="{guide_href}">{_t(zh, "部署指南", "Guide")} →</a>'
        f'<a href="{src_href}">{html.escape(src_lbl)}</a>'
        f'</div></article>'
        for _pid, title, desc, tags, cmd, guide_href, src_href, src_lbl in deployments
    )

    tracks = [
        (
            _t(zh, "路线一 · 数据面与协议", "Track I · Data Plane & Protocols"),
            _t(zh, "全协议高吞吐架构与配置指南", "Architecture, Protocols & ACL Config"),
            _t(zh, "深入多 Worker epoll 反应堆、编译期 RPN 路由、HTTP/2 单写合并、128 KiB Splice 与 SIGHUP 热重载。", "Deep-dive into sharded epoll workers, compiled RPN routing, H2 coalescing, 128 KiB splice & hot reload."),
            arch_href,
        ),
        (
            _t(zh, "路线二 · AI / MaaS 与控制面", "Track II · AI / MaaS & Control Plane"),
            _t(zh, "OpenAI 令牌计量、预算、见证与恢复", "OpenAI Metering, Budgets, Witness & Recovery"),
            _t(zh, "掌握 Kense Key Argon2id 鉴权、三层 TPM 预算守恒、KV-Cache 调度、Ed25519 审计链与 age_v1 灾备。", "Master Argon2id Kense Keys, 3-tier TPM budgets, KV-cache affinity, Ed25519 witness & age_v1 recovery."),
            maas_href,
        ),
        (
            _t(zh, "路线三 · 形式化验证与基准", "Track III · Formal Proofs & Benchmarks"),
            _t(zh, "232/232 三引擎证明、CBMC 244/244 与 13 协议压测", "232/232 Triple-Engine Proofs, CBMC 244/244 & 13-Protocol Benchmarks"),
            _t(zh, "交互体验 k verify 三阶段门禁、反走私与 H2 模拟器，审阅完整 13 协议（含 HTTP/3）Traefik 对比与 35/35 E2E 数据。", "Explore 6 interactive labs, inspect 118 native k verify contracts + live CBMC 6.6.0 (244/244), and review 13-protocol (incl. HTTP/3) benchmarks."),
            fv_href,
        ),
    ]

    curriculum_html = "".join(
        f'<a class="kb-stage-card" href="{href}">'
        f'<span class="kb-stage-kicker">{html.escape(kicker)}</span>'
        f'<h3>{html.escape(title)} <span aria-hidden="true">→</span></h3>'
        f'<p>{html.escape(desc)}</p></a>'
        for kicker, title, desc, href in tracks
    )

    return f"""<div class="k-landing-page k-landing-clean kb-home">
  <!-- 1. Code-First Split Hero -->
  <section class="kb-hero k-bounds" aria-labelledby="kb-hero-title">
    <div class="kb-hero-grid">
      <div class="kb-hero-copy">
        <div class="kb-pill-note">
          <span class="kb-pill-dot" aria-hidden="true"></span>
          <span>{_t(zh, "kfik v1.5.0 · klang v0.9.1 纯 K 网关 · HTTP/3 QUIC · 232/232 三引擎证明 + CBMC 244/244 · 35/35 E2E", "kfik v1.5.0 · Pure-K (klang v0.9.1) · HTTP/3 QUIC · 232/232 Triple-Engine Proofs + CBMC 244/244 · 35/35 E2E")}</span>
        </div>
        <h1 id="kb-hero-title">{_t(zh, "经形式化验证、极致性能的纯 K 边缘网关与 AI/MaaS 代理", "Formally verified, ultra-fast Pure-K edge gateway & AI/MaaS proxy")}</h1>
        <p class="kb-hero-lead">{_t(zh, "kfik 使用 K 语言（klang v0.9.1）与 DDD 边界工程打造，将 HTTP/1.1、HTTP/2、HTTP/3 (QUIC)、gRPC、WebSocket、SSE、L4 TCP/HostSNI、UDP64、OpenAI AI/MaaS 计量与 SQLite WAL 控制面融于单个静态 Linux 可执行文件——13/13 协议吞吐全面领先 Traefik 3.7.19（高达 2.80×，HTTP/1.1 209k、HTTP/3 57.8k/峰值 70.1k、WebSocket 678k、TCP256 671k），并经 232/232 三引擎形式化验证、实测 CBMC 6.6.0（244/244）与 35 套端到端测试守护。", "Engineered in Pure K (klang v0.9.1) with strict DDD boundaries, kfik unifies HTTP/1.1, HTTP/2, HTTP/3 (QUIC), gRPC, WebSocket, SSE, L4 TCP/HostSNI, UDP64, OpenAI AI/MaaS metering, and a SQLite WAL control plane in one static Linux binary — leading Traefik 3.7.19 on 13/13 protocols (up to 2.80× throughput: 209k HTTP/1.1, 57.8k med / 70.1k peak HTTP/3, 678k WebSocket, 671k TCP256) backed by 232/232 triple-engine proofs, live CBMC 6.6.0 (244/244), and 35 live E2E suites.")}</p>

        <div class="kb-hero-ctas">
          <a class="k-cover-btn k-cover-btn--primary" href="{qs_href}">{_t(zh, "5 分钟快速上手", "5-Min Quick Start")} <span aria-hidden="true">→</span></a>
          <a class="k-cover-btn k-cover-btn--secondary" href="{docs_href}">{_t(zh, "浏览文档总览", "Browse Docs")}</a>
          <a class="kb-text-cta" href="./install.sh">{_t(zh, "Linux 安装脚本 (install.sh)", "Linux Installer (install.sh)")} <span aria-hidden="true">→</span></a>
        </div>

        <div class="k-cmd-dock kb-hero-dock" role="region" aria-label="{_t(zh, "快速命令", "Quick CLI commands")}">
          <div class="k-cmd-tabs" role="tablist">
            <button type="button" class="k-cmd-tab" aria-selected="true" data-cmd="{html.escape(install_cmd)}">{_t(zh, "安装 Linux 版", "Install Linux")}</button>
            <button type="button" class="k-cmd-tab" aria-selected="false" data-cmd="{html.escape(run_cmd)}">{_t(zh, "校验并启动", "Validate & Run")}</button>
            <button type="button" class="k-cmd-tab" aria-selected="false" data-cmd="{html.escape(verify_cmd)}">{_t(zh, "形式化验证", "Formal Proofs")}</button>
            <button type="button" class="k-cmd-tab" aria-selected="false" data-cmd="{html.escape(docker_cmd)}">Docker OCI</button>
          </div>
          <div class="k-cmd-bar">
            <span class="k-cmd-prompt" aria-hidden="true">$</span>
            <code class="k-cmd-code" id="k-hero-cmd">{html.escape(install_cmd)}</code>
            <button type="button" class="k-cmd-copy" id="k-hero-cmd-copy" data-en="Copy" data-zh="复制">{_t(zh, "复制", "Copy")}</button>
          </div>
        </div>
      </div>

      <div class="kb-hero-code">
        {_render_code_card("gateway.acl", "L4/L7 · AI/MaaS · Zero-Downtime Reload", hero_code, lang="kcl", zh=zh)}
      </div>
    </div>
  </section>

  <!-- 2. Scroll-Morphing Code Spotlight Walkthrough (FLIP Magic-Move aligned) -->
  {scrolly_html}

  <!-- 3. Head-to-Head 12-Protocol Benchmark Explorer vs Traefik 3.7.19 & Rust kfik -->
  <section class="k-section k-bounds kb-rust-bench" id="kb-rust-bench" aria-labelledby="kb-rust-bench-heading">
    <div class="k-section-head">
      <div>
        <h2 id="kb-rust-bench-heading">{_t(zh, "13 协议全维度正面实测（含 HTTP/3）：全面领先 Traefik 3.7.19 与前代 Rust 基线", "13-protocol head-to-head showdown (incl. HTTP/3): all-lead vs Traefik 3.7.19 & Rust kfik")}</h2>
        <p class="k-section-note">{_t(zh, "同机 Linux ARM64 对照（13 协议 × 3 轮旋转 = 78/78 试验零错误，klang v0.9.1）：kfik 在全部 13 项协议（含 HTTP/3 QUIC 1.72×）吞吐全面领先 Traefik 3.7.19（1.09×–2.80×，12/13 场景 3/3 满贯双赢、P99 降 21.6%–43.0%），常驻内存仅 16.6–33.4 MiB（vs 123–161 MiB）。", "Same-host Linux ARM64 comparison (13 profiles × 3 rotated rounds = 78/78 trials, 0 errors, klang v0.9.1): kfik leads Traefik 3.7.19 on 13/13 protocols incl. HTTP/3 QUIC (1.09×–2.80× throughput, 12/13 3/3 dual-win sweeps, -21.6% to -43.0% P99) at 16.6–33.4 MiB RSS (vs 123–161 MiB).")}</p>
      </div>
      <a class="k-more-link" href="{bench_href}">{_t(zh, "查看完整 13 协议压测报告", "Full 13-protocol report")} <span aria-hidden="true">→</span></a>
    </div>

    <div class="k-metric-bento">
      <div class="k-metric-tile">
        <span class="k-serial">13 PROFILES × 3 ROUNDS · 0 ERRORS</span>
        <strong class="k-metric-big">36<span>/39</span></strong>
        <p>{_t(zh, "13/13 吞吐全胜 · 12/13 场景（含 HTTP/3）3/3 满贯双赢 Traefik 3.7.19", "13/13 throughput lead · 12/13 3/3 dual-win sweeps (incl. HTTP/3) vs Traefik")}</p>
      </div>
      <div class="k-metric-tile">
        <span class="k-serial">HTTPS-HTTP2 &amp; HTTP/3 QUIC</span>
        <strong class="k-metric-big">2.80<span>×</span></strong>
        <p>{_t(zh, "H2 170.4k (2.80×) · H3 57.8k/70.1k (1.72×) · HTTP/1.1 209.4k", "H2 170.4k (2.80×) · H3 57.8k/70.1k (1.72×) · HTTP/1.1 209.4k")}</p>
      </div>
      <div class="k-metric-tile">
        <span class="k-serial">SUSTAINED SOAK · ZERO DRIFT</span>
        <strong class="k-metric-big">234<span>k/s</span></strong>
        <p>{_t(zh, "60s 压测 14.0M 请求（234k rps，0.0 KiB 漂移）+ 45m 254.4M 长稳", "60s soak 14.0M reqs (234k rps, 0.0 KiB drift) + 45m 254.4M soak")}</p>
      </div>
      <div class="k-metric-tile">
        <span class="k-serial">TRIPLE-ENGINE FORMAL PROOFS</span>
        <strong class="k-metric-big">232<span>+244</span></strong>
        <p>{_t(zh, "118 原生 k verify + 114 Z3/变异体 + 244 实测 CBMC 6.6.0", "118 native k verify + 114 Z3/mutants + 244 live CBMC 6.6.0")}</p>
      </div>
    </div>

    <div class="k-bench-explorer">
      <div class="k-bench-bar-head">
        <div class="kb-rust-tabs" role="tablist" aria-label="{_t(zh, "切换基准维度", "Select benchmark dimension")}">
          <button type="button" class="kb-rust-tab" data-rust-dim="l4" aria-pressed="true">{_t(zh, "L4 TCP / WS / UDP (5)", "L4 TCP / WS / UDP (5)")}</button>
          <button type="button" class="kb-rust-tab" data-rust-dim="http" aria-pressed="false">{_t(zh, "HTTP/1.1, H2, H3 & gRPC (5)", "HTTP/1.1, H2, H3 & gRPC (5)")}</button>
          <button type="button" class="kb-rust-tab" data-rust-dim="ai" aria-pressed="false">{_t(zh, "AI / SSE / OpenAI (3)", "AI / SSE / OpenAI (3)")}</button>
          <button type="button" class="kb-rust-tab" data-rust-dim="rust" aria-pressed="false">{_t(zh, "对比原 Rust kfik (6)", "vs Rust kfik (6)")}</button>
          <button type="button" class="kb-rust-tab" data-rust-dim="footprint" aria-pressed="false">{_t(zh, "内存、并发与 45m 压测 (5)", "RAM, Scale & 45m Soak (5)")}</button>
        </div>
        <span class="k-bench-legend"><i></i>{_t(zh, "倍率 > 1.00x 表示 kfik 更快 / 更省内存（虚线为对照基线 1.00x）", "Ratio > 1.00x = kfik faster / leaner (dashed line = baseline 1.00x)")}</span>
      </div>
      <div class="kb-rust-rows" id="kb-rust-rows"></div>
      <div class="kb-rust-footnote">
        <span>{_t(zh, "注：12 协议对照数据来自 klang v0.9.1+708db40（-O3 --lto --bce-test）同机 Linux ARM64 实测；前代 Rust kfik 对照来自仓库内公开配对套件 reports/linux-20261214/tunnels/matrix105/。", "Note: 12-protocol Traefik 3.7.19 showdown measured on same-host Linux ARM64 with klang v0.9.1+708db40 (-O3 --lto --bce-test); Rust kfik baseline numbers come from reports/linux-20261214/tunnels/matrix105/.")}</span>
        <a class="kb-inline-link" href="{bench_href}">{_t(zh, "查看完整数据与复现步骤", "Full data & reproduction")} <span aria-hidden="true">→</span></a>
      </div>
    </div>
  </section>

  <!-- 4. 12 Modular Architecture Subsystems -->
  <section class="k-section k-bounds kb-packages" id="kb-packages" aria-labelledby="kb-packages-heading">
    <div class="k-section-head">
      <div>
        <h2 id="kb-packages-heading">{_t(zh, "12 个高内聚纯 K 子系统，严格遵循 DDD 边界", "12 cohesive Pure-K subsystems with strict DDD boundaries")}</h2>
        <p class="k-section-note">{_t(zh, "纯 K 领域核（domain/）零 I/O 副作用托底，向上编排 L4/L7 数据面（gateway/）、AI/MaaS 与 SQLite WAL 控制面（control_plane/）及极简 C11 平台绑定（native/）。", "A side-effect-free Pure-K domain kernel (domain/) anchors the L4/L7 data plane (gateway/), AI/MaaS & SQLite WAL control plane (control_plane/), and minimal C11 OS shims (native/).")}</p>
      </div>
      <a class="k-more-link" href="{arch_href}">{_t(zh, "进入架构手册", "Open architecture guide")} <span aria-hidden="true">→</span></a>
    </div>

    <div class="kb-filter-bar" role="tablist" aria-label="{_t(zh, "按分层筛选子系统", "Filter subsystems by layer")}">
      <button type="button" class="kb-filter-btn" data-pkg-filter="all" aria-pressed="true">{_t(zh, "全部 12 项", "All 12")}</button>
      <button type="button" class="kb-filter-btn" data-pkg-filter="dataplane" aria-pressed="false">{_t(zh, "数据面反应堆", "Data Plane")}</button>
      <button type="button" class="kb-filter-btn" data-pkg-filter="protocols" aria-pressed="false">{_t(zh, "L4/L7 协议栈", "Protocols")}</button>
      <button type="button" class="kb-filter-btn" data-pkg-filter="resilience" aria-pressed="false">{_t(zh, "TLS 与弹性治理", "TLS & Resilience")}</button>
      <button type="button" class="kb-filter-btn" data-pkg-filter="ai" aria-pressed="false">{_t(zh, "AI / MaaS 与智能体", "AI / MaaS")}</button>
      <button type="button" class="kb-filter-btn" data-pkg-filter="control" aria-pressed="false">{_t(zh, "控制面与验证", "Control & Proofs")}</button>
    </div>

    <div class="kb-pkg-grid" id="kb-pkg-grid">
      {pkg_cards_html}
    </div>
  </section>

  <!-- 5. Deployment Topologies & Guided Tracks -->
  <section class="k-section k-bounds kb-learn" id="kb-learn" aria-labelledby="kb-learn-heading">
    <div class="k-section-head">
      <div>
        <h2 id="kb-learn-heading">{_t(zh, "4 种开箱部署拓扑 + 3 条进阶学习路线", "4 production deployment topologies & 3 guided tracks")}</h2>
        <p class="k-section-note">{_t(zh, "从单机静态二进制到多租户 TLS 边缘、Kense AI/MaaS 控制面集群与 Kubernetes Helm Chart，全部配套可验证配置与高亮源码。", "From a static Linux binary to multi-tenant TLS edges, Kense AI/MaaS control planes, and Kubernetes Helm deployments — complete with highlighted source.")}</p>
      </div>
      <a class="k-more-link" href="{qs_href}">{_t(zh, "查看快速上手", "Open Quick Start")} <span aria-hidden="true">→</span></a>
    </div>

    <div class="kb-proj-grid">
      {projects_html}
    </div>

    <div class="kb-curriculum">
      {curriculum_html}
    </div>
  </section>

  <!-- 6. Formal Verification, Interactive Labs & Honest Maturity Guarantees -->
  <section class="k-section k-bounds kb-proofs" id="kb-proofs" aria-labelledby="kb-proofs-heading">
    <div class="k-section-head">
      <div>
        <h2 id="kb-proofs-heading">{_t(zh, "三引擎形式化验证、6 组交互实验室与诚实的企业 GA 门禁", "Triple-engine formal proofs, 6 interactive labs & honest Enterprise GA gates")}</h2>
        <p class="k-section-note">{_t(zh, "118 个原生 k verify --cross-check 契约（builtin + Z3 0 分歧）+ 实测 CBMC 6.6.0（244/244 通过）+ 114 项 Z3/变异体证明 + --bce-test 边界消除，同时在 release.json 中诚实声明当前成熟度为 production-candidate。", "118 native k verify --cross-check contracts (builtin + Z3, 0 disagreements) + live CBMC 6.6.0 (244/244 PASS) + 114 Z3/mutant proofs + --bce-test, paired with fail-closed production-candidate maturity tracking in release.json.")}</p>
      </div>
      <a class="k-more-link" href="{fv_href}">{_t(zh, "查看形式化验证报告", "Formal verification report")} <span aria-hidden="true">→</span></a>
    </div>

    <div class="k-metric-bento">
      <div class="k-metric-tile">
        <strong class="k-metric-big">118<span>/118</span></strong>
        <p>{_t(zh, "原生 k verify --cross-check（236 证明义务）", "Native k verify --cross-check (236 obligations)")}</p>
      </div>
      <div class="k-metric-tile">
        <strong class="k-metric-big">244<span>/244</span></strong>
        <p>{_t(zh, "实测 CBMC 6.6.0 C11 断言 0 失败（--unwind 17）", "Live CBMC 6.6.0 C11 assertions passing (--unwind 17)")}</p>
      </div>
      <div class="k-metric-tile">
        <strong class="k-metric-big">35<span>/35</span></strong>
        <p>{_t(zh, "端到端真实网络与 HTTP/3 加固套件全绿", "Live end-to-end network & HTTP/3 hardening suites passing")}</p>
      </div>
      <div class="k-metric-tile">
        <strong class="k-metric-big">16.6<span>MiB</span></strong>
        <p>{_t(zh, "活跃压测常驻内存（vs Traefik 123–161 MiB）", "Active load RSS (vs Traefik 123–161 MiB)")}</p>
      </div>
    </div>

    <div class="k-clean-pillars">
      <article class="k-pillar-card">
        <h3><a href="{fv_href}">{_t(zh, "232/232 三引擎形式化验证与 CBMC 6.6.0", "232/232 Triple-Engine Proofs & Live CBMC 6.6.0")} <span aria-hidden="true">→</span></a></h3>
        <p>{_t(zh, "覆盖 HTTP/1.1 反走私、HTTP/2 流控、HTTP/3 QUIC/QPACK、TLS SNI、连接池、三层预算守恒与委托单调收窄；每次 CI 校验冻结锁哈希与离线证明证书。", "Covers HTTP/1.1 anti-smuggling, H2 flow control, HTTP/3 QUIC/QPACK, TLS SNI, pooling, 3-tier budget conservation & monotonic delegation; verified on every CI run.")}</p>
      </article>
      <article class="k-pillar-card">
        <h3><a href="{labs_href}">{_t(zh, "6 组零依赖交互式原理实验室", "6 Zero-Dependency Interactive Labs")} <span aria-hidden="true">→</span></a></h3>
        <p>{_t(zh, "在浏览器内亲手测试编译期 RPN 路由、反走私帧守卫、H2 单写合并、4-Worker 溢出调度、k verify 门禁与三层预算模型。", "Interact live with the compiled RPN router, anti-smuggling guard, H2 coalescer, 4-worker spill, k verify gate & 3-tier budget simulator.")}</p>
      </article>
      <article class="k-pillar-card">
        <h3><a href="{ga_href}">{_t(zh, "诚实的生产候选成熟度与 3 项外部 GA 门禁", "Honest Production-Candidate Maturity & 3 Open Gates")} <span aria-hidden="true">→</span></a></h3>
        <p>{_t(zh, "所有 K 侧工程、验证与性能门禁已全部达标；24h+ 外部长稳、第三方安全审计与外部生产案例三项外部运营门禁保持公开透明。", "All K-side engineering, proof & performance gates pass; 24h+ external soak, independent security audit & production adoption remain openly tracked.")}</p>
      </article>
    </div>
  </section>
</div>"""


def render_spec_open(zh):
    return '<section class="k-spec-section k-bounds" hidden aria-hidden="true">'


def render_spec_close():
    return "</section>"


def render_landing_footer(root, zh, source_rel):
    doc_base = f"{root}docs/zh/" if zh else f"{root}docs/"
    docs_home = f"{doc_base}index.html"
    qs = f"{doc_base}quickstart.html"
    arch = f"{doc_base}architecture.html"
    proto = f"{doc_base}protocols.html"
    cfg = f"{doc_base}configuration.html"
    maas = f"{doc_base}ai-maas.html"
    cp = f"{doc_base}control-plane.html"
    fv = f"{doc_base}formal-verification.html"
    bench = f"{doc_base}benchmarks.html"
    diag = f"{doc_base}diagrams.html"
    labs = f"{doc_base}interactive-labs.html"
    ga = f"{doc_base}enterprise-ga.html"
    return f"""<footer class="k-company-footer k-bounds">
  <div class="k-footer-card">
    <div class="k-footer-grid">
      <div class="k-footer-brand">
        <a class="k-footer-lockup" href="{root}{"README.zh-CN.html" if zh else "index.html"}">
          <svg width="22" height="22" viewBox="0 0 100 100" fill="none" aria-hidden="true">
            <defs>
              <clipPath id="kense-bars-footer">
                <path d="M42.2 12.8H48.4L62.2 31.1L56.7 36.3L38.1 16.9L41.4 13.4Z"/>
                <path d="M55.3 12.8H65.1L72.9 22.8L66.5 27.9L55.3 13.5Z"/>
                <path d="M71.8 12.8H84.1L76.5 18.9L71.8 12.8Z"/>
              </clipPath>
            </defs>
            <path fill="currentColor" d="M33.8 14.6V46.7L47.0 35.8L52.2 41.3L38.0 54.0H57.4L85.8 86.4H57.3L34.0 61.2V72.5L17.6 86.8H14.2V34.0Z"/>
            <g fill="currentColor">
              <path d="M42.2 12.8H48.4L62.2 31.1L56.7 36.3L38.1 16.9L41.4 13.4Z"/>
              <path d="M55.3 12.8H65.1L72.9 22.8L66.5 27.9L55.3 13.5Z"/>
              <path d="M71.8 12.8H84.1L76.5 18.9L71.8 12.8Z"/>
            </g>
            <path clip-path="url(#kense-bars-footer)" fill="#4D60FD" d="M36 11H86V14.2C83.2 14.2 81.8 14.8 79.8 14.5C77.5 14.1 76.2 13.0 74.0 15.2C71.8 17.4 69.2 17.0 66.8 15.7C64.2 14.4 62.2 16.2 60.0 20.1C57.6 24.0 54.4 16.4 50.8 17.2C47.5 17.9 45.2 21.2 41.8 21.1C39.2 21.0 37.2 18.2 36 16.5Z"/>
          </svg>
          <span>kfik</span>
        </a>
        <p>{_t(zh, "纯 K（klang v0.9.1）高性能边缘网关、AI/MaaS 代理与集成控制面，支持原生 HTTP/3 (QUIC)，经 232/232 三引擎形式化验证与实测 CBMC 6.6.0（244/244）守护。", "Pure-K (klang v0.9.1) high-performance edge gateway, AI/MaaS proxy & integrated control plane with native HTTP/3 (QUIC), 232/232 triple-engine proofs and live CBMC 6.6.0 (244/244).")}</p>
      </div>
      <div class="k-footer-col">
        <h3>{_t(zh, "文档与上手", "Docs & Guides")}</h3>
        <ul>
          <li><a href="{docs_home}">{_t(zh, "文档总览", "Documentation Hub")}</a></li>
          <li><a href="{qs}">{_t(zh, "5 分钟快速上手", "5-Min Quick Start")}</a></li>
          <li><a href="{arch}">{_t(zh, "架构与 DDD 边界", "Architecture & DDD")}</a></li>
          <li><a href="{cfg}">{_t(zh, "ACL / JSON 配置参考", "ACL & JSON Config")}</a></li>
          <li><a href="{diag}">{_t(zh, "6 张架构图解", "6 Architecture Diagrams")}</a></li>
        </ul>
      </div>
      <div class="k-footer-col">
        <h3>{_t(zh, "协议与控制面", "Protocols & MaaS")}</h3>
        <ul>
          <li><a href="{proto}">{_t(zh, "全协议 L4/L7 数据面", "L4/L7 Protocols")}</a></li>
          <li><a href="{maas}">{_t(zh, "AI / Kense MaaS 网关", "AI / Kense MaaS")}</a></li>
          <li><a href="{cp}">{_t(zh, "控制面、见证与灾备", "Control Plane & Witness")}</a></li>
          <li><a href="{labs}">{_t(zh, "6 组交互原理实验室", "6 Interactive Labs")}</a></li>
        </ul>
      </div>
      <div class="k-footer-col">
        <h3>{_t(zh, "验证、基准与发布", "Proofs & Releases")}</h3>
        <ul>
          <li><a href="{fv}">{_t(zh, "232/232 形式化验证 + CBMC", "232/232 Proofs + CBMC")}</a></li>
          <li><a href="{bench}">{_t(zh, "13 协议基准实测", "13-Protocol Benchmarks")}</a></li>
          <li><a href="{ga}">{_t(zh, "企业 GA 成熟度追踪", "Enterprise GA Status")}</a></li>
          <li><a href="./install.sh">{_t(zh, "Linux 安装脚本", "Linux install.sh")}</a></li>
          <li><a href="https://github.com/kense-labs/kfik">GitHub · kense-labs/kfik</a></li>
        </ul>
      </div>
    </div>
    <div class="k-footer-legal">
      <span>© kfik v1.5.0 · Kense Labs · MIT License</span>
      <a href="{docs_home}">{_t(zh, "kfik 官方文档", "kfik Documentation")}</a>
    </div>
  </div>
</footer>"""
