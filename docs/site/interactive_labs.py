"""KUI-native interactive internals labs for kfik documentation (aligned with KBoot & klang)."""
import re


def _t(zh, zh_s, en_s):
    return zh_s if zh else en_s


def render_lab_router_vm(zh=False):
    lang = "zh" if zh else "en"
    return f"""<figure class="k-bbb-fig k-lab-fig" data-kfik-lab="router_vm" data-lang="{lang}">
  <div class="k-bbb-fig-bar">
    <span class="k-bbb-fig-label">{_t(zh, '编译期 O(1) 快路径与扁平 RPN 布尔路由 VM · gateway/router.k', 'Compiled O(1) Fast-Path & Flat RPN Router VM · gateway/router.k')}</span>
    <div class="k-bbb-fig-actions">
      <button type="button" class="k-bbb-ctrl is-primary" data-rv-preset="api_v1">POST /v1/chat/completions</button>
      <button type="button" class="k-bbb-ctrl" data-rv-preset="grpc">POST /grpc.Echo/Call</button>
      <button type="button" class="k-bbb-ctrl" data-rv-preset="admin">GET /admin/keys (Host+Headers)</button>
      <button type="button" class="k-bbb-ctrl" data-rv-preset="miss">DELETE /unknown</button>
    </div>
  </div>
  <div class="k-lab-body">
    <div class="k-lab-input-row">
      <label class="k-lab-input-lbl" data-rv-method>POST</label>
      <input type="text" class="k-lab-input" data-rv-path value="/v1/chat/completions" spellcheck="false" autocomplete="off" aria-label="Request path">
      <input type="text" class="k-lab-input" data-rv-host value="api.kense.ai" spellcheck="false" autocomplete="off" aria-label="Host header" style="max-width:190px">
    </div>
    <div class="k-lab-p8-reg" data-rv-stage></div>
    <div class="k-lab-p8-table" data-rv-table></div>
  </div>
  <figcaption class="k-bbb-figcap">
    <span data-rv-cap>{_t(zh, '简单 <code>PathPrefix</code> / <code>Host</code> 路由直接命中 O(1) 快速路径；复合布尔表达式 <code>(Host &amp;&amp; PathPrefix) || Headers</code> 编译为固定长度扁平 RPN 字节码，零递归、零堆分配求值。', 'Simple <code>PathPrefix</code>/<code>Host</code> rules hit the O(1) fast path; compound boolean rules compile into flat RPN bytecode evaluated with zero recursion and zero heap allocations.')}</span>
    <span class="k-bbb-fig-stat" data-rv-stat>Fast-Path O(1) · 0 allocs</span>
  </figcaption>
</figure>"""


def render_lab_http1_smuggling(zh=False):
    lang = "zh" if zh else "en"
    return f"""<figure class="k-bbb-fig k-lab-fig" data-kfik-lab="http1_smuggling" data-lang="{lang}">
  <div class="k-bbb-fig-bar">
    <span class="k-bbb-fig-label">{_t(zh, '单遍 HTTP/1.1 反走私帧守卫 · http1_framing_is_safe (k verify 证明)', 'Single-Pass HTTP/1.1 Anti-Smuggling Guard · http1_framing_is_safe (k verify proved)')}</span>
    <div class="k-bbb-fig-actions">
      <button type="button" class="k-bbb-ctrl is-primary" data-sm-case="clean">{_t(zh, '合法 Content-Length', 'Clean Content-Length')}</button>
      <button type="button" class="k-bbb-ctrl" data-sm-case="te_cl">{_t(zh, 'TE + CL 走私', 'TE + CL Smuggle')}</button>
      <button type="button" class="k-bbb-ctrl" data-sm-case="dual_cl">{_t(zh, '双不同 CL', 'Conflicting Dual CL')}</button>
      <button type="button" class="k-bbb-ctrl" data-sm-case="chunk_order">{_t(zh, '非末尾 chunked', 'Non-Final Chunked')}</button>
      <button type="button" class="k-bbb-ctrl" data-sm-case="obs_fold">{_t(zh, 'obs-fold / 畸形头', 'obs-fold Header')}</button>
    </div>
  </div>
  <div class="k-lab-body">
    <pre class="k-lab-kv-code" data-sm-wire></pre>
    <div class="k-lab-invs" data-sm-checks></div>
    <div class="k-lab-log" data-sm-log></div>
  </div>
  <figcaption class="k-bbb-figcap">
    <span data-sm-cap>{_t(zh, '所有 RFC 9112 帧边界判定均在 <code>domain/verified_kernel.k</code> 中通过 <code>k verify --cross-check</code> 数学证明，并经 <code>tests/compiled_router_and_smuggling.py</code> 实测拦截。', 'Every RFC 9112 framing rule is mathematically proved via <code>k verify --cross-check</code> in <code>domain/verified_kernel.k</code> and enforced live on the wire.')}</span>
    <span class="k-bbb-fig-stat" data-sm-stat>200 Safe · RFC 9112 ✓</span>
  </figcaption>
</figure>"""


def render_lab_h2_coalesce(zh=False):
    lang = "zh" if zh else "en"
    return f"""<figure class="k-bbb-fig k-lab-fig" data-kfik-lab="h2_coalesce" data-lang="{lang}">
  <div class="k-bbb-fig-bar">
    <span class="k-bbb-fig-label">{_t(zh, 'HTTP/2 单次写入合并与流控窗口模拟器 · gateway/h2_relay.k (2.62× Traefik)', 'HTTP/2 Single-Write Coalescing & Flow Window · gateway/h2_relay.k (2.62× Traefik)')}</span>
    <div class="k-bbb-fig-actions">
      <button type="button" class="k-bbb-ctrl is-primary" data-h2-mode="coalesced">{_t(zh, 'kfik 单写合并 (1 write)', 'kfik Coalesced (1 write)')}</button>
      <button type="button" class="k-bbb-ctrl" data-h2-mode="naive">{_t(zh, '传统分帧写入 (3 writes)', 'Naive Split (3 writes)')}</button>
      <button type="button" class="k-bbb-ctrl" data-h2-send>{_t(zh, '▶ 发送 gRPC/H2 响应', '▶ Send H2/gRPC Reply')}</button>
      <button type="button" class="k-bbb-ctrl" data-h2-reset>{_t(zh, '重置窗口', 'Reset Window')}</button>
    </div>
  </div>
  <div class="k-lab-body">
    <div class="k-lab-cores" data-h2-windows></div>
    <div class="k-lab-lines" data-h2-frames></div>
    <div class="k-lab-log" data-h2-log></div>
  </div>
  <figcaption class="k-bbb-figcap">
    <span data-h2-cap>{_t(zh, '将 <code>HEADERS + DATA + TRAILERS(END_STREAM)</code> 装填至单次 TLS/TCP 写缓冲并保持 <code>EdgeLocalH2</code> 64 流并行复用，实测 <code>https-http2</code> 达 103.2k rps（2.62× Traefik）。', 'Coalesces <code>HEADERS + DATA + TRAILERS(END_STREAM)</code> into one TLS/TCP write alongside 64-stream <code>EdgeLocalH2</code> reuse, reaching 103.2k rps on <code>https-http2</code> (2.62× Traefik).')}</span>
    <span class="k-bbb-fig-stat" data-h2-stat>Syscalls: 0 · Win: 65535 B</span>
  </figcaption>
</figure>"""


def render_lab_tunnel_batch(zh=False):
    lang = "zh" if zh else "en"
    return f"""<figure class="k-bbb-fig k-lab-fig" data-kfik-lab="tunnel_batch" data-lang="{lang}">
  <div class="k-bbb-fig-bar">
    <span class="k-bbb-fig-label">{_t(zh, 'L4 4-Worker 均衡溢出 (primary_cap=48) 与 128 KiB Splice 调度器 · gateway/edge_tunnel.k', 'L4 4-Worker Balanced Spill (primary_cap=48) & 128 KiB Splice · gateway/edge_tunnel.k')}</span>
    <div class="k-bbb-fig-actions">
      <button type="button" class="k-bbb-ctrl is-primary" data-tb-add="16">{_t(zh, '+16 TCP 连接', '+16 TCP Flows')}</button>
      <button type="button" class="k-bbb-ctrl" data-tb-add="64">{_t(zh, '+64 突发连接 (tcp256)', '+64 Burst (tcp256)')}</button>
      <button type="button" class="k-bbb-ctrl" data-tb-bulk>{_t(zh, '⚡ 触发 128 KiB 大流 Splice', '⚡ 128 KiB Bulk Splice')}</button>
      <button type="button" class="k-bbb-ctrl" data-tb-reset>{_t(zh, '重置', 'Reset')}</button>
    </div>
  </div>
  <div class="k-lab-body">
    <div class="k-lab-cores" data-tb-workers></div>
    <div class="k-lab-lines" data-tb-pipes></div>
    <div class="k-lab-log" data-tb-log></div>
  </div>
  <figcaption class="k-bbb-figcap">
    <span data-tb-cap>{_t(zh, '小连接优先奇偶绑核保持 L1 热态；单核超 <code>primary_cap=48</code> 自动溢出至 4 核最小负载 Worker；大流自动切换至 128 KiB 零拷贝 Linux <code>splice</code> 管道。', 'Small flows pin by parity to keep L1 cache hot; overflow past <code>primary_cap=48</code> balances across all 4 workers; bulk flows promote to 128 KiB zero-copy Linux <code>splice</code>.')}</span>
    <span class="k-bbb-fig-stat" data-tb-stat>Flows: 0 · Mode: L1 Fast-Path</span>
  </figcaption>
</figure>"""


def render_lab_k_verify_gate(zh=False):
    lang = "zh" if zh else "en"
    return f"""<figure class="k-bbb-fig k-lab-fig" data-kfik-lab="k_verify_gate" data-lang="{lang}">
  <div class="k-bbb-fig-bar">
    <span class="k-bbb-fig-label">{_t(zh, 'k verify --cross-check 双求解器三阶段证明门禁 · domain/verified_kernel.k (118/118)', 'k verify --cross-check Dual-Solver 3-Phase Proof Gate · domain/verified_kernel.k (118/118)')}</span>
    <div class="k-bbb-fig-actions">
      <button type="button" class="k-bbb-ctrl is-primary" data-kv-case="valid">{_t(zh, '合法内核 (118/118 PASS)', 'Valid Kernel (PASS)')}</button>
      <button type="button" class="k-bbb-ctrl" data-kv-case="vacuous">{_t(zh, '空真前提 (Vacuous)', 'Vacuous Precond')}</button>
      <button type="button" class="k-bbb-ctrl" data-kv-case="weak">{_t(zh, '弱规约 (Weak-Spec)', 'Weak-Spec')}</button>
      <button type="button" class="k-bbb-ctrl" data-kv-case="overflow">{_t(zh, '协议窗口超限', 'Window Limit')}</button>
      <button type="button" class="k-bbb-ctrl" data-kv-run>{_t(zh, '▶ 重播三阶段示例', '▶ Replay Example')}</button>
    </div>
  </div>
  <div class="k-lab-body">
    <pre class="k-lab-kv-code" data-kv-code></pre>
    <div class="k-lab-kv-phases" data-kv-phases></div>
    <div class="k-lab-log" data-kv-log></div>
  </div>
  <figcaption class="k-bbb-figcap">
    <span data-kv-cap>{_t(zh, '预设教学示例，不执行验证器。演示 <code>klang v0.9.1</code> 内置证明器与 Z3 交叉复核（<code>disagreements=0</code>）：阶段 1 见证可达性、阶段 2 变异体杀伤、阶段 3 全域证明并签发离线 <code>kfik.cert.json</code> 与实测 CBMC 6.6.0（244/244）。', 'Illustration with preset results. The verifier does not run in this page. Demonstrates <code>klang v0.9.1</code> builtin + Z3 cross-checking (<code>disagreements=0</code>): Witness reachability, Planted Mutant rejection, Universal Proof & offline <code>kfik.cert.json</code> + live CBMC 6.6.0 (244/244).')}</span>
    <span class="k-bbb-fig-stat" data-kv-stat>Ready · builtin + Z3</span>
  </figcaption>
</figure>"""


def render_lab_budget_delegation(zh=False):
    lang = "zh" if zh else "en"
    return f"""<figure class="k-bbb-fig k-lab-fig" data-kfik-lab="budget_delegation" data-lang="{lang}">
  <div class="k-bbb-fig-bar">
    <span class="k-bbb-fig-label">{_t(zh, '控制面三层预算守恒与委托单调收窄验证器 · control_plane/budgets.k', 'Control-Plane 3-Tier Budget Conservation & Delegation Narrowing · control_plane/budgets.k')}</span>
    <div class="k-bbb-fig-actions">
      <button type="button" class="k-bbb-ctrl is-primary" data-bd-preset="valid">{_t(zh, '合法预留 + 窄委托', 'Valid Reserve + Narrow')}</button>
      <button type="button" class="k-bbb-ctrl" data-bd-preset="over_budget">{_t(zh, '请求预算超限 (409)', 'Request Limit (409)')}</button>
      <button type="button" class="k-bbb-ctrl" data-bd-preset="escalate">{_t(zh, '子令牌越权扩张 (403)', 'Scope Escalation (403)')}</button>
      <button type="button" class="k-bbb-ctrl" data-bd-preset="revoked">{_t(zh, '过期吊销列表 (Fail-Closed)', 'Stale Revocation (503)')}</button>
    </div>
  </div>
  <div class="k-lab-body">
    <div class="k-lab-cores" data-bd-tiers></div>
    <div class="k-lab-invs" data-bd-invs></div>
    <div class="k-lab-log" data-bd-log></div>
  </div>
  <figcaption class="k-bbb-figcap">
    <span data-bd-cap>{_t(zh, '教学模拟租户 → 项目 → 环境三层请求单位 预算守恒与子令牌权限单调收窄不变量，吊销快照过期时强制 fail-closed 拒绝。', 'Simulates tenant → project → env request-unit budget conservation, monotonic delegation narrowing, and fail-closed revocation freshness.')}</span>
    <span class="k-bbb-fig-stat" data-bd-stat>200 Granted · Conservation ✓</span>
  </figcaption>
</figure>"""


LAB_RENDERERS = {
    "router_vm": render_lab_router_vm,
    "http1_smuggling": render_lab_http1_smuggling,
    "h2_coalesce": render_lab_h2_coalesce,
    "tunnel_batch": render_lab_tunnel_batch,
    "k_verify_gate": render_lab_k_verify_gate,
    "budget_delegation": render_lab_budget_delegation,
}

_LAB_TAG_RE = re.compile(r"<!--\s*KFIK_LAB:([a-z0-9_]+)\s*-->")


def replace_lab_placeholders(raw_html, zh=False):
    """Replace <!-- KFIK_LAB:<id> --> markers with KUI-native interactive lab HTML."""
    if "KFIK_LAB:" not in raw_html:
        return raw_html, False

    found = [False]

    def repl(m):
        fn = LAB_RENDERERS.get(m.group(1))
        if not fn:
            return m.group(0)
        found[0] = True
        return fn(zh=zh)

    return _LAB_TAG_RE.sub(repl, raw_html), found[0]
