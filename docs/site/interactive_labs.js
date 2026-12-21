/* kfik Interactive Internals Labs — KUI-Native Zero-Dependency Simulators */
(function () {
  "use strict";

  function el(tag, cls, text) {
    var e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text !== undefined) e.textContent = text;
    return e;
  }

  /* =========================================================================
   * 1. Compiled O(1) Fast-Path & Flat RPN Router VM (gateway/router.k)
   * ========================================================================= */
  function initRouterVm(root) {
    var zh = root.getAttribute("data-lang") === "zh";
    var methodEl = root.querySelector("[data-rv-method]");
    var pathInput = root.querySelector("[data-rv-path]");
    var hostInput = root.querySelector("[data-rv-host]");
    var stageEl = root.querySelector("[data-rv-stage]");
    var tableEl = root.querySelector("[data-rv-table]");
    var statEl = root.querySelector("[data-rv-stat]");
    var presets = root.querySelectorAll("[data-rv-preset]");
    if (!pathInput || !hostInput || !stageEl || !tableEl) return;

    var curMethod = "GET";
    var curHeader = "";

    var ROUTES = [
      {
        name: "openai-maas",
        mode: "fast",
        rule: "PathPrefix(`/v1/chat`)",
        service: "kstack-llm-pool",
        priority: 120,
        test: function (m, h, p) { return p.indexOf("/v1/chat") === 0; },
        opcodes: ["FAST_PREFIX('/v1/chat')"]
      },
      {
        name: "grpc-echo",
        mode: "fast",
        rule: "PathPrefix(`/grpc.`)",
        service: "grpc-backend-h2c",
        priority: 110,
        test: function (m, h, p) { return p.indexOf("/grpc.") === 0; },
        opcodes: ["FAST_PREFIX('/grpc.')"]
      },
      {
        name: "admin-control",
        mode: "rpn",
        rule: "Host(`admin.kense.ai`) && PathPrefix(`/admin`) && Header(`X-Kense-Role`, `ops`)",
        service: "control-plane-local",
        priority: 200,
        test: function (m, h, p, hdr) { return h === "admin.kense.ai" && p.indexOf("/admin") === 0 && hdr === "ops"; },
        opcodes: ["PUSH_HOST('admin.kense.ai')", "PUSH_PREFIX('/admin')", "OP_AND", "PUSH_HDR('X-Kense-Role','ops')", "OP_AND"]
      },
      {
        name: "fallback-web",
        mode: "fast",
        rule: "PathPrefix(`/`) && Method(`GET`, `POST`)",
        service: "edge-default",
        priority: 10,
        test: function (m, h, p) { return (m === "GET" || m === "POST") && p.indexOf("/") === 0; },
        opcodes: ["PUSH_PREFIX('/')", "PUSH_METHOD('GET|POST')", "OP_AND"]
      }
    ];

    function render() {
      var p = pathInput.value || "/";
      var h = hostInput.value || "";
      if (methodEl) methodEl.textContent = curMethod;
      var matched = null;
      var evalOps = 0;

      tableEl.innerHTML = "";
      ROUTES.forEach(function (r) {
        var hit = r.test(curMethod, h, p, curHeader);
        evalOps += r.mode === "fast" ? 1 : r.opcodes.length;
        if (hit && (!matched || r.priority > matched.priority)) matched = r;
        var row = el("div", "k-lab-p8-row" + (hit ? " is-hit" : ""));
        row.innerHTML =
          '<span class="k-lab-p8-prio">P' + r.priority + '</span>' +
          '<code class="k-lab-p8-rule">' + r.name + ' · ' + r.rule + '</code>' +
          '<span class="k-lab-badge ' + (hit ? "is-ok" : "is-muted") + '">' +
          (hit ? (r.mode === "fast" ? "O(1) HIT → " : "RPN HIT → ") + r.service : (zh ? "未命中" : "SKIP")) +
          "</span>";
        tableEl.appendChild(row);
      });

      if (matched) {
        stageEl.innerHTML =
          '<div class="k-lab-reg-box"><strong>' + (zh ? "命中路由：" : "Matched Route: ") + matched.name +
          ' → <code>' + matched.service + '</code></strong> · ' +
          '<span class="k-lab-badge is-ok">' + (matched.mode === "fast" ? "O(1) Fast-Path" : "Flat RPN Bytecode") + '</span>' +
          '<div class="k-lab-opcodes">' + matched.opcodes.map(function (op) { return '<code>' + op + '</code>'; }).join(" → ") + '</div></div>';
        statEl.textContent = (matched.mode === "fast" ? "Fast-Path O(1)" : "RPN VM (" + matched.opcodes.length + " ops)") + " · 0 allocs";
      } else {
        stageEl.innerHTML =
          '<div class="k-lab-reg-box"><strong>404 Not Found</strong> · ' +
          '<span class="k-lab-badge is-warn">' + (zh ? "无匹配路由" : "No route matched") + "</span></div>";
        statEl.textContent = "404 Miss · " + evalOps + " checks · 0 allocs";
      }
    }

    var PRESET_DATA = {
      api_v1: { m: "POST", p: "/v1/chat/completions", h: "api.kense.ai", hdr: "" },
      grpc: { m: "POST", p: "/grpc.Echo/Call", h: "grpc.kense.ai", hdr: "" },
      admin: { m: "GET", p: "/admin/keys", h: "admin.kense.ai", hdr: "ops" },
      miss: { m: "DELETE", p: "/unknown", h: "edge.kense.ai", hdr: "" }
    };

    presets.forEach(function (btn) {
      btn.addEventListener("click", function () {
        presets.forEach(function (b) { b.classList.toggle("is-primary", b === btn); });
        var d = PRESET_DATA[btn.getAttribute("data-rv-preset")] || PRESET_DATA.api_v1;
        curMethod = d.m;
        pathInput.value = d.p;
        hostInput.value = d.h;
        curHeader = d.hdr;
        render();
      });
    });

    pathInput.addEventListener("input", render);
    hostInput.addEventListener("input", render);
    render();
  }

  /* =========================================================================
   * 2. HTTP/1.1 Anti-Smuggling Framing Guard (http1_framing_is_safe)
   * ========================================================================= */
  function initHttp1Smuggling(root) {
    var zh = root.getAttribute("data-lang") === "zh";
    var wireEl = root.querySelector("[data-sm-wire]");
    var checksEl = root.querySelector("[data-sm-checks]");
    var logEl = root.querySelector("[data-sm-log]");
    var statEl = root.querySelector("[data-sm-stat]");
    var btns = root.querySelectorAll("[data-sm-case]");
    if (!wireEl || !checksEl || !logEl) return;

    var CASES = {
      clean: {
        wire: "POST /v1/chat/completions HTTP/1.1\nHost: api.kense.ai\nContent-Length: 42\nContent-Type: application/json\n\n{\"model\":\"kense-70b\",\"messages\":[]}",
        safe: true,
        checks: [
          { k: "has_te && has_cl == false", ok: true },
          { k: "cl_conflict == false (cl_count=1)", ok: true },
          { k: "te_valid_chunked == true", ok: true },
          { k: "obs_fold_rejected == true", ok: true }
        ],
        zhMsg: "✓ 通过 http1_framing_is_safe() 守卫：唯一合法 Content-Length=42，允许进入 O(1) 路由与 16-Shard 连接池复用。",
        enMsg: "✓ Passed http1_framing_is_safe(): single valid Content-Length=42; eligible for O(1) routing & 16-shard keep-alive reuse.",
        stat: "200 Safe · RFC 9112 ✓"
      },
      te_cl: {
        wire: "POST /v1/orders HTTP/1.1\nHost: api.kense.ai\nTransfer-Encoding: chunked\nContent-Length: 4\n\n0\r\n\r\nGET /admin HTTP/1.1",
        safe: false,
        checks: [
          { k: "has_te && has_cl == false", ok: false },
          { k: "cl_conflict == false", ok: true },
          { k: "te_valid_chunked == true", ok: true },
          { k: "obs_fold_rejected == true", ok: true }
        ],
        zhMsg: "✗ 立即拦截 HTTP 400 Bad Request 并关闭连接：同时存在 Transfer-Encoding 与 Content-Length（经典 CL.TE/TE.CL 走私）。",
        enMsg: "✗ Rejected 400 Bad Request + immediate connection close: simultaneous Transfer-Encoding & Content-Length (RFC 9112 §6.3).",
        stat: "400 Blocked · TE+CL Smuggle"
      },
      dual_cl: {
        wire: "POST /v1/transfer HTTP/1.1\nHost: pay.kense.ai\nContent-Length: 18\nContent-Length: 64\n\n{\"amount\":1000}",
        safe: false,
        checks: [
          { k: "has_te && has_cl == false", ok: true },
          { k: "cl_conflict == false (18 != 64)", ok: false },
          { k: "te_valid_chunked == true", ok: true },
          { k: "obs_fold_rejected == true", ok: true }
        ],
        zhMsg: "✗ 立即拦截 HTTP 400 Bad Request：检测到多个数值冲突的 Content-Length 头（18 vs 64），杜绝双 CL 走私。",
        enMsg: "✗ Rejected 400 Bad Request: conflicting duplicate Content-Length headers (18 vs 64).",
        stat: "400 Blocked · Dual CL"
      },
      chunk_order: {
        wire: "POST /v1/stream HTTP/1.1\nHost: api.kense.ai\nTransfer-Encoding: chunked, gzip\n\n5\r\nhello\r\n0\r\n\r\n",
        safe: false,
        checks: [
          { k: "has_te && has_cl == false", ok: true },
          { k: "cl_conflict == false", ok: true },
          { k: "te_final_is_chunked == true", ok: false },
          { k: "obs_fold_rejected == true", ok: true }
        ],
        zhMsg: "✗ 立即拦截 HTTP 400 Bad Request：Transfer-Encoding 链中 chunked 不是最终编码（违反 RFC 9112 §6.1）。",
        enMsg: "✗ Rejected 400 Bad Request: chunked is not the final Transfer-Encoding (RFC 9112 §6.1).",
        stat: "400 Blocked · Bad TE Chain"
      },
      obs_fold: {
        wire: "GET /v1/keys HTTP/1.1\nHost: api.kense.ai\nX-Forwarded-For: 10.0.0.1\n  , 127.0.0.1\n\n",
        safe: false,
        checks: [
          { k: "has_te && has_cl == false", ok: true },
          { k: "cl_conflict == false", ok: true },
          { k: "te_valid_chunked == true", ok: true },
          { k: "obs_fold_rejected == true", ok: false }
        ],
        zhMsg: "✗ 立即拦截 HTTP 400 Bad Request：检测到 RFC 9112 已废弃的 obs-fold 续行空白头，直接阻断头注入。",
        enMsg: "✗ Rejected 400 Bad Request: obsolete line-folding (obs-fold) header rejected fail-closed.",
        stat: "400 Blocked · obs-fold"
      }
    };

    function render(key) {
      var c = CASES[key] || CASES.clean;
      wireEl.textContent = c.wire;
      checksEl.innerHTML = c.checks.map(function (it) {
        return '<span class="k-lab-inv ' + (it.ok ? "is-ok" : "is-bad") + '">' + (it.ok ? "✓ " : "✗ ") + it.k + "</span>";
      }).join("");
      logEl.innerHTML = '<div class="' + (c.safe ? "is-ok" : "is-bad") + '">' + (zh ? c.zhMsg : c.enMsg) + "</div>";
      if (statEl) statEl.textContent = c.stat;
    }

    btns.forEach(function (b) {
      b.addEventListener("click", function () {
        btns.forEach(function (x) { x.classList.toggle("is-primary", x === b); });
        render(b.getAttribute("data-sm-case"));
      });
    });
    render("clean");
  }

  /* =========================================================================
   * 3. HTTP/2 Single-Write Coalescing & Flow Window (gateway/h2_relay.k)
   * ========================================================================= */
  function initH2Coalesce(root) {
    var zh = root.getAttribute("data-lang") === "zh";
    var winEl = root.querySelector("[data-h2-windows]");
    var frameEl = root.querySelector("[data-h2-frames]");
    var logEl = root.querySelector("[data-h2-log]");
    var statEl = root.querySelector("[data-h2-stat]");
    var modeBtns = root.querySelectorAll("[data-h2-mode]");
    var sendBtn = root.querySelector("[data-h2-send]");
    var resetBtn = root.querySelector("[data-h2-reset]");
    if (!winEl || !frameEl || !logEl) return;

    var mode = "coalesced";
    var connWin = 65535;
    var streamId = 1;
    var syscalls = 0;
    var replies = 0;

    function render(lastLog) {
      winEl.innerHTML =
        '<div class="k-lab-core is-active"><div class="k-lab-core-top"><strong>Conn Window</strong><span class="k-lab-mesi is-m">RFC 9113</span></div><div class="k-lab-core-val"><code>' + connWin + ' B</code></div></div>' +
        '<div class="k-lab-core"><div class="k-lab-core-top"><strong>Active Stream</strong><span class="k-lab-mesi is-e">EdgeLocalH2</span></div><div class="k-lab-core-val"><code>stream_id = ' + streamId + '</code></div></div>' +
        '<div class="k-lab-core"><div class="k-lab-core-top"><strong>TLS Write Syscalls</strong><span class="k-lab-mesi ' + (mode === "coalesced" ? "is-m" : "is-i") + '">' + (mode === "coalesced" ? "1× / reply" : "3× / reply") + '</span></div><div class="k-lab-core-val"><code>total = ' + syscalls + '</code></div></div>' +
        '<div class="k-lab-core"><div class="k-lab-core-top"><strong>Replies Sent</strong><span class="k-lab-mesi is-e">64-Stream</span></div><div class="k-lab-core-val"><code>count = ' + replies + '</code></div></div>';

      if (mode === "coalesced") {
        frameEl.innerHTML =
          '<div class="k-lab-cline is-hit"><div class="k-lab-cline-hdr"><span><strong>Single TLS Record / writev</strong> · <code>h2_coalesce_frame()</code></span><span class="k-lab-badge is-ok">1 syscall</span></div>' +
          '<div class="k-lab-cslots"><span class="k-bbb-cell k-lab-slot is-sp">HEADERS(200)</span><span class="k-bbb-cell k-lab-slot is-h">DATA(4096 B)</span><span class="k-bbb-cell k-lab-slot is-sp">TRAILERS(ES)</span></div></div>';
      } else {
        frameEl.innerHTML =
          '<div class="k-lab-cline is-rfo"><div class="k-lab-cline-hdr"><span><strong>Split Writes (Naive)</strong> · 3 separate TLS records & syscalls</span><span class="k-lab-badge is-warn">3 syscalls</span></div>' +
          '<div class="k-lab-cslots"><span class="k-bbb-cell k-lab-slot is-h">write #1 HEADERS</span><span class="k-bbb-cell k-lab-slot is-e">write #2 DATA</span><span class="k-bbb-cell k-lab-slot is-h">write #3 TRAILERS</span></div></div>';
      }

      logEl.textContent = lastLog || (zh
        ? "点击「发送 gRPC/H2 响应」观察单次写入合并与窗口自动补充（WINDOW_UPDATE）。"
        : "Click Send H2/gRPC Reply to compare single-write coalescing & automatic WINDOW_UPDATE replenishment.");
      if (statEl) statEl.textContent = "Syscalls: " + syscalls + " · Win: " + connWin + " B";
    }

    modeBtns.forEach(function (b) {
      b.addEventListener("click", function () {
        mode = b.getAttribute("data-h2-mode") || "coalesced";
        modeBtns.forEach(function (x) { x.classList.toggle("is-primary", x === b); });
        render();
      });
    });

    if (sendBtn) {
      sendBtn.addEventListener("click", function () {
        var payload = 4096;
        var addCalls = mode === "coalesced" ? 1 : 3;
        syscalls += addCalls;
        replies += 1;
        connWin -= payload;
        var msg;
        if (connWin < 16384) {
          connWin += 49152;
          msg = zh
            ? "Stream #" + streamId + " 发送 4096 B（" + addCalls + " 次写）→ 触发 WINDOW_UPDATE (+49,152 B)，窗口恢复至 " + connWin + " B。"
            : "Stream #" + streamId + " sent 4096 B (" + addCalls + " write) → triggered WINDOW_UPDATE (+49,152 B), window = " + connWin + " B.";
        } else {
          msg = zh
            ? "Stream #" + streamId + " 发送 HEADERS+DATA(4096B)+TRAILERS，耗时 " + addCalls + " 次 TLS 写入。"
            : "Stream #" + streamId + " flushed HEADERS+DATA(4096B)+TRAILERS in " + addCalls + " TLS write(s).";
        }
        streamId += 2;
        render(msg);
      });
    }

    if (resetBtn) {
      resetBtn.addEventListener("click", function () {
        connWin = 65535;
        streamId = 1;
        syscalls = 0;
        replies = 0;
        render();
      });
    }
    render();
  }

  /* =========================================================================
   * 4. L4 4-Worker Balanced Tunnel Spill & 128 KiB Splice (edge_tunnel.k)
   * ========================================================================= */
  function initTunnelBatch(root) {
    var zh = root.getAttribute("data-lang") === "zh";
    var wEl = root.querySelector("[data-tb-workers]");
    var pEl = root.querySelector("[data-tb-pipes]");
    var logEl = root.querySelector("[data-tb-log]");
    var statEl = root.querySelector("[data-tb-stat]");
    var addBtns = root.querySelectorAll("[data-tb-add]");
    var bulkBtn = root.querySelector("[data-tb-bulk]");
    var resetBtn = root.querySelector("[data-tb-reset]");
    if (!wEl || !pEl || !logEl) return;

    var PRIMARY_CAP = 48;
    var loads = [0, 0, 0, 0];
    var spliceActive = false;

    function dispatch(count) {
      var spilled = 0;
      for (var i = 0; i < count; i++) {
        var primary = i % 2; // parity pinning for L1 locality
        if (loads[primary] < PRIMARY_CAP) {
          loads[primary] += 1;
        } else {
          // Spill to least-loaded worker across all 4 cores
          var minIdx = 0;
          for (var w = 1; w < 4; w++) {
            if (loads[w] < loads[minIdx]) minIdx = w;
          }
          loads[minIdx] += 1;
          spilled += 1;
        }
      }
      var total = loads[0] + loads[1] + loads[2] + loads[3];
      render(zh
        ? "新增 " + count + " 条连接（总计 " + total + "）：" + (spilled ? spilled + " 条超过 primary_cap=48，已均衡溢出至 4 核最小负载 Worker。" : "全部命中奇偶绑核 L1 热路径。")
        : "Accepted " + count + " flows (total " + total + "): " + (spilled ? spilled + " spilled past primary_cap=48 to least-loaded workers." : "all pinned on parity primary cores (L1-hot)."));
    }

    function render(msg) {
      var total = loads[0] + loads[1] + loads[2] + loads[3];
      wEl.innerHTML = loads.map(function (n, idx) {
        var isSpill = idx >= 2;
        var hot = n > 0;
        return (
          '<div class="k-lab-core' + (hot ? " is-active" : "") + '">' +
          '<div class="k-lab-core-top"><strong>Worker ' + idx + '</strong>' +
          '<span class="k-lab-mesi ' + (isSpill ? "is-e" : "is-m") + '">' + (isSpill ? "SPILL" : "PRIMARY") + '</span></div>' +
          '<div class="k-lab-core-val"><code>flows = ' + n + (isSpill ? "" : " / 48") + '</code></div></div>'
        );
      }).join("");

      pEl.innerHTML =
        '<div class="k-lab-cline ' + (spliceActive ? "is-hit" : "") + '">' +
        '<div class="k-lab-cline-hdr"><span><strong>Data Path</strong> · ' +
        (spliceActive ? "128 KiB Zero-Copy Linux splice(2) Pipe (tcp-large 2.41× Traefik)" : "Reply-First Fast-Path Batcher (tcp64 432k ops/s · ws64 428k ops/s)") +
        '</span><span class="k-lab-badge is-ok">' + (spliceActive ? "SPLICE 128 KiB" : "L1 BATCH") + '</span></div></div>';

      logEl.textContent = msg || (zh
        ? "点击 +16 / +64 连接观察 primary_cap=48 溢出策略，或切换 128 KiB 大流零拷贝 splice 模式。"
        : "Add +16 / +64 flows to observe primary_cap=48 balanced spill, or trigger 128 KiB zero-copy Linux splice.");
      if (statEl) statEl.textContent = "Flows: " + total + " · Mode: " + (spliceActive ? "128 KiB Splice" : "L1 Fast-Path");
    }

    addBtns.forEach(function (b) {
      b.addEventListener("click", function () {
        dispatch(parseInt(b.getAttribute("data-tb-add"), 10) || 16);
      });
    });
    if (bulkBtn) {
      bulkBtn.addEventListener("click", function () {
        spliceActive = !spliceActive;
        bulkBtn.classList.toggle("is-primary", spliceActive);
        render(spliceActive
          ? (zh ? "大流阈值命中：内核管道切换为 128 KiB 零拷贝 splice(2)，无用户态拷贝（tcp-large 2.41× Traefik）。" : "Bulk threshold hit: switched to 128 KiB zero-copy Linux splice(2) pipe (tcp-large 2.41× Traefik).")
          : (zh ? "切回小包回复优先批处理模式（tcp64 P99 518.7 µs）。" : "Returned to reply-first small-packet batching (tcp64 P99 518.7 µs)."));
      });
    }
    if (resetBtn) {
      resetBtn.addEventListener("click", function () {
        loads = [0, 0, 0, 0];
        spliceActive = false;
        if (bulkBtn) bulkBtn.classList.remove("is-primary");
        render();
      });
    }
    render();
  }

  /* =========================================================================
   * 5. k verify --cross-check 3-Phase Proof Gate (domain/verified_kernel.k)
   * ========================================================================= */
  function initKVerifyGate(root) {
    var zh = root.getAttribute("data-lang") === "zh";
    var codeEl = root.querySelector("[data-kv-code]");
    var phasesEl = root.querySelector("[data-kv-phases]");
    var logEl = root.querySelector("[data-kv-log]");
    var statEl = root.querySelector("[data-kv-stat]");
    var caseBtns = root.querySelectorAll("[data-kv-case]");
    var runBtn = root.querySelector("[data-kv-run]");
    if (!codeEl || !phasesEl || !logEl) return;

    var cur = "valid";
    var CASES = {
      valid: {
        code: "checkfree nowrap fn h2_window_deduct(win: i64, n: i64) -> i64\n  requires win >= 0 && n >= 0 && n <= win\n  ensures result == win - n && result >= 0\n{\n  return win - n;\n}",
        phases: [
          { id: "P1 K_WITNESS", ok: true, desc: "SAT (win=65535, n=4096)" },
          { id: "P2 K_MUTANT", ok: true, desc: "Killed (win + n refuted)" },
          { id: "P3 K_PROOF", ok: true, desc: "PROVED (builtin=Z3, 0 disagreements)" }
        ],
        zhLog: "✓ 74/74 内核函数双求解器一致通过：写入 kfik.verify.lock 冻结哈希与 kfik.cert.json 离线证书，并导出 68 函数 C11 BMC 线束。",
        enLog: "✓ 74/74 kernel contracts proved by builtin + Z3 (disagreements=0): frozen in kfik.verify.lock, signed into kfik.cert.json & emitted to kfik_bmc.c.",
        stat: "PROVED · builtin == Z3 ✓"
      },
      vacuous: {
        code: "checkfree fn bad_pre(x: i64) -> i64\n  requires x > 10 && x < 5   // unsatisfiable!\n  ensures result == 999999\n{ return x; }",
        phases: [
          { id: "P1 K_WITNESS", ok: false, desc: "UNSAT — Vacuous precondition!" },
          { id: "P2 K_MUTANT", ok: false, desc: "Aborted" },
          { id: "P3 K_PROOF", ok: false, desc: "Blocked by Gate" }
        ],
        zhLog: "✗ 阶段 1 拦截：前提 x > 10 && x < 5 不可满足（空真规约），门禁拒绝任何虚假通过。",
        enLog: "✗ Blocked at Phase 1: precondition x > 10 && x < 5 is UNSAT (vacuous contract rejected fail-closed).",
        stat: "FAILED · Vacuous Precond"
      },
      weak: {
        code: "checkfree fn weak_clamp(v: i64) -> i64\n  requires v >= 0\n  ensures result >= 0   // too weak: mutant return 0 passes!\n{ return v + 1; }",
        phases: [
          { id: "P1 K_WITNESS", ok: true, desc: "SAT (v=1)" },
          { id: "P2 K_MUTANT", ok: false, desc: "Mutant survived (weak_spec=1)!" },
          { id: "P3 K_PROOF", ok: false, desc: "Blocked by Gate" }
        ],
        zhLog: "✗ 阶段 2 拦截：植入变异体仍能满足后置条件（水契约），必须收紧 ensures 才能通过门禁。",
        enLog: "✗ Blocked at Phase 2: planted mutant survived ensures check (weak_spec=1); tighten postcondition.",
        stat: "FAILED · Weak-Spec"
      },
      overflow: {
        code: "nowrap fn h2_window_add(win: i64, inc: i64) -> i64\n  requires win >= 0 && inc > 0\n  ensures result > win\n{ return win + inc; }  // missing upper bound!",
        phases: [
          { id: "P1 K_WITNESS", ok: true, desc: "SAT (win=1, inc=1)" },
          { id: "P2 K_MUTANT", ok: true, desc: "Killed" },
          { id: "P3 K_PROOF", ok: false, desc: "CE: win=2147483647, inc=1 overflows!" }
        ],
        zhLog: "✗ 阶段 3 反例：当 win = 2^63-1 且 inc = 1 时发生 i64 有符号溢出；必须约束 win + inc <= 2147483647（RFC 9113 最大窗口）。",
        enLog: "✗ Counterexample at Phase 3: signed i64 overflow when win=INT64_MAX, inc=1; add RFC 9113 <= 2147483647 bound.",
        stat: "REFUTED · i64 Overflow CE"
      }
    };

    function render(showPhases) {
      var c = CASES[cur] || CASES.valid;
      codeEl.textContent = c.code;
      if (!showPhases) {
        phasesEl.innerHTML = c.phases.map(function (p) {
          return '<div class="k-lab-kv-phase"><strong>' + p.id + '</strong><span>' + (zh ? "待运行" : "Pending") + "</span></div>";
        }).join("");
        logEl.textContent = zh ? "点击「运行三阶段交叉验证」执行 builtin + Z3 门禁检查。" : "Click Run Cross-Check to execute builtin + Z3 3-phase verification.";
        if (statEl) statEl.textContent = "Ready · --cross-check";
        return;
      }
      phasesEl.innerHTML = c.phases.map(function (p) {
        return '<div class="k-lab-kv-phase ' + (p.ok ? "is-ok" : "is-bad") + '"><strong>' + (p.ok ? "✓ " : "✗ ") + p.id + '</strong><span>' + p.desc + "</span></div>";
      }).join("");
      logEl.innerHTML = '<div class="' + (cur === "valid" ? "is-ok" : "is-bad") + '">' + (zh ? c.zhLog : c.enLog) + "</div>";
      if (statEl) statEl.textContent = c.stat;
    }

    caseBtns.forEach(function (b) {
      b.addEventListener("click", function () {
        cur = b.getAttribute("data-kv-case") || "valid";
        caseBtns.forEach(function (x) { x.classList.toggle("is-primary", x === b); });
        render(true);
      });
    });
    if (runBtn) {
      runBtn.addEventListener("click", function () { render(true); });
    }
    render(true);
  }

  /* =========================================================================
   * 6. Control-Plane 3-Tier Budget & Delegation Narrowing (budgets.k)
   * ========================================================================= */
  function initBudgetDelegation(root) {
    var zh = root.getAttribute("data-lang") === "zh";
    var tiersEl = root.querySelector("[data-bd-tiers]");
    var invsEl = root.querySelector("[data-bd-invs]");
    var logEl = root.querySelector("[data-bd-log]");
    var statEl = root.querySelector("[data-bd-stat]");
    var btns = root.querySelectorAll("[data-bd-preset]");
    if (!tiersEl || !invsEl || !logEl) return;

    var SCENARIOS = {
      valid: {
        tiers: [
          { name: "Org Quota", val: "820k / 1,000k TPM", ok: true },
          { name: "Team Quota", val: "190k / 300k TPM", ok: true },
          { name: "Kense Key", val: "42k / 60k TPM", ok: true },
          { name: "Delegated Child", val: "models:[kense-70b] ⊆ parent", ok: true }
        ],
        invs: [
          { k: "budget_conserved(org >= team >= key)", ok: true },
          { k: "delegation_narrowed(child ⊆ parent)", ok: true },
          { k: "revocation_snapshot_fresh(age=4s <= 60s)", ok: true }
        ],
        zhLog: "✓ 放行 HTTP 200：预留 4,096 TPM 成功并签发短生命周期 Ed25519 服务凭证，事件写入哈希链审计日志。",
        enLog: "✓ Allowed 200 OK: reserved 4,096 TPM atomically, minted short-lived Ed25519 service token & appended hash-chained audit record.",
        stat: "200 Granted · Conservation ✓"
      },
      over_budget: {
        tiers: [
          { name: "Org Quota", val: "820k / 1,000k TPM", ok: true },
          { name: "Team Quota", val: "298k / 300k TPM", ok: true },
          { name: "Kense Key", val: "59k + 4k > 60k!", ok: false },
          { name: "Delegated Child", val: "models:[kense-70b]", ok: true }
        ],
        invs: [
          { k: "budget_conserved(key_used + req <= key_cap)", ok: false },
          { k: "delegation_narrowed(child ⊆ parent)", ok: true },
          { k: "revocation_snapshot_fresh", ok: true }
        ],
        zhLog: "✗ 拒绝 HTTP 429 Too Many Requests：密钥级 TPM 预留将超过上限，原子回滚三层预留计数器（零透支）。",
        enLog: "✗ Rejected 429 Too Many Requests: key-tier TPM reservation exceeds cap; all 3 tiers rolled back atomically.",
        stat: "429 Blocked · Budget Guard"
      },
      escalate: {
        tiers: [
          { name: "Org Quota", val: "500k / 1,000k TPM", ok: true },
          { name: "Team Quota", val: "120k / 300k TPM", ok: true },
          { name: "Parent Token", val: "ttl=300s · models:[70b]", ok: true },
          { name: "Child Request", val: "ttl=900s · models:[*]", ok: false }
        ],
        invs: [
          { k: "budget_conserved", ok: true },
          { k: "delegation_narrowed(ttl & scope ⊆ parent)", ok: false },
          { k: "revocation_snapshot_fresh", ok: true }
        ],
        zhLog: "✗ 拒绝 HTTP 403 Forbidden：子委托令牌企图延长 TTL（900s > 300s）并扩张模型范围，违反单调收窄不变量。",
        enLog: "✗ Rejected 403 Forbidden: child delegation attempted TTL extension (900s > 300s) & wildcard model scope escalation.",
        stat: "403 Blocked · Narrowing Guard"
      },
      revoked: {
        tiers: [
          { name: "Org Quota", val: "400k / 1,000k TPM", ok: true },
          { name: "Team Quota", val: "100k / 300k TPM", ok: true },
          { name: "Kense Key", val: "Argon2id Verified", ok: true },
          { name: "Revocation Epoch", val: "stale 185s > 60s!", ok: false }
        ],
        invs: [
          { k: "budget_conserved", ok: true },
          { k: "delegation_narrowed", ok: true },
          { k: "revocation_snapshot_fresh(age <= 60s)", ok: false }
        ],
        zhLog: "✗ 强制 Fail-Closed 拒绝 HTTP 503：本地吊销列表快照已超时（185s > 60s），绝不允许已吊销密钥借机绕过。",
        enLog: "✗ Fail-Closed 503 Service Unavailable: revocation freshness snapshot expired (185s > 60s); admission halted until resync.",
        stat: "503 Fail-Closed · Stale Revocation"
      }
    };

    function render(key) {
      var s = SCENARIOS[key] || SCENARIOS.valid;
      tiersEl.innerHTML = s.tiers.map(function (t) {
        return (
          '<div class="k-lab-core' + (t.ok ? "" : " is-inv") + '">' +
          '<div class="k-lab-core-top"><strong>' + t.name + '</strong>' +
          '<span class="k-lab-mesi ' + (t.ok ? "is-m" : "is-i") + '">' + (t.ok ? "OK" : "DENY") + '</span></div>' +
          '<div class="k-lab-core-val"><code>' + t.val + '</code></div></div>'
        );
      }).join("");
      invsEl.innerHTML = s.invs.map(function (it) {
        return '<span class="k-lab-inv ' + (it.ok ? "is-ok" : "is-bad") + '">' + (it.ok ? "✓ " : "✗ ") + it.k + "</span>";
      }).join("");
      logEl.innerHTML = '<div class="' + (key === "valid" ? "is-ok" : "is-bad") + '">' + (zh ? s.zhLog : s.enLog) + "</div>";
      if (statEl) statEl.textContent = s.stat;
    }

    btns.forEach(function (b) {
      b.addEventListener("click", function () {
        btns.forEach(function (x) { x.classList.toggle("is-primary", x === b); });
        render(b.getAttribute("data-bd-preset"));
      });
    });
    render("valid");
  }

  function boot() {
    document.querySelectorAll("[data-kfik-lab]").forEach(function (el) {
      var kind = el.getAttribute("data-kfik-lab");
      if (kind === "router_vm") initRouterVm(el);
      else if (kind === "http1_smuggling") initHttp1Smuggling(el);
      else if (kind === "h2_coalesce") initH2Coalesce(el);
      else if (kind === "tunnel_batch") initTunnelBatch(el);
      else if (kind === "k_verify_gate") initKVerifyGate(el);
      else if (kind === "budget_delegation") initBudgetDelegation(el);
    });
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", boot);
  } else {
    boot();
  }
})();
