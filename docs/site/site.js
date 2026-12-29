// K Language Flagship Website & Documentation — KUI Design & Interactive Studio
(function () {
  var SVG_NS = "http://www.w3.org/2000/svg";

  function getActiveLang() {
    return document.documentElement.getAttribute("data-lang") || "en";
  }

  function isZh() {
    return getActiveLang() === "zh";
  }

  function clamp01(v) {
    return v < 0 ? 0 : v > 1 ? 1 : v;
  }

  function easeOutCubic(t) {
    var u = 1 - clamp01(t);
    return 1 - u * u * u;
  }

  function easeOutQuart(t) {
    var u = 1 - clamp01(t);
    return 1 - u * u * u * u;
  }

  function easeInCubic(t) {
    var c = clamp01(t);
    return c * c * c;
  }

  function easeInOut(t) {
    var c = clamp01(t);
    return c * c * (3 - 2 * c);
  }

  function easeMove(t) {
    var c = clamp01(t);
    if (c < 0.38) {
      var u = c / 0.38;
      return 0.42 * u * u;
    }
    var v = 1 - (c - 0.38) / 0.62;
    return 1 - 0.58 * v * v * v;
  }

  function lerpU8(a, b, t) {
    return Math.max(0, Math.min(255, Math.round(a + (b - a) * t)));
  }

  // ---------- Sliding Capsule Pill Indicators ----------
  function syncPillBar(bar, animate) {
    if (!bar) return;
    var active = bar.querySelector('[aria-current="true"], [aria-pressed="true"]');
    if (!active) return;
    var br = bar.getBoundingClientRect();
    var ar = active.getBoundingClientRect();
    if (br.width <= 0 || ar.width <= 0) return;
    if (animate) bar.setAttribute("data-indicator-animate", "");
    bar.style.setProperty("--pill-x", (ar.left - br.left + bar.scrollLeft).toFixed(1) + "px");
    bar.style.setProperty("--pill-y", (ar.top - br.top).toFixed(1) + "px");
    bar.style.setProperty("--pill-w", ar.width.toFixed(1) + "px");
    bar.style.setProperty("--pill-h", ar.height.toFixed(1) + "px");
    bar.setAttribute("data-indicator-ready", "");
  }

  function syncAllPillBars(animate) {
    document.querySelectorAll("[data-k-pill-bar]").forEach(function (bar) {
      syncPillBar(bar, animate);
    });
  }

  // ---------- Locale, Theme & Accent ----------
  function applyLocale(lang) {
    document.documentElement.setAttribute("data-lang", lang);

    document.querySelectorAll("[data-en][data-zh]").forEach(function (el) {
      if (el.hasAttribute("data-copied")) return;
      el.textContent = lang === "zh" ? el.getAttribute("data-zh") : el.getAttribute("data-en");
    });

    document.querySelectorAll("[data-en-href][data-zh-href]").forEach(function (el) {
      el.setAttribute("href", lang === "zh" ? el.getAttribute("data-zh-href") : el.getAttribute("data-en-href"));
    });

    document.querySelectorAll("[data-en-title][data-zh-title]").forEach(function (el) {
      var ttl = lang === "zh" ? el.getAttribute("data-zh-title") : el.getAttribute("data-en-title");
      el.setAttribute("title", ttl);
      el.setAttribute("aria-label", ttl);
    });

    document.querySelectorAll("[data-en-placeholder][data-zh-placeholder]").forEach(function (el) {
      el.setAttribute("placeholder", lang === "zh" ? el.getAttribute("data-zh-placeholder") : el.getAttribute("data-en-placeholder"));
    });

    document.querySelectorAll(".lang-option").forEach(function (opt) {
      opt.setAttribute("aria-checked", opt.getAttribute("data-lang-val") === lang ? "true" : "false");
    });

    requestAnimationFrame(function () { syncAllPillBars(false); });
  }

  function themedDiagramUrl(url) {
    if (!url || url.indexOf("diagrams/svg/") === -1) return url;
    var clean = url.replace(/diagrams\/svg\/(zh\/)?dark\//, "diagrams/svg/$1");
    var dark = document.documentElement.getAttribute("data-theme") === "dark";
    if (!dark) return clean;
    return clean.replace(/diagrams\/svg\/(zh\/)?([^/?#]+\.svg)/, "diagrams/svg/$1dark/$2");
  }

  function syncThemeDiagrams() {
    var atlasImg = document.getElementById("k-atlas-img");
    var atlasSvg = document.getElementById("k-atlas-svg-link");
    if (atlasImg && atlasImg.getAttribute("src")) {
      var nextAtlas = themedDiagramUrl(atlasImg.getAttribute("src"));
      atlasImg.setAttribute("src", nextAtlas);
      if (atlasSvg) atlasSvg.setAttribute("href", nextAtlas);
    }
    var lbImg = document.getElementById("k-lightbox-img");
    var lbOpen = document.getElementById("k-lightbox-open");
    if (lbImg && lbImg.getAttribute("src")) {
      var nextLb = themedDiagramUrl(lbImg.getAttribute("src"));
      lbImg.setAttribute("src", nextLb);
      if (lbOpen && lbOpen.getAttribute("href") && lbOpen.getAttribute("href") !== "#") {
        lbOpen.setAttribute("href", themedDiagramUrl(lbOpen.getAttribute("href")));
      }
    }
    document.querySelectorAll('.doc-body img[src*="diagrams/svg/"]').forEach(function (img) {
      var cur = img.getAttribute("src");
      if (cur) img.setAttribute("src", themedDiagramUrl(cur));
      var parentA = img.closest('a[href*="diagrams/svg/"]');
      if (parentA) {
        parentA.setAttribute("href", themedDiagramUrl(parentA.getAttribute("href")));
      }
    });
  }

  function isReducedMotion() {
    return !!(window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches);
  }

  // ---------- KUI Reversible Frozen-Viewport Theme Wipe (theme.rs + surface.rs 1:1) ----------
  function initTheme() {
    var rootEl = document.documentElement;
    var wipeState = null;
    var pressState = null;
    var epochCounter = 0;
    syncThemeDiagrams();

    function isDarkNow() {
      return rootEl.getAttribute("data-theme") === "dark";
    }
    function themeIntent() {
      return wipeState ? wipeState.intent : isDarkNow();
    }
    function themeName(dark) {
      return dark ? "dark" : "light";
    }
    function applyThemeAttr(dark) {
      rootEl.setAttribute("data-theme", themeName(dark));
      syncThemeDiagrams();
    }
    function showIconIntent(dark) {
      rootEl.setAttribute("data-kui-theme-intent", themeName(dark));
    }
    function releaseWipe() {
      if (wipeState) {
        if (wipeState.layer && wipeState.layer.parentNode) wipeState.layer.remove();
        wipeState.animations.forEach(function (a) { try { a.cancel(); } catch (e) {} });
        wipeState = null;
      }
      rootEl.removeAttribute("data-kui-theme-intent");
      rootEl.removeAttribute("data-kui-theme-transition");
    }

    function openingMaskPath(el) {
      var r = el.getBoundingClientRect();
      var st = window.getComputedStyle(el);
      var radii = [
        "border-top-left-radius",
        "border-top-right-radius",
        "border-bottom-right-radius",
        "border-bottom-left-radius"
      ].map(function (k) {
        var v = parseFloat(st.getPropertyValue(k)) || 0;
        return Math.max(0, Math.min(v, Math.min(r.width, r.height) / 2));
      });
      var tl = radii[0], tr = radii[1], br = radii[2], bl = radii[3];
      var l = r.left, t = r.top, rt = r.left + r.width, b = r.top + r.height;
      return '<path fill="black" d="M' + (l + tl) + " " + t + "H" + (rt - tr) +
        "Q" + rt + " " + t + " " + rt + " " + (t + tr) +
        "V" + (b - br) + "Q" + rt + " " + b + " " + (rt - br) + " " + b +
        "H" + (l + bl) + "Q" + l + " " + b + " " + l + " " + (b - bl) +
        "V" + (t + tl) + "Q" + l + " " + t + " " + (l + tl) + " " + t + 'Z"/>';
    }

    function cloneSurfaceNode(src, scrolls) {
      if (src.nodeType === 3) return src.cloneNode(false);
      if (src.nodeType !== 1) return null;
      var tag = src.tagName;
      if (tag === "SCRIPT" || tag === "STYLE" || tag === "LINK" || tag === "TEMPLATE" || tag === "IFRAME" || src.hasAttribute("data-kui-surface")) {
        return null;
      }
      var copy = src.cloneNode(false);
      copy.removeAttribute("id");
      copy.removeAttribute("autofocus");
      if (tag === "INPUT") {
        copy.value = src.value;
        copy.checked = src.checked;
      } else if (tag === "CANVAS") {
        try {
          var ctx = copy.getContext("2d");
          if (ctx) ctx.drawImage(src, 0, 0);
        } catch (e) {}
      }
      if (src.scrollTop !== 0 || src.scrollLeft !== 0) {
        scrolls.push([copy, src.scrollLeft, src.scrollTop]);
      }
      if (!src.hasAttribute("hidden")) {
        var closedDetails = tag === "DETAILS" && !src.hasAttribute("open");
        for (var ch = src.firstChild; ch; ch = ch.nextSibling) {
          if (closedDetails && ch.nodeName !== "SUMMARY") continue;
          var clonedChild = cloneSurfaceNode(ch, scrolls);
          if (clonedChild) copy.appendChild(clonedChild);
        }
      }
      return copy;
    }

    function freezeOutgoingSurface(fromTheme, triggerEl) {
      if (!document.body || typeof document.body.animate !== "function") return null;
      var layer = document.createElement("div");
      layer.setAttribute("data-kui-surface", fromTheme);
      layer.setAttribute("data-kui-frozen", fromTheme);
      layer.setAttribute("inert", "");
      layer.setAttribute("aria-hidden", "true");
      var vp = document.createElement("div");
      vp.className = "kui-frozen-viewport";
      var scrolls = [];
      var children = document.body.children;
      for (var i = 0; i < children.length; i++) {
        var node = cloneSurfaceNode(children[i], scrolls);
        if (node) vp.appendChild(node);
      }
      if (triggerEl) {
        var h = window.innerHeight || 1;
        var w = rootEl.clientWidth || window.innerWidth || 1;
        var svg = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ' + w + " " + h + '">' +
          '<mask id="cuts"><rect width="100%" height="100%" fill="white"/>' + openingMaskPath(triggerEl) + '</mask>' +
          '<rect width="100%" height="100%" fill="white" mask="url(#cuts)"/></svg>';
        vp.style.maskImage = 'url("data:image/svg+xml,' + encodeURIComponent(svg) + '")';
        vp.style.webkitMaskImage = vp.style.maskImage;
      }
      layer.appendChild(vp);
      document.body.appendChild(layer);
      vp.scrollTo(window.scrollX || 0, window.scrollY || 0);
      scrolls.forEach(function (item) {
        item[0].scrollLeft = item[1];
        item[0].scrollTop = item[2];
      });
      var opts = { duration: 380, easing: "cubic-bezier(.22,1,.36,1)", fill: "both" };
      var a1 = layer.animate({ transform: ["translateX(0%)", "translateX(100%)"] }, opts);
      var a2 = vp.animate({ transform: ["translateX(0%)", "translateX(-100%)"] }, opts);
      return { layer: layer, animations: [a1, a2] };
    }

    function watchWipe(anim, ep, reversing, dark) {
      if (!anim || !anim.finished) { releaseWipe(); return; }
      anim.finished.then(function () {
        if (ep !== epochCounter) return;
        if (reversing) applyThemeAttr(dark);
        if (ep === epochCounter) releaseWipe();
      }).catch(function () {});
    }

    function moveToTheme(dark, triggerEl) {
      if (dark === themeIntent()) return;
      var ep = ++epochCounter;
      if (wipeState) {
        wipeState.intent = dark;
        var reversing = dark !== wipeState.to;
        wipeState.animations.forEach(function (a) {
          a.playbackRate = reversing ? -1 : 1;
          a.play();
        });
        showIconIntent(dark);
        if (!reversing && isDarkNow() !== dark) applyThemeAttr(dark);
        watchWipe(wipeState.animations[0], ep, reversing, dark);
        return;
      }
      if (isReducedMotion() || document.hidden || document.getElementById("kt-gpui-frame")) {
        applyThemeAttr(dark);
        return;
      }
      var frozen = freezeOutgoingSurface(themeName(!dark), triggerEl);
      if (!frozen) {
        applyThemeAttr(dark);
        return;
      }
      wipeState = { layer: frozen.layer, animations: frozen.animations, to: dark, intent: dark };
      rootEl.setAttribute("data-kui-theme-transition", "playing");
      applyThemeAttr(dark);
      showIconIntent(dark);
      watchWipe(frozen.animations[0], ep, false, dark);
    }

    function chooseTheme(dark, triggerEl) {
      try {
        localStorage.setItem("theme", themeName(dark));
        localStorage.setItem("k-docs-theme", themeName(dark));
      } catch (e) {}
      moveToTheme(dark, triggerEl);
    }

    document.addEventListener("pointerdown", function (e) {
      if (!e.isPrimary || e.button !== 0) return;
      var btn = e.target.closest && e.target.closest("[data-theme-toggle]");
      if (!btn) return;
      try { btn.setPointerCapture(e.pointerId); } catch (err) {}
      var prior = themeIntent();
      chooseTheme(!prior, btn);
      pressState = { owner: btn, prior: prior, pointerId: e.pointerId };
    });

    ["pointerup", "lostpointercapture", "pointercancel"].forEach(function (evName) {
      document.addEventListener(evName, function (e) {
        if (!pressState || e.pointerId !== pressState.pointerId) return;
        var st = pressState;
        pressState = null;
        if (evName === "pointerup") {
          var r = st.owner.getBoundingClientRect();
          var inside = e.clientX >= r.left && e.clientX <= r.right && e.clientY >= r.top && e.clientY <= r.bottom;
          if (!inside) chooseTheme(st.prior, st.owner);
        } else if (evName === "pointercancel") {
          chooseTheme(st.prior, st.owner);
        }
      });
    });

    document.addEventListener("click", function (e) {
      var btn = e.target.closest && e.target.closest("[data-theme-toggle]");
      if (!btn) return;
      if (e.detail === 0) {
        chooseTheme(!themeIntent(), btn);
      }
    });
  }

  // ---------- KUI Accent Presets + Custom 2D HSV Editor + Language Menu (accent.rs + shell.rs 1:1) ----------
  var KUI_PRESETS = [
    ["neutral", 0x000000, 0xffffff],
    ["blue", 0x245bc4, 0x8bb4ff],
    ["violet", 0x7142b6, 0xbc9cff],
    ["teal", 0x08776d, 0x68d4c4],
    ["rose", 0xb93c67, 0xff94b3],
    ["amber", 0x955a08, 0xf4be69]
  ];

  function parseHexRgb(val) {
    if (!val) return null;
    var d = val.trim().replace(/^#/, "");
    if (!/^[0-9a-fA-F]+$/.test(d)) return null;
    var n = parseInt(d, 16);
    if (d.length === 3) return ((n & 0xf00) * 0x1100) | ((n & 0xf0) * 0x110) | ((n & 0xf) * 0x11);
    if (d.length === 6) return n;
    return null;
  }
  function rgbToHex(rgb) {
    return "#" + ("000000" + (rgb >>> 0).toString(16)).slice(-6);
  }
  function contrastInk(rgb) {
    var chans = [(rgb >> 16) & 255, (rgb >> 8) & 255, rgb & 255].map(function (v) {
      var c = v / 255;
      return c <= 0.04045 ? c / 12.92 : Math.pow((c + 0.055) / 1.055, 2.4);
    });
    return (chans[0] * 0.2126 + chans[1] * 0.7152 + chans[2] * 0.0722) > 0.179129 ? "#000000" : "#ffffff";
  }
  function rgbToHsv(rgb, fallbackH) {
    var r = ((rgb >> 16) & 255) / 255, g = ((rgb >> 8) & 255) / 255, b = (rgb & 255) / 255;
    var v = Math.max(r, g, b), d = v - Math.min(r, g, b);
    var h = fallbackH || 0;
    if (d !== 0) {
      var sec = v === r ? (g - b) / d : (v === g ? 2 + (b - r) / d : 4 + (r - g) / d);
      h = ((sec * 60) % 360 + 360) % 360;
    }
    return { h: h, s: v === 0 ? 0 : d / v, v: v };
  }
  function hsvToRgb(hsv) {
    var c = hsv.s * hsv.v;
    var sec = ((hsv.h % 360) + 360) % 360 / 60;
    var x = c * (1 - Math.abs((sec % 2) - 1));
    var idx = Math.floor(sec) % 6;
    var arr = idx === 0 ? [c, x, 0] : idx === 1 ? [x, c, 0] : idx === 2 ? [0, c, x] :
              idx === 3 ? [0, x, c] : idx === 4 ? [x, 0, c] : [c, 0, x];
    var m = hsv.v - c;
    return (Math.round((arr[0] + m) * 255) << 16) | (Math.round((arr[1] + m) * 255) << 8) | Math.round((arr[2] + m) * 255);
  }

  function closeShellMenus(restoreFocus, closeAccentEditorCb) {
    [["[data-accent-trigger]", "[data-accent-menu]"], ["[data-lang-trigger]", "[data-lang-menu]"]].forEach(function (pair) {
      var trig = document.querySelector(pair[0]);
      var menu = document.querySelector(pair[1]);
      if (!trig || trig.getAttribute("aria-expanded") !== "true") return;
      trig.setAttribute("aria-expanded", "false");
      if (restoreFocus) trig.focus();
      if (pair[1] === "[data-accent-menu]") {
        if (menu) menu.setAttribute("inert", "");
        if (closeAccentEditorCb) closeAccentEditorCb();
      } else if (menu) {
        menu.setAttribute("hidden", "");
      }
    });
  }

  function initAccent() {
    var rootEl = document.documentElement;
    var picker = document.querySelector("[data-accent-picker]");
    var trig = document.querySelector("[data-accent-trigger]");
    var menu = document.querySelector("[data-accent-menu]");
    if (!picker || !trig || !menu) return;

    var saved = "neutral";
    var customRgb = 0x245bc4;
    try {
      saved = localStorage.getItem("kui-accent") || localStorage.getItem("k-docs-accent") || rootEl.getAttribute("data-accent") || "neutral";
      var sc = localStorage.getItem("kui-custom-accent");
      var parsedCustom = parseHexRgb(sc) !== null ? parseHexRgb(sc) : parseHexRgb(saved);
      if (parsedCustom !== null) customRgb = parsedCustom;
    } catch (e) {}

    var state = { committed: saved, custom: customRgb, draft: null, animId: 0 };

    function endpointFor(val) {
      for (var i = 0; i < KUI_PRESETS.length; i++) {
        if (KUI_PRESETS[i][0] === val) return [KUI_PRESETS[i][1], KUI_PRESETS[i][2], val === "neutral" ? 0 : 16];
      }
      var rgb = parseHexRgb(val);
      return rgb !== null ? [rgb, rgb, 16] : null;
    }

    function applyAccentValue(val, animate) {
      var ep = endpointFor(val);
      if (!ep) return;
      var prevEp = endpointFor(rootEl.getAttribute("data-accent") || "neutral") || ep;
      rootEl.setAttribute("data-accent", val);
      var custom = parseHexRgb(val);
      if (custom !== null) {
        rootEl.style.setProperty("--custom-accent", rgbToHex(custom));
        rootEl.style.setProperty("--custom-ink", contrastInk(custom));
      } else {
        rootEl.style.removeProperty("--custom-accent");
        rootEl.style.removeProperty("--custom-ink");
      }
      var token = ++state.animId;
      if (!animate || isReducedMotion() || document.hidden || (prevEp[0] === ep[0] && prevEp[1] === ep[1])) {
        ["--accent-light", "--accent-dark", "--ink-light", "--ink-dark", "--accent-wash"].forEach(function (k) {
          rootEl.style.removeProperty(k);
        });
        return;
      }
      var start = performance.now();
      function frame(now) {
        if (token !== state.animId) return;
        var t = Math.min(1, (now - start) / 180);
        var e = 1 - Math.pow(1 - t, 3);
        if (t >= 1) {
          ["--accent-light", "--accent-dark", "--ink-light", "--ink-dark", "--accent-wash"].forEach(function (k) {
            rootEl.style.removeProperty(k);
          });
          return;
        }
        var lRgb = (lerpU8((prevEp[0] >> 16) & 255, (ep[0] >> 16) & 255, e) << 16) |
                   (lerpU8((prevEp[0] >> 8) & 255, (ep[0] >> 8) & 255, e) << 8) |
                   lerpU8(prevEp[0] & 255, ep[0] & 255, e);
        var dRgb = (lerpU8((prevEp[1] >> 16) & 255, (ep[1] >> 16) & 255, e) << 16) |
                   (lerpU8((prevEp[1] >> 8) & 255, (ep[1] >> 8) & 255, e) << 8) |
                   lerpU8(prevEp[1] & 255, ep[1] & 255, e);
        rootEl.style.setProperty("--accent-light", rgbToHex(lRgb));
        rootEl.style.setProperty("--accent-dark", rgbToHex(dRgb));
        rootEl.style.setProperty("--ink-light", contrastInk(lRgb));
        rootEl.style.setProperty("--ink-dark", contrastInk(dRgb));
        rootEl.style.setProperty("--accent-wash", (prevEp[2] + (ep[2] - prevEp[2]) * e).toFixed(1) + "%");
        requestAnimationFrame(frame);
      }
      requestAnimationFrame(frame);
    }

    function markSelected() {
      var which = state.committed.charAt(0) === "#" ? "custom" : state.committed;
      var sw = document.querySelector("[data-custom-swatch]");
      if (sw) sw.style.setProperty("--saved-custom", rgbToHex(state.custom));
      document.querySelectorAll("[data-accent-value]").forEach(function (el) {
        var sel = el.getAttribute("data-accent-value") === which;
        el.setAttribute("aria-checked", sel ? "true" : "false");
      });
    }

    function commitAccent(val) {
      if (!endpointFor(val)) return;
      state.committed = val;
      var parsed = parseHexRgb(val);
      if (parsed !== null) {
        state.custom = parsed;
        try { localStorage.setItem("kui-custom-accent", val); } catch (e) {}
      }
      try {
        localStorage.setItem("kui-accent", val);
        localStorage.setItem("k-docs-accent", val);
      } catch (e) {}
      applyAccentValue(val, true);
      markSelected();
    }

    function setHexValid(ok) {
      var inp = document.querySelector("[data-hex-input]");
      var err = document.querySelector("[data-hex-error]");
      var app = document.querySelector("[data-custom-apply]");
      if (inp) inp.setAttribute("aria-invalid", ok ? "false" : "true");
      if (err) { if (ok) err.setAttribute("hidden", ""); else err.removeAttribute("hidden"); }
      if (app) { if (ok) app.removeAttribute("disabled"); else app.setAttribute("disabled", ""); }
    }

    function renderEditor(hsv, keepInput) {
      var panel = document.querySelector("[data-custom-accent-editor]");
      if (!panel) return;
      state.draft = hsv;
      var hexVal = rgbToHex(hsvToRgb(hsv));
      panel.style.setProperty("--hue", String(hsv.h));
      panel.style.setProperty("--saturation", (100 * hsv.s) + "%");
      panel.style.setProperty("--top", (100 * (1 - hsv.v)) + "%");
      panel.style.setProperty("--draft", hexVal);
      var hexInp = document.querySelector("[data-hex-input]");
      if (!keepInput && hexInp) hexInp.value = hexVal.toUpperCase();
      [["hue", hsv.h, "°"], ["saturation", 100 * hsv.s, "%"], ["brightness", 100 * hsv.v, "%"]].forEach(function (row) {
        var n = String(Math.round(row[1]));
        var rInp = document.querySelector("[data-" + row[0] + "]");
        var rTxt = document.querySelector("[data-" + row[0] + "-text]");
        if (rInp) rInp.value = n;
        if (rTxt) rTxt.textContent = n + row[2];
      });
      setHexValid(true);
      applyAccentValue(hexVal, false);
    }

    function openEditor() {
      picker.setAttribute("data-editing", "");
      menu.setAttribute("inert", "");
      var ed = document.querySelector("[data-custom-accent-editor]");
      if (ed) ed.removeAttribute("hidden");
      renderEditor(rgbToHsv(state.custom, 0), false);
    }

    function closeEditor() {
      var hadDraft = !!state.draft;
      state.draft = null;
      if (hadDraft) applyAccentValue(state.committed, true);
      picker.removeAttribute("data-editing");
      var ed = document.querySelector("[data-custom-accent-editor]");
      if (ed) ed.setAttribute("hidden", "");
    }
    window.__kCloseAccentEditor = closeEditor;

    applyAccentValue(state.committed, false);
    markSelected();

    trig.addEventListener("click", function (e) {
      e.stopPropagation();
      if (trig.getAttribute("aria-expanded") === "true") {
        closeShellMenus(true, closeEditor);
      } else {
        closeShellMenus(false, closeEditor);
        trig.setAttribute("aria-expanded", "true");
        menu.removeAttribute("inert");
        var cur = menu.querySelector('[data-accent-value][aria-checked="true"]') || menu.querySelector("[data-accent-value]");
        if (cur) cur.focus();
      }
    });

    picker.addEventListener("click", function (e) {
      var opt = e.target.closest("[data-accent-value]");
      if (opt) {
        var v = opt.getAttribute("data-accent-value");
        if (v === "custom") openEditor();
        else { commitAccent(v); closeShellMenus(true, closeEditor); }
        return;
      }
      if (e.target.closest("[data-custom-back]")) {
        closeEditor();
        menu.removeAttribute("inert");
        var co = menu.querySelector('[data-accent-value="custom"]');
        if (co) co.focus();
      } else if (e.target.closest("[data-custom-cancel]")) {
        closeShellMenus(true, closeEditor);
      } else if (e.target.closest("[data-custom-apply]")) {
        var hi = document.querySelector("[data-hex-input]");
        var rgb = hi ? parseHexRgb(hi.value) : null;
        if (rgb !== null) {
          state.draft = null;
          commitAccent(rgbToHex(rgb));
          closeShellMenus(true, closeEditor);
        }
      }
    });

    picker.addEventListener("input", function (e) {
      if (!state.draft) return;
      var t = e.target;
      var hsv = { h: state.draft.h, s: state.draft.s, v: state.draft.v };
      if (t.hasAttribute("data-hex-input")) {
        var rgb = parseHexRgb(t.value);
        if (rgb !== null) renderEditor(rgbToHsv(rgb, hsv.h), true);
        else setHexValid(false);
      } else if (t.hasAttribute("data-hue")) {
        hsv.h = parseFloat(t.value) || 0;
        renderEditor(hsv, false);
      } else if (t.hasAttribute("data-saturation")) {
        hsv.s = (parseFloat(t.value) || 0) / 100;
        renderEditor(hsv, false);
      } else if (t.hasAttribute("data-brightness")) {
        hsv.v = (parseFloat(t.value) || 0) / 100;
        renderEditor(hsv, false);
      }
    });

    var draggingSv = false;
    var svPlane = picker.querySelector("[data-sv-surface]");
    if (svPlane) {
      var updateSvFromPointer = function (e) {
        if (!state.draft) return;
        var rect = svPlane.getBoundingClientRect();
        if (rect.width <= 0 || rect.height <= 0) return;
        var s = clamp01((e.clientX - rect.left) / rect.width);
        var v = clamp01(1 - (e.clientY - rect.top) / rect.height);
        renderEditor({ h: state.draft.h, s: s, v: v }, false);
      };
      svPlane.addEventListener("pointerdown", function (e) {
        draggingSv = true;
        try { svPlane.setPointerCapture(e.pointerId); } catch (err) {}
        updateSvFromPointer(e);
      });
      svPlane.addEventListener("pointermove", function (e) {
        if (draggingSv) updateSvFromPointer(e);
      });
      ["pointerup", "lostpointercapture", "pointercancel"].forEach(function (ev) {
        svPlane.addEventListener(ev, function () { draggingSv = false; });
      });
    }
  }

  function initLanguageDropdown() {
    var btn = document.querySelector("[data-lang-trigger]");
    var pop = document.querySelector("[data-lang-menu]");
    if (!btn || !pop) return;

    applyLocale(getActiveLang());

    btn.addEventListener("click", function (e) {
      e.stopPropagation();
      if (btn.getAttribute("aria-expanded") === "true") {
        closeShellMenus(true, window.__kCloseAccentEditor);
      } else {
        closeShellMenus(false, window.__kCloseAccentEditor);
        btn.setAttribute("aria-expanded", "true");
        pop.removeAttribute("hidden");
        var activeOpt = pop.querySelector('.lang-option[aria-checked="true"]') || pop.querySelector(".lang-option");
        if (activeOpt) activeOpt.focus();
      }
    });

    pop.addEventListener("click", function (e) {
      var opt = e.target.closest(".lang-option");
      if (!opt) return;
      var targetLang = opt.getAttribute("data-lang-val");
      var targetHref = opt.getAttribute("data-target-href");
      var isPaired = opt.getAttribute("data-paired") === "true";
      var pageLang = document.documentElement.getAttribute("data-page-lang") || "en";

      try { localStorage.setItem("k-docs-lang", targetLang); } catch (err) {}
      closeShellMenus(false, window.__kCloseAccentEditor);

      if (isPaired && targetLang !== pageLang && targetHref) {
        e.preventDefault();
        window.location.href = targetHref;
        return;
      }
      e.preventDefault();
      applyLocale(targetLang);
    });

    document.addEventListener("pointerdown", function (e) {
      if (!e.target.closest || !e.target.closest("[data-accent-picker],.lang[data-lang]")) {
        closeShellMenus(false, window.__kCloseAccentEditor);
      }
    }, true);

    document.addEventListener("keydown", function (e) {
      var menu = e.target.closest && e.target.closest("[data-accent-menu],[data-lang-menu]");
      if (menu && ["ArrowDown", "ArrowUp", "Home", "End"].includes(e.key)) {
        var items = Array.from(menu.querySelectorAll('[role="menuitemradio"]'));
        if (!items.length) return;
        e.preventDefault();
        var index = items.indexOf(e.target.closest('[role="menuitemradio"]'));
        if (e.key === "Home") index = 0;
        else if (e.key === "End") index = items.length - 1;
        else index = (index + (e.key === "ArrowDown" ? 1 : -1) + items.length) % items.length;
        items[index].focus();
        return;
      }
      if (menu && e.key === "Tab") closeShellMenus(false, window.__kCloseAccentEditor);
      if (e.key === "Escape") {
        if ((btn.getAttribute("aria-expanded") === "true") ||
            (document.querySelector("[data-accent-trigger]") && document.querySelector("[data-accent-trigger]").getAttribute("aria-expanded") === "true")) {
          e.preventDefault();
          closeShellMenus(true, window.__kCloseAccentEditor);
        }
      }
    });
  }

  // ---------- Kense Topbar Mega-Popovers, Island Bounce & Logo Springs (company/nav.rs 1:1) ----------
  function initKenseMegaNav() {
    var cluster = document.querySelector("[data-kense-nav-cluster]");
    var veil = document.querySelector("[data-kense-nav-veil]");
    if (!cluster) return;

    var openKey = null;
    var closeTimer = null;
    var islandTimer = null;
    var springs = [];
    var rafId = 0;
    var lastMs = 0;

    function clearCloseTimer() {
      if (closeTimer !== null) { clearTimeout(closeTimer); closeTimer = null; }
    }

    function pulseIsland() {
      if (isReducedMotion()) return;
      if (islandTimer !== null) clearTimeout(islandTimer);
      cluster.setAttribute("data-island-press", "");
      islandTimer = setTimeout(function () {
        cluster.removeAttribute("data-island-press");
        islandTimer = null;
      }, 150);
    }

    function clearColHighlights(scope) {
      scope.querySelectorAll("[data-mega-col]").forEach(function (col) {
        col.removeAttribute("data-has-highlight");
        var hl = col.querySelector(".kense-mega-highlight");
        if (hl) hl.style.opacity = "0";
      });
    }

    function updateColHighlight(entry) {
      var col = entry.closest("[data-mega-col]");
      if (!col) return;
      var panel = col.closest(".kense-mega-panel");
      if (panel) {
        panel.querySelectorAll("[data-mega-col]").forEach(function (other) {
          if (other !== col) {
            other.removeAttribute("data-has-highlight");
            var ohl = other.querySelector(".kense-mega-highlight");
            if (ohl) ohl.style.opacity = "0";
          }
        });
      }
      var hl = col.querySelector(".kense-mega-highlight");
      if (!hl) return;
      var wasActive = col.hasAttribute("data-has-highlight");
      var cr = col.getBoundingClientRect();
      var er = entry.getBoundingClientRect();
      var x = er.left - cr.left;
      var y = er.top - cr.top;
      if (!wasActive) hl.style.transition = "opacity 0.14s ease";
      col.setAttribute("data-has-highlight", "");
      hl.style.width = er.width.toFixed(1) + "px";
      hl.style.height = er.height.toFixed(1) + "px";
      hl.style.transform = "translate3d(" + x.toFixed(1) + "px," + y.toFixed(1) + "px,0)";
      if (!wasActive) {
        void hl.offsetWidth;
        hl.style.removeProperty("transition");
      }
      hl.style.opacity = "1";
    }

    function tickSprings(now) {
      rafId = 0;
      if (isReducedMotion() || springs.length === 0) {
        springs.forEach(function (s) { s.el.style.removeProperty("transform"); });
        springs.length = 0;
        lastMs = 0;
        return;
      }
      var dt = lastMs === 0 ? 0.016 : Math.max(0.001, Math.min(0.04, (now - lastMs) / 1000));
      lastMs = now;
      var k = 720, c = 34;
      for (var i = springs.length - 1; i >= 0; i--) {
        var s = springs[i];
        var acc = -k * (s.scale - 1) - c * s.vel;
        s.vel += acc * dt;
        s.scale = Math.max(0.76, Math.min(1.18, s.scale + s.vel * dt));
        if (Math.abs(s.scale - 1) < 0.002 && Math.abs(s.vel) < 0.02) {
          s.el.style.removeProperty("transform");
          springs.splice(i, 1);
        } else {
          s.el.style.transform = "scale(" + s.scale.toFixed(4) + ")";
        }
      }
      if (springs.length > 0) rafId = requestAnimationFrame(tickSprings);
      else lastMs = 0;
    }

    function kickLogo(logo) {
      if (isReducedMotion()) return;
      var found = null;
      for (var i = 0; i < springs.length; i++) {
        if (springs[i].el === logo) { found = springs[i]; break; }
      }
      if (found) found.vel = -4.2;
      else springs.push({ el: logo, scale: 0.94, vel: -4.2 });
      if (!rafId) rafId = requestAnimationFrame(tickSprings);
    }

    function setMenu(key) {
      clearCloseTimer();
      var next = key || null;
      if (openKey === next) return;
      if (next) {
        closeShellMenus(false, window.__kCloseAccentEditor);
        pulseIsland();
      }
      openKey = next;
      if (next) cluster.setAttribute("data-menu-active", "");
      else cluster.removeAttribute("data-menu-active");

      cluster.querySelectorAll("[data-kense-menu-toggle]").forEach(function (btn) {
        btn.setAttribute("aria-expanded", btn.getAttribute("data-kense-menu-toggle") === next ? "true" : "false");
      });
      cluster.querySelectorAll("[data-kense-mega]").forEach(function (panel) {
        var active = panel.getAttribute("data-kense-mega") === next;
        if (active) {
          panel.setAttribute("data-open", "");
          panel.removeAttribute("inert");
          panel.setAttribute("aria-hidden", "false");
        } else {
          panel.removeAttribute("data-open");
          panel.setAttribute("inert", "");
          panel.setAttribute("aria-hidden", "true");
          clearColHighlights(panel);
        }
      });
      if (veil) {
        if (next) veil.setAttribute("data-open", "");
        else veil.removeAttribute("data-open");
      }
    }

    cluster.addEventListener("pointerover", function (e) {
      if (e.pointerType === "touch") return;
      clearCloseTimer();
      var btn = e.target.closest && e.target.closest("[data-kense-menu-toggle]");
      if (btn) {
        clearColHighlights(cluster);
        if ((window.innerWidth || 1024) >= 760) setMenu(btn.getAttribute("data-kense-menu-toggle"));
        return;
      }
      if (e.target.closest && e.target.closest(".company-nav-link")) {
        setMenu(null);
        return;
      }
      var entry = e.target.closest && e.target.closest("[data-mega-entry]");
      if (entry) {
        updateColHighlight(entry);
        var logo = entry.querySelector("[data-mega-logo]");
        if (logo) kickLogo(logo);
      } else {
        clearColHighlights(cluster);
      }
    });

    cluster.addEventListener("pointerleave", function (e) {
      if (e.pointerType === "touch") return;
      clearColHighlights(cluster);
      if (!openKey) return;
      clearCloseTimer();
      closeTimer = setTimeout(function () { setMenu(null); }, 175);
    });

    cluster.addEventListener("pointerdown", function (e) {
      if (e.target.closest && e.target.closest(".company-nav-link")) {
        pulseIsland();
      }
    });

    cluster.addEventListener("click", function (e) {
      var btn = e.target.closest && e.target.closest("[data-kense-menu-toggle]");
      if (btn) {
        e.preventDefault();
        var k = btn.getAttribute("data-kense-menu-toggle");
        setMenu(openKey === k ? null : k);
        return;
      }
      if (e.target.closest && e.target.closest(".kense-mega-panel a")) {
        setMenu(null);
      }
    });

    if (veil) veil.addEventListener("click", function () { setMenu(null); });
    document.addEventListener("pointerdown", function (e) {
      if (openKey && !cluster.contains(e.target)) setMenu(null);
    });
    document.addEventListener("keydown", function (e) {
      if (e.key === "Escape" && openKey) {
        var k = openKey;
        e.preventDefault();
        setMenu(null);
        var btn = cluster.querySelector('[data-kense-menu-toggle="' + k + '"]');
        if (btn) btn.focus();
      }
    });
  }

  function initMobileNav() {
    var btn = document.getElementById("k-mobile-nav");
    var backdrop = document.getElementById("k-aside-backdrop");
    if (!btn) return;

    function closeDrawer() {
      document.body.classList.remove("aside-open");
      btn.setAttribute("aria-expanded", "false");
    }

    btn.addEventListener("click", function () {
      var open = document.body.classList.toggle("aside-open");
      btn.setAttribute("aria-expanded", open ? "true" : "false");
    });

    if (backdrop) backdrop.addEventListener("click", closeDrawer);
    document.addEventListener("keydown", function (e) {
      if (e.key === "Escape") closeDrawer();
    });
    document.querySelectorAll("aside.aside .sb-row").forEach(function (a) {
      a.addEventListener("click", closeDrawer);
    });
  }

  function copyText(text, btn, flashGuideMsg) {
    if (!navigator.clipboard) return;
    navigator.clipboard.writeText(text).then(function () {
      if (btn) {
        var span = btn.querySelector("span") || btn;
        var orig = isZh() ? (btn.getAttribute("data-zh") || span.textContent) : (btn.getAttribute("data-en") || span.textContent);
        btn.setAttribute("data-copied", "true");
        span.textContent = isZh() ? "已复制" : "Copied";
        clearTimeout(btn._copyTimer);
        btn._copyTimer = setTimeout(function () {
          btn.removeAttribute("data-copied");
          span.textContent = orig;
        }, 1450);
      }
      if (flashGuideMsg && window.__kShowGuideHint) {
        window.__kShowGuideHint(flashGuideMsg, 1800);
      }
    }).catch(function () {});
  }

  // ---------- 3D Target Reel (Auto-Play + Click) + Hero Command Dock ----------
  function initHeroReelAndCmds() {
    var hero = document.querySelector(".k-cover");
    var reel = document.querySelector("[data-k-reel]");
    var tickets = document.querySelectorAll(".k-ticket");
    var cmdTabs = document.querySelectorAll(".k-cmd-tab");
    var cmdCode = document.getElementById("k-hero-cmd");
    var cmdCopy = document.getElementById("k-hero-cmd-copy");
    var agentCopy = document.getElementById("k-hero-agent-copy");

    var modes = ["ddd", "mesh", "tla"];
    var curIdx = 0;
    var reelHovered = false;
    var heroVisible = true;
    var autoTimer = null;

    function setTargetMode(mode, syncCmd) {
      var idx = modes.indexOf(mode);
      if (idx === -1) idx = 0;
      curIdx = idx;

      tickets.forEach(function (tk) {
        var m = tk.getAttribute("data-target-mode");
        var mIdx = modes.indexOf(m);
        var rel = (mIdx - curIdx + 3) % 3;
        var slot = rel === 0 ? 0 : (rel === 1 ? 1 : -1);
        tk.setAttribute("data-slot", String(slot));
      });

      if (syncCmd && cmdTabs.length && cmdCode) {
        for (var i = 0; i < cmdTabs.length; i++) {
          if (cmdTabs[i].getAttribute("data-cmd-target") === mode) {
            cmdTabs.forEach(function (t) { t.setAttribute("aria-selected", "false"); });
            cmdTabs[i].setAttribute("aria-selected", "true");
            cmdCode.textContent = cmdTabs[i].getAttribute("data-cmd") || "";
            break;
          }
        }
      }
    }

    function scheduleAuto() {
      clearInterval(autoTimer);
      if (!tickets.length) return;
      if (window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches) return;
      autoTimer = setInterval(function () {
        if (document.hidden || !heroVisible || reelHovered) return;
        if (hero && hero.hasAttribute("data-k-intro-playing")) return;
        setTargetMode(modes[(curIdx + 1) % modes.length], false);
      }, 3250);
    }

    if (reel) {
      reel.addEventListener("click", function () {
        setTargetMode(modes[(curIdx + 1) % modes.length], true);
        scheduleAuto();
      });
      reel.addEventListener("keydown", function (e) {
        if (e.key === "Enter" || e.key === " ") {
          e.preventDefault();
          setTargetMode(modes[(curIdx + 1) % modes.length], true);
          scheduleAuto();
        }
      });
      reel.addEventListener("pointerenter", function () { reelHovered = true; });
      reel.addEventListener("pointerleave", function () { reelHovered = false; });
    }

    if (hero && "IntersectionObserver" in window) {
      var io = new IntersectionObserver(function (entries) {
        heroVisible = !!(entries[0] && entries[0].isIntersecting);
      }, { threshold: 0.05 });
      io.observe(hero);
    }

    cmdTabs.forEach(function (tab) {
      tab.addEventListener("click", function () {
        cmdTabs.forEach(function (t) { t.setAttribute("aria-selected", "false"); });
        tab.setAttribute("aria-selected", "true");
        if (cmdCode) cmdCode.textContent = tab.getAttribute("data-cmd") || "";
        var tgt = tab.getAttribute("data-cmd-target");
        if (tgt) {
          setTargetMode(tgt, false);
          scheduleAuto();
        }
      });
    });

    if (cmdCopy && cmdCode) {
      cmdCopy.addEventListener("click", function () {
        copyText(
          cmdCode.textContent.trim(),
          cmdCopy,
          isZh() ? "终端命令已复制 · 可直接粘贴运行" : "Command copied · ready in terminal"
        );
      });
    }

    if (agentCopy) {
      agentCopy.addEventListener("click", function () {
        copyText(
          agentCopy.getAttribute("data-copy") || "",
          agentCopy,
          isZh() ? "Agent 提示词已复制 · 粘贴给编程助手即可" : "Agent prompt copied · paste into your coding agent"
        );
      });
    }

    scheduleAuto();
  }


  // ---------- 04: Architecture Atlas & Lightbox ----------
  function openLightbox(src, title, svgUrl) {
    var modal = document.getElementById("k-lightbox");
    var img = document.getElementById("k-lightbox-img");
    var ttl = document.getElementById("k-lightbox-title");
    var openLink = document.getElementById("k-lightbox-open");
    if (!modal || !img) return;
    var themedSrc = themedDiagramUrl(src);
    var themedHref = svgUrl ? themedDiagramUrl(svgUrl) : "";
    img.src = themedSrc;
    img.alt = title || "Diagram";
    if (ttl) ttl.textContent = title || (isZh() ? "kfik 架构图解" : "kfik Architecture Diagram");
    if (openLink) {
      if (themedHref) {
        openLink.href = themedHref;
        openLink.style.display = "";
      } else {
        openLink.style.display = "none";
      }
    }
    modal.classList.add("open");
  }

  function initAtlasAndLightbox() {
    var modal = document.getElementById("k-lightbox");
    var closeBtn = document.getElementById("k-lightbox-close");
    if (modal) {
      var close = function () { modal.classList.remove("open"); };
      if (closeBtn) closeBtn.addEventListener("click", close);
      modal.addEventListener("click", function (e) { if (e.target === modal) close(); });
      document.addEventListener("keydown", function (e) { if (e.key === "Escape") close(); });
    }

    var atlasTabs = document.querySelectorAll("[data-atlas-tab]");
    var atlasImg = document.getElementById("k-atlas-img");
    var atlasCap = document.getElementById("k-atlas-caption");
    var atlasSvg = document.getElementById("k-atlas-svg-link");
    var atlasZoom = document.getElementById("k-atlas-zoom");

    if (atlasTabs.length && atlasImg) {
      atlasTabs.forEach(function (tab) {
        tab.addEventListener("click", function () {
          atlasTabs.forEach(function (t) { t.setAttribute("aria-pressed", t === tab ? "true" : "false"); });
          syncPillBar(tab.closest("[data-k-pill-bar]"), true);
          var src = tab.getAttribute("data-src");
          if (src) {
            var themed = themedDiagramUrl(src);
            atlasImg.src = themed;
            atlasImg.alt = tab.textContent;
            if (atlasSvg) atlasSvg.href = themed;
          }
          if (atlasCap) atlasCap.textContent = tab.getAttribute("data-caption") || "";
        });
      });
      var zoomAtlas = function () {
        var curSrc = atlasImg.getAttribute("src") || atlasImg.src;
        var curHref = atlasSvg ? (atlasSvg.getAttribute("href") || atlasSvg.href) : curSrc;
        openLightbox(curSrc, atlasImg.alt, curHref);
      };
      atlasImg.addEventListener("click", zoomAtlas);
      if (atlasZoom) atlasZoom.addEventListener("click", zoomAtlas);
    }

    var activeLang = getActiveLang();
    document.querySelectorAll('.doc-body img[src*="diagrams/"]').forEach(function (img) {
      var container = img.closest("p");
      if (container && !container.querySelector(".diagram-frame-bar")) {
        var bar = document.createElement("div");
        bar.className = "diagram-frame-bar";
        var desc = document.createElement("span");
        desc.setAttribute("data-en", "kfik Architecture Diagram");
        desc.setAttribute("data-zh", "kfik 架构图解");
        desc.textContent = activeLang === "zh" ? "kfik 架构图解" : "kfik Architecture Diagram";
        var acts = document.createElement("span");
        acts.className = "diagram-frame-actions";
        var zoomBtn = document.createElement("button");
        zoomBtn.type = "button";
        zoomBtn.className = "stage-chip";
        zoomBtn.setAttribute("data-en", "Inspect");
        zoomBtn.setAttribute("data-zh", "放大查看");
        zoomBtn.textContent = activeLang === "zh" ? "放大查看" : "Inspect";
        function inspect(event) {
          event.preventDefault();
          var liveHref = img.getAttribute("src") || img.src;
          openLightbox(liveHref, img.alt || "kfik Architecture Diagram", liveHref);
        }
        zoomBtn.addEventListener("click", inspect);
        img.addEventListener("click", inspect);
        acts.appendChild(zoomBtn);
        bar.appendChild(desc);
        bar.appendChild(acts);
        container.appendChild(bar);
      }
    });
    syncThemeDiagrams();
  }

  // ---------- KUI Companion Guide Bot (#k-guide) — Spring-Damper + Card-Rim Perches ----------
  // ---------- Code Blocks, Tables, Outline Spy & Full-Spec Hash Auto-Open ----------
  function detectLang(el) {
    var cls = (el.className || "").split(/\s+/);
    for (var i = 0; i < cls.length; i++) {
      var c = cls[i];
      if (c && c !== "sourceCode" && c !== "numberLines") {
        return c === "klang" ? "k" : c;
      }
    }
    var code = el.querySelector("code");
    if (code && code.className) {
      var m = code.className.match(/language-([a-zA-Z0-9_+-]+)/);
      if (m) return m[1] === "klang" ? "k" : m[1];
    }
    var raw = (el.textContent || "").trim();
    if (/^(\$ |curl |git |k (?:build|run|check|fmt|pkg|lsp)\b|cmake |ninja |python3? )/m.test(raw)) return "sh";
    if (/^(irm |powershell)/im.test(raw)) return "powershell";
    if (/^#include\b|\bint32_t\b|\bvoid\s+\w+\s*\(/m.test(raw)) return "c";
    if (/^\s*\{[\s\S]*"[^"]+"\s*:/.test(raw)) return "json";
    if (/\b(?:fn|async\s+fn|checkfree\s+fn|struct|enum|import|var|let|defer|errdefer|using)\b|\[>\.\.<?\]|\[:\]/.test(raw)) return "k";
    return "txt";
  }

  function enhanceCodeBlocks() {
    var body = document.querySelector(".doc-body");
    if (!body) return;
    var activeLang = getActiveLang();
    body.querySelectorAll("div.sourceCode, pre").forEach(function (block) {
      if (block.closest("[data-kb-scrolly], .kb-code-window, .kui-mermaid-wrap, .k-lab-fig")) return;
      if (block.classList.contains("mermaid")) return;
      if (block.tagName === "PRE" && block.parentElement && block.parentElement.classList.contains("sourceCode")) return;
      if (block.parentElement && block.parentElement.classList.contains("kui-code-wrap")) return;

      var lang = detectLang(block);
      var wrap = document.createElement("div");
      wrap.className = "kui-code-wrap";

      var head = document.createElement("div");
      head.className = "kui-code-head";

      var label = document.createElement("span");
      label.className = "kui-code-lang";
      label.textContent = lang;

      var btn = document.createElement("button");
      btn.type = "button";
      btn.className = "kui-copy-btn";
      btn.setAttribute("data-en", "Copy");
      btn.setAttribute("data-zh", "复制");
      btn.textContent = activeLang === "zh" ? "复制" : "Copy";
      btn.addEventListener("click", function () {
        copyText(block.innerText.replace(/\n$/, ""), btn);
      });

      head.appendChild(label);
      head.appendChild(btn);
      block.parentNode.insertBefore(wrap, block);
      wrap.appendChild(head);
      wrap.appendChild(block);
    });
  }

  function enhanceTables() {
    var isZh = (document.documentElement.lang || "").toLowerCase().indexOf("zh") === 0;
    var hintText = isZh ? "左右滚动查看完整表格 ↔" : "Scroll horizontally to view full table ↔";
    document.querySelectorAll(".doc-body table").forEach(function (tbl) {
      var wrap = tbl.parentElement;
      if (!wrap || !wrap.classList.contains("table-wrap")) {
        wrap = document.createElement("div");
        wrap.className = "table-wrap";
        tbl.parentNode.insertBefore(wrap, tbl);
        wrap.appendChild(tbl);
      }
      if (wrap.dataset.kTableEnhanced === "1") return;
      wrap.dataset.kTableEnhanced = "1";
      var box = wrap.parentElement;
      if (!box || !box.classList.contains("table-box")) {
        box = document.createElement("div");
        box.className = "table-box";
        wrap.parentNode.insertBefore(box, wrap);
        box.appendChild(wrap);
      }
      var hint = document.createElement("div");
      hint.className = "table-scroll-hint";
      hint.setAttribute("aria-hidden", "true");
      hint.textContent = hintText;
      hint.hidden = true;
      box.insertBefore(hint, wrap);
      function syncScroll() {
        var maxScroll = wrap.scrollWidth - wrap.clientWidth;
        var scrollable = maxScroll > 2;
        hint.hidden = !scrollable;
        wrap.classList.toggle("can-scroll-left", scrollable && wrap.scrollLeft > 2);
        wrap.classList.toggle("can-scroll-right", scrollable && wrap.scrollLeft < maxScroll - 2);
      }
      wrap.addEventListener("scroll", syncScroll, { passive: true });
      if (typeof ResizeObserver === "function") {
        var ro = new ResizeObserver(syncScroll);
        ro.observe(wrap);
        ro.observe(tbl);
      } else {
        window.addEventListener("resize", syncScroll, { passive: true });
      }
      syncScroll();
    });
  }

  function initFullSpecHash() {
    var spec = document.getElementById("k-full-spec");
    if (!spec) return;
    function checkHash() {
      var h = window.location.hash;
      if (!h || h.length <= 1) return;
      var id = decodeURIComponent(h.slice(1));
      var target = document.getElementById(id) || document.querySelector('a[name="' + CSS.escape(id) + '"]');
      if (target && spec.contains(target)) {
        spec.open = true;
        setTimeout(function () {
          target.scrollIntoView({ behavior: "smooth", block: "start" });
        }, 40);
      }
    }
    window.addEventListener("hashchange", checkHash);
    checkHash();
  }

  function initDocOutlineSpy() {
    if (document.documentElement.getAttribute("data-layout") !== "docs") return;
    var links = Array.prototype.slice.call(document.querySelectorAll(".doc-outline-body a[href^='#']"));
    if (!links.length) return;
    var pairs = [];
    links.forEach(function (a) {
      var id = decodeURIComponent(a.getAttribute("href").slice(1));
      var target = document.getElementById(id) || document.querySelector('a[name="' + CSS.escape(id) + '"]');
      if (target) pairs.push({ link: a, el: target });
    });
    if (!pairs.length) return;

    function syncOutline() {
      var best = pairs[0];
      for (var i = 0; i < pairs.length; i++) {
        if (pairs[i].el.getBoundingClientRect().top <= 116) {
          best = pairs[i];
        } else {
          break;
        }
      }
      pairs.forEach(function (p) {
        p.link.classList.toggle("is-active", p === best);
      });
    }
    window.addEventListener("scroll", syncOutline, { passive: true });
    syncOutline();
  }

  function scrollActiveSidebar() {
    if (document.documentElement.getAttribute("data-layout") === "landing") return;
    var active = document.querySelector('aside.aside .sb-row[aria-current="page"]');
    if (active) active.scrollIntoView({ block: "nearest" });
  }

  // ---------- Back-to-Top Scroll Progress FAB (aligned with klang / KUI) ----------
  function initBackToTopFab() {
    var backTop = document.querySelector("[data-back-top]");
    if (!backTop || backTop.dataset.bttBound) return;
    backTop.dataset.bttBound = "1";
    var ringFill = backTop.querySelector(".k-btt-ring-fill");
    var circ = 2 * Math.PI * 18.5;
    if (ringFill) {
      ringFill.style.strokeDasharray = circ.toFixed(2);
      ringFill.style.strokeDashoffset = circ.toFixed(2);
    }
    var rafId = 0;
    function sync() {
      rafId = 0;
      var y = window.scrollY || window.pageYOffset || 0;
      var max = Math.max(1, document.documentElement.scrollHeight - window.innerHeight);
      var visible = y > 320;
      backTop.classList.toggle("is-visible", visible);
      backTop.setAttribute("aria-hidden", visible ? "false" : "true");
      backTop.tabIndex = visible ? 0 : -1;
      if (ringFill) {
        var p = Math.min(1, Math.max(0, y / max));
        ringFill.style.strokeDashoffset = (circ * (1 - p)).toFixed(2);
      }
    }
    function scheduleSync() {
      if (!rafId) rafId = window.requestAnimationFrame(sync);
    }
    backTop.addEventListener("click", function () {
      var reduced = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
      window.scrollTo({ top: 0, behavior: reduced ? "auto" : "smooth" });
    });
    window.addEventListener("scroll", scheduleSync, { passive: true });
    window.addEventListener("resize", scheduleSync, { passive: true });
    sync();
  }

  // ---------- Full-Stack Framework Homepage Controls + klang-Aligned FLIP Scroll-Morphing Spotlight ----------
  function initScrollySpotlight(scrollyRoot) {
    var steps = Array.prototype.slice.call(scrollyRoot.querySelectorAll("[data-scrolly-step]"));
    var frames = Array.prototype.slice.call(scrollyRoot.querySelectorAll("[data-scrolly-frame]"));
    var dots = Array.prototype.slice.call(scrollyRoot.querySelectorAll("[data-scrolly-jump]"));
    var fileEl = scrollyRoot.querySelector("[data-scrolly-filename]") || document.getElementById("kb-scrolly-filename");
    var badgeEl = scrollyRoot.querySelector("[data-scrolly-badge]") || document.getElementById("kb-scrolly-badge");
    var captionEl = scrollyRoot.querySelector("[data-scrolly-caption]");
    var focusEl = scrollyRoot.querySelector("[data-scrolly-focus]");
    var progBar = scrollyRoot.querySelector("[data-scrolly-progress]");
    var statusEl = scrollyRoot.querySelector("[data-scrolly-status]") || document.getElementById("kb-scrolly-status-text");
    var copyBtn = scrollyRoot.querySelector("[data-scrolly-copy]") || document.getElementById("kb-scrolly-copy");
    var stageHost = scrollyRoot.querySelector("[data-scrolly-live]");
    if (!steps.length || !frames.length) return;

    var activeIdx = -1;
    var prefersReduced = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    var isEmbedded = scrollyRoot.classList.contains("kb-scrolly--embedded");
    var morphTimer = null;
    var currentSplit = null;

    function normKey(row) {
      var codeEl = row.querySelector("code");
      return (codeEl ? codeEl.textContent : row.textContent || "").replace(/\s+/g, " ").trim();
    }

    function setLinkedAnnotation(splitEl, annId) {
      if (!splitEl) return;
      var els = splitEl.querySelectorAll("[data-ann-id]");
      for (var i = 0; i < els.length; i++) {
        var el = els[i];
        el.classList.toggle("is-linked", !!annId && el.getAttribute("data-ann-id") === annId);
      }
    }

    function layoutMarginComments(splitEl) {
      if (!splitEl) return;
      var codeCol = splitEl.querySelector(".kb-scrolly-code-col");
      var listEl = splitEl.querySelector("[data-margin-list]");
      var svgEl = splitEl.querySelector(".kb-ann-svg");
      var cards = listEl ? Array.prototype.slice.call(listEl.querySelectorAll(".kb-margin-card")) : [];
      if (!codeCol || !listEl || !cards.length) return;

      var stacked = splitEl.clientWidth < 640;
      splitEl.classList.toggle("is-stacked", stacked);
      if (stacked) {
        if (svgEl) svgEl.innerHTML = "";
        listEl.style.minHeight = "";
        cards.forEach(function (c) { c.style.top = ""; });
        return;
      }

      var splitRect = splitEl.getBoundingClientRect();
      var listRect = listEl.getBoundingClientRect();
      var codeColRect = codeCol.getBoundingClientRect();
      if (splitRect.width <= 0) return;

      var prevBottom = 0;
      var placements = [];
      cards.forEach(function (card) {
        var ln = card.getAttribute("data-for-line");
        var row = codeCol.querySelector('.kb-cl[data-ln="' + ln + '"]');
        var targetTop = prevBottom;
        var rowMidY = 0;
        if (row) {
          var rowRect = row.getBoundingClientRect();
          rowMidY = (rowRect.top + rowRect.bottom) * 0.5 - splitRect.top;
          targetTop = Math.max(0, rowRect.top - listRect.top - 4);
        }
        var y = Math.max(targetTop, prevBottom);
        card.style.top = Math.round(y) + "px";
        var cardH = card.offsetHeight || 72;
        prevBottom = y + cardH + 10;
        placements.push({
          annId: card.getAttribute("data-ann-id") || "",
          card: card,
          row: row,
          rowMidY: rowMidY
        });
      });

      listEl.style.minHeight = Math.ceil(prevBottom + 4) + "px";

      if (!svgEl) return;
      var NS = "http://www.w3.org/2000/svg";
      svgEl.innerHTML = "";
      var updatedSplitRect = splitEl.getBoundingClientRect();
      var codeRight = codeColRect.right - updatedSplitRect.left;
      var midX = codeRight + 7;

      placements.forEach(function (p) {
        if (!p.row) return;
        var rowRect = p.row.getBoundingClientRect();
        var cardRect = p.card.getBoundingClientRect();
        var pin = p.row.querySelector(".kb-ann-pin");
        var y1 = (rowRect.top + rowRect.bottom) * 0.5 - updatedSplitRect.top;
        var x1 = codeRight - 4;
        if (pin) {
          var pr = pin.getBoundingClientRect();
          var pinRight = pr.right - updatedSplitRect.left + 4;
          if (pinRight > 8 && pinRight < codeRight - 2) {
            x1 = pinRight;
          }
        }
        var x2 = cardRect.left - updatedSplitRect.left - 1;
        var y2 = Math.min(
          cardRect.bottom - updatedSplitRect.top - 12,
          Math.max(cardRect.top - updatedSplitRect.top + 14, y1)
        );
        if (x2 <= x1 + 4) return;

        var d;
        var dy = y2 - y1;
        if (Math.abs(dy) <= 3) {
          d = "M " + x1.toFixed(1) + " " + y1.toFixed(1) + " H " + x2.toFixed(1);
        } else {
          var dir = dy > 0 ? 1 : -1;
          var r = Math.min(6, Math.abs(dy) * 0.5, Math.max(2, (x2 - midX) * 0.5));
          var elbowX = Math.max(x1 + r + 2, Math.min(midX, x2 - r - 2));
          d =
            "M " + x1.toFixed(1) + " " + y1.toFixed(1) +
            " H " + (elbowX - r).toFixed(1) +
            " Q " + elbowX.toFixed(1) + " " + y1.toFixed(1) + " " + elbowX.toFixed(1) + " " + (y1 + dir * r).toFixed(1) +
            " V " + (y2 - dir * r).toFixed(1) +
            " Q " + elbowX.toFixed(1) + " " + y2.toFixed(1) + " " + (elbowX + r).toFixed(1) + " " + y2.toFixed(1) +
            " H " + x2.toFixed(1);
        }

        var path = document.createElementNS(NS, "path");
        path.setAttribute("d", d);
        path.setAttribute("class", "kb-ann-path");
        path.setAttribute("data-ann-id", p.annId);
        svgEl.appendChild(path);

        var dot = document.createElementNS(NS, "circle");
        dot.setAttribute("cx", x1.toFixed(1));
        dot.setAttribute("cy", y1.toFixed(1));
        dot.setAttribute("r", "2.4");
        dot.setAttribute("class", "kb-ann-dot");
        dot.setAttribute("data-ann-id", p.annId);
        svgEl.appendChild(dot);
      });
    }

    function bindMarginInteractions(splitEl) {
      if (!splitEl) return;
      var pinnedId = "";
      var preEl = splitEl.querySelector(".kb-code-pre");
      if (preEl) {
        var preScrollRaf = 0;
        preEl.addEventListener("scroll", function () {
          if (!preScrollRaf) {
            preScrollRaf = window.requestAnimationFrame(function () {
              preScrollRaf = 0;
              layoutMarginComments(splitEl);
            });
          }
        }, { passive: true });
      }

      var interactive = splitEl.querySelectorAll(".kb-cl.has-ann, .kb-margin-card");
      Array.prototype.slice.call(interactive).forEach(function (node) {
        var annId = node.getAttribute("data-ann-id");
        if (!annId) return;
        node.addEventListener("mouseenter", function () {
          setLinkedAnnotation(splitEl, annId);
        });
        node.addEventListener("mouseleave", function () {
          setLinkedAnnotation(splitEl, pinnedId);
        });
        node.addEventListener("focusin", function () {
          setLinkedAnnotation(splitEl, annId);
        });
        node.addEventListener("focusout", function () {
          setLinkedAnnotation(splitEl, pinnedId);
        });
        node.addEventListener("click", function () {
          pinnedId = pinnedId === annId ? "" : annId;
          setLinkedAnnotation(splitEl, pinnedId);
        });
      });
    }

    function morphToFrame(targetFrame, animate) {
      if (!stageHost) {
        frames.forEach(function (f) {
          var isOn = f === targetFrame;
          f.hidden = !isOn;
          f.classList.toggle("is-active", isOn);
        });
        return;
      }

      var prevCodeCol = stageHost.querySelector(".kb-scrolly-code-col") || stageHost;
      var prevPre = prevCodeCol.querySelector(".kb-code-pre");
      var oldMap = {};
      var oldRects = [];
      var prevColRect = prevCodeCol.getBoundingClientRect();

      if (animate && !prefersReduced && prevPre) {
        var oldRows = Array.prototype.slice.call(prevPre.querySelectorAll(".kb-cl"));
        var occ = {};
        oldRows.forEach(function (row) {
          var k = normKey(row);
          if (!k) return;
          var n = occ[k] || 0;
          occ[k] = n + 1;
          var key = k + "#" + n;
          var r = row.getBoundingClientRect();
          oldMap[key] = { top: r.top - prevColRect.top, row: row };
          oldRects.push({ key: key, top: r.top - prevColRect.top, row: row });
        });
      }

      // Clone target split stage (pure code column + Word margin comment rail) into live morphing stage
      var nextSplit = targetFrame.querySelector(".kb-scrolly-stage-split");
      if (!nextSplit) return;
      var clonedSplit = nextSplit.cloneNode(true);
      var codeCol = clonedSplit.querySelector(".kb-scrolly-code-col");
      var clonedPre = clonedSplit.querySelector(".kb-code-pre");
      if (!codeCol || !clonedPre) return;

      var matchedOldKeys = {};
      var newRows = Array.prototype.slice.call(clonedPre.querySelectorAll(".kb-cl"));
      var newCards = Array.prototype.slice.call(clonedSplit.querySelectorAll(".kb-margin-card"));

      var newOcc = {};
      var newRowMeta = newRows.map(function (row) {
        var k = normKey(row);
        var n = newOcc[k] || 0;
        newOcc[k] = n + 1;
        var key = k ? (k + "#" + n) : "";
        var match = key && oldMap[key] ? oldMap[key] : null;
        if (match) matchedOldKeys[key] = true;
        return { row: row, match: match };
      });

      // Spawn ghost overlay inside code column for exiting lines
      var ghostLayer = null;
      if (animate && !prefersReduced && oldRects.length) {
        ghostLayer = document.createElement("div");
        ghostLayer.className = "kb-morph-ghost-layer";
        oldRects.forEach(function (item) {
          if (matchedOldKeys[item.key]) return;
          var g = item.row.cloneNode(true);
          g.classList.add("kb-morph-ghost");
          g.style.top = item.top + "px";
          ghostLayer.appendChild(g);
        });
      }

      var prevHeight = stageHost.offsetHeight;
      stageHost.innerHTML = "";
      stageHost.appendChild(clonedSplit);
      currentSplit = clonedSplit;
      if (ghostLayer && ghostLayer.childNodes.length) {
        codeCol.appendChild(ghostLayer);
      }

      bindMarginInteractions(clonedSplit);
      layoutMarginComments(clonedSplit);

      if (!animate || prefersReduced) {
        stageHost.style.minHeight = "";
        window.requestAnimationFrame(function () {
          layoutMarginComments(clonedSplit);
        });
        return;
      }

      // Smooth container height transition
      var nextHeight = clonedSplit.offsetHeight;
      if (prevHeight > 0 && nextHeight > 0 && Math.abs(prevHeight - nextHeight) > 4) {
        stageHost.style.minHeight = prevHeight + "px";
        void stageHost.offsetHeight;
        stageHost.style.minHeight = nextHeight + "px";
      }

      // FLIP: glide persisting lines from old Y -> new Y, stagger enter newly added lines & margin cards
      var newColRect = codeCol.getBoundingClientRect();
      var enterCount = 0;
      newRowMeta.forEach(function (item) {
        var r = item.row;
        if (item.match) {
          var newTop = r.getBoundingClientRect().top - newColRect.top;
          var dy = item.match.top - newTop;
          if (Math.abs(dy) > 1) {
            r.style.transition = "none";
            r.style.transform = "translateY(" + dy.toFixed(1) + "px)";
            item.needsGlide = true;
          }
        } else {
          var delay = Math.min(enterCount * 18, 140);
          enterCount += 1;
          r.style.setProperty("--enter-delay", delay + "ms");
          r.classList.add("kb-morph-enter");
        }
      });

      newCards.forEach(function (card, ci) {
        card.style.setProperty("--enter-delay", (85 + ci * 55) + "ms");
        card.classList.add("kb-morph-enter");
      });

      // Force layout flush, then trigger FLIP glide + enter + ghost exit simultaneously
      void stageHost.offsetHeight;
      window.requestAnimationFrame(function () {
        newRowMeta.forEach(function (item) {
          if (item.needsGlide) {
            item.row.style.transition =
              "transform 420ms cubic-bezier(0.22, 1, 0.36, 1), opacity 280ms ease, background-color 280ms ease, border-color 280ms ease";
            item.row.style.transform = "translateY(0)";
          } else if (item.row.classList.contains("kb-morph-enter")) {
            item.row.classList.add("kb-morph-enter-active");
          }
        });
        newCards.forEach(function (card) {
          card.classList.add("kb-morph-enter-active");
        });
        if (ghostLayer) {
          Array.prototype.slice.call(ghostLayer.children).forEach(function (g) {
            g.classList.add("is-leaving");
          });
        }
      });

      if (morphTimer) window.clearTimeout(morphTimer);
      morphTimer = window.setTimeout(function () {
        if (ghostLayer && ghostLayer.parentNode) ghostLayer.parentNode.removeChild(ghostLayer);
        newRowMeta.forEach(function (item) {
          item.row.style.transition = "";
          item.row.style.transform = "";
          item.row.classList.remove("kb-morph-enter", "kb-morph-enter-active");
        });
        newCards.forEach(function (card) {
          card.classList.remove("kb-morph-enter", "kb-morph-enter-active");
        });
        stageHost.style.minHeight = "";
        layoutMarginComments(clonedSplit);
      }, 480);
    }

    function activateStep(idx, animate) {
      if (idx < 0 || idx >= frames.length || idx === activeIdx) return;
      var shouldAnim = animate !== false && activeIdx !== -1;
      activeIdx = idx;
      steps.forEach(function (s, i) { s.classList.toggle("is-active", i === idx); });
      dots.forEach(function (d, i) { d.classList.toggle("is-active", i === idx); });
      var cur = frames[idx];
      morphToFrame(cur, shouldAnim);
      if (cur) {
        if (fileEl) fileEl.textContent = cur.getAttribute("data-filename") || "";
        if (badgeEl) badgeEl.textContent = cur.getAttribute("data-badge") || "";
        if (captionEl) captionEl.textContent = cur.getAttribute("data-caption") || "";
        if (focusEl) focusEl.textContent = cur.getAttribute("data-focus-range") || "";
        if (statusEl) statusEl.textContent = cur.getAttribute("data-status") || "";
        if (copyBtn) copyBtn.setAttribute("data-kb-copy", cur.getAttribute("data-raw") || "");
      }
      if (progBar) {
        var pct = ((idx + 1) / frames.length) * 100;
        progBar.style.width = pct.toFixed(2) + "%";
      }
    }

    steps.forEach(function (step, idx) {
      step.addEventListener("click", function (e) {
        if (e.target && e.target.closest("a")) return;
        activateStep(idx, true);
      });
      step.addEventListener("keydown", function (e) {
        if (e.key === "Enter" || e.key === " ") {
          e.preventDefault();
          activateStep(idx, true);
        } else if (e.key === "ArrowDown" && idx + 1 < steps.length) {
          e.preventDefault();
          activateStep(idx + 1, true);
          steps[idx + 1].focus();
        } else if (e.key === "ArrowUp" && idx > 0) {
          e.preventDefault();
          activateStep(idx - 1, true);
          steps[idx - 1].focus();
        }
      });
    });

    dots.forEach(function (dot, idx) {
      dot.addEventListener("click", function () {
        activateStep(idx, true);
        if (!isEmbedded && steps[idx] && window.innerWidth > 1020) {
          steps[idx].scrollIntoView({ behavior: "smooth", block: "center" });
        }
      });
    });

    // Continuous viewport-center scroll tracking (smoothly morphs as user scrolls through steps)
    var scrollRaf = 0;
    function syncByScroll() {
      scrollRaf = 0;
      if (isEmbedded || window.innerWidth <= 1020) return;
      var rootRect = scrollyRoot.getBoundingClientRect();
      if (rootRect.bottom < 0 || rootRect.top > window.innerHeight) return;
      var targetY = window.innerHeight * 0.42;
      var bestIdx = activeIdx >= 0 ? activeIdx : 0;
      var bestDist = Infinity;
      steps.forEach(function (s, i) {
        var r = s.getBoundingClientRect();
        var mid = (r.top + r.bottom) * 0.5;
        var dist = Math.abs(mid - targetY);
        if (dist < bestDist) {
          bestDist = dist;
          bestIdx = i;
        }
      });
      activateStep(bestIdx, true);
    }

    window.addEventListener("scroll", function () {
      if (!scrollRaf) scrollRaf = window.requestAnimationFrame(syncByScroll);
    }, { passive: true });

    var resizeRaf = 0;
    window.addEventListener("resize", function () {
      if (!resizeRaf) {
        resizeRaf = window.requestAnimationFrame(function () {
          resizeRaf = 0;
          if (currentSplit) layoutMarginComments(currentSplit);
        });
      }
    }, { passive: true });

    if (document.fonts && document.fonts.ready) {
      document.fonts.ready.then(function () {
        if (currentSplit) layoutMarginComments(currentSplit);
      });
    }

    // Initial non-animated mount
    frames.forEach(function (f) { f.hidden = true; });
    activateStep(0, false);
  }

  // ---------- Interactive 5-Dimension kfik vs Traefik 3.7.19 & Rust kfik Explorer ----------
  function initRustBenchExplorer() {
    var root = document.getElementById("kb-rust-bench");
    if (!root) return;
    var rowsEl = document.getElementById("kb-rust-rows");
    var tabs = Array.prototype.slice.call(root.querySelectorAll("[data-rust-dim]"));
    if (!rowsEl || !tabs.length) return;

    var DATA = {
      l4: {
        maxRatio: 2.0,
        baseName: "Traefik",
        items: [
          { name: "udp64 (recvmmsg NAT)", subZh: "vs Traefik 3.7.19 · P99 201 vs 353 µs (-43.0%)", subEn: "vs Traefik 3.7.19 · P99 201 vs 353 µs (-43.0%)", kfik: "613,662 ops/s", base: "480,860 ops/s" },
          { name: "websocket64 (zero-delay spin)", subZh: "vs Traefik 3.7.19 · P99 247 vs 434 µs (-43.0%)", subEn: "vs Traefik 3.7.19 · P99 247 vs 434 µs (-43.0%)", kfik: "678,047 ops/s", base: "542,806 ops/s" },
          { name: "tcp256 (1-to-1 core pin)", subZh: "vs Traefik 3.7.19 · +12% 吞吐 · 7.6× 更省内存", subEn: "vs Traefik 3.7.19 · +12% ops/s · 7.6× less RSS", kfik: "670,708 ops/s", base: "597,182 ops/s" },
          { name: "tcp-large (128 KiB direct)", subZh: "vs Traefik 3.7.19 · P99 534 vs 923 µs (-42.2%)", subEn: "vs Traefik 3.7.19 · P99 534 vs 923 µs (-42.2%)", kfik: "41,917 ops/s", base: "38,250 ops/s" },
          { name: "tcp64 (reply-first batch)", subZh: "vs Traefik 3.7.19 · P99 269 vs 434 µs (-37.9%)", subEn: "vs Traefik 3.7.19 · P99 269 vs 434 µs (-37.9%)", kfik: "613,310 ops/s", base: "563,549 ops/s" }
        ]
      },
      http: {
        maxRatio: 3.0,
        baseName: "Traefik",
        items: [
          { name: "https-http2 (coalesced)", subZh: "vs Traefik 3.7.19 · P99 4.16 vs 6.50 ms (-36.0%)", subEn: "vs Traefik 3.7.19 · P99 4.16 vs 6.50 ms (-36.0%)", kfik: "170,382 rps", base: "60,825 rps" },
          { name: "http1-small (zero-alloc L7)", subZh: "vs Traefik 3.7.19 · P99 3.38 vs 5.64 ms (-40.1%)", subEn: "vs Traefik 3.7.19 · P99 3.38 vs 5.64 ms (-40.1%)", kfik: "209,438 rps", base: "89,017 rps" },
          { name: "https-http1 (OpenSSL 3.5)", subZh: "vs Traefik 3.7.19 · P99 4.33 vs 5.77 ms (-25.0%)", subEn: "vs Traefik 3.7.19 · P99 4.33 vs 5.77 ms (-25.0%)", kfik: "176,658 rps", base: "86,600 rps" },
          { name: "grpc-unary (64-stream)", subZh: "vs Traefik 3.7.19 · P99 6.41 vs 8.17 ms (-21.6%)", subEn: "vs Traefik 3.7.19 · P99 6.41 vs 8.17 ms (-21.6%)", kfik: "53,111 rps", base: "28,619 rps" },
          { name: "https-http3 (QUIC SO_REUSEPORT)", subZh: "vs Traefik 3.7.19 · 中位 57.8k（峰值 70.1k）· P99 -34.9% · 5.2× 更省内存", subEn: "vs Traefik 3.7.19 · 57.8k med (70.1k peak) · P99 -34.9% · 5.2× less RSS", kfik: "57,821 rps", base: "33,713 rps" }
        ]
      },
      ai: {
        maxRatio: 3.0,
        baseName: "Traefik",
        items: [
          { name: "openai-stream (SSE fast filter)", subZh: "vs Traefik 3.7.19 · P99 4.21 vs 5.89 ms (-28.4%)", subEn: "vs Traefik 3.7.19 · P99 4.21 vs 5.89 ms (-28.4%)", kfik: "181,600 rps", base: "73,839 rps" },
          { name: "sse-finite (streaming)", subZh: "vs Traefik 3.7.19 · P99 4.08 vs 5.87 ms (-30.4%)", subEn: "vs Traefik 3.7.19 · P99 4.08 vs 5.87 ms (-30.4%)", kfik: "189,596 rps", base: "77,770 rps" },
          { name: "openai-json (/v1/chat)", subZh: "vs Traefik 3.7.19 · P99 4.40 vs 5.96 ms (-26.2%)", subEn: "vs Traefik 3.7.19 · P99 4.40 vs 5.96 ms (-26.2%)", kfik: "177,370 rps", base: "78,312 rps" }
        ]
      },
      rust: {
        maxRatio: 2.8,
        baseName: "Rust kfik",
        items: [
          { name: "http1-small (matrix105)", subZh: "vs 原 Rust kfik · P99 0.400 vs 1.636 ms", subEn: "vs Rust kfik · P99 0.400 vs 1.636 ms", kfik: "274,294 rps", base: "111,015 rps" },
          { name: "sse-finite (matrix105)", subZh: "vs 原 Rust kfik · P99 0.455 vs 1.419 ms", subEn: "vs Rust kfik · P99 0.455 vs 1.419 ms", kfik: "262,382 rps", base: "124,232 rps" },
          { name: "tcp64 (matrix105)", subZh: "vs 原 Rust kfik · P99 0.265 vs 0.813 ms", subEn: "vs Rust kfik · P99 0.265 vs 0.813 ms", kfik: "370,566 ops/s", base: "186,793 ops/s" },
          { name: "https-http2 (matrix105)", subZh: "vs 原 Rust kfik · P99 0.584 vs 1.008 ms", subEn: "vs Rust kfik · P99 0.584 vs 1.008 ms", kfik: "211,801 rps", base: "128,650 rps" },
          { name: "openai-json (matrix105)", subZh: "vs 原 Rust kfik · P99 0.470 vs 1.010 ms", subEn: "vs Rust kfik · P99 0.470 vs 1.010 ms", kfik: "242,556 rps", base: "148,130 rps" },
          { name: "https-http1 (matrix105)", subZh: "vs 原 Rust kfik · P99 0.606 vs 1.370 ms", subEn: "vs Rust kfik · P99 0.606 vs 1.370 ms", kfik: "210,364 rps", base: "131,469 rps" }
        ]
      },
      footprint: {
        maxRatio: 8.0,
        baseName: "Traefik",
        items: [
          { name: "L4/HTTP RSS", subZh: "实测常驻内存 16.6 MiB vs Traefik 123 MiB", subEn: "Active RSS 16.6 MiB vs Traefik 123 MiB", kfik: "16.6 MiB", base: "123 MiB" },
          { name: "TLS+H2 RSS", subZh: "高并发 TLS+H2 常驻内存 33.4 MiB vs 161 MiB", subEn: "Peak TLS+H2 RSS 33.4 MiB vs 161 MiB", kfik: "33.4 MiB", base: "161 MiB" }
        ]
      }
    };

    var curDim = "l4";
    function renderDim(dim) {
      curDim = dim;
      var group = DATA[dim] || DATA.l4;
      var zh = isZh();
      var maxVal = group.maxRatio;
      var basePct = (1.0 / maxVal) * 100;
      var baseName = group.baseName || "Traefik";
      rowsEl.innerHTML = group.items.map(function (it) {
        var kfik = parseFloat(it.kfik.replace(/,/g, ""));
        var baseline = parseFloat(it.base.replace(/,/g, ""));
        var ratio = dim === "footprint" ? baseline / kfik : kfik / baseline;
        var pct = Math.min(100, (ratio / maxVal) * 100);
        return (
          '<div class="kb-rust-row">' +
            '<div class="kb-rust-name">' + it.name + '<small>' + (zh ? it.subZh : it.subEn) + '</small></div>' +
            '<div class="kb-rust-track">' +
              '<div class="kb-rust-baseline" style="left:' + basePct.toFixed(1) + '%" title="' + baseName + ' = 1.00x">' +
                '<span class="kb-rust-baseline-lbl">' + baseName + ' 1.0x</span>' +
              '</div>' +
              '<div class="kb-rust-fill" style="width:0%" data-target-w="' + pct.toFixed(1) + '%"></div>' +
            '</div>' +
            '<div class="kb-rust-metrics">' +
              '<span><b>kfik</b><em>' + it.kfik + '</em></span>' +
              '<span class="is-rust"><b>' + baseName + '</b><em>' + it.base + '</em></span>' +
            '</div>' +
            '<div class="kb-rust-ratio">' + ratio.toFixed(2) + 'x</div>' +
          '</div>'
        );
      }).join("");

      window.requestAnimationFrame(function () {
        rowsEl.querySelectorAll(".kb-rust-fill[data-target-w]").forEach(function (bar) {
          bar.style.width = bar.getAttribute("data-target-w");
        });
      });
    }

    tabs.forEach(function (btn) {
      btn.addEventListener("click", function () {
        var dim = btn.getAttribute("data-rust-dim");
        tabs.forEach(function (b) { b.setAttribute("aria-pressed", b === btn ? "true" : "false"); });
        renderDim(dim);
      });
    });

    renderDim("l4");
  }

  function initFrameworkHome() {
    // 1. Initialize ALL klang-aligned FLIP Scroll-Morphing Code Spotlights
    document.querySelectorAll("[data-kb-scrolly]").forEach(initScrollySpotlight);

    // 2. Interactive 5-Dimension kfik vs Traefik & Rust Explorer
    initRustBenchExplorer();

    // 3. Subsystem Layer Filter
    var filterBtns = document.querySelectorAll("[data-pkg-filter]");
    var pkgCards = document.querySelectorAll("#kb-pkg-grid [data-pkg-cat]");
    if (filterBtns.length && pkgCards.length) {
      filterBtns.forEach(function (btn) {
        btn.addEventListener("click", function () {
          var cat = btn.getAttribute("data-pkg-filter");
          filterBtns.forEach(function (b) {
            b.setAttribute("aria-pressed", b === btn ? "true" : "false");
          });
          pkgCards.forEach(function (card) {
            card.hidden = (cat !== "all" && card.getAttribute("data-pkg-cat") !== cat);
          });
        });
      });
    }

    // 4. Copy buttons on syntax-highlighted code windows
    document.querySelectorAll("[data-kb-copy]").forEach(function (btn) {
      btn.addEventListener("click", function () {
        var text = btn.getAttribute("data-kb-copy") || "";
        copyText(
          text,
          btn,
          isZh() ? "代码已复制" : "Code copied"
        );
      });
    });
  }

  function initMermaid() {
    var nodes = Array.prototype.slice.call(document.querySelectorAll(".doc-body .mermaid"));
    if (!nodes.length) return;
    nodes.forEach(function (el) {
      if (!el.getAttribute("data-mermaid-src")) {
        el.setAttribute("data-mermaid-src", (el.textContent || "").trim());
      }
    });

    var renderSeq = 0;
    function getMermaidConfig() {
      var dark = document.documentElement.getAttribute("data-theme") === "dark";
      return {
        startOnLoad: false,
        securityLevel: "loose",
        theme: "base",
        flowchart: { htmlLabels: true, curve: "basis", useMaxWidth: true, nodeSpacing: 36, rankSpacing: 46 },
        themeVariables: dark ? {
          darkMode: true,
          background: "#111216",
          primaryColor: "#1b1d24",
          primaryTextColor: "#f4f5f8",
          primaryBorderColor: "#3a3f4e",
          lineColor: "#8b92a6",
          secondaryColor: "#16181f",
          tertiaryColor: "#1f222b",
          edgeLabelBackground: "#16181f",
          fontFamily: "var(--font)"
        } : {
          darkMode: false,
          background: "#ffffff",
          primaryColor: "#fafafa",
          primaryTextColor: "#18181b",
          primaryBorderColor: "#d4d4d8",
          lineColor: "#52525b",
          secondaryColor: "#f4f4f5",
          tertiaryColor: "#ffffff",
          edgeLabelBackground: "#ffffff",
          fontFamily: "var(--font)"
        }
      };
    }

    function renderAll() {
      if (!window.mermaid) return;
      try {
        window.mermaid.initialize(getMermaidConfig());
      } catch (e) {
        return;
      }
      nodes.forEach(function (el, idx) {
        var src = el.getAttribute("data-mermaid-src") || "";
        if (!src) return;
        renderSeq += 1;
        var uid = "kfik-mmd-" + renderSeq + "-" + idx;
        try {
          var p = window.mermaid.render(uid, src);
          Promise.resolve(p).then(function (res) {
            if (res && res.svg) {
              el.innerHTML = res.svg;
              el.classList.add("is-rendered");
            }
          }).catch(function () {});
        } catch (e) {}
      });
    }

    function loadScript(urls, i) {
      if (window.mermaid) {
        renderAll();
        return;
      }
      if (i >= urls.length) return;
      var s = document.createElement("script");
      s.src = urls[i];
      s.async = true;
      s.onload = function () { renderAll(); };
      s.onerror = function () { loadScript(urls, i + 1); };
      document.head.appendChild(s);
    }

    loadScript([
      "https://cdn.jsdelivr.net/npm/mermaid@11/dist/mermaid.min.js",
      "https://unpkg.com/mermaid@11/dist/mermaid.min.js"
    ], 0);

    var mo = new MutationObserver(function () { renderAll(); });
    mo.observe(document.documentElement, { attributes: true, attributeFilter: ["data-theme"] });
  }

  function init() {
    initTheme();
    initAccent();
    initKenseMegaNav();
    initMobileNav();
    enhanceCodeBlocks();
    initMermaid();
    enhanceTables();
    initAtlasAndLightbox();
    initHeroReelAndCmds();
    initFrameworkHome();
    initBackToTopFab();
    initLanguageDropdown();
    initFullSpecHash();
    initDocOutlineSpy();
    scrollActiveSidebar();
    syncAllPillBars(false);
    window.addEventListener("resize", function () { syncAllPillBars(false); }, { passive: true });
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
