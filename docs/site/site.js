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

    if (window.__kRefreshLocaleViews) window.__kRefreshLocaleViews();
    requestAnimationFrame(function () { syncAllPillBars(false); });
  }

  function themedDiagramUrl(url) {
    if (!url || url.indexOf("diagrams/svg/") === -1) return url;
    var clean = url.replace(/\/diagrams\/svg\/(zh\/)?dark\//, "/diagrams/svg/$1");
    var dark = document.documentElement.getAttribute("data-theme") === "dark";
    if (!dark) return clean;
    return clean.replace(/\/diagrams\/svg\/(zh\/)?([^/?#]+\.svg)/, "/diagrams/svg/$1dark/$2");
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
      if (!e.target.closest || !e.target.closest("[data-accent-picker],[data-lang]")) {
        closeShellMenus(false, window.__kCloseAccentEditor);
      }
    }, true);

    document.addEventListener("keydown", function (e) {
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

  // ---------- Zero-Reflow 60fps KProductIntro ----------
  var K_EXTRUDE_VERTICES = [
    [146, 72], [178, 72], [196, 90], [196, 350], [178, 368], [146, 368], [128, 350], [128, 90],
    [214, 206], [342, 72], [424, 72], [292, 220],
    [284, 206], [432, 368], [344, 368], [214, 236],
    [248, 188], [280, 220], [248, 252], [216, 220],
    [76, 124], [76, 316], [476, 124], [476, 316]
  ];

  var activeIntroCancel = null;

  function playProductIntro(forceReplay) {
    return false;
  }

  function _unusedPlayProductIntro(forceReplay) {
    var hero = document.querySelector("[data-k-intro-hero]");
    var curtain = document.querySelector("[data-k-product-intro]");
    if (!hero || !curtain) return false;

    var reduced = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    if ((reduced || document.hidden) && !forceReplay) return false;

    if (!forceReplay) {
      if (window.scrollY > 12 || (window.location.hash && window.location.hash.length > 1)) {
        return false;
      }
      var key = curtain.getAttribute("data-intro-key") || "kfik:product-intro:v1";
      var shouldPlay = false;
      try {
        var params = new URLSearchParams(window.location.search);
        if (params.get("intro") === "1") shouldPlay = true;
        var armed = sessionStorage.getItem("kfik:product-intro:armed") === "1";
        if (armed) {
          sessionStorage.removeItem("kfik:product-intro:armed");
          shouldPlay = true;
        }
        var ref = document.referrer || "";
        if (ref && ref.indexOf("/kfik/") === -1 && ref.indexOf("README.zh-CN") === -1) {
          shouldPlay = true;
        }
        if (!shouldPlay && sessionStorage.getItem(key) !== "1") {
          shouldPlay = true;
        }
        if (!shouldPlay) return false;
        sessionStorage.setItem(key, "1");
      } catch (e) {}
    } else {
      window.scrollTo(0, 0);
    }

    if (activeIntroCancel) activeIntroCancel();

    var backdrop = curtain.querySelector(".k-intro-backdrop");
    var stage = curtain.querySelector(".k-intro-stage");
    var baseGroup = curtain.querySelector(".k-intro-extrude-base");
    var edgesGroup = curtain.querySelector(".k-intro-extrude-edges");
    var targetTitle = hero.querySelector("[data-k-intro-title]");
    var targetLead = hero.querySelector("[data-k-intro-lead]");
    if (!backdrop || !stage || !baseGroup || !edgesGroup || !targetTitle || !targetLead) return false;

    var EXTRUDE_DX = 26;
    var EXTRUDE_DY = -34;
    var DRAW_END = 720;
    var EXTRUDE_AT = 720;
    var EXTRUDE_DUR = 380;
    var HANDOFF_AT = 1060;
    var MOVE_DUR = 640;
    var REVEAL_DUR = 280;
    var HANDOFF_END = HANDOFF_AT + MOVE_DUR;
    var TOTAL_MS = HANDOFF_END + REVEAL_DUR;

    edgesGroup.innerHTML = "";
    edgesGroup.setAttribute("stroke-dasharray", "1");
    edgesGroup.setAttribute("stroke-dashoffset", "1");
    K_EXTRUDE_VERTICES.forEach(function (pt) {
      var line = document.createElementNS(SVG_NS, "line");
      line.setAttribute("x1", pt[0]);
      line.setAttribute("y1", pt[1]);
      line.setAttribute("x2", pt[0] + EXTRUDE_DX);
      line.setAttribute("y2", pt[1] + EXTRUDE_DY);
      line.setAttribute("pathLength", "1");
      edgesGroup.appendChild(line);
    });

    var guidePaths = Array.prototype.map.call(
      curtain.querySelectorAll(".k-intro-guides [data-k-trace]"),
      function (el) { el.setAttribute("style", "opacity:0;stroke-dashoffset:1"); return { el: el, settled: false }; }
    );
    var outlinePaths = Array.prototype.map.call(
      curtain.querySelectorAll(".k-intro-outline [data-k-trace]"),
      function (el) { el.setAttribute("style", "opacity:0;stroke-dashoffset:1"); return { el: el, settled: false }; }
    );

    hero.removeAttribute("data-k-intro-playing");
    hero.removeAttribute("data-k-intro-settled");
    var vw = window.innerWidth || 1440;
    var vh = window.innerHeight || 900;
    var titleRect = targetTitle.getBoundingClientRect();
    var leadRect = targetLead.getBoundingClientRect();
    var gap = Math.max(18, Math.min(72, leadRect.top - titleRect.bottom));
    var stageAnchor = Math.max(vh * 0.54, Math.min(vh * 0.74, vh - titleRect.height - leadRect.height - 56));
    var titleDeltaY = stageAnchor - titleRect.top;
    var leadDeltaY = stageAnchor + titleRect.height + Math.min(gap, 26) - leadRect.top;

    var floatTitle = targetTitle.cloneNode(true);
    floatTitle.removeAttribute("id");
    floatTitle.removeAttribute("data-k-intro-title");
    floatTitle.setAttribute("aria-hidden", "true");
    floatTitle.className = "k-intro-floater k-intro-floater--title";
    floatTitle.style.cssText =
      "display:flex;flex-wrap:wrap;justify-content:center;align-items:center;gap:0.22em 0.26em;" +
      "font-family:var(--font-display);font-size:" + getComputedStyle(targetTitle).fontSize + ";" +
      "font-weight:580;letter-spacing:-0.055em;line-height:1.14;" +
      "left:" + titleRect.left.toFixed(2) + "px;top:" + titleRect.top.toFixed(2) + "px;" +
      "width:" + titleRect.width.toFixed(2) + "px;height:" + titleRect.height.toFixed(2) + "px;opacity:0;";
    var floatPrefix = floatTitle.querySelector(".k-title-prefix");

    var floatLead = targetLead.cloneNode(true);
    floatLead.removeAttribute("id");
    floatLead.removeAttribute("data-k-intro-lead");
    floatLead.setAttribute("aria-hidden", "true");
    floatLead.className = "k-lead k-intro-floater k-intro-floater--lead";
    floatLead.style.cssText =
      "left:" + leadRect.left.toFixed(2) + "px;top:" + leadRect.top.toFixed(2) + "px;" +
      "width:" + leadRect.width.toFixed(2) + "px;height:" + leadRect.height.toFixed(2) + "px;opacity:0;";

    var topbar = document.querySelector("header.topbar");
    var topbarH = topbar ? Math.max(48, topbar.getBoundingClientRect().height) : 56;
    var dark = document.documentElement.getAttribute("data-theme") === "dark";

    hero.setAttribute("data-k-intro-playing", "");
    document.body.setAttribute("data-k-intro-active", "");
    curtain.hidden = false;
    curtain.style.opacity = "1";
    curtain.appendChild(floatTitle);
    curtain.appendChild(floatLead);

    var words = Array.prototype.map.call(
      curtain.querySelectorAll("[data-k-intro-word]"),
      function (el, idx) {
        el.style.removeProperty("transform");
        var r = el.getBoundingClientRect();
        var right = el.getAttribute("data-intro-direction") === "right";
        return {
          el: el,
          delay: idx * 65,
          startX: right ? (-r.right - 40) : (vw - r.left + 40),
          driftX: right ? (vw * 0.045) : (-vw * 0.045),
          exitX: right ? (vw - r.left + vw * 0.08) : (-r.right - vw * 0.08)
        };
      }
    );

    var done = false;
    var settled = false;
    var topbarCleared = false;
    var startTs = null;
    var framesRun = 0;
    var rafId = 0;

    function clearTopbar() {
      if (topbarCleared) return;
      topbarCleared = true;
      if (topbar) {
        topbar.style.removeProperty("opacity");
        topbar.style.removeProperty("transform");
        topbar.style.removeProperty("pointer-events");
      }
    }

    function finish() {
      if (done) return;
      done = true;
      if (rafId) cancelAnimationFrame(rafId);
      clearTimeout(safetyTimer);
      window.removeEventListener("scroll", onScroll);
      window.removeEventListener("resize", finish);
      document.removeEventListener("keydown", onKey);
      if (floatTitle.parentNode) floatTitle.parentNode.removeChild(floatTitle);
      if (floatLead.parentNode) floatLead.parentNode.removeChild(floatLead);
      curtain.hidden = true;
      curtain.style.removeProperty("opacity");
      hero.removeAttribute("data-k-intro-playing");
      if (framesRun > 2) {
        hero.setAttribute("data-k-intro-settled", "");
      }
      document.body.removeAttribute("data-k-intro-active");
      clearTopbar();
      activeIntroCancel = null;
      document.dispatchEvent(new CustomEvent("klang:intro-done"));
    }

    function onScroll() {
      if (window.scrollY > 24) finish();
    }
    function onKey(e) {
      if (e.key === "Escape" || e.key === "Tab") finish();
    }
    window.addEventListener("scroll", onScroll, { passive: true });
    window.addEventListener("resize", finish, { passive: true });
    document.addEventListener("keydown", onKey);
    var safetyTimer = setTimeout(finish, TOTAL_MS + 360);
    activeIntroCancel = finish;

    function tick(now) {
      if (done) return;
      if (startTs === null) startTs = now;
      framesRun++;
      var elapsed = Math.max(0, now - startTs);
      if (elapsed >= TOTAL_MS) {
        finish();
        return;
      }

      var guideFade = 1 - easeOutCubic((elapsed - EXTRUDE_AT) / 220);
      if (guideFade > 0.001 || elapsed < EXTRUDE_AT + 240) {
        for (var i = 0; i < guidePaths.length; i++) {
          var gp = guidePaths[i];
          if (gp.settled) continue;
          var gDelay = i * 14;
          if (elapsed < gDelay) continue;
          var p = easeOutCubic((elapsed - gDelay) / 640);
          var ga = easeOutCubic((elapsed - gDelay) / 90) * 0.9 * guideFade;
          gp.el.setAttribute("style", "opacity:" + ga.toFixed(3) + ";stroke-dashoffset:" + (1 - p).toFixed(4));
          if (guideFade <= 0.001) gp.settled = true;
        }
      }

      for (var j = 0; j < outlinePaths.length; j++) {
        var op = outlinePaths[j];
        if (op.settled) continue;
        var oDelay = Math.min(56, j * 22);
        if (elapsed < oDelay) continue;
        var opP = easeInOut((elapsed - oDelay) / (DRAW_END - oDelay));
        var opA = easeOutCubic((elapsed - oDelay) / 85);
        op.el.setAttribute("style", "opacity:" + opA.toFixed(3) + ";stroke-dashoffset:" + (1 - opP).toFixed(4));
        if (opP >= 0.999 && opA >= 0.999) op.settled = true;
      }

      for (var w = 0; w < words.length; w++) {
        var ws = words[w];
        var arriveEnd = ws.delay + 540;
        var tx;
        if (elapsed <= arriveEnd) {
          tx = ws.startX * (1 - easeOutQuart((elapsed - ws.delay) / 540));
        } else if (elapsed <= HANDOFF_AT) {
          tx = ws.driftX * clamp01((elapsed - arriveEnd) / Math.max(1, HANDOFF_AT - arriveEnd));
        } else {
          tx = ws.driftX + (ws.exitX - ws.driftX) * easeInCubic((elapsed - HANDOFF_AT) / 560);
        }
        ws.el.style.transform = "translate3d(" + tx.toFixed(2) + "px,0,0)";
      }

      var ext = easeOutCubic((elapsed - EXTRUDE_AT) / EXTRUDE_DUR);
      baseGroup.setAttribute(
        "style",
        "opacity:" + (ext * 0.92).toFixed(3) + ";transform:translate3d(" + (EXTRUDE_DX * ext).toFixed(2) + "px," + (EXTRUDE_DY * ext).toFixed(2) + "px,0)"
      );
      edgesGroup.setAttribute(
        "style",
        "opacity:" + (ext * 0.84).toFixed(3) + ";stroke-dashoffset:" + (1 - ext).toFixed(4)
      );

      var stageOut = easeOutCubic((elapsed - (HANDOFF_AT - 30)) / 340);
      var stageScale = 1 + ext * 0.032 - stageOut * 0.085;
      var stageY = -50 - stageOut * 12;
      stage.style.transform = "translate3d(-50%," + stageY.toFixed(2) + "%,0) scale(" + stageScale.toFixed(4) + ")";
      stage.style.opacity = (1 - stageOut).toFixed(3);

      var appear = easeOutCubic((elapsed - EXTRUDE_AT) / 260);
      var moveP = easeMove((elapsed - HANDOFF_AT) / MOVE_DUR);
      var colorP = easeInOut((elapsed - HANDOFF_AT) / MOVE_DUR);

      floatTitle.style.opacity = appear.toFixed(3);
      floatTitle.style.transform = "translate3d(0," + (titleDeltaY * (1 - moveP)).toFixed(2) + "px,0)";
      var toInk = dark ? 250 : 9;
      var titleRgb = "rgb(" + lerpU8(245, toInk, colorP) + "," + lerpU8(247, toInk, colorP) + "," + lerpU8(250, toInk + (dark ? 0 : 2), colorP) + ")";
      floatTitle.style.color = titleRgb;
      if (floatPrefix) floatPrefix.style.color = titleRgb;

      floatLead.style.opacity = appear.toFixed(3);
      floatLead.style.transform = "translate3d(0," + (leadDeltaY * (1 - moveP)).toFixed(2) + "px,0)";
      var lr = dark ? 161 : 82;
      floatLead.style.color = "rgb(" + lerpU8(216, lr, colorP) + "," + lerpU8(220, lr, colorP) + "," + lerpU8(228, lr + 8, colorP) + ")";

      var bgTo = dark ? 0 : 255;
      backdrop.style.backgroundColor = "rgb(" + lerpU8(23, bgTo, colorP) + "," + lerpU8(23, bgTo, colorP) + "," + lerpU8(23, bgTo, colorP) + ")";

      if (elapsed >= HANDOFF_AT + 540) {
        clearTopbar();
      } else if (topbar) {
        var barP = easeOutCubic((elapsed - HANDOFF_AT) / 540);
        topbar.style.opacity = barP.toFixed(3);
        topbar.style.transform = "translate3d(0," + (-(topbarH + 16) * (1 - barP)).toFixed(2) + "px,0)";
        topbar.style.pointerEvents = "none";
      }

      if (elapsed >= HANDOFF_END) {
        if (!settled) {
          settled = true;
          hero.removeAttribute("data-k-intro-playing");
          hero.setAttribute("data-k-intro-settled", "");
          document.body.removeAttribute("data-k-intro-active");
        }
        var cAlpha = 1 - easeInOut((elapsed - HANDOFF_END) / REVEAL_DUR);
        curtain.style.opacity = cAlpha.toFixed(3);
      }

      rafId = requestAnimationFrame(tick);
    }

    window.__kStepIntroAt = function (ms) {
      if (done) return false;
      if (rafId) {
        cancelAnimationFrame(rafId);
        rafId = 0;
      }
      clearTimeout(safetyTimer);
      startTs = 0;
      tick(ms);
      if (rafId) {
        cancelAnimationFrame(rafId);
        rafId = 0;
      }
      return true;
    };

    tick(window.performance ? performance.now() : 0);
    return true;
  }

  // ---------- KUI GradientFloor (`流光底幕`) Backdrop — Aurora Emerald / Cerulean / Violet ----------
  function initOptics() {
    var canvas = document.querySelector("[data-k-optics]");
    var hero = document.querySelector(".k-cover");
    if (!canvas || !hero || !canvas.getContext) return;
    var ctx = canvas.getContext("2d");
    if (!ctx) return;

    var TEX_W = 128;
    var TEX_H = 76;
    var PAD_X = 16;
    var PAD_Y = 12;
    var GW = TEX_W + 2 * PAD_X;
    var GH = TEX_H + 2 * PAD_Y;
    var CYCLE_MS = 6800;
    var TAU = Math.PI * 2;
    var INV_SQRT3 = 0.57735026;

    // Distinct Aurora palette for K Language: Mint-Emerald (#00E0A4) -> Cerulean (#0088FF) -> Royal Violet (#7C3AED)
    var STOPS = [
      [0.0, 224 / 255, 164 / 255],
      [0.0, 136 / 255, 1.0],
      [124 / 255, 58 / 255, 237 / 255]
    ];

    canvas.width = TEX_W;
    canvas.height = TEX_H;

    var colorBuf = new Float32Array(GW * GH * 4);
    var colorTmp = new Float32Array(GW * GH * 4);
    var lightBuf = new Float32Array(GW * GH);
    var lightTmp = new Float32Array(GW * GH);
    var imgData = ctx.createImageData(TEX_W, TEX_H);
    var rgba = imgData.data;
    var topC = new Float32Array(GW);
    var topL = new Float32Array(GW);

    var inView = true;
    var raf = 0;
    var startMs = null;
    var lastPaintMs = 0;
    var cachedAspect = 0.42;

    function refreshAspect() {
      var r = canvas.getBoundingClientRect();
      if (r.width > 1 && r.height > 1) {
        cachedAspect = Math.max(0.24, Math.min(0.85, r.height / r.width));
      } else {
        cachedAspect = 0.42;
      }
    }

    function smoothThreePhase(t, p33, p66) {
      var s = Math.sin(t * TAU);
      var c = Math.cos(t * TAU);
      function interp(y0, y1, y2) {
        var a0 = (y0 + y1 + y2) / 3;
        var a1 = y0 - a0;
        var b1 = (y1 - y2) * INV_SQRT3;
        return a0 + a1 * c + b1 * s;
      }
      return [
        interp(0, p33[0], p66[0]),
        interp(0, p33[1], p66[1]),
        interp(1, p33[2], p66[2]),
        interp(1, p33[3], p66[3])
      ];
    }

    function crestYLayer0(svgX, crests) {
      if (svgX < 291.3 || svgX > 3155.8) return -1e9;
      var yA = crests[0], yB = crests[1], yC = crests[2], yD = crests[3], yE = crests[4];
      if (svgX <= 926.8) {
        var u = clamp01((svgX - 291.3) / (926.8 - 291.3));
        var inv = 1 - u;
        return inv * inv * inv * yB
          + 3 * inv * inv * u * (yB + 6)
          + 3 * inv * u * u * yA
          + u * u * u * yA;
      }
      if (svgX <= 1230.8) return yA;
      if (svgX <= 1510.8) return yA + (yE - yA) * ((svgX - 1230.8) / (1510.8 - 1230.8));
      if (svgX <= 1898.8) return yE;
      if (svgX <= 2189.3) return yE + (yD - yE) * ((svgX - 1898.8) / (2189.3 - 1898.8));
      if (svgX <= 2493.8) return yD;
      return yD + (yC - yD) * ((svgX - 2493.8) / (3155.8 - 2493.8));
    }

    function blurPlanar4(buf, scratch, w, h, sigmaX, sigmaY) {
      var rx = Math.max(1, Math.min(w >> 1, Math.round(sigmaX * 0.90)));
      var ry = Math.max(1, Math.min(h >> 1, Math.round(sigmaY * 0.90)));
      var invX = 1 / (2 * rx + 1);
      var invY = 1 / (2 * ry + 1);
      for (var pass = 0; pass < 3; pass++) {
        for (var y = 0; y < h; y++) {
          var row = y * w * 4;
          var a0 = 0, a1 = 0, a2 = 0, a3 = 0;
          for (var i = 0; i <= rx; i++) {
            a0 += buf[row]; a1 += buf[row + 1]; a2 += buf[row + 2]; a3 += buf[row + 3];
          }
          for (var j = 1; j <= rx; j++) {
            var sx = (y * w + Math.min(w - 1, j)) * 4;
            a0 += buf[sx]; a1 += buf[sx + 1]; a2 += buf[sx + 2]; a3 += buf[sx + 3];
          }
          for (var x = 0; x < w; x++) {
            var idx = (y * w + x) * 4;
            scratch[idx] = a0 * invX;
            scratch[idx + 1] = a1 * invX;
            scratch[idx + 2] = a2 * invX;
            scratch[idx + 3] = a3 * invX;
            var rem = (y * w + Math.max(0, x - rx)) * 4;
            var add = (y * w + Math.min(w - 1, x + rx + 1)) * 4;
            a0 += buf[add] - buf[rem];
            a1 += buf[add + 1] - buf[rem + 1];
            a2 += buf[add + 2] - buf[rem + 2];
            a3 += buf[add + 3] - buf[rem + 3];
          }
        }
        for (var cx = 0; cx < w; cx++) {
          var b0 = 0, b1 = 0, b2 = 0, b3 = 0;
          var topIdx = cx * 4;
          for (var p = 0; p <= ry; p++) {
            b0 += scratch[topIdx]; b1 += scratch[topIdx + 1]; b2 += scratch[topIdx + 2]; b3 += scratch[topIdx + 3];
          }
          for (var q = 1; q <= ry; q++) {
            var sy = (Math.min(h - 1, q) * w + cx) * 4;
            b0 += scratch[sy]; b1 += scratch[sy + 1]; b2 += scratch[sy + 2]; b3 += scratch[sy + 3];
          }
          for (var cy = 0; cy < h; cy++) {
            var outIdx = (cy * w + cx) * 4;
            buf[outIdx] = b0 * invY;
            buf[outIdx + 1] = b1 * invY;
            buf[outIdx + 2] = b2 * invY;
            buf[outIdx + 3] = b3 * invY;
            var remY = (Math.max(0, cy - ry) * w + cx) * 4;
            var addY = (Math.min(h - 1, cy + ry + 1) * w + cx) * 4;
            b0 += scratch[addY] - scratch[remY];
            b1 += scratch[addY + 1] - scratch[remY + 1];
            b2 += scratch[addY + 2] - scratch[remY + 2];
            b3 += scratch[addY + 3] - scratch[remY + 3];
          }
        }
      }
    }

    function blurPlanar1(buf, scratch, w, h, sigmaX, sigmaY) {
      var rx = Math.max(1, Math.min(w >> 1, Math.round(sigmaX * 0.90)));
      var ry = Math.max(1, Math.min(h >> 1, Math.round(sigmaY * 0.90)));
      var invX = 1 / (2 * rx + 1);
      var invY = 1 / (2 * ry + 1);
      for (var pass = 0; pass < 3; pass++) {
        for (var y = 0; y < h; y++) {
          var row = y * w;
          var acc = 0;
          for (var i = 0; i <= rx; i++) acc += buf[row];
          for (var j = 1; j <= rx; j++) acc += buf[row + Math.min(w - 1, j)];
          for (var x = 0; x < w; x++) {
            scratch[row + x] = acc * invX;
            acc += buf[row + Math.min(w - 1, x + rx + 1)] - buf[row + Math.max(0, x - rx)];
          }
        }
        for (var cx = 0; cx < w; cx++) {
          var accY = 0;
          for (var p = 0; p <= ry; p++) accY += scratch[cx];
          for (var q = 1; q <= ry; q++) accY += scratch[Math.min(h - 1, q) * w + cx];
          for (var cy = 0; cy < h; cy++) {
            buf[cy * w + cx] = accY * invY;
            accY += scratch[Math.min(h - 1, cy + ry + 1) * w + cx] - scratch[Math.max(0, cy - ry) * w + cx];
          }
        }
      }
    }

    function sampleGrad(svgY) {
      var g = clamp01((svgY - 423.3) / (894.3 - 423.3));
      var c0 = STOPS[0], c1 = STOPS[1], c2 = STOPS[2];
      if (g <= 0.302885) {
        var u = g / 0.302885;
        return [c0[0] + (c1[0] - c0[0]) * u, c0[1] + (c1[1] - c0[1]) * u, c0[2] + (c1[2] - c0[2]) * u];
      }
      if (g <= 0.673077) {
        var v = (g - 0.302885) / (0.673077 - 0.302885);
        return [c1[0] + (c2[0] - c1[0]) * v, c1[1] + (c2[1] - c1[1]) * v, c1[2] + (c2[2] - c1[2]) * v];
      }
      return c2;
    }

    function renderFloor(phase) {
      var contW = 2200;
      var contH = contW * cachedAspect;
      var crests, driftC, driftL;

      if (phase < 0) {
        crests = [583.4, 389.3, 456.3, 587.8, 318.8];
        driftC = [0, 0, 1, 1];
        driftL = [0, 0, 1, 1];
      } else {
        var shifted = (phase + 0.55) % 1;
        var a = shifted * TAU;
        crests = [
          565.65 + 79.55 * Math.sin(a - 0.52),
          291.70 + 109.60 * Math.sin(a + 2.25),
          361.45 + 109.85 * Math.sin(a - 1.38),
          565.40 + 79.60 * Math.sin(a + 3.10),
          429.30 + 109.50 * Math.sin(a + 1.18)
        ];
        driftC = smoothThreePhase(shifted, [-120, -20, 1.05, 1.08], [100, 12, 0.98, 0.96]);
        driftL = smoothThreePhase(shifted, [-100, -10, 1.03, 1.00], [85, 10, 0.98, 0.94]);
      }

      colorBuf.fill(0);
      lightBuf.fill(0);

      var cLeft = -581.3;
      var cTop = contH - 738.3;
      var cOx = cLeft + 3447.1 * 0.5;
      var cOy = cTop + 1514.1 * 0.7;

      var lLeft = -310.5;
      var lTop = contH - 523.5;
      var lOx = lLeft + 2904.96 * 0.5;
      var lOy = lTop + 1275.97 * 0.7;
      var lScale = 3447.1 / 2904.96;

      for (var gx = 0; gx < GW; gx++) {
        var u = (gx - PAD_X + 0.5) / TEX_W;
        var cx = u * contW;
        var lx0 = cOx + (cx - driftC[0] - cOx) / driftC[2] - cLeft;
        topC[gx] = crestYLayer0(lx0, crests);
        var lx1 = (lOx + (cx - driftL[0] - lOx) / driftL[2] - lLeft) * lScale;
        topL[gx] = crestYLayer0(lx1, crests);
      }

      var dy0 = Math.max(1, Math.abs(contH / TEX_H / driftC[3]));
      var dy1 = Math.max(1, Math.abs((contH / TEX_H / driftL[3]) * lScale));

      for (var gy = 0; gy < GH; gy++) {
        var v = (gy - PAD_Y + 0.5) / TEX_H;
        var cy = v * contH;
        var ly0 = cOy + (cy - driftC[1] - cOy) / driftC[3] - cTop;
        var ly1 = (lOy + (cy - driftL[1] - lOy) / driftL[3] - lTop) * lScale;
        var botCov0 = clamp01((1222.8 - ly0) / dy0 + 0.5);
        var botCov1 = clamp01((1222.8 - ly1) / dy1 + 0.5);
        var rgb = sampleGrad(ly0);
        var row = gy * GW;

        for (var col = 0; col < GW; col++) {
          if (botCov0 > 0 && topC[col] > -1e8) {
            var cov0 = clamp01((ly0 - topC[col]) / dy0 + 0.5) * botCov0;
            if (cov0 > 0) {
              var ci = (row + col) * 4;
              colorBuf[ci] = rgb[0] * cov0;
              colorBuf[ci + 1] = rgb[1] * cov0;
              colorBuf[ci + 2] = rgb[2] * cov0;
              colorBuf[ci + 3] = cov0;
            }
          }
          if (botCov1 > 0 && topL[col] > -1e8) {
            var cov1 = clamp01((ly1 - topL[col]) / dy1 + 0.5) * botCov1;
            if (cov1 > 0) {
              lightBuf[row + col] = 0.80 * cov1;
            }
          }
        }
      }

      var pxPerUnitX = TEX_W / contW;
      var pxPerUnitY = TEX_H / contH;
      blurPlanar4(colorBuf, colorTmp, GW, GH, 145.65 * pxPerUnitX, 145.65 * pxPerUnitY);
      blurPlanar1(lightBuf, lightTmp, GW, GH, 122.74 * pxPerUnitX, 122.74 * pxPerUnitY);

      var bg = document.documentElement.getAttribute("data-theme") === "dark" ? 0 : 1;
      for (var y = 0; y < TEX_H; y++) {
        for (var x = 0; x < TEX_W; x++) {
          var src = (y + PAD_Y) * GW + (x + PAD_X);
          var src4 = src * 4;
          var pr = colorBuf[src4];
          var pg = colorBuf[src4 + 1];
          var pb = colorBuf[src4 + 2];
          var ca = clamp01(colorBuf[src4 + 3]);
          var la = clamp01(lightBuf[src]);
          var dst = (y * TEX_W + x) * 4;
          rgba[dst] = Math.round(clamp01(bg * (1 - ca) + pr + la) * 255);
          rgba[dst + 1] = Math.round(clamp01(bg * (1 - ca) + pg + la) * 255);
          rgba[dst + 2] = Math.round(clamp01(bg * (1 - ca) + pb + la) * 255);
          rgba[dst + 3] = 255;
        }
      }

      ctx.putImageData(imgData, 0, 0);
      canvas.hidden = false;
    }

    function drawFrame(now) {
      raf = 0;
      var reduced = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
      if (reduced) {
        renderFloor(-1);
        return;
      }
      if (!inView || document.hidden || hero.hasAttribute("data-k-intro-playing")) return;
      if (startMs === null) startMs = now;
      if (lastPaintMs === 0 || now - lastPaintMs >= 42) {
        lastPaintMs = now;
        renderFloor(((now - startMs) % CYCLE_MS) / CYCLE_MS);
      }
      raf = requestAnimationFrame(drawFrame);
    }

    function kick() {
      if (document.hidden) {
        renderFloor(0.18);
        return;
      }
      if (!raf && inView) {
        raf = requestAnimationFrame(drawFrame);
      }
    }

    // Paint initial frame immediately so first paint & theme toggle are instant
    canvas.hidden = false;
    refreshAspect();
    renderFloor(window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches ? -1 : 0.18);

    if ("IntersectionObserver" in window) {
      var io = new IntersectionObserver(function (entries) {
        inView = !!(entries[0] && entries[0].isIntersecting);
        if (inView) kick();
      }, { threshold: 0.05 });
      io.observe(hero);
    }

    if ("MutationObserver" in window) {
      var mo = new MutationObserver(function () {
        lastPaintMs = 0;
        var now = window.performance ? performance.now() : 0;
        renderFloor(startMs === null ? 0.18 : (((now - startMs) % CYCLE_MS) / CYCLE_MS));
      });
      mo.observe(document.documentElement, { attributes: true, attributeFilter: ["data-theme"] });
    }

    window.addEventListener("resize", function () {
      refreshAspect();
      lastPaintMs = 0;
      kick();
    }, { passive: true });

    document.addEventListener("klang:intro-done", kick);
    document.addEventListener("visibilitychange", kick);
    kick();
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

  // ---------- 01: Interactive Live KBoot Architecture & Distributed Runtime Studio ----------
  function initLiveStudio() {
    var shell = document.getElementById("k-studio-shell");
    if (!shell) return;

    var studioTabs = document.querySelectorAll("[data-studio-tab]");
    var panes = shell.querySelectorAll("[data-studio-pane]");
    studioTabs.forEach(function (btn) {
      btn.addEventListener("click", function () {
        var target = btn.getAttribute("data-studio-tab");
        studioTabs.forEach(function (b) { b.setAttribute("aria-pressed", b === btn ? "true" : "false"); });
        panes.forEach(function (p) { p.hidden = p.getAttribute("data-studio-pane") !== target; });
        syncPillBar(btn.closest("[data-k-pill-bar]"), true);
        stopStackAuto();
      });
    });

    // --- Applet 1: 5 Compile-Time Convention Namespaces ---
    var stepBtns = shell.querySelectorAll("[data-stack-step]");
    var segScope = document.getElementById("k-seg-scope");
    var segGrow = document.getElementById("k-seg-grow");
    var segGrowLbl = document.getElementById("k-seg-grow-lbl");
    var spCursor = document.getElementById("k-sp-cursor");
    var spReadout = document.getElementById("k-sp-readout");
    var lineTag = document.getElementById("k-stack-line-tag");
    var narr = document.getElementById("k-stack-narr");
    var heapStatus = document.getElementById("k-heap-status");
    var codeLines = shell.querySelectorAll("#k-stack-code .k-sim-line");
    var nextBtn = document.getElementById("k-stack-next");
    var autoBtn = document.getElementById("k-stack-auto");

    var curStep = 0;
    var autoTimer = null;

    function stopStackAuto() {
      if (autoTimer) { clearInterval(autoTimer); autoTimer = null; }
      if (autoBtn) autoBtn.setAttribute("aria-pressed", "false");
    }

    function renderStackStep(step) {
      curStep = step % 4;
      stepBtns.forEach(function (b) {
        b.setAttribute("aria-pressed", Number(b.getAttribute("data-stack-step")) === curStep ? "true" : "false");
      });
      codeLines.forEach(function (ln) {
        ln.classList.toggle("is-active", Number(ln.getAttribute("data-line")) === curStep);
      });
      var zh = isZh();
      if (curStep === 0) {
        if (segScope) segScope.style.width = "0%";
        if (segGrow) segGrow.style.width = "0%";
        if (spCursor) spCursor.style.left = "25%";
        if (spReadout) spReadout.textContent = "DDL + Indexes · 0 reflection";
        if (lineTag) lineTag.textContent = "namespace kboot_models";
        if (heapStatus) heapStatus.textContent = "CREATE TABLE orders + CREATE INDEX";
        if (narr) narr.textContent = zh
          ? "bootstrap_app(db) 在编译期遍历 kboot_models，为每个 @Table / @Column / @PrimaryKey / @Indexed 生成建表与索引 SQL，零运行时扫描。"
          : "bootstrap_app(db) expands kboot_models at compile time, emitting CREATE TABLE & INDEX DDL for every @Table / @Column / @Indexed struct.";
      } else if (curStep === 1) {
        if (segScope) segScope.style.width = "35%";
        if (segGrow) segGrow.style.width = "0%";
        if (spCursor) spCursor.style.left = "60%";
        if (spReadout) spReadout.textContent = "Prefix8 Router + OpenAPI 3.1.0";
        if (lineTag) lineTag.textContent = "namespace kboot_routes";
        if (heapStatus) heapStatus.textContent = "/openapi.json · /_routes · 405 Allow";
        if (narr) narr.textContent = zh
          ? "kboot_routes 按 3 遍特异性排序（静态路由永远优先于 {id} 参数路由），编译期织入 @RequireRole、@Throttle、@CacheControl 与 OpenAPI 3.1.0 文档。"
          : "kboot_routes compiles 3-pass specificity dispatch (static beats {id} params) with @RequireRole, @Throttle, @CacheControl & live /openapi.json.";
      } else if (curStep === 2) {
        if (segScope) segScope.style.width = "35%";
        if (segGrow) segGrow.style.width = "25%";
        if (segGrowLbl) segGrowLbl.textContent = "listeners + jobs";
        if (spCursor) spCursor.style.left = "85%";
        if (spReadout) spReadout.textContent = "Events + Workers + Cron + Workflows";
        if (lineTag) lineTag.textContent = "kboot_listeners & kboot_jobs";
        if (heapStatus) heapStatus.textContent = "uow_dispatch_listeners + run_worker_once";
        if (narr) narr.textContent = zh
          ? "kboot_listeners、kboot_jobs 与 kboot_workflows 自动注册领域事件订阅、租约队列 Worker、5 字段 Cron 与持久化工作流，无需任何手动注册表。"
          : "kboot_listeners, kboot_jobs, and kboot_workflows wire domain event fan-out, lease-fenced workers, Cron ticks, and durable workflows automatically.";
      } else {
        if (segScope) segScope.style.width = "35%";
        if (segGrow) segGrow.style.width = "38%";
        if (segGrowLbl) segGrowLbl.textContent = "LTO native (~240 KB)";
        if (spCursor) spCursor.style.left = "96%";
        if (spReadout) spReadout.textContent = "Clang -O3 --lto · ~240 KB Binary";
        if (lineTag) lineTag.textContent = "serve_app() · single binary";
        if (heapStatus) heapStatus.textContent = "/health · /ready · /metrics · 0 GC";
        if (narr) narr.textContent = zh
          ? "serve_app() 一行启动 Keep-Alive Reactor、内建 /health /ready /metrics /openapi.json 以及周期维护时钟，产出 ~240 KB 无 GC 原生二进制！"
          : "serve_app() launches the Keep-Alive reactor, built-in /health /ready /metrics /openapi.json, and maintenance ticks inside one ~240 KB native binary.";
      }
    }

    stepBtns.forEach(function (b) {
      b.addEventListener("click", function () {
        stopStackAuto();
        renderStackStep(Number(b.getAttribute("data-stack-step")));
      });
    });
    if (nextBtn) nextBtn.addEventListener("click", function () { stopStackAuto(); renderStackStep((curStep + 1) % 4); });
    if (autoBtn) {
      autoBtn.addEventListener("click", function () {
        if (autoTimer) { stopStackAuto(); }
        else {
          autoBtn.setAttribute("aria-pressed", "true");
          renderStackStep((curStep + 1) % 4);
          autoTimer = setInterval(function () { renderStackStep((curStep + 1) % 4); }, 1500);
        }
      });
    }
    renderStackStep(0);

    // --- Applet 2: CAS Optimistic Locking & Transactional Outbox ---
    var ltBtns = shell.querySelectorAll("[data-lt-case]");
    var ltCode = document.getElementById("k-lt-code");
    var ltOut = document.getElementById("k-lt-output");
    var ltGraph = document.getElementById("k-lt-graph");
    var ltBadge = document.getElementById("k-lt-badge");
    var ltStatus = document.getElementById("k-lt-status-tag");
    var ltFile = document.getElementById("k-lt-file");

    var curLtCase = "safe";
    function renderLifetimeCase(kind) {
      curLtCase = kind;
      var zh = isZh();
      ltBtns.forEach(function (b) {
        b.setAttribute("aria-pressed", b.getAttribute("data-lt-case") === kind ? "true" : "false");
      });
      if (kind === "safe") {
        if (ltFile) ltFile.textContent = "uow_outbox_commit.k";
        if (ltBadge) { ltBadge.className = "k-diag-pill k-diag-pill--ok"; ltBadge.textContent = zh ? "OutboxRelay.tla · VERDICT PASS" : "OutboxRelay.tla · VERDICT PASS"; }
        if (ltStatus) ltStatus.textContent = "ACID OK";
        if (ltCode) ltCode.innerHTML =
          '<span class="kw">let</span> tx_err = ctx.db.<span class="fn">transaction</span>() {\n' +
          '    <span class="kw">let</span> e1 = kboot_orm::<span class="fn">db_cas_version</span>(ctx.db, <span class="str">"accounts"</span>, meta);\n' +
          '    <span class="kw">if</span> e1.<span class="fn">is_ok</span>() { <span class="kw">let</span> _, e2 = kboot_orm::<span class="fn">flush_uow_outbox</span>(ctx.db, uow); e2 } <span class="kw">else</span> { e1 }\n' +
          '};\n' +
          'kboot_ddd::<span class="fn">uow_commit</span>(uow); kboot_ddd::<span class="fn">uow_dispatch_listeners</span>(uow, ctx);';
        if (ltOut) ltOut.innerHTML =
          '<span class="diag-ok">✓ OptimisticLock.tla + OutboxRelay.tla PASS</span>\n' +
          '  • UPDATE accounts SET version = 2 WHERE id = ? AND version = 1 (1 row)\n' +
          '  • INSERT INTO _kboot_outbox (...) committed in identical ACID txn';
        if (ltGraph) ltGraph.innerHTML = zh
          ? "<strong>原子一致性保证：</strong>聚合根版本推进与领域事件落盘位于同一 SQLite/PG 事务内，中继器按单调 <code>lease_epoch</code> 认领，绝无重复发布。"
          : "<strong>Atomic Consistency:</strong> Aggregate version increment and outbox staging commit in one ACID transaction; relayers fence with monotonic <code>lease_epoch</code>.";
      } else if (kind === "escape") {
        if (ltFile) ltFile.textContent = "cas_race_conflict.k";
        if (ltBadge) { ltBadge.className = "k-diag-pill k-diag-pill--err"; ltBadge.textContent = zh ? "CAS 冲突 · HTTP 409 (0 更新丢失)" : "CAS Conflict · HTTP 409 (0 Lost Updates)"; }
        if (ltStatus) ltStatus.textContent = "HTTP 409";
        if (ltCode) ltCode.innerHTML =
          '<span class="cm">// ' + (zh ? "进程 A 与 B 同时读取 version=1；A 先提交升至 version=2" : "Process A & B both load version=1; A commits version=2 first") + '</span>\n' +
          '<span class="kw">let</span> err_b = kboot_orm::<span class="fn">db_cas_version</span>(db, <span class="str">"accounts"</span>, <span class="err-wave">meta_b</span>);\n' +
          '<span class="cm">// WHERE id = \'acc_1\' AND version = 1  ->  0 rows affected!</span>\n' +
          'assert(kboot_ddd::<span class="fn">error_http_status</span>(err_b) == 409);';
        if (ltOut) ltOut.innerHTML =
          '<span class="diag-err">HTTP 409 Conflict</span>: optimistic concurrency conflict on aggregate `acc_1`\n' +
          '  • expected loaded_version=1, current DB version=2\n' +
          '  • 60-way 3-process debit storm result: 0 lost updates, exact balance';
        if (ltGraph) ltGraph.innerHTML = zh
          ? "<strong>零更新丢失：</strong>由 <code>OptimisticLock.tla</code> 穷举验证，并在 3 进程 <code>ledger-svc</code> 60 并发扣款风暴下实测零丢失。"
          : "<strong>Zero Lost Updates:</strong> Exhaustively checked in <code>OptimisticLock.tla</code> and proven under 60 concurrent debits across 3 OS processes.";
      } else {
        if (ltFile) ltFile.textContent = "uow_rollback_atomic.k";
        if (ltBadge) { ltBadge.className = "k-diag-pill k-diag-pill--ok"; ltBadge.textContent = zh ? "事务回滚 · 0 条幻影事件" : "Rollback · 0 Phantom Events"; }
        if (ltStatus) ltStatus.textContent = "0 PHANTOMS";
        if (ltCode) ltCode.innerHTML =
          'kboot_orm::<span class="fn">db_begin</span>(db);\n' +
          '<span class="kw">let</span> written, _ = kboot_orm::<span class="fn">flush_uow_outbox</span>(db, uow); <span class="cm">// written == 1</span>\n' +
          'kboot_orm::<span class="fn">db_rollback</span>(db);                          <span class="cm">// DB rollback!</span>\n' +
          'kboot_ddd::<span class="fn">uow_rollback</span>(uow);\n' +
          'assert(kboot_orm::<span class="fn">outbox_count_status</span>(db, <span class="str">"pending"</span>) == 0);';
        if (ltOut) ltOut.innerHTML =
          '<span class="diag-ok">✓ OutboxRelay.tla RollbackAtomicity invariant holds</span>\n' +
          '  • _kboot_outbox rows rolled back atomically with aggregate table\n' +
          '  • 0 in-process @EventListener calls fired, 0 phantom webhooks';
        if (ltGraph) ltGraph.innerHTML = zh
          ? "<strong>零幻影事件：</strong>一旦业务事务失败回滚，暂存的外箱记录同步撤销，下游微服务永远不会收到未提交状态的假事件。"
          : "<strong>Zero Phantom Events:</strong> Rolling back the DB transaction erases staged outbox rows atomically, so downstream consumers never see ghost events.";
      }
    }
    ltBtns.forEach(function (b) { b.addEventListener("click", function () { renderLifetimeCase(b.getAttribute("data-lt-case")); }); });
    renderLifetimeCase("safe");

    // --- Applet 3: Lease-Fenced Queue & Atomic Workflow Signal ---
    var bceBtns = shell.querySelectorAll("[data-bce-mode]");
    var bceK = document.getElementById("k-bce-kcode");
    var bceAsm = document.getElementById("k-bce-asm");
    var bceBadge = document.getElementById("k-bce-badge");
    var bceInsn = document.getElementById("k-bce-insn-tag");
    var bceSrcTitle = document.getElementById("k-bce-src-title");

    var curBceMode = "on";
    function renderBceMode(mode) {
      curBceMode = mode;
      var zh = isZh();
      bceBtns.forEach(function (b) { b.setAttribute("aria-pressed", b.getAttribute("data-bce-mode") === mode ? "true" : "false"); });
      if (mode === "on") {
        if (bceSrcTitle) bceSrcTitle.textContent = "kboot_queue.k · JobQueueLease.tla";
        if (bceBadge) { bceBadge.className = "k-diag-pill k-diag-pill--ok"; bceBadge.textContent = zh ? "JobQueueLease.tla · 僵尸 Worker 严格 409 拦截" : "JobQueueLease.tla · Stale Worker Rejected (409)"; }
        if (bceInsn) bceInsn.textContent = "monotonic lease_epoch";
        if (bceK) bceK.innerHTML =
          '<span class="cm">// ' + (zh ? "Worker 1 认领任务 (epoch=1) 后假死；租约过期被 Worker 2 回收 (epoch=2)" : "Worker 1 claims (epoch=1) & stalls; Worker 2 reclaims (epoch=2)") + '</span>\n' +
          '<span class="kw">let</span> c1, _ = kboot_queue::<span class="fn">claim_next_with_lease</span>(db, <span class="str">"default"</span>, t0, 500, w1, pay);\n' +
          '<span class="kw">let</span> _, _  = kboot_queue::<span class="fn">reclaim_expired_leases</span>(db, <span class="str">"default"</span>, t0 + 1000);\n' +
          '<span class="kw">let</span> c2, _ = kboot_queue::<span class="fn">claim_next_with_lease</span>(db, <span class="str">"default"</span>, t0 + 1000, 500, w2, pay);\n' +
          '<span class="cm">// ' + (zh ? "苏醒的僵尸 Worker 1 试图提交完成 -> 被 409 拒绝！" : "Zombie Worker 1 wakes and tries job_complete -> 409 REJECTED!") + '</span>\n' +
          '<span class="kw">let</span> e_stale = kboot_queue::<span class="fn">job_complete</span>(db, w1); <span class="cm">// HTTP 409!</span>';
        if (bceAsm) bceAsm.innerHTML =
          '<span class="cm"># SQL Fencing Guard (JobQueueLease.tla)</span>\n' +
          '<span class="asm-fast">UPDATE _kboot_jobs</span>\n' +
          '  SET status = \'completed\'\n' +
          '  WHERE id = ? AND status = \'running\'\n' +
          '    <span class="asm-fast">AND lease_epoch = ?</span>   <span class="cm">-- w1.epoch=1 != db.epoch=2 -> 0 rows!</span>\n\n' +
          '<span class="diag-ok">✓ Batch counters &amp; parent->child chain handoff remain exact</span>';
      } else {
        if (bceSrcTitle) bceSrcTitle.textContent = "kboot_workflow.k · WorkflowSignal.tla";
        if (bceBadge) { bceBadge.className = "k-diag-pill k-diag-pill--ok"; bceBadge.textContent = zh ? "WorkflowSignal.tla · 零丢失唤醒 & 终态不可变" : "WorkflowSignal.tla · Zero Lost Wakeups & Saga Safety"; }
        if (bceInsn) bceInsn.textContent = "BEGIN IMMEDIATE";
        if (bceK) bceK.innerHTML =
          '<span class="ty">@WorkflowDef</span>(<span class="str">"merchant_payout"</span>, 1)\n' +
          '<span class="kw">fn</span> <span class="fn">kboot_workflows::merchant_payout</span>(db: <span class="kw">const</span> Db&amp;, ctx: Ctx&amp;, id: <span class="kw">const</span> u8[:]) -&gt; bool {\n' +
          '    <span class="kw">let</span> ok1 = kboot_workflow::<span class="fn">wf_step</span>(db, id, <span class="str">"reserve_funds"</span>, out) { ... };\n' +
          '    <span class="kw">if</span> !kboot_workflow::<span class="fn">wf_wait_signal</span>(db, id, <span class="str">"compliance.decision"</span>, sig) {\n' +
          '        <span class="kw">return</span> false; <span class="cm">// ' + (zh ? "原子挂起，先到/后到信号均零丢失" : "atomic park; pre/post signals never lost") + '</span>\n' +
          '    }\n' +
          '    <span class="kw">return</span> kboot_workflow::<span class="fn">wf_complete</span>(db, id, sig[..]).<span class="fn">is_ok</span>();\n' +
          '}';
        if (bceAsm) bceAsm.innerHTML =
          '<span class="cm"># Verified Invariants (WorkflowSignal.tla)</span>\n' +
          '<span class="asm-fast">1. ZeroLostWakeup</span>:   BEGIN IMMEDIATE checks inbox before parking\n' +
          '<span class="asm-fast">2. SingleConsume</span>:    each signal consumed at most once\n' +
          '<span class="asm-fast">3. SagaCompensated</span>:  wf_mark_compensated blocks wf_complete (409)\n' +
          '<span class="asm-fast">4. TerminalImmutable</span>: completed/failed workflows refuse mutation';
      }
    }
    bceBtns.forEach(function (b) { b.addEventListener("click", function () { renderBceMode(b.getAttribute("data-bce-mode")); }); });
    renderBceMode("on");

    // --- Applet 4: 5-Process KPM Mesh Failover & CircuitBreaker ---
    var nodeBtns = shell.querySelectorAll("[data-node]");
    var cordisTitle = document.getElementById("k-cordis-title");
    var cordisAbi = document.getElementById("k-cordis-abi");
    var cordisDetail = document.getElementById("k-cordis-detail");
    var cordisLog = document.getElementById("k-cordis-log");
    var cordisGenBadge = document.getElementById("k-cordis-gen-badge");
    var tcpGeneration = document.getElementById("k-tcp-generation");
    var meshPeers = document.getElementById("k-mesh-peers");
    var swapBtn = document.getElementById("k-cordis-swap");
    var faultBtn = document.getElementById("k-cordis-fault");

    var meshState = 0; // 0=3/3 healthy, 1=ledger-0 killed (failover), 2=all stopped (OPEN), 3=recovered (HALF_OPEN->CLOSED)
    var curNode = "tcp";

    var NODE_SPECS = {
      tcp: {
        abi: "ServiceRegistry · TTL Lease",
        zh: "ledger-0 监听 :19100，定期续约服务心跳；承接 CAS 扣款、分布式锁与 HMAC Webhook 收件箱。",
        en: "ledger-0 listens on :19100 with lease-fenced heartbeats; serves CAS debits, DistributedLock & HMAC Webhook Inbox."
      },
      policy: {
        abi: "Round-Robin Failover",
        zh: "ledger-1 (:19101) 与 ledger-2 (:19102) 组成多活副本，任意节点被 kpm stop 后网关无缝切流。",
        en: "ledger-1 (:19101) and ledger-2 (:19102) form live peers; killing any node triggers instant gateway Round-Robin failover."
      },
      diagnostics: {
        abi: "CircuitBreaker.tla",
        zh: "2 个 gateway-svc 实例共享熔断状态机（Closed → Open → HalfOpen 单探针）与跨进程 Idempotency-Key 去重。",
        en: "2 gateway-svc processes enforce CircuitBreaker (Closed → Open → HalfOpen 1-probe cap) and cross-process Idempotency-Key."
      }
    };

    function renderCordisNode(id, customLog) {
      curNode = id;
      nodeBtns.forEach(function (b) { b.classList.toggle("is-selected", b.getAttribute("data-node") === id); });
      var spec = NODE_SPECS[id] || NODE_SPECS.tcp;
      if (cordisTitle) cordisTitle.textContent = "5-Process KPM Mesh · " + (id === "tcp" ? "ledger-0" : (id === "policy" ? "ledger-1/2" : "gateway-0/1"));
      if (cordisAbi) cordisAbi.textContent = spec.abi;
      if (cordisDetail) cordisDetail.textContent = isZh() ? spec.zh : spec.en;
      if (cordisLog) {
        cordisLog.innerHTML = customLog || (
          "[kpm]    3 x ledger-svc (:19100..19102) + 2 x gateway-svc (:19200..19201) ONLINE\n" +
          "[mesh]   ServiceRegistry healthy=3 · CircuitBreaker=CLOSED · 0 dropped requests"
        );
      }
    }

    nodeBtns.forEach(function (b) { b.addEventListener("click", function () { renderCordisNode(b.getAttribute("data-node")); }); });

    if (swapBtn) {
      swapBtn.addEventListener("click", function () {
        meshState = meshState === 1 ? 0 : 1;
        var zh = isZh();
        if (meshState === 1) {
          if (tcpGeneration) tcpGeneration.textContent = "STOPPED (kpm stop ledger-0)";
          if (meshPeers) meshPeers.textContent = "absorbing 100% traffic · 10/10 OK";
          if (cordisGenBadge) cordisGenBadge.textContent = zh ? "故障转移成功：2/3 健康 · 10/10 RPC 成功" : "Failover OK: 2/3 healthy · 10/10 RPCs OK";
          renderCordisNode("policy",
            "[kpm]    $ kpm stop ledger-0  (PID terminated)\n" +
            "[mesh]   gateway-0 detected ECONNREFUSED on :19100 -> Round-Robin failover to :19101/:19102\n" +
            "[result] 10/10 proxy debits succeeded · 0 user-visible errors"
          );
        } else {
          if (tcpGeneration) tcpGeneration.textContent = "healthy · heartbeat active";
          if (meshPeers) meshPeers.textContent = "healthy · Round-Robin standby";
          if (cordisGenBadge) cordisGenBadge.textContent = zh ? "熔断器：CLOSED · 3/3 健康" : "CircuitBreaker: CLOSED · 3/3 healthy";
          renderCordisNode("tcp");
        }
      });
    }

    if (faultBtn) {
      faultBtn.addEventListener("click", function () {
        var zh = isZh();
        if (meshState !== 2) {
          meshState = 2;
          if (tcpGeneration) tcpGeneration.textContent = "STOPPED";
          if (meshPeers) meshPeers.textContent = "STOPPED (all 3 ledgers down)";
          if (cordisGenBadge) cordisGenBadge.textContent = zh ? "熔断器：OPEN (HTTP 503 circuit_open)" : "CircuitBreaker: OPEN (HTTP 503 circuit_open)";
          renderCordisNode("diagnostics",
            "[kpm]    all 3 ledger-svc instances stopped -> failure_count reached threshold (3)\n" +
            "[mesh]   CircuitBreaker transitioned CLOSED -> OPEN (fast-fail 503 circuit_open)\n" +
            "[tip]    click again to restart ledgers and observe HalfOpen (1 probe) -> CLOSED recovery"
          );
        } else {
          meshState = 0;
          if (tcpGeneration) tcpGeneration.textContent = "healthy · restarted";
          if (meshPeers) meshPeers.textContent = "healthy · restarted";
          if (cordisGenBadge) cordisGenBadge.textContent = zh ? "自愈完成：HalfOpen (1 探针) → CLOSED" : "Recovered: HalfOpen (1 probe) → CLOSED";
          renderCordisNode("diagnostics",
            "[kpm]    restarted ledger-0/1/2 · reset_timeout_ms elapsed\n" +
            "[mesh]   admitted 1 bounded HalfOpen probe (half_open_max_probes=1) -> 200 OK!\n" +
            "[mesh]   CircuitBreaker transitioned HALF_OPEN -> CLOSED (failure_count reset to 0)"
          );
        }
      });
    }
    renderCordisNode("tcp");
    window.__kRefreshStudioLocale = function () {
      renderStackStep(curStep);
      renderLifetimeCase(curLtCase);
      renderBceMode(curBceMode);
      renderCordisNode(curNode);
    };
  }

  // ---------- 02: Pure-K Benchmark Explorer ----------
  function initBenchExplorer() {
    var container = document.getElementById("k-bench-rows");
    if (!container) return;
    var metricBtns = document.querySelectorAll("[data-bench-metric]");

    var GROUPS = {
      parse: {
        max: 85.0,
        rows: [
          { name: "match_route_20_table", subZh: "Prefix8 编译期 20 路由表匹配", subEn: "Prefix8 compile-time 20-route table", val: 80.13, label: "80.13M ops/s" },
          { name: "validate_struct", subZh: "128B ASCII 位掩码 LUT + const for", subEn: "128B ASCII LUT + const for", val: 32.11, label: "32.11M ops/s" },
          { name: "match_route_param", subZh: "零分配参数路由匹配", subEn: "Zero-alloc parameterized route", val: 31.08, label: "31.08M ops/s" },
          { name: "struct_json_rt", subZh: "零宏 fields<T> 结构体↔JSON 往返", subEn: "Zero-macro fields<T> Struct↔JSON", val: 11.38, label: "11.38M ops/s" },
          { name: "http_req_parse", subZh: "单遍直偏移 HTTP/1.1 请求解析", subEn: "Single-pass HTTP/1.1 parser", val: 7.43, label: "7.43M ops/s" }
        ]
      },
      storage: {
        max: 210.0,
        rows: [
          { name: "metrics_inc_64", subZh: "开放寻址 O(1) Prometheus 指标表", subEn: "Open-addressed O(1) Prometheus table", val: 202.02, label: "202.02M ops/s" },
          { name: "wakehub_publish", subZh: "定长环形缓冲 SSE 扇出发布", subEn: "Fixed-ring SSE fan-out publish", val: 78.74, label: "78.74M ops/s" },
          { name: "sqlite_select_json", subZh: "extern sqlite3 + 64 槽 LRU 语句缓存", subEn: "extern sqlite3 + 64-slot LRU cache", val: 40.8, label: "4.08M qps" },
          { name: "cache_put_get", subZh: "持久化 SQLite WAL TTL 缓存", subEn: "Durable SQLite WAL TTL cache", val: 26.0, label: "1.30M ops/s" },
          { name: "dist_lock_cycle", subZh: "租约围栏分布式互斥锁完整周期", subEn: "Lease-fenced DistributedLock cycle", val: 18.0, label: "630.0K ops/s" },
          { name: "queue_enqueue_claim_ack", subZh: "持久化入队 + 租约认领 + ACK", subEn: "Durable enqueue + claim + ACK", val: 12.0, label: "210.2K ops/s" }
        ]
      },
      crypto: {
        max: 460.0,
        rows: [
          { name: "sha256_64kb", subZh: "16 字滑动窗口纯 K SHA-256 (64 KB)", subEn: "16-word sliding-window SHA-256 (64 KB)", val: 436.7, label: "436.7 MB/s" },
          { name: "sha256_4kb", subZh: "16 字滑动窗口纯 K SHA-256 (4 KB)", subEn: "16-word sliding-window SHA-256 (4 KB)", val: 271.0, label: "271.0 MB/s" },
          { name: "pbkdf2_5k", subZh: "寄存器内 u32[8] 纯 K PBKDF2-SHA256", subEn: "In-register u32[8] PBKDF2-SHA256", val: 210.0, label: "3.92M iter/s" },
          { name: "jwt_sign_verify", subZh: "中态缓存 HMAC + 128B LUT Base64URL", subEn: "Cached-midstate HMAC + 128B LUT JWT", val: 165.0, label: "766.6K ops/s" }
        ]
      }
    };

    var curMetric = "parse";
    function renderRows(metric) {
      curMetric = GROUPS[metric] ? metric : "parse";
      var zh = isZh();
      var g = GROUPS[curMetric];
      container.innerHTML = g.rows.map(function (w) {
        var pct = Math.max(8, Math.min(100, (w.val / g.max) * 100));
        return (
          '<div class="k-bench-row">' +
            '<div class="k-bench-name">' + w.name + '<small>' + (zh ? w.subZh : w.subEn) + '</small></div>' +
            '<div class="k-bench-track">' +
              '<div class="k-bench-fill" style="width:' + pct.toFixed(1) + '%"></div>' +
            '</div>' +
            '<div class="k-bench-val">' + w.label + '</div>' +
          '</div>'
        );
      }).join("");
    }

    metricBtns.forEach(function (btn) {
      btn.addEventListener("click", function () {
        var m = btn.getAttribute("data-bench-metric");
        metricBtns.forEach(function (b) { b.setAttribute("aria-pressed", b === btn ? "true" : "false"); });
        syncPillBar(btn.closest("[data-k-pill-bar]"), true);
        renderRows(m);
      });
    });

    renderRows("parse");
    window.__kRefreshBenchLocale = function () { renderRows(curMetric); };
  }

  window.__kRefreshLocaleViews = function () {
    if (window.__kRefreshStudioLocale) window.__kRefreshStudioLocale();
    if (window.__kRefreshBenchLocale) window.__kRefreshBenchLocale();
  };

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
      var parentLink = img.closest("a");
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
        zoomBtn.addEventListener("click", function () {
          var liveHref = parentLink ? parentLink.getAttribute("href") : img.getAttribute("src");
          openLightbox(liveHref || img.src, img.alt || "kfik Architecture Diagram", liveHref);
        });
        acts.appendChild(zoomBtn);
        bar.appendChild(desc);
        bar.appendChild(acts);
        container.appendChild(bar);
      }
    });
    syncThemeDiagrams();
  }

  // ---------- KUI Companion Guide Bot (#k-guide) — Spring-Damper + Card-Rim Perches ----------
  function initGuideBot() {
    var guide = document.getElementById("k-guide");
    var shell = document.getElementById("k-guide-shell") || (guide && guide.querySelector(".k-guide-shell"));
    var trigger = document.getElementById("k-guide-trigger");
    var choices = document.getElementById("k-guide-choices");
    var speech = document.getElementById("k-guide-speech");
    var speechTitle = document.getElementById("k-speech-title");
    var trailCanvas = document.getElementById("k-guide-trail");
    if (!guide || !shell || !trigger || !choices || !speech || !speechTitle) return;

    var REST_W = 56;
    var REST_H = 36;
    var MENU_W = 292;
    var MENU_H = 256;
    var TRAIL_WINDOW_MS = 220;

    var isLanding = document.documentElement.getAttribute("data-layout") === "landing";
    var topbar = document.querySelector("header.topbar");
    var docks = Array.prototype.slice.call(document.querySelectorAll("[data-k-dock]"));
    var cmdDock = document.querySelector('[data-k-dock="cmd"]');
    var trailCtx = trailCanvas && trailCanvas.getContext ? trailCanvas.getContext("2d") : null;
    var reducedMedia = window.matchMedia
      ? window.matchMedia("(prefers-reduced-motion: reduce)")
      : { matches: false };

    var mode = "scroll"; // "scroll" | "pointer" | "menu"
    var hoverTarget = null;
    var leaveAt = 0;
    var feedbackUntil = 0;
    var pointer = null;

    var pos = { x: 0, y: 0 };
    var vel = { x: 0, y: 0 };
    var goal = { x: 0, y: 0 };
    var stretch = 0;
    var shear = 0;
    var trip = null;
    var hopStart = 0;
    var hopDur = 0;
    var hopAmp = 0;
    var cushion = 0;
    var cushionVel = 0;
    var wasFlying = false;
    var placedOnce = false;
    var dirty = true;
    var lastMs = 0;
    var rafId = 0;
    var trailNodes = [];
    var trailDirty = false;

    function nowMs() {
      return window.performance ? performance.now() : Date.now();
    }

    function smooth5(u) {
      var c = clamp01(u);
      return c * c * c * (10 + c * (-15 + 6 * c));
    }

    function tripDuration(span) {
      return Math.max(0.12, Math.min(0.46, 0.08 + 0.016 * Math.sqrt(Math.abs(span))));
    }

    function dist(a, b) {
      return Math.hypot(a.x - b.x, a.y - b.y);
    }

    function headerBottom() {
      if (!topbar) return 56;
      return Math.max(48, topbar.getBoundingClientRect().bottom);
    }

    function escapeHtml(ch) {
      if (ch === "&") return "&amp;";
      if (ch === "<") return "&lt;";
      if (ch === ">") return "&gt;";
      if (ch === '"') return "&quot;";
      return ch;
    }

    function setTitleAnimated(text) {
      if (reducedMedia.matches || document.hidden) {
        speechTitle.textContent = text;
        return;
      }
      var chars = Array.from(text);
      var out = "";
      for (var i = 0; i < chars.length; i++) {
        var delay = Math.min(220, i * 10);
        out += '<span class="speech-char" style="--char-delay:' + delay + 'ms">' + escapeHtml(chars[i]) + "</span>";
      }
      speechTitle.innerHTML = out;
    }

    function resetShellSize() {
      if (mode !== "menu") {
        shell.style.setProperty("--shell-w", REST_W + "px");
        shell.style.setProperty("--shell-h", REST_H + "px");
      } else {
        shell.style.removeProperty("--shell-w");
        shell.style.removeProperty("--shell-h");
      }
    }

    function syncSpeechBox() {
      if (!speech.hidden) {
        var w = Math.max(152, speech.offsetWidth);
        var h = Math.max(38, speech.offsetHeight);
        shell.style.setProperty("--shell-w", w.toFixed(1) + "px");
        shell.style.setProperty("--shell-h", h.toFixed(1) + "px");
      }
    }

    function clearSpeech() {
      feedbackUntil = 0;
      speech.hidden = true;
      guide.removeAttribute("data-hint");
      guide.removeAttribute("data-below");
      resetShellSize();
    }

    function showHint(text, autoHideMs) {
      if (mode === "menu" || !text) return;
      setTitleAnimated(text);
      speech.hidden = false;
      guide.setAttribute("data-hint", "");
      syncSpeechBox();
      if (autoHideMs && autoHideMs > 0) {
        feedbackUntil = nowMs() + autoHideMs;
        cushionVel = 2.4;
      } else {
        feedbackUntil = 0;
      }
      dirty = true;
      kick();
    }

    window.__kShowGuideHint = showHint;

    function setOpen(open) {
      leaveAt = 0;
      hoverTarget = null;
      feedbackUntil = 0;
      speech.hidden = true;
      guide.removeAttribute("data-hint");
      choices.hidden = !open;
      mode = open ? "menu" : "scroll";
      if (open) guide.setAttribute("data-open", "");
      else guide.removeAttribute("data-open");
      resetShellSize();
      trigger.setAttribute("aria-expanded", open ? "true" : "false");
      var lbl = trigger.getAttribute(open ? "data-close-label" : "data-open-label");
      if (lbl) trigger.setAttribute("aria-label", lbl);
      if (!open) cushionVel = -1.8;
      dirty = true;
      kick();
    }

    function rimPoint(el) {
      var r = el.getBoundingClientRect();
      return {
        x: r.right - Math.min(42, Math.max(28, r.width * 0.06)),
        y: r.top - 8
      };
    }

    function computeDestination() {
      var vw = window.innerWidth || 1280;
      var vh = window.innerHeight || 800;
      var topBarB = headerBottom();
      var topSafe = topBarB + 12;
      var p = null;

      if (mode === "menu") {
        p = { x: pos.x || (vw - 46), y: pos.y || (vh - 28) };
      } else if (hoverTarget && hoverTarget.isConnected) {
        var hr = hoverTarget.getBoundingClientRect();
        if (hr.width > 0 && hr.height > 0 && hr.bottom > topBarB && hr.top < vh) {
          p = { x: hr.left + hr.width * 0.5, y: hr.top - 10 };
        }
      }

      if (!p) {
        if (!isLanding) {
          p = { x: vw - 44, y: vh - 24 };
        } else {
          var scrollY = window.scrollY || 0;
          var homePt = cmdDock ? rimPoint(cmdDock) : { x: vw - 44, y: vh * 0.62 };
          if (scrollY < 48 && cmdDock) {
            p = homePt;
          } else {
            // KUI-faithful outer-right studio margin glide beside the active section card,
            // so the bot never collides with section toolbars ([打开 SVG] / [全屏放大] / status pills).
            var bestDock = null;
            var bestScore = Infinity;
            var viewportFocusY = vh * 0.48;
            for (var i = 0; i < docks.length; i++) {
              var d = docks[i];
              if (d === cmdDock) continue;
              var dr = d.getBoundingClientRect();
              if (dr.width <= 0 || dr.height <= 0) continue;
              var mid = dr.top + Math.min(dr.height * 0.45, 220);
              var score = Math.abs(mid - viewportFocusY);
              if (score < bestScore) {
                bestScore = score;
                bestDock = dr;
              }
            }

            if (bestDock && vw - bestDock.right >= 64) {
              var targetX = Math.min(vw - 38, bestDock.right + 38);
              var rawY = bestDock.top + Math.min(bestDock.height * 0.36, 180);
              var targetY = Math.max(topBarB + 64, Math.min(vh - 36, rawY));
              if (scrollY < 180) {
                var blend = smooth5((scrollY - 48) / 132);
                p = {
                  x: homePt.x + (targetX - homePt.x) * blend,
                  y: homePt.y + (targetY - homePt.y) * blend
                };
              } else {
                p = { x: targetX, y: targetY };
              }
            } else {
              p = { x: vw - 42, y: vh - 24 };
            }
          }
        }
      }

      var isMenu = mode === "menu";
      var hasSpeech = !speech.hidden;
      var w = isMenu ? Math.min(MENU_W, vw - 28) : (hasSpeech ? Math.max(152, speech.offsetWidth) : REST_W);
      var h = isMenu ? MENU_H : (hasSpeech ? Math.max(38, speech.offsetHeight) : REST_H);

      var below = (isMenu || hasSpeech) && (p.y - h < topSafe);
      if (below) guide.setAttribute("data-below", "");
      else guide.removeAttribute("data-below");

      var clampedY;
      if (below && hasSpeech && hoverTarget) {
        var tr = hoverTarget.getBoundingClientRect();
        clampedY = Math.max(topSafe + REST_H, Math.min(vh - h - 12, tr.bottom + REST_H + 10));
      } else if (below) {
        clampedY = Math.max(topSafe + REST_H, Math.min(vh - h + REST_H - 12, p.y));
      } else {
        clampedY = Math.max(topSafe + h, Math.min(vh - 16, p.y));
      }

      var clampedX = Math.max(w * 0.5 + 14, Math.min(vw - w * 0.5 - 14, p.x));
      return { x: clampedX, y: clampedY };
    }

    function aimFlight(to, now) {
      if (!placedOnce) {
        pos.x = to.x;
        pos.y = to.y;
        goal.x = to.x;
        goal.y = to.y;
        return;
      }
      var jump = dist(pos, to);
      if (mode === "pointer" && !reducedMedia.matches && dist(goal, to) > 0.5) {
        var dx = to.x - pos.x;
        var dy = to.y - pos.y;
        var ty = tripDuration(dy);
        var delay = (Math.abs(vel.x) < 40 && Math.abs(vel.y) < 40 && Math.abs(dy) > 44 && Math.abs(dx) > 26)
          ? ty * 0.72
          : 0;
        trip = {
          start: now,
          fromX: pos.x,
          fromY: pos.y,
          velX: vel.x,
          velY: vel.y,
          delay: delay,
          tx: tripDuration(dx),
          ty: ty
        };
        if (jump > 28) {
          hopStart = now;
          hopDur = Math.max(190, Math.min(440, (0.17 + Math.sqrt(jump) * 0.013) * 1000));
          hopAmp = Math.max(8, Math.min(30, jump * 0.13));
        }
      }
      goal.x = to.x;
      goal.y = to.y;
    }

    function stepFlight(now, dt, reduced) {
      if (reduced || mode === "menu") {
        pos.x = goal.x;
        pos.y = goal.y;
        vel.x = 0;
        vel.y = 0;
        trip = null;
        stretch = 0;
        shear = 0;
        return true;
      }

      if (mode === "scroll" || !trip) {
        var k = 20;
        var decay = Math.exp(-k * dt);
        var dx = pos.x - goal.x;
        var sx = vel.x + k * dx;
        pos.x = goal.x + (dx + sx * dt) * decay;
        vel.x = (vel.x - k * sx * dt) * decay;

        var dy = pos.y - goal.y;
        var sy = vel.y + k * dy;
        pos.y = goal.y + (dy + sy * dt) * decay;
        vel.y = (vel.y - k * sy * dt) * decay;
        trip = null;
      } else {
        var t = (now - trip.start) / 1000;
        var stepAxis = function (from, to, speed, elapsed, secs) {
          var u = clamp01(elapsed / secs);
          var r = 1 - u;
          return [
            from + (to - from) * smooth5(u) + speed * secs * u * r * r * r,
            (to - from) * 30 * u * u * r * r / secs + speed * r * r * (1 - 4 * u)
          ];
        };
        var rx = stepAxis(trip.fromX, goal.x, trip.velX, t - trip.delay, trip.tx);
        var ry = stepAxis(trip.fromY, goal.y, trip.velY, t, trip.ty);
        pos.x = rx[0];
        vel.x = rx[1];
        pos.y = ry[0];
        vel.y = ry[1];
        if (t >= Math.max(trip.tx + trip.delay, trip.ty)) {
          trip = null;
        }
      }

      var speed = Math.hypot(vel.x, vel.y);
      var resting = !trip && dist(pos, goal) < 0.35 && speed < 5;
      if (resting) {
        pos.x = goal.x;
        pos.y = goal.y;
        vel.x = 0;
        vel.y = 0;
      }

      var power = Math.min(0.12, speed / 10500);
      var norm = Math.max(1, speed * speed);
      var blend = 1 - Math.exp(-dt * 24);
      stretch += (power * (vel.x * vel.x - vel.y * vel.y) / norm - stretch) * blend;
      shear += (power * 2 * vel.x * vel.y / norm - shear) * blend;
      return resting;
    }

    function stepTrail(now, x, y, flying, reduced) {
      if (!trailCanvas || !trailCtx) return false;
      var introPlaying = document.body.hasAttribute("data-k-intro-active");
      if (reduced || introPlaying || guide.hasAttribute("data-concealed")) {
        trailNodes.length = 0;
        if (trailDirty) {
          trailCtx.setTransform(1, 0, 0, 1, 0, 0);
          trailCtx.clearRect(0, 0, trailCanvas.width, trailCanvas.height);
          trailDirty = false;
        }
        return false;
      }

      var cy = y - REST_H * 0.5;
      if (flying) {
        var last = trailNodes.length ? trailNodes[trailNodes.length - 1] : null;
        if (!last || Math.hypot(last.x - x, last.y - cy) > 2.2) {
          if (trailNodes.length >= 26) trailNodes.shift();
          trailNodes.push({ x: x, y: cy, at: now });
        }
      }

      while (trailNodes.length && now - trailNodes[0].at > TRAIL_WINDOW_MS) {
        trailNodes.shift();
      }

      if (trailNodes.length < 2) {
        if (trailDirty) {
          trailCtx.setTransform(1, 0, 0, 1, 0, 0);
          trailCtx.clearRect(0, 0, trailCanvas.width, trailCanvas.height);
          trailDirty = false;
        }
        return trailNodes.length > 0;
      }

      var vw = window.innerWidth || 1280;
      var vh = window.innerHeight || 800;
      var dpr = Math.max(1, Math.min(2, window.devicePixelRatio || 1));
      var pw = Math.max(1, Math.round(vw * dpr));
      var ph = Math.max(1, Math.round(vh * dpr));
      if (trailCanvas.width !== pw || trailCanvas.height !== ph) {
        trailCanvas.width = pw;
        trailCanvas.height = ph;
      }
      trailCtx.setTransform(dpr, 0, 0, dpr, 0, 0);
      trailCtx.clearRect(0, 0, vw, vh);

      var n = trailNodes.length;
      var tail = trailNodes[0];
      var head = trailNodes[n - 1];
      if (Math.hypot(head.x - tail.x, head.y - tail.y) < 3) return true;

      var left = [];
      var right = [];
      for (var i = 0; i < n; i++) {
        var cur = trailNodes[i];
        var prev = trailNodes[Math.max(0, i - 1)];
        var next = trailNodes[Math.min(n - 1, i + 1)];
        var tx = next.x - prev.x;
        var ty = next.y - prev.y;
        var len = Math.max(0.001, Math.hypot(tx, ty));
        var nx = -ty / len;
        var ny = tx / len;
        var age01 = clamp01((now - cur.at) / TRAIL_WINDOW_MS);
        var prog = i / (n - 1);
        var halfW = 9.5 * Math.pow(prog, 1.35) * (1 - age01);
        left.push([cur.x + nx * halfW, cur.y + ny * halfW]);
        right.push([cur.x - nx * halfW, cur.y - ny * halfW]);
      }

      var dark = document.documentElement.getAttribute("data-theme") === "dark";
      var headAge = clamp01((now - head.at) / TRAIL_WINDOW_MS);
      var maxAlpha = Math.pow(1 - headAge, 2) * (dark ? 0.30 : 0.16);
      if (maxAlpha > 0.004) {
        var grad = trailCtx.createLinearGradient(tail.x, tail.y, head.x, head.y);
        var rgb = dark ? "255, 255, 255" : "23, 23, 23";
        grad.addColorStop(0, "rgba(" + rgb + ", 0)");
        grad.addColorStop(0.45, "rgba(" + rgb + ", " + (maxAlpha * 0.35).toFixed(3) + ")");
        grad.addColorStop(1, "rgba(" + rgb + ", " + maxAlpha.toFixed(3) + ")");
        trailCtx.fillStyle = grad;
        trailCtx.beginPath();
        trailCtx.moveTo(tail.x, tail.y);
        for (var a = 1; a < left.length; a++) trailCtx.lineTo(left[a][0], left[a][1]);
        for (var b = right.length - 1; b >= 1; b--) trailCtx.lineTo(right[b][0], right[b][1]);
        trailCtx.closePath();
        trailCtx.fill();
        trailDirty = true;
      }
      return true;
    }

    function tick(now) {
      rafId = 0;
      if (!guide.isConnected) {
        lastMs = 0;
        return;
      }
      var hiddenDoc = !!document.hidden;
      var dt = lastMs === 0 ? 0.016 : Math.max(0.001, Math.min(0.05, (now - lastMs) / 1000));
      lastMs = now;

      if (leaveAt > 0 && now >= leaveAt) {
        leaveAt = 0;
        hoverTarget = null;
        if (mode === "pointer") mode = "scroll";
        if (feedbackUntil === 0) clearSpeech();
        dirty = true;
      }

      if (feedbackUntil > 0 && now >= feedbackUntil) {
        clearSpeech();
        dirty = true;
      }

      if (dirty) {
        var to = computeDestination();
        aimFlight(to, now);
        dirty = false;
      }

      var reduced = !!reducedMedia.matches || hiddenDoc;
      var rest = stepFlight(now, dt, reduced);
      var x = pos.x;
      var y = pos.y;

      var hopActive = false;
      if (!reduced && hopDur > 0 && now < hopStart + hopDur) {
        var u = clamp01((now - hopStart) / hopDur);
        var arc = 4 * u * (1 - u);
        y = Math.max(headerBottom() + REST_H + 10, y - hopAmp * arc);
        hopActive = true;
      }

      var flying = !reduced && mode !== "menu" && (hopActive || !rest || Math.abs(stretch) > 0.025);
      if (wasFlying && !flying && mode !== "menu") {
        cushionVel = -1.85;
      }
      wasFlying = flying;

      if (reduced) {
        cushion = 0;
        cushionVel = 0;
      } else {
        var acc = -440 * cushion - 26 * cushionVel;
        cushionVel += acc * dt;
        cushion = Math.max(-0.14, Math.min(0.14, cushion + cushionVel * dt));
        if (Math.abs(cushion) < 0.002 && Math.abs(cushionVel) < 0.02) {
          cushion = 0;
          cushionVel = 0;
        }
      }

      var ma = Math.max(0.76, 1 + stretch - cushion * 0.7);
      var mb = shear;
      var md = (1 + mb * mb) / ma;
      guide.style.setProperty("--flight-pose", "matrix(" + ma.toFixed(4) + "," + mb.toFixed(4) + "," + mb.toFixed(4) + "," + md.toFixed(4) + ",0,0)");
      guide.style.setProperty("--guide-x", x.toFixed(2) + "px");
      guide.style.setProperty("--guide-y", y.toFixed(2) + "px");

      if (pointer && mode !== "menu") {
        var gx = pointer.x - x;
        var gy = pointer.y - (y - 19);
        var gaze = Math.max(55, Math.hypot(gx, gy));
        guide.style.setProperty("--look-x", (gx * 3.8 / gaze).toFixed(2) + "px");
        guide.style.setProperty("--look-y", (gy * 2.8 / gaze).toFixed(2) + "px");
      }

      syncSpeechBox();
      if (!placedOnce) {
        placedOnce = true;
        guide.setAttribute("data-placed", "");
      }

      var trailActive = stepTrail(now, x, y, flying, reduced);
      var keep = dirty
        || !rest
        || hopActive
        || trailActive
        || (Math.abs(stretch) + Math.abs(shear) > 0.0008)
        || Math.abs(cushion) > 0.002
        || Math.abs(cushionVel) > 0.02
        || leaveAt > 0
        || feedbackUntil > 0;

      if (keep && !hiddenDoc) {
        rafId = requestAnimationFrame(tick);
      } else {
        lastMs = 0;
      }
    }

    function kick() {
      if (document.hidden) {
        tick(nowMs());
        return;
      }
      if (!rafId) {
        rafId = requestAnimationFrame(tick);
      }
    }

    trigger.addEventListener("click", function (e) {
      e.stopPropagation();
      setOpen(!guide.hasAttribute("data-open"));
    });

    choices.addEventListener("click", function (e) {
      if (e.target.closest("a")) setOpen(false);
    });

    document.addEventListener("click", function (e) {
      if (guide.hasAttribute("data-open") && !guide.contains(e.target)) {
        setOpen(false);
      }
    });

    document.addEventListener("keydown", function (e) {
      if (e.key === "Escape" && guide.hasAttribute("data-open")) {
        setOpen(false);
      }
    });

    document.querySelectorAll("[data-k-hint]").forEach(function (el) {
      if (el.closest("header.topbar")) return;
      el.addEventListener("pointerenter", function () {
        if (mode === "menu") return;
        leaveAt = 0;
        hoverTarget = el;
        mode = "pointer";
        var h = el.getAttribute("data-k-hint");
        if (h) showHint(h, 0);
        dirty = true;
        kick();
      });
      el.addEventListener("pointerleave", function () {
        if (mode === "menu") return;
        leaveAt = nowMs() + 140;
        kick();
      });
    });

    window.addEventListener("pointermove", function (e) {
      pointer = { x: e.clientX, y: e.clientY };
      if (!rafId && mode !== "menu") {
        var gx = pointer.x - pos.x;
        var gy = pointer.y - (pos.y - 19);
        var gaze = Math.max(55, Math.hypot(gx, gy));
        guide.style.setProperty("--look-x", (gx * 3.8 / gaze).toFixed(2) + "px");
        guide.style.setProperty("--look-y", (gy * 2.8 / gaze).toFixed(2) + "px");
      }
    }, { passive: true });

    window.addEventListener("scroll", function () {
      if (mode === "menu") return;
      if (hoverTarget) {
        hoverTarget = null;
        if (feedbackUntil === 0) clearSpeech();
      }
      mode = "scroll";
      dirty = true;
      kick();
    }, { passive: true });

    window.addEventListener("resize", function () {
      dirty = true;
      kick();
    }, { passive: true });

    document.addEventListener("visibilitychange", function () {
      if (!document.hidden) {
        dirty = true;
        kick();
      }
    });

    document.addEventListener("klang:intro-done", function () {
      dirty = true;
      kick();
    });

    resetShellSize();
    tick(nowMs());
  }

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
          { name: "udp64 (recvmmsg NAT)", subZh: "vs Traefik 3.7.19 · P99 201 vs 353 µs (-43.0%)", subEn: "vs Traefik 3.7.19 · P99 201 vs 353 µs (-43.0%)", kfik: "613,662 ops/s", base: "480,860 ops/s", ratio: 1.28 },
          { name: "websocket64 (zero-delay spin)", subZh: "vs Traefik 3.7.19 · P99 247 vs 434 µs (-43.0%)", subEn: "vs Traefik 3.7.19 · P99 247 vs 434 µs (-43.0%)", kfik: "678,047 ops/s", base: "542,806 ops/s", ratio: 1.25 },
          { name: "tcp256 (1-to-1 core pin)", subZh: "vs Traefik 3.7.19 · +12% 吞吐 · 7.6× 更省内存", subEn: "vs Traefik 3.7.19 · +12% ops/s · 7.6× less RSS", kfik: "670,708 ops/s", base: "597,182 ops/s", ratio: 1.12 },
          { name: "tcp-large (128 KiB direct)", subZh: "vs Traefik 3.7.19 · P99 534 vs 923 µs (-42.2%)", subEn: "vs Traefik 3.7.19 · P99 534 vs 923 µs (-42.2%)", kfik: "41,917 ops/s", base: "38,250 ops/s", ratio: 1.10 },
          { name: "tcp64 (reply-first batch)", subZh: "vs Traefik 3.7.19 · P99 269 vs 434 µs (-37.9%)", subEn: "vs Traefik 3.7.19 · P99 269 vs 434 µs (-37.9%)", kfik: "613,310 ops/s", base: "563,549 ops/s", ratio: 1.09 }
        ]
      },
      http: {
        maxRatio: 3.0,
        baseName: "Traefik",
        items: [
          { name: "https-http2 (coalesced)", subZh: "vs Traefik 3.7.19 · P99 4.16 vs 6.50 ms (-36.0%)", subEn: "vs Traefik 3.7.19 · P99 4.16 vs 6.50 ms (-36.0%)", kfik: "170,382 rps", base: "60,825 rps", ratio: 2.80 },
          { name: "http1-small (zero-alloc L7)", subZh: "vs Traefik 3.7.19 · P99 3.38 vs 5.64 ms (-40.1%)", subEn: "vs Traefik 3.7.19 · P99 3.38 vs 5.64 ms (-40.1%)", kfik: "209,438 rps", base: "89,017 rps", ratio: 2.35 },
          { name: "https-http1 (OpenSSL 3.5)", subZh: "vs Traefik 3.7.19 · P99 4.33 vs 5.77 ms (-25.0%)", subEn: "vs Traefik 3.7.19 · P99 4.33 vs 5.77 ms (-25.0%)", kfik: "176,658 rps", base: "86,600 rps", ratio: 2.04 },
          { name: "grpc-unary (64-stream)", subZh: "vs Traefik 3.7.19 · P99 6.41 vs 8.17 ms (-21.6%)", subEn: "vs Traefik 3.7.19 · P99 6.41 vs 8.17 ms (-21.6%)", kfik: "53,111 rps", base: "28,619 rps", ratio: 1.86 },
          { name: "https-http3 (QUIC SO_REUSEPORT)", subZh: "vs Traefik 3.7.19 · 中位 57.8k（峰值 70.1k）· P99 -34.9% · 5.2× 更省内存", subEn: "vs Traefik 3.7.19 · 57.8k med (70.1k peak) · P99 -34.9% · 5.2× less RSS", kfik: "57,821 rps", base: "33,713 rps", ratio: 1.72 }
        ]
      },
      ai: {
        maxRatio: 3.0,
        baseName: "Traefik",
        items: [
          { name: "openai-stream (SSE fast filter)", subZh: "vs Traefik 3.7.19 · P99 4.21 vs 5.89 ms (-28.4%)", subEn: "vs Traefik 3.7.19 · P99 4.21 vs 5.89 ms (-28.4%)", kfik: "181,600 rps", base: "73,839 rps", ratio: 2.46 },
          { name: "sse-finite (streaming)", subZh: "vs Traefik 3.7.19 · P99 4.08 vs 5.87 ms (-30.4%)", subEn: "vs Traefik 3.7.19 · P99 4.08 vs 5.87 ms (-30.4%)", kfik: "189,596 rps", base: "77,770 rps", ratio: 2.44 },
          { name: "openai-json (/v1/chat)", subZh: "vs Traefik 3.7.19 · P99 4.40 vs 5.96 ms (-26.2%)", subEn: "vs Traefik 3.7.19 · P99 4.40 vs 5.96 ms (-26.2%)", kfik: "177,370 rps", base: "78,312 rps", ratio: 2.26 }
        ]
      },
      rust: {
        maxRatio: 2.8,
        baseName: "Rust kfik",
        items: [
          { name: "http1-small (matrix105)", subZh: "vs 原 Rust kfik · P99 0.400 vs 1.636 ms", subEn: "vs Rust kfik · P99 0.400 vs 1.636 ms", kfik: "274,294 rps", base: "111,015 rps", ratio: 2.47 },
          { name: "sse-finite (matrix105)", subZh: "vs 原 Rust kfik · P99 0.455 vs 1.419 ms", subEn: "vs Rust kfik · P99 0.455 vs 1.419 ms", kfik: "262,382 rps", base: "124,232 rps", ratio: 2.11 },
          { name: "tcp64 (matrix105)", subZh: "vs 原 Rust kfik · P99 0.265 vs 0.813 ms", subEn: "vs Rust kfik · P99 0.265 vs 0.813 ms", kfik: "370,566 ops/s", base: "186,793 ops/s", ratio: 1.98 },
          { name: "https-http2 (matrix105)", subZh: "vs 原 Rust kfik · P99 0.584 vs 1.008 ms", subEn: "vs Rust kfik · P99 0.584 vs 1.008 ms", kfik: "211,801 rps", base: "128,650 rps", ratio: 1.65 },
          { name: "openai-json (matrix105)", subZh: "vs 原 Rust kfik · P99 0.470 vs 1.010 ms", subEn: "vs Rust kfik · P99 0.470 vs 1.010 ms", kfik: "242,556 rps", base: "148,130 rps", ratio: 1.64 },
          { name: "https-http1 (matrix105)", subZh: "vs 原 Rust kfik · P99 0.606 vs 1.370 ms", subEn: "vs Rust kfik · P99 0.606 vs 1.370 ms", kfik: "210,364 rps", base: "131,469 rps", ratio: 1.60 }
        ]
      },
      footprint: {
        maxRatio: 8.0,
        baseName: "Traefik",
        items: [
          { name: "L4/HTTP 低负载 RSS", subZh: "实测常驻内存 16.6 MiB vs Traefik 123 MiB", subEn: "Active RSS 16.6 MiB vs Traefik 123 MiB", kfik: "16.6 MiB", base: "123 MiB", ratio: 7.41 },
          { name: "H2/TLS 高峰 RSS", subZh: "高并发 TLS+H2 常驻内存 33.4 MiB vs 161 MiB", subEn: "Peak TLS+H2 RSS 33.4 MiB vs 161 MiB", kfik: "33.4 MiB", base: "161 MiB", ratio: 4.82 },
          { name: "60s 持续压测（v1.4.0）", subZh: "1,404 万次请求 · 234,025 rps · P99 1.81 ms · 0.0 KiB 漂移", subEn: "14.0M reqs · 234,025 rps · P99 1.81 ms · 0.0 KiB drift", kfik: "234,025 rps", base: "0 err / 0 KiB", ratio: 2.63 },
          { name: "c=256 高并发 HTTP/1.1", subZh: "连接梯度压测 · P99 5.86 ms · 0 错误 · 15.3 MiB RSS", subEn: "Capacity ladder · P99 5.86 ms · 0 errors · 15.3 MiB RSS", kfik: "238,888 rps", base: "168,619 rps", ratio: 1.42 },
          { name: "c=1024 高并发 HTTP/1.1", subZh: "P99 13.00 ms · +57.4% 吞吐跃升 · 0 错误 · 19.4 MiB RSS", subEn: "P99 13.00 ms · +57.4% throughput jump · 0 errors · 19.4 MiB RSS", kfik: "189,663 rps", base: "120,500 rps", ratio: 1.57 }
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
        var pct = Math.min(100, (it.ratio / maxVal) * 100);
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
            '<div class="kb-rust-ratio">' + it.ratio.toFixed(2) + 'x</div>' +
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
    initLiveStudio();
    initBenchExplorer();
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
