"""Clean KUI topbar shell and appearance controls for kfik documentation."""

import html

PRESETS = [
    ("neutral", "Neutral", "中性", 0x000000, 0xFFFFFF),
    ("blue", "Blue", "蓝色", 0x245BC4, 0x8BB4FF),
    ("violet", "Violet", "紫色", 0x7142B6, 0xBC9CFF),
    ("teal", "Teal", "青色", 0x08776D, 0x68D4C4),
    ("rose", "Rose", "玫瑰色", 0xB93C67, 0xFF94B3),
    ("amber", "Amber", "琥珀色", 0x955A08, 0xF4BE69),
]


def _tr(zh, zh_text, en_text):
    return zh_text if zh else en_text


def icon_svg(name, size):
    paths = {
        "sun": '<circle cx="12" cy="12" r="4"/><path d="M12 2v2m0 16v2M4.93 4.93l1.41 1.41m11.32 11.32 1.41 1.41M2 12h2m16 0h2M4.93 19.07l1.41-1.41M17.66 6.34l1.41-1.41"/>',
        "moon": '<path d="M20.985 12.486a9 9 0 1 1-9.473-9.472c.405-.022.617.46.402.803a6 6 0 0 0 8.268 8.268c.344-.215.825-.004.803.401"/>',
        "palette": '<path d="M12 3a9 9 0 1 0 0 18h.9a2.2 2.2 0 0 0 1.6-3.7 1.55 1.55 0 0 1 1.1-2.65h1.5A4 4 0 0 0 21 10.55C20.65 6.25 16.65 3 12 3Z"/><g fill="currentColor" stroke="none"><circle cx="7.6" cy="11" r="1.2"/><circle cx="10.7" cy="7.8" r="1.2"/><circle cx="15.1" cy="8.2" r="1.2"/></g>',
        "check": '<path d="M5 12.5 9.5 17 19 7.5"/>',
        "back": '<path d="M5 12h14M13 5l7 7-7 7"/>',
        "github": '<path d="M15 22v-4a4.8 4.8 0 0 0-1-3.2c3.2-.4 6.5-1.6 6.5-7a5.4 5.4 0 0 0-1.5-3.8 5 5 0 0 0-.1-3.8s-1.2-.4-4 1.5a13.4 13.4 0 0 0-7 0C4.3-.2 3.1.2 3.1.2a5 5 0 0 0-.1 3.8A5.4 5.4 0 0 0 1.5 8c0 5.4 3.3 6.6 6.5 7a4.8 4.8 0 0 0-1 3.2v4"/><path d="M9 18c-4.5 1.5-4.5-2.1-6-2.5"/>',
        "search": '<circle cx="11" cy="11" r="7"/><path d="m20 20-3.8-3.8"/>',
        "chevron": '<path d="m6 9 6 6 6-6"/>',
    }
    p = paths.get(name, paths["chevron"])
    return (
        f'<svg width="{size}" height="{size}" aria-hidden="true" viewBox="0 0 24 24" '
        f'fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round">{p}</svg>'
    )


def _bi_span(zh, zh_text, en_text, cls=""):
    c = f' class="{cls}"' if cls else ""
    cur = zh_text if zh else en_text
    return f'<span{c} data-en="{html.escape(en_text)}" data-zh="{html.escape(zh_text)}">{html.escape(cur)}</span>'


def render_topnav_island(root, out_url, zh_mode, topnav_items):
    links = []
    for item in topnav_items:
        en_lbl, zh_lbl, en_u, zh_u, exact_urls = item[:5]
        prefixes = item[5] if len(item) > 5 else ()
        is_active = (out_url in exact_urls) or any(out_url.startswith(p) for p in prefixes)
        cur = ' aria-current="page"' if is_active else ""
        href = f"{root}{zh_u if zh_mode else en_u}"
        links.append(
            f'<a class="company-nav-link" href="{href}" '
            f'data-en-href="{root}{en_u}" data-zh-href="{root}{zh_u}"{cur}>'
            f'{_bi_span(zh_mode, zh_lbl, en_lbl)}</a>'
        )
    aria = _tr(zh_mode, "主导航", "Primary navigation")
    return f'<nav class="company-nav" aria-label="{aria}">{"".join(links)}</nav>'


def render_actions(root, out_url, zh_mode, has_pair, en_href, zh_href):
    theme_label = _tr(zh_mode, "切换主题", "Toggle theme")
    accent_label = _tr(zh_mode, "主题色", "Accent color")
    lang_label = _tr(zh_mode, "语言", "Language")
    check = f'<span class="check" aria-hidden="true">{icon_svg("check", 14)}</span>'

    opts = []
    for pid, en_name, zh_name, _, _ in PRESETS:
        checked = "true" if pid == "neutral" else "false"
        opts.append(
            f'<button type="button" class="accent-option" data-accent-value="{pid}" '
            f'role="menuitemradio" tabindex="-1" aria-checked="{checked}">'
            f'<span class="swatch" style="--swatch:var(--swatch-{pid})" aria-hidden="true"></span>'
            f'{_bi_span(zh_mode, zh_name, en_name)}{check}</button>'
        )
    opts.append('<div class="accent-divider" role="separator"></div>')
    opts.append(
        '<button type="button" class="accent-option custom-option" data-accent-value="custom" '
        'role="menuitemradio" aria-checked="false" aria-controls="site-custom-accent" aria-haspopup="dialog" tabindex="-1">'
        '<span class="swatch" data-custom-swatch aria-hidden="true"></span>'
        f'{_bi_span(zh_mode, "自定义颜色", "Custom color")}'
        f'<span class="custom-end" aria-hidden="true">{check}<span class="forward">{icon_svg("chevron", 13)}</span></span>'
        '</button>'
    )

    editor = f"""<div class="editor" data-custom-accent-editor id="site-custom-accent" role="dialog" aria-labelledby="custom-accent-heading" hidden>
<div class="heading"><button type="button" class="back" data-custom-back aria-label="{_tr(zh_mode, "返回主题色", "Back to colors")}">{icon_svg("back", 16)}</button><span id="custom-accent-heading" data-en="Custom color" data-zh="自定义颜色">{_tr(zh_mode, "自定义颜色", "Custom color")}</span></div>
<div class="sv" data-sv-surface role="group" aria-label="{_tr(zh_mode, "颜色面板", "Color field")}"><span class="marker" aria-hidden="true"></span>
<input type="range" class="sr-only" data-saturation aria-label="{_tr(zh_mode, "饱和度", "Saturation")}" aria-describedby="custom-sv-help" min="0" max="100">
<input type="range" class="sr-only" data-brightness aria-label="{_tr(zh_mode, "亮度", "Brightness")}" aria-describedby="custom-sv-help" min="0" max="100"></div>
<span class="sr-only" id="custom-sv-help">{_tr(zh_mode, "左右键调整饱和度，上下键调整亮度。按住 Shift 每次调整 10%。", "Left and Right adjust saturation. Up and Down adjust brightness. Hold Shift for steps of 10%.")}</span>
<div class="values" aria-hidden="true"><span><span data-en="Saturation" data-zh="饱和度">{_tr(zh_mode, "饱和度", "Saturation")}</span> <span data-saturation-text></span></span><span><span data-en="Brightness" data-zh="亮度">{_tr(zh_mode, "亮度", "Brightness")}</span> <span data-brightness-text></span></span></div>
<label class="hue-label" for="custom-accent-hue"><span data-en="Hue" data-zh="色相">{_tr(zh_mode, "色相", "Hue")}</span> <span data-hue-text></span></label>
<input class="hue" type="range" id="custom-accent-hue" data-hue min="0" max="360" step="1">
<label class="hex-label" for="custom-accent-hex">HEX</label>
<div class="hex-row"><span class="sample" aria-hidden="true"></span><input type="text" id="custom-accent-hex" data-hex-input autocomplete="off" autocapitalize="off" spellcheck="false" aria-describedby="custom-accent-error" placeholder="#3366CC"></div>
<span class="error" id="custom-accent-error" role="status" data-hex-error hidden data-en="Enter 3 or 6 hexadecimal digits." data-zh="请输入 3 或 6 位十六进制色值。">{_tr(zh_mode, "请输入 3 或 6 位十六进制色值。", "Enter 3 or 6 hexadecimal digits.")}</span>
<div class="commands"><button type="button" class="cancel" data-custom-cancel data-en="Cancel" data-zh="取消">{_tr(zh_mode, "取消", "Cancel")}</button><button type="button" class="apply" data-custom-apply data-en="Apply" data-zh="应用">{_tr(zh_mode, "应用", "Apply")}</button></div></div>"""

    zh_checked = "true" if zh_mode else "false"
    en_checked = "false" if zh_mode else "true"
    paired_str = "true" if has_pair else "false"

    search_label = _tr(zh_mode, "搜索文档 (⌘K)", "Search docs (⌘K)")
    search_btn = (
        f'<button type="button" class="chip" data-search-open '
        f'aria-label="{search_label}" title="{search_label}" data-en-title="Search docs (⌘K)" data-zh-title="搜索文档 (⌘K)">'
        f'{icon_svg("search", 15)}</button>'
    )

    theme_btn = (
        f'<button type="button" class="chip" data-theme-toggle id="k-theme-toggle" '
        f'aria-label="{theme_label}" title="{theme_label}" data-en-title="Toggle theme" data-zh-title="切换主题">'
        f'<span class="sun">{icon_svg("sun", 15)}</span><span class="moon">{icon_svg("moon", 15)}</span></button>'
    )

    accent_picker = (
        f'<div class="accent-picker" data-accent-picker>'
        f'<button type="button" class="chip accent-trigger" data-accent-trigger '
        f'aria-label="{accent_label}" title="{accent_label}" data-en-title="Accent color" data-zh-title="主题色" '
        f'aria-haspopup="menu" aria-expanded="false" aria-controls="site-accent-menu">{icon_svg("palette", 17)}</button>'
        f'<div class="accent-menu" id="site-accent-menu" data-accent-menu role="menu" aria-label="{accent_label}" inert>'
        f'<div class="accent-title" aria-hidden="true" data-en="Accent color" data-zh="主题色">{accent_label}</div>'
        f'{"".join(opts)}</div>{editor}</div>'
    )

    lang_picker = (
        f'<div class="lang" data-lang>'
        f'<button type="button" class="lang-trigger" data-lang-trigger id="k-lang-btn" '
        f'aria-haspopup="menu" aria-controls="site-lang-menu" aria-expanded="false" '
        f'aria-label="{lang_label}" title="{lang_label}" data-en-title="Language" data-zh-title="语言">'
        f'<span data-lang-label data-en="English" data-zh="中文">{_tr(zh_mode, "中文", "English")}</span>'
        f'<span class="lang-short" aria-hidden="true" data-en="EN" data-zh="中">{_tr(zh_mode, "中", "EN")}</span>'
        f'<span class="chev" aria-hidden="true"></span></button>'
        f'<ul class="lang-menu" data-lang-menu id="site-lang-menu" role="menu" aria-label="{lang_label}" hidden>'
        f'<li role="none"><a class="lang-option" href="{zh_href}" data-lang-val="zh" data-target-href="{zh_href}" data-paired="{paired_str}" hreflang="zh-CN" role="menuitemradio" aria-checked="{zh_checked}" tabindex="-1">中文</a></li>'
        f'<li role="none"><a class="lang-option" href="{en_href}" data-lang-val="en" data-target-href="{en_href}" data-paired="{paired_str}" hreflang="en" role="menuitemradio" aria-checked="{en_checked}" tabindex="-1">English</a></li>'
        f'</ul></div>'
    )

    github_cta = (
        f'<a class="cta" href="https://github.com/kense-labs/kfik" target="_blank" rel="noreferrer" aria-label="GitHub">'
        f'{icon_svg("github", 15)}<span>GitHub</span></a>'
    )

    return f'<div class="actions"><div class="controls">{search_btn}{theme_btn}{accent_picker}{lang_picker}</div>{github_cta}</div>'
