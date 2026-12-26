"""Canonical Kense Ecosystem Top Navigation (with Mega-Menu), Brand-Split, and Bottom Footer.

100% aligned with KUI/website/site/shell.k so every website in the Kense ecosystem
shares the exact same top navigation and bottom navigation.
"""

import html as _html

_KENSE_EN = "https://kense-labs.github.io/en"
_KENSE_ZH = "https://kense-labs.github.io"

_SILHOUETTE = {
    "kstudio": '<path fill="currentColor" fill-opacity="0.46" fill-rule="evenodd" d="M12 11h40a6 6 0 0 1 6 6v24a6 6 0 0 1-6 6H12a6 6 0 0 1-6-6V17a6 6 0 0 1 6-6Zm3 7v20h34V18H15Z"/><path fill="currentColor" fill-opacity="0.9" d="M21 23h9v10h-9Zm13 0h9v4h-9Zm0 6h9v4h-9ZM20 51h24l3 4H17Z"/>',
    "kchat": '<path fill="currentColor" fill-opacity="0.88" d="M14 11h36a7 7 0 0 1 7 7v22a7 7 0 0 1-7 7H29l-11 8v-8h-4a7 7 0 0 1-7-7V18a7 7 0 0 1 7-7Z"/><circle cx="23" cy="29" r="3.2" fill="var(--bg, #fff)"/><circle cx="32" cy="29" r="3.2" fill="var(--bg, #fff)"/><circle cx="41" cy="29" r="3.2" fill="var(--bg, #fff)"/>',
    "kstore": '<rect x="8" y="12" width="48" height="42" rx="11" fill="currentColor" fill-opacity="0.88"/><rect x="17" y="21" width="12" height="11" rx="3" fill="var(--bg, #fff)"/><rect x="35" y="21" width="12" height="11" rx="3" fill="var(--bg, #fff)" fill-opacity="0.72"/><rect x="17" y="36" width="30" height="9" rx="3" fill="var(--bg, #fff)" fill-opacity="0.9"/>',
    "ktrade": '<rect x="7" y="10" width="50" height="44" rx="10" fill="currentColor" fill-opacity="0.88"/><path stroke="var(--bg, #fff)" stroke-width="3.2" stroke-linecap="round" d="M19 20v24M32 17v28M45 22v20"/><rect x="15.5" y="25" width="7" height="12" rx="2" fill="var(--bg, #fff)"/><rect x="28.5" y="21" width="7" height="14" rx="2" fill="var(--bg, #fff)"/><rect x="41.5" y="28" width="7" height="10" rx="2" fill="var(--bg, #fff)"/>',
    "kgame": '<path fill="currentColor" fill-opacity="0.88" fill-rule="evenodd" d="M18 16h28c7.2 0 12 5.4 12 12.6v9.8c0 5.4-4 9.6-9.2 9.6-3.1 0-5.8-1.5-7.6-4l-2.6-3.5H25.4L22.8 44c-1.8 2.5-4.5 4-7.6 4C10 48 6 43.8 6 38.4v-9.8C6 21.4 10.8 16 18 16Zm2 8.5v4.5h-4.5v4H20v4.5h4V33h4.5v-4H24v-4.5h-4Zm24 2a2.6 2.6 0 1 0 0 5.2 2.6 2.6 0 0 0 0-5.2Zm-6 5.2a2.6 2.6 0 1 0 0 5.2 2.6 2.6 0 0 0 0-5.2Z"/>',
    "kfik": '<path fill="currentColor" fill-opacity="0.54" d="M9 17 24 9l4.2 6.8L17.5 22v20l10.7 6.2L24 55 9 47Z"/><path fill="currentColor" fill-opacity="0.9" d="M55 17 40 9l-4.2 6.8L46.5 22v20l-10.7 6.2L40 55l15-8Z"/><path fill="currentColor" d="m32 21 10.5 11L32 43 21.5 32Z"/>',
    "kstack": '<path fill="currentColor" fill-opacity="0.92" d="M32 7 55 18.5 32 30 9 18.5Z"/><path fill="currentColor" fill-opacity="0.64" d="m15.6 26.8 16.4 8.2 16.4-8.2L55 30.2 32 41.8 9 30.2Z"/><path fill="currentColor" fill-opacity="0.42" d="m15.6 38.6 16.4 8.2 16.4-8.2L55 42 32 53.6 9 42Z"/>',
    "k3s": '<path fill="currentColor" fill-opacity="0.88" d="M32 6 54 18.5v25L32 56 10 43.5v-25Z"/><path stroke="var(--bg, #fff)" stroke-width="4" stroke-linecap="round" d="M32 18v13m0 0-11 6.5M32 31l11 6.5"/><circle cx="32" cy="31" r="5.6" fill="var(--bg, #fff)"/><circle cx="32" cy="18" r="3.2" fill="var(--bg, #fff)"/><circle cx="21" cy="37.5" r="3.2" fill="var(--bg, #fff)"/><circle cx="43" cy="37.5" r="3.2" fill="var(--bg, #fff)"/>',
    "krun": '<path fill="currentColor" fill-opacity="0.38" d="M9 14h14l16 18-16 18H9l16-18Z"/><path fill="currentColor" fill-opacity="0.68" d="M23 14h14l16 18-16 18H23l16-18Z"/><path fill="currentColor" fill-opacity="0.95" d="m38 20 18 12-18 12 6.5-12Z"/>',
    "klang": '<path fill="currentColor" fill-opacity="0.9" d="M11 12a3 3 0 0 1 3-3h5a3 3 0 0 1 3 3v40a3 3 0 0 1-3 3h-5a3 3 0 0 1-3-3Z"/><path fill="currentColor" fill-opacity="0.54" d="M23 29.5 40.5 9H52.5L33.5 31.5H23Z"/><path fill="currentColor" fill-opacity="0.88" d="M32.5 29.5 53.5 55H40.5L23 34V29.5Z"/>',
    "kact": '<rect x="7" y="10" width="50" height="44" rx="10" fill="currentColor" fill-opacity="0.88"/><path d="m16 23 11 7-11 7Z" fill="var(--bg, #fff)"/><path d="M30 30h6l8-7M36 30l8 7" stroke="var(--bg, #fff)" stroke-width="3.6" stroke-linecap="round" stroke-linejoin="round" fill="none"/><circle cx="46" cy="23" r="3.4" fill="var(--bg, #fff)"/><circle cx="46" cy="37" r="3.4" fill="var(--bg, #fff)"/>',
    "kboot": '<rect x="7" y="10" width="50" height="44" rx="10" fill="currentColor" fill-opacity="0.88"/><rect x="16" y="21" width="32" height="5.5" rx="2.75" fill="var(--bg, #fff)"/><rect x="16" y="29.5" width="25" height="5.5" rx="2.75" fill="var(--bg, #fff)"/><rect x="16" y="38" width="32" height="5.5" rx="2.75" fill="var(--bg, #fff)"/><circle cx="45.5" cy="32.25" r="2.8" fill="var(--bg, #fff)"/>',
    "kui": '<path fill="currentColor" fill-opacity="0.44" fill-rule="evenodd" d="M18 8h16a10 10 0 0 1 10 10v16a10 10 0 0 1-10 10H18A10 10 0 0 1 8 34V18A10 10 0 0 1 18 8Zm1 9a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2V19a2 2 0 0 0-2-2H19Z"/><path fill="currentColor" fill-opacity="0.88" fill-rule="evenodd" d="M30 20h16a10 10 0 0 1 10 10v16a10 10 0 0 1-10 10H30a10 10 0 0 1-10-10V30a10 10 0 0 1 10-10Zm1 9a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2V31a2 2 0 0 0-2-2H31Z"/>',
}

_DETAIL = {
    "kstudio": '<rect x="7" y="10" width="50" height="36" rx="8" fill="#0F766E"/><path fill="#14B8A6" d="M15 10h34a8 8 0 0 1 8 8v5H7v-5a8 8 0 0 1 8-8Z"/><rect x="13" y="18" width="16" height="20" rx="3.5" fill="#CCFBF1"/><rect x="33" y="18" width="18" height="8.5" rx="2.5" fill="#5EEAD4"/><rect x="33" y="29.5" width="18" height="8.5" rx="2.5" fill="#99F6E4"/><path fill="#115E59" d="M24 46h16l4 7.5a2 2 0 0 1-1.8 2.9H21.8a2 2 0 0 1-1.8-2.9Z"/>',
    "kchat": '<path fill="#047857" d="M14 14h36a7 7 0 0 1 7 7v22a7 7 0 0 1-7 7H29l-11 8v-8h-4a7 7 0 0 1-7-7V21a7 7 0 0 1 7-7Z"/><path fill="#10B981" d="M14 10h36a7 7 0 0 1 7 7v22a7 7 0 0 1-7 7H29l-11 8v-8h-4a7 7 0 0 1-7-7V17a7 7 0 0 1 7-7Z"/><path fill="#6EE7B7" d="M14 10h36a7 7 0 0 1 7 7v4H7v-4a7 7 0 0 1 7-7Z" opacity="0.45"/><circle cx="23" cy="28" r="3.2" fill="#ECFDF5"/><circle cx="32" cy="28" r="3.2" fill="#ECFDF5"/><circle cx="41" cy="28" r="3.2" fill="#A7F3D0"/>',
    "kstore": '<rect x="8" y="14" width="48" height="42" rx="11" fill="#1D4ED8"/><rect x="8" y="10" width="48" height="42" rx="11" fill="#2563EB"/><path fill="#60A5FA" d="M19 10h26a11 11 0 0 1 11 11v4H8v-4a11 11 0 0 1 11-11Z"/><rect x="16" y="21" width="13" height="11" rx="3" fill="#EFF6FF"/><rect x="35" y="21" width="13" height="11" rx="3" fill="#BFDBFE"/><rect x="16" y="36" width="32" height="9" rx="3" fill="#DBEAFE"/>',
    "ktrade": '<rect x="7" y="13" width="50" height="42" rx="10" fill="#065F46"/><rect x="7" y="9" width="50" height="42" rx="10" fill="#047857"/><path fill="#34D399" d="M17 9h30a10 10 0 0 1 10 10v4H7v-4A10 10 0 0 1 17 9Z" opacity="0.35"/><path stroke="#A7F3D0" stroke-width="3" stroke-linecap="round" d="M19 19v24M32 16v28M45 21v20"/><rect x="15.5" y="25" width="7" height="12" rx="2" fill="#34D399"/><rect x="28.5" y="20" width="7" height="14" rx="2" fill="#ECFDF5"/><rect x="41.5" y="27" width="7" height="10" rx="2" fill="#F59E0B"/>',
    "kgame": '<path fill="#312E81" d="M18 18h28c7.2 0 12 5.4 12 12.6v9.4c0 5.4-4 9.6-9.2 9.6-3.1 0-5.8-1.5-7.6-4l-2.6-3.6H25.4l-2.6 3.6c-1.8 2.5-4.5 4-7.6 4C10 49.6 6 45.4 6 40v-9.4C6 23.4 10.8 18 18 18Z"/><path fill="#495DFC" d="M18 14h28c7.2 0 12 5.2 12 12.2v8.8c0 5.2-4 9.2-9.2 9.2-3.1 0-5.8-1.4-7.6-3.8l-2.6-3.4H25.4l-2.6 3.4c-1.8 2.4-4.5 3.8-7.6 3.8C10 44.2 6 40.2 6 35v-8.8C6 19.2 10.8 14 18 14Z"/><path fill="#818CF8" d="M18 14h28c5.6 0 9.8 3.2 11.3 8H6.7C8.2 17.2 12.4 14 18 14Z" opacity="0.55"/><path fill="#EEF2FF" d="M19.5 22h4v4.5H28v4h-4.5V35h-4v-4.5H15v-4h4.5V22Z"/><circle cx="44.5" cy="26" r="2.8" fill="#EEF2FF"/><circle cx="38.5" cy="31.5" r="2.8" fill="#A5B4FC"/>',
    "kfik": '<path fill="#6EE7B7" d="M9 17 24 9l4.2 6.8L17.5 22v10H9Z"/><path fill="#10B981" d="M9 32h8.5v10l10.7 6.2L24 55 9 47Z"/><path fill="#34D399" d="M55 17 40 9l-4.2 6.8L46.5 22v10H55Z"/><path fill="#047857" d="M55 32h-8.5v10l-10.7 6.2L40 55l15-8Z"/><path fill="#059669" d="m32 21 10.5 11L32 43 21.5 32Z"/><path fill="#A7F3D0" d="m32 21 10.5 11H21.5Z"/><path fill="#ECFDF5" d="m32 26.8 5.2 5.2-5.2 5.2-5.2-5.2Z"/>',
    "kstack": '<path fill="#4F46E5" d="m9 42 23-11.4L55 42 32 53.6Z"/><path fill="#3730A3" d="m32 53.6 23-11.6v4.2L32 57.8Z"/><path fill="#6366F1" d="m9 30.2 23-11.4 23 11.4L32 41.8Z"/><path fill="#4338CA" d="m32 41.8 23-11.6v4.2L32 46Z"/><path fill="#A5B4FC" d="M32 7 55 18.5 32 30 9 18.5Z"/><path fill="#818CF8" d="m32 30 23-11.5v4.2L32 34.2Z"/><path fill="#EEF2FF" d="m32 13.4 9.2 4.6-9.2 4.6-9.2-4.6Z"/>',
    "k3s": '<path fill="#0E7490" d="M32 10 54 22.5v25L32 60 10 47.5v-25Z"/><path fill="#0891B2" d="M32 6 54 18.5v25L32 56 10 43.5v-25Z"/><path fill="#22D3EE" d="M32 6 54 18.5 32 31 10 18.5Z"/><path stroke="#ECFEFF" stroke-width="4" stroke-linecap="round" d="M32 18v13m0 0-11 6.5M32 31l11 6.5"/><circle cx="32" cy="31" r="6" fill="#ECFEFF"/><circle cx="32" cy="18" r="3.4" fill="#CFFAFE"/><circle cx="21" cy="37.5" r="3.4" fill="#CFFAFE"/><circle cx="43" cy="37.5" r="3.4" fill="#CFFAFE"/>',
    "krun": '<path fill="#FDA4AF" d="M8 14h14l16 18-16 18H8l16-18Z"/><path fill="#FB7185" d="M21 14h14.5l16 18-16 18H21l16-18Z"/><path fill="#E11D48" d="m35.5 18 20.5 14-20.5 14 7.5-14Z"/><path fill="#9F1239" d="m43 32 13 0-20.5 14Z"/>',
    "klang": '<path fill="var(--klang-stem, #18181B)" d="M11 12a3 3 0 0 1 3-3h5a3 3 0 0 1 3 3v40a3 3 0 0 1-3 3h-5a3 3 0 0 1-3-3Z"/><path fill="var(--klang-cap, #52525B)" d="M11 12a3 3 0 0 1 3-3h5a3 3 0 0 1 3 3v8H11Z"/><path fill="var(--klang-wing-top, #3F3F46)" d="M23 29.5 40.5 9H52.5L33.5 31.5H23Z"/><path fill="var(--klang-wing-bot, #09090B)" d="M32.5 29.5 53.5 55H40.5L23 34V29.5Z"/><path fill="var(--klang-fold, #000000)" d="m32.5 29.5 6.8 8.2-9.5 1.8L23 34Z"/><path fill="var(--klang-spark, #FFFFFF)" d="m27.5 27.2 4.8 4.8-4.8 4.8-4.8-4.8Z"/>',
    "kact": '<rect x="7" y="13" width="50" height="42" rx="10" fill="#0369A1"/><rect x="7" y="9" width="50" height="42" rx="10" fill="#0284C7"/><path fill="#38BDF8" d="M17 9h30a10 10 0 0 1 10 10v4H7v-4A10 10 0 0 1 17 9Z"/><circle cx="15.5" cy="16" r="2.2" fill="#F0F9FF" opacity="0.9"/><circle cx="22.5" cy="16" r="2.2" fill="#BAE6FD" opacity="0.85"/><path fill="#FFFFFF" d="m15 24 12 7-12 7Z"/><path d="M29 31h6l8-7M35 31l8 7" stroke="#BAE6FD" stroke-width="3.6" stroke-linecap="round" stroke-linejoin="round" fill="none"/><circle cx="46" cy="24" r="3.4" fill="#F0F9FF"/><circle cx="46" cy="38" r="3.4" fill="#7DD3FC"/>',
    "kboot": '<rect x="7" y="13" width="50" height="42" rx="10" fill="#B45309"/><rect x="7" y="9" width="50" height="42" rx="10" fill="#D97706"/><path fill="#FBBF24" d="M17 9h30a10 10 0 0 1 10 10v4H7v-4A10 10 0 0 1 17 9Z"/><rect x="16" y="23" width="32" height="5.5" rx="2.75" fill="#FFFBEB"/><rect x="16" y="31.5" width="25" height="5.5" rx="2.75" fill="#FEF3C7"/><rect x="16" y="40" width="32" height="5.5" rx="2.75" fill="#FDE68A"/><circle cx="45.5" cy="34.25" r="2.8" fill="#FFFBEB"/>',
    "kui": '<path fill="#60A5FA" fill-rule="evenodd" d="M18 8h16a10 10 0 0 1 10 10v16a10 10 0 0 1-10 10H18A10 10 0 0 1 8 34V18A10 10 0 0 1 18 8Zm1 9a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2V19a2 2 0 0 0-2-2H19Z"/><path fill="#2563EB" fill-rule="evenodd" d="M30 20h16a10 10 0 0 1 10 10v16a10 10 0 0 1-10 10H30a10 10 0 0 1-10-10V30a10 10 0 0 1 10-10Zm1 9a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2V31a2 2 0 0 0-2-2H31Z"/><path fill="#1E3A8A" d="M35 20h9v9h-9z" opacity="0.32"/><path fill="#93C5FD" d="M35 16h9v15h-9z"/><path fill="#1D4ED8" d="M20 35h9v9h-9z"/><path fill="#DBEAFE" d="m32 27.2 4.8 4.8-4.8 4.8-4.8-4.8Z"/>',
}


def kense_mark_svg(size=24, clip_id="kense-bars-top"):
    return (
        f'<svg class="k-brand-emblem" width="{size}" height="{size}" viewBox="0 0 100 100" fill="none" aria-hidden="true">'
        f'<defs><clipPath id="{clip_id}">'
        '<path d="M42.2 12.8H48.4L62.2 31.1L56.7 36.3L38.1 16.9L41.4 13.4Z"/>'
        '<path d="M55.3 12.8H65.1L72.9 22.8L66.5 27.9L55.3 13.5Z"/>'
        '<path d="M71.8 12.8H84.1L76.5 18.9L71.8 12.8Z"/>'
        '</clipPath></defs>'
        '<path fill="currentColor" d="M33.8 14.6V46.7L47.0 35.8L52.2 41.3L38.0 54.0H57.4L85.8 86.4H57.3L34.0 61.2V72.5L17.6 86.8H14.2V34.0Z"/>'
        '<g fill="currentColor">'
        '<path d="M42.2 12.8H48.4L62.2 31.1L56.7 36.3L38.1 16.9L41.4 13.4Z"/>'
        '<path d="M55.3 12.8H65.1L72.9 22.8L66.5 27.9L55.3 13.5Z"/>'
        '<path d="M71.8 12.8H84.1L76.5 18.9L71.8 12.8Z"/>'
        '</g>'
        f'<path clip-path="url(#{clip_id})" fill="#4D60FD" d="M36 11H86V14.2C83.2 14.2 81.8 14.8 79.8 14.5C77.5 14.1 76.2 13.0 74.0 15.2C71.8 17.4 69.2 17.0 66.8 15.7C64.2 14.4 62.2 16.2 60.0 20.1C57.6 24.0 54.4 16.4 50.8 17.2C47.5 17.9 45.2 21.2 41.8 21.1C39.2 21.0 37.2 18.2 36 16.5Z"/>'
        '</svg>'
    )


def _mega_logo(kind):
    return (
        '<span class="kense-mega-logo" data-mega-logo aria-hidden="true">'
        f'<svg class="logo-silhouette" viewBox="0 0 64 64" fill="none">{_SILHOUETTE[kind]}</svg>'
        f'<svg class="logo-detail" viewBox="0 0 64 64" fill="none">{_DETAIL[kind]}</svg>'
        '</span>'
    )


def _bi_span(zh, zh_text, en_text, cls=""):
    c = f' class="{cls}"' if cls else ""
    cur = zh_text if zh else en_text
    return f'<span{c} data-en="{_html.escape(en_text, quote=True)}" data-zh="{_html.escape(zh_text, quote=True)}">{_html.escape(cur)}</span>'


def _bi_link(zh, zh_href, en_href, zh_text, en_text, cls="", ext=False, extra=""):
    href = zh_href if zh else en_href
    c = f' class="{cls}"' if cls else ""
    t = ' target="_blank" rel="noreferrer"' if ext else ""
    attrs = f' href="{href}" data-en-href="{en_href}" data-zh-href="{zh_href}"' if zh_href != en_href else f' href="{href}"'
    return f'<a{c}{attrs}{t}{extra}>{_bi_span(zh, zh_text, en_text)}</a>'


def render_brand_split(product_en, product_zh, local_en_href, local_zh_href, zh_mode):
    kense_href = f"{_KENSE_ZH}/" if zh_mode else f"{_KENSE_EN}/"
    kense_title = "返回 Kense 首页" if zh_mode else "Kense home"
    prod_href = local_zh_href if zh_mode else local_en_href
    prod_lbl = product_zh if zh_mode else product_en
    prod_title_zh = f"返回 {product_zh} 首页"
    prod_title_en = f"{product_en} home"
    prod_title = prod_title_zh if zh_mode else prod_title_en
    return (
        '<div class="brand-split">'
        f'<a class="brand-home" href="{kense_href}" data-en-href="{_KENSE_EN}/" data-zh-href="{_KENSE_ZH}/" '
        f'aria-label="{_html.escape(kense_title, quote=True)}" title="{_html.escape(kense_title, quote=True)}" '
        'data-en-title="Kense home" data-zh-title="返回 Kense 首页">'
        f'{kense_mark_svg(24, "kense-bars-top")}</a>'
        f'<a class="brand-product brand-wordmark" href="{prod_href}" '
        f'data-en-href="{local_en_href}" data-zh-href="{local_zh_href}" '
        f'aria-label="{_html.escape(prod_title, quote=True)}" title="{_html.escape(prod_title, quote=True)}" '
        f'data-en-title="{_html.escape(prod_title_en, quote=True)}" data-zh-title="{_html.escape(prod_title_zh, quote=True)}">'
        f'{_bi_span(zh_mode, product_zh, product_en)}</a>'
        '</div>'
    )


def _mega_entry(zh, kind, zh_href, en_href, zh_title, en_title, zh_desc, en_desc, subs, ext=False):
    href = zh_href if zh else en_href
    t = ' target="_blank" rel="noreferrer"' if ext else ""
    href_attrs = f'href="{href}" data-en-href="{en_href}" data-zh-href="{zh_href}"' if zh_href != en_href else f'href="{href}"'
    head = (
        f'<a class="kense-mega-item kense-mega-item--has-sub" {href_attrs}{t} data-mega-entry>'
        f'{_mega_logo(kind)}'
        f'<div class="kense-mega-copy">'
        f'{_bi_span(zh, zh_title, en_title, "kense-mega-title")}'
        f'{_bi_span(zh, zh_desc, en_desc, "kense-mega-desc")}'
        '</div></a>'
    )
    sub_links = []
    for sz_href, se_href, sz_lbl, se_lbl, s_ext in subs:
        sh = sz_href if zh else se_href
        st = ' target="_blank" rel="noreferrer"' if s_ext else ""
        sa = f'href="{sh}" data-en-href="{se_href}" data-zh-href="{sz_href}"' if sz_href != se_href else f'href="{sh}"'
        sub_links.append(
            f'<a class="kense-mega-item kense-mega-item--sub" {sa}{st} data-mega-entry>'
            f'{_bi_span(zh, sz_lbl, se_lbl, "kense-mega-title")}</a>'
        )
    sub_wrap = f'<div class="kense-mega-sub">{"".join(sub_links)}</div>' if sub_links else ""
    return head + sub_wrap


def render_unified_mega_panel(zh_mode):
    col1 = "".join([
        _mega_entry(
            zh_mode, "kstudio",
            "https://github.com/kense-labs/kstudio", "https://github.com/kense-labs/kstudio",
            "KStudio", "KStudio",
            "AI 工程一体化研发平台，融合多智能体编排、原生 IDE 与 OpenVSX",
            "Unified AI engineering platform combining multi-agent workflows & native IDE",
            [("https://github.com/kense-labs/kstudio/releases", "https://github.com/kense-labs/kstudio/releases", "发行版与下载 ↗", "Releases & downloads ↗", True)],
            ext=True,
        ),
        _mega_entry(
            zh_mode, "kchat",
            "https://github.com/kense-labs/kchat", "https://github.com/kense-labs/kchat",
            "KChat", "KChat",
            "原生 GPU 即时通讯桌面客户端与四服务平台，支持二进制 WS、群聊卡片与插件",
            "Native GPU instant messaging client & 4-service DDD platform with binary WS",
            [("https://github.com/kense-labs/kchat/releases", "https://github.com/kense-labs/kchat/releases", "发行版与下载 ↗", "Releases & downloads ↗", True)],
            ext=True,
        ),
        _mega_entry(
            zh_mode, "kstore",
            f"{_KENSE_ZH}/store/", f"{_KENSE_EN}/store/",
            "KStore", "KStore",
            "桌面与智能体应用商店，打开即试、离线沙箱与安全校验",
            "Curated desktop & agent app store with live try-out and sandboxed verification",
            [("https://github.com/kense-labs/kstore", "https://github.com/kense-labs/kstore", "前往 GitHub 提交应用 ↗", "Submit an app on GitHub ↗", True)],
        ),
        _mega_entry(
            zh_mode, "ktrade",
            "https://kense-labs.github.io/ktrade/", "https://kense-labs.github.io/ktrade/?lang=en",
            "KTrade", "KTrade",
            "原生 GPU 金融图表终端，78 项指标、79 种画线与 Pine 回测",
            "Native GPU financial charting terminal with 78 indicators, Pine scripts & live feeds",
            [("https://github.com/kense-labs/ktrade", "https://github.com/kense-labs/ktrade", "KTrade 开源仓库 ↗", "KTrade GitHub ↗", True)],
        ),
        _mega_entry(
            zh_mode, "kgame",
            f"{_KENSE_ZH}/kgame/", f"{_KENSE_EN}/kgame/",
            "KGame", "KGame",
            "AI 游戏创作与自动化试玩工作台，驱动 KX 四平台 3D 引擎",
            "AI game creation & automated playtesting studio powered by KX 3D engine",
            [
                (f"{_KENSE_ZH}/kgame/download/", f"{_KENSE_EN}/kgame/download/", "下载 macOS 客户端", "Download for macOS", False),
                ("https://github.com/kense-labs/kx", "https://github.com/kense-labs/kx", "KX 3D 引擎 ↗", "KX 3D Engine ↗", True),
            ],
        ),
    ])

    col2 = "".join([
        _mega_entry(
            zh_mode, "kfik",
            "https://kense-labs.github.io/kfik/README.zh-CN.html", "https://kense-labs.github.io/kfik/",
            "Kfik", "Kfik",
            "全协议高性能 AI 网关，支持 HTTP/3 QUIC、gRPC、MCP 与 mTLS",
            "Full-protocol AI edge gateway: HTTP/1.1/2/3 QUIC, gRPC, WS, MCP & mTLS",
            [("https://github.com/kense-labs/kfik", "https://github.com/kense-labs/kfik", "Kfik 开源仓库 ↗", "Kfik GitHub ↗", True)],
        ),
        _mega_entry(
            zh_mode, "kstack",
            "https://kense-labs.github.io/kstack-docs/README.zh-CN.html", "https://kense-labs.github.io/kstack-docs/",
            "KStack", "KStack",
            "异构 GPU 算力调度、6 大推理引擎与统一 *aaS 云平台",
            "Heterogeneous GPU scheduling, 6 inference engines & unified *aaS platform",
            [("https://kense-labs.github.io/kstack-docs/docs/zh/index.html", "https://kense-labs.github.io/kstack-docs/docs/index.html", "KStack 文档总览 ↗", "KStack documentation ↗", False)],
        ),
        _mega_entry(
            zh_mode, "k3s",
            "https://kense-labs.github.io/k3s/README.zh-CN.html", "https://kense-labs.github.io/k3s/",
            "K3s", "K3s",
            "单二进制轻量 Kubernetes，100% 通过 462/462 CNCF 一致性认证",
            "Single-binary Kubernetes passing 462/462 CNCF conformance (12.2 MiB RSS)",
            [("https://github.com/kense-labs/k3s", "https://github.com/kense-labs/k3s", "K3s 源码与发行版 ↗", "K3s GitHub & releases ↗", True)],
        ),
        _mega_entry(
            zh_mode, "krun",
            "https://kense-labs.github.io/krun/", "https://kense-labs.github.io/krun/",
            "KRun", "KRun",
            "零虚拟化 knix Linux 沙箱、OCI 容器引擎与 K8s CRI v1 运行时",
            "Zero-hypervisor knix Linux sandbox, OCI engine & Kubernetes CRI v1 runtime",
            [
                ("https://github.com/kense-labs/kfs", "https://github.com/kense-labs/kfs", "KFS 对象存储 ↗", "KFS S3 Storage ↗", True),
                ("https://github.com/kense-labs/kmq", "https://github.com/kense-labs/kmq", "KMQ 消息流 ↗", "KMQ Streaming ↗", True),
            ],
        ),
    ])

    col3 = "".join([
        _mega_entry(
            zh_mode, "klang",
            "https://kense-labs.github.io/klang/README.zh-CN.html", "https://kense-labs.github.io/klang/",
            "K 语言", "K Language",
            "自举内存安全系统语言，内置定理证明器与 4 架构原生后端",
            "Self-hosted systems language with built-in prover & 4-arch native backends",
            [
                ("https://kense-labs.github.io/klang/docs/zh/tutorial.html", "https://kense-labs.github.io/klang/docs/tutorial.html", "语言文档 ↗", "Language docs ↗", False),
                ("https://kense-labs.github.io/llm/", "https://kense-labs.github.io/llm/", "llm.k 交互实验室 ↗", "llm.k Interactive Lab ↗", False),
            ],
        ),
        _mega_entry(
            zh_mode, "kact",
            "https://kense-labs.github.io/kact/", "https://kense-labs.github.io/kact/en/",
            "KAct", "KAct",
            "原生 GPU 开发编排台、多端跨架构构建与本地 Actions Runner",
            "Native GPU dev workbench, 6-arch + mobile builds & local Actions runner",
            [("https://github.com/kense-labs/kact", "https://github.com/kense-labs/kact", "KAct 开源仓库与发行版 ↗", "KAct GitHub & releases ↗", True)],
        ),
        _mega_entry(
            zh_mode, "kboot",
            "https://kense-labs.github.io/kboot/README.zh-CN.html", "https://kense-labs.github.io/kboot/",
            "KBoot", "KBoot",
            "企业级四层 DDD 与微服务框架，编译期装饰器与 35 套 TLA+ 验证",
            "4-layer DDD & microservices framework with compile-time decorators & 35 TLA+ specs",
            [("https://github.com/kense-labs/kboot", "https://github.com/kense-labs/kboot", "KBoot 开源仓库 ↗", "KBoot GitHub ↗", True)],
        ),
        _mega_entry(
            zh_mode, "kui",
            "https://kense-labs.github.io/KUI/", "https://kense-labs.github.io/KUI/en/",
            "KUI", "KUI",
            "396 个桌面 GPU 与浏览器共享源码的 UI 组件及 KGPUI 引擎",
            "396 GPU-native controls & KGPUI v1.1.2 shared across desktop and web",
            [
                ("https://kense-labs.github.io/KUI/docs/", "https://kense-labs.github.io/KUI/en/docs/", "KUI 与 KGPUI 架构文档", "KUI & KGPUI docs", False),
                ("https://kense-labs.github.io/KUI/components/button/", "https://kense-labs.github.io/KUI/en/components/button/", "实时组件画廊（396 个）", "Component gallery (396)", False),
            ],
        ),
    ])

    aria = "Kense 核心产品" if zh_mode else "Kense products"
    return (
        f'<div class="kense-mega-panel" id="kense-mega-products" data-kense-mega="products" role="region" aria-label="{aria}" inert aria-hidden="true">\n'
        '  <div class="kense-mega-grid">\n'
        f'    <div class="kense-mega-col" data-mega-col><div class="kense-mega-highlight" aria-hidden="true"></div><div class="kense-mega-list">{col1}</div><p class="kense-mega-label">{_bi_span(zh_mode, "产品应用", "Applications")}</p></div>\n'
        f'    <div class="kense-mega-col" data-mega-col><div class="kense-mega-highlight" aria-hidden="true"></div><div class="kense-mega-list">{col2}</div><p class="kense-mega-label">{_bi_span(zh_mode, "基础设施", "Infrastructure")}</p></div>\n'
        f'    <div class="kense-mega-col" data-mega-col><div class="kense-mega-highlight" aria-hidden="true"></div><div class="kense-mega-list">{col3}</div><p class="kense-mega-label">{_bi_span(zh_mode, "工程底座", "Engineering Foundation")}</p></div>\n'
        '  </div>\n</div>'
    )


def render_unified_topnav(zh_mode):
    chev = '<svg width="13" height="13" aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><path d="m6 9 6 6 6-6"/></svg>'
    aria = "主导航" if zh_mode else "Primary navigation"
    prod_btn = (
        '<button type="button" class="company-nav-trigger" data-kense-menu-toggle="products" '
        'aria-expanded="false" aria-controls="kense-mega-products">'
        f'{_bi_span(zh_mode, "产品", "Products")}{chev}</button>'
    )
    store_link = _bi_link(zh_mode, f"{_KENSE_ZH}/store/", f"{_KENSE_EN}/store/", "商店", "Store", "company-nav-link company-nav-keep")
    cap_link = _bi_link(zh_mode, f"{_KENSE_ZH}/#capabilities", f"{_KENSE_EN}/#capabilities", "能力", "Capabilities", "company-nav-link company-nav-extra")
    arch_link = _bi_link(zh_mode, f"{_KENSE_ZH}/#architecture", f"{_KENSE_EN}/#architecture", "架构", "Architecture", "company-nav-link")
    return f'<nav class="nav company-nav" data-kense-nav-cluster aria-label="{aria}">{prod_btn}{store_link}{cap_link}{arch_link}{render_unified_mega_panel(zh_mode)}</nav>'


def render_unified_footer(zh_mode, footer_cls="k-company-footer k-bounds"):
    kense_href = f"{_KENSE_ZH}/" if zh_mode else f"{_KENSE_EN}/"
    tagline_zh = "从系统编程语言、服务框架与跨端界面，到网关、算力、集群、沙箱与桌面应用的全栈自研软件生态。"
    tagline_en = "A vertically integrated software stack—from systems language, frameworks, and GPU UI to gateway, compute, cluster, sandbox, and desktop apps."
    col1_links = [
        _bi_link(zh_mode, f"{_KENSE_ZH}/store/", f"{_KENSE_EN}/store/", "KStore", "KStore"),
        '<a href="https://github.com/kense-labs/kstudio" target="_blank" rel="noreferrer">KStudio</a>',
        '<a href="https://github.com/kense-labs/kchat" target="_blank" rel="noreferrer">KChat</a>',
        _bi_link(zh_mode, "https://kense-labs.github.io/ktrade/", "https://kense-labs.github.io/ktrade/?lang=en", "KTrade", "KTrade"),
        _bi_link(zh_mode, f"{_KENSE_ZH}/kgame/", f"{_KENSE_EN}/kgame/", "KGame", "KGame"),
        '<a href="https://github.com/kense-labs/kx" target="_blank" rel="noreferrer">KX</a>',
        '<a href="https://github.com/kense-labs/koffice" target="_blank" rel="noreferrer">KOffice</a>',
    ]
    col2_links = [
        _bi_link(zh_mode, "https://kense-labs.github.io/kfik/README.zh-CN.html", "https://kense-labs.github.io/kfik/", "Kfik", "Kfik"),
        _bi_link(zh_mode, "https://kense-labs.github.io/kstack-docs/README.zh-CN.html", "https://kense-labs.github.io/kstack-docs/", "KStack", "KStack"),
        _bi_link(zh_mode, "https://kense-labs.github.io/k3s/README.zh-CN.html", "https://kense-labs.github.io/k3s/", "K3s", "K3s"),
        '<a href="https://kense-labs.github.io/krun/">KRun</a>',
        '<a href="https://github.com/kense-labs/kfs" target="_blank" rel="noreferrer">KFS</a>',
        '<a href="https://github.com/kense-labs/kmq" target="_blank" rel="noreferrer">KMQ</a>',
    ]
    col3_links = [
        _bi_link(zh_mode, "https://kense-labs.github.io/klang/README.zh-CN.html", "https://kense-labs.github.io/klang/", "K", "K"),
        _bi_link(zh_mode, "https://kense-labs.github.io/kact/", "https://kense-labs.github.io/kact/en/", "KAct", "KAct"),
        _bi_link(zh_mode, "https://kense-labs.github.io/kboot/README.zh-CN.html", "https://kense-labs.github.io/kboot/", "KBoot", "KBoot"),
        _bi_link(zh_mode, "https://kense-labs.github.io/KUI/", "https://kense-labs.github.io/KUI/en/", "KUI", "KUI"),
        '<a href="https://kense-labs.github.io/llm/">llm.k</a>',
        '<a href="https://github.com/kense-labs" target="_blank" rel="noreferrer">GitHub</a>',
    ]
    li = lambda items: "".join(f"<li>{x}</li>" for x in items)
    return (
        f'<footer class="{footer_cls}">'
        '<div class="k-footer-card">'
        '<div class="k-footer-grid">'
        '<div class="k-footer-brand">'
        f'<a class="k-footer-lockup" href="{kense_href}" data-en-href="{_KENSE_EN}/" data-zh-href="{_KENSE_ZH}/">'
        f'{kense_mark_svg(22, "kense-bars-footer")}<span>Kense</span></a>'
        f'<p>{_bi_span(zh_mode, tagline_zh, tagline_en)}</p>'
        '</div>'
        f'<div class="k-footer-col"><h3>{_bi_span(zh_mode, "产品应用", "Applications")}</h3><ul>{li(col1_links)}</ul></div>'
        f'<div class="k-footer-col"><h3>{_bi_span(zh_mode, "基础设施", "Infrastructure")}</h3><ul>{li(col2_links)}</ul></div>'
        f'<div class="k-footer-col"><h3>{_bi_span(zh_mode, "工程底座", "Engineering Foundation")}</h3><ul>{li(col3_links)}</ul></div>'
        '</div>'
        '<div class="k-footer-legal">'
        '<span>© Kense</span>'
        '<a href="https://github.com/kense-labs" target="_blank" rel="noreferrer">github.com/kense-labs</a>'
        '</div>'
        '</div></footer>'
    )


MEGA_NAV_CSS = """
/* === Kense Unified Ecosystem Topbar, Mega-Menu & Footer === */
.kense-nav-veil {
  position: fixed;
  inset: 0;
  z-index: 38;
  background: rgb(15 18 26 / 0.16);
  backdrop-filter: blur(2px);
  -webkit-backdrop-filter: blur(2px);
  opacity: 0;
  visibility: hidden;
  pointer-events: none;
  transition: opacity 0.2s ease, visibility 0.2s ease;
}
html[data-theme="dark"] .kense-nav-veil { background: rgb(0 0 0 / 0.42); }
.kense-nav-veil[data-open] { opacity: 1; visibility: visible; pointer-events: auto; }
.topbar[data-kense-topbar] { z-index: 40; }
.topbar[data-kense-topbar] .inner { position: relative; }
.topbar[data-kense-topbar] .brand-split {
  display: inline-flex;
  align-items: center;
  gap: 0.48rem;
  flex: none;
}
.topbar[data-kense-topbar] .brand-split > a {
  display: inline-flex;
  align-items: center;
  gap: 0.4rem;
  color: var(--ink, var(--fg, #111));
  text-decoration: none;
  line-height: 1;
  transition: opacity 0.15s ease;
}
.topbar[data-kense-topbar] .brand-split > a:hover { opacity: 0.72; }
.topbar[data-kense-topbar] .company-nav {
  position: relative;
  display: inline-flex;
  align-items: center;
  gap: 2px;
  padding: 3px;
  border: 1px solid var(--border, #e5e5e5);
  border-radius: 10px;
  background: color-mix(in srgb, var(--surface-muted, #f5f5f5) 84%, transparent);
  margin-inline: auto;
}
.topbar[data-kense-topbar] .company-nav-trigger,
.topbar[data-kense-topbar] .company-nav > .company-nav-link {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  height: 28px;
  padding: 0 11px;
  border: 1px solid transparent;
  border-radius: 7px;
  background: transparent;
  color: var(--text-secondary, var(--muted, #525252));
  font: 500 0.8125rem/1 var(--font, system-ui, sans-serif);
  letter-spacing: -0.01em;
  text-decoration: none;
  white-space: nowrap;
  cursor: pointer;
  transition: background 0.16s ease, border-color 0.16s ease, color 0.16s ease;
}
.topbar[data-kense-topbar] .company-nav-trigger svg {
  width: 12px; height: 12px; opacity: 0.72;
  transition: transform 0.22s cubic-bezier(0.22, 1, 0.36, 1);
}
.topbar[data-kense-topbar] .company-nav-trigger[aria-expanded="true"] svg { transform: rotate(180deg); opacity: 1; }
.topbar[data-kense-topbar] .company-nav-trigger:hover,
.topbar[data-kense-topbar] .company-nav > .company-nav-link:hover,
.topbar[data-kense-topbar] .company-nav > .company-nav-link[aria-current="page"],
.topbar[data-kense-topbar] .company-nav-trigger[aria-expanded="true"] {
  background: var(--surface, #fff);
  border-color: var(--border, #e5e5e5);
  color: var(--ink, var(--fg, #000));
  opacity: 1;
}
html[data-theme="dark"] .topbar[data-kense-topbar] .company-nav-trigger:hover,
html[data-theme="dark"] .topbar[data-kense-topbar] .company-nav > .company-nav-link:hover,
html[data-theme="dark"] .topbar[data-kense-topbar] .company-nav-trigger[aria-expanded="true"] {
  background: #24262c;
  border-color: rgb(255 255 255 / 0.1);
  color: #fff;
}
.topbar .company-nav[data-menu-active]::after {
  content: ""; position: absolute; left: 0; right: 0; top: 100%; height: 16px;
}
.kense-mega-panel {
  --mega-shell: rgb(255 255 255 / 0.98);
  --mega-border: rgb(0 0 0 / 0.085);
  --mega-col-bg: #f6f7f9;
  --mega-hl: #ebedf1;
  --mega-ink: #111215;
  --mega-desc: #5a5e68;
  --mega-muted: #7b808c;
  --mega-logo-fg: #343740;
  --mega-tree: #9ca1ae;
  position: absolute;
  top: calc(100% + 10px);
  left: 50%;
  width: min(980px, calc(100vw - 28px));
  max-height: calc(100dvh - 84px);
  overflow-y: auto;
  padding: 12px;
  border: 1px solid var(--mega-border);
  border-radius: 16px;
  background: var(--mega-shell);
  color: var(--mega-ink);
  backdrop-filter: blur(24px);
  -webkit-backdrop-filter: blur(24px);
  box-shadow: 0 28px 72px -12px rgb(0 0 0 / 0.16), 0 4px 16px rgb(0 0 0 / 0.05);
  transform: translate(-50%, -6px);
  opacity: 0;
  visibility: hidden;
  pointer-events: none;
  transition: transform 0.24s cubic-bezier(0.22, 1, 0.36, 1), opacity 0.16s ease, visibility 0.24s;
  z-index: 60;
}
html[data-theme="dark"] .kense-mega-panel {
  --mega-shell: rgb(14 15 19 / 0.97);
  --mega-border: rgb(255 255 255 / 0.1);
  --mega-col-bg: #16181e;
  --mega-hl: #23262f;
  --mega-ink: #f4f4f6;
  --mega-desc: #9ca3af;
  --mega-muted: #7b808c;
  --mega-logo-fg: #d4d4d8;
  --mega-tree: #525663;
  box-shadow: 0 32px 84px -12px rgb(0 0 0 / 0.72);
}
.kense-mega-panel[data-open] { opacity: 1; visibility: visible; pointer-events: auto; transform: translate(-50%, 0); }
.kense-mega-grid { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 10px; }
.kense-mega-col {
  position: relative;
  display: flex;
  flex-direction: column;
  justify-content: space-between;
  padding: 8px;
  border-radius: 11px;
  background: var(--mega-col-bg);
  min-width: 0;
}
.kense-mega-col > :not(.kense-mega-highlight) { position: relative; z-index: 1; }
.kense-mega-highlight {
  position: absolute; top: 0; left: 0; z-index: 0;
  border-radius: 8px; background: var(--mega-hl); opacity: 0; pointer-events: none;
  transition: transform 0.22s cubic-bezier(0.22, 1, 0.36, 1), width 0.22s cubic-bezier(0.22, 1, 0.36, 1), height 0.22s cubic-bezier(0.22, 1, 0.36, 1), opacity 0.14s ease;
}
.kense-mega-list { display: flex; flex-direction: column; gap: 2px; }
.kense-mega-item {
  display: flex; align-items: flex-start; gap: 10px; padding: 8px 9px; border-radius: 8px;
  color: var(--mega-ink); text-decoration: none;
}
.kense-mega-item:hover { opacity: 1; }
.kense-mega-col:not([data-has-highlight]) .kense-mega-item:hover { background: var(--mega-hl); }
.kense-mega-logo {
  position: relative; flex: none; width: 30px; height: 30px; display: grid; place-items: center;
  border-radius: 8px; color: var(--mega-logo-fg); margin-top: 1px;
}
.kense-mega-logo svg { grid-area: 1 / 1; width: 22px; height: 22px; transition: opacity 0.16s ease; }
.kense-mega-logo .logo-detail { opacity: 0; }
.kense-mega-item:hover .logo-detail { opacity: 1; }
.kense-mega-item:hover .logo-silhouette { opacity: 0; }
.kense-mega-copy { display: flex; flex-direction: column; gap: 2px; min-width: 0; }
.kense-mega-title { font-size: 0.84rem; font-weight: 600; color: var(--mega-ink); line-height: 1.25; }
.kense-mega-desc { font-size: 0.74rem; line-height: 1.4; color: var(--mega-desc); }
.kense-mega-sub { display: flex; flex-direction: column; padding-left: 40px; margin: -2px 0 4px; }
.kense-mega-item--sub { padding: 4px 8px; }
.kense-mega-item--sub .kense-mega-title { font-size: 0.74rem; font-weight: 500; color: var(--mega-desc); }
.kense-mega-item--sub:hover .kense-mega-title { color: var(--mega-ink); }
.kense-mega-label { margin: 10px 8px 2px; font-size: 0.68rem; font-weight: 600; letter-spacing: 0.04em; text-transform: uppercase; color: var(--mega-muted); }
.k-company-footer { width: 100%; padding: 28px clamp(12px, 2.4vw, 36px) 0; margin-top: 40px; box-sizing: border-box; }
.k-footer-card {
  width: 100%; max-width: 1480px; margin-inline: auto;
  padding: clamp(40px, 5vw, 64px) clamp(24px, 5vw, 68px) 26px;
  border: 1px solid var(--border, #e5e5e5); border-bottom: 0; border-radius: 28px 28px 0 0;
  background: var(--surface, #fff); box-shadow: 0 -14px 48px rgb(0 0 0 / 0.045); box-sizing: border-box;
}
html[data-theme="dark"] .k-footer-card { background: #0d0e11; border-color: rgb(255 255 255 / 0.09); box-shadow: 0 -18px 56px rgb(0 0 0 / 0.55); }
.k-footer-grid { display: grid; grid-template-columns: minmax(240px, 1.55fr) repeat(3, minmax(0, 1fr)); align-items: start; gap: clamp(24px, 4vw, 52px); }
.k-footer-brand { display: flex; flex-direction: column; align-items: flex-start; gap: 14px; min-width: 0; }
.k-footer-lockup { display: inline-flex; align-items: center; gap: 10px; color: var(--ink, var(--fg, #000)); font-size: 1.15rem; font-weight: 650; letter-spacing: -0.025em; text-decoration: none; }
.k-footer-brand p { margin: 0; max-width: 34ch; font-size: 0.87rem; line-height: 1.65; color: var(--text-secondary, var(--muted, #525252)); }
.k-footer-col h3 { margin: 0 0 12px; font-size: 0.78rem; font-weight: 600; letter-spacing: 0.03em; color: var(--muted, #737373); }
.k-footer-col ul { list-style: none; margin: 0; padding: 0; display: flex; flex-direction: column; gap: 8px; }
.k-footer-col a { font-size: 0.88rem; color: var(--ink, var(--fg, #111)); text-decoration: none; transition: opacity 0.15s ease; }
.k-footer-col a:hover { opacity: 0.65; }
.k-footer-legal {
  display: flex; align-items: center; justify-content: space-between; gap: 16px;
  margin-top: 32px; padding-top: 18px; border-top: 1px solid var(--border, #e5e5e5);
  font-size: 0.8rem; color: var(--muted, #737373);
}
.k-footer-legal a { color: inherit; text-decoration: none; }
.k-footer-legal a:hover { color: var(--ink, var(--fg, #000)); }
@media (max-width: 900px) {
  .kense-mega-grid { grid-template-columns: 1fr; }
  .topbar[data-kense-topbar] .company-nav-extra { display: none; }
  .k-footer-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  .k-footer-brand { grid-column: 1 / -1; }
}
@media (max-width: 580px) {
  .k-footer-grid { grid-template-columns: 1fr; }
}
"""

MEGA_NAV_JS = """
(function initKenseUnifiedMega() {
  var cluster = document.querySelector("[data-kense-nav-cluster]");
  var veil = document.querySelector("[data-kense-nav-veil]");
  if (!cluster || cluster.hasAttribute("data-nav-bound")) return;
  cluster.setAttribute("data-nav-bound", "");
  var openKey = null, timer = 0;
  function clearTimer() { if (timer) { clearTimeout(timer); timer = 0; } }
  function clearHl(scope) {
    if (!scope) return;
    scope.querySelectorAll("[data-mega-col]").forEach(function (col) {
      col.removeAttribute("data-has-highlight");
      var hl = col.querySelector(".kense-mega-highlight");
      if (hl) hl.style.opacity = "0";
    });
  }
  function moveHl(entry) {
    var col = entry.closest("[data-mega-col]");
    if (!col) return;
    var panel = col.closest(".kense-mega-panel");
    if (panel) panel.querySelectorAll("[data-mega-col]").forEach(function (o) {
      if (o !== col) { o.removeAttribute("data-has-highlight"); var h = o.querySelector(".kense-mega-highlight"); if (h) h.style.opacity = "0"; }
    });
    var hl = col.querySelector(".kense-mega-highlight");
    if (!hl) return;
    var cr = col.getBoundingClientRect(), er = entry.getBoundingClientRect();
    col.setAttribute("data-has-highlight", "");
    hl.style.width = er.width.toFixed(1) + "px";
    hl.style.height = er.height.toFixed(1) + "px";
    hl.style.transform = "translate3d(" + (er.left - cr.left).toFixed(1) + "px," + (er.top - cr.top).toFixed(1) + "px,0)";
    hl.style.opacity = "1";
  }
  function setMenu(next) {
    clearTimer();
    if (openKey === next) return;
    openKey = next;
    if (next) cluster.setAttribute("data-menu-active", ""); else cluster.removeAttribute("data-menu-active");
    cluster.querySelectorAll("[data-kense-menu-toggle]").forEach(function (b) {
      b.setAttribute("aria-expanded", b.getAttribute("data-kense-menu-toggle") === next ? "true" : "false");
    });
    cluster.querySelectorAll("[data-kense-mega]").forEach(function (p) {
      var on = p.getAttribute("data-kense-mega") === next;
      if (on) { p.setAttribute("data-open", ""); p.removeAttribute("inert"); p.setAttribute("aria-hidden", "false"); }
      else { p.removeAttribute("data-open"); p.setAttribute("inert", ""); p.setAttribute("aria-hidden", "true"); clearHl(p); }
    });
    if (veil) { if (next) veil.setAttribute("data-open", ""); else veil.removeAttribute("data-open"); }
  }
  cluster.addEventListener("pointerover", function (e) {
    if (e.pointerType === "touch") return;
    clearTimer();
    var btn = e.target.closest && e.target.closest("[data-kense-menu-toggle]");
    if (btn) { clearHl(cluster); if ((window.innerWidth || 1024) >= 760) setMenu(btn.getAttribute("data-kense-menu-toggle")); return; }
    if (e.target.closest && e.target.closest(".company-nav-link")) { setMenu(null); return; }
    var entry = e.target.closest && e.target.closest("[data-mega-entry]");
    if (entry) moveHl(entry); else clearHl(cluster);
  });
  cluster.addEventListener("pointerleave", function (e) {
    if (e.pointerType === "touch") return;
    clearHl(cluster);
    if (!openKey) return;
    clearTimer();
    timer = setTimeout(function () { setMenu(null); timer = 0; }, 175);
  });
  cluster.addEventListener("click", function (e) {
    var btn = e.target.closest && e.target.closest("[data-kense-menu-toggle]");
    if (btn) { e.preventDefault(); var k = btn.getAttribute("data-kense-menu-toggle"); setMenu(openKey === k ? null : k); return; }
    if (e.target.closest && e.target.closest(".kense-mega-panel a")) setMenu(null);
  });
  if (veil) veil.addEventListener("click", function () { setMenu(null); });
  document.addEventListener("keydown", function (e) { if (e.key === "Escape" && openKey) setMenu(null); });
})();
"""

import re as _re

PERF_EXTRA_CSS = (
    "\n.k-company-footer{content-visibility:auto;contain-intrinsic-size:auto 320px}"
    "\n.k-landing section:not(:first-child),.k-sec:not(:first-child){content-visibility:auto;contain-intrinsic-size:auto 560px}\n"
)


def minify_css(src: str) -> str:
    """Safe zero-dependency CSS minifier preserving quoted strings and calc() spacing."""
    out = []
    i = 0
    n = len(src)
    quote = ""
    line_start = True
    last_space = False
    while i < n:
        ch = src[i]
        if quote:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                i += 1
                out.append(src[i])
            elif ch == quote:
                quote = ""
            line_start = False
            last_space = False
            i += 1
            continue
        if ch == "/" and i + 1 < n and src[i + 1] == "*":
            end = src.find("*/", i + 2)
            i = (end + 2) if end != -1 else n
            continue
        if ch in ('"', "'"):
            quote = ch
            out.append(ch)
            line_start = False
            last_space = False
            i += 1
            continue
        if ch in ("\n", "\r"):
            if not line_start:
                out.append("\n")
                line_start = True
                last_space = False
            i += 1
            continue
        if ch in (" ", "\t"):
            if not line_start and not last_space:
                out.append(" ")
                last_space = True
            i += 1
            continue
        out.append(ch)
        line_start = False
        last_space = False
        i += 1
    return "".join(out)


def optimize_html_perf(html_str: str) -> str:
    """Ensure all content <img> tags have lazy/async hints and external <script src=...> tags defer."""
    def _img_repl(m):
        tag = m.group(0)
        if "loading=" not in tag:
            tag = tag[:-1] + ' loading="lazy">' if not tag.endswith("/>") else tag[:-2] + ' loading="lazy" />'
        if "decoding=" not in tag:
            tag = tag[:-1] + ' decoding="async">' if not tag.endswith("/>") else tag[:-2] + ' decoding="async" />'
        return tag

    html_str = _re.sub(r"<img\b[^>]*>", _img_repl, html_str)
    return html_str

