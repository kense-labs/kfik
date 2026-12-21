"""Build-time K syntax highlighter for inline <code> (prose & tables) and Go-to-Definition symbol linker for kfik."""
import glob
import html
import os
import re

_K_KEYWORDS = {
    "import", "namespace", "struct", "enum", "trait", "type", "fn", "export",
    "extern", "let", "var", "const", "if", "else", "while", "for", "in", "loop",
    "match", "return", "break", "continue", "as", "from", "defer", "errdefer",
    "using", "async", "await", "root", "inline", "checkfree", "abortfree",
    "total", "nowrap", "may_abort", "pure", "recursive", "simd", "decorator",
    "test", "pub", "guard", "requires", "ensures", "invariant", "decreases",
    "ghost", "spec", "par", "distinct", "forall", "exists", "old", "prove",
    "default", "wrap", "next",
}
_K_PRIMITIVES = {
    "bool", "varint", "i8", "i16", "i32", "i64", "u8", "u16", "u32", "u64",
    "f32", "f64", "void",
}
_K_CONSTS = {"true", "false", "null", "self", "result"}

_GENERIC_FN_STOP = {
    "main", "init", "test", "parse", "reset", "close", "dispose", "find",
    "push", "pop", "read", "write", "copy", "open", "load", "save", "check",
    "next", "prev", "step", "wait", "lock", "unlock", "error", "status",
    "json", "text", "header", "param", "query", "body", "bytes", "insert",
    "update", "delete", "select", "count", "index", "format", "print", "clone",
    "clear", "alloc", "free", "spawn", "sleep", "delay", "match", "range",
    "slice", "split", "trim", "join", "keys", "values", "items", "first",
    "last", "empty", "valid", "value", "result", "option", "some", "none",
    "true", "false", "null", "self", "execute", "ask", "handle", "run",
    "start", "stop", "send", "recv", "get", "set", "put", "add", "remove",
    "has", "contains", "len", "cap", "is_ok", "is_err", "ok", "err", "new",
    "from", "into", "to_string", "to_bytes", "append", "extend", "resize",
    "verify", "sign", "hash", "encode", "decode", "render", "serve", "listen",
    "accept", "connect", "flush", "sync", "tick", "now", "min", "max", "abs",
    "clamp", "swap", "bind", "emit", "log", "info", "warn", "debug", "trace",
}

_K_TOKEN_RE = re.compile(
    r"(?P<co>//[^\n]*|/\*[\s\S]*?\*/)"
    r"|(?P<st>\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*')"
    r"|(?P<at>@[A-Za-z_][A-Za-z0-9_]*)"
    r"|(?P<dv>\b0[xX][0-9a-fA-F_]+\b|\b[0-9]+(?:\.[0-9]+)?\b)"
    r"|(?P<id>\b[A-Za-z_][A-Za-z0-9_]*\b)"
    r"|(?P<op>::|->|=>|\.\.\.?|\[>\.\.<?\]|\[\.\.|\[:\]|[+\-*/%=&|^!<>~?:;,.])"
)

_NON_K_PREFIX_RE = re.compile(
    r"^(?:\$\s|https?://|/[a-zA-Z0-9_./{}:-]+$|-[a-zA-Z0-9]|--[a-zA-Z]|"
    r"(?:make|git|curl|python3?|bash|sh|cd|ls|rm|cp|mv|cat|grep|rg|perf|gh|cargo|rustc|clang|gcc|cmake|ninja|docker|helm|kubectl)\s|"
    r"k\s+(?:build|run|test|check|verify|claims|new|dev|add|remove|lock|install|fetch|format|doctor|version|lsp|help)\b|"
    r"kfik\s+(?:validate|config|control|registry|witness|recovery|update)\b|"
    r"(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+/|"
    r"(?:SELECT|INSERT|UPDATE|DELETE|CREATE|DROP|ALTER|BEGIN|COMMIT|ROLLBACK|PRAGMA|WHERE)\s|"
    r"[0-9]+(?:\.[0-9]+)?\s*(?:KB|KiB|MB|MiB|GB|GiB|TB|B|ns|us|µs|ms|s|Hz|MHz|GHz|rps|ops/s|qps|iter/s|MB/s|%|x|×)\b|"
    r"[1-5][0-9][0-9](?:\s+[A-Za-z][A-Za-z -]*)?$)"
)

_DECL_TYPE_RE = re.compile(r"^(?:root\s+)?(?:struct|enum|trait|type)\s+([A-Za-z_][A-Za-z0-9_]*)\b")
_DECL_DEC_RE = re.compile(r"^decorator\s+([A-Za-z_][A-Za-z0-9_]*)\b")
_DECL_FN_RE = re.compile(
    r"^(?:(?:checkfree|abortfree|total|nowrap|may_abort|pure|inline|async|recursive|simd|export)\s+)*fn\s+([A-Za-z_][A-Za-z0-9_]*)\s*[<(]"
)
_DECL_CONST_RE = re.compile(r"^(?:const|let)\s+([A-Z][A-Z0-9_]{2,})\b")


def build_symbol_index(root, sources_list):
    """Build exact file#L<line> symbol jump tables from kfik K sources."""
    qualified = {}
    decorators = {}
    types = {}
    funcs = {}
    consts = {}
    files = {s: s + ".html" for s in sources_list}

    k_paths = []
    for pat in ("domain/*.k", "gateway/*.k", "control_plane/*.k", "native/*.k", "cmd/*.k", "kgateway.k"):
        k_paths.extend(sorted(glob.glob(os.path.join(root, pat))))

    fn_counts = {}
    fn_first = {}

    for path in k_paths:
        rel = os.path.relpath(path, root).replace(os.sep, "/")
        if rel not in files:
            continue
        mod = os.path.splitext(os.path.basename(path))[0]
        target_file = rel + ".html"
        short_file = os.path.basename(path)
        with open(path, encoding="utf-8") as f:
            lines = f.read().splitlines()
        for lineno, line in enumerate(lines, 1):
            href = f"{target_file}#L{lineno}"
            tip = f"{short_file}:{lineno}"
            m = _DECL_DEC_RE.match(line)
            if m:
                name = m.group(1)
                qualified.setdefault(f"{mod}::{name}", (href, "decorator", tip))
                decorators.setdefault("@" + name, (href, "decorator", tip))
                continue
            m = _DECL_TYPE_RE.match(line)
            if m:
                name = m.group(1)
                qualified.setdefault(f"{mod}::{name}", (href, "type", tip))
                if len(name) >= 2 and name[0].isupper():
                    types.setdefault(name, (href, "type", tip))
                continue
            m = _DECL_FN_RE.match(line)
            if m:
                name = m.group(1)
                qualified.setdefault(f"{mod}::{name}", (href, "fn", tip))
                if len(name) >= 4 and name not in _GENERIC_FN_STOP:
                    fn_counts[name] = fn_counts.get(name, 0) + 1
                    fn_first.setdefault(name, (href, "fn", tip))
                continue
            m = _DECL_CONST_RE.match(line)
            if m:
                name = m.group(1)
                qualified.setdefault(f"{mod}::{name}", (href, "const", tip))
                consts.setdefault(name, (href, "const", tip))

    for name, cnt in fn_counts.items():
        if cnt == 1 or name.startswith((
            "http1_", "h2_", "router_", "tunnel_", "udp_", "sni_", "budget_",
            "delegation_", "kgw_", "verify_", "edge_", "pool_", "balancer_",
            "circuit_", "ratelimit_", "maas_", "openai_", "witness_", "age_",
        )):
            funcs[name] = fn_first[name]

    return {
        "qualified": qualified,
        "decorators": decorators,
        "types": types,
        "funcs": funcs,
        "consts": consts,
        "files": files,
    }


def _sym_link(href, inner_html, tip, root, out_url, cur_line=None, extra_cls=""):
    if cur_line is not None and href == f"{out_url}#L{cur_line}":
        return inner_html
    cls = "k-sym-link" + (f" {extra_cls}" if extra_cls else "")
    return (
        f'<a class="{cls}" href="{root}{href}" '
        f'title="{html.escape(tip)}">{inner_html}</a>'
    )


def _is_k_inline(text, idx):
    s = text.strip()
    if not s or len(s) > 220 or "\n" in s:
        return False
    if _NON_K_PREFIX_RE.match(s):
        return False
    if ("/" in s or s.endswith((".md", ".html", ".json", ".yml", ".yaml", ".sh", ".py", ".c", ".h", ".rs", ".toml", ".kcl", ".acl", ".lock", ".xml", ".css", ".js", ".svg", ".txt"))) and "@" not in s and "::" not in s and "(" not in s:
        return False
    if "@" in s and re.search(r"@[A-Za-z_][A-Za-z0-9_]*", s):
        return True
    if "::" in s:
        return True
    if s in idx["types"] or s in idx["funcs"] or s in idx["consts"]:
        return True
    if s in _K_KEYWORDS or s in _K_PRIMITIVES:
        return True
    if re.search(r"\b(?:async\s+fn|checkfree\s+fn|abortfree\s+fn|nowrap\s+fn|total\s+fn|spec\s+fn|recursive\s+fn|simd\s+fn|par\s+for|using\s+var|using\s+let|struct\s+invariant|default\s+(?:checkfree|abortfree|total|nowrap))\b", s):
        return True
    if re.search(r"\b(?:u8|u16|u32|u64|i8|i16|i32|i64|f32|f64|bool|varint)\s*(?:\[|&|$)", s):
        return True
    if re.search(r"\[>\.\.<?\]|\[\.\.[0-9A-Za-z_]+\]|\[:\]", s):
        return True
    if re.match(r"^(?:await\s+)?[A-Za-z_][A-Za-z0-9_]*(?:<[^>]+>)?\([^)]*\)$", s):
        return True
    if re.match(r"^(?:const\s+)?[A-Z][A-Za-z0-9_]*(?:<[^>]+>)?&?\??$", s):
        return True
    return False


def _highlight_inline_k(text, root, out_url, zh_mode, idx, allow_links):
    tokens = list(_K_TOKEN_RE.finditer(text))
    if not tokens:
        return html.escape(text)
    out = []
    pos = 0
    n_tok = len(tokens)
    i = 0
    while i < n_tok:
        m = tokens[i]
        if m.start() > pos:
            out.append(html.escape(text[pos:m.start()]))
        kind = m.lastgroup
        tok = m.group(0)
        esc = html.escape(tok)

        if (
            kind == "id"
            and i + 2 < n_tok
            and tokens[i + 1].lastgroup == "op"
            and tokens[i + 1].group(0) == "::"
            and tokens[i + 1].start() == m.end()
            and tokens[i + 2].lastgroup == "id"
            and tokens[i + 2].start() == tokens[i + 1].end()
        ):
            mod = tok
            sym = tokens[i + 2].group(0)
            qname = f"{mod}::{sym}"
            next_ch_pos = tokens[i + 2].end()
            while next_ch_pos < len(text) and text[next_ch_pos] == " ":
                next_ch_pos += 1
            is_call = next_ch_pos < len(text) and text[next_ch_pos] in ("(", "<")
            sym_cls = "dt" if sym[0].isupper() else ("fu" if is_call else "")
            sym_html = f'<span class="{sym_cls}">{html.escape(sym)}</span>' if sym_cls else html.escape(sym)
            inner = f'{esc}<span class="op">::</span>{sym_html}'
            entry = idx["qualified"].get(qname)
            if allow_links and entry:
                href, _, tip = entry
                lbl = f"跳转到源码定义：{tip}" if zh_mode else f"Jump to definition: {tip}"
                out.append(_sym_link(href, inner, lbl, root, out_url))
            else:
                out.append(inner)
            pos = tokens[i + 2].end()
            i += 3
            continue

        if kind == "at":
            span = f'<span class="at">{esc}</span>'
            entry = idx["decorators"].get(tok)
            if allow_links and entry:
                href, _, tip = entry
                lbl = f"跳转到装饰器定义：{tip}" if zh_mode else f"Jump to decorator: {tip}"
                out.append(_sym_link(href, span, lbl, root, out_url))
            else:
                out.append(span)
        elif kind == "id":
            j = m.end()
            while j < len(text) and text[j] == " ":
                j += 1
            is_call = j < len(text) and text[j] == "("
            is_generic_call = j < len(text) and text[j] == "<" and not tok[0].isupper()
            prev_is_dot = (i > 0 and tokens[i - 1].group(0) == "." and tokens[i - 1].end() == m.start())

            if tok in _K_KEYWORDS:
                out.append(f'<span class="kw">{esc}</span>')
            elif tok in _K_PRIMITIVES:
                out.append(f'<span class="dt">{esc}</span>')
            elif tok in _K_CONSTS:
                out.append(f'<span class="cn">{esc}</span>')
            elif tok in idx["types"] and not prev_is_dot:
                span = f'<span class="dt">{esc}</span>'
                if allow_links:
                    href, _, tip = idx["types"][tok]
                    lbl = f"跳转到类型定义：{tip}" if zh_mode else f"Jump to type: {tip}"
                    out.append(_sym_link(href, span, lbl, root, out_url))
                else:
                    out.append(span)
            elif tok in idx["funcs"] and not prev_is_dot:
                span = f'<span class="fu">{esc}</span>'
                if allow_links:
                    href, _, tip = idx["funcs"][tok]
                    lbl = f"跳转到函数定义：{tip}" if zh_mode else f"Jump to function: {tip}"
                    out.append(_sym_link(href, span, lbl, root, out_url))
                else:
                    out.append(span)
            elif tok in idx["consts"] and not prev_is_dot:
                span = f'<span class="cn">{esc}</span>'
                if allow_links:
                    href, _, tip = idx["consts"][tok]
                    lbl = f"跳转到常量定义：{tip}" if zh_mode else f"Jump to constant: {tip}"
                    out.append(_sym_link(href, span, lbl, root, out_url))
                else:
                    out.append(span)
            elif is_call or is_generic_call:
                out.append(f'<span class="fu">{esc}</span>')
            elif tok[0].isupper():
                out.append(f'<span class="dt">{esc}</span>')
            else:
                out.append(esc)
        else:
            out.append(f'<span class="{kind}">{esc}</span>')
        pos = m.end()
        i += 1

    if pos < len(text):
        out.append(html.escape(text[pos:]))
    return "".join(out)


_FENCED_QUAL_RE = re.compile(
    r'(?<![A-Za-z0-9_])([A-Za-z_][A-Za-z0-9_]*)<span class="op">::</span>'
    r'(?:<span class="(fu|dt|va|cn)">([A-Za-z_][A-Za-z0-9_]*)</span>|([A-Za-z_][A-Za-z0-9_]*))'
)
_FENCED_SPAN_RE = re.compile(
    r'(<a\b[^>]*>[\s\S]*?</a>)'
    r'|(<span class="at">(@[A-Za-z_][A-Za-z0-9_]*)</span>)'
    r'|(<span class="dt">([A-Z][A-Za-z0-9_]*)</span>)'
    r'|(<span class="fu">([A-Za-z_][A-Za-z0-9_]*)</span>)'
    r'|(<span class="cn">([A-Z][A-Z0-9_]{2,})</span>)'
)


def _link_fenced_line(line_html, root, out_url, zh_mode, idx, cur_line=None):
    def repl_qual(m):
        mod = m.group(1)
        sym = m.group(3) or m.group(4)
        qname = f"{mod}::{sym}"
        entry = idx["qualified"].get(qname)
        if not entry:
            return m.group(0)
        href, _, tip = entry
        lbl = f"跳转到源码定义：{tip}" if zh_mode else f"Jump to definition: {tip}"
        return _sym_link(href, m.group(0), lbl, root, out_url, cur_line=cur_line)

    s = _FENCED_QUAL_RE.sub(repl_qual, line_html)

    def repl_span(m):
        if m.group(1):
            return m.group(1)
        if m.group(2):
            tok = m.group(3)
            entry = idx["decorators"].get(tok)
            if entry:
                href, _, tip = entry
                lbl = f"跳转到装饰器定义：{tip}" if zh_mode else f"Jump to decorator: {tip}"
                return _sym_link(href, m.group(2), lbl, root, out_url, cur_line=cur_line)
            return m.group(2)
        if m.group(4):
            tok = m.group(5)
            entry = idx["types"].get(tok)
            if entry:
                href, _, tip = entry
                lbl = f"跳转到类型定义：{tip}" if zh_mode else f"Jump to type: {tip}"
                return _sym_link(href, m.group(4), lbl, root, out_url, cur_line=cur_line)
            return m.group(4)
        if m.group(6):
            tok = m.group(7)
            start = m.start()
            before = s[max(0, start - 28):start]
            if before.endswith('<span class="op">.</span>') or before.endswith("."):
                return m.group(6)
            entry = idx["funcs"].get(tok)
            if entry:
                href, _, tip = entry
                lbl = f"跳转到函数定义：{tip}" if zh_mode else f"Jump to function: {tip}"
                return _sym_link(href, m.group(6), lbl, root, out_url, cur_line=cur_line)
            return m.group(6)
        if m.group(8):
            tok = m.group(9)
            entry = idx["consts"].get(tok)
            if entry:
                href, _, tip = entry
                lbl = f"跳转到常量定义：{tip}" if zh_mode else f"Jump to constant: {tip}"
                return _sym_link(href, m.group(8), lbl, root, out_url, cur_line=cur_line)
            return m.group(8)
        return m.group(0)

    return _FENCED_SPAN_RE.sub(repl_span, s)


_LINE_SPAN_RE = re.compile(r'(<span id="(?:L|cb\d+-)(\d+)">)([\s\S]*?)(</span>)(?=\n|$)')
_KLANG_BLOCK_RE = re.compile(r'(<code class="sourceCode klang">)([\s\S]*?)(</code>)')
_LANDING_K_BLOCK_RE = re.compile(r'(<code class="kb-code-lines" data-lang="k">)([\s\S]*?)(</code>)')


def _enhance_fenced_blocks(raw_html, root, out_url, zh_mode, idx, is_source_page):
    def repl_klang(m):
        prefix, body, suffix = m.group(1), m.group(2), m.group(3)
        if is_source_page:
            def repl_line(lm):
                ln = int(lm.group(2))
                return lm.group(1) + _link_fenced_line(lm.group(3), root, out_url, zh_mode, idx, cur_line=ln) + lm.group(4)
            return prefix + _LINE_SPAN_RE.sub(repl_line, body) + suffix
        return prefix + _link_fenced_line(body, root, out_url, zh_mode, idx) + suffix

    out = _KLANG_BLOCK_RE.sub(repl_klang, raw_html)

    def repl_landing(m):
        return m.group(1) + _link_fenced_line(m.group(2), root, out_url, zh_mode, idx) + m.group(3)

    return _LANDING_K_BLOCK_RE.sub(repl_landing, out)


_INLINE_WALK_RE = re.compile(
    r'(<pre\b[^>]*>[\s\S]*?</pre>)'
    r'|(<a\b[^>]*>)'
    r'|(</a>)'
    r'|(<code>([^<]+)</code>)'
)


def enhance_html_code_and_links(raw_html, root, out_url, zh_mode, idx, is_source_page=False):
    """Apply K syntax highlighting & symbol jump links to inline <code> and fenced K blocks."""
    out = _enhance_fenced_blocks(raw_html, root, out_url, zh_mode, idx, is_source_page)
    if is_source_page:
        return out

    marker = '<div class="doc-body'
    start = out.find(marker)
    if start == -1:
        return out
    end = out.find("</article>", start)
    if end == -1:
        end = len(out)

    head = out[:start]
    body = out[start:end]
    tail = out[end:]

    a_depth = 0
    parts = []
    pos = 0
    for m in _INLINE_WALK_RE.finditer(body):
        if m.start() > pos:
            parts.append(body[pos:m.start()])
        if m.group(1):
            parts.append(m.group(1))
        elif m.group(2):
            a_depth += 1
            parts.append(m.group(2))
        elif m.group(3):
            if a_depth > 0:
                a_depth -= 1
            parts.append(m.group(3))
        elif m.group(4):
            raw_inner = m.group(5)
            plain = html.unescape(raw_inner)
            stripped = plain.strip()
            allow_links = (a_depth == 0)

            if stripped in idx["files"]:
                href = idx["files"][stripped]
                if allow_links:
                    lbl = f"浏览高亮源码：{stripped}" if zh_mode else f"View source: {stripped}"
                    parts.append("<code>" + _sym_link(href, html.escape(plain), lbl, root, out_url, extra_cls="k-file-link") + "</code>")
                else:
                    parts.append(m.group(4))
            elif _is_k_inline(plain, idx):
                hl = _highlight_inline_k(plain, root, out_url, zh_mode, idx, allow_links)
                parts.append('<code class="k-inline">' + hl + "</code>")
            else:
                parts.append(m.group(4))
        pos = m.end()

    if pos < len(body):
        parts.append(body[pos:])

    return head + "".join(parts) + tail
