namespace kgateway;

import std;

fn gcp_rx_raw(rx: GcpRegex&, offset: i64 = 0) -> i32 {
    let pos = rx.pos + offset;
    return if pos < rx.pattern.len { rx.pattern[pos] } else { -1 };
}

fn gcp_rx_peek(rx: GcpRegex&) -> i32 {
    if rx.flags.extended {
        loop {
            let cp = gcp_rx_raw(rx);
            if cp < 0 { return cp; }
            if cp == '#' {
                while gcp_rx_raw(rx) >= 0 && gcp_rx_raw(rx) != '\n' { rx.pos++; }
            } else if gcp_unicode_contains(rx.space, cp as u32, false) {
                rx.pos++;
            } else { break; }
        }
    }
    return gcp_rx_raw(rx);
}

fn gcp_rx_take(rx: GcpRegex&) -> i32 {
    let cp = gcp_rx_peek(rx);
    if cp >= 0 { rx.pos++; }
    return cp;
}

fn gcp_rx_eat(rx: GcpRegex&, want: i32) -> bool {
    if gcp_rx_peek(rx) != want { return false; }
    rx.pos++;
    return true;
}

fn gcp_rx_node(rx: GcpRegex&, node: GcpRxNode) -> i32 {
    let id = rx.nodes.len as i32;
    rx.nodes.push(node);
    return id;
}

fn gcp_rx_set(rx: GcpRegex&, set: GcpRxSet) -> i32 {
    let id = rx.sets.len as i32;
    rx.sets.push(set);
    return id;
}

fn gcp_rx_range(rx: GcpRegex&, lo: i32, hi: i32) -> i32 {
    return gcp_rx_set(rx, GcpRxSet { kind: GcpRxSetKind.Range, a: lo, b: hi, fold: rx.flags.fold, unicode: rx.flags.unicode });
}

fn gcp_rx_set_binary(rx: GcpRegex&, kind: GcpRxSetKind, left: i32, right: i32) -> i32 {
    return gcp_rx_set(rx, GcpRxSet { kind: kind, a: left, b: right, .. });
}

fn gcp_rx_negate(rx: GcpRegex&, cls: i32) -> i32 {
    return gcp_rx_set(rx, GcpRxSet { kind: GcpRxSetKind.Negate, a: cls, .. });
}

fn gcp_rx_ascii_letter(cp: i32) -> bool {
    return (cp >= 'a' && cp <= 'z') || (cp >= 'A' && cp <= 'Z');
}

fn gcp_rx_ascii_digit(cp: i32) -> bool { return cp >= '0' && cp <= '9'; }

fn gcp_rx_hex_digit(cp: i32) -> i32 {
    if gcp_rx_ascii_digit(cp) { return cp - '0'; }
    if cp >= 'A' && cp <= 'F' { return cp - 'A' + 10; }
    if cp >= 'a' && cp <= 'f' { return cp - 'a' + 10; }
    return -1;
}

fn gcp_rx_validate_class(rx: GcpRegex&, id: i32) -> bool {
    if id < 0 { return false; }
    if !rx.flags.unicode {
        for byte in 128..256 { if gcp_rx_in_set(rx, id, byte as i32) { return false; } }
    }
    return true;
}

fn gcp_rx_read_hex(rx: GcpRegex&, prefix: i32) -> i32 {
    let braced = gcp_rx_eat(rx, '{');
    let digits = if prefix == 'x' { 2 } else if prefix == 'u' { 4 } else { 8 };
    var cp: i32 = 0;
    var read = 0;
    while (braced && gcp_rx_peek(rx) != '}') || (!braced && read < digits) {
        let digit = gcp_rx_hex_digit(gcp_rx_take(rx));
        if digit < 0 || cp > 0x10ffff / 16 { return -1; }
        cp = cp * 16 + digit;
        read++;
    }
    if braced && (!gcp_rx_eat(rx, '}') || read == 0) { return -1; }
    if cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff) { return -1; }
    if !rx.flags.unicode && prefix == 'x' && !braced && cp >= 128 { return -1; }
    return cp;
}

fn gcp_rx_normalize_name(text: const i32[:], out: u8[>..]&) {
    let start = out.len;
    let is_prefix = text.len >= 2 && (text[0] | 32) == 'i' && (text[1] | 32) == 's';
    let skip = if is_prefix { 2 } else { 0 };
    for cp in text[skip..] {
        if cp > 127 || cp == ' ' || cp == '_' || cp == '-' { continue; }
        out.push(if cp >= 'A' && cp <= 'Z' { (cp + 32) as u8 } else { cp as u8 });
    }
    if is_prefix && out.len == start + 1 && out[start] == 'c' {
        out[start] = 'i';
        out.append("sc");
    }
}

fn gcp_rx_property(rx: GcpRegex&, negate: bool) -> i32 {
    if !rx.flags.unicode { return -1; }
    let braced = gcp_rx_eat(rx, '{');
    let start = rx.pos;
    if braced {
        while gcp_rx_raw(rx) >= 0 && gcp_rx_raw(rx) != '}' { rx.pos++; }
    } else if gcp_rx_raw(rx) >= 0 {
        rx.pos++;
    }
    let end = rx.pos;
    if start == end || (braced && !gcp_rx_eat(rx, '}')) { return -1; }
    var separator = start;
    while separator < end {
        let cp = rx.pattern[separator];
        if cp == ':' || cp == '=' || (cp == '!' && separator + 1 < end && rx.pattern[separator + 1] == '=') { break; }
        separator++;
    }
    var name: u8[>..] = [];
    gcp_rx_normalize_name(rx.pattern[start..separator], name);
    if separator < end {
        let unequal = rx.pattern[separator] == '!';
        // The pinned Rust HIR translation uses the p/P prefix for negation,
        // including when a property-value query is spelled with !=.
        name.push('=');
        gcp_rx_normalize_name(rx.pattern[(separator + (if unequal { 2 } else { 1 }))..end], name);
    }
    let id = gcp_unicode_property(name);
    if id < 0 { return -1; }
    let cls = gcp_rx_set(rx, GcpRxSet { kind: GcpRxSetKind.Property, a: id, fold: rx.flags.fold, .. });
    return if negate { gcp_rx_negate(rx, cls) } else { cls };
}

fn gcp_rx_perl_class(rx: GcpRegex&, escape: i32) -> i32 {
    let lowered = escape | 32;
    var cls: i32 = -1;
    if rx.flags.unicode {
        let id = if lowered == 'd' { rx.digit } else if lowered == 's' { rx.space } else { rx.word };
        cls = gcp_rx_set(rx, GcpRxSet { kind: GcpRxSetKind.Property, a: id, .. });
    } else if lowered == 'd' {
        cls = gcp_rx_range(rx, '0', '9');
    } else if lowered == 's' {
        let controls = gcp_rx_range(rx, 9, 13);
        let space = gcp_rx_range(rx, ' ', ' ');
        cls = gcp_rx_set_binary(rx, GcpRxSetKind.Union, controls, space);
    } else {
        let a = gcp_rx_range(rx, 'a', 'z');
        let b = gcp_rx_range(rx, 'A', 'Z');
        let d = gcp_rx_range(rx, '0', '9');
        let u = gcp_rx_range(rx, '_', '_');
        let letters = gcp_rx_set_binary(rx, GcpRxSetKind.Union, a, b);
        let digits = gcp_rx_set_binary(rx, GcpRxSetKind.Union, d, u);
        cls = gcp_rx_set_binary(rx, GcpRxSetKind.Union, letters, digits);
    }
    return if escape != lowered { gcp_rx_negate(rx, cls) } else { cls };
}

fn gcp_rx_character_escape(rx: GcpRegex&, escape: i32) -> i32, i32 {
    if escape == 'p' || escape == 'P' { return gcp_rx_property(rx, escape == 'P'), -1; }
    let lower = escape | 32;
    if lower == 's' || lower == 'w' || lower == 'd' { return gcp_rx_perl_class(rx, escape), -1; }
    var cp: i32 = -1;
    if escape == 'x' || escape == 'u' || escape == 'U' {
        cp = gcp_rx_read_hex(rx, escape);
    } else {
        match escape {
            'a' => { cp = 7; }, 'f' => { cp = 12; }, 't' => { cp = 9; }, 'v' => { cp = 11; },
            'n' => { cp = 10; }, 'r' => { cp = 13; },
            _ => {
                if escape >= 0 && escape < 128 && !gcp_rx_ascii_letter(escape) && !gcp_rx_ascii_digit(escape) &&
                    escape != '<' && escape != '>' { cp = escape; }
            },
        }
    }
    if cp < 0 { return -1, -1; }
    return gcp_rx_range(rx, cp, cp), cp;
}

fn gcp_rx_posix_test(name: const u8[:], cp: i32) -> bool {
    let alpha = gcp_rx_ascii_letter(cp);
    let digit = gcp_rx_ascii_digit(cp);
    if bytes_eq(name, "alnum") { return alpha || digit; }
    if bytes_eq(name, "alpha") { return alpha; }
    if bytes_eq(name, "ascii") { return true; }
    if bytes_eq(name, "blank") { return cp == ' ' || cp == 9; }
    if bytes_eq(name, "cntrl") { return cp < ' ' || cp == 127; }
    if bytes_eq(name, "digit") { return digit; }
    if bytes_eq(name, "graph") { return cp > ' ' && cp < 127; }
    if bytes_eq(name, "lower") { return cp >= 'a' && cp <= 'z'; }
    if bytes_eq(name, "print") { return cp >= ' ' && cp < 127; }
    if bytes_eq(name, "punct") { return cp > ' ' && cp < 127 && !alpha && !digit; }
    if bytes_eq(name, "space") { return cp == ' ' || (cp >= 9 && cp <= 13); }
    if bytes_eq(name, "upper") { return cp >= 'A' && cp <= 'Z'; }
    if bytes_eq(name, "word") { return alpha || digit || cp == '_'; }
    return bytes_eq(name, "xdigit") && gcp_rx_hex_digit(cp) >= 0;
}

fn gcp_rx_posix(rx: GcpRegex&) -> i32 {
    rx.pos++;
    let inverted = gcp_rx_raw(rx) == '^';
    if inverted { rx.pos++; }
    var name: u8[>..] = [];
    while gcp_rx_ascii_letter(gcp_rx_raw(rx)) {
        name.push(gcp_rx_raw(rx) as u8);
        rx.pos++;
    }
    if gcp_rx_raw(rx) != ':' || gcp_rx_raw(rx, 1) != ']' { return -1; }
    rx.pos += 2;
    var cls: i32 = -1;
    var lo: i32 = -1;
    for i in 129 {
        let cp = i as i32;
        if i < 128 && gcp_rx_posix_test(name, cp) {
            if lo < 0 { lo = cp; }
        } else if lo >= 0 {
            let range = gcp_rx_range(rx, lo, cp - 1);
            cls = if cls < 0 { range } else { gcp_rx_set_binary(rx, GcpRxSetKind.Union, cls, range) };
            lo = -1;
        }
    }
    if cls < 0 { return -1; }
    return if inverted { gcp_rx_negate(rx, cls) } else { cls };
}

fn gcp_rx_set_operator(rx: GcpRegex&) -> i32 {
    let cp = gcp_rx_peek(rx);
    if (cp == '&' || cp == '-' || cp == '~') && gcp_rx_raw(rx, 1) == cp { return cp; }
    return -1;
}

recursive fn gcp_rx_class_item(rx: GcpRegex&, depth: i64) -> i32, i32 {
    let cp = gcp_rx_take(rx);
    if cp < 0 { return -1, -1; }
    if cp == '\\' {
        let escape = gcp_rx_raw(rx);
        if escape < 0 { return -1, -1; }
        rx.pos++;
        return gcp_rx_character_escape(rx, escape);
    }
    if cp == '[' {
        if gcp_rx_raw(rx) == ':' {
            let before = rx.pos;
            let posix = gcp_rx_posix(rx);
            if posix >= 0 { return posix, -2; }
            rx.pos = before;
        }
        return gcp_rx_class(rx, depth + 1), -2;
    }
    if !rx.flags.unicode && cp >= 128 { return -1, -1; }
    return gcp_rx_range(rx, cp, cp), cp;
}

recursive fn gcp_rx_union(rx: GcpRegex&, depth: i64, seed: i32 = -1) -> i32 {
    let base = rx.union_items.len;
    defer rx.union_items.resize(base);
    if seed >= 0 { rx.union_items.push(seed); }
    loop {
        let cp = gcp_rx_peek(rx);
        if cp < 0 || cp == ']' || gcp_rx_set_operator(rx) >= 0 { break; }
        let atom, lo = gcp_rx_class_item(rx, depth);
        if atom < 0 { return -1; }
        var set = atom;
        if lo != -2 && gcp_rx_peek(rx) == '-' && gcp_rx_set_operator(rx) < 0 {
            let before = rx.pos;
            rx.pos++;
            if gcp_rx_peek(rx) == ']' {
                rx.pos = before;
            } else {
                let right, hi = gcp_rx_class_item(rx, depth);
                if right < 0 || lo < 0 || hi < lo { return -1; }
                set = gcp_rx_range(rx, lo, hi);
            }
        }
        rx.union_items.push(set);
    }
    if rx.union_items.len == base {
        return gcp_rx_set(rx, GcpRxSet { kind: GcpRxSetKind.Range, a: 1, b: 0, .. });
    }
    while rx.union_items.len > base + 1 {
        let length = rx.union_items.len - base;
        let pairs = length / 2;
        for i in pairs {
            let left = rx.union_items[base + 2 * i];
            let right = rx.union_items[base + 2 * i + 1];
            rx.union_items[base + i] = gcp_rx_set_binary(rx, GcpRxSetKind.Union, left, right);
        }
        let extra = length % 2;
        if extra != 0 { rx.union_items[base + pairs] = rx.union_items[rx.union_items.len - 1]; }
        rx.union_items.resize(base + pairs + extra);
    }
    return rx.union_items[base];
}

recursive fn gcp_rx_class(rx: GcpRegex&, depth: i64) -> i32 {
    if depth > 250 { return -1; }
    let negate = gcp_rx_eat(rx, '^');
    var seed: i32 = -1;
    while gcp_rx_eat(rx, '-') {
        if seed < 0 { seed = gcp_rx_range(rx, '-', '-'); }
    }
    if seed < 0 && gcp_rx_eat(rx, ']') { seed = gcp_rx_range(rx, ']', ']'); }
    var cls = gcp_rx_union(rx, depth, seed);
    if cls < 0 { return -1; }
    loop {
        let op = gcp_rx_set_operator(rx);
        if op < 0 { break; }
        rx.pos += 2;
        let right = gcp_rx_union(rx, depth);
        if right < 0 { return -1; }
        let kind = if op == '&' { GcpRxSetKind.Intersect } else if op == '-' { GcpRxSetKind.Difference } else { GcpRxSetKind.Symmetric };
        cls = gcp_rx_set_binary(rx, kind, cls, right);
    }
    if !gcp_rx_eat(rx, ']') { return -1; }
    return if negate { gcp_rx_negate(rx, cls) } else { cls };
}

fn gcp_rx_assertion(rx: GcpRegex&, look: GcpRxLook) -> i32 {
    return gcp_rx_node(rx, GcpRxNode { kind: GcpRxNodeKind.Assert, look: look, unicode: rx.flags.unicode, .. });
}

fn gcp_rx_word_assertion(rx: GcpRegex&) -> i32 {
    if gcp_rx_peek(rx) != '{' { return gcp_rx_assertion(rx, GcpRxLook.Word); }
    let brace = rx.pos;
    rx.pos++;
    if !gcp_rx_ascii_letter(gcp_rx_peek(rx)) {
        rx.pos = brace;
        return gcp_rx_assertion(rx, GcpRxLook.Word);
    }
    var name: u8[>..] = [];
    while gcp_rx_ascii_letter(gcp_rx_peek(rx)) || gcp_rx_peek(rx) == '-' { name.push(gcp_rx_take(rx) as u8); }
    if !gcp_rx_eat(rx, '}') { return -1; }
    if bytes_eq(name, "start") { return gcp_rx_assertion(rx, GcpRxLook.WordStart); }
    if bytes_eq(name, "end") { return gcp_rx_assertion(rx, GcpRxLook.WordEnd); }
    if bytes_eq(name, "start-half") { return gcp_rx_assertion(rx, GcpRxLook.WordStartHalf); }
    if bytes_eq(name, "end-half") { return gcp_rx_assertion(rx, GcpRxLook.WordEndHalf); }
    return -1;
}

fn gcp_rx_group_name(rx: GcpRegex&) -> bool {
    var name: u8[>..] = [];
    let alpha = gcp_unicode_property("alphabetic");
    let first = gcp_rx_raw(rx);
    if first < 0 || (first != '_' && !gcp_unicode_contains(alpha, first as u32, false)) { return false; }
    while gcp_rx_raw(rx) >= 0 && gcp_rx_raw(rx) != '>' {
        let cp = gcp_rx_raw(rx);
        if !(cp == '_' || cp == '.' || cp == '[' || cp == ']' ||
            gcp_unicode_contains(alpha, cp as u32, false) || gcp_unicode_contains(rx.digit, cp as u32, false)) { return false; }
        rx.pos++;
        push_utf8(name, cp);
    }
    if !gcp_rx_eat(rx, '>') { return false; }
    for saved in rx.group_names {
        if bytes_eq(name, span_slice(rx.group_storage, saved)) { return false; }
    }
    rx.group_names.push(arena_push(rx.group_storage, name));
    return true;
}

fn gcp_rx_read_flags(rx: GcpRegex&) -> bool {
    var flags = rx.flags;
    var seen: u32 = 0;
    var enabled = true;
    var pending = false;
    loop {
        let cp = gcp_rx_peek(rx);
        if cp == ':' || cp == ')' {
            rx.flags = flags;
            return seen != 0 && !pending;
        }
        rx.pos++;
        if cp == '-' {
            if !enabled { return false; }
            enabled = false;
            pending = true;
            continue;
        }
        if cp < 0 || cp >= 128 { return false; }
        let at = find_byte("imsRuUx", cp as u8);
        if at < 0 { return false; }
        let bit = (1 as u32) << at;
        if (seen & bit) != 0 { return false; }
        seen = seen | bit;
        pending = false;
        match cp {
            'i' => { flags.fold = enabled; },
            'm' => { flags.multiline = enabled; },
            'R' => { flags.crlf = enabled; },
            'u' => { flags.unicode = enabled; },
            'x' => { flags.extended = enabled; },
            _ => {},
        }
    }
}

recursive fn gcp_rx_group(rx: GcpRegex&, depth: i64) -> i32 {
    if depth > 250 { return -1; }
    let old = rx.flags;
    if gcp_rx_eat(rx, '?') {
        if gcp_rx_eat(rx, ':') {
            // Non-capturing group.
        } else if gcp_rx_eat(rx, '<') {
            if !gcp_rx_group_name(rx) { return -1; }
        } else if gcp_rx_eat(rx, 'P') {
            if !gcp_rx_eat(rx, '<') || !gcp_rx_group_name(rx) { return -1; }
        } else {
            if !gcp_rx_read_flags(rx) { return -1; }
            if gcp_rx_eat(rx, ')') { return -2; }
            if !gcp_rx_eat(rx, ':') { return -1; }
        }
    }
    let group = gcp_rx_expression(rx, depth);
    let closed = gcp_rx_eat(rx, ')');
    rx.flags = old;
    return if closed { group } else { -1 };
}

recursive fn gcp_rx_atom(rx: GcpRegex&, depth: i64) -> i32 {
    let cp = gcp_rx_take(rx);
    if cp == '(' { return gcp_rx_group(rx, depth + 1); }
    if cp == '^' {
        let look = if !rx.flags.multiline { GcpRxLook.Start }
            else if rx.flags.crlf { GcpRxLook.StartCrlf } else { GcpRxLook.StartLine };
        return gcp_rx_assertion(rx, look);
    }
    if cp == '$' {
        let look = if !rx.flags.multiline { GcpRxLook.End }
            else if rx.flags.crlf { GcpRxLook.EndCrlf } else { GcpRxLook.EndLine };
        return gcp_rx_assertion(rx, look);
    }
    var set: i32 = -1;
    if cp == '\\' {
        // Whitespace immediately after a backslash is an escaped literal.
        let escape = gcp_rx_raw(rx);
        if escape < 0 { return -1; }
        rx.pos++;
        match escape {
            'A' => { return gcp_rx_assertion(rx, GcpRxLook.Start); },
            'z' => { return gcp_rx_assertion(rx, GcpRxLook.End); },
            'b' => { return gcp_rx_word_assertion(rx); },
            'B' => { return gcp_rx_assertion(rx, GcpRxLook.NotWord); },
            '<' => { return gcp_rx_assertion(rx, GcpRxLook.WordStart); },
            '>' => { return gcp_rx_assertion(rx, GcpRxLook.WordEnd); },
            _ => {
                let found, single = gcp_rx_character_escape(rx, escape);
                if single < 0 && !gcp_rx_validate_class(rx, found) { return -1; }
                set = found;
            },
        }
    } else if cp == '[' {
        set = gcp_rx_class(rx, 0);
        if !gcp_rx_validate_class(rx, set) { return -1; }
    } else if cp >= 0 && cp != '*' && cp != '+' && cp != '?' && cp != '{' {
        set = gcp_rx_range(rx, cp, cp);
    }
    return if set < 0 { -1 } else { gcp_rx_node(rx, GcpRxNode { kind: GcpRxNodeKind.Class, a: set, .. }) };
}

fn gcp_rx_count(rx: GcpRegex&) -> i32 {
    var n: i64 = 0;
    if !gcp_rx_ascii_digit(gcp_rx_peek(rx)) { return -1; }
    while gcp_rx_ascii_digit(gcp_rx_peek(rx)) {
        n = n * 10 + gcp_rx_take(rx) - '0';
        if n > 4294967295 { return -1; }
    }
    return min(n, GCP_RX_MAX_PROGRAM + 1) as i32;
}

fn gcp_rx_repeat(rx: GcpRegex&, atom: i32) -> i32 {
    var node = atom;
    var repeats = 0;
    loop {
        let cp = gcp_rx_peek(rx);
        var low: i32 = 0;
        var high: i32 = -1;
        if cp == '*' || cp == '+' || cp == '?' {
            rx.pos++;
            if cp == '+' { low = 1; }
            if cp == '?' { high = 1; }
        } else if cp == '{' {
            rx.pos++;
            low = gcp_rx_count(rx);
            if low < 0 { return -1; }
            high = low;
            if gcp_rx_eat(rx, ',') {
                high = -1;
                if gcp_rx_peek(rx) != '}' {
                    high = gcp_rx_count(rx);
                    if high < 0 { return -1; }
                }
            }
            if (high >= 0 && high < low) || !gcp_rx_eat(rx, '}') { return -1; }
        } else { return node; }
        let _ = gcp_rx_eat(rx, '?');
        repeats++;
        if repeats > 250 { return -1; }
        node = gcp_rx_node(rx, GcpRxNode { kind: GcpRxNodeKind.Repeat, a: node, b: low, c: high, .. });
    }
}

fn gcp_rx_join_nodes(nodes: GcpRxNode[>..]&, items: i32[>..<]&, base: i64, kind: GcpRxNodeKind) -> i32 {
    if items.len == base { return 0; }
    while items.len > base + 1 {
        let length = items.len - base;
        let pairs = length / 2;
        for i in pairs {
            let id = nodes.len as i32;
            nodes.push(GcpRxNode { kind: kind, a: items[base + 2 * i], b: items[base + 2 * i + 1], .. });
            items[base + i] = id;
        }
        let extra = length % 2;
        if extra != 0 { items[base + pairs] = items[items.len - 1]; }
        items.resize(base + pairs + extra);
    }
    return items[base];
}

recursive fn gcp_rx_expression(rx: GcpRegex&, depth: i64) -> i32 {
    let alternatives_start = rx.alternatives.len;
    let sequence_start = rx.sequence.len;
    defer {
        rx.alternatives.resize(alternatives_start);
        rx.sequence.resize(sequence_start);
    }
    loop {
        rx.sequence.resize(sequence_start);
        while gcp_rx_peek(rx) >= 0 && gcp_rx_peek(rx) != ')' && gcp_rx_peek(rx) != '|' {
            let atom = gcp_rx_atom(rx, depth);
            if atom == -2 { continue; }
            if atom < 0 { return -1; }
            let term = gcp_rx_repeat(rx, atom);
            if term < 0 { return -1; }
            if term != 0 { rx.sequence.push(term); }
        }
        let branch = gcp_rx_join_nodes(rx.nodes, rx.sequence, sequence_start, GcpRxNodeKind.Concat);
        rx.alternatives.push(branch);
        if !gcp_rx_eat(rx, '|') {
            return gcp_rx_join_nodes(rx.nodes, rx.alternatives, alternatives_start, GcpRxNodeKind.Alternate);
        }
    }
}
