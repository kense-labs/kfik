namespace kgateway;

import std;

extern fn gcp_unicode_property(name: const u8[:]) -> i32 = "kgw_gcp_unicode_property";
extern fn gcp_unicode_contains(id: i32, rune: u32, fold: bool) -> bool = "kgw_gcp_unicode_contains";
extern fn gcp_unicode_folded_range(lo: u32, hi: u32, rune: u32) -> bool = "kgw_gcp_unicode_folded_range";

enum GcpRxSetKind { Range, Property, Union, Intersect, Difference, Symmetric, Negate }
enum GcpRxNodeKind { Empty, Class, Assert, Concat, Alternate, Repeat }
enum GcpRxInstKind { Accept, Consume, Assert, Split }
enum GcpRxLook { Start, End, StartLine, EndLine, StartCrlf, EndCrlf, Word, NotWord, WordStart, WordEnd, WordStartHalf, WordEndHalf }

struct GcpRxFlags {
    unicode: bool = true,
    fold: bool = false,
    multiline: bool = false,
    crlf: bool = false,
    extended: bool = false,
}

struct GcpRxSet {
    kind: GcpRxSetKind,
    a: i32,
    b: i32 = 0,
    fold: bool = false,
    unicode: bool = true,
}

struct GcpRxNode {
    kind: GcpRxNodeKind,
    a: i32 = 0,
    b: i32 = 0,
    c: i32 = 0,
    look: GcpRxLook = GcpRxLook.Start,
    unicode: bool = true,
}

struct GcpRxInst {
    kind: GcpRxInstKind,
    to: i32 = 0,
    alternate: i32 = 0,
    set: i32 = 0,
    look: GcpRxLook = GcpRxLook.Start,
    unicode: bool = true,
}

root struct GcpRegex {
    pattern: i32[>..] = [],
    nodes: GcpRxNode[>..] = [],
    sets: GcpRxSet[>..] = [],
    code: GcpRxInst[>..] = [],
    union_items: i32[>..<] = [],
    sequence: i32[>..<] = [],
    alternatives: i32[>..<] = [],
    group_storage: u8[>..] = [],
    group_names: Span[>..] = [],
    pos: i64 = 0,
    flags: GcpRxFlags = GcpRxFlags { .. },
    word: i32 = -1,
    space: i32 = -1,
    digit: i32 = -1,
}

let GCP_RX_MAX_PROGRAM: i64 = 262144;

fn gcp_rx_is_word(rx: GcpRegex&, cp: i32, unicode: bool) -> bool {
    if cp < 0 { return false; }
    if unicode { return gcp_unicode_contains(rx.word, cp as u32, false); }
    return (cp >= 'a' && cp <= 'z') || (cp >= 'A' && cp <= 'Z') || (cp >= '0' && cp <= '9') || cp == '_';
}

recursive fn gcp_rx_in_set(rx: GcpRegex&, id: i32, cp: i32) -> bool {
    let cls = rx.sets[id];
    match cls.kind {
        Range => {
            if cls.a <= cp && cp <= cls.b { return true; }
            if !cls.fold { return false; }
            if cls.unicode { return gcp_unicode_folded_range(cls.a as u32, cls.b as u32, cp as u32); }
            let folded = if cp >= 'A' && cp <= 'Z' { cp + 32 } else if cp >= 'a' && cp <= 'z' { cp - 32 } else { cp };
            return cls.a <= folded && folded <= cls.b;
        },
        Property => { return gcp_unicode_contains(cls.a, cp as u32, cls.fold); },
        Union => { return gcp_rx_in_set(rx, cls.a, cp) || gcp_rx_in_set(rx, cls.b, cp); },
        Intersect => { return gcp_rx_in_set(rx, cls.a, cp) && gcp_rx_in_set(rx, cls.b, cp); },
        Difference => { return gcp_rx_in_set(rx, cls.a, cp) && !gcp_rx_in_set(rx, cls.b, cp); },
        Symmetric => { return gcp_rx_in_set(rx, cls.a, cp) != gcp_rx_in_set(rx, cls.b, cp); },
        Negate => { return !gcp_rx_in_set(rx, cls.a, cp); },
    }
}

fn gcp_rx_look(rx: GcpRegex&, inst: GcpRxInst, left: i32, right: i32) -> bool {
    match inst.look {
        Start => { return left < 0; },
        End => { return right < 0; },
        StartLine => { return left < 0 || left == '\n'; },
        EndLine => { return right < 0 || right == '\n'; },
        StartCrlf => { return left < 0 || left == '\n' || (left == '\r' && right != '\n'); },
        EndCrlf => { return right < 0 || right == '\r' || (right == '\n' && left != '\r'); },
        _ => {},
    }
    let prev_word = gcp_rx_is_word(rx, left, inst.unicode);
    let next_word = gcp_rx_is_word(rx, right, inst.unicode);
    match inst.look {
        Word => { return prev_word != next_word; },
        NotWord => { return prev_word == next_word; },
        WordStart => { return !prev_word && next_word; },
        WordEnd => { return prev_word && !next_word; },
        WordStartHalf => { return !prev_word; },
        WordEndHalf => { return !next_word; },
        _ => { return false; },
    }
}

fn gcp_rx_inst(rx: GcpRegex&, inst: GcpRxInst) -> i32 {
    if rx.code.len >= GCP_RX_MAX_PROGRAM { return -1; }
    let id = rx.code.len as i32;
    rx.code.push(inst);
    return id;
}

recursive fn gcp_rx_compile(rx: GcpRegex&, expression: i32, next: i32) -> i32 {
    if next < 0 || expression < 0 { return -1; }
    let node = rx.nodes[expression];
    match node.kind {
        Empty => { return next; },
        Class => { return gcp_rx_inst(rx, GcpRxInst { kind: GcpRxInstKind.Consume, to: next, set: node.a, .. }); },
        Assert => { return gcp_rx_inst(rx, GcpRxInst { kind: GcpRxInstKind.Assert, to: next, look: node.look, unicode: node.unicode, .. }); },
        Concat => {
            let second = gcp_rx_compile(rx, node.b, next);
            return gcp_rx_compile(rx, node.a, second);
        },
        Alternate => {
            let left = gcp_rx_compile(rx, node.a, next);
            let right = gcp_rx_compile(rx, node.b, next);
            if left < 0 || right < 0 { return -1; }
            return gcp_rx_inst(rx, GcpRxInst { kind: GcpRxInstKind.Split, to: left, alternate: right, .. });
        },
        Repeat => {},
    }
    if node.a == 0 { return next; }
    var head = next;
    if node.c < 0 {
        let split = gcp_rx_inst(rx, GcpRxInst { kind: GcpRxInstKind.Split, to: next, .. });
        let body = gcp_rx_compile(rx, node.a, split);
        if body < 0 { return -1; }
        rx.code[split].alternate = body;
        head = split;
    } else {
        for _ in node.b..node.c {
            let body = gcp_rx_compile(rx, node.a, head);
            if body < 0 { return -1; }
            head = gcp_rx_inst(rx, GcpRxInst { kind: GcpRxInstKind.Split, to: body, alternate: head, .. });
            if head < 0 { return -1; }
        }
    }
    for _ in node.b {
        head = gcp_rx_compile(rx, node.a, head);
        if head < 0 { return -1; }
    }
    return head;
}

fn gcp_rx_enqueue(work: i32[>..]&, seen: i64[>..]&, inst: i32, boundary: i64) {
    if seen[inst] != boundary {
        seen[inst] = boundary;
        work.push(inst);
    }
}

fn gcp_rx_run(rx: GcpRegex&, start: i32, text: const u8[:], entire: bool) -> bool {
    var runes: i32[>..] = [];
    each_utf8(text) { runes.push(it as i32); };
    var seen: i64[>..] = [];
    for _ in rx.code.len { seen.push(-1); }
    var next: i32[>..] = [];
    var work: i32[>..] = [];
    for boundary in runes.len + 1 {
        let left = if boundary == 0 { -1 } else { runes[boundary - 1] };
        let right = if boundary == runes.len { -1 } else { runes[boundary] };
        work.clear();
        for inst in next { gcp_rx_enqueue(work, seen, inst, boundary); }
        next.clear();
        if boundary == 0 || !entire { gcp_rx_enqueue(work, seen, start, boundary); }
        var pos = 0;
        while pos < work.len {
            let inst = rx.code[work[pos]];
            pos++;
            match inst.kind {
                Accept => { if !entire || right < 0 { return true; } },
                Consume => {
                    if right >= 0 && gcp_rx_in_set(rx, inst.set, right) { next.push(inst.to); }
                },
                Assert => {
                    if gcp_rx_look(rx, inst, left, right) { gcp_rx_enqueue(work, seen, inst.to, boundary); }
                },
                Split => {
                    gcp_rx_enqueue(work, seen, inst.to, boundary);
                    gcp_rx_enqueue(work, seen, inst.alternate, boundary);
                },
            }
        }
        if entire && next.len == 0 { return false; }
    }
    return false;
}

fn gcp_regex_match(pattern: const u8[:], text: const u8[:], entire: bool) -> bool {
    var rx = GcpRegex { .. };
    rx.word = gcp_unicode_property(":word");
    rx.space = gcp_unicode_property(":space");
    rx.digit = gcp_unicode_property(":digit");
    // The reference replaces an unescaped dot outside a class before parsing.
    // Its bracket tracking is intentionally lexical even for nested classes.
    var in_class = false;
    var escaped = false;
    each_utf8(pattern) {
        let cp = it as i32;
        if !escaped && cp == '.' && !in_class {
            for byte in "[^\\n\\r]" { rx.pattern.push(byte); }
        } else {
            if !escaped && cp == '[' { in_class = true; }
            if !escaped && cp == ']' { in_class = false; }
            rx.pattern.push(cp);
        }
        escaped = !escaped && cp == '\\';
    };
    rx.nodes.push(GcpRxNode { kind: GcpRxNodeKind.Empty, .. });
    let ast = gcp_rx_expression(rx, 0);
    if ast < 0 || gcp_rx_peek(rx) >= 0 { return false; }
    rx.code.push(GcpRxInst { kind: GcpRxInstKind.Accept, .. });
    let start = gcp_rx_compile(rx, ast, 0);
    return start >= 0 && gcp_rx_run(rx, start, text, entire);
}
