namespace kgateway;

import std;
import json;

enum GcpPathKind { Name, Wildcard, Index, Slice, Filter }

let GCP_PATH_OMITTED = -9007199254740992;

struct GcpPathSelector {
    kind: GcpPathKind,
    key: Span,
    index: i64 = GCP_PATH_OMITTED,
    end: i64 = GCP_PATH_OMITTED,
    step: i64 = 1,
    raw_filter: const u8[:] = "",
    predicate: i64 = -1,
}

struct GcpPathSegment {
    start: i64,
    end: i64,
    descend: bool,
}

struct GcpQuery {
    segments: Span,
    absolute: bool = true,
    singular: bool = true,
}

root struct GcpPath {
    segments: GcpPathSegment[>..] = [],
    selectors: GcpPathSelector[>..] = [],
    names: u8[>..] = [],
    expressions: GcpExpression[>..] = [],
}

root struct GcpPathEvaluation {
    nodes: (json::Node?)[>..] = [],
    exhausted: bool = false,
}

fn kube_path_space(text: const u8[:], pos: i64&) {
    while pos < text.len && (text[pos] == ' ' || text[pos] == '\t' || text[pos] == '\r' || text[pos] == '\n') { pos++; }
}

fn kube_path_name_byte(byte: u8) -> bool {
    return (byte >= 'a' && byte <= 'z') || (byte >= 'A' && byte <= 'Z') || byte == '_' || byte >= 128;
}

fn kube_path_index(text: const u8[:], pos: i64&, value: i64&) -> bool {
    value = GCP_PATH_OMITTED;
    let start = pos;
    if pos < text.len && text[pos] == '-' { pos++; }
    let digits = pos;
    while pos < text.len && text[pos] >= '0' && text[pos] <= '9' { pos++; }
    if start == pos { return true; }
    if digits == pos || (text[digits] == '0' && (digits != start || pos != start + 1)) { return false; }
    let number, ok = parse_i64_slice(text[start..pos]);
    if !ok || number <= GCP_PATH_OMITTED || number >= -GCP_PATH_OMITTED { return false; }
    value = number;
    return true;
}

fn kube_path_quoted(text: const u8[:], pos: i64&, names: u8[>..]&, key: Span&) -> bool {
    let delimiter = text[pos];
    pos++;
    var escaped: u8[>..] = [];
    while pos < text.len && text[pos] != delimiter {
        let byte = text[pos];
        pos++;
        if byte < 32 { return false; }
        if byte == '\\' {
            if pos >= text.len { return false; }
            let following = text[pos];
            if following != '\'' || delimiter != '\'' { escaped.push(byte); }
            escaped.push(following);
            pos++;
        } else { escaped.push(byte); }
    }
    if pos >= text.len { return false; }
    pos++;
    let begin = names.len;
    let _, ok = json::decode_string(escaped, 0, escaped.len, names);
    key = Span { off: begin, len: names.len - begin };
    return ok;
}

fn kube_path_filter_text(text: const u8[:], pos: i64&, selector: GcpPathSelector&) -> bool {
    pos++;
    let start = pos;
    var brackets = 0;
    var parentheses = 0;
    var quote: u8 = 0;
    while pos < text.len {
        let byte = text[pos];
        if quote != 0 {
            if byte == '\\' { pos++; }
            else if byte == quote { quote = 0; }
        } else if byte == '\'' || byte == '"' { quote = byte; }
        else if byte == '[' { brackets++; }
        else if byte == ']' {
            if brackets == 0 { break; }
            brackets--;
        } else if byte == '(' { parentheses++; }
        else if byte == ')' { parentheses--; }
        else if byte == ',' && brackets == 0 && parentheses == 0 { break; }
        if parentheses < 0 { return false; }
        pos++;
    }
    if pos >= text.len || quote != 0 || parentheses != 0 || brackets != 0 || trim_ascii(text[start..pos]).len == 0 {
        return false;
    }
    selector.raw_filter = text[start..pos];
    return true;
}

fn kube_path_selector(text: const u8[:], pos: i64&, names: u8[>..]&, selector: GcpPathSelector&) -> bool {
    if pos >= text.len { return false; }
    if text[pos] == '\'' || text[pos] == '"' {
        selector.kind = GcpPathKind.Name;
        return kube_path_quoted(text, pos, names, selector.key);
    }
    if text[pos] == '*' {
        pos++;
        selector.kind = GcpPathKind.Wildcard;
        return true;
    }
    if text[pos] == '?' {
        selector.kind = GcpPathKind.Filter;
        return kube_path_filter_text(text, pos, selector);
    }
    if !kube_path_index(text, pos, selector.index) { return false; }
    kube_path_space(text, pos);
    if pos >= text.len || text[pos] != ':' {
        selector.kind = GcpPathKind.Index;
        return selector.index != GCP_PATH_OMITTED;
    }
    selector.kind = GcpPathKind.Slice;
    pos++;
    kube_path_space(text, pos);
    if !kube_path_index(text, pos, selector.end) { return false; }
    kube_path_space(text, pos);
    if pos < text.len && text[pos] == ':' {
        pos++;
        kube_path_space(text, pos);
        if !kube_path_index(text, pos, selector.step) { return false; }
        if selector.step == GCP_PATH_OMITTED { selector.step = 1; }
    }
    return true;
}

fn kube_path_parse(text: const u8[:], path: GcpPath&, query: GcpQuery&) -> bool {
    if text.len == 0 || (text[0] != '$' && text[0] != '@') { return false; }
    let first = path.segments.len;
    query.absolute = text[0] == '$';
    var pos = 1;
    while pos < text.len {
        kube_path_space(text, pos);
        if pos >= text.len { return false; }
        var descend = false;
        var dot = false;
        if text[pos] == '.' {
            dot = true;
            pos++;
            if pos < text.len && text[pos] == '.' {
                descend = true;
                pos++;
            }
        }
        if pos >= text.len { return false; }
        let start = path.selectors.len;
        if text[pos] == '[' && (!dot || descend) {
            pos++;
            loop {
                kube_path_space(text, pos);
                var selector = GcpPathSelector { kind: GcpPathKind.Name, .. };
                if !kube_path_selector(text, pos, path.names, selector) { return false; }
                path.selectors.push(selector);
                kube_path_space(text, pos);
                if pos >= text.len { return false; }
                let delimiter = text[pos];
                pos++;
                if delimiter == ']' { break; }
                if delimiter != ',' { return false; }
            }
        } else {
            if !dot { return false; }
            if text[pos] == '*' {
                pos++;
                path.selectors.push(GcpPathSelector { kind: GcpPathKind.Wildcard, .. });
            } else {
                if !kube_path_name_byte(text[pos]) { return false; }
                let name = pos;
                pos++;
                while pos < text.len && (kube_path_name_byte(text[pos]) || (text[pos] >= '0' && text[pos] <= '9')) {
                    pos++;
                }
                path.selectors.push(GcpPathSelector { kind: GcpPathKind.Name,
                    key: arena_push(path.names, text[name..pos]), .. });
            }
        }
        let kind = path.selectors[start].kind;
        if descend || path.selectors.len - start != 1 || (kind != GcpPathKind.Name && kind != GcpPathKind.Index) {
            query.singular = false;
        }
        path.segments.push(GcpPathSegment { start: start, end: path.selectors.len, descend: descend });
    }
    query.segments = Span { off: first, len: path.segments.len - first };
    return true;
}

fn kube_path_object_member(node: json::Node&, name: const u8[:]) -> json::Node? {
    if !platform_object(node) { return null; }
    var result: json::Node? = null;
    var child = node.first;
    while child {
        if bytes_eq(child.key, name) { result .= child; }
        child .= child.next;
    }
    return result;
}

fn kube_path_next_child(node: json::Node&, previous: json::Node?) -> json::Node? {
    if !platform_object(node) { return if previous { previous.next } else { node.first }; }
    var next: json::Node? = null;
    var child = node.first;
    while child {
        if (!previous || bytes_lt(previous.key, child.key)) && (!next || !bytes_lt(next.key, child.key)) {
            next .= child;
        }
        child .= child.next;
    }
    return next;
}

fn kube_path_element(node: json::Node&, index: i64) -> json::Node? {
    if index < 0 { return null; }
    var child = node.first;
    for _ in index {
        if !child { return null; }
        child .= child.next;
    }
    return child;
}

fn kube_path_push(eval: GcpPathEvaluation&, node: json::Node?) {
    if !node { return; }
    if eval.nodes.len >= 1048576 { eval.exhausted = true; }
    else { eval.nodes.push(node); }
}

fn kube_path_rewind(eval: GcpPathEvaluation&, count: i64) {
    while eval.nodes.len > count { eval.nodes.pop(); }
}

recursive fn kube_path_descend(eval: GcpPathEvaluation&, node: json::Node&, depth: i64) {
    if eval.exhausted || depth > 256 { eval.exhausted = true; return; }
    if !platform_array(node) && !platform_object(node) { return; }
    kube_path_push(eval, node);
    var child = kube_path_next_child(node, null);
    while child && !eval.exhausted {
        kube_path_descend(eval, child, depth + 1);
        child .= kube_path_next_child(node, child);
    }
}

fn kube_path_select_slice(node: json::Node&, count: i64, selector: GcpPathSelector, eval: GcpPathEvaluation&) {
    let step = selector.step;
    if step == 0 { return; }
    let forward = step > 0;
    let lower = if forward { 0 } else { -1 };
    let upper = if forward { count } else { count - 1 };
    var index = if selector.index == GCP_PATH_OMITTED { if forward { 0 } else { count - 1 } }
        else { clamp(if selector.index < 0 { count + selector.index } else { selector.index }, lower, upper) };
    let end = if selector.end == GCP_PATH_OMITTED { if forward { count } else { -1 } }
        else { clamp(if selector.end < 0 { count + selector.end } else { selector.end }, lower, upper) };
    if (forward && index >= end) || (!forward && index <= end) { return; }

    let stride = abs(step);
    let last = if forward { end - 1 } else { index };
    if !forward {
        // Visit the singly linked array forward, then reverse just this result range.
        index -= ((index - end - 1) / stride) * stride;
    }
    var element = kube_path_element(node, index);
    let first = eval.nodes.len;
    while element && !eval.exhausted && index <= last {
        kube_path_push(eval, element);
        index += stride;
        if index <= last {
            for _ in stride {
                if element { element .= element.next; }
            }
        }
    }
    if !forward {
        var left = first;
        var right = eval.nodes.len - 1;
        while left < right {
            swap_at(eval.nodes[..], left, right);
            left++;
            right--;
        }
    }
}

recursive fn kube_path_select(root: json::Node?, node: json::Node&, path: GcpPath&, selector: GcpPathSelector,
    eval: GcpPathEvaluation&, depth: i64,
) -> bool {
    match selector.kind {
        Name => { kube_path_push(eval, kube_path_object_member(node, span_slice(path.names, selector.key))); },
        Wildcard => {
            var child = kube_path_next_child(node, null);
            let many = child != null;
            while child && !eval.exhausted {
                kube_path_push(eval, child);
                child .= kube_path_next_child(node, child);
            }
            return many;
        },
        Filter => {
            if !platform_array(node) && !platform_object(node) { return false; }
            var child = kube_path_next_child(node, null);
            while child && !eval.exhausted {
                let before = eval.nodes.len;
                let matched = kube_filter_predicate(root, child, path, eval, selector.predicate, depth + 1);
                kube_path_rewind(eval, before);
                if matched { kube_path_push(eval, child); }
                child .= kube_path_next_child(node, child);
            }
            return true;
        },
        Index => {
            match node.val {
                Arr array => {
                    let index = if selector.index < 0 { array.count + selector.index } else { selector.index };
                    if index >= 0 && index < array.count { kube_path_push(eval, kube_path_element(node, index)); }
                },
                _ => {},
            }
        },
        Slice => {
            match node.val {
                Arr array => { kube_path_select_slice(node, array.count, selector, eval); return true; },
                _ => {},
            }
        },
    }
    return false;
}

recursive fn kube_path_evaluate(root: json::Node?, current: json::Node?, path: GcpPath&, query: GcpQuery,
    eval: GcpPathEvaluation&, depth: i64,
) -> GcpValue {
    if eval.exhausted || depth > 256 { eval.exhausted = true; return GcpValue { .. }; }
    let start = eval.nodes.len;
    let subject = if query.absolute { root } else { current };
    kube_path_push(eval, subject);
    var active = Span { off: start, len: eval.nodes.len - start };
    var multi = false;
    for si in query.segments.off..query.segments.off + query.segments.len {
        if eval.exhausted || active.len == 0 { break; }
        let segment = path.segments[si];
        if segment.descend {
            let before = eval.nodes.len;
            for i in active.off..active.off + active.len {
                let node = eval.nodes[i];
                if node { kube_path_descend(eval, node, depth); }
            }
            active = Span { off: before, len: eval.nodes.len - before };
            multi = multi || active.len > 0;
        }
        let output = eval.nodes.len;
        var listed = multi;
        // A union applies each selector to the entire input sequence in selector order.
        for select in segment.start..segment.end {
            let rule = path.selectors[select];
            for i in active.off..active.off + active.len {
                if eval.exhausted { break; }
                let node = eval.nodes[i];
                if node && kube_path_select(root, node, path, rule, eval, depth) { listed = true; }
            }
        }
        active = Span { off: output, len: eval.nodes.len - output };
        multi = listed || active.len > 1;
    }
    if multi { return GcpValue { kind: GcpValueKind.Nodes, span: active, .. }; }
    if active.len == 0 { return GcpValue { .. }; }
    return GcpValue { kind: GcpValueKind.Node, node: eval.nodes[active.off], .. };
}

fn kube_gcp_path_first(root: json::Node&, raw: const u8[:]) -> json::Node? {
    var start = 0;
    var end = raw.len;
    while start < end && (raw[start] == '"' || raw[start] == '{' || raw[start] == '}') { start++; }
    while end > start && (raw[end - 1] == '"' || raw[end - 1] == '{' || raw[end - 1] == '}') { end--; }
    let token_path = raw[start..end];
    var normalized: u8[>..] = [];
    if !starts_with(token_path, "$") {
        normalized.push('$');
        if !starts_with(token_path, ".") { normalized.push('.'); }
    }
    normalized.append(token_path);
    var path = GcpPath { .. };
    var query = GcpQuery { .. };
    if !kube_path_parse(normalized, path, query) { return null; }
    var i = 0;
    // Predicates can contain subqueries that append further filter selectors.
    while i < path.selectors.len {
        let selector = path.selectors[i];
        if selector.kind == GcpPathKind.Filter {
            let predicate = kube_filter_compile(path, selector.raw_filter, GcpExprMode.Predicate, 0);
            if predicate < 0 { return null; }
            path.selectors[i].predicate = predicate;
        }
        i++;
    }
    var eval = GcpPathEvaluation { .. };
    let value = kube_path_evaluate(root, root, path, query, eval, 0);
    if eval.exhausted { return null; }
    if value.kind == GcpValueKind.Node { return value.node; }
    if value.kind == GcpValueKind.Nodes && value.span.len > 0 { return eval.nodes[value.span.off]; }
    return null;
}
