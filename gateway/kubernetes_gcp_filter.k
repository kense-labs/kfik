namespace kgateway;

import std;
import json;

enum GcpValueKind { Missing, Node, Nodes, Null, Boolean, Number, String }

struct GcpValue {
    kind: GcpValueKind = GcpValueKind.Missing,
    node: json::Node? = null,
    span: Span,
    boolean: bool = false,
    number: f64 = 0.0,
    integer: bool = false,
    int_value: i64 = 0,
}

enum GcpExprMode { Predicate, Comparable, Argument }
enum GcpExprKind {
    Literal, Query, Not, Or, And, Eq, Ne, Le, Ge, Lt, Gt,
    Length, Count, Value, Search, Match, In, Nin, NoneOf, AnyOf, SubsetOf,
}

struct GcpExpression {
    kind: GcpExprKind,
    left: i64 = -1,
    right: i64 = -1,
    literal: GcpValue,
    query: GcpQuery,
}

fn kube_filter_operator(text: const u8[:], operator: const u8[:]) -> i64 {
    var quote: u8 = 0;
    var brackets = 0;
    var parentheses = 0;
    var pos = 0;
    while pos < text.len {
        let byte = text[pos];
        if quote != 0 {
            if byte == '\\' { pos++; }
            else if byte == quote { quote = 0; }
        } else if byte == '\'' || byte == '"' { quote = byte; }
        else if byte == '[' { brackets++; }
        else if byte == ']' { brackets--; }
        else if byte == '(' { parentheses++; }
        else if byte == ')' { parentheses--; }
        else if brackets == 0 && parentheses == 0 && starts_with(text[pos..], operator) { return pos; }
        pos++;
    }
    return -1;
}

fn kube_filter_expression(path: GcpPath&, expression: GcpExpression) -> i64 {
    path.expressions.push(expression);
    return path.expressions.len - 1;
}

fn kube_filter_integer(number: i64) -> GcpValue {
    return GcpValue { kind: GcpValueKind.Number, number: number, integer: true, int_value: number, .. };
}

fn kube_filter_boolean(value: bool) -> GcpValue {
    return GcpValue { kind: GcpValueKind.Boolean, boolean: value, .. };
}

fn kube_filter_compile_literal(path: GcpPath&, text: const u8[:]) -> i64 {
    var value = GcpValue { .. };
    if text[0] == '\'' || text[0] == '"' {
        var pos = 0;
        var span = Span { .. };
        if !kube_path_quoted(text, pos, path.names, span) || pos != text.len { return -1; }
        value = GcpValue { kind: GcpValueKind.String, span: span, .. };
    } else {
        var nodes: json::Node[>..] = [];
        var strings: u8[>..] = [];
        let node, _ = json::parse(text, nodes, strings);
        if !node { return -1; }
        match node.val {
            Null => { value = GcpValue { kind: GcpValueKind.Null, .. }; },
            Bool x => { value = kube_filter_boolean(x.v); },
            Int x => { value = kube_filter_integer(x.v); },
            Num x => { value = GcpValue { kind: GcpValueKind.Number, number: x.v, .. }; },
            _ => { return -1; },
        }
    }
    return kube_filter_expression(path, GcpExpression { kind: GcpExprKind.Literal, literal: value, .. });
}

recursive fn kube_filter_compile_function(path: GcpPath&, text: const u8[:], depth: i64) -> i64 {
    let paren = find_byte(text, '(');
    if paren <= 0 || text[text.len - 1] != ')' { return -1; }
    let name = text[..paren];
    let names = ["length", "count", "value", "search", "match", "in", "nin", "none_of", "any_of", "subset_of"];
    let kinds = [GcpExprKind.Length, GcpExprKind.Count, GcpExprKind.Value, GcpExprKind.Search, GcpExprKind.Match,
        GcpExprKind.In, GcpExprKind.Nin, GcpExprKind.NoneOf, GcpExprKind.AnyOf, GcpExprKind.SubsetOf];
    for candidate, i in names {
        if !bytes_eq(candidate, name) { continue; }
        let args = text[paren + 1..text.len - 1];
        let comma = kube_filter_operator(args, ",");
        if (i < 3) != (comma < 0) { return -1; }
        let lhs = kube_filter_compile(path, if comma < 0 { args } else { args[..comma] }, GcpExprMode.Argument, depth + 1);
        if lhs < 0 { return -1; }
        var rhs = -1;
        if comma >= 0 {
            rhs = kube_filter_compile(path, args[comma + 1..], GcpExprMode.Argument, depth + 1);
            if rhs < 0 { return -1; }
        }
        return kube_filter_expression(path, GcpExpression { kind: kinds[i], left: lhs, right: rhs, .. });
    }
    return -1;
}

recursive fn kube_filter_compile(path: GcpPath&, text: const u8[:], mode: GcpExprMode, depth: i64) -> i64 {
    if depth > 256 { return -1; }
    let expression = trim_ascii(text);
    if expression.len == 0 { return -1; }
    if mode != GcpExprMode.Comparable {
        for operator, i in ["||", "&&"] {
            let pos = kube_filter_operator(expression, operator);
            if pos < 0 { continue; }
            let lhs = kube_filter_compile(path, expression[..pos], GcpExprMode.Predicate, depth + 1);
            let rhs = kube_filter_compile(path, expression[pos + 2..], GcpExprMode.Predicate, depth + 1);
            if lhs < 0 || rhs < 0 { return -1; }
            return kube_filter_expression(path, GcpExpression {
                kind: if i == 0 { GcpExprKind.Or } else { GcpExprKind.And }, left: lhs, right: rhs, .. });
        }
        if expression[0] == '(' && expression[expression.len - 1] == ')' {
            return kube_filter_compile(path, expression[1..expression.len - 1], GcpExprMode.Predicate, depth + 1);
        }
        if expression[0] == '!' {
            let operand = trim_ascii(expression[1..]);
            let inner = kube_filter_compile(path, operand, GcpExprMode.Predicate, depth + 1);
            if inner < 0 { return -1; }
            let kind = path.expressions[inner].kind;
            if operand[0] != '(' && (kube_filter_is_comparison(kind) || kind == GcpExprKind.Not) { return -1; }
            return kube_filter_expression(path, GcpExpression { kind: GcpExprKind.Not, left: inner, .. });
        }
        let operators = ["==", "!=", "<=", ">=", "<", ">"];
        let kinds = [GcpExprKind.Eq, GcpExprKind.Ne, GcpExprKind.Le, GcpExprKind.Ge, GcpExprKind.Lt, GcpExprKind.Gt];
        for operator, i in operators {
            let pos = kube_filter_operator(expression, operator);
            if pos < 0 { continue; }
            let lhs = kube_filter_compile(path, expression[..pos], GcpExprMode.Comparable, depth + 1);
            let rhs = kube_filter_compile(path, expression[pos + operator.len..], GcpExprMode.Comparable, depth + 1);
            if lhs < 0 || rhs < 0 { return -1; }
            return kube_filter_expression(path, GcpExpression { kind: kinds[i], left: lhs, right: rhs, .. });
        }
    }
    if expression[0] == '$' || expression[0] == '@' {
        var query = GcpQuery { .. };
        if !kube_path_parse(expression, path, query) || (mode == GcpExprMode.Comparable && !query.singular) {
            return -1;
        }
        return kube_filter_expression(path, GcpExpression { kind: GcpExprKind.Query, query: query, .. });
    }
    if expression[0] != '\'' && expression[0] != '"' && find_byte(expression, '(') >= 0 {
        return kube_filter_compile_function(path, expression, depth);
    }
    return if mode != GcpExprMode.Predicate { kube_filter_compile_literal(path, expression) } else { -1 };
}

fn kube_filter_is_comparison(kind: GcpExprKind) -> bool {
    return kind == GcpExprKind.Eq || kind == GcpExprKind.Ne || kind == GcpExprKind.Le ||
        kind == GcpExprKind.Ge || kind == GcpExprKind.Lt || kind == GcpExprKind.Gt;
}

fn kube_filter_length(path: GcpPath&, value: GcpValue) -> GcpValue {
    if value.kind == GcpValueKind.Nodes { return kube_filter_integer(value.span.len); }
    if value.kind == GcpValueKind.Node {
        let node = value.node;
        if node {
            match node.val {
                Arr array => { return kube_filter_integer(array.count); },
                Obj obj => { return kube_filter_integer(obj.count); },
                _ => {},
            }
        }
    }
    let text, present = kube_filter_string(path, value);
    if !present { return GcpValue { .. }; }
    var length = 0;
    each_utf8(text) { length++; };
    return kube_filter_integer(length);
}

fn kube_filter_string(path: GcpPath&, value: GcpValue) -> const u8[:], bool {
    if value.kind == GcpValueKind.Node { return json::as_string(value.node); }
    if value.kind == GcpValueKind.String { return span_slice(path.names, value.span), true; }
    return "", false;
}

fn kube_filter_scalar(value: GcpValue) -> GcpValue {
    if value.kind != GcpValueKind.Node { return value; }
    let node = value.node;
    if !node { return GcpValue { .. }; }
    match node.val {
        Null => { return GcpValue { kind: GcpValueKind.Null, .. }; },
        Bool x => { return kube_filter_boolean(x.v); },
        Int x => { return kube_filter_integer(x.v); },
        Num x => { return GcpValue { kind: GcpValueKind.Number, number: x.v, .. }; },
        _ => { return value; },
    }
}

fn kube_filter_equal_nodes(lhs: json::Node?, rhs: json::Node?) -> bool {
    if !lhs || !rhs { return !lhs && !rhs; }
    var left: u8[>..] = [];
    var right: u8[>..] = [];
    write_json_node(left, lhs, JsonStyle.Compact, 0);
    write_json_node(right, rhs, JsonStyle.Compact, 0);
    return bytes_eq(left, right);
}

fn kube_filter_equal(path: GcpPath&, lhs: GcpValue, rhs: GcpValue, exact_number: bool = false) -> bool {
    let left = kube_filter_scalar(lhs);
    let right = kube_filter_scalar(rhs);
    let l_string, l_ok = kube_filter_string(path, left);
    let r_string, r_ok = kube_filter_string(path, right);
    if l_ok || r_ok { return l_ok && r_ok && bytes_eq(l_string, r_string); }
    if left.kind != right.kind { return false; }
    match left.kind {
        Missing => { return true; },
        Null => { return true; },
        Boolean => { return left.boolean == right.boolean; },
        Number => {
            if !exact_number { return abs(left.number - right.number) < 2.220446049250313e-16; }
            if left.integer != right.integer { return false; }
            return if left.integer { left.int_value == right.int_value } else { left.number == right.number };
        },
        Node => { return kube_filter_equal_nodes(left.node, right.node); },
        _ => { return false; },
    }
}

fn kube_filter_less(path: GcpPath&, lhs: GcpValue, rhs: GcpValue) -> bool {
    let left = kube_filter_scalar(lhs);
    let right = kube_filter_scalar(rhs);
    if left.kind == GcpValueKind.Number && right.kind == GcpValueKind.Number {
        return left.number < right.number;
    }
    let a, a_ok = kube_filter_string(path, left);
    let b, b_ok = kube_filter_string(path, right);
    return a_ok && b_ok && bytes_lt(a, b);
}

fn kube_filter_compare(path: GcpPath&, kind: GcpExprKind, left: GcpValue, right: GcpValue) -> GcpValue {
    if kind == GcpExprKind.Lt || kind == GcpExprKind.Gt {
        return kube_filter_boolean(if kind == GcpExprKind.Lt {
            kube_filter_less(path, left, right)
        } else { kube_filter_less(path, right, left) });
    }
    let equal = kube_filter_equal(path, left, right);
    if kind == GcpExprKind.Eq { return kube_filter_boolean(equal); }
    if kind == GcpExprKind.Ne { return kube_filter_boolean(!equal); }
    if equal { return kube_filter_boolean(true); }
    return kube_filter_boolean(if kind == GcpExprKind.Le {
        kube_filter_less(path, left, right)
    } else { kube_filter_less(path, right, left) });
}

fn kube_filter_regex(path: GcpPath&, lhs: GcpValue, rhs: GcpValue, entire: bool) -> GcpValue {
    let text, found_text = kube_filter_string(path, lhs);
    let pattern, found_pattern = kube_filter_string(path, rhs);
    return kube_filter_boolean(found_text && found_pattern && gcp_regex_match(pattern, text, entire));
}

fn kube_filter_argument_count(value: GcpValue) -> i64 {
    if value.kind == GcpValueKind.Missing { return 0; }
    if value.kind == GcpValueKind.Nodes { return value.span.len; }
    return 1;
}

fn kube_filter_argument_first(value: GcpValue, eval: GcpPathEvaluation&) -> GcpValue {
    if value.kind != GcpValueKind.Nodes { return value; }
    if value.span.len == 0 { return GcpValue { .. }; }
    return GcpValue { kind: GcpValueKind.Node, node: eval.nodes[value.span.off], .. };
}

fn kube_filter_array_has(path: GcpPath&, haystack: json::Node&, needle: GcpValue) -> bool {
    var element = haystack.first;
    while element {
        if kube_filter_equal(path, GcpValue { kind: GcpValueKind.Node, node: element, .. }, needle, true) { return true; }
        element .= element.next;
    }
    return false;
}

fn kube_filter_set(path: GcpPath&, eval: GcpPathEvaluation&, kind: GcpExprKind, lhs: GcpValue, rhs: GcpValue) -> GcpValue {
    let left_count = kube_filter_argument_count(lhs);
    let right_count = kube_filter_argument_count(rhs);
    if left_count + right_count != 2 { return GcpValue { kind: GcpValueKind.Null, .. }; }
    var left = kube_filter_argument_first(lhs, eval);
    var right = kube_filter_argument_first(rhs, eval);
    if left_count == 2 {
        left = GcpValue { kind: GcpValueKind.Node, node: eval.nodes[lhs.span.off], .. };
        right = GcpValue { kind: GcpValueKind.Node, node: eval.nodes[lhs.span.off + 1], .. };
    } else if right_count == 2 {
        left = GcpValue { kind: GcpValueKind.Node, node: eval.nodes[rhs.span.off], .. };
        right = GcpValue { kind: GcpValueKind.Node, node: eval.nodes[rhs.span.off + 1], .. };
    }
    let items = right.node;
    if right.kind != GcpValueKind.Node || !items || !platform_array(items) { return GcpValue { kind: GcpValueKind.Null, .. }; }
    if kind == GcpExprKind.In || kind == GcpExprKind.Nin {
        return kube_filter_boolean(kube_filter_array_has(path, items, left) == (kind == GcpExprKind.In));
    }
    let candidates = left.node;
    if left.kind != GcpValueKind.Node || !candidates || !platform_array(candidates) {
        return GcpValue { kind: GcpValueKind.Null, .. };
    }
    var item = candidates.first;
    while item {
        let contained = kube_filter_array_has(path, items, GcpValue { kind: GcpValueKind.Node, node: item, .. });
        if contained && kind == GcpExprKind.AnyOf { return kube_filter_boolean(true); }
        if contained && kind == GcpExprKind.NoneOf { return kube_filter_boolean(false); }
        if !contained && kind == GcpExprKind.SubsetOf { return kube_filter_boolean(false); }
        item .= item.next;
    }
    return kube_filter_boolean(kind != GcpExprKind.AnyOf);
}

recursive fn kube_filter_value(root: json::Node?, current: json::Node?, path: GcpPath&, eval: GcpPathEvaluation&,
    index: i64, depth: i64,
) -> GcpValue {
    if eval.exhausted || depth > 256 { eval.exhausted = true; return GcpValue { .. }; }
    let expression = path.expressions[index];
    match expression.kind {
        Literal => { return expression.literal; },
        Query => { return kube_path_evaluate(root, current, path, expression.query, eval, depth + 1); },
        Not => {
            return kube_filter_boolean(!kube_filter_predicate(root, current, path, eval, expression.left, depth + 1));
        },
        Or => {
            return kube_filter_boolean(kube_filter_predicate(root, current, path, eval, expression.left, depth + 1) ||
                kube_filter_predicate(root, current, path, eval, expression.right, depth + 1));
        },
        And => {
            return kube_filter_boolean(kube_filter_predicate(root, current, path, eval, expression.left, depth + 1) &&
                kube_filter_predicate(root, current, path, eval, expression.right, depth + 1));
        },
        _ => {},
    }
    let lhs = kube_filter_value(root, current, path, eval, expression.left, depth + 1);
    if expression.kind == GcpExprKind.Length { return kube_filter_length(path, lhs); }
    if expression.kind == GcpExprKind.Count {
        return if lhs.kind == GcpValueKind.Missing { lhs } else { kube_filter_integer(kube_filter_argument_count(lhs)) };
    }
    if expression.kind == GcpExprKind.Value {
        if lhs.kind != GcpValueKind.Nodes { return lhs; }
        return if lhs.span.len == 1 { kube_filter_argument_first(lhs, eval) } else { GcpValue { .. } };
    }
    let rhs = kube_filter_value(root, current, path, eval, expression.right, depth + 1);
    if kube_filter_is_comparison(expression.kind) {
        return kube_filter_compare(path, expression.kind, lhs, rhs);
    }
    if expression.kind == GcpExprKind.Match || expression.kind == GcpExprKind.Search {
        return kube_filter_regex(path, lhs, rhs, expression.kind == GcpExprKind.Match);
    }
    return kube_filter_set(path, eval, expression.kind, lhs, rhs);
}

recursive fn kube_filter_predicate(root: json::Node?, current: json::Node?, path: GcpPath&, eval: GcpPathEvaluation&,
    index: i64, depth: i64,
) -> bool {
    let before = eval.nodes.len;
    let result = kube_filter_value(root, current, path, eval, index, depth);
    kube_path_rewind(eval, before);
    if eval.exhausted { return false; }
    let kind = path.expressions[index].kind;
    if kind == GcpExprKind.Value || kind == GcpExprKind.Query {
        return result.kind == GcpValueKind.Node || (result.kind == GcpValueKind.Nodes && result.span.len > 0);
    }
    return result.kind == GcpValueKind.Boolean && result.boolean;
}
