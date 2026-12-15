namespace kgateway;

import std;
import json;

enum JsonStyle {
    Compact,
    Default,
    Pretty,
}

fn write_u16_escape(out: u8[>..]&, code: u32) {
    out.append("\\u");
    out.push(HEX_LOWER[(code >> 12) & 0xF]);
    out.push(HEX_LOWER[(code >> 8) & 0xF]);
    out.push(HEX_LOWER[(code >> 4) & 0xF]);
    out.push(HEX_LOWER[code & 0xF]);
}

// Encodes UTF-8 text into a quoted JSON string using ASCII-only \uXXXX escaping
// matching Python json.dumps(ensure_ascii=True) and Rust src/control_plane/json.rs.
fn write_json_string(out: u8[>..]&, s: const u8[:]) {
    out.push('"');
    var i: i64 = 0;
    while i < s.len {
        let b = s[i];
        if b == '"' {
            out.append("\\\"");
            i++;
        } else if b == '\\' {
            out.append("\\\\");
            i++;
        } else if b == 0x08 {
            out.append("\\b");
            i++;
        } else if b == 0x0c {
            out.append("\\f");
            i++;
        } else if b == '\n' {
            out.append("\\n");
            i++;
        } else if b == '\r' {
            out.append("\\r");
            i++;
        } else if b == '\t' {
            out.append("\\t");
            i++;
        } else if b < 0x20 {
            write_u16_escape(out, b);
            i++;
        } else if b < 0x7f {
            out.push(b);
            i++;
        } else if b == 0x7f {
            write_u16_escape(out, 0x7f);
            i++;
        } else {
            // Decode UTF-8 scalar cleanly into UTF-16 code unit(s)
            var cp: u32 = 0xFFFD;
            var adv: i64 = 1;
            if (b & 0xE0) == 0xC0 && i + 1 < s.len {
                cp = (((b & 0x1F) as u32) << 6) | (s[i + 1] & 0x3F);
                adv = 2;
            } else if (b & 0xF0) == 0xE0 && i + 2 < s.len {
                cp = (((b & 0x0F) as u32) << 12) | (((s[i + 1] & 0x3F) as u32) << 6) | (s[i + 2] & 0x3F);
                adv = 3;
            } else if (b & 0xF8) == 0xF0 && i + 3 < s.len {
                cp = (((b & 0x07) as u32) << 18) | (((s[i + 1] & 0x3F) as u32) << 12) | (((s[i + 2] & 0x3F) as u32) << 6) | (s[i + 3] & 0x3F);
                adv = 4;
            }
            if cp <= 0xFFFF {
                write_u16_escape(out, cp);
            } else {
                let adj = cp - 0x10000;
                write_u16_escape(out, 0xD800 + (adj >> 10));
                write_u16_escape(out, 0xDC00 + (adj & 0x3FF));
            }
            i += adv;
        }
    }
    out.push('"');
}

fn bytes_lt(a: const u8[:], b: const u8[:]) -> bool {
    let n = min(a.len, b.len);
    for i in n {
        if a[i] != b[i] { return a[i] < b[i]; }
    }
    return a.len < b.len;
}

fn append_indent(out: u8[>..]&, style: JsonStyle, depth: i64, first: bool) {
    match style {
        Compact => {},
        Default => { if !first { out.push(' '); } },
        Pretty => {
            out.push('\n');
            for _ in depth + 1 { out.append("  "); }
        },
    }
}

fn append_close_indent(out: u8[>..]&, style: JsonStyle, depth: i64) {
    match style {
        Pretty => {
            out.push('\n');
            for _ in depth { out.append("  "); }
        },
        _ => {},
    }
}

recursive fn write_json_node(out: u8[>..]&, node: json::Node&, style: JsonStyle, depth: i64) {
    match node.val {
        Null => out.append("null"),
        Bool b => out.append(if b.v { "true" } else { "false" }),
        Int i => format(out, i.v),
        Num x => json::format_number(out, x.v),
        Str s => write_json_string(out, s.s),
        Arr a => {
            out.push('[');
            if a.count > 0 {
                var c = node.first;
                var idx: i64 = 0;
                while c {
                    if idx != 0 { out.push(','); }
                    append_indent(out, style, depth, idx == 0);
                    write_json_node(out, c, style, depth + 1);
                    c .= c.next;
                    idx++;
                }
                append_close_indent(out, style, depth);
            }
            out.push(']');
        },
        Obj o => {
            out.push('{');
            if o.count > 0 {
                var prev: json::Node? = null;
                var prev_idx: i64 = -1;
                for out_idx in o.count {
                    var best: json::Node? = null;
                    var best_idx: i64 = -1;
                    var c = node.first;
                    var c_idx: i64 = 0;
                    while c {
                        var after_prev = true;
                        if prev {
                            if bytes_lt(c.key, prev.key) {
                                after_prev = false;
                            } else if bytes_eq(c.key, prev.key) && c_idx <= prev_idx {
                                after_prev = false;
                            }
                        }
                        if after_prev {
                            var is_better = !best;
                            if best {
                                if bytes_lt(c.key, best.key) {
                                    is_better = true;
                                } else if bytes_eq(c.key, best.key) && c_idx < best_idx {
                                    is_better = true;
                                }
                            }
                            if is_better {
                                best .= c;
                                best_idx = c_idx;
                            }
                        }
                        c .= c.next;
                        c_idx++;
                    }
                    if best {
                        if out_idx != 0 { out.push(','); }
                        append_indent(out, style, depth, out_idx == 0);
                        write_json_string(out, best.key);
                        out.push(':');
                        match style {
                            Compact => {},
                            _ => out.push(' '),
                        }
                        write_json_node(out, best, style, depth + 1);
                        prev .= best;
                        prev_idx = best_idx;
                    }
                }
                append_close_indent(out, style, depth);
            }
            out.push('}');
        },
    }
}

fn format_json_sorted(text: const u8[:], style: JsonStyle, out: u8[>..]&) -> bool {
    var doc: json::Node[>..] = [];
    var decoded: u8[>..] = [];
    let root, err = json::parse(text, doc, decoded);
    guard root else { return false; }
    write_json_node(out, root, style, 0);
    match style {
        Pretty => out.push('\n'),
        _ => {},
    }
    return true;
}

fn canonicalize_json(text: const u8[:], out: u8[>..]&) -> bool {
    format_json_sorted(text, JsonStyle.Compact, out)
}

fn default_sorted_json(text: const u8[:], out: u8[>..]&) -> bool {
    format_json_sorted(text, JsonStyle.Default, out)
}

fn pretty_json(text: const u8[:], out: u8[>..]&) -> bool {
    format_json_sorted(text, JsonStyle.Pretty, out)
}

fn json_exact_object_fields(record: json::Node?, keys: const u8[:][:]) -> bool {
    if !record { return false; }
    match record.val {
        Obj o => { if o.count != keys.len { return false; } },
        _ => { return false; },
    }
    for key in keys {
        if !json::member(record, key) { return false; }
    }
    return true;
}
