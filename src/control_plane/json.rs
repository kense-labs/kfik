//! Deterministic JSON encodings used by hashes and signed protocols.
//!
//! The wire encodings match the existing Python `json.dumps` conventions:
//! sorted object keys where required, ASCII escaping, and compact or default
//! separators.

use serde_json::Value;

#[derive(Clone, Copy)]
enum Style {
    Compact,
    Default,
    Pretty,
}

pub fn canonical(value: &Value) -> Vec<u8> {
    encode(value, Style::Compact).into_bytes()
}

pub fn canonical_string(value: &Value) -> String {
    encode(value, Style::Compact)
}

/// Equivalent to `json.dumps(value, sort_keys=True)` for persisted identities.
pub fn default_sorted(value: &Value) -> String {
    encode(value, Style::Default)
}

pub fn pretty_bytes(value: &Value) -> Vec<u8> {
    let mut encoded = encode(value, Style::Pretty);
    encoded.push('\n');
    encoded.into_bytes()
}

fn encode(value: &Value, style: Style) -> String {
    let mut output = String::new();
    write_value(value, style, 0, &mut output);
    output
}

fn write_value(value: &Value, style: Style, depth: usize, output: &mut String) {
    match value {
        Value::Null => output.push_str("null"),
        Value::Bool(value) => output.push_str(if *value { "true" } else { "false" }),
        Value::Number(value) => output.push_str(&value.to_string()),
        Value::String(value) => write_string(value, output),
        Value::Array(values) => {
            output.push('[');
            if !values.is_empty() {
                for (index, value) in values.iter().enumerate() {
                    if index != 0 {
                        output.push(',');
                    }
                    separator_before_value(style, depth, output, index == 0);
                    write_value(value, style, depth + 1, output);
                }
                closing_indent(style, depth, output);
            }
            output.push(']');
        }
        Value::Object(values) => {
            output.push('{');
            if !values.is_empty() {
                let mut keys: Vec<_> = values.keys().collect();
                keys.sort_unstable();
                for (index, key) in keys.into_iter().enumerate() {
                    if index != 0 {
                        output.push(',');
                    }
                    separator_before_value(style, depth, output, index == 0);
                    write_string(key, output);
                    output.push(':');
                    if !matches!(style, Style::Compact) {
                        output.push(' ');
                    }
                    write_value(&values[key], style, depth + 1, output);
                }
                closing_indent(style, depth, output);
            }
            output.push('}');
        }
    }
}

fn separator_before_value(style: Style, depth: usize, output: &mut String, first: bool) {
    match style {
        Style::Compact => {}
        Style::Default if !first => output.push(' '),
        Style::Default => {}
        Style::Pretty => {
            output.push('\n');
            output.push_str(&"  ".repeat(depth + 1));
        }
    }
}

fn closing_indent(style: Style, depth: usize, output: &mut String) {
    if matches!(style, Style::Pretty) {
        output.push('\n');
        output.push_str(&"  ".repeat(depth));
    }
}

fn write_string(value: &str, output: &mut String) {
    use std::fmt::Write as _;

    output.push('"');
    for character in value.chars() {
        match character {
            '"' => output.push_str("\\\""),
            '\\' => output.push_str("\\\\"),
            '\u{08}' => output.push_str("\\b"),
            '\u{0c}' => output.push_str("\\f"),
            '\n' => output.push_str("\\n"),
            '\r' => output.push_str("\\r"),
            '\t' => output.push_str("\\t"),
            character if character <= '\u{1f}' => {
                write!(output, "\\u{:04x}", character as u32).unwrap();
            }
            character if character.is_ascii() && (' '..='~').contains(&character) => {
                output.push(character);
            }
            character => {
                let mut units = [0_u16; 2];
                for unit in character.encode_utf16(&mut units) {
                    write!(output, "\\u{unit:04x}").unwrap();
                }
            }
        }
    }
    output.push('"');
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn canonical_encoding_matches_persisted_contract() {
        let value = json!({"z": [1, true], "a": "Kense\u{1f600}\n"});
        assert_eq!(
            canonical_string(&value),
            r#"{"a":"Kense\ud83d\ude00\n","z":[1,true]}"#
        );
    }

    #[test]
    fn default_encoding_retains_python_separator_spaces() {
        assert_eq!(
            default_sorted(&json!({"b": 2, "a": [1, 2]})),
            r#"{"a": [1, 2], "b": 2}"#
        );
    }

    #[test]
    fn pretty_encoding_has_stable_indent_and_newline() {
        assert_eq!(
            String::from_utf8(pretty_bytes(&json!({"a": [1]}))).unwrap(),
            "{\n  \"a\": [\n    1\n  ]\n}\n"
        );
    }
}
