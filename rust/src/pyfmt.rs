//! Formatting helpers that reproduce Python's textual output exactly.
//!
//! Cortex persists values that Python wrote (frontmatter, JSON columns,
//! admin.json). The Rust service must write the same bytes, so float repr and
//! `json.dumps` behaviour are reproduced here rather than approximated.

use serde_json::Value;

/// `repr(float)` as CPython prints it (shortest round-trip digits; scientific
/// notation when the decimal exponent is < -4 or >= 16).
pub fn float_repr(f: f64) -> String {
    if f.is_nan() {
        return "nan".into();
    }
    if f.is_infinite() {
        return if f > 0.0 { "inf".into() } else { "-inf".into() };
    }
    if f == 0.0 {
        return if f.is_sign_negative() { "-0.0".into() } else { "0.0".into() };
    }
    // Rust's `{:e}` gives the shortest round-trip digits: "1.2345e3".
    let sci = format!("{:e}", f);
    let (mantissa, exp) = sci.split_once('e').expect("exponent");
    let exp: i32 = exp.parse().expect("exp");
    let negative = mantissa.starts_with('-');
    let mantissa = mantissa.trim_start_matches('-');
    let digits: String = mantissa.chars().filter(|c| *c != '.').collect();
    let sign = if negative { "-" } else { "" };
    if (-4..16).contains(&exp) {
        // Fixed notation.
        let n = digits.len() as i32;
        let point = exp + 1; // digits before the decimal point
        let body = if point <= 0 {
            format!("0.{}{}", "0".repeat((-point) as usize), digits)
        } else if point >= n {
            format!("{}{}.0", digits, "0".repeat((point - n) as usize))
        } else {
            format!("{}.{}", &digits[..point as usize], &digits[point as usize..])
        };
        format!("{sign}{body}")
    } else {
        let mut m = String::new();
        m.push_str(&digits[..1]);
        if digits.len() > 1 {
            m.push('.');
            m.push_str(&digits[1..]);
        }
        let esign = if exp < 0 { '-' } else { '+' };
        format!("{sign}{m}e{esign}{:02}", exp.abs())
    }
}

/// Options matching the keyword arguments of Python's `json.dumps`.
#[derive(Clone, Copy, Debug)]
pub struct DumpOpts {
    pub sort_keys: bool,
    /// `separators=(",", ":")` when true, the default `(", ", ": ")` otherwise.
    pub compact: bool,
    pub ensure_ascii: bool,
}

impl Default for DumpOpts {
    fn default() -> Self {
        DumpOpts { sort_keys: false, compact: false, ensure_ascii: true }
    }
}

/// `json.dumps(value)` with Python's default separators and ensure_ascii.
pub fn dumps(value: &Value) -> String {
    dumps_with(value, DumpOpts::default())
}

pub fn dumps_with(value: &Value, opts: DumpOpts) -> String {
    let mut out = String::new();
    write_value(&mut out, value, opts);
    out
}

fn write_value(out: &mut String, value: &Value, opts: DumpOpts) {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                out.push_str(&i.to_string());
            } else if let Some(u) = n.as_u64() {
                out.push_str(&u.to_string());
            } else {
                let f = n.as_f64().unwrap_or(0.0);
                if f.is_nan() {
                    out.push_str("NaN");
                } else if f.is_infinite() {
                    out.push_str(if f > 0.0 { "Infinity" } else { "-Infinity" });
                } else {
                    out.push_str(&float_repr(f));
                }
            }
        }
        Value::String(s) => write_str(out, s, opts.ensure_ascii),
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push_str(if opts.compact { "," } else { ", " });
                }
                write_value(out, item, opts);
            }
            out.push(']');
        }
        Value::Object(map) => {
            out.push('{');
            let mut keys: Vec<&String> = map.keys().collect();
            if opts.sort_keys {
                // Python sorts str keys by code point; UTF-8 byte order is the same.
                keys.sort();
            }
            for (i, k) in keys.iter().enumerate() {
                if i > 0 {
                    out.push_str(if opts.compact { "," } else { ", " });
                }
                write_str(out, k, opts.ensure_ascii);
                out.push_str(if opts.compact { ":" } else { ": " });
                write_value(out, &map[*k], opts);
            }
            out.push('}');
        }
    }
}

pub fn write_str(out: &mut String, s: &str, ensure_ascii: bool) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c if ensure_ascii && (c as u32) > 0x7e => {
                let cp = c as u32;
                if cp > 0xffff {
                    let v = cp - 0x10000;
                    let hi = 0xd800 + (v >> 10);
                    let lo = 0xdc00 + (v & 0x3ff);
                    out.push_str(&format!("\\u{:04x}\\u{:04x}", hi, lo));
                } else {
                    out.push_str(&format!("\\u{:04x}", cp));
                }
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Python's `json.dumps(value, indent=2, sort_keys=True)` (used by admin.json).
pub fn dumps_indent(value: &Value, indent: usize, sort_keys: bool) -> String {
    let mut out = String::new();
    write_indented(&mut out, value, indent, 0, sort_keys);
    out
}

fn write_indented(out: &mut String, value: &Value, indent: usize, level: usize, sort_keys: bool) {
    let pad = |n: usize| " ".repeat(n);
    match value {
        Value::Array(items) if !items.is_empty() => {
            out.push_str("[\n");
            for (i, item) in items.iter().enumerate() {
                out.push_str(&pad(indent * (level + 1)));
                write_indented(out, item, indent, level + 1, sort_keys);
                if i + 1 < items.len() {
                    out.push(',');
                }
                out.push('\n');
            }
            out.push_str(&pad(indent * level));
            out.push(']');
        }
        Value::Object(map) if !map.is_empty() => {
            out.push_str("{\n");
            let mut keys: Vec<&String> = map.keys().collect();
            if sort_keys {
                keys.sort();
            }
            for (i, k) in keys.iter().enumerate() {
                out.push_str(&pad(indent * (level + 1)));
                write_str(out, k, true);
                out.push_str(": ");
                write_indented(out, &map[*k], indent, level + 1, sort_keys);
                if i + 1 < keys.len() {
                    out.push(',');
                }
                out.push('\n');
            }
            out.push_str(&pad(indent * level));
            out.push('}');
        }
        other => write_value(out, other, DumpOpts::default()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn floats() {
        assert_eq!(float_repr(1.0), "1.0");
        assert_eq!(float_repr(0.1), "0.1");
        assert_eq!(float_repr(1e16), "1e+16");
        assert_eq!(float_repr(1.5e16), "1.5e+16");
        assert_eq!(float_repr(123456789012345.6), "123456789012345.6");
        assert_eq!(float_repr(0.0001), "0.0001");
        assert_eq!(float_repr(0.00001), "1e-05");
        assert_eq!(float_repr(-2.5), "-2.5");
        assert_eq!(float_repr(100.0), "100.0");
    }

    #[test]
    fn json_compat() {
        let v = json!({"b": ["x", "é"], "a": 1});
        assert_eq!(dumps(&v), "{\"b\": [\"x\", \"\\u00e9\"], \"a\": 1}");
        let o = DumpOpts { sort_keys: true, compact: true, ensure_ascii: true };
        assert_eq!(dumps_with(&v, o), "{\"a\":1,\"b\":[\"x\",\"\\u00e9\"]}");
        assert_eq!(dumps(&json!("\u{1F600}")), "\"\\ud83d\\ude00\"");
        assert_eq!(
            dumps_indent(&json!({"b": {}, "a": [1, 2]}), 2, true),
            "{\n  \"a\": [\n    1,\n    2\n  ],\n  \"b\": {}\n}"
        );
    }
}

/// Python `str.isspace()` for one character.
pub fn is_py_space(c: char) -> bool {
    matches!(c, '\t' | '\n' | '\u{0b}' | '\u{0c}' | '\r' | '\u{1c}'..='\u{1f}' | ' ' | '\u{85}' | '\u{a0}')
        || (c as u32 > 0xff && c.is_whitespace())
}

/// Python `str.strip()` (no arguments).
pub fn py_strip(s: &str) -> &str {
    s.trim_matches(is_py_space)
}

/// Python `str.splitlines()` (no keepends).
pub fn py_splitlines(s: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut start = 0;
    let bytes: Vec<(usize, char)> = s.char_indices().collect();
    let mut i = 0;
    while i < bytes.len() {
        let (pos, c) = bytes[i];
        let is_break = matches!(
            c,
            '\n' | '\r' | '\u{0b}' | '\u{0c}' | '\u{1c}' | '\u{1d}' | '\u{1e}' | '\u{85}' | '\u{2028}' | '\u{2029}'
        );
        if is_break {
            out.push(&s[start..pos]);
            let mut next = pos + c.len_utf8();
            if c == '\r' && i + 1 < bytes.len() && bytes[i + 1].1 == '\n' {
                next += 1;
                i += 1;
            }
            start = next;
        }
        i += 1;
    }
    if start < s.len() {
        out.push(&s[start..]);
    }
    out
}

/// Universal-newline translation applied by Python text-mode reads.
pub fn universal_newlines(s: &str) -> String {
    if !s.contains('\r') {
        return s.to_string();
    }
    s.replace("\r\n", "\n").replace('\r', "\n")
}

/// Number of code points (Python `len(str)`).
pub fn py_len(s: &str) -> usize {
    s.chars().count()
}

/// `s[:n]` by code points.
pub fn py_prefix(s: &str, n: usize) -> &str {
    match s.char_indices().nth(n) {
        Some((i, _)) => &s[..i],
        None => s,
    }
}

#[cfg(test)]
mod str_tests {
    use super::*;
    #[test]
    fn splitlines() {
        assert_eq!(py_splitlines("a\r\nb\rc\n"), vec!["a", "b", "c"]);
        assert_eq!(py_splitlines(""), Vec::<&str>::new());
        assert_eq!(py_splitlines("a\n\nb"), vec!["a", "", "b"]);
        assert_eq!(py_strip("  x \u{3000}"), "x");
    }
}

/// Python `str.split()` (no arguments): whitespace runs, no empty items.
pub fn py_split(s: &str) -> Vec<&str> {
    s.split(is_py_space).filter(|t| !t.is_empty()).collect()
}

/// Python `str.rstrip()`.
pub fn py_rstrip(s: &str) -> &str {
    s.trim_end_matches(is_py_space)
}
