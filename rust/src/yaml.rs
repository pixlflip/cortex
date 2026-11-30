//! PyYAML-compatible YAML handling.
//!
//! Notes carry YAML frontmatter that Cortex reads and rewrites. The Python
//! service used `yaml.safe_load` (YAML 1.1 implicit typing: `yes` is a bool,
//! `2024-01-01` is a date, `0o7`-style octals, sexagesimals...) and
//! `yaml.safe_dump(sort_keys=False)`. A rewritten note must come out byte for
//! byte as Python would have written it, so this module ports PyYAML's
//! resolver, constructor and emitter rules instead of using a YAML 1.2 library
//! end to end. Parsing (tokens and events) is delegated to yaml-rust2.

use std::fmt;

use regex::Regex;
use once_cell::sync::Lazy;
use yaml_rust2::parser::{Event, MarkedEventReceiver, Parser, Tag};
use yaml_rust2::scanner::{Marker, TScalarStyle};

/// A loaded YAML value (the Python object `safe_load` would build).
#[derive(Clone, Debug)]
pub enum Yaml {
    Null,
    Bool(bool),
    Int(i128),
    Float(f64),
    Str(String),
    /// `datetime.date`
    Date(i32, u32, u32),
    /// `datetime.datetime`; the string is Python's `isoformat()`.
    DateTime(String),
    Seq(Vec<Yaml>),
    Map(Vec<(Yaml, Yaml)>),
}

impl PartialEq for Yaml {
    /// Python equality, as used for dict keys (`1 == 1.0 == True`).
    fn eq(&self, other: &Yaml) -> bool {
        use Yaml::*;
        match (self.numeric(), other.numeric()) {
            (Some(a), Some(b)) => return a == b,
            (Some(_), None) | (None, Some(_)) => return false,
            _ => {}
        }
        match (self, other) {
            (Null, Null) => true,
            (Str(a), Str(b)) => a == b,
            (Date(a, b, c), Date(x, y, z)) => (a, b, c) == (x, y, z),
            (DateTime(a), DateTime(b)) => a == b,
            (Seq(a), Seq(b)) => a == b,
            (Map(a), Map(b)) => a == b,
            _ => false,
        }
    }
}

impl Yaml {
    fn numeric(&self) -> Option<f64> {
        match self {
            Yaml::Bool(b) => Some(if *b { 1.0 } else { 0.0 }),
            Yaml::Int(i) => Some(*i as f64),
            Yaml::Float(f) => Some(*f),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Yaml::Str(s) => Some(s),
            _ => None,
        }
    }

    pub fn as_map(&self) -> Option<&Vec<(Yaml, Yaml)>> {
        match self {
            Yaml::Map(m) => Some(m),
            _ => None,
        }
    }

    pub fn is_null(&self) -> bool {
        matches!(self, Yaml::Null)
    }

    /// Look up a string key in a mapping.
    pub fn get(&self, key: &str) -> Option<&Yaml> {
        match self {
            Yaml::Map(m) => m.iter().find(|(k, _)| k.as_str() == Some(key)).map(|(_, v)| v),
            _ => None,
        }
    }

    /// Python truthiness.
    pub fn truthy(&self) -> bool {
        match self {
            Yaml::Null => false,
            Yaml::Bool(b) => *b,
            Yaml::Int(i) => *i != 0,
            Yaml::Float(f) => *f != 0.0,
            Yaml::Str(s) => !s.is_empty(),
            Yaml::Seq(s) => !s.is_empty(),
            Yaml::Map(m) => !m.is_empty(),
            _ => true,
        }
    }

    /// Python `type(x).__name__`, used in a few error messages.
    pub fn type_name(&self) -> &'static str {
        match self {
            Yaml::Null => "NoneType",
            Yaml::Bool(_) => "bool",
            Yaml::Int(_) => "int",
            Yaml::Float(_) => "float",
            Yaml::Str(_) => "str",
            Yaml::Date(..) => "date",
            Yaml::DateTime(_) => "datetime",
            Yaml::Seq(_) => "list",
            Yaml::Map(_) => "dict",
        }
    }

    /// `str(x)` for scalars (used where Python stringified a key or value).
    pub fn py_str(&self) -> String {
        match self {
            Yaml::Null => "None".into(),
            Yaml::Bool(b) => if *b { "True".into() } else { "False".into() },
            Yaml::Int(i) => i.to_string(),
            Yaml::Float(f) => crate::pyfmt::float_repr(*f),
            Yaml::Str(s) => s.clone(),
            Yaml::Date(y, m, d) => format!("{:04}-{:02}-{:02}", y, m, d),
            Yaml::DateTime(s) => s.replacen('T', " ", 1),
            other => format!("{:?}", other),
        }
    }

    /// Convert to JSON the way `cortex.serialization.normalize_json` +
    /// `json.dumps` would (dates become ISO strings, non-str keys are
    /// stringified like Python's encoder does).
    pub fn to_json(&self) -> serde_json::Value {
        use serde_json::Value as J;
        match self {
            Yaml::Null => J::Null,
            Yaml::Bool(b) => J::Bool(*b),
            Yaml::Int(i) => {
                if let Ok(v) = i64::try_from(*i) {
                    J::from(v)
                } else {
                    J::from(*i as f64)
                }
            }
            Yaml::Float(f) => serde_json::Number::from_f64(*f).map(J::Number).unwrap_or(J::Null),
            Yaml::Str(s) => J::String(s.clone()),
            Yaml::Date(y, m, d) => J::String(format!("{:04}-{:02}-{:02}", y, m, d)),
            Yaml::DateTime(s) => J::String(s.clone()),
            Yaml::Seq(items) => J::Array(items.iter().map(|v| v.to_json()).collect()),
            Yaml::Map(entries) => {
                let mut map = serde_json::Map::new();
                for (k, v) in entries {
                    let key = match k {
                        Yaml::Str(s) => s.clone(),
                        Yaml::Bool(b) => if *b { "true".into() } else { "false".into() },
                        Yaml::Null => "null".into(),
                        Yaml::Int(i) => i.to_string(),
                        Yaml::Float(f) => crate::pyfmt::float_repr(*f),
                        other => other.py_str(),
                    };
                    map.insert(key, v.to_json());
                }
                J::Object(map)
            }
        }
    }

    /// Build a YAML value from JSON (tool arguments that become frontmatter).
    pub fn from_json(v: &serde_json::Value) -> Yaml {
        use serde_json::Value as J;
        match v {
            J::Null => Yaml::Null,
            J::Bool(b) => Yaml::Bool(*b),
            J::Number(n) => {
                if let Some(i) = n.as_i64() {
                    Yaml::Int(i as i128)
                } else if let Some(u) = n.as_u64() {
                    Yaml::Int(u as i128)
                } else {
                    Yaml::Float(n.as_f64().unwrap_or(0.0))
                }
            }
            J::String(s) => Yaml::Str(s.clone()),
            J::Array(a) => Yaml::Seq(a.iter().map(Yaml::from_json).collect()),
            J::Object(m) => Yaml::Map(
                m.iter().map(|(k, v)| (Yaml::Str(k.clone()), Yaml::from_json(v))).collect(),
            ),
        }
    }
}

/// Insert with Python dict semantics: an existing key keeps its position.
pub fn map_set(map: &mut Vec<(Yaml, Yaml)>, key: Yaml, value: Yaml) {
    if let Some(slot) = map.iter_mut().find(|(k, _)| *k == key) {
        slot.1 = value;
    } else {
        map.push((key, value));
    }
}

#[derive(Debug, Clone)]
pub struct YamlError {
    pub message: String,
    pub kind: YamlErrorKind,
}

/// Which Python exception PyYAML (or Cortex's unique loader) would raise.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum YamlErrorKind {
    /// `yaml.YAMLError` (scanner/parser/constructor errors).
    Yaml,
    /// A plain `ValueError` raised by a constructor (e.g. an impossible date).
    Value,
    /// `_UniqueLoader`: a repeated mapping key.
    Duplicate,
    /// `_UniqueLoader`: an unhashable mapping key.
    Unhashable,
}

impl fmt::Display for YamlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for YamlError {}

fn err(msg: impl Into<String>) -> YamlError {
    YamlError { message: msg.into(), kind: YamlErrorKind::Yaml }
}

fn verr(msg: impl Into<String>) -> YamlError {
    YamlError { message: msg.into(), kind: YamlErrorKind::Value }
}

// ---------------------------------------------------------------------------
// Resolver (PyYAML's YAML 1.1 implicit resolvers)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Null,
    Bool,
    Int,
    Float,
    Timestamp,
    Merge,
    Value,
    Str,
}

static BOOL_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"^(?:yes|Yes|YES|no|No|NO|true|True|TRUE|false|False|FALSE|on|On|ON|off|Off|OFF)\n?$")
        .unwrap()
});
static FLOAT_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(
        r"^(?:[-+]?(?:[0-9][0-9_]*)\.[0-9_]*(?:[eE][-+][0-9]+)?|\.[0-9][0-9_]*(?:[eE][-+][0-9]+)?|[-+]?[0-9][0-9_]*(?::[0-5]?[0-9])+\.[0-9_]*|[-+]?\.(?:inf|Inf|INF)|\.(?:nan|NaN|NAN))\n?$",
    )
    .unwrap()
});
static INT_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(
        r"^(?:[-+]?0b[0-1_]+|[-+]?0[0-7_]+|[-+]?(?:0|[1-9][0-9_]*)|[-+]?0x[0-9a-fA-F_]+|[-+]?[1-9][0-9_]*(?::[0-5]?[0-9])+)\n?$",
    )
    .unwrap()
});
static NULL_RE: Lazy<Regex> = Lazy::new(|| Regex::new(r"^(?:~|null|Null|NULL|)\n?$").unwrap());
static TIMESTAMP_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(
        r"^(?:[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]|[0-9][0-9][0-9][0-9]-[0-9][0-9]?-[0-9][0-9]?(?:[Tt]|[ \t]+)[0-9][0-9]?:[0-9][0-9]:[0-9][0-9](?:\.[0-9]*)?(?:[ \t]*(?:Z|[-+][0-9][0-9]?(?::[0-9][0-9])?))?)\n?$",
    )
    .unwrap()
});
static TIMESTAMP_PARTS: Lazy<Regex> = Lazy::new(|| {
    Regex::new(
        r"^(?P<year>[0-9][0-9][0-9][0-9])-(?P<month>[0-9][0-9]?)-(?P<day>[0-9][0-9]?)(?:(?:[Tt]|[ \t]+)(?P<hour>[0-9][0-9]?):(?P<minute>[0-9][0-9]):(?P<second>[0-9][0-9])(?:\.(?P<fraction>[0-9]*))?(?:[ \t]*(?P<tz>Z|(?P<tz_sign>[-+])(?P<tz_hour>[0-9][0-9]?)(?::(?P<tz_minute>[0-9][0-9]))?))?)?$",
    )
    .unwrap()
});

/// The tag PyYAML would resolve a *plain* scalar to.
pub fn resolve_plain(value: &str) -> Kind {
    let first = value.chars().next();
    match first {
        None => return Kind::Null,
        Some(c) => {
            if "yYnNtTfFoO".contains(c) && BOOL_RE.is_match(value) {
                return Kind::Bool;
            }
            if "-+0123456789.".contains(c) && FLOAT_RE.is_match(value) {
                return Kind::Float;
            }
            if "-+0123456789".contains(c) && INT_RE.is_match(value) {
                return Kind::Int;
            }
            if c == '<' && (value == "<<" || value == "<<\n") {
                return Kind::Merge;
            }
            if "~nN".contains(c) && NULL_RE.is_match(value) {
                return Kind::Null;
            }
            if c.is_ascii_digit() && TIMESTAMP_RE.is_match(value) {
                return Kind::Timestamp;
            }
            if c == '=' && (value == "=" || value == "=\n") {
                return Kind::Value;
            }
        }
    }
    Kind::Str
}

fn construct_int(value: &str) -> Result<Yaml, YamlError> {
    let mut v: String = value.replace('_', "");
    let mut sign: i128 = 1;
    if v.starts_with('-') {
        sign = -1;
    }
    if v.starts_with('-') || v.starts_with('+') {
        v.remove(0);
    }
    let bad = || verr(format!("invalid literal for int(): {:?}", value));
    let n = if v == "0" {
        0
    } else if let Some(rest) = v.strip_prefix("0b") {
        i128::from_str_radix(rest, 2).map_err(|_| bad())?
    } else if let Some(rest) = v.strip_prefix("0x") {
        i128::from_str_radix(rest, 16).map_err(|_| bad())?
    } else if v.starts_with('0') {
        i128::from_str_radix(&v[1..], 8).map_err(|_| bad())?
    } else if v.contains(':') {
        let mut digits: Vec<i128> = v.split(':').map(|p| p.parse().unwrap_or(0)).collect();
        digits.reverse();
        let mut base = 1;
        let mut total = 0;
        for d in digits {
            total += d * base;
            base *= 60;
        }
        total
    } else {
        v.parse::<i128>().map_err(|_| bad())?
    };
    Ok(Yaml::Int(sign * n))
}

fn construct_float(value: &str) -> Yaml {
    let mut v = value.replace('_', "").to_lowercase();
    let mut sign = 1.0;
    if v.starts_with('-') {
        sign = -1.0;
    }
    if v.starts_with('-') || v.starts_with('+') {
        v.remove(0);
    }
    if v == ".inf" {
        return Yaml::Float(sign * f64::INFINITY);
    }
    if v == ".nan" {
        return Yaml::Float(f64::NAN);
    }
    if v.contains(':') {
        let mut digits: Vec<f64> = v.split(':').map(|p| p.parse().unwrap_or(0.0)).collect();
        digits.reverse();
        let mut base = 1.0;
        let mut total = 0.0;
        for d in digits {
            total += d * base;
            base *= 60.0;
        }
        return Yaml::Float(sign * total);
    }
    // Python's float() accepts "1." and ".5"; Rust's parser does too.
    Yaml::Float(sign * v.parse::<f64>().unwrap_or(0.0))
}

fn days_in_month(y: i32, m: u32) -> u32 {
    match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if (y % 4 == 0 && y % 100 != 0) || y % 400 == 0 {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

fn construct_timestamp(value: &str) -> Result<Yaml, YamlError> {
    let caps = TIMESTAMP_PARTS
        .captures(value.trim_end_matches('\n'))
        .ok_or_else(|| err(format!("invalid timestamp {:?}", value)))?;
    let year: i32 = caps["year"].parse().unwrap();
    let month: u32 = caps["month"].parse().unwrap();
    let day: u32 = caps["day"].parse().unwrap();
    if !(1..=12).contains(&month) {
        return Err(verr("month must be in 1..12"));
    }
    if day < 1 || day > days_in_month(year, month) {
        return Err(verr("day is out of range for month"));
    }
    if year < 1 {
        return Err(verr(format!("year {} is out of range", year)));
    }
    let Some(hour) = caps.name("hour") else {
        return Ok(Yaml::Date(year, month, day));
    };
    let hour: u32 = hour.as_str().parse().unwrap();
    let minute: u32 = caps["minute"].parse().unwrap();
    let second: u32 = caps["second"].parse().unwrap();
    if hour > 23 {
        return Err(verr("hour must be in 0..23"));
    }
    if minute > 59 {
        return Err(verr("minute must be in 0..59"));
    }
    if second > 59 {
        return Err(verr("second must be in 0..59"));
    }
    let mut fraction: u32 = 0;
    if let Some(f) = caps.name("fraction") {
        let mut f = f.as_str()[..f.as_str().len().min(6)].to_string();
        while f.len() < 6 {
            f.push('0');
        }
        fraction = f.parse().unwrap_or(0);
    }
    let mut iso = format!("{:04}-{:02}-{:02}T{:02}:{:02}:{:02}", year, month, day, hour, minute, second);
    if fraction != 0 {
        iso.push_str(&format!(".{:06}", fraction));
    }
    if let Some(sign) = caps.name("tz_sign") {
        let th: i32 = caps["tz_hour"].parse().unwrap();
        let tm: i32 = caps.name("tz_minute").map(|m| m.as_str().parse().unwrap()).unwrap_or(0);
        let total = th * 60 + tm;
        if total >= 24 * 60 {
            return Err(verr("offset must be a timedelta strictly between -timedelta(hours=24) and timedelta(hours=24)."));
        }
        if total == 0 {
            iso.push_str("+00:00");
        } else {
            iso.push_str(&format!("{}{:02}:{:02}", sign.as_str(), total / 60, total % 60));
        }
    } else if caps.name("tz").is_some() {
        iso.push_str("+00:00");
    }
    Ok(Yaml::DateTime(iso))
}

fn construct_plain(value: &str) -> Result<Yaml, YamlError> {
    Ok(match resolve_plain(value) {
        Kind::Null => Yaml::Null,
        Kind::Bool => Yaml::Bool(matches!(value.to_lowercase().as_str(), "yes" | "true" | "on")),
        Kind::Int => construct_int(value)?,
        Kind::Float => construct_float(value),
        Kind::Timestamp => construct_timestamp(value)?,
        Kind::Merge => Yaml::Str("<<".into()),
        Kind::Value => {
            return Err(err(
                "could not determine a constructor for the tag 'tag:yaml.org,2002:value'",
            ))
        }
        Kind::Str => Yaml::Str(value.to_string()),
    })
}

fn construct_tagged(value: &str, tag: &Tag) -> Result<Yaml, YamlError> {
    if tag.handle == "tag:yaml.org,2002:" {
        return match tag.suffix.as_str() {
            "str" => Ok(Yaml::Str(value.to_string())),
            "null" => Ok(Yaml::Null),
            "bool" => match value.to_lowercase().as_str() {
                "yes" | "true" | "on" => Ok(Yaml::Bool(true)),
                "no" | "false" | "off" => Ok(Yaml::Bool(false)),
                _ => Err(err(format!("invalid bool {:?}", value))),
            },
            "int" => construct_int(value),
            "float" => Ok(construct_float(value)),
            "timestamp" => construct_timestamp(value),
            "binary" => Ok(Yaml::Str(value.to_string())),
            other => Err(err(format!(
                "could not determine a constructor for the tag 'tag:yaml.org,2002:{}'",
                other
            ))),
        };
    }
    Err(err(format!(
        "could not determine a constructor for the tag '{}{}'",
        tag.handle, tag.suffix
    )))
}

// ---------------------------------------------------------------------------
// Loader
// ---------------------------------------------------------------------------

enum Frame {
    Seq(Vec<Yaml>, usize),
    /// entries, anchor, pending key, merge sources, pending key is a plain `<<`
    Map(Vec<(Yaml, Yaml)>, usize, Option<Yaml>, Vec<Yaml>, bool),
}

struct Builder {
    stack: Vec<Frame>,
    docs: Vec<Yaml>,
    anchors: std::collections::HashMap<usize, Yaml>,
    error: Option<YamlError>,
    unique_keys: bool,
}

impl Builder {
    fn push_value(&mut self, value: Yaml, anchor: usize) {
        if anchor > 0 {
            self.anchors.insert(anchor, value.clone());
        }
        match self.stack.last_mut() {
            None => self.docs.push(value),
            Some(Frame::Seq(items, _)) => items.push(value),
            Some(Frame::Map(entries, _, pending, merges, is_merge)) => match pending.take() {
                None => {
                    *pending = Some(value);
                }
                Some(key) => {
                    if *is_merge {
                        *is_merge = false;
                        merges.push(value);
                        return;
                    }
                    if matches!(key, Yaml::Seq(_) | Yaml::Map(_)) {
                        let unique = self.unique_keys;
                        self.error.get_or_insert_with(|| {
                            let mut e = err("while constructing a mapping\nfound unhashable key");
                            if unique {
                                e = YamlError { message: "invalid frontmatter key".into(), kind: YamlErrorKind::Unhashable };
                            }
                            e
                        });
                        return;
                    }
                    if self.unique_keys && entries.iter().any(|(k, _)| *k == key) {
                        self.error.get_or_insert_with(|| {
                            YamlError { message: "duplicate frontmatter key".into(), kind: YamlErrorKind::Duplicate }
                        });
                        return;
                    }
                    map_set(entries, key, value);
                }
            },
        }
    }

}

impl MarkedEventReceiver for Builder {
    fn on_event(&mut self, ev: Event, _mark: Marker) {
        if self.error.is_some() {
            return;
        }
        match ev {
            Event::Scalar(value, style, anchor, tag) => {
                let result = if let Some(tag) = tag {
                    construct_tagged(&value, &tag)
                } else if style == TScalarStyle::Plain {
                    if resolve_plain(&value) == Kind::Merge {
                        if let Some(Frame::Map(_, _, None, _, is_merge)) = self.stack.last_mut() {
                            *is_merge = true;
                        }
                    }
                    construct_plain(&value)
                } else {
                    Ok(Yaml::Str(value))
                };
                match result {
                    Ok(v) => self.push_value(v, anchor),
                    Err(e) => self.error = Some(e),
                }
            }
            Event::SequenceStart(anchor, _tag) => self.stack.push(Frame::Seq(Vec::new(), anchor)),
            Event::SequenceEnd => {
                if let Some(Frame::Seq(items, anchor)) = self.stack.pop() {
                    self.push_value(Yaml::Seq(items), anchor);
                }
            }
            Event::MappingStart(anchor, _tag) => {
                self.stack.push(Frame::Map(Vec::new(), anchor, None, Vec::new(), false))
            }
            Event::MappingEnd => {
                if let Some(Frame::Map(entries, anchor, _, merges, _)) = self.stack.pop() {
                    let value = if merges.is_empty() {
                        Yaml::Map(entries)
                    } else {
                        let mut merged: Vec<(Yaml, Yaml)> = Vec::new();
                        for m in merges {
                            match m {
                                Yaml::Map(e) => {
                                    for (k, v) in e {
                                        map_set(&mut merged, k, v);
                                    }
                                }
                                Yaml::Seq(items) => {
                                    // Later maps in the list have lower priority.
                                    for item in items.into_iter().rev() {
                                        if let Yaml::Map(e) = item {
                                            for (k, v) in e {
                                                map_set(&mut merged, k, v);
                                            }
                                        } else {
                                            self.error = Some(err(
                                                "while constructing a mapping\nexpected a mapping for merging",
                                            ));
                                        }
                                    }
                                }
                                _ => {
                                    self.error = Some(err(
                                        "while constructing a mapping\nexpected a mapping or list of mappings for merging",
                                    ))
                                }
                            }
                        }
                        for (k, v) in entries {
                            map_set(&mut merged, k, v);
                        }
                        Yaml::Map(merged)
                    };
                    self.push_value(value, anchor);
                }
            }
            Event::Alias(id) => match self.anchors.get(&id).cloned() {
                Some(v) => self.push_value(v, 0),
                None => self.error = Some(err("found undefined alias")),
            },
            Event::DocumentEnd => {
                // An empty document (no root node) loads as None.
            }
            _ => {}
        }
    }
}

fn load_impl(text: &str, unique_keys: bool) -> Result<Yaml, YamlError> {
    let mut builder = Builder {
        stack: Vec::new(),
        docs: Vec::new(),
        anchors: Default::default(),
        error: None,
        unique_keys,
    };
    let mut parser = Parser::new_from_str(text);
    parser
        .load(&mut builder, true)
        .map_err(|e| err(e.to_string()))?;
    if let Some(e) = builder.error {
        return Err(e);
    }
    match builder.docs.len() {
        0 => Ok(Yaml::Null),
        1 => Ok(builder.docs.pop().unwrap()),
        _ => Err(err(
            "expected a single document in the stream\nbut found another document",
        )),
    }
}

/// `yaml.safe_load(text)`.
pub fn safe_load(text: &str) -> Result<Yaml, YamlError> {
    load_impl(text, false)
}

/// Like `safe_load` but a mapping with a repeated key is an error (Cortex's
/// `_UniqueLoader` for lifecycle metadata).
pub fn load_unique(text: &str) -> Result<Yaml, YamlError> {
    load_impl(text, true)
}

// ---------------------------------------------------------------------------
// Emitter (PyYAML's `safe_dump(default_flow_style=False, sort_keys=False)`)
// ---------------------------------------------------------------------------

struct Analysis {
    empty: bool,
    multiline: bool,
    allow_flow_plain: bool,
    allow_block_plain: bool,
    allow_single_quoted: bool,
}

fn is_ws_or_end(c: Option<char>) -> bool {
    matches!(c, None | Some('\0' | ' ' | '\t' | '\r' | '\n' | '\u{85}' | '\u{2028}' | '\u{2029}'))
}

fn is_break(c: char) -> bool {
    matches!(c, '\n' | '\u{85}' | '\u{2028}' | '\u{2029}')
}

fn analyze_scalar(scalar: &[char], allow_unicode: bool) -> Analysis {
    if scalar.is_empty() {
        return Analysis {
            empty: true,
            multiline: false,
            allow_flow_plain: false,
            allow_block_plain: true,
            allow_single_quoted: true,
        };
    }
    let mut block_indicators = false;
    let mut flow_indicators = false;
    let mut line_breaks = false;
    let mut special_characters = false;
    let mut leading_space = false;
    let mut leading_break = false;
    let mut trailing_space = false;
    let mut trailing_break = false;
    let mut break_space = false;
    let mut space_break = false;

    let s: String = scalar.iter().collect();
    if s.starts_with("---") || s.starts_with("...") {
        block_indicators = true;
        flow_indicators = true;
    }
    let mut preceded_by_whitespace = true;
    let mut followed_by_whitespace = scalar.len() == 1 || is_ws_or_end(scalar.get(1).copied());
    let mut previous_space = false;
    let mut previous_break = false;
    let n = scalar.len();
    let mut index = 0;
    while index < n {
        let ch = scalar[index];
        if index == 0 {
            if "#,[]{}&*!|>'\"%@`".contains(ch) {
                flow_indicators = true;
                block_indicators = true;
            }
            if ch == '?' || ch == ':' {
                flow_indicators = true;
                if followed_by_whitespace {
                    block_indicators = true;
                }
            }
            if ch == '-' && followed_by_whitespace {
                flow_indicators = true;
                block_indicators = true;
            }
        } else {
            if ",?[]{}".contains(ch) {
                flow_indicators = true;
            }
            if ch == ':' {
                flow_indicators = true;
                if followed_by_whitespace {
                    block_indicators = true;
                }
            }
            if ch == '#' && preceded_by_whitespace {
                flow_indicators = true;
                block_indicators = true;
            }
        }
        if is_break(ch) {
            line_breaks = true;
        }
        if !(ch == '\n' || ('\x20'..='\x7e').contains(&ch)) {
            let cp = ch as u32;
            if (ch == '\u{85}'
                || (0xa0..=0xd7ff).contains(&cp)
                || (0xe000..=0xfffd).contains(&cp)
                || (0x10000..0x10ffff).contains(&cp))
                && ch != '\u{feff}'
            {
                if !allow_unicode {
                    special_characters = true;
                }
            } else {
                special_characters = true;
            }
        }
        if ch == ' ' {
            if index == 0 {
                leading_space = true;
            }
            if index == n - 1 {
                trailing_space = true;
            }
            if previous_break {
                break_space = true;
            }
            previous_space = true;
            previous_break = false;
        } else if is_break(ch) {
            if index == 0 {
                leading_break = true;
            }
            if index == n - 1 {
                trailing_break = true;
            }
            if previous_space {
                space_break = true;
            }
            previous_space = false;
            previous_break = true;
        } else {
            previous_space = false;
            previous_break = false;
        }
        index += 1;
        preceded_by_whitespace = is_ws_or_end(Some(ch));
        followed_by_whitespace = index + 1 >= n || is_ws_or_end(scalar.get(index + 1).copied());
    }
    let mut allow_flow_plain = true;
    let mut allow_block_plain = true;
    let mut allow_single_quoted = true;
    if leading_space || leading_break || trailing_space || trailing_break {
        allow_flow_plain = false;
        allow_block_plain = false;
    }
    if break_space {
        allow_flow_plain = false;
        allow_block_plain = false;
        allow_single_quoted = false;
    }
    if space_break || special_characters {
        allow_flow_plain = false;
        allow_block_plain = false;
        allow_single_quoted = false;
    }
    if line_breaks {
        allow_flow_plain = false;
        allow_block_plain = false;
    }
    if flow_indicators {
        allow_flow_plain = false;
    }
    if block_indicators {
        allow_block_plain = false;
    }
    Analysis {
        empty: false,
        multiline: line_breaks,
        allow_flow_plain,
        allow_block_plain,
        allow_single_quoted,
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Style {
    Plain,
    Single,
    Double,
}

struct Emitter {
    out: String,
    allow_unicode: bool,
    indent: Option<usize>,
    indents: Vec<Option<usize>>,
    flow_level: usize,
    column: usize,
    whitespace: bool,
    indention: bool,
    best_width: usize,
    best_indent: usize,
}

impl Emitter {
    fn new(allow_unicode: bool) -> Self {
        Emitter {
            out: String::new(),
            allow_unicode,
            indent: None,
            indents: Vec::new(),
            flow_level: 0,
            column: 0,
            whitespace: true,
            indention: true,
            best_width: 80,
            best_indent: 2,
        }
    }

    fn write(&mut self, data: &str) {
        self.column += data.chars().count();
        self.out.push_str(data);
    }

    fn write_indicator(&mut self, indicator: &str, need_whitespace: bool, whitespace: bool, indention: bool) {
        let data = if self.whitespace || !need_whitespace {
            indicator.to_string()
        } else {
            format!(" {}", indicator)
        };
        self.whitespace = whitespace;
        self.indention = self.indention && indention;
        self.write(&data);
    }

    fn write_indent(&mut self) {
        let indent = self.indent.unwrap_or(0);
        if !self.indention || self.column > indent || (self.column == indent && !self.whitespace) {
            self.write_line_break(None);
        }
        if self.column < indent {
            self.whitespace = true;
            let pad = " ".repeat(indent - self.column);
            self.out.push_str(&pad);
            self.column = indent;
        }
    }

    fn write_line_break(&mut self, data: Option<char>) {
        self.whitespace = true;
        self.indention = true;
        self.column = 0;
        match data {
            None => self.out.push('\n'),
            Some(c) => self.out.push(c),
        }
    }

    fn increase_indent(&mut self, flow: bool, indentless: bool) {
        self.indents.push(self.indent);
        match self.indent {
            None => self.indent = Some(if flow { self.best_indent } else { 0 }),
            Some(i) => {
                if !indentless {
                    self.indent = Some(i + self.best_indent);
                }
            }
        }
    }

    fn pop_indent(&mut self) {
        self.indent = self.indents.pop().unwrap_or(None);
    }

    fn write_plain(&mut self, text: &[char], split: bool) {
        if text.is_empty() {
            return;
        }
        if !self.whitespace {
            self.write(" ");
        }
        self.whitespace = false;
        self.indention = false;
        let mut spaces = false;
        let mut breaks = false;
        let (mut start, mut end) = (0usize, 0usize);
        while end <= text.len() {
            let ch = text.get(end).copied();
            if spaces {
                if ch != Some(' ') {
                    if start + 1 == end && self.column > self.best_width && split {
                        self.write_indent();
                        self.whitespace = false;
                        self.indention = false;
                    } else {
                        let data: String = text[start..end].iter().collect();
                        self.write(&data);
                    }
                    start = end;
                }
            } else if breaks {
                if !ch.map(is_break).unwrap_or(false) {
                    if text[start] == '\n' {
                        self.write_line_break(None);
                    }
                    for br in text[start..end].to_vec() {
                        if br == '\n' {
                            self.write_line_break(None);
                        } else {
                            self.write_line_break(Some(br));
                        }
                    }
                    self.write_indent();
                    self.whitespace = false;
                    self.indention = false;
                    start = end;
                }
            } else if ch.is_none() || ch == Some(' ') || ch.map(is_break).unwrap_or(false) {
                let data: String = text[start..end].iter().collect();
                self.write(&data);
                start = end;
            }
            if let Some(c) = ch {
                spaces = c == ' ';
                breaks = is_break(c);
            }
            end += 1;
        }
    }

    fn write_single_quoted(&mut self, text: &[char], split: bool) {
        self.write_indicator("'", true, false, false);
        let mut spaces = false;
        let mut breaks = false;
        let (mut start, mut end) = (0usize, 0usize);
        while end <= text.len() {
            let ch = text.get(end).copied();
            if spaces {
                if ch != Some(' ') {
                    if start + 1 == end
                        && self.column > self.best_width
                        && split
                        && start != 0
                        && end != text.len()
                    {
                        self.write_indent();
                    } else {
                        let data: String = text[start..end].iter().collect();
                        self.write(&data);
                    }
                    start = end;
                }
            } else if breaks {
                if !ch.map(is_break).unwrap_or(false) {
                    if text[start] == '\n' {
                        self.write_line_break(None);
                    }
                    for br in text[start..end].to_vec() {
                        if br == '\n' {
                            self.write_line_break(None);
                        } else {
                            self.write_line_break(Some(br));
                        }
                    }
                    self.write_indent();
                    start = end;
                }
            } else if ch.is_none()
                || ch == Some(' ')
                || ch == Some('\'')
                || ch.map(is_break).unwrap_or(false)
            {
                if start < end {
                    let data: String = text[start..end].iter().collect();
                    self.write(&data);
                    start = end;
                }
            }
            if ch == Some('\'') {
                self.write("''");
                start = end + 1;
            }
            if let Some(c) = ch {
                spaces = c == ' ';
                breaks = is_break(c);
            }
            end += 1;
        }
        self.write_indicator("'", false, false, false);
    }

    fn write_double_quoted(&mut self, text: &[char], split: bool) {
        self.write_indicator("\"", true, false, false);
        let (mut start, mut end) = (0usize, 0usize);
        while end <= text.len() {
            let ch = text.get(end).copied();
            let needs_escape = match ch {
                None => true,
                Some(c) => {
                    let cp = c as u32;
                    matches!(c, '"' | '\\' | '\u{85}' | '\u{2028}' | '\u{2029}' | '\u{feff}')
                        || !(('\x20'..='\x7e').contains(&c)
                            || (self.allow_unicode
                                && ((0xa0..=0xd7ff).contains(&cp) || (0xe000..=0xfffd).contains(&cp))))
                }
            };
            if needs_escape {
                if start < end {
                    let data: String = text[start..end].iter().collect();
                    self.write(&data);
                    start = end;
                }
                if let Some(c) = ch {
                    let data = match c {
                        '\0' => "\\0".to_string(),
                        '\x07' => "\\a".to_string(),
                        '\x08' => "\\b".to_string(),
                        '\x09' => "\\t".to_string(),
                        '\x0a' => "\\n".to_string(),
                        '\x0b' => "\\v".to_string(),
                        '\x0c' => "\\f".to_string(),
                        '\x0d' => "\\r".to_string(),
                        '\x1b' => "\\e".to_string(),
                        '"' => "\\\"".to_string(),
                        '\\' => "\\\\".to_string(),
                        '\u{85}' => "\\N".to_string(),
                        '\u{a0}' => "\\_".to_string(),
                        '\u{2028}' => "\\L".to_string(),
                        '\u{2029}' => "\\P".to_string(),
                        c if (c as u32) <= 0xff => format!("\\x{:02X}", c as u32),
                        c if (c as u32) <= 0xffff => format!("\\u{:04X}", c as u32),
                        c => format!("\\U{:08X}", c as u32),
                    };
                    self.write(&data);
                    start = end + 1;
                }
            }
            if end > 0
                && end + 1 < text.len()
                && (ch == Some(' ') || start >= end)
                && self.column + (end.saturating_sub(start)) > self.best_width
                && split
            {
                let mut data: String = if start < end { text[start..end].iter().collect() } else { String::new() };
                data.push('\\');
                if start < end {
                    start = end;
                }
                self.write(&data);
                self.write_indent();
                self.whitespace = false;
                self.indention = false;
                if text.get(start) == Some(&' ') {
                    self.write("\\");
                }
            }
            end += 1;
        }
        self.write_indicator("\"", false, false, false);
    }

    /// Emit a scalar node; `implicit_plain` is whether a plain rendering
    /// resolves back to the scalar's own type.
    fn emit_scalar(&mut self, text: &str, implicit_plain: bool, simple_key: bool) {
        let chars: Vec<char> = text.chars().collect();
        let analysis = analyze_scalar(&chars, self.allow_unicode);
        let mut style = Style::Double;
        let mut chosen = false;
        if implicit_plain
            && !(simple_key && (analysis.empty || analysis.multiline))
            && ((self.flow_level > 0 && analysis.allow_flow_plain)
                || (self.flow_level == 0 && analysis.allow_block_plain))
        {
            style = Style::Plain;
            chosen = true;
        }
        if !chosen && analysis.allow_single_quoted && !(simple_key && analysis.multiline) {
            style = Style::Single;
        }
        self.increase_indent(true, false);
        let split = !simple_key;
        match style {
            Style::Plain => self.write_plain(&chars, split),
            Style::Single => self.write_single_quoted(&chars, split),
            Style::Double => self.write_double_quoted(&chars, split),
        }
        self.pop_indent();
    }

    fn scalar_text(value: &Yaml) -> Option<(String, bool)> {
        Some(match value {
            Yaml::Null => ("null".into(), true),
            Yaml::Bool(b) => ((if *b { "true" } else { "false" }).into(), true),
            Yaml::Int(i) => (i.to_string(), true),
            Yaml::Float(f) => {
                let text = if f.is_nan() {
                    ".nan".to_string()
                } else if f.is_infinite() {
                    if *f > 0.0 { ".inf".into() } else { "-.inf".into() }
                } else {
                    let mut v = crate::pyfmt::float_repr(*f).to_lowercase();
                    if !v.contains('.') && v.contains('e') {
                        v = v.replacen('e', ".0e", 1);
                    }
                    v
                };
                (text, true)
            }
            Yaml::Date(y, m, d) => (format!("{:04}-{:02}-{:02}", y, m, d), true),
            Yaml::DateTime(s) => (s.clone(), true),
            Yaml::Str(s) => {
                let implicit = resolve_plain(s) == Kind::Str;
                (s.clone(), implicit)
            }
            _ => return None,
        })
    }

    fn is_simple_key(value: &Yaml) -> bool {
        match value {
            Yaml::Seq(s) => s.is_empty(),
            Yaml::Map(m) => m.is_empty(),
            other => {
                let (text, _) = Emitter::scalar_text(other).unwrap();
                // PyYAML counts the prepared tag ("!!str", 5 chars) too.
                let len = text.chars().count() + 5;
                len < 128 && !text.is_empty() && !text.chars().any(is_break)
            }
        }
    }

    fn emit_node(&mut self, value: &Yaml, mapping: bool, simple_key: bool) {
        match value {
            Yaml::Seq(items) => {
                if self.flow_level > 0 || items.is_empty() {
                    self.write_indicator("[", true, true, false);
                    self.flow_level += 1;
                    self.increase_indent(true, false);
                    for (i, item) in items.iter().enumerate() {
                        if i > 0 {
                            self.write_indicator(",", false, false, false);
                        }
                        self.emit_node(item, false, false);
                    }
                    self.pop_indent();
                    self.flow_level -= 1;
                    self.write_indicator("]", false, false, false);
                } else {
                    let indentless = mapping && !self.indention;
                    self.increase_indent(false, indentless);
                    for item in items {
                        self.write_indent();
                        self.write_indicator("-", true, false, true);
                        self.emit_node(item, false, false);
                    }
                    self.pop_indent();
                }
            }
            Yaml::Map(entries) => {
                if self.flow_level > 0 || entries.is_empty() {
                    self.write_indicator("{", true, true, false);
                    self.flow_level += 1;
                    self.increase_indent(true, false);
                    for (i, (k, v)) in entries.iter().enumerate() {
                        if i > 0 {
                            self.write_indicator(",", false, false, false);
                        }
                        self.emit_node(k, true, true);
                        self.write_indicator(":", true, false, false);
                        self.emit_node(v, true, false);
                    }
                    self.pop_indent();
                    self.flow_level -= 1;
                    self.write_indicator("}", false, false, false);
                } else {
                    self.increase_indent(false, false);
                    for (k, v) in entries {
                        self.write_indent();
                        if Emitter::is_simple_key(k) {
                            self.emit_node(k, true, true);
                            self.write_indicator(":", false, false, false);
                        } else {
                            self.write_indicator("?", true, false, true);
                            self.emit_node(k, true, false);
                            self.write_indent();
                            self.write_indicator(":", true, false, true);
                        }
                        self.emit_node(v, true, false);
                    }
                    self.pop_indent();
                }
            }
            scalar => {
                let (text, implicit) = Emitter::scalar_text(scalar).unwrap();
                let _ = mapping;
                self.emit_scalar(&text, implicit, simple_key);
            }
        }
    }
}

/// `yaml.safe_dump(value, sort_keys=False, allow_unicode=...)`.
pub fn safe_dump(value: &Yaml, allow_unicode: bool) -> String {
    let mut e = Emitter::new(allow_unicode);
    e.emit_node(value, false, false);
    let open_ended = !matches!(value, Yaml::Seq(s) if !s.is_empty())
        && !matches!(value, Yaml::Map(m) if !m.is_empty());
    // Document end: write_indent() emits the final line break.
    e.write_indent();
    if open_ended {
        // A bare root scalar is followed by an explicit document end marker.
        if let Some((text, implicit)) = Emitter::scalar_text(value) {
            let chars: Vec<char> = text.chars().collect();
            let a = analyze_scalar(&chars, allow_unicode);
            if implicit && a.allow_block_plain && !matches!(value, Yaml::Seq(_) | Yaml::Map(_)) {
                e.out.push_str("...\n");
            }
        }
    }
    e.out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rt(src: &str) -> String {
        safe_dump(&safe_load(src).unwrap(), true)
    }

    #[test]
    fn scalars_resolve_like_pyyaml() {
        assert!(matches!(safe_load("a: yes").unwrap().get("a"), Some(Yaml::Bool(true))));
        assert!(matches!(safe_load("a: 0o7").unwrap().get("a"), Some(Yaml::Str(_))));
        assert!(matches!(safe_load("a: 010").unwrap().get("a"), Some(Yaml::Int(8))));
        assert!(matches!(safe_load("a: 1e5").unwrap().get("a"), Some(Yaml::Str(_))));
        assert!(matches!(safe_load("a: 1.5").unwrap().get("a"), Some(Yaml::Float(_))));
        assert!(matches!(safe_load("a: 2024-01-02").unwrap().get("a"), Some(Yaml::Date(2024, 1, 2))));
        assert!(matches!(safe_load("a:").unwrap().get("a"), Some(Yaml::Null)));
        match safe_load("a: 2024-01-02T03:04:05Z").unwrap().get("a") {
            Some(Yaml::DateTime(s)) => assert_eq!(s, "2024-01-02T03:04:05+00:00"),
            other => panic!("{:?}", other),
        }
    }

    #[test]
    fn dump_matches_pyyaml() {
        assert_eq!(rt("title: Hello\ntags: [a, b]\n"), "title: Hello\ntags:\n- a\n- b\n");
        assert_eq!(rt("a: 'yes'\nb: ''\nc: '123'\n"), "a: 'yes'\nb: ''\nc: '123'\n");
        assert_eq!(rt("a: {}\nb: []\n"), "a: {}\nb: []\n");
        assert_eq!(rt("a:\n  b: 1\n  c: [1, 2]\n"), "a:\n  b: 1\n  c:\n  - 1\n  - 2\n");
        assert_eq!(rt("a: 'x: y'\nb: '#c'\n"), "a: 'x: y'\nb: '#c'\n");
        assert_eq!(rt("a: \"it's\"\n"), "a: it's\n");
        assert_eq!(rt("a: \"tab\\there\"\n"), "a: \"tab\\there\"\n");
        assert_eq!(rt("a: café\n"), "a: café\n");
        assert_eq!(
            safe_dump(&safe_load("a: café\n").unwrap(), false),
            "a: \"caf\\xE9\"\n"
        );
        assert_eq!(rt("a: 1.0\nb: 2024-01-01\n"), "a: 1.0\nb: 2024-01-01\n");
        assert_eq!(rt("- a: 1\n  b: 2\n- - x\n  - y\n"), "- a: 1\n  b: 2\n- - x\n  - y\n");
        assert_eq!(rt("a: \"line1\\nline2\"\n"), "a: 'line1\n\n  line2'\n");
    }

    #[test]
    fn long_plain_folds_at_80() {
        let words = vec!["word"; 30].join(" ");
        let out = safe_dump(&Yaml::Map(vec![(Yaml::Str("d".into()), Yaml::Str(words))]), true);
        let first = out.lines().next().unwrap();
        assert!(first.len() > 80 && first.len() < 90, "{}", out);
        assert!(out.lines().nth(1).unwrap().starts_with("  word"));
    }

    #[test]
    fn unique_keys() {
        assert!(load_unique("a: 1\na: 2\n").is_err());
        assert!(matches!(safe_load("a: 1\na: 2\n").unwrap().get("a"), Some(Yaml::Int(2))));
    }
}
