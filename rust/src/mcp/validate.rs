//! The subset of JSON Schema validation the MCP SDK applied to tool
//! arguments, with `jsonschema`'s best-match error wording.

use serde_json::{Map, Value};

use crate::pyfmt::float_repr;
use crate::vault::py_repr;

/// Python `repr()` of a JSON value.
pub fn py_repr_json(v: &Value) -> String {
    match v {
        Value::Null => "None".into(),
        Value::Bool(b) => if *b { "True".into() } else { "False".into() },
        Value::Number(n) => n.as_i64().map(|i| i.to_string()).unwrap_or_else(|| float_repr(n.as_f64().unwrap_or(0.0))),
        Value::String(s) => py_repr(s),
        Value::Array(a) => format!("[{}]", a.iter().map(py_repr_json).collect::<Vec<_>>().join(", ")),
        Value::Object(m) => format!(
            "{{{}}}",
            m.iter().map(|(k, v)| format!("{}: {}", py_repr(k), py_repr_json(v))).collect::<Vec<_>>().join(", ")
        ),
    }
}

fn is_type(v: &Value, t: &str) -> bool {
    match t {
        "string" => v.is_string(),
        "boolean" => v.is_boolean(),
        "null" => v.is_null(),
        "array" => v.is_array(),
        "object" => v.is_object(),
        "number" => v.is_number(),
        "integer" => match v {
            Value::Number(n) => n.is_i64() || n.is_u64() || n.as_f64().map(|f| f.fract() == 0.0).unwrap_or(false),
            _ => false,
        },
        _ => true,
    }
}

struct Err {
    depth: usize,
    msg: String,
}

fn check(v: &Value, schema: &Value, depth: usize, out: &mut Vec<Err>) {
    let Some(s) = schema.as_object() else { return };
    let before = out.len();
    for (key, rule) in s {
        match key.as_str() {
            "type" => {
                if let Some(t) = rule.as_str() {
                    if !is_type(v, t) {
                        out.push(Err { depth, msg: format!("{} is not of type {}", py_repr_json(v), py_repr(t)) });
                    }
                }
            }
            "enum" => {
                if let Some(opts) = rule.as_array() {
                    if !opts.contains(v) {
                        out.push(Err { depth, msg: format!("{} is not one of {}", py_repr_json(v), py_repr_json(rule)) });
                    }
                }
            }
            "anyOf" => {
                if let Some(opts) = rule.as_array() {
                    let any = opts.iter().any(|o| {
                        let mut tmp = vec![];
                        check(v, o, depth, &mut tmp);
                        tmp.is_empty()
                    });
                    if !any {
                        out.push(Err { depth, msg: format!("{} is not valid under any of the given schemas", py_repr_json(v)) });
                    }
                }
            }
            "items" => {
                if let Some(a) = v.as_array() {
                    for item in a {
                        check(item, rule, depth + 1, out);
                    }
                }
            }
            "properties" => {
                if let (Some(obj), Some(props)) = (v.as_object(), rule.as_object()) {
                    for (name, sub) in props {
                        if let Some(val) = obj.get(name) {
                            check(val, sub, depth + 1, out);
                        }
                    }
                }
            }
            "required" => {
                if let (Some(obj), Some(req)) = (v.as_object(), rule.as_array()) {
                    for r in req.iter().filter_map(|r| r.as_str()) {
                        if !obj.contains_key(r) {
                            out.push(Err { depth, msg: format!("{} is a required property", py_repr(r)) });
                        }
                    }
                }
            }
            _ => {}
        }
    }
    let _ = before;
}

/// Validate tool arguments; the error is jsonschema's best match message.
pub fn validate(args: &Map<String, Value>, schema: &Value) -> Result<(), String> {
    let mut errs = vec![];
    check(&Value::Object(args.clone()), schema, 0, &mut errs);
    // best_match prefers the shallowest error; ties keep the first.
    let best = errs.into_iter().fold(None::<Err>, |acc, e| match acc {
        Some(a) if a.depth <= e.depth => Some(a),
        _ => Some(e),
    });
    match best {
        Some(e) => Err(e.msg),
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn messages() {
        let schema = json!({"properties": {"path": {"type": "string"}, "vault": {"anyOf": [{"type": "string"}, {"type": "null"}]},
            "ids": {"type": "array", "items": {"type": "integer"}}}, "required": ["path"], "type": "object"});
        let a = |v: Value| v.as_object().unwrap().clone();
        assert_eq!(validate(&a(json!({})), &schema).unwrap_err(), "'path' is a required property");
        assert_eq!(validate(&a(json!({"path": 5})), &schema).unwrap_err(), "5 is not of type 'string'");
        assert_eq!(validate(&a(json!({"path": "x", "vault": 1})), &schema).unwrap_err(), "1 is not valid under any of the given schemas");
        assert_eq!(validate(&a(json!({"path": "x", "ids": ["a"]})), &schema).unwrap_err(), "'a' is not of type 'integer'");
        assert!(validate(&a(json!({"path": "x", "vault": null, "ids": [1, 2.0]})), &schema).is_ok());
    }
}
