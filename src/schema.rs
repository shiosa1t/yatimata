//! Types for capability inputs.
//!
//! One definition produces both the input validation and the JSON Schema shown to the model, so the two cannot drift apart.
//! Conforming to the schema is a structural check, not a safety guarantee: matching the target and deciding
//! the effect are done separately by the kernel, after validation.

use crate::util;
use serde_json::{json, Map, Value};

#[derive(Debug, Clone)]
pub enum Ty {
    Str { max: usize },
    /// A short ID of alphanumerics and `-` `_` `.` only.
    Id,
    /// A MAC address. After validation it is in upper-case `AA:BB:..` form.
    Mac,
    /// A byte string written in hex.
    Hex { max_bytes: usize },
    Int { min: i64, max: i64 },
    Float { min: f64, max: f64 },
    Bool,
    Enum(&'static [&'static str]),
}

#[derive(Debug, Clone)]
pub struct Field {
    pub name: &'static str,
    pub ty: Ty,
    pub required: bool,
    pub desc: &'static str,
}

impl Field {
    pub fn req(name: &'static str, ty: Ty, desc: &'static str) -> Field {
        Field { name, ty, required: true, desc }
    }
    pub fn opt(name: &'static str, ty: Ty, desc: &'static str) -> Field {
        Field { name, ty, required: false, desc }
    }
}

#[derive(Debug, Clone, Default)]
pub struct Schema(pub Vec<Field>);

impl Schema {
    /// Validate the arguments and return the normalized values. Unknown keys are rejected.
    pub fn validate(&self, args: &Value) -> Result<Map<String, Value>, String> {
        let obj = match args {
            Value::Object(m) => m,
            Value::Null => &Map::new(),
            _ => return Err("arguments must be a JSON object".into()),
        };
        for k in obj.keys() {
            if !self.0.iter().any(|f| f.name == k) {
                return Err(format!("unknown argument: {k:?}"));
            }
        }
        let mut out = Map::new();
        for f in &self.0 {
            let v = match obj.get(f.name) {
                None | Some(Value::Null) => {
                    if f.required {
                        return Err(format!("missing required argument: {:?}", f.name));
                    }
                    continue;
                }
                Some(v) => v,
            };
            out.insert(f.name.to_string(), check_value(f, v)?);
        }
        Ok(out)
    }

    pub fn json_schema(&self) -> Value {
        let mut props = Map::new();
        let mut required = Vec::new();
        for f in &self.0 {
            let mut p = match &f.ty {
                Ty::Str { max } => json!({"type": "string", "maxLength": max}),
                Ty::Id => json!({"type": "string", "pattern": "^[A-Za-z0-9._-]{1,64}$"}),
                Ty::Mac => json!({"type": "string", "pattern": "^([0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}$"}),
                Ty::Hex { max_bytes } => json!({"type": "string", "pattern": "^([0-9A-Fa-f]{2})*$", "maxLength": max_bytes * 2}),
                Ty::Int { min, max } => json!({"type": "integer", "minimum": min, "maximum": max}),
                Ty::Float { min, max } => json!({"type": "number", "minimum": min, "maximum": max}),
                Ty::Bool => json!({"type": "boolean"}),
                Ty::Enum(vals) => json!({"type": "string", "enum": vals}),
            };
            p["description"] = json!(f.desc);
            props.insert(f.name.to_string(), p);
            if f.required {
                required.push(f.name);
            }
        }
        json!({"type": "object", "properties": props, "required": required, "additionalProperties": false})
    }
}

fn check_value(f: &Field, v: &Value) -> Result<Value, String> {
    let name = f.name;
    match &f.ty {
        Ty::Str { max } => {
            let s = v.as_str().ok_or_else(|| format!("{name} must be a string"))?;
            if s.chars().count() > *max {
                return Err(format!("{name} is too long (max {max} characters)"));
            }
            Ok(json!(s))
        }
        Ty::Id => {
            let s = v.as_str().ok_or_else(|| format!("{name} must be a string"))?;
            if !crate::scope::is_plain_id(s) {
                return Err(format!("{name} must be at most 64 characters of alphanumerics and - _ ."));
            }
            Ok(json!(s))
        }
        Ty::Mac => {
            let s = v.as_str().ok_or_else(|| format!("{name} must be a string"))?;
            util::normalize_mac(s).map(Value::String).ok_or_else(|| format!("{name} is not a MAC address"))
        }
        Ty::Hex { max_bytes } => {
            let s = v.as_str().ok_or_else(|| format!("{name} must be a string"))?;
            let bytes = hex::decode(s).map_err(|_| format!("{name} is not hex"))?;
            if bytes.len() > *max_bytes {
                return Err(format!("{name} is too long (max {max_bytes} bytes)"));
            }
            Ok(json!(s.to_ascii_lowercase()))
        }
        Ty::Int { min, max } => {
            // A decimal form such as 1.0 is not accepted as an integer (no ambiguity about the type).
            let n = v.as_i64().ok_or_else(|| format!("{name} must be an integer"))?;
            if n < *min || n > *max {
                return Err(format!("{name} must be between {min} and {max}"));
            }
            Ok(json!(n))
        }
        Ty::Float { min, max } => {
            let n = v.as_f64().ok_or_else(|| format!("{name} must be a number"))?;
            if !n.is_finite() || n < *min || n > *max {
                return Err(format!("{name} must be between {min} and {max}"));
            }
            Ok(json!(n))
        }
        Ty::Bool => v.as_bool().map(Value::Bool).ok_or_else(|| format!("{name} must be true or false")),
        Ty::Enum(vals) => {
            let s = v.as_str().ok_or_else(|| format!("{name} must be a string"))?;
            if !vals.contains(&s) {
                return Err(format!("{name} must be one of {vals:?}"));
            }
            Ok(json!(s))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn schema() -> Schema {
        Schema(vec![
            Field::req("bssid", Ty::Mac, "target BSSID"),
            Field::req("channel", Ty::Int { min: 1, max: 177 }, "channel"),
            Field::opt("duration_s", Ty::Int { min: 1, max: 600 }, "capture time"),
        ])
    }

    #[test]
    fn validates_and_normalizes() {
        let out = schema().validate(&json!({"bssid": "aa-bb-cc-dd-ee-01", "channel": 6})).unwrap();
        assert_eq!(out["bssid"], "AA:BB:CC:DD:EE:01");
        assert!(!out.contains_key("duration_s"));
    }

    #[test]
    fn rejects_bad_input() {
        let s = schema();
        assert!(s.validate(&json!({"channel": 6})).is_err(), "missing required");
        assert!(s.validate(&json!({"bssid": "AA:BB:CC:DD:EE:01", "channel": 6, "filter": "tcp"})).is_err(), "unknown argument");
        assert!(s.validate(&json!({"bssid": "AA:BB:CC:DD:EE:01", "channel": 999})).is_err(), "out of range");
        assert!(s.validate(&json!({"bssid": "AA:BB:CC:DD:EE:01", "channel": "6"})).is_err(), "wrong type");
        assert!(s.validate(&json!({"bssid": "AA:BB:CC:DD:EE:01", "channel": 6.5})).is_err(), "fraction");
        assert!(s.validate(&json!("wlan0; rm -rf /")).is_err(), "not an object");
    }

    #[test]
    fn json_schema_matches_definition() {
        let js = schema().json_schema();
        assert_eq!(js["required"], json!(["bssid", "channel"]));
        assert_eq!(js["additionalProperties"], json!(false));
        assert_eq!(js["properties"]["channel"]["maximum"], 177);
    }
}
