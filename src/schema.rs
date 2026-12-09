//! capability の入力の型。
//!
//! 1 つの定義から「入力の検証」と「モデルに見せる JSON Schema」の両方を作る。
//! 定義と検証がずれないようにするため(Arsenal 資料 p.8「スキーマは型から生成する」)。
//! JSON Schema への適合は構造の検証であり、安全の保証ではない(設計書 2.2)。
//! 対象の照合と副作用の判定は、検証のあとに核が別に行う。

use crate::util;
use serde_json::{json, Map, Value};

#[derive(Debug, Clone)]
pub enum Ty {
    /// 自由な文字列。上限文字数つき。
    Str { max: usize },
    /// 英数字と `-` `_` `.` だけの短い ID。
    Id,
    /// MAC アドレス。検証後は大文字の `AA:BB:..` 表記にそろう。
    Mac,
    /// 16 進数で書いたバイト列。上限バイト数つき。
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
    /// 引数を検証し、正規化した値を返す。知らないキーは受け付けない。
    pub fn validate(&self, args: &Value) -> Result<Map<String, Value>, String> {
        let obj = match args {
            Value::Object(m) => m,
            Value::Null => &Map::new(),
            _ => return Err("引数は JSON のオブジェクトで渡す".into()),
        };
        for k in obj.keys() {
            if !self.0.iter().any(|f| f.name == k) {
                return Err(format!("知らない引数: {k:?}"));
            }
        }
        let mut out = Map::new();
        for f in &self.0 {
            let v = match obj.get(f.name) {
                None | Some(Value::Null) => {
                    if f.required {
                        return Err(format!("必須の引数がない: {:?}", f.name));
                    }
                    continue;
                }
                Some(v) => v,
            };
            out.insert(f.name.to_string(), check_value(f, v)?);
        }
        Ok(out)
    }

    /// モデルに見せる JSON Schema。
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
            let s = v.as_str().ok_or_else(|| format!("{name} は文字列"))?;
            if s.chars().count() > *max {
                return Err(format!("{name} が長すぎる(上限 {max} 文字)"));
            }
            Ok(json!(s))
        }
        Ty::Id => {
            let s = v.as_str().ok_or_else(|| format!("{name} は文字列"))?;
            if !crate::scope::is_plain_id(s) {
                return Err(format!("{name} は英数字と - _ . だけの 64 文字以内"));
            }
            Ok(json!(s))
        }
        Ty::Mac => {
            let s = v.as_str().ok_or_else(|| format!("{name} は文字列"))?;
            util::normalize_mac(s).map(Value::String).ok_or_else(|| format!("{name} が MAC アドレスでない"))
        }
        Ty::Hex { max_bytes } => {
            let s = v.as_str().ok_or_else(|| format!("{name} は文字列"))?;
            let bytes = hex::decode(s).map_err(|_| format!("{name} が 16 進数でない"))?;
            if bytes.len() > *max_bytes {
                return Err(format!("{name} が長すぎる(上限 {max_bytes} バイト)"));
            }
            Ok(json!(s.to_ascii_lowercase()))
        }
        Ty::Int { min, max } => {
            // 1.0 のような小数表記は整数として受け付けない(型のあいまいさを残さない)。
            let n = v.as_i64().ok_or_else(|| format!("{name} は整数"))?;
            if n < *min || n > *max {
                return Err(format!("{name} は {min} 以上 {max} 以下"));
            }
            Ok(json!(n))
        }
        Ty::Float { min, max } => {
            let n = v.as_f64().ok_or_else(|| format!("{name} は数値"))?;
            if !n.is_finite() || n < *min || n > *max {
                return Err(format!("{name} は {min} 以上 {max} 以下"));
            }
            Ok(json!(n))
        }
        Ty::Bool => v.as_bool().map(Value::Bool).ok_or_else(|| format!("{name} は true か false")),
        Ty::Enum(vals) => {
            let s = v.as_str().ok_or_else(|| format!("{name} は文字列"))?;
            if !vals.contains(&s) {
                return Err(format!("{name} は {vals:?} のいずれか"));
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
            Field::req("bssid", Ty::Mac, "対象の BSSID"),
            Field::req("channel", Ty::Int { min: 1, max: 177 }, "チャンネル"),
            Field::opt("duration_s", Ty::Int { min: 1, max: 600 }, "取得時間"),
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
        assert!(s.validate(&json!({"channel": 6})).is_err(), "必須の欠落");
        assert!(s.validate(&json!({"bssid": "AA:BB:CC:DD:EE:01", "channel": 6, "filter": "tcp"})).is_err(), "知らない引数");
        assert!(s.validate(&json!({"bssid": "AA:BB:CC:DD:EE:01", "channel": 999})).is_err(), "範囲外");
        assert!(s.validate(&json!({"bssid": "AA:BB:CC:DD:EE:01", "channel": "6"})).is_err(), "型違い");
        assert!(s.validate(&json!({"bssid": "AA:BB:CC:DD:EE:01", "channel": 6.5})).is_err(), "小数");
        assert!(s.validate(&json!("wlan0; rm -rf /")).is_err(), "オブジェクト以外");
    }

    #[test]
    fn json_schema_matches_definition() {
        let js = schema().json_schema();
        assert_eq!(js["required"], json!(["bssid", "channel"]));
        assert_eq!(js["additionalProperties"], json!(false));
        assert_eq!(js["properties"]["channel"]["maximum"], 177);
    }
}
