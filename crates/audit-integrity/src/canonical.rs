//! Canonical JSON used for hashing.
//!
//! Object keys are sorted by their UTF-8 bytes, there is no insignificant
//! whitespace, strings use serde_json's escaping, and numbers use serde_json's
//! formatting. The output does not depend on the order in which keys were
//! parsed or inserted.

use serde_json::Value;
use sha2::{Digest, Sha256};

pub fn to_canonical_string(v: &Value) -> String {
    let mut out = String::new();
    write(v, &mut out);
    out
}

fn write(v: &Value, out: &mut String) {
    match v {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => out.push_str(&n.to_string()),
        Value::String(s) => out.push_str(&serde_json::to_string(s).expect("string serializes")),
        Value::Array(a) => {
            out.push('[');
            for (i, item) in a.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write(item, out);
            }
            out.push(']');
        }
        Value::Object(m) => {
            let mut keys: Vec<&String> = m.keys().collect();
            keys.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
            out.push('{');
            for (i, k) in keys.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&serde_json::to_string(k).expect("key serializes"));
                out.push(':');
                write(&m[k], out);
            }
            out.push('}');
        }
    }
}

/// SHA-256 of the canonical form of `v` with `hash` and `signature` removed,
/// as lowercase hex.
pub fn event_hash(v: &Value) -> String {
    let mut v = v.clone();
    if let Value::Object(m) = &mut v {
        m.remove("hash");
        m.remove("signature");
    }
    let digest = Sha256::digest(to_canonical_string(&v).as_bytes());
    hex::encode(digest)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use serde_json::json;

    #[test]
    fn key_order_does_not_matter() {
        let a: Value = serde_json::from_str(r#"{"b":1,"a":{"y":[1,2],"x":"s"}}"#).unwrap();
        let b: Value = serde_json::from_str(r#"{"a":{"x":"s","y":[1,2]},"b":1}"#).unwrap();
        assert_eq!(to_canonical_string(&a), r#"{"a":{"x":"s","y":[1,2]},"b":1}"#);
        assert_eq!(to_canonical_string(&a), to_canonical_string(&b));
    }

    #[test]
    fn hash_ignores_hash_and_signature_fields() {
        let a = json!({"seq": 1, "kind": "x"});
        let b = json!({"seq": 1, "kind": "x", "hash": "zz", "signature": "yy"});
        assert_eq!(event_hash(&a), event_hash(&b));
        assert_ne!(event_hash(&a), event_hash(&json!({"seq": 2, "kind": "x"})));
    }

    #[test]
    fn known_vector() {
        // sha256 of the bytes {"a":1}
        assert_eq!(event_hash(&json!({"a": 1})), "015abd7f5cc57a2dd94b7590f04ad8084273905ee33ec5cebeae62276a97f862");
    }

    proptest! {
        #[test]
        fn canonical_form_reparses_to_the_same_value(m in proptest::collection::btree_map("[a-zA-Z0-9_\u{e9}\"\\\\]{0,8}", "\\PC{0,20}", 0..8)) {
            let v = serde_json::to_value(&m).unwrap();
            let s = to_canonical_string(&v);
            let back: Value = serde_json::from_str(&s).unwrap();
            prop_assert_eq!(back, v);
        }
    }
}
