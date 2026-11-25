//! Canonical JSON — the PL contract (see proof-ledger/rs/src/canon.rs and
//! RECEIPT-ENVELOPE.md): UTF-8 raw, object keys explicitly sorted by
//! codepoint (never dependent on serde_json's Map backing store), compact
//! separators, no floats anywhere, integers within the i64 interop range.
//! Every hash in this crate is taken over these exact bytes.

use serde_json::{Map, Value};

fn sorted_entries(m: &Map<String, Value>) -> Vec<(&String, &Value)> {
    let mut entries: Vec<(&String, &Value)> = m.iter().collect();
    entries.sort_by(|a, b| a.0.cmp(b.0));
    entries
}

/// Canonical bytes for any JSON value (objects key-sorted recursively).
pub fn canonical_any(v: &Value) -> Result<String, String> {
    serde_json::to_string(&canonical_value(v)?).map_err(|e| e.to_string())
}

/// Canonical bytes for a top-level object.
pub fn canonical(v: &Value) -> Result<String, String> {
    match v {
        Value::Object(_) => canonical_any(v),
        _ => Err("canonical: top-level must be an object".into()),
    }
}

fn canonical_value(v: &Value) -> Result<Value, String> {
    match v {
        Value::Object(m) => {
            let mut sorted = Map::new();
            for (k, val) in sorted_entries(m) {
                sorted.insert(k.clone(), canonical_value(val)?);
            }
            Ok(Value::Object(sorted))
        }
        Value::Array(a) => {
            let mut out = Vec::with_capacity(a.len());
            for x in a {
                out.push(canonical_value(x)?);
            }
            Ok(Value::Array(out))
        }
        Value::Number(n) => {
            if n.is_f64() {
                Err("canonical: floats are not permitted in PL records".into())
            } else if n.as_i64().is_none() {
                Err("canonical: integer outside i64 interop range".into())
            } else {
                Ok(v.clone())
            }
        }
        _ => Ok(v.clone()),
    }
}

/// True iff the value contains a float or an out-of-i64-range integer
/// anywhere (the canonical-JSON admissibility rule).
pub fn has_forbidden_number(v: &Value) -> bool {
    match v {
        Value::Number(n) => n.is_f64() || n.as_i64().is_none(),
        Value::Array(a) => a.iter().any(has_forbidden_number),
        Value::Object(m) => m.values().any(has_forbidden_number),
        _ => false,
    }
}

pub fn sha256_hex(data: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    hex(&Sha256::digest(data))
}

pub fn hex(b: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(b.len() * 2);
    for &byte in b {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0F) as usize] as char);
    }
    out
}

pub fn unhex(s: &str) -> Result<Vec<u8>, String> {
    if s.len() % 2 != 0 || !s.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err("not hex".into());
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|e| e.to_string()))
        .collect()
}

/// HMAC-SHA256: the RFC 2104 construction over the vetted `sha2`
/// primitive — the same construction the pl reference implementation
/// uses (the primitive is audited; only the standard construction is
/// local code).
pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    const BLOCK: usize = 64;
    let mut kb = [0u8; BLOCK];
    if key.len() > BLOCK {
        let h = Sha256::digest(key);
        kb[..32].copy_from_slice(&h);
    } else {
        kb[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; BLOCK];
    let mut opad = [0x5cu8; BLOCK];
    for i in 0..BLOCK {
        ipad[i] ^= kb[i];
        opad[i] ^= kb[i];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(msg);
    let inner_hash = inner.finalize();
    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    let out = outer.finalize();
    let mut r = [0u8; 32];
    r.copy_from_slice(&out);
    r
}

/// Constant-time equality for MAC comparison.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut d = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        d |= x ^ y;
    }
    d == 0
}

pub fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.chars().all(|c| c.is_ascii_hexdigit())
}
