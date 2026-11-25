//! `lucidota-receipt/1` envelope mint/verify primitives, byte-compatible
//! with the pl reference implementation (proof-ledger/rs/src/envelope.rs):
//!   payload_hash = sha256(canonical(payload))
//!   sig          = "HS256:" + hex(HMAC-SHA256(key, canonical(env - seal - sig)))
//!   seal         = sha256(canonical(env - seal))         (covers the sig)
//! Key-injectable throughout: the authority key is never hardcoded and
//! never logged; hermetic tests use the public fixture test key.

use crate::canon;
use serde_json::{Map, Value};

pub const ENV_VERSION: &str = "lucidota-receipt/1";
pub const GENESIS: &str = "GENESIS";
pub const STATUSES: [&str; 3] = ["claimed", "established", "authorized"];
pub const SIG_ALG: &str = "HS256";

pub fn payload_hash(payload: &Value) -> Result<String, String> {
    Ok(canon::sha256_hex(
        canon::canonical_any(payload)?.as_bytes(),
    ))
}

fn sig_input(env: &Map<String, Value>) -> Result<String, String> {
    let mut nosig = env.clone();
    nosig.remove("seal");
    nosig.remove("sig");
    canon::canonical(&Value::Object(nosig))
}

fn seal_input(env: &Map<String, Value>) -> Result<String, String> {
    let mut noseal = env.clone();
    noseal.remove("seal");
    canon::canonical(&Value::Object(noseal))
}

pub fn sign_bytes(key: &[u8], canonical_nosig: &str) -> String {
    format!(
        "{}:{}",
        SIG_ALG,
        canon::hex(&canon::hmac_sha256(key, canonical_nosig.as_bytes()))
    )
}

pub fn verify_sig_str(key: &[u8], sig: &str, canonical_nosig: &str) -> Result<(), String> {
    let (alg, hexsig) = sig
        .split_once(':')
        .ok_or_else(|| "envelope: malformed sig (want \"ALG:hex\")".to_string())?;
    if alg != SIG_ALG {
        return Err(format!(
            "envelope: unsupported sig alg {:?} (only {:?})",
            alg, SIG_ALG
        ));
    }
    let got = canon::unhex(hexsig).map_err(|_| "envelope: sig is not hex".to_string())?;
    let want_hex = sign_bytes(key, canonical_nosig);
    let want = canon::unhex(want_hex.split_once(':').unwrap().1).unwrap();
    if !canon::ct_eq(&got, &want) {
        return Err("envelope: sig mismatch — envelope NOT sealed by the authority key".into());
    }
    Ok(())
}

/// Mint an envelope. `ts` is supplied by the caller (RFC3339 UTC).
pub fn wrap_with(
    key: &[u8],
    actor: &str,
    claim_id: &str,
    status: &str,
    payload: Map<String, Value>,
    prev_hash: &str,
    ts: &str,
) -> Result<Map<String, Value>, String> {
    if !STATUSES.contains(&status) {
        return Err(format!(
            "envelope: status must be one of {:?}, got {:?}",
            STATUSES, status
        ));
    }
    if actor.is_empty() {
        return Err("envelope: actor is required".into());
    }
    if claim_id.is_empty() {
        return Err("envelope: claim_id is required".into());
    }
    let payload = Value::Object(payload);
    if canon::has_forbidden_number(&payload) {
        return Err("envelope: payload contains a float or out-of-range integer".into());
    }
    let mut env: Map<String, Value> = Map::new();
    env.insert("env".into(), Value::from(ENV_VERSION));
    env.insert("ts".into(), Value::from(ts));
    env.insert("actor".into(), Value::from(actor));
    env.insert("claim_id".into(), Value::from(claim_id));
    env.insert("status".into(), Value::from(status));
    env.insert(
        "payload_hash".into(),
        Value::from(payload_hash(&payload)?),
    );
    env.insert("payload".into(), payload);
    env.insert("prev_hash".into(), Value::from(prev_hash));
    let sig = sign_bytes(key, &sig_input(&env)?);
    env.insert("sig".into(), Value::from(sig));
    let seal = canon::sha256_hex(seal_input(&env)?.as_bytes());
    env.insert("seal".into(), Value::from(seal));
    Ok(env)
}

/// Full single-envelope verification against an injected key:
/// payload_hash, sig, and seal all recomputed. (Chain linkage across
/// envelopes is the hash-chain organelle's job.)
pub fn verify_with(env: &Map<String, Value>, key: &[u8]) -> Result<(), String> {
    if env.get("env").and_then(|v| v.as_str()) != Some(ENV_VERSION) {
        return Err(format!("envelope: env is not {:?}", ENV_VERSION));
    }
    let payload = env
        .get("payload")
        .ok_or_else(|| "envelope: no payload".to_string())?;
    let want_ph = payload_hash(payload)?;
    match env.get("payload_hash").and_then(|v| v.as_str()) {
        Some(ph) if ph == want_ph => {}
        other => {
            return Err(format!(
                "envelope: payload_hash mismatch (recorded {:?}, computed {})",
                other, want_ph
            ))
        }
    }
    let sig = env
        .get("sig")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "envelope: missing sig — not authenticable".to_string())?;
    verify_sig_str(key, sig, &sig_input(env)?)?;
    let want_seal = canon::sha256_hex(seal_input(env)?.as_bytes());
    match env.get("seal").and_then(|v| v.as_str()) {
        Some(s) if s == want_seal => Ok(()),
        other => Err(format!(
            "envelope: seal mismatch (recorded {:?}, computed {})",
            other, want_seal
        )),
    }
}
