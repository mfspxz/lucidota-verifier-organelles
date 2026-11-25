//! The verifier is a composition of six system-agnostic organelles
//! (ADR-001, Decision 3). No organelle branches on which system produced
//! its input; systems differ only in the policy document and the anchor
//! records they present.
//!
//! 1. envelope-parse  — structural validity of `lucidota-receipt/1`
//!    envelopes and of chained records generally.
//! 2. hash-chain      — the ADR-001 chain rule: seal = sha256(canonical
//!    (record minus seal)); prev_hash links to the previous seal.
//! 3. signature       — HS256 sig verification, key injected.
//! 4. manifest-pin    — a claimed pin must carry manifest_hash, and it
//!    must equal sha256 of the manifest bytes.
//! 5. anchor-check    — local chain head / Merkle root / count vs an
//!    anchor record (TriPartoken global-ledger commitment).
//! 6. grant-policy    — policy-as-data evaluation (required fields,
//!    attestation modes, actor/worker separation, capability grants).
//!
//! Every organelle returns a `Check`: Pass, Fail(reasons), or
//! NotApplicable(reason). Fail-closed composition lives in `verify_all`.

pub mod anchor;
pub mod canon;
pub mod envelope;

use serde_json::{Map, Value};

#[derive(Debug, Clone, PartialEq)]
pub enum Check {
    Pass,
    Fail(Vec<String>),
    NotApplicable(String),
}

impl Check {
    pub fn is_pass(&self) -> bool {
        matches!(self, Check::Pass | Check::NotApplicable(_))
    }
    fn from_reasons(reasons: Vec<String>) -> Check {
        if reasons.is_empty() {
            Check::Pass
        } else {
            Check::Fail(reasons)
        }
    }
}

fn get_str<'a>(v: &'a Value, key: &str) -> Option<&'a str> {
    v.get(key).and_then(|x| x.as_str())
}

// ---------------------------------------------------------------------
// Organelle 1 — envelope parse
// ---------------------------------------------------------------------
pub mod envelope_parse {
    use super::*;

    /// Structural validity. Envelopes (objects carrying `env`) get the
    /// full lucidota-receipt/1 field rules; any other chained record
    /// gets the generic chained-record rules (prev_hash + seal present,
    /// seal a 64-hex string, no forbidden numbers anywhere). The rule is
    /// keyed on the record's own declared format, never on which system
    /// produced it.
    pub fn check(records: &[Value]) -> Check {
        let mut reasons = Vec::new();
        for (i, r) in records.iter().enumerate() {
            let obj = match r.as_object() {
                Some(o) => o,
                None => {
                    reasons.push(format!("record {i}: not a JSON object"));
                    continue;
                }
            };
            if canon::has_forbidden_number(r) {
                reasons.push(format!(
                    "record {i}: contains a float or out-of-i64-range integer (canonical JSON forbids both)"
                ));
            }
            if obj.contains_key("env") {
                check_envelope(i, obj, &mut reasons);
            } else {
                check_chained_record(i, obj, &mut reasons);
            }
        }
        Check::from_reasons(reasons)
    }

    fn check_envelope(i: usize, obj: &Map<String, Value>, reasons: &mut Vec<String>) {
        if get_str(&Value::Object(obj.clone()), "env") != Some(envelope::ENV_VERSION) {
            reasons.push(format!(
                "record {i}: env is not {:?}",
                envelope::ENV_VERSION
            ));
        }
        for field in [
            "ts",
            "actor",
            "claim_id",
            "status",
            "payload",
            "payload_hash",
            "prev_hash",
            "sig",
            "seal",
        ] {
            if !obj.contains_key(field) {
                reasons.push(format!("record {i}: envelope missing field {field}"));
            }
        }
        match get_str(&Value::Object(obj.clone()), "status") {
            Some(s) if envelope::STATUSES.contains(&s) => {}
            other => reasons.push(format!(
                "record {i}: status {:?} not in {:?}",
                other,
                envelope::STATUSES
            )),
        }
        if let Some(ph) = get_str(&Value::Object(obj.clone()), "payload_hash") {
            if !canon::is_hex64(ph) {
                reasons.push(format!("record {i}: payload_hash is not a sha256 hex string"));
            }
        }
        if let Some(seal) = get_str(&Value::Object(obj.clone()), "seal") {
            if !canon::is_hex64(seal) {
                reasons.push(format!("record {i}: seal is not a sha256 hex string"));
            }
        }
        // The envelope contract: payload is an arbitrary JSON *object*.
        if let Some(p) = obj.get("payload") {
            if !p.is_object() {
                reasons.push(format!("record {i}: payload must be an object"));
            }
        }
        // payload_hash must recompute — integrity, not policy.
        if let (Some(payload), Some(ph)) = (
            obj.get("payload"),
            get_str(&Value::Object(obj.clone()), "payload_hash"),
        ) {
            match envelope::payload_hash(payload) {
                Ok(want) if want == ph => {}
                Ok(want) => reasons.push(format!(
                    "record {i}: payload_hash mismatch (recorded {ph}, computed {want})"
                )),
                Err(e) => reasons.push(format!("record {i}: payload_hash uncomputable: {e}")),
            }
        }
    }

    fn check_chained_record(i: usize, obj: &Map<String, Value>, reasons: &mut Vec<String>) {
        for field in ["prev_hash", "seal"] {
            if !obj.contains_key(field) {
                reasons.push(format!("record {i}: chained record missing field {field}"));
            }
        }
        if let Some(seal) = get_str(&Value::Object(obj.clone()), "seal") {
            if !canon::is_hex64(seal) {
                reasons.push(format!("record {i}: seal is not a sha256 hex string"));
            }
        }
    }
}

// ---------------------------------------------------------------------
// Organelle 2 — hash chain
// ---------------------------------------------------------------------
pub mod hash_chain {
    use super::*;

    /// The ADR-001 chain rule over any chained records (envelopes,
    /// auditlog entries, anchor records with renamed link fields are
    /// handled by the anchor module): recompute every seal from the
    /// canonical record minus `seal`; check prev_hash linkage from
    /// GENESIS. Detects interior truncation, insertion, reordering, and
    /// any content edit. (Tail truncation is anchor-check's job — a
    /// shorter valid prefix is still a valid chain; see ADR-001 D6.)
    pub fn check(records: &[Value]) -> Check {
        let mut reasons = Vec::new();
        let mut prev: &str = envelope::GENESIS;
        for (i, r) in records.iter().enumerate() {
            let obj = match r.as_object() {
                Some(o) => o,
                None => {
                    reasons.push(format!("record {i}: not a JSON object"));
                    continue;
                }
            };
            match get_str(r, "prev_hash") {
                Some(p) if p == prev => {}
                other => reasons.push(format!(
                    "record {i}: prev_hash mismatch (recorded {:?}, expected {}) — chain broken here (insertion, reordering, or interior truncation)",
                    other, prev
                )),
            }
            match recompute_seal(obj) {
                Ok(want) => match get_str(r, "seal") {
                    Some(s) if s == want => {}
                    other => reasons.push(format!(
                        "record {i}: seal mismatch (recorded {:?}, computed {}) — content edited after sealing",
                        other, want
                    )),
                },
                Err(e) => reasons.push(format!("record {i}: seal uncomputable: {e}")),
            }
            prev = get_str(r, "seal").unwrap_or("");
        }
        Check::from_reasons(reasons)
    }

    pub fn recompute_seal(obj: &Map<String, Value>) -> Result<String, String> {
        let mut noseal = obj.clone();
        noseal.remove("seal");
        Ok(canon::sha256_hex(
            canon::canonical(&Value::Object(noseal))?.as_bytes(),
        ))
    }

    /// The seals of a chain, in order (empty strings where absent).
    pub fn seals(records: &[Value]) -> Vec<String> {
        records
            .iter()
            .map(|r| get_str(r, "seal").unwrap_or("").to_string())
            .collect()
    }

    pub fn head(records: &[Value]) -> String {
        records
            .last()
            .map(|r| get_str(r, "seal").unwrap_or(envelope::GENESIS).to_string())
            .unwrap_or_else(|| envelope::GENESIS.to_string())
    }
}

// ---------------------------------------------------------------------
// Organelle 3 — signature
// ---------------------------------------------------------------------
pub mod signature {
    use super::*;

    /// Verify every envelope's HS256 sig against the injected key.
    /// Records that are not envelopes carry no sig; they are reported
    /// NotApplicable when the whole input is envelope-free, and skipped
    /// per-record otherwise. An envelope with a missing or invalid sig
    /// FAILS — fail closed, exactly like the pl reference.
    pub fn check(records: &[Value], key: &[u8]) -> Check {
        let mut reasons = Vec::new();
        let mut saw_envelope = false;
        for (i, r) in records.iter().enumerate() {
            let obj = match r.as_object() {
                Some(o) => o,
                None => continue,
            };
            if !obj.contains_key("env") {
                continue;
            }
            saw_envelope = true;
            if let Err(e) = envelope::verify_with(obj, key) {
                reasons.push(format!("record {i}: {e}"));
            }
        }
        if !saw_envelope {
            return Check::NotApplicable(
                "no envelopes in input — unsigned record class (authenticity rests on the anchor)".into(),
            );
        }
        Check::from_reasons(reasons)
    }
}

// ---------------------------------------------------------------------
// Organelle 4 — manifest pin
// ---------------------------------------------------------------------
pub mod manifest_pin {
    use super::*;

    /// A claimed pin must carry manifest_hash == sha256(manifest bytes).
    /// `claimed` is the hash value found in the receipt (None = absent).
    pub fn check_value(claimed: Option<&str>, manifest_bytes: &[u8]) -> Check {
        let want = canon::sha256_hex(manifest_bytes);
        match claimed {
            None => Check::Fail(vec![
                "manifest pin claimed but receipt carries NO manifest_hash value — unverifiable claim".into(),
            ]),
            Some(h) if h == want => Check::Pass,
            Some(h) => Check::Fail(vec![format!(
                "manifest_hash mismatch (receipt {h}, computed {want})"
            )]),
        }
    }

    /// Extract the manifest_hash a receipt carries, wherever the
    /// canonical places put it: top-level `manifest_hash`, payload
    /// `manifest_hash`, or `provenance.manifest_hash`.
    pub fn extract(receipt: &Value) -> Option<String> {
        if let Some(h) = get_str(receipt, "manifest_hash") {
            return Some(h.to_string());
        }
        if let Some(h) = receipt
            .get("payload")
            .and_then(|p| get_str(p, "manifest_hash"))
        {
            return Some(h.to_string());
        }
        receipt
            .get("provenance")
            .and_then(|p| get_str(p, "manifest_hash"))
            .map(|s| s.to_string())
    }

    /// Check one receipt against one manifest's bytes.
    pub fn check_receipt(receipt: &Value, manifest_bytes: &[u8]) -> Check {
        check_value(extract(receipt).as_deref(), manifest_bytes)
    }
}

// ---------------------------------------------------------------------
// Organelle 6 — grant / policy (organelle 5, anchor, lives in anchor.rs)
// ---------------------------------------------------------------------
pub mod grant_policy {
    use super::*;
    use serde::Deserialize;

    /// Policy is data (ADR-001 D3/D5): which payload fields are required,
    /// how attestations are treated, whether actor must differ from the
    /// producing worker, and which capabilities the receipts' actors
    /// must hold. Verifiers never hardcode a system's shape.
    #[derive(Debug, Clone, Deserialize)]
    pub struct Policy {
        #[serde(default)]
        pub required_payload_fields: Vec<String>,
        /// "required" | "if-present" | "forbidden" — for payload.commit.
        #[serde(default = "default_if_present")]
        pub commit: String,
        /// Same modes — for payload.test_command + claimed_exit.
        #[serde(default = "default_if_present")]
        pub test: String,
        /// Same modes — for payload.evidence_paths.
        #[serde(default = "default_if_present")]
        pub evidence_paths: String,
        /// Envelope actors must not equal `worker_id` (self-sealing).
        #[serde(default)]
        pub actor_must_differ_from_worker: bool,
        #[serde(default)]
        pub worker_id: Option<String>,
        /// Capabilities every receipt's payload must claim under
        /// `capabilities` (grant check); empty = no grant requirement.
        #[serde(default)]
        pub required_capabilities: Vec<String>,
    }

    fn default_if_present() -> String {
        "if-present".into()
    }

    impl Default for Policy {
        fn default() -> Self {
            Policy {
                required_payload_fields: Vec::new(),
                commit: default_if_present(),
                test: default_if_present(),
                evidence_paths: default_if_present(),
                actor_must_differ_from_worker: false,
                worker_id: None,
                required_capabilities: Vec::new(),
            }
        }
    }

    pub fn check(records: &[Value], policy: &Policy) -> Check {
        let mut reasons = Vec::new();
        for (i, r) in records.iter().enumerate() {
            let payload = r.get("payload");
            let pget = |k: &str| payload.and_then(|p| p.get(k));
            for f in &policy.required_payload_fields {
                if pget(f).is_none() {
                    reasons.push(format!("record {i}: policy requires payload.{f}, absent"));
                }
            }
            check_attestation(
                &mut reasons,
                i,
                "commit",
                &policy.commit,
                pget("commit").is_some(),
            );
            check_attestation(
                &mut reasons,
                i,
                "test_command+claimed_exit",
                &policy.test,
                pget("test_command").is_some() && pget("claimed_exit").is_some(),
            );
            check_attestation(
                &mut reasons,
                i,
                "evidence_paths",
                &policy.evidence_paths,
                pget("evidence_paths").is_some(),
            );
            if policy.actor_must_differ_from_worker {
                if let (Some(actor), Some(worker)) = (get_str(r, "actor"), &policy.worker_id) {
                    if actor == worker {
                        reasons.push(format!(
                            "record {i}: SELF_SEALED — actor {actor:?} == producing worker {worker:?}"
                        ));
                    }
                }
            }
            if !policy.required_capabilities.is_empty() {
                let held: Vec<&str> = payload
                    .and_then(|p| p.get("capabilities"))
                    .and_then(|c| c.as_array())
                    .map(|a| a.iter().filter_map(|v| v.as_str()).collect())
                    .unwrap_or_default();
                for cap in &policy.required_capabilities {
                    if !held.contains(&cap.as_str()) {
                        reasons.push(format!(
                            "record {i}: grant check — capability {cap:?} not held"
                        ));
                    }
                }
            }
        }
        Check::from_reasons(reasons)
    }

    fn check_attestation(
        reasons: &mut Vec<String>,
        i: usize,
        name: &str,
        mode: &str,
        present: bool,
    ) {
        match (mode, present) {
            ("required", false) => {
                reasons.push(format!("record {i}: policy requires {name} attestation, absent"))
            }
            ("forbidden", true) => {
                reasons.push(format!("record {i}: policy forbids {name} attestation, present"))
            }
            _ => {}
        }
    }
}

// ---------------------------------------------------------------------
// Composition
// ---------------------------------------------------------------------

/// Run the full composition over a set of chained records. `key` is
/// required whenever the input contains envelopes (fail closed without
/// it). `policy` and `manifest` are presented per system, as data.
pub fn verify_all(
    records: &[Value],
    key: Option<&[u8]>,
    policy: Option<&grant_policy::Policy>,
    manifest_bytes: Option<&[u8]>,
) -> Vec<(String, Check)> {
    let mut out: Vec<(String, Check)> = Vec::new();
    out.push(("envelope-parse".into(), envelope_parse::check(records)));
    out.push(("hash-chain".into(), hash_chain::check(records)));
    let has_envelopes = records
        .iter()
        .any(|r| r.as_object().map(|o| o.contains_key("env")).unwrap_or(false));
    let sig_check = match (key, has_envelopes) {
        (Some(k), _) => signature::check(records, k),
        (None, true) => Check::Fail(vec![
            "signature: envelopes present but no verification key supplied — fail closed".into(),
        ]),
        (None, false) => Check::NotApplicable("no envelopes in input".into()),
    };
    out.push(("signature".into(), sig_check));
    if let Some(mb) = manifest_bytes {
        // Pin check applies to every record that claims a pin or carries
        // a hash; a set whose records carry no manifest_hash at all
        // fails per record — that is exactly the IRX-117 defect shape.
        let mut reasons = Vec::new();
        for (i, r) in records.iter().enumerate() {
            if let Check::Fail(rr) = manifest_pin::check_receipt(r, mb) {
                for x in rr {
                    reasons.push(format!("record {i}: {x}"));
                }
            }
        }
        out.push(("manifest-pin".into(), Check::from_reasons(reasons)));
    }
    if let Some(p) = policy {
        out.push(("grant-policy".into(), grant_policy::check(records, p)));
    }
    out
}

pub fn all_pass(checks: &[(String, Check)]) -> bool {
    checks.iter().all(|(_, c)| c.is_pass())
}
