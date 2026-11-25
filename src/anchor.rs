//! Organelle 5 — anchor check, plus the TriPartoken global-ledger
//! stand-in implementing the ADR-001 Decision-4 anchor record format
//! byte-for-byte. An anchor is a commitment (system id, key id, manifest
//! hash, chain head, Merkle root, count), never a payload. The global
//! ledger is itself a chain of anchor records (prev_anchor_hash /
//! anchor_hash under the same chain-rule shape).

use crate::canon;
use crate::envelope::GENESIS;
use crate::hash_chain;
use crate::Check;
use serde_json::{Map, Value};

pub const ANCHOR_FORMAT: &str = "lucidota-anchor/1";

/// Merkle root over seal hex strings: leaves are the hex-decoded seals,
/// parent = sha256(left ‖ right), an odd leaf is promoted unchanged,
/// the empty chain's root is sha256 of the empty string.
pub fn merkle_root(seals: &[String]) -> String {
    if seals.is_empty() {
        return canon::sha256_hex(b"");
    }
    let mut level: Vec<Vec<u8>> = seals
        .iter()
        .map(|s| canon::unhex(s).unwrap_or_default())
        .collect();
    while level.len() > 1 {
        let mut next = Vec::with_capacity((level.len() + 1) / 2);
        let mut i = 0;
        while i < level.len() {
            if i + 1 < level.len() {
                let mut both = level[i].clone();
                both.extend_from_slice(&level[i + 1]);
                next.push(sha2_bytes(&both));
            } else {
                next.push(level[i].clone());
            }
            i += 2;
        }
        level = next;
    }
    canon::hex(&level[0])
}

fn sha2_bytes(data: &[u8]) -> Vec<u8> {
    use sha2::{Digest, Sha256};
    Sha256::digest(data).to_vec()
}

pub fn anchor_hash(record: &Map<String, Value>) -> Result<String, String> {
    let mut nohash = record.clone();
    nohash.remove("anchor_hash");
    Ok(canon::sha256_hex(
        canon::canonical(&Value::Object(nohash))?.as_bytes(),
    ))
}

/// Build an anchor record for a local chain (not yet hash-sealed).
pub fn build_anchor(
    seq: u64,
    system_id: &str,
    key_id: &str,
    manifest_hash: &str,
    records: &[Value],
    ts: &str,
    prev_anchor_hash: &str,
) -> Result<Map<String, Value>, String> {
    let seals = hash_chain::seals(records);
    let mut a: Map<String, Value> = Map::new();
    a.insert("anchor".into(), Value::from(ANCHOR_FORMAT));
    a.insert("seq".into(), Value::from(seq));
    a.insert("system_id".into(), Value::from(system_id));
    a.insert("key_id".into(), Value::from(key_id));
    a.insert("manifest_hash".into(), Value::from(manifest_hash));
    a.insert(
        "chain_head".into(),
        Value::from(hash_chain::head(records)),
    );
    a.insert("merkle_root".into(), Value::from(merkle_root(&seals)));
    a.insert("count".into(), Value::from(records.len() as u64));
    a.insert("ts".into(), Value::from(ts));
    a.insert(
        "prev_anchor_hash".into(),
        Value::from(prev_anchor_hash),
    );
    let h = anchor_hash(&a)?;
    a.insert("anchor_hash".into(), Value::from(h));
    Ok(a)
}

/// Organelle 5 — compare a local chain against an anchor record.
/// The local head and Merkle root are recomputed from record CONTENT
/// (each seal recomputed from its canonical record), not read from the
/// recorded seal fields — otherwise a content edit that leaves the
/// recorded seals untouched would pass, which is precisely the rewrite
/// an anchor exists to catch. Every mismatching field is NAMED.
pub fn check_anchor(records: &[Value], anchor: &Map<String, Value>) -> Check {
    let mut reasons = Vec::new();
    let mut seals: Vec<String> = Vec::with_capacity(records.len());
    for (i, r) in records.iter().enumerate() {
        match r.as_object() {
            Some(obj) => match hash_chain::recompute_seal(obj) {
                Ok(want) => {
                    let recorded = obj
                        .get("seal")
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    if recorded != want {
                        reasons.push(format!(
                            "record {i}: seal mismatch vs content (recorded {recorded}, computed {want}) — local history edited after sealing"
                        ));
                    }
                    seals.push(want);
                }
                Err(e) => {
                    reasons.push(format!("record {i}: seal uncomputable: {e}"));
                    seals.push(String::new());
                }
            },
            None => {
                reasons.push(format!("record {i}: not a JSON object"));
                seals.push(String::new());
            }
        }
    }
    let head = seals
        .last()
        .cloned()
        .unwrap_or_else(|| GENESIS.to_string());
    let root = merkle_root(&seals);
    let count = records.len() as u64;

    let want_head = anchor
        .get("chain_head")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    if head != want_head {
        reasons.push(format!(
            "anchor mismatch: chain_head (local {head}, anchored {want_head}) — local history after the anchor point was rewritten or truncated"
        ));
    }
    let want_root = anchor
        .get("merkle_root")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    if root != want_root {
        reasons.push(format!(
            "anchor mismatch: merkle_root (local {root}, anchored {want_root}) — local record set differs from the anchored set"
        ));
    }
    let want_count = anchor.get("count").and_then(|v| v.as_u64());
    if want_count != Some(count) {
        reasons.push(format!(
            "anchor mismatch: count (local {count}, anchored {:?}) — records added or removed since anchoring",
            want_count
        ));
    }
    // The anchor itself must be internally intact.
    match anchor.get("anchor_hash").and_then(|v| v.as_str()) {
        Some(h) => match anchor_hash(anchor) {
            Ok(want) if want == h => {}
            Ok(want) => reasons.push(format!(
                "anchor record itself tampered: anchor_hash (recorded {h}, computed {want})"
            )),
            Err(e) => reasons.push(format!("anchor record unhashable: {e}")),
        },
        None => reasons.push("anchor record carries no anchor_hash".into()),
    }
    Check::from_reasons(reasons)
}

/// The stand-in global ledger: an append-only list of anchor records,
/// chained by prev_anchor_hash. (Production home per ADR-001: a
/// pt-ledger attestation; this stand-in is the byte-format reference.)
pub struct AnchorLedger {
    pub records: Vec<Map<String, Value>>,
}

impl AnchorLedger {
    pub fn new() -> Self {
        AnchorLedger { records: Vec::new() }
    }

    pub fn from_jsonl(text: &str) -> Result<Self, String> {
        let mut records = Vec::new();
        for line in text.lines() {
            if line.trim().is_empty() {
                continue;
            }
            let v: Value =
                serde_json::from_str(line).map_err(|e| format!("anchor ledger parse: {e}"))?;
            records.push(
                v.as_object()
                    .cloned()
                    .ok_or_else(|| "anchor ledger: line is not an object".to_string())?,
            );
        }
        Ok(AnchorLedger { records })
    }

    pub fn to_jsonl(&self) -> Result<String, String> {
        let mut out = String::new();
        for r in &self.records {
            out.push_str(&canon::canonical(&Value::Object(r.clone()))?);
            out.push('\n');
        }
        Ok(out)
    }

    pub fn head_hash(&self) -> String {
        self.records
            .last()
            .and_then(|r| r.get("anchor_hash"))
            .and_then(|v| v.as_str())
            .unwrap_or(GENESIS)
            .to_string()
    }

    /// Append a checkpoint for `system_id`'s local chain. Hop-on is a
    /// first anchor with count 0 / chain_head GENESIS (registration);
    /// hop-off is simply never calling this again.
    pub fn append(
        &mut self,
        system_id: &str,
        key_id: &str,
        manifest_hash: &str,
        records: &[Value],
        ts: &str,
    ) -> Result<Map<String, Value>, String> {
        let seq = self.records.len() as u64;
        let prev = self.head_hash();
        let a = build_anchor(seq, system_id, key_id, manifest_hash, records, ts, &prev)?;
        self.records.push(a.clone());
        Ok(a)
    }

    /// Verify the ledger's own chain: anchor_hash recompute + linkage.
    pub fn verify(&self) -> Check {
        let mut reasons = Vec::new();
        let mut prev = GENESIS.to_string();
        for (i, r) in self.records.iter().enumerate() {
            match r.get("prev_anchor_hash").and_then(|v| v.as_str()) {
                Some(p) if p == prev => {}
                other => reasons.push(format!(
                    "anchor {i}: prev_anchor_hash mismatch (recorded {:?}, expected {prev})",
                    other
                )),
            }
            match anchor_hash(r) {
                Ok(want) => match r.get("anchor_hash").and_then(|v| v.as_str()) {
                    Some(h) if h == want => {}
                    other => reasons.push(format!(
                        "anchor {i}: anchor_hash mismatch (recorded {:?}, computed {want})",
                        other
                    )),
                },
                Err(e) => reasons.push(format!("anchor {i}: unhashable: {e}")),
            }
            prev = r
                .get("anchor_hash")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
        }
        Check::from_reasons(reasons)
    }

    /// The latest anchor for a system, if any.
    pub fn latest_for(&self, system_id: &str) -> Option<&Map<String, Value>> {
        self.records
            .iter()
            .rev()
            .find(|r| r.get("system_id").and_then(|v| v.as_str()) == Some(system_id))
    }
}

impl Default for AnchorLedger {
    fn default() -> Self {
        Self::new()
    }
}
