//! Acceptance tests for TREATMENT-VERIFIER-ORGANELLES (execution only):
//!  - byte-parity with the pl reference implementation (fixture vectors)
//!  - Noter-exported chains under truncation / insertion / reordering /
//!    tamper attacks, detected by the organelles (not by fixtures)
//!  - anchor round-trip: green match, one-byte tamper red naming the
//!    mismatch, hopped-off exported anchor verifies standalone
//!  - manifest-pin on the IRX-117 organelle set (post-fix state)

use serde_json::{Map, Value};
use verifier_organelles::anchor::{check_anchor, AnchorLedger};
use verifier_organelles::envelope;
use verifier_organelles::{all_pass, hash_chain, manifest_pin, verify_all, Check};

const TEST_KEY: [u8; 32] = [0x5a; 32];

fn workspace(p: &str) -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(p)
}

// ---------------------------------------------------------------------
// Parity with the pl reference implementation
// ---------------------------------------------------------------------
#[test]
fn pl_fixture_vectors_verify_and_negatives_fail() {
    let text = std::fs::read_to_string(
        workspace("../proof-ledger/fixtures/envelope-vectors.json"),
    )
    .expect("fixture vectors present");
    let doc: Value = serde_json::from_str(&text).unwrap();
    let vectors = doc["vectors"].as_array().expect("vectors array");
    assert_eq!(vectors.len(), 14, "14 positive vectors on record");
    for v in vectors {
        let env = v["envelope"].as_object().expect("envelope object");
        // "bigint" is the reference suite's pinned XIMPL-2 divergence
        // (payload integer 2^70, outside the i64 interop contract):
        // the reference canonicalizer rejects it too — the divergence
        // is accept/reject behaviour on the numeric contract, pinned
        // in proof-ledger/rs/tests/envelope_vectors.rs. It must
        // diverge ONLY in that documented way (canonical rejection).
        if v["id"] == "bigint" {
            let err = envelope::verify_with(env, &TEST_KEY)
                .expect_err("bigint must diverge via canonical rejection (XIMPL-2)");
            assert!(
                err.contains("i64") || err.contains("float"),
                "bigint divergence must be the pinned numeric-contract one, got: {err}"
            );
            continue;
        }
        envelope::verify_with(env, &TEST_KEY)
            .unwrap_or_else(|e| panic!("vector {} must verify: {e}", v["id"]));
    }
    // The 5 negative vectors are mint-time rejections in the reference
    // suite (inputs wrap must refuse). Drive each through wrap_with —
    // except the non-object payload, which the typed API cannot even
    // express; its JSON-level equivalent must fail envelope-parse.
    let negatives = doc["negative"].as_array().expect("negative array");
    assert_eq!(negatives.len(), 5, "5 negative vectors on record");
    for v in negatives {
        let inputs = &v["inputs"];
        let actor = inputs["actor"].as_str().unwrap_or("");
        let claim = inputs["claim_id"].as_str().unwrap_or("");
        let status = inputs["status"].as_str().unwrap_or("");
        match inputs["payload"].as_object() {
            Some(p) => {
                let res = envelope::wrap_with(
                    &TEST_KEY,
                    actor,
                    claim,
                    status,
                    p.clone(),
                    "GENESIS",
                    "2026-10-08T19:00:00Z",
                );
                assert!(
                    res.is_err(),
                    "negative vector {} must be refused at mint: {res:?}",
                    v["id"]
                );
            }
            None => {
                // Non-object payload: an envelope carrying it must fail
                // the envelope-parse organelle.
                let fake = serde_json::json!({
                    "env": "lucidota-receipt/1", "ts": "2026-10-08T19:00:00Z",
                    "actor": actor, "claim_id": claim, "status": status,
                    "payload": inputs["payload"], "payload_hash": "00",
                    "prev_hash": "GENESIS", "sig": "HS256:00", "seal": "00"
                });
                let verdict =
                    verifier_organelles::envelope_parse::check(&[fake]);
                assert!(
                    matches!(verdict, Check::Fail(_)),
                    "negative vector {} must fail envelope-parse",
                    v["id"]
                );
            }
        }
    }
}

#[test]
fn wrap_with_reproduces_reference_bytes() {
    // Minting with the same inputs + test key must reproduce the
    // reference implementation's envelope byte-for-byte (vector 1).
    let text = std::fs::read_to_string(
        workspace("../proof-ledger/fixtures/envelope-vectors.json"),
    )
    .unwrap();
    let doc: Value = serde_json::from_str(&text).unwrap();
    let v = &doc["vectors"][0];
    let inputs = &v["inputs"];
    let mut payload = Map::new();
    payload.insert(
        "kind".into(),
        Value::from(inputs["payload"]["kind"].as_str().unwrap()),
    );
    let minted = envelope::wrap_with(
        &TEST_KEY,
        inputs["actor"].as_str().unwrap(),
        inputs["claim_id"].as_str().unwrap(),
        inputs["status"].as_str().unwrap(),
        payload,
        inputs["prev_hash"].as_str().unwrap(),
        inputs["ts"].as_str().unwrap(),
    )
    .unwrap();
    assert_eq!(
        Value::Object(minted),
        v["envelope"],
        "minted envelope must equal the reference vector exactly"
    );
}

// ---------------------------------------------------------------------
// Noter-exported chain under attack (real noter-auditlog output)
// ---------------------------------------------------------------------
fn noter_export() -> (Value, Vec<Value>) {
    // Unique path per call: cargo runs tests in parallel threads.
    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!(
        "verifier-organelles-acceptance-{}-{n}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("audit.jsonl");
    let _ = std::fs::remove_file(&path);
    let log = noter_auditlog::AuditLog::open(&path).unwrap();
    for i in 0..12 {
        log.record(
            noter_auditlog::EventKind::EnvelopeRejected,
            &format!("event-{i}"),
        )
        .unwrap();
    }
    drop(log);
    assert_eq!(noter_auditlog::verify_chain(&path).unwrap(), 12);
    let export = noter_auditlog::export_canonical(&path, "noter", "test-key-id", "00")
        .unwrap();
    let entries = export["entries"].as_array().unwrap().clone();
    (export, entries)
}

#[test]
fn noter_export_verifies_clean() {
    let (_export, entries) = noter_export();
    let checks = verify_all(&entries, None, None, None);
    assert!(all_pass(&checks), "clean export must pass: {checks:?}");
}

#[test]
fn noter_export_truncation_sweep_detected_by_anchor() {
    // NTX-103's sweep, now against Noter-EXPORTED chains: truncation at
    // every position 0..12. The anchor (head + count + root) is the
    // external reference, exactly as ADR-001 D6 prescribes.
    let (_export, entries) = noter_export();
    let mut ledger = AnchorLedger::new();
    let anchor = ledger
        .append("noter", "test-key-id", "00", &entries, "2026-11-24T00:00:00Z")
        .unwrap();
    // Intact chain verifies green against its anchor.
    assert_eq!(check_anchor(&entries, &anchor), Check::Pass);
    for cut in 0..12usize {
        let truncated = &entries[..cut];
        let verdict = check_anchor(truncated, &anchor);
        assert!(
            matches!(verdict, Check::Fail(_)),
            "truncation to {cut} entries must FAIL the anchor check"
        );
        // Interior truncations also break the bare chain when the cut
        // is not a suffix — covered by insertion/reorder tests; suffix
        // truncation is anchor-only by design (honest bound).
    }
}

#[test]
fn noter_export_insertion_and_reorder_detected_by_chain() {
    let (_export, entries) = noter_export();
    // Insertion: duplicate entry 5 after itself.
    let mut inserted = entries.clone();
    let dup = inserted[5].clone();
    inserted.insert(6, dup);
    assert!(matches!(hash_chain::check(&inserted), Check::Fail(_)));
    // Insertion of a foreign record at the head.
    let mut foreign = entries.clone();
    let mut f = entries[3].as_object().unwrap().clone();
    f.insert("detail".into(), Value::from("forged"));
    foreign.insert(0, Value::Object(f));
    assert!(matches!(hash_chain::check(&foreign), Check::Fail(_)));
    // Reordering: swap entries 4 and 7.
    let mut reordered = entries.clone();
    reordered.swap(4, 7);
    assert!(matches!(hash_chain::check(&reordered), Check::Fail(_)));
    // Interior removal.
    let mut removed = entries.clone();
    removed.remove(6);
    assert!(matches!(hash_chain::check(&removed), Check::Fail(_)));
}

#[test]
fn noter_export_one_byte_tamper_detected_and_named() {
    let (_export, entries) = noter_export();
    let mut ledger = AnchorLedger::new();
    let anchor = ledger
        .append("noter", "test-key-id", "00", &entries, "2026-11-24T00:00:00Z")
        .unwrap();
    // One byte of local history changes: 'event-3' -> 'event-X'.
    let mut tampered = entries.clone();
    tampered[3]
        .as_object_mut()
        .unwrap()
        .insert("detail".into(), Value::from("event-X"));
    match check_anchor(&tampered, &anchor) {
        Check::Fail(reasons) => {
            let joined = reasons.join(" | ");
            assert!(
                joined.contains("merkle_root"),
                "failure must name the anchor mismatch field: {joined}"
            );
        }
        other => panic!("tampered chain must FAIL anchor check, got {other:?}"),
    }
    // And the bare chain organelle names the seal mismatch too.
    match hash_chain::check(&tampered) {
        Check::Fail(reasons) => {
            assert!(reasons.iter().any(|r| r.contains("seal mismatch")));
        }
        other => panic!("tampered chain must FAIL chain check, got {other:?}"),
    }
}

#[test]
fn hopped_off_exported_anchor_verifies_standalone() {
    let (_export, entries) = noter_export();
    let mut ledger = AnchorLedger::new();
    // Hop on: registration anchor (empty chain), then a checkpoint.
    let _reg = ledger
        .append("noter", "test-key-id", "00", &[], "2026-11-24T00:00:00Z")
        .unwrap();
    let anchor = ledger
        .append("noter", "test-key-id", "00", &entries, "2026-11-24T01:00:00Z")
        .unwrap();
    assert_eq!(ledger.verify(), Check::Pass);
    // Hop off: the ledger is gone; only the exported anchor record and
    // the local chain remain. Standalone verification must still pass.
    let exported = serde_json::to_string(&Value::Object(anchor)).unwrap();
    drop(ledger);
    let parsed: Value = serde_json::from_str(&exported).unwrap();
    let aobj = parsed.as_object().unwrap();
    assert_eq!(check_anchor(&entries, aobj), Check::Pass);
}

// ---------------------------------------------------------------------
// Manifest pin — the IRX-117 organelle set (post-fix acceptance)
// ---------------------------------------------------------------------
#[test]
fn irx117_manifest_pin_five_of_five() {
    let dir = workspace("../indy-reads/organelles");
    let codons = ["ia", "ie", "ig", "im", "iv"];
    let mut passed = 0;
    for c in codons {
        let manifest = std::fs::read(dir.join(format!("indy-reads-{c}.manifest.json")))
            .unwrap_or_else(|e| panic!("manifest {c}: {e}"));
        let receipt_text =
            std::fs::read_to_string(dir.join(format!("indy-reads-{c}.execution.json")))
                .unwrap_or_else(|e| panic!("execution {c}: {e}"));
        let receipt: Value = serde_json::from_str(&receipt_text).unwrap();
        match manifest_pin::check_receipt(&receipt, &manifest) {
            Check::Pass => passed += 1,
            other => panic!("{c}: pin must pass after the fix, got {other:?}"),
        }
    }
    assert_eq!(passed, 5, "pin verification must be 5/5");
}

// ---------------------------------------------------------------------
// Same organelles, second system: a factory-style envelope chain
// ---------------------------------------------------------------------
#[test]
fn envelope_chain_second_system_unchanged_code() {
    // A three-envelope chain minted exactly as a factory lane seals
    // receipts; the identical verify_all composition used for Noter's
    // export verifies it — no per-system code path exists to change.
    let mut prev = "GENESIS".to_string();
    let mut chain = Vec::new();
    for i in 0..3 {
        let mut payload = Map::new();
        payload.insert("kind".into(), Value::from("lane-result"));
        payload.insert("n".into(), Value::from(i));
        let env = envelope::wrap_with(
            &TEST_KEY,
            "factory-lane",
            &format!("claim-{i}"),
            "established",
            payload,
            &prev,
            "2026-11-24T00:00:00Z",
        )
        .unwrap();
        prev = env["seal"].as_str().unwrap().to_string();
        chain.push(Value::Object(env));
    }
    let checks = verify_all(&chain, Some(&TEST_KEY), None, None);
    assert!(all_pass(&checks), "envelope chain must pass: {checks:?}");
    // Wrong key fails closed at the signature organelle.
    let bad = verify_all(&chain, Some(&[0x11; 32]), None, None);
    assert!(!all_pass(&bad));
}
