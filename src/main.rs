//! lucidota-verify — CLI composition of the six verifier organelles.
//!
//!   lucidota-verify verify --file <chain.jsonl|export.json>
//!       [--key-file <hex key file> | --key-hex <hex>]
//!       [--policy <policy.json>] [--manifest <file>] [--anchor <anchor.json>]
//!   lucidota-verify anchor --file <chain> --ledger <anchors.jsonl>
//!       --system-id <id> --key-id <id> --manifest <file> [--ts <rfc3339>]
//!   lucidota-verify check-anchor --file <chain> --anchor <anchor.json>
//!   lucidota-verify pin --manifest <file> --receipt <file>
//!
//! Exit 0 = every organelle passes; exit 1 = a named failure; exit 2 =
//! usage / IO error. Verdicts print as JSON. Keys are read from files or
//! hex args and are never printed.

use serde_json::{Map, Value};
use std::process::ExitCode;
use verifier_organelles::anchor::{self, AnchorLedger};
use verifier_organelles::grant_policy::Policy;
use verifier_organelles::{canon, manifest_pin, verify_all, Check};

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("lucidota-verify: {e}");
            ExitCode::from(2)
        }
    }
}

fn arg<'a>(args: &'a [String], name: &str) -> Option<&'a str> {
    args.windows(2)
        .find(|w| w[0] == name)
        .map(|w| w[1].as_str())
}

fn need<'a>(args: &'a [String], name: &str) -> Result<&'a str, String> {
    arg(args, name).ok_or_else(|| format!("missing required {name}"))
}

/// Load a chain from a file: a chain-export document (object with
/// `entries`), a single envelope object, or JSONL chained records.
fn load_chain(path: &str) -> Result<(Vec<Value>, Option<Map<String, Value>>), String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("read {path}: {e}"))?;
    let trimmed = text.trim_start();
    if trimmed.starts_with('{') {
        if let Ok(v) = serde_json::from_str::<Value>(&text) {
            if let Some(obj) = v.as_object() {
                if let Some(entries) = obj.get("entries").and_then(|e| e.as_array()) {
                    return Ok((entries.clone(), Some(obj.clone())));
                }
                return Ok((vec![v], None));
            }
        }
    }
    let mut out = Vec::new();
    for (n, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let v: Value = serde_json::from_str(line)
            .map_err(|e| format!("{path} line {}: {e}", n + 1))?;
        out.push(v);
    }
    Ok((out, None))
}

fn load_key(args: &[String]) -> Result<Option<Vec<u8>>, String> {
    if let Some(hexkey) = arg(args, "--key-hex") {
        return canon::unhex(hexkey.trim()).map(Some);
    }
    if let Some(path) = arg(args, "--key-file") {
        let t = std::fs::read_to_string(path).map_err(|_| {
            "key file unavailable — cannot authenticate envelopes".to_string()
        })?;
        return canon::unhex(t.trim()).map(Some);
    }
    Ok(None)
}

fn print_checks(checks: &[(String, Check)]) -> ExitCode {
    let mut all = true;
    let mut arr = Vec::new();
    for (name, c) in checks {
        let (status, reasons): (&str, Vec<String>) = match c {
            Check::Pass => ("pass", Vec::new()),
            Check::Fail(r) => {
                all = false;
                ("fail", r.clone())
            }
            Check::NotApplicable(why) => ("not-applicable", vec![why.clone()]),
        };
        arr.push(serde_json::json!({"organelle": name, "status": status, "reasons": reasons}));
    }
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "verdict": if all { "PASS" } else { "FAIL" },
            "checks": arr,
        }))
        .unwrap()
    );
    if all {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

fn run(args: &[String]) -> Result<ExitCode, String> {
    let cmd = args.first().map(|s| s.as_str()).unwrap_or("");
    match cmd {
        "verify" => {
            let file = need(args, "--file")?;
            let (records, _meta) = load_chain(file)?;
            let key = load_key(args)?;
            let policy = match arg(args, "--policy") {
                Some(p) => {
                    let t = std::fs::read_to_string(p)
                        .map_err(|e| format!("read policy {p}: {e}"))?;
                    Some(
                        serde_json::from_str::<Policy>(&t)
                            .map_err(|e| format!("policy parse: {e}"))?,
                    )
                }
                None => None,
            };
            let manifest = match arg(args, "--manifest") {
                Some(m) => Some(std::fs::read(m).map_err(|e| format!("read manifest: {e}"))?),
                None => None,
            };
            let mut checks = verify_all(
                &records,
                key.as_deref(),
                policy.as_ref(),
                manifest.as_deref(),
            );
            if let Some(ap) = arg(args, "--anchor") {
                let t = std::fs::read_to_string(ap)
                    .map_err(|e| format!("read anchor {ap}: {e}"))?;
                let av: Value =
                    serde_json::from_str(&t).map_err(|e| format!("anchor parse: {e}"))?;
                let aobj = av
                    .as_object()
                    .ok_or_else(|| "anchor is not an object".to_string())?;
                checks.push(("anchor-check".into(), anchor::check_anchor(&records, aobj)));
            }
            Ok(print_checks(&checks))
        }
        "anchor" => {
            let file = need(args, "--file")?;
            let (records, _meta) = load_chain(file)?;
            let ledger_path = need(args, "--ledger")?;
            let system_id = need(args, "--system-id")?;
            let key_id = need(args, "--key-id")?;
            let manifest_path = need(args, "--manifest")?;
            let manifest_bytes =
                std::fs::read(manifest_path).map_err(|e| format!("read manifest: {e}"))?;
            let manifest_hash = canon::sha256_hex(&manifest_bytes);
            let mut ledger = match std::fs::read_to_string(ledger_path) {
                Ok(t) => AnchorLedger::from_jsonl(&t)?,
                Err(_) => AnchorLedger::new(),
            };
            let ts = arg(args, "--ts").map(|s| s.to_string()).unwrap_or_else(now_rfc3339);
            let rec = ledger.append(system_id, key_id, &manifest_hash, &records, &ts)?;
            std::fs::write(ledger_path, ledger.to_jsonl()?)
                .map_err(|e| format!("write ledger: {e}"))?;
            println!(
                "{}",
                serde_json::to_string_pretty(&Value::Object(rec)).unwrap()
            );
            Ok(ExitCode::SUCCESS)
        }
        "check-anchor" => {
            let file = need(args, "--file")?;
            let (records, _meta) = load_chain(file)?;
            let ap = need(args, "--anchor")?;
            let t = std::fs::read_to_string(ap).map_err(|e| format!("read anchor {ap}: {e}"))?;
            let av: Value = serde_json::from_str(&t).map_err(|e| format!("anchor parse: {e}"))?;
            let aobj = av
                .as_object()
                .ok_or_else(|| "anchor is not an object".to_string())?;
            let checks = vec![(
                "anchor-check".to_string(),
                anchor::check_anchor(&records, aobj),
            )];
            Ok(print_checks(&checks))
        }
        "pin" => {
            let manifest_path = need(args, "--manifest")?;
            let receipt_path = need(args, "--receipt")?;
            let manifest_bytes =
                std::fs::read(manifest_path).map_err(|e| format!("read manifest: {e}"))?;
            let t = std::fs::read_to_string(receipt_path)
                .map_err(|e| format!("read receipt: {e}"))?;
            let rv: Value =
                serde_json::from_str(&t).map_err(|e| format!("receipt parse: {e}"))?;
            let checks = vec![(
                "manifest-pin".to_string(),
                manifest_pin::check_receipt(&rv, &manifest_bytes),
            )];
            Ok(print_checks(&checks))
        }
        _ => Err(
            "usage: lucidota-verify <verify|anchor|check-anchor|pin> [args]".into(),
        ),
    }
}

/// RFC3339 UTC for the current time (no external clock crate).
pub fn now_rfc3339() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    rfc3339(secs)
}

pub fn rfc3339(secs: u64) -> String {
    let days = (secs / 86400) as i64;
    let rem = secs % 86400;
    let (y, m, d) = civil_from_days(days);
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        y,
        m,
        d,
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    // Howard Hinnant's civil-from-days algorithm.
    let z = z + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}
