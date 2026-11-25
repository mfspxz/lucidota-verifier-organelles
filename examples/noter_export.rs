//! Produce a real Noter auditlog + canonical chain export for the
//! CLI proof battery: noter_export <log-path> <export-path> <manifest-hash>
//! Writes 12 chained security events with the shipped noter-auditlog
//! crate, verifies the chain with the crate's own verifier, then emits
//! the lucidota-chain-export/1 document.

use std::io::Write;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let log_path = std::path::PathBuf::from(&args[1]);
    let export_path = &args[2];
    let manifest_hash = &args[3];
    let _ = std::fs::remove_file(&log_path);
    let log = noter_auditlog::AuditLog::open(&log_path).unwrap();
    let kinds = [
        noter_auditlog::EventKind::UnlockFailed,
        noter_auditlog::EventKind::DecryptFailed,
        noter_auditlog::EventKind::EnvelopeRejected,
        noter_auditlog::EventKind::UnknownWriter,
    ];
    for i in 0..12 {
        log.record(kinds[i % kinds.len()], &format!("event-{i}"))
            .unwrap();
    }
    drop(log);
    let n = noter_auditlog::verify_chain(&log_path).unwrap();
    assert_eq!(n, 12);
    let export =
        noter_auditlog::export_canonical(&log_path, "noter", "unkeyed", manifest_hash)
            .unwrap();
    let mut f = std::fs::File::create(export_path).unwrap();
    writeln!(
        f,
        "{}",
        serde_json::to_string_pretty(&export).unwrap()
    )
    .unwrap();
    println!("export written: 12 chained entries, chain verified by noter-auditlog::verify_chain");
}
