use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use malo_core::check::{
    IndexGovEntry, StagedFile, StagedIndexGovernance, run_check,
    run_check_staged_blobs_with_governance,
};
use malo_core::init::{
    MANIFEST_REL_PATH, MARKER_BEGIN, MARKER_END, RULES_REL_PATH, build_manifest_content,
};

use crate::common::TestResult;

/// HARDENING-ID: shard_024-H01 | RISK: Timeout | TARGET: crates/malo-core/src/check.rs:1043 verify_manifest
#[test]
#[cfg(unix)]
fn shard_024_h01_verify_manifest_fifo_must_not_hang() -> TestResult {
    use std::fs::OpenOptions;
    use std::os::unix::fs::OpenOptionsExt;
    use std::process::Command;
    use std::sync::mpsc;
    use std::time::Duration;

    let tmp = tempfile::tempdir()?;
    let malo_dir = tmp.path().join(".malo");
    std::fs::create_dir(&malo_dir)?;
    let manifest_path = malo_dir.join("manifest.sha256");
    let status = Command::new("mkfifo").arg(&manifest_path).status()?;
    assert!(status.success(), "mkfifo failed for manifest.sha256");

    let repo_path = tmp.path().to_path_buf();
    let (tx, rx) = mpsc::channel();
    let worker = std::thread::spawn(move || {
        let res = run_check(&repo_path, None);
        let _ = tx.send(res);
    });

    match rx.recv_timeout(Duration::from_secs(2)) {
        Ok(Ok(report)) => {
            let _ = worker.join();
            assert!(
                report
                    .findings
                    .iter()
                    .any(|f| f.rule_id.starts_with("MALO-TMP-")),
                "FIFO manifest.sha256 must fail closed with a MALO-TMP-* finding"
            );
            Ok(())
        }
        Ok(Err(_)) => {
            let _ = worker.join();
            Ok(())
        }
        Err(_) => {
            // Unblock the reader thread cleanly via non-blocking write-open + immediate close.
            let mut unblocked = false;
            for _ in 0..10 {
                if OpenOptions::new()
                    .write(true)
                    .custom_flags(libc::O_NONBLOCK)
                    .open(&manifest_path)
                    .is_ok()
                {
                    unblocked = true;
                    break;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            if unblocked {
                let _ = worker.join();
            }
            Err("verify_manifest blocked indefinitely on FIFO .malo/manifest.sha256".into())
        }
    }
}

/// HARDENING-ID: shard_024-H02 | RISK: IO | TARGET: crates/malo-core/src/check.rs:990 verify_manifest
#[test]
fn shard_024_h02_verify_manifest_non_utf8_adapter_must_still_emit_tmp006() -> TestResult {
    let tmp = tempfile::tempdir()?;
    std::fs::create_dir(tmp.path().join(".malo"))?;
    let rules = "# rules\n";
    std::fs::write(tmp.path().join(RULES_REL_PATH), rules)?;
    let manifest = build_manifest_content(&[(RULES_REL_PATH.to_owned(), rules.to_owned())])?;
    std::fs::write(tmp.path().join(MANIFEST_REL_PATH), manifest)?;

    let mut agents_bytes = format!("{MARKER_BEGIN}\nrules\n{MARKER_END}\n").into_bytes();
    agents_bytes.push(0xFF);
    std::fs::write(tmp.path().join("AGENTS.md"), agents_bytes)?;

    let report = run_check(tmp.path(), None)?;
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.rule_id == "MALO-TMP-006" && f.path == "AGENTS.md"),
        "single invalid UTF-8 byte in unsealed AGENTS.md must not suppress MALO-TMP-006"
    );
    Ok(())
}

/// HARDENING-ID: shard_024-H03 | RISK: IO | TARGET: crates/malo-core/src/check.rs:1080 collect_index_adapters_with_markers
#[test]
fn shard_024_h03_verify_manifest_from_index_non_utf8_adapter_must_still_emit_tmp006() -> TestResult
{
    let tmp = tempfile::tempdir()?;
    let rules = "# rules\n";
    let manifest = build_manifest_content(&[(RULES_REL_PATH.to_owned(), rules.to_owned())])?;
    let mut agents_bytes = format!("{MARKER_BEGIN}\nrules\n{MARKER_END}\n").into_bytes();
    agents_bytes.push(0xFF);

    let mut entries = BTreeMap::new();
    entries.insert(
        RULES_REL_PATH.to_owned(),
        IndexGovEntry {
            is_symlink: false,
            bytes: Some(rules.as_bytes().to_vec()),
        },
    );
    entries.insert(
        MANIFEST_REL_PATH.to_owned(),
        IndexGovEntry {
            is_symlink: false,
            bytes: Some(manifest.as_bytes().to_vec()),
        },
    );
    entries.insert(
        "AGENTS.md".to_owned(),
        IndexGovEntry {
            is_symlink: false,
            bytes: Some(agents_bytes.clone()),
        },
    );
    let gov = StagedIndexGovernance {
        entries,
        deleted_paths: BTreeSet::new(),
    };
    let staged = [StagedFile {
        rel_path: PathBuf::from("AGENTS.md"),
        index_bytes: Some(agents_bytes),
        is_git_symlink: false,
    }];

    let report = run_check_staged_blobs_with_governance(tmp.path(), &staged, Some(&gov))?;
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.rule_id == "MALO-TMP-006" && f.path == "AGENTS.md"),
        "single invalid UTF-8 byte in staged unsealed AGENTS.md must not suppress MALO-TMP-006"
    );
    Ok(())
}
