use std::path::PathBuf;

use malo_core::check::{
    CheckCategory, CheckReport, Finding, Severity, StagedFile, run_check_staged_blobs,
};

use crate::common::TestResult;

/// QUARANTINE: crates/malo-core/src/check.rs:448 | check_git_hook_symlinks only inspects `.git/hooks/pre-commit` when `.git` itself is a real directory, skipping symlinked `.git` directories (and Git worktree files) | Should a symlinked `.git` directory itself be flagged as `MALO-SYM-002`?
#[test]
#[cfg(unix)]
#[ignore = "QUARANTINE_PREPROD: policy question whether symlinked .git dir should emit MALO-SYM-002"]
fn symlinked_git_dir_skips_hook_symlink_check() -> TestResult {
    use std::os::unix::fs::symlink;

    let ext = tempfile::tempdir()?;
    let ext_hooks = ext.path().join("hooks");
    std::fs::create_dir_all(&ext_hooks)?;
    symlink("/nonexistent_hook", ext_hooks.join("pre-commit"))?;

    let repo = tempfile::tempdir()?;
    symlink(ext.path(), repo.path().join(".git"))?;

    let report = malo_core::check::run_check(repo.path(), Some(&[]))?;
    assert!(
        report.findings.iter().any(|f| f.rule_id == "MALO-SYM-002"),
        "expected policy decision on symlinked .git directory; got {:?}",
        report.findings
    );
    Ok(())
}

/// QUARANTINE: crates/malo-core/src/check.rs:422 | When `StagedFile.index_bytes` is `None` (and `is_git_symlink` is `false`), `run_check_staged_blobs_with_governance` increments `skipped_files` and skips `check_sensitive_filename_rules` (`MALO-ENV-001`/`MALO-ENV-002`) | Should unavailable-blob staged entries for `.env` or `site_config.json` still emit sensitive-filename findings?
#[test]
#[ignore = "QUARANTINE_PREPROD: policy question whether staged .env with unavailable index_bytes should still trigger MALO-ENV-001"]
fn staged_env_with_none_index_bytes_skips_filename_rule() -> TestResult {
    let repo = tempfile::tempdir()?;
    let staged = [StagedFile {
        rel_path: PathBuf::from(".env"),
        index_bytes: None,
        is_git_symlink: false,
    }];

    let report = run_check_staged_blobs(repo.path(), &staged)?;
    assert!(
        report.findings.iter().any(|f| f.rule_id == "MALO-ENV-001"),
        "expected policy decision on staged .env with index_bytes=None; got {:?}",
        report.findings
    );
    Ok(())
}

/// QUARANTINE: crates/malo-core/src/check.rs:163 | `CheckReport::format_sarif` populates `runs[0].tool.driver.rules[].shortDescription` and `defaultConfiguration.level` from the first finding seen for a `rule_id` even when later findings with the same `rule_id` have a different message or severity (e.g. `MALO-TMP-004` High vs Critical) | Should SARIF rule metadata use stable per-rule generic descriptions and max severity?
#[test]
#[ignore = "QUARANTINE_PREPROD: SARIF metadata quirk using first finding message/severity per rule_id"]
fn sarif_rule_metadata_uses_first_finding_message_and_level() -> TestResult {
    let report = CheckReport {
        repo_root: "/repo".to_owned(),
        manifest_checked: true,
        scanned_files: 0,
        skipped_files: 0,
        truncated: false,
        findings: vec![
            Finding {
                rule_id: "MALO-TMP-004".to_owned(),
                category: CheckCategory::Tampering,
                severity: Severity::High,
                path: "a.md".to_owned(),
                line: 1,
                message: "Fichier scellé anormalement volumineux.".to_owned(),
                fingerprint: "sha256:000000000000".to_owned(),
            },
            Finding {
                rule_id: "MALO-TMP-004".to_owned(),
                category: CheckCategory::Tampering,
                severity: Severity::Critical,
                path: "b.md".to_owned(),
                line: 1,
                message: "Fichier scellé manquant ou illisible.".to_owned(),
                fingerprint: "sha256:111111111111".to_owned(),
            },
        ],
    };
    let sarif: serde_json::Value = serde_json::from_str(&report.format_sarif()?)?;
    assert_eq!(
        sarif["runs"][0]["tool"]["driver"]["rules"][0]["shortDescription"]["text"],
        "Fichier scellé manquant ou illisible."
    );
    Ok(())
}
