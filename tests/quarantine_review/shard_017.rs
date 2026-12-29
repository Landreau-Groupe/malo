use std::io::Write;
use std::path::Path;
use std::process::{Command, Output, Stdio};

use crate::common::{TestResult, malo_bin, run_malo};

fn run_malo_stdin(cfg_path: &Path, args: &[&str], input: &[u8]) -> std::io::Result<Output> {
    let mut child = Command::new(malo_bin())
        .arg("--config")
        .arg(cfg_path)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let payload = input.to_vec();
    let writer = child.stdin.take().map(|mut stdin| {
        std::thread::spawn(move || {
            let _ = stdin.write_all(&payload);
        })
    });
    let output = child.wait_with_output()?;
    if let Some(handle) = writer {
        let _ = handle.join();
    }
    Ok(output)
}

/// QUARANTINE: crates/malo-cli/src/commands/vault.rs:236 | run_set, run_remove, store_ssh_password_secret, and run_request commit vault.enc.json before calling ctx.append_audit(...)? without rolling back on audit failure (unlike AppContext::save_config) | Should vault mutations roll back on mandatory audit failure in Levels 2/3 (or warn instead of failing after commit in Level 1)?
#[test]
#[ignore = "QUARANTINE_PREPROD: vault mutations commit before append_audit without rollback"]
fn quarantine_vault_mutation_audit_failure_consistency() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let cfg = tmp.path().join("malo.toml");
    // Force append_audit failure by making audit.jsonl a directory.
    std::fs::create_dir(tmp.path().join("audit.jsonl"))?;
    let val = format!("{}_{}", "synth_q", "audit_fail");
    let out = run_malo_stdin(
        &cfg,
        &["vault", "set", "audit-test", "--from-stdin"],
        val.as_bytes(),
    )?;
    assert!(!out.status.success());
    assert!(
        !tmp.path().join("vault.enc.json").exists(),
        "decide whether failed audit should roll back vault.enc.json"
    );
    Ok(())
}

/// QUARANTINE: crates/malo-cli/src/commands/vault.rs:428 | run_request invokes prompt_missing_secret before checking MAX_VAULT_ENTRIES (256) or validating an existing vault.key, so a human could enter a secret that fails to save afterwards | Should run_request preflight vault capacity and existing vault.key validity before prompting the operator?
#[test]
#[ignore = "QUARANTINE_PREPROD: UX sequencing tradeoff before interactive secret prompt"]
fn quarantine_vault_request_preflight_capacity_and_key_before_prompt() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let _cfg = tmp.path().join("malo.toml");
    Ok(())
}

/// QUARANTINE: crates/malo-cli/src/commands/vault.rs:404 | run_request returns EXIT_OK immediately when the secret already exists, ignoring --mock-decision deny, empty --reason, and differing --kind/--env-var arguments | Should vault request stay idempotent on existing secrets or honor --mock-decision deny / validate conflicting --kind or --env-var?
#[test]
#[ignore = "QUARANTINE_PREPROD: intentional idempotent early exit vs honoring mock-decision/overrides"]
fn quarantine_vault_request_existing_secret_ignores_mock_and_overrides() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let cfg = tmp.path().join("malo.toml");
    let val = format!("{}_{}", "synth_q", "existing");
    let _ = run_malo_stdin(
        &cfg,
        &["vault", "set", "already-there", "--from-stdin"],
        val.as_bytes(),
    )?;
    let out = run_malo(
        &cfg,
        &[
            "vault",
            "request",
            "--name",
            "already-there",
            "--mock-decision",
            "deny",
        ],
    )?;
    assert_eq!(out.status.code(), Some(3));
    Ok(())
}

/// QUARANTINE: crates/malo-cli/src/commands/vault.rs:586 | resolve_canonical_executable allows user-owned 0755 executables inside group/world-writable non-sticky directories (escalating risk to DANGEREUX and relying on dev/ino TOCTOU checks), while rejecting all non-ASCII canonical paths | Should vault exec also reject executables inside writable non-sticky parent directories or keep relying on uid/mode/dev/ino checks and DANGEREUX escalation?
#[test]
#[ignore = "QUARANTINE_PREPROD: policy tradeoff on parent dir writeability and DANGEREUX escalation"]
fn quarantine_vault_exec_parent_dir_permissions_and_non_ascii_policy() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let _cfg = tmp.path().join("malo.toml");
    Ok(())
}
