// Quarantine review items for crates/malo-cli/src/commands/ssh_extra.rs (lines 1081..=1530).

use std::fs;
use std::path::PathBuf;

use malo_core::audit::{
    AuditCategory, AuditDecision, AuditEventInput, AuditRisk, GENESIS_HASH, build_entry,
    serialize_entry_jsonl,
};
use tempfile::TempDir;

use crate::common::{TestResult, path_str, run_malo, stderr_str, stdout_str};

fn write_config() -> TestResult<(TempDir, PathBuf)> {
    let dir = tempfile::tempdir()?;
    let cfg_path = dir.path().join("malo.toml");
    let toml = r#"schema_version = 1
security_level = 1

[guard]
notify_before_popup = false

[[ssh.hosts]]
alias = "dev-api"
environment = "dev"
target = "ops@10.0.0.1"
"#;
    fs::write(&cfg_path, toml)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&cfg_path, fs::Permissions::from_mode(0o600))?;
    }
    Ok((dir, cfg_path))
}

/// QUARANTINE: crates/malo-cli/src/commands/ssh_extra.rs:1437-1441 | `run_ssh_log` silently skips malformed/tampered JSONL lines (and omits rotated segments) instead of failing closed or warning like `malo audit tail` | Should `malo ssh log` fail or warn on corrupted JSONL lines and include rotated archive segments?
#[test]
#[ignore = "QUARANTINE_PREPROD: confirm whether ssh log should fail/warn on corrupted JSONL lines and read archived segments"]
fn ssh_log_corrupted_jsonl_line_policy() -> TestResult {
    let (dir, cfg) = write_config()?;
    let e1 = build_entry(
        1,
        GENESIS_HASH,
        &AuditEventInput {
            category: AuditCategory::Ssh,
            action: "ssh_exec",
            decision: AuditDecision::Allow,
            target: "dev-api",
            actor: "human",
            risk: AuditRisk::Low,
            detail: "ok",
        },
    )?;
    let content = format!(
        "{}{{not-valid-json}}\n",
        serialize_entry_jsonl(&e1)?
    );
    fs::write(dir.path().join("audit.jsonl"), content)?;

    let out = run_malo(&cfg, &["ssh", "log", "-n", "10"])?;
    assert_eq!(out.status.code(), Some(1));
    assert!(!stderr_str(&out).is_empty());
    Ok(())
}

/// QUARANTINE: crates/malo-cli/src/commands/ssh_extra.rs:1175-1186 | `run_cp` offers `AllowUntilReboot` directory-wide grants (`scp <direction> (<remote_dir>/*)`) without rejecting or normalizing `..` segments in `remote_path` | Should `AllowUntilReboot` remain enabled at directory granularity for `scp` (and without `..` normalization)?
#[test]
#[ignore = "QUARANTINE_PREPROD: review directory-wide AllowUntilReboot scope for scp including unnormalized '..' paths"]
fn cp_allow_until_reboot_dotdot_remote_path_policy() -> TestResult {
    let (dir, cfg) = write_config()?;
    let local = dir.path().join("file.txt");
    fs::write(&local, "data")?;

    let out = run_malo(
        &cfg,
        &[
            "ssh",
            "cp",
            path_str(&local)?,
            "dev-api:/tmp/safe/../etc/file.txt",
            "-n",
        ],
    )?;
    assert_eq!(out.status.code(), Some(1));
    assert!(!stdout_str(&out).contains("Mode --dry-run"));
    Ok(())
}

/// QUARANTINE: crates/malo-cli/src/commands/ssh_extra.rs:1273-1303,1369-1391 | `run_tunnel` and `run_copy_id` (both `Dangereux` / `High` persistent operations) pass `allow_until_reboot: true` and reuse boot-session grants | Should persistent `tunnel` and `copy-id` operations keep `AllowUntilReboot` reuse or require per-invocation approval?
#[test]
#[ignore = "QUARANTINE_PREPROD: review whether Dangereux persistent tunnel/copy-id should allow AllowUntilReboot"]
fn tunnel_and_copy_id_allow_until_reboot_policy() -> TestResult {
    let (_dir, cfg) = write_config()?;
    let out = run_malo(&cfg, &["ssh", "copy-id", "dev-api", "-n"])?;
    assert_eq!(out.status.code(), Some(0));
    Ok(())
}

/// QUARANTINE: crates/malo-cli/src/commands/ssh_extra.rs:1082-1104,1227-1254,1319-1347 | Deterministic blocks in `run_cp`, `run_tunnel`, and `run_copy_id` print to stderr via `block_ssh_op` without appending `ssh_blocked` to `audit.jsonl` (unlike `run_exec`) | Should blocked `cp`, `tunnel`, and `copy-id` attempts be audited as `ssh_blocked` for parity with `ssh exec`?
#[test]
#[ignore = "QUARANTINE_PREPROD: confirm whether blocked ssh cp/tunnel/copy-id attempts should append ssh_blocked audit entries"]
fn blocked_cp_tunnel_copy_id_audit_parity() -> TestResult {
    let (dir, cfg) = write_config()?;
    let out = run_malo(&cfg, &["ssh", "tunnel", "unknown-host", "8080", "-n"])?;
    assert_eq!(out.status.code(), Some(1));
    assert!(dir.path().join("audit.jsonl").exists());
    Ok(())
}

/// QUARANTINE: crates/malo-cli/src/commands/ssh_extra.rs:1485-1513 | `handle_simple_mock` records `AuditRisk::Low` on `MockDecision::Allow` regardless of subcommand risk and discards `append_audit` errors (`let _ = ...`) unlike `ssh.rs::handle_mock_decision` | Should `handle_simple_mock` preserve the real `AuditRisk` and report audit write failures on stderr?
#[test]
#[ignore = "QUARANTINE_PREPROD: confirm mock audit risk fidelity and stderr reporting parity in handle_simple_mock"]
fn simple_mock_audit_risk_and_error_reporting_parity() -> TestResult {
    let (_dir, cfg) = write_config()?;
    let out = run_malo(
        &cfg,
        &["ssh", "tunnel", "dev-api", "8080:5432", "--mock-decision", "allow"],
    )?;
    assert_eq!(out.status.code(), Some(0));
    Ok(())
}
