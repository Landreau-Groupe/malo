use std::process::Command;

use crate::common::{TestResult, malo_bin, stdout_str};

/// QUARANTINE: crates/malo-cli/src/cli.rs:321 | `--mock-decision` is exposed as a visible CLI option on 10 subcommands in release builds (simulation-only; handlers do not execute SSH/sudo or decrypt vault secrets). | Should `--mock-decision` remain visible in production CLI `--help` or be hidden/gated behind a test feature?
#[test]
#[ignore = "QUARANTINE_PREPROD: confirm whether --mock-decision should stay visible in release CLI help"]
fn mock_decision_flag_visibility_in_release_cli() -> TestResult {
    let out = Command::new(malo_bin())
        .args(["ssh", "exec", "--help"])
        .output()?;
    assert_eq!(out.status.code(), Some(0));
    assert!(!stdout_str(&out).contains("--mock-decision"));
    Ok(())
}

/// QUARANTINE: crates/malo-cli/src/cli.rs:533 | `--allow-ttl` on `guard add-dir` and `guard add-file` (line 549) is a legacy flag that enables user exclusions (`strict = false`) without creating temporary TTL authorizations. | Should `--allow-ttl` be renamed or deprecated in favor of a flag matching its actual semantics?
#[test]
#[ignore = "QUARANTINE_PREPROD: confirm deprecation/rename policy for legacy --allow-ttl flag"]
fn guard_legacy_allow_ttl_flag_naming() -> TestResult {
    let out = Command::new(malo_bin())
        .args(["guard", "add-dir", "--help"])
        .output()?;
    assert_eq!(out.status.code(), Some(0));
    assert!(!stdout_str(&out).contains("--allow-ttl"));
    Ok(())
}

/// QUARANTINE: crates/malo-cli/src/cli.rs:261 | `ssh host add` accepts structured `--user`/`--host`/`--port` alternatives to `--target`, whereas `ssh host edit` only accepts `--target`. | Should `ssh host edit` expose structured `--user`/`--host`/`--port` flags for CLI symmetry?
#[test]
#[ignore = "QUARANTINE_PREPROD: confirm CLI symmetry between ssh host add and edit"]
fn ssh_host_edit_structured_target_flags_symmetry() -> TestResult {
    let out = Command::new(malo_bin())
        .args(["ssh", "host", "edit", "--help"])
        .output()?;
    assert_eq!(out.status.code(), Some(0));
    let text = stdout_str(&out);
    assert!(text.contains("--user") && text.contains("--host") && text.contains("--port"));
    Ok(())
}
