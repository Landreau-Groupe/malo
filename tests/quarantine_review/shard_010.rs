use std::fs;

use crate::common::{TestResult, run_malo, stdout_str};

/// QUARANTINE: crates/malo-cli/src/commands/ssh.rs:1110 | `allow_until_reboot` is set to `true` unconditionally even for `ProdSshExec` and `RawSshExec` | Should PROD or raw advanced SSH executions be allowed to persist as boot-session grants?
#[ignore = "QUARANTINE_PREPROD: policy question whether AllowUntilReboot should apply to ProdSshExec/RawSshExec"]
#[test]
fn prod_and_raw_ssh_allow_until_reboot_policy_review() -> TestResult {
    Ok(())
}

/// QUARANTINE: crates/malo-cli/src/commands/ssh.rs:814 | `run_exec` passes only `first` to `handle_mock_decision` on multi-host selectors, unlike `--dry-run` which prints every target | Should `--mock-decision` summarize and audit every host in `prepared_batch`?
#[ignore = "QUARANTINE_PREPROD: UX/audit consistency question for multi-host --mock-decision"]
#[test]
fn multi_host_mock_decision_summarizes_and_audits_all_targets() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let cfg = tmp.path().join("malo.toml");
    fs::write(
        &cfg,
        r#"
schema_version = 1
security_level = 1

[[ssh.hosts]]
alias = "dev-1"
environment = "dev"
target = "deploy@d1.example.invalid"
tags = ["pair"]

[[ssh.hosts]]
alias = "dev-2"
environment = "dev"
target = "deploy@d2.example.invalid"
tags = ["pair"]
"#,
    )?;
    let out = run_malo(
        &cfg,
        &[
            "ssh",
            "exec",
            "--host",
            "#pair",
            "--mock-decision",
            "allow",
            "--",
            "uptime",
        ],
    )?;
    let stdout = stdout_str(&out);
    assert!(stdout.contains("dev-1") && stdout.contains("dev-2"));
    Ok(())
}

/// QUARANTINE: crates/malo-cli/src/commands/ssh.rs:1358 | `Source::Manual` skips `-F none`, `StrictHostKeyChecking=yes`, `ControlPath=none`, `-n`, and `env_remove("SSH_ASKPASS")` | Should manual one-shot executions enforce the same hardened OpenSSH transport flags as saved/automatic grants?
#[ignore = "QUARANTINE_PREPROD: tradeoff between manual user SSH config/askpass ergonomics and hardened transport flags"]
#[test]
fn manual_ssh_exec_transport_hardening_policy_review() -> TestResult {
    Ok(())
}

/// QUARANTINE: crates/malo-cli/src/commands/ssh.rs:864 | When popup spawn fails (headless/GUI error), `approve_batch` logs `ssh_exec` `Deny` with actor `"human"` rather than `"system"` or `"popup_error"` | Should GUI/popup unavailability denials use a distinct audit actor from explicit human refusals?
#[ignore = "QUARANTINE_PREPROD: audit actor taxonomy question for fail-closed popup unavailability"]
#[test]
fn popup_unavailable_audit_actor_taxonomy_review() -> TestResult {
    Ok(())
}

/// QUARANTINE: crates/malo-cli/src/commands/ssh.rs:974 | `execute_approved_batch` overwrites `final_code` with the last non-zero exit code across multi-host runs | Should multi-host executions return the last, first, or highest non-zero exit code?
#[ignore = "QUARANTINE_PREPROD: multi-host exit code aggregation preference"]
#[test]
fn multi_host_exit_code_aggregation_policy_review() -> TestResult {
    Ok(())
}

/// QUARANTINE: crates/malo-cli/src/commands/ssh.rs:1123 | Legacy `allow_prod_readonly = true` (with `allow_prod_approved = false`) routes allowlisted PROD reads to non-critical `ApprovalKind::SshExec` instead of the critical red PROD window | Should legacy `allow_prod_readonly` also require the critical red window and doubled timer?
#[ignore = "QUARANTINE_PREPROD: legacy allow_prod_readonly UX vs critical red popup policy"]
#[test]
fn legacy_prod_readonly_critical_popup_policy_review() -> TestResult {
    Ok(())
}
