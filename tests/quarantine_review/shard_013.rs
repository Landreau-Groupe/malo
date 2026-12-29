use crate::common::TestResult;

/// QUARANTINE: crates/malo-cli/src/commands/ssh_extra.rs:312 | `run_host_import` reads `~/.ssh/config` (a default protected glob `**/.ssh/config`) or any `--file` regular file <= 256 KiB without guard approval and prints parsed aliases/targets to stdout | Should `malo ssh host import` (including `--file` and `--dry-run`) require human approval before reading `~/.ssh/config` or remain directly usable for CLI migration?
#[test]
#[ignore = "QUARANTINE_PREPROD: trade-off between CLI migration UX and protected **/.ssh/config access policy"]
fn ssh_host_import_protected_ssh_config_policy_review() -> TestResult {
    Ok(())
}

/// QUARANTINE: crates/malo-cli/src/commands/ssh_extra.rs:470 | `request_ssh_op_approval_mode` sets `allow_until_reboot: true` even when `is_prod_critical == true` (`ApprovalKind::ProdSshExec`), matching `ssh.rs:1110` | Should critical `prod` SSH operations (`connect` / `ping` under `allow_prod_approved`) continue offering session-long `AllowUntilReboot` reuse or require explicit approval per invocation?
#[test]
#[ignore = "QUARANTINE_PREPROD: security vs click-fatigue tradeoff for AllowUntilReboot on critical prod SSH operations"]
fn request_ssh_op_approval_mode_prod_allow_until_reboot_review() -> TestResult {
    Ok(())
}

/// QUARANTINE: crates/malo-cli/src/commands/ssh_extra.rs:268 | `run_host_edit` writes/overwrites `ssh-<alias>` in the vault before `ctx.save_config` runs, so a Level 2 audit write failure rolls back `malo.toml` while leaving the newly written or overwritten secret in the vault | Should `run_host_edit --password-stdin` defer or roll back the vault mutation on `save_config` failure?
#[test]
#[ignore = "QUARANTINE_PREPROD: two-step vault-then-config rollback semantics on save_config audit failure"]
fn run_host_edit_vault_write_before_save_config_review() -> TestResult {
    Ok(())
}
