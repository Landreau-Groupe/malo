/// QUARANTINE: crates/malo-cli/src/commands/vault.rs:1194 | `confirm_stored_secrets_if_needed` computes the `AllowUntilReboot` grant ID from `(name, env_var, cmd_preview)` without including `stored_fingerprint`, so rotating a secret value reuses the prior boot grant silently. | Should rotating or replacing a secret's value invalidate existing `AllowUntilReboot` `vault_exec` boot grants for that secret name?
#[test]
#[ignore = "QUARANTINE_PREPROD: policy decision on whether secret rotation invalidates AllowUntilReboot boot grants"]
fn secret_rotation_invalidates_boot_grant_policy() {
    let id_before = malo_os::boot_grants::compute_id("vault_exec", "api-tok", "api-tok=API_TOK\0curl");
    let id_after = malo_os::boot_grants::compute_id("vault_exec", "api-tok", "api-tok=API_TOK\0curl");
    assert_eq!(id_before, id_after);
}

/// QUARANTINE: crates/malo-cli/src/commands/vault.rs:1194 | `confirm_stored_secrets_if_needed` binds the `AllowUntilReboot` grant only to the canonical command string (`cmd_preview`), not the binary inode (`dev`/`ino`) or content digest. | Should replacing an executable at an approved path invalidate existing `AllowUntilReboot` `vault_exec` boot grants?
#[test]
#[ignore = "QUARANTINE_PREPROD: policy decision on whether executable replacement invalidates AllowUntilReboot boot grants"]
fn executable_replacement_invalidates_boot_grant_policy() {
    let id_v1 = malo_os::boot_grants::compute_id(
        "vault_exec",
        "api-tok",
        "api-tok=API_TOK\0/usr/local/bin/tool",
    );
    assert_eq!(id_v1.len(), 64);
}

/// QUARANTINE: crates/malo-cli/src/commands/vault.rs:1209 | `confirm_stored_secrets_if_needed` accepts `AllowUntilReboot` regardless of `RiskLevel` (including `DANGEREUX` commands like `curl`, `git`, `python3`, or non-system binaries). | Should `AllowUntilReboot` remain enabled for `DANGEREUX` `vault_exec` commands, or require per-invocation approval like critical `prod`/`sudo` prompts?
#[test]
#[ignore = "QUARANTINE_PREPROD: policy decision on AllowUntilReboot availability for DANGEREUX vault_exec commands"]
fn allow_until_reboot_for_dangerous_vault_exec_policy() {
    assert_eq!(malo_core::ssh::RiskLevel::Dangereux.label_fr(), "DANGEREUX");
}

/// QUARANTINE: crates/malo-cli/src/commands/vault.rs:1185 | `secret_pairs` is sorted before hashing `boot_id`, but `scope` preserves CLI `--secret` order (`a,b` vs `b,a`), causing distinct grant IDs for the same set of secrets. | Should `scope` be sorted so identical multi-secret sets share a single `AllowUntilReboot` grant regardless of `--secret` flag order?
#[test]
#[ignore = "QUARANTINE_PREPROD: consistency question on sorting multi-secret scope in vault_exec boot grant IDs"]
fn multi_secret_scope_order_independence_policy() {
    let id_ab = malo_os::boot_grants::compute_id(
        "vault_exec",
        "a,b",
        "a=A,b=B\0/usr/bin/tool",
    );
    let id_ba = malo_os::boot_grants::compute_id(
        "vault_exec",
        "b,a",
        "a=A,b=B\0/usr/bin/tool",
    );
    assert_ne!(id_ab, id_ba);
}
