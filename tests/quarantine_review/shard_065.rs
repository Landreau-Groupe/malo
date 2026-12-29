use malo_core::config::Environment;
use malo_ui::backend::index_to_env;

/// QUARANTINE: crates/malo-ui/src/backend.rs:212 | index_to_env maps unknown indices (>= 3) to Environment::Dev | Should out-of-range environment indices fail closed or map to Prod instead of silently defaulting to Dev?
#[test]
#[ignore = "QUARANTINE_PREPROD: out-of-range index_to_env fallback silently selects Dev"]
fn index_to_env_unknown_index_fallback_question() {
    assert_eq!(index_to_env(99), Environment::Dev);
}

/// QUARANTINE: crates/malo-ui/src/backend.rs:232 | load_config_strict validates malo.toml leaf metadata without checking ancestor directories for symlinks or group/world write bits | Should load_config_strict reject symlinked or writable parent directories (potentially breaking symlinked dotfiles)?
#[test]
#[ignore = "QUARANTINE_PREPROD: ancestor symlink policy for malo.toml conflicts with dotfile setups"]
fn load_config_strict_ancestor_symlink_policy_question() {}

/// QUARANTINE: crates/malo-ui/src/backend.rs:516 | reload_audit_cache populates audit_cache with syntactically valid JSONL lines even when verify_audit_files reports tampering (audit_ok = false) and silently skips malformed lines | Should tampered logs display unverified rows alongside the alert banner, or withhold them until verified?
#[test]
#[ignore = "QUARANTINE_PREPROD: visibility of unverified audit rows when chain verification fails"]
fn reload_audit_cache_displays_unverified_entries_when_tampered_question() {}

/// QUARANTINE: crates/malo-ui/src/backend.rs:332 | MaloBackend::load sets initial_alert only for config_load_error and vault_load_error, leaving initial_alert = None when audit_ok is false at startup | Should audit chain tampering at startup also populate initial_alert?
#[test]
#[ignore = "QUARANTINE_PREPROD: startup initial_alert scope for broken audit chain"]
fn load_audit_failure_initial_alert_question() {}
