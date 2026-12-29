use malo_core::levels::{SecurityLevel, preview_transition};

/// QUARANTINE: crates/malo-core/src/levels.rs:93 | `preview_transition(SystemShield, Portable | Hardened)` reports `requires_elevation = false` and lists `automatic_changes` modifying `malo.toml`, even though `malo level set` and UI refuse downgrading from Level 3 without manual root rollback (`docs/INSTALL_LEVEL3.md`). | Should `preview_transition` flag downgrades from `SystemShield` as requiring manual/elevated rollback with empty `automatic_changes`?
#[test]
#[ignore = "QUARANTINE_PREPROD: downgrade preview from SystemShield contradicts CLI/UI refusal in audit_level.rs:507"]
fn downgrade_preview_from_system_shield_reflects_manual_rollback() {
    for target in [SecurityLevel::Portable, SecurityLevel::Hardened] {
        let preview = preview_transition(SecurityLevel::SystemShield, target);
        assert!(preview.requires_elevation);
        assert!(preview.automatic_changes.is_empty());
        assert!(!preview.manual_steps.is_empty());
    }
}

/// QUARANTINE: crates/malo-core/src/levels.rs:98 | `preview_transition(Hardened, Portable)` warns about losing "La protection temps réel" even though real-time OS protection only exists at Level 3 (`SystemShield`). | Should the warning text for `Hardened -> Portable` mention only the Level 2 IPC daemon and not real-time OS protection?
#[test]
#[ignore = "QUARANTINE_PREPROD: Level 2 to Level 1 warning mentions real-time protection that only exists at Level 3"]
fn hardened_to_portable_warning_scoped_to_level2() {
    let preview = preview_transition(SecurityLevel::Hardened, SecurityLevel::Portable);
    assert!(
        preview
            .warnings
            .iter()
            .all(|w| !w.contains("protection temps réel"))
    );
}

/// QUARANTINE: crates/malo-core/src/levels.rs:87 | `preview_transition(level, level)` returns the full change/manual-step plan even when `from == to` (no transition needed). | Should same-level previews return empty `automatic_changes` and `manual_steps` instead of repeating transition steps?
#[test]
#[ignore = "QUARANTINE_PREPROD: same-level preview currently repeats transition steps instead of reporting a no-op"]
fn same_level_preview_is_noop() {
    for level in [
        SecurityLevel::Portable,
        SecurityLevel::Hardened,
        SecurityLevel::SystemShield,
    ] {
        let preview = preview_transition(level, level);
        assert!(preview.automatic_changes.is_empty());
        assert!(preview.manual_steps.is_empty());
    }
}
