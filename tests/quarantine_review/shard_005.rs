/// QUARANTINE: crates/malo-cli/src/commands/guard.rs:793 | run_level3_daemon refuses to start (mounted_count == 0) when protected_dirs is empty even if protected_files globs are configured, and protected_files globs are only intercepted on filesystems containing a protected_dir | Should Level 3 remain strictly bound to mounts containing protected_dirs or also support explicit mount roots for protected_files-only policies?
#[test]
#[ignore = "QUARANTINE_PREPROD: Level 3 mount coverage for protected_files-only configs is an architectural tradeoff"]
fn level3_requires_protected_dirs_even_when_protected_files_configured() {
    // Requires explicit product decision on whether protected_files-only Level 3 configs should
    // mark additional mount points or continue failing closed when protected_dirs is empty.
}

/// QUARANTINE: crates/malo-cli/src/commands/guard.rs:785 | run_level3_daemon installs FAN_OPEN_PERM | FAN_MARK_FILESYSTEM marks even when guard.enabled = false (answering FAN_ALLOW to every event) | Should Level 3 refuse to start when guard.enabled is false instead of installing pass-through kernel marks?
#[test]
#[ignore = "QUARANTINE_PREPROD: ambiguous whether guard.enabled=false in Level 3 should fail startup or run pass-through"]
fn level3_allows_startup_when_guard_enabled_is_false() {
    // Requires explicit decision on whether guard.enabled=false in SystemShield mode should abort
    // daemon startup or continue running as a pass-through fanotify loop.
}

/// QUARANTINE: crates/malo-cli/src/commands/guard.rs:942 | killswitch_allows_access shares a single 60s last_ks_log cooldown across Active, Restricted, and TamperedOrInvalid (enforcement stays fail-closed immediately) | Should audit cooldowns be tracked per KillswitchStatus variant so transitions to TamperedOrInvalid are always logged immediately?
#[test]
#[ignore = "QUARANTINE_PREPROD: shared 60s kill-switch alert cooldown is an audit observability tradeoff"]
fn level3_killswitch_shares_alert_cooldown_across_status_variants() {
    // Requires explicit decision on whether per-variant audit alert cooldowns are desired
    // (enforcement already fails closed immediately on Restricted/TamperedOrInvalid).
}
