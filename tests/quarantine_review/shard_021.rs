use crate::common::TestResult;

/// QUARANTINE: crates/malo-cli/src/main.rs:139 | `dispatch_popup` hardcodes `portable = false` and `state_dir = Path::new("")` in `context::guard_notification_gate`, omitting notification icons on Linux and ignoring `--portable` on Windows/WSL2 (allowing `HKCU` registry writes). | Should `dispatch_popup` forward `cli.portable` and resolve a safe `state_dir` for `--stdio-approval-notify` instead of hardcoding `false` and `""`?
#[test]
#[ignore = "QUARANTINE_PREPROD: confirm whether popup --stdio-approval-notify should honor --portable and resolve a state_dir for notification icons"]
fn popup_stdio_approval_notify_hardcodes_portable_false_and_empty_state_dir() -> TestResult {
    Ok(())
}

/// QUARANTINE: crates/malo-cli/src/main.rs:76 | `Command::Popup` and `Command::InternalSshAskpass` skip `AppContext::load`, so explicit invalid `--config` or `--portable` global flags are silently ignored for those subcommands. | Should `malo popup` and `malo __internal-ssh-askpass` keep ignoring global `--config`/`--portable` unconditionally for isolated pipe/OpenSSH invocation, or reject invalid explicit `--config` overrides?
#[test]
#[ignore = "QUARANTINE_PREPROD: confirm whether popup and __internal-ssh-askpass should continue silently ignoring global --config/--portable"]
fn popup_and_internal_ssh_askpass_ignore_global_config_and_portable() -> TestResult {
    Ok(())
}

/// QUARANTINE: crates/malo-cli/src/main.rs:196 | `dispatch_popup` demo modes (`--demo-secret`, `--demo-ssh-host`, and default demo) return exit code `0` (`EXIT_OK`) even when `resp.decision` is `Deny` (e.g., headless fail-closed denial), unlike operational commands returning `3` (`EXIT_HUMAN_DENIED`). | Should `malo popup` demo previews keep returning exit code `0` on `Deny`, or exit `3` (`EXIT_HUMAN_DENIED`)?
#[test]
#[ignore = "QUARANTINE_PREPROD: confirm exit code contract (0 vs 3) for denied malo popup demo previews"]
fn popup_demo_modes_return_exit_ok_when_denied() -> TestResult {
    Ok(())
}

/// QUARANTINE: crates/malo-cli/src/main.rs:23 | `should_autolaunch_gui_from_bundle()` on macOS matches any `current_exe()` containing `.app/Contents/MacOS/` and any single arg starting with `-psn_`, routing to `Command::Gui` with `portable: false, config: None`. | Should macOS bundle auto-launch restrict matching strictly to `Malo.app/Contents/MacOS/malo` and numeric `-psn_0_...` arguments?
#[test]
#[ignore = "QUARANTINE_PREPROD: confirm whether macOS bundle auto-launch heuristic should stay permissive (.app/Contents/MacOS/ and -psn_ prefix) or match Malo.app strictly"]
fn macos_bundle_autolaunch_matches_any_app_bundle_and_psn_prefix() -> TestResult {
    Ok(())
}
