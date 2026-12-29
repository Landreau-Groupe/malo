use malo_os::notify::{SystemNotifyOutcome, wait_system_notification_before_popup};

use crate::common::{TestResult, repo_root};

/// QUARANTINE: crates/malo-os/src/notify.rs:631 | wait_system_notification_before_popup does not reject empty/whitespace/control-only title or body up front (unlike send_system_notice at lines 567-573), leaving Windows to substitute 'Malo' and Linux to pass empty strings to notify-send | Should wait_system_notification_before_popup return Unavailable immediately without creating state_dir or invoking an OS backend when sanitized title or body is empty?
#[test]
#[ignore = "QUARANTINE_PREPROD: confirm empty title/body handling policy in wait_system_notification_before_popup"]
fn wait_popup_empty_title_and_body_policy() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let state_dir = tmp.path().join("should_not_exist");
    let outcome = wait_system_notification_before_popup("", "   ", 5, true, &state_dir);
    assert_eq!(outcome, SystemNotifyOutcome::Unavailable);
    assert!(!state_dir.exists());
    Ok(())
}

/// QUARANTINE: crates/malo-os/src/notify.rs:662 | On non-WSL2 Linux, wait_system_notification_before_popup calls ensure_notification_icon_file(state_dir) unconditionally before checking DBUS_SESSION_BUS_ADDRESS or notify-send availability (creating state_dir and malo-icon.png even when returning Unavailable), whereas send_system_notice checks backend availability first | Should wait_system_notification_before_popup skip creating state_dir and writing malo-icon.png when no notification backend is available?
#[test]
#[ignore = "QUARANTINE_PREPROD: confirm whether headless Linux wait_system_notification_before_popup may write malo-icon.png"]
fn wait_popup_headless_linux_icon_dir_side_effect() -> TestResult {
    let src = std::fs::read_to_string(repo_root().join("crates/malo-os/src/notify.rs"))?;
    let (_, body) = src
        .split_once("pub fn wait_system_notification_before_popup(")
        .ok_or("missing wait_system_notification_before_popup")?;
    let (_, linux_arm) = body
        .split_once("#[cfg(target_os = \"linux\")]")
        .ok_or("missing linux arm")?;
    let icon_pos = linux_arm
        .find("ensure_notification_icon_file(state_dir)")
        .ok_or("missing ensure_notification_icon_file call")?;
    let wsl_pos = linux_arm
        .find("detect_wsl2()")
        .ok_or("missing detect_wsl2 check")?;
    assert!(
        icon_pos > wsl_pos,
        "icon file is materialized before checking WSL2/D-Bus availability"
    );
    Ok(())
}

/// QUARANTINE: crates/malo-os/src/notify.rs:447 | run_linux_desktop_notification treats any non-zero exit status from notify-send --wait --action=default=Ouvrir as older libnotify (< 0.8), calls linux_notice a second time, and returns Unavailable (opening the approval window directly) | Should runtime D-Bus/daemon errors be distinguished from unsupported CLI flags and fail closed as Dismissed instead of falling back to Unavailable?
#[test]
#[ignore = "QUARANTINE_PREPROD: confirm fail-open Unavailable vs fail-closed Dismissed on notify-send non-zero exit"]
fn linux_notify_send_nonzero_exit_falls_back_to_unavailable() -> TestResult {
    let src = std::fs::read_to_string(repo_root().join("crates/malo-os/src/notify.rs"))?;
    let (_, fn_body) = src
        .split_once("fn run_linux_desktop_notification(")
        .ok_or("missing run_linux_desktop_notification")?;
    let (_, err_branch) = fn_body
        .split_once("if !status.success() {")
        .ok_or("missing !status.success() branch")?;
    let (block, _) = err_branch
        .split_once('}')
        .ok_or("missing end of !status.success() branch")?;
    assert!(
        !block.contains("SystemNotifyOutcome::Unavailable"),
        "all non-zero notify-send exits currently fall back to Unavailable"
    );
    Ok(())
}

/// QUARANTINE: crates/malo-os/src/notify.rs:213 | ensure_notification_icon_file creates malo-icon.png with mode 0o644 inside the 0o700 state_dir (for compatibility with external daemons/WSL interop) | Should malo-icon.png be tightened to owner-only mode 0o600 on Unix, or remain 0o644 inside the 0o700 directory?
#[test]
#[ignore = "QUARANTINE_PREPROD: confirm Unix file mode 0o644 vs 0o600 for cached notification icon"]
fn notification_icon_file_unix_mode_0644_vs_0600() -> TestResult {
    let src = std::fs::read_to_string(repo_root().join("crates/malo-os/src/notify.rs"))?;
    let (_, fn_body) = src
        .split_once("fn ensure_notification_icon_file(")
        .ok_or("missing ensure_notification_icon_file")?;
    assert!(
        fn_body.contains("opts.mode(0o600)"),
        "malo-icon.png currently uses mode 0o644 inside the 0o700 state_dir"
    );
    Ok(())
}

/// QUARANTINE: crates/malo-os/src/notify.rs:519 | On macOS, run_macos_notification maps any terminal-notifier exit that does not print @TIMEOUT, @CONTENTCLICKED, or @CLOSED (such as @ACTIONCLICKED or non-zero exit) to Unavailable (opening the approval window directly) | Should unrecognized or non-zero terminal-notifier exits remain Unavailable (usability fallback) or fail closed as Dismissed?
#[test]
#[ignore = "QUARANTINE_PREPROD: confirm fail-open Unavailable vs fail-closed Dismissed on unrecognized terminal-notifier output"]
fn macos_terminal_notifier_unknown_exit_returns_unavailable() -> TestResult {
    let src = std::fs::read_to_string(repo_root().join("crates/malo-os/src/notify.rs"))?;
    let (_, fn_body) = src
        .split_once("fn run_macos_notification(")
        .ok_or("missing run_macos_notification")?;
    let (_, end_block) = fn_body
        .split_once("if stdout.contains(\"@CLOSED\")")
        .ok_or("missing @CLOSED branch")?;
    assert!(
        !end_block.contains("return SystemNotifyOutcome::Unavailable;\n    }"),
        "unrecognized terminal-notifier outcome currently returns Unavailable"
    );
    Ok(())
}
