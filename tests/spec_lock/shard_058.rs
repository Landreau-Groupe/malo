use std::path::Path;

use malo_os::notify::{
    SystemNotifyOutcome, send_system_notice, wait_system_notification_before_popup,
};

use crate::common::{TestResult, repo_root};

#[test]
fn system_notify_outcome_contract_and_public_signatures() {
    let variants = [
        (SystemNotifyOutcome::Clicked, "Clicked"),
        (SystemNotifyOutcome::Dismissed, "Dismissed"),
        (SystemNotifyOutcome::TimedOut, "TimedOut"),
        (SystemNotifyOutcome::Unavailable, "Unavailable"),
    ];
    for (i, (lhs, label)) in variants.iter().enumerate() {
        assert_eq!(lhs.clone(), *lhs);
        assert_eq!(format!("{lhs:?}"), *label);
        for (j, (rhs, _)) in variants.iter().enumerate() {
            assert_eq!(lhs == rhs, i == j);
        }
    }

    let _notice: fn(&str, &str, bool, &Path) -> bool = send_system_notice;
    let _wait: fn(&str, &str, u64, bool, &Path) -> SystemNotifyOutcome =
        wait_system_notification_before_popup;
}

#[test]
fn send_system_notice_rejects_empty_and_sanitized_empty_fields_without_side_effects() -> TestResult
{
    let tmp = tempfile::tempdir()?;
    let missing_state_dir = tmp.path().join("must_not_be_created");

    let empty_after_sanitize = [
        "",
        "   ",
        "\r\n\t",
        "\u{001B}[31m\u{001B}[0m",
        "\u{001B}]0;unterminated",
        "\u{001B}Pseq\u{001B}\\",
        "\u{001B}c",
        "\u{202E}\u{200B}\u{E0041}\u{0000}",
    ];

    for bad in empty_after_sanitize {
        for portable in [true, false] {
            assert!(!send_system_notice(
                bad,
                "Notification valide",
                portable,
                &missing_state_dir
            ));
            assert!(!send_system_notice(
                "Malo",
                bad,
                portable,
                &missing_state_dir
            ));
        }
    }
    assert!(!send_system_notice(" ", "body", true, Path::new(".")));
    assert!(!send_system_notice("title", "\t", false, Path::new(".")));
    assert!(!missing_state_dir.exists());
    Ok(())
}

#[test]
fn embedded_notification_icon_asset_is_valid_png() -> TestResult {
    let icon_path = repo_root().join("crates/malo-os/assets/malo-icon-128.png");
    let bytes = std::fs::read(&icon_path)?;
    assert!(bytes.starts_with(b"\x89PNG\r\n\x1a\n"));
    assert!(bytes.len() > 24);
    Ok(())
}

#[test]
fn notify_source_locks_current_branding_sanitization_and_dispatch_contracts() -> TestResult {
    let src = std::fs::read_to_string(repo_root().join("crates/malo-os/src/notify.rs"))?;

    assert!(src.contains("#![forbid(unsafe_code)]"));
    assert!(src.contains(r#"include_bytes!("../assets/malo-icon-128.png")"#));
    assert!(src.contains("const MAX_NOTIF_TITLE_BYTES: usize = 120;"));
    assert!(src.contains("const MAX_NOTIF_BODY_BYTES: usize = 240;"));
    assert!(src.contains("timeout_secs.clamp(5, 300)"));

    let start_marker = "const WINDOWS_TOAST_PS_SCRIPT: &str = r#\"";
    let (_, rest) = src
        .split_once(start_marker)
        .ok_or("missing WINDOWS_TOAST_PS_SCRIPT start marker")?;
    let (ps_script, _) = rest
        .split_once("\"#;")
        .ok_or("missing WINDOWS_TOAST_PS_SCRIPT end marker")?;

    assert!(ps_script.contains("$env:MALO_NOTIF_PORTABLE -notmatch '^[01]$'"));
    assert!(ps_script.contains("if (-not $portable) {"));
    assert!(ps_script.contains("$aumid = 'Malo.Security'"));
    assert!(ps_script.contains(r"HKCU:\Software\Classes\AppUserModelId\$aumid"));
    assert!(ps_script.contains("ReparsePoint"));
    assert!(ps_script.contains("[System.Security.SecurityElement]::Escape($env:MALO_NOTIF_TITLE)"));
    assert!(ps_script.contains("[System.Security.SecurityElement]::Escape($env:MALO_NOTIF_BODY)"));
    assert!(ps_script.contains("if ([string]::IsNullOrWhiteSpace($t)) { $t = 'Malo' }"));
    assert!(ps_script.contains("Write-Output 'UNAVAILABLE'"));
    assert!(ps_script.contains("Write-Output 'SENT'"));
    assert!(!ps_script.contains("EncodedCommand"));
    assert!(!ps_script.contains("<actions>"));
    assert!(!ps_script.contains("<action "));
    assert!(!ps_script.contains("<image "));

    let (_, after_else) = ps_script
        .split_once("} else {")
        .ok_or("missing portable else branch in WINDOWS_TOAST_PS_SCRIPT")?;
    let (portable_branch, _) = after_else
        .split_once("$t = [System.Security.SecurityElement]::Escape")
        .ok_or("missing end of portable branch in WINDOWS_TOAST_PS_SCRIPT")?;
    assert!(!portable_branch.contains("HKCU:"));
    assert!(!portable_branch.contains("New-ItemProperty"));
    assert!(!portable_branch.contains("Copy-Item"));

    for entry in [
        r#""MALO_NOTIF_TITLE/w""#,
        r#""MALO_NOTIF_BODY/w""#,
        r#""MALO_NOTIF_TIMEOUT/w""#,
        r#""MALO_NOTIF_PORTABLE/w""#,
        r#""MALO_NOTIF_ICON/w""#,
        r#"crate::resolve_trusted_system_binary("wslpath")"#,
        r#"crate::resolve_trusted_system_binary("notify-send")"#,
        r#"crate::resolve_trusted_system_binary("terminal-notifier")"#,
        r#"crate::resolve_trusted_system_binary("osascript")"#,
        r#"cmd.arg("--app-name=Malo");"#,
        r#""--action=default=Ouvrir""#,
        r#""com.landreau.malo""#,
        r#""on run argv""#,
        "libc::O_NOFOLLOW | libc::O_CLOEXEC",
        "crate::windows::apply_open_reparse_flag",
        "crate::fs_safe::ensure_private_dir",
        "if !ps_exe.is_file() {",
        r#""-NoProfile""#,
        r#""-NonInteractive""#,
        r#""-WindowStyle""#,
        r#""Hidden""#,
        r#""-Command""#,
    ] {
        assert!(src.contains(entry), "missing locked contract: {entry}");
    }

    Ok(())
}
