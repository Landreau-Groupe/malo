use crate::common::TestResult;
use malo_core::error::MaloError;
use malo_core::paths::MAX_PATH_BYTES;
use malo_os::level3::{
    linux_systemd_unit, macos_launch_daemon_plist, windows_scheduled_task_script,
};

const ERR_ASCII_PATH: &str = "<chemin binaire invalide>";
const ERR_ASCII_REASON: &str = "caractères ASCII imprimables stricts requis";
const ERR_UNIX_PATH: &str = "<chemin Unix invalide>";
const ERR_UNIX_REASON: &str = "chemin absolu Unix sans espace ni métacaractère systemd requis";
const ERR_WIN_PATH: &str = "<chemin Windows invalide>";
const ERR_WIN_REASON: &str = "chemin absolu Windows local (sans UNC ni caractère shell) requis";

fn assert_invalid_path<T: std::fmt::Debug>(
    res: std::result::Result<T, MaloError>,
    expected_path: &str,
    expected_reason: &str,
) {
    assert!(
        matches!(
            &res,
            Err(MaloError::InvalidPath { path, reason })
                if path.as_str() == expected_path && reason.as_str() == expected_reason
        ),
        "expected InvalidPath({expected_path:?}, {expected_reason:?}), got {res:?}"
    );
}

#[test]
fn linux_systemd_unit_nominal_and_confinement() -> TestResult {
    let unit = linux_systemd_unit("/usr/local/bin/malo")?;
    let lower = unit.to_ascii_lowercase();
    for forbidden in ["curl ", "base64", "encodedcommand", "eval "] {
        assert!(!lower.contains(forbidden), "unexpected token: {forbidden}");
    }
    for expected in [
        "[Unit]",
        "After=local-fs.target",
        "[Service]",
        "Type=simple",
        "ExecStart=\"/usr/local/bin/malo\" guard daemon",
        "Restart=on-failure",
        "RestartSec=3",
        "ConfigurationDirectory=malo",
        "ConfigurationDirectoryMode=0755",
        "StateDirectory=malo",
        "StateDirectoryMode=0700",
        "RuntimeDirectory=malo",
        "RuntimeDirectoryMode=0700",
        "NoNewPrivileges=yes",
        "ProtectSystem=strict",
        "ProtectHome=read-only",
        "ProtectKernelTunables=yes",
        "ProtectKernelModules=yes",
        "ProtectControlGroups=yes",
        "RestrictSUIDSGID=yes",
        "RestrictAddressFamilies=AF_UNIX",
        "IPAddressDeny=any",
        "LockPersonality=yes",
        "UMask=0077",
        "CapabilityBoundingSet=CAP_SYS_ADMIN CAP_DAC_READ_SEARCH CAP_SYS_PTRACE CAP_SETUID CAP_SETGID",
        "[Install]",
        "WantedBy=multi-user.target",
    ] {
        assert!(unit.contains(expected), "missing line: {expected}");
    }
    // PrivateTmp is intentionally disabled so /tmp/.X11-unix remains reachable for X11 popups.
    assert!(
        !unit
            .lines()
            .any(|line| line.trim_start().starts_with("PrivateTmp="))
    );
    Ok(())
}

#[test]
fn windows_scheduled_task_script_nominal_and_acl_backup() -> TestResult {
    let script = windows_scheduled_task_script(r"C:\Program Files\Malo\malo.exe")?;
    let lower = script.to_ascii_lowercase();
    for forbidden in ["curl ", "base64", "encodedcommand", "eval "] {
        assert!(!lower.contains(forbidden), "unexpected token: {forbidden}");
    }
    for expected in [
        "$ErrorActionPreference = 'Stop'",
        "$MaloBin = 'C:\\Program Files\\Malo\\malo.exe'",
        "$ProgramDataMalo = Join-Path $env:ProgramData 'Malo'",
        "New-Item -ItemType Directory -Force -Path $ProgramDataMalo | Out-Null",
        "icacls $ProgramDataMalo /save (Join-Path $ProgramDataMalo 'acl-backup.txt') /t | Out-Null",
        "if ($LASTEXITCODE -ne 0) { throw 'Échec icacls /save' }",
        "icacls $ProgramDataMalo /inheritance:r | Out-Null",
        "if ($LASTEXITCODE -ne 0) { throw 'Échec icacls /inheritance:r' }",
        "icacls $ProgramDataMalo /grant:r \"*S-1-5-18:(OI)(CI)F\" \"*S-1-5-32-544:(OI)(CI)F\" | Out-Null",
        "if ($LASTEXITCODE -ne 0) { throw 'Échec icacls /grant:r' }",
        "$Action = New-ScheduledTaskAction -Execute $MaloBin -Argument 'guard daemon'",
        "$Trigger = New-ScheduledTaskTrigger -AtStartup",
        "$Principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -RunLevel Highest",
        "Register-ScheduledTask -TaskName 'MaloGuardLevel3' -Action $Action -Trigger $Trigger -Principal $Principal -Force",
    ] {
        assert!(script.contains(expected), "missing line: {expected}");
    }

    let fwd_slash = windows_scheduled_task_script("C:/Malo/malo.exe")?;
    assert!(fwd_slash.contains("$MaloBin = 'C:/Malo/malo.exe'"));
    Ok(())
}

#[test]
fn macos_launch_daemon_plist_nominal_and_xml_escaping() -> TestResult {
    let plist = macos_launch_daemon_plist("/usr/local/bin/malo")?;
    let lower = plist.to_ascii_lowercase();
    for forbidden in ["curl ", "base64", "encodedcommand", "eval "] {
        assert!(!lower.contains(forbidden), "unexpected token: {forbidden}");
    }
    for expected in [
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>",
        "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">",
        "<key>Label</key>\n    <string>local.malo.guard</string>",
        "<key>ProgramArguments</key>\n    <array>\n        <string>/usr/local/bin/malo</string>\n        <string>guard</string>\n        <string>daemon</string>\n    </array>",
        "<key>RunAtLoad</key>\n    <true/>",
        "<key>KeepAlive</key>\n    <false/>",
        "<key>StandardErrorPath</key>\n    <string>/private/var/log/malo-guard.err.log</string>",
    ] {
        assert!(plist.contains(expected), "missing snippet: {expected}");
    }

    let escaped = macos_launch_daemon_plist("/opt/a&b<c>d/malo")?;
    assert!(escaped.contains("<string>/opt/a&amp;b&lt;c&gt;d/malo</string>"));
    assert!(!escaped.contains("&amp;lt;"));
    assert!(!escaped.contains("&amp;gt;"));
    Ok(())
}

#[test]
fn unix_generators_reject_invalid_paths_with_redacted_error() {
    for bad_ascii in [
        "",
        "/tmp/has\ttab/malo",
        "/tmp/line1\nline2/malo",
        "/tmp/line1\rline2/malo",
        "/tmp/nul\0/malo",
        "/tmp/esc\x1b/malo",
        "/tmp/é/malo",
    ] {
        assert_invalid_path(
            linux_systemd_unit(bad_ascii),
            ERR_ASCII_PATH,
            ERR_ASCII_REASON,
        );
        assert_invalid_path(
            macos_launch_daemon_plist(bad_ascii),
            ERR_ASCII_PATH,
            ERR_ASCII_REASON,
        );
    }

    for bad_unix in [
        "relative/malo",
        "/tmp/has space/malo",
        "/tmp/a\"b/malo",
        "/tmp/a'b/malo",
        r"/tmp/a\b/malo",
        "/tmp/%p/malo",
        "/tmp/$HOME/malo",
        "/tmp/`id`/malo",
        "/tmp/malo;id",
        "+/usr/bin/malo",
        "!/usr/bin/malo",
        "-/usr/bin/malo",
        "@/usr/bin/malo",
    ] {
        assert_invalid_path(
            linux_systemd_unit(bad_unix),
            ERR_UNIX_PATH,
            ERR_UNIX_REASON,
        );
        assert_invalid_path(
            macos_launch_daemon_plist(bad_unix),
            ERR_UNIX_PATH,
            ERR_UNIX_REASON,
        );
    }
}

#[test]
fn windows_generator_rejects_unsafe_paths_with_redacted_error() {
    for bad_ascii in [
        "",
        "C:\\bad\u{2018}path\\malo.exe",
        "C:\\bad\u{2019}path\\malo.exe",
        "C:\\bad\u{201A}path\\malo.exe",
        "C:\\bad\u{201B}path\\malo.exe",
        "C:\\bad\npath\\malo.exe",
        "C:\\bad\0path\\malo.exe",
        "C:\\bad\tpath\\malo.exe",
    ] {
        assert_invalid_path(
            windows_scheduled_task_script(bad_ascii),
            ERR_ASCII_PATH,
            ERR_ASCII_REASON,
        );
    }

    let oversized = format!(r"C:\{}", "a".repeat(MAX_PATH_BYTES));
    for delegated_bad in [
        oversized.as_str(),
        r"\\server\share\malo.exe",
        "//server/share/malo.exe",
        r"\\?\UNC\server\share\malo.exe",
        r"\\.\pipe\malo",
        "C:malo.exe",
        r"C:\malo.exe:ads",
        r"C:\CON\malo.exe",
        r"C:\bad.\malo.exe",
        r"C:\bad \malo.exe",
    ] {
        let res = windows_scheduled_task_script(delegated_bad);
        assert!(
            matches!(res, Err(MaloError::InvalidPath { .. })),
            "expected InvalidPath for {delegated_bad:?}, got {res:?}"
        );
    }

    for bad_win in [
        "malo.exe",
        r"\malo.exe",
        r"\\?\C:\Program Files\Malo\malo.exe",
        "//?/C:/Program Files/Malo/malo.exe",
    ] {
        assert_invalid_path(
            windows_scheduled_task_script(bad_win),
            ERR_WIN_PATH,
            ERR_WIN_REASON,
        );
    }

    for ch in ['"', '%', '!', '&', '|', '$', '`', ';', '\''] {
        let candidate = format!(r"C:\malo{ch}.exe");
        assert_invalid_path(
            windows_scheduled_task_script(&candidate),
            ERR_WIN_PATH,
            ERR_WIN_REASON,
        );
    }
}
