#![forbid(unsafe_code)]
//! Notifications système natives OS (zéro fenêtre secondaire, zéro bouton dans la notification).
//!
//! - **Windows & WSL2** : notification système Windows 10/11 native (`Windows.UI.Notifications.ToastNotification`,
//!   zéro `-EncodedCommand`, zéro bouton, identité `Malo` + icône Malo via `HKCU` hors mode portable,
//!   zéro écriture registre en mode `--portable`) — un clic sur la notification renvoie `Clicked`.
//! - **Linux bureau** : notification système `org.freedesktop.Notifications` via `notify-send`
//!   (`--app-name=Malo`, icône Malo, action `default` au clic sans bouton visible, repli propre si `libnotify < 0.8`).
//! - **macOS** : `terminal-notifier` (si installé, cliquable avec icône et `com.landreau.malo`) ou
//!   Centre de notifications natif via `osascript` (sans bouton), puis ouverture directe de la fenêtre.

#[cfg(any(target_os = "windows", target_os = "linux"))]
use std::io::Read;
#[cfg(any(target_os = "windows", target_os = "linux", target_os = "macos"))]
use std::io::Write;
use std::path::{Path, PathBuf};
#[cfg(any(target_os = "windows", target_os = "linux", target_os = "macos"))]
use std::process::{Command, Stdio};
#[cfg(any(target_os = "windows", target_os = "linux"))]
use std::time::{Duration, Instant};

use malo_core::sanitize::{strip_unsafe_display_chars, truncate_utf8};

/// Embedded 128x128 rounded Malo shield PNG (~25 KB) used for OS system notifications on all 3 OSes.
const MALO_ICON_PNG: &[u8] = include_bytes!("../assets/malo-icon-128.png");

/// Outcome of waiting for the user to click a real OS system notification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SystemNotifyOutcome {
    /// User clicked the real OS system notification -> open the full Malo window now.
    Clicked,
    /// User explicitly dismissed/closed the OS notification -> fail-closed Deny.
    Dismissed,
    /// Notification expired without interaction -> fail-closed Deny + AI-agent directive.
    TimedOut,
    /// No interactive OS notification backend available on this host -> fall back to opening window directly.
    Unavailable,
}

const MAX_NOTIF_TITLE_BYTES: usize = 120;
const MAX_NOTIF_BODY_BYTES: usize = 240;

#[cfg(any(target_os = "windows", target_os = "linux"))]
const WINDOWS_TOAST_PS_SCRIPT: &str = r#"
$ErrorActionPreference = 'Stop'
Add-Type -TypeDefinition @"
using System;
using System.Threading;

public sealed class MaloToastSink {
    public readonly ManualResetEventSlim Done = new ManualResetEventSlim(false);
    public volatile string Outcome = "TIMEOUT";
    public void OnActivated<TS, TA>(TS s, TA e) {
        Outcome = "CLICKED";
        Done.Set();
    }
    public void OnDismissed<TS, TA>(TS s, TA e) {
        string r = "";
        try {
            var p = e.GetType().GetProperty("Reason");
            if (p != null) { var v = p.GetValue(e, null); if (v != null) r = v.ToString(); }
        } catch {}
        if (r == "UserCanceled") {
            Outcome = "DISMISSED";
            Done.Set();
        }
    }
    public void OnFailed<TS, TA>(TS s, TA e) {
        Outcome = "UNAVAILABLE";
        Done.Set();
    }
}
"@
[void][Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime]
[void][Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime]

$portable = ($env:MALO_NOTIF_PORTABLE -eq '1')
$iconSrc = $env:MALO_NOTIF_ICON
$iconUri = ''
if (-not $portable) {
    $aumid = 'Malo.Security'
    try {
        if (-not [string]::IsNullOrWhiteSpace($iconSrc) -and (Test-Path -LiteralPath $iconSrc)) {
            $localDir = Join-Path $env:LOCALAPPDATA 'Malo'
            if (-not (Test-Path -LiteralPath $localDir)) {
                New-Item -ItemType Directory -Path $localDir -Force | Out-Null
            }
            $localIcon = Join-Path $localDir 'malo-icon.png'
            Copy-Item -LiteralPath $iconSrc -Destination $localIcon -Force
            $iconUri = $localIcon
        }
        $regPath = "HKCU:\Software\Classes\AppUserModelId\$aumid"
        if (-not (Test-Path -LiteralPath $regPath)) {
            New-Item -Path $regPath -Force | Out-Null
        }
        New-ItemProperty -Path $regPath -Name 'DisplayName' -Value 'Malo' -PropertyType String -Force | Out-Null
        New-ItemProperty -Path $regPath -Name 'ShowInSettings' -Value 1 -PropertyType DWord -Force | Out-Null
        New-ItemProperty -Path $regPath -Name 'IconBackgroundColor' -Value 'FF0D1320' -PropertyType String -Force | Out-Null
        if (-not [string]::IsNullOrWhiteSpace($iconUri)) {
            New-ItemProperty -Path $regPath -Name 'IconUri' -Value $iconUri -PropertyType String -Force | Out-Null
        }
    } catch {
        $aumid = '{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\WindowsPowerShell\v1.0\powershell.exe'
    }
} else {
    $aumid = '{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\WindowsPowerShell\v1.0\powershell.exe'
    if (-not [string]::IsNullOrWhiteSpace($iconSrc) -and (Test-Path -LiteralPath $iconSrc)) {
        $iconUri = $iconSrc
    }
}

$t = [System.Security.SecurityElement]::Escape($env:MALO_NOTIF_TITLE)
$b = [System.Security.SecurityElement]::Escape($env:MALO_NOTIF_BODY)
$logoXml = ''
if (-not [string]::IsNullOrWhiteSpace($iconUri)) {
    $logoEsc = [System.Security.SecurityElement]::Escape($iconUri)
    $logoXml = '<image placement="appLogoOverride" src="' + $logoEsc + '"/>'
}
$xmlStr = '<toast duration="long"><visual><binding template="ToastGeneric">' + $logoXml + '<text>' + $t + '</text><text>' + $b + '</text></binding></visual></toast>'
$xml = New-Object Windows.Data.Xml.Dom.XmlDocument
$xml.LoadXml($xmlStr)
$toast = New-Object Windows.UI.Notifications.ToastNotification $xml
$toast.Tag = 'm-' + $PID
$toast.Group = 'malo'
$sec = [int]$env:MALO_NOTIF_TIMEOUT
if ($sec -lt 5) { $sec = 5 }
if ($sec -gt 300) { $sec = 300 }
$toast.ExpirationTime = [DateTimeOffset]::Now.AddSeconds($sec)

$sink = New-Object MaloToastSink
$tToast = [Windows.UI.Notifications.ToastNotification]
$tDis = [Windows.UI.Notifications.ToastDismissedEventArgs]
$tFail = [Windows.UI.Notifications.ToastFailedEventArgs]
$actType = [Windows.Foundation.TypedEventHandler[Windows.UI.Notifications.ToastNotification, System.Object]]
$disType = [Windows.Foundation.TypedEventHandler[Windows.UI.Notifications.ToastNotification, Windows.UI.Notifications.ToastDismissedEventArgs]]
$failType = [Windows.Foundation.TypedEventHandler[Windows.UI.Notifications.ToastNotification, Windows.UI.Notifications.ToastFailedEventArgs]]
$mAct = $sink.GetType().GetMethod('OnActivated').MakeGenericMethod($tToast, [System.Object])
$mDis = $sink.GetType().GetMethod('OnDismissed').MakeGenericMethod($tToast, $tDis)
$mFail = $sink.GetType().GetMethod('OnFailed').MakeGenericMethod($tToast, $tFail)
$null = $toast.add_Activated([Delegate]::CreateDelegate($actType, $sink, $mAct))
$null = $toast.add_Dismissed([Delegate]::CreateDelegate($disType, $sink, $mDis))
$null = $toast.add_Failed([Delegate]::CreateDelegate($failType, $sink, $mFail))

$notifier = [Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($aumid)
$settingStr = ''
if ($null -ne $notifier.Setting) { $settingStr = $notifier.Setting.ToString() }
if ($settingStr -match '^Disabled') {
    Write-Output 'UNAVAILABLE'
    exit 0
}
$notifier.Show($toast)
$null = $sink.Done.Wait($sec * 1000)
try { $notifier.Hide($toast) } catch {}
Write-Output $sink.Outcome
"#;

fn sanitize_notif_field(raw: &str, max_bytes: usize) -> String {
    let cleaned = strip_unsafe_display_chars(raw)
        .replace(['\r', '\n', '\t'], " ")
        .trim()
        .to_owned();
    truncate_utf8(&cleaned, max_bytes)
}

/// Writes the embedded `malo-icon.png` into `state_dir` once (never follows symlinks, owner-only
/// dir) so Windows 11, Linux D-Bus, and macOS notifications display the real Malo shield icon.
#[cfg(any(target_os = "windows", target_os = "linux", target_os = "macos"))]
fn ensure_notification_icon_file(state_dir: &Path) -> Option<PathBuf> {
    if !state_dir.is_absolute() {
        return None;
    }
    if crate::fs_safe::ensure_private_dir(state_dir).is_err() {
        return None;
    }
    let icon_path = state_dir.join("malo-icon.png");
    let expected_len = u64::try_from(MALO_ICON_PNG.len()).ok()?;
    if let Ok(meta) = std::fs::symlink_metadata(&icon_path) {
        if meta.file_type().is_symlink() {
            return None;
        }
        if meta.file_type().is_file() && meta.len() == expected_len {
            return Some(icon_path);
        }
    }
    let tmp_path = state_dir.join(format!(".malo-icon.{}.tmp", std::process::id()));
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o644);
    }
    let mut f = opts.open(&tmp_path).ok()?;
    if f.write_all(MALO_ICON_PNG).is_err() {
        drop(f);
        let _ = std::fs::remove_file(&tmp_path);
        return None;
    }
    drop(f);
    if std::fs::rename(&tmp_path, &icon_path).is_err() {
        let _ = std::fs::remove_file(&tmp_path);
        return None;
    }
    Some(icon_path)
}

#[cfg(target_os = "linux")]
fn linux_path_to_windows_wslpath(path: &Path) -> Option<String> {
    let wslpath = Path::new("/usr/bin/wslpath");
    if !wslpath.is_file() {
        return None;
    }
    let out = Command::new(wslpath)
        .arg("-w")
        .arg(path)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let converted = String::from_utf8(out.stdout).ok()?;
    let trimmed = converted.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_owned())
    }
}

#[cfg(any(target_os = "windows", target_os = "linux"))]
fn wait_child_output_bounded(mut child: std::process::Child, max_wait: Duration) -> Option<String> {
    let deadline = Instant::now().checked_add(max_wait)?;
    loop {
        match child.try_wait() {
            Ok(Some(_status)) => {
                let mut out = String::new();
                if let Some(stdout) = child.stdout.take() {
                    let _ = stdout.take(1_024).read_to_string(&mut out);
                }
                return Some(out);
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Some("TIMEOUT".to_owned());
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    }
}

#[cfg(any(target_os = "windows", target_os = "linux"))]
fn parse_windows_toast_result(stdout: &str) -> SystemNotifyOutcome {
    for line in stdout.lines().rev() {
        match line.trim() {
            "CLICKED" => return SystemNotifyOutcome::Clicked,
            "DISMISSED" => return SystemNotifyOutcome::Dismissed,
            "TIMEOUT" => return SystemNotifyOutcome::TimedOut,
            "UNAVAILABLE" => return SystemNotifyOutcome::Unavailable,
            _ => {}
        }
    }
    SystemNotifyOutcome::Unavailable
}

#[cfg(any(target_os = "windows", target_os = "linux"))]
fn run_windows_toast_via_powershell(
    ps_exe: &Path,
    title: &str,
    body: &str,
    timeout_secs: u64,
    portable: bool,
    icon_win_path: Option<&str>,
    is_wsl: bool,
) -> SystemNotifyOutcome {
    if !ps_exe.is_file() {
        return SystemNotifyOutcome::Unavailable;
    }
    let mut cmd = Command::new(ps_exe);
    cmd.args([
        "-NoProfile",
        "-NonInteractive",
        "-InputFormat",
        "None",
        "-Command",
        WINDOWS_TOAST_PS_SCRIPT,
    ])
    .env("MALO_NOTIF_TITLE", title)
    .env("MALO_NOTIF_BODY", body)
    .env("MALO_NOTIF_TIMEOUT", timeout_secs.to_string())
    .env("MALO_NOTIF_PORTABLE", if portable { "1" } else { "0" })
    .env("MALO_NOTIF_ICON", icon_win_path.unwrap_or(""))
    .stdin(Stdio::null())
    .stdout(Stdio::piped())
    .stderr(Stdio::null());

    if is_wsl {
        let mut wslenv = std::env::var("WSLENV").unwrap_or_default();
        for key in [
            "MALO_NOTIF_TITLE",
            "MALO_NOTIF_BODY",
            "MALO_NOTIF_TIMEOUT",
            "MALO_NOTIF_PORTABLE",
            "MALO_NOTIF_ICON",
        ] {
            if !wslenv.is_empty() {
                wslenv.push(':');
            }
            wslenv.push_str(key);
        }
        cmd.env("WSLENV", wslenv);
    }

    let Ok(child) = cmd.spawn() else {
        return SystemNotifyOutcome::Unavailable;
    };
    let Some(stdout) =
        wait_child_output_bounded(child, Duration::from_secs(timeout_secs.saturating_add(10)))
    else {
        return SystemNotifyOutcome::Unavailable;
    };
    parse_windows_toast_result(&stdout)
}

#[cfg(target_os = "linux")]
fn run_linux_desktop_notification(
    title: &str,
    body: &str,
    timeout_secs: u64,
    icon_path: Option<&Path>,
) -> SystemNotifyOutcome {
    // Only invoke `notify-send` when a D-Bus session bus is present; on FreeDesktop daemons,
    // action key `default` binds clicking the notification body itself with zero visible buttons.
    if std::env::var_os("DBUS_SESSION_BUS_ADDRESS").is_none() {
        return SystemNotifyOutcome::Unavailable;
    }
    let Some(notify_bin) = ["/usr/bin/notify-send", "/usr/local/bin/notify-send"]
        .into_iter()
        .map(Path::new)
        .find(|p| p.is_file())
    else {
        return SystemNotifyOutcome::Unavailable;
    };
    let expire_ms = timeout_secs.saturating_mul(1_000).min(300_000);
    let started = Instant::now();
    let mut cmd = Command::new(notify_bin);
    cmd.arg("--app-name=Malo");
    if let Some(ico) = icon_path {
        cmd.arg("--icon").arg(ico);
    }
    cmd.args([
        "--wait",
        "--action=default=Ouvrir",
        &format!("--expire-time={expire_ms}"),
        "--",
        title,
        body,
    ])
    .stdin(Stdio::null())
    .stdout(Stdio::piped())
    .stderr(Stdio::null());

    let Ok(child) = cmd.spawn() else {
        return SystemNotifyOutcome::Unavailable;
    };
    let Some(stdout) =
        wait_child_output_bounded(child, Duration::from_secs(timeout_secs.saturating_add(5)))
    else {
        return SystemNotifyOutcome::Unavailable;
    };
    let trimmed = stdout.trim();
    if trimmed == "default" {
        SystemNotifyOutcome::Clicked
    } else if trimmed == "TIMEOUT" || started.elapsed().as_secs() >= timeout_secs {
        SystemNotifyOutcome::TimedOut
    } else if started.elapsed() < Duration::from_millis(250) {
        // Older `libnotify` (< 0.8) rejects `--wait`/`--action`: emit a basic non-blocking
        // notification with Malo branding and return `Unavailable` so the window opens directly.
        let mut fallback = Command::new(notify_bin);
        fallback.arg("--app-name=Malo");
        if let Some(ico) = icon_path {
            fallback.arg("--icon").arg(ico);
        }
        let _ = fallback
            .args(["--", title, body])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        SystemNotifyOutcome::Unavailable
    } else {
        SystemNotifyOutcome::Dismissed
    }
}

#[cfg(target_os = "macos")]
fn run_macos_notification(
    title: &str,
    body: &str,
    timeout_secs: u64,
    icon_path: Option<&Path>,
) -> SystemNotifyOutcome {
    // Prefer `terminal-notifier` if installed (supports native click-wait, Malo bundle sender,
    // custom app icon, and zero buttons inside the notification).
    if let Some(tn_bin) = [
        "/opt/homebrew/bin/terminal-notifier",
        "/usr/local/bin/terminal-notifier",
    ]
    .into_iter()
    .map(Path::new)
    .find(|p| p.is_file())
    {
        let mut cmd = Command::new(tn_bin);
        cmd.args([
            "-title",
            title,
            "-message",
            body,
            "-sender",
            "com.landreau.malo",
            "-timeout",
            &timeout_secs.to_string(),
        ]);
        if let Some(ico) = icon_path {
            cmd.arg("-appIcon").arg(ico);
        }
        let _ = cmd
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        return SystemNotifyOutcome::Unavailable;
    }

    // Built-in macOS Notification Center alert via osascript (zero buttons, zero third-party deps).
    let _ = Command::new("/usr/bin/osascript")
        .args([
            "-e",
            "on run argv",
            "-e",
            "display notification (item 2 of argv) with title (item 1 of argv)",
            "-e",
            "end run",
            "--",
            title,
            body,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    SystemNotifyOutcome::Unavailable
}

/// Sends a real OS system notification branded as **Malo** (zero buttons inside the notification,
/// zero second window) and waits for the user to click it before opening the Malo window.
#[must_use]
pub fn wait_system_notification_before_popup(
    title: &str,
    body: &str,
    timeout_secs: u64,
    portable: bool,
    state_dir: &Path,
) -> SystemNotifyOutcome {
    let safe_title = sanitize_notif_field(title, MAX_NOTIF_TITLE_BYTES);
    let safe_body = sanitize_notif_field(body, MAX_NOTIF_BODY_BYTES);
    let safe_timeout = timeout_secs.clamp(5, 300);

    #[cfg(target_os = "windows")]
    {
        let icon = ensure_notification_icon_file(state_dir);
        let icon_str = icon.as_deref().and_then(Path::to_str);
        let ps = Path::new(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe");
        run_windows_toast_via_powershell(
            ps,
            &safe_title,
            &safe_body,
            safe_timeout,
            portable,
            icon_str,
            false,
        )
    }

    #[cfg(target_os = "linux")]
    {
        let icon = ensure_notification_icon_file(state_dir);
        if crate::linux::detect_wsl2() {
            let icon_win = icon.as_deref().and_then(linux_path_to_windows_wslpath);
            let ps = Path::new("/mnt/c/Windows/System32/WindowsPowerShell/v1.0/powershell.exe");
            return run_windows_toast_via_powershell(
                ps,
                &safe_title,
                &safe_body,
                safe_timeout,
                portable,
                icon_win.as_deref(),
                true,
            );
        }
        run_linux_desktop_notification(&safe_title, &safe_body, safe_timeout, icon.as_deref())
    }

    #[cfg(target_os = "macos")]
    {
        let _ = portable;
        let icon = ensure_notification_icon_file(state_dir);
        run_macos_notification(&safe_title, &safe_body, safe_timeout, icon.as_deref())
    }

    #[cfg(not(any(target_os = "windows", target_os = "linux", target_os = "macos")))]
    {
        let _ = (safe_title, safe_body, safe_timeout, portable, state_dir);
        SystemNotifyOutcome::Unavailable
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitizes_notification_fields_and_script_has_malo_branding_zero_encoded_or_buttons() {
        let s = sanitize_notif_field("Malo\n\u{001B}[31mTest\t<tag>", 64);
        assert_eq!(s, "Malo Test <tag>");
        assert!(MALO_ICON_PNG.starts_with(b"\x89PNG\r\n\x1a\n"));
        #[cfg(any(target_os = "windows", target_os = "linux"))]
        {
            assert!(WINDOWS_TOAST_PS_SCRIPT.contains("Malo.Security"));
            assert!(WINDOWS_TOAST_PS_SCRIPT.contains("'Malo'"));
            assert!(!WINDOWS_TOAST_PS_SCRIPT.contains("EncodedCommand"));
            assert!(!WINDOWS_TOAST_PS_SCRIPT.contains("<actions>"));
            assert!(!WINDOWS_TOAST_PS_SCRIPT.contains("<action "));
            assert_eq!(
                parse_windows_toast_result("noise\r\nCLICKED\r\n"),
                SystemNotifyOutcome::Clicked
            );
            assert_eq!(
                parse_windows_toast_result("DISMISSED\n"),
                SystemNotifyOutcome::Dismissed
            );
            assert_eq!(
                parse_windows_toast_result("TIMEOUT\n"),
                SystemNotifyOutcome::TimedOut
            );
        }
    }
}
