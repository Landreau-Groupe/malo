#![forbid(unsafe_code)]
//! Notifications système natives OS (zéro fenêtre secondaire, zéro bouton dans la notification).
//!
//! - **Windows & WSL2** : notification système Windows native (`Windows.UI.Notifications.ToastNotification`,
//!   zéro `-EncodedCommand`, zéro écriture dans le registre, zéro bouton) — un clic sur la notification
//!   renvoie `Clicked` pour ouvrir la fenêtre Malo.
//! - **Linux bureau** : notification système `org.freedesktop.Notifications` via `notify-send`
//!   (action `default` au clic sur la notification uniquement, sans bouton visible).
//! - **macOS** : notification Centre de notifications via `osascript` (sans bouton), puis ouverture directe.

#[cfg(any(target_os = "windows", target_os = "linux"))]
use std::io::Read;
#[cfg(any(target_os = "windows", target_os = "linux", target_os = "macos"))]
use std::process::{Command, Stdio};
#[cfg(any(target_os = "windows", target_os = "linux"))]
use std::time::{Duration, Instant};

use malo_core::sanitize::{strip_unsafe_display_chars, truncate_utf8};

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
[void][Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime]
[void][Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime]
$aumid = '{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\WindowsPowerShell\v1.0\powershell.exe'
$t = [System.Security.SecurityElement]::Escape($env:MALO_NOTIF_TITLE)
$b = [System.Security.SecurityElement]::Escape($env:MALO_NOTIF_BODY)
$xmlStr = '<toast duration="long"><visual><binding template="ToastGeneric"><text>' + $t + '</text><text>' + $b + '</text></binding></visual></toast>'
$xml = New-Object Windows.Data.Xml.Dom.XmlDocument
$xml.LoadXml($xmlStr)
$toast = New-Object Windows.UI.Notifications.ToastNotification $xml
$toast.Tag = 'm-' + $PID
$toast.Group = 'malo'
$sec = [int]$env:MALO_NOTIF_TIMEOUT
if ($sec -lt 5) { $sec = 5 }
$toast.ExpirationTime = [DateTimeOffset]::Now.AddSeconds($sec)
$null = Register-ObjectEvent -InputObject $toast -EventName Activated -SourceIdentifier 'MaloAct'
$null = Register-ObjectEvent -InputObject $toast -EventName Dismissed -SourceIdentifier 'MaloDis'
$null = Register-ObjectEvent -InputObject $toast -EventName Failed -SourceIdentifier 'MaloFail'
$notifier = [Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($aumid)
$notifier.Show($toast)
$deadline = [DateTime]::UtcNow.AddSeconds($sec)
$result = 'TIMEOUT'
while ([DateTime]::UtcNow -lt $deadline) {
  $rem = [int][Math]::Ceiling(($deadline - [DateTime]::UtcNow).TotalSeconds)
  if ($rem -lt 1) { break }
  $ev = Wait-Event -Timeout $rem
  if ($null -eq $ev) { break }
  Remove-Event -EventIdentifier $ev.EventIdentifier
  if ($ev.SourceIdentifier -eq 'MaloAct') { $result = 'CLICKED'; break }
  if ($ev.SourceIdentifier -eq 'MaloFail') { $result = 'UNAVAILABLE'; break }
  if ($ev.SourceIdentifier -eq 'MaloDis') {
    $reason = ''
    if ($null -ne $ev.SourceEventArgs) { $reason = $ev.SourceEventArgs.Reason.ToString() }
    if ($reason -eq 'UserCanceled') { $result = 'DISMISSED'; break }
  }
}
try { $notifier.Hide($toast) } catch {}
Unregister-Event -SourceIdentifier 'MaloAct' -ErrorAction SilentlyContinue
Unregister-Event -SourceIdentifier 'MaloDis' -ErrorAction SilentlyContinue
Unregister-Event -SourceIdentifier 'MaloFail' -ErrorAction SilentlyContinue
Write-Output $result
"#;

fn sanitize_notif_field(raw: &str, max_bytes: usize) -> String {
    let cleaned = strip_unsafe_display_chars(raw)
        .replace(['\r', '\n', '\t'], " ")
        .trim()
        .to_owned();
    truncate_utf8(&cleaned, max_bytes)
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
    ps_exe: &std::path::Path,
    title: &str,
    body: &str,
    timeout_secs: u64,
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
    .stdin(Stdio::null())
    .stdout(Stdio::piped())
    .stderr(Stdio::null());

    if is_wsl {
        let mut wslenv = std::env::var("WSLENV").unwrap_or_default();
        for key in ["MALO_NOTIF_TITLE", "MALO_NOTIF_BODY", "MALO_NOTIF_TIMEOUT"] {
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
) -> SystemNotifyOutcome {
    // Only invoke `notify-send` when a D-Bus session bus is present; on FreeDesktop daemons,
    // action key `default` binds clicking the notification body itself with zero visible buttons.
    if std::env::var_os("DBUS_SESSION_BUS_ADDRESS").is_none() {
        return SystemNotifyOutcome::Unavailable;
    }
    let notify_bin = std::path::Path::new("/usr/bin/notify-send");
    if !notify_bin.is_file() {
        return SystemNotifyOutcome::Unavailable;
    }
    let expire_ms = timeout_secs.saturating_mul(1_000).min(300_000);
    let started = Instant::now();
    let Ok(child) = Command::new(notify_bin)
        .args([
            "--app-name=Malo",
            "--wait",
            "--action=default=Ouvrir",
            &format!("--expire-time={expire_ms}"),
            "--",
            title,
            body,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    else {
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
        // Immediate exit without user interaction typically means no notification daemon is running.
        SystemNotifyOutcome::Unavailable
    } else {
        SystemNotifyOutcome::Dismissed
    }
}

/// Sends a real OS system notification (zero buttons inside the notification, zero second window)
/// and waits for the user to click it before opening the Malo approval/input window.
#[must_use]
pub fn wait_system_notification_before_popup(
    title: &str,
    body: &str,
    timeout_secs: u64,
) -> SystemNotifyOutcome {
    let safe_title = sanitize_notif_field(title, MAX_NOTIF_TITLE_BYTES);
    let safe_body = sanitize_notif_field(body, MAX_NOTIF_BODY_BYTES);
    let safe_timeout = timeout_secs.clamp(5, 300);

    #[cfg(target_os = "windows")]
    {
        let ps = std::path::Path::new(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe");
        run_windows_toast_via_powershell(ps, &safe_title, &safe_body, safe_timeout, false)
    }

    #[cfg(target_os = "linux")]
    {
        if crate::linux::detect_wsl2() {
            let ps = std::path::Path::new(
                "/mnt/c/Windows/System32/WindowsPowerShell/v1.0/powershell.exe",
            );
            return run_windows_toast_via_powershell(
                ps,
                &safe_title,
                &safe_body,
                safe_timeout,
                true,
            );
        }
        run_linux_desktop_notification(&safe_title, &safe_body, safe_timeout)
    }

    #[cfg(target_os = "macos")]
    {
        let _ = safe_timeout;
        // Real native macOS Notification Center alert (zero buttons); osascript cannot block on
        // click, so we emit the system notification and return `Unavailable` to open the window cleanly.
        let _ = Command::new("/usr/bin/osascript")
            .args([
                "-e",
                "on run argv",
                "-e",
                "display notification (item 2 of argv) with title (item 1 of argv)",
                "-e",
                "end run",
                "--",
                &safe_title,
                &safe_body,
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        SystemNotifyOutcome::Unavailable
    }

    #[cfg(not(any(target_os = "windows", target_os = "linux", target_os = "macos")))]
    {
        let _ = (safe_title, safe_body, safe_timeout);
        SystemNotifyOutcome::Unavailable
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitizes_notification_fields_and_script_has_zero_encoded_command_or_buttons() {
        let s = sanitize_notif_field("Malo\n\u{001B}[31mTest\t<tag>", 64);
        assert_eq!(s, "Malo Test <tag>");
        #[cfg(any(target_os = "windows", target_os = "linux"))]
        {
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
