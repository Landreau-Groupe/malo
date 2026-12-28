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

#[cfg(any(target_os = "windows", target_os = "linux", target_os = "macos"))]
use std::io::Read;
#[cfg(any(target_os = "windows", target_os = "linux", target_os = "macos"))]
use std::io::Write;
use std::path::{Path, PathBuf};
#[cfg(any(target_os = "windows", target_os = "linux", target_os = "macos"))]
use std::process::{Command, Stdio};
#[cfg(any(target_os = "windows", target_os = "linux", target_os = "macos"))]
use std::sync::atomic::{AtomicU64, Ordering};
#[cfg(any(target_os = "windows", target_os = "linux", target_os = "macos"))]
use std::time::{Duration, Instant};

use malo_core::sanitize::{strip_unsafe_display_chars, truncate_utf8};

#[cfg(any(target_os = "windows", target_os = "linux", target_os = "macos"))]
static ICON_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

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
if ($env:MALO_NOTIF_PORTABLE -notmatch '^[01]$' -or [string]::IsNullOrEmpty($env:MALO_NOTIF_TIMEOUT)) { exit 1 }
$notice = ($env:MALO_NOTIF_TIMEOUT -eq '0')
if ($notice -and ([string]::IsNullOrWhiteSpace($env:MALO_NOTIF_TITLE) -or [string]::IsNullOrWhiteSpace($env:MALO_NOTIF_BODY))) { exit 1 }
if (-not $notice) {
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
}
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
            $dirItem = Get-Item -LiteralPath $localDir -Force
            if (($dirItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
                throw 'Malo local directory is a reparse point'
            }
            $localIcon = Join-Path $localDir 'malo-icon.png'
            $srcFull = [System.IO.Path]::GetFullPath($iconSrc)
            $dstFull = [System.IO.Path]::GetFullPath($localIcon)
            if (Test-Path -LiteralPath $localIcon) {
                $dstItem = Get-Item -LiteralPath $localIcon -Force
                if (($dstItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
                    throw 'Malo local icon is a reparse point'
                }
            }
            if ($srcFull -ine $dstFull) {
                Copy-Item -LiteralPath $iconSrc -Destination $localIcon -Force
            }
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
if ([string]::IsNullOrWhiteSpace($t)) { $t = 'Malo' }
$xmlStr = '<toast duration="long"><visual><binding template="ToastGeneric"><text>' + $t + '</text><text>' + $b + '</text></binding></visual></toast>'
$xml = New-Object Windows.Data.Xml.Dom.XmlDocument
$xml.LoadXml($xmlStr)
$toast = New-Object Windows.UI.Notifications.ToastNotification $xml
$toast.Tag = 'm-' + $PID
$toast.Group = 'malo'
$sec = [int]$env:MALO_NOTIF_TIMEOUT
if ($notice) { $sec = 60 }
if ($sec -lt 5) { $sec = 5 }
if ($sec -gt 300) { $sec = 300 }
$toast.ExpirationTime = [DateTimeOffset]::Now.AddSeconds($sec)

if (-not $notice) {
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

}
$notifier = [Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($aumid)
$settingStr = ''
if ($null -ne $notifier.Setting) { $settingStr = $notifier.Setting.ToString() }
if ($settingStr -ne 'Enabled') {
    Write-Output 'UNAVAILABLE'
    exit 0
}
$notifier.Show($toast)
if ($notice) { Write-Output 'SENT'; exit 0 }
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
/// dir, `O_NOFOLLOW | O_CLOEXEC`, atomic sequence tmp file) so Windows 11, Linux D-Bus, and macOS
/// notifications display the real Malo shield icon.
#[cfg(any(target_os = "windows", target_os = "linux", target_os = "macos"))]
fn ensure_notification_icon_file(state_dir: &Path) -> Option<PathBuf> {
    if !state_dir.is_absolute() {
        return None;
    }
    if crate::fs_safe::ensure_private_dir(state_dir).is_err() {
        return None;
    }
    let icon_path = state_dir.join("malo-icon.png");
    if crate::fs_safe::validate_secure_regular_file(&icon_path).is_ok()
        && std::fs::read(&icon_path).ok().as_deref() == Some(MALO_ICON_PNG)
    {
        return Some(icon_path);
    }
    let seq = ICON_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = state_dir.join(format!(".malo-icon.{}.{seq}.tmp", std::process::id()));
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o644)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    }
    #[cfg(windows)]
    {
        crate::windows::apply_open_reparse_flag(&mut opts);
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
    // Trusted-system resolution only (`/usr/bin`, `/bin`, `/usr/local/bin`), never user `PATH`.
    let wslpath = crate::resolve_trusted_system_binary("wslpath")?;
    let child = Command::new(&wslpath)
        .arg("-w")
        .arg(path)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let (status, converted) = wait_child_output_bounded(child, Duration::from_secs(1))?;
    if !status?.success() || converted.len() >= 1024 {
        return None;
    }
    let trimmed = converted.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_owned())
    }
}

#[cfg(any(target_os = "windows", target_os = "linux", target_os = "macos"))]
fn wait_child_output_bounded(
    mut child: std::process::Child,
    max_wait: Duration,
) -> Option<(Option<std::process::ExitStatus>, String)> {
    let deadline = Instant::now().checked_add(max_wait)?;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                let mut out = String::new();
                if let Some(stdout) = child.stdout.take() {
                    let _ = stdout.take(1_024).read_to_string(&mut out);
                }
                return Some((Some(status), out));
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Some((None, "TIMEOUT".to_owned()));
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
fn build_clean_wslenv(inherited: Option<&str>) -> String {
    let mut parts: Vec<&str> = inherited
        .unwrap_or("")
        .split(':')
        .filter(|entry| {
            let trimmed = entry.trim();
            if trimmed.is_empty() {
                return false;
            }
            let key = trimmed.split('/').next().unwrap_or(trimmed);
            !key.starts_with("MALO_NOTIF_")
        })
        .collect();
    parts.extend([
        "MALO_NOTIF_TITLE/w",
        "MALO_NOTIF_BODY/w",
        "MALO_NOTIF_TIMEOUT/w",
        "MALO_NOTIF_PORTABLE/w",
        "MALO_NOTIF_ICON/w",
    ]);
    parts.join(":")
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
    timeout_secs: Option<u64>,
    portable: bool,
    icon_win_path: Option<&str>,
    is_wsl: bool,
) -> Result<(), SystemNotifyOutcome> {
    if !ps_exe.is_file() {
        return Err(SystemNotifyOutcome::Unavailable);
    }
    let mut cmd = Command::new(ps_exe);
    cmd.args([
        "-NoProfile",
        "-NonInteractive",
        "-WindowStyle",
        "Hidden",
        "-Command",
        WINDOWS_TOAST_PS_SCRIPT,
    ])
    .env("MALO_NOTIF_TITLE", title)
    .env("MALO_NOTIF_BODY", body)
    .env(
        "MALO_NOTIF_TIMEOUT",
        timeout_secs.unwrap_or_default().to_string(),
    )
    .env("MALO_NOTIF_PORTABLE", if portable { "1" } else { "0" })
    .env("MALO_NOTIF_ICON", icon_win_path.unwrap_or(""))
    .stdin(Stdio::null())
    .stdout(Stdio::piped())
    .stderr(Stdio::null());

    if is_wsl {
        let inherited = std::env::var("WSLENV").ok();
        cmd.env("WSLENV", build_clean_wslenv(inherited.as_deref()));
    }

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    let unavailable = SystemNotifyOutcome::Unavailable;
    let child = cmd.spawn().map_err(|_| unavailable.clone())?;
    let limit = timeout_secs.map_or(5, |secs| secs + 10);
    let (status, stdout) =
        wait_child_output_bounded(child, Duration::from_secs(limit)).ok_or(unavailable.clone())?;
    if status.is_none() {
        return Err(SystemNotifyOutcome::TimedOut);
    }
    if !status.is_some_and(|s| s.success()) {
        return Err(unavailable);
    }
    if timeout_secs.is_some() {
        return Err(parse_windows_toast_result(&stdout));
    }
    if stdout.trim() == "SENT" {
        Ok(())
    } else {
        Err(unavailable)
    }
}

#[cfg(any(target_os = "linux", test))]
fn escape_pango_markup(raw: &str) -> String {
    raw.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

#[cfg(target_os = "linux")]
fn run_linux_desktop_notification(
    title: &str,
    body: &str,
    timeout_secs: u64,
    icon_path: Option<&Path>,
) -> SystemNotifyOutcome {
    // Only invoke `notify-send` when a non-empty D-Bus session bus is present; on FreeDesktop
    // daemons, action key `default` binds clicking the notification body with zero visible buttons.
    if std::env::var_os("DBUS_SESSION_BUS_ADDRESS").is_none_or(|v| v.is_empty()) {
        return SystemNotifyOutcome::Unavailable;
    }
    let Some(notify_bin) = crate::resolve_trusted_system_binary("notify-send") else {
        return SystemNotifyOutcome::Unavailable;
    };
    let safe_body = escape_pango_markup(body);
    let expire_ms = timeout_secs.saturating_mul(1_000).min(300_000);
    let started = Instant::now();
    let mut cmd = Command::new(&notify_bin);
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
        &safe_body,
    ])
    .stdin(Stdio::null())
    .stdout(Stdio::piped())
    .stderr(Stdio::null());

    let Ok(child) = cmd.spawn() else {
        return SystemNotifyOutcome::Unavailable;
    };
    let Some((status_opt, stdout)) =
        wait_child_output_bounded(child, Duration::from_secs(timeout_secs.saturating_add(5)))
    else {
        return SystemNotifyOutcome::Unavailable;
    };
    let trimmed = stdout.trim();
    let Some(status) = status_opt else {
        return SystemNotifyOutcome::TimedOut;
    };
    if !status.success() {
        // Older `libnotify` (< 0.8) rejects `--wait`/`--action`: emit a basic non-blocking
        // notification with Malo branding and return `Unavailable` so the window opens directly.
        let _ = linux_notice(&notify_bin, title, body, icon_path);
        return SystemNotifyOutcome::Unavailable;
    }
    if trimmed == "default" {
        SystemNotifyOutcome::Clicked
    } else if trimmed == "TIMEOUT" || started.elapsed().as_secs() >= timeout_secs {
        SystemNotifyOutcome::TimedOut
    } else {
        SystemNotifyOutcome::Dismissed
    }
}

#[cfg(any(target_os = "macos", test))]
fn escape_terminal_notifier_arg(raw: &str) -> String {
    if raw.starts_with(['-', '[', '{', '(']) {
        format!("\\{raw}")
    } else {
        raw.to_owned()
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
    // Trusted-system resolution includes `/opt/homebrew/bin` (Apple Silicon) and
    // `/usr/local/bin` (Intel Homebrew / Framework installs) after `/usr/bin`.
    if let Some(tn_bin) = crate::resolve_trusted_system_binary("terminal-notifier") {
        let escaped_title = escape_terminal_notifier_arg(title);
        let escaped_body = escape_terminal_notifier_arg(body);
        let mut cmd = Command::new(&tn_bin);
        cmd.args([
            "-title",
            &escaped_title,
            "-message",
            &escaped_body,
            "-sender",
            "com.landreau.malo",
            "-timeout",
            &timeout_secs.to_string(),
        ]);
        if let Some(ico) = icon_path {
            cmd.arg("-appIcon").arg(ico);
        }
        if let Ok(child) = cmd
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            && let Some((status_opt, stdout)) = wait_child_output_bounded(
                child,
                Duration::from_secs(timeout_secs.saturating_add(5)),
            )
        {
            if status_opt.is_none() || stdout.contains("@TIMEOUT") {
                return SystemNotifyOutcome::TimedOut;
            }
            if stdout.contains("@CONTENTCLICKED") {
                return SystemNotifyOutcome::Clicked;
            }
            if stdout.contains("@CLOSED") {
                return SystemNotifyOutcome::Dismissed;
            }
        }
        return SystemNotifyOutcome::Unavailable;
    }

    // Built-in macOS Notification Center alert via osascript (zero buttons, zero third-party deps).
    let _ = mac_notice(title, body);
    SystemNotifyOutcome::Unavailable
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn submit(cmd: &mut Command) -> bool {
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .ok()
        .and_then(|child| wait_child_output_bounded(child, Duration::from_secs(3)))
        .is_some_and(|(status, _)| status.is_some_and(|s| s.success()))
}

#[cfg(target_os = "linux")]
fn linux_notice(bin: &Path, title: &str, body: &str, icon: Option<&Path>) -> bool {
    let mut cmd = Command::new(bin);
    cmd.arg("--app-name=Malo");
    if let Some(path) = icon {
        cmd.arg("--icon").arg(path);
    }
    submit(cmd.args(["--", title, &escape_pango_markup(body)]))
}

#[cfg(target_os = "macos")]
fn mac_notice(title: &str, body: &str) -> bool {
    crate::resolve_trusted_system_binary("osascript").is_some_and(|bin| {
        submit(Command::new(bin).args([
            "-e",
            "on run argv",
            "-e",
            "display notification (item 2 of argv) with title (item 1 of argv)",
            "-e",
            "end run",
            "--",
            title,
            body,
        ]))
    })
}

/// Returns backend acceptance only, not proof of display or a user action.
#[must_use]
pub fn send_system_notice(title: &str, body: &str, portable: bool, state_dir: &Path) -> bool {
    let title = sanitize_notif_field(title, MAX_NOTIF_TITLE_BYTES);
    let body = sanitize_notif_field(body, MAX_NOTIF_BODY_BYTES);
    if title.is_empty() || body.is_empty() {
        return false;
    }
    #[cfg(target_os = "windows")]
    {
        let icon = ensure_notification_icon_file(state_dir);
        run_windows_toast_via_powershell(
            &crate::windows_powershell_path(),
            &title,
            &body,
            None,
            portable,
            icon.as_deref().and_then(Path::to_str),
            false,
        )
        .is_ok()
    }
    #[cfg(target_os = "linux")]
    {
        if crate::linux::detect_wsl2() {
            let icon = ensure_notification_icon_file(state_dir)
                .as_deref()
                .and_then(linux_path_to_windows_wslpath);
            return run_windows_toast_via_powershell(
                Path::new("/mnt/c/Windows/System32/WindowsPowerShell/v1.0/powershell.exe"),
                &title,
                &body,
                None,
                portable,
                icon.as_deref(),
                true,
            )
            .is_ok();
        }
        if std::env::var_os("DBUS_SESSION_BUS_ADDRESS").is_none_or(|v| v.is_empty()) {
            return false;
        }
        crate::resolve_trusted_system_binary("notify-send").is_some_and(|bin| {
            linux_notice(
                &bin,
                &title,
                &body,
                ensure_notification_icon_file(state_dir).as_deref(),
            )
        })
    }
    #[cfg(target_os = "macos")]
    {
        let _ = (portable, state_dir);
        mac_notice(&title, &body)
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
    {
        let _ = (portable, state_dir);
        false
    }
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
        let ps = crate::windows_powershell_path();
        run_windows_toast_via_powershell(
            &ps,
            &safe_title,
            &safe_body,
            Some(safe_timeout),
            portable,
            icon_str,
            false,
        )
        .err()
        .unwrap_or(SystemNotifyOutcome::Unavailable)
    }

    #[cfg(target_os = "linux")]
    {
        let icon = ensure_notification_icon_file(state_dir);
        if crate::linux::detect_wsl2() {
            let icon_win = icon.as_deref().and_then(linux_path_to_windows_wslpath);
            // WSL2 interop mount: Windows system drive is exposed at `/mnt/c` by default;
            // `run_windows_toast_via_powershell` re-checks `is_file()` before spawning (fail-closed).
            let ps = Path::new("/mnt/c/Windows/System32/WindowsPowerShell/v1.0/powershell.exe");
            return run_windows_toast_via_powershell(
                ps,
                &safe_title,
                &safe_body,
                Some(safe_timeout),
                portable,
                icon_win.as_deref(),
                true,
            )
            .err()
            .unwrap_or(SystemNotifyOutcome::Unavailable);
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
    fn notice_rejects_empty_fields_before_dispatch() {
        assert!(!send_system_notice(" ", "body", true, Path::new(".")));
        assert!(!send_system_notice("title", "\t", false, Path::new(".")));
        #[cfg(any(target_os = "linux", target_os = "windows"))]
        {
            assert_eq!(
                parse_windows_toast_result("SENT"),
                SystemNotifyOutcome::Unavailable
            );
            assert!(
                run_windows_toast_via_powershell(
                    Path::new("."),
                    "title",
                    "body",
                    None,
                    true,
                    None,
                    false
                )
                .is_err()
            );
        }
    }

    #[test]
    fn sanitizes_notification_fields_and_script_has_malo_branding_zero_encoded_or_buttons() {
        let s = sanitize_notif_field("Malo\n\u{001B}[31mTest\t<tag>", 64);
        assert_eq!(s, "Malo Test <tag>");
        assert_eq!(escape_terminal_notifier_arg("-flag"), r"\-flag");
        assert_eq!(escape_terminal_notifier_arg("[list]"), r"\[list]");
        assert_eq!(escape_terminal_notifier_arg("Malo"), "Malo");
        assert_eq!(escape_pango_markup("a & <b>"), "a &amp; &lt;b&gt;");
        assert!(MALO_ICON_PNG.starts_with(b"\x89PNG\r\n\x1a\n"));
        #[cfg(any(target_os = "windows", target_os = "linux"))]
        {
            assert!(WINDOWS_TOAST_PS_SCRIPT.contains("Malo.Security"));
            assert!(WINDOWS_TOAST_PS_SCRIPT.contains("'Malo'"));
            assert!(!WINDOWS_TOAST_PS_SCRIPT.contains("EncodedCommand"));
            assert!(!WINDOWS_TOAST_PS_SCRIPT.contains("<actions>"));
            assert!(!WINDOWS_TOAST_PS_SCRIPT.contains("<action "));
            assert!(!WINDOWS_TOAST_PS_SCRIPT.contains("<image "));
            // `/w` exports WSL -> Win32 (NOT `/u`, which is Win32 -> WSL only!).
            let cleaned_wsl = build_clean_wslenv(Some("FOO/u:MALO_NOTIF_PORTABLE/u:BAR"));
            assert!(cleaned_wsl.contains("FOO/u"));
            assert!(cleaned_wsl.contains("BAR"));
            assert!(!cleaned_wsl.contains("MALO_NOTIF_PORTABLE/u"));
            assert!(cleaned_wsl.contains("MALO_NOTIF_PORTABLE/w"));
            assert!(cleaned_wsl.contains("MALO_NOTIF_TITLE/w"));
            assert!(cleaned_wsl.contains("MALO_NOTIF_BODY/w"));
            assert!(cleaned_wsl.contains("MALO_NOTIF_TIMEOUT/w"));
            assert!(cleaned_wsl.contains("MALO_NOTIF_ICON/w"));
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
