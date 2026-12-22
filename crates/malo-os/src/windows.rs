use std::path::Path;

use malo_core::error::{MaloError, Result};
use malo_core::sanitize::is_strict_printable_ascii;

use crate::{KillswitchStatus, ProcessInfo};

/// Immutable Level 3 kill-switch path on Windows (`%ProgramData%\Malo\disable`, Admin/SYSTEM DACL).
pub const LEVEL3_KILLSWITCH_PATH: &str = r"C:\ProgramData\Malo\disable";

/// Builds a validated per-SID Windows Named Pipe path (`\\.\pipe\malo-<SID>`).
/// Avoids username collisions across local/domain accounts.
///
/// Production Win32 broker flags required (no remote SMB exposure, no pipe squatting):
/// `PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE | PIPE_TYPE_BYTE | PIPE_REJECT_REMOTE_CLIENTS`
/// with explicit SYSTEM/user SDDL DACL and `GetNamedPipeClientProcessId`.
///
/// # Errors
/// Returns an error if `sid` is empty or contains invalid characters.
pub fn named_pipe_path_for_sid(sid: &str) -> Result<String> {
    if sid.is_empty()
        || sid.len() > 128
        || !sid.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        return Err(MaloError::Ipc(
            "SID Windows invalide pour Named Pipe".to_owned(),
        ));
    }
    Ok(format!(r"\\.\pipe\malo-{sid}"))
}

/// Windows elevation check returns `None` (indeterminate / fail-closed) until native Win32
/// `OpenProcessToken` + `GetTokenInformation(TokenElevation)` is wired and CI-verified on Windows.
#[must_use]
pub const fn is_elevated() -> Option<bool> {
    None
}

#[must_use]
pub fn has_gui_session() -> bool {
    std::env::var_os("SESSIONNAME").is_some_and(|v| {
        let s = v.to_string_lossy();
        !s.is_empty() && !s.eq_ignore_ascii_case("Services")
    }) && std::env::var_os("SSH_TTY").is_none()
        && std::env::var_os("SSH_CONNECTION").is_none()
        && std::env::var_os("SSH_CLIENT").is_none()
}

#[must_use]
pub fn read_process_info(pid: u32) -> ProcessInfo {
    // Production Windows Level 3 broker queries `OpenProcess`/`QueryFullProcessImageNameW`.
    ProcessInfo {
        pid,
        ppid: 0,
        uid: None,
        gid: None,
        name: "processus Windows".to_owned(),
        cmdline_untrusted: String::new(),
    }
}

#[must_use]
pub fn check_killswitch_level3() -> KillswitchStatus {
    let path = Path::new(LEVEL3_KILLSWITCH_PATH);
    match std::fs::symlink_metadata(path) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => KillswitchStatus::Inactive,
        Err(err) => KillswitchStatus::TamperedOrInvalid {
            path: LEVEL3_KILLSWITCH_PATH.to_owned(),
            reason: format!("impossible de vérifier le kill-switch Windows : {err}"),
        },
        Ok(_) => KillswitchStatus::TamperedOrInvalid {
            path: LEVEL3_KILLSWITCH_PATH.to_owned(),
            reason: "vérification DACL NTFS requise par le service broker Niveau 3".to_owned(),
        },
    }
}

/// Returns human-reviewable `icacls` hardening commands for NTFS (never auto-executed, zero `-EncodedCommand`).
///
/// # Errors
/// Returns an error if `protected_dir` contains shell metacharacters or non-ASCII characters.
pub fn build_icacls_preview(protected_dir: &Path) -> Result<Vec<String>> {
    let raw = protected_dir.to_string_lossy();
    if !is_strict_printable_ascii(&raw)
        || raw
            .chars()
            .any(|c| matches!(c, '"' | '%' | '!' | '&' | '|' | '$' | '`' | ';'))
    {
        return Err(MaloError::InvalidPath {
            path: "<chemin Windows non sûr>".to_owned(),
            reason: "caractère interdit pour la génération icacls".to_owned(),
        });
    }
    Ok(vec![
        format!(r#"icacls "{raw}" /save "malo-acl-backup.txt" /t"#),
        format!(r#"icacls "{raw}" /inheritance:r"#),
        format!(r#"icacls "{raw}" /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F""#),
    ])
}
