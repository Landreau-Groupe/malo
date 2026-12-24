use std::os::unix::io::AsRawFd;
use std::os::unix::net::UnixStream;
use std::path::Path;

use malo_core::error::{MaloError, Result};
use malo_core::sanitize::strip_unsafe_display_chars;

use crate::{KillswitchStatus, PeerCreds, ProcessInfo};

/// Canonical macOS kill-switch path (`/var/run` is a symlink to `/private/var/run`).
pub const LEVEL3_KILLSWITCH_PATH: &str = "/private/var/run/malo/disable";

#[must_use]
pub fn get_euid() -> u32 {
    // SAFETY: `geteuid` takes no arguments and cannot fail.
    unsafe { libc::geteuid() }
}

#[must_use]
pub fn is_root() -> bool {
    get_euid() == 0
}

#[must_use]
pub fn has_gui_session() -> bool {
    // Conservative check avoiding false positives in LaunchDaemons/cron/SSH sessions:
    // Aqua sessions expose `__CF_USER_TEXT_ENCODING`, SSH sessions must never be treated as GUI.
    let text_encoding = std::env::var("__CF_USER_TEXT_ENCODING").ok();
    let ssh_present = std::env::var_os("SSH_TTY").is_some()
        || std::env::var_os("SSH_CONNECTION").is_some()
        || std::env::var_os("SSH_CLIENT").is_some();
    malo_core::paths::macos_has_gui_session(text_encoding.as_deref(), ssh_present)
}

/// Inspects peer UID/GID on macOS Unix domain sockets via `getpeereid`.
///
/// # Errors
/// Returns an error if `getpeereid` fails.
pub fn ipc_peer_creds(stream: &UnixStream) -> Result<PeerCreds> {
    let mut uid: libc::uid_t = u32::MAX;
    let mut gid: libc::gid_t = u32::MAX;
    // SAFETY: `stream` is a live UnixStream fd; `uid` and `gid` are valid initialized out-pointers.
    let rc = unsafe { libc::getpeereid(stream.as_raw_fd(), &raw mut uid, &raw mut gid) };
    if rc != 0 {
        return Err(MaloError::io("getpeereid", std::io::Error::last_os_error()));
    }
    Ok(PeerCreds {
        uid,
        gid,
        pid: None,
    })
}

fn c_char_array_to_string(buf: &[libc::c_char]) -> String {
    let bytes: Vec<u8> = buf
        .iter()
        .take_while(|&&ch| ch != 0)
        .map(|&ch| u8::from_ne_bytes(ch.to_ne_bytes()))
        .collect();
    strip_unsafe_display_chars(&String::from_utf8_lossy(&bytes))
        .trim()
        .to_owned()
}

fn query_proc_path(pid_i32: libc::c_int) -> String {
    let mut path_buf = vec![0_u8; 4_096];
    let buf_len = u32::try_from(path_buf.len()).unwrap_or(4_096);
    // SAFETY: `path_buf` is a writable 4096-byte buffer matching `PROC_PIDPATHINFO_MAXSIZE`.
    let rc = unsafe {
        libc::proc_pidpath(
            pid_i32,
            path_buf.as_mut_ptr().cast::<libc::c_void>(),
            buf_len,
        )
    };
    if rc <= 0 {
        return String::new();
    }
    let len = usize::try_from(rc).unwrap_or(0).min(path_buf.len());
    let slice = path_buf.get(..len).unwrap_or(&[]);
    strip_unsafe_display_chars(&String::from_utf8_lossy(slice))
        .trim()
        .to_owned()
}

/// Queries live macOS process metadata via `proc_pidinfo(PROC_PIDTBSDINFO)` and `proc_pidpath`.
#[must_use]
pub fn read_process_info(pid: u32) -> ProcessInfo {
    let Ok(pid_i32) = libc::c_int::try_from(pid) else {
        return ProcessInfo {
            pid,
            ppid: 0,
            uid: None,
            gid: None,
            name: "processus macOS".to_owned(),
            cmdline_untrusted: String::new(),
        };
    };

    let mut bsd = std::mem::MaybeUninit::<libc::proc_bsdinfo>::zeroed();
    let expected = libc::c_int::try_from(std::mem::size_of::<libc::proc_bsdinfo>()).unwrap_or(0);
    // SAFETY: `bsd` is an aligned writable buffer of exact `size_of::<proc_bsdinfo>()` bytes.
    let rc = unsafe {
        libc::proc_pidinfo(
            pid_i32,
            libc::PROC_PIDTBSDINFO,
            0,
            bsd.as_mut_ptr().cast::<libc::c_void>(),
            expected,
        )
    };
    let exe_path = query_proc_path(pid_i32);

    if expected > 0 && rc >= expected {
        // SAFETY: `proc_pidinfo` filled at least `size_of::<proc_bsdinfo>()` bytes into `bsd`.
        let info = unsafe { bsd.assume_init() };
        let long_name = c_char_array_to_string(&info.pbi_name);
        let name = if long_name.is_empty() {
            let short_name = c_char_array_to_string(&info.pbi_comm);
            if short_name.is_empty() {
                "inconnu".to_owned()
            } else {
                short_name
            }
        } else {
            long_name
        };
        return ProcessInfo {
            pid,
            ppid: info.pbi_ppid,
            uid: Some(info.pbi_uid),
            gid: Some(info.pbi_gid),
            name,
            cmdline_untrusted: exe_path,
        };
    }

    let fallback_name = Path::new(&exe_path)
        .file_name()
        .and_then(|s| s.to_str())
        .map(strip_unsafe_display_chars)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "processus macOS".to_owned());

    ProcessInfo {
        pid,
        ppid: 0,
        uid: None,
        gid: None,
        name: fallback_name,
        cmdline_untrusted: exe_path,
    }
}

/// Strictly validates `/private/var/run/malo/disable` (parents, `O_NOFOLLOW`, `fstat`, `uid == 0`,
/// `nlink == 1`, `mode & 0o022 == 0`).
#[must_use]
pub fn check_killswitch_level3() -> KillswitchStatus {
    crate::fs_safe::validate_unix_killswitch(Path::new(LEVEL3_KILLSWITCH_PATH), 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_own_macos_process_info_with_real_pid_and_name() {
        let info = read_process_info(std::process::id());
        assert_eq!(info.pid, std::process::id());
        assert_ne!(info.name, "");
        assert_ne!(info.name, "processus macOS");
        assert!(info.uid.is_some());
    }
}
