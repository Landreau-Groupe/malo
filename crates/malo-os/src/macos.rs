use std::os::unix::io::AsRawFd;
use std::os::unix::net::UnixStream;
use std::path::Path;

use malo_core::error::{MaloError, Result};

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
    // Conservative check avoiding false positives in LaunchDaemons/cron/SSH sessions.
    std::env::var_os("__CF_USER_TEXT_ENCODING").is_some_and(|v| !v.is_empty())
        && std::env::var_os("SSH_TTY").is_none()
        && std::env::var_os("SSH_CONNECTION").is_none()
        && std::env::var_os("SSH_CLIENT").is_none()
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

#[must_use]
pub fn read_process_info(pid: u32) -> ProcessInfo {
    // Production macOS Level 3 broker queries `proc_pidinfo`/`sysctl` for caller process names.
    ProcessInfo {
        pid,
        ppid: 0,
        uid: None,
        gid: None,
        name: "processus macOS".to_owned(),
        cmdline_untrusted: String::new(),
    }
}

/// Strictly validates `/private/var/run/malo/disable` (parents, `O_NOFOLLOW`, `fstat`, `uid == 0`,
/// `nlink == 1`, `mode & 0o022 == 0`).
#[must_use]
pub fn check_killswitch_level3() -> KillswitchStatus {
    crate::fs_safe::validate_unix_killswitch(Path::new(LEVEL3_KILLSWITCH_PATH), 0)
}
