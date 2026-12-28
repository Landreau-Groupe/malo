#![deny(unsafe_op_in_unsafe_fn)]
//! Seul crate autorisé à contenir des blocs `unsafe` minimaux, chacun justifié par `// SAFETY:`.

pub mod fs_safe;
pub mod guard_read;
pub mod level3;
pub mod notify;
pub mod ssh_grants;
pub mod vault_fs;

#[cfg(target_os = "linux")]
pub mod linux;
#[cfg(target_os = "macos")]
pub mod macos;
#[cfg(target_os = "windows")]
pub mod windows;

use std::path::{Path, PathBuf};

use malo_core::error::{MaloError, Result};
use malo_core::hex::encode_lower;
use malo_core::levels::SecurityLevel;
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
use malo_core::paths::{OsPathFlavor, validate_xdg_abs_path};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlatformInfo {
    pub os_name: &'static str,
    pub is_wsl2: bool,
    pub flavor: malo_core::paths::OsPathFlavor,
    /// `None` when elevation status cannot be verified deterministically on the platform.
    pub is_elevated: Option<bool>,
    pub has_gui_session: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerCreds {
    pub uid: u32,
    pub gid: u32,
    pub pid: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessInfo {
    pub pid: u32,
    pub ppid: u32,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    pub name: String,
    /// Explicitly untrusted (`argv[0]`/`PR_SET_NAME` spoofable by caller).
    pub cmdline_untrusted: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KillswitchStatus {
    Inactive,
    Active {
        path: String,
    },
    /// Non-root caller lacks permission to inspect the root-owned kill-switch path (fail-closed,
    /// distinct from tampering).
    Restricted {
        path: String,
        reason: String,
    },
    /// Suspicious ownership/permissions/symlink on kill-switch path: fail-closed, never disables guard!
    TamperedOrInvalid {
        path: String,
        reason: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FanotifySupport {
    pub supported: bool,
    pub access_permissions_enabled: Option<bool>,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppPaths {
    pub portable: bool,
    pub config_dir: PathBuf,
    pub state_dir: PathBuf,
    pub runtime_dir: PathBuf,
    pub config_file: PathBuf,
    pub audit_file: PathBuf,
    pub audit_state_file: PathBuf,
    pub audit_anchor_file: PathBuf,
    pub vault_file: PathBuf,
    pub vault_key_file: PathBuf,
    /// Unix socket path on Unix; empty/unused on Windows (which uses `\\.\pipe\malo-<SID>`).
    pub socket_file: PathBuf,
}

/// Returns the current effective UID on Unix platforms (`None` on non-Unix).
#[must_use]
pub fn current_effective_uid() -> Option<u32> {
    #[cfg(unix)]
    {
        // SAFETY: `geteuid()` is a thread-safe POSIX syscall with no preconditions.
        Some(unsafe { libc::geteuid() })
    }
    #[cfg(not(unix))]
    {
        None
    }
}

#[cfg(unix)]
fn isolate_child_pgrp() -> std::io::Result<()> {
    // SAFETY: `setpgid(0, 0)` is async-signal-safe (POSIX.1-2008) and isolates the child in
    // its own process group before `execve`.
    if unsafe { libc::setpgid(0, 0) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// Spawns `cmd` inside its own process group (`setpgid(0, 0)` on Unix) so that a timeout or
/// abort can terminate the child AND any grandchildren holding `stdout`/`stderr` pipes open.
///
/// # Errors
/// Returns the underlying OS spawn error.
pub fn spawn_process_group_command(
    cmd: &mut std::process::Command,
) -> std::io::Result<std::process::Child> {
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        // SAFETY: `isolate_child_pgrp` invokes only the async-signal-safe `setpgid(0, 0)` syscall.
        unsafe {
            cmd.pre_exec(isolate_child_pgrp);
        }
    }
    cmd.spawn()
}

/// Sends `SIGKILL` to the isolated process group `pgid` on Unix (no-op on non-Unix).
pub fn kill_process_group_id(pgid: u32) {
    #[cfg(unix)]
    {
        if let Ok(raw_pgid) = i32::try_from(pgid)
            && raw_pgid > 1
        {
            // SAFETY: caller isolated the child in its own process group (`setpgid(0, 0)`).
            unsafe {
                let _ = libc::kill(-raw_pgid, libc::SIGKILL);
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = pgid;
    }
}

/// Terminates a child spawned via `spawn_process_group_command` along with its entire process
/// group on Unix (`SIGKILL` to `-pgid`), falling back to `child.kill()` on non-Unix.
pub fn terminate_process_group(child: &mut std::process::Child) {
    kill_process_group_id(child.id());
    let _ = child.kill();
    let _ = child.wait();
}

/// Resolves the authoritative user home directory directly from the OS account database
/// (`getpwuid_r(geteuid())` on Unix, never trusting caller-supplied `$HOME`), validating that it
/// is an absolute non-symlink secure directory outside `/tmp`/`/var/tmp`/`/dev/shm`.
#[must_use]
pub fn authoritative_user_home() -> Option<PathBuf> {
    #[cfg(unix)]
    {
        use std::ffi::CStr;
        let euid = current_euid();
        let mut buf_len = 4_096_usize;
        while buf_len <= 65_536 {
            let mut pwd = std::mem::MaybeUninit::<libc::passwd>::uninit();
            let mut buf = vec![0_u8; buf_len];
            let mut result: *mut libc::passwd = std::ptr::null_mut();
            // SAFETY: `pwd` and `result` are valid aligned out-pointers and `buf` provides
            // `buf_len` writable bytes owned exclusively for the duration of `getpwuid_r`.
            let rc = unsafe {
                libc::getpwuid_r(
                    euid,
                    pwd.as_mut_ptr(),
                    buf.as_mut_ptr().cast::<libc::c_char>(),
                    buf_len,
                    &raw mut result,
                )
            };
            if rc == libc::ERANGE {
                buf_len = buf_len.saturating_mul(2);
                continue;
            }
            if rc != 0 || result.is_null() {
                return None;
            }
            // SAFETY: `rc == 0` and `result` is non-null, so `pwd` was initialized by `getpwuid_r`
            // and its `pw_dir` string lives inside `buf` until the end of this scope.
            let pwd = unsafe { pwd.assume_init() };
            if pwd.pw_dir.is_null() {
                return None;
            }
            // SAFETY: `pw_dir` is a valid NUL-terminated C string inside `buf`.
            let dir_str = unsafe { CStr::from_ptr(pwd.pw_dir) }.to_str().ok()?;
            let trimmed = dir_str.trim_end_matches('/');
            if trimmed.is_empty()
                || std::fs::symlink_metadata(trimmed).is_ok_and(|m| m.file_type().is_symlink())
            {
                return None;
            }
            let flavor = OsPathFlavor::current();
            let canon = malo_core::paths::validate_xdg_abs_path(trimmed, flavor).ok()?;
            if fs_safe::validate_secure_dir(&canon).is_ok() {
                return Some(canon);
            }
            return None;
        }
        None
    }
    #[cfg(not(unix))]
    {
        None
    }
}

/// Checks platform-specific runtime prerequisites before initializing Slint (`winit`),
/// returning an actionable error instead of letting `xkbcommon-dl` abort on missing X11 libraries.
///
/// # Errors
/// Returns `MaloError::LevelUnavailable` if a required GUI session or shared library is missing.
pub fn check_gui_runtime_prereqs() -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        linux::check_gui_runtime_prereqs()
    }
    #[cfg(not(target_os = "linux"))]
    {
        if current_platform_info().has_gui_session {
            Ok(())
        } else {
            Err(MaloError::LevelUnavailable(
                "aucune session graphique interactive détectée".to_owned(),
            ))
        }
    }
}

/// Generates `N` cryptographically secure random bytes from the OS CSPRNG.
///
/// # Errors
/// Returns an error if the OS CSPRNG fails.
pub fn generate_random_bytes<const N: usize>() -> Result<[u8; N]> {
    let mut bytes = [0_u8; N];
    getrandom::fill(&mut bytes)
        .map_err(|err| MaloError::Policy(format!("échec CSPRNG OS : {err}")))?;
    Ok(bytes)
}

/// Generates a 32-char lowercase hex CSPRNG nonce (128 bits of entropy).
///
/// # Errors
/// Returns an error if the OS CSPRNG fails.
pub fn generate_nonce_hex() -> Result<String> {
    let bytes = generate_random_bytes::<16>()?;
    Ok(encode_lower(&bytes))
}

#[must_use]
pub fn current_platform_info() -> PlatformInfo {
    #[cfg(target_os = "linux")]
    {
        PlatformInfo {
            os_name: "linux",
            is_wsl2: linux::detect_wsl2(),
            flavor: OsPathFlavor::Linux,
            is_elevated: Some(linux::is_root()),
            has_gui_session: linux::has_gui_session(),
        }
    }
    #[cfg(target_os = "macos")]
    {
        PlatformInfo {
            os_name: "macos",
            is_wsl2: false,
            flavor: OsPathFlavor::MacOs,
            is_elevated: Some(macos::is_root()),
            has_gui_session: macos::has_gui_session(),
        }
    }
    #[cfg(target_os = "windows")]
    {
        PlatformInfo {
            os_name: "windows",
            is_wsl2: false,
            flavor: OsPathFlavor::Windows,
            is_elevated: windows::is_elevated(),
            has_gui_session: windows::has_gui_session(),
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        PlatformInfo {
            os_name: "other",
            is_wsl2: false,
            flavor: malo_core::paths::OsPathFlavor::Linux,
            is_elevated: None,
            has_gui_session: false,
        }
    }
}

fn windows_system_root_env() -> Option<String> {
    #[cfg(windows)]
    {
        std::env::var("SystemRoot").ok()
    }
    #[cfg(not(windows))]
    {
        None
    }
}

fn is_executable_regular_file(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

/// Candidate absolute paths for an external system binary (`ssh`, `scp`, `ssh-copy-id`, `sudo`, …)
/// under the trusted system directories of the current platform (never from user `PATH`).
/// Windows candidates use the strictly validated `%SystemRoot%` (see `malo_core::paths`).
#[must_use]
pub fn trusted_system_binary_candidates(name: &str) -> Vec<PathBuf> {
    let system_root = windows_system_root_env();
    malo_core::paths::trusted_system_bin_candidates(
        OsPathFlavor::current(),
        name,
        system_root.as_deref(),
    )
}

/// Resolves an external system binary to the first trusted-system candidate that exists as an
/// executable regular file, or `None` when absent (callers fail closed with a clear diagnostic).
#[must_use]
pub fn resolve_trusted_system_binary(name: &str) -> Option<PathBuf> {
    let system_root = windows_system_root_env();
    malo_core::paths::resolve_trusted_system_bin(
        OsPathFlavor::current(),
        name,
        system_root.as_deref(),
        &is_executable_regular_file,
    )
}

/// Human-readable trusted directory list for diagnostics (never contains user-controlled paths).
#[must_use]
pub fn trusted_system_binary_dirs_display() -> String {
    let system_root = windows_system_root_env();
    malo_core::paths::trusted_system_bin_dirs(OsPathFlavor::current(), system_root.as_deref())
        .iter()
        .map(|dir| dir.display().to_string())
        .collect::<Vec<_>>()
        .join(", ")
}

/// `%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe` (system root strictly validated).
#[must_use]
pub fn windows_powershell_path() -> PathBuf {
    let system_root = windows_system_root_env();
    malo_core::paths::windows_powershell_path(system_root.as_deref())
}

#[cfg(unix)]
#[must_use]
pub fn current_euid() -> u32 {
    #[cfg(target_os = "linux")]
    {
        linux::get_euid()
    }
    #[cfg(target_os = "macos")]
    {
        macos::get_euid()
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        // SAFETY: `geteuid` takes no arguments and cannot fail on POSIX platforms.
        unsafe { libc::geteuid() }
    }
}

#[must_use]
pub fn read_process_info(pid: u32) -> ProcessInfo {
    #[cfg(target_os = "linux")]
    {
        linux::read_process_info(pid)
    }
    #[cfg(target_os = "macos")]
    {
        macos::read_process_info(pid)
    }
    #[cfg(target_os = "windows")]
    {
        windows::read_process_info(pid)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        ProcessInfo {
            pid,
            ppid: 0,
            uid: None,
            gid: None,
            name: "inconnu".to_owned(),
            cmdline_untrusted: String::new(),
        }
    }
}

#[must_use]
pub fn probe_fanotify_support() -> FanotifySupport {
    #[cfg(target_os = "linux")]
    {
        linux::probe_fanotify_support()
    }
    #[cfg(not(target_os = "linux"))]
    {
        FanotifySupport {
            supported: false,
            access_permissions_enabled: None,
            detail: "fanotify est spécifique à Linux/WSL2.".to_owned(),
        }
    }
}

#[must_use]
pub fn check_killswitch_level3() -> KillswitchStatus {
    #[cfg(target_os = "linux")]
    {
        linux::check_killswitch_level3()
    }
    #[cfg(target_os = "macos")]
    {
        macos::check_killswitch_level3()
    }
    #[cfg(target_os = "windows")]
    {
        windows::check_killswitch_level3()
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        KillswitchStatus::Inactive
    }
}

/// Returns immutable system-level directories for Level 3 (`SystemShield`), completely ignoring
/// `HOME` and `XDG_*` user environment overrides.
///
/// # Errors
/// Returns an error if the platform is unsupported.
pub fn resolve_level3_system_paths() -> Result<AppPaths> {
    #[cfg(target_os = "linux")]
    {
        let config_dir = PathBuf::from("/etc/malo");
        let state_dir = PathBuf::from("/var/lib/malo");
        let runtime_dir = PathBuf::from("/run/malo");
        Ok(AppPaths {
            portable: false,
            config_file: config_dir.join("malo.toml"),
            audit_file: state_dir.join("audit.jsonl"),
            audit_state_file: state_dir.join("audit.state"),
            audit_anchor_file: state_dir.join("audit.head"),
            vault_file: state_dir.join("vault.enc.json"),
            vault_key_file: state_dir.join("vault.key"),
            socket_file: runtime_dir.join("malo.sock"),
            config_dir,
            state_dir,
            runtime_dir,
        })
    }
    #[cfg(target_os = "macos")]
    {
        let base = PathBuf::from("/Library/Application Support/Malo");
        let runtime_dir = PathBuf::from("/private/var/run/malo");
        Ok(AppPaths {
            portable: false,
            config_file: base.join("malo.toml"),
            audit_file: base.join("audit.jsonl"),
            audit_state_file: base.join("audit.state"),
            audit_anchor_file: base.join("audit.head"),
            vault_file: base.join("vault.enc.json"),
            vault_key_file: base.join("vault.key"),
            socket_file: runtime_dir.join("malo.sock"),
            config_dir: base.clone(),
            state_dir: base,
            runtime_dir,
        })
    }
    #[cfg(target_os = "windows")]
    {
        // `%ProgramData%` strictly validated (canonical `<drive>:\ProgramData` only, fail-closed
        // fallback `C:\ProgramData`) so a user-controlled env var cannot redirect Level 3 paths.
        let base =
            malo_core::paths::windows_level3_base_dir(std::env::var("ProgramData").ok().as_deref());
        Ok(AppPaths {
            portable: false,
            config_file: base.join("malo.toml"),
            audit_file: base.join("audit.jsonl"),
            audit_state_file: base.join("audit.state"),
            audit_anchor_file: base.join("audit.head"),
            vault_file: base.join("vault.enc.json"),
            vault_key_file: base.join("vault.key"),
            socket_file: PathBuf::new(),
            config_dir: base.clone(),
            state_dir: base.clone(),
            runtime_dir: base,
        })
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        Err(MaloError::LevelUnavailable(
            "chemins système Niveau 3 non définis pour cet OS".to_owned(),
        ))
    }
}

/// Resolves validated application paths (portable mode vs OS standard dirs vs immutable Level 3).
/// Auto-detection of portable mode and `HOME`/`XDG_*` overrides are strictly forbidden at Level 3.
///
/// # Errors
/// Returns an error if portable sentinels/dirs or XDG paths fail ownership, symlink, or permission checks.
pub fn resolve_app_paths(portable_flag: bool, level: SecurityLevel) -> Result<AppPaths> {
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf));

    let sentinel_present = exe_dir.as_ref().is_some_and(|dir| {
        std::fs::symlink_metadata(dir.join(".malo-portable")).is_ok()
            || std::fs::symlink_metadata(dir.join("malo.toml")).is_ok()
    });

    if level == SecurityLevel::SystemShield {
        if portable_flag || sentinel_present {
            return Err(MaloError::Config(
                "le mode portable est interdit au Niveau 3 (Bouclier Système) ; utilisez les répertoires système root/Admin".to_owned(),
            ));
        }
        return resolve_level3_system_paths();
    }

    if portable_flag || sentinel_present {
        let dir = exe_dir.ok_or_else(|| {
            MaloError::Config(
                "impossible de déterminer le dossier de l'exécutable pour le mode portable"
                    .to_owned(),
            )
        })?;
        fs_safe::validate_secure_dir(&dir)?;
        for sentinel in [".malo-portable", "malo.toml"] {
            let p = dir.join(sentinel);
            if std::fs::symlink_metadata(&p).is_ok() {
                fs_safe::validate_secure_regular_file(&p)?;
            }
        }
        let runtime_dir = dir.join("runtime");
        #[cfg(unix)]
        let socket_file = runtime_dir.join("malo.sock");
        #[cfg(windows)]
        let socket_file = runtime_dir.join("malo.pipe");
        #[cfg(not(any(unix, windows)))]
        let socket_file = PathBuf::new();

        return Ok(AppPaths {
            portable: true,
            config_dir: dir.clone(),
            state_dir: dir.clone(),
            config_file: dir.join("malo.toml"),
            audit_file: dir.join("audit.jsonl"),
            audit_state_file: dir.join("audit.state"),
            audit_anchor_file: dir.join("audit.head"),
            vault_file: dir.join("vault.enc.json"),
            vault_key_file: dir.join("vault.key"),
            socket_file,
            runtime_dir,
        });
    }

    resolve_standard_os_paths()
}

/// Resolves standard OS directories for Levels 1 & 2 without ever falling back to `/tmp`.
///
/// # Errors
/// Returns an error if no valid home/standard path exists or an env override fails security validation.
pub fn resolve_standard_os_paths() -> Result<AppPaths> {
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    let flavor = OsPathFlavor::current();

    #[cfg(target_os = "linux")]
    {
        let home = std::env::var("HOME")
            .map_err(|_| MaloError::Config("variable HOME absente".to_owned()))?;
        let home_path = validate_xdg_abs_path(&home, flavor)?;

        let config_base = match std::env::var("XDG_CONFIG_HOME") {
            Ok(val) if !val.is_empty() => validate_xdg_abs_path(&val, flavor)?,
            _ => home_path.join(".config"),
        };
        let state_base = match std::env::var("XDG_STATE_HOME") {
            Ok(val) if !val.is_empty() => validate_xdg_abs_path(&val, flavor)?,
            _ => home_path.join(".local").join("state"),
        };
        let config_dir = config_base.join("malo");
        let state_dir = state_base.join("malo");
        let runtime_dir = match std::env::var("XDG_RUNTIME_DIR") {
            Ok(val) if !val.is_empty() => validate_xdg_abs_path(&val, flavor)?.join("malo"),
            _ => state_dir.join("runtime"),
        };
        Ok(AppPaths {
            portable: false,
            config_file: config_dir.join("malo.toml"),
            audit_file: state_dir.join("audit.jsonl"),
            audit_state_file: state_dir.join("audit.state"),
            audit_anchor_file: state_dir.join("audit.head"),
            vault_file: state_dir.join("vault.enc.json"),
            vault_key_file: state_dir.join("vault.key"),
            socket_file: runtime_dir.join("malo.sock"),
            config_dir,
            state_dir,
            runtime_dir,
        })
    }

    #[cfg(target_os = "macos")]
    {
        let home = std::env::var("HOME")
            .map_err(|_| MaloError::Config("variable HOME absente".to_owned()))?;
        let home_path = validate_xdg_abs_path(&home, flavor)?;
        let base = home_path
            .join("Library")
            .join("Application Support")
            .join("Malo");
        // Keep Unix socket under `~/Library/Application Support/Malo/run` (note sun_path <= 104 bytes on macOS).
        let runtime_dir = base.join("run");
        Ok(AppPaths {
            portable: false,
            config_file: base.join("malo.toml"),
            audit_file: base.join("audit.jsonl"),
            audit_state_file: base.join("audit.state"),
            audit_anchor_file: base.join("audit.head"),
            vault_file: base.join("vault.enc.json"),
            vault_key_file: base.join("vault.key"),
            socket_file: runtime_dir.join("m.sock"),
            config_dir: base.clone(),
            state_dir: base,
            runtime_dir,
        })
    }

    #[cfg(target_os = "windows")]
    {
        let appdata = std::env::var("APPDATA")
            .map_err(|_| MaloError::Config("variable APPDATA absente".to_owned()))?;
        let config_dir = validate_xdg_abs_path(&appdata, flavor)?.join("Malo");
        let state_dir = match std::env::var("LOCALAPPDATA") {
            Ok(val) if !val.is_empty() => validate_xdg_abs_path(&val, flavor)?.join("Malo"),
            _ => config_dir.clone(),
        };
        let runtime_dir = state_dir.join("runtime");
        Ok(AppPaths {
            portable: false,
            config_file: config_dir.join("malo.toml"),
            audit_file: state_dir.join("audit.jsonl"),
            audit_state_file: state_dir.join("audit.state"),
            audit_anchor_file: state_dir.join("audit.head"),
            vault_file: state_dir.join("vault.enc.json"),
            vault_key_file: state_dir.join("vault.key"),
            socket_file: PathBuf::new(),
            config_dir,
            state_dir,
            runtime_dir,
        })
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        Err(MaloError::LevelUnavailable(
            "système d'exploitation non pris en charge".to_owned(),
        ))
    }
}

/// Inspects the peer credentials of a connected Unix domain stream socket.
///
/// # Errors
/// Returns an error if the OS credential syscall fails.
#[cfg(unix)]
pub fn ipc_peer_creds(stream: &std::os::unix::net::UnixStream) -> Result<PeerCreds> {
    #[cfg(target_os = "linux")]
    {
        linux::ipc_peer_creds(stream)
    }
    #[cfg(target_os = "macos")]
    {
        macos::ipc_peer_creds(stream)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = stream;
        Err(MaloError::Ipc(
            "authentification peer non disponible sur cette plateforme".to_owned(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use malo_core::hex::is_valid_nonce_hex;

    #[test]
    fn generates_valid_distinct_csprng_nonces()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let n1 = generate_nonce_hex()?;
        let n2 = generate_nonce_hex()?;
        assert!(is_valid_nonce_hex(&n1));
        assert!(is_valid_nonce_hex(&n2));
        assert_ne!(n1, n2);
        Ok(())
    }

    #[test]
    fn level3_rejects_portable_and_uses_immutable_system_paths()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        assert!(resolve_app_paths(true, SecurityLevel::SystemShield).is_err());
        let paths = resolve_app_paths(false, SecurityLevel::SystemShield)?;
        assert!(!paths.portable);
        #[cfg(target_os = "linux")]
        {
            assert_eq!(paths.config_dir, Path::new("/etc/malo"));
            assert_eq!(paths.state_dir, Path::new("/var/lib/malo"));
            assert_eq!(paths.runtime_dir, Path::new("/run/malo"));
        }
        Ok(())
    }

    #[test]
    fn trusted_system_binary_candidates_are_absolute_and_never_from_path() {
        let candidates = trusted_system_binary_candidates("ssh");
        assert_ne!(candidates.len(), 0);
        for candidate in &candidates {
            #[cfg(target_os = "linux")]
            assert!(candidate.starts_with("/usr/") || candidate.starts_with("/bin/"));
            #[cfg(target_os = "macos")]
            assert!(
                candidate.starts_with("/usr/")
                    || candidate.starts_with("/bin/")
                    || candidate.starts_with("/opt/homebrew/")
            );
            #[cfg(target_os = "windows")]
            assert!(candidate.to_string_lossy().contains("System32"));
            let _ = candidate;
        }
        #[cfg(target_os = "linux")]
        assert_eq!(candidates.first(), Some(&PathBuf::from("/usr/bin/ssh")));
        // Unsafe names yield no candidates; unknown binaries never resolve.
        assert_eq!(
            trusted_system_binary_candidates("../ssh"),
            Vec::<PathBuf>::new()
        );
        assert_eq!(trusted_system_binary_candidates(""), Vec::<PathBuf>::new());
        assert_eq!(
            resolve_trusted_system_binary("malo-bin-introuvable-xyz"),
            None
        );
        // Displayed trusted dirs mirror the flavor whitelist used for resolution.
        let display = trusted_system_binary_dirs_display();
        #[cfg(target_os = "linux")]
        assert!(display.contains("/usr/bin") && display.contains("/usr/local/bin"));
        #[cfg(target_os = "macos")]
        assert!(display.contains("/opt/homebrew/bin"));
        #[cfg(target_os = "windows")]
        assert!(display.contains("OpenSSH"));
    }
}
