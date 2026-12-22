#![deny(unsafe_op_in_unsafe_fn)]
//! Seul crate autorisé à contenir des blocs `unsafe` minimaux, chacun justifié par `// SAFETY:`.

pub mod fs_safe;
pub mod level3;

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
    /// Unix socket path on Unix; empty/unused on Windows (which uses `\\.\pipe\malo-<SID>`).
    pub socket_file: PathBuf,
}

/// Generates a 32-char lowercase hex CSPRNG nonce (128 bits of entropy).
///
/// # Errors
/// Returns an error if the OS CSPRNG fails.
pub fn generate_nonce_hex() -> Result<String> {
    let mut bytes = [0_u8; 16];
    getrandom::fill(&mut bytes)
        .map_err(|err| MaloError::Policy(format!("échec CSPRNG OS : {err}")))?;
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
            socket_file: runtime_dir.join("malo.sock"),
            config_dir: base.clone(),
            state_dir: base,
            runtime_dir,
        })
    }
    #[cfg(target_os = "windows")]
    {
        let base = PathBuf::from(r"C:\ProgramData\Malo");
        Ok(AppPaths {
            portable: false,
            config_file: base.join("malo.toml"),
            audit_file: base.join("audit.jsonl"),
            audit_state_file: base.join("audit.state"),
            audit_anchor_file: base.join("audit.head"),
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
        #[cfg(not(unix))]
        let socket_file = PathBuf::new();

        return Ok(AppPaths {
            portable: true,
            config_dir: dir.clone(),
            state_dir: dir.clone(),
            config_file: dir.join("malo.toml"),
            audit_file: dir.join("audit.jsonl"),
            audit_state_file: dir.join("audit.state"),
            audit_anchor_file: dir.join("audit.head"),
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
}
