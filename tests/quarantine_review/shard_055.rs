use crate::common::{TestResult, repo_root};

/// QUARANTINE: crates/malo-os/src/linux.rs:64 | `has_gui_session()` trims whitespace and accepts SSH-forwarded `DISPLAY="localhost:10.0"`, whereas `detect_linux_gui_backend()` (lines 102-103) checks only `!v.is_empty()` on `var_os` without trimming or UTF-8 validation and `extract_safe_display_env()` rejects `localhost:10.0` | Should `has_gui_session()` and `detect_linux_gui_backend()` enforce identical whitespace/syntax validation, or keep accepting SSH-forwarded `DISPLAY`?
#[test]
#[ignore = "QUARANTINE_PREPROD: policy mismatch between has_gui_session, detect_linux_gui_backend, and extract_safe_display_env"]
fn q01_gui_session_vs_strict_display_validation() -> TestResult {
    let src = std::fs::read_to_string(repo_root().join("crates/malo-os/src/linux.rs"))?;
    assert!(src.contains("std::env::var_os(\"WAYLAND_DISPLAY\").is_some_and(|v| !v.is_empty())"));
    assert!(malo_core::paths::linux_has_gui_session(
        None,
        Some("localhost:10.0")
    ));
    assert!(!malo_core::paths::linux_has_gui_session(None, Some("   ")));
    Ok(())
}

/// QUARANTINE: crates/malo-os/src/linux.rs:269 | `read_process_info()` extracts column 1 (real UID/GID) from `/proc/<pid>/status` instead of column 2 (effective UID/GID) | Should `ProcessInfo.uid`/`gid` remain real IDs or switch to / also expose effective IDs for setuid processes?
#[test]
#[ignore = "QUARANTINE_PREPROD: confirm whether ProcessInfo should expose real or effective UID/GID"]
#[cfg(target_os = "linux")]
fn q02_read_process_info_reports_real_vs_effective_ids() {
    let info = malo_os::linux::read_process_info(std::process::id());
    // SAFETY: `getuid` and `getgid` take no arguments and cannot fail.
    let (real_uid, real_gid) = unsafe { (libc::getuid(), libc::getgid()) };
    assert_eq!(info.uid, Some(real_uid));
    assert_eq!(info.gid, Some(real_gid));
}

/// QUARANTINE: crates/malo-os/src/linux.rs:372 | `is_allowed_runtime_dir_for_uid()` accepts `/run/user/<uid>` lexically without verifying dir ownership/non-symlink/mode, and `is_valid_wslg_runtime_dir()` (line 382) skips ownership/writability checks on `/mnt` and `/mnt/wslg` (while intentionally accepting WSLg `0777` leaf) | Should `/run/user/<uid>` and `/mnt`/`/mnt/wslg` ancestors be metadata-validated as root-or-uid non-writable directories?
#[test]
#[ignore = "QUARANTINE_PREPROD: confirm ancestor/metadata validation policy for XDG_RUNTIME_DIR and WSLg"]
fn q03_run_user_and_wslg_ancestor_metadata_checks() -> TestResult {
    let src = std::fs::read_to_string(repo_root().join("crates/malo-os/src/linux.rs"))?;
    assert!(src.contains("if val == format!(\"/run/user/{uid}\")"));
    assert!(src.contains("for component in [\"/mnt\", \"/mnt/wslg\"]"));
    Ok(())
}

/// QUARANTINE: crates/malo-os/src/linux.rs:400 | `is_valid_xauthority_for_uid()` validates `O_NOFOLLOW`, `is_file`, `uid`, `nlink == 1`, and `mode & 0o7177 == 0` on the leaf file, without validating parent directories for symlinks or group/world-writability | Should ancestor directories of `XAUTHORITY` be hardened (potentially rejecting symlinked dotfiles or paths under `/var/run`)?
#[test]
#[ignore = "QUARANTINE_PREPROD: security vs compatibility tradeoff for XAUTHORITY ancestor checks"]
fn q04_xauthority_ancestor_dir_symlink_and_mode_checks() -> TestResult {
    let src = std::fs::read_to_string(repo_root().join("crates/malo-os/src/linux.rs"))?;
    assert!(src.contains("fn is_valid_xauthority_for_uid(path: &Path, expected_uid: u32) -> bool"));
    assert!(src.contains("meta.mode() & 0o7177 == 0"));
    Ok(())
}

/// QUARANTINE: crates/malo-os/src/linux.rs:22 | `is_forbidden_pseudo_fs()` rejects `TMPFS_MAGIC` (blocking `fanotify_mark` on both `devtmpfs` and ordinary `tmpfs` mounts) while not listing `ramfs`/`debugfs`/`tracefs`/`securityfs`/`bpf` magics explicitly (relying on `/sys` prefix checks) | Should `tmpfs` remain rejected unconditionally or be distinguished from `devtmpfs`?
#[test]
#[ignore = "QUARANTINE_PREPROD: confirm pseudo-filesystem magic allow/deny policy for fanotify_mark"]
fn q05_tmpfs_magic_blocks_all_tmpfs_mounts_vs_missing_ramfs() -> TestResult {
    let src = std::fs::read_to_string(repo_root().join("crates/malo-os/src/linux.rs"))?;
    assert!(src.contains("const TMPFS_MAGIC: i64 = 0x0102_1994;"));
    assert!(!src.contains("RAMFS_MAGIC"));
    Ok(())
}

/// QUARANTINE: crates/malo-os/src/linux.rs:120 | `detect_linux_gui_backend()` treats `/proc/sys/fs/binfmt_misc/WSLInterop` and `/run/WSL` as WSL (matching `winit`), whereas `detect_wsl2()` and `extract_safe_display_env()` check only `/proc/sys/kernel/osrelease` | Should WSL2 detection be unified across `detect_wsl2()`, `extract_safe_display_env()`, and `detect_linux_gui_backend()`?
#[test]
#[ignore = "QUARANTINE_PREPROD: confirm whether WSLInterop and /run/WSL should gate WSLg env handling too"]
fn q06_wsl_detection_differs_between_detect_wsl2_and_gui_backend() -> TestResult {
    let src = std::fs::read_to_string(repo_root().join("crates/malo-os/src/linux.rs"))?;
    assert!(src.contains("/proc/sys/fs/binfmt_misc/WSLInterop"));
    assert!(src.contains("/run/WSL"));
    Ok(())
}

/// QUARANTINE: crates/malo-os/src/linux.rs:233 | `ipc_peer_creds()` rejects sentinel `cred.uid == u32::MAX` (invalid UID), but does not also reject `cred.gid == u32::MAX` | Should `cred.gid == u32::MAX` also cause `ipc_peer_creds()` to fail closed?
#[test]
#[ignore = "QUARANTINE_PREPROD: confirm whether invalid GID sentinel should fail closed in ipc_peer_creds"]
fn q07_ipc_peer_creds_does_not_reject_invalid_gid_sentinel() -> TestResult {
    let src = std::fs::read_to_string(repo_root().join("crates/malo-os/src/linux.rs"))?;
    assert!(src.contains("cred.uid == u32::MAX"));
    assert!(!src.contains("cred.gid == u32::MAX"));
    Ok(())
}

/// QUARANTINE: crates/malo-os/src/linux.rs:129 | On non-WSL Linux when `WAYLAND_DISPLAY` is set, `detect_linux_gui_backend()` does not probe `libwayland-client.so.0` before returning `Ok(LinuxGuiBackend::DefaultSlint)` | Should `detect_linux_gui_backend()` also require `libwayland-client` on non-WSL Wayland sessions?
#[test]
#[ignore = "QUARANTINE_PREPROD: confirm whether non-WSL Wayland prerequisite check should probe libwayland-client"]
fn q08_gui_backend_non_wsl_wayland_does_not_probe_libwayland() -> TestResult {
    let src = std::fs::read_to_string(repo_root().join("crates/malo-os/src/linux.rs"))?;
    assert!(src.contains("let slint_would_force_x11 = !has_wayland || is_wsl;"));
    Ok(())
}
