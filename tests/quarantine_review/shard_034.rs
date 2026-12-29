use std::path::{Path, PathBuf};

use malo_core::paths::{
    OsPathFlavor, is_subpath_components, linux_has_gui_session, normalize_for_glob,
    trusted_system_bin_dirs, validate_xdg_abs_path, windows_program_data_root,
};

/// QUARANTINE: crates/malo-core/src/paths.rs:576 | `is_subpath_components(Path::new("./foo"), Path::new("."), OsPathFlavor::Linux)` returns `false` because `lexical_normalize_str` drops leading `./` while `is_subpath_normalized` has no `"."` root case | Should `is_subpath_normalized` treat non-escaping relative paths (not `/`, not `..`, not `../...`) as subpaths of `"."`?
#[test]
#[ignore = "QUARANTINE_PREPROD: relative '.' root matching semantics require review"]
fn is_subpath_components_dot_root_vs_relative_child() {
    assert!(is_subpath_components(
        Path::new("./foo"),
        Path::new("."),
        OsPathFlavor::Linux
    ));
}

/// QUARANTINE: crates/malo-core/src/paths.rs:602 | `validated_windows_root_dir` accepts any ASCII drive letter (e.g. `E:\ProgramData`), which could point to a removable or SUBST drive | Should Windows Level 3 and system root helpers restrict accepted drives to the OS boot/system drive?
#[test]
#[ignore = "QUARANTINE_PREPROD: Windows drive-letter restriction policy requires decision"]
fn windows_program_data_root_arbitrary_drive_letter_policy() {
    assert_eq!(
        windows_program_data_root(Some(r"E:\ProgramData")),
        PathBuf::from(r"C:\ProgramData")
    );
}

/// QUARANTINE: crates/malo-core/src/paths.rs:712 | `trusted_system_bin_dirs` includes `/usr/local/bin` (Linux/macOS) and `/opt/homebrew/bin` (macOS), which are commonly user-writable | Should security-critical binaries (`sudo`, `ssh`, `scp`) be resolved exclusively from root-owned OS directories (`/usr/bin`, `/bin`)?
#[test]
#[ignore = "QUARANTINE_PREPROD: trust boundary for /usr/local/bin and /opt/homebrew/bin needs approval"]
fn trusted_system_bin_dirs_user_writable_prefix_policy() {
    let mac = trusted_system_bin_dirs(OsPathFlavor::MacOs, None);
    assert!(!mac.contains(&PathBuf::from("/opt/homebrew/bin")));
    assert!(!mac.contains(&PathBuf::from("/usr/local/bin")));
}

/// QUARANTINE: crates/malo-core/src/paths.rs:798 | `linux_has_gui_session` ignores SSH session state (unlike `windows_has_gui_session` and `macos_has_gui_session`), so X11/Wayland-forwarded SSH sessions count as GUI sessions | Should `linux_has_gui_session` also take `ssh_present` to avoid GUI prompts over forwarded SSH?
#[test]
#[ignore = "QUARANTINE_PREPROD: X11/Wayland-forwarded SSH session classification needs product decision"]
fn linux_has_gui_session_forwarded_ssh_policy() {
    assert!(linux_has_gui_session(None, Some(":10.0")));
}

/// QUARANTINE: crates/malo-core/src/paths.rs:809 | `validate_xdg_abs_path` allows ANSI/control/bidi characters in POSIX paths (only stripping them when displaying errors) | Should XDG config/state/runtime directory paths reject dangerous control and bidi Unicode characters?
#[test]
#[ignore = "QUARANTINE_PREPROD: rejecting control/bidi chars in POSIX XDG paths may affect rare setups"]
fn validate_xdg_abs_path_control_and_bidi_chars_policy() {
    assert!(validate_xdg_abs_path("/malo-q/alice/\u{001B}[31mcfg", OsPathFlavor::Linux).is_err());
    assert!(validate_xdg_abs_path("/malo-q/alice/\u{202E}cfg", OsPathFlavor::Linux).is_err());
}

/// QUARANTINE: crates/malo-core/src/paths.rs:809 | `validate_xdg_abs_path` blocks POSIX temp roots (`/tmp`, `/var/tmp`, `/dev/shm`, `/private/tmp`, `/private/var/tmp`) but not Windows temp roots like `C:\Windows\Temp` | Should Windows temp directories also be rejected for `%APPDATA%`/`%LOCALAPPDATA%` validation?
#[test]
#[ignore = "QUARANTINE_PREPROD: Windows temp directory denylist scope requires review"]
fn validate_xdg_abs_path_windows_temp_denylist_policy() {
    assert!(validate_xdg_abs_path(r"C:\Windows\Temp\Malo", OsPathFlavor::Windows).is_err());
}

/// QUARANTINE: crates/malo-core/src/paths.rs:527 | `normalize_for_glob` lowercases on macOS/Windows without Unicode NFC/NFD normalization, so decomposed macOS paths (`e\u{0301}`) do not match composed rules (`\u{00E9}`) | Should `normalize_for_glob` apply Unicode normalization on macOS/Windows (requires adding a normalization crate)?
#[test]
#[ignore = "QUARANTINE_PREPROD: Unicode NFC/NFD normalization changes normalize_for_glob output and deps"]
fn normalize_for_glob_macos_unicode_equivalence_policy() {
    let nfc = normalize_for_glob("/Users/alice/caf\u{00E9}/.env", OsPathFlavor::MacOs);
    let nfd = normalize_for_glob("/Users/alice/cafe\u{0301}/.env", OsPathFlavor::MacOs);
    assert_eq!(nfc.ok(), nfd.ok());
}

/// QUARANTINE: crates/malo-core/src/paths.rs:442 | `is_case_insensitive_mount_linux` returns `false` when `/proc/self/mountinfo` is unreadable and `is_case_insensitive_in_mountinfo` omits `ext4` casefold, `f2fs`, `fuse.sshfs`, `fuse.rclone`, `virtiofs` | Should unreadable mountinfo fail closed to case-insensitive matching and should additional CI fstypes be added?
#[test]
#[ignore = "QUARANTINE_PREPROD: mountinfo failure mode and fstype coverage require platform review"]
fn is_case_insensitive_mount_linux_fstype_and_error_policy() {
    assert!(
        !malo_core::paths::is_case_insensitive_mount_linux(Path::new(
            "/malo-q-nonexistent-mount/file"
        ))
    );
}
