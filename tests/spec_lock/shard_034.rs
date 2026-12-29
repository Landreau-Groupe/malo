use std::path::{Path, PathBuf};

use malo_core::error::MaloError;
use malo_core::paths::{
    MAX_PATH_BYTES, OsPathFlavor, is_subpath_components, is_subpath_normalized,
    linux_has_gui_session, macos_has_gui_session, normalize_for_glob, resolve_trusted_system_bin,
    trusted_system_bin_candidates, trusted_system_bin_dirs, validate_xdg_abs_path,
    windows_has_gui_session, windows_level3_base_dir, windows_level3_killswitch_path,
    windows_openssh_dir, windows_powershell_path, windows_program_data_root, windows_system32_dir,
    windows_system_root,
};

#[test]
fn normalize_for_glob_preserves_roots_and_flavor_rules() {
    assert_eq!(
        normalize_for_glob("/", OsPathFlavor::Linux).ok(),
        Some("/".to_owned())
    );
    assert_eq!(
        normalize_for_glob("//", OsPathFlavor::Linux).ok(),
        Some("/".to_owned())
    );
    assert_eq!(
        normalize_for_glob("///a///b///", OsPathFlavor::Linux).ok(),
        Some("/a/b".to_owned())
    );
    assert_eq!(
        normalize_for_glob("a/./b/../c", OsPathFlavor::Linux).ok(),
        Some("a/c".to_owned())
    );
    assert_eq!(
        normalize_for_glob(".", OsPathFlavor::Linux).ok(),
        Some(".".to_owned())
    );
    assert_eq!(
        normalize_for_glob("..", OsPathFlavor::Linux).ok(),
        Some("..".to_owned())
    );
    assert_eq!(
        normalize_for_glob("/../..", OsPathFlavor::Linux).ok(),
        Some("/".to_owned())
    );
    assert_eq!(
        normalize_for_glob(r"/usr/lib\file.env", OsPathFlavor::Linux).ok(),
        Some(r"/usr/lib\file.env".to_owned())
    );
    assert_eq!(
        normalize_for_glob("/Mixed/Case/File", OsPathFlavor::Linux).ok(),
        Some("/Mixed/Case/File".to_owned())
    );

    assert_eq!(
        normalize_for_glob("/Mixed/Case/File/", OsPathFlavor::MacOs).ok(),
        Some("/mixed/case/file".to_owned())
    );
    assert_eq!(
        normalize_for_glob("///", OsPathFlavor::MacOs).ok(),
        Some("/".to_owned())
    );

    assert_eq!(
        normalize_for_glob(r"\\?\C:\", OsPathFlavor::Windows).ok(),
        Some("c:/".to_owned())
    );
    assert_eq!(
        normalize_for_glob("C:", OsPathFlavor::Windows).ok(),
        Some("c:/".to_owned())
    );
    assert_eq!(
        normalize_for_glob(r"\\?\C:\App\.\Sub\..\.ENV\", OsPathFlavor::Windows).ok(),
        Some("c:/app/.env".to_owned())
    );
    assert_eq!(
        normalize_for_glob(r"C:\a\\b\c", OsPathFlavor::Windows).ok(),
        Some("c:/a/b/c".to_owned())
    );
    assert_eq!(
        normalize_for_glob(r"C:\a\b\", OsPathFlavor::Windows).ok(),
        Some("c:/a/b".to_owned())
    );

    assert!(normalize_for_glob("", OsPathFlavor::Linux).is_err());
    assert!(normalize_for_glob("/a\0b", OsPathFlavor::Linux).is_err());
    let at_limit = "a".repeat(MAX_PATH_BYTES);
    let over_limit = "a".repeat(MAX_PATH_BYTES + 1);
    assert_eq!(
        normalize_for_glob(&at_limit, OsPathFlavor::Linux).ok(),
        Some(at_limit)
    );
    assert!(matches!(
        normalize_for_glob(&over_limit, OsPathFlavor::Linux),
        Err(MaloError::InvalidPath { .. })
    ));
}

#[test]
fn subpath_checks_enforce_component_boundaries_and_fail_closed() {
    assert!(is_subpath_normalized("/etc/passwd", "/"));
    assert!(is_subpath_normalized("/", "/"));
    assert!(!is_subpath_normalized("etc/passwd", "/"));

    assert!(is_subpath_normalized("c:/windows/system32", "c:/"));
    assert!(is_subpath_normalized("c:/", "c:/"));
    assert!(!is_subpath_normalized("d:/windows", "c:/"));
    assert!(!is_subpath_normalized("c:/foo", "C:/"));

    assert!(is_subpath_normalized("/tmp/foo", "/tmp/foo"));
    assert!(is_subpath_normalized("/tmp/foo/bar", "/tmp/foo"));
    assert!(!is_subpath_normalized("/tmp/foobar", "/tmp/foo"));

    assert!(is_subpath_components(
        Path::new("/tmp/foo/a"),
        Path::new("/tmp/foo/"),
        OsPathFlavor::Linux
    ));
    assert!(!is_subpath_components(
        Path::new("/tmp/repo/../outside"),
        Path::new("/tmp/repo"),
        OsPathFlavor::Linux
    ));
    assert!(is_subpath_components(
        Path::new(r"C:\Repo\Sub\.env"),
        Path::new(r"c:\repo"),
        OsPathFlavor::Windows
    ));
    assert!(!is_subpath_components(
        Path::new(r"C:\Repo2\.env"),
        Path::new(r"C:\Repo"),
        OsPathFlavor::Windows
    ));
    assert!(!is_subpath_components(
        Path::new("/tmp/a\0b"),
        Path::new("/tmp"),
        OsPathFlavor::Linux
    ));
    assert!(!is_subpath_components(
        Path::new(""),
        Path::new("/"),
        OsPathFlavor::Linux
    ));
}

#[cfg(unix)]
#[test]
fn non_utf8_paths_fail_closed_in_subpath_and_mount_check() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;

    let bad = Path::new(OsStr::from_bytes(b"/tmp/\xff/secret"));
    assert!(!is_subpath_components(
        bad,
        Path::new("/tmp"),
        OsPathFlavor::Linux
    ));
    assert!(!malo_core::paths::is_case_insensitive_mount_linux(bad));
}

#[test]
fn windows_root_helpers_preserve_valid_drive_and_fall_back_to_c() {
    assert_eq!(
        windows_program_data_root(Some(r"C:\ProgramData")),
        PathBuf::from(r"C:\ProgramData")
    );
    assert_eq!(
        windows_program_data_root(Some("d:/programdata/")),
        PathBuf::from(r"d:\ProgramData")
    );
    assert_eq!(
        windows_program_data_root(Some(r"E:\evil\..\ProgramData")),
        PathBuf::from(r"E:\ProgramData")
    );
    assert_eq!(
        windows_system_root(Some("f:/WINDOWS/")),
        PathBuf::from(r"f:\Windows")
    );
    assert_eq!(
        windows_level3_base_dir(Some(r"D:\ProgramData")),
        PathBuf::from(r"D:\ProgramData\Malo")
    );
    assert_eq!(
        windows_level3_killswitch_path(Some(r"D:\ProgramData")),
        PathBuf::from(r"D:\ProgramData\Malo\disable")
    );
    assert_eq!(
        windows_system32_dir(Some(r"D:\Windows")),
        PathBuf::from(r"D:\Windows\System32")
    );
    assert_eq!(
        windows_openssh_dir(Some(r"D:\Windows")),
        PathBuf::from(r"D:\Windows\System32\OpenSSH")
    );
    assert_eq!(
        windows_powershell_path(Some(r"D:\Windows")),
        PathBuf::from(r"D:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe")
    );

    for bad in [
        None,
        Some(""),
        Some("relative"),
        Some(r"C:ProgramData"),
        Some(r"C:\ProgramData\Malo"),
        Some(r"C:\ProgramData\..\evil"),
        Some(r"\\server\share\ProgramData"),
        Some(r"\\?\C:\ProgramData"),
        Some(r"C:\ProgramData::$DATA"),
        Some(r"1:\ProgramData"),
        Some("/ProgramData"),
        Some(r"D:\ProgramData "),
        Some(r"D:\ProgramData."),
        Some("D:\\ProgramData\0"),
    ] {
        assert_eq!(
            windows_program_data_root(bad),
            PathBuf::from(r"C:\ProgramData"),
            "unexpected ProgramData result for {bad:?}"
        );
    }

    for bad in [
        None,
        Some(r"C:\Windows\System32"),
        Some(r"\\?\D:\Windows"),
        Some(r"D:\Windows::$DATA"),
        Some(r"D:\Win"),
        Some("d:windows"),
    ] {
        assert_eq!(
            windows_system_root(bad),
            PathBuf::from(r"C:\Windows"),
            "unexpected SystemRoot result for {bad:?}"
        );
    }
}

#[test]
fn trusted_system_bin_dirs_candidates_and_resolution_contract() {
    assert_eq!(
        trusted_system_bin_dirs(OsPathFlavor::Linux, None),
        vec![
            PathBuf::from("/usr/bin"),
            PathBuf::from("/bin"),
            PathBuf::from("/usr/local/bin"),
        ]
    );
    assert_eq!(
        trusted_system_bin_dirs(OsPathFlavor::MacOs, None),
        vec![
            PathBuf::from("/usr/bin"),
            PathBuf::from("/bin"),
            PathBuf::from("/usr/local/bin"),
            PathBuf::from("/opt/homebrew/bin"),
        ]
    );
    assert_eq!(
        trusted_system_bin_dirs(OsPathFlavor::Windows, Some(r"D:\Windows")),
        vec![
            PathBuf::from(r"D:\Windows\System32\OpenSSH"),
            PathBuf::from(r"D:\Windows\System32"),
        ]
    );
    assert_eq!(
        trusted_system_bin_dirs(OsPathFlavor::Windows, Some(r"\\server\share\Windows")),
        vec![
            PathBuf::from(r"C:\Windows\System32\OpenSSH"),
            PathBuf::from(r"C:\Windows\System32"),
        ]
    );

    assert_eq!(
        trusted_system_bin_candidates(OsPathFlavor::Linux, "ssh", None),
        vec![
            PathBuf::from("/usr/bin/ssh"),
            PathBuf::from("/bin/ssh"),
            PathBuf::from("/usr/local/bin/ssh"),
        ]
    );
    assert_eq!(
        trusted_system_bin_candidates(OsPathFlavor::MacOs, "ssh-copy-id", None),
        vec![
            PathBuf::from("/usr/bin/ssh-copy-id"),
            PathBuf::from("/bin/ssh-copy-id"),
            PathBuf::from("/usr/local/bin/ssh-copy-id"),
            PathBuf::from("/opt/homebrew/bin/ssh-copy-id"),
        ]
    );
    assert_eq!(
        trusted_system_bin_candidates(OsPathFlavor::Windows, "scp", Some(r"D:\Windows")),
        vec![
            PathBuf::from(r"D:\Windows\System32\OpenSSH\scp.exe"),
            PathBuf::from(r"D:\Windows\System32\scp.exe"),
        ]
    );
    assert_eq!(
        trusted_system_bin_candidates(OsPathFlavor::Windows, "ssh.EXE", None),
        vec![
            PathBuf::from(r"C:\Windows\System32\OpenSSH\ssh.EXE"),
            PathBuf::from(r"C:\Windows\System32\ssh.EXE"),
        ]
    );

    for bad in [
        "",
        ".",
        "..",
        "../ssh",
        "a/b",
        r"a\b",
        "-rf",
        ".ssh",
        "ssh;id",
        "ssh exe",
        "ssh\0",
        "sshé",
    ] {
        for flavor in [
            OsPathFlavor::Linux,
            OsPathFlavor::MacOs,
            OsPathFlavor::Windows,
        ] {
            assert!(
                trusted_system_bin_candidates(flavor, bad, None).is_empty(),
                "expected empty candidates for {bad:?} on {flavor:?}"
            );
        }
    }

    let bin_and_local =
        |p: &Path| p == Path::new("/bin/ssh") || p == Path::new("/usr/local/bin/ssh");
    assert_eq!(
        resolve_trusted_system_bin(OsPathFlavor::Linux, "ssh", None, &bin_and_local),
        Some(PathBuf::from("/bin/ssh"))
    );
    let only_homebrew = |p: &Path| p == Path::new("/opt/homebrew/bin/ssh");
    assert_eq!(
        resolve_trusted_system_bin(OsPathFlavor::MacOs, "ssh", None, &only_homebrew),
        Some(PathBuf::from("/opt/homebrew/bin/ssh"))
    );
    let fallback_openssh = |p: &Path| p == Path::new(r"C:\Windows\System32\OpenSSH\ssh.exe");
    assert_eq!(
        resolve_trusted_system_bin(
            OsPathFlavor::Windows,
            "ssh",
            Some(r"C:\attacker\evil"),
            &fallback_openssh
        ),
        Some(PathBuf::from(r"C:\Windows\System32\OpenSSH\ssh.exe"))
    );
    let never = |_: &Path| false;
    assert_eq!(
        resolve_trusted_system_bin(OsPathFlavor::Linux, "ssh", None, &never),
        None
    );
}

#[test]
fn gui_session_classifiers_match_current_heuristics() {
    assert!(windows_has_gui_session(Some("Console"), false));
    assert!(windows_has_gui_session(Some("RDP-Tcp#0"), false));
    assert!(!windows_has_gui_session(Some("Services"), false));
    assert!(!windows_has_gui_session(Some(" services "), false));
    assert!(!windows_has_gui_session(Some(""), false));
    assert!(!windows_has_gui_session(Some("   "), false));
    assert!(!windows_has_gui_session(None, false));
    assert!(!windows_has_gui_session(Some("Console"), true));

    assert!(macos_has_gui_session(Some("0x1F6:0:0"), false));
    assert!(!macos_has_gui_session(Some(""), false));
    assert!(!macos_has_gui_session(Some("   "), false));
    assert!(!macos_has_gui_session(None, false));
    assert!(!macos_has_gui_session(Some("0x1F6:0:0"), true));

    assert!(linux_has_gui_session(Some("wayland-0"), None));
    assert!(linux_has_gui_session(None, Some(":0")));
    assert!(linux_has_gui_session(Some(""), Some(":1")));
    assert!(!linux_has_gui_session(None, None));
    assert!(!linux_has_gui_session(Some(""), Some("  ")));
}

#[test]
fn validate_xdg_abs_path_rejects_relative_temp_and_sanitizes_errors() {
    match validate_xdg_abs_path("relative/path", OsPathFlavor::Linux) {
        Err(MaloError::InvalidPath { reason, .. }) => assert!(reason.contains("relative")),
        other => assert!(other.is_err(), "expected InvalidPath, got {other:?}"),
    }
    assert!(matches!(
        validate_xdg_abs_path("", OsPathFlavor::Linux),
        Err(MaloError::InvalidPath { .. })
    ));
    assert!(matches!(
        validate_xdg_abs_path("/a\0b", OsPathFlavor::Linux),
        Err(MaloError::InvalidPath { .. })
    ));
    assert!(matches!(
        validate_xdg_abs_path("C:rel", OsPathFlavor::Windows),
        Err(MaloError::InvalidPath { .. })
    ));

    match validate_xdg_abs_path("rel\u{001B}[31m/\u{202E}cfg", OsPathFlavor::Linux) {
        Err(MaloError::InvalidPath { path, .. }) => {
            assert!(!path.contains('\u{001B}'));
            assert!(!path.contains('\u{202E}'));
        }
        other => assert!(
            other.is_err(),
            "expected sanitized InvalidPath, got {other:?}"
        ),
    }

    for forbidden in [
        "/tmp",
        "/tmp/",
        "/tmp/malo",
        "/var/tmp",
        "/var/tmp/malo",
        "/dev/shm",
        "/dev/shm/malo",
        "/private/tmp/malo",
        "/private/var/tmp/malo",
        "/malo-spec-a/b/../../tmp/malo",
    ] {
        match validate_xdg_abs_path(forbidden, OsPathFlavor::Linux) {
            Err(MaloError::InvalidPath { reason, .. }) => {
                assert!(
                    reason.contains("repli vers"),
                    "unexpected reason for {forbidden}: {reason}"
                );
            }
            other => assert!(
                matches!(other, Err(MaloError::InvalidPath { .. })),
                "expected temp rejection for {forbidden}, got {other:?}"
            ),
        }
    }

    let other_posix = if OsPathFlavor::current() == OsPathFlavor::Linux {
        OsPathFlavor::MacOs
    } else {
        OsPathFlavor::Linux
    };
    assert!(validate_xdg_abs_path("/TMP/malo", OsPathFlavor::MacOs).is_err());
    assert!(validate_xdg_abs_path("/Private/Var/Tmp/malo", OsPathFlavor::MacOs).is_err());
    assert!(validate_xdg_abs_path("/tmp2/malo", other_posix).is_ok());
    assert!(validate_xdg_abs_path("/var/tmp-safe/malo", other_posix).is_ok());
    assert!(validate_xdg_abs_path("/dev/shm-safe/malo", other_posix).is_ok());

    assert_eq!(
        validate_xdg_abs_path("/malo-spec-lock-nonexistent/alice/.config", OsPathFlavor::Linux)
            .ok(),
        Some(PathBuf::from("/malo-spec-lock-nonexistent/alice/.config"))
    );
    assert!(
        validate_xdg_abs_path(r"C:\Users\alice\AppData\Roaming", OsPathFlavor::Windows).is_ok()
    );
    assert!(
        validate_xdg_abs_path(
            "/Users/alice/Library/Application Support",
            OsPathFlavor::MacOs
        )
        .is_ok()
    );
}
