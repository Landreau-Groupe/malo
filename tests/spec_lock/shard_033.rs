use std::path::{Path, PathBuf};

use crate::common::TestResult;
use malo_core::error::MaloError;
use malo_core::paths::{
    MAX_PATH_BYTES, OsPathFlavor, canonicalize_best_effort, is_absolute_for_flavor,
    lexical_normalize_str, path_to_strict_utf8, resolve_relative_to, validate_path_str,
};

#[test]
fn os_path_flavor_constants_and_case_sensitivity() {
    assert_eq!(MAX_PATH_BYTES, 4_096);
    assert!(!OsPathFlavor::Linux.is_case_insensitive());
    assert!(OsPathFlavor::MacOs.is_case_insensitive());
    assert!(OsPathFlavor::Windows.is_case_insensitive());

    #[cfg(target_os = "linux")]
    assert_eq!(OsPathFlavor::current(), OsPathFlavor::Linux);
    #[cfg(target_os = "macos")]
    assert_eq!(OsPathFlavor::current(), OsPathFlavor::MacOs);
    #[cfg(target_os = "windows")]
    assert_eq!(OsPathFlavor::current(), OsPathFlavor::Windows);
}

#[test]
fn validate_path_str_rejects_empty_oversized_and_nul() {
    for flavor in [
        OsPathFlavor::Linux,
        OsPathFlavor::MacOs,
        OsPathFlavor::Windows,
    ] {
        let err = validate_path_str("", flavor);
        assert!(matches!(
            err,
            Err(MaloError::InvalidPath { ref path, ref reason })
                if path.is_empty() && reason == "chemin vide"
        ));

        let exact = "a".repeat(MAX_PATH_BYTES);
        assert!(validate_path_str(&exact, flavor).is_ok());

        let too_long = "a".repeat(MAX_PATH_BYTES + 1);
        let err = validate_path_str(&too_long, flavor);
        assert!(matches!(
            err,
            Err(MaloError::InvalidPath { ref path, ref reason })
                if path == "<trop long>" && reason == "longueur > 4096 octets"
        ));

        let err = validate_path_str("a\0b", flavor);
        assert!(matches!(
            err,
            Err(MaloError::InvalidPath { ref path, ref reason })
                if path == "<octet NUL>" && reason == "octet NUL interdit"
        ));
    }
}

#[test]
fn validate_path_str_allows_posix_special_chars_on_unix_flavors() {
    for flavor in [OsPathFlavor::Linux, OsPathFlavor::MacOs] {
        for sample in [
            r"dir\file",
            "file:stream",
            "trailing.",
            "trailing ",
            "CON",
            "//server/share/file",
            "C:secret.env",
        ] {
            assert!(
                validate_path_str(sample, flavor).is_ok(),
                "expected POSIX acceptance for {sample:?} under {flavor:?}"
            );
        }
    }
}

#[test]
fn validate_path_str_enforces_windows_rejections() {
    let prefix_cases = [
        r"\\?\UNC\server\share\file",
        r"\\.\pipe\malo",
        r"\\?\GLOBALROOT\Device\HarddiskVolume1\a",
        r"\\?\GLOBAL\C:\a",
        r"\\?\Volume{00000000-0000-0000-0000-000000000000}\a",
    ];
    for sample in prefix_cases {
        assert!(
            matches!(
                validate_path_str(sample, OsPathFlavor::Windows),
                Err(MaloError::InvalidPath { ref reason, .. })
                    if reason == "préfixe Windows UNC/device/GLOBALROOT/Volume ambigu refusé"
            ),
            "expected prefix rejection for {sample:?}"
        );
    }

    for sample in [r"\\server\share\file", r"///?\C:\foo"] {
        assert!(
            matches!(
                validate_path_str(sample, OsPathFlavor::Windows),
                Err(MaloError::InvalidPath { ref reason, .. })
                    if reason == "chemin UNC réseau Windows refusé"
            ),
            "expected UNC rejection for {sample:?}"
        );
    }

    for sample in [r"\\?\CON", r#"\\?\"#, r"\\?\pipe\foo", r"\\?\.."] {
        assert!(
            matches!(
                validate_path_str(sample, OsPathFlavor::Windows),
                Err(MaloError::InvalidPath { ref reason, .. })
                    if reason == "préfixe verbatim Windows sans lettre de lecteur refusé"
            ),
            "expected verbatim rejection for {sample:?}"
        );
    }

    for sample in [r"C:secret.env", r"\\?\C:secret.env"] {
        assert!(
            matches!(
                validate_path_str(sample, OsPathFlavor::Windows),
                Err(MaloError::InvalidPath { ref reason, .. })
                    if reason == "chemin Windows relatif au lecteur (ex. C:fichier) refusé"
            ),
            "expected drive-relative rejection for {sample:?}"
        );
    }

    for sample in [r"C:\a\b:stream", "foo:bar", r"C:\a\C:\b"] {
        assert!(
            matches!(
                validate_path_str(sample, OsPathFlavor::Windows),
                Err(MaloError::InvalidPath { ref reason, .. })
                    if reason == "flux NTFS alternatif (ADS ':') refusé"
            ),
            "expected ADS rejection for {sample:?}"
        );
    }

    for sample in [r"C:\a\b.", r"C:\a\b ", r"C:\a\...", r"\\?\C:\a\b."] {
        assert!(
            matches!(
                validate_path_str(sample, OsPathFlavor::Windows),
                Err(MaloError::InvalidPath { ref reason, .. })
                    if reason == "segment Windows terminé par point ou espace refusé"
            ),
            "expected trailing dot/space rejection for {sample:?}"
        );
    }

    let devices = [
        "CON", "prn", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
        "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9", "con.txt",
        "NUL.a.b",
    ];
    for dev in devices {
        let sample = format!(r"C:\dir\{dev}");
        assert!(
            matches!(
                validate_path_str(&sample, OsPathFlavor::Windows),
                Err(MaloError::InvalidPath { ref reason, .. })
                    if reason == "nom de périphérique Windows réservé refusé"
            ),
            "expected reserved device rejection for {sample:?}"
        );
    }
}

#[test]
fn validate_path_str_accepts_valid_and_intentional_windows_paths() {
    for sample in [
        r"C:\dir\file.env",
        r"\\?\C:\dir\file.env",
        r"\\?\c:/dir/file.env",
        r"C:\dir\.\sub\..\file.txt",
        "C:",
        r"\\?\C:",
        r"C:\dir\.env",
        r"C:\dir\.CON",
        r"C:\dir\CONSOLE",
        r"C:\dir\COM10",
        r"C:\dir\myCON.txt",
        r"C:\dir\a  b\file.txt",
    ] {
        assert!(
            validate_path_str(sample, OsPathFlavor::Windows).is_ok(),
            "expected Windows acceptance for {sample:?}"
        );
    }
}

#[test]
fn validate_path_str_sanitizes_error_display_path() {
    let raw = "C:\\dir\\\u{001B}[31m\u{202E}file.";
    let err = validate_path_str(raw, OsPathFlavor::Windows);
    assert!(matches!(
        err,
        Err(MaloError::InvalidPath { ref path, .. })
            if path == r"C:\dir\file." && !path.contains('\u{001B}') && !path.contains('\u{202E}')
    ));

    let raw_nl = "C:\\dir\\a\nb.";
    let err_nl = validate_path_str(raw_nl, OsPathFlavor::Windows);
    assert!(matches!(
        err_nl,
        Err(MaloError::InvalidPath { ref path, .. }) if path == r"C:\dir\a b."
    ));
}

#[test]
fn is_absolute_for_flavor_matches_current_semantics() {
    for flavor in [OsPathFlavor::Linux, OsPathFlavor::MacOs] {
        assert!(is_absolute_for_flavor("/a/b", flavor));
        assert!(is_absolute_for_flavor("/", flavor));
        assert!(!is_absolute_for_flavor("a/b", flavor));
        assert!(!is_absolute_for_flavor(r"C:\a", flavor));
    }

    assert!(is_absolute_for_flavor(r"C:\a", OsPathFlavor::Windows));
    assert!(is_absolute_for_flavor("C:/a", OsPathFlavor::Windows));
    assert!(is_absolute_for_flavor(r"\\?\C:\a", OsPathFlavor::Windows));
    assert!(is_absolute_for_flavor("//?/c:/a", OsPathFlavor::Windows));
    assert!(!is_absolute_for_flavor("C:", OsPathFlavor::Windows));
    assert!(!is_absolute_for_flavor(r"a\b", OsPathFlavor::Windows));
    assert!(!is_absolute_for_flavor(r"\a", OsPathFlavor::Windows));
    assert!(!is_absolute_for_flavor(
        "//server/share",
        OsPathFlavor::Windows
    ));
}

#[test]
fn path_to_strict_utf8_and_resolve_relative_to() -> TestResult {
    let ok = path_to_strict_utf8(Path::new("café/données.env"), OsPathFlavor::Linux)?;
    assert_eq!(ok, "café/données.env");
    assert!(path_to_strict_utf8(Path::new(""), OsPathFlavor::Linux).is_err());

    #[cfg(unix)]
    {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;
        let bad = Path::new(OsStr::from_bytes(&[b'a', 0xFF, b'b']));
        assert!(matches!(
            path_to_strict_utf8(bad, OsPathFlavor::Linux),
            Err(MaloError::InvalidPath { ref path, ref reason })
                if path == "<non-UTF-8>" && reason == "chemin non UTF-8 refusé (fail-closed)"
        ));
    }

    let base = Path::new("/base/dir");
    assert_eq!(
        resolve_relative_to(base, "sub/file", OsPathFlavor::Linux)?,
        base.join("sub/file")
    );
    assert_eq!(
        resolve_relative_to(base, "/etc/hosts", OsPathFlavor::Linux)?,
        PathBuf::from("/etc/hosts")
    );
    assert_eq!(
        resolve_relative_to(
            Path::new(r"C:\repo"),
            r"C:\Windows\win.ini",
            OsPathFlavor::Windows
        )?,
        PathBuf::from(r"C:\Windows\win.ini")
    );
    assert!(resolve_relative_to(base, "", OsPathFlavor::Linux).is_err());
    Ok(())
}

#[test]
fn lexical_normalize_str_handles_linux_and_windows_rules() {
    assert_eq!(lexical_normalize_str("", OsPathFlavor::Linux), ".");
    assert_eq!(lexical_normalize_str("//", OsPathFlavor::Linux), "/");
    assert_eq!(lexical_normalize_str("/../../a", OsPathFlavor::Linux), "/a");
    assert_eq!(
        lexical_normalize_str("a/../../b", OsPathFlavor::Linux),
        "../b"
    );
    assert_eq!(
        lexical_normalize_str(r"a\b/./c/../d", OsPathFlavor::Linux),
        r"a\b/d"
    );
    assert_eq!(lexical_normalize_str("é/a/../b", OsPathFlavor::Linux), "é/b");

    assert_eq!(
        lexical_normalize_str(r"\\?\c:\a\..\b\", OsPathFlavor::Windows),
        "c:/b"
    );
    assert_eq!(
        lexical_normalize_str(r"\\?\C:\", OsPathFlavor::Windows),
        "C:/"
    );
    assert_eq!(
        lexical_normalize_str("C:/../b", OsPathFlavor::Windows),
        "C:/b"
    );
    assert_eq!(
        lexical_normalize_str("C:/a/../..", OsPathFlavor::Windows),
        "C:/"
    );
    assert_eq!(lexical_normalize_str("C:", OsPathFlavor::Windows), "C:/");
    assert_eq!(
        lexical_normalize_str("C:foo/../bar", OsPathFlavor::Windows),
        "C:bar"
    );
    assert_eq!(
        lexical_normalize_str("C:../bar", OsPathFlavor::Windows),
        "C:../bar"
    );
    assert_eq!(lexical_normalize_str("//?/", OsPathFlavor::Windows), ".");
}

#[test]
fn canonicalize_best_effort_cross_flavor_and_basic_validation() -> TestResult {
    if OsPathFlavor::current() != OsPathFlavor::Windows {
        let norm = canonicalize_best_effort(Path::new(r"\\?\C:\a\b\..\c"), OsPathFlavor::Windows)?;
        assert_eq!(norm, PathBuf::from("C:/a/c"));
    }

    assert!(canonicalize_best_effort(Path::new(""), OsPathFlavor::current()).is_err());
    assert!(canonicalize_best_effort(Path::new("a\0b"), OsPathFlavor::current()).is_err());
    let oversized = "x".repeat(MAX_PATH_BYTES + 1);
    assert!(canonicalize_best_effort(Path::new(&oversized), OsPathFlavor::current()).is_err());

    let flavor = OsPathFlavor::current();
    if flavor != OsPathFlavor::Windows {
        assert_eq!(
            canonicalize_best_effort(Path::new("."), flavor)?,
            PathBuf::from(".")
        );
        assert_eq!(
            canonicalize_best_effort(Path::new("./."), flavor)?,
            PathBuf::from(".")
        );
        assert_eq!(
            canonicalize_best_effort(Path::new(".."), flavor)?,
            PathBuf::from("..")
        );
        assert_eq!(
            canonicalize_best_effort(Path::new("a/.."), flavor)?,
            PathBuf::from(".")
        );
        assert_eq!(
            canonicalize_best_effort(Path::new("a/../../b"), flavor)?,
            PathBuf::from("../b")
        );
        assert_eq!(
            canonicalize_best_effort(Path::new("/"), flavor)?,
            PathBuf::from("/")
        );
        assert_eq!(
            canonicalize_best_effort(Path::new("////"), flavor)?,
            PathBuf::from("/")
        );
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn canonicalize_best_effort_follows_symlinks_before_dotdot_and_enforces_limits() -> TestResult {
    use std::os::unix::fs::symlink;

    let tmp = tempfile::tempdir()?;
    let base = std::fs::canonicalize(tmp.path())?;
    let flavor = OsPathFlavor::current();

    // Existing symlink followed by `..` resolves relative to symlink target's parent.
    let target_dir = base.join("target_parent").join("target_child");
    let link_parent = base.join("link_parent");
    std::fs::create_dir_all(&target_dir)?;
    std::fs::create_dir_all(&link_parent)?;
    let link = link_parent.join("sym");
    symlink(&target_dir, &link)?;
    assert_eq!(
        canonicalize_best_effort(&link.join("..").join("sibling"), flavor)?,
        base.join("target_parent").join("sibling")
    );

    // Dangling absolute and relative symlinks are also dereferenced before `..`.
    let dangling_abs = link_parent.join("dangling_abs");
    symlink(base.join("ghost_a").join("ghost_b"), &dangling_abs)?;
    assert_eq!(
        canonicalize_best_effort(&dangling_abs.join("..").join("after"), flavor)?,
        base.join("ghost_a").join("after")
    );

    let dangling_rel = link_parent.join("dangling_rel");
    symlink("../rel_a/rel_b", &dangling_rel)?;
    assert_eq!(
        canonicalize_best_effort(&dangling_rel.join("..").join("after"), flavor)?,
        base.join("rel_a").join("after")
    );

    // Regular file as parent triggers ENOTDIR -> fail-closed InvalidPath.
    let regular = base.join("regular_file");
    std::fs::write(&regular, b"ok")?;
    assert!(matches!(
        canonicalize_best_effort(&regular.join("child"), flavor),
        Err(MaloError::InvalidPath { .. })
    ));

    // Symlink loop fails closed.
    let loop_a = base.join("loop_a");
    let loop_b = base.join("loop_b");
    symlink(&loop_b, &loop_a)?;
    symlink(&loop_a, &loop_b)?;
    assert!(matches!(
        canonicalize_best_effort(&loop_a, flavor),
        Err(MaloError::InvalidPath { ref reason, .. })
            if reason.contains("boucle de liens symboliques (> 40)")
    ));

    // Chain of exactly 40 symlinks succeeds; 41st hop fails closed.
    let mut prev = regular.clone();
    for i in 0..40_usize {
        let hop = base.join(format!("hop_{i}"));
        symlink(&prev, &hop)?;
        prev = hop;
    }
    assert_eq!(canonicalize_best_effort(&prev, flavor)?, regular);

    let hop_41 = base.join("hop_40");
    symlink(&prev, &hop_41)?;
    assert!(matches!(
        canonicalize_best_effort(&hop_41, flavor),
        Err(MaloError::InvalidPath { ref reason, .. })
            if reason.contains("boucle de liens symboliques (> 40)")
    ));

    // Expanded symlink chain exceeding MAX_PATH_BYTES fails closed.
    let base_str = base.to_str().ok_or("non-UTF-8 tempdir")?;
    let seg_100 = "y".repeat(100);
    let long_target = format!("{base_str}/{}", vec![seg_100.as_str(); 15].join("/"));
    let expand_link = base.join("expand_link");
    symlink(&long_target, &expand_link)?;
    let tail = vec!["x"; 1500].join("/");
    let expanded_input = expand_link.join(tail);
    assert!(expanded_input.to_str().is_some_and(|s| s.len() <= MAX_PATH_BYTES));
    assert!(matches!(
        canonicalize_best_effort(&expanded_input, flavor),
        Err(MaloError::InvalidPath { .. })
    ));

    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn canonicalize_best_effort_rejects_non_utf8_symlink_target() -> TestResult {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::symlink;

    let tmp = tempfile::tempdir()?;
    let base = std::fs::canonicalize(tmp.path())?;
    let bad_link = base.join("bad_utf8_link");
    let bad_target = Path::new(OsStr::from_bytes(&[b'b', b'a', b'd', 0xFF]));
    symlink(bad_target, &bad_link)?;

    assert!(matches!(
        canonicalize_best_effort(&bad_link, OsPathFlavor::Linux),
        Err(MaloError::InvalidPath { ref path, ref reason })
            if path == "<non-UTF-8>" && reason == "chemin non UTF-8 refusé (fail-closed)"
    ));
    Ok(())
}
