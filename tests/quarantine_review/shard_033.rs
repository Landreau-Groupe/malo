use std::path::Path;

use crate::common::TestResult;
use malo_core::paths::{
    OsPathFlavor, lexical_normalize_str, resolve_relative_to, validate_path_str,
};

/// QUARANTINE: crates/malo-core/src/paths.rs:9 | `WINDOWS_RESERVED_DEVICES` excludes `CONIN$`, `CONOUT$`, `COM0`, `LPT0`, and Unicode superscripts (`COM¹`/`LPT¹`) | Should those names also be rejected by `validate_path_str(..., OsPathFlavor::Windows)`?
#[test]
#[ignore = "QUARANTINE_PREPROD: Windows reserved device list scope (CONIN$/CONOUT$/COM0/LPT0/superscripts)"]
fn windows_extended_reserved_device_names() {
    for sample in [
        r"C:\dir\CONIN$",
        r"C:\dir\CONOUT$",
        r"C:\dir\COM0",
        r"C:\dir\LPT0",
        "C:\\dir\\COM\u{00B9}",
        "C:\\dir\\LPT\u{00B9}",
    ] {
        assert!(
            validate_path_str(sample, OsPathFlavor::Windows).is_err(),
            "unexpectedly accepted {sample:?}"
        );
    }
}

/// QUARANTINE: crates/malo-core/src/paths.rs:73 | `validate_windows_path` accepts `< > " | ? *`, ASCII controls (`0x01..=0x1F`), and bidi overrides (`\u{202E}`), sanitizing only in error display | Should `validate_path_str` reject control/bidi/Windows-illegal chars upfront?
#[test]
#[ignore = "QUARANTINE_PREPROD: Rejecting control/bidi/Windows-illegal chars in validate_path_str vs display-only sanitization"]
fn windows_control_bidi_and_wildcard_chars_in_path() {
    for sample in [
        "C:\\dir\\file\u{202E}txt.exe",
        "C:\\dir\\a\nb.txt",
        "C:\\dir\\file?.txt",
        "C:\\dir\\file*.txt",
        "C:\\dir\\a|b",
    ] {
        assert!(
            validate_path_str(sample, OsPathFlavor::Windows).is_err(),
            "unexpectedly accepted {sample:?}"
        );
    }
}

/// QUARANTINE: crates/malo-core/src/paths.rs:73 | NT object-manager prefix `\??\UNC\server\share\file` has a single leading backslash and no `:` so it passes `validate_windows_path` | Should `\??\` prefixes be explicitly rejected in `validate_windows_path`?
#[test]
#[ignore = "QUARANTINE_PREPROD: Explicit rejection of NT object-manager \\??\\ prefix in validate_windows_path"]
fn windows_nt_object_manager_prefix() {
    assert!(validate_path_str(r"\??\UNC\server\share\file", OsPathFlavor::Windows).is_err());
}

/// QUARANTINE: crates/malo-core/src/paths.rs:106 | Bare Windows drive `"C:"` is intentionally allowed by `validate_windows_path` and rewritten to `"C:/"` by `lexical_normalize_str` (lines 255-258) even though Win32 treats `"C:"` as drive-relative cwd | Should bare `"C:"` be rejected as drive-relative instead of mapped to `"C:/"`?
#[test]
#[ignore = "QUARANTINE_PREPROD: Bare Windows drive 'C:' allowed and normalized to 'C:/'"]
fn windows_bare_drive_semantics() {
    assert!(validate_path_str("C:", OsPathFlavor::Windows).is_err());
    assert_ne!(lexical_normalize_str("C:", OsPathFlavor::Windows), "C:/");
}

/// QUARANTINE: crates/malo-core/src/paths.rs:192 | Root-relative Windows path `\secret.env` passes `validate_windows_path`, returns `false` from `is_absolute_for_flavor`, and is passed to `base_dir.join(raw)` (which on Windows replaces `base_dir` to yield `C:\secret.env`) | Should root-relative `\...` paths be rejected by `validate_windows_path` or treated as absolute?
#[test]
#[ignore = "QUARANTINE_PREPROD: Windows root-relative '\\secret.env' behavior in resolve_relative_to"]
fn windows_root_relative_path_in_resolve_relative_to() -> TestResult {
    let resolved = resolve_relative_to(
        Path::new(r"C:\repo"),
        r"\secret.env",
        OsPathFlavor::Windows,
    )?;
    assert!(resolved.starts_with(Path::new(r"C:\repo")));
    Ok(())
}

/// QUARANTINE: crates/malo-core/src/paths.rs:364 | `canonicalize_best_effort` collapses `regular_file/..` to the parent directory instead of returning `ENOTDIR` | Should `..` after a known non-directory file fail closed?
#[cfg(unix)]
#[test]
#[ignore = "QUARANTINE_PREPROD: Collapsing regular_file/.. vs failing with ENOTDIR in canonicalize_best_effort"]
fn canonicalize_regular_file_dotdot_behavior() -> TestResult {
    use malo_core::paths::canonicalize_best_effort;

    let tmp = tempfile::tempdir()?;
    let base = std::fs::canonicalize(tmp.path())?;
    let file = base.join("regular");
    std::fs::write(&file, b"ok")?;
    assert!(canonicalize_best_effort(&file.join(".."), OsPathFlavor::current()).is_err());
    Ok(())
}
