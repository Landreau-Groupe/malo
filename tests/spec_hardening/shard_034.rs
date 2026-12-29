use malo_core::paths::{OsPathFlavor, is_subpath_normalized, trusted_system_bin_candidates};

/// HARDENING-ID: shard_034-H01 | RISK: Injection | TARGET: crates/malo-core/src/paths.rs:576 is_subpath_normalized
#[test]
fn is_subpath_normalized_empty_root_must_not_match_absolute_paths() {
    assert!(
        !is_subpath_normalized("/etc/passwd", ""),
        "empty root_norm must not treat every absolute path as a subpath"
    );
    assert!(
        !is_subpath_normalized("/", ""),
        "empty root_norm must not match root '/'"
    );
}

/// HARDENING-ID: shard_034-H02 | RISK: Injection | TARGET: crates/malo-core/src/paths.rs:733 trusted_system_bin_candidates
#[test]
fn trusted_system_bin_candidates_windows_rejects_reserved_device_names() {
    for reserved in [
        "CON", "PRN", "AUX", "NUL", "COM1", "LPT1", "con.exe", "nul.EXE",
    ] {
        assert!(
            trusted_system_bin_candidates(OsPathFlavor::Windows, reserved, None).is_empty(),
            "Windows reserved device name {reserved:?} must not produce candidate paths"
        );
    }
}
