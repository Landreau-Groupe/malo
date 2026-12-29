use malo_core::paths::{OsPathFlavor, validate_path_str};

/// HARDENING-ID: shard_033-H01 | RISK: Injection | TARGET: crates/malo-core/src/paths.rs:136 validate_windows_path
#[test]
fn windows_reserved_device_bypass_with_space_before_extension() {
    let cases = [
        r"C:\dir\CON .txt",
        r"C:\dir\NUL   .env",
        r"C:\dir\PRN .log",
        r"C:\dir\AUX .txt",
        r"C:\dir\COM1 .cfg",
        r"C:\dir\LPT9 .tmp",
        r"\\?\c:\dir\CON .txt",
    ];
    let accepted: Vec<&str> = cases
        .into_iter()
        .filter(|sample| validate_path_str(sample, OsPathFlavor::Windows).is_ok())
        .collect();
    assert!(
        accepted.is_empty(),
        "Windows reserved device names with trailing spaces before extension bypassed validate_path_str: {accepted:?}"
    );
}
