use malo_core::paths::MAX_PATH_BYTES;
use malo_os::level3::{
    linux_systemd_unit, macos_launch_daemon_plist, windows_scheduled_task_script,
};

/// HARDENING-ID: shard_053-H01 | RISK: Injection | TARGET: crates/malo-os/src/level3.rs:17 validate_bin_path
#[test]
fn windows_generator_rejects_mixed_slash_verbatim_prefixes() {
    for mixed_verbatim in [
        r"\/?\C:\Program Files\Malo\malo.exe",
        r"/\?\C:\Program Files\Malo\malo.exe",
        r"\/?/C:/Program Files/Malo/malo.exe",
        r"/\?/C:/Program Files/Malo/malo.exe",
    ] {
        let res = windows_scheduled_task_script(mixed_verbatim);
        assert!(
            res.is_err(),
            "mixed-slash verbatim prefix must be rejected just like \\\\?\\ and //?/: {mixed_verbatim:?}"
        );
    }
}

/// HARDENING-ID: shard_053-H02 | RISK: DoS | TARGET: crates/malo-os/src/level3.rs:29 validate_bin_path
#[test]
fn unix_generators_enforce_max_path_bytes_bound() {
    let oversized = format!("/{}", "a".repeat(MAX_PATH_BYTES));
    assert!(oversized.len() > MAX_PATH_BYTES);
    assert!(
        linux_systemd_unit(&oversized).is_err(),
        "linux_systemd_unit must enforce MAX_PATH_BYTES ({MAX_PATH_BYTES})"
    );
    assert!(
        macos_launch_daemon_plist(&oversized).is_err(),
        "macos_launch_daemon_plist must enforce MAX_PATH_BYTES ({MAX_PATH_BYTES})"
    );

    let amplified = format!("/{}", "&".repeat(MAX_PATH_BYTES));
    assert!(
        macos_launch_daemon_plist(&amplified).is_err(),
        "macos_launch_daemon_plist must reject oversized paths before XML escaping amplification"
    );
}
