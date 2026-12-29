use malo_core::config::{MAX_CONFIG_FILE_BYTES, MaloConfig};

use crate::common::{TestResult, path_str, run_malo, stderr_str};

/// HARDENING-ID: shard_004-H01 | RISK: DoS | TARGET: crates/malo-cli/src/commands/guard.rs:301 run_add_rule
#[test]
fn h01_add_rule_never_writes_oversized_unreadable_config() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let cfg_path = tmp.path().join("malo.toml");
    let init_toml = MaloConfig::default().to_toml_string()?;
    std::fs::write(&cfg_path, init_toml)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&cfg_path, std::fs::Permissions::from_mode(0o600))?;
    }

    // 11 * 26_000 bytes = 286_000 bytes (> MAX_CONFIG_FILE_BYTES = 262_144), while staying
    // beneath both Linux MAX_ARG_STRLEN (128 KiB) and Windows CreateProcessW (32_767 chars).
    let long_label = "a".repeat(26_000);
    for i in 0..11 {
        let dir = tmp.path().join(format!("dir_{i}"));
        std::fs::create_dir_all(&dir)?;
        let out = run_malo(
            &cfg_path,
            &["guard", "add-dir", path_str(&dir)?, "--label", &long_label],
        )?;
        if !out.status.success() {
            // Clean rejection before exceeding MAX_CONFIG_FILE_BYTES is valid.
            break;
        }
    }

    let file_len = std::fs::metadata(&cfg_path)?.len();
    assert!(
        file_len <= MAX_CONFIG_FILE_BYTES,
        "malo guard add-dir persisted {file_len} bytes (> MAX_CONFIG_FILE_BYTES {MAX_CONFIG_FILE_BYTES}), bricking malo.toml"
    );

    let check_out = run_malo(&cfg_path, &["guard", "check-config"])?;
    assert_eq!(
        check_out.status.code(),
        Some(0),
        "malo.toml became unreadable after guard add-dir: {}",
        stderr_str(&check_out)
    );
    Ok(())
}
