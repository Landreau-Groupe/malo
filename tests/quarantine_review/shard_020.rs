use crate::common::{TestResult, run_malo, stderr_str};

/// QUARANTINE: crates/malo-cli/src/context.rs:60 | Non-guard read commands (`status`, `audit verify`, `ssh host list`, `vault list`) silently fall back to `MaloConfig::default()` and exit 0 when passed an explicit `--config` path that does not exist | Should non-guard read commands also fail with exit code 2 when `--config <missing>` is specified?
#[test]
#[ignore = "QUARANTINE_PREPROD: policy decision on whether read-only non-guard commands should reject missing explicit --config paths"]
fn status_with_missing_explicit_config_fails_closed() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path().join("cfg");
    std::fs::create_dir(&dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
    }
    let missing = dir.join("typo-absent.toml");
    let out = run_malo(&missing, &["status"])?;
    assert_eq!(
        out.status.code(),
        Some(2),
        "expected rc=2 for missing explicit --config, stderr: {}",
        stderr_str(&out)
    );
    Ok(())
}

/// QUARANTINE: crates/malo-cli/src/context.rs:259 | `resolve_config_override_paths` accepts a non-existent direct subdirectory under `/tmp` (e.g. `/tmp/nonexistent/malo.toml`) because `validate_nearest_existing_ancestor` exempts root-owned sticky `/tmp` | Should `--config` forbid uncreated direct subdirectories beneath shared sticky directories (`/tmp`, `/var/tmp`)?
#[test]
#[cfg(unix)]
#[ignore = "QUARANTINE_PREPROD: policy tradeoff between shared /tmp restriction and allowing uncreated subdirs under sticky /tmp"]
fn config_override_rejects_uncreated_direct_subdir_in_shared_tmp() -> TestResult {
    let path = std::path::PathBuf::from(format!(
        "/tmp/malo-quarantine-nonexistent-{}/malo.toml",
        std::process::id()
    ));
    let out = run_malo(&path, &["status"])?;
    assert_eq!(
        out.status.code(),
        Some(2),
        "expected rc=2 for uncreated subdir directly under /tmp, stderr: {}",
        stderr_str(&out)
    );
    Ok(())
}
