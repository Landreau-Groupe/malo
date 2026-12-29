use std::path::{Path, PathBuf};
use std::time::Instant;

use malo_core::config::{AccessKind, DirRule, MaloConfig};
use malo_core::paths::OsPathFlavor;
use malo_core::policy::{GuardPolicy, PolicyDecision, TtlCache, immutable_os_exclusions};

use crate::common::TestResult;

/// QUARANTINE: crates/malo-core/src/policy.rs:168 | compile_runtime_exclusions allows a runtime exclusion nested inside a strict protected_dir and evaluate step 1 returns Excluded | Should runtime exclusions nested inside strict protected_dirs remain allowed for anti-deadlock or be rejected like user exclusions?
#[test]
#[ignore = "QUARANTINE_PREPROD: runtime exclusion nesting inside strict protected_dir is an anti-deadlock vs strictness tradeoff"]
fn quarantine_runtime_exclusion_inside_strict_protected_dir() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let runtime_sub = tmp.path().join("vault").join("runtime");
    let mut cfg = MaloConfig::default();
    cfg.guard.protected_dirs.push(DirRule {
        path: "./vault".to_owned(),
        actions: vec![AccessKind::Read],
        strict: true,
        label: "Vault".to_owned(),
    });
    assert!(
        GuardPolicy::compile(&cfg, tmp.path(), &[runtime_sub], OsPathFlavor::Linux).is_err(),
        "decide whether runtime exclusions nested inside strict protected_dirs should fail compilation"
    );
    Ok(())
}

/// QUARANTINE: crates/malo-core/src/policy.rs:202 | GuardPolicy::compile accepts a protected_dir under /usr/lib even though immutable_os_exclusions always returns Excluded for it | Should GuardPolicy::compile reject protected_dirs shadowed by immutable OS exclusions (outside /dev/shm) to avoid silent dead rules?
#[test]
#[ignore = "QUARANTINE_PREPROD: ambiguous whether shadowed protected_dirs should error at compile time or stay silently Excluded"]
fn quarantine_protected_dir_shadowed_by_immutable_os_exclusion() -> TestResult {
    let mut cfg = MaloConfig::default();
    cfg.guard.protected_dirs.push(DirRule {
        path: "/usr/lib/my_secrets".to_owned(),
        actions: vec![AccessKind::Read],
        strict: true,
        label: "Shadowed".to_owned(),
    });
    let policy = GuardPolicy::compile(&cfg, Path::new("/tmp"), &[], OsPathFlavor::Linux)?;
    assert!(matches!(
        policy.evaluate(Path::new("/usr/lib/my_secrets/token.txt"), AccessKind::Read),
        PolicyDecision::Protected { .. }
    ));
    Ok(())
}

/// QUARANTINE: crates/malo-core/src/policy.rs:116 | immutable_os_exclusions(OsPathFlavor::Windows) hardcodes C:\Windows instead of honoring %SystemRoot% and redundantly lists C:\Windows\System32 | Should immutable_os_exclusions take an optional system_root drive on Windows?
#[test]
#[ignore = "QUARANTINE_PREPROD: API signature decision for non-C: Windows SystemRoot exclusions"]
fn quarantine_windows_immutable_exclusions_hardcoded_c_drive() {
    let win = immutable_os_exclusions(OsPathFlavor::Windows);
    assert!(
        !win.contains(&PathBuf::from(r"C:\Windows\System32"))
            || win.contains(&PathBuf::from(r"D:\Windows")),
        "decide whether Windows immutable exclusions should drop the redundant System32 entry or accept SystemRoot"
    );
}

/// QUARANTINE: crates/malo-core/src/policy.rs:514 | TtlCache::record_allow_at returns early when ttl_seconds == 0 without removing a previously cached allow for the same key | Should ttl_seconds == 0 remain a no-op or actively revoke an existing cached allow?
#[test]
#[ignore = "QUARANTINE_PREPROD: ambiguous semantic contract for record_allow_at(..., ttl_seconds = 0)"]
fn quarantine_ttl_cache_zero_ttl_does_not_revoke_existing_allow() {
    let t0 = Instant::now();
    let mut cache = TtlCache::new();
    cache.record_allow_at("pid:1", "/tmp/secret", AccessKind::Read, 60, t0);
    cache.record_allow_at("pid:1", "/tmp/secret", AccessKind::Read, 0, t0);
    assert!(
        !cache.is_allowed_at("pid:1", "/tmp/secret", AccessKind::Read, t0),
        "decide whether ttl_seconds == 0 should revoke an existing cached allow"
    );
}
