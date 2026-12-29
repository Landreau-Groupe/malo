use std::path::{Path, PathBuf};

use malo_core::config::{AccessKind, DirRule, MaloConfig};
use malo_core::paths::OsPathFlavor;
use malo_core::policy::GuardPolicy;

use crate::common::TestResult;

/// HARDENING-ID: shard_035-H01 | RISK: DoS | TARGET: crates/malo-core/src/policy.rs:202 GuardPolicy::compile
#[test]
#[cfg(unix)]
fn rejects_protected_dir_symlink_resolving_to_root() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let link_to_root = tmp.path().join("all");
    std::os::unix::fs::symlink("/", &link_to_root)?;

    let mut cfg = MaloConfig::default();
    cfg.guard.protected_dirs.push(DirRule {
        path: "./all".to_owned(),
        actions: vec![AccessKind::Read, AccessKind::Write],
        strict: true,
        label: "root-alias".to_owned(),
    });

    // Post-canonicalization, `rule.path` resolves to `/`, which is forbidden to avoid global lockout.
    assert!(
        GuardPolicy::compile(&cfg, tmp.path(), &[], OsPathFlavor::Linux).is_err(),
        "GuardPolicy::compile must reject a protected_dir symlink whose canonical target is '/'"
    );
    Ok(())
}

/// HARDENING-ID: shard_035-H02 | RISK: DoS | TARGET: crates/malo-core/src/policy.rs:202 GuardPolicy::compile
#[test]
fn rejects_relative_protected_dir_resolving_to_forbidden_windows_root() {
    let mut cfg = MaloConfig::default();
    cfg.guard.protected_dirs.push(DirRule {
        path: "..".to_owned(),
        actions: vec![AccessKind::Read, AccessKind::Write],
        strict: true,
        label: "win-escape".to_owned(),
    });

    // Anchored at `C:\Windows\malo`, `..` canonicalizes to `C:/Windows` (forbidden system root).
    assert!(
        GuardPolicy::compile(
            &cfg,
            Path::new(r"C:\Windows\malo"),
            &[],
            OsPathFlavor::Windows,
        )
        .is_err(),
        "GuardPolicy::compile must reject a relative protected_dir resolving to C:\\Windows"
    );
}

/// HARDENING-ID: shard_035-H03 | RISK: Injection | TARGET: crates/malo-core/src/policy.rs:145 compile_user_exclusions
#[test]
fn sanitizes_ansi_and_bidi_in_user_exclusion_overlap_error() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let mut cfg = MaloConfig::default();
    cfg.guard.protected_dirs.push(DirRule {
        path: "./vault".to_owned(),
        actions: vec![AccessKind::Read],
        strict: true,
        label: "Vault\u{001B}[31m\u{202E}".to_owned(),
    });
    // Use 2-byte ESC sequence (no `[`) so config.rs `is_overly_broad_exclusion` accepts it.
    cfg.guard.exclusions.push("./vault/sub\u{001B}c".to_owned());

    let Err(err) = GuardPolicy::compile(&cfg, tmp.path(), &[], OsPathFlavor::Linux) else {
        return Err("expected GuardPolicy::compile to reject overlapping exclusion".into());
    };
    let msg = err.to_string();
    assert!(
        !msg.contains('\u{001B}') && !msg.contains('\u{202E}'),
        "raw ANSI/bidi leaked in error message: {msg:?}"
    );
    Ok(())
}

/// HARDENING-ID: shard_035-H04 | RISK: Injection | TARGET: crates/malo-core/src/policy.rs:170 compile_runtime_exclusions
#[test]
fn sanitizes_ansi_and_bidi_in_runtime_exclusion_masking_error() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let rt = tmp.path().join("bad\u{001B}c");
    let mut cfg = MaloConfig::default();
    cfg.guard.protected_dirs.push(DirRule {
        path: "./bad\u{001B}c/vault".to_owned(),
        actions: vec![AccessKind::Read],
        strict: true,
        label: "Vault\u{001B}[31m\u{202E}".to_owned(),
    });

    let Err(err) = GuardPolicy::compile(&cfg, tmp.path(), &[rt], OsPathFlavor::Linux) else {
        return Err("expected GuardPolicy::compile to reject masking runtime exclusion".into());
    };
    let msg = err.to_string();
    assert!(
        !msg.contains('\u{001B}') && !msg.contains('\u{202E}'),
        "raw ANSI/bidi leaked in error message: {msg:?}"
    );
    Ok(())
}

/// HARDENING-ID: shard_035-H05 | RISK: Injection | TARGET: crates/malo-core/src/policy.rs:164 compile_runtime_exclusions
#[test]
fn sanitizes_ansi_in_broad_runtime_exclusion_error() -> TestResult {
    let cfg = MaloConfig::default();
    let rt = PathBuf::from("../\u{001B}c");

    let Err(err) = GuardPolicy::compile(&cfg, Path::new("/tmp"), &[rt], OsPathFlavor::Linux) else {
        return Err("expected GuardPolicy::compile to reject broad runtime exclusion".into());
    };
    let msg = err.to_string();
    assert!(
        !msg.contains('\u{001B}'),
        "raw ANSI leaked in error message: {msg:?}"
    );
    Ok(())
}
