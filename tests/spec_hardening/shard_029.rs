use malo_core::error::MaloError;
use malo_core::init::{
    InitProfile, MANIFEST_REL_PATH, RULES_REL_PATH, TargetKind, build_manifest_content, plan_init,
    upsert_managed_block_with,
};

use crate::common::TestResult;

/// HARDENING-ID: shard_029-H01 | RISK: Injection | TARGET: crates/malo-core/src/init.rs:626 apply_init_with
#[test]
#[cfg(unix)]
fn apply_init_and_apply_init_with_reject_symlinked_repo_root() -> TestResult {
    use malo_core::init::{apply_init, apply_init_with};

    let tmp = tempfile::tempdir()?;
    let real_repo = tmp.path().join("repo");
    let outside = tmp.path().join("outside");
    std::fs::create_dir_all(&real_repo)?;
    std::fs::create_dir_all(&outside)?;

    let plan = plan_init(
        &real_repo,
        &[TargetKind::Agents],
        InitProfile::Standard,
        false,
    )?;

    // Simulate TOCTOU swap of repo_root to a symlink pointing outside.
    std::fs::remove_dir(&real_repo)?;
    std::os::unix::fs::symlink(&outside, &real_repo)?;

    let mut invoked = false;
    let with_res = apply_init_with(&plan, |_path, _content, _exec| {
        invoked = true;
        Ok(())
    });
    assert!(
        with_res.is_err() && !invoked,
        "apply_init_with must reject symlinked plan.repo_root before calling writer"
    );

    let fallback_res = apply_init(&plan);
    assert!(
        fallback_res.is_err(),
        "apply_init must reject symlinked plan.repo_root"
    );
    assert!(
        !outside.join(RULES_REL_PATH).exists()
            && !outside.join("AGENTS.md").exists()
            && !outside.join(MANIFEST_REL_PATH).exists(),
        "apply_init wrote governance files outside repo_root via symlink"
    );
    Ok(())
}

/// HARDENING-ID: shard_029-H02 | RISK: IO | TARGET: crates/malo-core/src/init.rs:536 plan_init
#[test]
fn plan_init_rejects_directory_at_manifest_or_rules_path() -> TestResult {
    let r_manifest = tempfile::tempdir()?;
    std::fs::create_dir_all(r_manifest.path().join(MANIFEST_REL_PATH))?;
    let res_manifest = plan_init(
        r_manifest.path(),
        &[TargetKind::Agents],
        InitProfile::Standard,
        false,
    );
    assert!(
        matches!(res_manifest, Err(MaloError::InvalidPath { .. })),
        "plan_init should fail cleanly before apply_init partially writes .malo/rules.md and AGENTS.md; got {res_manifest:?}"
    );

    let r_rules = tempfile::tempdir()?;
    std::fs::create_dir_all(r_rules.path().join(RULES_REL_PATH))?;
    let res_rules = plan_init(
        r_rules.path(),
        &[TargetKind::Agents],
        InitProfile::Standard,
        false,
    );
    assert!(
        matches!(res_rules, Err(MaloError::InvalidPath { .. })),
        "plan_init should reject a directory at .malo/rules.md; got {res_rules:?}"
    );
    Ok(())
}

/// HARDENING-ID: shard_029-H03 | RISK: Injection | TARGET: crates/malo-core/src/init.rs:456 build_manifest_content
#[test]
fn build_manifest_content_rejects_empty_nul_traversal_and_trailing_space() {
    for bad_path in [
        "",
        "a\0b",
        "/etc/passwd",
        "../../etc/passwd",
        "AGENTS.md ",
        " AGENTS.md",
    ] {
        let res = build_manifest_content(&[(bad_path.to_owned(), "content".to_owned())]);
        assert!(
            res.is_err(),
            "build_manifest_content must reject invalid manifest path {bad_path:?}, got {res:?}"
        );
    }
}

/// HARDENING-ID: shard_029-H04 | RISK: Injection | TARGET: crates/malo-core/src/init.rs:295 upsert_managed_block_with
#[test]
fn upsert_managed_block_with_rejects_overlapping_and_empty_markers() {
    let overlap = upsert_managed_block_with("abc", "body", "abc", "bc", "test.md");
    assert!(
        overlap.is_err(),
        "overlapping begin/end markers must be rejected, got {overlap:?}"
    );

    let empty = upsert_managed_block_with("", "body", "", "", "test.md");
    assert!(
        empty.is_err(),
        "empty begin/end markers must be rejected, got {empty:?}"
    );
}

/// HARDENING-ID: shard_029-H05 | RISK: IO | TARGET: crates/malo-core/src/init.rs:578 plan_init
#[test]
fn plan_init_rejects_regular_file_at_git_hooks() -> TestResult {
    let tmp = tempfile::tempdir()?;
    std::fs::create_dir_all(tmp.path().join(".git"))?;
    std::fs::write(tmp.path().join(".git/hooks"), "not a directory")?;

    let res = plan_init(tmp.path(), &[TargetKind::Agents], InitProfile::Standard, true);
    assert!(
        matches!(res, Err(MaloError::InvalidPath { .. })),
        "plan_init should reject non-directory .git/hooks before partial apply_init; got {res:?}"
    );
    Ok(())
}
