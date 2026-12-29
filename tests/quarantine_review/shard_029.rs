use malo_core::init::{
    HOOK_MARKER_BEGIN, HOOK_MARKER_END, InitProfile, MARKER_BEGIN, MARKER_END, TargetKind, detect_stacks,
    plan_init, render_pre_commit_hook, upsert_managed_block,
};

use crate::common::TestResult;

/// QUARANTINE: crates/malo-core/src/init.rs:413 | render_pre_commit_hook misses conditional `then exit 0` on a single line | Should render_pre_commit_hook also reject `if ...; then exit ...; fi` before adding the malo block?
#[test]
#[ignore = "QUARANTINE_PREPROD: early-exit detection skips single-line `then exit`"]
fn render_pre_commit_hook_then_exit_detection() {
    let existing = "#!/bin/sh\nif true; then exit 0; fi\n";
    assert!(matches!(
        render_pre_commit_hook(existing),
        Err(malo_core::error::MaloError::Config(_))
    ));
}

/// QUARANTINE: crates/malo-core/src/init.rs:402 | When hook markers already exist, render_pre_commit_hook skips checking prefix lines for early exit/exec | Should render_pre_commit_hook re-check lines outside the managed block for unconditional exit/exec on updates?
#[test]
#[ignore = "QUARANTINE_PREPROD: early-exit guard skipped when hook markers already exist"]
fn render_pre_commit_hook_with_exec_before_existing_markers() {
    let existing = format!("#!/bin/sh\nexec /bin/true\n{HOOK_MARKER_BEGIN}\nold\n{HOOK_MARKER_END}\n");
    assert!(render_pre_commit_hook(&existing).is_err());
}

/// QUARANTINE: crates/malo-core/src/init.rs:408 | Heuristic has_early_exit misses compact/braced/tabbed POSIX shell forms (;exit, &&exit, || exec, { exit, exec\t) | Should render_pre_commit_hook tighten early-exit detection at the risk of false positives inside quoted strings?
#[test]
#[ignore = "QUARANTINE_PREPROD: heuristic shell early-exit detection tradeoff"]
fn render_pre_commit_hook_compact_shell_early_exit_forms() {
    for hook in [
        "#!/bin/sh\necho ok;exit 0\n",
        "#!/bin/sh\necho ok &&exit 0\n",
        "#!/bin/sh\nfalse || exec /bin/true\n",
        "#!/bin/sh\n{ exit 0; }\n",
        "#!/bin/sh\nexec\t/bin/true\n",
    ] {
        assert!(
            render_pre_commit_hook(hook).is_err(),
            "expected rejection for {hook:?}"
        );
    }
}

/// QUARANTINE: crates/malo-core/src/init.rs:550 | plan_init fails with duplicate manifest entry on repeated TargetKind whereas CLI parse_targets deduplicates | Should plan_init deduplicate targets to match CLI parse_targets?
#[test]
#[ignore = "QUARANTINE_PREPROD: API duplicate TargetKind handling vs CLI deduplication"]
fn plan_init_duplicate_targets_errors_instead_of_dedup() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let plan = plan_init(
        tmp.path(),
        &[TargetKind::Agents, TargetKind::Agents],
        InitProfile::Standard,
        false,
    )?;
    assert_eq!(plan.manifest_entries, 2);
    Ok(())
}

/// QUARANTINE: crates/malo-core/src/init.rs:198 | detect_stacks sorts root entries then inspects only the first 256 for docker-compose*.yml and <app>/hooks.py | Should detect_stacks check common compose filenames directly or raise/remove the 256-entry cap?
#[test]
#[ignore = "QUARANTINE_PREPROD: 256-entry cap in stack detection can miss late alphabetical entries"]
fn detect_stacks_cap_256_entries_may_miss_compose_or_hooks() -> TestResult {
    let tmp = tempfile::tempdir()?;
    for i in 0..260 {
        std::fs::write(tmp.path().join(format!("000_filler_{i:03}.txt")), "")?;
    }
    std::fs::write(tmp.path().join("docker-compose.yml"), "services: {}\n")?;
    let stacks = detect_stacks(tmp.path());
    assert!(stacks.iter().any(|s| s.name == "Docker Compose"));
    Ok(())
}

/// QUARANTINE: crates/malo-core/src/init.rs:279 | upsert_managed_block matches markers as raw substrings rather than standalone lines | Should markers be matched only on standalone lines so prose quoting them does not trigger MarkerCorrupted?
#[test]
#[ignore = "QUARANTINE_PREPROD: raw substring marker matching vs standalone-line matching"]
fn upsert_managed_block_substring_marker_collision() -> TestResult {
    let existing = format!(
        "# Doc\nNe pas modifier `{MARKER_BEGIN}`.\n\n{MARKER_BEGIN}\nold\n{MARKER_END}\n"
    );
    let updated = upsert_managed_block(&existing, "new", "AGENTS.md")?;
    assert!(updated.contains("new"));
    Ok(())
}

/// QUARANTINE: crates/malo-core/src/init.rs:578 | When install_hook is true and .git is a symlink, plan_init silently skips the hook instead of returning SymlinkRejected | Should plan_init fail with SymlinkRejected when .git is a symlink and install_hook is requested?
#[test]
#[ignore = "QUARANTINE_PREPROD: symlinked .git silently skips hook instead of SymlinkRejected"]
#[cfg(unix)]
fn plan_init_symlink_dot_git_silently_skips_hook() -> TestResult {
    use malo_core::init::HOOK_REL_PATH;

    let tmp = tempfile::tempdir()?;
    let real_git = tmp.path().join("real_git");
    std::fs::create_dir_all(&real_git)?;
    let repo = tmp.path().join("repo");
    std::fs::create_dir_all(&repo)?;
    std::os::unix::fs::symlink(&real_git, repo.join(".git"))?;
    let plan = plan_init(&repo, &[], InitProfile::Standard, true)?;
    assert!(!plan.writes.iter().any(|w| w.rel_path == HOOK_REL_PATH));
    Ok(())
}
