#[allow(dead_code)]
fn run_git(dir: &std::path::Path, args: &[&str]) -> crate::common::TestResult {
    let out = std::process::Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .stdin(std::process::Stdio::null())
        .output()?;
    if !out.status.success() {
        return Err(format!("git {args:?} failed: {}", crate::common::stderr_str(&out)).into());
    }
    Ok(())
}

/// QUARANTINE: crates/malo-cli/src/commands/init_check.rs:289 | Staging a Git submodule gitlink (mode 160000) calls git cat-file blob on a commit OID and exits 2 | Should malo check --staged skip or warn on mode 160000 submodule gitlinks instead of failing closed with exit 2?
#[test]
#[ignore = "QUARANTINE_PREPROD: mode 160000 gitlink causes git cat-file blob to fail exit 2; confirm skip vs warn vs fail-closed policy"]
fn shard_008_q01_staged_check_submodule_gitlink_behavior() -> crate::common::TestResult {
    let tmp = tempfile::tempdir()?;
    let cfg = tmp.path().join("cfg").join("malo.toml");
    let repo = tmp.path().join("repo");
    std::fs::create_dir_all(&repo)?;
    run_git(&repo, &["init", "-q"])?;
    run_git(&repo, &["config", "user.email", "q@example.invalid"])?;
    run_git(&repo, &["config", "user.name", "Q"])?;
    run_git(&repo, &["config", "commit.gpgsign", "false"])?;
    std::fs::write(repo.join("README.md"), "demo\n")?;
    run_git(&repo, &["add", "--", "README.md"])?;
    run_git(&repo, &["commit", "-q", "-m", "base"])?;
    let rev = std::process::Command::new("git")
        .arg("-C")
        .arg(&repo)
        .args(["rev-parse", "HEAD"])
        .stdin(std::process::Stdio::null())
        .output()?;
    let head = crate::common::stdout_str(&rev).trim().to_owned();
    let cacheinfo = format!("160000,{head},submod");
    run_git(&repo, &["update-index", "--add", "--cacheinfo", &cacheinfo])?;

    let chk = crate::common::run_malo(
        &cfg,
        &["check", crate::common::path_str(&repo)?, "--staged"],
    )?;
    assert_eq!(chk.status.code(), Some(0), "{}", crate::common::stderr_str(&chk));
    Ok(())
}

/// QUARANTINE: crates/malo-cli/src/commands/init_check.rs:223 | read_index_governance_snapshot skips all index entries with stage != 0, so if manifest/rules/adapters are all unmerged (stage 1/2/3), check --staged reports manifest_checked=false and 0 findings | Should unmerged governance entries fail closed instead of being skipped?
#[test]
#[ignore = "QUARANTINE_PREPROD: stage != 0 governance entries are skipped during merge conflicts; confirm fail-closed vs rely-on-git policy"]
fn shard_008_q02_staged_check_all_governance_files_in_merge_conflict() -> crate::common::TestResult {
    let tmp = tempfile::tempdir()?;
    let cfg = tmp.path().join("cfg").join("malo.toml");
    let repo = tmp.path().join("repo");
    std::fs::create_dir_all(&repo)?;
    run_git(&repo, &["init", "-q"])?;
    run_git(&repo, &["config", "user.email", "q@example.invalid"])?;
    run_git(&repo, &["config", "user.name", "Q"])?;
    run_git(&repo, &["config", "commit.gpgsign", "false"])?;
    let blob_out = std::process::Command::new("git")
        .arg("-C")
        .arg(&repo)
        .args(["hash-object", "-w", "--stdin"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()?;
    let mut child = blob_out;
    if let Some(mut stdin) = child.stdin.take() {
        std::io::Write::write_all(&mut stdin, b"conflict\n")?;
    }
    let out = child.wait_with_output()?;
    let oid = crate::common::stdout_str(&out).trim().to_owned();
    let entry = format!("100644 {oid} 2\t.malo/manifest.sha256\n");
    let mut idx = std::process::Command::new("git")
        .arg("-C")
        .arg(&repo)
        .args(["update-index", "--index-info"])
        .stdin(std::process::Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = idx.stdin.take() {
        std::io::Write::write_all(&mut stdin, entry.as_bytes())?;
    }
    assert!(idx.wait()?.success());

    let chk = crate::common::run_malo(
        &cfg,
        &["check", crate::common::path_str(&repo)?, "--staged"],
    )?;
    assert_eq!(chk.status.code(), Some(1), "{}", crate::common::stderr_str(&chk));
    Ok(())
}

/// QUARANTINE: crates/malo-cli/src/commands/init_check.rs:77 | Audit append failures in run_init (lines 77-88) and run_check_cmd (lines 323-334) only warn on stderr and preserve exit 0/1 even when security_level >= 2 | Should audit write failures in init/check fail closed at security_level >= 2 like AppContext::save_config?
#[test]
#[ignore = "QUARANTINE_PREPROD: init/check audit failures warn-only even at security_level=2; confirm whether Level 2+ should fail closed"]
fn shard_008_q03_init_and_check_audit_failure_is_warn_only() -> crate::common::TestResult {
    let tmp = tempfile::tempdir()?;
    let cfg_dir = tmp.path().join("cfg");
    std::fs::create_dir_all(&cfg_dir)?;
    let cfg = cfg_dir.join("malo.toml");
    std::fs::write(&cfg, "security_level = 2\n")?;
    let repo = tmp.path().join("repo");
    std::fs::create_dir_all(&repo)?;

    #[cfg(unix)]
    {
        let target = tmp.path().join("audit_target");
        std::fs::write(&target, "")?;
        std::os::unix::fs::symlink(&target, cfg_dir.join("audit.jsonl"))?;
    }

    let out = crate::common::run_malo(
        &cfg,
        &["init", crate::common::path_str(&repo)?, "--targets", "agents"],
    )?;
    assert_eq!(out.status.code(), Some(2), "{}", crate::common::stderr_str(&out));
    Ok(())
}
