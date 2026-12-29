use std::path::Path;
use std::process::{Command, Stdio};

use serde_json::Value;

use crate::common::{TestResult, path_str, run_malo, stderr_str, stdout_str};

fn run_git(dir: &Path, args: &[&str]) -> TestResult {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .stdin(Stdio::null())
        .output()?;
    if !out.status.success() {
        return Err(format!("git {args:?} failed: {}", stderr_str(&out)).into());
    }
    Ok(())
}

fn init_git_repo(dir: &Path) -> TestResult {
    std::fs::create_dir_all(dir)?;
    run_git(dir, &["init", "-q"])?;
    run_git(dir, &["config", "user.email", "hardening@example.invalid"])?;
    run_git(dir, &["config", "user.name", "Malo Hardening"])?;
    run_git(dir, &["config", "commit.gpgsign", "false"])?;
    Ok(())
}

/// HARDENING-ID: shard_008-H01 | RISK: IO | TARGET: crates/malo-cli/src/commands/init_check.rs:190 read_index_governance_snapshot
#[test]
fn shard_008_h01_staged_check_reads_sealed_local_malo_toml_from_index() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let cfg = tmp.path().join("cfg").join("malo.toml");
    let repo = tmp.path().join("repo");
    init_git_repo(&repo)?;
    std::fs::write(repo.join("malo.toml"), "# local repo config\n")?;

    let init = run_malo(&cfg, &["init", path_str(&repo)?, "--targets", "agents"])?;
    assert_eq!(init.status.code(), Some(0), "{}", stderr_str(&init));
    let manifest = std::fs::read_to_string(repo.join(".malo/manifest.sha256"))?;
    assert!(manifest.contains("  malo.toml"), "expected malo.toml to be sealed");

    run_git(&repo, &["add", "--", ".malo", "AGENTS.md", "malo.toml"])?;
    run_git(&repo, &["commit", "-q", "-m", "init"])?;

    let worktree_chk = run_malo(&cfg, &["check", path_str(&repo)?])?;
    assert_eq!(worktree_chk.status.code(), Some(0), "{}", stdout_str(&worktree_chk));

    let staged_chk = run_malo(&cfg, &["check", path_str(&repo)?, "--staged", "--format", "json"])?;
    let stdout = stdout_str(&staged_chk);
    assert_eq!(
        staged_chk.status.code(),
        Some(0),
        "clean committed malo.toml sealed by init must pass check --staged: {stdout} {}",
        stderr_str(&staged_chk)
    );
    let report: Value = serde_json::from_str(&stdout)?;
    assert_eq!(report["manifest_checked"], true);
    assert_eq!(report["findings"].as_array().map(Vec::len), Some(0));
    Ok(())
}

/// HARDENING-ID: shard_008-H02 | RISK: Injection | TARGET: crates/malo-cli/src/commands/init_check.rs:252 list_staged_blobs
#[cfg(unix)]
#[test]
fn shard_008_h02_staged_check_detects_type_change_to_escaping_symlink() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let cfg = tmp.path().join("cfg").join("malo.toml");
    let repo = tmp.path().join("repo");
    init_git_repo(&repo)?;
    run_git(&repo, &["config", "core.symlinks", "true"])?;

    std::fs::write(repo.join("doc.txt"), "safe regular file\n")?;
    run_git(&repo, &["add", "--", "doc.txt"])?;
    run_git(&repo, &["commit", "-q", "-m", "add regular file"])?;

    // Type change 100644 -> 120000 emits Git status `T`, dropped by `--diff-filter=ACMRD`.
    std::fs::remove_file(repo.join("doc.txt"))?;
    std::os::unix::fs::symlink("/etc/passwd", repo.join("doc.txt"))?;
    run_git(&repo, &["add", "--", "doc.txt"])?;

    let chk = run_malo(&cfg, &["check", path_str(&repo)?, "--staged", "--format", "json"])?;
    let stdout = stdout_str(&chk);
    assert_eq!(
        chk.status.code(),
        Some(1),
        "staged type change regular->escaping symlink must fail rc=1: {stdout} {}",
        stderr_str(&chk)
    );
    let report: Value = serde_json::from_str(&stdout)?;
    assert!(
        report["findings"]
            .as_array()
            .is_some_and(|arr| arr.iter().any(|f| f["rule_id"] == "MALO-SYM-001" && f["path"] == "doc.txt")),
        "expected MALO-SYM-001 on doc.txt: {stdout}"
    );
    Ok(())
}

/// HARDENING-ID: shard_008-H03 | RISK: Injection | TARGET: crates/malo-cli/src/commands/init_check.rs:252 list_staged_blobs
#[cfg(unix)]
#[test]
fn shard_008_h03_staged_check_detects_type_change_symlink_to_secret_file() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let cfg = tmp.path().join("cfg").join("malo.toml");
    let repo = tmp.path().join("repo");
    init_git_repo(&repo)?;
    run_git(&repo, &["config", "core.symlinks", "true"])?;

    std::fs::write(repo.join("ok.txt"), "ok\n")?;
    std::os::unix::fs::symlink("ok.txt", repo.join("entry.txt"))?;
    run_git(&repo, &["add", "--", "ok.txt", "entry.txt"])?;
    run_git(&repo, &["commit", "-q", "-m", "add symlink"])?;

    // Type change 120000 -> 100644 emits Git status `T`, dropped by `--diff-filter=ACMRD`.
    let fake_aws = format!("{}{}", "AKIA", "000000000000DEMO");
    std::fs::remove_file(repo.join("entry.txt"))?;
    std::fs::write(repo.join("entry.txt"), format!("AWS_KEY={fake_aws}\n"))?;
    run_git(&repo, &["add", "--", "entry.txt"])?;

    let chk = run_malo(&cfg, &["check", path_str(&repo)?, "--staged", "--format", "json"])?;
    let stdout = stdout_str(&chk);
    assert!(!stdout.contains(&fake_aws));
    assert_eq!(
        chk.status.code(),
        Some(1),
        "staged type change symlink->secret file must fail rc=1: {stdout} {}",
        stderr_str(&chk)
    );
    let report: Value = serde_json::from_str(&stdout)?;
    assert!(
        report["findings"]
            .as_array()
            .is_some_and(|arr| arr.iter().any(|f| f["rule_id"] == "MALO-SEC-002" && f["path"] == "entry.txt")),
        "expected MALO-SEC-002 on entry.txt: {stdout}"
    );
    Ok(())
}

/// HARDENING-ID: shard_008-H04 | RISK: Injection | TARGET: crates/malo-cli/src/commands/init_check.rs:273 list_staged_blobs
#[test]
fn shard_008_h04_staged_check_detects_manifest_deletion_via_rename() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let cfg = tmp.path().join("cfg").join("malo.toml");
    let repo = tmp.path().join("repo");
    init_git_repo(&repo)?;
    run_git(&repo, &["config", "diff.renames", "true"])?;

    let init = run_malo(&cfg, &["init", path_str(&repo)?, "--targets", "agents"])?;
    assert_eq!(init.status.code(), Some(0), "{}", stderr_str(&init));
    run_git(&repo, &["add", "--", ".malo", "AGENTS.md"])?;
    run_git(&repo, &["commit", "-q", "-m", "init"])?;

    // Renaming manifest emits R100; discarding old_path bypasses MALO-TMP-006 deletion check.
    run_git(&repo, &["mv", "--", ".malo/manifest.sha256", ".malo/manifest.bak"])?;
    run_git(&repo, &["rm", "-q", "--", ".malo/rules.md", "AGENTS.md"])?;

    let chk = run_malo(&cfg, &["check", path_str(&repo)?, "--staged", "--format", "json"])?;
    let stdout = stdout_str(&chk);
    assert_eq!(
        chk.status.code(),
        Some(1),
        "renaming .malo/manifest.sha256 out of place must trigger MALO-TMP-006: {stdout} {}",
        stderr_str(&chk)
    );
    let report: Value = serde_json::from_str(&stdout)?;
    assert!(
        report["findings"].as_array().is_some_and(|arr| {
            arr.iter()
                .any(|f| f["rule_id"] == "MALO-TMP-006" && f["path"] == ".malo/manifest.sha256")
        }),
        "expected MALO-TMP-006 on .malo/manifest.sha256: {stdout}"
    );
    Ok(())
}

/// HARDENING-ID: shard_008-H05 | RISK: IO | TARGET: crates/malo-cli/src/commands/init_check.rs:139 resolve_git_toplevel
#[cfg(unix)]
#[test]
fn shard_008_h05_staged_check_preserves_trailing_space_in_repo_root() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let cfg = tmp.path().join("cfg").join("malo.toml");
    let repo = tmp.path().join("repo ");
    init_git_repo(&repo)?;

    std::fs::write(repo.join("hello.txt"), "hello\n")?;
    run_git(&repo, &["add", "--", "hello.txt"])?;
    run_git(&repo, &["commit", "-q", "-m", "hello"])?;

    let chk = run_malo(&cfg, &["check", path_str(&repo)?, "--staged", "--format", "json"])?;
    let stdout = stdout_str(&chk);
    assert_eq!(
        chk.status.code(),
        Some(0),
        "repo directory ending with a space must work with --staged: {stdout} {}",
        stderr_str(&chk)
    );
    let report: Value = serde_json::from_str(&stdout)?;
    assert!(
        report["repo_root"]
            .as_str()
            .is_some_and(|r| r.ends_with("repo ")),
        "repo_root lost trailing space: {stdout}"
    );
    assert_eq!(report["findings"].as_array().map(Vec::len), Some(0));
    Ok(())
}
