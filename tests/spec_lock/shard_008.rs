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
    run_git(dir, &["config", "user.email", "spec-lock@example.invalid"])?;
    run_git(dir, &["config", "user.name", "Malo Spec Lock"])?;
    run_git(dir, &["config", "commit.gpgsign", "false"])?;
    Ok(())
}

#[test]
fn shard_008_init_dry_run_warns_without_git_writes_nothing_and_skips_audit() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let cfg = tmp.path().join("malo").join("malo.toml");
    let repo = tmp.path().join("repo");
    std::fs::create_dir_all(&repo)?;
    std::fs::write(
        repo.join("Cargo.toml"),
        "[package]\nname = \"demo\"\nversion = \"0.1.0\"\n",
    )?;

    let out = run_malo(
        &cfg,
        &[
            "init",
            path_str(&repo)?,
            "--targets",
            "agents",
            "--dry-run",
            "--install-hook",
        ],
    )?;
    assert_eq!(out.status.code(), Some(0), "{}", stderr_str(&out));

    let stdout = stdout_str(&out);
    let stderr = stderr_str(&out);
    assert!(stdout.contains("malo init (dry-run) : 1 stack(s) détectée(s), 3 fichier(s) planifié(s)."));
    assert!(stdout.contains("stack : Rust / Cargo (Cargo.toml)"));
    assert!(stdout.contains("[create] .malo/rules.md"));
    assert!(stdout.contains("[create] AGENTS.md"));
    assert!(stdout.contains("[create] .malo/manifest.sha256"));
    assert!(stdout.contains("Aucune modification effectuée (--dry-run)."));
    assert!(stderr.contains(
        "AVERTISSEMENT : hook pre-commit non installé (dossier `.git/` réel absent ou worktree détecté)."
    ));
    assert!(!repo.join("AGENTS.md").exists());
    assert!(!repo.join(".malo").exists());
    assert!(!tmp.path().join("malo").join("audit.jsonl").exists());
    Ok(())
}

#[test]
fn shard_008_init_targets_parsing_dedup_case_insensitive_and_rejects_invalid() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let cfg = tmp.path().join("malo").join("malo.toml");
    let repo = tmp.path().join("repo");
    std::fs::create_dir_all(&repo)?;

    let dedup = run_malo(
        &cfg,
        &[
            "init",
            path_str(&repo)?,
            "--targets",
            " Agents , CLAUDE , agents ",
            "--dry-run",
        ],
    )?;
    assert_eq!(dedup.status.code(), Some(0), "{}", stderr_str(&dedup));
    let out = stdout_str(&dedup);
    assert_eq!(out.matches("[create] AGENTS.md").count(), 1);
    assert_eq!(out.matches("[create] CLAUDE.md").count(), 1);
    assert!(!out.contains("GEMINI.md"));
    assert!(!out.contains(".cursor/rules/malo.mdc"));
    assert!(!out.contains(".github/copilot-instructions.md"));

    for bad in ["", "agents,", "all,agents", "unknown"] {
        let res = run_malo(
            &cfg,
            &["init", path_str(&repo)?, "--targets", bad, "--dry-run"],
        )?;
        assert_eq!(
            res.status.code(),
            Some(2),
            "expected rc=2 for --targets={bad:?}, stdout={}, stderr={}",
            stdout_str(&res),
            stderr_str(&res)
        );
        assert!(
            stderr_str(&res).contains("cible --targets invalide"),
            "unexpected stderr for {bad:?}: {}",
            stderr_str(&res)
        );
    }
    Ok(())
}

#[test]
fn shard_008_init_writes_shared_repo_modes_audits_and_warns_on_worktree_git_file() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let cfg = tmp.path().join("malo").join("malo.toml");
    let repo = tmp.path().join("repo");
    init_git_repo(&repo)?;

    let init = run_malo(
        &cfg,
        &[
            "init",
            path_str(&repo)?,
            "--targets",
            "agents",
            "--profile",
            "standard",
            "--install-hook",
        ],
    )?;
    assert_eq!(init.status.code(), Some(0), "{}", stderr_str(&init));
    assert!(stdout_str(&init).contains("Synchronisation terminée et scellée dans .malo/manifest.sha256."));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for rel in ["AGENTS.md", ".malo/rules.md", ".malo/manifest.sha256"] {
            let mode = std::fs::symlink_metadata(repo.join(rel))?.permissions().mode() & 0o777;
            assert_eq!(mode, 0o644, "unexpected mode for {rel}: {mode:o}");
        }
        let hook_mode = std::fs::symlink_metadata(repo.join(".git/hooks/pre-commit"))?
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(hook_mode, 0o755, "unexpected hook mode: {hook_mode:o}");
    }

    let audit_raw = std::fs::read_to_string(tmp.path().join("malo").join("audit.jsonl"))?;
    let first_line = audit_raw.lines().next().ok_or("missing audit line")?;
    let entry: Value = serde_json::from_str(first_line)?;
    assert_eq!(entry["category"], "init");
    assert_eq!(entry["action"], "init_sync");
    assert_eq!(entry["decision"], "info");
    assert_eq!(entry["actor"], "cli");
    assert_eq!(entry["risk"], "low");
    assert_eq!(entry["detail"], "4 fichier(s) synchronisé(s)");

    // Git worktrees represent `.git` as a pointer file rather than a directory.
    let wt = tmp.path().join("worktree");
    std::fs::create_dir_all(&wt)?;
    std::fs::write(wt.join(".git"), "gitdir: /nonexistent\n")?;
    let wt_out = run_malo(
        &cfg,
        &["init", path_str(&wt)?, "--targets", "agents", "--install-hook"],
    )?;
    assert_eq!(wt_out.status.code(), Some(0), "{}", stderr_str(&wt_out));
    assert!(stderr_str(&wt_out).contains("hook pre-commit non installé"));
    assert!(!wt.join(".git/hooks").exists());
    Ok(())
}

#[test]
fn shard_008_check_formats_exit_codes_and_audit_only_on_findings() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let init_cfg = tmp.path().join("malo_init").join("malo.toml");
    let chk_cfg = tmp.path().join("malo_chk").join("malo.toml");
    let repo = tmp.path().join("repo");
    std::fs::create_dir_all(&repo)?;

    let init = run_malo(&init_cfg, &["init", path_str(&repo)?, "--targets", "agents"])?;
    assert_eq!(init.status.code(), Some(0), "{}", stderr_str(&init));

    let clean_json = run_malo(&chk_cfg, &["check", path_str(&repo)?, "--format", "json"])?;
    assert_eq!(clean_json.status.code(), Some(0), "{}", stderr_str(&clean_json));
    let report: Value = serde_json::from_str(&stdout_str(&clean_json))?;
    assert_eq!(report["manifest_checked"], true);
    assert_eq!(report["findings"].as_array().map(Vec::len), Some(0));

    let clean_text = run_malo(&chk_cfg, &["check", path_str(&repo)?, "--format", "text"])?;
    assert_eq!(clean_text.status.code(), Some(0));
    assert!(stdout_str(&clean_text).contains("malo check :"));
    assert!(stdout_str(&clean_text).contains("0 alerte(s)."));

    let clean_sarif = run_malo(&chk_cfg, &["check", path_str(&repo)?, "--format", "sarif"])?;
    assert_eq!(clean_sarif.status.code(), Some(0));
    let sarif: Value = serde_json::from_str(&stdout_str(&clean_sarif))?;
    assert_eq!(sarif["version"], "2.1.0");
    assert_eq!(sarif["runs"][0]["results"].as_array().map(Vec::len), Some(0));
    assert!(!tmp.path().join("malo_chk").join("audit.jsonl").exists());

    let fake_tok = format!("{}{}", "ghp_", "0123456789ABCDEFghij0123456789");
    std::fs::write(repo.join("leak.txt"), format!("tok={fake_tok}\n"))?;
    let dirty_json = run_malo(&chk_cfg, &["check", path_str(&repo)?, "--format", "json"])?;
    assert_eq!(dirty_json.status.code(), Some(1), "{}", stderr_str(&dirty_json));
    let dirty_stdout = stdout_str(&dirty_json);
    assert!(!dirty_stdout.contains(&fake_tok));
    let dirty_report: Value = serde_json::from_str(&dirty_stdout)?;
    assert!(
        dirty_report["findings"]
            .as_array()
            .is_some_and(|arr| arr.iter().any(|f| f["rule_id"] == "MALO-SEC-003"))
    );

    let audit_raw = std::fs::read_to_string(tmp.path().join("malo_chk").join("audit.jsonl"))?;
    let entry: Value = serde_json::from_str(audit_raw.lines().next().ok_or("missing audit line")?)?;
    assert_eq!(entry["category"], "check");
    assert_eq!(entry["action"], "check_findings");
    assert_eq!(entry["decision"], "alert");
    assert_eq!(entry["risk"], "medium");
    assert!(
        entry["detail"]
            .as_str()
            .is_some_and(|d| d.contains("alerte(s) détectée(s)"))
    );

    let missing = run_malo(&chk_cfg, &["check", path_str(&tmp.path().join("missing"))?])?;
    assert_eq!(missing.status.code(), Some(2));
    Ok(())
}

#[test]
fn shard_008_check_staged_toctou_manifest_delete_oversized_and_non_git() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let cfg = tmp.path().join("malo").join("malo.toml");

    let non_git = tmp.path().join("non_git");
    std::fs::create_dir_all(&non_git)?;
    let ng = run_malo(&cfg, &["check", path_str(&non_git)?, "--staged"])?;
    assert_eq!(ng.status.code(), Some(2));
    assert!(stderr_str(&ng).contains("commande git échouée"));

    let repo = tmp.path().join("repo");
    init_git_repo(&repo)?;
    let init = run_malo(&cfg, &["init", path_str(&repo)?, "--targets", "agents"])?;
    assert_eq!(init.status.code(), Some(0), "{}", stderr_str(&init));
    run_git(&repo, &["add", "--", ".malo", "AGENTS.md"])?;
    run_git(&repo, &["commit", "-q", "-m", "init"])?;

    let clean = run_malo(&cfg, &["check", path_str(&repo)?, "--staged", "--format", "json"])?;
    assert_eq!(clean.status.code(), Some(0), "{}", stderr_str(&clean));
    let clean_json: Value = serde_json::from_str(&stdout_str(&clean))?;
    assert_eq!(clean_json["manifest_checked"], true);
    assert_eq!(clean_json["findings"].as_array().map(Vec::len), Some(0));

    // Running --staged from a subdirectory resolves the repository toplevel cleanly.
    let sub = repo.join("sub");
    std::fs::create_dir_all(&sub)?;
    let sub_chk = run_malo(&cfg, &["check", path_str(&sub)?, "--staged", "--format", "json"])?;
    assert_eq!(sub_chk.status.code(), Some(0), "{}", stderr_str(&sub_chk));

    // Staging deletion of manifest + rules + adapter triggers MALO-TMP-006.
    run_git(&repo, &["rm", "-q", "--", ".malo/manifest.sha256", ".malo/rules.md", "AGENTS.md"])?;
    let del_chk = run_malo(&cfg, &["check", path_str(&repo)?, "--staged", "--format", "json"])?;
    assert_eq!(del_chk.status.code(), Some(1));
    let del_json: Value = serde_json::from_str(&stdout_str(&del_chk))?;
    assert!(
        del_json["findings"]
            .as_array()
            .is_some_and(|arr| arr.iter().any(|f| f["rule_id"] == "MALO-TMP-006"))
    );
    run_git(&repo, &["reset", "-q", "HEAD", "--", "."])?;
    run_git(&repo, &["checkout", "-q", "--", "."])?;

    // Index-only secret cleaned from working tree is still caught without leaking value.
    let fake_aws = format!("{}{}", "AKIA", "000000000000TEST");
    std::fs::write(repo.join("secret.txt"), format!("k={fake_aws}\n"))?;
    run_git(&repo, &["add", "--", "secret.txt"])?;
    std::fs::write(repo.join("secret.txt"), "clean\n")?;
    let sec_chk = run_malo(&cfg, &["check", path_str(&repo)?, "--staged", "--format", "json"])?;
    assert_eq!(sec_chk.status.code(), Some(1));
    let sec_stdout = stdout_str(&sec_chk);
    assert!(!sec_stdout.contains(&fake_aws));
    let sec_json: Value = serde_json::from_str(&sec_stdout)?;
    assert!(
        sec_json["findings"]
            .as_array()
            .is_some_and(|arr| arr.iter().any(|f| f["rule_id"] == "MALO-SEC-002"))
    );
    run_git(&repo, &["reset", "-q", "HEAD", "--", "secret.txt"])?;
    std::fs::remove_file(repo.join("secret.txt"))?;

    // Oversized staged .env.local hits the read_git_blob_by_oid cap (SIGPIPE-safe) and flags both rules.
    let mut big_env = format!("K={}{}\n", "AKIA", "000000000000DEMO");
    big_env.push_str(&"x".repeat(1_048_600));
    std::fs::write(repo.join(".env.local"), big_env)?;
    run_git(&repo, &["add", "-f", "--", ".env.local"])?;
    let big_chk = run_malo(&cfg, &["check", path_str(&repo)?, "--staged", "--format", "json"])?;
    assert_eq!(big_chk.status.code(), Some(1));
    let big_json: Value = serde_json::from_str(&stdout_str(&big_chk))?;
    let findings = big_json["findings"].as_array().ok_or("missing findings array")?;
    assert!(findings.iter().any(|f| f["rule_id"] == "MALO-ENV-001"));
    assert!(findings.iter().any(|f| f["rule_id"] == "MALO-SCAN-002"));
    assert_eq!(big_json["skipped_files"], 1);
    Ok(())
}
