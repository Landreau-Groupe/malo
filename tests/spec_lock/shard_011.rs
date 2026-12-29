use std::path::{Path, PathBuf};

use malo_core::config::MaloConfig;
#[cfg(unix)]
use malo_core::config::{Environment, SshHost};
#[cfg(unix)]
use malo_core::ssh::{SshFilterOutcome, evaluate_ssh_for_host};
#[cfg(unix)]
use malo_core::ssh_grants::candidate;
use malo_os::{AppPaths, boot_grants};
#[cfg(unix)]
use malo_os::ssh_grants;

use crate::common::{TestResult, run_malo, stderr_str, stdout_str};

const EMPTY_LIST_MSG: &str = "Aucun accord actif. Cochez « Jusqu'au redémarrage » ou « Mémoriser · dev » dans une fenêtre d'approbation.";
const REVOKE_NOT_FOUND_MSG: &str =
    "accord introuvable ; fournir l’ID complet de `malo ssh grants list`";
const REVOKE_OK_MSG: &str =
    "Accord révoqué. Toute nouvelle utilisation repassera par l’opérateur.";

fn write_private_file(path: &Path, contents: &str) -> TestResult {
    use std::io::Write;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(path)?;
    file.write_all(contents.as_bytes())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

fn temp_workspace(
    cfg: &MaloConfig,
) -> std::result::Result<(tempfile::TempDir, AppPaths), Box<dyn std::error::Error>> {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path().canonicalize()?;
    let cfg_file = root.join("malo.toml");
    write_private_file(&cfg_file, &cfg.to_toml_string()?)?;
    let runtime_dir = root.join("runtime");
    #[cfg(target_os = "macos")]
    let socket_file = runtime_dir.join("m.sock");
    #[cfg(all(unix, not(target_os = "macos")))]
    let socket_file = runtime_dir.join("malo.sock");
    #[cfg(windows)]
    let socket_file = runtime_dir.join("malo.pipe");
    #[cfg(not(any(unix, windows)))]
    let socket_file = PathBuf::new();
    let paths = AppPaths {
        portable: false,
        config_dir: root.clone(),
        state_dir: root.clone(),
        runtime_dir,
        config_file: cfg_file,
        audit_file: root.join("audit.jsonl"),
        audit_state_file: root.join("audit.state"),
        audit_anchor_file: root.join("audit.head"),
        vault_file: root.join("vault.enc.json"),
        vault_key_file: root.join("vault.key"),
        socket_file,
    };
    Ok((tmp, paths))
}

fn find_single_rules_file(store_root: &Path) -> std::result::Result<PathBuf, Box<dyn std::error::Error>> {
    let mut found = Vec::new();
    for entry in std::fs::read_dir(store_root)? {
        let candidate = entry?.path().join("rules");
        if candidate.is_file() {
            found.push(candidate);
        }
    }
    if found.len() != 1 {
        return Err(format!("expected 1 rules file under {}, found {}", store_root.display(), found.len()).into());
    }
    Ok(found.remove(0))
}

#[cfg(unix)]
fn dev_config_with_cooldown(cooldown_seconds: u64) -> MaloConfig {
    let mut cfg = MaloConfig::default();
    cfg.ssh.dev_grant_cooldown_seconds = cooldown_seconds;
    cfg.ssh
        .hosts
        .push(SshHost::simple("dev".to_owned(), Environment::Dev, "dev.invalid".to_owned()));
    cfg
}

#[test]
fn grants_list_empty_and_ls_alias_do_not_create_store_dirs() -> TestResult {
    let (_tmp, paths) = temp_workspace(&MaloConfig::default())?;
    for sub in ["list", "ls"] {
        let out = run_malo(&paths.config_file, &["ssh", "grants", sub])?;
        assert_eq!(out.status.code(), Some(0), "stderr={}", stderr_str(&out));
        assert_eq!(stdout_str(&out).trim(), EMPTY_LIST_MSG);
        assert!(!paths.config_dir.join("ssh-grants").exists());
        assert!(!paths.config_dir.join("boot-grants").exists());
    }
    Ok(())
}

#[test]
fn grants_revoke_rejects_invalid_and_missing_ids() -> TestResult {
    let (_tmp, paths) = temp_workspace(&MaloConfig::default())?;
    let unknown_sha = "0".repeat(64);
    let upper_sha = "A".repeat(64);
    let non_hex = "z".repeat(64);
    let short_hex = "abcdef012345";
    let ansi_id = "\u{001b}[31mdeadbeef\u{001b}[0m";
    for bad in ["", short_hex, &upper_sha, &non_hex, &unknown_sha, ansi_id] {
        let out = run_malo(&paths.config_file, &["ssh", "grants", "revoke", bad])?;
        assert_eq!(
            out.status.code(),
            Some(2),
            "expected rc=2 for id={bad:?}, stdout={} stderr={}",
            stdout_str(&out),
            stderr_str(&out)
        );
        let err = stderr_str(&out);
        assert!(
            err.contains(REVOKE_NOT_FOUND_MSG),
            "unexpected stderr for id={bad:?}: {err}"
        );
        assert!(!err.contains('\u{001b}'));
    }
    assert!(!paths.config_dir.join("ssh-grants").exists());
    assert!(!paths.config_dir.join("boot-grants").exists());
    Ok(())
}

#[test]
fn grants_clear_session_when_empty_succeeds_and_audits() -> TestResult {
    let (_tmp, paths) = temp_workspace(&MaloConfig::default())?;
    let out = run_malo(&paths.config_file, &["ssh", "grants", "clear-session"])?;
    assert_eq!(out.status.code(), Some(0), "stderr={}", stderr_str(&out));
    assert_eq!(
        stdout_str(&out),
        "0 accord(s) jusqu'au redémarrage révoqué(s).\n"
    );
    assert!(!paths.config_dir.join("boot-grants").exists());
    let audit = std::fs::read_to_string(&paths.audit_file)?;
    assert!(audit.contains("boot_grants_clear"));
    assert!(audit.contains("0 accord(s) jusqu'au redémarrage révoqué(s)"));
    Ok(())
}

#[test]
fn grants_boot_session_list_revoke_and_clear_session() -> TestResult {
    let (_tmp, paths) = temp_workspace(&MaloConfig::default())?;
    let id1 = boot_grants::compute_id("ssh_exec", "dev", "dev\0dev.invalid\0uptime");
    let id2 = boot_grants::compute_id("ssh_exec", "dev", "dev\0dev.invalid\0pwd");
    boot_grants::record_batch(
        &paths,
        &[
            (id1.clone(), "ssh_exec", "dev", "dev [dev] · uptime"),
            (id2.clone(), "ssh_exec", "dev", "dev [dev] · pwd"),
        ],
    )?;

    let list_out = run_malo(&paths.config_file, &["ssh", "grants", "list"])?;
    assert_eq!(list_out.status.code(), Some(0), "stderr={}", stderr_str(&list_out));
    let listed = stdout_str(&list_out);
    assert!(
        listed.contains(&format!(
            "{id1}  [session reboot | ssh_exec]  dev [dev] · uptime  ·  1 usage(s)  ·  depuis "
        )),
        "listed={listed}"
    );
    assert!(
        listed.contains(&format!(
            "{id2}  [session reboot | ssh_exec]  dev [dev] · pwd  ·  1 usage(s)  ·  depuis "
        )),
        "listed={listed}"
    );

    let rev_out = run_malo(&paths.config_file, &["ssh", "grants", "revoke", &id1])?;
    assert_eq!(rev_out.status.code(), Some(0), "stderr={}", stderr_str(&rev_out));
    assert_eq!(stdout_str(&rev_out).trim(), REVOKE_OK_MSG);
    let audit = std::fs::read_to_string(&paths.audit_file)?;
    assert!(audit.contains("ssh_grant_revoke"));
    assert!(audit.contains("accord jusqu'au redémarrage révoqué"));

    let rev_again = run_malo(&paths.config_file, &["ssh", "grants", "revoke", &id1])?;
    assert_eq!(rev_again.status.code(), Some(2));
    assert!(stderr_str(&rev_again).contains(REVOKE_NOT_FOUND_MSG));

    let after_rev = run_malo(&paths.config_file, &["ssh", "grants", "list"])?;
    assert_eq!(after_rev.status.code(), Some(0));
    let after_rev_out = stdout_str(&after_rev);
    assert!(!after_rev_out.contains(&id1));
    assert!(after_rev_out.contains(&id2));

    let clear_out = run_malo(&paths.config_file, &["ssh", "grants", "clear-session"])?;
    assert_eq!(clear_out.status.code(), Some(0), "stderr={}", stderr_str(&clear_out));
    assert_eq!(
        stdout_str(&clear_out),
        "1 accord(s) jusqu'au redémarrage révoqué(s).\n"
    );
    let audit_after = std::fs::read_to_string(&paths.audit_file)?;
    assert!(audit_after.contains("1 accord(s) jusqu'au redémarrage révoqué(s)"));

    let final_list = run_malo(&paths.config_file, &["ssh", "grants", "list"])?;
    assert_eq!(final_list.status.code(), Some(0));
    assert_eq!(stdout_str(&final_list).trim(), EMPTY_LIST_MSG);
    Ok(())
}

#[test]
fn grants_clear_session_corrupted_boot_store_fails_closed() -> TestResult {
    let (_tmp, paths) = temp_workspace(&MaloConfig::default())?;
    let id = boot_grants::compute_id("ssh_exec", "dev", "seed");
    boot_grants::record_batch(&paths, &[(id, "ssh_exec", "dev", "dev [dev] · uptime")])?;
    let rules = find_single_rules_file(&paths.config_dir.join("boot-grants"))?;
    write_private_file(&rules, "corrupted-boot-store")?;

    let out = run_malo(&paths.config_file, &["ssh", "grants", "clear-session"])?;
    assert_eq!(
        out.status.code(),
        Some(2),
        "expected rc=2 on corrupted boot store, stdout={} stderr={}",
        stdout_str(&out),
        stderr_str(&out)
    );
    Ok(())
}

#[cfg(unix)]
fn seed_dev_pwd_grant(
    cfg: &MaloConfig,
    paths: &AppPaths,
) -> std::result::Result<String, Box<dyn std::error::Error>> {
    let host = cfg
        .ssh
        .hosts
        .first()
        .ok_or("missing dev host in test config")?;
    let SshFilterOutcome::AllowedForApproval(prepared) =
        evaluate_ssh_for_host(&cfg.ssh, host, "spec_lock", &["pwd".to_owned()])
    else {
        return Err("expected pwd on dev host to be allowed for approval".into());
    };
    let key = candidate("dev", host, &prepared).ok_or("expected dev GrantKey for pwd")?;
    let id = key.id(&paths.config_file, paths.portable);
    ssh_grants::remember_with_cooldown(paths, &key, cfg.ssh.dev_grant_cooldown_seconds)?;
    Ok(id)
}

#[cfg(unix)]
#[test]
fn grants_dev_list_cooldown_block_and_revoke_lifecycle() -> TestResult {
    let cfg = dev_config_with_cooldown(300);
    let (_tmp, paths) = temp_workspace(&cfg)?;
    let id = seed_dev_pwd_grant(&cfg, &paths)?;

    let list_out = run_malo(&paths.config_file, &["ssh", "grants", "list"])?;
    assert_eq!(list_out.status.code(), Some(0), "stderr={}", stderr_str(&list_out));
    let listed = stdout_str(&list_out);
    assert!(
        listed.contains(&format!(
            "{id}  dev [dev]  pwd  ·  300 s minimum  ·  dernière réservation : "
        )),
        "listed={listed}"
    );

    let exec_out = run_malo(
        &paths.config_file,
        &["ssh", "exec", "--host", "dev", "-m", "check", "--", "pwd"],
    )?;
    assert_eq!(
        exec_out.status.code(),
        Some(1),
        "stdout={} stderr={}",
        stdout_str(&exec_out),
        stderr_str(&exec_out)
    );
    let exec_err = stderr_str(&exec_out);
    assert!(
        exec_err.contains("malo ssh BLOQUÉ : 300 s minimum entre deux usages ; encore "),
        "stderr={exec_err}"
    );
    assert!(
        exec_err.contains(
            "[DIRECTIVE AGENT IA] Aucune commande exécutée. Ne pas relancer en boucle ni changer les arguments pour éviter la limite."
        ),
        "stderr={exec_err}"
    );
    let audit = std::fs::read_to_string(&paths.audit_file)?;
    assert!(audit.contains("ssh_grant_rate_limit"));

    let rev_out = run_malo(&paths.config_file, &["ssh", "grants", "revoke", &id])?;
    assert_eq!(rev_out.status.code(), Some(0), "stderr={}", stderr_str(&rev_out));
    assert_eq!(stdout_str(&rev_out).trim(), REVOKE_OK_MSG);
    let audit_after = std::fs::read_to_string(&paths.audit_file)?;
    assert!(audit_after.contains("ssh_grant_revoke"));
    assert!(audit_after.contains("accord dev révoqué"));

    let final_list = run_malo(&paths.config_file, &["ssh", "grants", "list"])?;
    assert_eq!(final_list.status.code(), Some(0));
    assert_eq!(stdout_str(&final_list).trim(), EMPTY_LIST_MSG);
    Ok(())
}

#[cfg(unix)]
#[test]
fn grants_dev_corrupted_store_fails_closed_on_list_and_exec() -> TestResult {
    let cfg = dev_config_with_cooldown(300);
    let (_tmp, paths) = temp_workspace(&cfg)?;
    let _id = seed_dev_pwd_grant(&cfg, &paths)?;
    let rules = find_single_rules_file(&paths.config_dir.join("ssh-grants"))?;
    write_private_file(&rules, "corrupted-dev-store")?;

    let list_out = run_malo(&paths.config_file, &["ssh", "grants", "list"])?;
    assert_eq!(list_out.status.code(), Some(2));

    let exec_out = run_malo(
        &paths.config_file,
        &["ssh", "exec", "--host", "dev", "-m", "check", "--", "pwd"],
    )?;
    assert_eq!(exec_out.status.code(), Some(1));
    let exec_err = stderr_str(&exec_out);
    assert!(exec_err.contains("malo ssh BLOQUÉ :"), "stderr={exec_err}");
    assert!(exec_err.contains("[DIRECTIVE AGENT IA]"), "stderr={exec_err}");
    let audit = std::fs::read_to_string(&paths.audit_file)?;
    assert!(audit.contains("ssh_grant_blocked"));
    Ok(())
}
