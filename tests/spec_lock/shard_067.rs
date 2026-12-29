use malo_core::levels::SecurityLevel;
use malo_os::{AppPaths, current_platform_info};
use malo_ui::backend::MaloBackend;
use zeroize::Zeroizing;

use crate::common::{TestResult, path_str};

fn make_backend() -> Result<(tempfile::TempDir, MaloBackend), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let root = dir.path().canonicalize()?;
    let cfg_dir = root.join("cfg");
    let state_dir = root.join("state");
    std::fs::create_dir_all(&cfg_dir)?;
    std::fs::create_dir_all(&state_dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&cfg_dir, std::fs::Permissions::from_mode(0o700))?;
        std::fs::set_permissions(&state_dir, std::fs::Permissions::from_mode(0o700))?;
    }
    let paths = AppPaths {
        portable: true,
        config_dir: cfg_dir.clone(),
        state_dir: state_dir.clone(),
        runtime_dir: state_dir.clone(),
        config_file: cfg_dir.join("malo.toml"),
        audit_file: state_dir.join("audit.jsonl"),
        audit_state_file: state_dir.join("audit.state"),
        audit_anchor_file: state_dir.join("audit.head"),
        vault_file: cfg_dir.join("vault.enc.json"),
        vault_key_file: cfg_dir.join("vault.key"),
        socket_file: state_dir.join("malo.sock"),
    };
    let backend = MaloBackend::load(&paths, &current_platform_info());
    Ok((dir, backend))
}

#[test]
fn simulate_ssh_reports_memorable_saved_and_non_dev_grants() -> TestResult {
    let (_dir, mut backend) = make_backend()?;
    let empty = Zeroizing::new(String::new());
    let (_, ok_dev) = backend.add_ssh_host("dev", 0, "alice", "dev.example.test", "22", "", &empty);
    assert!(ok_dev);
    let (_, ok_stage) =
        backend.add_ssh_host("stage", 1, "bob", "stage.example.test", "22", "", &empty);
    assert!(ok_stage);

    #[cfg(unix)]
    {
        use malo_core::ssh::{SshFilterOutcome, evaluate_ssh_request};
        let SshFilterOutcome::AllowedForApproval(req) =
            evaluate_ssh_request(&backend.config.ssh, "dev", "test", &["uptime".to_owned()])
        else {
            return Err("expected uptime on dev to be AllowedForApproval".into());
        };
        let host = backend
            .config
            .ssh
            .hosts
            .first()
            .ok_or("missing dev host")?;
        let key = malo_core::ssh_grants::candidate("dev", host, &req)
            .ok_or("expected dev uptime grant candidate")?;
        let id = key.id(&backend.paths.config_file, backend.paths.portable);
        let short = id.get(..12).unwrap_or(&id);

        let (msg_new, err_new) = backend.simulate_ssh("dev", "uptime");
        assert!(!err_new);
        assert_eq!(
            msg_new,
            format!("Mémorisable après validation · dev · ID {short} · 60 s min")
        );

        malo_os::ssh_grants::remember_with_cooldown(&backend.paths, &key, 60)?;
        let (msg_saved, err_saved) = backend.simulate_ssh("dev", "uptime");
        assert!(!err_saved);
        assert_eq!(
            msg_saved,
            format!("Accord enregistré · ID {short} · 60 s min · notification requise")
        );

        assert_eq!(
            backend.revoke_grant(&id),
            "Accord révoqué. Prochaine exécution soumise à validation."
        );
        assert_eq!(backend.revoke_grant(&id), "Accord déjà retiré.");
    }

    #[cfg(not(unix))]
    {
        let (msg_dev, err_dev) = backend.simulate_ssh("dev", "uptime");
        assert!(!err_dev);
        assert_eq!(msg_dev, "Validation humaine · LECTURE · dev");
    }

    let (msg_stage, err_stage) = backend.simulate_ssh("stage", "uptime");
    assert!(!err_stage);
    assert_eq!(msg_stage, "Validation humaine · LECTURE · staging");
    Ok(())
}

#[test]
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
fn revoke_and_clear_boot_grants_match_exact_messages() -> TestResult {
    let (_dir, mut backend) = make_backend()?;
    let id1 = malo_os::boot_grants::compute_id("ssh_exec", "dev", "uptime");
    let id2 = malo_os::boot_grants::compute_id("vault_exec", "gh", "git status");
    malo_os::boot_grants::record_batch(
        &backend.paths,
        &[
            (id1.clone(), "ssh_exec", "dev", "dev [dev] · uptime"),
            (id2, "vault_exec", "gh", "git status"),
        ],
    )?;

    assert_eq!(
        backend.revoke_boot_grant(&id1),
        "Accord de session révoqué."
    );
    assert_eq!(
        backend.revoke_boot_grant(&id1),
        "Accord de session déjà retiré."
    );

    let audit_raw = std::fs::read_to_string(&backend.paths.audit_file)?;
    let entries: Vec<_> = audit_raw
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(malo_core::audit::deserialize_entry_jsonl)
        .collect::<Result<_, _>>()?;
    assert!(entries.iter().any(|e| {
        e.action == "ssh_grant_revoke" && e.detail == "accord jusqu'au redémarrage révoqué"
    }));

    assert_eq!(
        backend.clear_boot_grants(),
        "1 accord(s) de session révoqué(s)."
    );
    assert_eq!(
        backend.clear_boot_grants(),
        "0 accord(s) de session révoqué(s)."
    );
    assert!(backend.boot_grants.is_empty());
    Ok(())
}

#[test]
fn save_and_remove_secret_lifecycle_and_readonly_guard() -> TestResult {
    let (_dir, mut backend) = make_backend()?;
    let val = Zeroizing::new("synthetic-placeholder-value-12345".to_owned());

    // Out-of-range kind_idx falls back to ApiKey (0); blank env_var derives default name.
    let (msg, ok) = backend.save_secret("  api-demo  ", 99, "   ", "  desc demo  ", &val);
    assert!(ok);
    assert!(msg.starts_with("Secret 'api-demo' chiffré et enregistré (keyed:"));
    assert!(msg.ends_with(")."));

    let snap = backend.snapshot();
    assert_eq!(snap.vault_count, 1);
    let s = snap.secrets.first().ok_or("missing saved secret")?;
    assert_eq!(s.name, "api-demo");
    assert_eq!(s.kind_index, 0);
    assert_eq!(s.env_var, "API_DEMO");
    assert_eq!(s.description, "desc demo");

    let (bad_msg, bad_ok) = backend.save_secret("../bad", 1, "MY_TOK", "", &val);
    assert!(!bad_ok);
    assert!(bad_msg.starts_with("Refus coffre : "));

    assert_eq!(
        backend.remove_secret("missing-secret"),
        "Secret introuvable."
    );
    assert_eq!(
        backend.remove_secret(" api-demo "),
        "Secret 'api-demo' retiré du coffre."
    );
    assert_eq!(backend.snapshot().vault_count, 0);

    backend.vault_load_error = Some("corrupted".to_owned());
    let (ro_save_msg, ro_save_ok) = backend.save_secret("x-demo", 0, "X_DEMO", "", &val);
    assert!(!ro_save_ok);
    assert_eq!(
        ro_save_msg,
        "Refus coffre : coffre à secrets : coffre en lecture seule (corrupted)"
    );
    assert_eq!(
        backend.remove_secret("x-demo"),
        "Coffre en lecture seule : corrupted"
    );
    Ok(())
}

#[test]
fn preview_apply_init_and_run_check_contract() -> TestResult {
    let (_dir, mut backend) = make_backend()?;
    let repo = tempfile::tempdir()?;
    std::fs::write(
        repo.path().join("Cargo.toml"),
        "[package]\nname = \"demo\"\nversion = \"0.1.0\"\n",
    )?;
    let repo_str = path_str(repo.path())?;

    let (prev_msg, prev_code) = backend.preview_init(repo_str, false);
    assert_eq!(prev_code, 0);
    assert!(prev_msg.starts_with("Dry-run : 1 stack(s), "));
    assert!(prev_msg.contains("AGENTS.md"));
    assert!(prev_msg.contains(".malo/manifest.sha256"));
    assert!(!repo.path().join("AGENTS.md").exists());

    let missing = repo.path().join("does-not-exist");
    let missing_str = path_str(&missing)?;
    let (err_prev, err_code) = backend.preview_init(missing_str, false);
    assert_eq!(err_code, 2);
    assert!(err_prev.starts_with("Erreur prévisualisation : "));

    let (apply_msg, apply_code) = backend.apply_init(repo_str, false);
    assert_eq!(apply_code, 0);
    assert!(apply_msg.ends_with(" fichier(s) synchronisé(s) et scellé(s)."));
    assert!(repo.path().join("AGENTS.md").is_file());
    assert!(repo.path().join(".malo/manifest.sha256").is_file());
    assert!(!repo.path().join(".git/hooks/pre-commit").exists());

    let (chk_msg, chk_code, findings) = backend.run_check(repo_str);
    assert_eq!(chk_code, 0);
    assert!(findings.is_empty());
    assert!(chk_msg.contains("manifeste = oui, 0 alerte(s)."));

    std::fs::write(repo.path().join("AGENTS.md"), "tampered\n")?;
    let (chk_msg2, chk_code2, findings2) = backend.run_check(repo_str);
    assert_eq!(chk_code2, 1);
    assert!(!findings2.is_empty());
    assert!(!chk_msg2.contains("0 alerte(s)."));

    let (chk_err, chk_err_code, chk_err_rows) = backend.run_check(missing_str);
    assert_eq!(chk_err_code, 2);
    assert!(chk_err.starts_with("Erreur check : "));
    assert!(chk_err_rows.is_empty());
    Ok(())
}

#[test]
fn export_audit_csv_unknown_fmt_fallback_and_tampered_chain() -> TestResult {
    let (_dir, mut backend) = make_backend()?;
    assert_eq!(backend.toggle_notify(false), "Mode fenêtre directe activé.");

    let (csv_msg, csv_err) = backend.export_audit("csv");
    assert!(!csv_err);
    assert!(csv_msg.contains("chaîne vérifiée"));
    assert!(csv_msg.ends_with(".csv"));
    let csv_path = csv_msg
        .rsplit_once(" : ")
        .map(|(_, p)| p)
        .ok_or("missing csv export path")?;
    let csv_body = std::fs::read_to_string(csv_path)?;
    assert_eq!(
        csv_body.lines().next(),
        Some("seq,timestamp,category,action,decision,target,actor,risk,detail,prev_hash,entry_hash")
    );

    let (json_msg, json_err) = backend.export_audit("unknown_fmt");
    assert!(!json_err);
    assert!(json_msg.ends_with(".json"));
    let json_path = json_msg
        .rsplit_once(" : ")
        .map(|(_, p)| p)
        .ok_or("missing json export path")?;
    let parsed: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(json_path)?)?;
    assert!(parsed.as_array().is_some_and(|a| !a.is_empty()));

    // Forensic export still succeeds even when the on-disk audit chain is corrupted.
    std::fs::write(&backend.paths.audit_file, "corrupted\n")?;
    let (bad_msg, bad_err) = backend.export_audit("json");
    assert!(!bad_err);
    assert!(bad_msg.contains("ATTENTION : chaîne invalide"));
    assert!(bad_msg.ends_with(".json"));
    Ok(())
}

#[test]
fn level_preview_apply_and_n3_guards() -> TestResult {
    let (_dir, mut backend) = make_backend()?;
    assert_eq!(backend.preview_level(0), "");
    assert_eq!(backend.preview_level(4), "");

    let p2 = backend.preview_level(2);
    assert!(p2.starts_with("Niveau 1 (Portable) → Niveau 2 (Renforcé)"));
    assert!(p2.contains("• "));
    assert!(p2.contains("! "));

    let p3 = backend.preview_level(3);
    assert!(p3.contains("▸ "));
    assert!(!p3.contains('`'));

    assert_eq!(backend.apply_level(0), "Niveau invalide.");
    assert_eq!(backend.apply_level(1), "Déjà au Niveau 1 (Portable).");
    assert_eq!(
        backend.apply_level(3),
        "Niveau 3 requiert élévation manuelle : exécutez `malo level script`."
    );
    assert_eq!(backend.apply_level(2), "Niveau 2 (Renforcé) activé.");
    assert_eq!(backend.config.security_level, SecurityLevel::Hardened);
    assert_eq!(backend.apply_level(2), "Déjà au Niveau 2 (Renforcé).");
    assert_eq!(backend.apply_level(1), "Niveau 1 (Portable) activé.");

    backend.config.security_level = SecurityLevel::SystemShield;
    assert_eq!(
        backend.apply_level(3),
        "Niveau 3 requiert élévation manuelle : exécutez `malo level script`."
    );
    assert_eq!(
        backend.apply_level(2),
        "Rétrogradation depuis N3 refusée dans l'UI : voir docs/INSTALL_LEVEL3.md."
    );
    assert_eq!(
        backend.apply_level(1),
        "Rétrogradation depuis N3 refusée dans l'UI : voir docs/INSTALL_LEVEL3.md."
    );
    Ok(())
}

#[test]
fn settings_toggles_timeout_cooldown_and_sudo_secret_preserve_opt_in_policies() -> TestResult {
    let (_dir, mut backend) = make_backend()?;

    assert_eq!(
        backend.save_timeout("abc"),
        "Timeout invalide : entier entre 5 et 300."
    );
    assert!(backend.save_timeout("4").starts_with("Refus : "));
    assert_eq!(backend.config.guard.timeout_seconds, 120);
    assert!(backend.save_timeout("301").starts_with("Refus : "));
    assert_eq!(backend.config.guard.timeout_seconds, 120);
    assert_eq!(backend.save_timeout(" 45 "), "Timeout mis à jour : 45 s.");
    assert_eq!(backend.config.guard.timeout_seconds, 45);

    assert_eq!(backend.toggle_notify(false), "Mode fenêtre directe activé.");
    assert!(!backend.config.guard.notify_before_popup);
    assert_eq!(
        backend.toggle_notify(true),
        "Notification système activée avant fenêtre."
    );
    assert!(backend.config.guard.notify_before_popup);

    assert_eq!(
        backend.toggle_prod(true),
        "SSH PROD activé sur capsule critique (0 TTL)."
    );
    assert!(backend.config.ssh.allow_prod_approved);
    assert_eq!(backend.toggle_prod(false), "SSH PROD rebloqué par défaut.");
    assert!(!backend.config.ssh.allow_prod_approved);

    assert_eq!(
        backend.set_dev_grant_cooldown(14),
        "Délai accords dev invalide : entre 15 et 300 s."
    );
    assert_eq!(
        backend.set_dev_grant_cooldown(301),
        "Délai accords dev invalide : entre 15 et 300 s."
    );
    assert_eq!(
        backend.set_dev_grant_cooldown(15),
        "Délai des accords SSH dev mis à jour : 15 s min."
    );
    assert_eq!(backend.config.ssh.dev_grant_cooldown_seconds, 15);
    assert_eq!(
        backend.set_dev_grant_cooldown(300),
        "Délai des accords SSH dev mis à jour : 300 s min."
    );
    assert_eq!(backend.config.ssh.dev_grant_cooldown_seconds, 300);

    assert_eq!(
        backend.toggle_raw(true),
        "SSH avancé activé sur capsule critique."
    );
    assert!(backend.config.ssh.allow_raw_approved);
    assert_eq!(backend.toggle_raw(false), "Filtre strict rétabli.");
    assert!(!backend.config.ssh.allow_raw_approved);

    assert_eq!(
        backend.toggle_sudo(true),
        "sudo local activé sur capsule critique (0 TTL)."
    );
    assert!(backend.config.sudo.allow_sudo_approved);
    assert_eq!(backend.toggle_sudo(false), "sudo local désactivé.");
    assert!(!backend.config.sudo.allow_sudo_approved);

    assert!(backend.save_sudo_secret("../bad").starts_with("Nom invalide : "));
    assert_eq!(
        backend.save_sudo_secret("  sudo-pass  "),
        "Secret coffre sudo configuré : 'sudo-pass'."
    );
    assert_eq!(
        backend.config.sudo.password_secret.as_deref(),
        Some("sudo-pass")
    );
    assert_eq!(backend.save_sudo_secret("   "), "Secret coffre sudo effacé.");
    assert_eq!(backend.config.sudo.password_secret, None);
    Ok(())
}

#[test]
fn save_config_failure_rolls_back_apply_level_and_settings_in_memory() -> TestResult {
    let (_dir, mut backend) = make_backend()?;
    backend.config_load_error = Some("syntaxe invalide".to_owned());

    assert!(backend.apply_level(2).starts_with("Erreur : "));
    assert_eq!(backend.config.security_level, SecurityLevel::Portable);

    assert!(backend.save_timeout("30").starts_with("Refus : "));
    assert_eq!(backend.config.guard.timeout_seconds, 120);

    assert!(backend.toggle_notify(false).starts_with("Refus : "));
    assert!(backend.config.guard.notify_before_popup);

    assert!(backend.toggle_prod(true).starts_with("Refus : "));
    assert!(!backend.config.ssh.allow_prod_approved);

    assert!(backend.set_dev_grant_cooldown(30).starts_with("Refus : "));
    assert_eq!(backend.config.ssh.dev_grant_cooldown_seconds, 60);

    assert!(backend.toggle_raw(true).starts_with("Refus : "));
    assert!(!backend.config.ssh.allow_raw_approved);

    assert!(backend.toggle_sudo(true).starts_with("Refus : "));
    assert!(!backend.config.sudo.allow_sudo_approved);

    assert!(backend.save_sudo_secret("sudo-pass").starts_with("Refus : "));
    assert_eq!(backend.config.sudo.password_secret, None);
    Ok(())
}
