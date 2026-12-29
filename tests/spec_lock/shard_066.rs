use malo_core::config::{Environment, MaloConfig, SshHost};
use malo_core::levels::SecurityLevel;
use malo_os::AppPaths;
use malo_os::fs_safe::write_atomic_nofollow;
use malo_os::vault_fs::{load_or_create_vault_key, load_vault_strict};
use malo_ui::backend::MaloBackend;
use tempfile::TempDir;
use zeroize::Zeroizing;

use crate::common::{TestResult, path_str};

fn make_temp_backend() -> Result<(TempDir, AppPaths, MaloBackend), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let cfg_dir = dir.path().join("cfg");
    let state_dir = dir.path().join("state");
    std::fs::create_dir_all(&cfg_dir)?;
    std::fs::create_dir_all(&state_dir)?;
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
    let backend = MaloBackend::load(&paths, &malo_os::current_platform_info());
    Ok((dir, paths, backend))
}

#[test]
fn snapshot_counts_filtering_and_audit_views() {
    let mut backend = MaloBackend::synthetic_demo();

    let snap = backend.snapshot();
    assert_eq!(snap.security_level, 2);
    assert!(snap.portable);
    assert!(snap.audit_ok);
    assert_eq!(snap.audit_status_label, "Chaîne vérifiée");
    assert!(!snap.alert_mode);
    assert_eq!(snap.rules_count, 20);
    assert_eq!(snap.hosts_count, 3);
    assert_eq!(snap.vault_count, 3);

    let recent_seqs: Vec<&str> = snap.recent_audit.iter().map(|a| a.seq.as_str()).collect();
    assert_eq!(recent_seqs, vec!["174", "173", "172"]);

    backend.guard_search = "site_config.json".to_owned();
    backend.ssh_search = "prod".to_owned();
    backend.vault_search = "GH_TOKEN".to_owned();
    backend.audit_filter = "guard".to_owned();
    backend.audit_search = "Refus".to_owned();

    let filtered = backend.snapshot();
    assert_eq!(filtered.rules_count, 20);
    assert_eq!(filtered.rules.len(), 1);
    assert_eq!(filtered.rules[0].kind, "glob");
    assert!(filtered.rules[0].strict);

    assert_eq!(filtered.hosts_count, 3);
    assert_eq!(filtered.hosts.len(), 1);
    assert_eq!(filtered.hosts[0].alias, "prod-api");
    assert_eq!(filtered.hosts[0].environment, "prod");

    assert_eq!(filtered.vault_count, 3);
    assert_eq!(filtered.secrets.len(), 1);
    assert_eq!(filtered.secrets[0].name, "github-token");
    assert_eq!(filtered.secrets[0].kind_index, 1);

    // `recent_audit` stays unfiltered while `audit_rows` applies category and text filters.
    assert_eq!(filtered.recent_audit.len(), 3);
    assert_eq!(filtered.audit_rows.len(), 1);
    assert_eq!(filtered.audit_rows[0].seq, "173");
    assert_eq!(filtered.audit_rows[0].category, "Fichiers");
    assert_eq!(filtered.audit_rows[0].decision, "Refus");
    assert_eq!(filtered.audit_rows[0].risk, "Élevé");
}

#[test]
fn snapshot_sanitizes_rule_labels_and_formats_host_auth_and_jump() -> TestResult {
    let (_dir, _paths, mut backend) = make_temp_backend()?;
    let empty = Zeroizing::new(String::new());
    let pwd = Zeroizing::new(format!("{}{}", "SynthLockPass", "!234"));

    let (_, ok_dir) = backend.add_guard_rule(
        path_str(&_dir.path().join("archives"))?,
        "Doc\u{001B}[31m\u{202E}X",
        false,
        false,
    );
    assert!(ok_dir);

    assert!(
        backend
            .add_ssh_host("h-agent", 0, "ops", "10.0.0.1", "22", "", &empty)
            .1
    );
    assert!(
        backend
            .add_ssh_host(
                "h-key",
                0,
                "ops",
                "10.0.0.2",
                "2222",
                "/home/demo/.ssh/id_ed25519",
                &empty,
            )
            .1
    );
    assert!(
        backend
            .add_ssh_host("h-pwd", 1, "ops", "10.0.0.3", "22", "", &pwd)
            .1
    );
    assert!(
        backend
            .add_ssh_host(
                "h-both",
                2,
                "ops",
                "10.0.0.4",
                "2200",
                "/home/demo/.ssh/id_prod",
                &pwd,
            )
            .1
    );
    if let Some(h) = backend.config.ssh.hosts.get_mut(0) {
        h.jump_host = Some("h-key".to_owned());
    }

    let snap = backend.snapshot();
    assert_eq!(snap.rules[0].kind, "dossier");
    assert_eq!(snap.rules[0].label, "DocX");
    assert!(!snap.rules[0].strict);

    assert_eq!(snap.hosts[0].auth_label, "agent SSH");
    assert_eq!(snap.hosts[0].target, "ops@10.0.0.1 · via -J h-key");
    assert_eq!(snap.hosts[1].auth_label, "clé");
    assert_eq!(snap.hosts[1].user, "ops");
    assert_eq!(snap.hosts[1].addr, "10.0.0.2");
    assert_eq!(snap.hosts[1].port, "2222");
    assert_eq!(snap.hosts[1].identity_file, "/home/demo/.ssh/id_ed25519");
    assert!(!snap.hosts[1].has_password);

    assert_eq!(snap.hosts[2].auth_label, "mdp coffre");
    assert_eq!(snap.hosts[2].environment, "staging");
    assert!(snap.hosts[2].has_password);

    assert_eq!(snap.hosts[3].auth_label, "clé + mdp");
    assert_eq!(snap.hosts[3].environment, "prod");
    assert!(snap.hosts[3].has_password);
    Ok(())
}

#[test]
fn guard_rule_crud_validation_and_test_guard_rule_outcomes() -> TestResult {
    let (dir, _paths, mut backend) = make_temp_backend()?;
    let protected_dir = dir.path().join("coffre-test");
    let protected_str = path_str(&protected_dir)?;

    let (msg, ok) = backend.add_guard_rule("**/*.secret", "Secrets", true, true);
    assert!(ok, "{msg}");
    assert_eq!(msg, "Règle enregistrée.");

    let (dup_msg, dup_ok) = backend.add_guard_rule("  **/*.secret  ", "Dup", true, true);
    assert!(!dup_ok);
    assert_eq!(dup_msg, "Règle déjà présente : '**/*.secret'.");

    let initial_globs = backend.config.guard.protected_files.len();
    let (bad_glob_msg, bad_glob_ok) = backend.add_guard_rule("[unclosed", "Bad", true, true);
    assert!(!bad_glob_ok);
    assert!(bad_glob_msg.starts_with("Refus : "));
    assert_eq!(backend.config.guard.protected_files.len(), initial_globs);

    let (bad_dir_msg, bad_dir_ok) = backend.add_guard_rule("/", "Root", false, true);
    assert!(!bad_dir_ok);
    assert!(bad_dir_msg.starts_with("Refus : "));
    assert!(backend.config.guard.protected_dirs.is_empty());

    let (_, dir_ok) = backend.add_guard_rule(protected_str, "Coffre Test", false, true);
    assert!(dir_ok);

    let (rel_msg, rel_code) = backend.test_guard_rule("relative/file.txt", false);
    assert_eq!(rel_code, 2);
    assert!(rel_msg.starts_with("REFUS : "));

    let doc_path = protected_dir.join("doc.txt");
    let (read_msg, read_code) = backend.test_guard_rule(path_str(&doc_path)?, false);
    assert_eq!(read_code, 1);
    assert!(read_msg.starts_with("Accès direct bloqué (strict)"));
    assert!(read_msg.contains("Coffre Test"));
    assert!(read_msg.contains("Lecture unique : malo guard request"));

    let (write_msg, write_code) = backend.test_guard_rule(path_str(&doc_path)?, true);
    assert_eq!(write_code, 1);
    assert!(write_msg.contains("Aucune demande d’écriture possible."));

    let reserved_path = dir.path().join(".ssh").join("id_ed25519");
    let (res_msg, res_code) = backend.test_guard_rule(path_str(&reserved_path)?, false);
    assert_eq!(res_code, 1);
    assert!(res_msg.contains("Cible coffre/clé réservée — utiliser malo vault request."));

    let plain_path = dir.path().join("notes").join("readme.txt");
    let (allow_msg, allow_code) = backend.test_guard_rule(path_str(&plain_path)?, false);
    assert_eq!(allow_code, 0);
    assert!(allow_msg.starts_with("AUTORISÉ : "));

    assert_eq!(backend.remove_guard_rule("autre", 0), "Règle introuvable.");
    assert_eq!(
        backend.remove_guard_rule("dossier", 99),
        "Règle introuvable."
    );
    assert_eq!(
        backend.remove_guard_rule("dossier", 0),
        "Règle dossier retirée."
    );
    let last_glob = backend.config.guard.protected_files.len() - 1;
    assert_eq!(
        backend.remove_guard_rule("glob", last_glob),
        "Règle glob retirée."
    );
    Ok(())
}

#[test]
fn save_config_is_readonly_when_config_load_failed() -> TestResult {
    let dir = tempfile::tempdir()?;
    let cfg_dir = dir.path().join("cfg");
    let state_dir = dir.path().join("state");
    std::fs::create_dir_all(&cfg_dir)?;
    std::fs::create_dir_all(&state_dir)?;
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
    write_atomic_nofollow(&paths.config_file, "broken = [toml", false)?;

    let mut backend = MaloBackend::load(&paths, &malo_os::current_platform_info());
    assert!(backend.config_load_error.is_some());
    assert!(backend.snapshot().alert_mode);

    let initial_globs = backend.config.guard.protected_files.len();
    let (add_msg, add_ok) = backend.add_guard_rule("**/*.bak", "Backups", true, true);
    assert!(!add_ok);
    assert!(add_msg.contains("lecture seule"), "{add_msg}");
    assert_eq!(backend.config.guard.protected_files.len(), initial_globs);

    let rm_msg = backend.remove_guard_rule("glob", 0);
    assert!(rm_msg.contains("annulé"), "{rm_msg}");
    assert_eq!(backend.config.guard.protected_files.len(), initial_globs);
    assert_eq!(std::fs::read_to_string(&paths.config_file)?, "broken = [toml");
    Ok(())
}

#[test]
fn save_config_warns_in_level1_and_rolls_back_in_level2_on_audit_failure() -> TestResult {
    // Level 1 (Portable): config write succeeds with ALERTE warning.
    let (_d1, p1, mut b1) = make_temp_backend()?;
    assert_eq!(b1.config.security_level, SecurityLevel::Portable);
    if p1.audit_file.exists() {
        std::fs::remove_file(&p1.audit_file)?;
    }
    std::fs::create_dir(&p1.audit_file)?;

    let (w_msg, w_ok) = b1.add_guard_rule("**/*.lvl1", "L1", true, true);
    assert!(w_ok, "{w_msg}");
    assert!(w_msg.starts_with("Règle enregistrée — ALERTE "), "{w_msg}");
    assert!(!b1.audit_ok);
    assert!(std::fs::read_to_string(&p1.config_file)?.contains("**/*.lvl1"));

    // Level 2 (Hardened): audit write failure rolls back both config file and in-memory state.
    let (_d2, p2, mut b2) = make_temp_backend()?;
    let _ = b2.apply_level(2);
    assert_eq!(b2.config.security_level, SecurityLevel::Hardened);
    let before_toml = std::fs::read_to_string(&p2.config_file)?;
    let before_globs = b2.config.guard.protected_files.len();

    std::fs::remove_file(&p2.audit_file)?;
    std::fs::create_dir(&p2.audit_file)?;

    let (e_msg, e_ok) = b2.add_guard_rule("**/*.lvl2", "L2", true, true);
    assert!(!e_ok);
    assert!(e_msg.contains("config restaurée"), "{e_msg}");
    assert!(!b2.audit_ok);
    assert_eq!(b2.config.guard.protected_files.len(), before_globs);
    assert_eq!(std::fs::read_to_string(&p2.config_file)?, before_toml);
    Ok(())
}

#[test]
fn ssh_host_crud_update_and_simulate_blocked_outcomes() -> TestResult {
    let (_dir, paths, mut backend) = make_temp_backend()?;
    let empty = Zeroizing::new(String::new());
    let pwd = Zeroizing::new(format!("{}{}", "SynthSshPass", "!987"));

    let (msg, ok) = backend.add_ssh_host("dev", 0, "alice", "dev.example.test", "22", "", &pwd);
    assert!(ok, "{msg}");
    assert_eq!(msg, "Hôte SSH enregistré.");
    assert!(backend.vault.find("ssh-dev").is_some());

    let key = load_or_create_vault_key(&paths.vault_key_file)?;
    let disk_vault = load_vault_strict(&paths.vault_file)?;
    assert_eq!(
        disk_vault.get_decrypted(&key, "ssh-dev")?.as_str(),
        pwd.as_str()
    );

    let (dup_msg, dup_ok) =
        backend.add_ssh_host("dev", 0, "bob", "other.example.test", "22", "", &empty);
    assert!(!dup_ok);
    assert!(dup_msg.starts_with("Refus : "));

    let (nf_msg, nf_ok) =
        backend.update_ssh_host(99, "x", 0, "a", "b.example.test", "22", "", &empty, false);
    assert!(!nf_ok);
    assert_eq!(nf_msg, "Hôte introuvable.");
    assert_eq!(backend.remove_ssh_host(99), "Hôte introuvable.");

    let (upd_msg, upd_ok) = backend.update_ssh_host(
        0,
        "dev-edit",
        1,
        "carol",
        "10.0.0.42",
        "2222",
        "",
        &empty,
        true,
    );
    assert!(upd_ok, "{upd_msg}");
    assert_eq!(upd_msg, "Hôte 'dev-edit' mis à jour.");
    let h0 = backend.config.ssh.hosts.first().ok_or("missing host 0")?;
    assert_eq!(h0.alias, "dev-edit");
    assert_eq!(h0.environment, Environment::Staging);
    assert_eq!(h0.target, "carol@10.0.0.42:2222");
    assert!(h0.password_secret.is_none());

    assert!(
        backend
            .add_ssh_host("prod-api", 2, "ops", "prod.example.test", "22", "", &empty)
            .1
    );
    let (unk_msg, unk_blocked) = backend.simulate_ssh("missing", "uptime");
    assert!(unk_blocked);
    assert!(unk_msg.starts_with("BLOQUÉ : "));
    let (prod_msg, prod_blocked) = backend.simulate_ssh("prod-api", "uptime");
    assert!(prod_blocked);
    assert!(prod_msg.starts_with("BLOQUÉ : "));

    assert_eq!(backend.remove_ssh_host(0), "Hôte SSH retiré.");
    assert_eq!(backend.config.ssh.hosts.len(), 1);
    assert_eq!(backend.config.ssh.hosts[0].alias, "prod-api");
    Ok(())
}

#[test]
fn update_ssh_host_preserves_tags_and_jump_host() -> TestResult {
    let (_dir, paths, _backend) = make_temp_backend()?;
    let mut cfg = MaloConfig::default();
    cfg.ssh.hosts.push(SshHost::simple(
        "bastion".to_owned(),
        Environment::Dev,
        "ops@bastion.example.test".to_owned(),
    ));
    let mut target_host = SshHost::simple(
        "app".to_owned(),
        Environment::Dev,
        "alice@app.example.test".to_owned(),
    );
    target_host.tags = vec!["web".to_owned()];
    target_host.jump_host = Some("bastion".to_owned());
    cfg.ssh.hosts.push(target_host);
    write_atomic_nofollow(&paths.config_file, &cfg.to_toml_string()?, false)?;

    let mut reloaded = MaloBackend::load(&paths, &malo_os::current_platform_info());
    let empty = Zeroizing::new(String::new());
    let (_, ok) = reloaded.update_ssh_host(
        1,
        "app",
        0,
        "bob",
        "app2.example.test",
        "2222",
        "",
        &empty,
        false,
    );
    assert!(ok);
    let h1 = reloaded.config.ssh.hosts.get(1).ok_or("missing host 1")?;
    assert_eq!(h1.tags, vec!["web".to_owned()]);
    assert_eq!(h1.jump_host.as_deref(), Some("bastion"));
    Ok(())
}
