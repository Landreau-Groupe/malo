use malo_core::config::{Environment, MaloConfig, SshHost};
use malo_core::levels::SecurityLevel;
use malo_os::AppPaths;
use malo_os::fs_safe::write_atomic_nofollow;
use malo_os::vault_fs::{load_or_create_vault_key, load_vault_strict};
use malo_ui::backend::MaloBackend;
use tempfile::TempDir;
use zeroize::Zeroizing;

use crate::common::TestResult;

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

/// HARDENING-ID: shard_066-H01 | RISK: IO | TARGET: crates/malo-ui/src/backend.rs:1134 update_ssh_host
#[test]
fn shard_066_h01_update_ssh_host_preserves_description() -> TestResult {
    let (_dir, paths, _backend) = make_temp_backend()?;
    let mut cfg = MaloConfig::default();
    cfg.ssh.hosts.push(SshHost::simple(
        "bastion".to_owned(),
        Environment::Dev,
        "ops@bastion.example.test".to_owned(),
    ));
    let mut app = SshHost::simple(
        "dev".to_owned(),
        Environment::Dev,
        "alice@dev.example.test".to_owned(),
    );
    app.tags = vec!["web".to_owned()];
    app.jump_host = Some("bastion".to_owned());
    app.description = "Serveur API atelier".to_owned();
    cfg.ssh.hosts.push(app);
    write_atomic_nofollow(&paths.config_file, &cfg.to_toml_string()?, false)?;

    let mut backend = MaloBackend::load(&paths, &malo_os::current_platform_info());
    assert!(backend.config_load_error.is_none());

    let empty = Zeroizing::new(String::new());
    let (msg, ok) = backend.update_ssh_host(
        1,
        "dev",
        0,
        "bob",
        "dev2.example.test",
        "2222",
        "",
        &empty,
        false,
    );
    assert!(ok, "{msg}");

    let h1 = backend.config.ssh.hosts.get(1).ok_or("missing host 1")?;
    assert_eq!(h1.tags, vec!["web".to_owned()]);
    assert_eq!(h1.jump_host.as_deref(), Some("bastion"));
    assert_eq!(
        h1.description, "Serveur API atelier",
        "update_ssh_host silently wiped SshHost::description"
    );
    Ok(())
}

/// HARDENING-ID: shard_066-H02 | RISK: IO | TARGET: crates/malo-ui/src/backend.rs:1015 add_ssh_host
#[test]
fn shard_066_h02a_add_ssh_host_does_not_mutate_vault_when_config_readonly() -> TestResult {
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
    write_atomic_nofollow(&paths.config_file, "not = [valid", false)?;

    let mut backend = MaloBackend::load(&paths, &malo_os::current_platform_info());
    assert!(backend.config_load_error.is_some());

    let pass = Zeroizing::new(format!("{}{}", "SynthPass", "!12345"));
    let (msg, ok) =
        backend.add_ssh_host("dev-ro", 0, "alice", "dev.example.test", "22", "", &pass);
    assert!(!ok, "expected refusal on read-only config, got: {msg}");
    assert!(backend.config.ssh.hosts.is_empty());
    assert!(
        backend.vault.find("ssh-dev-ro").is_none(),
        "add_ssh_host leaked ssh-dev-ro into in-memory vault despite refusing config save"
    );
    assert!(
        !paths.vault_key_file.exists(),
        "add_ssh_host created vault.key despite read-only config"
    );
    assert!(
        load_vault_strict(&paths.vault_file)?
            .find("ssh-dev-ro")
            .is_none(),
        "add_ssh_host persisted orphaned ssh-dev-ro in vault.enc.json despite refusing config save"
    );
    Ok(())
}

/// HARDENING-ID: shard_066-H02 | RISK: IO | TARGET: crates/malo-ui/src/backend.rs:1015 add_ssh_host
#[test]
fn shard_066_h02b_add_ssh_host_rolls_back_vault_on_n2_audit_failure() -> TestResult {
    let (_dir, paths, mut backend) = make_temp_backend()?;
    let _ = backend.apply_level(2);
    assert_eq!(backend.config.security_level, SecurityLevel::Hardened);

    // Replace audit.jsonl with a directory so mandatory N2 audit append fails deterministically.
    std::fs::remove_file(&paths.audit_file)?;
    std::fs::create_dir(&paths.audit_file)?;

    let pass = Zeroizing::new(format!("{}{}", "SynthPassN2", "!5678"));
    let (msg, ok) =
        backend.add_ssh_host("dev-n2", 0, "alice", "dev.example.test", "22", "", &pass);
    assert!(!ok, "expected N2 audit failure refusal, got: {msg}");
    assert!(backend.config.ssh.hosts.is_empty());
    assert!(
        backend.vault.find("ssh-dev-n2").is_none(),
        "add_ssh_host left orphaned ssh-dev-n2 in memory after N2 rollback"
    );
    assert!(
        load_vault_strict(&paths.vault_file)?
            .find("ssh-dev-n2")
            .is_none(),
        "add_ssh_host left orphaned ssh-dev-n2 in vault.enc.json after N2 rollback"
    );
    Ok(())
}

/// HARDENING-ID: shard_066-H03 | RISK: IO | TARGET: crates/malo-ui/src/backend.rs:1152 update_ssh_host
#[test]
fn shard_066_h03_update_ssh_host_rolls_back_vault_on_n2_audit_failure() -> TestResult {
    let (_dir, paths, mut backend) = make_temp_backend()?;
    let _ = backend.apply_level(2);
    assert_eq!(backend.config.security_level, SecurityLevel::Hardened);

    let old_pass = Zeroizing::new(format!("{}{}", "SynthOldPass", "!1111"));
    let new_pass = Zeroizing::new(format!("{}{}", "SynthNewPass", "!9999"));
    let (add_msg, add_ok) =
        backend.add_ssh_host("dev", 0, "alice", "dev.example.test", "22", "", &old_pass);
    assert!(add_ok, "{add_msg}");

    // Force mandatory N2 audit append failure so save_config rolls back malo.toml.
    std::fs::remove_file(&paths.audit_file)?;
    std::fs::create_dir(&paths.audit_file)?;

    let (upd_msg, upd_ok) = backend.update_ssh_host(
        0,
        "dev",
        0,
        "bob",
        "other.example.test",
        "2222",
        "",
        &new_pass,
        false,
    );
    assert!(!upd_ok, "expected N2 audit failure refusal, got: {upd_msg}");
    assert_eq!(
        backend.config.ssh.hosts.first().map(|h| h.target.as_str()),
        Some("alice@dev.example.test")
    );

    let key = load_or_create_vault_key(&paths.vault_key_file)?;
    let disk_vault = load_vault_strict(&paths.vault_file)?;
    assert_eq!(
        disk_vault.get_decrypted(&key, "ssh-dev")?.as_str(),
        old_pass.as_str(),
        "update_ssh_host overwrote vault.enc.json secret even though the host edit was rolled back"
    );
    assert_eq!(
        backend.vault.get_decrypted(&key, "ssh-dev")?.as_str(),
        old_pass.as_str(),
        "update_ssh_host overwrote in-memory vault secret even though the host edit was rolled back"
    );
    Ok(())
}
