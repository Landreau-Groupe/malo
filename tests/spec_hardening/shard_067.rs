#[cfg(unix)]
use malo_os::{AppPaths, current_platform_info};
#[cfg(unix)]
use malo_ui::backend::MaloBackend;

#[cfg(unix)]
use crate::common::TestResult;

#[cfg(unix)]
fn make_backend() -> Result<(tempfile::TempDir, MaloBackend), Box<dyn std::error::Error>> {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir()?;
    let root = dir.path().canonicalize()?;
    let cfg_dir = root.join("cfg");
    let state_dir = root.join("state");
    std::fs::create_dir_all(&cfg_dir)?;
    std::fs::create_dir_all(&state_dir)?;
    std::fs::set_permissions(&cfg_dir, std::fs::Permissions::from_mode(0o700))?;
    std::fs::set_permissions(&state_dir, std::fs::Permissions::from_mode(0o700))?;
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

#[cfg(unix)]
fn plant_audit_lock_symlink(backend: &MaloBackend) -> TestResult {
    let lock_path = backend.paths.state_dir.join(".audit.lock");
    if std::fs::symlink_metadata(&lock_path).is_ok() {
        std::fs::remove_file(&lock_path)?;
    }
    std::os::unix::fs::symlink(backend.paths.state_dir.join("missing-target"), &lock_path)?;
    Ok(())
}

/// HARDENING-ID: shard_067-H01 | RISK: IO | TARGET: crates/malo-ui/src/backend.rs:1315 clear_boot_grants
#[test]
#[cfg(unix)]
fn audit_write_failure_in_clear_boot_grants_keeps_alert_mode() -> TestResult {
    let (_dir, mut backend) = make_backend()?;
    plant_audit_lock_symlink(&backend)?;

    let msg = backend.clear_boot_grants();
    assert!(msg.contains("ALERTE audit"), "unexpected msg: {msg}");
    let snap = backend.snapshot();
    assert!(!backend.audit_ok, "audit_ok was overwritten back to true");
    assert!(snap.alert_mode, "alert_mode cleared despite audit write failure");
    assert!(!snap.audit_status_detail.contains("Chaîne vérifiée"));
    Ok(())
}

/// HARDENING-ID: shard_067-H01 | RISK: IO | TARGET: crates/malo-ui/src/backend.rs:1486 apply_init
#[test]
#[cfg(unix)]
fn audit_write_failure_in_apply_init_keeps_alert_mode() -> TestResult {
    let (_dir, mut backend) = make_backend()?;
    let repo = tempfile::tempdir()?;
    std::fs::write(
        repo.path().join("Cargo.toml"),
        "[package]\nname = \"demo\"\nversion = \"0.1.0\"\n",
    )?;
    plant_audit_lock_symlink(&backend)?;

    let (msg, code) = backend.apply_init(crate::common::path_str(repo.path())?, false);
    assert_eq!(code, 1);
    assert!(msg.contains("ALERTE audit"), "unexpected msg: {msg}");
    let snap = backend.snapshot();
    assert!(!backend.audit_ok, "audit_ok was overwritten back to true");
    assert!(snap.alert_mode, "alert_mode cleared despite audit write failure");
    assert!(!snap.audit_status_detail.contains("Chaîne vérifiée"));
    Ok(())
}

/// HARDENING-ID: shard_067-H01 | RISK: IO | TARGET: crates/malo-ui/src/backend.rs:1261 revoke_grant
#[test]
#[cfg(unix)]
fn audit_write_failure_in_revoke_grant_keeps_alert_mode() -> TestResult {
    use malo_core::ssh::{SshFilterOutcome, evaluate_ssh_request};
    use zeroize::Zeroizing;

    let (_dir, mut backend) = make_backend()?;
    let empty = Zeroizing::new(String::new());
    let (_, ok) = backend.add_ssh_host("dev", 0, "alice", "dev.example.test", "22", "", &empty);
    assert!(ok);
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
    malo_os::ssh_grants::remember_with_cooldown(&backend.paths, &key, 60)?;

    plant_audit_lock_symlink(&backend)?;
    let msg = backend.revoke_grant(&id);
    assert!(msg.contains("ALERTE audit"), "unexpected msg: {msg}");
    let snap = backend.snapshot();
    assert!(!backend.audit_ok, "audit_ok was overwritten back to true");
    assert!(snap.alert_mode, "alert_mode cleared despite audit write failure");
    assert!(!snap.audit_status_detail.contains("Chaîne vérifiée"));
    Ok(())
}

/// HARDENING-ID: shard_067-H01 | RISK: IO | TARGET: crates/malo-ui/src/backend.rs:1287 revoke_boot_grant
#[test]
#[cfg(all(unix, any(target_os = "linux", target_os = "macos")))]
fn audit_write_failure_in_revoke_boot_grant_keeps_alert_mode() -> TestResult {
    let (_dir, mut backend) = make_backend()?;
    let id = malo_os::boot_grants::compute_id("ssh_exec", "dev", "uptime");
    malo_os::boot_grants::record_batch(
        &backend.paths,
        &[(id.clone(), "ssh_exec", "dev", "dev [dev] · uptime")],
    )?;

    plant_audit_lock_symlink(&backend)?;
    let msg = backend.revoke_boot_grant(&id);
    assert!(msg.contains("ALERTE audit"), "unexpected msg: {msg}");
    let snap = backend.snapshot();
    assert!(!backend.audit_ok, "audit_ok was overwritten back to true");
    assert!(snap.alert_mode, "alert_mode cleared despite audit write failure");
    assert!(!snap.audit_status_detail.contains("Chaîne vérifiée"));
    Ok(())
}

/// HARDENING-ID: shard_067-H02 | RISK: IO | TARGET: crates/malo-ui/src/backend.rs:1378 save_secret
#[test]
#[cfg(unix)]
fn audit_write_failure_in_save_secret_updates_status_detail() -> TestResult {
    use zeroize::Zeroizing;

    let (_dir, mut backend) = make_backend()?;
    plant_audit_lock_symlink(&backend)?;
    let val = Zeroizing::new("synthetic-placeholder-value-12345".to_owned());

    let (msg, ok) = backend.save_secret("api-demo", 0, "API_DEMO", "demo", &val);
    assert!(ok);
    assert!(msg.contains("ALERTE audit"), "unexpected msg: {msg}");
    assert!(!backend.audit_ok);
    assert!(
        !backend.audit_status_detail.contains("Chaîne vérifiée"),
        "stale audit_status_detail after save_secret audit failure: {}",
        backend.audit_status_detail
    );
    Ok(())
}

/// HARDENING-ID: shard_067-H02 | RISK: IO | TARGET: crates/malo-ui/src/backend.rs:1422 remove_secret
#[test]
#[cfg(unix)]
fn audit_write_failure_in_remove_secret_updates_status_detail() -> TestResult {
    use zeroize::Zeroizing;

    let (_dir, mut backend) = make_backend()?;
    let val = Zeroizing::new("synthetic-placeholder-value-12345".to_owned());
    let (_, ok) = backend.save_secret("api-demo", 0, "API_DEMO", "demo", &val);
    assert!(ok);

    plant_audit_lock_symlink(&backend)?;
    let msg = backend.remove_secret("api-demo");
    assert!(msg.contains("ALERTE audit"), "unexpected msg: {msg}");
    assert!(!backend.audit_ok);
    assert!(
        !backend.audit_status_detail.contains("Chaîne vérifiée"),
        "stale audit_status_detail after remove_secret audit failure: {}",
        backend.audit_status_detail
    );
    Ok(())
}
