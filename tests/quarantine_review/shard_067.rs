use malo_os::{AppPaths, current_platform_info};
use malo_ui::backend::MaloBackend;
use zeroize::Zeroizing;

use crate::common::TestResult;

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

/// QUARANTINE: crates/malo-ui/src/backend.rs:1558 | export_audit ignores append_audit_entry errors even when the chain was healthy beforehand | Should export_audit emit an ALERTE audit warning when recording audit_export fails on a previously healthy audit log?
#[test]
#[ignore = "QUARANTINE_PREPROD: export_audit silently discards audit_export write errors"]
fn export_audit_silent_audit_write_failure() -> TestResult {
    let (_dir, mut backend) = make_backend()?;
    #[cfg(unix)]
    {
        let lock_path = backend.paths.state_dir.join(".audit.lock");
        if std::fs::symlink_metadata(&lock_path).is_ok() {
            std::fs::remove_file(&lock_path)?;
        }
        std::os::unix::fs::symlink(backend.paths.state_dir.join("missing"), &lock_path)?;
        let (msg, is_err) = backend.export_audit("json");
        assert!(!is_err);
        assert!(msg.contains("ALERTE audit"));
    }
    #[cfg(not(unix))]
    {
        let _ = &mut backend;
    }
    Ok(())
}

/// QUARANTINE: crates/malo-ui/src/backend.rs:1544 | export_audit names files with 1-second epoch granularity so two same-second exports overwrite each other | Should export_audit disambiguate filenames when called multiple times within the same second?
#[test]
#[ignore = "QUARANTINE_PREPROD: same-second export_audit calls share one filename and overwrite"]
fn export_audit_same_second_collision() -> TestResult {
    let (_dir, mut backend) = make_backend()?;
    let (m1, e1) = backend.export_audit("json");
    let (m2, e2) = backend.export_audit("json");
    assert!(!e1 && !e2);
    let p1 = m1.rsplit_once(" : ").map(|(_, p)| p);
    let p2 = m2.rsplit_once(" : ").map(|(_, p)| p);
    assert_ne!(p1, p2);
    Ok(())
}

/// QUARANTINE: crates/malo-ui/src/backend.rs:1539 | export_audit silently falls back to json for any fmt other than exact lowercase "csv" | Should export_audit reject unrecognized format strings instead of silently exporting JSON?
#[test]
#[ignore = "QUARANTINE_PREPROD: export_audit fallback for unknown format strings"]
fn export_audit_unknown_format_validation() -> TestResult {
    let (_dir, mut backend) = make_backend()?;
    let (_msg, is_err) = backend.export_audit("xml");
    assert!(is_err);
    Ok(())
}

/// QUARANTINE: crates/malo-ui/src/backend.rs:1354 | save_secret, remove_secret, revoke_grant, revoke_boot_grant, clear_boot_grants, and apply_init persist changes even when audit logging fails at Level 2/3 | Should Level 2/3 roll back vault/init writes on audit failure while allowing revocations to proceed?
#[test]
#[ignore = "QUARANTINE_PREPROD: audit failure rollback policy at Level 2/3 outside save_config"]
fn level2_save_secret_audit_failure_rollback_policy() -> TestResult {
    let (_dir, mut backend) = make_backend()?;
    assert_eq!(backend.apply_level(2), "Niveau 2 (Renforcé) activé.");
    #[cfg(unix)]
    {
        let lock_path = backend.paths.state_dir.join(".audit.lock");
        if std::fs::symlink_metadata(&lock_path).is_ok() {
            std::fs::remove_file(&lock_path)?;
        }
        std::os::unix::fs::symlink(backend.paths.state_dir.join("missing"), &lock_path)?;
        let val = Zeroizing::new("synthetic-placeholder-value-12345".to_owned());
        let (_msg, ok) = backend.save_secret("api-demo", 0, "API_DEMO", "demo", &val);
        assert!(!ok);
    }
    #[cfg(not(unix))]
    {
        let _ = Zeroizing::new(String::new());
    }
    Ok(())
}

/// QUARANTINE: crates/malo-ui/src/backend.rs:1335 | save_secret creates vault.key before validating name, env_var, and value | Should save_secret validate secret inputs before creating vault.key on disk?
#[test]
#[ignore = "QUARANTINE_PREPROD: save_secret creates vault.key before validating inputs"]
fn save_secret_creates_vault_key_before_validation() -> TestResult {
    let (_dir, mut backend) = make_backend()?;
    let val = Zeroizing::new("synthetic-placeholder-value-12345".to_owned());
    let (_msg, ok) = backend.save_secret("", 0, "", "", &val);
    assert!(!ok);
    assert!(!backend.paths.vault_key_file.exists());
    Ok(())
}

/// QUARANTINE: crates/malo-ui/src/backend.rs:1786 | save_sudo_secret allows clearing or naming a missing vault secret even when allow_sudo_approved is enabled | Should save_sudo_secret verify vault existence or disallow clearing while sudo is enabled?
#[test]
#[ignore = "QUARANTINE_PREPROD: save_sudo_secret does not require existing vault entry when sudo enabled"]
fn save_sudo_secret_missing_entry_when_enabled() -> TestResult {
    let (_dir, mut backend) = make_backend()?;
    let _ = backend.toggle_sudo(true);
    let msg = backend.save_sudo_secret("nonexistent-sudo-secret");
    assert!(msg.starts_with("Refus") || msg.starts_with("Nom invalide"));
    Ok(())
}

/// QUARANTINE: crates/malo-ui/src/backend.rs:1273 | revoke_boot_grant emits audit action "ssh_grant_revoke" even for non-SSH boot grant categories | Should revoke_boot_grant emit a distinct audit action such as "boot_grant_revoke"?
#[test]
#[ignore = "QUARANTINE_PREPROD: audit action naming for non-SSH boot grants"]
fn revoke_boot_grant_audit_action_naming() -> TestResult {
    let (_dir, mut backend) = make_backend()?;
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    {
        let id = malo_os::boot_grants::compute_id("vault_exec", "gh", "git status");
        malo_os::boot_grants::record_batch(
            &backend.paths,
            &[(id.clone(), "vault_exec", "gh", "git status")],
        )?;
        let _ = backend.revoke_boot_grant(&id);
        let raw = std::fs::read_to_string(&backend.paths.audit_file)?;
        assert!(raw.contains("\"boot_grant_revoke\""));
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        let _ = &mut backend;
    }
    Ok(())
}
