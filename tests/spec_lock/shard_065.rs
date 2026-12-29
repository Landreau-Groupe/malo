use std::path::Path;

use malo_core::audit::{
    AuditCategory, AuditDecision, AuditEventInput, AuditRisk, GENESIS_HASH,
};
use malo_core::config::{Environment, MaloConfig};
use malo_core::error::MaloError;
use malo_core::levels::SecurityLevel;
use malo_core::paths::OsPathFlavor;
use malo_os::fs_safe::append_audit_entry;
use malo_os::{AppPaths, PlatformInfo};
use malo_ui::backend::{
    MAX_DISPLAY_AUDIT_ROWS, MAX_RECENT_OVERVIEW_ROWS, MaloBackend, ToastKind, index_to_env,
    safe_err, toast_kind_for,
};

use crate::common::TestResult;

fn linux_platform(is_wsl2: bool) -> PlatformInfo {
    PlatformInfo {
        os_name: "Linux",
        is_wsl2,
        flavor: OsPathFlavor::Linux,
        is_elevated: Some(false),
        has_gui_session: false,
    }
}

fn make_private_dir(path: &Path) -> TestResult {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(path)?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))?;
    }
    #[cfg(not(unix))]
    {
        std::fs::create_dir_all(path)?;
    }
    Ok(())
}

fn paths_under(root: &Path) -> TestResult<AppPaths> {
    let cfg_dir = root.join("cfg");
    let state_dir = root.join("state");
    make_private_dir(&cfg_dir)?;
    make_private_dir(&state_dir)?;
    Ok(AppPaths {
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
    })
}

fn sample_audit_input<'a>(detail: &'a str) -> AuditEventInput<'a> {
    AuditEventInput {
        category: AuditCategory::Ssh,
        action: "ssh_exec",
        decision: AuditDecision::Allow,
        target: "dev",
        actor: "cli",
        risk: AuditRisk::Low,
        detail,
    }
}

#[test]
fn display_row_constants_and_index_to_env_mapping() {
    assert_eq!(MAX_DISPLAY_AUDIT_ROWS, 100);
    assert_eq!(MAX_RECENT_OVERVIEW_ROWS, 12);

    assert_eq!(index_to_env(0), Environment::Dev);
    assert_eq!(index_to_env(1), Environment::Staging);
    assert_eq!(index_to_env(2), Environment::Prod);
    assert_eq!(index_to_env(3), Environment::Dev);
    assert_eq!(index_to_env(usize::MAX), Environment::Dev);
}

#[test]
fn toast_kind_for_precedence_and_french_labels() {
    assert_eq!(toast_kind_for("Erreur : échec"), ToastKind::Error);
    assert_eq!(toast_kind_for("Échec écriture"), ToastKind::Error);
    assert_eq!(toast_kind_for("Lecture impossible : x"), ToastKind::Error);
    assert_eq!(toast_kind_for("ALTÉRATION DÉTECTÉE"), ToastKind::Error);
    assert_eq!(toast_kind_for("Erreur (annulé)"), ToastKind::Error);
    assert_eq!(toast_kind_for("Nom invalide"), ToastKind::Error);
    assert_eq!(toast_kind_for("ALERTE : config"), ToastKind::Error);
    assert_eq!(toast_kind_for("Refus : interdit"), ToastKind::Error);
    assert_eq!(toast_kind_for("REFUS : interdit"), ToastKind::Error);

    assert_eq!(
        toast_kind_for("Paramètre PROD — ALERTE audit"),
        ToastKind::Warning
    );
    assert_eq!(
        toast_kind_for("Chaîne vérifiée — ALERTE test"),
        ToastKind::Warning
    );

    assert_eq!(
        toast_kind_for("Secret enregistré — Erreur audit"),
        ToastKind::Error
    );
    assert_eq!(toast_kind_for("Secret enregistré."), ToastKind::Success);
    assert_eq!(toast_kind_for("Hôte SSH retiré."), ToastKind::Success);
    assert_eq!(toast_kind_for("Règle retirée."), ToastKind::Success);
    assert_eq!(toast_kind_for("Timeout mis à jour : 60 s."), ToastKind::Success);
    assert_eq!(
        toast_kind_for("Chaîne vérifiée (1 entrée(s))"),
        ToastKind::Success
    );
    assert_eq!(toast_kind_for("Accord déjà retiré."), ToastKind::Success);

    assert_eq!(toast_kind_for("Déjà au Niveau 1 (Portable)."), ToastKind::Info);
    assert_eq!(toast_kind_for(""), ToastKind::Info);
    assert_eq!(toast_kind_for("refusé"), ToastKind::Info);
}

#[test]
fn safe_err_strips_ansi_and_bidi_controls() {
    let err = MaloError::Config("bad\u{001B}[31mred\u{001B}[0m\u{202E}txt\nnext".to_owned());
    let cleaned = safe_err(&err);
    assert!(!cleaned.contains('\u{001B}'));
    assert!(!cleaned.contains('\u{202E}'));
    assert!(!cleaned.contains('\n'));
    assert!(cleaned.contains("badredtxt next"));
}

#[test]
fn load_missing_files_defaults_cleanly_and_formats_platform_summary() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path().canonicalize()?;
    let paths = paths_under(&root)?;

    let backend = MaloBackend::load(&paths, &linux_platform(false));
    assert!(backend.config_load_error.is_none());
    assert!(backend.vault_load_error.is_none());
    assert!(backend.initial_alert.is_none());
    assert!(backend.audit_ok);
    assert!(!backend.is_synthetic);
    assert!(backend.dev_grants.is_empty());
    assert!(backend.boot_grants.is_empty());
    assert!(backend.grant_error.is_empty());
    assert_eq!(
        backend.audit_status_detail,
        format!("Chaîne vérifiée (0 entrée(s), tête {})", &GENESIS_HASH[..12])
    );

    let snap = backend.snapshot();
    assert!(!snap.alert_mode);
    assert_eq!(snap.audit_status_label, "Chaîne vérifiée");
    assert!(snap.portable);
    assert_eq!(
        snap.platform_summary,
        format!("Linux · {}", paths.config_dir.display())
    );

    let wsl_backend = MaloBackend::load(&paths, &linux_platform(true));
    assert_eq!(
        wsl_backend.snapshot().platform_summary,
        format!("Linux (WSL2) · {}", paths.config_dir.display())
    );
    Ok(())
}

#[test]
fn load_invalid_config_and_vault_enter_read_only_alert_mode() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path().canonicalize()?;
    let paths = paths_under(&root)?;

    std::fs::write(&paths.config_file, "not = [valid toml")?;
    let cfg_bad = MaloBackend::load(&paths, &linux_platform(false));
    assert!(cfg_bad.config_load_error.is_some());
    assert!(cfg_bad.vault_load_error.is_none());
    let cfg_alert = cfg_bad
        .initial_alert
        .as_deref()
        .ok_or("missing config initial_alert")?;
    assert!(cfg_alert.starts_with("ALERTE : malo.toml invalide (lecture seule) : "));
    assert_eq!(toast_kind_for(cfg_alert), ToastKind::Error);
    assert!(cfg_bad.snapshot().alert_mode);

    std::fs::write(&paths.vault_file, "{bad json")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&paths.vault_file, std::fs::Permissions::from_mode(0o600))?;
    }
    let both_bad = MaloBackend::load(&paths, &linux_platform(false));
    assert!(both_bad.config_load_error.is_some());
    assert!(both_bad.vault_load_error.is_some());
    let both_alert = both_bad
        .initial_alert
        .as_deref()
        .ok_or("missing combined initial_alert")?;
    assert!(both_alert.starts_with("ALERTE : malo.toml ("));
    assert!(both_alert.contains(") et coffre ("));
    assert!(both_alert.ends_with(") invalides — lecture seule"));

    let valid_toml = MaloConfig::default().to_toml_string()?;
    std::fs::write(&paths.config_file, valid_toml)?;
    let vault_bad = MaloBackend::load(&paths, &linux_platform(false));
    assert!(vault_bad.config_load_error.is_none());
    assert!(vault_bad.vault_load_error.is_some());
    let vault_alert = vault_bad
        .initial_alert
        .as_deref()
        .ok_or("missing vault initial_alert")?;
    assert!(vault_alert.starts_with("ALERTE : coffre invalide (lecture seule) : "));
    Ok(())
}

#[cfg(unix)]
#[test]
fn load_rejects_symlink_and_non_regular_config_and_wide_vault_perms() -> TestResult {
    use std::os::unix::fs::PermissionsExt;

    let tmp = tempfile::tempdir()?;
    let root = tmp.path().canonicalize()?;

    // Symlink malo.toml
    let p_sym = paths_under(&root.join("sym"))?;
    let real_cfg = root.join("sym_target.toml");
    std::fs::write(&real_cfg, MaloConfig::default().to_toml_string()?)?;
    std::os::unix::fs::symlink(&real_cfg, &p_sym.config_file)?;
    let b_sym = MaloBackend::load(&p_sym, &linux_platform(false));
    assert!(b_sym.config_load_error.is_some());
    assert!(b_sym.snapshot().alert_mode);

    // Directory at malo.toml
    let p_dir = paths_under(&root.join("dir"))?;
    std::fs::create_dir(&p_dir.config_file)?;
    let b_dir = MaloBackend::load(&p_dir, &linux_platform(false));
    assert!(
        b_dir
            .config_load_error
            .as_deref()
            .is_some_and(|m| m.contains("malo.toml n'est pas un fichier régulier"))
    );

    // World-readable vault.enc.json (0644) must fail strict 0600 check
    let p_perm = paths_under(&root.join("perm"))?;
    std::fs::write(
        &p_perm.vault_file,
        malo_core::vault::VaultFile::default().to_json_string()?,
    )?;
    std::fs::set_permissions(&p_perm.vault_file, std::fs::Permissions::from_mode(0o644))?;
    let b_perm = MaloBackend::load(&p_perm, &linux_platform(false));
    assert!(b_perm.vault_load_error.is_some());
    assert!(b_perm.snapshot().alert_mode);
    Ok(())
}

#[test]
fn load_and_reload_audit_cache_verify_valid_and_tampered_chains() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path().canonicalize()?;
    let paths = paths_under(&root)?;

    let e1 = append_audit_entry(
        &paths.audit_file,
        &paths.audit_anchor_file,
        &sample_audit_input("routine"),
    )?;
    let ok_backend = MaloBackend::load(&paths, &linux_platform(false));
    assert!(ok_backend.audit_ok);
    assert!(ok_backend.initial_alert.is_none());
    assert_eq!(
        ok_backend.audit_status_detail,
        format!("Chaîne vérifiée (1 entrée(s), tête {})", &e1.entry_hash[..12])
    );
    let ok_snap = ok_backend.snapshot();
    assert!(!ok_snap.alert_mode);
    assert_eq!(ok_snap.recent_audit.len(), 1);
    assert_eq!(ok_snap.recent_audit[0].seq, "1");
    assert_eq!(ok_snap.recent_audit[0].category, "SSH");
    assert_eq!(ok_snap.recent_audit[0].decision, "Autorisé");
    assert_eq!(ok_snap.recent_audit[0].risk, "Faible");

    // Mutate detail without updating entry_hash (preserves 0600 permissions and valid JSON).
    let raw = std::fs::read_to_string(&paths.audit_file)?;
    assert!(raw.contains("routine"));
    std::fs::write(&paths.audit_file, raw.replace("routine", "tamperd"))?;

    let bad_backend = MaloBackend::load(&paths, &linux_platform(false));
    assert!(!bad_backend.audit_ok);
    assert!(bad_backend.initial_alert.is_none());
    assert!(
        bad_backend
            .audit_status_detail
            .starts_with("ALTÉRATION DÉTECTÉE : ")
    );
    let bad_snap = bad_backend.snapshot();
    assert!(bad_snap.alert_mode);
    assert_eq!(bad_snap.audit_status_label, "Altération détectée");
    assert_eq!(bad_snap.recent_audit.len(), 1);
    Ok(())
}

#[test]
fn synthetic_demo_populates_expected_state_and_skips_grant_refresh() {
    let mut demo = MaloBackend::synthetic_demo();
    assert!(demo.is_synthetic);
    assert_eq!(demo.config.security_level, SecurityLevel::Hardened);
    assert!(demo.config_load_error.is_none());
    assert!(demo.vault_load_error.is_none());
    assert!(demo.initial_alert.is_none());
    assert!(demo.audit_ok);
    assert_eq!(demo.audit_status_detail, "Chaîne vérifiée (174 entrées)");
    assert_eq!(demo.dev_grants.len(), 1);
    assert_eq!(demo.dev_grants[0].alias, "dev");
    assert_eq!(demo.dev_grants[0].label, "mariadb (lecture)");
    assert_eq!(demo.dev_grants[0].short_id, "a8f19c4b02de");
    assert_eq!(demo.dev_grants[0].id.len(), 64);
    assert!(demo.boot_grants.is_empty());

    let snap = demo.snapshot();
    assert!(!snap.alert_mode);
    assert!(snap.portable);
    assert_eq!(snap.rules_count, 20);
    assert_eq!(snap.hosts_count, 3);
    assert_eq!(snap.vault_count, 3);
    assert_eq!(snap.recent_audit.len(), 3);
    assert_eq!(snap.audit_rows.len(), 3);

    demo.refresh_grants();
    assert_eq!(demo.dev_grants.len(), 1);
    assert!(demo.grant_error.is_empty());
}
