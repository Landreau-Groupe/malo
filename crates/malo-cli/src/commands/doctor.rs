use malo_core::sanitize::strip_unsafe_display_chars;
use malo_os::KillswitchStatus;
use malo_os::fs_safe::verify_audit_files;

use crate::context::{AppContext, EXIT_ALERT, EXIT_OK};

#[allow(
    clippy::print_stdout,
    reason = "sortie CLI déterministe de `malo doctor`"
)]
pub fn run_doctor(ctx: &AppContext) -> i32 {
    let mut warnings = 0_usize;
    let platform = malo_os::current_platform_info();
    let fanotify = malo_os::probe_fanotify_support();
    let daemon_probe = malo_ipc::probe_daemon(&ctx.paths.socket_file);

    println!("malo doctor — diagnostic déterministe");
    println!(
        "  [OK] Plateforme : {}{}",
        platform.os_name,
        if platform.is_wsl2 { " (WSL2)" } else { "" }
    );
    println!(
        "  [OK] Élévation : {}",
        match platform.is_elevated {
            Some(true) => "privilégié (root/Admin)",
            Some(false) => "espace utilisateur",
            None => "indéterminée sur cette plateforme",
        }
    );
    println!(
        "  [OK] Stockage : {} · niveau {} ({})",
        if ctx.paths.portable {
            "portable (dossier exécutable)"
        } else if ctx.config_override.is_some() {
            "config explicite (--config)"
        } else {
            "standard OS"
        },
        ctx.config.security_level.as_u8(),
        ctx.config.security_level.label_fr()
    );
    println!(
        "  [{}] Session graphique : {}",
        if platform.has_gui_session {
            "OK"
        } else {
            "INFO"
        },
        if platform.has_gui_session {
            "détectée"
        } else {
            "absente (pop-ups en refus fail-closed)"
        }
    );
    if platform.has_gui_session {
        match malo_os::check_gui_runtime_prereqs() {
            Ok(()) => {
                #[cfg(target_os = "linux")]
                let mode = match malo_os::linux::detect_linux_gui_backend() {
                    Ok(malo_os::linux::LinuxGuiBackend::WaylandFallback) => {
                        "Wayland natif opaque (WSLg / sans dépendance libxkbcommon-x11)"
                    }
                    _ => "bibliothèques système disponibles",
                };
                #[cfg(not(target_os = "linux"))]
                let mode = "bibliothèques système disponibles";
                println!("  [OK] Prérequis runtime GUI : {mode}");
            }
            Err(err) => println!(
                "  [INFO] Prérequis runtime GUI : {}",
                strip_unsafe_display_chars(&err.to_string())
            ),
        }
    }
    println!(
        "  [{}] Support fanotify : {} — {}",
        if fanotify.supported { "OK" } else { "INFO" },
        if fanotify.supported { "oui" } else { "non" },
        strip_unsafe_display_chars(&fanotify.detail)
    );
    let (daemon_tag, daemon_txt) = match daemon_probe {
        malo_ipc::DaemonProbe::Running => ("OK", "actif (0 port TCP)"),
        malo_ipc::DaemonProbe::Inaccessible => {
            ("INFO", "inaccessible (socket réservé à root en Niveau 3)")
        }
        malo_ipc::DaemonProbe::Stopped => ("INFO", "arrêté"),
    };
    println!("  [{daemon_tag}] Démon IPC local : {daemon_txt}");

    let sys_shield = malo_ipc::inspect_system_shield();
    println!(
        "  [{}] Bouclier système (Niveau 3, au-dessus de 1/2) : [{}] {}",
        if sys_shield.kind == malo_ipc::SystemShieldStatusKind::Invalid {
            "ALERTE"
        } else {
            "INFO"
        },
        sys_shield.kind.badge_fr(),
        strip_unsafe_display_chars(&sys_shield.summary)
    );
    warnings = warnings.saturating_add(check_killswitch_and_audit(ctx));
    warnings = warnings.saturating_add(check_config_and_cwd_permissions(ctx));
    warnings = warnings.saturating_add(check_vault_health(ctx));

    println!("Diagnostic terminé : {warnings} alerte(s).");
    if warnings == 0 { EXIT_OK } else { EXIT_ALERT }
}

#[allow(
    clippy::print_stdout,
    reason = "sortie CLI déterministe de `malo doctor`"
)]
fn check_killswitch_and_audit(ctx: &AppContext) -> usize {
    let mut warnings = 0_usize;
    match malo_os::check_killswitch_level3() {
        KillswitchStatus::Inactive => println!("  [OK] Kill-switch Niveau 3 : inactif"),
        KillswitchStatus::Restricted { path, reason } => println!(
            "  [INFO] Kill-switch Niveau 3 ({}) : {}",
            strip_unsafe_display_chars(&path),
            strip_unsafe_display_chars(&reason)
        ),
        KillswitchStatus::Active { path } => {
            warnings = warnings.saturating_add(1);
            println!(
                "  [ALERTE] Kill-switch Niveau 3 ACTIF : {}",
                strip_unsafe_display_chars(&path)
            );
        }
        KillswitchStatus::TamperedOrInvalid { path, reason } => {
            warnings = warnings.saturating_add(1);
            println!(
                "  [ALERTE] Kill-switch Niveau 3 suspect ({}) : {}",
                strip_unsafe_display_chars(&path),
                strip_unsafe_display_chars(&reason)
            );
        }
    }

    match verify_audit_files(
        &ctx.paths.audit_file,
        &ctx.paths.audit_state_file,
        &ctx.paths.audit_anchor_file,
    ) {
        Ok(audit) if audit.ok => {
            let cfg_exists = std::fs::symlink_metadata(&ctx.paths.config_file).is_ok();
            let audit_exists = std::fs::symlink_metadata(&ctx.paths.audit_file).is_ok();
            if cfg_exists
                && !audit_exists
                && ctx.config.security_level != malo_core::levels::SecurityLevel::Portable
            {
                warnings = warnings.saturating_add(1);
                println!(
                    "  [ALERTE] Journal d'audit absent alors que le niveau {} est actif ({})",
                    ctx.config.security_level.as_u8(),
                    crate::context::safe_disp(&ctx.paths.audit_file)
                );
            } else {
                println!(
                    "  [OK] Journal d'audit (segment actif) : chaîne vérifiée ({} entrée(s))",
                    audit.entries_checked
                );
            }
        }
        Ok(audit) => {
            warnings = warnings.saturating_add(1);
            let line_suffix = audit
                .error_line
                .map_or_else(String::new, |n| format!(" (ligne {n})"));
            println!(
                "  [ALERTE] Journal d'audit ALTÉRÉ{} sur {} : {}",
                line_suffix,
                crate::context::safe_disp(&ctx.paths.audit_file),
                strip_unsafe_display_chars(audit.reason.as_deref().unwrap_or("inconnue"))
            );
        }
        Err(malo_core::error::MaloError::Io { source, .. })
            if source.kind() == std::io::ErrorKind::PermissionDenied
                && ctx.config.security_level == malo_core::levels::SecurityLevel::SystemShield =>
        {
            println!(
                "  [INFO] Journal d'audit système ({}) : accès réservé à root (Niveau 3)",
                crate::context::safe_disp(&ctx.paths.audit_file)
            );
        }
        Err(err) => {
            warnings = warnings.saturating_add(1);
            println!(
                "  [ALERTE] Journal d'audit illisible ou invalide : {}",
                strip_unsafe_display_chars(&err.to_string())
            );
        }
    }
    warnings
}

#[cfg(unix)]
#[allow(
    clippy::print_stdout,
    reason = "sortie CLI déterministe de `malo doctor`"
)]
fn check_config_and_cwd_permissions(ctx: &AppContext) -> usize {
    use crate::context::safe_disp;
    use malo_core::levels::SecurityLevel;
    use std::os::unix::fs::MetadataExt;

    let mut warnings = 0_usize;
    if let Ok(meta) = std::fs::symlink_metadata(&ctx.paths.config_dir) {
        if meta.file_type().is_symlink() {
            warnings = warnings.saturating_add(1);
            println!(
                "  [ALERTE] Dossier de config est un lien symbolique : {}",
                safe_disp(&ctx.paths.config_dir)
            );
        } else {
            let mask = if ctx.config.security_level == SecurityLevel::SystemShield {
                0o022
            } else {
                0o077
            };
            if meta.mode() & mask != 0 {
                warnings = warnings.saturating_add(1);
                println!(
                    "  [ALERTE] Permissions trop larges sur {} (mode {:o})",
                    safe_disp(&ctx.paths.config_dir),
                    meta.mode() & 0o777
                );
            }
        }
    }

    // Verify strict 0700 on state_dir and 0600 + nlink==1 on existing audit files.
    if ctx.paths.state_dir != ctx.paths.config_dir
        && let Ok(meta) = std::fs::symlink_metadata(&ctx.paths.state_dir)
    {
        if meta.file_type().is_symlink() {
            warnings = warnings.saturating_add(1);
            println!(
                "  [ALERTE] Dossier d'état est un lien symbolique : {}",
                safe_disp(&ctx.paths.state_dir)
            );
        } else if meta.mode() & 0o077 != 0 {
            warnings = warnings.saturating_add(1);
            println!(
                "  [ALERTE] Permissions trop larges sur {} (mode {:o}, attendu 700) — exécutez `chmod 700`",
                safe_disp(&ctx.paths.state_dir),
                meta.mode() & 0o777
            );
        }
    }
    for audit_f in [
        &ctx.paths.audit_file,
        &ctx.paths.audit_state_file,
        &ctx.paths.audit_anchor_file,
    ] {
        if let Ok(meta) = std::fs::symlink_metadata(audit_f) {
            if meta.file_type().is_symlink() {
                warnings = warnings.saturating_add(1);
                println!(
                    "  [ALERTE] Fichier d'audit est un lien symbolique : {}",
                    safe_disp(audit_f)
                );
            } else if meta.nlink() != 1 || (meta.mode() & 0o077 != 0) {
                warnings = warnings.saturating_add(1);
                println!(
                    "  [ALERTE] Permissions/liens trop larges sur {} (mode {:o}, nlink={}) — exécutez `chmod 600`",
                    safe_disp(audit_f),
                    meta.mode() & 0o777,
                    meta.nlink()
                );
            }
        }
    }

    // Metadata-only check for obviously exposed plaintext key filenames in CWD (never reads content!).
    if let Ok(cwd) = std::env::current_dir() {
        for suspect in [".env", "site_config.json", "id_rsa", "id_ed25519"] {
            let p = cwd.join(suspect);
            if let Ok(meta) = std::fs::symlink_metadata(&p) {
                if meta.file_type().is_symlink() {
                    warnings = warnings.saturating_add(1);
                    println!(
                        "  [ALERTE] Fichier sensible '{}' est un lien symbolique",
                        strip_unsafe_display_chars(suspect)
                    );
                } else if meta.file_type().is_file() {
                    let mode = meta.mode() & 0o777;
                    if mode & 0o077 != 0 {
                        warnings = warnings.saturating_add(1);
                        println!(
                            "  [ALERTE] Fichier sensible '{}' lisible/modifiable hors propriétaire (mode {:o})",
                            strip_unsafe_display_chars(suspect),
                            mode
                        );
                    }
                }
            }
        }
    }
    warnings
}

#[cfg(not(unix))]
#[allow(
    clippy::print_stdout,
    reason = "sortie CLI déterministe de `malo doctor` sur Windows"
)]
fn check_config_and_cwd_permissions(ctx: &AppContext) -> usize {
    use crate::context::safe_disp;
    let mut warnings = 0_usize;
    if let Ok(meta) = std::fs::symlink_metadata(&ctx.paths.config_dir)
        && meta.file_type().is_symlink()
    {
        warnings = warnings.saturating_add(1);
        println!(
            "  [ALERTE] Dossier de config est un lien/reparse point : {}",
            safe_disp(&ctx.paths.config_dir)
        );
    }
    if let Ok(cwd) = std::env::current_dir() {
        for suspect in [".env", "site_config.json", "id_rsa", "id_ed25519"] {
            let p = cwd.join(suspect);
            if let Ok(meta) = std::fs::symlink_metadata(&p)
                && meta.file_type().is_symlink()
            {
                warnings = warnings.saturating_add(1);
                println!(
                    "  [ALERTE] Fichier sensible '{}' est un lien symbolique",
                    strip_unsafe_display_chars(suspect)
                );
            }
        }
    }
    warnings
}

#[allow(
    clippy::print_stdout,
    reason = "sortie CLI déterministe de `malo doctor`"
)]
fn check_vault_health(ctx: &AppContext) -> usize {
    let mut warnings = 0_usize;
    let key_meta = std::fs::symlink_metadata(&ctx.paths.vault_key_file);
    let vault_meta = std::fs::symlink_metadata(&ctx.paths.vault_file);
    if matches!(&key_meta, Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied)
        || matches!(&vault_meta, Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied)
    {
        println!(
            "  [INFO] Coffre à secrets ({}) : accès réservé à root (Niveau 3 actif)",
            crate::context::safe_disp(&ctx.paths.vault_file)
        );
        return 0;
    }
    let key_exists = key_meta.is_ok();
    let vault_exists = vault_meta.is_ok();
    if !key_exists && !vault_exists {
        println!("  [INFO] Coffre à secrets : non initialisé (0 secret)");
        return 0;
    }

    if vault_exists && !key_exists {
        warnings = warnings.saturating_add(1);
        println!("  [ALERTE] Coffre à secrets présent sans fichier vault.key");
    } else if key_exists {
        if let Err(err) =
            malo_os::vault_fs::validate_existing_vault_key_strict(&ctx.paths.vault_key_file)
        {
            warnings = warnings.saturating_add(1);
            println!(
                "  [ALERTE] Clé du coffre invalide : {}",
                strip_unsafe_display_chars(&err.to_string())
            );
        } else {
            println!("  [OK] Clé du coffre (vault.key) : 0600, nlink=1, format 256 bits valide");
        }
    }

    if vault_exists {
        match malo_os::vault_fs::load_vault_strict(&ctx.paths.vault_file) {
            Ok(vault) => println!(
                "  [OK] Coffre à secrets : intègre ({} identifiant(s) chiffré(s) ChaCha20-Poly1305)",
                vault.entries.len()
            ),
            Err(err) => {
                warnings = warnings.saturating_add(1);
                println!(
                    "  [ALERTE] Coffre à secrets corrompu ou invalide : {}",
                    strip_unsafe_display_chars(&err.to_string())
                );
            }
        }
    }
    warnings
}
