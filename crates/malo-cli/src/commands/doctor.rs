use malo_core::error::Result;
use malo_core::sanitize::strip_unsafe_display_chars;
use malo_os::KillswitchStatus;
use malo_os::fs_safe::verify_audit_files;

use crate::context::{AppContext, EXIT_ALERT, EXIT_OK};

#[allow(
    clippy::print_stdout,
    reason = "sortie CLI déterministe de `malo doctor`"
)]
pub fn run_doctor(ctx: &AppContext) -> Result<i32> {
    let mut warnings = 0_usize;
    let platform = malo_os::current_platform_info();
    let fanotify = malo_os::probe_fanotify_support();
    let ks = malo_os::check_killswitch_level3();
    let daemon_up = malo_ipc::ping_daemon(&ctx.paths.socket_file);
    let audit = verify_audit_files(
        &ctx.paths.audit_file,
        &ctx.paths.audit_state_file,
        &ctx.paths.audit_anchor_file,
    )?;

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
        "  [OK] Mode : {} · niveau {} ({})",
        if ctx.paths.portable {
            "portable"
        } else {
            "installé OS"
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
    println!(
        "  [{}] Support fanotify : {} — {}",
        if fanotify.supported { "OK" } else { "INFO" },
        if fanotify.supported { "oui" } else { "non" },
        strip_unsafe_display_chars(&fanotify.detail)
    );
    println!(
        "  [{}] Démon IPC local : {}",
        if daemon_up { "OK" } else { "INFO" },
        if daemon_up {
            "actif (0 port TCP)"
        } else {
            "arrêté"
        }
    );

    match ks {
        KillswitchStatus::Inactive => println!("  [OK] Kill-switch Niveau 3 : inactif"),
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

    if audit.ok {
        println!(
            "  [OK] Journal d'audit (segment actif) : chaîne vérifiée ({} entrée(s))",
            audit.entries_checked
        );
    } else {
        warnings = warnings.saturating_add(1);
        println!(
            "  [ALERTE] Journal d'audit ALTÉRÉ (ligne {:?}) : {}",
            audit.error_line,
            strip_unsafe_display_chars(audit.reason.as_deref().unwrap_or("inconnue"))
        );
    }

    warnings = warnings.saturating_add(check_config_and_cwd_permissions(ctx));

    println!("Diagnostic terminé : {warnings} alerte(s).");
    Ok(if warnings == 0 { EXIT_OK } else { EXIT_ALERT })
}

#[allow(
    clippy::print_stdout,
    reason = "sortie CLI déterministe de `malo doctor`"
)]
fn check_config_and_cwd_permissions(ctx: &AppContext) -> usize {
    let mut warnings = 0_usize;
    #[cfg(unix)]
    {
        use crate::context::safe_disp;
        use malo_core::levels::SecurityLevel;
        use std::os::unix::fs::MetadataExt;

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
    }

    // Metadata-only check for obviously exposed plaintext key filenames in CWD (never reads content!).
    if let Ok(cwd) = std::env::current_dir() {
        for suspect in [".env", "site_config.json", "id_rsa", "id_ed25519"] {
            let p = cwd.join(suspect);
            if let Ok(meta) = std::fs::symlink_metadata(&p) {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::MetadataExt;
                    if meta.file_type().is_symlink() {
                        warnings = warnings.saturating_add(1);
                        println!(
                            "  [ALERTE] Fichier sensible '{}' est un lien symbolique",
                            strip_unsafe_display_chars(suspect)
                        );
                    } else {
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
                #[cfg(not(unix))]
                let _ = meta;
            }
        }
    }
    #[cfg(not(unix))]
    let _ = ctx;
    warnings
}
