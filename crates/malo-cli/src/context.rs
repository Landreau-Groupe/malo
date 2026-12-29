use std::path::{Path, PathBuf};

use malo_core::audit::{AuditCategory, AuditDecision, AuditEventInput, AuditRisk};
use malo_core::config::{MAX_CONFIG_FILE_BYTES, MaloConfig};
use malo_core::error::{MaloError, Result};
use malo_core::levels::SecurityLevel;
use malo_core::paths::OsPathFlavor;
use malo_core::sanitize::strip_unsafe_display_chars;
use malo_os::fs_safe::{
    append_audit_entry, read_regular_bounded, validate_nearest_existing_ancestor,
    validate_secure_dir, validate_secure_regular_file, write_atomic_nofollow,
};
use malo_os::{AppPaths, resolve_app_paths, resolve_level3_system_paths};

pub const EXIT_OK: i32 = 0;
pub const EXIT_ALERT: i32 = 1;
pub const EXIT_CONFIG_ERROR: i32 = 2;
pub const EXIT_HUMAN_DENIED: i32 = 3;

#[derive(Debug)]
pub struct AppContext {
    pub paths: AppPaths,
    pub config: MaloConfig,
    pub flavor: OsPathFlavor,
    pub config_override: Option<PathBuf>,
}

#[must_use]
pub fn safe_err(err: &MaloError) -> String {
    strip_unsafe_display_chars(&err.to_string())
}

#[must_use]
pub fn safe_disp(path: &Path) -> String {
    strip_unsafe_display_chars(&path.display().to_string())
}

/// Enforces an explicit non-empty `--reason` (`-m`) when invoked non-interactively (e.g. by an AI
/// agent) outside `--dry-run` and `--mock-decision` modes. Strips ANSI escapes and invisible/bidi
/// Unicode characters before checking emptiness so `-m $'\u200b'` or `-m $'\x1b[0m'` cannot bypass it.
pub fn require_reason_if_noninteractive(
    reason: &str,
    dry_run: bool,
    mock_decision: Option<crate::cli::MockDecision>,
) -> Result<()> {
    use std::io::IsTerminal;

    if dry_run || mock_decision.is_some() || std::io::stdin().is_terminal() {
        return Ok(());
    }
    if strip_unsafe_display_chars(reason).trim().is_empty() {
        return Err(MaloError::Policy(
            "motif obligatoire en mode non interactif (agent IA) : précisez `--reason` / `-m \"<pourquoi>\"` (ou `-n` / `--dry-run` pour tester sans notification)".to_owned(),
        ));
    }
    Ok(())
}

/// Ensures an explicit `--config <path>` exists on disk for read/evaluation/daemon commands
/// instead of silently falling back to `MaloConfig::default()`.
pub fn require_existing_config_override(ctx: &AppContext) -> Result<()> {
    if ctx.config_override.is_some() && std::fs::symlink_metadata(&ctx.paths.config_file).is_err() {
        return Err(MaloError::Config(format!(
            "fichier de configuration introuvable : {}",
            safe_disp(&ctx.paths.config_file)
        )));
    }
    Ok(())
}

/// Prints the fail-closed human denial/timeout reason AND an explicit deterministic directive for
/// calling AI assistants (never loop on prompts + concrete non-blocking alternatives).
#[allow(
    clippy::print_stderr,
    reason = "directive agent IA déterministe sur stderr"
)]
pub fn print_human_denial_for_agent(kind: &str, target: &str, why: &str) {
    let clean_why = strip_unsafe_display_chars(why);
    let clean_target = strip_unsafe_display_chars(target);
    eprintln!("Refus humain : {clean_why}");
    let lower = clean_why.to_ascii_lowercase();
    if lower.contains("erreur")
        || lower.contains("indisponible")
        || lower.contains("absente ou corrompue")
        || lower.contains("échec initialisation")
        || lower.contains("invalide (fail-closed)")
        || lower.contains("octets résiduels")
    {
        eprintln!(
            "[DIRECTIVE AGENT IA] Interface graphique indisponible ou en erreur pour {kind} ('{clean_target}'). Ne relancez pas en boucle ; signalez l'erreur à l'humain."
        );
    } else if lower.contains("délai expiré")
        || lower.contains("timeout dépassé")
        || lower.contains("délai dépassé")
    {
        eprintln!(
            "[DIRECTIVE AGENT IA] L'humain n'est pas prêt ou disponible pour {kind} ('{clean_target}') : la fenêtre s'est fermée avant validation. Ne relancez pas la fenêtre automatiquement ; continuez sur un autre point indépendant, ou informez l'humain et attendez qu'il soit prêt si cette étape est indispensable."
        );
    } else if lower.contains("fenêtre fermée")
        || lower.contains("notification système ignorée")
        || lower.contains("notification ignorée")
    {
        eprintln!(
            "[DIRECTIVE AGENT IA] La fenêtre/notification pour {kind} ('{clean_target}') a été fermée ou ignorée sans saisie. Ne la rouvrez pas en boucle ; poursuivez sur un autre point ou demandez à l'humain s'il est prêt."
        );
    } else {
        eprintln!(
            "[DIRECTIVE AGENT IA] Action refusée par l'humain pour {kind} ('{clean_target}'). Arrêtez cette action sans insister et respectez le motif indiqué."
        );
    }
    let gui_unavailable = lower.contains("indisponible") || lower.contains("échec initialisation");
    eprintln!(
        "[ALTERNATIVES] {}",
        denial_alternatives_for_kind(kind, gui_unavailable)
    );
}

fn denial_alternatives_for_kind(kind: &str, gui_unavailable: bool) -> &'static str {
    let lower = kind.to_ascii_lowercase();
    if lower.contains("enregistrer l'hôte") {
        "vérifiez les alias déjà déclarés avec `malo ssh host list`, travaillez sur les tâches locales indépendantes, ou invitez l'humain à enregistrer l'hôte via `malo gui` / `malo ssh host add` (en Niveau 3 système : édition administrateur dans `/etc/malo/malo.toml`)."
    } else if lower.contains("ssh")
        || lower.contains("tunnel")
        || lower.contains("scp")
        || lower.contains("connectivité")
    {
        "vérifiez les alias déclarés (`malo ssh host list`), poursuivez les diagnostics locaux sans réseau, ou fournissez la commande exacte à l'humain pour exécution directe lorsqu'il sera prêt."
    } else if lower.contains("secret")
        || lower.contains("coffre")
        || lower.contains("injection aveugle")
    {
        if gui_unavailable {
            "session graphique indisponible : invitez l'humain à ajouter/valider le secret dans un terminal interactif (`malo vault set <nom>`) ou depuis une session graphique, et poursuivez tout ce qui est faisable hors-ligne."
        } else {
            "vérifiez les noms déjà disponibles avec `malo vault list`, poursuivez tout ce qui est possible en local/hors-ligne (code, build, tests, commit local), ou préparez la commande exacte `malo vault exec` en attendant la disponibilité de l'humain."
        }
    } else {
        "poursuivez sur les tâches locales indépendantes ou proposez à l'humain la commande exacte à exécuter manuellement lorsqu'il sera prêt."
    }
}

/// Formats a concise, readable OS notification body prioritizing the caller's reason (`-m`).
/// Security boundary: clicking the notification only opens the full Malo window, which always
/// displays the authoritative raw target/command separately from the unverified reason.
#[must_use]
pub fn notification_body_from_reason(reason: &str, fallback: String) -> String {
    let clean = strip_unsafe_display_chars(reason).trim().to_owned();
    if clean.is_empty() { fallback } else { clean }
}

/// If `guard.notify_before_popup` is active and a GUI session exists, displays a real OS system
/// notification (zero buttons inside the notification, zero extra window) and waits for the user
/// to click it before opening the full Malo window. Returns `Some(reason)` on dismiss/timeout.
#[must_use]
pub fn gate_with_system_notification(
    ctx: &AppContext,
    title: &str,
    body: &str,
    timeout_secs: u64,
) -> Option<String> {
    if !ctx.config.guard.notify_before_popup || !malo_os::current_platform_info().has_gui_session {
        return None;
    }
    match malo_os::notify::wait_system_notification_before_popup(
        title,
        body,
        timeout_secs,
        ctx.paths.portable,
        &ctx.paths.state_dir,
    ) {
        malo_os::notify::SystemNotifyOutcome::Clicked
        | malo_os::notify::SystemNotifyOutcome::Unavailable => None,
        malo_os::notify::SystemNotifyOutcome::TimedOut => Some(format!(
            "délai expiré ({timeout_secs} s) : notification système non ouverte (fail-closed)"
        )),
        malo_os::notify::SystemNotifyOutcome::Dismissed => {
            Some("notification système ignorée par l'opérateur (fail-closed)".to_owned())
        }
    }
}

/// A protected read is always opt-in, including if the general notification
/// preference was disabled or the desktop cannot report an actual click.
pub fn guard_notification_gate(
    req: &malo_core::ipc_proto::ApprovalRequest,
    has_gui: bool,
    portable: bool,
    state_dir: &Path,
) -> Option<String> {
    use malo_os::notify::{SystemNotifyOutcome, wait_system_notification_before_popup};
    if !has_gui {
        return Some("session graphique indisponible ; lecture refusée".into());
    }
    match wait_system_notification_before_popup(
        "Demande officielle de lecture",
        "Un agent demande le contenu d’un fichier protégé. Ouvrir pour vérifier le chemin et le motif.",
        req.timeout_seconds,
        portable,
        state_dir,
    ) {
        SystemNotifyOutcome::Clicked => None,
        SystemNotifyOutcome::Unavailable => {
            Some("notification interactive indisponible ; aucune fenêtre ouverte".into())
        }
        SystemNotifyOutcome::Dismissed => {
            Some("notification système ignorée par l'opérateur".into())
        }
        SystemNotifyOutcome::TimedOut => Some("délai expiré : notification non ouverte".into()),
    }
}

/// Checks whether the immutable system Level 3 config declares `SystemShield`.
/// Any error other than `NotFound` fails closed.
pub(crate) fn system_level3_is_active() -> Result<Option<(AppPaths, MaloConfig)>> {
    let sys_paths = resolve_level3_system_paths()?;
    match std::fs::symlink_metadata(&sys_paths.config_file) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(MaloError::io(
            format!("stat {}", safe_disp(&sys_paths.config_file)),
            err,
        )),
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(MaloError::SymlinkRejected(sys_paths.config_file));
            }
            if !meta.file_type().is_file() {
                return Err(MaloError::Config(format!(
                    "{} doit être un fichier régulier",
                    safe_disp(&sys_paths.config_file)
                )));
            }
            validate_secure_regular_file(&sys_paths.config_file)?;
            let raw = read_regular_bounded(&sys_paths.config_file, MAX_CONFIG_FILE_BYTES)?;
            let cfg = MaloConfig::from_toml_str(&raw)?;
            if cfg.security_level == SecurityLevel::SystemShield {
                Ok(Some((sys_paths, cfg)))
            } else {
                Ok(None)
            }
        }
    }
}

fn resolve_config_override_paths(cfg_path: &Path) -> Result<(AppPaths, PathBuf)> {
    let flavor = OsPathFlavor::current();
    let abs = if cfg_path.is_absolute() {
        cfg_path.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|err| MaloError::io("lecture dossier courant", err))?
            .join(cfg_path)
    };
    let abs_str = malo_core::paths::path_to_strict_utf8(&abs, flavor)?;
    let abs_norm = PathBuf::from(malo_core::paths::lexical_normalize_str(&abs_str, flavor));
    let parent = abs_norm
        .parent()
        .ok_or_else(|| MaloError::Config("chemin --config sans dossier parent".to_owned()))?
        .to_path_buf();
    let parent_str = parent.to_str().unwrap_or("");
    if matches!(
        parent_str,
        "/tmp" | "/private/tmp" | "/var/tmp" | "/private/var/tmp" | "/dev/shm" | "/"
    ) || parent_str.starts_with("/dev/shm/")
    {
        return Err(MaloError::Config(
            "dossier partagé (/tmp, /private/tmp, /var/tmp, /private/var/tmp, /dev/shm, /) interdit comme parent de --config"
                .to_owned(),
        ));
    }
    validate_nearest_existing_ancestor(&parent)?;
    if std::fs::symlink_metadata(&parent).is_ok() {
        validate_secure_dir(&parent)?;
    }
    let runtime_dir = parent.join("runtime");
    #[cfg(target_os = "macos")]
    let socket_file = runtime_dir.join("m.sock");
    #[cfg(all(unix, not(target_os = "macos")))]
    let socket_file = runtime_dir.join("malo.sock");
    #[cfg(windows)]
    let socket_file = runtime_dir.join("malo.pipe");
    #[cfg(not(any(unix, windows)))]
    let socket_file = PathBuf::new();

    Ok((
        AppPaths {
            portable: false,
            audit_file: parent.join("audit.jsonl"),
            audit_state_file: parent.join("audit.state"),
            audit_anchor_file: parent.join("audit.head"),
            vault_file: parent.join("vault.enc.json"),
            vault_key_file: parent.join("vault.key"),
            config_dir: parent.clone(),
            state_dir: parent,
            runtime_dir,
            config_file: abs_norm.clone(),
            socket_file,
        },
        abs_norm,
    ))
}

/// Resolves validated `AppPaths` for `malo gui` in user space (Levels 1 & 2, personal SSH hosts
/// and vault) without aborting on malformed user TOML, while preserving `--config` symlink/ancestor
/// security checks. System Level 3 runs independently as an overlay above user space and is probed
/// read-only via `malo_ipc::inspect_system_shield()`.
///
/// # Errors
/// Returns an error if symlink checks, `--portable`/`--config` exclusivity, or shared-dir rules fail.
pub fn resolve_paths_for_gui(
    portable_flag: bool,
    config_override: Option<&Path>,
) -> Result<AppPaths> {
    if let Some(cfg_path) = config_override {
        if portable_flag {
            return Err(MaloError::Config(
                "--portable et --config sont mutuellement exclusifs".to_owned(),
            ));
        }
        let (paths, _) = resolve_config_override_paths(cfg_path)?;
        return Ok(paths);
    }
    resolve_app_paths(portable_flag, SecurityLevel::Portable)
}

/// Resolves validated **user-space** `AppPaths` and optional already-parsed `MaloConfig` (Levels 1
/// & 2, personal SSH hosts, personal vault, user audit). A host-wide `/etc/malo/malo.toml` Level 3
/// shield operates strictly as an OS-level overlay above Levels 1 & 2 and never hides the user's
/// SSH hosts or vault. User configs declaring `security_level = 3` are still strictly refused.
///
/// # Errors
/// Returns an error if path validation, symlink checks, Level 3 misuse, or TOML parsing fails.
pub fn resolve_paths(
    portable_flag: bool,
    config_override: Option<&Path>,
) -> Result<(AppPaths, Option<MaloConfig>)> {
    if let Some(cfg_path) = config_override {
        if portable_flag {
            return Err(MaloError::Config(
                "--portable et --config sont mutuellement exclusifs".to_owned(),
            ));
        }
        let (paths, abs) = resolve_config_override_paths(cfg_path)?;
        let loaded_cfg = load_optional_config(&abs)?;
        if loaded_cfg
            .as_ref()
            .is_some_and(|c| c.security_level == SecurityLevel::SystemShield)
        {
            return Err(MaloError::Config(
                "--config est interdit pour une configuration Niveau 3 (Bouclier Système)"
                    .to_owned(),
            ));
        }
        return Ok((paths, loaded_cfg));
    }

    let initial = resolve_app_paths(portable_flag, SecurityLevel::Portable)?;
    let loaded_cfg = load_optional_config(&initial.config_file)?;
    if loaded_cfg
        .as_ref()
        .is_some_and(|c| c.security_level == SecurityLevel::SystemShield)
    {
        return Err(MaloError::Config(
            "security_level = 3 (Bouclier Système) détecté dans une configuration utilisateur/portable sans déploiement système actif (générez le script via `malo level script --os <linux|macos|windows>` selon docs/INSTALL_LEVEL3.md)"
                .to_owned(),
        ));
    }
    Ok((initial, loaded_cfg))
}

/// Resolves paths specifically for `malo guard daemon`: if `/etc/malo/malo.toml` declares
/// `security_level = 3`, strictly locks onto immutable system paths and forbids `--portable` and
/// `--config` so the OS `fanotify` daemon can never be downgraded or redirected.
///
/// # Errors
/// Returns an error if Level 3 checks fail or `--portable`/`--config` are supplied under Level 3.
pub fn resolve_paths_for_guard_daemon(
    portable_flag: bool,
    config_override: Option<&Path>,
) -> Result<(AppPaths, Option<MaloConfig>)> {
    if let Some((sys_paths, sys_cfg)) = system_level3_is_active()? {
        if portable_flag || config_override.is_some() {
            return Err(MaloError::Config(format!(
                "le mode portable et --config sont interdits pour le démon Niveau 3 système ({})",
                safe_disp(&sys_paths.config_file)
            )));
        }
        return Ok((sys_paths, Some(sys_cfg)));
    }
    resolve_paths(portable_flag, config_override)
}

/// Loads the optional immutable system Level 3 config read-only (`Ok(None)` when absent or
/// unreadable by non-root; never weakens daemon enforcement).
#[must_use]
pub fn load_active_system_level3_config() -> Option<(AppPaths, MaloConfig)> {
    system_level3_is_active().ok().flatten()
}

impl AppContext {
    /// Loads `AppPaths` and strictly validates user-space `malo.toml` in a single read pass.
    /// Defaults to `MaloConfig::default()` ONLY when the config file does not exist (`NotFound`).
    ///
    /// # Errors
    /// Returns an error if the config is a symlink, insecure, unreadable, or invalid TOML.
    pub fn load(portable_flag: bool, config_override: Option<&Path>) -> Result<Self> {
        let (paths, loaded_cfg) = resolve_paths(portable_flag, config_override)?;
        let flavor = OsPathFlavor::current();
        let config = loaded_cfg.unwrap_or_default();
        Ok(Self {
            paths,
            config,
            flavor,
            config_override: config_override.map(Path::to_path_buf),
        })
    }

    /// Loads `AppContext` specifically for `malo guard daemon` (locks onto `/etc/malo/malo.toml`
    /// and forbids `--portable`/`--config` whenever a Level 3 system deployment is active).
    ///
    /// # Errors
    /// Returns an error if Level 3 enforcement, symlink checks, or TOML parsing fails.
    pub fn load_for_guard_daemon(
        portable_flag: bool,
        config_override: Option<&Path>,
    ) -> Result<Self> {
        let (paths, loaded_cfg) = resolve_paths_for_guard_daemon(portable_flag, config_override)?;
        let flavor = OsPathFlavor::current();
        let config = loaded_cfg.unwrap_or_default();
        Ok(Self {
            paths,
            config,
            flavor,
            config_override: config_override.map(Path::to_path_buf),
        })
    }

    /// Validates, atomically persists `malo.toml` (`0600`, nofollow), and appends an audit entry.
    /// When `enforce_audit` is true (Levels 2 & 3, including transitions out of Level 2), audit failure
    /// restores the previous `malo.toml` contents and returns `Err` (fail-closed).
    ///
    /// # Errors
    /// Returns an error if validation, saving, or mandatory audit fails.
    pub fn save_config(
        &self,
        category: AuditCategory,
        action: &str,
        detail: &str,
        enforce_audit: bool,
    ) -> Result<Option<String>> {
        self.config.validate(self.flavor)?;
        let toml_text = self.config.to_toml_string()?;
        if !u64::try_from(toml_text.len()).is_ok_and(|len| len <= MAX_CONFIG_FILE_BYTES) {
            return Err(MaloError::Config(format!(
                "malo.toml dépasse la taille maximale ({MAX_CONFIG_FILE_BYTES} octets)"
            )));
        }
        let prev_toml = match std::fs::symlink_metadata(&self.paths.config_file) {
            Ok(meta) if meta.file_type().is_file() => Some(read_regular_bounded(
                &self.paths.config_file,
                MAX_CONFIG_FILE_BYTES,
            )?),
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(MaloError::SymlinkRejected(self.paths.config_file.clone()));
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
            Err(err) => return Err(MaloError::io("lecture config précédente", err)),
            Ok(_) => {
                return Err(MaloError::Config(
                    "fichier de configuration existant invalide".to_owned(),
                ));
            }
        };

        write_atomic_nofollow(&self.paths.config_file, &toml_text, false)?;
        let audit_res = self.append_audit(
            category,
            action,
            AuditDecision::Info,
            &safe_disp(&self.paths.config_file),
            "cli",
            AuditRisk::Low,
            detail,
        );
        match audit_res {
            Ok(_) => Ok(None),
            Err(err) if enforce_audit => {
                // Roll back malo.toml to its previous state on mandatory audit failure.
                if let Some(old) = prev_toml {
                    let _ = write_atomic_nofollow(&self.paths.config_file, &old, false);
                } else {
                    let _ = std::fs::remove_file(&self.paths.config_file);
                }
                Err(MaloError::Audit(format!(
                    "écriture audit obligatoire échouée (configuration restaurée) : {}",
                    safe_err(&err)
                )))
            }
            Err(err) => Ok(Some(format!("échec écriture audit : {}", safe_err(&err)))),
        }
    }

    /// Appends a single hash-chained audit entry.
    ///
    /// # Errors
    /// Returns an error if directory/file security checks, anchor check, or I/O fail.
    #[allow(
        clippy::too_many_arguments,
        reason = "miroir direct des champs AuditEventInput pour clarté des appels"
    )]
    pub fn append_audit(
        &self,
        category: AuditCategory,
        action: &str,
        decision: AuditDecision,
        target: &str,
        actor: &str,
        risk: AuditRisk,
        detail: &str,
    ) -> Result<malo_core::audit::AuditEntry> {
        append_audit_entry(
            &self.paths.audit_file,
            &self.paths.audit_anchor_file,
            &AuditEventInput {
                category,
                action,
                decision,
                target,
                actor,
                risk,
                detail,
            },
        )
    }
}

fn load_optional_config(path: &Path) -> Result<Option<MaloConfig>> {
    match std::fs::symlink_metadata(path) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(MaloError::io(format!("stat {}", safe_disp(path)), err)),
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(MaloError::SymlinkRejected(path.to_path_buf()));
            }
            if !meta.file_type().is_file() {
                return Err(MaloError::Config(format!(
                    "{} doit être un fichier régulier",
                    safe_disp(path)
                )));
            }
            validate_secure_regular_file(path)?;
            let raw = read_regular_bounded(path, MAX_CONFIG_FILE_BYTES)?;
            let cfg = MaloConfig::from_toml_str(&raw)?;
            Ok(Some(cfg))
        }
    }
}
