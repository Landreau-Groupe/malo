use std::cell::RefCell;
use std::path::Path;
use std::rc::Rc;

use malo_core::audit::{
    AuditCategory, AuditDecision, AuditEntry, AuditEventInput, AuditRisk, export_csv, export_json,
};
use malo_core::check::{Severity, run_check};
use malo_core::config::{
    AccessKind, DirRule, Environment, FileRule, MAX_TIMEOUT_SECONDS, MIN_TIMEOUT_SECONDS,
    MaloConfig, SshHost,
};
use malo_core::error::{MaloError, Result};
use malo_core::init::{InitProfile, TargetKind, apply_init_with, plan_init};
use malo_core::ipc_proto::{ApprovalDecision, SecretPromptDecision, SshHostPromptDecision};
use malo_core::levels::{SecurityLevel, preview_transition};
use malo_core::paths::OsPathFlavor;
use malo_core::policy::{GuardPolicy, PolicyDecision};
use malo_core::sanitize::strip_unsafe_display_chars;
use malo_core::ssh::{SshFilterOutcome, evaluate_ssh_request};
use malo_core::vault::{SecretKind, VaultFile};
use malo_os::fs_safe::{
    append_audit_entry, read_regular_bounded, validate_secure_regular_file, verify_audit_files,
    write_atomic_nofollow, write_repo_file_atomic_nofollow,
};
use malo_os::vault_fs::{load_or_create_vault_key, load_vault_strict, mutate_vault_locked};
use malo_os::{AppPaths, PlatformInfo};
use slint::{CloseRequestResponse, ComponentHandle, ModelRc, VecModel};
use zeroize::Zeroizing;

use crate::popup::ActivePopup;
use crate::secret_popup::ActiveSecretPopup;
use crate::ssh_host_popup::ActiveSshHostPopup;
use crate::{AuditRow, FindingRow, HostRow, MaloMainWindow, RuleRow, SecretRow};

const MAX_DISPLAY_AUDIT_ROWS: usize = 100;
const MAX_RECENT_OVERVIEW_ROWS: usize = 20;

fn safe_err(err: &MaloError) -> String {
    strip_unsafe_display_chars(&err.to_string())
}

/// Recherche texte temps réel (insensible à la casse) sur un champ affiché.
fn text_matches(query: &str, haystack: &str) -> bool {
    let q = query.trim().to_lowercase();
    q.is_empty() || haystack.to_lowercase().contains(&q)
}

/// Déduit la sévérité d'un toast depuis le message produit par les handlers existants :
/// 0 = info, 1 = succès, 2 = avertissement (ALERTE audit partielle), 3 = erreur/refus.
fn status_kind_for(msg: &str) -> i32 {
    let is_error = msg.contains("Erreur")
        || msg.contains("Échec")
        || msg.contains("impossible")
        || msg.contains("ALTÉRATION")
        || msg.contains("annulé")
        || msg.contains("invalide")
        || msg.starts_with("ALERTE")
        || msg.starts_with("Refus")
        || msg.starts_with("REFUS");
    let is_warning = !is_error && msg.contains("ALERTE");
    let is_success = !is_error
        && !is_warning
        && (msg.contains("enregistré")
            || msg.contains("retiré")
            || msg.contains("retirée")
            || msg.contains("mis à jour")
            || msg.starts_with("Chaîne vérifiée"));
    if is_error {
        3
    } else if is_warning {
        2
    } else {
        i32::from(is_success)
    }
}

/// Affiche un toast typé (remplace les anciens `set_status_banner` directs).
fn flash(ui: &MaloMainWindow, msg: impl Into<String>) {
    let msg: String = msg.into();
    let kind = status_kind_for(&msg);
    ui.set_status_kind(kind);
    ui.set_status_banner(msg.into());
}

fn category_label_fr(cat: AuditCategory) -> &'static str {
    match cat {
        AuditCategory::Guard => "Fichiers",
        AuditCategory::Ssh => "SSH",
        AuditCategory::Vault => "Secrets",
        AuditCategory::Level => "Niveau",
        AuditCategory::Check => "Intégrité",
        AuditCategory::Init => "Init",
        AuditCategory::System => "Système",
    }
}

fn decision_label_fr(dec: AuditDecision) -> &'static str {
    match dec {
        AuditDecision::Allow => "Autorisé",
        AuditDecision::Deny => "Refus",
        AuditDecision::Alert => "Alerte",
        AuditDecision::Info => "Info",
    }
}

fn severity_label_fr(sev: Severity) -> &'static str {
    match sev {
        Severity::Critical => "Critique",
        Severity::High => "Élevé",
        Severity::Medium => "Moyen",
        Severity::Low => "Faible",
    }
}

fn approval_decision_fr(dec: ApprovalDecision) -> &'static str {
    match dec {
        ApprovalDecision::Deny => "Refusé",
        ApprovalDecision::AllowOnce => "Autorisé une fois",
        ApprovalDecision::AllowTtl => "Autorisé temporairement",
    }
}

fn secret_prompt_decision_fr(dec: SecretPromptDecision) -> &'static str {
    match dec {
        SecretPromptDecision::Deny => "Refusé",
        SecretPromptDecision::UseOnce => "Utilisé une fois (non enregistré)",
        SecretPromptDecision::SaveAndUse => "Enregistré & prêt à l'injection aveugle",
    }
}

fn risk_label_fr(risk: AuditRisk) -> &'static str {
    match risk {
        AuditRisk::Low => "Faible",
        AuditRisk::Medium => "Moyen",
        AuditRisk::High => "Élevé",
    }
}

fn secret_kind_index(kind: SecretKind) -> i32 {
    match kind {
        SecretKind::ApiKey => 0,
        SecretKind::Token => 1,
        SecretKind::Password => 2,
        SecretKind::Generic => 3,
    }
}

fn audit_entry_to_row(e: &AuditEntry) -> AuditRow {
    AuditRow {
        seq: e.seq.to_string().into(),
        time: strip_unsafe_display_chars(&e.timestamp).into(),
        category: category_label_fr(e.category).into(),
        decision: decision_label_fr(e.decision).into(),
        risk: risk_label_fr(e.risk).into(),
        target: strip_unsafe_display_chars(&e.target).into(),
        detail: strip_unsafe_display_chars(&e.detail).into(),
    }
}

enum ActiveModal {
    Approval { _popup: ActivePopup },
    SecretPrompt { _popup: ActiveSecretPopup },
    SshHostPrompt { _popup: ActiveSshHostPopup },
}

struct UiState {
    paths: AppPaths,
    flavor: OsPathFlavor,
    config: MaloConfig,
    /// When set, `malo.toml` existed on disk but failed validation/reading — UI stays read-only!
    config_load_error: Option<String>,
    vault: VaultFile,
    vault_load_error: Option<String>,
    audit_filter: String,
    guard_search: String,
    ssh_search: String,
    vault_search: String,
    audit_search: String,
    audit_cache: Vec<AuditEntry>,
    audit_ok: bool,
    audit_status_detail: String,
    has_gui_session: bool,
    active_popup: Option<ActiveModal>,
}

/// Loads `malo.toml` strictly: ONLY `ErrorKind::NotFound` falls back to `MaloConfig::default()`.
/// Any symlink, permission/owner/hardlink error, oversize file, or invalid TOML returns `Err`
/// (never silently overwritten by defaults!).
fn load_config_strict(paths: &AppPaths) -> Result<MaloConfig> {
    match std::fs::symlink_metadata(&paths.config_file) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(MaloConfig::default()),
        Err(err) => {
            return Err(MaloError::io(
                format!(
                    "stat de {}",
                    strip_unsafe_display_chars(&paths.config_file.display().to_string())
                ),
                err,
            ));
        }
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(MaloError::SymlinkRejected(paths.config_file.clone()));
        }
        Ok(meta) if !meta.file_type().is_file() => {
            return Err(MaloError::Config(format!(
                "malo.toml n'est pas un fichier régulier : {}",
                strip_unsafe_display_chars(&paths.config_file.display().to_string())
            )));
        }
        Ok(_) => {}
    }
    validate_secure_regular_file(&paths.config_file)?;
    let text = read_regular_bounded(&paths.config_file, malo_core::config::MAX_CONFIG_FILE_BYTES)?;
    MaloConfig::from_toml_str(&text)
}

impl UiState {
    fn save_config(
        &mut self,
        category: AuditCategory,
        action: &str,
        detail: &str,
        prev_level: SecurityLevel,
    ) -> Result<Option<String>> {
        if let Some(ref err_msg) = self.config_load_error {
            return Err(MaloError::Config(format!(
                "configuration en lecture seule (fichier existant invalide : {err_msg})"
            )));
        }
        self.config.validate(self.flavor)?;
        let toml = self.config.to_toml_string()?;

        let enforce_audit = prev_level != SecurityLevel::Portable
            || self.config.security_level != SecurityLevel::Portable;
        let prev_toml = if enforce_audit {
            match read_regular_bounded(
                &self.paths.config_file,
                malo_core::config::MAX_CONFIG_FILE_BYTES,
            ) {
                Ok(s) => Some(s),
                Err(MaloError::Io { source, .. })
                    if source.kind() == std::io::ErrorKind::NotFound =>
                {
                    None
                }
                Err(err) => return Err(err),
            }
        } else {
            None
        };

        write_atomic_nofollow(&self.paths.config_file, &toml, false)?;
        let audit_warn = match append_audit_entry(
            &self.paths.audit_file,
            &self.paths.audit_anchor_file,
            &AuditEventInput {
                category,
                action,
                decision: AuditDecision::Info,
                target: &self.paths.config_file.display().to_string(),
                actor: "gui",
                risk: AuditRisk::Low,
                detail,
            },
        ) {
            Ok(_) => {
                self.reload_audit_cache();
                None
            }
            Err(err) => {
                self.audit_ok = false;
                self.audit_status_detail = format!("Échec écriture audit : {}", safe_err(&err));
                if enforce_audit {
                    if let Some(prev) = prev_toml {
                        let _ = write_atomic_nofollow(&self.paths.config_file, &prev, false);
                    } else {
                        let _ = std::fs::remove_file(&self.paths.config_file);
                    }
                    return Err(MaloError::Audit(format!(
                        "écriture audit obligatoire (Niveau 2/3) impossible, configuration restaurée : {}",
                        safe_err(&err)
                    )));
                }
                Some(self.audit_status_detail.clone())
            }
        };
        Ok(audit_warn)
    }

    fn mascot_state(&self) -> &'static str {
        if !self.audit_ok || self.config_load_error.is_some() || self.vault_load_error.is_some() {
            "alert"
        } else if self.config.security_level == SecurityLevel::Portable {
            "calm"
        } else {
            "shield"
        }
    }

    fn build_filtered_audit_rows(&self) -> Vec<AuditRow> {
        self.audit_cache
            .iter()
            .rev()
            .filter(|e| {
                (self.audit_filter == "all" || e.category.as_str() == self.audit_filter)
                    && (text_matches(&self.audit_search, &e.target)
                        || text_matches(&self.audit_search, &e.detail)
                        || text_matches(&self.audit_search, category_label_fr(e.category))
                        || text_matches(&self.audit_search, decision_label_fr(e.decision)))
            })
            .take(MAX_DISPLAY_AUDIT_ROWS)
            .map(audit_entry_to_row)
            .collect()
    }

    fn reload_audit_cache(&mut self) {
        match verify_audit_files(
            &self.paths.audit_file,
            &self.paths.audit_state_file,
            &self.paths.audit_anchor_file,
        ) {
            Ok(rep) => {
                self.audit_ok = rep.ok;
                self.audit_status_detail = if rep.ok {
                    format!(
                        "Chaîne vérifiée ({} entrée(s), tête {})",
                        rep.entries_checked,
                        rep.head_hash.get(..12).unwrap_or(&rep.head_hash)
                    )
                } else {
                    format!(
                        "ALTÉRATION DÉTECTÉE : {}",
                        strip_unsafe_display_chars(
                            rep.reason.as_deref().unwrap_or("chaîne invalide")
                        )
                    )
                };
            }
            Err(err) => {
                self.audit_ok = false;
                self.audit_status_detail = format!("Erreur lecture audit : {}", safe_err(&err));
            }
        }

        let content = read_regular_bounded(
            &self.paths.audit_file,
            malo_core::audit::MAX_AUDIT_FILE_BYTES.saturating_mul(2),
        )
        .unwrap_or_default();
        self.audit_cache = content
            .lines()
            .filter_map(|l| {
                let t = l.trim();
                if t.is_empty() {
                    None
                } else {
                    malo_core::audit::deserialize_entry_jsonl(t).ok()
                }
            })
            .collect();
    }

    fn build_rule_rows(&self) -> Vec<RuleRow> {
        let cap = self
            .config
            .guard
            .protected_dirs
            .len()
            .saturating_add(self.config.guard.protected_files.len());
        let mut rows = Vec::with_capacity(cap);
        for (idx, d) in self.config.guard.protected_dirs.iter().enumerate() {
            rows.push(RuleRow {
                index: i32::try_from(idx).unwrap_or(0),
                kind: "dossier".into(),
                pattern: strip_unsafe_display_chars(&d.path).into(),
                label: strip_unsafe_display_chars(&d.label).into(),
                strict: d.strict,
            });
        }
        for (idx, f) in self.config.guard.protected_files.iter().enumerate() {
            rows.push(RuleRow {
                index: i32::try_from(idx).unwrap_or(0),
                kind: "glob".into(),
                pattern: strip_unsafe_display_chars(&f.glob).into(),
                label: strip_unsafe_display_chars(&f.label).into(),
                strict: f.strict,
            });
        }
        rows
    }

    fn build_host_rows(&self) -> Vec<HostRow> {
        self.config
            .ssh
            .hosts
            .iter()
            .enumerate()
            .map(|(idx, h)| {
                let mut target_display = strip_unsafe_display_chars(&h.target);
                if let Some(ref jump) = h.jump_host {
                    target_display.push_str(" · via -J ");
                    target_display.push_str(&strip_unsafe_display_chars(jump));
                }
                if !h.tags.is_empty() {
                    target_display.push_str(" · #");
                    target_display.push_str(&h.tags.join(" #"));
                }
                let auth_label = match (h.identity_file.is_some(), h.password_secret.is_some()) {
                    (true, true) => "clé + mdp",
                    (true, false) => "clé",
                    (false, true) => "mdp coffre",
                    (false, false) => "",
                };
                let (u_opt, host_part, p_opt) = malo_core::ssh_ops::split_ssh_target(&h.target);
                HostRow {
                    index: i32::try_from(idx).unwrap_or(0),
                    alias: strip_unsafe_display_chars(&h.alias).into(),
                    environment: h.environment.as_str().into(),
                    target: target_display.into(),
                    auth_label: auth_label.into(),
                    user: u_opt.unwrap_or("").into(),
                    addr: host_part.into(),
                    port: p_opt.unwrap_or("").into(),
                    identity_file: h.identity_file.as_deref().unwrap_or("").into(),
                    has_password: h.password_secret.is_some(),
                }
            })
            .collect()
    }

    /// Filtre les lignes affichées selon les recherches temps réel (les compteurs
    /// KPI/onboarding sont calculés avant filtrage et restent des totaux).
    fn apply_search_filters(
        &self,
        rule_rows: &mut Vec<RuleRow>,
        host_rows: &mut Vec<HostRow>,
        secret_rows: &mut Vec<SecretRow>,
    ) {
        rule_rows.retain(|r| {
            text_matches(&self.guard_search, &r.pattern)
                || text_matches(&self.guard_search, &r.label)
                || text_matches(&self.guard_search, &r.kind)
        });
        host_rows.retain(|h| {
            text_matches(&self.ssh_search, &h.alias)
                || text_matches(&self.ssh_search, &h.target)
                || text_matches(&self.ssh_search, &h.environment)
        });
        secret_rows.retain(|e| {
            text_matches(&self.vault_search, &e.name)
                || text_matches(&self.vault_search, &e.env_var)
                || text_matches(&self.vault_search, &e.description)
                || text_matches(&self.vault_search, &e.kind)
        });
    }

    fn build_snapshot(&self) -> ViewSnapshot {
        let level = self.config.security_level;
        let mut rule_rows = self.build_rule_rows();
        let rules_count = rule_rows.len();

        let mut host_rows = self.build_host_rows();
        let hosts_count = i32::try_from(host_rows.len()).unwrap_or(0);

        let recent_rows: Vec<AuditRow> = self
            .audit_cache
            .iter()
            .rev()
            .take(MAX_RECENT_OVERVIEW_ROWS)
            .map(audit_entry_to_row)
            .collect();

        // Filter BEFORE truncating to 100 rows so older SSH/Check events remain visible!
        let filtered_rows = self.build_filtered_audit_rows();

        let mut secret_rows: Vec<SecretRow> = self
            .vault
            .entries
            .iter()
            .map(|e| SecretRow {
                name: strip_unsafe_display_chars(&e.name).into(),
                kind: e.kind.label_fr().into(),
                kind_index: secret_kind_index(e.kind),
                env_var: strip_unsafe_display_chars(&e.env_var_default).into(),
                description: strip_unsafe_display_chars(&e.description).into(),
                fingerprint: strip_unsafe_display_chars(&e.fingerprint).into(),
                use_count: i32::try_from(e.use_count).unwrap_or(i32::MAX),
            })
            .collect();
        let vault_count = i32::try_from(secret_rows.len()).unwrap_or(0);

        self.apply_search_filters(&mut rule_rows, &mut host_rows, &mut secret_rows);

        let mascot_state = self.mascot_state();
        let system_shield = malo_ipc::inspect_system_shield();

        ViewSnapshot {
            security_level: i32::from(level.as_u8()),
            level_label: level.label_fr(),
            system_shield,
            portable: self.paths.portable,
            timeout_str: self.config.guard.timeout_seconds.to_string(),
            notify_before_popup: self.config.guard.notify_before_popup,
            critical: CriticalSettingsSnapshot {
                allow_prod_approved: self.config.ssh.allow_prod_approved,
                allow_raw_approved: self.config.ssh.allow_raw_approved,
                allow_sudo_approved: self.config.sudo.allow_sudo_approved,
                sudo_secret_name: self
                    .config
                    .sudo
                    .password_secret
                    .as_deref()
                    .map(strip_unsafe_display_chars)
                    .unwrap_or_default(),
            },
            rules_count: i32::try_from(rules_count).unwrap_or(0),
            vault_count,
            hosts_count,
            rule_rows,
            host_rows,
            secret_rows,
            audit_ok: self.audit_ok,
            audit_status_label: if self.audit_ok {
                "Chaîne vérifiée"
            } else {
                "Altération détectée"
            },
            mascot_state,
            recent_rows,
            filtered_rows,
        }
    }
}

struct CriticalSettingsSnapshot {
    allow_prod_approved: bool,
    allow_raw_approved: bool,
    allow_sudo_approved: bool,
    sudo_secret_name: String,
}

struct ViewSnapshot {
    security_level: i32,
    level_label: &'static str,
    system_shield: malo_ipc::SystemShieldOverview,
    portable: bool,
    timeout_str: String,
    notify_before_popup: bool,
    critical: CriticalSettingsSnapshot,
    rules_count: i32,
    vault_count: i32,
    hosts_count: i32,
    rule_rows: Vec<RuleRow>,
    host_rows: Vec<HostRow>,
    secret_rows: Vec<SecretRow>,
    audit_ok: bool,
    audit_status_label: &'static str,
    mascot_state: &'static str,
    recent_rows: Vec<AuditRow>,
    filtered_rows: Vec<AuditRow>,
}

fn apply_snapshot(ui: &MaloMainWindow, snap: ViewSnapshot) {
    ui.set_security_level(snap.security_level);
    ui.set_level_label(snap.level_label.into());
    ui.set_system_shield_state(snap.system_shield.kind.state_key().into());
    ui.set_system_shield_badge(snap.system_shield.kind.badge_fr().into());
    ui.set_system_shield_summary(snap.system_shield.summary.into());
    ui.set_system_shield_detail(snap.system_shield.detail.into());
    ui.set_mode_label(
        if snap.portable {
            "Stockage local (portable)"
        } else {
            "Stockage standard OS"
        }
        .into(),
    );
    ui.set_timeout_input(snap.timeout_str.into());
    ui.set_notify_before_popup(snap.notify_before_popup);
    ui.set_allow_prod_approved(snap.critical.allow_prod_approved);
    ui.set_allow_raw_approved(snap.critical.allow_raw_approved);
    ui.set_allow_sudo_approved(snap.critical.allow_sudo_approved);
    ui.set_sudo_secret_input(snap.critical.sudo_secret_name.into());
    ui.set_rules_count(snap.rules_count);
    ui.set_vault_count(snap.vault_count);
    ui.set_hosts_count(snap.hosts_count);
    ui.set_guard_rules(ModelRc::new(VecModel::from(snap.rule_rows)));
    ui.set_ssh_hosts(ModelRc::new(VecModel::from(snap.host_rows)));
    ui.set_vault_secrets(ModelRc::new(VecModel::from(snap.secret_rows)));
    ui.set_audit_ok(snap.audit_ok);
    ui.set_audit_status_label(snap.audit_status_label.into());
    ui.set_mascot_state(snap.mascot_state.into());
    ui.set_recent_audit_rows(ModelRc::new(VecModel::from(snap.recent_rows)));
    ui.set_audit_rows(ModelRc::new(VecModel::from(snap.filtered_rows)));
}

fn format_level_preview(from: SecurityLevel, to: SecurityLevel) -> String {
    let preview = preview_transition(from, to);
    let mut lines = vec![format!(
        "Transition : Niveau {} ({}) → Niveau {} ({})",
        from.as_u8(),
        from.label_fr(),
        to.as_u8(),
        to.label_fr()
    )];
    if !preview.automatic_changes.is_empty() {
        lines.push("\nChangements automatiques :".to_owned());
        for c in preview.automatic_changes {
            lines.push(format!("  • {}", c.replace('`', "")));
        }
    }
    if !preview.manual_steps.is_empty() {
        lines.push("\nÉtapes manuelles requises (aucune élévation auto) :".to_owned());
        for s in preview.manual_steps {
            lines.push(format!("  • {}", s.replace('`', "")));
        }
    }
    if !preview.warnings.is_empty() {
        lines.push("\nAvertissements :".to_owned());
        for w in preview.warnings {
            lines.push(format!("  ! {}", w.replace('`', "")));
        }
    }
    lines.join("\n")
}

/// Wires all 7 views of `MaloMainWindow` directly to `malo-core` and `malo-os`.
///
/// # Errors
/// Returns an error only if critical initialization fails.
pub fn wire_main_window(
    ui: &MaloMainWindow,
    paths: &AppPaths,
    platform: &PlatformInfo,
) -> Result<()> {
    let (config, config_load_error) = match load_config_strict(paths) {
        Ok(cfg) => (cfg, None),
        Err(err) => (MaloConfig::default(), Some(safe_err(&err))),
    };
    let (vault, vault_load_error) = match load_vault_strict(&paths.vault_file) {
        Ok(v) => (v, None),
        Err(err) => (VaultFile::default(), Some(safe_err(&err))),
    };
    let initial_level = config.security_level;
    let mut ui_state = UiState {
        paths: paths.clone(),
        flavor: platform.flavor,
        config,
        config_load_error: config_load_error.clone(),
        vault,
        vault_load_error: vault_load_error.clone(),
        audit_filter: "all".to_owned(),
        guard_search: String::new(),
        ssh_search: String::new(),
        vault_search: String::new(),
        audit_search: String::new(),
        audit_cache: Vec::new(),
        audit_ok: true,
        audit_status_detail: String::new(),
        has_gui_session: platform.has_gui_session,
        active_popup: None,
    };
    ui_state.reload_audit_cache();
    let initial_snap = ui_state.build_snapshot();
    let state = Rc::new(RefCell::new(ui_state));

    let wsl_tag = if platform.is_wsl2 { " (WSL2)" } else { "" };
    ui.set_platform_summary(
        format!(
            "Système : {}{wsl_tag} · Dossier config : {}",
            platform.os_name,
            strip_unsafe_display_chars(&paths.config_dir.display().to_string())
        )
        .into(),
    );
    ui.set_selected_preview_level(i32::from(initial_level.as_u8()));
    ui.set_level_preview_text(format_level_preview(initial_level, initial_level).into());
    apply_snapshot(ui, initial_snap);
    match (config_load_error, vault_load_error) {
        (Some(cfg_err), Some(vault_err)) => {
            flash(
                ui,
                format!(
                    "ALERTE : malo.toml ({cfg_err}) et coffre secrets ({vault_err}) invalides (mode lecture seule activé)"
                ),
            );
        }
        (Some(err_msg), None) => {
            flash(
                ui,
                format!(
                    "ALERTE : malo.toml existant invalide (mode lecture seule activé) : {err_msg}"
                ),
            );
        }
        (None, Some(err_msg)) => {
            flash(
                ui,
                format!("ALERTE : coffre secrets existant invalide (lecture seule) : {err_msg}"),
            );
        }
        (None, None) => {}
    }

    // Sync live WSLg/Wayland OS theme changes bidirectionally into the Slint UI and wire
    // frameless titlebar controls on WSL2 (avoids `sctk-adwaita` CSD SIGSEGV in Weston 9.0.0).
    #[cfg(target_os = "linux")]
    {
        let weak_theme = ui.as_weak();
        crate::wayland_fallback::set_theme_change_handler(move |is_dark| {
            if let Some(w) = weak_theme.upgrade() {
                w.set_dark_mode(is_dark);
            }
        });
        if malo_os::linux::detect_wsl2() {
            const TITLE: &str = "Malo — Suite SI de Sécurité Déterministe";
            ui.set_show_wsl_titlebar(true);
            ui.on_wsl_drag_window(|| crate::wayland_fallback::drag_window_by_title(TITLE));
            ui.on_wsl_minimize_window(|| crate::wayland_fallback::minimize_window_by_title(TITLE));
            ui.on_wsl_close_window(|| crate::wayland_fallback::close_window_by_title(TITLE));
        }
    }

    // Wipe pending secret input & close any active modal pop-up when the main window closes.
    let weak_close = ui.as_weak();
    let st_close = Rc::clone(&state);
    ui.window().on_close_requested(move || {
        if let Some(w) = weak_close.upgrade() {
            w.set_new_secret_value("".into());
        }
        st_close.borrow_mut().active_popup = None;
        CloseRequestResponse::HideWindow
    });

    wire_guard_callbacks(ui, &state);
    wire_ssh_callbacks(ui, &state);
    wire_vault_callbacks(ui, &state);
    wire_governance_callbacks(ui, &state);
    wire_audit_callbacks(ui, &state);
    wire_settings_callbacks(ui, &state);
    wire_search_callbacks(ui, &state);
    Ok(())
}

fn wire_search_callbacks(ui: &MaloMainWindow, state: &Rc<RefCell<UiState>>) {
    let weak = ui.as_weak();
    let st = Rc::clone(state);
    ui.on_search_guards(move |q| {
        let snap = {
            let mut s = st.borrow_mut();
            s.guard_search = q.to_string();
            s.build_snapshot()
        };
        if let Some(w) = weak.upgrade() {
            apply_snapshot(&w, snap);
        }
    });

    let weak = ui.as_weak();
    let st = Rc::clone(state);
    ui.on_search_ssh_hosts(move |q| {
        let snap = {
            let mut s = st.borrow_mut();
            s.ssh_search = q.to_string();
            s.build_snapshot()
        };
        if let Some(w) = weak.upgrade() {
            apply_snapshot(&w, snap);
        }
    });

    let weak = ui.as_weak();
    let st = Rc::clone(state);
    ui.on_search_vault(move |q| {
        let snap = {
            let mut s = st.borrow_mut();
            s.vault_search = q.to_string();
            s.build_snapshot()
        };
        if let Some(w) = weak.upgrade() {
            apply_snapshot(&w, snap);
        }
    });

    let weak = ui.as_weak();
    let st = Rc::clone(state);
    ui.on_search_audit(move |q| {
        let snap = {
            let mut s = st.borrow_mut();
            s.audit_search = q.to_string();
            s.build_snapshot()
        };
        if let Some(w) = weak.upgrade() {
            apply_snapshot(&w, snap);
        }
    });
}

fn wire_vault_callbacks(ui: &MaloMainWindow, state: &Rc<RefCell<UiState>>) {
    wire_vault_save_callback(ui, state);
    wire_vault_remove_callback(ui, state);
    wire_vault_prompt_demo_callback(ui, state);
}

fn wire_vault_save_callback(ui: &MaloMainWindow, state: &Rc<RefCell<UiState>>) {
    let weak = ui.as_weak();
    let st = Rc::clone(state);
    ui.on_save_vault_secret(move |name, kind_s, env_var, desc, raw_value| {
        let secret_val = Zeroizing::new(raw_value.to_string());
        let kind = match kind_s.trim() {
            "token" => SecretKind::Token,
            "password" => SecretKind::Password,
            "generic" => SecretKind::Generic,
            _ => SecretKind::ApiKey,
        };
        let (msg, ok, snap) = {
            let mut s = st.borrow_mut();
            let res: Result<(String, String)> = (|| {
                if let Some(ref err_msg) = s.vault_load_error {
                    return Err(MaloError::Vault(format!(
                        "coffre en lecture seule (fichier existant invalide : {err_msg})"
                    )));
                }
                let key = load_or_create_vault_key(&s.paths.vault_key_file)?;
                let nonce = malo_os::generate_random_bytes::<12>()?;
                let (meta, updated_vault) = mutate_vault_locked(&s.paths.vault_file, |v| {
                    let meta = v.upsert_secret(
                        &key,
                        &nonce,
                        name.trim(),
                        kind,
                        Some(env_var.trim()),
                        desc.trim(),
                        &secret_val,
                    )?;
                    Ok(((meta, v.clone()), true))
                })?;
                s.vault = updated_vault;
                Ok((meta.name, meta.fingerprint))
            })();
            let (msg, ok) = match res {
                Ok((saved_name, fp)) => {
                    match append_audit_entry(
                        &s.paths.audit_file,
                        &s.paths.audit_anchor_file,
                        &AuditEventInput {
                            category: AuditCategory::Vault,
                            action: "vault_set",
                            decision: AuditDecision::Info,
                            target: &saved_name,
                            actor: "gui",
                            risk: AuditRisk::Medium,
                            detail: &format!("secret enregistré ({fp})"),
                        },
                    ) {
                        Ok(_) => {
                            s.reload_audit_cache();
                            (
                                format!(
                                    "Secret '{}' chiffré et enregistré ({fp}).",
                                    strip_unsafe_display_chars(&saved_name)
                                ),
                                true,
                            )
                        }
                        Err(err) => {
                            s.audit_ok = false;
                            (
                                format!("Secret enregistré — ALERTE audit : {}", safe_err(&err)),
                                true,
                            )
                        }
                    }
                }
                Err(err) => (format!("Refus coffre : {}", safe_err(&err)), false),
            };
            (msg, ok, s.build_snapshot())
        };
        if let Some(w) = weak.upgrade() {
            w.set_new_secret_value("".into());
            if ok {
                w.set_new_secret_name("".into());
                w.set_new_secret_env_var("".into());
                w.set_new_secret_desc("".into());
            }
            flash(&w, msg);
            apply_snapshot(&w, snap);
        }
    });
}

fn wire_vault_remove_callback(ui: &MaloMainWindow, state: &Rc<RefCell<UiState>>) {
    let weak = ui.as_weak();
    let st = Rc::clone(state);
    ui.on_remove_vault_secret(move |name| {
        let trimmed = name.trim().to_owned();
        let (msg, snap) = {
            let mut s = st.borrow_mut();
            let msg = if let Some(ref err_msg) = s.vault_load_error {
                format!("Coffre en lecture seule : {err_msg}")
            } else {
                match mutate_vault_locked(&s.paths.vault_file, |v| {
                    let removed = v.remove(&trimmed);
                    Ok(((removed, v.clone()), removed))
                }) {
                    Ok((true, updated_vault)) => {
                        s.vault = updated_vault;
                        match append_audit_entry(
                            &s.paths.audit_file,
                            &s.paths.audit_anchor_file,
                            &AuditEventInput {
                                category: AuditCategory::Vault,
                                action: "vault_remove",
                                decision: AuditDecision::Info,
                                target: &trimmed,
                                actor: "gui",
                                risk: AuditRisk::Medium,
                                detail: "secret supprimé du coffre",
                            },
                        ) {
                            Ok(_) => {
                                s.reload_audit_cache();
                                format!(
                                    "Secret '{}' retiré du coffre.",
                                    strip_unsafe_display_chars(&trimmed)
                                )
                            }
                            Err(err) => {
                                s.audit_ok = false;
                                format!("Secret retiré — ALERTE audit : {}", safe_err(&err))
                            }
                        }
                    }
                    Ok((false, updated_vault)) => {
                        s.vault = updated_vault;
                        "Secret introuvable.".to_owned()
                    }
                    Err(err) => format!("Erreur suppression (annulé) : {}", safe_err(&err)),
                }
            };
            (msg, s.build_snapshot())
        };
        if let Some(w) = weak.upgrade() {
            flash(&w, msg);
            apply_snapshot(&w, snap);
        }
    });
}

fn wire_vault_prompt_demo_callback(ui: &MaloMainWindow, state: &Rc<RefCell<UiState>>) {
    let weak = ui.as_weak();
    let st = Rc::clone(state);
    ui.on_trigger_secret_prompt_demo(move || {
        let has_gui = st.borrow().has_gui_session;
        let req = match crate::secret_popup::demo_secret_prompt_request() {
            Ok(r) => r,
            Err(err) => {
                if let Some(w) = weak.upgrade() {
                    flash(&w, format!("Erreur pop-up secret : {}", safe_err(&err)));
                }
                return;
            }
        };
        let dark_mode = weak.upgrade().map(|w| w.get_dark_mode());
        let weak_done = weak.clone();
        let st_done = Rc::clone(&st);
        match crate::secret_popup::show_secret_prompt_nonblocking(
            &req,
            has_gui,
            dark_mode,
            move |resp| {
                let reason = if resp.human_reason.is_empty() {
                    String::new()
                } else {
                    format!(" ({})", strip_unsafe_display_chars(&resp.human_reason))
                };
                let msg = format!(
                    "Simulation demande de secret : {}{reason}",
                    secret_prompt_decision_fr(resp.decision)
                );
                st_done.borrow_mut().active_popup = None;
                if let Some(w) = weak_done.upgrade() {
                    flash(&w, msg);
                }
            },
        ) {
            Ok(handle) => {
                st.borrow_mut().active_popup = Some(ActiveModal::SecretPrompt { _popup: handle });
            }
            Err(err) => {
                if let Some(w) = weak.upgrade() {
                    flash(&w, format!("Pop-up secret impossible : {}", safe_err(&err)));
                }
            }
        }
    });
}

fn wire_guard_callbacks(ui: &MaloMainWindow, state: &Rc<RefCell<UiState>>) {
    wire_guard_add_callback(ui, state);
    wire_guard_remove_callback(ui, state);
    wire_guard_test_callback(ui, state);
}

fn wire_guard_add_callback(ui: &MaloMainWindow, state: &Rc<RefCell<UiState>>) {
    let weak = ui.as_weak();
    let st = Rc::clone(state);
    ui.on_add_guard_rule(move |value, label, is_glob, strict| {
        let val = value.trim().to_owned();
        let lbl = label.trim().to_owned();
        let (msg, clear_inputs, snap) = {
            let mut s = st.borrow_mut();
            let duplicate = if is_glob {
                s.config.guard.protected_files.iter().any(|f| f.glob == val)
            } else {
                s.config.guard.protected_dirs.iter().any(|d| d.path == val)
            };
            if duplicate {
                let msg = format!(
                    "Règle déjà présente : '{}'.",
                    strip_unsafe_display_chars(&val)
                );
                let snap = s.build_snapshot();
                drop(s);
                if let Some(w) = weak.upgrade() {
                    flash(&w, msg);
                    apply_snapshot(&w, snap);
                }
                return;
            }
            let detail = format!(
                "ajout règle {} '{}'",
                if is_glob { "glob" } else { "dossier" },
                val
            );
            if is_glob {
                s.config.guard.protected_files.push(FileRule {
                    glob: val,
                    actions: vec![AccessKind::Read, AccessKind::Write],
                    strict,
                    label: lbl,
                });
            } else {
                s.config.guard.protected_dirs.push(DirRule {
                    path: val,
                    actions: vec![AccessKind::Read, AccessKind::Write],
                    strict,
                    label: lbl,
                });
            }
            let prev_level = s.config.security_level;
            let compile_res = GuardPolicy::compile(&s.config, &s.paths.config_dir, &[], s.flavor);
            let (msg, ok) = match compile_res.and_then(|_| {
                s.save_config(AuditCategory::Guard, "guard_rule_add", &detail, prev_level)
            }) {
                Ok(None) => ("Règle enregistrée.".to_owned(), true),
                Ok(Some(warn)) => (format!("Règle enregistrée — ALERTE {warn}"), true),
                Err(err) => {
                    if is_glob {
                        let _ = s.config.guard.protected_files.pop();
                    } else {
                        let _ = s.config.guard.protected_dirs.pop();
                    }
                    (format!("Refus : {}", safe_err(&err)), false)
                }
            };
            (msg, ok, s.build_snapshot())
        };
        if let Some(w) = weak.upgrade() {
            flash(&w, msg);
            if clear_inputs {
                w.set_new_rule_value("".into());
                w.set_new_rule_label("".into());
            }
            apply_snapshot(&w, snap);
        }
    });
}

fn wire_guard_remove_callback(ui: &MaloMainWindow, state: &Rc<RefCell<UiState>>) {
    let weak = ui.as_weak();
    let st = Rc::clone(state);
    ui.on_remove_guard_rule(move |kind, index| {
        let result = {
            let mut s = st.borrow_mut();
            let Ok(idx) = usize::try_from(index) else {
                return;
            };
            let prev_level = s.config.security_level;
            let msg = if kind == "dossier" && idx < s.config.guard.protected_dirs.len() {
                let removed = s.config.guard.protected_dirs.remove(idx);
                let detail = format!("retrait dossier '{}'", removed.path);
                match s.save_config(
                    AuditCategory::Guard,
                    "guard_rule_remove",
                    &detail,
                    prev_level,
                ) {
                    Ok(None) => "Règle dossier retirée.".to_owned(),
                    Ok(Some(warn)) => format!("Règle dossier retirée — ALERTE {warn}"),
                    Err(err) => {
                        s.config.guard.protected_dirs.insert(idx, removed);
                        format!("Erreur (annulé) : {}", safe_err(&err))
                    }
                }
            } else if kind == "glob" && idx < s.config.guard.protected_files.len() {
                let removed = s.config.guard.protected_files.remove(idx);
                let detail = format!("retrait glob '{}'", removed.glob);
                match s.save_config(
                    AuditCategory::Guard,
                    "guard_rule_remove",
                    &detail,
                    prev_level,
                ) {
                    Ok(None) => "Règle glob retirée.".to_owned(),
                    Ok(Some(warn)) => format!("Règle glob retirée — ALERTE {warn}"),
                    Err(err) => {
                        s.config.guard.protected_files.insert(idx, removed);
                        format!("Erreur (annulé) : {}", safe_err(&err))
                    }
                }
            } else {
                return;
            };
            (msg, s.build_snapshot())
        };
        if let Some(w) = weak.upgrade() {
            flash(&w, result.0);
            apply_snapshot(&w, result.1);
        }
    });
}

fn wire_guard_test_callback(ui: &MaloMainWindow, state: &Rc<RefCell<UiState>>) {
    let weak = ui.as_weak();
    let st = Rc::clone(state);
    ui.on_test_guard_rule(move |raw_path, is_write| {
        let (verdict, status_code) = {
            let s = st.borrow();
            let action = if is_write {
                AccessKind::Write
            } else {
                AccessKind::Read
            };
            match GuardPolicy::compile(&s.config, &s.paths.config_dir, &[], s.flavor) {
                Err(err) => (format!("Erreur config : {}", safe_err(&err)), 2),
                Ok(policy) => match policy.evaluate(Path::new(raw_path.trim()), action) {
                    PolicyDecision::Protected {
                        rule_label,
                        strict,
                        canonical_path,
                        ..
                    } => {
                        let shown_rule = if rule_label.trim().is_empty() {
                            canonical_path
                        } else {
                            rule_label
                        };
                        (
                            format!(
                                "ACCÈS PROTÉGÉ ({}, approbation requise) · règle : {}",
                                if strict { "strict" } else { "TTL" },
                                strip_unsafe_display_chars(&shown_rule)
                            ),
                            1,
                        )
                    }
                    PolicyDecision::DenyError { reason } => (
                        format!("REFUS : {}", strip_unsafe_display_chars(&reason)),
                        2,
                    ),
                    PolicyDecision::Excluded { reason } => (
                        format!("EXCLU : {}", strip_unsafe_display_chars(&reason)),
                        0,
                    ),
                    PolicyDecision::Allow { reason } => (
                        format!("AUTORISÉ : {}", strip_unsafe_display_chars(&reason)),
                        0,
                    ),
                },
            }
        };
        if let Some(w) = weak.upgrade() {
            w.set_rule_test_verdict(verdict.into());
            w.set_rule_test_status(status_code);
        }
    });
}

struct NewSshHostInput<'a> {
    alias: &'a str,
    env: Environment,
    user: &'a str,
    host: &'a str,
    port: &'a str,
    identity: &'a str,
    password: &'a Zeroizing<String>,
}

fn add_ssh_host_with_optional_secret(
    s: &mut UiState,
    input: &NewSshHostInput<'_>,
) -> Result<String> {
    let alias_clean = input.alias.trim();
    let target =
        malo_core::config::build_ssh_target_from_parts(input.user, input.host, input.port)?;
    let id_clean = input.identity.trim();
    let identity_file = if id_clean.is_empty() {
        None
    } else {
        malo_core::config::validate_ssh_identity_file(id_clean)?;
        Some(id_clean.to_owned())
    };
    let password_secret = if input.password.is_empty() {
        None
    } else {
        if let Some(ref err_msg) = s.vault_load_error {
            return Err(MaloError::Vault(format!(
                "coffre en lecture seule (fichier existant invalide : {err_msg})"
            )));
        }
        malo_core::vault::validate_secret_value(input.password)?;
        Some(malo_core::config::default_ssh_password_secret_name(
            alias_clean,
        )?)
    };
    let has_pwd = password_secret.is_some();
    let mut host = SshHost::simple(alias_clean.to_owned(), input.env, target);
    host.identity_file = identity_file;
    host.password_secret.clone_from(&password_secret);
    // Validate config BEFORE writing to the vault so a duplicate alias never
    // leaves an orphaned password entry behind.
    s.config.ssh.hosts.push(host);
    if let Err(err) = s.config.validate(s.flavor) {
        let _ = s.config.ssh.hosts.pop();
        return Err(err);
    }
    if let Some(ref sec_name) = password_secret {
        let key = load_or_create_vault_key(&s.paths.vault_key_file)?;
        let nonce = malo_os::generate_random_bytes::<12>()?;
        let desc = format!("Mot de passe SSH ({alias_clean})");
        let updated_vault = mutate_vault_locked(&s.paths.vault_file, |v| {
            let _ = v.upsert_secret(
                &key,
                &nonce,
                sec_name,
                SecretKind::Password,
                None,
                &desc,
                input.password,
            )?;
            Ok((v.clone(), true))
        })?;
        s.vault = updated_vault;
    }
    let detail = format!(
        "ajout hôte SSH '{alias_clean}' ({}{})",
        input.env.as_str(),
        if has_pwd { ", mdp coffre" } else { "" }
    );
    let prev_level = s.config.security_level;
    match s.save_config(AuditCategory::Ssh, "ssh_host_add", &detail, prev_level) {
        Ok(None) => Ok(if has_pwd {
            "Hôte SSH enregistré (mot de passe chiffré dans le coffre).".to_owned()
        } else {
            "Hôte SSH enregistré.".to_owned()
        }),
        Ok(Some(warn)) => Ok(format!("Hôte SSH enregistré — ALERTE {warn}")),
        Err(err) => {
            let _ = s.config.ssh.hosts.pop();
            Err(err)
        }
    }
}

struct UpdateSshHostInput<'a> {
    index: i32,
    env: Environment,
    user: &'a str,
    host: &'a str,
    port: &'a str,
    identity: &'a str,
    new_password: &'a Zeroizing<String>,
    clear_password: bool,
}

fn parse_env_label(env_s: &str) -> Option<Environment> {
    match env_s.trim().to_ascii_lowercase().as_str() {
        "dev" => Some(Environment::Dev),
        "staging" => Some(Environment::Staging),
        "prod" => Some(Environment::Prod),
        _ => None,
    }
}

fn clear_host_form_ui(w: &MaloMainWindow) {
    w.set_editing_host_index(-1);
    w.set_editing_host_has_password(false);
    w.set_editing_host_clear_password(false);
    w.set_new_host_alias("".into());
    w.set_new_host_env_index(0);
    w.set_new_host_user("".into());
    w.set_new_host_addr("".into());
    w.set_new_host_port("".into());
    w.set_new_host_identity("".into());
}

fn update_ssh_host_with_optional_secret(
    s: &mut UiState,
    input: &UpdateSshHostInput<'_>,
) -> Result<String> {
    let idx = usize::try_from(input.index)
        .map_err(|_| MaloError::Config("index hôte SSH invalide".to_owned()))?;
    let Some(prev) = s.config.ssh.hosts.get(idx).cloned() else {
        return Err(MaloError::Config("hôte SSH introuvable".to_owned()));
    };
    let target =
        malo_core::config::build_ssh_target_from_parts(input.user, input.host, input.port)?;
    let id_clean = input.identity.trim();
    let identity_file = if id_clean.is_empty() {
        None
    } else {
        malo_core::config::validate_ssh_identity_file(id_clean)?;
        Some(id_clean.to_owned())
    };
    let new_secret_name = if input.clear_password {
        None
    } else if !input.new_password.is_empty() {
        if let Some(ref err_msg) = s.vault_load_error {
            return Err(MaloError::Vault(format!(
                "coffre en lecture seule (fichier existant invalide : {err_msg})"
            )));
        }
        malo_core::vault::validate_secret_value(input.new_password)?;
        match prev.password_secret.clone() {
            Some(existing) => Some(existing),
            None => Some(malo_core::config::default_ssh_password_secret_name(
                &prev.alias,
            )?),
        }
    } else {
        prev.password_secret.clone()
    };

    let mut updated = prev.clone();
    updated.environment = input.env;
    updated.target = target;
    updated.identity_file = identity_file;
    updated.password_secret.clone_from(&new_secret_name);

    let prev_hosts = s.config.ssh.hosts.clone();
    if let Some(slot) = s.config.ssh.hosts.get_mut(idx) {
        *slot = updated.clone();
    }
    if let Err(err) = s.config.validate(s.flavor) {
        s.config.ssh.hosts = prev_hosts;
        return Err(err);
    }
    if !input.clear_password
        && !input.new_password.is_empty()
        && let Some(ref sec_name) = new_secret_name
    {
        let key = load_or_create_vault_key(&s.paths.vault_key_file)?;
        let nonce = malo_os::generate_random_bytes::<12>()?;
        let desc = format!("Mot de passe SSH ({})", prev.alias);
        let updated_vault = mutate_vault_locked(&s.paths.vault_file, |v| {
            let _ = v.upsert_secret(
                &key,
                &nonce,
                sec_name,
                SecretKind::Password,
                None,
                &desc,
                input.new_password,
            )?;
            Ok((v.clone(), true))
        })?;
        s.vault = updated_vault;
    }
    let detail = format!(
        "modification hôte SSH '{}' [{}]{}",
        prev.alias,
        input.env.as_str(),
        if input.clear_password {
            " (retrait mdp coffre)"
        } else if !input.new_password.is_empty() {
            " (mdp coffre mis à jour)"
        } else {
            ""
        }
    );
    let prev_level = s.config.security_level;
    match s.save_config(AuditCategory::Ssh, "ssh_host_edit", &detail, prev_level) {
        Ok(None) => Ok(format!("Hôte SSH '{}' mis à jour.", prev.alias)),
        Ok(Some(warn)) => Ok(format!(
            "Hôte SSH '{}' mis à jour — ALERTE {warn}",
            prev.alias
        )),
        Err(err) => {
            s.config.ssh.hosts = prev_hosts;
            Err(err)
        }
    }
}

fn wire_ssh_update_callback(ui: &MaloMainWindow, state: &Rc<RefCell<UiState>>) {
    let weak = ui.as_weak();
    let st = Rc::clone(state);
    ui.on_update_ssh_host(
        move |index, env_s, user_s, host_s, port_s, identity_s, password_s, clear_pwd| {
            let pwd = Zeroizing::new(password_s.to_string());
            let Some(env) = parse_env_label(&env_s) else {
                if let Some(w) = weak.upgrade() {
                    w.set_new_host_password("".into());
                    flash(&w, "Environnement invalide : attendu dev, staging ou prod.");
                }
                return;
            };
            let input = UpdateSshHostInput {
                index,
                env,
                user: &user_s,
                host: &host_s,
                port: &port_s,
                identity: &identity_s,
                new_password: &pwd,
                clear_password: clear_pwd,
            };
            let (msg, ok, snap) = {
                let mut s = st.borrow_mut();
                match update_ssh_host_with_optional_secret(&mut s, &input) {
                    Ok(m) => (m, true, s.build_snapshot()),
                    Err(err) => (
                        format!("Refus : {}", safe_err(&err)),
                        false,
                        s.build_snapshot(),
                    ),
                }
            };
            if let Some(w) = weak.upgrade() {
                w.set_new_host_password("".into());
                flash(&w, msg);
                if ok {
                    clear_host_form_ui(&w);
                }
                apply_snapshot(&w, snap);
            }
        },
    );
}

fn wire_ssh_callbacks(ui: &MaloMainWindow, state: &Rc<RefCell<UiState>>) {
    wire_ssh_update_callback(ui, state);
    let weak = ui.as_weak();
    let st = Rc::clone(state);
    ui.on_add_ssh_host(
        move |alias, env_s, user_s, host_s, port_s, identity_s, password_s| {
            let pwd = Zeroizing::new(password_s.to_string());
            let Some(env) = parse_env_label(&env_s) else {
                if let Some(w) = weak.upgrade() {
                    w.set_new_host_password("".into());
                    flash(&w, "Environnement invalide : attendu dev, staging ou prod.");
                }
                return;
            };
            let input = NewSshHostInput {
                alias: &alias,
                env,
                user: &user_s,
                host: &host_s,
                port: &port_s,
                identity: &identity_s,
                password: &pwd,
            };
            let (msg, clear_inputs, snap) = {
                let mut s = st.borrow_mut();
                match add_ssh_host_with_optional_secret(&mut s, &input) {
                    Ok(m) => (m, true, s.build_snapshot()),
                    Err(err) => (
                        format!("Refus : {}", safe_err(&err)),
                        false,
                        s.build_snapshot(),
                    ),
                }
            };
            if let Some(w) = weak.upgrade() {
                w.set_new_host_password("".into());
                flash(&w, msg);
                if clear_inputs {
                    clear_host_form_ui(&w);
                }
                apply_snapshot(&w, snap);
            }
        },
    );

    let weak = ui.as_weak();
    let st = Rc::clone(state);
    ui.on_remove_ssh_host(move |index| {
        let result = {
            let mut s = st.borrow_mut();
            let Ok(idx) = usize::try_from(index) else {
                return;
            };
            if idx >= s.config.ssh.hosts.len() {
                return;
            }
            let removed = s.config.ssh.hosts.remove(idx);
            let detail = format!("retrait hôte SSH '{}'", removed.alias);
            let prev_level = s.config.security_level;
            let msg =
                match s.save_config(AuditCategory::Ssh, "ssh_host_remove", &detail, prev_level) {
                    Ok(None) => "Hôte SSH retiré.".to_owned(),
                    Ok(Some(warn)) => format!("Hôte SSH retiré — ALERTE {warn}"),
                    Err(err) => {
                        s.config.ssh.hosts.insert(idx, removed);
                        format!("Erreur (annulé) : {}", safe_err(&err))
                    }
                };
            (msg, s.build_snapshot())
        };
        if let Some(w) = weak.upgrade() {
            if w.get_editing_host_index() >= 0 {
                w.set_new_host_password("".into());
                clear_host_form_ui(&w);
            }
            flash(&w, result.0);
            apply_snapshot(&w, result.1);
        }
    });

    wire_ssh_simulate_callback(ui, state);
    wire_ssh_host_prompt_demo_callback(ui, state);
}

fn wire_ssh_host_prompt_demo_callback(ui: &MaloMainWindow, state: &Rc<RefCell<UiState>>) {
    let weak = ui.as_weak();
    let st = Rc::clone(state);
    ui.on_trigger_ssh_host_prompt_demo(move || {
        let has_gui = st.borrow().has_gui_session;
        let req = match crate::ssh_host_popup::demo_ssh_host_prompt_request() {
            Ok(r) => r,
            Err(err) => {
                if let Some(w) = weak.upgrade() {
                    flash(&w, format!("Erreur pop-up hôte SSH : {}", safe_err(&err)));
                }
                return;
            }
        };
        let dark_mode = weak.upgrade().map(|w| w.get_dark_mode());
        let weak_done = weak.clone();
        let st_done = Rc::clone(&st);
        match crate::ssh_host_popup::show_ssh_host_prompt_nonblocking(
            &req,
            has_gui,
            dark_mode,
            move |resp| {
                let msg = match resp.decision {
                    SshHostPromptDecision::Deny => {
                        let reason = if resp.human_reason.is_empty() {
                            String::new()
                        } else {
                            format!(" ({})", strip_unsafe_display_chars(&resp.human_reason))
                        };
                        format!("Simulation demande hôte SSH : Refusé{reason}")
                    }
                    SshHostPromptDecision::SaveHost => format!(
                        "Simulation demande hôte SSH : '{}' [{}] -> {} (non persisté en mode démo)",
                        strip_unsafe_display_chars(&resp.alias),
                        resp.environment.as_str(),
                        strip_unsafe_display_chars(&resp.target)
                    ),
                };
                st_done.borrow_mut().active_popup = None;
                if let Some(w) = weak_done.upgrade() {
                    flash(&w, msg);
                }
            },
        ) {
            Ok(handle) => {
                st.borrow_mut().active_popup = Some(ActiveModal::SshHostPrompt { _popup: handle });
            }
            Err(err) => {
                if let Some(w) = weak.upgrade() {
                    flash(
                        &w,
                        format!("Pop-up hôte SSH impossible : {}", safe_err(&err)),
                    );
                }
            }
        }
    });
}

fn wire_ssh_simulate_callback(ui: &MaloMainWindow, state: &Rc<RefCell<UiState>>) {
    let weak = ui.as_weak();
    let st = Rc::clone(state);
    ui.on_simulate_ssh(move |alias, command| {
        let (msg, blocked) = {
            let s = st.borrow();
            let cmds = vec![command.to_string()];
            match evaluate_ssh_request(&s.config.ssh, alias.trim(), "simulation UI", &cmds) {
                SshFilterOutcome::Blocked { reason } => (
                    format!("BLOQUÉ : {}", strip_unsafe_display_chars(&reason)),
                    true,
                ),
                SshFilterOutcome::AllowedForApproval(req) => (
                    format!(
                        "ÉLIGIBLE AU POP-UP · risque : {} · env : {}",
                        req.overall_risk.label_fr(),
                        req.environment.as_str()
                    ),
                    false,
                ),
            }
        };
        if let Some(w) = weak.upgrade() {
            w.set_sim_result(msg.into());
            w.set_sim_blocked(blocked);
        }
    });
}

fn wire_governance_callbacks(ui: &MaloMainWindow, state: &Rc<RefCell<UiState>>) {
    wire_gov_preview_callback(ui);
    wire_gov_apply_callback(ui, state);
    wire_gov_check_callback(ui, state);
}

fn wire_gov_preview_callback(ui: &MaloMainWindow) {
    let weak = ui.as_weak();
    ui.on_preview_init(move |repo, strict| {
        let profile = if strict {
            InitProfile::Strict
        } else {
            InitProfile::Standard
        };
        let (msg, level) =
            match plan_init(Path::new(repo.trim()), &TargetKind::all(), profile, false) {
                Ok(plan) => {
                    let files: Vec<String> =
                        plan.writes.iter().map(|w| w.rel_path.clone()).collect();
                    (
                        format!(
                            "Dry-run : {} stack(s), {} fichier(s) planifié(s) : {}",
                            plan.stacks.len(),
                            files.len(),
                            files.join(", ")
                        ),
                        0,
                    )
                }
                Err(err) => (format!("Erreur prévisualisation : {}", safe_err(&err)), 2),
            };
        if let Some(w) = weak.upgrade() {
            w.set_gov_summary(msg.into());
            w.set_gov_summary_level(level);
            w.set_check_findings(ModelRc::new(VecModel::from(Vec::<FindingRow>::new())));
        }
    });
}

fn wire_gov_apply_callback(ui: &MaloMainWindow, state: &Rc<RefCell<UiState>>) {
    let weak = ui.as_weak();
    let st = Rc::clone(state);
    ui.on_apply_init(move |repo, strict| {
        let profile = if strict {
            InitProfile::Strict
        } else {
            InitProfile::Standard
        };
        let (msg, level, snap) = {
            let mut s = st.borrow_mut();
            let (msg, level) =
                match plan_init(Path::new(repo.trim()), &TargetKind::all(), profile, false)
                    .and_then(|plan| {
                        let count = plan.writes.len();
                        apply_init_with(&plan, write_repo_file_atomic_nofollow)?;
                        Ok(count)
                    }) {
                    Ok(count) => {
                        let audit_res = append_audit_entry(
                            &s.paths.audit_file,
                            &s.paths.audit_anchor_file,
                            &AuditEventInput {
                                category: AuditCategory::Init,
                                action: "init_sync",
                                decision: AuditDecision::Info,
                                target: repo.trim(),
                                actor: "gui",
                                risk: AuditRisk::Low,
                                detail: "synchronisation gouvernance multi-IA",
                            },
                        );
                        s.reload_audit_cache();
                        match audit_res {
                            Ok(_) => (
                                format!(
                                    "{count} fichier(s) de gouvernance synchronisé(s) et scellé(s)."
                                ),
                                0,
                            ),
                            Err(err) => (
                                format!(
                                    "{count} fichier(s) synchronisé(s) — ALERTE audit : {}",
                                    safe_err(&err)
                                ),
                                1,
                            ),
                        }
                    }
                    Err(err) => (format!("Échec init : {}", safe_err(&err)), 2),
                };
            (msg, level, s.build_snapshot())
        };
        if let Some(w) = weak.upgrade() {
            w.set_gov_summary(msg.into());
            w.set_gov_summary_level(level);
            w.set_check_findings(ModelRc::new(VecModel::from(Vec::<FindingRow>::new())));
            apply_snapshot(&w, snap);
        }
    });
}

fn wire_gov_check_callback(ui: &MaloMainWindow, state: &Rc<RefCell<UiState>>) {
    let weak = ui.as_weak();
    let st = Rc::clone(state);
    ui.on_run_check(move |repo| {
        let res = run_check(Path::new(repo.trim()), None);
        let fallback_mascot = st.borrow().mascot_state();
        match res {
            Ok(report) => {
                let rows: Vec<FindingRow> = report
                    .findings
                    .iter()
                    .map(|f| FindingRow {
                        severity: severity_label_fr(f.severity).into(),
                        rule_id: f.rule_id.as_str().into(),
                        location: format!("{}:{}", strip_unsafe_display_chars(&f.path), f.line)
                            .into(),
                        message: strip_unsafe_display_chars(&f.message).into(),
                        fingerprint: f.fingerprint.as_str().into(),
                    })
                    .collect();
                let summary = format!(
                    "Check : {} fichier(s) analysé(s), manifeste = {}, {} alerte(s).",
                    report.scanned_files,
                    if report.manifest_checked {
                        "oui"
                    } else {
                        "non"
                    },
                    report.findings.len()
                );
                let next_mascot = if report.findings.is_empty() {
                    fallback_mascot
                } else {
                    "alert"
                };
                let summary_level = i32::from(!report.findings.is_empty());
                if let Some(w) = weak.upgrade() {
                    w.set_gov_summary(summary.into());
                    w.set_gov_summary_level(summary_level);
                    w.set_check_findings(ModelRc::new(VecModel::from(rows)));
                    w.set_mascot_state(next_mascot.into());
                }
            }
            Err(err) => {
                if let Some(w) = weak.upgrade() {
                    w.set_gov_summary(format!("Erreur check : {}", safe_err(&err)).into());
                    w.set_gov_summary_level(2);
                    w.set_check_findings(ModelRc::new(VecModel::from(Vec::<FindingRow>::new())));
                }
            }
        }
    });
}

fn wire_audit_callbacks(ui: &MaloMainWindow, state: &Rc<RefCell<UiState>>) {
    let weak = ui.as_weak();
    let st = Rc::clone(state);
    ui.on_filter_audit(move |cat| {
        let filtered_rows = {
            let mut s = st.borrow_mut();
            s.audit_filter = cat.to_string();
            s.build_filtered_audit_rows()
        };
        if let Some(w) = weak.upgrade() {
            w.set_audit_rows(ModelRc::new(VecModel::from(filtered_rows)));
        }
    });

    let weak = ui.as_weak();
    let st = Rc::clone(state);
    ui.on_verify_audit(move || {
        let (msg, snap) = {
            let mut s = st.borrow_mut();
            s.reload_audit_cache();
            (s.audit_status_detail.clone(), s.build_snapshot())
        };
        if let Some(w) = weak.upgrade() {
            flash(&w, msg);
            apply_snapshot(&w, snap);
        }
    });

    let weak = ui.as_weak();
    let st = Rc::clone(state);
    ui.on_export_audit(move |fmt| {
        let (msg, is_err, snap) = {
            let mut s = st.borrow_mut();
            s.reload_audit_cache();
            let ext = if fmt == "csv" { "csv" } else { "json" };
            let ts = malo_core::time::now_epoch_secs();
            let export_path = s.paths.state_dir.join(format!("audit-export-{ts}.{ext}"));
            let content_res = if ext == "csv" {
                Ok(export_csv(&s.audit_cache))
            } else {
                export_json(&s.audit_cache)
            };
            let integrity_note = if s.audit_ok {
                "chaîne vérifiée"
            } else {
                "ATTENTION : chaîne altérée/invalide"
            };
            let (msg, is_err) = match content_res
                .and_then(|data| write_atomic_nofollow(&export_path, &data, false))
            {
                Ok(()) => {
                    let exported_count = s.audit_cache.len();
                    let log_res = append_audit_entry(
                        &s.paths.audit_file,
                        &s.paths.audit_anchor_file,
                        &AuditEventInput {
                            category: AuditCategory::System,
                            action: "audit_export",
                            decision: AuditDecision::Info,
                            target: &export_path.display().to_string(),
                            actor: "gui",
                            risk: AuditRisk::Low,
                            detail: integrity_note,
                        },
                    );
                    let warn = match log_res {
                        Ok(_) => {
                            s.reload_audit_cache();
                            String::new()
                        }
                        Err(e) => {
                            s.audit_ok = false;
                            format!(" — ALERTE audit : {}", safe_err(&e))
                        }
                    };
                    (
                        format!(
                            "Exporté ({exported_count} entrée(s), {integrity_note}) : {}{warn}",
                            strip_unsafe_display_chars(&export_path.display().to_string())
                        ),
                        false,
                    )
                }
                Err(err) => (format!("Erreur export : {}", safe_err(&err)), true),
            };
            (msg, is_err, s.build_snapshot())
        };
        if let Some(w) = weak.upgrade() {
            w.set_audit_export_msg(msg.into());
            w.set_audit_export_error(is_err);
            apply_snapshot(&w, snap);
        }
    });
}

fn wire_settings_callbacks(ui: &MaloMainWindow, state: &Rc<RefCell<UiState>>) {
    wire_settings_level_callbacks(ui, state);
    wire_settings_timeout_callback(ui, state);
    wire_settings_notify_callback(ui, state);
    wire_settings_critical_callbacks(ui, state);
    wire_settings_popup_callback(ui, state);
}

fn wire_settings_critical_callbacks(ui: &MaloMainWindow, state: &Rc<RefCell<UiState>>) {
    wire_settings_prod_approved_callback(ui, state);
    wire_settings_raw_approved_callback(ui, state);
    wire_settings_sudo_approved_callback(ui, state);
    wire_settings_sudo_secret_callback(ui, state);
}

fn wire_settings_raw_approved_callback(ui: &MaloMainWindow, state: &Rc<RefCell<UiState>>) {
    let weak = ui.as_weak();
    let st = Rc::clone(state);
    ui.on_toggle_allow_raw_approved(move |enabled| {
        let (msg, snap) = {
            let mut s = st.borrow_mut();
            let prev = s.config.ssh.allow_raw_approved;
            let prev_level = s.config.security_level;
            s.config.ssh.allow_raw_approved = enabled;
            let detail = format!("ssh.allow_raw_approved {prev} -> {enabled}");
            let msg = match s.save_config(
                AuditCategory::Ssh,
                "raw_approved_toggle",
                &detail,
                prev_level,
            ) {
                Ok(None) if enabled => {
                    "SSH avancé (`sudo docker`, SQL, `;`, `*`) activé sur fenêtre critique rouge (timer doublé, case obligatoire, 0 TTL)."
                        .to_owned()
                }
                Ok(None) => "SSH avancé désactivé (filtre lexical strict rétabli).".to_owned(),
                Ok(Some(warn)) => format!("Paramètre SSH avancé mis à jour — ALERTE {warn}"),
                Err(err) => {
                    s.config.ssh.allow_raw_approved = prev;
                    format!("Refus : {}", safe_err(&err))
                }
            };
            (msg, s.build_snapshot())
        };
        if let Some(w) = weak.upgrade() {
            flash(&w, msg);
            apply_snapshot(&w, snap);
        }
    });
}

fn wire_settings_prod_approved_callback(ui: &MaloMainWindow, state: &Rc<RefCell<UiState>>) {
    let weak = ui.as_weak();
    let st = Rc::clone(state);
    ui.on_toggle_allow_prod_approved(move |enabled| {
        let (msg, snap) = {
            let mut s = st.borrow_mut();
            let prev = s.config.ssh.allow_prod_approved;
            let prev_level = s.config.security_level;
            s.config.ssh.allow_prod_approved = enabled;
            let detail = format!("ssh.allow_prod_approved {prev} -> {enabled}");
            let msg = match s.save_config(
                AuditCategory::Ssh,
                "prod_approved_toggle",
                &detail,
                prev_level,
            ) {
                Ok(None) if enabled => {
                    "SSH PROD activé sur fenêtre critique rouge (timer doublé, case obligatoire, 0 TTL)."
                        .to_owned()
                }
                Ok(None) => "SSH PROD rebloqué par défaut.".to_owned(),
                Ok(Some(warn)) => format!("Paramètre PROD mis à jour — ALERTE {warn}"),
                Err(err) => {
                    s.config.ssh.allow_prod_approved = prev;
                    format!("Refus : {}", safe_err(&err))
                }
            };
            (msg, s.build_snapshot())
        };
        if let Some(w) = weak.upgrade() {
            flash(&w, msg);
            apply_snapshot(&w, snap);
        }
    });
}

fn wire_settings_sudo_approved_callback(ui: &MaloMainWindow, state: &Rc<RefCell<UiState>>) {
    let weak = ui.as_weak();
    let st = Rc::clone(state);
    ui.on_toggle_allow_sudo_approved(move |enabled| {
        let (msg, snap) = {
            let mut s = st.borrow_mut();
            let prev = s.config.sudo.allow_sudo_approved;
            let prev_level = s.config.security_level;
            s.config.sudo.allow_sudo_approved = enabled;
            let detail = format!("sudo.allow_sudo_approved {prev} -> {enabled}");
            let missing_secret = s
                .config
                .sudo
                .password_secret
                .as_deref()
                .is_none_or(|v| v.trim().is_empty());
            let msg = match s.save_config(
                AuditCategory::System,
                "sudo_approved_toggle",
                &detail,
                prev_level,
            ) {
                Ok(None) if enabled && missing_secret => {
                    "`malo sudo exec` activé — renseignez aussi le nom du secret coffre sudo ci-dessous.".to_owned()
                }
                Ok(None) if enabled => {
                    "`malo sudo exec` activé sur fenêtre critique rouge (timer doublé, 0 TTL, askpass coffre)."
                        .to_owned()
                }
                Ok(None) => "`malo sudo exec` désactivé (rebloqué par défaut).".to_owned(),
                Ok(Some(warn)) => format!("Paramètre sudo mis à jour — ALERTE {warn}"),
                Err(err) => {
                    s.config.sudo.allow_sudo_approved = prev;
                    format!("Refus : {}", safe_err(&err))
                }
            };
            (msg, s.build_snapshot())
        };
        if let Some(w) = weak.upgrade() {
            flash(&w, msg);
            apply_snapshot(&w, snap);
        }
    });
}

fn wire_settings_sudo_secret_callback(ui: &MaloMainWindow, state: &Rc<RefCell<UiState>>) {
    let weak = ui.as_weak();
    let st = Rc::clone(state);
    ui.on_save_sudo_secret_name(move |raw| {
        let trimmed = raw.trim().to_owned();
        let next = if trimmed.is_empty() {
            None
        } else {
            if let Err(err) = malo_core::vault::validate_secret_name(&trimmed) {
                if let Some(w) = weak.upgrade() {
                    flash(&w, format!("Nom de secret invalide : {}", safe_err(&err)));
                }
                return;
            }
            Some(trimmed.clone())
        };
        let (msg, snap) = {
            let mut s = st.borrow_mut();
            let prev = s.config.sudo.password_secret.clone();
            let prev_level = s.config.security_level;
            s.config.sudo.password_secret = next;
            let detail = format!(
                "sudo.password_secret -> {}",
                if trimmed.is_empty() {
                    "<aucun>"
                } else {
                    &trimmed
                }
            );
            let msg = match s.save_config(
                AuditCategory::System,
                "sudo_secret_name_change",
                &detail,
                prev_level,
            ) {
                Ok(None) if trimmed.is_empty() => "Secret coffre sudo effacé.".to_owned(),
                Ok(None) => format!(
                    "Secret coffre sudo configuré : '{}' (créez-le dans Coffre Secrets s'il n'existe pas).",
                    strip_unsafe_display_chars(&trimmed)
                ),
                Ok(Some(warn)) => format!("Secret sudo mis à jour — ALERTE {warn}"),
                Err(err) => {
                    s.config.sudo.password_secret = prev;
                    format!("Refus : {}", safe_err(&err))
                }
            };
            (msg, s.build_snapshot())
        };
        if let Some(w) = weak.upgrade() {
            flash(&w, msg);
            apply_snapshot(&w, snap);
        }
    });
}

fn wire_settings_level_callbacks(ui: &MaloMainWindow, state: &Rc<RefCell<UiState>>) {
    let weak = ui.as_weak();
    let st = Rc::clone(state);
    ui.on_preview_level(move |lvl| {
        let preview_opt = {
            let s = st.borrow();
            u8::try_from(lvl)
                .ok()
                .and_then(|v| SecurityLevel::from_u8(v).ok())
                .map(|target| format_level_preview(s.config.security_level, target))
        };
        if let Some(text) = preview_opt
            && let Some(w) = weak.upgrade()
        {
            w.set_selected_preview_level(lvl);
            w.set_level_preview_text(text.into());
        }
    });

    let weak = ui.as_weak();
    let st = Rc::clone(state);
    ui.on_apply_level(move |lvl| {
        let (msg, refreshed_preview, snap) = {
            let mut s = st.borrow_mut();
            let Some(target) = u8::try_from(lvl)
                .ok()
                .and_then(|v| SecurityLevel::from_u8(v).ok())
            else {
                return;
            };
            let prev = s.config.security_level;
            let msg = if target == SecurityLevel::SystemShield {
                "Niveau 3 requiert élévation manuelle : exécutez `malo level script` (cf. docs/INSTALL_LEVEL3.md). Aucune élévation silencieuse.".to_owned()
            } else if prev == SecurityLevel::SystemShield {
                "Rétrogradation depuis le Niveau 3 refusée dans l'UI : suivez la procédure de retour arrière de docs/INSTALL_LEVEL3.md.".to_owned()
            } else if prev == target {
                format!("Déjà au Niveau {} ({}).", target.as_u8(), target.label_fr())
            } else {
                s.config.security_level = target;
                let detail = format!("transition niveau {} -> {}", prev.as_u8(), target.as_u8());
                match s.save_config(AuditCategory::Level, "level_change", &detail, prev) {
                    Ok(None) => format!("Niveau {} ({}) activé.", target.as_u8(), target.label_fr()),
                    Ok(Some(warn)) => format!(
                        "Niveau {} ({}) activé — ALERTE {warn}",
                        target.as_u8(),
                        target.label_fr()
                    ),
                    Err(err) => {
                        s.config.security_level = prev;
                        format!("Erreur : {}", safe_err(&err))
                    }
                }
            };
            let current_level = s.config.security_level;
            let refreshed_preview = format_level_preview(current_level, target);
            (msg, refreshed_preview, s.build_snapshot())
        };
        if let Some(w) = weak.upgrade() {
            flash(&w, msg);
            w.set_selected_preview_level(lvl);
            w.set_level_preview_text(refreshed_preview.into());
            apply_snapshot(&w, snap);
        }
    });
}

fn wire_settings_timeout_callback(ui: &MaloMainWindow, state: &Rc<RefCell<UiState>>) {
    let weak = ui.as_weak();
    let st = Rc::clone(state);
    ui.on_save_timeout(move |raw| {
        let Ok(val) = raw.trim().parse::<u64>() else {
            if let Some(w) = weak.upgrade() {
                flash(&w, format!(
                        "Timeout invalide : entier entre {MIN_TIMEOUT_SECONDS} et {MAX_TIMEOUT_SECONDS} attendu."
                    )
                    );
            }
            return;
        };
        let (msg, snap) = {
            let mut s = st.borrow_mut();
            let prev = s.config.guard.timeout_seconds;
            let prev_level = s.config.security_level;
            s.config.guard.timeout_seconds = val;
            let detail = format!("timeout {prev}s -> {val}s");
            let msg = match s.save_config(
                AuditCategory::Guard,
                "timeout_change",
                &detail,
                prev_level,
            ) {
                Ok(None) => format!("Timeout mis à jour : {val} s."),
                Ok(Some(warn)) => format!("Timeout mis à jour ({val} s) — ALERTE {warn}"),
                Err(err) => {
                    s.config.guard.timeout_seconds = prev;
                    format!("Refus : {}", safe_err(&err))
                }
            };
            (msg, s.build_snapshot())
        };
        if let Some(w) = weak.upgrade() {
            flash(&w, msg);
            apply_snapshot(&w, snap);
        }
    });
}

fn wire_settings_notify_callback(ui: &MaloMainWindow, state: &Rc<RefCell<UiState>>) {
    let weak = ui.as_weak();
    let st = Rc::clone(state);
    ui.on_toggle_notify_before_popup(move |enabled| {
        let (msg, snap) = {
            let mut s = st.borrow_mut();
            let prev = s.config.guard.notify_before_popup;
            let prev_level = s.config.security_level;
            s.config.guard.notify_before_popup = enabled;
            let detail = format!("notify_before_popup {prev} -> {enabled}");
            let msg = match s.save_config(
                AuditCategory::Guard,
                "notify_mode_change",
                &detail,
                prev_level,
            ) {
                Ok(None) => {
                    if enabled {
                        "Mode notification activé : une notification compacte précédera chaque fenêtre."
                            .to_owned()
                    } else {
                        "Mode fenêtre directe activé : les demandes s'ouvriront immédiatement."
                            .to_owned()
                    }
                }
                Ok(Some(warn)) => format!("Mode mis à jour — ALERTE {warn}"),
                Err(err) => {
                    s.config.guard.notify_before_popup = prev;
                    format!("Refus : {}", safe_err(&err))
                }
            };
            (msg, s.build_snapshot())
        };
        if let Some(w) = weak.upgrade() {
            flash(&w, msg);
            apply_snapshot(&w, snap);
        }
    });
}

fn wire_settings_popup_callback(ui: &MaloMainWindow, state: &Rc<RefCell<UiState>>) {
    let weak = ui.as_weak();
    let st = Rc::clone(state);
    ui.on_trigger_popup_demo(move || {
        let has_gui = st.borrow().has_gui_session;
        let req = match crate::popup::demo_popup_request() {
            Ok(r) => r,
            Err(err) => {
                if let Some(w) = weak.upgrade() {
                    flash(&w, format!("Erreur pop-up : {}", safe_err(&err)));
                }
                return;
            }
        };
        let dark_mode = weak.upgrade().map(|w| w.get_dark_mode());
        let weak_done = weak.clone();
        let st_done = Rc::clone(&st);
        match crate::popup::show_popup_nonblocking(&req, has_gui, dark_mode, move |resp| {
            let reason = if resp.human_reason.is_empty() {
                String::new()
            } else {
                format!(" ({})", strip_unsafe_display_chars(&resp.human_reason))
            };
            let msg = format!(
                "Simulation pop-up terminée : {}{reason}",
                approval_decision_fr(resp.decision)
            );
            st_done.borrow_mut().active_popup = None;
            if let Some(w) = weak_done.upgrade() {
                flash(&w, msg);
            }
        }) {
            Ok(handle) => {
                st.borrow_mut().active_popup = Some(ActiveModal::Approval { _popup: handle });
            }
            Err(err) => {
                if let Some(w) = weak.upgrade() {
                    flash(&w, format!("Pop-up impossible : {}", safe_err(&err)));
                }
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    type TestResult = std::result::Result<(), Box<dyn std::error::Error>>;

    fn test_paths(dir: &Path) -> AppPaths {
        AppPaths {
            portable: true,
            config_dir: dir.to_path_buf(),
            state_dir: dir.to_path_buf(),
            runtime_dir: dir.join("runtime"),
            config_file: dir.join("malo.toml"),
            audit_file: dir.join("audit.jsonl"),
            audit_state_file: dir.join("audit.state"),
            audit_anchor_file: dir.join("audit.head"),
            vault_file: dir.join("vault.enc.json"),
            vault_key_file: dir.join("vault.key"),
            socket_file: dir.join("runtime/malo.sock"),
        }
    }

    #[test]
    fn load_config_strict_never_silently_replaces_corrupt_or_symlink_file() -> TestResult {
        let tmp = tempfile::tempdir()?;
        let paths = test_paths(tmp.path());

        // Missing file -> default allowed
        assert_eq!(
            load_config_strict(&paths)?.security_level,
            SecurityLevel::Portable
        );

        // Corrupt existing file -> MUST return Err!
        std::fs::write(&paths.config_file, "invalid = [toml")?;
        assert!(load_config_strict(&paths).is_err());

        // Symlink config -> MUST return Err!
        #[cfg(unix)]
        {
            let real = tmp.path().join("other.toml");
            std::fs::write(&real, "schema_version = 1\n")?;
            std::fs::remove_file(&paths.config_file)?;
            std::os::unix::fs::symlink(&real, &paths.config_file)?;
            assert!(load_config_strict(&paths).is_err());
        }
        Ok(())
    }

    #[test]
    fn read_only_state_blocks_save_and_filters_audit_before_truncation() -> TestResult {
        let tmp = tempfile::tempdir()?;
        let paths = test_paths(tmp.path());
        let mut state = UiState {
            paths: paths.clone(),
            flavor: OsPathFlavor::Linux,
            config: MaloConfig::default(),
            config_load_error: Some("TOML corrompu".to_owned()),
            vault: VaultFile::default(),
            vault_load_error: None,
            audit_filter: "ssh".to_owned(),
            guard_search: String::new(),
            ssh_search: String::new(),
            vault_search: String::new(),
            audit_search: String::new(),
            audit_cache: Vec::new(),
            audit_ok: true,
            audit_status_detail: String::new(),
            has_gui_session: false,
            active_popup: None,
        };
        assert!(
            state
                .save_config(
                    AuditCategory::System,
                    "test",
                    "blocked",
                    SecurityLevel::Portable
                )
                .is_err()
        );

        // Push 1 old SSH entry followed by 120 guard entries (> MAX_DISPLAY_AUDIT_ROWS = 100)
        append_audit_entry(
            &paths.audit_file,
            &paths.audit_anchor_file,
            &AuditEventInput {
                category: AuditCategory::Ssh,
                action: "ssh_exec",
                decision: AuditDecision::Deny,
                target: "old-ssh-host",
                actor: "cli",
                risk: AuditRisk::High,
                detail: "old",
            },
        )?;
        for i in 0..120 {
            append_audit_entry(
                &paths.audit_file,
                &paths.audit_anchor_file,
                &AuditEventInput {
                    category: AuditCategory::Guard,
                    action: "read",
                    decision: AuditDecision::Deny,
                    target: &format!("/vault/{i}"),
                    actor: "pid:1",
                    risk: AuditRisk::Medium,
                    detail: "newer",
                },
            )?;
        }
        state.reload_audit_cache();
        let snap = state.build_snapshot();
        assert_eq!(snap.filtered_rows.len(), 1);
        assert_eq!(
            snap.filtered_rows.first().map(|r| r.target.as_str()),
            Some("old-ssh-host")
        );
        Ok(())
    }

    #[test]
    fn level_preview_uses_launchdaemon_for_macos_and_warns_no_elevation() {
        let text = format_level_preview(SecurityLevel::Portable, SecurityLevel::SystemShield);
        assert!(text.contains("LaunchDaemon"));
        assert!(text.contains("fail-closed"));
    }

    #[test]
    fn vault_snapshot_exposes_metadata_only_and_alert_mascot_on_vault_error() -> TestResult {
        let tmp = tempfile::tempdir()?;
        let paths = test_paths(tmp.path());
        let mut vault = VaultFile::default();
        let key = [0x55_u8; 32];
        let nonce = [0x12_u8; 12];
        vault.upsert_secret(
            &key,
            &nonce,
            "api-demo",
            SecretKind::ApiKey,
            None,
            "Clé démo",
            "sk_never_displayed_in_ui",
        )?;
        let ok_state = UiState {
            paths: paths.clone(),
            flavor: OsPathFlavor::Linux,
            config: MaloConfig::default(),
            config_load_error: None,
            vault,
            vault_load_error: None,
            audit_filter: "all".to_owned(),
            guard_search: String::new(),
            ssh_search: String::new(),
            vault_search: String::new(),
            audit_search: String::new(),
            audit_cache: Vec::new(),
            audit_ok: true,
            audit_status_detail: String::new(),
            has_gui_session: false,
            active_popup: None,
        };
        let snap = ok_state.build_snapshot();
        assert_eq!(snap.vault_count, 1);
        assert_eq!(snap.mascot_state, "calm");
        assert_eq!(
            snap.secret_rows.first().map(|r| r.env_var.as_str()),
            Some("API_DEMO")
        );

        let err_state = UiState {
            vault_load_error: Some("vault.enc.json corrompu".to_owned()),
            ..ok_state
        };
        assert_eq!(err_state.build_snapshot().mascot_state, "alert");
        Ok(())
    }
}
