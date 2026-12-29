//! UI-agnostic domain controller for `malo-ui`.
//! Extracted faithfully from the audited Slint controller: preserves 100% of strict config/vault
//! loading, read-only corruption guards, mandatory audit rollbacks, secret zeroizing, SSH host
//! CRUD, exact 60 s dev grant inspection/revocation, repo governance, and level transitions.

use std::path::Path;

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
use malo_core::levels::{SecurityLevel, preview_transition};
use malo_core::paths::OsPathFlavor;
use malo_core::policy::{GuardPolicy, PolicyDecision, reserved_read_target};
use malo_core::sanitize::strip_unsafe_display_chars;
use malo_core::ssh::{SshFilterOutcome, evaluate_ssh_request};
use malo_core::vault::{SecretKind, VaultFile};
use malo_os::fs_safe::{
    append_audit_entry, read_regular_bounded, validate_secure_regular_file, verify_audit_files,
    write_atomic_nofollow, write_repo_file_atomic_nofollow,
};
use malo_os::vault_fs::{load_or_create_vault_key, load_vault_strict, mutate_vault_locked};
use malo_os::{AppPaths, PlatformInfo, boot_grants, ssh_grants};
use zeroize::Zeroizing;

pub const MAX_DISPLAY_AUDIT_ROWS: usize = 100;
pub const MAX_RECENT_OVERVIEW_ROWS: usize = 12;

#[derive(Clone, Debug, Default)]
pub struct RuleView {
    pub index: usize,
    pub kind: &'static str, // "dossier" | "glob"
    pub pattern: String,
    pub label: String,
    pub strict: bool,
}

#[derive(Clone, Debug, Default)]
pub struct HostView {
    pub index: usize,
    pub alias: String,
    pub environment: String, // "dev" | "staging" | "prod"
    pub target: String,
    pub auth_label: String,
    pub user: String,
    pub addr: String,
    pub port: String,
    pub identity_file: String,
    pub has_password: bool,
}

#[derive(Clone, Debug, Default)]
pub struct GrantView {
    pub id: String,
    pub short_id: String,
    pub alias: String,
    pub label: String,
    pub time: String,
}

#[derive(Clone, Debug, Default)]
pub struct BootGrantView {
    pub id: String,
    pub short_id: String,
    pub category: String,
    pub scope: String,
    pub label: String,
    pub uses: u64,
    pub time: String,
}

#[derive(Clone, Debug, Default)]
pub struct SecretView {
    pub name: String,
    pub kind: String,
    pub kind_index: usize,
    pub env_var: String,
    pub description: String,
    pub fingerprint: String,
    pub use_count: u64,
}

#[derive(Clone, Debug, Default)]
pub struct AuditView {
    pub seq: String,
    pub time: String,
    pub category: &'static str,
    pub decision: &'static str,
    pub risk: &'static str,
    pub target: String,
    pub detail: String,
}

#[derive(Clone, Debug, Default)]
pub struct FindingView {
    pub severity: &'static str,
    pub rule_id: String,
    pub location: String,
    pub message: String,
    pub fingerprint: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ToastKind {
    Info,
    Success,
    Warning,
    Error,
}

#[must_use]
pub fn toast_kind_for(msg: &str) -> ToastKind {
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
        ToastKind::Error
    } else if is_warning {
        ToastKind::Warning
    } else if is_success {
        ToastKind::Success
    } else {
        ToastKind::Info
    }
}

pub fn safe_err(err: &MaloError) -> String {
    strip_unsafe_display_chars(&err.to_string())
}

fn text_matches(query: &str, haystack: &str) -> bool {
    let q = query.trim().to_lowercase();
    q.is_empty() || haystack.to_lowercase().contains(&q)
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

fn risk_label_fr(risk: AuditRisk) -> &'static str {
    match risk {
        AuditRisk::Low => "Faible",
        AuditRisk::Medium => "Moyen",
        AuditRisk::High => "Élevé",
    }
}

const fn secret_kind_index(kind: SecretKind) -> usize {
    match kind {
        SecretKind::ApiKey => 0,
        SecretKind::Token => 1,
        SecretKind::Password => 2,
        SecretKind::Generic => 3,
    }
}

const fn index_to_secret_kind(idx: usize) -> SecretKind {
    match idx {
        1 => SecretKind::Token,
        2 => SecretKind::Password,
        3 => SecretKind::Generic,
        _ => SecretKind::ApiKey,
    }
}

pub const fn index_to_env(idx: usize) -> Environment {
    match idx {
        1 => Environment::Staging,
        2 => Environment::Prod,
        _ => Environment::Dev,
    }
}

fn audit_entry_to_view(e: &AuditEntry) -> AuditView {
    AuditView {
        seq: e.seq.to_string(),
        time: strip_unsafe_display_chars(&e.timestamp),
        category: category_label_fr(e.category),
        decision: decision_label_fr(e.decision),
        risk: risk_label_fr(e.risk),
        target: strip_unsafe_display_chars(&e.target),
        detail: strip_unsafe_display_chars(&e.detail),
    }
}

/// Strict TOML loader: ONLY `NotFound` defaults. Any symlink/permission/parse error fails read-only.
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

#[derive(Clone, Debug)]
pub struct Snapshot {
    pub platform_summary: String,
    pub security_level: u8,
    pub level_label: &'static str,
    pub system_shield_state: &'static str,
    pub system_shield_badge: &'static str,
    pub system_shield_summary: String,
    pub system_shield_detail: String,
    pub audit_ok: bool,
    pub audit_status_label: &'static str,
    pub audit_status_detail: String,
    pub alert_mode: bool,
    pub portable: bool,
    pub rules_count: usize,
    pub hosts_count: usize,
    pub vault_count: usize,
    pub rules: Vec<RuleView>,
    pub hosts: Vec<HostView>,
    pub secrets: Vec<SecretView>,
    pub recent_audit: Vec<AuditView>,
    pub audit_rows: Vec<AuditView>,
    pub timeout_str: String,
    pub notify_before_popup: bool,
    pub allow_prod_approved: bool,
    pub allow_raw_approved: bool,
    pub allow_sudo_approved: bool,
    pub dev_grant_cooldown_seconds: u64,
    pub sudo_secret_name: String,
}

pub struct MaloBackend {
    pub paths: AppPaths,
    flavor: OsPathFlavor,
    platform_summary: String,
    pub config: MaloConfig,
    pub config_load_error: Option<String>,
    pub vault: VaultFile,
    pub vault_load_error: Option<String>,
    pub audit_filter: String,
    pub guard_search: String,
    pub ssh_search: String,
    pub vault_search: String,
    pub audit_search: String,
    audit_cache: Vec<AuditEntry>,
    pub audit_ok: bool,
    pub audit_status_detail: String,
    pub has_gui_session: bool,
    pub dev_grants: Vec<GrantView>,
    pub boot_grants: Vec<BootGrantView>,
    pub grant_error: String,
    pub initial_alert: Option<String>,
    pub is_synthetic: bool,
}

impl MaloBackend {
    #[must_use]
    pub fn load(paths: &AppPaths, platform: &PlatformInfo) -> Self {
        let (config, config_load_error) = match load_config_strict(paths) {
            Ok(cfg) => (cfg, None),
            Err(err) => (MaloConfig::default(), Some(safe_err(&err))),
        };
        let (vault, vault_load_error) = match load_vault_strict(&paths.vault_file) {
            Ok(v) => (v, None),
            Err(err) => (VaultFile::default(), Some(safe_err(&err))),
        };
        let wsl_tag = if platform.is_wsl2 { " (WSL2)" } else { "" };
        let platform_summary = format!(
            "{}{wsl_tag} · {}",
            platform.os_name,
            strip_unsafe_display_chars(&paths.config_dir.display().to_string())
        );
        let initial_alert = match (config_load_error.as_deref(), vault_load_error.as_deref()) {
            (Some(c), Some(v)) => Some(format!(
                "ALERTE : malo.toml ({c}) et coffre ({v}) invalides — lecture seule"
            )),
            (Some(c), None) => Some(format!("ALERTE : malo.toml invalide (lecture seule) : {c}")),
            (None, Some(v)) => Some(format!("ALERTE : coffre invalide (lecture seule) : {v}")),
            (None, None) => None,
        };
        let mut backend = Self {
            paths: paths.clone(),
            flavor: platform.flavor,
            platform_summary,
            config,
            config_load_error,
            vault,
            vault_load_error,
            audit_filter: "all".to_owned(),
            guard_search: String::new(),
            ssh_search: String::new(),
            vault_search: String::new(),
            audit_search: String::new(),
            audit_cache: Vec::new(),
            audit_ok: true,
            audit_status_detail: String::new(),
            has_gui_session: platform.has_gui_session,
            dev_grants: Vec::new(),
            boot_grants: Vec::new(),
            grant_error: String::new(),
            initial_alert,
            is_synthetic: false,
        };
        backend.reload_audit_cache();
        backend.refresh_grants();
        backend
    }

    /// Creates a purely synthetic in-memory backend for headless visual demos & captures.
    #[must_use]
    pub fn synthetic_demo() -> Self {
        let mut config = MaloConfig {
            security_level: SecurityLevel::Hardened,
            ..MaloConfig::default()
        };
        config.guard.protected_dirs.push(DirRule {
            path: "/srv/atelier/archives".to_owned(),
            actions: vec![AccessKind::Read, AccessKind::Write],
            strict: true,
            label: "Archives sensibles".to_owned(),
        });
        config.ssh.hosts.push(SshHost::simple(
            "dev".to_owned(),
            Environment::Dev,
            "demo@dev.example.test:22".to_owned(),
        ));
        config.ssh.hosts.push(SshHost::simple(
            "recette".to_owned(),
            Environment::Staging,
            "demo@staging.example.test:22".to_owned(),
        ));
        config.ssh.hosts.push(SshHost::simple(
            "prod-api".to_owned(),
            Environment::Prod,
            "ops@prod.example.test:22".to_owned(),
        ));
        let mut vault = VaultFile::default();
        let _ = vault.upsert_secret(
            &[0x42_u8; 32],
            &[0x13_u8; 12],
            "stripe-live",
            SecretKind::ApiKey,
            Some("STRIPE_KEY"),
            "Passerelle facturation",
            "sk_demo_placeholder_not_real",
        );
        let _ = vault.upsert_secret(
            &[0x42_u8; 32],
            &[0x14_u8; 12],
            "github-token",
            SecretKind::Token,
            Some("GH_TOKEN"),
            "Jeton dépôts GitHub",
            "ghp_demo_placeholder_not_real",
        );
        let _ = vault.upsert_secret(
            &[0x42_u8; 32],
            &[0x15_u8; 12],
            "db-root-dev",
            SecretKind::Password,
            Some("DB_PASS"),
            "Base MariaDB dev",
            "demo_pass_placeholder",
        );
        let demo_paths = AppPaths {
            portable: true,
            config_dir: "/home/demo/.config/malo".into(),
            state_dir: "/home/demo/.local/state/malo".into(),
            runtime_dir: "/run/user/1000/malo".into(),
            config_file: "/home/demo/.config/malo/malo.toml".into(),
            audit_file: "/home/demo/.local/state/malo/audit.jsonl".into(),
            audit_state_file: "/home/demo/.local/state/malo/audit.state".into(),
            audit_anchor_file: "/home/demo/.local/state/malo/audit.head".into(),
            vault_file: "/home/demo/.config/malo/vault.enc.json".into(),
            vault_key_file: "/home/demo/.config/malo/vault.key".into(),
            socket_file: "/run/user/1000/malo/malo.sock".into(),
        };
        let audit_cache = vec![
            AuditEntry {
                seq: 172,
                prev_hash: String::new(),
                entry_hash: String::new(),
                timestamp: "09:05:30".to_owned(),
                category: AuditCategory::Ssh,
                action: "ssh_exec".to_owned(),
                decision: AuditDecision::Allow,
                target: "dev · uptime".to_owned(),
                actor: "cli".to_owned(),
                risk: AuditRisk::Low,
                detail: "accord dev".to_owned(),
            },
            AuditEntry {
                seq: 173,
                prev_hash: String::new(),
                entry_hash: String::new(),
                timestamp: "09:06:41".to_owned(),
                category: AuditCategory::Guard,
                action: "read".to_owned(),
                decision: AuditDecision::Deny,
                target: "/srv/atelier/archives".to_owned(),
                actor: "agent".to_owned(),
                risk: AuditRisk::High,
                detail: "accès direct bloqué".to_owned(),
            },
            AuditEntry {
                seq: 174,
                prev_hash: String::new(),
                entry_hash: String::new(),
                timestamp: "09:07:00".to_owned(),
                category: AuditCategory::Ssh,
                action: "ssh_exec".to_owned(),
                decision: AuditDecision::Allow,
                target: "dev · mariadb -e 'SELECT 1'".to_owned(),
                actor: "cli".to_owned(),
                risk: AuditRisk::Medium,
                detail: "lecture SQL".to_owned(),
            },
        ];
        Self {
            paths: demo_paths,
            flavor: OsPathFlavor::Linux,
            platform_summary: "Debian (WSL2) · /home/demo/.config/malo".to_owned(),
            config,
            config_load_error: None,
            vault,
            vault_load_error: None,
            audit_filter: "all".to_owned(),
            guard_search: String::new(),
            ssh_search: String::new(),
            vault_search: String::new(),
            audit_search: String::new(),
            audit_cache,
            audit_ok: true,
            audit_status_detail: "Chaîne vérifiée (174 entrées)".to_owned(),
            has_gui_session: false,
            dev_grants: vec![GrantView {
                id: "a".repeat(64),
                short_id: "a8f19c4b02de".to_owned(),
                alias: "dev".to_owned(),
                label: "mariadb (lecture)".to_owned(),
                time: "2026-12-28 09:07:00".to_owned(),
            }],
            boot_grants: Vec::new(),
            grant_error: String::new(),
            initial_alert: None,
            is_synthetic: true,
        }
    }

    pub fn reload_audit_cache(&mut self) {
        if self.is_synthetic {
            return;
        }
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

    pub fn refresh_grants(&mut self) {
        if self.is_synthetic {
            return;
        }
        let mut rows = Vec::new();
        let mut errors = Vec::new();
        if ssh_grants::SUPPORTED {
            match ssh_grants::list(&self.paths) {
                Ok(saved) => {
                    rows.extend(saved.into_iter().map(|g| GrantView {
                        short_id: g.id.get(..12).unwrap_or(&g.id).to_owned(),
                        id: g.id,
                        alias: g.alias,
                        label: g.label,
                        time: malo_core::time::format_epoch_rfc3339(g.last_used_ns / 1_000_000_000),
                    }));
                }
                Err(err) => errors.push(format!("Lecture impossible : {}", safe_err(&err))),
            }
        } else {
            errors.push("Stockage privé non pris en charge sur cette plateforme.".to_owned());
        }
        self.dev_grants = rows;
        self.boot_grants = match boot_grants::list(&self.paths) {
            Ok(saved) => saved
                .into_iter()
                .map(|g| BootGrantView {
                    short_id: g.id.get(..12).unwrap_or(&g.id).to_owned(),
                    id: g.id,
                    category: strip_unsafe_display_chars(&g.category),
                    scope: strip_unsafe_display_chars(&g.scope),
                    label: strip_unsafe_display_chars(&g.label),
                    uses: g.use_count,
                    time: malo_core::time::format_epoch_rfc3339(g.created_secs),
                })
                .collect(),
            Err(err) => {
                errors.push(format!(
                    "Lecture accords session impossible : {}",
                    safe_err(&err)
                ));
                Vec::new()
            }
        };
        self.grant_error = errors.join(" · ");
    }

    #[must_use]
    pub fn snapshot(&self) -> Snapshot {
        let mut rules: Vec<RuleView> = Vec::new();
        for (idx, d) in self.config.guard.protected_dirs.iter().enumerate() {
            rules.push(RuleView {
                index: idx,
                kind: "dossier",
                pattern: strip_unsafe_display_chars(&d.path),
                label: strip_unsafe_display_chars(&d.label),
                strict: d.strict,
            });
        }
        for (idx, f) in self.config.guard.protected_files.iter().enumerate() {
            rules.push(RuleView {
                index: idx,
                kind: "glob",
                pattern: strip_unsafe_display_chars(&f.glob),
                label: strip_unsafe_display_chars(&f.label),
                strict: f.strict,
            });
        }
        let rules_count = rules.len();
        rules.retain(|r| {
            text_matches(&self.guard_search, &r.pattern)
                || text_matches(&self.guard_search, &r.label)
                || text_matches(&self.guard_search, r.kind)
        });

        let mut hosts: Vec<HostView> = self
            .config
            .ssh
            .hosts
            .iter()
            .enumerate()
            .map(|(idx, h)| {
                let mut target = strip_unsafe_display_chars(&h.target);
                if let Some(ref jump) = h.jump_host {
                    target.push_str(" · via -J ");
                    target.push_str(&strip_unsafe_display_chars(jump));
                }
                let auth_label = match (h.identity_file.is_some(), h.password_secret.is_some()) {
                    (true, true) => "clé + mdp",
                    (true, false) => "clé",
                    (false, true) => "mdp coffre",
                    (false, false) => "agent SSH",
                };
                let (u, host_part, p) = malo_core::ssh_ops::split_ssh_target(&h.target);
                HostView {
                    index: idx,
                    alias: strip_unsafe_display_chars(&h.alias),
                    environment: h.environment.as_str().to_owned(),
                    target,
                    auth_label: auth_label.to_owned(),
                    user: u.unwrap_or("").to_owned(),
                    addr: host_part.to_owned(),
                    port: p.unwrap_or("").to_owned(),
                    identity_file: h.identity_file.as_deref().unwrap_or("").to_owned(),
                    has_password: h.password_secret.is_some(),
                }
            })
            .collect();
        let hosts_count = hosts.len();
        hosts.retain(|h| {
            text_matches(&self.ssh_search, &h.alias)
                || text_matches(&self.ssh_search, &h.target)
                || text_matches(&self.ssh_search, &h.environment)
        });

        let mut secrets: Vec<SecretView> = self
            .vault
            .entries
            .iter()
            .map(|e| SecretView {
                name: strip_unsafe_display_chars(&e.name),
                kind: e.kind.label_fr().to_owned(),
                kind_index: secret_kind_index(e.kind),
                env_var: strip_unsafe_display_chars(&e.env_var_default),
                description: strip_unsafe_display_chars(&e.description),
                fingerprint: strip_unsafe_display_chars(&e.fingerprint),
                use_count: e.use_count,
            })
            .collect();
        let vault_count = secrets.len();
        secrets.retain(|s| {
            text_matches(&self.vault_search, &s.name)
                || text_matches(&self.vault_search, &s.env_var)
                || text_matches(&self.vault_search, &s.description)
        });

        let recent_audit = self
            .audit_cache
            .iter()
            .rev()
            .take(MAX_RECENT_OVERVIEW_ROWS)
            .map(audit_entry_to_view)
            .collect();
        let audit_rows = self
            .audit_cache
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
            .map(audit_entry_to_view)
            .collect();

        let shield = malo_ipc::inspect_system_shield();
        let alert_mode =
            !self.audit_ok || self.config_load_error.is_some() || self.vault_load_error.is_some();

        Snapshot {
            platform_summary: self.platform_summary.clone(),
            security_level: self.config.security_level.as_u8(),
            level_label: self.config.security_level.label_fr(),
            system_shield_state: shield.kind.state_key(),
            system_shield_badge: shield.kind.badge_fr(),
            system_shield_summary: shield.summary,
            system_shield_detail: shield.detail,
            audit_ok: self.audit_ok,
            audit_status_label: if self.audit_ok {
                "Chaîne vérifiée"
            } else {
                "Altération détectée"
            },
            audit_status_detail: self.audit_status_detail.clone(),
            alert_mode,
            portable: self.paths.portable,
            rules_count,
            hosts_count,
            vault_count,
            rules,
            hosts,
            secrets,
            recent_audit,
            audit_rows,
            timeout_str: self.config.guard.timeout_seconds.to_string(),
            notify_before_popup: self.config.guard.notify_before_popup,
            allow_prod_approved: self.config.ssh.allow_prod_approved,
            allow_raw_approved: self.config.ssh.allow_raw_approved,
            allow_sudo_approved: self.config.sudo.allow_sudo_approved,
            dev_grant_cooldown_seconds: self.config.ssh.dev_grant_cooldown_seconds,
            sudo_secret_name: self
                .config
                .sudo
                .password_secret
                .as_deref()
                .map(strip_unsafe_display_chars)
                .unwrap_or_default(),
        }
    }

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
                        "écriture audit obligatoire (N2/N3) impossible, config restaurée : {}",
                        safe_err(&err)
                    )));
                }
                Some(self.audit_status_detail.clone())
            }
        };
        Ok(audit_warn)
    }

    pub fn add_guard_rule(
        &mut self,
        value: &str,
        label: &str,
        is_glob: bool,
        strict: bool,
    ) -> (String, bool) {
        let val = value.trim().to_owned();
        let lbl = label.trim().to_owned();
        let duplicate = if is_glob {
            self.config
                .guard
                .protected_files
                .iter()
                .any(|f| f.glob == val)
        } else {
            self.config
                .guard
                .protected_dirs
                .iter()
                .any(|d| d.path == val)
        };
        if duplicate {
            return (
                format!(
                    "Règle déjà présente : '{}'.",
                    strip_unsafe_display_chars(&val)
                ),
                false,
            );
        }
        let detail = format!(
            "ajout règle {} '{val}'",
            if is_glob { "glob" } else { "dossier" }
        );
        if is_glob {
            self.config.guard.protected_files.push(FileRule {
                glob: val,
                actions: vec![AccessKind::Read, AccessKind::Write],
                strict,
                label: lbl,
            });
        } else {
            self.config.guard.protected_dirs.push(DirRule {
                path: val,
                actions: vec![AccessKind::Read, AccessKind::Write],
                strict,
                label: lbl,
            });
        }
        let prev_level = self.config.security_level;
        match GuardPolicy::compile(&self.config, &self.paths.config_dir, &[], self.flavor).and_then(
            |_| self.save_config(AuditCategory::Guard, "guard_rule_add", &detail, prev_level),
        ) {
            Ok(None) => ("Règle enregistrée.".to_owned(), true),
            Ok(Some(warn)) => (format!("Règle enregistrée — ALERTE {warn}"), true),
            Err(err) => {
                if is_glob {
                    let _ = self.config.guard.protected_files.pop();
                } else {
                    let _ = self.config.guard.protected_dirs.pop();
                }
                (format!("Refus : {}", safe_err(&err)), false)
            }
        }
    }

    pub fn remove_guard_rule(&mut self, kind: &str, idx: usize) -> String {
        let prev_level = self.config.security_level;
        if kind == "dossier" && idx < self.config.guard.protected_dirs.len() {
            let removed = self.config.guard.protected_dirs.remove(idx);
            let detail = format!("retrait dossier '{}'", removed.path);
            match self.save_config(
                AuditCategory::Guard,
                "guard_rule_remove",
                &detail,
                prev_level,
            ) {
                Ok(None) => "Règle dossier retirée.".to_owned(),
                Ok(Some(w)) => format!("Règle dossier retirée — ALERTE {w}"),
                Err(err) => {
                    self.config.guard.protected_dirs.insert(idx, removed);
                    format!("Erreur (annulé) : {}", safe_err(&err))
                }
            }
        } else if kind == "glob" && idx < self.config.guard.protected_files.len() {
            let removed = self.config.guard.protected_files.remove(idx);
            let detail = format!("retrait glob '{}'", removed.glob);
            match self.save_config(
                AuditCategory::Guard,
                "guard_rule_remove",
                &detail,
                prev_level,
            ) {
                Ok(None) => "Règle glob retirée.".to_owned(),
                Ok(Some(w)) => format!("Règle glob retirée — ALERTE {w}"),
                Err(err) => {
                    self.config.guard.protected_files.insert(idx, removed);
                    format!("Erreur (annulé) : {}", safe_err(&err))
                }
            }
        } else {
            "Règle introuvable.".to_owned()
        }
    }

    /// Evaluates a rule test using the EXACT `canonical_path` reserved check as `guard request`.
    #[must_use]
    pub fn test_guard_rule(&self, raw_path: &str, is_write: bool) -> (String, u8) {
        let action = if is_write {
            AccessKind::Write
        } else {
            AccessKind::Read
        };
        match GuardPolicy::compile(&self.config, &self.paths.config_dir, &[], self.flavor) {
            Err(err) => (format!("Erreur config : {}", safe_err(&err)), 2),
            Ok(policy) => match policy.evaluate(Path::new(raw_path.trim()), action) {
                PolicyDecision::Protected {
                    rule_label,
                    strict,
                    canonical_path,
                    ..
                } => {
                    let shown = if rule_label.trim().is_empty() {
                        canonical_path.clone()
                    } else {
                        rule_label
                    };
                    let tip = if is_write {
                        "Aucune demande d’écriture possible."
                    } else if reserved_read_target(Path::new(&canonical_path)) {
                        "Cible coffre/clé réservée — utiliser malo vault request."
                    } else {
                        "Lecture unique : malo guard request /chemin/fichier -m \"motif\""
                    };
                    (
                        format!(
                            "Accès direct bloqué ({}) · {} · {tip}",
                            if strict { "strict" } else { "standard" },
                            strip_unsafe_display_chars(&shown),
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
    }

    pub fn add_ssh_host(
        &mut self,
        alias: &str,
        env_idx: usize,
        user: &str,
        host: &str,
        port: &str,
        identity: &str,
        password: &Zeroizing<String>,
    ) -> (String, bool) {
        let res: Result<String> = (|| {
            let alias_clean = alias.trim();
            let env = index_to_env(env_idx);
            let target = malo_core::config::build_ssh_target_from_parts(user, host, port)?;
            let id_clean = identity.trim();
            let identity_file = if id_clean.is_empty() {
                None
            } else {
                malo_core::config::validate_ssh_identity_file(id_clean)?;
                Some(id_clean.to_owned())
            };
            let password_secret = if password.is_empty() {
                None
            } else {
                if let Some(ref err_msg) = self.vault_load_error {
                    return Err(MaloError::Vault(format!(
                        "coffre en lecture seule ({err_msg})"
                    )));
                }
                malo_core::vault::validate_secret_value(password)?;
                Some(malo_core::config::default_ssh_password_secret_name(
                    alias_clean,
                )?)
            };
            let mut h = SshHost::simple(alias_clean.to_owned(), env, target);
            h.identity_file = identity_file;
            h.password_secret.clone_from(&password_secret);
            self.config.ssh.hosts.push(h);
            if let Err(err) = self.config.validate(self.flavor) {
                let _ = self.config.ssh.hosts.pop();
                return Err(err);
            }
            if let Some(ref sec_name) = password_secret {
                let key = load_or_create_vault_key(&self.paths.vault_key_file)?;
                let nonce = malo_os::generate_random_bytes::<12>()?;
                let desc = format!("Mot de passe SSH ({alias_clean})");
                let updated = mutate_vault_locked(&self.paths.vault_file, |v| {
                    let _ = v.upsert_secret(
                        &key,
                        &nonce,
                        sec_name,
                        SecretKind::Password,
                        None,
                        &desc,
                        password,
                    )?;
                    Ok((v.clone(), true))
                })?;
                self.vault = updated;
            }
            let detail = format!("ajout hôte SSH '{alias_clean}' ({})", env.as_str());
            let prev = self.config.security_level;
            match self.save_config(AuditCategory::Ssh, "ssh_host_add", &detail, prev) {
                Ok(None) => Ok("Hôte SSH enregistré.".to_owned()),
                Ok(Some(w)) => Ok(format!("Hôte SSH enregistré — ALERTE {w}")),
                Err(err) => {
                    let _ = self.config.ssh.hosts.pop();
                    Err(err)
                }
            }
        })();
        match res {
            Ok(m) => (m, true),
            Err(e) => (format!("Refus : {}", safe_err(&e)), false),
        }
    }

    pub fn remove_ssh_host(&mut self, idx: usize) -> String {
        if idx >= self.config.ssh.hosts.len() {
            return "Hôte introuvable.".to_owned();
        }
        let removed = self.config.ssh.hosts.remove(idx);
        let detail = format!("retrait hôte SSH '{}'", removed.alias);
        let prev = self.config.security_level;
        match self.save_config(AuditCategory::Ssh, "ssh_host_remove", &detail, prev) {
            Ok(None) => "Hôte SSH retiré.".to_owned(),
            Ok(Some(w)) => format!("Hôte SSH retiré — ALERTE {w}"),
            Err(err) => {
                self.config.ssh.hosts.insert(idx, removed);
                format!("Erreur (annulé) : {}", safe_err(&err))
            }
        }
    }

    pub fn update_ssh_host(
        &mut self,
        idx: usize,
        alias: &str,
        env_idx: usize,
        user: &str,
        host: &str,
        port: &str,
        identity: &str,
        password: &Zeroizing<String>,
        clear_password: bool,
    ) -> (String, bool) {
        if idx >= self.config.ssh.hosts.len() {
            return ("Hôte introuvable.".to_owned(), false);
        }
        let res: Result<String> = (|| {
            let alias_clean = alias.trim();
            if self
                .config
                .ssh
                .hosts
                .iter()
                .enumerate()
                .any(|(i, h)| i != idx && h.alias == alias_clean)
            {
                return Err(MaloError::Config(format!(
                    "un autre hôte porte déjà l'alias '{}'",
                    strip_unsafe_display_chars(alias_clean)
                )));
            }
            let env = index_to_env(env_idx);
            let target = malo_core::config::build_ssh_target_from_parts(user, host, port)?;
            let id_clean = identity.trim();
            let identity_file = if id_clean.is_empty() {
                None
            } else {
                malo_core::config::validate_ssh_identity_file(id_clean)?;
                Some(id_clean.to_owned())
            };
            let Some(prev_host) = self.config.ssh.hosts.get(idx).cloned() else {
                return Err(MaloError::Config("hôte introuvable".to_owned()));
            };
            let password_secret = if !password.is_empty() {
                if let Some(ref err_msg) = self.vault_load_error {
                    return Err(MaloError::Vault(format!(
                        "coffre en lecture seule ({err_msg})"
                    )));
                }
                malo_core::vault::validate_secret_value(password)?;
                Some(malo_core::config::default_ssh_password_secret_name(
                    alias_clean,
                )?)
            } else if clear_password {
                None
            } else {
                prev_host.password_secret.clone()
            };

            let mut updated = SshHost::simple(alias_clean.to_owned(), env, target);
            updated.identity_file = identity_file;
            updated.password_secret.clone_from(&password_secret);
            updated.jump_host.clone_from(&prev_host.jump_host);
            updated.tags.clone_from(&prev_host.tags);
            if let Some(slot) = self.config.ssh.hosts.get_mut(idx) {
                *slot = updated;
            }
            if let Err(err) = self.config.validate(self.flavor) {
                if let Some(slot) = self.config.ssh.hosts.get_mut(idx) {
                    *slot = prev_host;
                }
                return Err(err);
            }
            if !password.is_empty()
                && let Some(ref sec_name) = password_secret
            {
                let key = load_or_create_vault_key(&self.paths.vault_key_file)?;
                let nonce = malo_os::generate_random_bytes::<12>()?;
                let desc = format!("Mot de passe SSH ({alias_clean})");
                let updated_vault = mutate_vault_locked(&self.paths.vault_file, |v| {
                    let _ = v.upsert_secret(
                        &key,
                        &nonce,
                        sec_name,
                        SecretKind::Password,
                        None,
                        &desc,
                        password,
                    )?;
                    Ok((v.clone(), true))
                })?;
                self.vault = updated_vault;
            }
            let detail = format!(
                "modification hôte SSH '{}' -> '{}' ({})",
                prev_host.alias,
                alias_clean,
                env.as_str()
            );
            let prev_lvl = self.config.security_level;
            match self.save_config(AuditCategory::Ssh, "ssh_host_edit", &detail, prev_lvl) {
                Ok(None) => Ok(format!(
                    "Hôte '{}' mis à jour.",
                    strip_unsafe_display_chars(alias_clean)
                )),
                Ok(Some(w)) => Ok(format!("Hôte mis à jour — ALERTE {w}")),
                Err(err) => {
                    if let Some(slot) = self.config.ssh.hosts.get_mut(idx) {
                        *slot = prev_host;
                    }
                    Err(err)
                }
            }
        })();
        match res {
            Ok(m) => (m, true),
            Err(e) => (format!("Refus : {}", safe_err(&e)), false),
        }
    }

    #[must_use]
    pub fn simulate_ssh(&self, alias: &str, command: &str) -> (String, bool) {
        let cmds = vec![command.to_owned()];
        match evaluate_ssh_request(&self.config.ssh, alias.trim(), "simulation UI", &cmds) {
            SshFilterOutcome::Blocked { reason } => (
                format!("BLOQUÉ : {}", strip_unsafe_display_chars(&reason)),
                true,
            ),
            SshFilterOutcome::AllowedForApproval(req) => {
                if ssh_grants::SUPPORTED
                    && let Some(host) = self
                        .config
                        .ssh
                        .hosts
                        .iter()
                        .find(|h| h.alias == alias.trim())
                    && let Some(key) = malo_core::ssh_grants::candidate(alias.trim(), host, &req)
                {
                    let id = key.id(&self.paths.config_file, self.paths.portable);
                    let short = id.get(..12).unwrap_or(&id);
                    let cd = self.config.ssh.dev_grant_cooldown_seconds;
                    return match ssh_grants::list(&self.paths) {
                        Ok(rows) if rows.iter().any(|r| r.id == id) => (
                            format!(
                                "Accord enregistré · ID {short} · {cd} s min · notification requise"
                            ),
                            false,
                        ),
                        Ok(_) => (
                            format!("Mémorisable après validation · dev · ID {short} · {cd} s min"),
                            false,
                        ),
                        Err(e) => (format!("Magasin indisponible : {}", safe_err(&e)), true),
                    };
                }
                (
                    format!(
                        "Validation humaine · {} · {}",
                        req.overall_risk.label_fr(),
                        req.environment.as_str()
                    ),
                    false,
                )
            }
        }
    }

    pub fn revoke_grant(&mut self, id: &str) -> String {
        let msg = match ssh_grants::revoke(&self.paths, id) {
            Ok(true) => match append_audit_entry(
                &self.paths.audit_file,
                &self.paths.audit_anchor_file,
                &AuditEventInput {
                    category: AuditCategory::Ssh,
                    action: "ssh_grant_revoke",
                    decision: AuditDecision::Info,
                    target: id,
                    actor: "gui",
                    risk: AuditRisk::Low,
                    detail: "accord dev révoqué",
                },
            ) {
                Ok(_) => "Accord révoqué. Prochaine exécution soumise à validation.".to_owned(),
                Err(e) => format!("Accord révoqué — ALERTE audit : {}", safe_err(&e)),
            },
            Ok(false) => "Accord déjà retiré.".to_owned(),
            Err(e) => format!("Erreur de révocation : {}", safe_err(&e)),
        };
        self.reload_audit_cache();
        self.refresh_grants();
        msg
    }

    pub fn revoke_boot_grant(&mut self, id: &str) -> String {
        let msg = match boot_grants::revoke(&self.paths, id) {
            Ok(true) => match append_audit_entry(
                &self.paths.audit_file,
                &self.paths.audit_anchor_file,
                &AuditEventInput {
                    category: AuditCategory::Ssh,
                    action: "ssh_grant_revoke",
                    decision: AuditDecision::Info,
                    target: id,
                    actor: "gui",
                    risk: AuditRisk::Low,
                    detail: "accord jusqu'au redémarrage révoqué",
                },
            ) {
                Ok(_) => "Accord de session révoqué.".to_owned(),
                Err(e) => format!("Accord révoqué — ALERTE audit : {}", safe_err(&e)),
            },
            Ok(false) => "Accord de session déjà retiré.".to_owned(),
            Err(e) => format!("Erreur de révocation : {}", safe_err(&e)),
        };
        self.reload_audit_cache();
        self.refresh_grants();
        msg
    }

    pub fn clear_boot_grants(&mut self) -> String {
        let msg = match boot_grants::clear(&self.paths) {
            Ok(count) => match append_audit_entry(
                &self.paths.audit_file,
                &self.paths.audit_anchor_file,
                &AuditEventInput {
                    category: AuditCategory::Ssh,
                    action: "boot_grants_clear",
                    decision: AuditDecision::Info,
                    target: "session",
                    actor: "gui",
                    risk: AuditRisk::Low,
                    detail: &format!("{count} accord(s) jusqu'au redémarrage révoqué(s)"),
                },
            ) {
                Ok(_) => format!("{count} accord(s) de session révoqué(s)."),
                Err(e) => format!(
                    "{count} accord(s) retiré(s) — ALERTE audit : {}",
                    safe_err(&e)
                ),
            },
            Err(e) => format!("Erreur de nettoyage : {}", safe_err(&e)),
        };
        self.reload_audit_cache();
        self.refresh_grants();
        msg
    }

    pub fn save_secret(
        &mut self,
        name: &str,
        kind_idx: usize,
        env_var: &str,
        desc: &str,
        raw_value: &Zeroizing<String>,
    ) -> (String, bool) {
        let kind = index_to_secret_kind(kind_idx);
        let res: Result<(String, String)> = (|| {
            if let Some(ref err_msg) = self.vault_load_error {
                return Err(MaloError::Vault(format!(
                    "coffre en lecture seule ({err_msg})"
                )));
            }
            let key = load_or_create_vault_key(&self.paths.vault_key_file)?;
            let nonce = malo_os::generate_random_bytes::<12>()?;
            let (meta, updated) = mutate_vault_locked(&self.paths.vault_file, |v| {
                let meta = v.upsert_secret(
                    &key,
                    &nonce,
                    name.trim(),
                    kind,
                    Some(env_var.trim()),
                    desc.trim(),
                    raw_value,
                )?;
                Ok(((meta, v.clone()), true))
            })?;
            self.vault = updated;
            Ok((meta.name, meta.fingerprint))
        })();
        match res {
            Ok((saved_name, fp)) => {
                match append_audit_entry(
                    &self.paths.audit_file,
                    &self.paths.audit_anchor_file,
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
                        self.reload_audit_cache();
                        (
                            format!(
                                "Secret '{}' chiffré et enregistré ({fp}).",
                                strip_unsafe_display_chars(&saved_name)
                            ),
                            true,
                        )
                    }
                    Err(e) => {
                        self.audit_ok = false;
                        (
                            format!("Secret enregistré — ALERTE audit : {}", safe_err(&e)),
                            true,
                        )
                    }
                }
            }
            Err(e) => (format!("Refus coffre : {}", safe_err(&e)), false),
        }
    }

    pub fn remove_secret(&mut self, name: &str) -> String {
        let trimmed = name.trim();
        if let Some(ref err_msg) = self.vault_load_error {
            return format!("Coffre en lecture seule : {err_msg}");
        }
        match mutate_vault_locked(&self.paths.vault_file, |v| {
            let removed = v.remove(trimmed);
            Ok(((removed, v.clone()), removed))
        }) {
            Ok((true, updated)) => {
                self.vault = updated;
                match append_audit_entry(
                    &self.paths.audit_file,
                    &self.paths.audit_anchor_file,
                    &AuditEventInput {
                        category: AuditCategory::Vault,
                        action: "vault_remove",
                        decision: AuditDecision::Info,
                        target: trimmed,
                        actor: "gui",
                        risk: AuditRisk::Medium,
                        detail: "secret supprimé",
                    },
                ) {
                    Ok(_) => {
                        self.reload_audit_cache();
                        format!(
                            "Secret '{}' retiré du coffre.",
                            strip_unsafe_display_chars(trimmed)
                        )
                    }
                    Err(e) => {
                        self.audit_ok = false;
                        format!("Secret retiré — ALERTE audit : {}", safe_err(&e))
                    }
                }
            }
            Ok((false, updated)) => {
                self.vault = updated;
                "Secret introuvable.".to_owned()
            }
            Err(e) => format!("Erreur suppression : {}", safe_err(&e)),
        }
    }

    #[must_use]
    pub fn preview_init(&self, repo: &str, strict: bool) -> (String, u8) {
        let profile = if strict {
            InitProfile::Strict
        } else {
            InitProfile::Standard
        };
        match plan_init(Path::new(repo.trim()), &TargetKind::all(), profile, false) {
            Ok(plan) => {
                let files: Vec<String> = plan.writes.iter().map(|w| w.rel_path.clone()).collect();
                (
                    format!(
                        "Dry-run : {} stack(s), {} fichier(s) : {}",
                        plan.stacks.len(),
                        files.len(),
                        files.join(", ")
                    ),
                    0,
                )
            }
            Err(err) => (format!("Erreur prévisualisation : {}", safe_err(&err)), 2),
        }
    }

    pub fn apply_init(&mut self, repo: &str, strict: bool) -> (String, u8) {
        let profile = if strict {
            InitProfile::Strict
        } else {
            InitProfile::Standard
        };
        match plan_init(Path::new(repo.trim()), &TargetKind::all(), profile, false).and_then(
            |plan| {
                let count = plan.writes.len();
                apply_init_with(&plan, write_repo_file_atomic_nofollow)?;
                Ok(count)
            },
        ) {
            Ok(count) => {
                let audit_res = append_audit_entry(
                    &self.paths.audit_file,
                    &self.paths.audit_anchor_file,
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
                self.reload_audit_cache();
                match audit_res {
                    Ok(_) => (
                        format!("{count} fichier(s) synchronisé(s) et scellé(s)."),
                        0,
                    ),
                    Err(e) => (
                        format!(
                            "{count} fichier(s) synchronisé(s) — ALERTE audit : {}",
                            safe_err(&e)
                        ),
                        1,
                    ),
                }
            }
            Err(e) => (format!("Échec init : {}", safe_err(&e)), 2),
        }
    }

    #[must_use]
    pub fn run_check(&self, repo: &str) -> (String, u8, Vec<FindingView>) {
        match run_check(Path::new(repo.trim()), None) {
            Ok(report) => {
                let rows = report
                    .findings
                    .iter()
                    .map(|f| FindingView {
                        severity: severity_label_fr(f.severity),
                        rule_id: f.rule_id.clone(),
                        location: format!("{}:{}", strip_unsafe_display_chars(&f.path), f.line),
                        message: strip_unsafe_display_chars(&f.message),
                        fingerprint: f.fingerprint.clone(),
                    })
                    .collect::<Vec<_>>();
                let lvl = u8::from(!rows.is_empty());
                let msg = format!(
                    "Check : {} fichier(s), manifeste = {}, {} alerte(s).",
                    report.scanned_files,
                    if report.manifest_checked {
                        "oui"
                    } else {
                        "non"
                    },
                    rows.len()
                );
                (msg, lvl, rows)
            }
            Err(e) => (format!("Erreur check : {}", safe_err(&e)), 2, Vec::new()),
        }
    }

    pub fn export_audit(&mut self, fmt: &str) -> (String, bool) {
        self.reload_audit_cache();
        let ext = if fmt == "csv" { "csv" } else { "json" };
        let ts = malo_core::time::now_epoch_secs();
        let path = self
            .paths
            .state_dir
            .join(format!("audit-export-{ts}.{ext}"));
        let data_res = if ext == "csv" {
            Ok(export_csv(&self.audit_cache))
        } else {
            export_json(&self.audit_cache)
        };
        let note = if self.audit_ok {
            "chaîne vérifiée"
        } else {
            "ATTENTION : chaîne invalide"
        };
        match data_res.and_then(|d| write_atomic_nofollow(&path, &d, false)) {
            Ok(()) => {
                let n = self.audit_cache.len();
                let _ = append_audit_entry(
                    &self.paths.audit_file,
                    &self.paths.audit_anchor_file,
                    &AuditEventInput {
                        category: AuditCategory::System,
                        action: "audit_export",
                        decision: AuditDecision::Info,
                        target: &path.display().to_string(),
                        actor: "gui",
                        risk: AuditRisk::Low,
                        detail: note,
                    },
                );
                self.reload_audit_cache();
                (
                    format!(
                        "Exporté ({n} entrées, {note}) : {}",
                        strip_unsafe_display_chars(&path.display().to_string())
                    ),
                    false,
                )
            }
            Err(e) => (format!("Erreur export : {}", safe_err(&e)), true),
        }
    }

    #[must_use]
    pub fn preview_level(&self, lvl: u8) -> String {
        let Ok(to) = SecurityLevel::from_u8(lvl) else {
            return String::new();
        };
        let p = preview_transition(self.config.security_level, to);
        let mut lines = vec![format!(
            "Niveau {} ({}) → Niveau {} ({})",
            self.config.security_level.as_u8(),
            self.config.security_level.label_fr(),
            to.as_u8(),
            to.label_fr()
        )];
        for c in p.automatic_changes {
            lines.push(format!("• {}", c.replace('`', "")));
        }
        for s in p.manual_steps {
            lines.push(format!("▸ {}", s.replace('`', "")));
        }
        for w in p.warnings {
            lines.push(format!("! {}", w.replace('`', "")));
        }
        lines.join("\n")
    }

    pub fn apply_level(&mut self, lvl: u8) -> String {
        let Ok(target) = SecurityLevel::from_u8(lvl) else {
            return "Niveau invalide.".to_owned();
        };
        let prev = self.config.security_level;
        if target == SecurityLevel::SystemShield {
            return "Niveau 3 requiert élévation manuelle : exécutez `malo level script`."
                .to_owned();
        }
        if prev == SecurityLevel::SystemShield {
            return "Rétrogradation depuis N3 refusée dans l'UI : voir docs/INSTALL_LEVEL3.md."
                .to_owned();
        }
        if prev == target {
            return format!("Déjà au Niveau {} ({}).", target.as_u8(), target.label_fr());
        }
        self.config.security_level = target;
        let detail = format!("transition niveau {} -> {}", prev.as_u8(), target.as_u8());
        match self.save_config(AuditCategory::Level, "level_change", &detail, prev) {
            Ok(None) => format!("Niveau {} ({}) activé.", target.as_u8(), target.label_fr()),
            Ok(Some(w)) => format!("Niveau {} activé — ALERTE {w}", target.as_u8()),
            Err(e) => {
                self.config.security_level = prev;
                format!("Erreur : {}", safe_err(&e))
            }
        }
    }

    pub fn save_timeout(&mut self, raw: &str) -> String {
        let Ok(val) = raw.trim().parse::<u64>() else {
            return format!(
                "Timeout invalide : entier entre {MIN_TIMEOUT_SECONDS} et {MAX_TIMEOUT_SECONDS}."
            );
        };
        let prev = self.config.guard.timeout_seconds;
        let prev_l = self.config.security_level;
        self.config.guard.timeout_seconds = val;
        match self.save_config(
            AuditCategory::Guard,
            "timeout_change",
            &format!("timeout {prev}s -> {val}s"),
            prev_l,
        ) {
            Ok(None) => format!("Timeout mis à jour : {val} s."),
            Ok(Some(w)) => format!("Timeout ({val} s) — ALERTE {w}"),
            Err(e) => {
                self.config.guard.timeout_seconds = prev;
                format!("Refus : {}", safe_err(&e))
            }
        }
    }

    pub fn toggle_notify(&mut self, enabled: bool) -> String {
        let prev = self.config.guard.notify_before_popup;
        let prev_l = self.config.security_level;
        self.config.guard.notify_before_popup = enabled;
        match self.save_config(
            AuditCategory::Guard,
            "notify_mode_change",
            &format!("notify {prev} -> {enabled}"),
            prev_l,
        ) {
            Ok(None) => {
                if enabled {
                    "Notification système activée avant fenêtre.".to_owned()
                } else {
                    "Mode fenêtre directe activé.".to_owned()
                }
            }
            Ok(Some(w)) => format!("Mode mis à jour — ALERTE {w}"),
            Err(e) => {
                self.config.guard.notify_before_popup = prev;
                format!("Refus : {}", safe_err(&e))
            }
        }
    }

    pub fn toggle_prod(&mut self, enabled: bool) -> String {
        let prev = self.config.ssh.allow_prod_approved;
        let prev_l = self.config.security_level;
        self.config.ssh.allow_prod_approved = enabled;
        match self.save_config(
            AuditCategory::Ssh,
            "prod_approved_toggle",
            &format!("prod {prev} -> {enabled}"),
            prev_l,
        ) {
            Ok(None) => {
                if enabled {
                    "SSH PROD activé sur capsule critique (0 TTL).".to_owned()
                } else {
                    "SSH PROD rebloqué par défaut.".to_owned()
                }
            }
            Ok(Some(w)) => format!("Paramètre PROD — ALERTE {w}"),
            Err(e) => {
                self.config.ssh.allow_prod_approved = prev;
                format!("Refus : {}", safe_err(&e))
            }
        }
    }

    pub fn set_dev_grant_cooldown(&mut self, seconds: u64) -> String {
        use malo_core::config::{MAX_DEV_GRANT_COOLDOWN_SECONDS, MIN_DEV_GRANT_COOLDOWN_SECONDS};
        if !(MIN_DEV_GRANT_COOLDOWN_SECONDS..=MAX_DEV_GRANT_COOLDOWN_SECONDS).contains(&seconds) {
            return format!(
                "Délai accords dev invalide : entre {MIN_DEV_GRANT_COOLDOWN_SECONDS} et {MAX_DEV_GRANT_COOLDOWN_SECONDS} s."
            );
        }
        let prev = self.config.ssh.dev_grant_cooldown_seconds;
        let prev_l = self.config.security_level;
        self.config.ssh.dev_grant_cooldown_seconds = seconds;
        match self.save_config(
            AuditCategory::Ssh,
            "dev_grant_cooldown_change",
            &format!("dev_grant_cooldown {prev}s -> {seconds}s"),
            prev_l,
        ) {
            Ok(None) => format!("Délai des accords SSH dev mis à jour : {seconds} s min."),
            Ok(Some(w)) => format!("Délai accords dev ({seconds} s) — ALERTE {w}"),
            Err(e) => {
                self.config.ssh.dev_grant_cooldown_seconds = prev;
                format!("Refus : {}", safe_err(&e))
            }
        }
    }

    pub fn toggle_raw(&mut self, enabled: bool) -> String {
        let prev = self.config.ssh.allow_raw_approved;
        let prev_l = self.config.security_level;
        self.config.ssh.allow_raw_approved = enabled;
        match self.save_config(
            AuditCategory::Ssh,
            "raw_approved_toggle",
            &format!("raw {prev} -> {enabled}"),
            prev_l,
        ) {
            Ok(None) => {
                if enabled {
                    "SSH avancé activé sur capsule critique.".to_owned()
                } else {
                    "Filtre strict rétabli.".to_owned()
                }
            }
            Ok(Some(w)) => format!("Paramètre SSH avancé — ALERTE {w}"),
            Err(e) => {
                self.config.ssh.allow_raw_approved = prev;
                format!("Refus : {}", safe_err(&e))
            }
        }
    }

    pub fn toggle_sudo(&mut self, enabled: bool) -> String {
        let prev = self.config.sudo.allow_sudo_approved;
        let prev_l = self.config.security_level;
        self.config.sudo.allow_sudo_approved = enabled;
        match self.save_config(
            AuditCategory::System,
            "sudo_approved_toggle",
            &format!("sudo {prev} -> {enabled}"),
            prev_l,
        ) {
            Ok(None) => {
                if enabled {
                    "sudo local activé sur capsule critique (0 TTL).".to_owned()
                } else {
                    "sudo local désactivé.".to_owned()
                }
            }
            Ok(Some(w)) => format!("Paramètre sudo — ALERTE {w}"),
            Err(e) => {
                self.config.sudo.allow_sudo_approved = prev;
                format!("Refus : {}", safe_err(&e))
            }
        }
    }

    pub fn save_sudo_secret(&mut self, raw: &str) -> String {
        let trimmed = raw.trim();
        let next = if trimmed.is_empty() {
            None
        } else if let Err(e) = malo_core::vault::validate_secret_name(trimmed) {
            return format!("Nom invalide : {}", safe_err(&e));
        } else {
            Some(trimmed.to_owned())
        };
        let prev = self.config.sudo.password_secret.clone();
        let prev_l = self.config.security_level;
        self.config.sudo.password_secret = next;
        match self.save_config(
            AuditCategory::System,
            "sudo_secret_name_change",
            &format!("sudo.secret -> {trimmed}"),
            prev_l,
        ) {
            Ok(None) if trimmed.is_empty() => "Secret coffre sudo effacé.".to_owned(),
            Ok(None) => format!(
                "Secret coffre sudo configuré : '{}'.",
                strip_unsafe_display_chars(trimmed)
            ),
            Ok(Some(w)) => format!("Secret sudo — ALERTE {w}"),
            Err(e) => {
                self.config.sudo.password_secret = prev;
                format!("Refus : {}", safe_err(&e))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn update_ssh_host_validates_and_preserves_fields()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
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
        let mut backend = MaloBackend::load(&paths, &malo_os::current_platform_info());
        let empty = Zeroizing::new(String::new());
        let (_, ok1) =
            backend.add_ssh_host("dev", 0, "alice", "dev.example.test", "22", "", &empty);
        assert!(ok1);
        let (_, ok2) =
            backend.add_ssh_host("stage", 1, "bob", "stage.example.test", "22", "", &empty);
        assert!(ok2);

        // Duplicate alias must be rejected and leave original intact
        let (_, dup_ok) = backend.update_ssh_host(
            0,
            "stage",
            0,
            "alice",
            "dev.example.test",
            "22",
            "",
            &empty,
            false,
        );
        assert!(!dup_ok);
        assert_eq!(
            backend.config.ssh.hosts.first().map(|h| h.alias.as_str()),
            Some("dev")
        );

        // Valid edit updates alias, env, user, host, port cleanly
        let (_, edit_ok) = backend.update_ssh_host(
            0,
            "dev-main",
            1,
            "carol",
            "10.0.0.42",
            "2222",
            "",
            &empty,
            false,
        );
        assert!(edit_ok);
        let h0 = backend.config.ssh.hosts.first().ok_or("missing host 0")?;
        assert_eq!(h0.alias, "dev-main");
        assert_eq!(h0.environment, Environment::Staging);
        assert_eq!(h0.target, "carol@10.0.0.42:2222");
        Ok(())
    }
}
