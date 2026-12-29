use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use globset::{GlobBuilder, GlobSet, GlobSetBuilder};
use serde::Serialize;

use crate::config::{
    AccessKind, MAX_ALLOW_TTL_SECONDS, MaloConfig, is_forbidden_protected_dir,
    is_overly_broad_normalized_prefix,
};
use crate::error::{MaloError, Result};
use crate::paths::{
    OsPathFlavor, canonicalize_best_effort, is_absolute_for_flavor,
    is_case_insensitive_mount_linux, is_subpath_normalized, normalize_for_glob,
    path_to_strict_utf8, resolve_relative_to,
};
use crate::sanitize::strip_unsafe_display_chars;

const MAX_TTL_CACHE_ENTRIES: usize = 4_096;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum PolicyDecision {
    Allow {
        reason: String,
    },
    Excluded {
        reason: String,
    },
    Protected {
        rule_label: String,
        action: AccessKind,
        strict: bool,
        allow_ttl_seconds: u64,
        canonical_path: String,
    },
    DenyError {
        reason: String,
    },
}

#[derive(Debug)]
struct CompiledDirRule {
    root_norm: String,
    root_norm_lower: String,
    actions: Vec<AccessKind>,
    strict: bool,
    label: String,
}

#[derive(Debug)]
struct CompiledFileRule {
    actions: Vec<AccessKind>,
    strict: bool,
    label: String,
}

#[derive(Debug)]
pub struct GuardPolicy {
    flavor: OsPathFlavor,
    enabled: bool,
    allow_ttl_seconds: u64,
    immutable_exclusions: Vec<String>,
    user_exclusions: Vec<String>,
    dir_rules: Vec<CompiledDirRule>,
    file_matcher: GlobSet,
    file_matcher_ci: GlobSet,
    file_rules: Vec<CompiledFileRule>,
}

/// A one-file request is not an alternate way to export credentials. Apply the
/// built-in sensitive names, including on case-insensitive volumes and even if
/// the operator removed a glob from the active interception policy.
#[must_use]
pub fn reserved_read_target(path: &Path) -> bool {
    use std::sync::OnceLock;
    static RESERVED: OnceLock<Option<globset::GlobSet>> = OnceLock::new();
    let names = RESERVED.get_or_init(|| {
        let mut patterns = globset::GlobSetBuilder::new();
        for rule in crate::config::default_file_rules() {
            patterns.add(
                globset::GlobBuilder::new(&rule.glob)
                    .case_insensitive(true)
                    .build()
                    .ok()?,
            );
        }
        patterns.build().ok()
    });
    path.iter()
        .any(|s| s.eq_ignore_ascii_case(".ssh") || s.eq_ignore_ascii_case("ssh-grants"))
        || names.as_ref().is_none_or(|s| s.is_match(path))
}

/// Returns immutable OS anti-deadlock exclusions for the selected platform.
/// Note: `/proc` is intentionally NOT broadly excluded; `FAN_MARK_FILESYSTEM` must never target `procfs`.
#[must_use]
pub fn immutable_os_exclusions(flavor: OsPathFlavor) -> Vec<PathBuf> {
    match flavor {
        OsPathFlavor::Linux => vec![
            PathBuf::from("/usr/lib"),
            PathBuf::from("/usr/lib64"),
            PathBuf::from("/lib"),
            PathBuf::from("/lib64"),
            PathBuf::from("/usr/libexec"),
            PathBuf::from("/usr/share"),
            PathBuf::from("/etc/ld.so.cache"),
            PathBuf::from("/etc/nsswitch.conf"),
            PathBuf::from("/sys"),
            PathBuf::from("/dev"),
            PathBuf::from("/run/dbus"),
        ],
        OsPathFlavor::MacOs => vec![
            PathBuf::from("/System"),
            PathBuf::from("/Library/Frameworks"),
            PathBuf::from("/usr/lib"),
            PathBuf::from("/dev"),
        ],
        OsPathFlavor::Windows => vec![
            PathBuf::from(r"C:\Windows"),
            PathBuf::from(r"C:\Windows\System32"),
        ],
    }
}

fn compile_user_exclusions(
    exclusions: &[String],
    config_dir: &Path,
    dir_rules: &[CompiledDirRule],
    flavor: OsPathFlavor,
) -> Result<Vec<String>> {
    let mut user_exclusions = Vec::with_capacity(exclusions.len());
    for excl in exclusions {
        let resolved = resolve_relative_to(config_dir, excl, flavor)?;
        let canonical = canonicalize_best_effort(&resolved, flavor)?;
        let canon_str = path_to_strict_utf8(&canonical, flavor)?;
        let excl_norm = normalize_for_glob(&canon_str, flavor)?;
        if is_overly_broad_normalized_prefix(&excl_norm, flavor) {
            return Err(MaloError::Config(format!(
                "exclusion canonique trop large refusée : '{excl_norm}'"
            )));
        }
        for dir_rule in dir_rules {
            if is_subpath_normalized(&excl_norm, &dir_rule.root_norm)
                || is_subpath_normalized(&dir_rule.root_norm, &excl_norm)
            {
                return Err(MaloError::Config(format!(
                    "exclusion '{}' chevauche le dossier protégé '{}'",
                    strip_unsafe_display_chars(excl),
                    strip_unsafe_display_chars(&dir_rule.label)
                )));
            }
        }
        user_exclusions.push(excl_norm);
    }
    Ok(user_exclusions)
}

fn compile_runtime_exclusions(
    runtime_exclusions: &[PathBuf],
    dir_rules: &[CompiledDirRule],
    flavor: OsPathFlavor,
    immutable_exclusions: &mut Vec<String>,
) -> Result<()> {
    for rt in runtime_exclusions {
        let canonical = canonicalize_best_effort(rt, flavor)?;
        let s = path_to_strict_utf8(&canonical, flavor)?;
        let rt_norm = normalize_for_glob(&s, flavor)?;
        if is_overly_broad_normalized_prefix(&rt_norm, flavor) {
            return Err(MaloError::Config(format!(
                "exclusion runtime trop large refusée : '{}'",
                strip_unsafe_display_chars(&rt_norm)
            )));
        }
        for dir_rule in dir_rules {
            if is_subpath_normalized(&dir_rule.root_norm, &rt_norm) {
                return Err(MaloError::Config(format!(
                    "exclusion runtime '{}' masquerait le dossier protégé '{}'",
                    strip_unsafe_display_chars(&rt_norm),
                    strip_unsafe_display_chars(&dir_rule.label)
                )));
            }
        }
        immutable_exclusions.push(rt_norm);
    }
    Ok(())
}

impl GuardPolicy {
    /// Compiles a validated policy anchored to `config_dir` (never CWD).
    ///
    /// # Errors
    /// Returns an error if config validation fails, globs fail to compile, runtime exclusions fail
    /// canonicalization, or user exclusions overlap protected directories.
    pub fn compile(
        config: &MaloConfig,
        config_dir: &Path,
        runtime_exclusions: &[PathBuf],
        flavor: OsPathFlavor,
    ) -> Result<Self> {
        config.validate(flavor)?;
        let cfg_dir_s = path_to_strict_utf8(config_dir, flavor)?;
        if !is_absolute_for_flavor(&cfg_dir_s, flavor) {
            return Err(MaloError::Config(
                "config_dir relatif refusé à la compilation de la politique".to_owned(),
            ));
        }

        let mut dir_rules = Vec::with_capacity(config.guard.protected_dirs.len());
        for rule in &config.guard.protected_dirs {
            let resolved = resolve_relative_to(config_dir, &rule.path, flavor)?;
            let canonical = canonicalize_best_effort(&resolved, flavor)?;
            let canon_str = path_to_strict_utf8(&canonical, flavor)?;
            let root_norm = normalize_for_glob(&canon_str, flavor)?;
            if is_forbidden_protected_dir(&root_norm, flavor) {
                return Err(MaloError::Config(format!(
                    "protected_dirs ({}) cible une racine ou un dossier système trop large après résolution ('{}')",
                    strip_unsafe_display_chars(&rule.path),
                    strip_unsafe_display_chars(&root_norm)
                )));
            }
            let label = if rule.label.is_empty() {
                rule.path.clone()
            } else {
                rule.label.clone()
            };
            let root_norm_lower = root_norm.to_lowercase();
            dir_rules.push(CompiledDirRule {
                root_norm,
                root_norm_lower,
                actions: rule.actions.clone(),
                strict: rule.strict,
                label,
            });
        }

        let user_exclusions =
            compile_user_exclusions(&config.guard.exclusions, config_dir, &dir_rules, flavor)?;

        let mut glob_builder = GlobSetBuilder::new();
        let mut glob_builder_ci = GlobSetBuilder::new();
        let mut file_rules = Vec::with_capacity(config.guard.protected_files.len());
        for rule in &config.guard.protected_files {
            let pattern = if flavor == OsPathFlavor::Windows {
                rule.glob.replace('\\', "/")
            } else {
                rule.glob.clone()
            };
            let glob = GlobBuilder::new(&pattern)
                .case_insensitive(flavor.is_case_insensitive())
                .literal_separator(false)
                .build()
                .map_err(|err| {
                    MaloError::Config(format!("glob invalide '{}' : {err}", rule.glob))
                })?;
            let glob_ci = GlobBuilder::new(&pattern)
                .case_insensitive(true)
                .literal_separator(false)
                .build()
                .map_err(|err| {
                    MaloError::Config(format!("glob invalide '{}' : {err}", rule.glob))
                })?;
            glob_builder.add(glob);
            glob_builder_ci.add(glob_ci);
            let label = if rule.label.is_empty() {
                rule.glob.clone()
            } else {
                rule.label.clone()
            };
            file_rules.push(CompiledFileRule {
                actions: rule.actions.clone(),
                strict: rule.strict,
                label,
            });
        }

        let file_matcher = glob_builder
            .build()
            .map_err(|err| MaloError::Config(format!("échec compilation globset : {err}")))?;
        let file_matcher_ci = glob_builder_ci
            .build()
            .map_err(|err| MaloError::Config(format!("échec compilation globset CI : {err}")))?;

        let mut immutable_exclusions = Vec::new();
        for os_excl in immutable_os_exclusions(flavor) {
            let s = path_to_strict_utf8(&os_excl, flavor)?;
            immutable_exclusions.push(normalize_for_glob(&s, flavor)?);
        }
        compile_runtime_exclusions(
            runtime_exclusions,
            &dir_rules,
            flavor,
            &mut immutable_exclusions,
        )?;

        Ok(Self {
            flavor,
            enabled: config.guard.enabled,
            allow_ttl_seconds: config.guard.allow_ttl_seconds,
            immutable_exclusions,
            user_exclusions,
            dir_rules,
            file_matcher,
            file_matcher_ci,
            file_rules,
        })
    }

    #[must_use]
    pub const fn rule_count(&self) -> usize {
        self.dir_rules.len().saturating_add(self.file_rules.len())
    }

    #[must_use]
    pub const fn is_enabled(&self) -> bool {
        self.enabled
    }

    #[must_use]
    pub const fn allow_ttl_seconds(&self) -> u64 {
        self.allow_ttl_seconds
    }

    /// Evaluates `(path, action)` with strict canonicalization (fail-closed on any error or relative path).
    #[must_use]
    pub fn evaluate(&self, path: &Path, action: AccessKind) -> PolicyDecision {
        if !self.enabled {
            return PolicyDecision::Allow {
                reason: "garde désactivée explicitement dans la configuration".to_owned(),
            };
        }

        let raw_str = match path_to_strict_utf8(path, self.flavor) {
            Ok(s) => s,
            Err(err) => {
                return PolicyDecision::DenyError {
                    reason: format!("chemin invalide (fail-closed) : {err}"),
                };
            }
        };
        if !is_absolute_for_flavor(&raw_str, self.flavor) {
            return PolicyDecision::DenyError {
                reason: "chemin relatif refusé par la politique (fail-closed)".to_owned(),
            };
        }

        let canonical = match canonicalize_best_effort(path, self.flavor) {
            Ok(p) => p,
            Err(err) => {
                return PolicyDecision::DenyError {
                    reason: format!("canonisation refusée (fail-closed) : {err}"),
                };
            }
        };

        let Some(canonical_str) = canonical.to_str() else {
            return PolicyDecision::DenyError {
                reason: "chemin canonique non UTF-8 (fail-closed)".to_owned(),
            };
        };

        let normalized = match normalize_for_glob(canonical_str, self.flavor) {
            Ok(s) => s,
            Err(err) => {
                return PolicyDecision::DenyError {
                    reason: format!("normalisation refusée (fail-closed) : {err}"),
                };
            }
        };

        // 1. Immutable OS/daemon anti-deadlock exclusions ALWAYS apply first (exempting `/dev/shm`
        //    on Linux so world-writable shared memory is never blindly excluded).
        let is_dev_shm =
            self.flavor == OsPathFlavor::Linux && is_subpath_normalized(&normalized, "/dev/shm");
        for excl in &self.immutable_exclusions {
            if excl == "/dev" && is_dev_shm {
                continue;
            }
            if is_subpath_normalized(&normalized, excl) {
                return PolicyDecision::Excluded {
                    reason: "exclusion système immuable anti-deadlock".to_owned(),
                };
            }
        }

        // 2. Evaluate matching dir & file rules (strictest always wins).
        let best_match = self.match_rules(&canonical, &normalized, action);

        // 3. `strict = true` rules can NEVER be neutralized by user exclusions.
        if let Some((rule_label, true)) = best_match {
            return PolicyDecision::Protected {
                rule_label,
                action,
                strict: true,
                allow_ttl_seconds: 0,
                canonical_path: canonical_str.to_owned(),
            };
        }

        // 4. User exclusions apply only after strict rules.
        for excl in &self.user_exclusions {
            if is_subpath_normalized(&normalized, excl) {
                return PolicyDecision::Excluded {
                    reason: "exclusion utilisateur validée".to_owned(),
                };
            }
        }

        if let Some((rule_label, false)) = best_match {
            return PolicyDecision::Protected {
                rule_label,
                action,
                strict: false,
                allow_ttl_seconds: self.allow_ttl_seconds,
                canonical_path: canonical_str.to_owned(),
            };
        }

        PolicyDecision::Allow {
            reason: "aucune règle de protection applicable".to_owned(),
        }
    }

    fn match_rules(
        &self,
        canonical: &Path,
        normalized: &str,
        action: AccessKind,
    ) -> Option<(String, bool)> {
        let use_ci =
            self.flavor == OsPathFlavor::Linux && is_case_insensitive_mount_linux(canonical);
        let normalized_lower = if use_ci {
            Some(normalized.to_lowercase())
        } else {
            None
        };

        let mut best_match: Option<(String, bool)> = None;
        for rule in &self.dir_rules {
            let dir_matched = if let Some(ref nl) = normalized_lower {
                is_subpath_normalized(nl, &rule.root_norm_lower)
            } else {
                is_subpath_normalized(normalized, &rule.root_norm)
            };
            if rule.actions.contains(&action) && dir_matched {
                best_match = Some(pick_stricter(best_match, &rule.label, rule.strict));
            }
        }

        let mut matches_buf = Vec::new();
        if use_ci {
            self.file_matcher_ci
                .matches_into(normalized, &mut matches_buf);
        } else {
            self.file_matcher.matches_into(normalized, &mut matches_buf);
        }
        for idx in matches_buf {
            if let Some(rule) = self.file_rules.get(idx)
                && rule.actions.contains(&action)
            {
                best_match = Some(pick_stricter(best_match, &rule.label, rule.strict));
            }
        }
        best_match
    }

    /// Evaluates BOTH `AccessKind::Read` and `AccessKind::Write` for `path`, retaining the
    /// strictest decision (`DenyError` > `Protected(strict=true)` > `Protected(strict=false)` >
    /// `Excluded` > `Allow`). Used by Level 3 `FAN_OPEN_PERM` where open intent is unknown.
    #[must_use]
    pub fn evaluate_any_action(&self, path: &Path) -> PolicyDecision {
        let r = self.evaluate(path, AccessKind::Read);
        let w = self.evaluate(path, AccessKind::Write);
        if decision_strictness(&r) >= decision_strictness(&w) {
            r
        } else {
            w
        }
    }
}

const fn decision_strictness(decision: &PolicyDecision) -> u8 {
    match decision {
        PolicyDecision::DenyError { .. } => 4,
        PolicyDecision::Protected { strict: true, .. } => 3,
        PolicyDecision::Protected { strict: false, .. } => 2,
        PolicyDecision::Excluded { .. } => 1,
        PolicyDecision::Allow { .. } => 0,
    }
}

fn pick_stricter(current: Option<(String, bool)>, label: &str, strict: bool) -> (String, bool) {
    match current {
        None => (label.to_owned(), strict),
        Some((existing_label, true)) => (existing_label, true),
        Some((_, false)) if strict => (label.to_owned(), true),
        Some(other) => other,
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct CacheKey {
    caller_identity: String,
    canonical_path: String,
    action: AccessKind,
}

/// Strictly in-memory temporary allow cache keyed by `(caller_identity, canonical_path, action)`.
/// Uses monotonic `Instant` clocks and enforces hard TTL and entry-count caps.
#[derive(Debug, Default)]
pub struct TtlCache {
    entries: HashMap<CacheKey, Instant>,
}

impl TtlCache {
    #[must_use]
    pub fn new() -> Self {
        Self {
            entries: HashMap::new(),
        }
    }

    pub fn record_allow(
        &mut self,
        caller_identity: &str,
        canonical_path: &str,
        action: AccessKind,
        ttl_seconds: u64,
    ) {
        self.record_allow_at(
            caller_identity,
            canonical_path,
            action,
            ttl_seconds,
            Instant::now(),
        );
    }

    pub fn record_allow_at(
        &mut self,
        caller_identity: &str,
        canonical_path: &str,
        action: AccessKind,
        ttl_seconds: u64,
        now: Instant,
    ) {
        if ttl_seconds == 0 {
            return;
        }
        let capped_ttl = ttl_seconds.min(MAX_ALLOW_TTL_SECONDS);
        let Some(expires_at) = now.checked_add(Duration::from_secs(capped_ttl)) else {
            return;
        };
        if self.entries.len() >= MAX_TTL_CACHE_ENTRIES {
            self.entries.retain(|_, &mut expires| expires > now);
            if self.entries.len() >= MAX_TTL_CACHE_ENTRIES
                && let Some(oldest_key) = self
                    .entries
                    .iter()
                    .min_by_key(|(_, expires)| *expires)
                    .map(|(k, _)| k.clone())
            {
                self.entries.remove(&oldest_key);
            }
        }
        let key = CacheKey {
            caller_identity: caller_identity.to_owned(),
            canonical_path: canonical_path.to_owned(),
            action,
        };
        self.entries.insert(key, expires_at);
    }

    #[must_use]
    pub fn is_allowed(
        &mut self,
        caller_identity: &str,
        canonical_path: &str,
        action: AccessKind,
    ) -> bool {
        self.is_allowed_at(caller_identity, canonical_path, action, Instant::now())
    }

    #[must_use]
    pub fn is_allowed_at(
        &mut self,
        caller_identity: &str,
        canonical_path: &str,
        action: AccessKind,
        now: Instant,
    ) -> bool {
        let key = CacheKey {
            caller_identity: caller_identity.to_owned(),
            canonical_path: canonical_path.to_owned(),
            action,
        };
        match self.entries.get(&key).copied() {
            Some(expires) if expires > now => true,
            Some(_) => {
                self.entries.remove(&key);
                false
            }
            None => false,
        }
    }

    pub fn invalidate_all(&mut self) {
        self.entries.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{DirRule, FileRule, MaloConfig};

    type TestResult = std::result::Result<(), Box<dyn std::error::Error>>;

    #[test]
    fn detects_protected_dir_and_prevents_sibling_prefix_bypass() -> TestResult {
        let tmp = tempfile::tempdir()?;
        let protected = tmp.path().join("vault");
        let sibling = tmp.path().join("vault_public");
        std::fs::create_dir(&protected)?;
        std::fs::create_dir(&sibling)?;

        let mut cfg = MaloConfig::default();
        cfg.guard.protected_dirs.push(DirRule {
            path: "./vault".to_owned(),
            actions: vec![AccessKind::Read, AccessKind::Write],
            strict: true,
            label: "Coffre".to_owned(),
        });

        let policy = GuardPolicy::compile(&cfg, tmp.path(), &[], OsPathFlavor::current())?;
        assert!(matches!(
            policy.evaluate(&protected.join("key.txt"), AccessKind::Read),
            PolicyDecision::Protected { strict: true, .. }
        ));
        assert!(matches!(
            policy.evaluate(&sibling.join("readme.md"), AccessKind::Read),
            PolicyDecision::Allow { .. }
        ));
        assert!(matches!(
            policy.evaluate(Path::new("./vault/key.txt"), AccessKind::Read),
            PolicyDecision::DenyError { .. }
        ));
        Ok(())
    }

    #[test]
    #[cfg(unix)]
    fn blocks_symlink_dotdot_and_dangling_symlink_bypass() -> TestResult {
        let tmp = tempfile::tempdir()?;
        let vault_sub = tmp.path().join("vault").join("sub");
        let outside = tmp.path().join("outside");
        std::fs::create_dir_all(&vault_sub)?;
        std::fs::create_dir(&outside)?;
        let secret = tmp.path().join("vault").join("token.txt");
        std::fs::write(&secret, "dummy")?;

        let link_dir = outside.join("link");
        std::os::unix::fs::symlink(&vault_sub, &link_dir)?;

        let dangling = outside.join("new_alias.env");
        std::os::unix::fs::symlink(tmp.path().join("vault").join("future.env"), &dangling)?;

        let mut cfg = MaloConfig::default();
        cfg.guard.protected_dirs.push(DirRule {
            path: "./vault".to_owned(),
            actions: vec![AccessKind::Read, AccessKind::Write],
            strict: true,
            label: "Coffre".to_owned(),
        });

        let policy = GuardPolicy::compile(&cfg, tmp.path(), &[], OsPathFlavor::current())?;
        assert!(matches!(
            policy.evaluate(&link_dir.join("../token.txt"), AccessKind::Read),
            PolicyDecision::Protected { .. }
        ));
        assert!(matches!(
            policy.evaluate(&dangling, AccessKind::Write),
            PolicyDecision::Protected { .. }
        ));
        Ok(())
    }

    #[test]
    fn strictest_rule_wins_user_exclusion_cannot_override_strict_and_ttl_scoped() -> TestResult {
        let mut cfg = MaloConfig::default();
        cfg.guard.allow_ttl_seconds = 300;
        cfg.guard.exclusions.push("/srv/app".to_owned());
        cfg.guard.protected_files = vec![
            FileRule {
                glob: "**/*.json".to_owned(),
                actions: vec![AccessKind::Read],
                strict: false,
                label: "JSON générique".to_owned(),
            },
            FileRule {
                glob: "**/site_config.json".to_owned(),
                actions: vec![AccessKind::Read],
                strict: true,
                label: "Config site".to_owned(),
            },
        ];

        let policy = GuardPolicy::compile(&cfg, Path::new("/tmp"), &[], OsPathFlavor::Linux)?;
        assert!(matches!(
            policy.evaluate(Path::new("/srv/app/site_config.json"), AccessKind::Read),
            PolicyDecision::Protected {
                strict: true,
                allow_ttl_seconds: 0,
                ..
            }
        ));

        let t0 = Instant::now();
        let mut cache = TtlCache::new();
        cache.record_allow_at("pid:10", "/srv/app/data.json", AccessKind::Read, 60, t0);
        assert!(cache.is_allowed_at(
            "pid:10",
            "/srv/app/data.json",
            AccessKind::Read,
            t0 + Duration::from_secs(30)
        ));
        assert!(!cache.is_allowed_at(
            "pid:11",
            "/srv/app/data.json",
            AccessKind::Read,
            t0 + Duration::from_secs(30)
        ));
        assert!(!cache.is_allowed_at(
            "pid:10",
            "/srv/app/data.json",
            AccessKind::Write,
            t0 + Duration::from_secs(30)
        ));
        assert!(!cache.is_allowed_at(
            "pid:10",
            "/srv/app/data.json",
            AccessKind::Read,
            t0 + Duration::from_secs(61)
        ));
        Ok(())
    }

    #[test]
    fn exclusion_overlapping_protected_dir_is_rejected() -> TestResult {
        let tmp = tempfile::tempdir()?;
        let mut cfg = MaloConfig::default();
        cfg.guard.protected_dirs.push(DirRule {
            path: "./vault".to_owned(),
            actions: vec![AccessKind::Read],
            strict: true,
            label: "Coffre".to_owned(),
        });
        cfg.guard.exclusions.push("./vault/sub".to_owned());
        assert!(GuardPolicy::compile(&cfg, tmp.path(), &[], OsPathFlavor::Linux).is_err());
        Ok(())
    }

    #[test]
    fn immutable_exclusions_and_windows_case_insensitive_glob() -> TestResult {
        let cfg = MaloConfig::default();
        let policy_linux = GuardPolicy::compile(&cfg, Path::new("/tmp"), &[], OsPathFlavor::Linux)?;
        assert!(matches!(
            policy_linux.evaluate(Path::new("/usr/lib/libc.so.6"), AccessKind::Read),
            PolicyDecision::Excluded { .. }
        ));

        let policy_win =
            GuardPolicy::compile(&cfg, Path::new(r"C:\app"), &[], OsPathFlavor::Windows)?;
        assert!(matches!(
            policy_win.evaluate(Path::new(r"C:\Projects\Demo\.ENV"), AccessKind::Read),
            PolicyDecision::Protected { .. }
        ));
        Ok(())
    }
}
