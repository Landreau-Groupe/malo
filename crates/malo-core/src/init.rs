use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use serde::Serialize;

use crate::error::{MaloError, Result};
use crate::hex::sha256_hex;

pub const MARKER_BEGIN: &str = "<!-- malo:begin -->";
pub const MARKER_END: &str = "<!-- malo:end -->";
pub const HOOK_MARKER_BEGIN: &str = "# malo:begin";
pub const HOOK_MARKER_END: &str = "# malo:end";
pub const RULES_REL_PATH: &str = ".malo/rules.md";
pub const MANIFEST_REL_PATH: &str = ".malo/manifest.sha256";
pub const HOOK_REL_PATH: &str = ".git/hooks/pre-commit";
const MAX_GOVERNANCE_FILE_BYTES: u64 = 1_048_576;

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum InitProfile {
    Standard,
    Strict,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum TargetKind {
    Agents,
    Claude,
    Gemini,
    Cursor,
    Copilot,
}

impl TargetKind {
    #[must_use]
    pub const fn all() -> [Self; 5] {
        [
            Self::Agents,
            Self::Claude,
            Self::Gemini,
            Self::Cursor,
            Self::Copilot,
        ]
    }

    #[must_use]
    pub const fn rel_path(self) -> &'static str {
        match self {
            Self::Agents => "AGENTS.md",
            Self::Claude => "CLAUDE.md",
            Self::Gemini => "GEMINI.md",
            Self::Cursor => ".cursor/rules/malo.mdc",
            Self::Copilot => ".github/copilot-instructions.md",
        }
    }

    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Agents => "AGENTS.md (standard ouvert / Antigravity / Codex)",
            Self::Claude => "CLAUDE.md (Claude Code)",
            Self::Gemini => "GEMINI.md (Gemini CLI)",
            Self::Cursor => ".cursor/rules/malo.mdc (Cursor)",
            Self::Copilot => ".github/copilot-instructions.md (GitHub Copilot)",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DetectedStack {
    pub name: String,
    pub evidence: String,
    pub verify_commands: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PlannedWrite {
    pub rel_path: String,
    pub content: String,
    pub action: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct InitPlan {
    pub repo_root: PathBuf,
    pub profile: InitProfile,
    pub stacks: Vec<DetectedStack>,
    pub writes: Vec<PlannedWrite>,
    pub install_hook: bool,
    pub manifest_entries: usize,
}

fn is_regular_file_nofollow(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_file())
}

fn is_real_dir_nofollow(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_dir())
}

fn read_regular_text_bounded(path: &Path, context: &str) -> Result<String> {
    let meta = std::fs::symlink_metadata(path)
        .map_err(|err| MaloError::io(format!("stat de {context}"), err))?;
    if meta.file_type().is_symlink() {
        return Err(MaloError::SymlinkRejected(path.to_path_buf()));
    }
    if !meta.file_type().is_file() {
        return Err(MaloError::InvalidPath {
            path: context.to_owned(),
            reason: "fichier régulier attendu".to_owned(),
        });
    }
    if meta.len() > MAX_GOVERNANCE_FILE_BYTES {
        return Err(MaloError::InvalidPath {
            path: context.to_owned(),
            reason: format!("taille excessive (> {MAX_GOVERNANCE_FILE_BYTES} octets)"),
        });
    }
    std::fs::read_to_string(path).map_err(|err| MaloError::io(format!("lecture de {context}"), err))
}

fn planned_write_action_regular_nofollow(repo_root: &Path, rel_path: &str) -> Result<&'static str> {
    let full = repo_root.join(rel_path);
    match std::fs::symlink_metadata(&full) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(MaloError::SymlinkRejected(full));
            }
            if !meta.file_type().is_file() {
                return Err(MaloError::InvalidPath {
                    path: rel_path.to_owned(),
                    reason: "fichier régulier attendu".to_owned(),
                });
            }
            Ok("update")
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok("create"),
        Err(err) => Err(MaloError::io(format!("stat de {rel_path}"), err)),
    }
}

/// Deterministically inspects `repo_root` without AI, network calls, or following symlinks.
#[must_use]
pub fn detect_stacks(repo_root: &Path) -> Vec<DetectedStack> {
    let mut stacks = Vec::new();

    if is_regular_file_nofollow(&repo_root.join("Cargo.toml")) {
        stacks.push(DetectedStack {
            name: "Rust / Cargo".to_owned(),
            evidence: "Cargo.toml".to_owned(),
            verify_commands: vec![
                "cargo fmt --all -- --check".to_owned(),
                "cargo clippy --workspace --all-targets -- -D warnings".to_owned(),
                "cargo test --workspace".to_owned(),
            ],
        });
    }
    if is_regular_file_nofollow(&repo_root.join("package.json")) {
        stacks.push(DetectedStack {
            name: "Node.js / JavaScript".to_owned(),
            evidence: "package.json".to_owned(),
            verify_commands: vec!["npm test".to_owned(), "npm run lint".to_owned()],
        });
    }
    if is_regular_file_nofollow(&repo_root.join("pyproject.toml")) {
        stacks.push(DetectedStack {
            name: "Python".to_owned(),
            evidence: "pyproject.toml".to_owned(),
            verify_commands: vec!["pytest".to_owned(), "ruff check .".to_owned()],
        });
    }
    if is_regular_file_nofollow(&repo_root.join("go.mod")) {
        stacks.push(DetectedStack {
            name: "Go".to_owned(),
            evidence: "go.mod".to_owned(),
            verify_commands: vec!["go test ./...".to_owned(), "go vet ./...".to_owned()],
        });
    }
    if has_frappe_hooks(repo_root) {
        stacks.push(DetectedStack {
            name: "Frappe / Bench".to_owned(),
            evidence: "hooks.py".to_owned(),
            verify_commands: vec!["bench --site <site> run-tests".to_owned()],
        });
    }
    if has_docker_compose(repo_root) {
        stacks.push(DetectedStack {
            name: "Docker Compose".to_owned(),
            evidence: "docker-compose*.yml".to_owned(),
            verify_commands: vec!["docker compose config --quiet".to_owned()],
        });
    }
    if is_real_dir_nofollow(&repo_root.join(".github").join("workflows")) {
        stacks.push(DetectedStack {
            name: "GitHub Actions".to_owned(),
            evidence: ".github/workflows/".to_owned(),
            verify_commands: vec!["malo check".to_owned()],
        });
    }

    stacks
}

fn sorted_dir_entries(dir: &Path) -> Vec<PathBuf> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut paths: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
    paths.sort();
    paths
}

fn has_frappe_hooks(repo_root: &Path) -> bool {
    if is_regular_file_nofollow(&repo_root.join("hooks.py")) {
        return true;
    }
    for path in sorted_dir_entries(repo_root).into_iter().take(256) {
        if is_real_dir_nofollow(&path) && is_regular_file_nofollow(&path.join("hooks.py")) {
            return true;
        }
    }
    false
}

fn has_docker_compose(repo_root: &Path) -> bool {
    for path in sorted_dir_entries(repo_root).into_iter().take(256) {
        if is_regular_file_nofollow(&path)
            && let Some(name) = path.file_name().and_then(|n| n.to_str())
            && name.starts_with("docker-compose")
            && Path::new(name).extension().is_some_and(|ext| {
                ext.eq_ignore_ascii_case("yml") || ext.eq_ignore_ascii_case("yaml")
            })
        {
            return true;
        }
    }
    false
}

/// Normalizes CRLF/CR to LF so manifest hashes stay stable across Windows/macOS/Linux.
#[must_use]
pub fn normalize_lf(content: &str) -> String {
    content.replace("\r\n", "\n").replace('\r', "\n")
}

/// Rejects absolute paths, drive letters, backslashes, NUL, `..`, and symlinks on every segment
/// beneath `repo_root`.
///
/// # Errors
/// Returns an error if `rel_path` is unsafe or any parent/target component is a symlink.
pub fn ensure_no_symlinks_under(repo_root: &Path, rel_path: &str) -> Result<()> {
    if rel_path.is_empty()
        || rel_path.starts_with('/')
        || rel_path.contains('\\')
        || rel_path.contains(':')
        || rel_path.bytes().any(|b| b == 0)
    {
        return Err(MaloError::InvalidPath {
            path: rel_path.to_owned(),
            reason: "chemin géré relatif strict attendu (pas de '/', '\\', ':' ni NUL)".to_owned(),
        });
    }
    let mut cursor = repo_root.to_path_buf();
    for segment in rel_path.split('/') {
        if segment.is_empty() || segment == "." {
            continue;
        }
        if segment == ".." {
            return Err(MaloError::InvalidPath {
                path: rel_path.to_owned(),
                reason: "segment '..' refusé dans un chemin géré".to_owned(),
            });
        }
        cursor.push(segment);
        if let Ok(meta) = std::fs::symlink_metadata(&cursor)
            && meta.file_type().is_symlink()
        {
            return Err(MaloError::SymlinkRejected(cursor));
        }
    }
    Ok(())
}

/// Merges a managed block delimited by explicit `(begin, end)` markers without overwriting custom
/// sections. Fails closed if markers are empty, identical/nested, duplicated, inverted,
/// overlapping, or unclosed.
///
/// # Errors
/// Returns `MaloError::MarkerCorrupted` if managed markers are empty, identical/nested,
/// duplicated, missing their pair, inverted, or overlapping.
pub fn upsert_managed_block_with(
    existing: &str,
    block_body: &str,
    begin: &str,
    end: &str,
    path_label: &str,
) -> Result<String> {
    if begin.is_empty() || end.is_empty() {
        return Err(MaloError::MarkerCorrupted {
            path: path_label.to_owned(),
            reason: "balise begin ou end vide ; aucune écriture effectuée".to_owned(),
        });
    }
    if begin == end || begin.contains(end) || end.contains(begin) {
        return Err(MaloError::MarkerCorrupted {
            path: path_label.to_owned(),
            reason: "balises begin et end identiques ou imbriquées ; aucune écriture effectuée"
                .to_owned(),
        });
    }

    let norm = normalize_lf(existing);
    let begin_count = norm.matches(begin).count();
    let end_count = norm.matches(end).count();

    if begin_count > 1 || end_count > 1 {
        return Err(MaloError::MarkerCorrupted {
            path: path_label.to_owned(),
            reason: format!(
                "balises dupliquées (begin={begin_count}, end={end_count}) ; aucune écriture effectuée"
            ),
        });
    }
    if begin_count != end_count {
        return Err(MaloError::MarkerCorrupted {
            path: path_label.to_owned(),
            reason: "balise non fermée ou orpheline ; aucune écriture effectuée".to_owned(),
        });
    }

    let managed = format!("{begin}\n{}\n{end}", block_body.trim());

    if let (Some(begin_idx), Some(end_idx)) = (norm.find(begin), norm.find(end)) {
        if end_idx < begin_idx {
            return Err(MaloError::MarkerCorrupted {
                path: path_label.to_owned(),
                reason: "balises inversées (end avant begin) ; aucune écriture effectuée"
                    .to_owned(),
            });
        }
        if end_idx < begin_idx.saturating_add(begin.len()) {
            return Err(MaloError::MarkerCorrupted {
                path: path_label.to_owned(),
                reason: "balises qui se chevauchent ; aucune écriture effectuée".to_owned(),
            });
        }
        let after_end = end_idx.saturating_add(end.len());
        let prefix = norm.get(..begin_idx).unwrap_or("");
        let suffix = norm.get(after_end..).unwrap_or("");
        let mut combined = String::with_capacity(prefix.len() + managed.len() + suffix.len());
        combined.push_str(prefix);
        combined.push_str(&managed);
        combined.push_str(suffix);
        return Ok(ensure_trailing_lf(combined));
    }

    if norm.trim().is_empty() {
        return Ok(ensure_trailing_lf(managed));
    }

    let trimmed_existing = norm.trim_end_matches('\n');
    Ok(ensure_trailing_lf(format!(
        "{trimmed_existing}\n\n{managed}"
    )))
}

/// Merges a Markdown managed block (`<!-- malo:begin -->` ... `<!-- malo:end -->`).
///
/// # Errors
/// Returns `MaloError::MarkerCorrupted` if managed markers are corrupted.
pub fn upsert_managed_block(existing: &str, block_body: &str, path_label: &str) -> Result<String> {
    upsert_managed_block_with(existing, block_body, MARKER_BEGIN, MARKER_END, path_label)
}

fn ensure_trailing_lf(mut s: String) -> String {
    if !s.ends_with('\n') {
        s.push('\n');
    }
    s
}

#[must_use]
pub fn render_canonical_rules(profile: InitProfile, stacks: &[DetectedStack]) -> String {
    let mut lines = vec![
        "# Règles de gouvernance déterministe — malo".to_owned(),
        String::new(),
        match profile {
            InitProfile::Standard => "Profil actif : **standard**".to_owned(),
            InitProfile::Strict => "Profil actif : **strict**".to_owned(),
        },
        String::new(),
        "## Garde-fous sécurité invariables".to_owned(),
        "- Ne jamais lire, afficher ou commiter de secrets (`.env`, `site_config.json`, clés privées, tokens).".to_owned(),
        "- Ne jamais exécuter de commandes obfusquées (décodage encodé envoyé vers un shell, évaluation dynamique, commande PowerShell encodée, téléchargement exécuté directement dans un shell).".to_owned(),
        "- Ne jamais modifier les balises gérées par malo (début/fin) ni `.malo/manifest.sha256` sans validation humaine.".to_owned(),
        "- Utiliser `malo ssh` (`host list`, `exec -m \"<motif>\"`, `cp`, `tunnel`, `connect`, `ping`) pour toute opération distante à la place de `ssh`/`scp`/`sftp`/`sshm` ; `prod` reste bloqué par défaut.".to_owned(),
        "- Utiliser `malo vault exec --secret <nom>=<ENV>` (ou `malo vault request` si manquant) pour injecter un secret sans jamais le lire ni l'afficher.".to_owned(),
    ];
    if profile == InitProfile::Strict {
        lines.push("- Profil strict : toute modification de `malo.toml`, des workflows CI ou des scripts d'installation requiert revue humaine explicite.".to_owned());
        lines.push("- Profil strict : exécuter `malo check --staged` avant tout commit et refuser tout contournement des hooks Git de vérification.".to_owned());
    }
    lines.push(String::new());
    lines.push("## Stacks détectées et vérifications locales".to_owned());
    if stacks.is_empty() {
        lines.push("- Aucune stack spécifique détectée automatiquement.".to_owned());
    } else {
        for stack in stacks {
            lines.push(format!("- **{}** (`{}`) :", stack.name, stack.evidence));
            for cmd in &stack.verify_commands {
                lines.push(format!("  - `{cmd}`"));
            }
        }
    }
    lines.push(String::new());
    lines.push("Source canonique : `.malo/rules.md` — vérifiable via `malo check`.".to_owned());
    lines.join("\n")
}

fn render_adapter_content(
    target: TargetKind,
    canonical_rules: &str,
    existing: &str,
) -> Result<String> {
    if target == TargetKind::Cursor && existing.trim().is_empty() {
        let header = "---\ndescription: Gouvernance déterministe malo\nalwaysApply: true\n---\n\n";
        let merged = upsert_managed_block("", canonical_rules, target.rel_path())?;
        return Ok(format!("{header}{merged}"));
    }
    upsert_managed_block(existing, canonical_rules, target.rel_path())
}

/// Renders a POSIX `/bin/sh` valid Git `pre-commit` hook using `# malo:begin` / `# malo:end`.
/// Refuses corrupted markers and refuses existing hooks that exit/exec unconditionally before the block.
///
/// # Errors
/// Returns `MaloError::MarkerCorrupted` on invalid markers or unreachable hook placement.
pub fn render_pre_commit_hook(existing: &str) -> Result<String> {
    let norm = normalize_lf(existing);
    if !norm.contains(HOOK_MARKER_BEGIN) && !norm.contains(HOOK_MARKER_END) {
        for line in norm.lines() {
            let trimmed = line.trim();
            if trimmed.starts_with('#') || trimmed.is_empty() {
                continue;
            }
            let has_early_exit = trimmed == "exit"
                || trimmed.starts_with("exit ")
                || trimmed.starts_with("exit\t")
                || trimmed.starts_with("exit;")
                || trimmed.contains("&& exit")
                || trimmed.contains("|| exit")
                || trimmed.contains("; exit")
                || trimmed.starts_with("exec ")
                || trimmed.contains("&& exec ")
                || trimmed.contains("; exec ");
            if has_early_exit {
                return Err(MaloError::Config(format!(
                    "impossible d'ajouter le bloc malo en fin de {HOOK_REL_PATH} : le hook existant contient un 'exit' ou 'exec' antérieur rendant le contrôle inatteignable ; intégrez `malo check --staged` manuellement avant la sortie"
                )));
            }
        }
    }

    let body = concat!(
        "# Vérification d'intégrité et de secrets malo (via PATH ; documenter chemin absolu si PATH durci)\n",
        "command -v malo >/dev/null 2>&1 || {\n",
        "  echo \"[malo] Binaire 'malo' introuvable dans PATH : commit bloqué.\" >&2\n",
        "  exit 1\n",
        "}\n",
        "malo check --staged || {\n",
        "  echo \"[malo] Vérification échouée : commit bloqué. Inspectez les alertes via 'malo check --staged'.\" >&2\n",
        "  exit 1\n",
        "}"
    );

    if norm.trim().is_empty() {
        let block =
            upsert_managed_block_with("", body, HOOK_MARKER_BEGIN, HOOK_MARKER_END, HOOK_REL_PATH)?;
        return Ok(ensure_trailing_lf(format!("#!/bin/sh\nset -e\n\n{block}")));
    }
    upsert_managed_block_with(
        &norm,
        body,
        HOOK_MARKER_BEGIN,
        HOOK_MARKER_END,
        HOOK_REL_PATH,
    )
}

/// Computes the deterministic SHA-256 manifest (`<sha256>  <rel_path>` sorted by path, LF normalized).
///
/// # Errors
/// Returns an error if any path is duplicated, empty, absolute, contains `..` traversal,
/// leading/trailing whitespace, control characters, `\`, `:`, or `"  "`.
pub fn build_manifest_content(entries: &[(String, String)]) -> Result<String> {
    let mut seen = BTreeSet::new();
    let mut rows: Vec<(String, String)> = Vec::with_capacity(entries.len());
    for (rel, content) in entries {
        if rel.is_empty()
            || rel.trim() != rel
            || rel.starts_with('/')
            || rel.contains('\\')
            || rel.contains(':')
            || rel.contains("  ")
            || rel.bytes().any(|b| b.is_ascii_control())
            || rel.split('/').any(|seg| seg == "..")
        {
            return Err(MaloError::InvalidPath {
                path: rel.clone(),
                reason: "caractère ou chemin interdit dans le manifeste SHA-256".to_owned(),
            });
        }
        if !seen.insert(rel.clone()) {
            return Err(MaloError::Config(format!(
                "entrée dupliquée dans le manifeste : '{rel}'"
            )));
        }
        let norm_content = normalize_lf(content);
        rows.push((rel.clone(), sha256_hex(norm_content.as_bytes())));
    }
    rows.sort_by(|a, b| a.0.cmp(&b.0));

    let mut out = String::new();
    for (path, hash) in rows {
        out.push_str(&hash);
        out.push_str("  ");
        out.push_str(&path);
        out.push('\n');
    }
    Ok(out)
}

fn ensure_parent_dirs_not_blocked(repo_root: &Path, targets: &[TargetKind]) -> Result<()> {
    let mut dirs = vec![".malo"];
    if targets.contains(&TargetKind::Cursor) {
        dirs.push(".cursor");
        dirs.push(".cursor/rules");
    }
    if targets.contains(&TargetKind::Copilot) {
        dirs.push(".github");
    }
    for req_dir in dirs {
        let dir_path = repo_root.join(req_dir);
        if let Ok(meta) = std::fs::symlink_metadata(&dir_path)
            && !meta.file_type().is_dir()
        {
            return Err(MaloError::InvalidPath {
                path: req_dir.to_owned(),
                reason: "un fichier ou lien bloque la création du dossier de gouvernance"
                    .to_owned(),
            });
        }
    }
    Ok(())
}

fn plan_hook_write(repo_root: &Path) -> Result<PlannedWrite> {
    ensure_no_symlinks_under(repo_root, HOOK_REL_PATH)?;
    let hooks_dir = repo_root.join(".git").join("hooks");
    let hooks_dir_exists = match std::fs::symlink_metadata(&hooks_dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(MaloError::SymlinkRejected(hooks_dir));
            }
            if !meta.file_type().is_dir() {
                return Err(MaloError::InvalidPath {
                    path: ".git/hooks".to_owned(),
                    reason: "répertoire attendu pour l'installation du hook pre-commit".to_owned(),
                });
            }
            true
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => false,
        Err(err) => return Err(MaloError::io("stat de .git/hooks", err)),
    };
    let hook_path = repo_root.join(HOOK_REL_PATH);
    let action = if hooks_dir_exists {
        planned_write_action_regular_nofollow(repo_root, HOOK_REL_PATH)?
    } else {
        "create"
    };
    let existing = if action == "update" {
        read_regular_text_bounded(&hook_path, HOOK_REL_PATH)?
    } else {
        String::new()
    };
    let hook_content = render_pre_commit_hook(&existing)?;
    // Do NOT seal `.git/hooks/pre-commit` inside `.malo/manifest.sha256` because `.git/hooks/`
    // is never tracked by Git and would break `malo check` on every fresh clone / CI runner.
    Ok(PlannedWrite {
        rel_path: HOOK_REL_PATH.to_owned(),
        content: hook_content,
        action: action.to_owned(),
    })
}

/// Builds a complete, side-effect-free initialization plan (used by `--dry-run`, CLI and GUI).
///
/// # Errors
/// Returns an error if `repo_root` is missing, any target or parent is a symlink, or markers are corrupted.
pub fn plan_init(
    repo_root: &Path,
    targets: &[TargetKind],
    profile: InitProfile,
    install_hook: bool,
) -> Result<InitPlan> {
    if !is_real_dir_nofollow(repo_root) {
        return Err(MaloError::InvalidPath {
            path: repo_root.display().to_string(),
            reason:
                "le dossier cible n'existe pas, n'est pas un répertoire ou est un lien symbolique"
                    .to_owned(),
        });
    }
    ensure_parent_dirs_not_blocked(repo_root, targets)?;

    let stacks = detect_stacks(repo_root);
    let canonical = render_canonical_rules(profile, &stacks);
    let mut writes = Vec::new();
    let mut manifest_inputs: Vec<(String, String)> = Vec::new();

    ensure_no_symlinks_under(repo_root, RULES_REL_PATH)?;
    let rules_content = ensure_trailing_lf(canonical.clone());
    let rules_action = planned_write_action_regular_nofollow(repo_root, RULES_REL_PATH)?;
    manifest_inputs.push((RULES_REL_PATH.to_owned(), rules_content.clone()));
    writes.push(PlannedWrite {
        rel_path: RULES_REL_PATH.to_owned(),
        content: rules_content,
        action: rules_action.to_owned(),
    });

    for &target in targets {
        let rel = target.rel_path();
        ensure_no_symlinks_under(repo_root, rel)?;
        let full = repo_root.join(rel);
        let exists = std::fs::symlink_metadata(&full).is_ok();
        let existing = if exists {
            read_regular_text_bounded(&full, rel)?
        } else {
            String::new()
        };
        let action = if exists { "update" } else { "create" };
        let content = render_adapter_content(target, &canonical, &existing)?;
        manifest_inputs.push((rel.to_owned(), content.clone()));
        writes.push(PlannedWrite {
            rel_path: rel.to_owned(),
            content,
            action: action.to_owned(),
        });
    }

    // Seal repository-local `malo.toml` (including catching broken symlinks via symlink_metadata).
    let local_cfg = repo_root.join("malo.toml");
    if std::fs::symlink_metadata(&local_cfg).is_ok() {
        ensure_no_symlinks_under(repo_root, "malo.toml")?;
        let cfg_content = read_regular_text_bounded(&local_cfg, "malo.toml")?;
        manifest_inputs.push(("malo.toml".to_owned(), cfg_content));
    }

    if install_hook && is_real_dir_nofollow(&repo_root.join(".git")) {
        writes.push(plan_hook_write(repo_root)?);
    }

    ensure_no_symlinks_under(repo_root, MANIFEST_REL_PATH)?;
    let manifest_entries = manifest_inputs.len();
    let manifest_content = build_manifest_content(&manifest_inputs)?;
    let manifest_action = planned_write_action_regular_nofollow(repo_root, MANIFEST_REL_PATH)?;
    writes.push(PlannedWrite {
        rel_path: MANIFEST_REL_PATH.to_owned(),
        content: manifest_content,
        action: manifest_action.to_owned(),
    });

    Ok(InitPlan {
        repo_root: repo_root.to_path_buf(),
        profile,
        stacks,
        writes,
        install_hook,
        manifest_entries,
    })
}

fn ensure_real_repo_root(repo_root: &Path) -> Result<()> {
    let meta = std::fs::symlink_metadata(repo_root).map_err(|_| MaloError::InvalidPath {
        path: repo_root.display().to_string(),
        reason: "le dossier cible n'existe pas, n'est pas un répertoire ou est un lien symbolique"
            .to_owned(),
    })?;
    if meta.file_type().is_symlink() {
        return Err(MaloError::SymlinkRejected(repo_root.to_path_buf()));
    }
    if !meta.file_type().is_dir() {
        return Err(MaloError::InvalidPath {
            path: repo_root.display().to_string(),
            reason:
                "le dossier cible n'existe pas, n'est pas un répertoire ou est un lien symbolique"
                    .to_owned(),
        });
    }
    Ok(())
}

/// Applies an `InitPlan` using a caller-provided atomic no-follow writer (`malo_os::fs_safe` in prod).
///
/// # Errors
/// Returns an error if any path is unsafe/a symlink or the writer fails.
pub fn apply_init_with<F>(plan: &InitPlan, mut writer: F) -> Result<()>
where
    F: FnMut(&Path, &str, bool) -> Result<()>,
{
    ensure_real_repo_root(&plan.repo_root)?;
    for item in &plan.writes {
        ensure_real_repo_root(&plan.repo_root)?;
        ensure_no_symlinks_under(&plan.repo_root, &item.rel_path)?;
        let full = plan.repo_root.join(&item.rel_path);
        let executable = item.rel_path == HOOK_REL_PATH;
        writer(&full, &item.content, executable)?;
    }
    Ok(())
}

/// Safe atomic fallback writer (unique temp name, explicit mode `0600`/`0700` on fd, cleanup on
/// error, parent dir fsync). Production CLI/GUI callers pass `malo_os::fs_safe::write_atomic_nofollow`
/// for OS-level `O_NOFOLLOW`.
///
/// # Errors
/// Returns an error if symlink checks or atomic file writes fail.
pub fn apply_init(plan: &InitPlan) -> Result<()> {
    apply_init_with(plan, |full, content, executable| {
        let parent = full.parent().ok_or_else(|| MaloError::InvalidPath {
            path: full.display().to_string(),
            reason: "parent absent".to_owned(),
        })?;
        std::fs::create_dir_all(parent)
            .map_err(|err| MaloError::io(format!("création dossier {}", parent.display()), err))?;
        if let Ok(meta) = std::fs::symlink_metadata(full)
            && meta.file_type().is_symlink()
        {
            return Err(MaloError::SymlinkRejected(full.to_path_buf()));
        }
        let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.subsec_nanos());
        let file_name = full
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("malo-file");
        let tmp_path = parent.join(format!(
            ".{file_name}.{}.{seq}.{nanos}.tmp",
            std::process::id()
        ));

        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(if executable { 0o700 } else { 0o600 });
        }
        let mut file = opts
            .open(&tmp_path)
            .map_err(|err| MaloError::io(format!("création temp {}", tmp_path.display()), err))?;

        let write_res = (|| -> Result<()> {
            std::io::Write::write_all(&mut file, content.as_bytes())
                .map_err(|err| MaloError::io("écriture temp", err))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = if executable { 0o700 } else { 0o600 };
                file.set_permissions(std::fs::Permissions::from_mode(mode))
                    .map_err(|err| MaloError::io("chmod temp", err))?;
            }
            #[cfg(not(unix))]
            let _ = executable;
            file.sync_all()
                .map_err(|err| MaloError::io("fsync temp", err))?;
            Ok(())
        })();
        drop(file);

        if let Err(err) = write_res {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(err);
        }

        if let Err(err) = std::fs::rename(&tmp_path, full) {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(MaloError::io(
                format!("rename vers {}", full.display()),
                err,
            ));
        }
        #[cfg(unix)]
        if let Ok(dir) = std::fs::File::open(parent) {
            let _ = dir.sync_all();
        }
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    type TestResult = std::result::Result<(), Box<dyn std::error::Error>>;

    #[test]
    fn preserves_custom_sections_and_is_idempotent() -> TestResult {
        let initial = "# Mon projet\n\nRègle métier spécifique.\n";
        let once = upsert_managed_block(initial, "règle v1", "AGENTS.md")?;
        assert!(once.contains("Règle métier spécifique."));
        assert!(once.contains("règle v1"));

        let twice = upsert_managed_block(&once, "règle v2", "AGENTS.md")?;
        assert!(twice.contains("Règle métier spécifique."));
        assert!(!twice.contains("règle v1"));
        assert!(twice.contains("règle v2"));
        assert_eq!(twice.matches(MARKER_BEGIN).count(), 1);
        Ok(())
    }

    #[test]
    fn rejects_corrupted_duplicated_or_inverted_markers() {
        assert!(upsert_managed_block("<!-- malo:begin -->\nonly begin", "x", "AGENTS.md").is_err());
        assert!(
            upsert_managed_block("<!-- malo:end -->\n<!-- malo:begin -->", "x", "AGENTS.md")
                .is_err()
        );
        assert!(
            upsert_managed_block(
                "<!-- malo:begin -->\na\n<!-- malo:end -->\n<!-- malo:begin -->\nb\n<!-- malo:end -->",
                "x",
                "AGENTS.md"
            )
            .is_err()
        );
    }

    #[test]
    fn pre_commit_hook_uses_posix_comments_is_idempotent_and_rejects_early_exit() -> TestResult {
        let hook = render_pre_commit_hook("")?;
        assert!(hook.starts_with("#!/bin/sh\n"));
        assert!(hook.contains(HOOK_MARKER_BEGIN));
        assert!(hook.contains(HOOK_MARKER_END));
        assert!(!hook.contains("<!--"));
        assert!(!hook.contains("-->"));
        let second = render_pre_commit_hook(&hook)?;
        assert_eq!(hook, second);
        assert!(render_pre_commit_hook("# malo:begin\nunclosed").is_err());
        assert!(render_pre_commit_hook("#!/bin/sh\nexit 0\n").is_err());
        Ok(())
    }

    #[test]
    #[cfg(unix)]
    fn plan_init_rejects_symlink_target_and_absolute_managed_path() -> TestResult {
        let tmp = tempfile::tempdir()?;
        let outside = tmp.path().join("outside.md");
        std::fs::write(&outside, "secret")?;
        std::os::unix::fs::symlink(&outside, tmp.path().join("AGENTS.md"))?;
        let res = plan_init(
            tmp.path(),
            &[TargetKind::Agents],
            InitProfile::Standard,
            false,
        );
        assert!(matches!(res, Err(MaloError::SymlinkRejected(_))));
        assert!(ensure_no_symlinks_under(tmp.path(), "/etc/passwd").is_err());
        assert!(ensure_no_symlinks_under(tmp.path(), r"sub\..\etc").is_err());
        Ok(())
    }

    #[test]
    fn detects_stacks_and_seals_manifest_including_hook() -> TestResult {
        let tmp = tempfile::tempdir()?;
        std::fs::write(tmp.path().join("Cargo.toml"), "[package]\nname=\"demo\"\n")?;
        std::fs::write(tmp.path().join("pyproject.toml"), "[project]\nname=\"x\"\n")?;
        std::fs::write(tmp.path().join("docker-compose.yml"), "services: {}\n")?;
        std::fs::create_dir_all(tmp.path().join(".git/hooks"))?;
        let plan = plan_init(tmp.path(), &TargetKind::all(), InitProfile::Strict, true)?;
        assert!(plan.stacks.iter().any(|s| s.name == "Rust / Cargo"));
        assert!(plan.stacks.iter().any(|s| s.name == "Python"));
        assert!(plan.stacks.iter().any(|s| s.name == "Docker Compose"));
        assert_eq!(plan.manifest_entries, 6);
        assert!(plan.writes.iter().any(|w| w.rel_path == HOOK_REL_PATH));
        apply_init(&plan)?;
        assert!(tmp.path().join(MANIFEST_REL_PATH).is_file());
        assert!(tmp.path().join(HOOK_REL_PATH).is_file());
        Ok(())
    }
}
