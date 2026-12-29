use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use malo_core::audit::{AuditCategory, AuditDecision, AuditRisk};
use malo_core::error::{MaloError, Result};
use malo_core::hex::sha256_hex;
use malo_core::ipc_proto::{
    ApprovalDecision, ApprovalKind, ApprovalRequest, ApprovalResponse, IPC_PROTOCOL_VERSION,
    SecretPromptDecision, SecretPromptRequest, SecretPromptResponse,
};
use malo_core::sanitize::strip_unsafe_display_chars;
use malo_core::vault::{
    MAX_EXEC_SECRETS, MAX_EXEC_TOTAL_CMD_BYTES, SecretKind, classify_vault_exec_risk_with_resolved,
    default_env_var_for_name, format_command_preview, scrub_secrets_from_bytes,
    unkeyed_secret_fingerprint, validate_env_var_name, validate_secret_name,
    validate_vault_exec_with_resolved_binary,
};
use malo_os::vault_fs::{
    load_or_create_vault_key, load_vault_strict, mutate_vault_locked, read_secret_from_stdin,
};
use zeroize::Zeroizing;

use crate::cli::{MockDecision, SecretKindArg, VaultArgs, VaultExecArgs, VaultSubcommand};
use crate::context::{
    AppContext, EXIT_ALERT, EXIT_HUMAN_DENIED, EXIT_OK, gate_with_system_notification,
    print_human_denial_for_agent, safe_err,
};

/// Maximum bytes captured per child stream (`stdout` / `stderr`) for secret scrubbing (16 MiB).
const MAX_CHILD_STREAM_BYTES: u64 = 16 * 1024 * 1024;
/// Maximum runtime before terminating a blind-exec child process group (fail-closed).
const BLIND_CHILD_TIMEOUT_SECS: u64 = 120;

#[cfg(unix)]
const SAFE_SYSTEM_DIRS_UNIX: &[&str] = &["/usr/local/bin", "/usr/bin", "/bin"];
#[cfg(unix)]
const SAFE_SYSTEM_PATH_UNIX: &str = "/usr/local/bin:/usr/bin:/bin";
/// Safe non-security-sensitive passthrough vars (`HOME` is resolved authoritatively via
/// `malo_os::authoritative_user_home()`; `USER`/`LOGNAME`/`TZ` are omitted intentionally).
#[cfg(unix)]
const SAFE_PASSTHROUGH_ENV: &[&str] = &["LANG", "LC_ALL", "LC_CTYPE", "TERM"];
#[cfg(not(unix))]
const SAFE_WINDOWS_ROOT: &str = r"C:\Windows";
#[cfg(not(unix))]
const SAFE_PASSTHROUGH_ENV: &[&str] = &[];

const fn to_secret_kind(arg: SecretKindArg) -> SecretKind {
    match arg {
        SecretKindArg::ApiKey => SecretKind::ApiKey,
        SecretKindArg::Token => SecretKind::Token,
        SecretKindArg::Password => SecretKind::Password,
        SecretKindArg::Generic => SecretKind::Generic,
    }
}

#[allow(
    clippy::print_stderr,
    reason = "signalement d'erreur d'audit non silencieux"
)]
fn append_audit_warn(
    ctx: &AppContext,
    action: &str,
    decision: AuditDecision,
    target: &str,
    actor: &str,
    risk: AuditRisk,
    detail: &str,
) {
    if let Err(err) = ctx.append_audit(
        AuditCategory::Vault,
        action,
        decision,
        target,
        actor,
        risk,
        detail,
    ) {
        eprintln!(
            "[malo] ALERTE : échec d'écriture dans le journal d'audit ({action}) : {}",
            safe_err(&err)
        );
    }
}

pub fn run_vault(ctx: &AppContext, args: &VaultArgs) -> Result<i32> {
    match &args.subcommand {
        VaultSubcommand::Set {
            name,
            kind,
            env_var,
            description,
            from_stdin,
        } => run_set(
            ctx,
            name,
            kind.map(to_secret_kind),
            env_var.as_deref(),
            description.as_deref(),
            *from_stdin,
        ),
        VaultSubcommand::List => run_list(ctx),
        VaultSubcommand::Remove { name } => run_remove(ctx, name),
        VaultSubcommand::Request {
            name,
            kind,
            env_var,
            reason,
            mock_decision,
        } => run_request(
            ctx,
            name,
            to_secret_kind(*kind),
            env_var.as_deref(),
            reason,
            *mock_decision,
        ),
        VaultSubcommand::Exec(exec_args) => run_exec(ctx, exec_args),
    }
}

/// Encrypts and stores a password secret in the Malo vault without exposing its value in logs/argv.
pub(crate) fn store_ssh_password_secret(
    ctx: &AppContext,
    secret_name: &str,
    alias: &str,
    secret_value: &Zeroizing<String>,
) -> Result<malo_core::vault::SecretMetadata> {
    validate_secret_name(secret_name)?;
    malo_core::vault::validate_secret_value(secret_value)?;
    let key = load_or_create_vault_key(&ctx.paths.vault_key_file)?;
    let nonce = malo_os::generate_random_bytes::<12>()?;
    let desc = format!("Mot de passe SSH ({})", strip_unsafe_display_chars(alias));
    let meta = mutate_vault_locked(&ctx.paths.vault_file, |vault| {
        let meta = vault.upsert_secret(
            &key,
            &nonce,
            secret_name,
            SecretKind::Password,
            None,
            &desc,
            secret_value,
        )?;
        Ok((meta, true))
    })?;
    ctx.append_audit(
        AuditCategory::Vault,
        "vault_set_ssh",
        AuditDecision::Info,
        &meta.name,
        "ssh",
        AuditRisk::Medium,
        &format!(
            "mot de passe SSH chiffré ({})",
            strip_unsafe_display_chars(&meta.fingerprint)
        ),
    )?;
    Ok(meta)
}

/// Decrypts an existing vault entry into a `Zeroizing<String>` solely for blind injection.
pub(crate) fn load_decrypted_secret(ctx: &AppContext, name: &str) -> Result<Zeroizing<String>> {
    validate_secret_name(name)?;
    let key = malo_os::vault_fs::load_existing_vault_key(&ctx.paths.vault_key_file)?;
    let vault = load_vault_strict(&ctx.paths.vault_file)?;
    let entry = vault.find(name).ok_or_else(|| {
        MaloError::Vault(format!(
            "secret introuvable dans le coffre : '{}'",
            strip_unsafe_display_chars(name)
        ))
    })?;
    malo_core::vault::decrypt_secret(&key, entry)
}

#[allow(
    clippy::print_stdout,
    clippy::print_stderr,
    reason = "saisie interactive masquée et confirmation sans valeur en clair"
)]
fn run_set(
    ctx: &AppContext,
    name: &str,
    kind: Option<SecretKind>,
    env_var: Option<&str>,
    description: Option<&str>,
    from_stdin: bool,
) -> Result<i32> {
    validate_secret_name(name)?;
    if let Some(ev) = env_var {
        validate_env_var_name(ev)?;
    }

    if !from_stdin {
        eprint!(
            "Saisissez la valeur pour '{}' (entrée masquée) : ",
            strip_unsafe_display_chars(name)
        );
        let _ = std::io::stderr().flush();
    }
    let secret_value = match read_secret_from_stdin(from_stdin) {
        Ok(val) => val,
        Err(err) => {
            if !from_stdin {
                eprintln!();
            }
            return Err(err);
        }
    };
    if !from_stdin {
        eprintln!();
    }

    let meta = mutate_vault_locked(&ctx.paths.vault_file, |vault| {
        let key = if vault.entries.is_empty() {
            load_or_create_vault_key(&ctx.paths.vault_key_file)?
        } else {
            malo_os::vault_fs::load_existing_vault_key(&ctx.paths.vault_key_file)?
        };
        let nonce = malo_os::generate_random_bytes::<12>()?;
        // Preserve existing metadata when updating a secret unless explicitly overridden on CLI.
        let existing = vault
            .find(name)
            .map(malo_core::vault::EncryptedSecretEntry::metadata);
        let eff_kind =
            kind.unwrap_or_else(|| existing.as_ref().map_or(SecretKind::ApiKey, |e| e.kind));
        let existing_env = existing.as_ref().map(|e| e.env_var_default.clone());
        let eff_env = env_var.or(existing_env.as_deref());
        let existing_desc = existing.as_ref().map(|e| e.description.clone());
        let eff_desc = description.or(existing_desc.as_deref()).unwrap_or("");
        let meta = vault.upsert_secret(
            &key,
            &nonce,
            name,
            eff_kind,
            eff_env,
            eff_desc,
            &secret_value,
        )?;
        Ok((meta, true))
    })?;

    ctx.append_audit(
        AuditCategory::Vault,
        "vault_set",
        AuditDecision::Info,
        &meta.name,
        "cli",
        AuditRisk::Medium,
        &format!(
            "secret enregistré ({}, ${}, {})",
            meta.kind.as_str(),
            meta.env_var_default,
            strip_unsafe_display_chars(&meta.fingerprint)
        ),
    )?;

    println!(
        "Secret '{}' enregistré chiffré (ChaCha20-Poly1305) · variable : ${} · empreinte : {}",
        strip_unsafe_display_chars(&meta.name),
        strip_unsafe_display_chars(&meta.env_var_default),
        strip_unsafe_display_chars(&meta.fingerprint)
    );
    Ok(EXIT_OK)
}

fn map_level3_vault_perm_err(ctx: &AppContext, err: MaloError) -> MaloError {
    if ctx.config.security_level == malo_core::levels::SecurityLevel::SystemShield
        && matches!(&err, MaloError::Io { source, .. } if source.kind() == std::io::ErrorKind::PermissionDenied)
    {
        return MaloError::LevelUnavailable(format!(
            "coffre système ({}) réservé à root en Niveau 3 (vos secrets personnels restent dans ~/.local/state/malo/vault.enc.json ; consultez `malo level show`)",
            crate::context::safe_disp(&ctx.paths.vault_file)
        ));
    }
    err
}

#[allow(
    clippy::print_stdout,
    reason = "affichage métadonnées coffre (jamais de valeur en clair)"
)]
fn run_list(ctx: &AppContext) -> Result<i32> {
    let vault =
        load_vault_strict(&ctx.paths.vault_file).map_err(|e| map_level3_vault_perm_err(ctx, e))?;
    if vault.entries.is_empty() {
        println!(
            "Coffre à secrets vide. Ajoutez un identifiant avec `malo vault request --name <nom> --kind <api-key|token|password|generic> -m \"<pourquoi>\"`, `malo vault set <nom>` (terminal interactif) ou `malo gui`."
        );
        return Ok(EXIT_OK);
    }
    println!(
        "Coffre à secrets ({} identifiant(s) chiffré(s) — valeurs jamais exposées) :",
        vault.entries.len()
    );
    for meta in vault.list_metadata() {
        let desc = if meta.description.is_empty() {
            String::new()
        } else {
            format!(" — {}", strip_unsafe_display_chars(&meta.description))
        };
        println!(
            "  - {} [{}] · ${} · {} · {} utilisation(s){desc}",
            strip_unsafe_display_chars(&meta.name),
            meta.kind.label_fr(),
            strip_unsafe_display_chars(&meta.env_var_default),
            strip_unsafe_display_chars(&meta.fingerprint),
            meta.use_count
        );
    }
    Ok(EXIT_OK)
}

#[allow(clippy::print_stdout, reason = "sortie CLI de `malo vault remove`")]
fn run_remove(ctx: &AppContext, name: &str) -> Result<i32> {
    validate_secret_name(name)?;
    let removed = mutate_vault_locked(&ctx.paths.vault_file, |vault| {
        let ok = vault.remove(name);
        Ok((ok, ok))
    })
    .map_err(|e| map_level3_vault_perm_err(ctx, e))?;
    if !removed {
        return Err(MaloError::Vault(format!(
            "secret introuvable dans le coffre : '{}' (vérifiez les noms disponibles avec `malo vault list`)",
            strip_unsafe_display_chars(name)
        )));
    }
    ctx.append_audit(
        AuditCategory::Vault,
        "vault_remove",
        AuditDecision::Info,
        name,
        "cli",
        AuditRisk::Medium,
        "secret retiré du coffre",
    )?;
    println!(
        "Secret '{}' retiré du coffre.",
        strip_unsafe_display_chars(name)
    );
    Ok(EXIT_OK)
}

#[allow(
    clippy::print_stdout,
    clippy::print_stderr,
    reason = "sortie CLI simulation `malo vault request`"
)]
fn handle_request_mock(
    ctx: &AppContext,
    name: &str,
    resolved_env: &str,
    mock: MockDecision,
) -> i32 {
    match mock {
        MockDecision::Deny => {
            append_audit_warn(
                ctx,
                "vault_request_mock",
                AuditDecision::Deny,
                name,
                "mock",
                AuditRisk::Medium,
                "demande de secret refusée (--mock-decision deny)",
            );
            print_human_denial_for_agent(
                "fournir le secret",
                name,
                "refus simulé (--mock-decision deny) : secret non fourni",
            );
            EXIT_HUMAN_DENIED
        }
        MockDecision::Allow => {
            append_audit_warn(
                ctx,
                "vault_request_mock",
                AuditDecision::Allow,
                name,
                "mock",
                AuditRisk::Low,
                "demande de secret simulée (--mock-decision allow)",
            );
            println!(
                "Simulation (--mock-decision allow) : la fenêtre de saisie s'ouvrirait pour '{}' (${}).",
                strip_unsafe_display_chars(name),
                resolved_env
            );
            EXIT_OK
        }
    }
}

#[allow(
    clippy::print_stdout,
    clippy::print_stderr,
    reason = "sortie CLI de `malo vault request`"
)]
fn run_request(
    ctx: &AppContext,
    name: &str,
    kind: SecretKind,
    env_var: Option<&str>,
    reason: &str,
    mock_decision: Option<MockDecision>,
) -> Result<i32> {
    validate_secret_name(name)?;
    let resolved_env = match env_var {
        Some(ev) => {
            validate_env_var_name(ev)?;
            ev.to_owned()
        }
        None => default_env_var_for_name(name)?,
    };

    let vault =
        load_vault_strict(&ctx.paths.vault_file).map_err(|e| map_level3_vault_perm_err(ctx, e))?;
    if let Some(existing) = vault.find(name) {
        println!(
            "Secret '{}' déjà présent dans le coffre (${}, {}). Utilisez `malo vault exec --secret {} -m \"<pourquoi>\" -- <commande>` pour l'injecter aveuglément.",
            strip_unsafe_display_chars(&existing.name),
            strip_unsafe_display_chars(&existing.env_var_default),
            strip_unsafe_display_chars(&existing.fingerprint),
            strip_unsafe_display_chars(&existing.name)
        );
        return Ok(EXIT_OK);
    }

    if let Some(mock) = mock_decision {
        return Ok(handle_request_mock(ctx, name, &resolved_env, mock));
    }
    if let Err(err) = crate::context::require_reason_if_noninteractive(reason, false, None) {
        eprintln!("malo vault request BLOQUÉ : {}", safe_err(&err));
        return Ok(EXIT_ALERT);
    }

    let resp = prompt_missing_secret(ctx, name, kind, &resolved_env, "", reason, true, false)?;
    if resp.decision != SecretPromptDecision::SaveAndUse {
        let why = if resp.human_reason.is_empty() {
            "refusé par l'opérateur".to_owned()
        } else {
            strip_unsafe_display_chars(&resp.human_reason)
        };
        append_audit_warn(
            ctx,
            "vault_request",
            AuditDecision::Deny,
            name,
            "human",
            AuditRisk::Medium,
            &why,
        );
        print_human_denial_for_agent("fournir le secret", name, &why);
        return Ok(EXIT_HUMAN_DENIED);
    }

    let key = load_or_create_vault_key(&ctx.paths.vault_key_file)?;
    let nonce = malo_os::generate_random_bytes::<12>()?;
    let meta = mutate_vault_locked(&ctx.paths.vault_file, |v| {
        let m = v.upsert_secret(
            &key,
            &nonce,
            name,
            kind,
            Some(&resolved_env),
            reason,
            &resp.secret_value,
        )?;
        Ok((m, true))
    })?;
    ctx.append_audit(
        AuditCategory::Vault,
        "vault_request",
        AuditDecision::Allow,
        &meta.name,
        "human",
        AuditRisk::Medium,
        &format!(
            "secret saisi et enregistré ({})",
            strip_unsafe_display_chars(&meta.fingerprint)
        ),
    )?;
    println!(
        "Secret '{}' enregistré dans le coffre (${}, {}).",
        strip_unsafe_display_chars(&meta.name),
        strip_unsafe_display_chars(&meta.env_var_default),
        strip_unsafe_display_chars(&meta.fingerprint)
    );
    Ok(EXIT_OK)
}

struct SecretSpec {
    name: String,
    env_override: Option<String>,
}

struct PlannedSecret {
    name: String,
    env_var: String,
    stored_fingerprint: Option<String>,
}

struct ResolvedInjection {
    name: String,
    env_var: String,
    value: Zeroizing<String>,
    from_vault: bool,
}

struct PromptedOutcome {
    name: String,
    env_var: String,
    value: Zeroizing<String>,
    save: bool,
}

fn parse_secret_specs(raw: &[String]) -> Result<Vec<SecretSpec>> {
    if raw.is_empty() || raw.len() > MAX_EXEC_SECRETS {
        return Err(MaloError::Vault(format!(
            "nombre de secrets attendu 1..={MAX_EXEC_SECRETS}"
        )));
    }
    let mut specs = Vec::with_capacity(raw.len());
    let mut seen_names = BTreeSet::new();
    for item in raw {
        let (name, env_override) = if let Some((n, v)) = item.split_once('=') {
            validate_secret_name(n)?;
            validate_env_var_name(v)?;
            (n.to_owned(), Some(v.to_owned()))
        } else {
            validate_secret_name(item)?;
            (item.clone(), None)
        };
        if !seen_names.insert(name.clone()) {
            return Err(MaloError::Vault(format!(
                "secret spécifié plusieurs fois : '{}'",
                strip_unsafe_display_chars(&name)
            )));
        }
        specs.push(SecretSpec { name, env_override });
    }
    Ok(specs)
}

struct ResolvedExecutable {
    path: PathBuf,
    utf8: String,
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
}

fn is_windows_drive_relative(s: &str) -> bool {
    let bytes = s.as_bytes();
    bytes.len() >= 2
        && bytes.first().is_some_and(u8::is_ascii_alphabetic)
        && bytes.get(1) == Some(&b':')
        && !matches!(bytes.get(2), Some(b'\\' | b'/'))
}

#[cfg(unix)]
fn check_unix_executable_metadata(meta: &std::fs::Metadata) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    if !meta.file_type().is_file() {
        return Err(MaloError::Vault(
            "la cible exécutable n'est pas un fichier régulier".to_owned(),
        ));
    }
    if meta.mode() & 0o6022 != 0 {
        return Err(MaloError::Vault(format!(
            "exécutable SUID/SGID ou inscriptible groupe/tous refusé (mode {:04o}, fail-closed ; corrigez via `chmod go-w <fichier>` si vous en êtes propriétaire ou utilisez `/usr/bin/...`)",
            meta.mode() & 0o7777
        )));
    }
    if meta.mode() & 0o111 == 0 {
        return Err(MaloError::Vault(format!(
            "fichier cible non exécutable refusé (mode {:04o} ; utilisez `chmod u+x <fichier>` ou appelez l'interpréteur explicitement)",
            meta.mode() & 0o7777
        )));
    }
    let euid = malo_os::current_effective_uid();
    if meta.uid() != 0 && Some(meta.uid()) != euid {
        return Err(MaloError::Vault(
            "exécutable détenu par un autre utilisateur refusé (fail-closed)".to_owned(),
        ));
    }
    Ok(())
}

/// Resolves `bin` strictly without consulting the caller's untrusted `PATH` (uses fixed system
/// directories for bare names, canonicalizes symlinks, rejects SUID/SGID/group/world-writable or
/// third-party-owned binaries and non-UTF-8 canonical paths in fail-closed mode).
fn resolve_canonical_executable(
    bin: &str,
    flavor: malo_core::paths::OsPathFlavor,
) -> Result<Option<ResolvedExecutable>> {
    if cfg!(windows) && is_windows_drive_relative(bin) {
        return Err(MaloError::Vault(
            "chemin exécutable relatif au lecteur Windows (`C:...`) refusé".to_owned(),
        ));
    }
    let has_sep = bin.contains('/') || (cfg!(windows) && bin.contains('\\'));
    let candidate = if has_sep {
        let p = PathBuf::from(bin);
        if p.exists() { Some(p) } else { None }
    } else {
        find_in_safe_system_dirs(bin)
    };
    let Some(path) = candidate else {
        return Ok(None);
    };
    let canonical = std::fs::canonicalize(&path)
        .map_err(|err| MaloError::io("canonisation exécutable", err))?;
    let canonical_utf8 = malo_core::paths::path_to_strict_utf8(&canonical, flavor)?;
    if !malo_core::sanitize::is_strict_printable_ascii(&canonical_utf8) {
        return Err(MaloError::Vault(
            "chemin canonique de l'exécutable non ASCII imprimable refusé (fail-closed)".to_owned(),
        ));
    }
    let meta = std::fs::symlink_metadata(&canonical)
        .map_err(|err| MaloError::io("stat exécutable canonique", err))?;
    if !meta.file_type().is_file() {
        return Err(MaloError::Vault(
            "la cible exécutable n'est pas un fichier régulier".to_owned(),
        ));
    }
    #[cfg(unix)]
    let (dev, ino) = {
        use std::os::unix::fs::MetadataExt;
        check_unix_executable_metadata(&meta)?;
        (meta.dev(), meta.ino())
    };
    Ok(Some(ResolvedExecutable {
        path: canonical,
        utf8: canonical_utf8,
        #[cfg(unix)]
        dev,
        #[cfg(unix)]
        ino,
    }))
}

fn verify_executable_unchanged(exe: &ResolvedExecutable) -> Result<()> {
    let meta = std::fs::symlink_metadata(&exe.path)
        .map_err(|err| MaloError::io("re-vérification exécutable avant lancement", err))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(MaloError::Vault(
            "altération TOCTOU détectée sur l'exécutable approuvé (fail-closed)".to_owned(),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        check_unix_executable_metadata(&meta)?;
        if meta.dev() != exe.dev || meta.ino() != exe.ino {
            return Err(MaloError::Vault(
                "l'exécutable approuvé a changé d'inode pendant la confirmation (fail-closed)"
                    .to_owned(),
            ));
        }
    }
    check_shebang_interpreter(&exe.path)?;
    Ok(())
}

#[cfg(unix)]
fn find_in_safe_system_dirs(bin: &str) -> Option<PathBuf> {
    use std::os::unix::fs::MetadataExt;
    for dir in SAFE_SYSTEM_DIRS_UNIX {
        let p = Path::new(dir).join(bin);
        if let Ok(meta) = std::fs::metadata(&p)
            && meta.is_file()
            && meta.mode() & 0o111 != 0
        {
            return Some(p);
        }
    }
    None
}

#[cfg(not(unix))]
fn find_in_safe_system_dirs(bin: &str) -> Option<PathBuf> {
    if is_windows_drive_relative(bin) || bin.contains(':') {
        return None;
    }
    // Fixed verified Windows system directory (never trusts caller-supplied `%SystemRoot%`).
    let sys32 = Path::new(SAFE_WINDOWS_ROOT).join("System32");
    [sys32.join(bin), sys32.join(format!("{bin}.exe"))]
        .into_iter()
        .find(|candidate| candidate.is_file())
}

/// Validates metadata, resolves target env vars and detects collisions WITHOUT loading `vault.key`
/// or decrypting any secret.
fn plan_secrets(vault: &malo_core::VaultFile, specs: &[SecretSpec]) -> Result<Vec<PlannedSecret>> {
    let mut plans = Vec::with_capacity(specs.len());
    let mut seen_env = BTreeSet::new();
    for spec in specs {
        let (env_var, stored_fingerprint) = if let Some(entry) = vault.find(&spec.name) {
            let ev = spec
                .env_override
                .clone()
                .unwrap_or_else(|| entry.env_var_default.clone());
            (ev, Some(entry.fingerprint.clone()))
        } else {
            let ev = match &spec.env_override {
                Some(v) => v.clone(),
                None => default_env_var_for_name(&spec.name)?,
            };
            (ev, None)
        };
        validate_env_var_name(&env_var)?;
        if !seen_env.insert(env_var.clone()) {
            return Err(MaloError::Vault(format!(
                "collision de variable d'environnement : '{env_var}'"
            )));
        }
        plans.push(PlannedSecret {
            name: spec.name.clone(),
            env_var,
            stored_fingerprint,
        });
    }
    Ok(plans)
}

#[allow(
    clippy::print_stdout,
    clippy::print_stderr,
    reason = "sortie CLI déterministe de `malo vault exec`"
)]
/// Inspects a `#!` shebang header on a candidate executable so scripts like `#!/bin/sh` or
/// `#!/usr/bin/env bash` cannot bypass `BLOCKED_VAULT_BINARIES` or risk classification.
fn check_shebang_interpreter(path: &Path) -> Result<()> {
    use std::io::Read;
    let mut f = std::fs::File::open(path)
        .map_err(|err| MaloError::io("lecture en-tête exécutable", err))?;
    let mut head = [0_u8; 256];
    let n = f
        .read(&mut head)
        .map_err(|err| MaloError::io("lecture en-tête exécutable", err))?;
    let slice = head.get(..n).unwrap_or(&[]);
    if !slice.starts_with(b"#!") {
        return Ok(());
    }
    let first_line_bytes = slice
        .get(2..)
        .unwrap_or(&[])
        .split(|&b| b == b'\n' || b == b'\r')
        .next()
        .unwrap_or(&[]);
    let first_line = std::str::from_utf8(first_line_bytes)
        .map_err(|_| MaloError::Vault("shebang (#!) non UTF-8 refusé (fail-closed)".to_owned()))?
        .trim();
    if first_line.is_empty() {
        return Err(MaloError::Vault(
            "shebang (#!) vide refusé (fail-closed)".to_owned(),
        ));
    }
    let mut tokens = first_line.split_whitespace();
    let interp = tokens.next().unwrap_or("");
    let interp_base = malo_core::vault::validate_vault_exec_binary_name(interp)?;
    // Defense-in-depth: resolve symlinked interpreter too (e.g. `/usr/bin/custom -> /bin/sh`).
    let interp_path = Path::new(interp);
    if let Ok(real_interp) = std::fs::canonicalize(interp_path)
        && let Some(real_s) = real_interp.to_str()
    {
        let _ = malo_core::vault::validate_vault_exec_binary_name(real_s)?;
    }
    if interp_base == "env" {
        for tok in tokens {
            if tok.starts_with('-') {
                continue;
            }
            let _ = malo_core::vault::validate_vault_exec_binary_name(tok)?;
            break;
        }
    }
    Err(MaloError::Vault(format!(
        "script à shebang (#! {interp_base}) refusé avec injection de secrets (fail-closed)"
    )))
}

fn strip_file_uri_path(candidate: &str) -> Option<&str> {
    let prefix = candidate.get(..7)?;
    if !prefix.eq_ignore_ascii_case("file://") {
        return None;
    }
    let rest = candidate.get(7..)?;
    let path = match (rest.get(..9), rest.get(9..)) {
        (Some(host), Some(after_host))
            if host.eq_ignore_ascii_case("localhost") && after_host.starts_with('/') =>
        {
            after_host
        }
        _ => rest,
    };
    (!path.is_empty()).then_some(path)
}

fn check_single_proc_sys_path(
    candidate: &str,
    flavor: malo_core::paths::OsPathFlavor,
) -> Result<()> {
    let p = Path::new(candidate);
    if std::fs::symlink_metadata(p).is_err() && !p.exists() {
        return Ok(());
    }
    let resolved = std::fs::canonicalize(p)
        .ok()
        .or_else(|| malo_core::paths::canonicalize_best_effort(p, flavor).ok());
    if let Some(canon) = resolved {
        let lower = canon.to_string_lossy().to_ascii_lowercase();
        if lower == "/proc"
            || lower.starts_with("/proc/")
            || lower == "/sys"
            || lower.starts_with("/sys/")
        {
            return Err(MaloError::Vault(
                "argument résolvant vers /proc/ ou /sys/ (lien symbolique) bloqué".to_owned(),
            ));
        }
    }
    Ok(())
}

fn check_single_proc_sys_candidate(
    candidate: &str,
    flavor: malo_core::paths::OsPathFlavor,
) -> Result<()> {
    if candidate.is_empty() || candidate.len() > 4_096 {
        return Ok(());
    }
    if let Some(uri_path) = strip_file_uri_path(candidate) {
        check_single_proc_sys_path(uri_path, flavor)?;
    }
    check_single_proc_sys_path(candidate, flavor)
}

fn check_eq_value_proc_sys_candidate(
    value: &str,
    flavor: malo_core::paths::OsPathFlavor,
) -> Result<()> {
    check_single_proc_sys_candidate(value, flavor)?;
    if let Some(prefixed) = value.strip_prefix('@').or_else(|| value.strip_prefix('<')) {
        check_single_proc_sys_candidate(prefixed, flavor)?;
        if let Some((before_semi, _)) = prefixed.split_once(';') {
            check_single_proc_sys_candidate(before_semi, flavor)?;
        }
    }
    Ok(())
}

fn check_symlink_proc_sys_args(
    args: &[String],
    flavor: malo_core::paths::OsPathFlavor,
) -> Result<()> {
    for arg in args {
        if arg.is_empty() || arg.len() > 4_096 {
            continue;
        }
        if !arg.starts_with('-') {
            check_single_proc_sys_candidate(arg, flavor)?;
        } else if let Some(after_dash) = arg.strip_prefix('-')
            && !after_dash.starts_with('-')
        {
            let mut chars = after_dash.chars();
            let _ = chars.next();
            let attached = chars.as_str();
            if let Some(after_at) = attached.strip_prefix('@') {
                check_single_proc_sys_candidate(after_at, flavor)?;
            } else {
                check_single_proc_sys_candidate(attached, flavor)?;
                if let Some((_, after_at)) = after_dash.split_once('@') {
                    check_single_proc_sys_candidate(after_at, flavor)?;
                }
            }
        }
        if let Some((_, after_at)) = arg.split_once('@') {
            check_single_proc_sys_candidate(after_at, flavor)?;
        }
        if let Some((_, after_eq)) = arg.split_once('=') {
            check_eq_value_proc_sys_candidate(after_eq, flavor)?;
            if let Some((_, nested_eq)) = after_eq.split_once('=') {
                check_eq_value_proc_sys_candidate(nested_eq, flavor)?;
            }
        }
    }
    Ok(())
}

#[allow(
    clippy::print_stderr,
    reason = "affichage d'alternatives sûres CLI `malo vault exec`"
)]
fn print_vault_exec_alternatives(err_msg: &str) {
    let lower = err_msg.to_ascii_lowercase();
    let alt = if lower.contains("interdit avec injection de secrets (risque d'exfiltration")
        || lower.contains("shebang")
    {
        Some(
            "Appelez directement l'exécutable consommateur (sans shell `sh`/`bash`/`env`) ; pour un script Python/Node/PHP, exécutez `malo vault exec --secret <nom>=<VAR> -m \"<motif>\" -- python3 /chemin/script.py` (pas `-c`/`-e`).",
        )
    } else if lower.contains("drapeau/mode inline") || lower.contains("exécution inline") {
        Some(
            "Placez le code dans un fichier script régulier (`0755`/`0644` détenu par vous ou root) et invoquez `python3 /chemin/script.py` ou `node /chemin/script.js` sans `-c`/`-e`.",
        )
    } else if lower.contains("option ou sous-commande git") || lower.contains("option git") {
        Some(
            "Les surcharges `-c`/`-C`/`--config-env`/`--exec-path` et `credential.helper=!...` sont interdites : pour `git push` avec `$GH_TOKEN`, configurez un helper lisant `$GH_TOKEN` (ex. `gh auth setup-git`) ou poussez hors session IA.",
        )
    } else if lower.contains("sous-commande gh") {
        Some(
            "Utilisez une sous-commande `gh` autorisée (ex. `gh api`, `gh run list`, `gh pr list`, `gh repo view`, `gh release list`).",
        )
    } else if lower.contains("option curl") {
        Some(
            "Retirez `-o`/`-O`/`-w`/`-K`/`-D`/`-c` : laissez la réponse sur `stdout` (filtrée automatiquement par le scrubber de `malo`) et séparez les drapeaux courts (`-H \"...\"`, `-d \"...\"`).",
        )
    } else {
        None
    };
    if let Some(msg) = alt {
        eprintln!("[ALTERNATIVES SÛRES]\n  - {msg}");
    }
}

#[allow(
    clippy::print_stderr,
    reason = "message de blocage CLI `malo vault exec`"
)]
fn block_vault_exec(ctx: &AppContext, target: &str, err: &MaloError) -> i32 {
    let msg = safe_err(err);
    append_audit_warn(
        ctx,
        "vault_exec_blocked",
        AuditDecision::Deny,
        target,
        "cli",
        AuditRisk::High,
        &msg,
    );
    eprintln!("malo vault exec BLOQUÉ : {msg}");
    print_vault_exec_alternatives(&msg);
    EXIT_ALERT
}

fn validate_exec_candidate(
    ctx: &AppContext,
    args: &VaultExecArgs,
    first_bin: &str,
) -> std::result::Result<Option<ResolvedExecutable>, i32> {
    // Phase 1a: Validate argv[0] BEFORE `resolve_canonical_executable` so blocked SUID binaries
    // like `/usr/bin/sudo` always emit `vault_exec_blocked` and return EXIT_ALERT (1).
    if let Err(err) = validate_vault_exec_with_resolved_binary(&args.command, None) {
        return Err(block_vault_exec(ctx, first_bin, &err));
    }
    let canonical_exe = match resolve_canonical_executable(first_bin, ctx.flavor) {
        Ok(res) => res,
        Err(err) => return Err(block_vault_exec(ctx, first_bin, &err)),
    };
    let resolved_str = canonical_exe.as_ref().map(|e| e.utf8.as_str());
    if let Err(err) = validate_vault_exec_with_resolved_binary(&args.command, resolved_str)
        .and_then(|()| {
            if let Some(ref exe) = canonical_exe {
                check_shebang_interpreter(&exe.path)?;
            }
            check_symlink_proc_sys_args(args.command.get(1..).unwrap_or(&[]), ctx.flavor)
        })
    {
        return Err(block_vault_exec(ctx, first_bin, &err));
    }
    Ok(canonical_exe)
}

#[allow(
    clippy::print_stderr,
    reason = "message de blocage CLI `malo vault exec`"
)]
fn run_exec(ctx: &AppContext, args: &VaultExecArgs) -> Result<i32> {
    let specs = parse_secret_specs(&args.secrets)?;
    let first_bin = args
        .command
        .first()
        .ok_or_else(|| MaloError::Vault("commande vide".to_owned()))?;
    let canonical_exe = match validate_exec_candidate(ctx, args, first_bin) {
        Ok(exe) => exe,
        Err(code) => return Ok(code),
    };
    let resolved_str = canonical_exe.as_ref().map(|e| e.utf8.as_str());

    let mut risk = classify_vault_exec_risk_with_resolved(&args.command, resolved_str);
    // Any executable living outside fixed system dirs is displayed as DANGEREUX.
    #[cfg(unix)]
    if let Some(ref exe) = canonical_exe
        && !SAFE_SYSTEM_DIRS_UNIX
            .iter()
            .any(|d| exe.utf8.starts_with(&format!("{d}/")))
    {
        risk = malo_core::ssh::RiskLevel::Dangereux;
    }
    #[cfg(not(unix))]
    if let Some(ref exe) = canonical_exe {
        let lower = exe.utf8.replace('\\', "/").to_ascii_lowercase();
        if !lower.starts_with("c:/windows/system32/") {
            risk = malo_core::ssh::RiskLevel::Dangereux;
        }
    }
    if !args.dry_run
        && args.mock_decision.is_none()
        && let Err(err) =
            crate::context::require_reason_if_noninteractive(&args.reason, false, None)
    {
        eprintln!("malo vault exec BLOQUÉ : {}", safe_err(&err));
        return Ok(EXIT_ALERT);
    }
    let vault =
        load_vault_strict(&ctx.paths.vault_file).map_err(|e| map_level3_vault_perm_err(ctx, e))?;
    let plans = plan_secrets(&vault, &specs)?;
    let cmd_preview = build_canonical_preview(resolved_str, &args.command);
    if cmd_preview.len() > MAX_EXEC_TOTAL_CMD_BYTES {
        return Err(MaloError::Vault(format!(
            "commande canonique trop longue ({} octets, max {MAX_EXEC_TOTAL_CMD_BYTES} — aucune troncature tolérée ; raccourcissez les arguments)",
            cmd_preview.len()
        )));
    }

    if args.no_prompt && plans.iter().any(|p| p.stored_fingerprint.is_none()) {
        let missing = plans
            .iter()
            .find(|p| p.stored_fingerprint.is_none())
            .map_or("inconnu", |p| p.name.as_str());
        return Err(MaloError::Vault(format!(
            "secret absent du coffre : '{}' (vérifiez `malo vault list`, utilisez `malo vault request --name {} -m \"<pourquoi>\"` ou retirez --no-prompt)",
            strip_unsafe_display_chars(missing),
            strip_unsafe_display_chars(missing)
        )));
    }

    if args.dry_run {
        print_exec_dry_run(&plans, risk, &cmd_preview);
        if canonical_exe.is_none() {
            eprintln!(
                "AVERTISSEMENT : exécutable '{}' introuvable dans les chemins système sûrs — en exécution réelle, précisez le chemin absolu (0755, détenu par vous ou root).",
                strip_unsafe_display_chars(first_bin)
            );
        }
        return Ok(EXIT_OK);
    }
    if let Some(mock) = args.mock_decision {
        return Ok(handle_exec_mock(ctx, &plans, risk, &cmd_preview, mock));
    }

    let Some(exe_info) = canonical_exe else {
        return Err(MaloError::Vault(format!(
            "exécutable '{}' introuvable dans les chemins système sûrs (précisez le chemin absolu 0755 détenu par vous ou root)",
            strip_unsafe_display_chars(first_bin)
        )));
    };

    // Phase 2: Human approvals FIRST — zero stored secrets decrypted before consent!
    let Some(prompted) = prompt_all_missing_secrets(ctx, &plans, &cmd_preview, &args.reason)?
    else {
        return Ok(EXIT_HUMAN_DENIED);
    };
    if !confirm_stored_secrets_if_needed(ctx, &plans, &cmd_preview, &args.reason, risk)? {
        return Ok(EXIT_HUMAN_DENIED);
    }

    // Re-check TOCTOU + shebang just before blind execution.
    verify_executable_unchanged(&exe_info)?;
    check_shebang_interpreter(&exe_info.path)?;

    // Phase 3: Only AFTER all approvals succeeded, persist newly saved secrets and decrypt approved ones.
    let injections = materialize_approved_injections(ctx, &plans, prompted, &args.reason)?;
    audit_and_increment_before_exec(ctx, &cmd_preview, &injections)?;

    let rest = args.command.get(1..).unwrap_or(&[]);
    execute_blind_and_scrub(ctx, &exe_info, rest, &injections)
}

fn build_canonical_preview(canonical_exe: Option<&str>, argv: &[String]) -> String {
    let mut display_argv = argv.to_vec();
    if let (Some(exe), Some(first)) = (canonical_exe, display_argv.first_mut()) {
        exe.clone_into(first);
    }
    format_command_preview(&display_argv)
}

#[allow(
    clippy::print_stdout,
    clippy::print_stderr,
    reason = "sortie CLI simulée de `malo vault exec --mock-decision`"
)]
fn handle_exec_mock(
    ctx: &AppContext,
    plans: &[PlannedSecret],
    risk: malo_core::ssh::RiskLevel,
    cmd_preview: &str,
    mock: MockDecision,
) -> i32 {
    let names = plans
        .iter()
        .map(|p| p.name.as_str())
        .collect::<Vec<_>>()
        .join(",");
    match mock {
        MockDecision::Deny => {
            append_audit_warn(
                ctx,
                "vault_exec_mock",
                AuditDecision::Deny,
                &names,
                "mock",
                AuditRisk::Medium,
                "refus simulé (--mock-decision deny)",
            );
            print_human_denial_for_agent(
                "approuver l'injection aveugle du secret",
                &names,
                "refus simulé (--mock-decision deny) : arrêt demandé",
            );
            EXIT_HUMAN_DENIED
        }
        MockDecision::Allow => {
            append_audit_warn(
                ctx,
                "vault_exec_mock",
                AuditDecision::Allow,
                &names,
                "mock",
                AuditRisk::Medium,
                "approbation simulée (--mock-decision allow, aucun déchiffrement ni exécution)",
            );
            println!(
                "Approbation simulée (--mock-decision allow) · risque : {} · secrets : {} · commande : {} (aucun secret déchiffré ni commande exécutée).",
                risk.label_fr(),
                strip_unsafe_display_chars(&names),
                strip_unsafe_display_chars(cmd_preview)
            );
            EXIT_OK
        }
    }
}

#[allow(
    clippy::print_stdout,
    reason = "sortie dry-run déterministe de `malo vault exec`"
)]
fn print_exec_dry_run(plans: &[PlannedSecret], risk: malo_core::ssh::RiskLevel, cmd_preview: &str) {
    println!(
        "malo vault exec (dry-run) · risque : {} · commande : {}",
        risk.label_fr(),
        strip_unsafe_display_chars(cmd_preview)
    );
    for plan in plans {
        let status = match &plan.stored_fingerprint {
            Some(fp) => format!(
                "présent (${}, {})",
                plan.env_var,
                strip_unsafe_display_chars(fp)
            ),
            None => format!("absent (${} — pop-up de saisie requis)", plan.env_var),
        };
        println!(
            "  secret '{}' : {status}",
            strip_unsafe_display_chars(&plan.name)
        );
    }
}

#[allow(clippy::print_stderr, reason = "retour de refus humain sur stderr")]
fn prompt_all_missing_secrets(
    ctx: &AppContext,
    plans: &[PlannedSecret],
    cmd_preview: &str,
    reason: &str,
) -> Result<Option<Vec<PromptedOutcome>>> {
    let mut prompted = Vec::new();
    for plan in plans {
        if plan.stored_fingerprint.is_some() {
            continue;
        }
        let resp = prompt_missing_secret(
            ctx,
            &plan.name,
            SecretKind::Generic,
            &plan.env_var,
            cmd_preview,
            reason,
            true,
            true,
        )?;
        match resp.decision {
            SecretPromptDecision::Deny => {
                let why = if resp.human_reason.is_empty() {
                    "refusé par l'opérateur".to_owned()
                } else {
                    strip_unsafe_display_chars(&resp.human_reason)
                };
                append_audit_warn(
                    ctx,
                    "vault_prompt_missing",
                    AuditDecision::Deny,
                    &plan.name,
                    "human",
                    AuditRisk::Medium,
                    &why,
                );
                print_human_denial_for_agent("fournir le secret", &plan.name, &why);
                return Ok(None);
            }
            SecretPromptDecision::UseOnce => {
                let fp = unkeyed_secret_fingerprint(&resp.secret_value);
                append_audit_warn(
                    ctx,
                    "vault_prompt_missing",
                    AuditDecision::Allow,
                    &plan.name,
                    "human",
                    AuditRisk::Medium,
                    &format!("secret fourni pour usage unique ({fp})"),
                );
                prompted.push(PromptedOutcome {
                    name: plan.name.clone(),
                    env_var: plan.env_var.clone(),
                    value: Zeroizing::new(resp.secret_value.clone()),
                    save: false,
                });
            }
            SecretPromptDecision::SaveAndUse => {
                prompted.push(PromptedOutcome {
                    name: plan.name.clone(),
                    env_var: plan.env_var.clone(),
                    value: Zeroizing::new(resp.secret_value.clone()),
                    save: true,
                });
            }
        }
    }
    Ok(Some(prompted))
}

#[allow(clippy::print_stderr, reason = "retour de refus humain sur stderr")]
fn confirm_stored_secrets_if_needed(
    ctx: &AppContext,
    plans: &[PlannedSecret],
    cmd_preview: &str,
    reason: &str,
    risk: malo_core::ssh::RiskLevel,
) -> Result<bool> {
    let stored: Vec<&PlannedSecret> = plans
        .iter()
        .filter(|p| p.stored_fingerprint.is_some())
        .collect();
    if stored.is_empty() {
        return Ok(true);
    }
    let mut secret_pairs: Vec<String> = stored
        .iter()
        .map(|p| format!("{}={}", p.name, p.env_var))
        .collect();
    secret_pairs.sort();
    let scope = stored
        .iter()
        .map(|p| p.name.as_str())
        .collect::<Vec<_>>()
        .join(",");
    let boot_id = malo_os::boot_grants::compute_id(
        "vault_exec",
        &scope,
        &format!("{}\0{cmd_preview}", secret_pairs.join(",")),
    );
    if malo_os::boot_grants::has_all(&ctx.paths, std::slice::from_ref(&boot_id))? {
        append_audit_warn(
            ctx,
            "vault_exec_boot_auto",
            AuditDecision::Allow,
            &scope,
            "boot_session",
            AuditRisk::High,
            &format!("injection aveugle (accord jusqu'au redémarrage · {cmd_preview})"),
        );
        return Ok(true);
    }
    let approval = request_vault_exec_approval(ctx, &stored, cmd_preview, reason, risk)?;
    if approval.decision == ApprovalDecision::Deny {
        let why = if approval.human_reason.is_empty() {
            "refusé par l'opérateur".to_owned()
        } else {
            strip_unsafe_display_chars(&approval.human_reason)
        };
        append_audit_warn(
            ctx,
            "vault_exec",
            AuditDecision::Deny,
            &scope,
            "human",
            AuditRisk::High,
            &why,
        );
        print_human_denial_for_agent("approuver l'injection aveugle du secret", &scope, &why);
        return Ok(false);
    }
    if approval.decision == ApprovalDecision::AllowUntilReboot {
        let lbl = format!("{scope} · {cmd_preview}");
        malo_os::boot_grants::record_batch(
            &ctx.paths,
            &[(boot_id, "vault_exec", scope.as_str(), lbl.as_str())],
        )?;
    }
    Ok(true)
}

fn materialize_approved_injections(
    ctx: &AppContext,
    plans: &[PlannedSecret],
    prompted: Vec<PromptedOutcome>,
    reason: &str,
) -> Result<Vec<ResolvedInjection>> {
    let has_stored = plans.iter().any(|p| p.stored_fingerprint.is_some());
    let mut injections = Vec::with_capacity(plans.len());
    let mut key = if has_stored {
        let k = malo_os::vault_fs::load_existing_vault_key(&ctx.paths.vault_key_file)?;
        let fresh_vault = load_vault_strict(&ctx.paths.vault_file)?;
        for plan in plans {
            if plan.stored_fingerprint.is_some() {
                let plain = fresh_vault.get_decrypted(&k, &plan.name)?;
                injections.push(ResolvedInjection {
                    name: plan.name.clone(),
                    env_var: plan.env_var.clone(),
                    value: plain,
                    from_vault: true,
                });
            }
        }
        Some(k)
    } else {
        None
    };

    for item in prompted {
        if item.save {
            let nonce = malo_os::generate_random_bytes::<12>()?;
            let meta = mutate_vault_locked(&ctx.paths.vault_file, |v| {
                if key.is_none() {
                    let loaded = if v.entries.is_empty() {
                        load_or_create_vault_key(&ctx.paths.vault_key_file)?
                    } else {
                        malo_os::vault_fs::load_existing_vault_key(&ctx.paths.vault_key_file)?
                    };
                    key = Some(loaded);
                }
                let k = key
                    .as_ref()
                    .ok_or_else(|| MaloError::Vault("clé de coffre absente".to_owned()))?;
                let m = v.upsert_secret(
                    k,
                    &nonce,
                    &item.name,
                    SecretKind::Generic,
                    Some(&item.env_var),
                    reason,
                    &item.value,
                )?;
                Ok((m, true))
            })?;
            ctx.append_audit(
                AuditCategory::Vault,
                "vault_prompt_save",
                AuditDecision::Allow,
                &meta.name,
                "human",
                AuditRisk::Medium,
                &format!(
                    "secret saisi et enregistré ({})",
                    strip_unsafe_display_chars(&meta.fingerprint)
                ),
            )?;
            injections.push(ResolvedInjection {
                name: item.name,
                env_var: item.env_var,
                value: item.value,
                from_vault: true,
            });
        } else {
            injections.push(ResolvedInjection {
                name: item.name,
                env_var: item.env_var,
                value: item.value,
                from_vault: false,
            });
        }
    }
    Ok(injections)
}

fn audit_and_increment_before_exec(
    ctx: &AppContext,
    cmd_preview: &str,
    injections: &[ResolvedInjection],
) -> Result<()> {
    let target_names = injections
        .iter()
        .map(|i| i.name.as_str())
        .collect::<Vec<_>>()
        .join(",");
    let cmd_digest = sha256_hex(cmd_preview.as_bytes());
    let short_digest = cmd_digest.get(..12).unwrap_or(&cmd_digest);
    ctx.append_audit(
        AuditCategory::Vault,
        "vault_exec",
        AuditDecision::Allow,
        &target_names,
        "human",
        AuditRisk::High,
        &format!(
            "injection aveugle ({} secret(s), cmd sha256:{short_digest})",
            injections.len()
        ),
    )?;

    let stored_names: Vec<&str> = injections
        .iter()
        .filter(|i| i.from_vault)
        .map(|i| i.name.as_str())
        .collect();
    if !stored_names.is_empty() {
        let _ = mutate_vault_locked(&ctx.paths.vault_file, |v| {
            for name in &stored_names {
                v.increment_use_count(name);
            }
            Ok(((), true))
        });
    }
    Ok(())
}

struct BlindExecOutput {
    exit_code: i32,
    clean_stdout: Vec<u8>,
    clean_stderr: Vec<u8>,
    redacted_names: Vec<String>,
}

fn run_blind_child_and_scrub(
    exe: &ResolvedExecutable,
    args_rest: &[String],
    injections: &[ResolvedInjection],
) -> Result<BlindExecOutput> {
    verify_executable_unchanged(exe)?;

    let mut cmd = Command::new(&exe.path);
    cmd.args(args_rest)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env_clear();

    #[cfg(unix)]
    {
        cmd.env("PATH", SAFE_SYSTEM_PATH_UNIX);
        if let Some(auth_home) = malo_os::authoritative_user_home() {
            cmd.env("HOME", auth_home);
        }
    }
    #[cfg(not(unix))]
    {
        cmd.env("SYSTEMROOT", SAFE_WINDOWS_ROOT);
        cmd.env("WINDIR", SAFE_WINDOWS_ROOT);
        cmd.env(
            "PATH",
            format!(r"{SAFE_WINDOWS_ROOT}\System32;{SAFE_WINDOWS_ROOT}"),
        );
    }
    for &safe_key in SAFE_PASSTHROUGH_ENV {
        if let Ok(val) = std::env::var(safe_key)
            && !injections.iter().any(|i| i.env_var == safe_key)
        {
            cmd.env(safe_key, val);
        }
    }
    for inj in injections {
        cmd.env(&inj.env_var, inj.value.as_str());
    }

    let mut child = malo_os::spawn_process_group_command(&mut cmd)
        .map_err(|err| MaloError::io("exécution commande avec secret", err))?;
    let capture = wait_blind_child_with_pipes(&mut child)?;

    let pairs: Vec<(&str, &str)> = injections
        .iter()
        .map(|i| (i.name.as_str(), i.value.as_str()))
        .collect();
    let (clean_stdout, mut redacted_names) = scrub_secrets_from_bytes(&capture.stdout, &pairs);
    let (clean_stderr, redacted_err) = scrub_secrets_from_bytes(&capture.stderr, &pairs);
    for name in redacted_err {
        if !redacted_names.contains(&name) {
            redacted_names.push(name);
        }
    }

    Ok(BlindExecOutput {
        exit_code: capture.status.code().unwrap_or(EXIT_ALERT),
        clean_stdout: clean_stdout.into_owned(),
        clean_stderr: clean_stderr.into_owned(),
        redacted_names,
    })
}

struct RawChildCapture {
    status: std::process::ExitStatus,
    stdout: Zeroizing<Vec<u8>>,
    stderr: Zeroizing<Vec<u8>>,
}

fn wait_blind_child_with_pipes(child: &mut std::process::Child) -> Result<RawChildCapture> {
    use std::sync::mpsc;
    use std::time::{Duration, Instant};

    let child_pgid = child.id();
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let (out_tx, out_rx) = mpsc::sync_channel(1);
    let (err_tx, err_rx) = mpsc::sync_channel(1);
    let out_reader = std::thread::spawn(move || {
        let _ = out_tx.send(read_bounded_pipe(stdout_pipe));
    });
    let err_reader = std::thread::spawn(move || {
        let _ = err_tx.send(read_bounded_pipe(stderr_pipe));
    });

    let deadline = Instant::now()
        .checked_add(Duration::from_secs(BLIND_CHILD_TIMEOUT_SECS))
        .ok_or_else(|| MaloError::Vault("débordement horloge deadline enfant vault".to_owned()))?;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if Instant::now() >= deadline {
                    malo_os::terminate_process_group(child);
                    wait_or_detach_pipe_readers(&out_rx, &err_rx, out_reader, err_reader);
                    return Err(MaloError::Vault(format!(
                        "délai d'exécution dépassé ({BLIND_CHILD_TIMEOUT_SECS} s) : groupe de processus terminé (fail-closed)"
                    )));
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(err) => {
                malo_os::terminate_process_group(child);
                wait_or_detach_pipe_readers(&out_rx, &err_rx, out_reader, err_reader);
                return Err(MaloError::io("attente processus enfant vault", err));
            }
        }
    };

    // Wait briefly for pipes to reach EOF; if a detached grandchild keeps stdout/stderr open,
    // terminate the entire process group and bound reader wait so a `setsid` grandchild that
    // survives `kill(-pgid, SIGKILL)` can never hang `join()` indefinitely.
    let pipe_grace = Duration::from_millis(500);
    let raw_stdout = match out_rx.recv_timeout(pipe_grace) {
        Ok(Ok(buf)) => buf,
        Ok(Err(err)) => {
            malo_os::kill_process_group_id(child_pgid);
            wait_or_detach_pipe_readers(&out_rx, &err_rx, out_reader, err_reader);
            return Err(err);
        }
        Err(_) => {
            malo_os::kill_process_group_id(child_pgid);
            wait_or_detach_pipe_readers(&out_rx, &err_rx, out_reader, err_reader);
            return Err(MaloError::Vault(
                "un processus descendant a maintenu stdout ouvert après fin de commande : groupe terminé (fail-closed)"
                    .to_owned(),
            ));
        }
    };
    let raw_stderr = match err_rx.recv_timeout(pipe_grace) {
        Ok(Ok(buf)) => buf,
        Ok(Err(err)) => {
            malo_os::kill_process_group_id(child_pgid);
            wait_or_detach_pipe_readers(&out_rx, &err_rx, out_reader, err_reader);
            return Err(err);
        }
        Err(_) => {
            malo_os::kill_process_group_id(child_pgid);
            wait_or_detach_pipe_readers(&out_rx, &err_rx, out_reader, err_reader);
            return Err(MaloError::Vault(
                "un processus descendant a maintenu stderr ouvert après fin de commande : groupe terminé (fail-closed)"
                    .to_owned(),
            ));
        }
    };
    let _ = out_reader.join();
    let _ = err_reader.join();
    Ok(RawChildCapture {
        status,
        stdout: raw_stdout,
        stderr: raw_stderr,
    })
}

fn wait_or_detach_pipe_readers(
    out_rx: &std::sync::mpsc::Receiver<Result<Zeroizing<Vec<u8>>>>,
    err_rx: &std::sync::mpsc::Receiver<Result<Zeroizing<Vec<u8>>>>,
    out_reader: std::thread::JoinHandle<()>,
    err_reader: std::thread::JoinHandle<()>,
) {
    use std::time::{Duration, Instant};

    let drain_deadline = Instant::now().checked_add(Duration::from_millis(100));
    for (rx, reader) in [(out_rx, out_reader), (err_rx, err_reader)] {
        let remaining = drain_deadline.map_or(Duration::ZERO, |d| {
            d.saturating_duration_since(Instant::now())
        });
        if rx.recv_timeout(remaining).is_ok() {
            let _ = reader.join();
        }
    }
}

#[allow(clippy::print_stderr, reason = "alerte fuite masquée sur stderr")]
fn execute_blind_and_scrub(
    ctx: &AppContext,
    exe: &ResolvedExecutable,
    args_rest: &[String],
    injections: &[ResolvedInjection],
) -> Result<i32> {
    let out = run_blind_child_and_scrub(exe, args_rest, injections)?;

    let mut stdout = std::io::stdout().lock();
    let _ = stdout.write_all(&out.clean_stdout);
    let _ = stdout.flush();
    let mut stderr = std::io::stderr().lock();
    let _ = stderr.write_all(&out.clean_stderr);
    let _ = stderr.flush();

    if !out.redacted_names.is_empty() {
        let joined = out.redacted_names.join(",");
        append_audit_warn(
            ctx,
            "secret_output_redacted",
            AuditDecision::Alert,
            &joined,
            "vault_scrubber",
            AuditRisk::High,
            "tentative d'exposition d'un secret dans stdout/stderr masquée",
        );
        eprintln!(
            "[malo] ALERTE : exposition d'un secret détectée et masquée dans la sortie ({joined})."
        );
    }

    Ok(out.exit_code)
}

fn read_bounded_pipe<R: Read>(pipe: Option<R>) -> Result<Zeroizing<Vec<u8>>> {
    let mut buf = Zeroizing::new(Vec::new());
    if let Some(r) = pipe {
        r.take(MAX_CHILD_STREAM_BYTES.saturating_add(1))
            .read_to_end(&mut buf)
            .map_err(|err| MaloError::io("lecture flux enfant vault", err))?;
        if u64::try_from(buf.len()).unwrap_or(u64::MAX) > MAX_CHILD_STREAM_BYTES {
            // Fail-closed: never emit a truncated prefix that could split a secret across the
            // 16 MiB boundary and bypass scrubbing.
            return Err(MaloError::Vault(
                "sortie de la commande enfant supérieure à 16 Mio : abandon fail-closed (aucune sortie émise ; filtrez ou paginez côté commande avec `--limit` / `--jq`)"
                    .to_owned(),
            ));
        }
    }
    Ok(buf)
}

#[cfg(target_os = "linux")]
fn collect_local_display_env() -> Vec<(String, String)> {
    [
        "DISPLAY",
        "WAYLAND_DISPLAY",
        "XDG_RUNTIME_DIR",
        "XAUTHORITY",
    ]
    .into_iter()
    .filter_map(|k| std::env::var(k).ok().map(|v| (k.to_owned(), v)))
    .collect()
}

fn request_vault_exec_approval(
    ctx: &AppContext,
    stored: &[&PlannedSecret],
    cmd_preview: &str,
    reason: &str,
    risk: malo_core::ssh::RiskLevel,
) -> Result<ApprovalResponse> {
    let nonce = malo_os::generate_nonce_hex()?;
    let short_nonce = nonce.get(..8).unwrap_or(&nonce);
    let self_info = malo_os::read_process_info(std::process::id());
    let target = stored
        .iter()
        .map(|p| format!("{} (${})", p.name, p.env_var))
        .collect::<Vec<_>>()
        .join(", ");
    let timeout_secs = ctx.config.guard.timeout_seconds;
    let notif_body =
        crate::context::notification_body_from_reason(reason, format!("{target} · {cmd_preview}"));
    if let Some(deny_reason) =
        gate_with_system_notification(ctx, "Approbation demandée", &notif_body, timeout_secs)
    {
        return Ok(ApprovalResponse {
            version: IPC_PROTOCOL_VERSION,
            id: format!("vault-{short_nonce}-{}", malo_core::time::now_epoch_secs()),
            nonce,
            decision: ApprovalDecision::Deny,
            human_reason: deny_reason,
        });
    }
    let req = ApprovalRequest {
        version: IPC_PROTOCOL_VERSION,
        id: format!("vault-{short_nonce}-{}", malo_core::time::now_epoch_secs()),
        nonce,
        kind: ApprovalKind::VaultExec,
        target,
        action: "injection_aveugle".to_owned(),
        risk,
        caller_pid: self_info.pid,
        caller_ppid: self_info.ppid,
        caller_cmd_untrusted: "malo vault exec".to_owned(),
        reason_unverified: malo_core::sanitize::sanitize_log_field(
            reason,
            malo_core::ssh::MAX_CALLER_REASON_BYTES,
        ),
        timeout_seconds: timeout_secs,
        allow_ttl_seconds: 0,
        dev_grant_cooldown_seconds: 0,
        allow_until_reboot: true,
        commands: vec![cmd_preview.to_owned()],
    };

    #[cfg(target_os = "linux")]
    {
        use malo_core::ipc_proto::{IpcMessage, encode_frame};
        let exe = std::env::current_exe()
            .map_err(|err| MaloError::io("localisation binaire malo", err))?;
        let display_vars = collect_local_display_env();
        let display_refs: Vec<(&str, &str)> = display_vars
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        let frame = encode_frame(&IpcMessage::ApprovalRequest(Box::new(req.clone())))?;
        let reply_bytes = match malo_os::linux::spawn_popup_stdio(
            &exe,
            None,
            &display_refs,
            &frame,
            req.timeout_seconds,
            |_, _| {},
        ) {
            Ok(bytes) => bytes,
            Err(err) => {
                return Ok(ApprovalResponse {
                    version: IPC_PROTOCOL_VERSION,
                    id: req.id,
                    nonce: req.nonce,
                    decision: ApprovalDecision::Deny,
                    human_reason: format!(
                        "pop-up indisponible ou en erreur (fail-closed) : {}",
                        safe_err(&err)
                    ),
                });
            }
        };
        Ok(malo_ipc::validate_anonymous_approval_reply(
            &req,
            &reply_bytes,
        ))
    }

    #[cfg(not(target_os = "linux"))]
    {
        let has_gui = malo_os::current_platform_info().has_gui_session;
        Ok(malo_ui::popup::run_popup_request(&req, has_gui))
    }
}

#[allow(
    clippy::too_many_arguments,
    reason = "paramètres explicites pour le pop-up de saisie de secret manquant"
)]
fn prompt_missing_secret(
    ctx: &AppContext,
    secret_name: &str,
    kind: SecretKind,
    env_var: &str,
    command_preview: &str,
    reason: &str,
    allow_save: bool,
    allow_use_once: bool,
) -> Result<SecretPromptResponse> {
    let nonce = malo_os::generate_nonce_hex()?;
    let short_nonce = nonce.get(..8).unwrap_or(&nonce);
    let self_info = malo_os::read_process_info(std::process::id());
    let timeout_secs = ctx.config.guard.timeout_seconds.clamp(
        malo_core::config::DEFAULT_INPUT_PROMPT_TIMEOUT_SECONDS,
        malo_core::config::MAX_TIMEOUT_SECONDS,
    );
    let notif_body = crate::context::notification_body_from_reason(
        reason,
        format!("Secret demandé : {secret_name} (${env_var})"),
    );
    if let Some(deny_reason) =
        gate_with_system_notification(ctx, "Secret demandé", &notif_body, timeout_secs)
    {
        return Ok(SecretPromptResponse {
            version: IPC_PROTOCOL_VERSION,
            id: format!("sec-{short_nonce}-{}", malo_core::time::now_epoch_secs()),
            nonce,
            decision: SecretPromptDecision::Deny,
            secret_value: String::new(),
            human_reason: deny_reason,
        });
    }
    let req = SecretPromptRequest {
        version: IPC_PROTOCOL_VERSION,
        id: format!("sec-{short_nonce}-{}", malo_core::time::now_epoch_secs()),
        nonce,
        secret_name: secret_name.to_owned(),
        kind,
        env_var: env_var.to_owned(),
        allow_save,
        allow_use_once,
        command_preview: command_preview.to_owned(),
        caller_pid: self_info.pid,
        caller_ppid: self_info.ppid,
        caller_cmd_untrusted: "malo vault".to_owned(),
        reason_unverified: malo_core::sanitize::sanitize_log_field(
            reason,
            malo_core::ssh::MAX_CALLER_REASON_BYTES,
        ),
        timeout_seconds: timeout_secs,
    };

    #[cfg(target_os = "linux")]
    {
        use malo_core::ipc_proto::{IpcMessage, encode_frame};
        let exe = std::env::current_exe()
            .map_err(|err| MaloError::io("localisation binaire malo", err))?;
        let display_vars = collect_local_display_env();
        let display_refs: Vec<(&str, &str)> = display_vars
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        let frame = encode_frame(&IpcMessage::SecretPromptRequest(Box::new(req.clone())))?;
        let reply_bytes = match malo_os::linux::spawn_popup_mode_stdio(
            &exe,
            malo_os::linux::PopupStdioMode::SecretPrompt,
            None,
            &display_refs,
            &frame,
            req.timeout_seconds,
            |_, _| {},
        ) {
            Ok(bytes) => bytes,
            Err(err) => {
                return Ok(SecretPromptResponse {
                    version: IPC_PROTOCOL_VERSION,
                    id: req.id,
                    nonce: req.nonce,
                    decision: SecretPromptDecision::Deny,
                    secret_value: String::new(),
                    human_reason: format!(
                        "pop-up secret indisponible ou en erreur (fail-closed) : {}",
                        safe_err(&err)
                    ),
                });
            }
        };
        Ok(malo_ipc::validate_anonymous_secret_prompt_reply(
            &req,
            &reply_bytes,
        ))
    }

    #[cfg(not(target_os = "linux"))]
    {
        let has_gui = malo_os::current_platform_info().has_gui_session;
        Ok(malo_ui::secret_popup::run_secret_prompt_request(
            &req, has_gui,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    type TestResult = std::result::Result<(), Box<dyn std::error::Error>>;

    #[cfg(unix)]
    fn resolve_test_python(
        flavor: malo_core::paths::OsPathFlavor,
    ) -> Result<Option<ResolvedExecutable>> {
        match resolve_canonical_executable("python3", flavor) {
            Ok(exe) => Ok(exe),
            Err(MaloError::Vault(msg)) if msg.contains("inscriptible groupe/tous") => {
                // Sur les runners macOS, `/usr/local/bin/python3` (Homebrew/Framework) est parfois
                // en `0775`, ce que le contrôle fail-closed refuse légitimement. Repli sur le
                // binaire système `/usr/bin/python3` (0755 root:wheel) uniquement dans le test,
                // sans jamais affaiblir `check_unix_executable_metadata`.
                if cfg!(target_os = "macos") {
                    resolve_canonical_executable("/usr/bin/python3", flavor)
                } else {
                    Err(MaloError::Vault(msg))
                }
            }
            Err(err) => Err(err),
        }
    }

    #[cfg(not(unix))]
    fn resolve_test_python(
        flavor: malo_core::paths::OsPathFlavor,
    ) -> Result<Option<ResolvedExecutable>> {
        resolve_canonical_executable("python3", flavor)
    }

    #[test]
    fn blind_exec_clears_parent_env_injects_secret_and_scrubs_stdout_and_stderr() -> TestResult {
        let flavor = malo_os::current_platform_info().flavor;
        let Some(python_exe) = resolve_test_python(flavor)? else {
            return Ok(());
        };
        let tmp = tempfile::tempdir()?;
        let probe = tmp.path().join("probe.py");
        let secret_buf = ["sk_synth_", "UnitBlind_2026+/"].concat();
        let secret = secret_buf.as_str();
        std::fs::write(
            &probe,
            "import os, sys, base64, urllib.parse, json, re\n\
             v = os.environ.get('OPENAI_DEV', '')\n\
             assert v == 'sk_synth_UnitBlind_2026+/'\n\
             assert 'LD_PRELOAD' not in os.environ\n\
             assert 'HTTPS_PROXY' not in os.environ\n\
             assert 'CURL_HOME' not in os.environ\n\
             pct_lo = re.sub(r'%[0-9A-F]{2}', lambda m: m.group(0).lower(), urllib.parse.quote(v, safe=''))\n\
             print('INJECTION_AND_ENV_CLEAN_OK')\n\
             print('RAW=' + v)\n\
             print('B64=' + base64.b64encode(v.encode()).decode())\n\
             print('PCT=' + pct_lo)\n\
             print('JSON=' + json.dumps(v))\n\
             print('REV=' + v[::-1])\n\
             sys.stderr.write('ERR=' + v + '\\n')\n",
        )?;
        let probe_s = probe.to_str().ok_or("chemin probe non UTF-8")?.to_owned();
        let injections = vec![ResolvedInjection {
            name: "openai-dev".to_owned(),
            env_var: "OPENAI_DEV".to_owned(),
            value: Zeroizing::new(secret.to_owned()),
            from_vault: true,
        }];
        let out = run_blind_child_and_scrub(&python_exe, &[probe_s], &injections)?;
        assert_eq!(out.exit_code, 0);
        assert_eq!(out.redacted_names, vec!["openai-dev".to_owned()]);
        let stdout_txt = String::from_utf8_lossy(&out.clean_stdout);
        let stderr_txt = String::from_utf8_lossy(&out.clean_stderr);
        assert!(stdout_txt.contains("INJECTION_AND_ENV_CLEAN_OK"));
        assert!(stdout_txt.contains("[MALO-SECRET-MASQUÉ:openai-dev]"));
        assert!(stderr_txt.contains("[MALO-SECRET-MASQUÉ:openai-dev]"));
        for leaked in [
            secret,
            "c2tfc3ludGhfVW5pdEJsaW5kXzIwMjYrLw==",
            "sk_synth_UnitBlind_2026%2b%2f",
            "/+6202_dnilBtinU_htnys_ks",
        ] {
            assert!(!stdout_txt.contains(leaked), "stdout leaked {leaked}");
            assert!(!stderr_txt.contains(leaked), "stderr leaked {leaked}");
        }
        Ok(())
    }

    #[test]
    #[cfg(unix)]
    fn canonical_resolution_blocks_symlink_to_env() -> TestResult {
        let flavor = malo_os::current_platform_info().flavor;
        let Some(env_bin) = resolve_canonical_executable("env", flavor)? else {
            return Ok(());
        };
        let tmp = tempfile::tempdir()?;
        let fake_bin = tmp.path().join("monoutil");
        std::os::unix::fs::symlink(&env_bin.path, &fake_bin)?;
        let fake_s = fake_bin
            .to_str()
            .ok_or("chemin symlink non UTF-8")?
            .to_owned();
        let resolved = resolve_canonical_executable(&fake_s, flavor)?;
        assert!(resolved.is_some());
        let argv = vec![fake_s, "arg".to_owned()];
        assert!(
            validate_vault_exec_with_resolved_binary(
                &argv,
                resolved.as_ref().map(|e| e.utf8.as_str()),
            )
            .is_err()
        );
        Ok(())
    }
}
