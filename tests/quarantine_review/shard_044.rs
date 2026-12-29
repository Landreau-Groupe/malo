use malo_core::hex::encode_lower;
use malo_core::vault::{
    EncryptedSecretEntry, SecretKind, VAULT_SCHEMA_VERSION, VaultFile, decrypt_secret,
    encrypt_secret, validate_env_var_name,
};

use crate::common::TestResult;

/// QUARANTINE: crates/malo-core/src/vault.rs:352 | validate_vault_entry accepts 32-hex-char ciphertext (empty plaintext) and decrypt_secret skips validate_secret_value | Should validate_vault_entry and decrypt_secret enforce validate_secret_value (non-blank, no NUL, bounded size)?
#[test]
#[ignore = "QUARANTINE_PREPROD: confirm whether empty/NUL/whitespace plaintext should be rejected at validate_vault_entry and decrypt_secret"]
fn quarantine_validate_allows_empty_ciphertext_and_decrypt_skips_value_policy() -> TestResult {
    let key = [0x33_u8; 32];
    let nonce = [0x21_u8; 12];
    let (nonce_hex, ciphertext_hex) =
        encrypt_secret(&key, &nonce, "empty-entry", SecretKind::Generic, "EMPTY_VAR", "")?;
    assert_eq!(ciphertext_hex.len(), 32);
    let vault = VaultFile {
        schema_version: VAULT_SCHEMA_VERSION,
        entries: vec![EncryptedSecretEntry {
            name: "empty-entry".to_owned(),
            kind: SecretKind::Generic,
            env_var_default: "EMPTY_VAR".to_owned(),
            description: String::new(),
            fingerprint: "redacted".to_owned(),
            created_at: "2026-01-01T00:00:00Z".to_owned(),
            updated_at: "2026-01-01T00:00:00Z".to_owned(),
            use_count: 0,
            nonce_hex,
            ciphertext_hex,
        }],
    };
    vault.validate()?;
    let entry = vault.find("empty-entry").ok_or("missing empty-entry")?;
    assert_eq!(decrypt_secret(&key, entry)?.as_str(), "");
    Ok(())
}

/// QUARANTINE: crates/malo-core/src/vault.rs:330 | validate_vault_entry only bounds created_at and updated_at to <= 64 bytes without checking RFC 3339 format | Should validate_vault_entry enforce RFC 3339 timestamps?
#[test]
#[ignore = "QUARANTINE_PREPROD: confirm whether created_at/updated_at should require strict RFC 3339 syntax"]
fn quarantine_validate_accepts_non_rfc3339_timestamps() -> TestResult {
    let key = [0x33_u8; 32];
    let mut vault = VaultFile::default();
    vault.upsert_secret(
        &key,
        &[0x22_u8; 12],
        "ts-entry",
        SecretKind::Token,
        Some("TS_TOKEN"),
        "",
        "synthetic-ts-value",
    )?;
    if let Some(e) = vault.entries.first_mut() {
        e.created_at = String::new();
        e.updated_at = "not-a-timestamp".to_owned();
    }
    vault.validate()?;
    Ok(())
}

/// QUARANTINE: crates/malo-core/src/vault.rs:124 | is_valid_vault_fingerprint accepts redacted and sha256:<12 hex> in addition to keyed:<12 hex> | Should stored vault entries keep accepting legacy sha256:/redacted fingerprints?
#[test]
#[ignore = "QUARANTINE_PREPROD: confirm whether legacy sha256:/redacted fingerprints should remain valid in vault.enc.json"]
fn quarantine_validate_accepts_legacy_sha256_and_redacted_fingerprints() -> TestResult {
    let key = [0x33_u8; 32];
    let nonce = [0x23_u8; 12];
    let (_, ciphertext_hex) = encrypt_secret(
        &key,
        &nonce,
        "fp-entry",
        SecretKind::ApiKey,
        "FP_KEY",
        "synthetic-fp-value",
    )?;
    for fp in ["redacted", "sha256:0123456789ab"] {
        let vault = VaultFile {
            schema_version: VAULT_SCHEMA_VERSION,
            entries: vec![EncryptedSecretEntry {
                name: "fp-entry".to_owned(),
                kind: SecretKind::ApiKey,
                env_var_default: "FP_KEY".to_owned(),
                description: String::new(),
                fingerprint: fp.to_owned(),
                created_at: "2026-01-01T00:00:00Z".to_owned(),
                updated_at: "2026-01-01T00:00:00Z".to_owned(),
                use_count: 0,
                nonce_hex: encode_lower(&nonce),
                ciphertext_hex: ciphertext_hex.clone(),
            }],
        };
        vault.validate()?;
    }
    Ok(())
}

/// QUARANTINE: crates/malo-core/src/vault.rs:502 | BLOCKED_ENV_EXACT omits several auth/TLS/loader/shell env vars | Should these additional env vars be added to BLOCKED_ENV_EXACT?
#[test]
#[ignore = "QUARANTINE_PREPROD: review whether additional hijack/auth/TLS env vars belong in BLOCKED_ENV_EXACT"]
fn quarantine_blocked_env_exact_omits_additional_sensitive_vars() {
    let candidates = [
        "SSH_AUTH_SOCK",
        "GNUPGHOME",
        "NODE_TLS_REJECT_UNAUTHORIZED",
        "LESSOPEN",
        "LESSCLOSE",
        "CDPATH",
        "FPATH",
        "RUSTC",
        "CXXFLAGS",
        "CPPFLAGS",
        "MFLAGS",
        "GIT_ALTERNATE_OBJECT_DIRECTORIES",
        "GIT_NAMESPACE",
        "BROWSER",
        "USERPROFILE",
        "PSMODULEPATH",
        "GRPC_DEFAULT_SSL_ROOTS_FILE_PATH",
    ];
    for var in candidates {
        assert!(
            validate_env_var_name(var).is_ok(),
            "status changed for candidate env var {var}"
        );
    }
}
