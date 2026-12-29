use malo_core::vault::{
    EncryptedSecretEntry, MAX_SECRET_VALUE_BYTES, MAX_VAULT_ENTRIES, MAX_VAULT_FILE_BYTES,
    SecretKind, VaultFile, decrypt_secret, encrypt_secret,
};
use malo_os::vault_fs::{load_vault_strict, save_vault_atomic};

use crate::common::TestResult;

/// HARDENING-ID: shard_044-H01 | RISK: IO | TARGET: crates/malo-core/src/vault.rs:24 MAX_VAULT_FILE_BYTES
#[test]
fn persisted_vault_within_entry_and_value_limits_remains_loadable() -> TestResult {
    let dir = tempfile::tempdir()?;
    let vault_path = dir.path().join("vault.enc.json");
    let key = [0x42_u8; 32];
    let payload = "x".repeat(MAX_SECRET_VALUE_BYTES);
    let mut vault = VaultFile::default();
    let max_entries = u16::try_from(MAX_VAULT_ENTRIES)?;

    let mut all_inserted = true;
    for i in 0..max_entries {
        let mut nonce = [0_u8; 12];
        nonce[..2].copy_from_slice(&i.to_le_bytes());
        let name = format!("large-secret-{i:03}");
        if vault
            .upsert_secret(&key, &nonce, &name, SecretKind::Generic, None, "", &payload)
            .is_err()
        {
            all_inserted = false;
            break;
        }
    }

    if all_inserted && save_vault_atomic(&vault_path, &vault).is_ok() {
        let reloaded = load_vault_strict(&vault_path);
        assert!(
            reloaded.is_ok(),
            "vault accepted by upsert_secret + save_vault_atomic exceeds MAX_VAULT_FILE_BYTES ({MAX_VAULT_FILE_BYTES}) and cannot be reloaded: {:?}",
            reloaded.err()
        );
    }
    Ok(())
}

/// HARDENING-ID: shard_044-H02 | RISK: Injection | TARGET: crates/malo-core/src/vault.rs:364 aad_for_secret
#[test]
fn encrypt_and_decrypt_secret_reject_nul_aad_delimiter_collision() {
    let key = [0x42_u8; 32];
    let nonce = [0x11_u8; 12];
    let encrypted = encrypt_secret(
        &key,
        &nonce,
        "a",
        SecretKind::ApiKey,
        "api_key\0TARGET",
        "synthetic-aad-value",
    );
    if let Ok((nonce_hex, ciphertext_hex)) = encrypted {
        let forged = EncryptedSecretEntry {
            name: "a\0api_key".to_owned(),
            kind: SecretKind::ApiKey,
            env_var_default: "TARGET".to_owned(),
            description: String::new(),
            fingerprint: "redacted".to_owned(),
            created_at: "2026-01-01T00:00:00Z".to_owned(),
            updated_at: "2026-01-01T00:00:00Z".to_owned(),
            use_count: 0,
            nonce_hex,
            ciphertext_hex,
        };
        assert!(
            decrypt_secret(&key, &forged).is_err(),
            "AAD delimiter collision allowed decrypting under a different (name, env_var_default) pair"
        );
    }
}
