use malo_core::vault::{MAX_SECRET_VALUE_BYTES, SecretKind, VaultFile};
use malo_os::vault_fs::{load_vault_strict, save_vault_atomic};

use crate::common::TestResult;

/// HARDENING-ID: shard_060-H01 | RISK: IO | TARGET: crates/malo-os/src/vault_fs.rs:195 save_vault_atomic
#[test]
fn save_vault_atomic_does_not_brick_vault_above_max_file_bytes() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let vault_path = tmp.path().join("vault_dir").join("vault.enc.json");
    let key = [0x42_u8; 32];

    let mut initial = VaultFile::default();
    initial.upsert_secret(
        &key,
        &[0x01_u8; 12],
        "initial-entry",
        SecretKind::ApiKey,
        None,
        "seed",
        "initial_value_synthetic",
    )?;
    save_vault_atomic(&vault_path, &initial)?;
    assert_eq!(load_vault_strict(&vault_path)?.entries.len(), 1);

    // 130 valid 16 KiB entries (<= MAX_VAULT_ENTRIES = 256, each <= MAX_SECRET_VALUE_BYTES = 16_384)
    // serialize to > 4.26 MiB, exceeding MAX_VAULT_FILE_BYTES (4 MiB).
    let mut large = VaultFile::default();
    let payload = "a".repeat(MAX_SECRET_VALUE_BYTES);
    for i in 0_u32..130 {
        let mut nonce = [0_u8; 12];
        nonce[..4].copy_from_slice(&i.to_le_bytes());
        nonce[11] = 0xAA;
        large.upsert_secret(
            &key,
            &nonce,
            &format!("big-secret-{i:03}"),
            SecretKind::Generic,
            None,
            "",
            &payload,
        )?;
    }
    assert!(large.validate().is_ok());

    match save_vault_atomic(&vault_path, &large) {
        Ok(()) => {
            let reloaded = load_vault_strict(&vault_path).map_err(|err| {
                format!(
                    "save_vault_atomic wrote a vault that load_vault_strict permanently rejects: {err}"
                )
            })?;
            assert_eq!(reloaded.entries.len(), 130);
        }
        Err(_) => {
            let intact = load_vault_strict(&vault_path)?;
            assert_eq!(intact.entries.len(), 1);
            assert!(intact.find("initial-entry").is_some());
        }
    }
    Ok(())
}
