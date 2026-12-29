use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{ChaCha20Poly1305, KeyInit, Nonce};
use malo_core::hex::encode_lower;
use malo_core::vault::{
    EncryptedSecretEntry, MAX_EXEC_ARG_BYTES, MAX_EXEC_ARGV_LEN, MAX_EXEC_SECRETS,
    MAX_EXEC_TOTAL_CMD_BYTES, MAX_SECRET_NAME_BYTES, MAX_SECRET_VALUE_BYTES, MAX_VAULT_DESC_BYTES,
    MAX_VAULT_ENTRIES, MAX_VAULT_FILE_BYTES, SecretKind, VAULT_SCHEMA_VERSION, VaultFile,
    decrypt_secret, encrypt_secret, keyed_secret_fingerprint, unkeyed_secret_fingerprint,
    validate_env_var_name, validate_secret_name, validate_secret_value,
};

use crate::common::TestResult;

fn make_nonce(id: u16) -> [u8; 12] {
    let mut nonce = [0_u8; 12];
    nonce[..2].copy_from_slice(&id.to_le_bytes());
    nonce
}

fn synthetic_secret(suffix: &str) -> String {
    format!("{}{suffix}", "sk-")
}

#[test]
fn vault_constants_and_secret_kind_contract() -> TestResult {
    assert_eq!(VAULT_SCHEMA_VERSION, 1);
    assert_eq!(MAX_VAULT_ENTRIES, 256);
    assert_eq!(MAX_SECRET_NAME_BYTES, 64);
    assert_eq!(MAX_SECRET_VALUE_BYTES, 16_384);
    assert_eq!(MAX_VAULT_DESC_BYTES, 256);
    assert_eq!(MAX_VAULT_FILE_BYTES, 4 * 1024 * 1024);
    assert_eq!(MAX_EXEC_SECRETS, 5);
    assert_eq!(MAX_EXEC_ARGV_LEN, 64);
    assert_eq!(MAX_EXEC_ARG_BYTES, 1_000);
    assert_eq!(MAX_EXEC_TOTAL_CMD_BYTES, 1_000);

    let cases = [
        (SecretKind::ApiKey, "api_key", "Clé API"),
        (SecretKind::Token, "token", "Token"),
        (SecretKind::Password, "password", "Mot de passe"),
        (SecretKind::Generic, "generic", "Identifiant"),
    ];
    for (kind, wire, label) in cases {
        assert_eq!(kind.as_str(), wire);
        assert_eq!(kind.label_fr(), label);
        let serialized = serde_json::to_string(&kind)?;
        assert_eq!(serialized, format!("\"{wire}\""));
        let decoded: SecretKind = serde_json::from_str(&serialized)?;
        assert_eq!(decoded, kind);
    }

    let empty = VaultFile::default();
    assert_eq!(empty.schema_version, VAULT_SCHEMA_VERSION);
    assert!(empty.entries.is_empty());
    empty.validate()?;
    Ok(())
}

#[test]
fn vault_upsert_update_metadata_sanitization_and_capacity_contract() -> TestResult {
    let key = [0x42_u8; 32];
    let val1 = synthetic_secret("SyntheticAlphaValue0001");
    let val2 = synthetic_secret("SyntheticBetaValue00002");
    let desc_secret = synthetic_secret("SyntheticDescSecret0003");
    let dirty_desc = format!("\u{001B}[31mprod\u{001B}[0m\n{desc_secret}\u{202E}");

    let mut vault = VaultFile::default();
    let meta1 = vault.upsert_secret(
        &key,
        &make_nonce(1),
        "api-main",
        SecretKind::ApiKey,
        Some("  CUSTOM_API_VAR  "),
        &dirty_desc,
        &val1,
    )?;

    assert_eq!(meta1.name, "api-main");
    assert_eq!(meta1.kind, SecretKind::ApiKey);
    assert_eq!(meta1.env_var_default, "CUSTOM_API_VAR");
    assert!(meta1.fingerprint.starts_with("keyed:"));
    assert_eq!(meta1.fingerprint.len(), "keyed:".len() + 12);
    assert_eq!(meta1.use_count, 0);
    assert_eq!(meta1.created_at, meta1.updated_at);
    assert!(!meta1.description.contains('\u{001B}'));
    assert!(!meta1.description.contains('\u{202E}'));
    assert!(!meta1.description.contains('\n'));
    assert!(!meta1.description.contains(&desc_secret));
    assert!(meta1.description.contains("prod"));

    // SecretMetadata serialization must only contain the 8 non-secret fields.
    let meta_json = serde_json::to_value(&meta1)?;
    let obj = meta_json.as_object().ok_or("expected JSON object")?;
    assert_eq!(obj.len(), 8);
    assert!(!obj.contains_key("nonce_hex"));
    assert!(!obj.contains_key("ciphertext_hex"));
    assert_eq!(vault.list_metadata(), vec![meta1.clone()]);

    // JSON output ends with newline, hides plaintext, and roundtrips cleanly.
    let raw_json = vault.to_json_string()?;
    assert!(raw_json.ends_with('\n'));
    assert!(!raw_json.contains(&val1));
    let reloaded = VaultFile::from_json_str(&raw_json)?;
    assert_eq!(reloaded, vault);
    assert_eq!(reloaded.get_decrypted(&key, "api-main")?.as_str(), val1);

    // Incrementing use_count saturates at u64::MAX.
    vault.increment_use_count("api-main");
    vault.increment_use_count("missing-entry");
    assert_eq!(vault.find("api-main").map(|e| e.use_count), Some(1));
    if let Some(entry) = vault.entries.first_mut() {
        entry.use_count = u64::MAX;
    }
    vault.increment_use_count("api-main");
    assert_eq!(vault.find("api-main").map(|e| e.use_count), Some(u64::MAX));

    // Reusing an existing nonce is rejected even when updating the same entry.
    assert!(
        vault
            .upsert_secret(
                &key,
                &make_nonce(1),
                "api-main",
                SecretKind::Token,
                None,
                "same nonce",
                &val2,
            )
            .is_err()
    );

    // Updating an existing entry with blank env_var_default falls back to derived name,
    // updates kind/ciphertext/fingerprint, and preserves created_at and use_count.
    let meta2 = vault.upsert_secret(
        &key,
        &make_nonce(2),
        "api-main",
        SecretKind::Token,
        Some("   "),
        "updated",
        &val2,
    )?;
    assert_eq!(meta2.kind, SecretKind::Token);
    assert_eq!(meta2.env_var_default, "API_MAIN");
    assert_eq!(meta2.description, "updated");
    assert_eq!(meta2.created_at, meta1.created_at);
    assert_eq!(meta2.use_count, u64::MAX);
    assert_ne!(meta2.fingerprint, meta1.fingerprint);
    assert_eq!(vault.get_decrypted(&key, "api-main")?.as_str(), val2);

    // Missing lookup sanitizes ANSI sequences in error messages.
    let err = vault
        .get_decrypted(&key, "bad\u{001B}[31mname")
        .err()
        .ok_or("expected missing secret error")?;
    assert!(!err.to_string().contains('\u{001B}'));

    // Removing returns true once and false afterward.
    assert!(vault.remove("api-main"));
    assert!(!vault.remove("api-main"));
    assert!(vault.find("api-main").is_none());

    // Capacity contract: MAX_VAULT_ENTRIES allowed, update at capacity allowed, +1 insert rejected.
    let mut full = VaultFile::default();
    let max_entries = u16::try_from(MAX_VAULT_ENTRIES)?;
    for i in 0..max_entries {
        let name = format!("sec-{i:03}");
        full.upsert_secret(
            &key,
            &make_nonce(i),
            &name,
            SecretKind::Generic,
            None,
            "",
            "v",
        )?;
    }
    assert_eq!(full.entries.len(), MAX_VAULT_ENTRIES);
    full.validate()?;
    assert!(
        full.upsert_secret(
            &key,
            &make_nonce(500),
            "sec-overflow",
            SecretKind::Generic,
            None,
            "",
            "v",
        )
        .is_err()
    );
    full.upsert_secret(
        &key,
        &make_nonce(501),
        "sec-000",
        SecretKind::Generic,
        None,
        "rotated",
        "v2",
    )?;
    assert_eq!(full.entries.len(), MAX_VAULT_ENTRIES);
    assert_eq!(full.get_decrypted(&key, "sec-000")?.as_str(), "v2");

    // Directly pushing a 257th entry fails validate().
    if let Some(mut extra) = full.entries.first().cloned() {
        extra.name = "sec-extra".to_owned();
        extra.nonce_hex = encode_lower(&make_nonce(502));
        full.entries.push(extra);
        assert!(full.validate().is_err());
    }
    Ok(())
}

#[test]
fn vault_validation_rejects_invalid_schema_unknown_fields_and_bad_metadata() -> TestResult {
    let key = [0x17_u8; 32];
    let mut base = VaultFile::default();
    base.upsert_secret(
        &key,
        &make_nonce(10),
        "alpha",
        SecretKind::Password,
        Some("ALPHA_PASS"),
        "desc",
        "valid-secret-1234",
    )?;
    let valid_entry = base
        .entries
        .first()
        .cloned()
        .ok_or("expected seeded entry")?;

    // Wrong schema_version.
    let mut bad_schema = base.clone();
    bad_schema.schema_version = 2;
    assert!(bad_schema.validate().is_err());
    assert!(bad_schema.to_json_string().is_err());

    // deny_unknown_fields on VaultFile and EncryptedSecretEntry.
    let unknown_root = r#"{"schema_version":1,"entries":[],"extra":true}"#;
    assert!(VaultFile::from_json_str(unknown_root).is_err());

    let mut entry_json = serde_json::to_value(&valid_entry)?;
    if let Some(obj) = entry_json.as_object_mut() {
        obj.insert("unexpected".to_owned(), serde_json::json!(1));
    }
    let unknown_entry = serde_json::json!({
        "schema_version": 1,
        "entries": [entry_json]
    })
    .to_string();
    assert!(VaultFile::from_json_str(&unknown_entry).is_err());

    // Duplicate names and duplicate nonces.
    let mut dup_name = base.clone();
    let mut second = valid_entry.clone();
    second.nonce_hex = encode_lower(&make_nonce(11));
    dup_name.entries.push(second);
    assert!(dup_name.validate().is_err());

    let mut dup_nonce = base.clone();
    let mut second_nonce = valid_entry.clone();
    second_nonce.name = "beta".to_owned();
    dup_nonce.entries.push(second_nonce);
    assert!(dup_nonce.validate().is_err());

    // Legacy/redacted fingerprint compatibility is preserved.
    for fp in ["redacted", "sha256:0123456789ab", "keyed:abcdef012345"] {
        let mut v = base.clone();
        if let Some(e) = v.entries.first_mut() {
            e.fingerprint = fp.to_owned();
        }
        assert!(v.validate().is_ok(), "expected valid fingerprint: {fp}");
    }
    for fp in [
        "",
        "md5:0123456789ab",
        "keyed:0123456789AB",
        "keyed:0123456789a",
        "keyed:0123456789abc",
        "sha256:0123456789ag",
    ] {
        let mut v = base.clone();
        if let Some(e) = v.entries.first_mut() {
            e.fingerprint = fp.to_owned();
        }
        assert!(v.validate().is_err(), "expected invalid fingerprint: {fp}");
    }

    // Metadata length and unsafe-character checks.
    for bad_desc in [
        "a".repeat(MAX_VAULT_DESC_BYTES + 1),
        "bad\u{001B}[31mdesc".to_owned(),
        "bad\u{202E}desc".to_owned(),
        "bad\ndesc".to_owned(),
    ] {
        let mut v = base.clone();
        if let Some(e) = v.entries.first_mut() {
            e.description = bad_desc;
        }
        assert!(v.validate().is_err());
    }
    for bad_ts in [
        "t".repeat(65),
        "2026\u{001B}01".to_owned(),
        "2026\u{202E}01".to_owned(),
    ] {
        let mut v1 = base.clone();
        if let Some(e) = v1.entries.first_mut() {
            e.created_at = bad_ts.clone();
        }
        assert!(v1.validate().is_err());
        let mut v2 = base.clone();
        if let Some(e) = v2.entries.first_mut() {
            e.updated_at = bad_ts;
        }
        assert!(v2.validate().is_err());
    }

    // Nonce and ciphertext hex constraints.
    for bad_nonce in [
        "00112233445566778899aa",     // 22 chars
        "00112233445566778899aabbcc", // 26 chars
        "00112233445566778899AABB",   // uppercase
        "00112233445566778899aagg",   // non-hex
    ] {
        let mut v = base.clone();
        if let Some(e) = v.entries.first_mut() {
            e.nonce_hex = bad_nonce.to_owned();
        }
        assert!(v.validate().is_err(), "expected invalid nonce: {bad_nonce}");
    }
    let oversize_ct = "ab".repeat(MAX_SECRET_VALUE_BYTES + 17);
    for bad_ct in [
        "ab".repeat(15), // 30 hex chars (< 16-byte tag)
        "ab".repeat(16) + "a", // odd length
        "AB".repeat(16), // uppercase
        "zz".repeat(16), // non-hex
        oversize_ct,     // > MAX_CIPHERTEXT_HEX_LEN
    ] {
        let mut v = base.clone();
        if let Some(e) = v.entries.first_mut() {
            e.ciphertext_hex = bad_ct;
        }
        assert!(v.validate().is_err());
    }
    Ok(())
}

#[test]
fn vault_aead_decrypt_and_fingerprint_contracts() -> TestResult {
    let key = [0x55_u8; 32];
    let nonce = make_nonce(77);
    let plain = "  line1\n🔑line2  ";
    let (nonce_hex, ct_hex) = encrypt_secret(
        &key,
        &nonce,
        "multi-secret",
        SecretKind::Generic,
        "MULTI_SECRET",
        plain,
    )?;
    let entry = EncryptedSecretEntry {
        name: "multi-secret".to_owned(),
        kind: SecretKind::Generic,
        env_var_default: "MULTI_SECRET".to_owned(),
        description: String::new(),
        fingerprint: keyed_secret_fingerprint(&key, "multi-secret", plain),
        created_at: "2026-01-01T00:00:00Z".to_owned(),
        updated_at: "2026-01-01T00:00:00Z".to_owned(),
        use_count: 0,
        nonce_hex,
        ciphertext_hex: ct_hex,
    };
    assert_eq!(decrypt_secret(&key, &entry)?.as_str(), plain);
    assert!(decrypt_secret(&[0x56_u8; 32], &entry).is_err());

    let mut bad_name = entry.clone();
    bad_name.name = "other-secret".to_owned();
    assert!(decrypt_secret(&key, &bad_name).is_err());

    let mut bad_kind = entry.clone();
    bad_kind.kind = SecretKind::Password;
    assert!(decrypt_secret(&key, &bad_kind).is_err());

    let mut bad_env = entry.clone();
    bad_env.env_var_default = "OTHER_ENV".to_owned();
    assert!(decrypt_secret(&key, &bad_env).is_err());

    let mut bad_nonce = entry.clone();
    bad_nonce.nonce_hex = "0011".to_owned();
    assert!(decrypt_secret(&key, &bad_nonce).is_err());

    let mut bad_ct = entry.clone();
    bad_ct.ciphertext_hex = "abc".to_owned();
    assert!(decrypt_secret(&key, &bad_ct).is_err());

    let mut short_ct = entry;
    short_ct.ciphertext_hex = "00".repeat(15);
    assert!(decrypt_secret(&key, &short_ct).is_err());

    // Valid AEAD tag over non-UTF-8 plaintext fails cleanly with UTF-8 error.
    let cipher = ChaCha20Poly1305::new((&key).into());
    let aad = format!(
        "malo-vault-v{VAULT_SCHEMA_VERSION}:bin-secret\0{}\0BIN_SECRET",
        SecretKind::Generic.as_str()
    );
    let raw_ct = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: &[0xff, 0xfe],
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| "AEAD encrypt failed")?;
    let non_utf8_entry = EncryptedSecretEntry {
        name: "bin-secret".to_owned(),
        kind: SecretKind::Generic,
        env_var_default: "BIN_SECRET".to_owned(),
        description: String::new(),
        fingerprint: "redacted".to_owned(),
        created_at: "2026-01-01T00:00:00Z".to_owned(),
        updated_at: "2026-01-01T00:00:00Z".to_owned(),
        use_count: 0,
        nonce_hex: encode_lower(&nonce),
        ciphertext_hex: encode_lower(&raw_ct),
    };
    let utf8_err = decrypt_secret(&key, &non_utf8_entry)
        .err()
        .ok_or("expected non-UTF-8 error")?;
    assert!(utf8_err.to_string().contains("non UTF-8"));

    // Keyed fingerprints bind key, name, and plaintext (including short values).
    let fp_a = keyed_secret_fingerprint(&key, "n1", "x");
    assert!(fp_a.starts_with("keyed:"));
    assert_eq!(fp_a.len(), "keyed:".len() + 12);
    assert_ne!(fp_a, keyed_secret_fingerprint(&[0x56_u8; 32], "n1", "x"));
    assert_ne!(fp_a, keyed_secret_fingerprint(&key, "n2", "x"));
    assert_ne!(fp_a, keyed_secret_fingerprint(&key, "n1", "y"));

    // Unkeyed fingerprints redact < 12 bytes and emit sha256:<12 lower hex> at >= 12 bytes.
    assert_eq!(unkeyed_secret_fingerprint("12345678901"), "redacted");
    let unkeyed_12 = unkeyed_secret_fingerprint("123456789012");
    assert!(unkeyed_12.starts_with("sha256:"));
    assert_eq!(unkeyed_12.len(), "sha256:".len() + 12);
    Ok(())
}

#[test]
fn vault_validate_secret_name_and_value_contract() {
    let max_name = "a".repeat(MAX_SECRET_NAME_BYTES);
    for good in ["a", "A_z-0.9", "trailing-", max_name.as_str()] {
        assert!(validate_secret_name(good).is_ok(), "should accept {good}");
    }
    let too_long_name = "a".repeat(MAX_SECRET_NAME_BYTES + 1);
    for bad in [
        "",
        too_long_name.as_str(),
        "-lead",
        ".lead",
        "trail.",
        "a..b",
        "a/b",
        "a\\b",
        "a b",
        "a\0b",
        "café",
    ] {
        assert!(validate_secret_name(bad).is_err(), "should reject {bad:?}");
    }
    if let Err(err) = validate_secret_name("bad\u{001B}[31mname") {
        assert!(!err.to_string().contains('\u{001B}'));
    }

    let max_val = "x".repeat(MAX_SECRET_VALUE_BYTES);
    for good in [
        "x",
        "  spaced  ",
        "line1\nline2",
        "🔑secret",
        "$(id) --flag",
        max_val.as_str(),
    ] {
        assert!(validate_secret_value(good).is_ok());
    }
    let too_long_val = "x".repeat(MAX_SECRET_VALUE_BYTES + 1);
    for bad in ["", "   ", "\t\r\n", "\u{00A0}", "a\0b", too_long_val.as_str()] {
        assert!(validate_secret_value(bad).is_err(), "should reject {bad:?}");
    }
}

#[test]
fn vault_blocked_env_exact_list_is_enforced() {
    let blocked_exact = [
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
    for var in blocked_exact {
        assert!(
            validate_env_var_name(var).is_err(),
            "BLOCKED_ENV_EXACT must reject {var}"
        );
    }
    for allowed in [
        "OPENAI_API_KEY",
        "GITHUB_TOKEN",
        "GH_TOKEN",
        "GIT_TOKEN",
        "MY_APP_SECRET_1",
    ] {
        assert!(
            validate_env_var_name(allowed).is_ok(),
            "should allow legitimate env var {allowed}"
        );
    }
}
