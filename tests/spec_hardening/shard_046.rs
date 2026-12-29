use malo_core::vault::{scrub_secrets_from_bytes, validate_vault_exec_with_resolved_binary};

/// HARDENING-ID: shard_046-H01 | RISK: Leak | TARGET: crates/malo-core/src/vault.rs:1572 build_scrub_variants
#[test]
fn scrub_crlf_multiline_secret_masks_lf_normalized_output() {
    let secret = "ab12\r\ncd34";
    let input = b"out=ab12\ncd34";
    let (cleaned, names) = scrub_secrets_from_bytes(input, &[("ml_crlf", secret)]);
    let cleaned_str = String::from_utf8_lossy(&cleaned);
    assert_eq!(names, vec!["ml_crlf".to_owned()]);
    assert!(!cleaned_str.contains("ab12\ncd34"));
    assert!(cleaned_str.contains("[MALO-SECRET-MASQUÉ:ml_crlf]"));
}

/// HARDENING-ID: shard_046-H02 | RISK: Injection | TARGET: crates/malo-core/src/vault.rs:1317 validate_vault_exec_with_resolved_binary
#[test]
fn validate_vault_exec_resolved_binary_error_does_not_leak_raw_ansi_or_bidi() {
    let argv = vec!["app".to_owned()];
    let ansi_err =
        validate_vault_exec_with_resolved_binary(&argv, Some("/tmp/evil\u{001b}[31m.bat"));
    assert!(ansi_err.is_err());
    if let Err(err) = ansi_err {
        let msg = err.to_string();
        assert!(
            !msg.contains('\u{001b}'),
            "raw ANSI escape leaked in error message: {msg:?}"
        );
    }

    let bidi_err =
        validate_vault_exec_with_resolved_binary(&argv, Some("/tmp/evil\u{202e}x.bat"));
    assert!(bidi_err.is_err());
    if let Err(err) = bidi_err {
        let msg = err.to_string();
        assert!(
            !msg.contains('\u{202e}'),
            "raw bidi override leaked in error message: {msg:?}"
        );
    }
}

/// HARDENING-ID: shard_046-H03 | RISK: Injection | TARGET: crates/malo-core/src/vault.rs:1317 validate_vault_exec_with_resolved_binary
#[test]
fn validate_vault_exec_resolved_binary_rejects_nul_and_ansi_blocklist_bypass() {
    let argv = vec!["app".to_owned()];
    assert!(
        validate_vault_exec_with_resolved_binary(&argv, Some("/usr/bin/env\0")).is_err(),
        "NUL suffix on resolved_binary must not bypass blocked binary list"
    );
    assert!(
        validate_vault_exec_with_resolved_binary(&argv, Some("/usr/bin/env\u{001b}[0m")).is_err(),
        "ANSI suffix on resolved_binary must not bypass blocked binary list"
    );
}
