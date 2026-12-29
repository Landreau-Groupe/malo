use malo_core::sanitize::{
    is_dangerous_unicode, mask_secret_fingerprint, redact_secrets_inline,
    strip_unsafe_display_chars,
};

/// QUARANTINE: crates/malo-core/src/sanitize.rs:112 | kv regex requires `\b` before secret key names, so underscore-prefixed names like `db_password` or `auth_token` are not redacted | Should `kv` secret matching also match underscore-prefixed identifiers (risking redaction of non-secret keys ending in `_token`, `_secret`, or `_pass`)?
#[test]
#[ignore = "QUARANTINE_PREPROD: underscore-prefixed kv matching policy vs false-positive risk"]
fn quarantine_underscore_prefixed_kv_redaction() {
    let val = ["Db", "Secret", "Value", "555"].concat();
    let raw = format!("db_{}={val}", ["pass", "word"].concat());
    let out = redact_secrets_inline(&raw);
    assert!(!out.contains(&val), "not redacted: {out}");
}

/// QUARANTINE: crates/malo-core/src/sanitize.rs:50 | strip_unsafe_display_chars removes 8-bit C1 introducers (`\u{009B}`, `\u{009D}`, etc.) without consuming payload parameters, does not treat `\u{009C}` as ST, and only consumes 1 char after non-CSI/OSC/DCS `ESC` (leaving e.g. `B` from `ESC ( B`) | Should strip_unsafe_display_chars parse 8-bit C1 control sequences, 8-bit ST `\u{009C}`, and 3-byte ISO-2022 escape sequences?
#[test]
#[ignore = "QUARANTINE_PREPROD: 8-bit C1 and ISO-2022 sequence payload stripping policy"]
fn quarantine_c1_and_iso2022_payload_stripping() {
    assert_eq!(strip_unsafe_display_chars("\u{009B}31mhi\u{009B}0m"), "hi");
    assert_eq!(strip_unsafe_display_chars("\u{001B}Pdcs\u{009C}ok"), "ok");
    assert_eq!(strip_unsafe_display_chars("\u{001B}(Bhi"), "hi");
}

/// QUARANTINE: crates/malo-core/src/sanitize.rs:125 | Private key header detection is case-sensitive and URL userinfo (`scheme://user:pass@host`) is not matched | Should redact_secrets_inline detect private key markers case-insensitively and redact inline URL userinfo credentials?
#[test]
#[ignore = "QUARANTINE_PREPROD: case-insensitive private key headers and URL userinfo coverage"]
fn quarantine_case_insensitive_key_and_url_userinfo_redaction() {
    let lower_key = format!("-----{} rsa {}-----\nabcdef", "begin", "private key");
    assert!(redact_secrets_inline(&lower_key).starts_with("[REDACTED_PRIVATE_KEY "));

    let pass = ["Url", "Userinfo", "Pass", "888"].concat();
    let url = format!("https://alice:{pass}@example.invalid/api");
    assert!(!redact_secrets_inline(&url).contains(&pass));
}

/// QUARANTINE: crates/malo-core/src/sanitize.rs:83 | mask_secret_fingerprint checks UTF-8 byte length (`secret.len() < 12`) rather than Unicode scalar count or entropy | Should short multi-byte secrets (e.g. 4 chars totaling 12 bytes) be suppressed as `"redacted"` instead of hashed?
#[test]
#[ignore = "QUARANTINE_PREPROD: byte-length vs char-count/entropy threshold in mask_secret_fingerprint"]
fn quarantine_fingerprint_short_multibyte_threshold() {
    assert_eq!(mask_secret_fingerprint("€€€€"), "redacted");
}

/// QUARANTINE: crates/malo-core/src/sanitize.rs:10 | is_dangerous_unicode omits Hangul fillers (`\u{115F}`, `\u{1160}`, `\u{3164}`, `\u{FFA0}`) and Braille Pattern Blank (`\u{2800}`) | Should invisible filler/blank confusables also be treated as dangerous Unicode, accepting impact on legitimate Korean/Braille text?
#[test]
#[ignore = "QUARANTINE_PREPROD: invisible filler confusables vs legitimate Hangul/Braille text"]
fn quarantine_invisible_filler_confusables() {
    for ch in ['\u{115F}', '\u{1160}', '\u{3164}', '\u{FFA0}', '\u{2800}'] {
        assert!(is_dangerous_unicode(ch));
    }
}
