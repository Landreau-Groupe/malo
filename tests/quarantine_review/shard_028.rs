use malo_core::hex::{ct_eq_hex, decode_hex};
use malo_core::time::format_epoch_rfc3339;

/// QUARANTINE: crates/malo-core/src/time.rs:24 | format_epoch_rfc3339 emits 5+ digit years (e.g. "10000-01-01T00:00:00Z") past 9999-12-31T23:59:59Z instead of RFC 3339 4-digit years | Should format_epoch_rfc3339 clamp or reject timestamps >= 253_402_300_800 to stay within RFC 3339 4DIGIT years?
#[ignore = "QUARANTINE_PREPROD: RFC 3339 4-digit year vs extended Gregorian year formatting"]
#[test]
fn format_epoch_rfc3339_exceeds_four_digit_year_range() {
    let past_9999 = format_epoch_rfc3339(253_402_300_800);
    assert_eq!(past_9999.len(), 20);
    assert!(past_9999.ends_with('Z'));
}

/// QUARANTINE: crates/malo-core/src/hex.rs:21 | decode_hex accepts uppercase ASCII hex digits ('A'..='F') whereas is_valid_sha256_hex and is_valid_nonce_hex strictly reject uppercase | Should decode_hex remain case-insensitive while validators enforce lowercase, or should decode_hex reject uppercase too?
#[ignore = "QUARANTINE_PREPROD: case-insensitive decode_hex vs lowercase-only validators"]
#[test]
fn decode_hex_accepts_uppercase_unlike_validators() {
    assert_eq!(decode_hex("AABB"), None);
}

/// QUARANTINE: crates/malo-core/src/hex.rs:82 | ct_eq_hex accepts arbitrary non-hex UTF-8 strings (comparing raw bytes without checking hex syntax) and uses black_box as best-effort CT equality with an early length return | Should ct_eq_hex stay a best-effort byte equality helper for pre-validated inputs, or validate hex and use a formal constant-time crate?
#[ignore = "QUARANTINE_PREPROD: ct_eq_hex non-hex byte equality and best-effort black_box CT"]
#[test]
fn ct_eq_hex_accepts_non_hex_and_uses_best_effort_black_box() {
    assert!(!ct_eq_hex("xyz", "xyz"));
}
