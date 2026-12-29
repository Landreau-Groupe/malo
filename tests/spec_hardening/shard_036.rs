use malo_core::sanitize::{redact_secrets_inline, sanitize_log_field};

/// HARDENING-ID: shard_036-H01 | RISK: Leak | TARGET: crates/malo-core/src/sanitize.rs:112 redact_matchers
#[test]
fn redact_handles_escaped_quotes_inside_quoted_kv_values() {
    let key = ["pass", "word"].concat();
    let tail = ["Secret", "Tail", "987654"].concat();
    let raw_dq = format!("{key}=\"prefix\\\"{tail}\"");
    let raw_sq = format!("{key}='prefix\\'{tail}'");

    let out_dq = redact_secrets_inline(&raw_dq);
    assert!(
        !out_dq.contains(&tail),
        "escaped double quote leaked secret suffix in redact_secrets_inline: {out_dq}"
    );
    let out_dq_log = sanitize_log_field(&raw_dq, 256);
    assert!(
        !out_dq_log.contains(&tail),
        "escaped double quote leaked secret suffix in sanitize_log_field: {out_dq_log}"
    );

    let out_sq = redact_secrets_inline(&raw_sq);
    assert!(
        !out_sq.contains(&tail),
        "escaped single quote leaked secret suffix in redact_secrets_inline: {out_sq}"
    );
    let out_sq_log = sanitize_log_field(&raw_sq, 256);
    assert!(
        !out_sq_log.contains(&tail),
        "escaped single quote leaked secret suffix in sanitize_log_field: {out_sq_log}"
    );
}

/// HARDENING-ID: shard_036-H02 | RISK: Leak | TARGET: crates/malo-core/src/sanitize.rs:112 redact_matchers
#[test]
fn redact_handles_json_escaped_kv_pairs() {
    let key = ["pass", "word"].concat();
    let val = ["Json", "Escaped", "Secret", "999"].concat();
    let raw = format!(r#"{{\"{key}\":\"{val}\"}}"#);

    let out = redact_secrets_inline(&raw);
    assert!(
        !out.contains(&val),
        "JSON-escaped key/value leaked secret in redact_secrets_inline: {out}"
    );
    let out_log = sanitize_log_field(&raw, 256);
    assert!(
        !out_log.contains(&val),
        "JSON-escaped key/value leaked secret in sanitize_log_field: {out_log}"
    );
}

/// HARDENING-ID: shard_036-H03 | RISK: Leak | TARGET: crates/malo-core/src/sanitize.rs:112 redact_matchers
#[test]
fn redact_handles_unclosed_quoted_kv_values() {
    let key = ["pass", "word"].concat();
    let val = ["Unclosed", "Secret", "123456"].concat();
    let raw_dq = format!("{key}=\"{val}");
    let raw_sq = format!("{key}='{val}");

    let out_dq = redact_secrets_inline(&raw_dq);
    assert!(
        !out_dq.contains(&val),
        "unclosed double-quoted value leaked secret in redact_secrets_inline: {out_dq}"
    );
    let out_sq = redact_secrets_inline(&raw_sq);
    assert!(
        !out_sq.contains(&val),
        "unclosed single-quoted value leaked secret in redact_secrets_inline: {out_sq}"
    );
    let out_log = sanitize_log_field(&raw_dq, 256);
    assert!(
        !out_log.contains(&val),
        "unclosed double-quoted value leaked secret in sanitize_log_field: {out_log}"
    );
}

/// HARDENING-ID: shard_036-H04 | RISK: Leak | TARGET: crates/malo-core/src/sanitize.rs:112 redact_matchers
#[test]
fn redact_inline_handles_multiline_quoted_kv_values() {
    let key = ["pass", "word"].concat();
    let part2 = ["Multi", "Line", "Secret", "222"].concat();
    let raw_lf = format!("{key}=\"part1\n{part2}\"");
    let raw_cr = format!("{key}=\"part1\r{part2}\"");

    let out_lf = redact_secrets_inline(&raw_lf);
    assert!(
        !out_lf.contains(&part2),
        "LF inside quoted value leaked secret in redact_secrets_inline: {out_lf}"
    );
    let out_cr = redact_secrets_inline(&raw_cr);
    assert!(
        !out_cr.contains(&part2),
        "CR inside quoted value leaked secret in redact_secrets_inline: {out_cr}"
    );
}

/// HARDENING-ID: shard_036-H05 | RISK: Leak | TARGET: crates/malo-core/src/sanitize.rs:133 redact_secrets_inline
#[test]
fn redact_auth_scheme_value_does_not_leak_credential_after_kv_pass() {
    let cred = ["Opaque", "Cred", "Value", "777"].concat();
    let bearer_raw = format!("{}=Bearer {cred}", ["access", "_token"].concat());
    let basic_raw = format!("{}=Basic {cred}", ["to", "ken"].concat());

    let out_bearer = redact_secrets_inline(&bearer_raw);
    assert!(
        !out_bearer.contains(&cred),
        "kv pass before auth_header pass leaked Bearer credential: {out_bearer}"
    );
    let out_basic = redact_secrets_inline(&basic_raw);
    assert!(
        !out_basic.contains(&cred),
        "kv pass before auth_header pass leaked Basic credential: {out_basic}"
    );
    let out_log = sanitize_log_field(&bearer_raw, 256);
    assert!(
        !out_log.contains(&cred),
        "sanitize_log_field leaked Bearer credential after kv pass: {out_log}"
    );
}
