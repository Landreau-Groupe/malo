use malo_core::hex::sha256_hex;
use malo_core::sanitize::{
    csv_safe_cell, is_dangerous_unicode, is_strict_printable_ascii, mask_secret_fingerprint,
    push_csv_safe_cell, redact_secrets_inline, sanitize_log_field, strip_unsafe_display_chars,
    truncate_utf8,
};

#[test]
fn is_dangerous_unicode_classifies_controls_bidi_tags_and_safe_chars() {
    let dangerous = [
        '\u{0000}', '\t', '\n', '\r', '\u{001B}', '\u{001F}', '\u{007F}', '\u{0085}', '\u{009B}',
        '\u{009F}', '\u{00AD}', '\u{034F}', '\u{061C}', '\u{180E}', '\u{200B}', '\u{200F}',
        '\u{2028}', '\u{202E}', '\u{2060}', '\u{2066}', '\u{2069}', '\u{206F}', '\u{FEFF}',
        '\u{FFF9}', '\u{FFFB}', '\u{E0000}', '\u{E0041}', '\u{E007F}',
    ];
    for ch in dangerous {
        assert!(
            is_dangerous_unicode(ch),
            "expected U+{:04X} to be flagged as dangerous",
            u32::from(ch)
        );
    }

    let safe = [
        '\u{0020}', 'a', 'Z', '0', '\u{007E}', '\u{00A0}', '\u{00E9}', '\u{200A}', '\u{2010}',
        '\u{2027}', '\u{202F}', '\u{205F}', '\u{2070}', '\u{FFF8}', '\u{FFFC}', '🦀', '\u{E0080}',
    ];
    for ch in safe {
        assert!(
            !is_dangerous_unicode(ch),
            "expected U+{:04X} to be treated as non-dangerous",
            u32::from(ch)
        );
    }
}

#[test]
fn is_strict_printable_ascii_exact_boundaries() {
    assert!(!is_strict_printable_ascii(""));
    assert!(is_strict_printable_ascii(" "));
    assert!(is_strict_printable_ascii("~"));
    assert!(is_strict_printable_ascii(
        "abc XYZ 0123 !@#$%^&*()_+-=[]{}|;':\",./<>?~"
    ));

    for rejected in [
        "\t", "\n", "\r", "\u{001F}", "\u{007F}", "café", "a\u{001B}b", "a\0b",
    ] {
        assert!(
            !is_strict_printable_ascii(rejected),
            "expected rejection for {rejected:?}"
        );
    }
}

#[test]
fn strip_unsafe_display_chars_sequences_and_whitespace_mapping() {
    assert_eq!(
        strip_unsafe_display_chars("\u{001B}[31mALERT\u{001B}[0m"),
        "ALERT"
    );
    assert_eq!(
        strip_unsafe_display_chars("\u{001B}[?25lhi\u{001B}[0 q!"),
        "hi!"
    );
    assert_eq!(strip_unsafe_display_chars("pre\u{001B}[31"), "pre");
    assert_eq!(
        strip_unsafe_display_chars("a\u{001B}]0;title\u{0007}b"),
        "ab"
    );
    assert_eq!(
        strip_unsafe_display_chars(
            "a\u{001B}]8;;https://example.invalid\u{001B}\\link\u{001B}]8;;\u{001B}\\b"
        ),
        "alinkb"
    );
    assert_eq!(
        strip_unsafe_display_chars(
            "1\u{001B}Pdcs\u{001B}\\2\u{001B}Xsos\u{001B}\\3\u{001B}^pm\u{001B}\\4\u{001B}_apc\u{001B}\\5"
        ),
        "12345"
    );
    // Unterminated OSC consumes the remainder of the field (documented fail-safe).
    assert_eq!(
        strip_unsafe_display_chars("ok\u{001B}]0;unterminated-tail"),
        "ok"
    );
    // 2-byte ESC sequence, lone EOF ESC, and multibyte char after ESC.
    assert_eq!(strip_unsafe_display_chars("x\u{001B}cy\u{001B}"), "xy");
    assert_eq!(strip_unsafe_display_chars("x\u{001B}éy"), "xy");
    // \n, \r, \t map to ASCII space; other dangerous chars are dropped.
    assert_eq!(strip_unsafe_display_chars("a\nb\rc\td"), "a b c d");
    assert_eq!(strip_unsafe_display_chars("a\r\nb"), "a  b");
    assert_eq!(
        strip_unsafe_display_chars("\u{0000}\u{202E}\u{2066}\u{FEFF}\u{E0041}ok"),
        "ok"
    );
    assert_eq!(strip_unsafe_display_chars("café 🦀"), "café 🦀");
}

#[test]
fn mask_secret_fingerprint_thresholds_and_sha256_prefix() {
    assert_eq!(mask_secret_fingerprint(""), "redacted");
    assert_eq!(mask_secret_fingerprint("12345678901"), "redacted");

    let exact_12 = "123456789012";
    let expected_12 = format!("sha256:{}", &sha256_hex(exact_12.as_bytes())[..12]);
    assert_eq!(mask_secret_fingerprint(exact_12), expected_12);
    assert_eq!(expected_12.len(), 19);

    // Threshold is UTF-8 byte length (`secret.len() < 12`), not character count.
    let four_euro = "€€€€";
    assert_eq!(four_euro.len(), 12);
    let expected_euro = format!("sha256:{}", &sha256_hex(four_euro.as_bytes())[..12]);
    assert_eq!(mask_secret_fingerprint(four_euro), expected_euro);
}

#[test]
fn redact_secrets_inline_supported_patterns_and_benign_strings() {
    let aws_tok = ["AK", "IA", "0123456789ABCDEF"].concat();
    let gh_classic = ["g", "h", "p_", "AbCdEf0123456789"].concat();
    let gh_fine = ["github", "_pat_", "AbCdEf_0123456789"].concat();
    let slack_tok = ["xox", "b-", "1234567890ab"].concat();
    let sk_tok = ["s", "k", "-", "0123456789abcdefghij"].concat();

    for tok in [&aws_tok, &gh_classic, &gh_fine, &slack_tok, &sk_tok] {
        let wrapped = format!("({tok})");
        let expected = format!("([REDACTED {}])", mask_secret_fingerprint(tok));
        assert_eq!(redact_secrets_inline(&wrapped), expected);
    }

    let scheme_b = ["Bear", "er"].concat();
    let scheme_basic = ["bas", "ic"].concat();
    let opaque = ["Opaque", "Header", "Value", "123"].concat();
    assert_eq!(
        redact_secrets_inline(&format!("Auth: {scheme_b} {opaque}")),
        format!("Auth: {scheme_b} [REDACTED]")
    );
    assert_eq!(
        redact_secrets_inline(&format!("Auth: {scheme_basic} {opaque}")),
        format!("Auth: {scheme_basic} [REDACTED]")
    );

    let jwt = ["ey", "J", "abcdefgh", ".", "ijklmnop", ".", "qrstuvwx"].concat();
    assert_eq!(
        redact_secrets_inline(&format!("tok {jwt} end")),
        "tok [REDACTED_JWT] end"
    );

    let val16 = ["Value", "For", "Test", "1234"].concat();
    let fp16 = mask_secret_fingerprint(&val16);
    assert_eq!(
        redact_secrets_inline(&format!("{}={}", ["pass", "word"].concat(), "short")),
        "password=[REDACTED redacted]"
    );
    assert_eq!(
        redact_secrets_inline(&format!("{}=\"{val16}\"", ["sec", "ret"].concat())),
        format!("secret=[REDACTED {fp16}]")
    );
    assert_eq!(
        redact_secrets_inline(&format!("{}='{val16}'", ["pass", "wd"].concat())),
        format!("passwd=[REDACTED {fp16}]")
    );
    assert_eq!(
        redact_secrets_inline(&format!(r#"{{"{}":"{val16}"}}"#, ["api", "_key"].concat())),
        format!(r#"{{"api_key=[REDACTED {fp16}]}}"#)
    );
    assert_eq!(
        redact_secrets_inline(&format!(
            "https://example.invalid/?{}={val16}&ok=1",
            ["access", "_token"].concat()
        )),
        format!("https://example.invalid/?access_token=[REDACTED {fp16}]&ok=1")
    );

    let pem = format!("-----{} RSA {}-----\nabcdef", "BEGIN", "PRIVATE KEY");
    assert_eq!(
        redact_secrets_inline(&pem),
        format!("[REDACTED_PRIVATE_KEY {}]", mask_secret_fingerprint(&pem))
    );
    let putty = format!("{}-{}: ssh-rsa\nEncryption: none", "PuTTY-User", "Key-File-3");
    assert_eq!(
        redact_secrets_inline(&putty),
        format!("[REDACTED_PRIVATE_KEY {}]", mask_secret_fingerprint(&putty))
    );

    assert_eq!(redact_secrets_inline("dev-local"), "dev-local");
    assert_eq!(
        redact_secrets_inline("disk-cleanup-service-enabled"),
        "disk-cleanup-service-enabled"
    );
    assert_eq!(redact_secrets_inline("hello world"), "hello world");
}

#[test]
fn truncate_utf8_respects_char_boundaries_and_limits() {
    assert_eq!(truncate_utf8("", 0), "");
    assert_eq!(truncate_utf8("abc", 0), "");
    assert_eq!(truncate_utf8("abc", 3), "abc");
    assert_eq!(truncate_utf8("abc", 10), "abc");
    assert_eq!(truncate_utf8("é", 1), "");
    assert_eq!(truncate_utf8("é", 2), "é");
    assert_eq!(truncate_utf8("a🦀b", 0), "");
    assert_eq!(truncate_utf8("a🦀b", 1), "a");
    assert_eq!(truncate_utf8("a🦀b", 4), "a");
    assert_eq!(truncate_utf8("a🦀b", 5), "a🦀");
    assert_eq!(truncate_utf8("a🦀b", 6), "a🦀b");
    assert_eq!(truncate_utf8("a🦀b", usize::MAX), "a🦀b");
}

#[test]
fn sanitize_log_field_strips_redacts_trims_and_truncates() {
    let suffix = "AbCdEf0123456789";
    let clean_tok = ["g", "h", "p_", suffix].concat();
    let dirty_tok = format!("  \u{001B}[31mg\u{200B}hp_{suffix}\u{001B}[0m  ");
    assert_eq!(
        sanitize_log_field(&dirty_tok, 128),
        format!("[REDACTED {}]", mask_secret_fingerprint(&clean_tok))
    );

    // sanitize_log_field converts '\n' to ' ' before redaction, so quoted multiline is redacted here.
    let quoted_nl = format!("  {}=\"part1\npart2\"  ", ["pass", "word"].concat());
    assert_eq!(
        sanitize_log_field(&quoted_nl, 128),
        "password=[REDACTED redacted]"
    );

    assert_eq!(sanitize_log_field("  a\nb\tc  ", 5), "a b c");
    assert_eq!(sanitize_log_field("héllo", 2), "h");
    assert_eq!(sanitize_log_field("  hello  ", 0), "");
}

#[test]
fn csv_safe_cell_and_push_csv_safe_cell_rfc4180_and_formulas() {
    assert_eq!(csv_safe_cell(""), "\"\"");
    assert_eq!(csv_safe_cell("plain"), "\"plain\"");
    assert_eq!(csv_safe_cell("hello \"world\""), "\"hello \"\"world\"\"\"");
    assert_eq!(csv_safe_cell("=1+1"), "\"'=1+1\"");
    assert_eq!(csv_safe_cell("+1+1"), "\"'+1+1\"");
    assert_eq!(csv_safe_cell("-42"), "\"'-42\"");
    assert_eq!(csv_safe_cell("@SUM(A1)"), "\"'@SUM(A1)\"");
    assert_eq!(csv_safe_cell("|calc"), "\"'|calc\"");
    assert_eq!(csv_safe_cell("\t=1+1"), "\"' =1+1\"");
    assert_eq!(csv_safe_cell("\n+cmd"), "\"' +cmd\"");
    assert_eq!(csv_safe_cell("\r-cmd"), "\"' -cmd\"");
    assert_eq!(csv_safe_cell("\u{00A0}+sum(A1)"), "\"'\u{00A0}+sum(A1)\"");
    assert_eq!(csv_safe_cell("\u{200B}\u{001B}[31m=1+1"), "\"'=1+1\"");
    assert_eq!(csv_safe_cell("a\nb\rc\td"), "\"a b c d\"");

    let mut buf = String::from("hdr,");
    push_csv_safe_cell(&mut buf, "=CMD");
    buf.push(',');
    push_csv_safe_cell(&mut buf, "a\"b");
    assert_eq!(buf, "hdr,\"'=CMD\",\"a\"\"b\"");
}
