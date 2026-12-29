use std::sync::OnceLock;

use regex::Regex;

use crate::hex::sha256_hex;

/// Returns true iff `c` is a bidirectional control (Trojan Source), tag, or invisible/format char.
#[must_use]
pub fn is_dangerous_unicode(c: char) -> bool {
    matches!(
        c,
        '\u{0000}'..='\u{001F}'
            | '\u{007F}'..='\u{009F}'
            | '\u{00AD}'
            | '\u{034F}'
            | '\u{061C}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2028}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{FEFF}'
            | '\u{FFF9}'..='\u{FFFB}'
            | '\u{E0000}'..='\u{E007F}'
    )
}

/// Checks strict printable ASCII (`0x20..=0x7E`), rejecting controls, ANSI, newlines, and non-ASCII.
#[must_use]
pub fn is_strict_printable_ascii(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| (0x20..=0x7E).contains(&b))
}

/// Strips ANSI CSI, OSC, DCS/SOS/PM/APC, 2-byte ESC sequences, and dangerous control/bidi chars.
/// Note: an unterminated OSC/DCS/PM/APC sequence consumes the remainder of the field (fail-safe).
#[must_use]
pub fn strip_unsafe_display_chars(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\u{001B}' {
            match chars.peek().copied() {
                Some('[') => {
                    let _ = chars.next();
                    for seq_c in chars.by_ref() {
                        if ('@'..='~').contains(&seq_c) {
                            break;
                        }
                    }
                }
                Some(']' | 'P' | 'X' | '^' | '_') => {
                    let _ = chars.next();
                    let mut prev_esc = false;
                    for seq_c in chars.by_ref() {
                        if seq_c == '\u{0007}' || (prev_esc && seq_c == '\\') {
                            break;
                        }
                        prev_esc = seq_c == '\u{001B}';
                    }
                }
                Some(_) => {
                    // Consume 2-byte escape sequence (e.g. ESC c reset).
                    let _ = chars.next();
                }
                None => {}
            }
            continue;
        }
        if is_dangerous_unicode(c) {
            if matches!(c, '\n' | '\r' | '\t') {
                out.push(' ');
            }
            continue;
        }
        out.push(c);
    }
    out
}

/// Returns a short non-reversible fingerprint (`sha256:<12 hex>`) without exposing the raw secret.
/// For short/low-entropy values (< 12 bytes), suppresses the hash to prevent dictionary confirmation.
#[must_use]
pub fn mask_secret_fingerprint(secret: &str) -> String {
    if secret.len() < 12 {
        return "redacted".to_owned();
    }
    let digest = sha256_hex(secret.as_bytes());
    let prefix = digest.get(..12).unwrap_or(&digest);
    format!("sha256:{prefix}")
}

struct RedactMatchers {
    token: Regex,
    auth_header: Regex,
    kv: Regex,
    jwt: Regex,
}

fn build_regex(pat: &str) -> Option<Regex> {
    Regex::new(pat).ok()
}

fn redact_matchers() -> Option<&'static RedactMatchers> {
    static MATCHERS: OnceLock<Option<RedactMatchers>> = OnceLock::new();
    MATCHERS
        .get_or_init(|| {
            Some(RedactMatchers {
                token: build_regex(
                    r"(?:(?:AKIA|ASIA|ABIA|ACCA|AGPA|AIDA|AIPA|ANPA|ANVA|APKA|AROA|ASCA)[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{16,}|github_pat_[A-Za-z0-9_]{16,}|xox[baprs]-[A-Za-z0-9-]{12,}|\bsk-[A-Za-z0-9_-]{20,})",
                )?,
                auth_header: build_regex(r#"(?i)\b(Bearer|Basic)\s+[^\s,;"']+"#)?,
                kv: build_regex(
                    r#"(?i)\b(password|passwd|pass|pwd|secret|token|api_?key|access_?token|client_?secret|private_?key)(?:\\?["'])?\s*[:=]\s*(?:"((?:\\(?:[\s\S]|$)|[^"\\])*)(?:"|$)|'((?:\\(?:[\s\S]|$)|[^'\\])*)(?:'|$)|\\"((?:\\\\(?:\\\\|\\"|[^"\\])|\\[^"\\]|[^"\\])*)\\"|([^"',;&\s\)\]]+))"#,
                )?,
                jwt: build_regex(
                    r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b",
                )?,
            })
        })
        .as_ref()
}

/// Redacts secrets regardless of surrounding delimiters (quotes, parens, JSON, URLs, headers).
#[must_use]
pub fn redact_secrets_inline(input: &str) -> String {
    if (input.contains("BEGIN ") && input.contains("PRIVATE KEY"))
        || input.contains("PuTTY-User-Key-File")
    {
        return format!("[REDACTED_PRIVATE_KEY {}]", mask_secret_fingerprint(input));
    }
    let Some(m) = redact_matchers() else {
        return "[REDACTED]".to_owned();
    };
    // Redact `Bearer`/`Basic` schemes before `kv` so an unquoted `key=Bearer <cred>`
    // does not consume the scheme word and leave the trailing credential exposed.
    let s1 = m
        .auth_header
        .replace_all(input, |caps: &regex::Captures<'_>| {
            let scheme = caps.get(1).map_or("Auth", |k| k.as_str());
            format!("{scheme} [REDACTED]")
        });
    let s2 = m.kv.replace_all(&s1, |caps: &regex::Captures<'_>| {
        let key = caps.get(1).map_or("secret", |k| k.as_str());
        let val = caps
            .get(2)
            .or_else(|| caps.get(3))
            .or_else(|| caps.get(4))
            .or_else(|| caps.get(5))
            .map_or("", |v| v.as_str());
        format!("{key}=[REDACTED {}]", mask_secret_fingerprint(val))
    });
    let s3 = m.jwt.replace_all(&s2, "[REDACTED_JWT]");
    let s4 = m.token.replace_all(&s3, |caps: &regex::Captures<'_>| {
        let tok = caps.get(0).map_or("", |t| t.as_str());
        format!("[REDACTED {}]", mask_secret_fingerprint(tok))
    });
    s4.into_owned()
}

/// Truncates `input` safely on a UTF-8 char boundary to at most `max_bytes`.
#[must_use]
pub fn truncate_utf8(input: &str, max_bytes: usize) -> String {
    if input.len() <= max_bytes {
        return input.to_owned();
    }
    let mut end = 0;
    for (idx, ch) in input.char_indices() {
        let next = idx.saturating_add(ch.len_utf8());
        if next > max_bytes {
            break;
        }
        end = next;
    }
    input.get(..end).unwrap_or("").to_owned()
}

/// Prepares a field for append-only audit storage: strips ANSI/bidi/newlines, redacts secrets, caps size.
#[must_use]
pub fn sanitize_log_field(input: &str, max_bytes: usize) -> String {
    let cleaned = strip_unsafe_display_chars(input);
    let redacted = redact_secrets_inline(&cleaned);
    truncate_utf8(redacted.trim(), max_bytes)
}

/// Appends an RFC 4180 formula-safe CSV cell directly into `out` (avoiding per-cell heap churn).
pub fn push_csv_safe_cell(out: &mut String, input: &str) {
    let cleaned = strip_unsafe_display_chars(input);
    let trimmed_start = cleaned.trim_start_matches(char::is_whitespace);
    let needs_prefix = trimmed_start.starts_with(['=', '+', '-', '@', '\t', '\r', '\n', '|'])
        || cleaned.starts_with(['\t', '\r', '\n']);
    out.push('"');
    if needs_prefix {
        out.push('\'');
    }
    for ch in cleaned.chars() {
        if ch == '"' {
            out.push_str("\"\"");
        } else {
            out.push(ch);
        }
    }
    out.push('"');
}

/// Formats an RFC 4180 CSV cell and neutralizes spreadsheet formulas (even after leading whitespace).
#[must_use]
pub fn csv_safe_cell(input: &str) -> String {
    let mut out = String::with_capacity(input.len().saturating_add(4));
    push_csv_safe_cell(&mut out, input);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_ansi_csi_osc_dcs_and_bidi_chars() {
        let dirty = "ok\u{001B}[31mALERT\u{001B}[0m\u{001B}]0;title\u{0007}\u{001B}Pseq\u{001B}\\\u{001B}c\u{202E}\u{E0041}txt\nnext";
        assert_eq!(strip_unsafe_display_chars(dirty), "okALERTtxt next");
    }

    #[test]
    fn redacts_secrets_in_json_urls_parens_and_headers() {
        let gh_pat = ["ghp_", "SyntheticToken1234567890"].concat();
        let gh_json = format!(r#"{{"token":"{gh_pat}"}}"#);
        let gh_usr = ["ghu_", "1234567890abcdef12"].concat();
        let gh_err = format!("err ({gh_usr})");
        let slack_tok = ["xoxs-", "123456789012-abcdef"].concat();
        let priv_key = ["-----BEGIN ENCRYPTED ", "PRIVATE KEY-----secretdata"].concat();
        let samples = [
            (gh_json.as_str(), gh_pat.as_str()),
            (
                "https://example.invalid/?api_key=TopSecretValue999",
                "TopSecretValue999",
            ),
            (gh_err.as_str(), gh_usr.as_str()),
            (
                "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.abcdefghij.klmnopqrst",
                "abcdefghij",
            ),
            (slack_tok.as_str(), slack_tok.as_str()),
            ("password=short", "short"),
            (priv_key.as_str(), "secretdata"),
        ];
        for (raw, leak) in samples {
            let redacted = redact_secrets_inline(raw);
            assert!(!redacted.contains(leak), "fuite dans : {redacted}");
        }
        assert_eq!(redact_secrets_inline("dev-local"), "dev-local");
        assert_eq!(
            redact_secrets_inline("disk-cleanup-service-enabled"),
            "disk-cleanup-service-enabled"
        );
    }

    #[test]
    fn csv_neutralizes_formulas_with_unicode_whitespace() {
        assert_eq!(
            csv_safe_cell("=CMD|' /C calc'!A0"),
            "\"'=CMD|' /C calc'!A0\""
        );
        assert_eq!(csv_safe_cell("   =1+1"), "\"'   =1+1\"");
        assert_eq!(csv_safe_cell("\u{00A0}+sum(A1)"), "\"'\u{00A0}+sum(A1)\"");
        assert_eq!(csv_safe_cell("|calc"), "\"'|calc\"");
        assert_eq!(csv_safe_cell("hello \"world\""), "\"hello \"\"world\"\"\"");
    }

    #[test]
    fn redacts_json_escaped_kv_pairs() {
        let key = ["pass", "word"].concat();
        let val = ["Json", "Escaped", "Secret", "999"].concat();
        let trailing = format!(r#"{{\"{key}\":\"prefix\\\\\",\"next\":\"ok\"}}"#);
        let cases = [
            format!(r#"{{\"{key}\":\"{val}\"}}"#),
            format!(r#"{{\"{key}\": \"{val} extra\"}}"#),
            format!(r#"{{\"{key}\":\"prefix\\\"{val}\"}}"#),
            trailing.clone(),
        ];
        for raw in &cases {
            let out = redact_secrets_inline(raw);
            assert!(!out.contains(&val), "inline leak in: {out}");
            assert!(!out.contains("prefix"), "prefix leak in: {out}");
            let out_log = sanitize_log_field(raw, 256);
            assert!(!out_log.contains(&val), "log leak in: {out_log}");
        }
        assert!(
            redact_secrets_inline(&trailing).contains(r#"\"next\":\"ok\""#),
            "trailing JSON field must remain intact"
        );
    }

    #[test]
    fn redacts_unclosed_quoted_kv_values() {
        let key = ["pass", "word"].concat();
        let val = ["Unclosed", "Secret", "123456"].concat();
        let cases = [
            format!("{key}=\"{val}"),
            format!("{key}='{val}"),
            format!("{key}=\"prefix\\\"{val}"),
            format!("{key}=\"{val}\\"),
            format!("{key}='{val}\\"),
        ];
        for raw in &cases {
            let out = redact_secrets_inline(raw);
            assert!(!out.contains(&val), "inline leak in: {out}");
            let out_log = sanitize_log_field(raw, 256);
            assert!(!out_log.contains(&val), "log leak in: {out_log}");
        }
        let closed = format!("{key}=\"{val}\" next=ok");
        assert!(
            redact_secrets_inline(&closed).ends_with(" next=ok"),
            "closed quoted value must not consume trailing field"
        );
    }

    #[test]
    fn redacts_multiline_quoted_kv_values() {
        let key = ["pass", "word"].concat();
        let part2 = ["Multi", "Line", "Secret", "222"].concat();
        let cases = [
            format!("{key}=\"part1\n{part2}\""),
            format!("{key}=\"part1\r{part2}\""),
            format!("{key}=\"part1\r\n{part2}\""),
            format!("{key}=\"part1\\\n{part2}\""),
            format!("{key}='part1\n{part2}'"),
            format!("{key}='part1\r{part2}'"),
            format!("{key}=\"part1\n{part2}"),
            format!("{{\\\"{key}\\\":\\\"part1\n{part2}\\\"}}"),
            format!("{{\\\"{key}\\\":\\\"part1\r{part2}\\\"}}"),
        ];
        for raw in &cases {
            let out = redact_secrets_inline(raw);
            assert!(!out.contains(&part2), "inline leak in: {out}");
            assert!(!out.contains("part1"), "prefix leak in: {out}");
        }
        let closed = format!("{key}=\"part1\n{part2}\"\nnext=ok");
        assert!(
            redact_secrets_inline(&closed).ends_with("\nnext=ok"),
            "closed multiline quoted value must not consume following line"
        );
    }
}
