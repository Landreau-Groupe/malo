use std::borrow::Cow;

use malo_core::MaloError;
use malo_core::ssh::RiskLevel;
use malo_core::vault::{
    MAX_EXEC_ARG_BYTES, MAX_EXEC_ARGV_LEN, classify_vault_exec_risk,
    classify_vault_exec_risk_with_resolved, scrub_secrets_from_bytes, validate_vault_exec_command,
    validate_vault_exec_with_resolved_binary,
};

fn argv(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| (*s).to_owned()).collect()
}

#[test]
fn container_args_block_dangerous_subcommands_and_flags_and_allow_reads() {
    let blocked_docker: &[&[&str]] = &[
        &["docker", "run", "alpine"],
        &["docker", "RUN", "alpine"],
        &["docker", "exec", "c", "id"],
        &["docker", "Exec", "c", "id"],
        &["docker", "create", "alpine"],
        &["docker", "build", "."],
        &["docker", "buildx", "build", "."],
        &["docker", "compose", "up"],
        &["docker", "unshare", "id"],
        &["docker", "cp", "a", "b"],
        &["docker", "export", "c"],
        &["docker", "save", "img"],
        &["docker", "load"],
        &["docker", "commit", "c"],
        &["docker", "attach", "c"],
        &["docker", "debug", "c"],
        &["docker", "-v"],
        &["docker", "-V"],
        &["docker", "--volume", "/a:/b"],
        &["docker", "--volume=/a:/b"],
        &["docker", "--mount", "type=bind"],
        &["docker", "--mount=type=bind"],
        &["docker", "-e", "TOK"],
        &["docker", "-E", "TOK"],
        &["docker", "--env", "TOK=1"],
        &["docker", "--env=TOK=1"],
        &["docker", "--env-file", "f"],
        &["docker", "--env-file=f"],
        &["docker", "--privileged"],
        &["docker", "--entrypoint", "/bin/sh"],
        &["docker", "--entrypoint=/bin/sh"],
        &["docker", "ps", "-qv"],
        &["docker", "ps", "-de"],
        &["docker", "ps", "-ve"],
    ];
    for cmd in blocked_docker {
        let res = validate_vault_exec_command(&argv(cmd));
        assert!(
            matches!(res, Err(MaloError::Vault(_))),
            "expected Vault error for {cmd:?}, got {res:?}"
        );
    }

    let container_bins = [
        "docker",
        "podman",
        "docker-compose",
        "podman-compose",
        "nerdctl",
        "ctr",
        "crictl",
    ];
    for bin in container_bins {
        assert!(validate_vault_exec_command(&argv(&[bin, "run", "alpine"])).is_err());
        assert!(validate_vault_exec_command(&argv(&[bin, "-e", "TOK"])).is_err());
        assert!(validate_vault_exec_command(&argv(&[bin, "--volume=/a:/b"])).is_err());
        assert!(validate_vault_exec_command(&argv(&[bin, "-qv"])).is_err());
        assert!(
            validate_vault_exec_command(&argv(&[bin, "ps"])).is_ok(),
            "expected {bin} ps to be allowed"
        );
    }

    assert!(validate_vault_exec_command(&argv(&["docker", "images"])).is_ok());
    assert!(validate_vault_exec_command(&argv(&["podman", "info"])).is_ok());
    assert!(
        validate_vault_exec_command(&argv(&["docker", "ps", "--format", "{{.Names}}"])).is_ok()
    );
}

#[test]
fn validate_vault_exec_boundaries_ascii_and_symlink_resolution() {
    assert!(matches!(
        validate_vault_exec_command(&[]),
        Err(MaloError::Vault(_))
    ));

    let max_args: Vec<String> = std::iter::repeat_n("a".to_owned(), MAX_EXEC_ARGV_LEN).collect();
    assert!(validate_vault_exec_command(&max_args).is_ok());

    let too_many_args: Vec<String> =
        std::iter::repeat_n("a".to_owned(), MAX_EXEC_ARGV_LEN + 1).collect();
    assert!(matches!(
        validate_vault_exec_command(&too_many_args),
        Err(MaloError::Vault(_))
    ));

    let exact_preview_1000 = vec!["a".to_owned(), "x".repeat(MAX_EXEC_ARG_BYTES - 2)];
    assert!(validate_vault_exec_command(&exact_preview_1000).is_ok());

    let preview_1001 = vec!["a".to_owned(), "x".repeat(MAX_EXEC_ARG_BYTES - 1)];
    assert!(validate_vault_exec_command(&preview_1001).is_err());

    let arg_1001 = vec!["x".repeat(MAX_EXEC_ARG_BYTES + 1)];
    assert!(validate_vault_exec_command(&arg_1001).is_err());

    // Raw arg lengths sum to 998, but preview quoting adds 2 quotes + 1 space = 1001 bytes.
    let quoted_overflow = vec!["a".to_owned(), " ".repeat(997)];
    assert!(validate_vault_exec_command(&quoted_overflow).is_err());

    for bad_arg in [
        "",
        "a\nb",
        "a\rb",
        "a\tb",
        "a\0b",
        "a\u{001b}[31mb",
        "caf\u{00e9}",
        "\u{202e}txt",
    ] {
        assert!(
            validate_vault_exec_command(&argv(&["mytool", bad_arg])).is_err(),
            "expected bad arg {bad_arg:?} to be rejected"
        );
    }

    for suspect in [
        "/PROC/self/environ",
        "-EncodedCommand",
        "prefixencodedcommandsuffix",
    ] {
        assert!(
            validate_vault_exec_command(&argv(&["mytool", suspect])).is_err(),
            "expected suspect arg {suspect:?} to be rejected"
        );
    }

    let py_inline = argv(&["monoutil", "-c", "print(1)"]);
    assert!(validate_vault_exec_command(&py_inline).is_ok());
    assert!(
        validate_vault_exec_with_resolved_binary(&py_inline, Some("/usr/bin/python3")).is_err()
    );

    assert!(
        validate_vault_exec_with_resolved_binary(
            &argv(&["monoutil", "config", "--list"]),
            Some("/usr/bin/git")
        )
        .is_err()
    );
    assert!(
        validate_vault_exec_with_resolved_binary(
            &argv(&["monoutil", "-o", "/tmp/out", "https://example.invalid"]),
            Some("/usr/bin/curl")
        )
        .is_err()
    );
    assert!(
        validate_vault_exec_with_resolved_binary(
            &argv(&["monoutil", "auth", "token"]),
            Some("/usr/bin/gh")
        )
        .is_err()
    );
    assert!(
        validate_vault_exec_with_resolved_binary(
            &argv(&["monoutil", "run", "alpine"]),
            Some("/usr/bin/docker")
        )
        .is_err()
    );
    assert!(
        validate_vault_exec_with_resolved_binary(
            &argv(&["monoutil", "arg"]),
            Some("/usr/bin/env")
        )
        .is_err()
    );
    assert!(validate_vault_exec_with_resolved_binary(&argv(&["monoutil", "arg"]), Some("")).is_err());
    assert!(
        validate_vault_exec_with_resolved_binary(&argv(&["monoutil", "arg"]), Some("   ")).is_err()
    );
    assert!(
        validate_vault_exec_with_resolved_binary(&argv(&["monoutil", "arg"]), Some("-flag"))
            .is_err()
    );

    assert!(
        validate_vault_exec_with_resolved_binary(
            &argv(&["monoutil", "status"]),
            Some("/usr/bin/git")
        )
        .is_ok()
    );
    assert!(
        validate_vault_exec_with_resolved_binary(
            &argv(&["monoutil", "ps"]),
            Some("/usr/bin/docker")
        )
        .is_ok()
    );
}

#[test]
fn classify_vault_exec_risk_and_resolved_escalation() {
    assert_eq!(classify_vault_exec_risk(&[]), RiskLevel::Ecriture);
    assert_eq!(
        classify_vault_exec_risk(&argv(&["my-helper", "arg"])),
        RiskLevel::Ecriture
    );

    for bin in [
        "curl",
        "wget",
        "git",
        "gh",
        "docker",
        "podman",
        "nerdctl",
        "kubectl",
        "terraform",
        "ansible",
        "psql",
        "mysql",
        "python3.12",
        "node20",
        "deno",
        "bun",
        "php8.3",
        "curl.exe",
    ] {
        assert_eq!(
            classify_vault_exec_risk(&argv(&[bin, "arg"])),
            RiskLevel::Dangereux,
            "expected {bin} to be Dangereux"
        );
    }

    let helper = argv(&["my-helper", "arg"]);
    assert_eq!(
        classify_vault_exec_risk_with_resolved(&helper, Some("/usr/bin/python3.12")),
        RiskLevel::Dangereux
    );
    assert_eq!(
        classify_vault_exec_risk_with_resolved(&helper, Some("/usr/bin/psql")),
        RiskLevel::Dangereux
    );
    assert_eq!(
        classify_vault_exec_risk_with_resolved(&helper, Some("/usr/bin/curl")),
        RiskLevel::Dangereux
    );

    // Benign resolved binary never downgrades a high-risk argv[0].
    assert_eq!(
        classify_vault_exec_risk_with_resolved(
            &argv(&["curl", "https://example.invalid"]),
            Some("/usr/local/bin/helper")
        ),
        RiskLevel::Dangereux
    );
}

#[test]
fn scrub_secrets_fast_paths_short_secrets_and_encodings() {
    let (out, names) = scrub_secrets_from_bytes(b"", &[("api", "secret123")]);
    assert!(matches!(out, Cow::Borrowed(_)));
    assert!(names.is_empty());

    let (out, names) = scrub_secrets_from_bytes(b"hello world", &[]);
    assert!(matches!(out, Cow::Borrowed(_)));
    assert!(names.is_empty());

    let (out, names) = scrub_secrets_from_bytes(b"hello world", &[("empty", "")]);
    assert!(matches!(out, Cow::Borrowed(_)));
    assert!(names.is_empty());

    let (out, names) = scrub_secrets_from_bytes(b"clean output", &[("api", "secret123")]);
    assert!(matches!(out, Cow::Borrowed(_)));
    assert!(names.is_empty());

    // Secrets shorter than 4 bytes are scrubbed raw, without generated encodings.
    let (out, names) = scrub_secrets_from_bytes(b"raw=xyz b64=eHl6", &[("short", "xyz")]);
    assert_eq!(String::from_utf8_lossy(&out), "raw=[MALO-SECRET-MASQUÉ:short] b64=eHl6");
    assert_eq!(names, vec!["short".to_owned()]);

    // Base64 padded, unpadded, and URL-safe unpadded variants.
    let b64_secret = "a>>??";
    let b64_leak = "pad=YT4+Pz8= unpad=YT4+Pz8 url=YT4-Pz8";
    let (out, names) = scrub_secrets_from_bytes(b64_leak.as_bytes(), &[("b64", b64_secret)]);
    let s = String::from_utf8_lossy(&out);
    assert_eq!(names, vec!["b64".to_owned()]);
    for needle in ["YT4+Pz8=", "YT4+Pz8", "YT4-Pz8"] {
        assert!(!s.contains(needle), "leaked {needle} in {s}");
    }

    // Base32 interior upper & lower (8 bytes -> 12 full 5-bit chars).
    let b32_leak = "up=KNSWGVDPNM4T lo=knswgvdpnm4t";
    let (out, names) = scrub_secrets_from_bytes(b32_leak.as_bytes(), &[("b32", "SecTok99")]);
    let s = String::from_utf8_lossy(&out);
    assert_eq!(names, vec!["b32".to_owned()]);
    assert!(!s.contains("KNSWGVDPNM4T"));
    assert!(!s.contains("knswgvdpnm4t"));

    // Phase-shifted Base64 (shift 2) for a 6-byte secret inside b64("u:123456").
    let (out, names) = scrub_secrets_from_bytes(b"dToxMjM0NTY=", &[("s6", "123456")]);
    let s = String::from_utf8_lossy(&out);
    assert_eq!(names, vec!["s6".to_owned()]);
    assert!(!s.contains("xMjM0NT"));
    assert!(s.contains("[MALO-SECRET-MASQUÉ:s6]"));

    // Line-wrapped Base64 across CRLF and LF.
    let wrapped = b"V3JhcHBlZFNl\r\nY3JldFRva2Vu\nNDI=";
    let (out, names) = scrub_secrets_from_bytes(wrapped, &[("wrap", "WrappedSecretToken42")]);
    assert_eq!(String::from_utf8_lossy(&out), "[MALO-SECRET-MASQUÉ:wrap]");
    assert_eq!(names, vec!["wrap".to_owned()]);

    // Percent encoding with `+` spaces and safe `/` variants (upper and lower hex).
    let pct_leak =
        "a=hi%2Fthere+world b=hi%2fthere+world c=hi/there%20world d=hi/there%20world";
    let (out, names) =
        scrub_secrets_from_bytes(pct_leak.as_bytes(), &[("pct", "hi/there world")]);
    let s = String::from_utf8_lossy(&out);
    assert_eq!(names, vec!["pct".to_owned()]);
    for needle in ["hi%2Fthere+world", "hi%2fthere+world", "hi/there%20world"] {
        assert!(!s.contains(needle), "leaked {needle} in {s}");
    }

    // JSON control-character escapes (\b, \f, \u0001, \t, \n, \r).
    let ctrl_secret = "a\u{0008}b\u{000C}c\u{0001}d\te\nf\rg";
    let ctrl_json = r"a\bb\fc\u0001d\te\nf\rg";
    let (out, names) = scrub_secrets_from_bytes(ctrl_json.as_bytes(), &[("ctrl", ctrl_secret)]);
    assert_eq!(String::from_utf8_lossy(&out), "[MALO-SECRET-MASQUÉ:ctrl]");
    assert_eq!(names, vec!["ctrl".to_owned()]);

    // Multi-line LF secret is scrubbed in CRLF form and per-line (>= 8 bytes),
    // while BEGIN/END marker lines are intentionally excluded from standalone matching.
    let ml_secret = "alpha1234\nbeta56789\n-----BEGIN MARKER-----\n-----END MARKER-----";
    let ml_crlf = "alpha1234\r\nbeta56789\r\n-----BEGIN MARKER-----\r\n-----END MARKER-----";
    let (out, names) = scrub_secrets_from_bytes(ml_crlf.as_bytes(), &[("ml", ml_secret)]);
    assert_eq!(String::from_utf8_lossy(&out), "[MALO-SECRET-MASQUÉ:ml]");
    assert_eq!(names, vec!["ml".to_owned()]);

    let (out, names) = scrub_secrets_from_bytes(b"beta56789", &[("ml", ml_secret)]);
    assert_eq!(String::from_utf8_lossy(&out), "[MALO-SECRET-MASQUÉ:ml]");
    assert_eq!(names, vec!["ml".to_owned()]);

    for header in [b"-----BEGIN MARKER-----".as_slice(), b"-----END MARKER-----".as_slice()] {
        let (out, names) = scrub_secrets_from_bytes(header, &[("ml", ml_secret)]);
        assert!(matches!(out, Cow::Borrowed(_)));
        assert!(names.is_empty());
    }
}

#[test]
fn scrub_secrets_priority_no_rescan_binary_utf8_and_order() {
    // Longer superstring secret wins over shorter prefix secret.
    let (out, names) = scrub_secrets_from_bytes(
        b"tok123_extended",
        &[("short", "tok123"), ("long", "tok123_extended")],
    );
    assert_eq!(String::from_utf8_lossy(&out), "[MALO-SECRET-MASQUÉ:long]");
    assert_eq!(names, vec!["long".to_owned()]);

    // Inserted markers are never re-scanned against other secrets.
    let (out, names) = scrub_secrets_from_bytes(
        b"val_one_99",
        &[("alpha_secret", "val_one_99"), ("beta", "alpha_secret")],
    );
    assert_eq!(
        String::from_utf8_lossy(&out),
        "[MALO-SECRET-MASQUÉ:alpha_secret]"
    );
    assert_eq!(names, vec!["alpha_secret".to_owned()]);

    // Arbitrary non-UTF-8 bytes surrounding a secret are preserved verbatim.
    let raw_bin = b"\xff\xfeabc123\x00\x80";
    let (out, names) = scrub_secrets_from_bytes(raw_bin, &[("bin", "abc123")]);
    let mut expected = vec![0xff, 0xfe];
    expected.extend_from_slice("[MALO-SECRET-MASQUÉ:bin]".as_bytes());
    expected.extend_from_slice(&[0x00, 0x80]);
    assert_eq!(out.as_ref(), expected.as_slice());
    assert_eq!(names, vec!["bin".to_owned()]);

    // Multi-byte UTF-8 secret: reversed and hex forms are scrubbed without splitting chars.
    let utf8_leak = "rev=\u{00e9}fac hex=636166c3a9";
    let (out, names) = scrub_secrets_from_bytes(utf8_leak.as_bytes(), &[("u8", "caf\u{00e9}")]);
    assert_eq!(names, vec!["u8".to_owned()]);
    let s = String::from_utf8_lossy(&out);
    assert!(!s.contains("\u{00e9}fac"));
    assert!(!s.contains("636166c3a9"));

    // Returned names follow the input `secrets` slice order and are deduplicated per index.
    let (out, names) = scrub_secrets_from_bytes(
        b"secBBB secAAA secBBB",
        &[("first", "secAAA"), ("second", "secBBB")],
    );
    assert_eq!(
        String::from_utf8_lossy(&out),
        "[MALO-SECRET-MASQUÉ:second] [MALO-SECRET-MASQUÉ:first] [MALO-SECRET-MASQUÉ:second]"
    );
    assert_eq!(names, vec!["first".to_owned(), "second".to_owned()]);
}
