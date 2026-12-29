use crate::common::TestResult;
use malo_core::vault::{
    format_command_preview, validate_vault_exec_binary_name, validate_vault_exec_command,
    validate_vault_exec_with_resolved_binary,
};

fn argv(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| (*s).to_owned()).collect()
}

/// HARDENING-ID: shard_045-H01 | RISK: Injection | TARGET: crates/malo-core/src/vault.rs:820 normalize_binary_basename
#[test]
fn rejects_empty_normalized_binary_basename() {
    for raw in ["/", "///", r"C:\", ".", "...", ".exe", ".com", "foo:"] {
        assert!(
            validate_vault_exec_binary_name(raw).is_err(),
            "empty normalized basename must be rejected for: {raw:?}"
        );
    }
    assert!(
        validate_vault_exec_command(&argv(&["/"])).is_err(),
        "command with empty basename '/' must be rejected"
    );
}

/// HARDENING-ID: shard_045-H02 | RISK: Injection | TARGET: crates/malo-core/src/vault.rs:828 normalize_binary_basename
#[test]
fn normalizes_interleaved_trailing_dots_and_spaces() {
    for raw in ["env. .", "bash. .", "sh. ."] {
        assert!(
            validate_vault_exec_binary_name(raw).is_err(),
            "trailing dot/space obfuscated binary must be rejected: {raw:?}"
        );
    }
    assert!(validate_vault_exec_command(&argv(&["bash. .", "-c", "id"])).is_err());
}

/// HARDENING-ID: shard_045-H03 | RISK: Injection | TARGET: crates/malo-core/src/vault.rs:834 normalize_binary_basename
#[test]
fn strips_ansi_and_bidi_chars_from_binary_validation_errors() -> TestResult {
    let raw_script = "evil\u{001B}[31m\u{202E}.bat";
    let raw_loader = "ld-linux\u{001B}[31m\u{202E}";
    let raw_compiler = "\u{001B}[31m\u{202E}-gcc";

    for raw in [raw_script, raw_loader, raw_compiler] {
        let err = validate_vault_exec_binary_name(raw)
            .err()
            .ok_or_else(|| format!("expected rejection for malicious binary name: {raw:?}"))?;
        let msg = err.to_string();
        assert!(!msg.contains('\u{001B}'), "raw ANSI ESC leaked: {msg:?}");
        assert!(!msg.contains('\u{202E}'), "raw bidi RLO leaked: {msg:?}");
    }

    let resolved = format!("/tmp/{raw_script}");
    let err = validate_vault_exec_with_resolved_binary(&argv(&["app"]), Some(&resolved))
        .err()
        .ok_or("expected rejection for malicious resolved_binary")?;
    let msg = err.to_string();
    assert!(!msg.contains('\u{001B}'), "raw ANSI ESC leaked: {msg:?}");
    assert!(!msg.contains('\u{202E}'), "raw bidi RLO leaked: {msg:?}");
    Ok(())
}

/// HARDENING-ID: shard_045-H04 | RISK: Injection | TARGET: crates/malo-core/src/vault.rs:941 format_command_preview
#[test]
fn format_command_preview_strips_ansi_bidi_and_line_breaks() {
    let preview = format_command_preview(&argv(&["tool", "a\u{001B}[31m\u{202E}\nb\rc"]));
    assert!(
        !preview.contains('\u{001B}'),
        "raw ANSI ESC leaked in preview: {preview:?}"
    );
    assert!(
        !preview.contains('\u{202E}'),
        "raw bidi RLO leaked in preview: {preview:?}"
    );
    assert!(
        !preview.contains('\n') && !preview.contains('\r'),
        "raw line break leaked in preview: {preview:?}"
    );
}

/// HARDENING-ID: shard_045-H05 | RISK: Injection | TARGET: crates/malo-core/src/vault.rs:967 validate_interpreter_args
#[test]
fn blocks_python_inline_flags_after_value_taking_options() {
    let bypasses: &[&[&str]] = &[
        &["python3", "-W", "ignore", "-c", "print(1)"],
        &["python3", "-X", "dev", "-c", "print(1)"],
        &["python3", "-W", "ignore", "-m", "http.server"],
        &["python3", "-W", "ignore", "-i", "app.py"],
        &["python3", "-W", "ignore", "-"],
        &[
            "python3",
            "--check-hash-based-pycs",
            "default",
            "-c",
            "print(1)",
        ],
    ];
    for cmd in bypasses {
        assert!(
            validate_vault_exec_command(&argv(cmd)).is_err(),
            "Python value-taking flag bypassed inline-code guard: {cmd:?}"
        );
    }
}

/// HARDENING-ID: shard_045-H06 | RISK: Injection | TARGET: crates/malo-core/src/vault.rs:992 validate_interpreter_args
#[test]
fn blocks_php_inline_flags_after_value_taking_options() {
    let bypasses: &[&[&str]] = &[
        &["php", "-t", "/tmp", "-r", "echo 1;"],
        &["php8.3", "-z", "/tmp/ext.so", "-r", "echo 1;"],
    ];
    for cmd in bypasses {
        assert!(
            validate_vault_exec_command(&argv(cmd)).is_err(),
            "PHP value-taking flag bypassed inline-code guard: {cmd:?}"
        );
    }
}

/// HARDENING-ID: shard_045-H07 | RISK: Injection | TARGET: crates/malo-core/src/vault.rs:1030 validate_js_runtime_args
#[test]
fn blocks_node_inline_and_preload_flags_after_value_taking_options() {
    let bypasses: &[&[&str]] = &[
        &["node", "-C", "development", "-e", "console.log(1)"],
        &[
            "node",
            "--conditions",
            "development",
            "--require",
            "./hook.js",
            "app.js",
        ],
        &["node", "--input-type", "module", "-e", "console.log(1)"],
    ];
    for cmd in bypasses {
        assert!(
            validate_vault_exec_command(&argv(cmd)).is_err(),
            "Node value-taking flag bypassed inline/preload guard: {cmd:?}"
        );
    }
}

/// HARDENING-ID: shard_045-H08 | RISK: Injection | TARGET: crates/malo-core/src/vault.rs:1077 validate_git_args
#[test]
fn blocks_git_global_overrides_after_namespace_option() {
    let bypasses: &[&[&str]] = &[
        &["git", "--namespace", "ns", "-c", "core.sshCommand=id", "status"],
        &["git", "--namespace", "ns", "--git-dir=/tmp/evil", "status"],
        &["git", "--namespace", "ns", "-C", "/tmp/evil", "status"],
    ];
    for cmd in bypasses {
        assert!(
            validate_vault_exec_command(&argv(cmd)).is_err(),
            "git --namespace bypassed global exec-override guard: {cmd:?}"
        );
    }
}
