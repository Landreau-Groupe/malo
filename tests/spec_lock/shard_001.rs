use std::process::{Command, Output};

use crate::common::{TestResult, malo_bin, path_str, run_malo, stderr_str, stdout_str};

fn run_raw(args: &[&str]) -> std::io::Result<Output> {
    Command::new(malo_bin()).args(args).output()
}

fn assert_rc(out: &Output, expected: i32, ctx: &str) {
    assert_eq!(
        out.status.code(),
        Some(expected),
        "{ctx}: expected rc={expected}, got {:?}\nstdout: {}\nstderr: {}",
        out.status.code(),
        stdout_str(out),
        stderr_str(out)
    );
}

#[test]
fn root_help_exposes_agent_guide_and_hides_internal_askpass() -> TestResult {
    let out = run_raw(&["--help"])?;
    assert_rc(&out, 0, "malo --help");
    let text = stdout_str(&out);

    for snippet in [
        "malo ssh host list",
        "malo vault list",
        "malo status",
        "malo guard test-rule",
        "malo sudo exec",
        "Codes retour :",
        "Règle anti-nuisance :",
        "--portable",
        "--config",
        "init",
        "check",
        "ssh",
        "vault",
        "sudo",
        "guard",
        "audit",
        "status",
        "level",
        "doctor",
        "gui",
        "popup",
    ] {
        assert!(
            text.contains(snippet),
            "malo --help missing expected snippet {snippet:?}:\n{text}"
        );
    }
    assert!(
        !text.contains("__internal-ssh-askpass"),
        "hidden internal subcommand leaked into malo --help:\n{text}"
    );
    Ok(())
}

#[test]
fn version_flag_outputs_binary_name() -> TestResult {
    let out = run_raw(&["--version"])?;
    assert_rc(&out, 0, "malo --version");
    let text = stdout_str(&out);
    assert!(
        text.starts_with("malo "),
        "unexpected --version output: {text:?}"
    );
    Ok(())
}

#[test]
fn global_portable_and_config_conflict() -> TestResult {
    let dir = tempfile::tempdir()?;
    let cfg = dir.path().join("malo.toml");
    let cfg_s = path_str(&cfg)?;

    let before = run_raw(&["--portable", "--config", cfg_s, "status"])?;
    assert_rc(&before, 2, "--portable --config before subcommand");

    let after = run_raw(&["status", "--portable", "--config", cfg_s])?;
    assert_rc(&after, 2, "--portable --config after subcommand");
    Ok(())
}

#[test]
fn internal_ssh_askpass_is_reachable_by_exact_name() -> TestResult {
    let out = run_raw(&["__internal-ssh-askpass", "--help"])?;
    assert_rc(&out, 0, "malo __internal-ssh-askpass --help");
    let text = stdout_str(&out);
    assert!(
        text.contains("__internal-ssh-askpass"),
        "expected hidden subcommand name in its own --help:\n{text}"
    );
    Ok(())
}

#[test]
fn popup_flags_are_mutually_exclusive() -> TestResult {
    let flags = [
        "--stdio-approval",
        "--stdio-approval-notify",
        "--stdio-secret-prompt",
        "--stdio-ssh-host-prompt",
        "--demo-secret",
        "--demo-ssh-host",
    ];

    let help = run_raw(&["popup", "--help"])?;
    assert_rc(&help, 0, "malo popup --help");
    let help_text = stdout_str(&help);
    for flag in flags {
        assert!(
            help_text.contains(flag),
            "malo popup --help missing flag {flag}:\n{help_text}"
        );
    }

    for (i, a) in flags.iter().enumerate() {
        for b in &flags[i + 1..] {
            let out = run_raw(&["popup", a, b])?;
            assert_rc(&out, 2, &format!("malo popup {a} {b}"));
        }
    }
    Ok(())
}

#[test]
fn ssh_host_add_edit_and_ping_flag_conflicts() -> TestResult {
    let cases: &[&[&str]] = &[
        &["ssh", "host", "add", "--alias", "a", "--env", "dev", "--target", "u@h", "--user", "u"],
        &["ssh", "host", "add", "--alias", "a", "--env", "dev", "--target", "u@h", "--host", "h"],
        &["ssh", "host", "add", "--alias", "a", "--env", "dev", "--target", "u@h", "--port", "22"],
        &[
            "ssh",
            "host",
            "add",
            "--alias",
            "a",
            "--env",
            "dev",
            "--host",
            "h",
            "--password-secret",
            "s",
            "--password-stdin",
        ],
        &["ssh", "host", "edit", "a", "--jump", "j", "--clear-jump"],
        &["ssh", "host", "edit", "a", "--identity", "i", "--clear-identity"],
        &[
            "ssh",
            "host",
            "edit",
            "a",
            "--password-secret",
            "s",
            "--clear-password-secret",
        ],
        &[
            "ssh",
            "host",
            "edit",
            "a",
            "--password-secret",
            "s",
            "--password-stdin",
        ],
        &[
            "ssh",
            "host",
            "edit",
            "a",
            "--clear-password-secret",
            "--password-stdin",
        ],
        &["ssh", "ping", "--host", "a", "--tag", "dev"],
    ];

    for args in cases {
        let out = run_raw(args)?;
        assert_rc(&out, 2, &format!("malo {}", args.join(" ")));
    }
    Ok(())
}

#[test]
fn ssh_aliases_and_defaults_in_help() -> TestResult {
    let host_help = run_raw(&["ssh", "host", "--help"])?;
    assert_rc(&host_help, 0, "malo ssh host --help");
    let host_text = stdout_str(&host_help);
    for token in [
        "add", "list", "ls", "show", "edit", "remove", "rm", "request", "import", "export",
    ] {
        assert!(
            host_text.contains(token),
            "malo ssh host --help missing {token:?}:\n{host_text}"
        );
    }

    let grants_help = run_raw(&["ssh", "grants", "--help"])?;
    assert_rc(&grants_help, 0, "malo ssh grants --help");
    let grants_text = stdout_str(&grants_help);
    for token in ["list", "revoke", "clear-session"] {
        assert!(
            grants_text.contains(token),
            "malo ssh grants --help missing {token:?}:\n{grants_text}"
        );
    }

    let log_help = run_raw(&["ssh", "log", "--help"])?;
    assert_rc(&log_help, 0, "malo ssh log --help");
    let log_text = stdout_str(&log_help);
    for token in ["-n", "--lines", "30"] {
        assert!(
            log_text.contains(token),
            "malo ssh log --help missing {token:?}:\n{log_text}"
        );
    }

    let tail_help = run_raw(&["audit", "tail", "--help"])?;
    assert_rc(&tail_help, 0, "malo audit tail --help");
    let tail_text = stdout_str(&tail_help);
    for token in ["-n", "--lines", "50"] {
        assert!(
            tail_text.contains(token),
            "malo audit tail --help missing {token:?}:\n{tail_text}"
        );
    }
    Ok(())
}

#[test]
fn level_parser_enforces_range_1_to_3_and_os_enum() -> TestResult {
    for bad in ["0", "4", "255", "-1", "abc"] {
        let preview = run_raw(&["level", "preview", bad])?;
        assert_rc(&preview, 2, &format!("malo level preview {bad}"));

        let set = run_raw(&["level", "set", bad])?;
        assert_rc(&set, 2, &format!("malo level set {bad}"));
    }

    let bad_os = run_raw(&["level", "script", "--os", "solaris"])?;
    assert_rc(&bad_os, 2, "malo level script --os solaris");

    let script_help = run_raw(&["level", "script", "--help"])?;
    assert_rc(&script_help, 0, "malo level script --help");
    let text = stdout_str(&script_help);
    for os in ["linux", "macos", "windows"] {
        assert!(
            text.contains(os),
            "malo level script --help missing {os:?}:\n{text}"
        );
    }
    Ok(())
}

#[test]
fn value_enums_reject_invalid_values_and_list_contract() -> TestResult {
    let invalid_cases: &[&[&str]] = &[
        &["init", "--profile", "invalid"],
        &["check", "--format", "xml"],
        &["audit", "export", "--format", "yaml"],
        &["guard", "test-rule", "/tmp/x", "delete"],
        &["vault", "request", "--name", "k", "--kind", "cert"],
        &["ssh", "host", "add", "--alias", "a", "--env", "qa", "--target", "u@h"],
        &["ssh", "exec", "--host", "a", "--mock-decision", "maybe", "--", "uptime"],
    ];
    for args in invalid_cases {
        let out = run_raw(args)?;
        assert_rc(&out, 2, &format!("malo {}", args.join(" ")));
    }

    let help_checks: &[(&[&str], &[&str])] = &[
        (&["init", "--help"], &["standard", "strict", "--targets", "--install-hook", "--dry-run"]),
        (&["check", "--help"], &["text", "json", "sarif", "--staged"]),
        (&["audit", "export", "--help"], &["json", "csv", "--output"]),
        (&["guard", "test-rule", "--help"], &["read", "write"]),
        (&["vault", "request", "--help"], &["api-key", "token", "password", "generic"]),
        (&["ssh", "host", "add", "--help"], &["dev", "staging", "prod"]),
    ];
    for (args, expected) in help_checks {
        let out = run_raw(args)?;
        assert_rc(&out, 0, &format!("malo {}", args.join(" ")));
        let text = stdout_str(&out);
        for token in *expected {
            assert!(
                text.contains(token),
                "malo {} missing {token:?}:\n{text}",
                args.join(" ")
            );
        }
    }
    Ok(())
}

#[test]
fn exec_and_guard_request_required_argument_contracts() -> TestResult {
    let invalid_cases: &[&[&str]] = &[
        &["sudo", "exec", "-m", "t", "-n", "id"],
        &["sudo", "exec", "-m", "t", "-n", "--"],
        &["ssh", "exec", "--host", "a", "-m", "t", "-n", "--"],
        &["vault", "exec", "--secret", "s", "-m", "t", "-n", "--"],
        &["vault", "exec", "-m", "t", "-n", "--", "env"],
        &["guard", "request", "/tmp/file"],
    ];
    for args in invalid_cases {
        let out = run_raw(args)?;
        assert_rc(&out, 2, &format!("malo {}", args.join(" ")));
    }
    Ok(())
}

#[test]
fn ssh_host_request_mock_decision_and_missing_reason_contract() -> TestResult {
    let dir = tempfile::tempdir()?;
    let cfg = dir.path().join("malo.toml");

    let allow = run_malo(
        &cfg,
        &["ssh", "host", "request", "--alias", "demo-dev", "--mock-decision", "allow"],
    )?;
    assert_rc(&allow, 0, "ssh host request --mock-decision allow");
    assert!(
        stdout_str(&allow).contains("Simulation (--mock-decision allow)"),
        "unexpected stdout: {}",
        stdout_str(&allow)
    );
    assert!(
        !cfg.exists(),
        "mock-decision allow must not persist config file"
    );

    let deny = run_malo(
        &cfg,
        &["ssh", "host", "request", "--alias", "demo-dev", "--mock-decision", "deny"],
    )?;
    assert_rc(&deny, 3, "ssh host request --mock-decision deny");
    assert!(
        stderr_str(&deny).contains("[DIRECTIVE AGENT IA]"),
        "expected agent directive on stderr: {}",
        stderr_str(&deny)
    );

    let no_reason = run_malo(&cfg, &["ssh", "host", "request", "--alias", "demo-dev"])?;
    assert_rc(&no_reason, 1, "ssh host request without -m in non-interactive mode");
    assert!(
        stderr_str(&no_reason).contains("BLOQUÉ"),
        "expected BLOQUÉ on stderr: {}",
        stderr_str(&no_reason)
    );
    Ok(())
}

#[test]
fn guard_legacy_allow_ttl_flag_remains_accepted() -> TestResult {
    let dir = tempfile::tempdir()?;
    let cfg = dir.path().join("malo.toml");
    let protected_sub = dir.path().join("protected_sub");
    std::fs::create_dir(&protected_sub)?;
    let protected_sub_s = path_str(&protected_sub)?;

    let add_file = run_malo(
        &cfg,
        &["guard", "add-file", "**/legacy.env", "--allow-ttl", "--label", "legacy"],
    )?;
    assert_rc(&add_file, 0, "guard add-file --allow-ttl");
    assert!(
        stdout_str(&add_file).contains("Règle glob ajoutée : **/legacy.env"),
        "unexpected stdout: {}",
        stdout_str(&add_file)
    );

    let add_dir = run_malo(
        &cfg,
        &["guard", "add-dir", protected_sub_s, "--allow-ttl"],
    )?;
    assert_rc(&add_dir, 0, "guard add-dir --allow-ttl");
    assert!(
        stdout_str(&add_dir).contains("Règle dossier ajoutée"),
        "unexpected stdout: {}",
        stdout_str(&add_dir)
    );
    Ok(())
}

#[test]
fn ssh_host_add_structured_and_target_forms_and_aliases() -> TestResult {
    let dir = tempfile::tempdir()?;
    let cfg = dir.path().join("malo.toml");

    let add1 = run_malo(
        &cfg,
        &["ssh", "host", "add", "--alias", "h1", "--env", "dev", "--target", "alice@10.0.0.1:2222"],
    )?;
    assert_rc(&add1, 0, "ssh host add --target");

    let add2 = run_malo(
        &cfg,
        &[
            "ssh",
            "host",
            "add",
            "--alias",
            "h2",
            "--env",
            "staging",
            "--user",
            "bob",
            "--host",
            "10.0.0.2",
            "--port",
            "2202",
            "-t",
            "web,eu",
            "-d",
            "app",
        ],
    )?;
    assert_rc(&add2, 0, "ssh host add structured flags");

    let ls = run_malo(&cfg, &["ssh", "host", "ls"])?;
    assert_rc(&ls, 0, "ssh host ls alias");
    let ls_text = stdout_str(&ls);
    for token in ["h1", "alice@10.0.0.1:2222", "h2", "bob@10.0.0.2:2202", "web,eu", "app"] {
        assert!(
            ls_text.contains(token),
            "ssh host ls missing {token:?}:\n{ls_text}"
        );
    }

    let rm = run_malo(&cfg, &["ssh", "host", "rm", "h1"])?;
    assert_rc(&rm, 0, "ssh host rm alias");
    Ok(())
}
