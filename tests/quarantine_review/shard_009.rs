use std::io::Write;
use std::path::Path;
use std::process::{Command, Output, Stdio};

use malo_os::vault_fs::load_vault_strict;

use crate::common::{TestResult, malo_bin, run_malo, run_malo_env, stderr_str, stdout_str};

const HEADLESS_ENV: &[(&str, &str)] = &[
    ("DISPLAY", ""),
    ("WAYLAND_DISPLAY", ""),
    ("XDG_RUNTIME_DIR", ""),
];

fn run_malo_stdin(cfg_path: &Path, args: &[&str], stdin_data: &str) -> std::io::Result<Output> {
    let mut child = Command::new(malo_bin())
        .arg("--config")
        .arg(cfg_path)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(stdin_data.as_bytes())?;
    }
    child.wait_with_output()
}

/// QUARANTINE: crates/malo-cli/src/commands/ssh.rs:672 | Ambiguous prefix (`dev-a` matching `dev-api` and `dev-admin`) returns exit 3 (host-registration prompt) without `--no-prompt`, whereas `--no-prompt`/`--dry-run` return exit 1 (`préfixe SSH 'dev-a' ambigu`). | Should ambiguous prefixes fail immediately with exit 1 instead of offering unknown-host registration?
#[test]
#[ignore = "QUARANTINE_PREPROD: Ambiguous prefix treated as missing host when --no-prompt is omitted"]
fn quarantine_ssh_exec_ambiguous_prefix_opens_host_registration_prompt() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let cfg = tmp.path().join("malo").join("malo.toml");
    for (alias, target) in [("dev-api", "u@api.invalid"), ("dev-admin", "u@adm.invalid")] {
        let out = run_malo(
            &cfg,
            &["ssh", "host", "add", "--alias", alias, "--env", "dev", "--target", target],
        )?;
        assert_eq!(out.status.code(), Some(0), "{}", stderr_str(&out));
    }

    let out = run_malo_env(
        &cfg,
        &["ssh", "exec", "--host", "dev-a", "-m", "check", "--", "uptime"],
        HEADLESS_ENV,
    )?;
    assert_eq!(out.status.code(), Some(1), "stderr={}", stderr_str(&out));
    assert!(stderr_str(&out).contains("ambigu"));
    Ok(())
}

/// QUARANTINE: crates/malo-cli/src/commands/ssh.rs:409 | `ssh host request --mock-decision allow` returns 0 without recording an audit entry, unlike `--mock-decision deny` (`ssh_host_request_mock`), `ssh exec --mock-decision allow` (`ssh_exec_mock`), and `vault request --mock-decision allow` (`vault_request_mock`). | Should `ssh host request --mock-decision allow` also emit an audit entry?
#[test]
#[ignore = "QUARANTINE_PREPROD: Asymmetric audit logging on ssh host request --mock-decision allow"]
fn quarantine_ssh_host_request_mock_allow_skips_audit_log() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let cfg = tmp.path().join("malo").join("malo.toml");
    let out = run_malo(
        &cfg,
        &["ssh", "host", "request", "--alias", "new-mock", "--mock-decision", "allow"],
    )?;
    assert_eq!(out.status.code(), Some(0), "{}", stderr_str(&out));
    let audit_path = tmp.path().join("malo").join("audit.jsonl");
    let audit_txt = std::fs::read_to_string(&audit_path).unwrap_or_default();
    assert!(audit_txt.contains("ssh_host_request_mock"));
    Ok(())
}

/// QUARANTINE: crates/malo-cli/src/commands/ssh.rs:293 | `ssh host remove` removes the host from `malo.toml` while retaining its `password_secret` entry in `vault.enc.json`. | Should `ssh host remove` keep the vault secret (in case shared) or delete unreferenced `ssh-<alias>` entries?
#[test]
#[ignore = "QUARANTINE_PREPROD: Host removal policy for associated vault password_secret"]
fn quarantine_ssh_host_remove_retains_vault_password_secret() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let malo_dir = tmp.path().join("malo");
    let cfg = malo_dir.join("malo.toml");
    let synth_pw = ["rm", "host", "001"].join("-");

    let add = run_malo_stdin(
        &cfg,
        &[
            "ssh",
            "host",
            "add",
            "--alias",
            "temp-pw",
            "--env",
            "dev",
            "--target",
            "u@temp.invalid",
            "--password-stdin",
        ],
        &format!("{synth_pw}\n"),
    )?;
    assert_eq!(add.status.code(), Some(0), "{}", stderr_str(&add));
    let rm = run_malo(&cfg, &["ssh", "host", "remove", "temp-pw"])?;
    assert_eq!(rm.status.code(), Some(0), "{}", stderr_str(&rm));

    let vault = load_vault_strict(&malo_dir.join("vault.enc.json"))?;
    assert!(vault.find("ssh-temp-pw").is_none());
    Ok(())
}

/// QUARANTINE: crates/malo-cli/src/commands/ssh.rs:671 | `ensure_host_registered_if_needed` checks `args.host.starts_with('#')` without trimming, so `--host " #web"` works with `--dry-run`/`--no-prompt` yet fails with `"alias SSH invalide"` without them. | Should `args.host` be trimmed before checking `starts_with('#')`?
#[test]
#[ignore = "QUARANTINE_PREPROD: Leading whitespace inconsistency on #tag selector in ssh exec"]
fn quarantine_ssh_exec_leading_space_hash_selector_blocked_as_invalid_alias() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let cfg = tmp.path().join("malo").join("malo.toml");
    let add = run_malo(
        &cfg,
        &[
            "ssh",
            "host",
            "add",
            "--alias",
            "web-1",
            "--env",
            "dev",
            "--target",
            "u@web1.invalid",
            "--tags",
            "web",
        ],
    )?;
    assert_eq!(add.status.code(), Some(0), "{}", stderr_str(&add));

    let out = run_malo_env(
        &cfg,
        &["ssh", "exec", "--host", " #web", "-m", "check", "--", "uptime"],
        HEADLESS_ENV,
    )?;
    assert_eq!(out.status.code(), Some(3), "stderr={}", stderr_str(&out));
    Ok(())
}

/// QUARANTINE: crates/malo-cli/src/commands/ssh.rs:378 | When `--alias` already exists in `malo.toml`, `ssh host request` returns 0 immediately even with `--mock-decision deny` or empty `-m`. | Should existing-host short-circuit continue to supersede `--mock-decision deny` and missing `--reason`?
#[test]
#[ignore = "QUARANTINE_PREPROD: Precedence of existing-host short-circuit over --mock-decision deny and missing -m"]
fn quarantine_ssh_host_request_existing_alias_short_circuits_mock_deny_and_reason() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let cfg = tmp.path().join("malo").join("malo.toml");
    let add = run_malo(
        &cfg,
        &["ssh", "host", "add", "--alias", "ex-1", "--env", "dev", "--target", "u@ex.invalid"],
    )?;
    assert_eq!(add.status.code(), Some(0), "{}", stderr_str(&add));

    let out = run_malo(
        &cfg,
        &["ssh", "host", "request", "--alias", "ex-1", "--mock-decision", "deny"],
    )?;
    assert_eq!(out.status.code(), Some(3), "stdout={}", stdout_str(&out));
    Ok(())
}
