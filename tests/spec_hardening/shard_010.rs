use std::fs;

use crate::common::{TestResult, run_malo, run_malo_env, stderr_str};

/// HARDENING-ID: shard_010-H01 | RISK: Overflow | TARGET: crates/malo-cli/src/commands/ssh.rs:1075 build_ssh_exec_approval_request
#[test]
#[cfg(target_os = "linux")]
fn dev_grant_target_does_not_overflow_approval_request_limit_for_valid_jump_chain() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let label = "a".repeat(55);
    let mk_target = |prefix: &str| format!("{prefix}.{label}.{label}.{label}.{label}.invalid");
    let id_file = format!("/tmp/{}", "k".repeat(490));
    let toml_cfg = format!(
        r#"
schema_version = 1
security_level = 1

[guard]
notify_before_popup = false

[[ssh.hosts]]
alias = "b1"
environment = "dev"
target = "{}"

[[ssh.hosts]]
alias = "b2"
environment = "dev"
target = "{}"

[[ssh.hosts]]
alias = "b3"
environment = "dev"
target = "{}"

[[ssh.hosts]]
alias = "b4"
environment = "dev"
target = "{}"

[[ssh.hosts]]
alias = "j1"
environment = "dev"
target = "{}"
jump_host = "b1,b2,b3,b4"

[[ssh.hosts]]
alias = "j2"
environment = "dev"
target = "{}"
jump_host = "b1,b2,b3,b4"

[[ssh.hosts]]
alias = "j3"
environment = "dev"
target = "{}"
jump_host = "b1,b2,b3,b4"

[[ssh.hosts]]
alias = "main"
environment = "dev"
target = "{}"
jump_host = "j1,j2,j3"
identity_file = "{id_file}"
"#,
        mk_target("b1"),
        mk_target("b2"),
        mk_target("b3"),
        mk_target("b4"),
        mk_target("j1"),
        mk_target("j2"),
        mk_target("j3"),
        mk_target("main"),
    );

    // Precondition: config itself passes strict MaloConfig validation and --dry-run.
    let _parsed = malo_core::config::MaloConfig::from_toml_str(&toml_cfg)?;
    let cfg = tmp.path().join("malo.toml");
    fs::write(&cfg, &toml_cfg)?;

    let dry = run_malo(
        &cfg,
        &["ssh", "exec", "--host", "main", "--dry-run", "--", "pwd"],
    )?;
    assert_eq!(dry.status.code(), Some(0), "stderr: {}", stderr_str(&dry));

    // Actual approval dispatch must reach the headless fail-closed denial (exit 3),
    // not abort with EXIT_CONFIG_ERROR (2) from `target ou action hors bornes`.
    let out = run_malo_env(
        &cfg,
        &["ssh", "exec", "--host", "main", "-m", "diag", "--", "pwd"],
        &[("DISPLAY", ""), ("WAYLAND_DISPLAY", "")],
    )?;
    let err = stderr_str(&out);
    assert!(
        !err.contains("target ou action hors bornes"),
        "build_ssh_exec_approval_request overflowed 4096-byte target limit: {err}"
    );
    assert_eq!(out.status.code(), Some(3), "stderr: {err}");
    Ok(())
}

/// HARDENING-ID: shard_010-H02 | RISK: Overflow | TARGET: crates/malo-cli/src/commands/ssh.rs:1163 request_human_approval
#[test]
#[cfg(target_os = "linux")]
fn single_dev_command_within_dev_total_char_limit_does_not_abort_ipc_validation() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let cfg = tmp.path().join("malo.toml");
    fs::write(
        &cfg,
        r#"
schema_version = 1
security_level = 1

[guard]
notify_before_popup = false

[[ssh.hosts]]
alias = "dev-api"
environment = "dev"
target = "deploy@dev.example.invalid"
"#,
    )?;

    // 1,200 bytes is accepted under HARD_MAX_DEV_SSH_TOTAL_CHARS (1,500) by evaluate_ssh_for_host
    // and --dry-run, yet validate_approval_commands rejects any single command > 1,000 bytes.
    let long_cmd = format!("echo {}", "a".repeat(1_195));
    let dry = run_malo(
        &cfg,
        &["ssh", "exec", "--host", "dev-api", "--dry-run", "--", &long_cmd],
    )?;
    assert_eq!(dry.status.code(), Some(0), "stderr: {}", stderr_str(&dry));

    let out = run_malo_env(
        &cfg,
        &["ssh", "exec", "--host", "dev-api", "-m", "diag", "--", &long_cmd],
        &[("DISPLAY", ""), ("WAYLAND_DISPLAY", "")],
    )?;
    let err = stderr_str(&out);
    assert!(
        !err.contains("commande invalide ou contenant des caractères cachés"),
        "request_human_approval failed IPC per-command 1000-byte bound on valid 1200-byte dev cmd: {err}"
    );
    assert_eq!(out.status.code(), Some(3), "stderr: {err}");
    Ok(())
}
