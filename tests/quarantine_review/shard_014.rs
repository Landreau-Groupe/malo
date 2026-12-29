use std::path::PathBuf;

use malo_core::config::{Environment, SshConfig, SshHost};
use malo_core::ssh_ops::build_ping_argv;
use tempfile::TempDir;

use crate::common::{TestResult, run_malo, stdout_str};

fn write_hermetic_config(toml_content: &str) -> Result<(TempDir, PathBuf), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let root = dir.path().canonicalize()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700))?;
    }
    let cfg_path = root.join("malo.toml");
    std::fs::write(&cfg_path, toml_content)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&cfg_path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok((dir, cfg_path))
}

/// QUARANTINE: crates/malo-cli/src/commands/ssh_extra.rs:735 | `run_connect` on `prod` with `allow_prod_approved = true` prints `"zéro TTL"` while passing `allow_until_reboot = true` via `request_ssh_op_approval_mode` | Should `run_connect` on PROD disable `allow_until_reboot` (require per-session approval), or keep boot-session grants on PROD interactive sessions?
#[test]
#[ignore = "QUARANTINE_PREPROD: PROD interactive connect allows AllowUntilReboot despite zero-TTL label"]
fn ssh_connect_prod_boot_grant_policy_review() -> TestResult {
    let (_dir, cfg) = write_hermetic_config(
        r#"
schema_version = 1
security_level = 1

[ssh]
allow_prod_approved = true

[[ssh.hosts]]
alias = "prod-web"
environment = "prod"
target = "deploy@prod.example.invalid"
"#,
    )?;
    let out = run_malo(&cfg, &["ssh", "connect", "prod-web", "--dry-run"])?;
    assert_eq!(out.status.code(), Some(0));
    assert!(stdout_str(&out).contains("zéro TTL"));
    Ok(())
}

/// QUARANTINE: crates/malo-cli/src/commands/ssh_extra.rs:735 | `run_connect` hashes `(alias, env, target)` and `run_ping` (line 915) hashes `(alias, env)` into `boot_id`, omitting `jump_host`, `identity_file`, `password_secret` (and `target` for `ping`) | Should `boot_id` include all connection-shaping host attributes so editing a host invalidates existing boot-session grants?
#[test]
#[ignore = "QUARANTINE_PREPROD: boot_id scoping omits jump_host/identity_file/password_secret and ping target"]
fn ssh_op_boot_id_scoping_review() -> TestResult {
    let (_dir, cfg) = write_hermetic_config(
        r#"
schema_version = 1
security_level = 1

[[ssh.hosts]]
alias = "dev-api"
environment = "dev"
target = "ops@api.example.invalid"
"#,
    )?;
    let out = run_malo(&cfg, &["ssh", "connect", "dev-api", "--dry-run"])?;
    assert_eq!(out.status.code(), Some(0));
    Ok(())
}

/// QUARANTINE: crates/malo-cli/src/commands/ssh_extra.rs:1011 | `run_ping_probes_parallel` decrypts `password_secret` and starts `AskpassGuard`, yet `build_ping_argv` (`malo-core/src/ssh_ops.rs:325`) unconditionally adds `-o BatchMode=yes` (disabling `SSH_ASKPASS`) | Should `build_ping_argv` omit `BatchMode=yes` (and `run_ping_probes_parallel` set `stdin(Stdio::null())`) when `host.password_secret.is_some()`, matching `ssh.rs:1378`?
#[test]
#[ignore = "QUARANTINE_PREPROD: build_ping_argv sets BatchMode=yes even when password_secret is configured"]
fn ssh_ping_batch_mode_yes_conflicts_with_askpass_review() -> TestResult {
    let mut cfg = SshConfig::default();
    let mut host = SshHost::simple(
        "dev-pw".to_owned(),
        Environment::Dev,
        "ops@pw.example.invalid".to_owned(),
    );
    host.password_secret = Some("ssh-dev-pw".to_owned());
    cfg.hosts.push(host.clone());

    let argv = build_ping_argv(&cfg, &host)?;
    assert!(
        !argv.iter().any(|a| a == "BatchMode=yes"),
        "BatchMode=yes disables AskpassGuard for password-only hosts: {argv:?}"
    );
    Ok(())
}

/// QUARANTINE: crates/malo-cli/src/commands/ssh_extra.rs:634 | `block_ssh_op` prints blockage hints without writing a `Deny` entry to `audit.jsonl`, and `run_ping` (line 921) sets `audit_target` to `"{n} hôte(s)"` rather than the host aliases | Should `block_ssh_op` append a `Deny` event to `audit.jsonl` and should `run_ping` audit the selected host aliases?
#[test]
#[ignore = "QUARANTINE_PREPROD: block_ssh_op skips audit logging and run_ping omits host aliases in audit_target"]
fn ssh_op_audit_completeness_review() -> TestResult {
    let (dir, cfg) = write_hermetic_config(
        r#"
schema_version = 1
security_level = 1

[[ssh.hosts]]
alias = "prod-web"
environment = "prod"
target = "deploy@prod.example.invalid"
"#,
    )?;
    let out = run_malo(&cfg, &["ssh", "connect", "prod-web", "--dry-run"])?;
    assert_eq!(out.status.code(), Some(1));
    assert!(
        dir.path().join("audit.jsonl").exists(),
        "blocked ssh connect did not create audit.jsonl"
    );
    Ok(())
}
