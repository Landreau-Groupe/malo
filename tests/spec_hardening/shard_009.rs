use std::io::Write;
use std::path::Path;
use std::process::{Command, Output, Stdio};

use malo_core::config::MaloConfig;
use malo_os::fs_safe::{ensure_private_dir, write_atomic_nofollow};
use malo_os::vault_fs::{load_or_create_vault_key, load_vault_strict};

use crate::common::{TestResult, malo_bin, stderr_str};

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

/// HARDENING-ID: shard_009-H01 | RISK: IO | TARGET: crates/malo-cli/src/commands/ssh.rs:224 run_host_add
#[test]
fn hardening_host_add_password_stdin_must_not_leave_orphan_vault_secret_on_failure() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let malo_dir = tmp.path().join("malo");
    ensure_private_dir(&malo_dir)?;
    let cfg = malo_dir.join("malo.toml");
    write_atomic_nofollow(&cfg, &MaloConfig::default().to_toml_string()?, false)?;

    // Replace audit.jsonl with a directory so append_audit fails deterministically with EISDIR
    // after vault.enc.json has been written inside store_ssh_password_secret.
    std::fs::create_dir(malo_dir.join("audit.jsonl"))?;

    let synth_pw = ["orphan", "vault", "001"].join("-");
    let out = run_malo_stdin(
        &cfg,
        &[
            "ssh",
            "host",
            "add",
            "--alias",
            "pw-fail",
            "--env",
            "dev",
            "--target",
            "deploy@10.0.0.5",
            "--password-stdin",
        ],
        &format!("{synth_pw}\n"),
    )?;
    assert!(!out.status.success(), "expected failure when audit fails");

    let parsed = MaloConfig::from_toml_str(&std::fs::read_to_string(&cfg)?)?;
    assert!(
        parsed.ssh.hosts.iter().all(|h| h.alias != "pw-fail"),
        "host must not be persisted on failure"
    );

    let vault = load_vault_strict(&malo_dir.join("vault.enc.json"))?;
    assert!(
        vault.find("ssh-pw-fail").is_none(),
        "failed `ssh host add --password-stdin` must not leave an orphaned secret in vault.enc.json (stderr={})",
        stderr_str(&out)
    );
    Ok(())
}

/// HARDENING-ID: shard_009-H02 | RISK: IO | TARGET: crates/malo-cli/src/commands/ssh.rs:204 run_host_add
#[test]
fn hardening_host_add_password_stdin_must_not_overwrite_colliding_truncated_secret() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let malo_dir = tmp.path().join("malo");
    let cfg = malo_dir.join("malo.toml");
    let alias_1 = format!("{}1", "a".repeat(60));
    let alias_2 = format!("{}2", "a".repeat(60));
    let pw_1 = ["first", "host", "001"].join("-");
    let pw_2 = ["second", "host", "002"].join("-");

    let out1 = run_malo_stdin(
        &cfg,
        &[
            "ssh",
            "host",
            "add",
            "--alias",
            &alias_1,
            "--env",
            "dev",
            "--target",
            "u@h1.invalid",
            "--password-stdin",
        ],
        &format!("{pw_1}\n"),
    )?;
    assert_eq!(out1.status.code(), Some(0), "{}", stderr_str(&out1));

    let out2 = run_malo_stdin(
        &cfg,
        &[
            "ssh",
            "host",
            "add",
            "--alias",
            &alias_2,
            "--env",
            "dev",
            "--target",
            "u@h2.invalid",
            "--password-stdin",
        ],
        &format!("{pw_2}\n"),
    )?;

    let parsed = MaloConfig::from_toml_str(&std::fs::read_to_string(&cfg)?)?;
    let host1 = parsed
        .ssh
        .hosts
        .iter()
        .find(|h| h.alias == alias_1)
        .ok_or("host1 missing")?;
    let sec1 = host1
        .password_secret
        .as_deref()
        .ok_or("host1 password_secret missing")?;
    let key = load_or_create_vault_key(&malo_dir.join("vault.key"))?;
    let vault = load_vault_strict(&malo_dir.join("vault.enc.json"))?;

    // Either the colliding add is rejected cleanly, or both hosts receive distinct vault entries.
    assert_eq!(
        vault.get_decrypted(&key, sec1)?.as_str(),
        pw_1,
        "adding distinct alias '{alias_2}' must never silently overwrite '{alias_1}' password secret '{sec1}'"
    );
    if out2.status.success() {
        let host2 = parsed
            .ssh
            .hosts
            .iter()
            .find(|h| h.alias == alias_2)
            .ok_or("host2 missing")?;
        let sec2 = host2
            .password_secret
            .as_deref()
            .ok_or("host2 password_secret missing")?;
        assert_ne!(sec1, sec2, "distinct hosts must not share a truncated secret name");
        assert_eq!(vault.get_decrypted(&key, sec2)?.as_str(), pw_2);
    }
    Ok(())
}
