use std::io::Write;
use std::path::Path;
use std::process::{Command, Output, Stdio};

use crate::common::{TestResult, malo_bin, stderr_str};

fn synthetic_secret(tag: &str) -> String {
    format!("{}_{tag}_2026", "synth_hard")
}

fn run_malo_stdin(cfg_path: &Path, args: &[&str], input: &[u8]) -> std::io::Result<Output> {
    let mut child = Command::new(malo_bin())
        .arg("--config")
        .arg(cfg_path)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let payload = input.to_vec();
    let writer = child.stdin.take().map(|mut stdin| {
        std::thread::spawn(move || {
            let _ = stdin.write_all(&payload);
        })
    });
    let output = child.wait_with_output()?;
    if let Some(handle) = writer {
        let _ = handle.join();
    }
    Ok(output)
}

/// HARDENING-ID: shard_017-H01 | RISK: IO | TARGET: crates/malo-cli/src/commands/vault.rs:213 run_set
#[test]
fn hardening_vault_set_refuses_new_key_when_vault_has_existing_entries() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let cfg = tmp.path().join("malo.toml");
    let key_path = tmp.path().join("vault.key");
    let vault_path = tmp.path().join("vault.enc.json");

    let s1 = synthetic_secret("first");
    let out1 = run_malo_stdin(
        &cfg,
        &["vault", "set", "first-secret", "--from-stdin"],
        s1.as_bytes(),
    )?;
    assert_eq!(out1.status.code(), Some(0), "stderr={}", stderr_str(&out1));

    // Simulate accidental loss of vault.key while vault.enc.json still contains entries.
    std::fs::remove_file(&key_path)?;
    let out2 = run_malo_stdin(
        &cfg,
        &["vault", "set", "second-secret", "--from-stdin"],
        synthetic_secret("second").as_bytes(),
    )?;

    assert!(
        !out2.status.success(),
        "vault set must refuse to mint a new vault.key while vault.enc.json already contains entries"
    );
    assert!(
        !key_path.exists(),
        "vault set must not silently create a mismatched vault.key"
    );
    let vault_json: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&vault_path)?)?;
    assert_eq!(vault_json["entries"].as_array().map(Vec::len), Some(1));
    assert_eq!(vault_json["entries"][0]["name"], "first-secret");
    Ok(())
}

/// HARDENING-ID: shard_017-H02 | RISK: IO | TARGET: crates/malo-cli/src/commands/vault.rs:213 run_set
#[test]
fn hardening_vault_set_does_not_create_orphan_key_on_corrupt_vault() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let cfg = tmp.path().join("malo.toml");
    let key_path = tmp.path().join("vault.key");
    let vault_path = tmp.path().join("vault.enc.json");

    std::fs::write(&vault_path, "{not valid json")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&vault_path, std::fs::Permissions::from_mode(0o600))?;
    }

    let out = run_malo_stdin(
        &cfg,
        &["vault", "set", "orphan-test", "--from-stdin"],
        synthetic_secret("orphan").as_bytes(),
    )?;
    assert!(!out.status.success());
    assert!(
        !key_path.exists(),
        "vault set must validate/load vault.enc.json before creating vault.key"
    );
    Ok(())
}
