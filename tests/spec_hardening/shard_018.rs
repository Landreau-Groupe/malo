#[cfg(target_os = "linux")]
fn setup_vault_and_proc_link(
) -> crate::common::TestResult<(tempfile::TempDir, std::path::PathBuf, String)> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;

    use malo_core::vault::{SecretKind, VaultFile};

    let tmp = tempfile::tempdir()?;
    let dir = tmp.path().canonicalize()?;
    let key = [0x41_u8; 32];
    let nonce = [0x21_u8; 12];
    let synth_val = format!("{}_{}", "synth_hard", "9876543210abcd");
    let mut vault = VaultFile::default();
    let _ = vault.upsert_secret(
        &key,
        &nonce,
        "alpha-tok",
        SecretKind::ApiKey,
        Some("ALPHA_TOK"),
        "synthetic hardening secret",
        &synth_val,
    )?;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(dir.join("vault.enc.json"))?;
    file.write_all(vault.to_json_string()?.as_bytes())?;
    file.flush()?;

    let link = dir.join("proc_link");
    std::os::unix::fs::symlink("/proc/self/environ", &link)?;
    let link_s = crate::common::path_str(&link)?.to_owned();
    let cfg = dir.join("malo.toml");
    Ok((tmp, cfg, link_s))
}

/// HARDENING-ID: shard_018-H01 | RISK: Injection | TARGET: crates/malo-cli/src/commands/vault.rs:795 check_symlink_proc_sys_args
#[test]
#[cfg(target_os = "linux")]
fn symlink_proc_arg_attached_to_short_flag_is_blocked() -> crate::common::TestResult {
    let (_tmp, cfg, link_s) = setup_vault_and_proc_link()?;
    let attached = format!("-d@{link_s}");
    let out = crate::common::run_malo(
        &cfg,
        &[
            "vault",
            "exec",
            "--secret",
            "alpha-tok",
            "-n",
            "--",
            "curl",
            "https://example.invalid",
            &attached,
        ],
    )?;
    assert_eq!(
        out.status.code(),
        Some(1),
        "attached short flag `-d@<symlink>` resolving to /proc/self/environ must be blocked; stdout={} stderr={}",
        crate::common::stdout_str(&out),
        crate::common::stderr_str(&out)
    );
    Ok(())
}

/// HARDENING-ID: shard_018-H02 | RISK: Injection | TARGET: crates/malo-cli/src/commands/vault.rs:807 check_symlink_proc_sys_args
#[test]
#[cfg(target_os = "linux")]
fn symlink_proc_arg_with_curl_form_lt_syntax_is_blocked() -> crate::common::TestResult {
    let (_tmp, cfg, link_s) = setup_vault_and_proc_link()?;
    let form_arg = format!("file=<{link_s}");
    let out = crate::common::run_malo(
        &cfg,
        &[
            "vault",
            "exec",
            "--secret",
            "alpha-tok",
            "-n",
            "--",
            "curl",
            "https://example.invalid",
            "-F",
            &form_arg,
        ],
    )?;
    assert_eq!(
        out.status.code(),
        Some(1),
        "curl multipart `-F file=<symlink>` resolving to /proc/self/environ must be blocked; stdout={} stderr={}",
        crate::common::stdout_str(&out),
        crate::common::stderr_str(&out)
    );
    Ok(())
}

/// HARDENING-ID: shard_018-H03 | RISK: Injection | TARGET: crates/malo-cli/src/commands/vault.rs:769 check_single_proc_sys_candidate
#[test]
#[cfg(target_os = "linux")]
fn symlink_proc_arg_with_file_uri_scheme_is_blocked() -> crate::common::TestResult {
    let (_tmp, cfg, link_s) = setup_vault_and_proc_link()?;
    let file_uri = format!("file://{link_s}");
    let out = crate::common::run_malo(
        &cfg,
        &[
            "vault",
            "exec",
            "--secret",
            "alpha-tok",
            "-n",
            "--",
            "curl",
            &file_uri,
        ],
    )?;
    assert_eq!(
        out.status.code(),
        Some(1),
        "`file://<symlink>` resolving to /proc/self/environ must be blocked; stdout={} stderr={}",
        crate::common::stdout_str(&out),
        crate::common::stderr_str(&out)
    );
    Ok(())
}

/// HARDENING-ID: shard_018-H04 | RISK: Injection | TARGET: crates/malo-cli/src/commands/vault.rs:795 check_symlink_proc_sys_args
#[test]
#[cfg(target_os = "linux")]
fn symlink_proc_arg_with_named_at_syntax_is_blocked() -> crate::common::TestResult {
    let (_tmp, cfg, link_s) = setup_vault_and_proc_link()?;
    let named_at = format!("payload@{link_s}");
    let out = crate::common::run_malo(
        &cfg,
        &[
            "vault",
            "exec",
            "--secret",
            "alpha-tok",
            "-n",
            "--",
            "curl",
            "https://example.invalid",
            "--data-urlencode",
            &named_at,
        ],
    )?;
    assert_eq!(
        out.status.code(),
        Some(1),
        "curl `--data-urlencode name@<symlink>` resolving to /proc/self/environ must be blocked; stdout={} stderr={}",
        crate::common::stdout_str(&out),
        crate::common::stderr_str(&out)
    );
    Ok(())
}
