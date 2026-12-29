use std::path::{Path, PathBuf};

use malo_os::AppPaths;
use malo_os::boot_grants::{compute_id, record_batch};
use malo_os::fs_safe::write_atomic_nofollow;

use crate::common::{TestResult, path_str, run_malo_env};

const HEADLESS_ENV: &[(&str, &str)] = &[
    ("DISPLAY", ""),
    ("WAYLAND_DISPLAY", ""),
    ("SSH_CONNECTION", "1"),
];

const SCP_DOWNLOAD_DIR: &str = "téléchargement (distant -> local)";

fn override_app_paths(dir: &Path, cfg_file: &Path) -> AppPaths {
    let runtime_dir = dir.join("runtime");
    #[cfg(target_os = "macos")]
    let socket_file = runtime_dir.join("m.sock");
    #[cfg(all(unix, not(target_os = "macos")))]
    let socket_file = runtime_dir.join("malo.sock");
    #[cfg(windows)]
    let socket_file = runtime_dir.join("malo.pipe");
    #[cfg(not(any(unix, windows)))]
    let socket_file = PathBuf::new();
    AppPaths {
        portable: false,
        config_dir: dir.to_path_buf(),
        state_dir: dir.to_path_buf(),
        runtime_dir,
        config_file: cfg_file.to_path_buf(),
        audit_file: dir.join("audit.jsonl"),
        audit_state_file: dir.join("audit.state"),
        audit_anchor_file: dir.join("audit.head"),
        vault_file: dir.join("vault.enc.json"),
        vault_key_file: dir.join("vault.key"),
        socket_file,
    }
}

/// HARDENING-ID: shard_013-H01 | RISK: Injection | TARGET: crates/malo-cli/src/commands/ssh_extra.rs:475 scp_remote_dir_scope
#[test]
fn scp_download_colon_in_local_path_must_not_match_root_boot_grant() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let cfg_path = tmp.path().join("malo.toml");
    // Missing `password_secret` ensures `exec_openssh_with_host_secret` fails before spawning scp
    // even when `BASE_SHA` erroneously matches the root boot grant.
    let toml = r#"
schema_version = 1
security_level = 1

[guard]
notify_before_popup = false

[[ssh.hosts]]
alias = "dev-box"
environment = "dev"
target = "ops@127.0.0.1:22"
password_secret = "missing-vault-secret"
"#;
    write_atomic_nofollow(&cfg_path, toml, false)?;

    let paths = override_app_paths(tmp.path(), &cfg_path);
    let root_boot_id = compute_id("ssh_cp", "dev-box", &format!("dev\0{SCP_DOWNLOAD_DIR}\0dev-box:/"));
    record_batch(
        &paths,
        &[(root_boot_id, "ssh_cp", "dev-box", "scp download (dev-box:/*)")],
    )?;

    let local_dst = tmp.path().join("backup-2026-12-29T10:00:00.conf");
    let out = run_malo_env(
        &cfg_path,
        &[
            "ssh",
            "cp",
            "dev-box:/etc/secret.conf",
            path_str(&local_dst)?,
            "-m",
            "Test local colon scope confusion",
        ],
        HEADLESS_ENV,
    )?;
    let audit = std::fs::read_to_string(tmp.path().join("audit.jsonl")).unwrap_or_default();
    assert!(
        !audit.contains("ssh_cp_boot_auto"),
        "boot grant for dev-box:/ wrongly reused for dev-box:/etc/secret.conf (local path with ':' shadowed remote arg); audit={audit}"
    );
    assert_eq!(out.status.code(), Some(3));
    Ok(())
}

/// HARDENING-ID: shard_013-H02 | RISK: Injection | TARGET: crates/malo-cli/src/commands/ssh_extra.rs:477 scp_remote_dir_scope
#[cfg(unix)]
#[test]
fn scp_ipv6_remote_dir_scope_must_not_split_inside_ipv6_literal() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let cfg_path = tmp.path().join("malo.toml");
    let toml = r#"
schema_version = 1
security_level = 1

[guard]
notify_before_popup = false

[[ssh.hosts]]
alias = "v6box"
environment = "dev"
target = "ops@[2001:db8::1]:2222"
password_secret = "missing-vault-secret"
"#;
    write_atomic_nofollow(&cfg_path, toml, false)?;

    let paths = override_app_paths(tmp.path(), &cfg_path);
    let malformed_boot_id = compute_id(
        "ssh_cp",
        "v6box",
        &format!("dev\0{SCP_DOWNLOAD_DIR}\0v6box:db8::1]:/var/log"),
    );
    record_batch(
        &paths,
        &[(
            malformed_boot_id,
            "ssh_cp",
            "v6box",
            "scp download (v6box:db8::1]:/var/log/*)",
        )],
    )?;

    let local_dst = tmp.path().join("app.log");
    let out = run_malo_env(
        &cfg_path,
        &[
            "ssh",
            "cp",
            "v6box:/var/log/app.log",
            path_str(&local_dst)?,
            "-m",
            "Test IPv6 scp scope split",
        ],
        HEADLESS_ENV,
    )?;
    let audit = std::fs::read_to_string(tmp.path().join("audit.jsonl")).unwrap_or_default();
    assert!(
        !audit.contains("ssh_cp_boot_auto"),
        "scp_remote_dir_scope split inside IPv6 address literal and matched corrupted grant; audit={audit}"
    );
    assert_eq!(out.status.code(), Some(3));
    Ok(())
}

/// HARDENING-ID: shard_013-H03 | RISK: Injection | TARGET: crates/malo-cli/src/commands/ssh_extra.rs:479 scp_remote_dir_scope
#[cfg(unix)]
#[test]
fn scp_relative_remote_file_must_not_collapse_to_root_boot_grant() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let cfg_path = tmp.path().join("malo.toml");
    let toml = r#"
schema_version = 1
security_level = 1

[guard]
notify_before_popup = false

[[ssh.hosts]]
alias = "dev-box"
environment = "dev"
target = "ops@127.0.0.1:22"
password_secret = "missing-vault-secret"
"#;
    write_atomic_nofollow(&cfg_path, toml, false)?;

    let paths = override_app_paths(tmp.path(), &cfg_path);
    let root_boot_id = compute_id("ssh_cp", "dev-box", &format!("dev\0{SCP_DOWNLOAD_DIR}\0dev-box:/"));
    record_batch(
        &paths,
        &[(root_boot_id, "ssh_cp", "dev-box", "scp download (dev-box:/*)")],
    )?;

    let local_dst = tmp.path().join("notes.txt");
    let out = run_malo_env(
        &cfg_path,
        &[
            "ssh",
            "cp",
            "dev-box:notes.txt",
            path_str(&local_dst)?,
            "-m",
            "Test relative remote scp scope",
        ],
        HEADLESS_ENV,
    )?;
    let audit = std::fs::read_to_string(tmp.path().join("audit.jsonl")).unwrap_or_default();
    assert!(
        !audit.contains("ssh_cp_boot_auto"),
        "relative remote path dev-box:notes.txt collapsed to root scope dev-box:/; audit={audit}"
    );
    assert_eq!(out.status.code(), Some(3));
    Ok(())
}
