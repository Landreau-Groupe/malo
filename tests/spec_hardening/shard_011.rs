#[cfg(target_os = "linux")]
use std::path::{Path, PathBuf};

#[cfg(target_os = "linux")]
use malo_core::config::MaloConfig;
#[cfg(target_os = "linux")]
use malo_core::ssh_grants::checksum;
#[cfg(target_os = "linux")]
use malo_os::{AppPaths, boot_grants};

#[cfg(target_os = "linux")]
use crate::common::{TestResult, run_malo, stderr_str, stdout_str};

#[cfg(target_os = "linux")]
fn write_private_file(path: &Path, contents: &str) -> TestResult {
    use std::io::Write;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(contents.as_bytes())?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    Ok(())
}

#[cfg(target_os = "linux")]
fn find_single_rules_file(
    store_root: &Path,
) -> std::result::Result<PathBuf, Box<dyn std::error::Error>> {
    let mut found = Vec::new();
    for entry in std::fs::read_dir(store_root)? {
        let candidate = entry?.path().join("rules");
        if candidate.is_file() {
            found.push(candidate);
        }
    }
    if found.len() != 1 {
        return Err(format!(
            "expected 1 rules file under {}, found {}",
            store_root.display(),
            found.len()
        )
        .into());
    }
    Ok(found.remove(0))
}

/// HARDENING-ID: shard_011-H01 | RISK: Injection | TARGET: crates/malo-cli/src/commands/ssh/grants.rs:120 manage
#[cfg(target_os = "linux")]
#[test]
fn boot_grant_list_sanitizes_ansi_and_bidi_from_label() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path().canonicalize()?;
    let cfg_file = root.join("malo.toml");
    write_private_file(&cfg_file, &MaloConfig::default().to_toml_string()?)?;
    let runtime_dir = root.join("runtime");
    let paths = AppPaths {
        portable: false,
        config_dir: root.clone(),
        state_dir: root.clone(),
        runtime_dir: runtime_dir.clone(),
        config_file: cfg_file,
        audit_file: root.join("audit.jsonl"),
        audit_state_file: root.join("audit.state"),
        audit_anchor_file: root.join("audit.head"),
        vault_file: root.join("vault.enc.json"),
        vault_key_file: root.join("vault.key"),
        socket_file: runtime_dir.join("malo.sock"),
    };

    let id = boot_grants::compute_id("ssh_exec", "dev", "seed");
    boot_grants::record_batch(&paths, &[(id.clone(), "ssh_exec", "dev", "seed")])?;
    let rules_path = find_single_rules_file(&root.join("boot-grants"))?;

    let boot_id = std::fs::read_to_string("/proc/sys/kernel/random/boot_id")?
        .trim()
        .to_owned();
    let dirty_label = "dev [dev] · \u{001b}[31mFAKE\u{001b}[0m\u{202e}uptime";
    let body = format!("v1\tlinux:{boot_id}\n{id}\tssh_exec\tdev\t{dirty_label}\t1700000000\t1\n");
    let payload = format!("{}\n{body}", checksum(body.as_bytes()));
    write_private_file(&rules_path, &payload)?;

    let out = run_malo(&paths.config_file, &["ssh", "grants", "list"])?;
    let out_str = stdout_str(&out);
    assert!(
        matches!(out.status.code(), Some(0 | 2)),
        "unexpected exit code: {:?} stderr={}",
        out.status.code(),
        stderr_str(&out)
    );
    assert!(
        !out_str.contains('\u{001b}') && !out_str.contains('\u{202e}'),
        "raw ANSI/bidi escape emitted by `malo ssh grants list`: {out_str:?}"
    );
    Ok(())
}
