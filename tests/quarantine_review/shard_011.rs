use std::path::{Path, PathBuf};

use malo_core::config::MaloConfig;
use malo_os::{AppPaths, boot_grants};

use crate::common::{TestResult, run_malo, stderr_str, stdout_str};

fn write_private_file(path: &Path, contents: &str) -> TestResult {
    use std::io::Write;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(path)?;
    file.write_all(contents.as_bytes())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

fn temp_workspace() -> std::result::Result<(tempfile::TempDir, AppPaths), Box<dyn std::error::Error>>
{
    let tmp = tempfile::tempdir()?;
    let root = tmp.path().canonicalize()?;
    let cfg_file = root.join("malo.toml");
    write_private_file(&cfg_file, &MaloConfig::default().to_toml_string()?)?;
    let runtime_dir = root.join("runtime");
    #[cfg(target_os = "macos")]
    let socket_file = runtime_dir.join("m.sock");
    #[cfg(all(unix, not(target_os = "macos")))]
    let socket_file = runtime_dir.join("malo.sock");
    #[cfg(windows)]
    let socket_file = runtime_dir.join("malo.pipe");
    #[cfg(not(any(unix, windows)))]
    let socket_file = PathBuf::new();
    let paths = AppPaths {
        portable: false,
        config_dir: root.clone(),
        state_dir: root.clone(),
        runtime_dir,
        config_file: cfg_file,
        audit_file: root.join("audit.jsonl"),
        audit_state_file: root.join("audit.state"),
        audit_anchor_file: root.join("audit.head"),
        vault_file: root.join("vault.enc.json"),
        vault_key_file: root.join("vault.key"),
        socket_file,
    };
    Ok((tmp, paths))
}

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

/// QUARANTINE: crates/malo-cli/src/commands/ssh/grants.rs:106 | `boot_grants::list(&ctx.paths).unwrap_or_default()` swallows corruption, symlink, permission, and lock errors and reports an empty list with exit 0 (unlike `ssh_grants::list?` and `boot_grants::clear?`) | Should `grants list` propagate boot-store integrity/permission/symlink/lock errors while still tolerating `LevelUnavailable` on unsupported platforms?
#[test]
#[ignore = "QUARANTINE_PREPROD: grants list swallows boot_grants store errors via unwrap_or_default()"]
fn grants_list_swallows_boot_store_corruption_error() -> TestResult {
    let (_tmp, paths) = temp_workspace()?;
    let id = boot_grants::compute_id("ssh_exec", "dev", "seed");
    boot_grants::record_batch(&paths, &[(id, "ssh_exec", "dev", "dev [dev] · uptime")])?;
    let rules = find_single_rules_file(&paths.config_dir.join("boot-grants"))?;
    write_private_file(&rules, "corrupted-boot-store")?;

    let out = run_malo(&paths.config_file, &["ssh", "grants", "list"])?;
    assert_eq!(
        out.status.code(),
        Some(2),
        "currently exits {:?}: stdout={} stderr={}",
        out.status.code(),
        stdout_str(&out),
        stderr_str(&out)
    );
    Ok(())
}

/// QUARANTINE: crates/malo-cli/src/commands/ssh/grants.rs:137 | `boot_grants::revoke(&ctx.paths, id).unwrap_or(false)` swallows corruption, symlink, permission, and lock errors and reports "accord introuvable" | Should `grants revoke` surface boot-store integrity/permission/symlink/lock errors instead of reporting "accord introuvable"?
#[test]
#[ignore = "QUARANTINE_PREPROD: grants revoke swallows boot_grants store errors via unwrap_or(false)"]
fn grants_revoke_swallows_boot_store_error_as_not_found() -> TestResult {
    let (_tmp, paths) = temp_workspace()?;
    let id = boot_grants::compute_id("ssh_exec", "dev", "seed");
    boot_grants::record_batch(&paths, &[(id.clone(), "ssh_exec", "dev", "dev [dev] · uptime")])?;
    let rules = find_single_rules_file(&paths.config_dir.join("boot-grants"))?;
    write_private_file(&rules, "corrupted-boot-store")?;

    let out = run_malo(&paths.config_file, &["ssh", "grants", "revoke", &id])?;
    let err = stderr_str(&out);
    assert!(
        !err.contains("accord introuvable"),
        "store error was masked as not-found: {err}"
    );
    Ok(())
}

/// QUARANTINE: crates/malo-cli/src/commands/ssh/grants.rs:21 | `boot_entries_for_batch` hashes each command separately (approving `cmd1 -- cmd2` also authorizes `cmd1` alone, `cmd2` alone, or `cmd2 -- cmd1`) and omits `host.password_secret` (unlike `ssh_grants::candidate`) | Should boot-session grants bind the exact command batch/order and `host.password_secret`, or remain per-command without `password_secret`?
#[test]
#[ignore = "QUARANTINE_PREPROD: boot-session grant scope is per-command and omits password_secret"]
fn boot_grant_batch_authorizes_commands_independently() -> TestResult {
    let (_tmp, paths) = temp_workspace()?;
    let id1 = boot_grants::compute_id("ssh_exec", "dev", "dev\0dev.invalid\0uptime");
    let id2 = boot_grants::compute_id("ssh_exec", "dev", "dev\0dev.invalid\0pwd");
    boot_grants::record_batch(
        &paths,
        &[
            (id1.clone(), "ssh_exec", "dev", "dev [dev] · uptime"),
            (id2.clone(), "ssh_exec", "dev", "dev [dev] · pwd"),
        ],
    )?;
    assert!(!boot_grants::has_all(&paths, &[id1])?);
    Ok(())
}
