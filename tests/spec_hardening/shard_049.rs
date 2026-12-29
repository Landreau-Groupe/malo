use std::fs;
use std::path::PathBuf;

use malo_core::ssh_grants::checksum;
use malo_os::AppPaths;
use malo_os::boot_grants;
use malo_os::fs_safe;

use crate::common::TestResult;

fn temp_paths() -> Result<(tempfile::TempDir, AppPaths), Box<dyn std::error::Error>> {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path().canonicalize()?;
    let paths = AppPaths {
        portable: false,
        config_dir: root.clone(),
        state_dir: root.clone(),
        runtime_dir: root.clone(),
        config_file: root.join("malo.toml"),
        audit_file: root.join("audit.jsonl"),
        audit_state_file: root.join("audit.state"),
        audit_anchor_file: root.join("audit.head"),
        vault_file: root.join("vault.enc.json"),
        vault_key_file: root.join("vault.key"),
        socket_file: root.join("malo.sock"),
    };
    Ok((tmp, paths))
}

fn find_scope_dir(paths: &AppPaths) -> Result<PathBuf, Box<dyn std::error::Error>> {
    let base = paths.config_dir.join("boot-grants");
    let mut dirs = Vec::new();
    for entry in fs::read_dir(&base)? {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            dirs.push(entry.path());
        }
    }
    if dirs.len() != 1 {
        return Err(format!(
            "expected exactly 1 scope dir in {}, found {}",
            base.display(),
            dirs.len()
        )
        .into());
    }
    dirs.pop().ok_or_else(|| "missing scope dir".into())
}

/// HARDENING-ID: shard_049-H01 | RISK: IO | TARGET: crates/malo-os/src/boot_grants.rs:354 transaction
#[cfg(target_os = "linux")]
#[test]
fn hardening_lock_rejects_fifo_non_regular_file() -> TestResult {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let (_tmp, p) = temp_paths()?;
    let id = boot_grants::compute_id("ssh_exec", "srv", "pwd");
    boot_grants::record_batch(&p, &[(id, "ssh_exec", "srv", "srv · pwd")])?;

    let scope_dir = find_scope_dir(&p)?;
    let lock_path = scope_dir.join(".lock");
    fs::remove_file(&lock_path)?;

    let c_lock = CString::new(lock_path.as_os_str().as_bytes())?;
    // SAFETY: `c_lock` is a valid NUL-terminated path pointing inside our private tempdir.
    let rc = unsafe { libc::mkfifo(c_lock.as_ptr(), 0o600) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error().into());
    }

    let res = boot_grants::list(&p);
    let _ = fs::remove_file(&lock_path);
    assert!(
        res.is_err(),
        "non-regular FIFO .lock must be rejected by boot_grants, got {res:?}"
    );
    Ok(())
}

/// HARDENING-ID: shard_049-H02 | RISK: Injection | TARGET: crates/malo-os/src/boot_grants.rs:226 decode
#[test]
fn hardening_decode_rejects_or_strips_ansi_bidi_and_control_chars() -> TestResult {
    let (_tmp, p) = temp_paths()?;
    let id1 = boot_grants::compute_id("ssh_exec", "srv", "pwd");
    let id2 = boot_grants::compute_id("ssh_exec", "evil", "payload");
    boot_grants::record_batch(&p, &[(id1, "ssh_exec", "srv", "srv · pwd")])?;

    let scope_dir = find_scope_dir(&p)?;
    let rules_path = scope_dir.join("rules");
    let valid_text = fs::read_to_string(&rules_path)?;
    let header = valid_text
        .lines()
        .nth(1)
        .ok_or("missing header line")?
        .to_owned();

    let body = format!("{header}\n{id2}\tssh_exec\t\x1b[31mevil\x1b[0m\tfoo\u{202e}bar\x07\t1\t1\n");
    let crafted = format!("{}\n{body}", checksum(body.as_bytes()));
    fs_safe::write_atomic_nofollow(&rules_path, &crafted, false)?;

    match boot_grants::list(&p) {
        Err(_) => Ok(()),
        Ok(rows) => {
            for row in rows {
                assert!(
                    !row.scope.contains('\x1b'),
                    "decoded scope leaked raw ANSI escape: {:?}",
                    row.scope
                );
                assert!(
                    !row.label.contains('\u{202e}'),
                    "decoded label leaked raw bidi override: {:?}",
                    row.label
                );
                assert!(
                    !row.label.contains('\x07'),
                    "decoded label leaked raw control char: {:?}",
                    row.label
                );
            }
            Ok(())
        }
    }
}
