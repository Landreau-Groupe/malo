use std::fs;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use malo_core::error::MaloError;
use malo_core::hex::{encode_lower, is_valid_sha256_hex};
use malo_core::ssh_grants::checksum;
use malo_os::AppPaths;
use malo_os::boot_grants::{self, BootGrant};
use malo_os::fs_safe;
use sha2::{Digest, Sha256};

use crate::common::TestResult;

fn make_paths(root: &std::path::Path, portable: bool, config_name: &str) -> AppPaths {
    AppPaths {
        portable,
        config_dir: root.to_path_buf(),
        state_dir: root.to_path_buf(),
        runtime_dir: root.to_path_buf(),
        config_file: root.join(config_name),
        audit_file: root.join("audit.jsonl"),
        audit_state_file: root.join("audit.state"),
        audit_anchor_file: root.join("audit.head"),
        vault_file: root.join("vault.enc.json"),
        vault_key_file: root.join("vault.key"),
        socket_file: root.join("malo.sock"),
    }
}

fn temp_paths() -> Result<(tempfile::TempDir, AppPaths), Box<dyn std::error::Error>> {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path().canonicalize()?;
    let paths = make_paths(&root, false, "malo.toml");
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

fn encode_rules(header: &str, rows: &[&str]) -> String {
    let mut body = format!("{header}\n");
    for row in rows {
        body.push_str(row);
        body.push('\n');
    }
    format!("{}\n{body}", checksum(body.as_bytes()))
}

#[test]
fn compute_id_matches_v1_domain_separated_sha256_contract() {
    let id = boot_grants::compute_id("ssh_exec", "leo", "ls -la");
    assert!(is_valid_sha256_hex(&id));
    assert_eq!(id, boot_grants::compute_id("ssh_exec", "leo", "ls -la"));

    let mut hasher = Sha256::new();
    hasher.update(b"malo:boot-grant:v1\0ssh_exec\0leo\0ls -la");
    let expected = encode_lower(hasher.finalize().as_slice());
    assert_eq!(id, expected);

    assert_ne!(id, boot_grants::compute_id("ssh_cp", "leo", "ls -la"));
    assert_ne!(id, boot_grants::compute_id("ssh_exec", "other", "ls -la"));
    assert_ne!(id, boot_grants::compute_id("ssh_exec", "leo", "pwd"));
}

#[test]
fn empty_store_operations_are_side_effect_free() -> TestResult {
    let (_tmp, p) = temp_paths()?;
    let id = boot_grants::compute_id("ssh_exec", "leo", "uptime");

    assert_eq!(boot_grants::list(&p)?, Vec::<BootGrant>::new());
    assert!(!boot_grants::has_all(&p, &[])?);
    assert!(!boot_grants::has_all(&p, std::slice::from_ref(&id))?);
    assert!(!boot_grants::revoke(&p, &id)?);
    assert_eq!(boot_grants::clear(&p)?, 0);
    boot_grants::record_batch(&p, &[])?;

    assert!(!p.config_dir.join("boot-grants").exists());
    Ok(())
}

#[test]
fn record_batch_accepts_all_intentional_categories_including_sudo_exec() -> TestResult {
    let (_tmp, p) = temp_paths()?;
    let categories = [
        "ssh_exec",
        "ssh_cp",
        "ssh_op",
        "vault_exec",
        "sudo_exec",
        "guard_read",
    ];
    let entries: Vec<(String, &str, &str, &str)> = categories
        .iter()
        .map(|&cat| {
            (
                boot_grants::compute_id(cat, "scope", "material"),
                cat,
                "scope",
                "label",
            )
        })
        .collect();

    boot_grants::record_batch(&p, &entries)?;
    let rows = boot_grants::list(&p)?;
    assert_eq!(rows.len(), categories.len());
    for (entry, row) in entries.iter().zip(rows.iter()) {
        assert_eq!(row.id, entry.0);
        assert_eq!(row.category, entry.1);
        assert_eq!(row.scope, "scope");
        assert_eq!(row.label, "label");
        assert!(row.created_secs > 0);
        assert_eq!(row.use_count, 1);
    }

    let id_a = entries[0].0.clone();
    let id_b = entries[4].0.clone(); // sudo_exec
    let missing = boot_grants::compute_id("ssh_exec", "scope", "absent");

    assert!(!boot_grants::has_all(&p, &[])?);
    assert!(boot_grants::has_all(&p, &[id_a.clone(), id_b.clone()])?);
    assert!(!boot_grants::has_all(&p, &[id_a.clone(), missing])?);

    let after_check = boot_grants::list(&p)?;
    assert_eq!(
        after_check.iter().find(|r| r.id == id_a).map(|r| r.use_count),
        Some(2)
    );
    assert_eq!(
        after_check.iter().find(|r| r.id == id_b).map(|r| r.use_count),
        Some(2)
    );
    assert_eq!(
        after_check
            .iter()
            .find(|r| r.id == entries[1].0)
            .map(|r| r.use_count),
        Some(1)
    );

    // Re-recording an existing grant bumps use_count without duplicating the row.
    boot_grants::record_batch(&p, &[(id_a.clone(), "ssh_exec", "scope", "label")])?;
    let after_rerecord = boot_grants::list(&p)?;
    assert_eq!(after_rerecord.len(), categories.len());
    assert_eq!(
        after_rerecord
            .iter()
            .find(|r| r.id == id_a)
            .map(|r| r.use_count),
        Some(3)
    );

    assert!(boot_grants::revoke(&p, &id_a)?);
    assert!(!boot_grants::revoke(&p, &id_a)?);
    assert!(!boot_grants::revoke(&p, "not-a-sha256")?);
    assert_eq!(boot_grants::clear(&p)?, categories.len() - 1);
    assert_eq!(boot_grants::clear(&p)?, 0);
    assert_eq!(boot_grants::list(&p)?, Vec::<BootGrant>::new());
    Ok(())
}

#[test]
fn record_batch_sanitizes_control_ansi_bidi_truncates_and_normalizes_blank_fields() -> TestResult {
    let (_tmp, p) = temp_paths()?;
    let id1 = boot_grants::compute_id("ssh_exec", "s1", "m1");
    let id2 = boot_grants::compute_id("ssh_exec", "s2", "m2");

    let raw_scope = format!("\x1b[31mprod\t{}\u{202e}\n", "x".repeat(200));
    let raw_label = "  \t\r\n\x07  ";
    let uni_scope = " \t ";
    let uni_label = format!("déploiement \u{1F680} {}", "é".repeat(150));

    boot_grants::record_batch(
        &p,
        &[
            (id1.clone(), "ssh_exec", raw_scope.as_str(), raw_label),
            (id2.clone(), "ssh_exec", uni_scope, uni_label.as_str()),
        ],
    )?;

    let rows = boot_grants::list(&p)?;
    assert_eq!(rows.len(), 2);

    let r1 = rows
        .iter()
        .find(|r| r.id == id1)
        .ok_or("missing first grant")?;
    assert!(r1.scope.starts_with("prod "));
    assert_eq!(r1.scope.chars().count(), 128);
    assert!(!r1.scope.contains('\x1b'));
    assert!(!r1.scope.contains('\t'));
    assert!(!r1.scope.contains('\n'));
    assert!(!r1.scope.contains('\r'));
    assert!(!r1.scope.contains('\u{202e}'));
    assert_eq!(r1.label, "-");

    let r2 = rows
        .iter()
        .find(|r| r.id == id2)
        .ok_or("missing second grant")?;
    assert_eq!(r2.scope, "-");
    assert!(r2.label.starts_with("déploiement \u{1F680} "));
    assert_eq!(r2.label.chars().count(), 140);
    Ok(())
}

#[test]
fn record_batch_rejects_invalid_id_or_category_atomically() -> TestResult {
    let (_tmp, p) = temp_paths()?;
    let id1 = boot_grants::compute_id("ssh_exec", "h", "c1");
    let id2 = boot_grants::compute_id("ssh_exec", "h", "c2");
    let upper = id2.to_ascii_uppercase();

    boot_grants::record_batch(&p, &[(id1.clone(), "ssh_exec", "h", "c1")])?;

    let err_upper = boot_grants::record_batch(
        &p,
        &[
            (id2.clone(), "ssh_exec", "h", "c2"),
            (upper, "ssh_exec", "h", "bad"),
        ],
    );
    assert!(matches!(err_upper, Err(MaloError::Policy(_))));

    let err_short = boot_grants::record_batch(
        &p,
        &[
            (id2.clone(), "ssh_exec", "h", "c2"),
            ("deadbeef".to_owned(), "ssh_exec", "h", "bad"),
        ],
    );
    assert!(matches!(err_short, Err(MaloError::Policy(_))));

    let err_cat = boot_grants::record_batch(
        &p,
        &[
            (id1.clone(), "ssh_exec", "h", "c1"),
            (id2, "unknown_category", "h", "bad"),
        ],
    );
    assert!(matches!(err_cat, Err(MaloError::Policy(_))));

    let rows = boot_grants::list(&p)?;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].id, id1);
    assert_eq!(rows[0].use_count, 1);
    Ok(())
}

#[test]
fn portable_and_config_file_paths_isolate_grant_stores() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path().canonicalize()?;
    let p1 = make_paths(&root, false, "malo.toml");
    let p2 = make_paths(&root, true, "malo.toml");
    let p3 = make_paths(&root, false, "other.toml");
    let id = boot_grants::compute_id("ssh_exec", "leo", "whoami");

    boot_grants::record_batch(&p1, &[(id.clone(), "ssh_exec", "leo", "whoami")])?;
    assert!(boot_grants::has_all(&p1, std::slice::from_ref(&id))?);
    assert_eq!(boot_grants::list(&p2)?, Vec::<BootGrant>::new());
    assert_eq!(boot_grants::list(&p3)?, Vec::<BootGrant>::new());
    Ok(())
}

#[test]
fn capacity_limit_512_rejects_new_entry_but_allows_existing_update() -> TestResult {
    let (_tmp, p) = temp_paths()?;
    let entries: Vec<(String, &str, &str, &str)> = (0..512_u32)
        .map(|i| {
            let mat = format!("cmd-{i}");
            (boot_grants::compute_id("ssh_exec", "s", &mat), "ssh_exec", "s", "l")
        })
        .collect();

    boot_grants::record_batch(&p, &entries)?;
    assert_eq!(boot_grants::list(&p)?.len(), 512);

    let extra = boot_grants::compute_id("ssh_exec", "s", "cmd-512");
    let err = boot_grants::record_batch(&p, &[(extra, "ssh_exec", "s", "l")]);
    assert!(matches!(err, Err(MaloError::Policy(_))));
    assert_eq!(boot_grants::list(&p)?.len(), 512);

    // Updating an already-present ID still succeeds at full capacity.
    let first = entries[0].0.clone();
    boot_grants::record_batch(&p, &[(first.clone(), "ssh_exec", "s", "l")])?;
    let rows = boot_grants::list(&p)?;
    assert_eq!(rows.len(), 512);
    assert_eq!(
        rows.iter().find(|r| r.id == first).map(|r| r.use_count),
        Some(2)
    );
    Ok(())
}

#[test]
fn byte_limit_rejects_oversized_batch_without_corrupting_existing_store() -> TestResult {
    let (_tmp, p) = temp_paths()?;
    let id0 = boot_grants::compute_id("ssh_exec", "s", "keep");
    boot_grants::record_batch(&p, &[(id0.clone(), "ssh_exec", "s", "keep")])?;

    let long_scope = "s".repeat(128);
    let long_label = "l".repeat(140);
    let big: Vec<(String, &str, &str, &str)> = (0..450_u32)
        .map(|i| {
            let mat = format!("big-{i}");
            (
                boot_grants::compute_id("ssh_exec", "s", &mat),
                "ssh_exec",
                long_scope.as_str(),
                long_label.as_str(),
            )
        })
        .collect();

    let err = boot_grants::record_batch(&p, &big);
    assert!(matches!(err, Err(MaloError::Policy(_))));

    let rows = boot_grants::list(&p)?;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].id, id0);
    Ok(())
}

#[test]
fn reboot_invalidation_and_corrupted_rules_handling() -> TestResult {
    let (_tmp, p) = temp_paths()?;
    let id1 = boot_grants::compute_id("ssh_exec", "leo", "df -h");
    boot_grants::record_batch(&p, &[(id1.clone(), "ssh_exec", "leo", "df -h")])?;

    let scope_dir = find_scope_dir(&p)?;
    let rules_path = scope_dir.join("rules");
    let valid_text = fs::read_to_string(&rules_path)?;
    let current_header = valid_text
        .lines()
        .nth(1)
        .ok_or("missing header line")?
        .to_owned();

    // Valid checksum with a different boot token expires all grants silently.
    let stale_row = format!("{id1}\tssh_exec\tleo\tdf -h\t1\t1");
    let stale = encode_rules("v1\tstale-previous-boot-token", &[stale_row.as_str()]);
    fs_safe::write_atomic_nofollow(&rules_path, &stale, false)?;
    assert_eq!(boot_grants::list(&p)?, Vec::<BootGrant>::new());
    assert!(!boot_grants::has_all(&p, std::slice::from_ref(&id1))?);

    // Corrupted checksums, truncated files, bad headers, duplicates, invalid category, >512 rows.
    let bad_checksum = format!("{}\n{current_header}\n", "0".repeat(64));
    let empty_body = format!("{}\n", checksum(b""));
    let bad_header = encode_rules("v2\tother", &[]);
    let dup_rows = encode_rules(&current_header, &[stale_row.as_str(), stale_row.as_str()]);
    let bad_cat_row = format!("{id1}\tbadcat\tleo\tdf -h\t1\t1");
    let bad_cat = encode_rules(&current_header, &[bad_cat_row.as_str()]);
    let owned_513: Vec<String> = (0..513_u32)
        .map(|i| {
            let gid = boot_grants::compute_id("ssh_exec", "s", &format!("r-{i}"));
            format!("{gid}\tssh_exec\ts\tl\t1\t1")
        })
        .collect();
    let refs_513: Vec<&str> = owned_513.iter().map(String::as_str).collect();
    let too_many = encode_rules(&current_header, &refs_513);

    for bad in [
        "".to_owned(),
        "0".repeat(64),
        bad_checksum,
        empty_body,
        bad_header,
        dup_rows,
        bad_cat,
        too_many,
    ] {
        fs_safe::write_atomic_nofollow(&rules_path, &bad, false)?;
        assert!(matches!(boot_grants::list(&p), Err(MaloError::Policy(_))));
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn unix_permissions_hardlink_and_symlink_checks_are_enforced() -> TestResult {
    use std::os::unix::fs::PermissionsExt;

    let (_tmp, p) = temp_paths()?;
    let id = boot_grants::compute_id("ssh_exec", "leo", "id");
    boot_grants::record_batch(&p, &[(id, "ssh_exec", "leo", "id")])?;

    let boot_dir = p.config_dir.join("boot-grants");
    let scope_dir = find_scope_dir(&p)?;
    let rules_path = scope_dir.join("rules");

    assert_eq!(fs::symlink_metadata(&boot_dir)?.permissions().mode() & 0o777, 0o700);
    assert_eq!(fs::symlink_metadata(&scope_dir)?.permissions().mode() & 0o777, 0o700);
    assert_eq!(fs::symlink_metadata(&rules_path)?.permissions().mode() & 0o777, 0o600);

    // Group/world-readable rules file rejected.
    fs::set_permissions(&rules_path, fs::Permissions::from_mode(0o644))?;
    assert!(boot_grants::list(&p).is_err());
    fs::set_permissions(&rules_path, fs::Permissions::from_mode(0o600))?;
    assert_eq!(boot_grants::list(&p)?.len(), 1);

    // Hard-linked rules file (nlink == 2) rejected.
    let link_path = scope_dir.join("rules.hardlink");
    fs::hard_link(&rules_path, &link_path)?;
    assert!(boot_grants::list(&p).is_err());
    fs::remove_file(&link_path)?;
    assert_eq!(boot_grants::list(&p)?.len(), 1);

    // Symlinked rules file rejected.
    let bak_path = scope_dir.join("rules.bak");
    fs::rename(&rules_path, &bak_path)?;
    std::os::unix::fs::symlink(&bak_path, &rules_path)?;
    assert!(boot_grants::list(&p).is_err());
    fs::remove_file(&rules_path)?;
    fs::rename(&bak_path, &rules_path)?;

    // Permissive boot-grants directory rejected.
    fs::set_permissions(&boot_dir, fs::Permissions::from_mode(0o755))?;
    assert!(boot_grants::list(&p).is_err());
    fs::set_permissions(&boot_dir, fs::Permissions::from_mode(0o700))?;
    assert_eq!(boot_grants::list(&p)?.len(), 1);
    Ok(())
}

#[cfg(unix)]
#[test]
fn create_missing_nested_config_dir_uses_0700_and_rejects_symlink_ancestor() -> TestResult {
    use std::os::unix::fs::PermissionsExt;

    let tmp = tempfile::tempdir()?;
    let root = tmp.path().canonicalize()?;
    let nested = root.join("nested").join("cfg");
    let p = make_paths(&nested, false, "malo.toml");
    let id = boot_grants::compute_id("ssh_exec", "leo", "date");

    boot_grants::record_batch(&p, &[(id.clone(), "ssh_exec", "leo", "date")])?;
    assert_eq!(
        fs::symlink_metadata(root.join("nested"))?
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    assert_eq!(fs::symlink_metadata(&nested)?.permissions().mode() & 0o777, 0o700);

    let sym = root.join("sym");
    std::os::unix::fs::symlink(root.join("nested"), &sym)?;
    let p_sym = make_paths(&sym.join("cfg"), false, "malo.toml");
    assert!(matches!(
        boot_grants::record_batch(&p_sym, &[(id, "ssh_exec", "leo", "date")]),
        Err(MaloError::SymlinkRejected(_))
    ));
    Ok(())
}

#[cfg(unix)]
#[test]
fn busy_lock_fails_with_policy_error_within_bounded_timeout() -> TestResult {
    let (_tmp, p) = temp_paths()?;
    let id = boot_grants::compute_id("ssh_exec", "leo", "free -h");
    boot_grants::record_batch(&p, &[(id, "ssh_exec", "leo", "free -h")])?;

    let scope_dir = find_scope_dir(&p)?;
    let lock_file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(scope_dir.join(".lock"))?;
    lock_file.try_lock()?;

    let start = Instant::now();
    let res = boot_grants::list(&p);
    let elapsed = start.elapsed();
    drop(lock_file);

    assert!(
        matches!(res, Err(MaloError::Policy(ref msg)) if msg.contains("occupé")),
        "expected busy-store Policy error, got {res:?}"
    );
    assert!(elapsed < Duration::from_secs(5));
    Ok(())
}
