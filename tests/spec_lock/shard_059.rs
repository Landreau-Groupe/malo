#[cfg(unix)]
use std::fmt::Write as _;
#[cfg(unix)]
use std::path::Path;
use std::path::PathBuf;
#[cfg(unix)]
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::common::TestResult;
#[cfg(unix)]
use malo_core::config::{
    DEFAULT_DEV_GRANT_COOLDOWN_SECONDS, MAX_DEV_GRANT_COOLDOWN_SECONDS,
    MIN_DEV_GRANT_COOLDOWN_SECONDS,
};
use malo_core::ssh::{SshFilterOutcome, evaluate_ssh_for_host};
#[cfg(unix)]
use malo_core::ssh_grants::checksum;
use malo_core::ssh_grants::{GrantKey, candidate};
use malo_core::{Environment, MaloError, SshConfig, SshHost};
use malo_os::AppPaths;
use malo_os::ssh_grants::{self, Claim, Grant};

fn make_paths(config_dir: PathBuf, config_name: &str, portable: bool) -> AppPaths {
    let config_file = config_dir.join(config_name);
    AppPaths {
        portable,
        state_dir: config_dir.clone(),
        runtime_dir: config_dir.clone(),
        audit_file: config_dir.join("audit.jsonl"),
        audit_state_file: config_dir.join("audit.state"),
        audit_anchor_file: config_dir.join("audit.head"),
        vault_file: config_dir.join("vault.enc.json"),
        vault_key_file: config_dir.join("vault.key"),
        socket_file: config_dir.join("malo.sock"),
        config_file,
        config_dir,
    }
}

fn make_key(alias: &str, raw_cmd: &str) -> std::result::Result<GrantKey, Box<dyn std::error::Error>> {
    let host = SshHost::simple(alias.to_owned(), Environment::Dev, "dev.invalid".to_owned());
    let cfg = SshConfig {
        allow_raw_approved: true,
        ..Default::default()
    };
    let SshFilterOutcome::AllowedForApproval(req) =
        evaluate_ssh_for_host(&cfg, &host, "diagnostic", &[raw_cmd.to_owned()])
    else {
        return Err("expected AllowedForApproval".into());
    };
    Ok(candidate(alias, &host, &req).ok_or("expected rememberable dev grant candidate")?)
}

#[cfg(unix)]
fn scope_dir(p: &AppPaths) -> std::result::Result<PathBuf, Box<dyn std::error::Error>> {
    let mut identity = vec![u8::from(p.portable)];
    identity.extend_from_slice(
        std::path::absolute(&p.config_file)?
            .as_os_str()
            .as_encoded_bytes(),
    );
    Ok(p.config_dir.join("ssh-grants").join(checksum(&identity)))
}

#[cfg(unix)]
fn encode_v1(rows: &[Grant]) -> std::result::Result<String, Box<dyn std::error::Error>> {
    let mut body = String::from("v1\n");
    for g in rows {
        writeln!(
            body,
            "{}\t{}\t{}\t{}",
            g.id, g.alias, g.label, g.last_used_ns
        )?;
    }
    Ok(format!("{}\n{body}", checksum(body.as_bytes())))
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) -> std::result::Result<(), Box<dyn std::error::Error>> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))?;
    Ok(())
}

#[cfg(unix)]
fn write_rules(p: &AppPaths, content: &str) -> std::result::Result<PathBuf, Box<dyn std::error::Error>> {
    let grants_root = p.config_dir.join("ssh-grants");
    let scope = scope_dir(p)?;
    std::fs::create_dir_all(&scope)?;
    set_mode(&p.config_dir, 0o700)?;
    set_mode(&grants_root, 0o700)?;
    set_mode(&scope, 0o700)?;
    let path = scope.join("rules");
    std::fs::write(&path, content)?;
    set_mode(&path, 0o600)?;
    Ok(path)
}

#[cfg(unix)]
fn now_ns() -> std::result::Result<u64, Box<dyn std::error::Error>> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos().try_into()?)
}

#[cfg(unix)]
fn write_single_grant(
    p: &AppPaths,
    id: String,
    alias: &str,
    label: &str,
    last_used_ns: u64,
) -> std::result::Result<PathBuf, Box<dyn std::error::Error>> {
    let encoded = encode_v1(&[Grant {
        id,
        alias: alias.to_owned(),
        label: label.to_owned(),
        last_used_ns,
    }])?;
    write_rules(p, &encoded)
}

#[test]
fn supported_flag_matches_unix_platform() -> TestResult {
    assert_eq!(ssh_grants::SUPPORTED, cfg!(unix));
    #[cfg(not(unix))]
    {
        let tmp = tempfile::tempdir()?;
        let p = make_paths(tmp.path().to_path_buf(), "malo.toml", false);
        let k = make_key("dev", "pwd")?;
        assert_eq!(ssh_grants::list(&p)?, Vec::<Grant>::new());
        assert!(!ssh_grants::revoke(&p, "missing")?);
        let mut called = false;
        assert_eq!(
            ssh_grants::claim(&p, &k, || {
                called = true;
                Ok(())
            })?,
            Claim::Absent
        );
        assert!(!called);
        assert!(matches!(
            ssh_grants::remember(&p, &k),
            Err(MaloError::Policy(_))
        ));
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn fresh_store_reads_do_not_create_dirs_and_remember_sets_private_modes() -> TestResult {
    use std::os::unix::fs::MetadataExt;

    let tmp = tempfile::tempdir()?;
    let base = tmp.path().canonicalize()?;
    let p = make_paths(base.join("fresh"), "first.toml", false);
    let k = make_key("dev", "mariadb -e 'SELECT 1'")?;

    assert_eq!(ssh_grants::list(&p)?, Vec::<Grant>::new());
    assert!(!ssh_grants::revoke(&p, "nonexistent")?);
    let mut notified = false;
    assert_eq!(
        ssh_grants::claim(&p, &k, || {
            notified = true;
            Ok(())
        })?,
        Claim::Absent
    );
    assert!(!notified);
    assert!(!p.config_dir.exists());

    ssh_grants::remember(&p, &k)?;

    let scope = scope_dir(&p)?;
    let rules = scope.join("rules");
    assert_eq!(std::fs::metadata(&p.config_dir)?.mode() & 0o777, 0o700);
    assert_eq!(
        std::fs::metadata(p.config_dir.join("ssh-grants"))?.mode() & 0o777,
        0o700
    );
    assert_eq!(std::fs::metadata(&scope)?.mode() & 0o777, 0o700);
    assert_eq!(std::fs::metadata(&rules)?.mode() & 0o777, 0o600);

    let raw = std::fs::read_to_string(&rules)?;
    assert!(!raw.contains("SELECT"));
    let mut lines = raw.lines();
    let sum = lines.next().ok_or("missing checksum line")?;
    assert_eq!(sum.len(), 64);
    assert!(
        sum.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    );
    let body = raw
        .strip_prefix(&format!("{sum}\n"))
        .ok_or("missing checksum newline")?;
    assert_eq!(checksum(body.as_bytes()), sum);
    assert_eq!(lines.next(), Some("v1"));

    let rows = ssh_grants::list(&p)?;
    assert_eq!(rows.len(), 1);
    let g = rows.first().ok_or("missing grant")?;
    let expected_id = k.id(&std::path::absolute(&p.config_file)?, p.portable);
    assert_eq!(g.id, expected_id);
    assert_eq!(g.alias, "dev");
    assert_eq!(g.label, "mariadb (lecture)");
    assert!(g.last_used_ns > 0);
    Ok(())
}

#[cfg(unix)]
#[test]
fn config_dir_0755_is_allowed_while_grant_subdir_stays_0700() -> TestResult {
    use std::os::unix::fs::MetadataExt;

    let tmp = tempfile::tempdir()?;
    let cfg_dir = tmp.path().canonicalize()?.join("shared_cfg");
    std::fs::create_dir(&cfg_dir)?;
    set_mode(&cfg_dir, 0o755)?;
    let p = make_paths(cfg_dir.clone(), "malo.toml", false);
    let k = make_key("dev", "pwd")?;

    ssh_grants::remember(&p, &k)?;
    let scope = scope_dir(&p)?;
    assert_eq!(std::fs::metadata(&cfg_dir)?.mode() & 0o777, 0o755);
    assert_eq!(
        std::fs::metadata(cfg_dir.join("ssh-grants"))?.mode() & 0o777,
        0o700
    );
    assert_eq!(std::fs::metadata(&scope)?.mode() & 0o777, 0o700);
    assert_eq!(std::fs::metadata(scope.join("rules"))?.mode() & 0o777, 0o600);
    Ok(())
}

#[cfg(unix)]
#[test]
fn scope_isolation_and_hashed_config_file_prevent_cross_scope_access_and_traversal() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let base = tmp.path().canonicalize()?;
    let mut p = make_paths(base.clone(), "first.toml", false);
    let k_db = make_key("dev", "mariadb -e 'SELECT 1'")?;
    let k_pwd = make_key("dev", "pwd")?;

    ssh_grants::remember(&p, &k_db)?;
    ssh_grants::remember(&p, &k_pwd)?;
    assert_eq!(ssh_grants::list(&p)?.len(), 2);

    let db_id = k_db.id(&std::path::absolute(&p.config_file)?, false);
    assert!(!ssh_grants::revoke(&p, "")?);
    assert!(!ssh_grants::revoke(&p, "unknown-id")?);
    assert!(!ssh_grants::revoke(&p, "a\0b\x1b[31m")?);
    let huge = "x".repeat(100_000);
    assert!(!ssh_grants::revoke(&p, &huge)?);

    // Portable flag isolates grants on the same config_file path.
    p.portable = true;
    assert_eq!(ssh_grants::list(&p)?, Vec::<Grant>::new());
    assert!(!ssh_grants::revoke(&p, &db_id)?);
    assert_eq!(ssh_grants::claim(&p, &k_db, || Ok(()))?, Claim::Absent);

    // Different config filename isolates grants in the same config_dir.
    p.portable = false;
    p.config_file = base.join("second.toml");
    assert_eq!(ssh_grants::list(&p)?, Vec::<Grant>::new());
    assert!(!ssh_grants::revoke(&p, &db_id)?);

    // Traversal segments in config_file are hashed into a single 64-hex directory name.
    p.config_file = base.join("a/../b/../../etc/passwd");
    let trav_scope = scope_dir(&p)?;
    assert_eq!(trav_scope.parent(), Some(base.join("ssh-grants").as_path()));
    let leaf = trav_scope
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or("expected UTF-8 scope leaf")?;
    assert_eq!(leaf.len(), 64);
    assert!(
        leaf.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    );
    ssh_grants::remember(&p, &k_pwd)?;
    assert_eq!(ssh_grants::list(&p)?.len(), 1);

    // Back to original scope: revoke db_id, pwd remains; revoke last writes empty valid v1.
    p.config_file = base.join("first.toml");
    assert!(ssh_grants::revoke(&p, &db_id)?);
    assert!(!ssh_grants::revoke(&p, &db_id)?);
    let remaining = ssh_grants::list(&p)?;
    assert_eq!(remaining.len(), 1);
    let pwd_id = remaining.first().ok_or("missing pwd grant")?.id.clone();
    assert!(ssh_grants::revoke(&p, &pwd_id)?);
    assert_eq!(ssh_grants::list(&p)?, Vec::<Grant>::new());
    Ok(())
}

#[cfg(unix)]
#[test]
fn non_utf8_and_nul_config_file_names_do_not_panic() -> TestResult {
    use std::os::unix::ffi::OsStrExt;

    let tmp = tempfile::tempdir()?;
    let base = tmp.path().canonicalize()?;
    let k = make_key("dev", "pwd")?;

    let non_utf8 = std::ffi::OsStr::from_bytes(b"cfg-\xff-test.toml");
    let p_non_utf8 = make_paths(base.clone(), "placeholder.toml", false);
    let p_non_utf8 = AppPaths {
        config_file: base.join(non_utf8),
        ..p_non_utf8
    };
    ssh_grants::remember(&p_non_utf8, &k)?;
    assert_eq!(ssh_grants::list(&p_non_utf8)?.len(), 1);

    let p_nul = make_paths(base, "a\0b.toml", false);
    assert_eq!(ssh_grants::list(&p_nul)?, Vec::<Grant>::new());
    Ok(())
}

#[cfg(unix)]
#[test]
fn cooldown_clamping_enforces_floor_and_ceiling() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let base = tmp.path().canonicalize()?;
    let p = make_paths(base, "malo.toml", false);
    let k = make_key("dev", "pwd")?;
    let id = k.id(&std::path::absolute(&p.config_file)?, false);

    // Default remember immediately starts cooldown.
    ssh_grants::remember(&p, &k)?;
    let mut called = false;
    let first_claim = ssh_grants::claim(&p, &k, || {
        called = true;
        Ok(())
    })?;
    assert!(!called);
    assert!(matches!(
        first_claim,
        Claim::TooSoon(d) if d > Duration::ZERO && d <= Duration::from_secs(DEFAULT_DEV_GRANT_COOLDOWN_SECONDS)
    ));
    // Re-remember within cooldown fails closed.
    assert!(matches!(
        ssh_grants::remember(&p, &k),
        Err(MaloError::Policy(_))
    ));

    // Cooldown below minimum (0, 1) clamps up to MIN_DEV_GRANT_COOLDOWN_SECONDS (15 s).
    let ten_s_ago = now_ns()?.saturating_sub(10_000_000_000);
    write_single_grant(&p, id.clone(), k.alias(), k.label(), ten_s_ago)?;
    assert!(matches!(
        ssh_grants::claim_with_cooldown(&p, &k, 0, || Ok(()))?,
        Claim::TooSoon(d) if d > Duration::ZERO && d <= Duration::from_secs(MIN_DEV_GRANT_COOLDOWN_SECONDS)
    ));
    assert!(matches!(
        ssh_grants::claim_with_cooldown(&p, &k, 1, || Ok(()))?,
        Claim::TooSoon(d) if d > Duration::ZERO && d <= Duration::from_secs(MIN_DEV_GRANT_COOLDOWN_SECONDS)
    ));

    let sixteen_s_ago = now_ns()?.saturating_sub(16_000_000_000);
    write_single_grant(&p, id.clone(), k.alias(), k.label(), sixteen_s_ago)?;
    assert!(matches!(
        ssh_grants::claim_with_cooldown(&p, &k, 60, || Ok(()))?,
        Claim::TooSoon(_)
    ));
    assert_eq!(
        ssh_grants::claim_with_cooldown(&p, &k, MIN_DEV_GRANT_COOLDOWN_SECONDS, || Ok(()))?,
        Claim::Usable
    );

    // Cooldown above maximum (9999) clamps down to MAX_DEV_GRANT_COOLDOWN_SECONDS (300 s).
    let two_hundred_s_ago = now_ns()?.saturating_sub(200_000_000_000);
    write_single_grant(&p, id.clone(), k.alias(), k.label(), two_hundred_s_ago)?;
    assert!(matches!(
        ssh_grants::claim_with_cooldown(&p, &k, 9_999, || Ok(()))?,
        Claim::TooSoon(d) if d > Duration::ZERO && d <= Duration::from_secs(MAX_DEV_GRANT_COOLDOWN_SECONDS)
    ));
    let over_max_ago = now_ns()?.saturating_sub((MAX_DEV_GRANT_COOLDOWN_SECONDS + 2) * 1_000_000_000);
    write_single_grant(&p, id, k.alias(), k.label(), over_max_ago)?;
    assert_eq!(
        ssh_grants::claim_with_cooldown(&p, &k, 9_999, || Ok(()))?,
        Claim::Usable
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn claim_notification_failure_revocation_superseding_and_concurrency() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let base = tmp.path().canonicalize()?;
    let p = make_paths(base, "malo.toml", false);
    let k = make_key("dev", "pwd")?;
    let id = k.id(&std::path::absolute(&p.config_file)?, false);

    let expired = now_ns()?.saturating_sub(120_000_000_000);

    // Failed notify propagates error AND consumes cooldown.
    write_single_grant(&p, id.clone(), k.alias(), k.label(), expired)?;
    let err = ssh_grants::claim(&p, &k, || Err(MaloError::Policy("notify down".into())));
    assert!(matches!(err, Err(MaloError::Policy(_))));
    assert!(matches!(
        ssh_grants::claim(&p, &k, || Ok(()))?,
        Claim::TooSoon(_)
    ));

    // Revoke inside notify succeeds (lock released) and causes claim to fail closed.
    write_single_grant(&p, id.clone(), k.alias(), k.label(), expired)?;
    let revoked_res = ssh_grants::claim(&p, &k, || {
        assert!(ssh_grants::revoke(&p, &id)?);
        Ok(())
    });
    assert!(matches!(revoked_res, Err(MaloError::Policy(_))));
    assert_eq!(ssh_grants::claim(&p, &k, || Ok(()))?, Claim::Absent);

    // Mutating last_used_ns during notify supersedes reservation and fails closed.
    write_single_grant(&p, id.clone(), k.alias(), k.label(), expired)?;
    let superseded = ssh_grants::claim(&p, &k, || {
        let mut rows = ssh_grants::list(&p)?;
        let row = rows.first_mut().ok_or_else(|| MaloError::Policy("missing".into()))?;
        row.last_used_ns = row.last_used_ns.saturating_add(1);
        let encoded = encode_v1(&rows).map_err(|e| MaloError::Policy(e.to_string()))?;
        write_rules(&p, &encoded).map_err(|e| MaloError::Policy(e.to_string()))?;
        Ok(())
    });
    assert!(matches!(superseded, Err(MaloError::Policy(_))));

    // Remember inside notify fails because slot is already reserved.
    write_single_grant(&p, id.clone(), k.alias(), k.label(), expired)?;
    let res = ssh_grants::claim(&p, &k, || {
        assert!(matches!(
            ssh_grants::remember(&p, &k),
            Err(MaloError::Policy(_))
        ));
        Ok(())
    })?;
    assert_eq!(res, Claim::Usable);

    // Concurrent claim burst: strictly 1 Usable winner.
    write_single_grant(&p, id, k.alias(), k.label(), expired)?;
    let outcomes = std::thread::scope(|s| {
        let handles: Vec<_> = (0..8)
            .map(|_| s.spawn(|| ssh_grants::claim(&p, &k, || Ok(()))))
            .collect();
        handles
            .into_iter()
            .filter_map(|h| h.join().ok())
            .collect::<Vec<_>>()
    });
    assert_eq!(outcomes.len(), 8);
    let wins = outcomes
        .iter()
        .filter(|o| matches!(o, Ok(Claim::Usable)))
        .count();
    let absent = outcomes
        .iter()
        .filter(|o| matches!(o, Ok(Claim::Absent)))
        .count();
    assert_eq!(wins, 1);
    assert_eq!(absent, 0);
    assert!(outcomes.iter().all(|o| match o {
        Ok(Claim::Usable | Claim::TooSoon(_)) => true,
        Err(MaloError::Policy(msg)) => msg.contains("occupé"),
        _ => false,
    }));
    Ok(())
}

#[cfg(unix)]
#[test]
fn concurrent_remember_on_fresh_store_and_external_lock_timeout() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let base = tmp.path().canonicalize()?;
    let p = make_paths(base.join("fresh_conc"), "malo.toml", false);
    let k = make_key("dev", "pwd")?;

    let successes = std::thread::scope(|s| {
        let handles: Vec<_> = (0..8).map(|_| s.spawn(|| ssh_grants::remember(&p, &k))).collect();
        handles
            .into_iter()
            .filter_map(|h| h.join().ok()?.ok())
            .count()
    });
    assert_eq!(successes, 1);

    let held = std::fs::File::open(scope_dir(&p)?)?;
    // Sibling tests spawn `malo` subprocesses concurrently; retry briefly if a parallel fork()
    // transiently holds a duplicated O_CLOEXEC descriptor before exec(). A real leaked FD still fails.
    let lock_deadline = std::time::Instant::now() + std::time::Duration::from_millis(500);
    loop {
        match held.try_lock() {
            Ok(()) => break,
            Err(std::fs::TryLockError::WouldBlock)
                if std::time::Instant::now() < lock_deadline =>
            {
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            Err(e) => return Err(format!("failed to lock scope dir: {e:?}").into()),
        }
    }
    match ssh_grants::list(&p) {
        Err(MaloError::Policy(msg)) => assert!(msg.contains("occupé"), "unexpected msg: {msg}"),
        other => return Err(format!("expected busy policy error, got {other:?}").into()),
    }
    drop(held);
    assert_eq!(ssh_grants::list(&p)?.len(), 1);
    Ok(())
}

#[cfg(unix)]
#[test]
fn max_256_entries_rejects_257th_but_allows_updating_existing_grant() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let base = tmp.path().canonicalize()?;
    let p = make_paths(base, "malo.toml", false);
    let k = make_key("dev", "pwd")?;
    let k_id = k.id(&std::path::absolute(&p.config_file)?, false);

    // 256 synthetic rows: adding k as 257th fails closed without losing existing rows.
    let mut full_rows: Vec<Grant> = (0_u32..256)
        .map(|i| Grant {
            id: format!("{i:064x}"),
            alias: "dev".to_owned(),
            label: "pwd".to_owned(),
            last_used_ns: 1_000_000_000,
        })
        .collect();
    write_rules(&p, &encode_v1(&full_rows)?)?;
    assert_eq!(ssh_grants::list(&p)?.len(), 256);
    match ssh_grants::remember(&p, &k) {
        Err(MaloError::Policy(msg)) => assert!(msg.contains("plein"), "unexpected msg: {msg}"),
        other => return Err(format!("expected full store error, got {other:?}").into()),
    }
    assert_eq!(ssh_grants::list(&p)?.len(), 256);

    // Replacing row 0 with k allows updating k in place at 256 entries.
    if let Some(first) = full_rows.first_mut() {
        first.id = k_id;
        first.alias = k.alias().to_owned();
        first.label = k.label().to_owned();
    }
    write_rules(&p, &encode_v1(&full_rows)?)?;
    ssh_grants::remember(&p, &k)?;
    assert_eq!(ssh_grants::list(&p)?.len(), 256);
    Ok(())
}

#[cfg(unix)]
#[test]
fn clock_rollback_blocks_claim_and_remember_but_allows_revoke() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let base = tmp.path().canonicalize()?;
    let p = make_paths(base, "malo.toml", false);
    let k = make_key("dev", "pwd")?;
    let id = k.id(&std::path::absolute(&p.config_file)?, false);

    write_single_grant(&p, id.clone(), k.alias(), k.label(), u64::MAX)?;
    assert!(matches!(
        ssh_grants::claim(&p, &k, || Ok(())),
        Err(MaloError::Policy(_))
    ));
    assert!(matches!(
        ssh_grants::remember(&p, &k),
        Err(MaloError::Policy(_))
    ));
    assert!(ssh_grants::revoke(&p, &id)?);
    assert_eq!(ssh_grants::list(&p)?, Vec::<Grant>::new());
    Ok(())
}

#[cfg(unix)]
#[test]
fn alias_and_label_mismatch_fail_closed_on_claim() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let base = tmp.path().canonicalize()?;
    let p = make_paths(base, "malo.toml", false);
    let k = make_key("dev", "mariadb -e 'SELECT 1'")?;
    let id = k.id(&std::path::absolute(&p.config_file)?, false);

    write_single_grant(&p, id.clone(), "other", k.label(), 1_000_000_000)?;
    assert!(matches!(
        ssh_grants::claim(&p, &k, || Ok(())),
        Err(MaloError::Policy(_))
    ));

    write_single_grant(&p, id, k.alias(), "pwd", 1_000_000_000)?;
    assert!(matches!(
        ssh_grants::claim(&p, &k, || Ok(())),
        Err(MaloError::Policy(_))
    ));
    Ok(())
}

#[cfg(unix)]
#[test]
fn decode_rejects_corrupted_non_canonical_oversized_and_non_utf8_rules() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let base = tmp.path().canonicalize()?;
    let p = make_paths(base, "malo.toml", false);
    let valid_id = "0".repeat(64);
    let valid_row = format!("{valid_id}\tdev\tpwd\t1000\n");
    let v1_body = format!("v1\n{valid_row}");
    let v1_sum = checksum(v1_body.as_bytes());
    let mut bad_sum = v1_sum.clone();
    bad_sum.replace_range(0..1, if v1_sum.starts_with('0') { "1" } else { "0" });

    let with_sum = |body: &str| format!("{}\n{body}", checksum(body.as_bytes()));
    let rows_257 = (0_u32..257)
        .map(|i| format!("{i:064x}\tdev\tpwd\t1000\n"))
        .collect::<String>();

    let cases = [
        String::new(),
        format!("{bad_sum}\n{v1_body}"),
        with_sum("v2\n"),
        with_sum(&format!("v1\r\n{valid_id}\tdev\tpwd\t1000\r\n")),
        with_sum(&format!("{v1_body}\n")),
        with_sum(&format!("v1\n{valid_id}\tdev\tpwd\t01000\n")),
        with_sum(&format!("v1\n{}\tdev\tpwd\t1000\n", "A".repeat(64))),
        with_sum(&format!("v1\n{valid_row}{valid_row}")),
        with_sum(&format!("v1\n{valid_id}\t../bad\tpwd\t1000\n")),
        with_sum(&format!("v1\n{valid_id}\tdev\tinvalid-label\t1000\n")),
        with_sum(&format!("v1\n{valid_id}\tdev\tpwd\n")),
        with_sum(&format!("v1\n{valid_id}\tdev\tpwd\t1000\textra\n")),
        with_sum(&format!("v1\n{rows_257}")),
    ];

    for (idx, payload) in cases.iter().enumerate() {
        write_rules(&p, payload)?;
        assert!(
            matches!(ssh_grants::list(&p), Err(MaloError::Policy(_))),
            "case {idx} must be rejected"
        );
    }

    // Oversized file (> 65_536 bytes) rejected by read_regular_bounded.
    let rules = write_rules(&p, &"a".repeat(65_537))?;
    assert!(matches!(
        ssh_grants::list(&p),
        Err(MaloError::InvalidPath { .. })
    ));

    // Non-UTF-8 payload rejected cleanly.
    std::fs::write(&rules, [0xff_u8, 0xfe, 0x00])?;
    set_mode(&rules, 0o600)?;
    assert!(matches!(ssh_grants::list(&p), Err(MaloError::Io { .. })));
    Ok(())
}

#[cfg(unix)]
#[test]
fn storage_rejects_bad_permissions_hardlinks_symlinks_and_non_regular_files() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let base = tmp.path().canonicalize()?;
    let k = make_key("dev", "pwd")?;

    // Bad rules file modes (0644, 0640, 0604), hardlink, symlink, directory.
    let p = make_paths(base.join("rules_checks"), "malo.toml", false);
    let empty_v1 = encode_v1(&[])?;
    let rules = write_rules(&p, &empty_v1)?;
    let scope = scope_dir(&p)?;
    for mode in [0o644_u32, 0o640, 0o604] {
        set_mode(&rules, mode)?;
        assert!(matches!(
            ssh_grants::list(&p),
            Err(MaloError::Policy(_))
        ));
    }
    set_mode(&rules, 0o600)?;
    let hard = scope.join("hardlink");
    std::fs::hard_link(&rules, &hard)?;
    assert!(matches!(ssh_grants::list(&p), Err(MaloError::Policy(_))));
    std::fs::remove_file(&hard)?;

    let real_copy = scope.join("real_copy");
    std::fs::rename(&rules, &real_copy)?;
    std::os::unix::fs::symlink(&real_copy, &rules)?;
    assert!(matches!(
        ssh_grants::list(&p),
        Err(MaloError::Policy(_) | MaloError::SymlinkRejected(_))
    ));
    std::fs::remove_file(&rules)?;
    std::os::unix::fs::symlink("missing", &rules)?;
    assert!(matches!(
        ssh_grants::list(&p),
        Err(MaloError::Policy(_) | MaloError::SymlinkRejected(_))
    ));
    std::fs::remove_file(&rules)?;
    std::fs::create_dir(&rules)?;
    set_mode(&rules, 0o700)?;
    assert!(matches!(
        ssh_grants::list(&p),
        Err(MaloError::InvalidPath { .. })
    ));
    std::fs::remove_dir(&rules)?;

    // Bad scope_dir mode (0755) and symlink.
    set_mode(&scope, 0o755)?;
    assert!(matches!(ssh_grants::list(&p), Err(MaloError::Policy(_))));
    std::fs::remove_dir_all(&scope)?;
    let decoy = base.join("decoy_scope");
    std::fs::create_dir(&decoy)?;
    set_mode(&decoy, 0o700)?;
    std::os::unix::fs::symlink(&decoy, &scope)?;
    assert!(matches!(ssh_grants::list(&p), Err(MaloError::Policy(_))));
    std::fs::remove_file(&scope)?;

    // Bad ssh-grants dir mode (0750) and non-directory.
    let grants_root = p.config_dir.join("ssh-grants");
    set_mode(&grants_root, 0o750)?;
    assert!(matches!(ssh_grants::list(&p), Err(MaloError::Policy(_))));
    std::fs::remove_dir(&grants_root)?;
    std::fs::write(&grants_root, "not-a-dir")?;
    set_mode(&grants_root, 0o600)?;
    assert!(matches!(ssh_grants::list(&p), Err(MaloError::Policy(_))));

    // World-writable config_dir rejected.
    let ww_cfg = base.join("ww_cfg");
    std::fs::create_dir(&ww_cfg)?;
    set_mode(&ww_cfg, 0o777)?;
    let p_ww = make_paths(ww_cfg, "malo.toml", false);
    assert!(matches!(
        ssh_grants::list(&p_ww),
        Err(MaloError::Policy(_))
    ));

    // Symlink config_dir and symlink ancestor rejected.
    let real_parent = base.join("real_parent");
    std::fs::create_dir(&real_parent)?;
    set_mode(&real_parent, 0o700)?;
    let sym_parent = base.join("sym_parent");
    std::os::unix::fs::symlink(&real_parent, &sym_parent)?;
    let p_sym = make_paths(sym_parent.clone(), "malo.toml", false);
    assert!(matches!(
        ssh_grants::list(&p_sym),
        Err(MaloError::SymlinkRejected(_))
    ));
    let p_sym_anc = make_paths(sym_parent.join("sub"), "malo.toml", false);
    assert!(matches!(
        ssh_grants::remember(&p_sym_anc, &k),
        Err(MaloError::SymlinkRejected(_))
    ));

    // Missing config_dir beneath world-writable non-sticky parent rejected without creating dir.
    let open_parent = base.join("open_parent");
    std::fs::create_dir(&open_parent)?;
    set_mode(&open_parent, 0o777)?;
    let p_open = make_paths(open_parent.join("cfg"), "malo.toml", false);
    assert!(matches!(
        ssh_grants::remember(&p_open, &k),
        Err(MaloError::Policy(_))
    ));
    assert!(!p_open.config_dir.exists());

    // Relative config_dir rejected on create.
    let p_rel = make_paths(PathBuf::from("relative-malo-cfg"), "malo.toml", false);
    assert!(matches!(
        ssh_grants::remember(&p_rel, &k),
        Err(MaloError::InvalidPath { .. })
    ));

    // Regular file in config_dir ancestor rejected on create.
    let blocker = base.join("blocker");
    std::fs::write(&blocker, "x")?;
    let p_block = make_paths(blocker.join("sub"), "malo.toml", false);
    assert!(ssh_grants::remember(&p_block, &k).is_err());
    Ok(())
}
