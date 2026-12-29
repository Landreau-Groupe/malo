use crate::common::TestResult;
#[cfg(unix)]
use malo_core::config::MAX_DEV_GRANT_COOLDOWN_SECONDS;
#[cfg(unix)]
use malo_core::ssh::{SshFilterOutcome, evaluate_ssh_for_host};
#[cfg(unix)]
use malo_core::ssh_grants::{candidate, checksum};
#[cfg(unix)]
use malo_core::{Environment, SshConfig, SshHost};
#[cfg(unix)]
use malo_os::AppPaths;
#[cfg(unix)]
use malo_os::ssh_grants::{self, Claim, Grant};

#[cfg(unix)]
fn q_setup() -> std::result::Result<(tempfile::TempDir, AppPaths, malo_core::ssh_grants::GrantKey), Box<dyn std::error::Error>> {
    let tmp = tempfile::tempdir()?;
    let config_dir = tmp.path().canonicalize()?;
    let config_file = config_dir.join("malo.toml");
    let p = AppPaths {
        portable: false,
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
    };
    let host = SshHost::simple("dev".to_owned(), Environment::Dev, "dev.invalid".to_owned());
    let cfg = SshConfig {
        allow_raw_approved: true,
        ..Default::default()
    };
    let SshFilterOutcome::AllowedForApproval(req) =
        evaluate_ssh_for_host(&cfg, &host, "diagnostic", &["pwd".to_owned()])
    else {
        return Err("expected AllowedForApproval".into());
    };
    let key = candidate("dev", &host, &req).ok_or("expected dev grant candidate")?;
    Ok((tmp, p, key))
}

#[cfg(unix)]
fn q_write_rules(p: &AppPaths, rows: &[Grant]) -> std::result::Result<(), Box<dyn std::error::Error>> {
    use std::fmt::Write as _;
    use std::os::unix::fs::PermissionsExt;

    let mut identity = vec![u8::from(p.portable)];
    identity.extend_from_slice(
        std::path::absolute(&p.config_file)?
            .as_os_str()
            .as_encoded_bytes(),
    );
    let grants_root = p.config_dir.join("ssh-grants");
    let scope = grants_root.join(checksum(&identity));
    std::fs::create_dir_all(&scope)?;
    std::fs::set_permissions(&p.config_dir, std::fs::Permissions::from_mode(0o700))?;
    std::fs::set_permissions(&grants_root, std::fs::Permissions::from_mode(0o700))?;
    std::fs::set_permissions(&scope, std::fs::Permissions::from_mode(0o700))?;
    let mut body = String::from("v1\n");
    for g in rows {
        writeln!(
            body,
            "{}\t{}\t{}\t{}",
            g.id, g.alias, g.label, g.last_used_ns
        )?;
    }
    let rules = scope.join("rules");
    std::fs::write(&rules, format!("{}\n{body}", checksum(body.as_bytes())))?;
    std::fs::set_permissions(&rules, std::fs::Permissions::from_mode(0o600))?;
    Ok(())
}

/// QUARANTINE: crates/malo-os/src/ssh_grants.rs:57 | Remembered dev SSH grants never expire by age and the 256-entry store rejects new grants with "plein" instead of evicting stale entries | Should unused dev SSH grants expire automatically after a max-age TTL or be LRU-evicted when the 256-entry store is full?
#[test]
#[ignore = "QUARANTINE_PREPROD: Business/security decision on grant max-age TTL and eviction policy at MAX=256"]
fn dev_grant_max_age_ttl_and_full_store_eviction_policy() -> TestResult {
    #[cfg(unix)]
    {
        let (_tmp, p, k) = q_setup()?;
        let id = k.id(&std::path::absolute(&p.config_file)?, p.portable);
        let mut rows: Vec<Grant> = (0_u32..256)
            .map(|i| Grant {
                id: if i == 0 {
                    id.clone()
                } else {
                    format!("{i:064x}")
                },
                alias: k.alias().to_owned(),
                label: k.label().to_owned(),
                // Epoch + 1 s (decades old).
                last_used_ns: 1_000_000_000,
            })
            .collect();
        q_write_rules(&p, &rows)?;
        // Alternative policy: decades-old unused grant would be treated as expired/absent.
        assert_eq!(ssh_grants::claim(&p, &k, || Ok(()))?, Claim::Absent);
        if let Some(first) = rows.first_mut() {
            first.id = format!("{:064x}", 0_u32);
        }
        q_write_rules(&p, &rows)?;
        ssh_grants::remember(&p, &k)?;
    }
    Ok(())
}

/// QUARANTINE: crates/malo-os/src/ssh_grants.rs:21 | window_ns silently clamps cooldown_seconds above MAX_DEV_GRANT_COOLDOWN_SECONDS (300 s) down to 300 s on direct library calls | Should remember_with_cooldown and claim_with_cooldown reject cooldown_seconds > 300 with an error (matching config.rs) instead of silently shortening the cooldown?
#[test]
#[ignore = "QUARANTINE_PREPROD: API policy question on clamping vs rejecting cooldown_seconds > MAX_DEV_GRANT_COOLDOWN_SECONDS"]
fn cooldown_above_max_bound_clamping_vs_rejection_policy() -> TestResult {
    #[cfg(unix)]
    {
        let (_tmp, p, k) = q_setup()?;
        let over_max = MAX_DEV_GRANT_COOLDOWN_SECONDS.saturating_add(60);
        assert!(ssh_grants::remember_with_cooldown(&p, &k, over_max).is_err());
    }
    Ok(())
}
