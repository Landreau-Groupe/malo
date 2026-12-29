use malo_core::ipc_proto::{ApprovalKind, ApprovalRequest, IPC_PROTOCOL_VERSION};
use malo_core::ssh::RiskLevel;

use crate::common::{TestResult, path_str, run_malo, stdout_str};

/// QUARANTINE: crates/malo-cli/src/commands/guard/broker.rs:216 | Broker::read() reuses request::approval() which sets allow_until_reboot = true even though broker.rs never checks or records boot grants and audits "aucun droit persistant" | Should Broker::read() set allow_until_reboot = false so the N3 pop-up does not offer an unpersisted reboot-grant toggle?
#[test]
#[ignore = "QUARANTINE_PREPROD: confirm whether N3 broker should disable allow_until_reboot or persist per-UID boot grants"]
fn n3_broker_allow_until_reboot_toggle_semantics() -> TestResult {
    let nonce = malo_os::generate_nonce_hex()?;
    let req = ApprovalRequest {
        version: IPC_PROTOCOL_VERSION,
        id: format!("read-{}", nonce.get(..16).unwrap_or(&nonce)),
        nonce,
        kind: ApprovalKind::FileAccess,
        target: "/protected/report.txt".to_owned(),
        action: "read".to_owned(),
        risk: RiskLevel::Dangereux,
        caller_pid: std::process::id(),
        caller_ppid: 1,
        caller_cmd_untrusted: "malo guard request · UID 1000 · lecture unique".to_owned(),
        reason_unverified: "verification".to_owned(),
        timeout_seconds: 120,
        allow_ttl_seconds: 0,
        dev_grant_cooldown_seconds: 0,
        allow_until_reboot: true,
        commands: Vec::new(),
    };
    assert!(!req.allow_until_reboot);
    Ok(())
}

/// QUARANTINE: crates/malo-cli/src/commands/guard/broker.rs:246-252 | Broker::serve() rejects peer.uid == 0 and peer.gid == 0 before branching on PROBE vs READ, so root and gid-0 users get BLOCKED on PROBE (malo guard test-rule exits 2 for non-L3-matched paths) | Should PROBE remain blocked for peer.uid == 0 and peer.gid == 0 even though it opens no file?
#[test]
#[ignore = "QUARANTINE_PREPROD: confirm whether N3 PROBE should accept uid 0 or gid 0 callers"]
fn n3_broker_probe_rejects_root_and_gid_zero() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let cfg_dir = tmp.path().join("cfg");
    std::fs::create_dir_all(&cfg_dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&cfg_dir, std::fs::Permissions::from_mode(0o700))?;
    }
    let cfg_file = cfg_dir.join("malo.toml");
    std::fs::write(&cfg_file, malo_core::MaloConfig::default().to_toml_string()?)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&cfg_file, std::fs::Permissions::from_mode(0o600))?;
    }
    let note = tmp.path().join("note.txt");
    std::fs::write(&note, b"synthetic")?;
    let out = run_malo(
        &cfg_file,
        &["guard", "test-rule", path_str(&note)?, "read"],
    )?;
    assert_eq!(out.status.code(), Some(0));
    assert!(stdout_str(&out).contains("AUTORISÉ"));
    Ok(())
}

/// QUARANTINE: crates/malo-cli/src/commands/guard/broker.rs:256 | PROBE calls self.policy.evaluate_any_action() as root (euid 0) without caller traverse checks, exposing a PROTECTED/NO_RULE/BLOCKED metadata/symlink oracle on directories unreadable by peer.uid | Should PROBE restrict canonicalization to paths traversable by peer.uid/peer.gid?
#[test]
#[ignore = "QUARANTINE_PREPROD: decide whether root-privileged PROBE canonicalization oracle is acceptable"]
fn n3_broker_probe_root_canonicalization_oracle() -> TestResult {
    Ok(())
}

/// QUARANTINE: crates/malo-cli/src/commands/guard/broker.rs:29,53,286 | Broker binds Linux abstract socket b"malo.guard.read.v1" (no Unix mode bits), letting a pre-boot unprivileged squatter deny broker startup and official reads (no path leak due to peer.uid == 0 check at line 115) | Should the N3 broker stay on the abstract namespace or move to a root-owned filesystem socket under /run/malo/?
#[test]
#[ignore = "QUARANTINE_PREPROD: evaluate migrating abstract socket malo.guard.read.v1 to /run/malo filesystem socket"]
fn n3_broker_abstract_socket_squatting_tradeoff() -> TestResult {
    Ok(())
}

/// QUARANTINE: crates/malo-cli/src/commands/guard/broker.rs:170-175 | broker::protected() returns Ok(false) silently for relative, non-UTF-8, and >4096-byte paths, allowing malo guard test-rule to report AUTORISÉ if local guard.enabled = false while root-only L3 is active | Should broker::protected() return Err on invalid/oversized/non-UTF-8 paths instead of Ok(false)?
#[test]
#[ignore = "QUARANTINE_PREPROD: confirm whether broker::protected should fail closed with Err on oversized or non-UTF-8 paths"]
fn n3_broker_protected_returns_false_for_invalid_paths() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let cfg_dir = tmp.path().join("cfg");
    std::fs::create_dir_all(&cfg_dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&cfg_dir, std::fs::Permissions::from_mode(0o700))?;
    }
    let mut cfg = malo_core::MaloConfig::default();
    cfg.guard.enabled = false;
    let cfg_file = cfg_dir.join("malo.toml");
    std::fs::write(&cfg_file, cfg.to_toml_string()?)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&cfg_file, std::fs::Permissions::from_mode(0o600))?;
    }
    let oversized = format!("/{}", "a".repeat(4097));
    let out = run_malo(
        &cfg_file,
        &["guard", "test-rule", &oversized, "read"],
    )?;
    assert_eq!(out.status.code(), Some(1));
    Ok(())
}
