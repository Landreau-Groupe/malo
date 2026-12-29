/// QUARANTINE: crates/malo-os/src/guard_read.rs:176 | pin() restricts allowed filesystem magics to ext*, XFS, Btrfs, overlayfs, and tmpfs, rejecting other local filesystems (e.g., f2fs, zfs, bcachefs, WSL2 9p) | Should additional local Linux filesystems be added to the pin() allowlist, or remain unconditionally rejected?
#[ignore = "QUARANTINE_PREPROD: policy tradeoff on closed fs_type allowlist in guard_read::pin"]
#[test]
fn quarantine_guard_read_closed_fs_type_allowlist() -> crate::common::TestResult {
    let src = std::fs::read_to_string(
        crate::common::repo_root().join("crates/malo-os/src/guard_read.rs"),
    )?;
    assert!(src.contains("0xef53 | 0x5846_5342 | 0x9123_683e | 0x794c_7630 | 0x0102_1994"));
    Ok(())
}

/// QUARANTINE: crates/malo-os/src/guard_read.rs:80 | drop_rights() calls SYS_setgroups(0, 0) to clear all supplementary groups instead of loading the peer's supplementary groups, so broker-mediated reads fail for files accessible only via a supplementary group | Should PendingRead::for_peer keep clearing all supplementary groups (restricting reads to owner/primary-group/world-readable files), or apply the peer's supplementary groups from the account database?
#[ignore = "QUARANTINE_PREPROD: security vs usability tradeoff clearing supplementary groups in for_peer"]
#[test]
fn quarantine_guard_read_for_peer_clears_supplementary_groups() -> crate::common::TestResult {
    let src = std::fs::read_to_string(
        crate::common::repo_root().join("crates/malo-os/src/guard_read.rs"),
    )?;
    assert!(src.contains("libc::syscall(libc::SYS_setgroups, 0usize, 0usize)"));
    Ok(())
}
