use malo_ui::backend::MaloBackend;

#[cfg(target_os = "linux")]
use crate::common::TestResult;

#[cfg(target_os = "linux")]
fn linux_paths_under(root: &std::path::Path) -> TestResult<malo_os::AppPaths> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    let cfg_dir = root.join("cfg");
    let state_dir = root.join("state");
    for d in [&cfg_dir, &state_dir] {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(d)?;
        std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(malo_os::AppPaths {
        portable: true,
        config_dir: cfg_dir.clone(),
        state_dir: state_dir.clone(),
        runtime_dir: state_dir.clone(),
        config_file: cfg_dir.join("malo.toml"),
        audit_file: state_dir.join("audit.jsonl"),
        audit_state_file: state_dir.join("audit.state"),
        audit_anchor_file: state_dir.join("audit.head"),
        vault_file: cfg_dir.join("vault.enc.json"),
        vault_key_file: cfg_dir.join("vault.key"),
        socket_file: state_dir.join("malo.sock"),
    })
}

#[cfg(target_os = "linux")]
fn linux_platform() -> malo_os::PlatformInfo {
    malo_os::PlatformInfo {
        os_name: "Linux",
        is_wsl2: false,
        flavor: malo_core::paths::OsPathFlavor::Linux,
        is_elevated: Some(false),
        has_gui_session: false,
    }
}

/// HARDENING-ID: shard_065-H01 | RISK: IO | TARGET: crates/malo-ui/src/backend.rs:580 MaloBackend::refresh_grants
#[cfg(target_os = "linux")]
#[test]
fn refresh_grants_surfaces_boot_grants_store_errors() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path().canonicalize()?;
    let paths = linux_paths_under(&root)?;

    // Place a regular file where the private `boot-grants` directory belongs so
    // `boot_grants::list` fails deterministically while `ssh_grants::list` returns Ok([]).
    std::fs::write(paths.config_dir.join("boot-grants"), "corrupted-non-dir")?;
    assert!(malo_os::ssh_grants::list(&paths).is_ok());
    assert!(malo_os::boot_grants::list(&paths).is_err());

    let backend = MaloBackend::load(&paths, &linux_platform());
    assert!(
        !backend.grant_error.is_empty(),
        "boot_grants::list failure must populate grant_error instead of being silently swallowed"
    );
    Ok(())
}

/// HARDENING-ID: shard_065-H02 | RISK: Injection | TARGET: crates/malo-ui/src/backend.rs:585 MaloBackend::refresh_grants
#[cfg(target_os = "linux")]
#[test]
fn refresh_grants_sanitizes_boot_grant_display_fields() -> TestResult {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};

    let tmp = tempfile::tempdir()?;
    let root = tmp.path().canonicalize()?;
    let paths = linux_paths_under(&root)?;

    let boot_raw = std::fs::read_to_string("/proc/sys/kernel/random/boot_id")?;
    let boot_token = format!("linux:{}", boot_raw.trim());

    let mut identity = vec![u8::from(paths.portable)];
    identity.extend_from_slice(
        std::path::absolute(&paths.config_file)?
            .as_os_str()
            .as_encoded_bytes(),
    );
    let boot_root = paths.config_dir.join("boot-grants");
    let scope_dir = boot_root.join(malo_core::ssh_grants::checksum(&identity));
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&scope_dir)?;
    std::fs::set_permissions(&boot_root, std::fs::Permissions::from_mode(0o700))?;
    std::fs::set_permissions(&scope_dir, std::fs::Permissions::from_mode(0o700))?;

    let id = malo_os::boot_grants::compute_id("ssh_exec", "dev", "ls");
    let dirty_scope = "dev\u{001B}[31m\u{202E}X";
    let dirty_label = "ok\u{001B}]0;title\u{0007}\u{202E}Y";
    let body = format!(
        "v1\t{boot_token}\n{id}\tssh_exec\t{dirty_scope}\t{dirty_label}\t1700000000\t1\n"
    );
    let content = format!(
        "{}\n{body}",
        malo_core::ssh_grants::checksum(body.as_bytes())
    );
    let rules_path = scope_dir.join("rules");
    std::fs::write(&rules_path, content)?;
    std::fs::set_permissions(&rules_path, std::fs::Permissions::from_mode(0o600))?;

    let backend = MaloBackend::load(&paths, &linux_platform());
    assert_eq!(backend.boot_grants.len(), 1);
    let view = &backend.boot_grants[0];
    assert!(
        !view.scope.contains('\u{001B}') && !view.scope.contains('\u{202E}'),
        "BootGrantView.scope must strip ANSI/bidi control chars, got {:?}",
        view.scope
    );
    assert!(
        !view.label.contains('\u{001B}')
            && !view.label.contains('\u{0007}')
            && !view.label.contains('\u{202E}'),
        "BootGrantView.label must strip ANSI/bidi control chars, got {:?}",
        view.label
    );
    Ok(())
}

/// HARDENING-ID: shard_065-H03 | RISK: IO | TARGET: crates/malo-ui/src/backend.rs:516 MaloBackend::reload_audit_cache
#[test]
fn reload_audit_cache_preserves_synthetic_demo_backend() {
    let mut demo = MaloBackend::synthetic_demo();
    assert!(demo.is_synthetic);
    let before_detail = demo.audit_status_detail.clone();
    let before_rows = demo.snapshot().recent_audit.len();
    assert_eq!(before_rows, 3);

    // Must be a no-op for synthetic in-memory backends, matching refresh_grants().
    demo.reload_audit_cache();
    assert_eq!(
        demo.snapshot().recent_audit.len(),
        before_rows,
        "reload_audit_cache must not wipe synthetic demo rows by reading /home/demo"
    );
    assert_eq!(demo.audit_status_detail, before_detail);
}
