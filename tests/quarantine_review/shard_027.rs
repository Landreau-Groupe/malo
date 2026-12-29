use crate::common::TestResult;
use malo_core::config::{
    Environment, MaloConfig, SshHost, default_ssh_password_secret_name, validate_ssh_alias,
    validate_ssh_target,
};
use malo_core::paths::OsPathFlavor;

/// QUARANTINE: crates/malo-core/src/config.rs:950 | validate_jump_dfs checks only found.environment.is_prod() for alias hops, skipping prod_hostnames check when a dev alias shares the same IP/hostname as a prod host | Should a dev alias sharing a prod hostname/IP be forbidden as a ProxyJump hop for non-prod hosts?
#[test]
#[ignore = "QUARANTINE_PREPROD: confirm whether a dev alias sharing a prod IP/hostname is allowed as a non-prod ProxyJump hop"]
fn quarantine_dev_alias_sharing_prod_hostname_as_jump_hop() -> TestResult {
    let mut cfg = MaloConfig::default();
    cfg.ssh.hosts.push(SshHost::simple(
        "prod-db".to_owned(),
        Environment::Prod,
        "ops@192.0.2.10:22".to_owned(),
    ));
    cfg.ssh.hosts.push(SshHost::simple(
        "shared-dev".to_owned(),
        Environment::Dev,
        "dev@192.0.2.10:2222".to_owned(),
    ));
    let mut dev = SshHost::simple(
        "dev-app".to_owned(),
        Environment::Dev,
        "dev@192.0.2.20".to_owned(),
    );
    dev.jump_host = Some("shared-dev".to_owned());
    cfg.ssh.hosts.push(dev);

    assert!(cfg.validate(OsPathFlavor::Linux).is_err());
    Ok(())
}

/// QUARANTINE: crates/malo-core/src/config.rs:1043 | default_ssh_password_secret_name strips trailing '.'/'-' only when name.len() > MAX_SECRET_NAME_BYTES, so valid aliases ending in '.' with len <= 60 fail vault validation while len 61 succeeds | Should trailing '.'/'-' be stripped unconditionally or disallowed in validate_ssh_alias?
#[test]
#[ignore = "QUARANTINE_PREPROD: confirm whether trailing-dot SSH aliases should be stripped unconditionally or rejected by validate_ssh_alias"]
fn quarantine_default_ssh_password_secret_name_trailing_dot_cliff() -> TestResult {
    assert!(validate_ssh_alias("srv.").is_ok());
    let name_61 = format!("{}.", "a".repeat(60));
    assert!(default_ssh_password_secret_name(&name_61).is_ok());
    assert!(default_ssh_password_secret_name("srv.").is_ok());
    Ok(())
}

/// QUARANTINE: crates/malo-core/src/config.rs:1124 | validate_ssh_target accepts leading-zero ports like "ops@host:022" whereas build_ssh_target_from_parts rejects "022" | Should validate_ssh_target also reject leading-zero port numbers for consistency?
#[test]
#[ignore = "QUARANTINE_PREPROD: confirm whether validate_ssh_target should reject leading-zero ports like build_ssh_target_from_parts"]
fn quarantine_validate_ssh_target_leading_zero_port() -> TestResult {
    assert!(validate_ssh_target("ops@host:022").is_err());
    Ok(())
}

/// QUARANTINE: crates/malo-core/src/config.rs:716 | validate_ssh checks only host.description.len() <= 256 without rejecting ANSI/control/bidi chars (unlike vault entry descriptions), relying on display-site sanitization | Should config validation reject control/ANSI/bidi chars in host.description?
#[test]
#[ignore = "QUARANTINE_PREPROD: confirm whether host.description should reject ANSI/control/bidi chars at config validation time"]
fn quarantine_host_description_rejects_unsafe_display_chars() -> TestResult {
    let mut cfg = MaloConfig::default();
    let mut h = SshHost::simple(
        "dev-1".to_owned(),
        Environment::Dev,
        "dev@192.0.2.1".to_owned(),
    );
    h.description = "ok\u{001B}[31mred\u{202E}".to_owned();
    cfg.ssh.hosts.push(h);

    assert!(cfg.validate(OsPathFlavor::Linux).is_err());
    Ok(())
}
