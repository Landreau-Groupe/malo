use crate::common::TestResult;
use malo_core::config::{Environment, SshConfig, SshHost};
use malo_core::ssh_ops::{build_tunnel_operation, export_openssh_config};

/// HARDENING-ID: shard_042-H01 | RISK: Injection | TARGET: crates/malo-core/src/ssh_ops.rs:613 build_tunnel_operation
/// `normalized_ssh_hostname` (called by `build_tunnel_operation`) does not unwrap RFC 4291
/// IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`), allowing a non-prod tunnel spec to bypass the
/// prod-pivot guard in both directions.
#[test]
fn tunnel_blocks_ipv4_mapped_ipv6_prod_pivot() -> TestResult {
    let mut cfg = SshConfig::default();
    cfg.hosts.push(SshHost::simple(
        "dev".to_owned(),
        Environment::Dev,
        "ops@dev.example.invalid".to_owned(),
    ));
    cfg.hosts.push(SshHost::simple(
        "prod-v4".to_owned(),
        Environment::Prod,
        "deploy@10.0.0.5".to_owned(),
    ));
    cfg.hosts.push(SshHost::simple(
        "prod-v6mapped".to_owned(),
        Environment::Prod,
        "deploy@[::ffff:192.0.2.50]".to_owned(),
    ));

    let dev = cfg
        .hosts
        .first()
        .ok_or("missing dev host")?;

    assert!(
        build_tunnel_operation(&cfg, dev, "5432:[::ffff:10.0.0.5]:5432").is_err(),
        "tunnel pivot to IPv4-mapped IPv6 of prod IPv4 host must be rejected"
    );
    assert!(
        build_tunnel_operation(&cfg, dev, "5432:[::FFFF:0a00:0005]:5432").is_err(),
        "tunnel pivot to hex IPv4-mapped IPv6 of prod IPv4 host must be rejected"
    );
    assert!(
        build_tunnel_operation(&cfg, dev, "5432:192.0.2.50:5432").is_err(),
        "tunnel pivot to IPv4 form of IPv4-mapped IPv6 prod host must be rejected"
    );
    Ok(())
}

/// HARDENING-ID: shard_042-H02 | RISK: IO | TARGET: crates/malo-core/src/ssh_ops.rs:887 export_openssh_config
/// Unlike `jump_host` (which checks `!clean_jump.is_empty()`), `export_openssh_config` emits a
/// malformed empty `IdentityFile ` directive when `identity_file` is whitespace-only or contains
/// only stripped control/bidi characters.
#[test]
fn export_openssh_config_omits_empty_or_control_only_identity_file() -> TestResult {
    let hosts = vec![
        SshHost {
            alias: "blank-id".to_owned(),
            environment: Environment::Dev,
            target: "ops@10.0.0.10".to_owned(),
            tags: Vec::new(),
            description: String::new(),
            jump_host: None,
            identity_file: Some("   ".to_owned()),
            password_secret: None,
        },
        SshHost {
            alias: "bidi-id".to_owned(),
            environment: Environment::Dev,
            target: "ops@10.0.0.11".to_owned(),
            tags: Vec::new(),
            description: String::new(),
            jump_host: None,
            identity_file: Some("\u{202E}\u{0007}".to_owned()),
            password_secret: None,
        },
    ];

    let exported = export_openssh_config(&hosts);
    assert!(
        !exported.lines().any(|line| line.trim() == "IdentityFile"),
        "export_openssh_config must not emit an empty IdentityFile directive:\n{exported}"
    );
    Ok(())
}
