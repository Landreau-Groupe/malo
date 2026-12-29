use crate::common::TestResult;
use malo_core::config::{Environment, MaloConfig, SshHost};
use malo_core::paths::OsPathFlavor;

/// HARDENING-ID: shard_027-H01 | RISK: Injection | TARGET: crates/malo-core/src/config.rs:885 normalized_ssh_hostname
#[test]
fn hardening_jump_chain_blocks_ipv4_mapped_ipv6_prod_target() -> TestResult {
    // Forward direction: PROD host uses IPv4, non-PROD host jumps via IPv4-mapped IPv6 forms.
    for mapped_hop in [
        "ops@[::ffff:192.0.2.10]",
        "ops@[::ffff:c000:020a]",
        "ops@[0:0:0:0:0:ffff:192.0.2.10]",
    ] {
        let mut cfg = MaloConfig::default();
        cfg.ssh.hosts.push(SshHost::simple(
            "prod-db".to_owned(),
            Environment::Prod,
            "ops@192.0.2.10".to_owned(),
        ));
        let mut dev = SshHost::simple(
            "dev-box".to_owned(),
            Environment::Dev,
            "dev@192.0.2.20".to_owned(),
        );
        dev.jump_host = Some(mapped_hop.to_owned());
        cfg.ssh.hosts.push(dev);

        assert!(
            cfg.validate(OsPathFlavor::Linux).is_err(),
            "non-PROD ProxyJump via {mapped_hop} must be blocked when 192.0.2.10 is PROD"
        );
    }

    // Reverse direction: PROD host uses IPv4-mapped IPv6, non-PROD host jumps via plain IPv4.
    let mut rev_cfg = MaloConfig::default();
    rev_cfg.ssh.hosts.push(SshHost::simple(
        "prod-db".to_owned(),
        Environment::Prod,
        "ops@[::ffff:192.0.2.10]".to_owned(),
    ));
    let mut rev_dev = SshHost::simple(
        "dev-box".to_owned(),
        Environment::Dev,
        "dev@192.0.2.20".to_owned(),
    );
    rev_dev.jump_host = Some("ops@192.0.2.10".to_owned());
    rev_cfg.ssh.hosts.push(rev_dev);

    assert!(
        rev_cfg.validate(OsPathFlavor::Linux).is_err(),
        "non-PROD ProxyJump via ops@192.0.2.10 must be blocked when [::ffff:192.0.2.10] is PROD"
    );
    Ok(())
}
