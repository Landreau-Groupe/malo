use crate::common::TestResult;
use malo_core::config::{Environment, SshConfig, SshHost};
use malo_core::error::MaloError;
use malo_core::ssh_ops::{
    TunnelOperation, build_copy_id_argv, build_tunnel_operation, export_openssh_config,
    parse_openssh_config,
};

fn sample_ssh_config() -> SshConfig {
    let mut cfg = SshConfig::default();
    cfg.hosts.push(SshHost {
        alias: "bastion".to_owned(),
        environment: Environment::Dev,
        target: "ops@bastion.example.invalid:2222".to_owned(),
        tags: vec!["infra".to_owned()],
        description: "Bastion dev".to_owned(),
        jump_host: None,
        identity_file: Some("~/.ssh/id_dev".to_owned()),
        password_secret: None,
    });
    cfg.hosts.push(SshHost {
        alias: "db-dev".to_owned(),
        environment: Environment::Dev,
        target: "postgres@10.0.0.9".to_owned(),
        tags: vec!["db".to_owned()],
        description: "DB dev".to_owned(),
        jump_host: Some("bastion".to_owned()),
        identity_file: Some("~/.ssh/id_db".to_owned()),
        password_secret: None,
    });
    cfg.hosts.push(SshHost {
        alias: "staging-v6".to_owned(),
        environment: Environment::Staging,
        target: "ops@[2001:db8::1]:2222".to_owned(),
        tags: vec!["staging".to_owned()],
        description: "Staging IPv6".to_owned(),
        jump_host: Some("bastion".to_owned()),
        identity_file: Some("~/.ssh/id_staging".to_owned()),
        password_secret: None,
    });
    cfg.hosts.push(SshHost {
        alias: "prod-web".to_owned(),
        environment: Environment::Prod,
        target: "deploy@prod.example.invalid".to_owned(),
        tags: vec!["prod".to_owned()],
        description: "Prod web".to_owned(),
        jump_host: None,
        identity_file: None,
        password_secret: Some("ssh-prod-web".to_owned()),
    });
    cfg.hosts.push(SshHost {
        alias: "prod-v6".to_owned(),
        environment: Environment::Prod,
        target: "deploy@[::1]:2222".to_owned(),
        tags: vec!["prod".to_owned()],
        description: "Prod IPv6".to_owned(),
        jump_host: None,
        identity_file: None,
        password_secret: None,
    });
    cfg
}

fn find_host<'a>(cfg: &'a SshConfig, alias: &str) -> Result<&'a SshHost, String> {
    cfg.hosts
        .iter()
        .find(|h| h.alias == alias)
        .ok_or_else(|| format!("missing host {alias}"))
}

#[test]
fn tunnel_accepts_port_pair_host_ipv6_and_staging_with_hardened_argv() -> TestResult {
    let cfg = sample_ssh_config();
    let db = find_host(&cfg, "db-dev")?;
    let staging = find_host(&cfg, "staging-v6")?;

    let single: TunnelOperation = build_tunnel_operation(&cfg, db, " 5432 ")?;
    assert_eq!(single.host_alias, "db-dev");
    assert_eq!(single.environment, Environment::Dev);
    assert_eq!(single.forward_spec, "127.0.0.1:5432:127.0.0.1:5432");
    assert_eq!(
        single.argv,
        vec![
            "-F",
            "none",
            "-N",
            "-T",
            "-o",
            "GatewayPorts=no",
            "-o",
            "ExitOnForwardFailure=yes",
            "-o",
            "ForwardAgent=no",
            "-o",
            "ForwardX11=no",
            "-o",
            "PermitLocalCommand=no",
            "-o",
            "BatchMode=no",
            "-L",
            "127.0.0.1:5432:127.0.0.1:5432",
            "-J",
            "ops@bastion.example.invalid:2222",
            "-i",
            "~/.ssh/id_db",
            "--",
            "postgres@10.0.0.9",
        ]
    );

    let pair = build_tunnel_operation(&cfg, db, "15432:5432")?;
    assert_eq!(pair.forward_spec, "127.0.0.1:15432:127.0.0.1:5432");

    let explicit = build_tunnel_operation(&cfg, db, "15432:10.0.0.20:5432")?;
    assert_eq!(explicit.forward_spec, "127.0.0.1:15432:10.0.0.20:5432");

    let v6 = build_tunnel_operation(&cfg, staging, "15432:[2001:db8::2]:5432")?;
    assert_eq!(v6.environment, Environment::Staging);
    assert_eq!(v6.forward_spec, "127.0.0.1:15432:[2001:db8::2]:5432");
    assert!(v6.argv.windows(2).any(|w| w == ["-p", "2222"]));
    assert_eq!(v6.argv.last().map(String::as_str), Some("ops@2001:db8::1"));
    assert_eq!(
        v6.argv.get(v6.argv.len().saturating_sub(2)).map(String::as_str),
        Some("--")
    );
    Ok(())
}

#[test]
fn tunnel_rejects_invalid_specs_ports_and_user_at_host() -> TestResult {
    let cfg = sample_ssh_config();
    let db = find_host(&cfg, "db-dev")?;

    assert_eq!(
        build_tunnel_operation(&cfg, db, "1")?.forward_spec,
        "127.0.0.1:1:127.0.0.1:1"
    );
    assert_eq!(
        build_tunnel_operation(&cfg, db, "65535")?.forward_spec,
        "127.0.0.1:65535:127.0.0.1:65535"
    );

    for bad in [
        "",
        "   ",
        "0",
        "05432",
        "65536",
        "-1",
        "5432:0",
        "5432:080",
        "5432:10.0.0.1",
        "5432:ops@10.0.0.1:5432",
        "5432:a:b:c",
        "5432:[::1",
        "5432:[not-ipv6]:5432",
        "5432::5432",
        "5432:-oProxyCommand=id:5432",
        "5432:10.0.0.1:5432:99",
    ] {
        let res = build_tunnel_operation(&cfg, db, bad);
        assert!(
            matches!(res, Err(MaloError::SshRejected(_))),
            "expected SshRejected for {bad:?}, got {res:?}"
        );
    }

    let err = build_tunnel_operation(&cfg, db, "80\u{001B}[31m")
        .err()
        .ok_or("expected error for ANSI port")?;
    assert!(!err.to_string().contains('\u{001B}'));
    Ok(())
}

#[test]
fn tunnel_blocks_prod_host_and_prod_pivot_even_with_opt_in_flags() -> TestResult {
    let mut cfg = sample_ssh_config();
    cfg.allow_prod_approved = true;
    cfg.allow_prod_readonly = true;

    let prod = find_host(&cfg, "prod-web")?;
    let dev = find_host(&cfg, "db-dev")?;

    let Err(MaloError::SshRejected(prod_msg)) = build_tunnel_operation(&cfg, prod, "5432") else {
        return Err("expected prod tunnel rejection".into());
    };
    assert!(prod_msg.contains("PROD"));

    for spec in [
        "5432:prod.example.invalid:5432",
        "5432:PROD.EXAMPLE.INVALID.:5432",
        "5432:PROD-WEB:5432",
        "5432:[0:0:0:0:0:0:0:1]:5432",
    ] {
        let Err(MaloError::SshRejected(msg)) = build_tunnel_operation(&cfg, dev, spec) else {
            return Err(format!("expected prod pivot rejection for {spec}").into());
        };
        assert!(msg.contains("pivot de tunnel SSH"), "unexpected msg: {msg}");
    }

    let dev_via_prod = SshHost {
        alias: "dev-via-prod".to_owned(),
        environment: Environment::Dev,
        target: "ops@10.0.0.30".to_owned(),
        tags: Vec::new(),
        description: String::new(),
        jump_host: Some("prod-web".to_owned()),
        identity_file: None,
        password_secret: None,
    };
    assert!(matches!(
        build_tunnel_operation(&cfg, &dev_via_prod, "5432"),
        Err(MaloError::SshRejected(_))
    ));
    Ok(())
}

#[test]
fn copy_id_builds_hardened_argv_and_blocks_prod_and_backslash() -> TestResult {
    let mut cfg = sample_ssh_config();
    cfg.allow_prod_approved = true;
    cfg.allow_prod_readonly = true;

    let staging = find_host(&cfg, "staging-v6")?;
    let argv = build_copy_id_argv(&cfg, staging)?;
    assert_eq!(
        argv,
        vec![
            "-o",
            "ForwardAgent=no",
            "-o",
            "ForwardX11=no",
            "-o",
            "PermitLocalCommand=no",
            "-o",
            "ClearAllForwardings=yes",
            "-o",
            "ProxyJump=ops@bastion.example.invalid:2222",
            "-i",
            "~/.ssh/id_staging",
            "-p",
            "2222",
            "--",
            "ops@2001:db8::1",
        ]
    );
    assert!(!argv.iter().any(|a| a == "-J" || a == "-F"));

    let prod = find_host(&cfg, "prod-web")?;
    let Err(MaloError::SshRejected(prod_msg)) = build_copy_id_argv(&cfg, prod) else {
        return Err("expected prod copy-id rejection".into());
    };
    assert!(prod_msg.contains("PROD"));

    let backslash_host = SshHost {
        alias: "win-key".to_owned(),
        environment: Environment::Dev,
        target: "ops@10.0.0.40".to_owned(),
        tags: Vec::new(),
        description: String::new(),
        jump_host: None,
        identity_file: Some(r"dir\id_dev".to_owned()),
        password_secret: None,
    };
    let bs_err = build_copy_id_argv(&cfg, &backslash_host)
        .err()
        .ok_or("expected backslash IdentityFile rejection")?;
    assert!(
        matches!(bs_err, MaloError::Config(_) | MaloError::SshRejected(_)),
        "unexpected error variant: {bs_err:?}"
    );
    assert!(bs_err.to_string().contains("IdentityFile"));

    let dev_via_prod = SshHost {
        alias: "dev-via-prod".to_owned(),
        environment: Environment::Dev,
        target: "ops@10.0.0.41".to_owned(),
        tags: Vec::new(),
        description: String::new(),
        jump_host: Some("prod-web".to_owned()),
        identity_file: None,
        password_secret: None,
    };
    assert!(matches!(
        build_copy_id_argv(&cfg, &dev_via_prod),
        Err(MaloError::SshRejected(_))
    ));
    Ok(())
}

#[test]
fn parse_openssh_config_semantics_first_match_wildcards_match_and_ipv6() -> TestResult {
    let raw = concat!(
        "# global comment\r\n",
        "Host *\r\n",
        "    User wildcard-user\r\n",
        "Host app1 *.skip ?one !neg app2\r",
        "    hostname=10.0.0.5 # inline\r",
        "    HostName second.example.invalid\n",
        "    USER ops\n",
        "    User ignored\n",
        "    pOrT = 22\n",
        "    Port 2222\n",
        "    proxyjump bastion\n",
        "    ProxyJump other-bastion\n",
        "    identityfile \"~/.ssh/id_app\"\n",
        "    IdentityFile \"~/.ssh/id_ignored\"\n",
        "    ProxyCommand sh -c id\n",
        "    LocalCommand id\n",
        "    Include ~/.ssh/extra\n",
        "Match all\n",
        "    HostName leaked.example.invalid\n",
        "Host v6-bare\n",
        "    HostName ::1\n",
        "    User root\n",
        "    Port 2222\n",
        "Host v6-brack\n",
        "    HostName [::1]\n",
        "    Port 2200\n",
        "Host fallback-alias\n",
        "    ProxyJump bad;jump\n",
        "    IdentityFile ~/.ssh/bad;key\n",
        "Host bad-port\n",
        "    HostName 10.0.0.6\n",
        "    Port 70000\n",
        "Host bad-host\n",
        "    HostName invalid host\n",
        "Host -leading-dash\n",
        "    HostName 10.0.0.7\n",
    );

    let parsed = parse_openssh_config(raw, Environment::Staging);
    let aliases: Vec<&str> = parsed.iter().map(|h| h.alias.as_str()).collect();
    assert_eq!(aliases, vec!["app1", "app2", "v6-bare", "v6-brack", "fallback-alias"]);

    let app1 = parsed.first().ok_or("missing app1")?;
    assert_eq!(app1.environment, Environment::Staging);
    assert_eq!(app1.target, "ops@10.0.0.5");
    assert_eq!(app1.jump_host.as_deref(), Some("bastion"));
    assert_eq!(app1.identity_file.as_deref(), Some("~/.ssh/id_app"));
    assert!(app1.tags.is_empty());
    assert!(app1.description.is_empty());
    assert!(app1.password_secret.is_none());

    let v6_bare = parsed.get(2).ok_or("missing v6-bare")?;
    assert_eq!(v6_bare.target, "root@[::1]:2222");

    let v6_brack = parsed.get(3).ok_or("missing v6-brack")?;
    assert_eq!(v6_brack.target, "[::1]:2200");

    let fallback = parsed.get(4).ok_or("missing fallback-alias")?;
    assert_eq!(fallback.target, "fallback-alias");
    assert!(fallback.jump_host.is_none());
    assert!(fallback.identity_file.is_none());
    Ok(())
}

#[test]
fn export_openssh_config_sanitizes_quotes_omits_secrets_and_roundtrips() -> TestResult {
    let hosts = vec![
        SshHost {
            alias: "v6-node".to_owned(),
            environment: Environment::Prod,
            target: "ops@[2001:db8::1]:2222".to_owned(),
            tags: vec!["internal-tag".to_owned()],
            description: "Note\nHost evil\n    ProxyCommand id\u{001B}[31m\u{202E}".to_owned(),
            jump_host: Some(" bastion1 , , bastion2 ".to_owned()),
            identity_file: Some("~/my keys/id_dev".to_owned()),
            password_secret: Some("ssh-dev-secret-ref".to_owned()),
        },
        SshHost {
            alias: "plain-node".to_owned(),
            environment: Environment::Dev,
            target: "dev.example.invalid".to_owned(),
            tags: Vec::new(),
            description: String::new(),
            jump_host: Some(" , ".to_owned()),
            identity_file: Some("~/.ssh/id_plain".to_owned()),
            password_secret: None,
        },
    ];

    let exported = export_openssh_config(&hosts);
    assert!(exported.starts_with("# Généré par malo ssh host export\n"));
    assert!(!exported.contains("ssh-dev-secret-ref"));
    assert!(!exported.contains("internal-tag"));
    assert!(!exported.contains('\u{001B}'));
    assert!(!exported.contains('\u{202E}'));
    assert!(!exported.lines().any(|l| l == "Host evil"));
    assert!(exported.contains("# Note Host evil     ProxyCommand id\n"));
    assert!(exported.contains("    HostName 2001:db8::1\n"));
    assert!(exported.contains("    User ops\n"));
    assert!(exported.contains("    Port 2222\n"));
    assert!(exported.contains("    ProxyJump bastion1,bastion2\n"));
    assert!(exported.contains("    IdentityFile \"~/my keys/id_dev\"\n"));
    assert!(exported.contains("    IdentityFile ~/.ssh/id_plain\n"));
    assert_eq!(exported.matches("ProxyJump").count(), 1);

    let roundtrip = parse_openssh_config(&exported, Environment::Dev);
    assert_eq!(roundtrip.len(), 2);
    let first = roundtrip.first().ok_or("missing roundtrip host 0")?;
    let second = roundtrip.get(1).ok_or("missing roundtrip host 1")?;
    assert_eq!(first.alias, "v6-node");
    assert_eq!(first.target, "ops@[2001:db8::1]:2222");
    assert_eq!(first.jump_host.as_deref(), Some("bastion1,bastion2"));
    assert_eq!(first.identity_file.as_deref(), Some("~/my keys/id_dev"));
    assert_eq!(second.alias, "plain-node");
    assert_eq!(second.target, "dev.example.invalid");
    assert!(second.jump_host.is_none());
    assert_eq!(second.identity_file.as_deref(), Some("~/.ssh/id_plain"));
    Ok(())
}
