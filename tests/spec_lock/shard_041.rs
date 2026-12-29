use malo_core::ssh_ops::{
    MAX_MULTI_HOSTS, build_host_ssh_argv, build_ping_argv, build_scp_operation,
    resolve_host_exact_or_prefix, resolve_host_selectors, resolve_jump_spec, split_ssh_target,
};
use malo_core::{Environment, MaloError, SshConfig, SshHost};

use crate::common::TestResult;

fn host(alias: &str, env: Environment, target: &str) -> SshHost {
    SshHost::simple(alias.to_owned(), env, target.to_owned())
}

fn host_with_tags(alias: &str, env: Environment, target: &str, tags: &[&str]) -> SshHost {
    let mut h = host(alias, env, target);
    h.tags = tags.iter().map(|t| (*t).to_owned()).collect();
    h
}

fn host_with_jump(alias: &str, env: Environment, target: &str, jump: &str) -> SshHost {
    let mut h = host(alias, env, target);
    h.jump_host = Some(jump.to_owned());
    h
}

#[test]
fn split_ssh_target_handles_user_host_port_and_ipv6() {
    assert_eq!(split_ssh_target("dev.invalid"), (None, "dev.invalid", None));
    assert_eq!(
        split_ssh_target("ops@dev.invalid"),
        (Some("ops"), "dev.invalid", None)
    );
    assert_eq!(
        split_ssh_target("ops@dev.invalid:2222"),
        (Some("ops"), "dev.invalid", Some("2222"))
    );
    assert_eq!(
        split_ssh_target("[::1]:2222"),
        (None, "::1", Some("2222"))
    );
    assert_eq!(
        split_ssh_target("ops@[2001:db8::1]"),
        (Some("ops"), "2001:db8::1", None)
    );
    assert_eq!(
        split_ssh_target("ops@[::1"),
        (Some("ops"), "[::1", None)
    );
}

#[test]
fn resolve_host_exact_or_prefix_exact_wins_and_ambiguous_errors() -> TestResult {
    let cfg = SshConfig {
        hosts: vec![
            host("web", Environment::Dev, "ops@web.invalid"),
            host("web-2", Environment::Dev, "ops@web2.invalid"),
            host("staging-1", Environment::Staging, "ops@st1.invalid"),
        ],
        ..SshConfig::default()
    };

    assert_eq!(resolve_host_exact_or_prefix(&cfg, "web")?.alias, "web");
    assert_eq!(
        resolve_host_exact_or_prefix(&cfg, "  st  ")?.alias,
        "staging-1"
    );

    let err_empty = resolve_host_exact_or_prefix(&cfg, "   ").err();
    assert!(matches!(err_empty, Some(MaloError::SshRejected(ref m)) if m == "hôte SSH vide"));

    let err_ambig = resolve_host_exact_or_prefix(&cfg, "w").err();
    assert!(matches!(
        err_ambig,
        Some(MaloError::SshRejected(ref m)) if m == "préfixe SSH 'w' ambigu (web, web-2)"
    ));

    let err_missing = resolve_host_exact_or_prefix(&cfg, "missing").err();
    assert!(matches!(
        err_missing,
        Some(MaloError::SshRejected(ref m)) if m == "hôte SSH inconnu : 'missing'"
    ));
    Ok(())
}

#[test]
fn resolve_host_selectors_combines_tags_prefixes_dedup_and_cap() -> TestResult {
    assert_eq!(MAX_MULTI_HOSTS, 10);

    let mut hosts = vec![
        host_with_tags("web-1", Environment::Dev, "ops@w1.invalid", &["web"]),
        host_with_tags("web-2", Environment::Dev, "ops@w2.invalid", &["web"]),
        host_with_tags("db-1", Environment::Staging, "ops@db1.invalid", &["db"]),
    ];
    for i in 0..10 {
        hosts.push(host_with_tags(
            &format!("ten-{i}"),
            Environment::Dev,
            &format!("ops@ten-{i}.invalid"),
            &["ten", "eleven"],
        ));
    }
    hosts.push(host_with_tags(
        "eleven-extra",
        Environment::Dev,
        "ops@extra.invalid",
        &["eleven"],
    ));
    let cfg = SshConfig {
        hosts,
        ..SshConfig::default()
    };

    let selected = resolve_host_selectors(&cfg, "#web, db-1, web-1, ,")?;
    let aliases: Vec<&str> = selected.iter().map(|h| h.alias.as_str()).collect();
    assert_eq!(aliases, vec!["web-1", "web-2", "db-1"]);

    assert_eq!(resolve_host_selectors(&cfg, "#ten,#ten")?.len(), 10);

    assert!(matches!(
        resolve_host_selectors(&cfg, "").err(),
        Some(MaloError::SshRejected(ref m)) if m == "sélecteur d'hôtes SSH vide"
    ));
    assert!(matches!(
        resolve_host_selectors(&cfg, " , , ").err(),
        Some(MaloError::SshRejected(ref m)) if m == "aucun hôte SSH sélectionné"
    ));
    assert!(matches!(
        resolve_host_selectors(&cfg, "#nope").err(),
        Some(MaloError::SshRejected(ref m)) if m == "aucun hôte SSH trouvé pour le tag '#nope'"
    ));
    assert!(matches!(
        resolve_host_selectors(&cfg, "#eleven").err(),
        Some(MaloError::SshRejected(ref m)) if m == "trop d'hôtes sélectionnés (> plafond 10)"
    ));
    Ok(())
}

#[test]
fn resolve_jump_spec_expands_order_prod_rules_cycles_and_depth() -> TestResult {
    let outer = host("outer", Environment::Dev, "ops@outer.invalid");
    let inner = host_with_jump("inner", Environment::Dev, "ops@inner.invalid", "outer");
    let app = host_with_jump("app", Environment::Dev, "ops@app.invalid", "inner");
    let plain = host("plain", Environment::Dev, "ops@plain.invalid");
    let empty_jump = host_with_jump("empty-j", Environment::Dev, "ops@ej.invalid", " , ");

    let prod_bastion = host("prod-bastion", Environment::Prod, "ops@PROD.INVALID.:22");
    let prod_app = host_with_jump(
        "prod-app",
        Environment::Prod,
        "ops@papp.invalid",
        "prod-bastion",
    );
    let dev_to_prod_alias = host_with_jump(
        "d2p-alias",
        Environment::Dev,
        "ops@d2p.invalid",
        "prod-bastion",
    );
    let dev_to_prod_raw = host_with_jump(
        "d2p-raw",
        Environment::Dev,
        "ops@d2pr.invalid",
        "other@prod.invalid:2222",
    );

    let self_cycle = host_with_jump("self-c", Environment::Dev, "ops@sc.invalid", "self-c");
    let c1 = host_with_jump("c1", Environment::Dev, "ops@c1.invalid", "c2");
    let c2 = host_with_jump("c2", Environment::Dev, "ops@c2.invalid", "c1");

    let cfg = SshConfig {
        hosts: vec![
            outer,
            inner,
            app.clone(),
            plain.clone(),
            empty_jump.clone(),
            prod_bastion,
            prod_app.clone(),
            dev_to_prod_alias.clone(),
            dev_to_prod_raw.clone(),
            self_cycle.clone(),
            c1.clone(),
            c2,
        ],
        ..SshConfig::default()
    };

    assert_eq!(
        resolve_jump_spec(&cfg, &app)?,
        Some("ops@outer.invalid,ops@inner.invalid".to_owned())
    );
    assert_eq!(resolve_jump_spec(&cfg, &plain)?, None);
    assert_eq!(resolve_jump_spec(&cfg, &empty_jump)?, None);
    // Intentional: prod-to-prod ProxyJump is allowed.
    assert_eq!(
        resolve_jump_spec(&cfg, &prod_app)?,
        Some("ops@PROD.INVALID.:22".to_owned())
    );
    assert!(matches!(
        resolve_jump_spec(&cfg, &dev_to_prod_alias).err(),
        Some(MaloError::SshRejected(ref m)) if m.contains("PROD") && m.contains("prod-bastion")
    ));
    assert!(matches!(
        resolve_jump_spec(&cfg, &dev_to_prod_raw).err(),
        Some(MaloError::SshRejected(ref m)) if m.contains("PROD")
    ));
    assert!(matches!(
        resolve_jump_spec(&cfg, &self_cycle).err(),
        Some(MaloError::SshRejected(ref m)) if m.contains("boucle")
    ));
    assert!(matches!(
        resolve_jump_spec(&cfg, &c1).err(),
        Some(MaloError::SshRejected(ref m)) if m.contains("boucle")
    ));

    // Depth 5 passes; depth 6 is rejected.
    let mut depth_hosts = vec![host("h5", Environment::Dev, "ops@h5.invalid")];
    for (a, parent) in [("h4", "h5"), ("h3", "h4"), ("h2", "h3"), ("h1", "h2")] {
        depth_hosts.push(host_with_jump(
            a,
            Environment::Dev,
            &format!("ops@{a}.invalid"),
            parent,
        ));
    }
    let h0 = host_with_jump("h0", Environment::Dev, "ops@h0.invalid", "h1");
    let depth_cfg_ok = SshConfig {
        hosts: depth_hosts.clone(),
        ..SshConfig::default()
    };
    assert_eq!(
        resolve_jump_spec(&depth_cfg_ok, &h0)?,
        Some(
            "ops@h5.invalid,ops@h4.invalid,ops@h3.invalid,ops@h2.invalid,ops@h1.invalid".to_owned()
        )
    );

    if let Some(h5) = depth_hosts.first_mut() {
        h5.jump_host = Some("h6".to_owned());
    }
    depth_hosts.push(host("h6", Environment::Dev, "ops@h6.invalid"));
    let depth_cfg_err = SshConfig {
        hosts: depth_hosts,
        ..SshConfig::default()
    };
    assert!(matches!(
        resolve_jump_spec(&depth_cfg_err, &h0).err(),
        Some(MaloError::SshRejected(ref m)) if m.contains("trop profonde (max 5)")
    ));

    // Exactly 16 valid resolved hops succeeds.
    let cfg_16 = SshConfig {
        hosts: vec![
            host_with_jump(
                "j1",
                Environment::Dev,
                "ops@j1.invalid",
                "r1.invalid,r2.invalid,r3.invalid,r4.invalid,r5.invalid",
            ),
            host_with_jump(
                "j2",
                Environment::Dev,
                "ops@j2.invalid",
                "r6.invalid,r7.invalid,r8.invalid,r9.invalid,r10.invalid",
            ),
            host_with_jump(
                "j3",
                Environment::Dev,
                "ops@j3.invalid",
                "r11.invalid,r12.invalid,r13.invalid",
            ),
        ],
        ..SshConfig::default()
    };
    let app_16 = host_with_jump("app16", Environment::Dev, "ops@app16.invalid", "j1,j2,j3");
    let resolved_16 = resolve_jump_spec(&cfg_16, &app_16)?;
    let hop_count = resolved_16.as_deref().map(|s| s.split(',').count());
    assert_eq!(hop_count, Some(16));
    Ok(())
}

#[test]
fn build_host_ssh_argv_batch_interactive_ipv6_and_prod_opt_in() -> TestResult {
    let bastion = host("bastion", Environment::Dev, "ops@bastion.invalid");
    let mut target = host_with_jump("v6", Environment::Dev, "ops@[::1]:2222", "bastion");
    target.identity_file = Some("/tmp/id_ed25519".to_owned());

    let prod = host("prod-1", Environment::Prod, "ops@prod.invalid");
    let cfg = SshConfig {
        allow_prod_approved: true,
        hosts: vec![bastion, target.clone(), prod.clone()],
        ..SshConfig::default()
    };

    assert_eq!(
        build_host_ssh_argv(&cfg, &target, false)?,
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
            "BatchMode=no",
            "-o",
            "RequestTTY=no",
            "-J",
            "ops@bastion.invalid",
            "-i",
            "/tmp/id_ed25519",
            "-p",
            "2222",
            "--",
            "ops@::1",
        ]
    );

    assert_eq!(
        build_host_ssh_argv(&cfg, &target, true)?,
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
            "BatchMode=no",
            "-J",
            "ops@bastion.invalid",
            "-i",
            "/tmp/id_ed25519",
            "-p",
            "2222",
            "--",
            "ops@::1",
        ]
    );

    assert!(build_host_ssh_argv(&cfg, &prod, false).is_ok());
    Ok(())
}

#[test]
fn build_ping_argv_prod_gating_and_hardened_options() -> TestResult {
    let dev = host("dev-1", Environment::Dev, "ops@dev.invalid:2222");
    let prod = host("prod-1", Environment::Prod, "ops@prod.invalid");

    let cfg_default = SshConfig {
        hosts: vec![dev.clone(), prod.clone()],
        ..SshConfig::default()
    };
    assert!(matches!(
        build_ping_argv(&cfg_default, &prod).err(),
        Some(MaloError::SshRejected(ref m)) if m.contains("bloqué par défaut")
    ));

    let cfg_ro = SshConfig {
        allow_prod_readonly: true,
        hosts: vec![prod.clone()],
        ..SshConfig::default()
    };
    assert!(build_ping_argv(&cfg_ro, &prod).is_ok());

    let cfg_approved = SshConfig {
        allow_prod_approved: true,
        hosts: vec![prod.clone()],
        ..SshConfig::default()
    };
    assert!(build_ping_argv(&cfg_approved, &prod).is_ok());

    assert_eq!(
        build_ping_argv(&cfg_default, &dev)?,
        vec![
            "-o",
            "BatchMode=yes",
            "-o",
            "ConnectTimeout=5",
            "-o",
            "ForwardAgent=no",
            "-o",
            "ForwardX11=no",
            "-o",
            "ClearAllForwardings=yes",
            "-o",
            "ControlMaster=no",
            "-o",
            "PermitLocalCommand=no",
            "-o",
            "RequestTTY=no",
            "-p",
            "2222",
            "--",
            "ops@dev.invalid",
            "true",
        ]
    );
    Ok(())
}

#[test]
fn build_scp_operation_upload_download_ipv6_and_validation() -> TestResult {
    let cfg = SshConfig {
        allow_prod_readonly: true,
        allow_prod_approved: true,
        hosts: vec![
            host("dev", Environment::Dev, "ops@[::1]:2222"),
            host("d", Environment::Dev, "ops@d.invalid"),
            host("prod-1", Environment::Prod, "ops@prod.invalid"),
        ],
        ..SshConfig::default()
    };

    let up = build_scp_operation(&cfg, "./local/a:b", "dev:/tmp/out")?;
    assert_eq!(up.host_alias, "dev");
    assert_eq!(up.environment, Environment::Dev);
    assert_eq!(up.direction, "envoi (local -> distant)");
    assert_eq!(
        up.argv,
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
            "BatchMode=no",
            "-P",
            "2222",
            "--",
            "./local/a:b",
            "ops@[::1]:/tmp/out",
        ]
    );
    assert_eq!(
        up.summary,
        "scp ./local/a:b -> dev:/tmp/out (envoi (local -> distant))"
    );

    // Single-letter declared alias takes precedence over Windows drive-letter heuristics.
    let down = build_scp_operation(&cfg, "d:/tmp/in", "./out")?;
    assert_eq!(down.host_alias, "d");
    assert_eq!(down.direction, "téléchargement (distant -> local)");
    assert_eq!(
        down.argv,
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
            "BatchMode=no",
            "--",
            "ops@d.invalid:/tmp/in",
            "./out",
        ]
    );
    assert_eq!(
        down.summary,
        "scp d:/tmp/in -> ./out (téléchargement (distant -> local))"
    );

    assert!(matches!(
        build_scp_operation(&cfg, "dev:/a", "d:/b").err(),
        Some(MaloError::SshRejected(ref m)) if m.contains("distant-à-distant")
    ));
    assert!(matches!(
        build_scp_operation(&cfg, "./a", "./b").err(),
        Some(MaloError::SshRejected(ref m)) if m.contains("aucun hôte distant")
    ));
    // Prod scp stays blocked even when allow_prod_readonly and allow_prod_approved are enabled.
    assert!(matches!(
        build_scp_operation(&cfg, "./a", "prod-1:/tmp/a").err(),
        Some(MaloError::SshRejected(ref m))
            if m == "transfert scp sur l'hôte PROD 'prod-1' bloqué par défaut"
    ));

    for bad_local in ["", "-r", " -r", "a\0b", "a\nb", "a\u{202E}b"] {
        assert!(
            build_scp_operation(&cfg, bad_local, "dev:/tmp/out").is_err(),
            "expected local path rejected: {bad_local:?}"
        );
    }
    if !cfg!(windows) {
        assert!(build_scp_operation(&cfg, r"C:\tmp\file", "dev:/tmp/out").is_err());
    }

    for bad_remote in [
        "",
        "-r",
        "/tmp/a b",
        "/tmp/café",
        "/tmp/a;id",
        "/tmp/a$b",
        "/tmp/a*b",
        "/tmp/a~b",
        "/tmp/a#b",
        "/tmp/a!b",
    ] {
        let remote = format!("dev:{bad_remote}");
        assert!(
            build_scp_operation(&cfg, "./local", &remote).is_err(),
            "expected remote path rejected: {bad_remote:?}"
        );
    }
    Ok(())
}
