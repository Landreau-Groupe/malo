use malo_core::ssh::{RiskLevel, SshFilterOutcome, evaluate_ssh_for_host};
use malo_core::ssh_grants::{
    GrantKey, can_remember_command, candidate, checksum, command_label, valid_alias, valid_label,
};
use malo_core::{Environment, SshConfig, SshHost};

use crate::common::TestResult;

const READ_COMMANDS: &[&str] = &[
    "pwd",
    "hostname",
    "whoami",
    "id",
    "uptime",
    "uname",
    "uname -a",
    "df -h",
    "free -h",
    "ls",
    "ls -l",
    "ls -la",
    "date",
    "ss -tlnp",
    "ss -tulnp",
    "ss -tln",
];

fn is_lower_hex_64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[test]
fn checksum_matches_known_sha256_vectors() {
    let empty = checksum(b"");
    assert_eq!(
        empty,
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert!(is_lower_hex_64(&empty));

    let abc = checksum(b"abc");
    assert_eq!(
        abc,
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert!(is_lower_hex_64(&abc));
}

#[test]
fn valid_label_accepts_only_bounded_grant_labels() {
    for &label in READ_COMMANDS {
        assert!(valid_label(label), "expected valid READ label: {label}");
    }
    for label in [
        "mariadb (lecture)",
        "docker (lecture)",
        "systemd (lecture)",
        "git (lecture)",
    ] {
        assert!(valid_label(label), "expected valid category label: {label}");
    }
    for bad in [
        "",
        "PWD",
        "pwd ",
        "mariadb",
        "docker ps",
        "docker (ecriture)",
        "sudo",
        "mariadb (lecture)\n",
        "git (lecture)\0",
    ] {
        assert!(!valid_label(bad), "expected invalid label: {bad:?}");
    }
}

#[test]
fn valid_alias_enforces_current_length_and_charset_rules() {
    let max_alias = "a".repeat(128);
    let over_alias = "a".repeat(129);
    for ok in ["a", "0", "dev-01.local_2", max_alias.as_str(), "a..b"] {
        assert!(valid_alias(ok), "expected valid alias: {ok:?}");
    }
    for bad in [
        "",
        over_alias.as_str(),
        "-dev",
        ".dev",
        "_dev",
        "tag:dev",
        "dev host",
        "dev/1",
        "d\u{00e9}v",
        "dev\0",
        "dev\n",
    ] {
        assert!(!valid_alias(bad), "expected invalid alias: {bad:?}");
    }
}

#[test]
fn command_label_partitions_non_critical_and_critical_grammars() {
    for &cmd in READ_COMMANDS {
        assert_eq!(command_label(cmd, false), Some(cmd));
        assert!(can_remember_command(cmd, false));
        assert_eq!(command_label(cmd, true), None);
        assert!(!can_remember_command(cmd, true));
    }

    let max_name = "a".repeat(96);
    let docker_logs_max = format!("docker logs -n 1 {max_name}");
    for cmd in [
        "docker ps",
        "docker ps -a",
        "docker stats --no-stream",
        "docker version",
        "docker info",
        "docker logs leo-web",
        "docker logs --tail=1 --timestamps -t --no-color a.b_c-1",
        "docker logs -n 500 leo-web",
        "docker logs leo-web --tail 25",
        docker_logs_max.as_str(),
    ] {
        assert_eq!(command_label(cmd, false), Some("docker (lecture)"), "{cmd}");
        assert!(valid_label("docker (lecture)"));
        assert_eq!(command_label(cmd, true), None, "{cmd}");
        assert!(!can_remember_command(cmd, true), "{cmd}");
    }

    for cmd in [
        "docker compose ps",
        "docker compose ps -a",
        "docker compose logs backend",
        "docker compose logs --tail=50 --no-color backend",
        "docker compose logs -n 1 -t web",
        "docker compose logs --tail 500 web",
    ] {
        assert_eq!(command_label(cmd, true), Some("docker (lecture)"), "{cmd}");
        assert_eq!(command_label(cmd, false), None, "{cmd}");
        assert!(!can_remember_command(cmd, false), "{cmd}");
    }

    let systemctl_max = format!("systemctl status {max_name}");
    for cmd in [
        "systemctl status nginx",
        "systemctl is-active nginx.service",
        "systemctl is-enabled php-fpm@8.2.service",
        "systemctl status nginx --no-pager",
        "systemctl --no-pager status nginx",
        systemctl_max.as_str(),
        "journalctl -u nginx",
        "journalctl --unit=php-fpm@8.2.service --lines=200 --no-pager",
        "journalctl -n 1 -u app",
    ] {
        assert_eq!(
            command_label(cmd, false),
            Some("systemd (lecture)"),
            "{cmd}"
        );
        assert!(valid_label("systemd (lecture)"));
        assert_eq!(command_label(cmd, true), None, "{cmd}");
    }

    for cmd in [
        "git status",
        "git status --short",
        "git status -s",
        "git branch",
        "git branch --show-current",
        "git rev-parse HEAD",
        "git rev-parse --short HEAD",
        "git rev-parse --abbrev-ref HEAD",
        "git log -n 1",
        "git log --max-count=50 --oneline --stat",
        "git log --stat --oneline -n 10",
    ] {
        assert_eq!(command_label(cmd, false), Some("git (lecture)"), "{cmd}");
        assert!(valid_label("git (lecture)"));
        assert_eq!(command_label(cmd, true), None, "{cmd}");
    }

    let max_id = "a".repeat(64);
    let mariadb_max_db = format!("mariadb -e 'SHOW TABLES FROM {max_id}'");
    for cmd in [
        "mariadb --version",
        "mariadb -V",
        "mariadb -e 'SELECT 1'",
        "mariadb -e 'select 1;'",
        "mariadb -e \"SELECT VERSION()\"",
        "mariadb -e 'SELECT DATABASE()'",
        "mariadb -e 'SELECT NOW()'",
        "mariadb -e 'SHOW TABLES'",
        "mariadb -e 'SHOW DATABASES'",
        "mariadb -e 'SHOW STATUS'",
        "mariadb -e 'SHOW TABLES FROM app'",
        "mariadb -e 'SHOW TABLES IN app'",
        "mariadb -e 'DESCRIBE app.users'",
        "mariadb -e 'DESC users'",
        "mariadb -e 'SELECT COUNT(*) FROM app.users'",
        "mariadb -e 'SHOW COLUMNS FROM app.users'",
        "mariadb -e 'SHOW INDEX FROM users'",
        "mariadb -N -B --skip-column-names --batch --database=dev -e 'SHOW TABLES'",
        "mariadb dev --execute='SELECT 1'",
        "mariadb --execute \"SHOW TABLES\"",
        mariadb_max_db.as_str(),
    ] {
        assert_eq!(command_label(cmd, true), Some("mariadb (lecture)"), "{cmd}");
        assert!(valid_label("mariadb (lecture)"));
        assert_eq!(command_label(cmd, false), None, "{cmd}");
        assert!(!can_remember_command(cmd, false), "{cmd}");
    }
}

#[test]
fn command_label_rejects_boundary_and_syntax_violations() {
    let over_id = format!("mariadb -e 'SHOW TABLES FROM {}'", "a".repeat(65));
    let over_name = "a".repeat(97);
    let docker_over = format!("docker logs {over_name}");
    let systemd_over = format!("systemctl status {over_name}");

    for cmd in [
        "",
        "pwd ",
        "sudo id",
        "sh",
        "ls *",
        "ls\n",
        "ls\0",
        "mariadb",
        "mariadb -N --version",
        "mariadb -e 'SELECT 1;;'",
        "mariadb -e 'SELECT 1; DROP TABLE x'",
        "mariadb -e 'SELECT * FROM x'",
        "mariadb -e 'SELECT 1' extra",
        "mariadb -e 'SELECT 1\"",
        "mariadb -e  'SELECT 1'",
        "mariadb --database=a b -e 'SELECT 1'",
        "mariadb --database= -e 'SELECT 1'",
        "mariadb --database=a-b -e 'SELECT 1'",
        "mariadb -e 'SHOW TABLES FROM a.b'",
        "mariadb -e 'DESCRIBE a.b.c'",
        "mariadb -pfoo -e 'SELECT 1'",
        "mariadb --host=other -e 'SELECT 1'",
        "mariadb -e 'SELECT 1' | cat",
        "mariadb -e \"SELECT $(id)\"",
        "mariadb -e 'SELECT 1'\n",
        "mariadb -e 'SELECT 1'\0",
        over_id.as_str(),
        "docker inspect leo-web",
        "docker compose config",
        "docker compose up",
        "docker compose exec web sh",
        "docker logs -f leo-web",
        "docker logs --follow leo-web",
        "docker logs --tail 0 leo-web",
        "docker logs --tail 501 leo-web",
        "docker logs --tail=10 -n 10 leo-web",
        "docker logs --tail",
        "docker logs",
        "docker logs  leo-web",
        "docker logs leo-web ",
        "docker logs a b",
        "docker logs a..b",
        "docker logs .hidden",
        "docker logs _hidden",
        "docker logs -bad",
        "docker logs leo-web\u{202e}",
        docker_over.as_str(),
        "systemctl restart nginx",
        "systemctl is-active nginx --no-pager",
        "systemctl status ../evil",
        "systemctl status @tpl.service",
        "systemctl status a..b",
        "systemctl status",
        "systemctl  status nginx",
        systemd_over.as_str(),
        "journalctl --no-pager",
        "journalctl -u nginx -f",
        "journalctl -u nginx --file=/etc/shadow",
        "journalctl -u nginx -n 0",
        "journalctl -u nginx -n 201",
        "journalctl -u nginx --lines=201",
        "journalctl -u nginx -u cron",
        "journalctl -u nginx --unit=cron",
        "journalctl -u nginx -n 5 --lines=5",
        "journalctl -u",
        "journalctl -u nginx -n",
        "journalctl -u nginx  -n 5",
        "journalctl -u nginx\u{001b}[31m",
        "git log",
        "git log --oneline",
        "git log -n 0",
        "git log -n 51",
        "git log --max-count=51",
        "git log -n 5 -n 10",
        "git log -n 5 --max-count=10",
        "git log -n 5 --oneline --oneline",
        "git log -n 5 --stat --stat",
        "git log -n 5 --format=%H",
        "git log -n 5 -p",
        "git -c core.sshCommand=id status",
        "git -C /tmp status",
        "git status ",
        "git log  -n 5",
        "git log -n",
        "git log -n 5\t",
    ] {
        assert!(!can_remember_command(cmd, false), "must reject non-crit {cmd:?}");
        assert!(!can_remember_command(cmd, true), "must reject crit {cmd:?}");
    }
}

#[test]
fn candidate_and_grant_key_enforce_dev_policy_and_digest_inputs() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let cfg_a = tmp.path().join("a.toml");
    let cfg_b = tmp.path().join("b.toml");

    let mut host = SshHost::simple("dev".into(), Environment::Dev, "dev.invalid".into());
    let default_cfg = SshConfig::default();
    let raw_cfg = SshConfig {
        allow_raw_approved: true,
        allow_prod_approved: true,
        ..Default::default()
    };

    // Strict-mode dev commands succeed without allow_raw_approved.
    for cmd in ["pwd", "docker ps", "git status --short"] {
        let out = evaluate_ssh_for_host(&default_cfg, &host, "check", &[cmd.into()]);
        let SshFilterOutcome::AllowedForApproval(prep) = out else {
            return Err(format!("expected AllowedForApproval for {cmd}: {out:?}").into());
        };
        assert!(!prep.requires_critical_popup);
        let key = candidate("dev", &host, &prep)
            .ok_or_else(|| format!("expected grant candidate for {cmd}"))?;
        assert_eq!(key.alias(), "dev");
        assert!(valid_label(key.label()));
    }

    // Raw-approved commands are blocked by default and rememberable when opt-in is enabled.
    for (cmd, expected_label) in [
        ("mariadb -e 'SELECT 1'", "mariadb (lecture)"),
        ("docker compose ps", "docker (lecture)"),
    ] {
        assert!(matches!(
            evaluate_ssh_for_host(&default_cfg, &host, "check", &[cmd.into()]),
            SshFilterOutcome::Blocked { .. }
        ));
        let out = evaluate_ssh_for_host(&raw_cfg, &host, "check", &[cmd.into()]);
        let SshFilterOutcome::AllowedForApproval(prep) = out else {
            return Err(format!("expected AllowedForApproval for {cmd}: {out:?}").into());
        };
        assert!(prep.requires_critical_popup);
        assert_eq!(prep.overall_risk, RiskLevel::Dangereux);
        let key = candidate("dev", &host, &prep)
            .ok_or_else(|| format!("expected grant candidate for {cmd}"))?;
        assert_eq!(key.label(), expected_label);
    }

    // Staging and Prod never produce a remembered dev GrantKey (even with allow_prod_approved).
    for (alias, env, target) in [
        ("stg", Environment::Staging, "stg.invalid"),
        ("prod", Environment::Prod, "prod.invalid"),
    ] {
        let other = SshHost::simple(alias.into(), env, target.into());
        let out = evaluate_ssh_for_host(&raw_cfg, &other, "check", &["pwd".into()]);
        let SshFilterOutcome::AllowedForApproval(prep) = out else {
            return Err(format!("expected AllowedForApproval for {alias}: {out:?}").into());
        };
        assert!(candidate(alias, &other, &prep).is_none());
    }

    // Identity sensitivity and invariance.
    let SshFilterOutcome::AllowedForApproval(base_prep) =
        evaluate_ssh_for_host(&raw_cfg, &host, "reason one", &["pwd".into()])
    else {
        return Err("expected AllowedForApproval for base pwd".into());
    };
    let base_key: GrantKey =
        candidate("dev", &host, &base_prep).ok_or("expected base GrantKey")?;

    let id_a_std = base_key.id(&cfg_a, false);
    let id_a_portable = base_key.id(&cfg_a, true);
    let id_b_std = base_key.id(&cfg_b, false);
    assert!(is_lower_hex_64(&id_a_std));
    assert_eq!(id_a_std, base_key.id(&cfg_a, false));
    assert_ne!(id_a_std, id_a_portable);
    assert_ne!(id_a_std, id_b_std);

    // Caller reason, host tags, and description do not alter the GrantKey.
    let SshFilterOutcome::AllowedForApproval(reason_prep) =
        evaluate_ssh_for_host(&raw_cfg, &host, "different reason", &["pwd".into()])
    else {
        return Err("expected AllowedForApproval for reason_prep".into());
    };
    let mut meta_host = host.clone();
    meta_host.tags.push("team-a".into());
    meta_host.description = "dev box".into();
    assert_eq!(
        candidate("dev", &meta_host, &reason_prep).as_ref(),
        Some(&base_key)
    );

    // Transport and credential-ref fields change the digest.
    host.jump_host = Some("bastion.invalid".into());
    assert_ne!(candidate("dev", &host, &base_prep).as_ref(), Some(&base_key));
    host.jump_host = None;

    host.identity_file = Some("id_alt".into());
    assert_ne!(candidate("dev", &host, &base_prep).as_ref(), Some(&base_key));
    host.identity_file = None;

    host.password_secret = Some("pw_alt".into());
    assert_ne!(candidate("dev", &host, &base_prep).as_ref(), Some(&base_key));
    host.password_secret = None;

    let mut alt_argv = base_prep.clone();
    alt_argv.ssh_argv.push("extra".into());
    assert_ne!(candidate("dev", &host, &alt_argv).as_ref(), Some(&base_key));

    let mut alt_target_host = host.clone();
    alt_target_host.target = "other.invalid".into();
    let mut alt_target_prep = base_prep.clone();
    alt_target_prep.target = "other.invalid".into();
    assert_ne!(
        candidate("dev", &alt_target_host, &alt_target_prep).as_ref(),
        Some(&base_key)
    );

    // Mismatched / malformed envelopes are rejected.
    assert!(candidate("other", &host, &base_prep).is_none());

    let mut bad_alias_host = host.clone();
    bad_alias_host.alias = "_dev".into();
    let mut bad_alias_prep = base_prep.clone();
    bad_alias_prep.host_alias = "_dev".into();
    assert!(candidate("_dev", &bad_alias_host, &bad_alias_prep).is_none());

    let mut mismatch_prep = base_prep.clone();
    mismatch_prep.host_alias = "other".into();
    assert!(candidate("dev", &host, &mismatch_prep).is_none());

    let mut mismatch_env = base_prep.clone();
    mismatch_env.environment = Environment::Staging;
    assert!(candidate("dev", &host, &mismatch_env).is_none());

    let mut mismatch_target = base_prep.clone();
    mismatch_target.target = "wrong.invalid".into();
    assert!(candidate("dev", &host, &mismatch_target).is_none());

    let mut empty_argv = base_prep.clone();
    empty_argv.ssh_argv.clear();
    assert!(candidate("dev", &host, &empty_argv).is_none());

    let mut zero_cmds = base_prep.clone();
    zero_cmds.commands.clear();
    assert!(candidate("dev", &host, &zero_cmds).is_none());

    let mut two_cmds = base_prep.clone();
    two_cmds.commands.extend(base_prep.commands.clone());
    assert!(candidate("dev", &host, &two_cmds).is_none());

    let mut flipped_crit = base_prep;
    flipped_crit.requires_critical_popup = true;
    assert!(candidate("dev", &host, &flipped_crit).is_none());

    Ok(())
}

#[cfg(unix)]
#[test]
fn grant_key_id_handles_non_utf8_config_paths() -> TestResult {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    use std::path::Path;

    let host = SshHost::simple("dev".into(), Environment::Dev, "dev.invalid".into());
    let cfg = SshConfig::default();
    let SshFilterOutcome::AllowedForApproval(prep) =
        evaluate_ssh_for_host(&cfg, &host, "check", &["pwd".into()])
    else {
        return Err("expected AllowedForApproval for pwd".into());
    };
    let key = candidate("dev", &host, &prep).ok_or("expected GrantKey")?;
    let p1 = Path::new(OsStr::from_bytes(b"/virtual/cfg-\xff.toml"));
    let p2 = Path::new(OsStr::from_bytes(b"/virtual/cfg-\xfe.toml"));
    let id1 = key.id(p1, false);
    let id2 = key.id(p2, false);
    assert!(is_lower_hex_64(&id1));
    assert!(is_lower_hex_64(&id2));
    assert_ne!(id1, id2);
    Ok(())
}
