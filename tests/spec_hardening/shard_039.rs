use malo_core::ssh::{RiskLevel, SshFilterOutcome, classify_command_risk, evaluate_ssh_request};
use malo_core::{Environment, SshConfig, SshHost};

/// HARDENING-ID: shard_039-H01 | RISK: Injection | TARGET: crates/malo-core/src/ssh.rs:1507 readonly_tool_mutates
#[test]
fn date_long_option_abbreviation_s_is_not_classified_as_lecture() {
    assert_ne!(
        classify_command_risk("date --s=2026-01-01"),
        RiskLevel::Lecture
    );
    assert_ne!(
        classify_command_risk("date --s 2026-01-01"),
        RiskLevel::Lecture
    );

    let mut cfg = SshConfig::default();
    cfg.allow_prod_readonly = true;
    cfg.prod_readonly_allowlist
        .push("date --s=2026-01-01".to_owned());
    cfg.hosts.push(SshHost::simple(
        "prod".to_owned(),
        Environment::Prod,
        "prod.example.invalid".to_owned(),
    ));
    assert!(matches!(
        evaluate_ssh_request(&cfg, "prod", "clock", &["date --s=2026-01-01".to_owned()]),
        SshFilterOutcome::Blocked { .. }
    ));
}

/// HARDENING-ID: shard_039-H02 | RISK: Injection | TARGET: crates/malo-core/src/ssh.rs:1497 readonly_tool_mutates
#[test]
fn journalctl_long_option_abbreviation_fl_is_not_classified_as_lecture() {
    assert_ne!(
        classify_command_risk("journalctl --fl"),
        RiskLevel::Lecture
    );

    let mut cfg = SshConfig::default();
    cfg.allow_prod_readonly = true;
    cfg.prod_readonly_allowlist
        .push("journalctl --fl".to_owned());
    cfg.hosts.push(SshHost::simple(
        "prod".to_owned(),
        Environment::Prod,
        "prod.example.invalid".to_owned(),
    ));
    assert!(matches!(
        evaluate_ssh_request(&cfg, "prod", "flush", &["journalctl --fl".to_owned()]),
        SshFilterOutcome::Blocked { .. }
    ));
}
