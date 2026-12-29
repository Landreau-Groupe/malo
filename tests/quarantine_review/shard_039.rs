use malo_core::ssh::{RiskLevel, classify_command_risk, suggest_ssh_alternatives};
use malo_core::{Environment, SshConfig, SshHost};

/// QUARANTINE: crates/malo-core/src/ssh.rs:1475 | Destructive subcommands (`docker rmi`, `docker system prune`, `docker kill`, `apt remove`, `apt purge`, `systemctl stop`, `truncate -s 0`) are classified as `RiskLevel::Ecriture` instead of `RiskLevel::Dangereux`. | Should these destructive subcommands escalate to `RiskLevel::Dangereux`?
#[test]
#[ignore = "QUARANTINE_PREPROD: confirm whether destructive container/package/service/truncate subcommands should escalate from Ecriture to Dangereux"]
fn destructive_subcommands_risk_classification() {
    for cmd in [
        "docker rmi myimage",
        "docker system prune",
        "docker kill app",
        "apt remove nginx",
        "apt purge nginx",
        "systemctl stop nginx",
        "truncate -s 0 app.log",
    ] {
        assert_eq!(
            classify_command_risk(cmd),
            RiskLevel::Dangereux,
            "expected Dangereux for: {cmd}"
        );
    }
}

/// QUARANTINE: crates/malo-core/src/ssh.rs:1444 | `ps` treats any non-flag alphabetic argument containing `'e'` (including filter values like `ps -C apache` or `ps -u alice`) as BSD environment-exposure flag `e` (`RiskLevel::Dangereux`). | Should `ps` restrict BSD `e` detection to the option token rather than option values?
#[test]
#[ignore = "QUARANTINE_PREPROD: confirm whether ps option values containing 'e' should stay conservatively classified as Dangereux"]
fn ps_filter_value_containing_e_is_not_overclassified() {
    assert_eq!(classify_command_risk("ps -C apache"), RiskLevel::Lecture);
    assert_eq!(classify_command_risk("ps -u alice"), RiskLevel::Lecture);
}

/// QUARANTINE: crates/malo-core/src/ssh.rs:1461 | Calling `classify_command_risk` directly (without `validate_single_command`) classifies `sed -e 's/a/b/w /tmp/out' f`, `sed -f script.sed f`, and `rg --pre=sh x` as `RiskLevel::Lecture` and `find . -delete` as `RiskLevel::Ecriture`. | Should `classify_command_risk` independently escalate dangerous `sed`/`rg`/`find` options when called outside `validate_single_command`?
#[test]
#[ignore = "QUARANTINE_PREPROD: confirm whether classify_command_risk must stay standalone-safe when invoked without validate_single_command"]
fn classify_command_risk_escalates_blocked_options_standalone() {
    assert_ne!(
        classify_command_risk("sed -e 's/a/b/w /tmp/out' f"),
        RiskLevel::Lecture
    );
    assert_ne!(
        classify_command_risk("sed -f script.sed f"),
        RiskLevel::Lecture
    );
    assert_ne!(classify_command_risk("rg --pre=sh x"), RiskLevel::Lecture);
    assert_eq!(
        classify_command_risk("find . -delete"),
        RiskLevel::Dangereux
    );
}

/// QUARANTINE: crates/malo-core/src/ssh.rs:1497 | `journalctl --cursor-file=/tmp/cursor` creates or overwrites a cursor file on disk yet is classified as `RiskLevel::Lecture`. | Should `journalctl --cursor-file` be classified as `RiskLevel::Ecriture`?
#[test]
#[ignore = "QUARANTINE_PREPROD: confirm whether journalctl --cursor-file should remain Lecture for log tailing or escalate to Ecriture"]
fn journalctl_cursor_file_classified_as_write() {
    assert_eq!(
        classify_command_risk("journalctl --cursor-file=/tmp/cursor"),
        RiskLevel::Ecriture
    );
}

/// QUARANTINE: crates/malo-core/src/ssh.rs:1986 | `suggest_ssh_alternatives_with_mode` matches substring `"prod"` anywhere in `block_reason`, causing non-PROD blocks (e.g. a command named `reproducer`) to emit PROD allowlist guidance instead of command alternatives. | Should PROD guidance match explicit PROD phrasing or host environment instead of substring `"prod"`?
#[test]
#[ignore = "QUARANTINE_PREPROD: confirm whether suggest_ssh_alternatives should tighten substring matching on 'prod'"]
fn non_prod_reason_containing_prod_substring_keeps_command_alts() {
    let mut cfg = SshConfig::default();
    cfg.hosts.push(SshHost::simple(
        "dev".to_owned(),
        Environment::Dev,
        "dev.example.invalid".to_owned(),
    ));
    let alts = suggest_ssh_alternatives(
        &cfg,
        "dev",
        "commande/interpréteur/wrapper interdit : 'reproducer'",
        &["reproducer".to_owned()],
    );
    assert!(alts.iter().all(|s| !s.contains("allow_prod_readonly")));
}

/// QUARANTINE: crates/malo-core/src/ssh.rs:1966 | `suggest_ssh_alternatives_with_mode` uses `to_ascii_lowercase()` on `block_reason`, so uppercase accented French headings (`"HÔTE SSH INCONNU"`, `"DISTANT-À-DISTANT"`, `"APERÇU"`) fail to match lowercase accented patterns. | Should `suggest_ssh_alternatives_with_mode` switch to Unicode `to_lowercase()` for pattern matching?
#[test]
#[ignore = "QUARANTINE_PREPROD: confirm whether uppercase accented French block_reason strings should be matched via to_lowercase()"]
fn suggest_ssh_alternatives_matches_uppercase_accented_french_reasons() {
    let cfg = SshConfig::default();
    let alts = suggest_ssh_alternatives(&cfg, "ghost", "HÔTE SSH INCONNU : 'ghost'", &[]);
    assert!(alts.iter().any(|s| s.contains("malo ssh host add")));
}
