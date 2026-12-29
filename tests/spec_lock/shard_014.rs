use std::fmt::Write as _;
use std::path::PathBuf;

use malo_core::audit::{AuditCategory, AuditDecision, AuditRisk, deserialize_entry_jsonl};
use tempfile::TempDir;

use crate::common::{TestResult, run_malo, stderr_str, stdout_str};

fn write_hermetic_config(toml_content: &str) -> Result<(TempDir, PathBuf), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let root = dir.path().canonicalize()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700))?;
    }
    let cfg_path = root.join("malo.toml");
    std::fs::write(&cfg_path, toml_content)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&cfg_path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok((dir, cfg_path))
}

fn read_audit_entries(
    cfg_path: &std::path::Path,
) -> Result<Vec<malo_core::audit::AuditEntry>, Box<dyn std::error::Error>> {
    let audit_path = cfg_path
        .parent()
        .ok_or("config path without parent")?
        .join("audit.jsonl");
    let raw = std::fs::read_to_string(audit_path)?;
    let mut entries = Vec::new();
    for line in raw.lines() {
        entries.push(deserialize_entry_jsonl(line.trim())?);
    }
    Ok(entries)
}

#[test]
fn ssh_connect_dry_run_resolves_prefix_jump_and_identity() -> TestResult {
    let (dir, cfg) = write_hermetic_config(
        r#"
schema_version = 1
security_level = 1

[[ssh.hosts]]
alias = "bastion"
environment = "dev"
target = "ops@bastion.example.invalid:2222"

[[ssh.hosts]]
alias = "dev-api"
environment = "dev"
target = "app@api.example.invalid"
jump_host = "bastion"
identity_file = "~/.ssh/id_dev"
"#,
    )?;

    let out = run_malo(&cfg, &["ssh", "connect", "dev-a", "--dry-run"])?;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr_str(&out));
    let stdout = stdout_str(&out);
    assert!(stdout.contains("Hôte : dev-api [dev] -> app@api.example.invalid"), "{stdout}");
    assert!(stdout.contains("Commande OpenSSH prévue : ssh "), "{stdout}");
    assert!(stdout.contains("-J ops@bastion.example.invalid:2222"), "{stdout}");
    assert!(stdout.contains("-i ~/.ssh/id_dev"), "{stdout}");
    assert!(stdout.contains("-- app@api.example.invalid"), "{stdout}");
    assert!(
        stdout.contains("Mode --dry-run : aucun pop-up ouvert, aucune connexion."),
        "{stdout}"
    );
    assert!(!dir.path().join("audit.jsonl").exists());
    Ok(())
}

#[test]
fn ssh_connect_prod_blocked_by_default_and_allowed_when_opted_in() -> TestResult {
    let (_dir_default, cfg_default) = write_hermetic_config(
        r#"
schema_version = 1
security_level = 1

[[ssh.hosts]]
alias = "prod-web"
environment = "prod"
target = "deploy@prod.example.invalid"
"#,
    )?;

    let out_dry = run_malo(&cfg_default, &["ssh", "connect", "prod-web", "--dry-run"])?;
    assert_eq!(out_dry.status.code(), Some(1));
    let err_dry = stderr_str(&out_dry);
    assert!(err_dry.contains("malo ssh BLOQUÉ"), "{err_dry}");
    assert!(
        err_dry.contains("session interactive refusée par défaut sur l'hôte PROD 'prod-web'."),
        "{err_dry}"
    );

    let out_mock = run_malo(
        &cfg_default,
        &["ssh", "connect", "prod-web", "--mock-decision", "allow"],
    )?;
    assert_eq!(out_mock.status.code(), Some(1));
    assert!(
        stderr_str(&out_mock)
            .contains("session interactive refusée par défaut sur l'hôte PROD 'prod-web'.")
    );

    let (_dir_optin, cfg_optin) = write_hermetic_config(
        r#"
schema_version = 1
security_level = 1

[ssh]
allow_prod_approved = true

[[ssh.hosts]]
alias = "prod-web"
environment = "prod"
target = "deploy@prod.example.invalid"
"#,
    )?;

    let out_opt_dry = run_malo(&cfg_optin, &["ssh", "connect", "prod-web", "--dry-run"])?;
    assert_eq!(
        out_opt_dry.status.code(),
        Some(0),
        "stderr: {}",
        stderr_str(&out_opt_dry)
    );
    let stdout = stdout_str(&out_opt_dry);
    assert!(stdout.contains("Hôte : prod-web [prod] -> deploy@prod.example.invalid"), "{stdout}");
    assert!(
        stdout.contains("Mode critique PROD (minuteur doublé, case obligatoire, zéro TTL)."),
        "{stdout}"
    );

    let out_opt_mock = run_malo(
        &cfg_optin,
        &["ssh", "connect", "prod-web", "--mock-decision", "allow"],
    )?;
    assert_eq!(out_opt_mock.status.code(), Some(0));
    assert!(stdout_str(&out_opt_mock).contains("Simulation (--mock-decision allow) :"));
    Ok(())
}

#[test]
fn ssh_connect_mock_allow_and_deny_write_audit_and_directives() -> TestResult {
    let (_dir, cfg) = write_hermetic_config(
        r#"
schema_version = 1
security_level = 1

[[ssh.hosts]]
alias = "dev-api"
environment = "dev"
target = "ops@api.example.invalid"
"#,
    )?;

    let allow_out = run_malo(
        &cfg,
        &["ssh", "connect", "dev-api", "--mock-decision", "allow"],
    )?;
    assert_eq!(allow_out.status.code(), Some(0));
    let allow_stdout = stdout_str(&allow_out);
    assert!(allow_stdout.contains("Simulation (--mock-decision allow) : 'ssh "), "{allow_stdout}");
    assert!(allow_stdout.contains("validé (aucune exécution réelle)."), "{allow_stdout}");

    let deny_out = run_malo(
        &cfg,
        &["ssh", "connect", "dev-api", "--mock-decision", "deny"],
    )?;
    assert_eq!(deny_out.status.code(), Some(3));
    let deny_stderr = stderr_str(&deny_out);
    assert!(
        deny_stderr.contains("Refus humain : refus simulé (--mock-decision deny)"),
        "{deny_stderr}"
    );
    assert!(deny_stderr.contains("[DIRECTIVE AGENT IA]"), "{deny_stderr}");
    assert!(deny_stderr.contains("[ALTERNATIVES]"), "{deny_stderr}");

    let entries = read_audit_entries(&cfg)?;
    assert_eq!(entries.len(), 2);
    let first = entries.first().ok_or("missing allow audit entry")?;
    assert_eq!(first.category, AuditCategory::Ssh);
    assert_eq!(first.action, "ssh_connect_mock");
    assert_eq!(first.decision, AuditDecision::Allow);
    assert_eq!(first.target, "dev-api");
    assert_eq!(first.actor, "mock");
    assert_eq!(first.risk, AuditRisk::Low);

    let second = entries.get(1).ok_or("missing deny audit entry")?;
    assert_eq!(second.category, AuditCategory::Ssh);
    assert_eq!(second.action, "ssh_connect_mock");
    assert_eq!(second.decision, AuditDecision::Deny);
    assert_eq!(second.target, "dev-api");
    assert_eq!(second.actor, "mock");
    assert_eq!(second.risk, AuditRisk::Medium);
    Ok(())
}

#[test]
fn ssh_connect_and_ping_require_reason_when_noninteractive() -> TestResult {
    let (_dir, cfg) = write_hermetic_config(
        r#"
schema_version = 1
security_level = 1

[[ssh.hosts]]
alias = "dev-api"
environment = "dev"
target = "ops@api.example.invalid"
"#,
    )?;

    let c_missing = run_malo(&cfg, &["ssh", "connect", "dev-api"])?;
    assert_eq!(c_missing.status.code(), Some(1));
    let c_err = stderr_str(&c_missing);
    assert!(c_err.contains("malo ssh connect BLOQUÉ :"), "{c_err}");
    assert!(c_err.contains("motif obligatoire"), "{c_err}");

    let c_invisible = run_malo(&cfg, &["ssh", "connect", "dev-api", "-m", "\u{200b}\u{001b}[0m"])?;
    assert_eq!(c_invisible.status.code(), Some(1));
    assert!(stderr_str(&c_invisible).contains("malo ssh connect BLOQUÉ :"));

    let p_missing = run_malo(&cfg, &["ssh", "ping"])?;
    assert_eq!(p_missing.status.code(), Some(1));
    let p_err = stderr_str(&p_missing);
    assert!(p_err.contains("malo ssh ping BLOQUÉ :"), "{p_err}");
    assert!(p_err.contains("motif obligatoire"), "{p_err}");

    let p_invisible = run_malo(&cfg, &["ssh", "ping", "--host", "dev-api", "-m", "\u{200b}"])?;
    assert_eq!(p_invisible.status.code(), Some(1));
    assert!(stderr_str(&p_invisible).contains("malo ssh ping BLOQUÉ :"));
    Ok(())
}

#[test]
fn ssh_connect_unknown_host_blocked() -> TestResult {
    let (_dir, cfg) = write_hermetic_config(
        r#"
schema_version = 1
security_level = 1

[[ssh.hosts]]
alias = "dev-api"
environment = "dev"
target = "ops@api.example.invalid"
"#,
    )?;

    let out = run_malo(&cfg, &["ssh", "connect", "missing-host", "--dry-run"])?;
    assert_eq!(out.status.code(), Some(1));
    let stderr = stderr_str(&out);
    assert!(stderr.contains("malo ssh connect BLOQUÉ :"), "{stderr}");
    assert!(stderr.contains("hôte SSH inconnu"), "{stderr}");
    Ok(())
}

#[test]
fn ssh_ping_empty_prod_only_and_mixed_host_policies() -> TestResult {
    let (_d0, cfg_empty) = write_hermetic_config("schema_version = 1\nsecurity_level = 1\n")?;
    let out_empty = run_malo(&cfg_empty, &["ssh", "ping", "--dry-run"])?;
    assert_eq!(out_empty.status.code(), Some(1));
    let err_empty = stderr_str(&out_empty);
    assert!(err_empty.contains("malo ssh ping BLOQUÉ :"), "{err_empty}");
    assert!(
        err_empty.contains("aucun hôte SSH n'est configuré"),
        "{err_empty}"
    );

    let (_d1, cfg_prod_ro) = write_hermetic_config(
        r#"
schema_version = 1
security_level = 1

[ssh]
allow_prod_readonly = true

[[ssh.hosts]]
alias = "prod-web"
environment = "prod"
target = "deploy@prod.example.invalid"
"#,
    )?;
    let out_no_sel = run_malo(&cfg_prod_ro, &["ssh", "ping", "--dry-run"])?;
    assert_eq!(out_no_sel.status.code(), Some(1));
    assert!(stderr_str(&out_no_sel).contains("aucun hôte SSH non-prod configuré"));

    let out_prod_sel = run_malo(&cfg_prod_ro, &["ssh", "ping", "--host", "prod-web", "--dry-run"])?;
    assert_eq!(out_prod_sel.status.code(), Some(0));
    let prod_stdout = stdout_str(&out_prod_sel);
    assert!(prod_stdout.contains("Test de connectivité prévu sur 1 hôte(s) :"), "{prod_stdout}");
    assert!(
        prod_stdout.contains("- ping prod-web [prod] (deploy@prod.example.invalid)"),
        "{prod_stdout}"
    );

    let (_d2, cfg_prod_app) = write_hermetic_config(
        r#"
schema_version = 1
security_level = 1

[ssh]
allow_prod_readonly = false
allow_prod_approved = true

[[ssh.hosts]]
alias = "prod-web"
environment = "prod"
target = "deploy@prod.example.invalid"
"#,
    )?;
    let out_prod_app = run_malo(&cfg_prod_app, &["ssh", "ping", "--host", "prod-web", "--dry-run"])?;
    assert_eq!(out_prod_app.status.code(), Some(0));

    let (_d3, cfg_mixed) = write_hermetic_config(
        r#"
schema_version = 1
security_level = 1

[[ssh.hosts]]
alias = "dev-api"
environment = "dev"
target = "ops@api.example.invalid"

[[ssh.hosts]]
alias = "prod-web"
environment = "prod"
target = "deploy@prod.example.invalid"
"#,
    )?;
    let out_mixed = run_malo(
        &cfg_mixed,
        &["ssh", "ping", "--host", "dev-api,prod-web", "--dry-run"],
    )?;
    assert_eq!(out_mixed.status.code(), Some(1));
    let err_mixed = stderr_str(&out_mixed);
    assert!(err_mixed.contains("prod-web"), "{err_mixed}");
    assert!(err_mixed.contains("bloqué par défaut"), "{err_mixed}");
    Ok(())
}

#[test]
fn ssh_ping_default_caps_at_ten_non_prod_hosts_and_skips_prod() -> TestResult {
    let mut toml = String::from(
        r#"schema_version = 1
security_level = 1

[ssh]
allow_prod_readonly = true

[[ssh.hosts]]
alias = "prod-skip"
environment = "prod"
target = "deploy@prod.example.invalid"
"#,
    );
    for i in 1..=12 {
        writeln!(
            toml,
            "\n[[ssh.hosts]]\nalias = \"dev-{i:02}\"\nenvironment = \"dev\"\ntarget = \"ops@d{i:02}.example.invalid\""
        )?;
    }
    let (_dir, cfg) = write_hermetic_config(&toml)?;

    let out = run_malo(&cfg, &["ssh", "ping", "--dry-run"])?;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr_str(&out));
    let stderr = stderr_str(&out);
    assert!(
        stderr.contains("INFO : 12 hôtes non-prod configurés ; test limité aux 10 premiers"),
        "{stderr}"
    );
    let stdout = stdout_str(&out);
    assert!(stdout.contains("Test de connectivité prévu sur 10 hôte(s) :"), "{stdout}");
    assert!(stdout.contains("ping dev-01 [dev]"), "{stdout}");
    assert!(stdout.contains("ping dev-10 [dev]"), "{stdout}");
    assert!(!stdout.contains("dev-11"), "{stdout}");
    assert!(!stdout.contains("dev-12"), "{stdout}");
    assert!(!stdout.contains("prod-skip"), "{stdout}");
    Ok(())
}

#[test]
fn ssh_ping_tag_filter_mock_decisions_and_audit() -> TestResult {
    let (_dir, cfg) = write_hermetic_config(
        r#"
schema_version = 1
security_level = 1

[[ssh.hosts]]
alias = "dev-web-1"
environment = "dev"
target = "ops@web1.example.invalid"
tags = ["web"]

[[ssh.hosts]]
alias = "dev-db-1"
environment = "dev"
target = "ops@db1.example.invalid"
tags = ["db"]
"#,
    )?;

    let dry_out = run_malo(&cfg, &["ssh", "ping", "--tag", "web", "--dry-run"])?;
    assert_eq!(dry_out.status.code(), Some(0));
    let dry_stdout = stdout_str(&dry_out);
    assert!(dry_stdout.contains("Test de connectivité prévu sur 1 hôte(s) :"), "{dry_stdout}");
    assert!(dry_stdout.contains("ping dev-web-1 [dev]"), "{dry_stdout}");
    assert!(!dry_stdout.contains("dev-db-1"), "{dry_stdout}");

    let allow_out = run_malo(
        &cfg,
        &["ssh", "ping", "--host", "dev-web-1", "--mock-decision", "allow"],
    )?;
    assert_eq!(allow_out.status.code(), Some(0));
    assert!(
        stdout_str(&allow_out)
            .contains("Simulation (--mock-decision allow) : 'ssh ping' validé (aucune exécution réelle).")
    );

    let deny_out = run_malo(
        &cfg,
        &["ssh", "ping", "--host", "dev-web-1", "--mock-decision", "deny"],
    )?;
    assert_eq!(deny_out.status.code(), Some(3));
    assert!(stderr_str(&deny_out).contains("[DIRECTIVE AGENT IA]"));

    let entries = read_audit_entries(&cfg)?;
    assert_eq!(entries.len(), 2);
    let expected_target = "ping dev-web-1 [dev] (ops@web1.example.invalid)";
    let first = entries.first().ok_or("missing allow audit entry")?;
    assert_eq!(first.category, AuditCategory::Ssh);
    assert_eq!(first.action, "ssh_ping_mock");
    assert_eq!(first.decision, AuditDecision::Allow);
    assert_eq!(first.target, expected_target);
    assert_eq!(first.actor, "mock");
    assert_eq!(first.risk, AuditRisk::Low);

    let second = entries.get(1).ok_or("missing deny audit entry")?;
    assert_eq!(second.category, AuditCategory::Ssh);
    assert_eq!(second.action, "ssh_ping_mock");
    assert_eq!(second.decision, AuditDecision::Deny);
    assert_eq!(second.target, expected_target);
    assert_eq!(second.actor, "mock");
    assert_eq!(second.risk, AuditRisk::Medium);
    Ok(())
}

#[test]
fn ssh_ping_host_and_tag_flags_are_mutually_exclusive() -> TestResult {
    let (_dir, cfg) = write_hermetic_config(
        r#"
schema_version = 1
security_level = 1

[[ssh.hosts]]
alias = "dev-web-1"
environment = "dev"
target = "ops@web1.example.invalid"
tags = ["web"]
"#,
    )?;

    let out = run_malo(
        &cfg,
        &["ssh", "ping", "--host", "dev-web-1", "--tag", "web", "--dry-run"],
    )?;
    assert_eq!(out.status.code(), Some(2));
    Ok(())
}
