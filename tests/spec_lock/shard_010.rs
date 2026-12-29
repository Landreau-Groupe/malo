use std::fs;
use std::path::{Path, PathBuf};

use crate::common::{TestResult, path_str, run_malo, stderr_str, stdout_str};

fn write_cfg(dir: &Path, body: &str) -> std::io::Result<PathBuf> {
    let cfg = dir.join("malo.toml");
    fs::write(&cfg, body)?;
    Ok(cfg)
}

#[test]
fn exec_dry_run_single_dev_host_exits_0_and_prints_summary() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let cfg = write_cfg(
        tmp.path(),
        r#"
schema_version = 1
security_level = 1

[guard]
notify_before_popup = false

[[ssh.hosts]]
alias = "dev-api"
environment = "dev"
target = "deploy@dev.example.invalid:2222"
tags = ["web", "dev"]
"#,
    )?;

    let out = run_malo(
        &cfg,
        &[
            "ssh", "exec", "--host", "dev-api", "--dry-run", "--", "uptime", "--", "df", "-h",
        ],
    )?;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr_str(&out));
    let stdout = stdout_str(&out);
    assert!(
        stdout.contains("Hôte : dev-api [dev] · risque global : LECTURE"),
        "stdout: {stdout}"
    );
    assert!(stdout.contains("  1. [LECTURE] uptime"), "stdout: {stdout}");
    assert!(stdout.contains("  2. [LECTURE] df -h"), "stdout: {stdout}");
    assert!(
        stdout.contains("Arguments OpenSSH prévus : ")
            && stdout.contains("-o ForwardAgent=no")
            && stdout.contains("-o RequestTTY=no")
            && stdout.contains("-p 2222")
            && stdout.contains("-- deploy@dev.example.invalid"),
        "stdout: {stdout}"
    );
    assert!(
        stdout.contains("Mode --dry-run : aucun pop-up ouvert, aucune exécution SSH."),
        "stdout: {stdout}"
    );
    assert!(
        !tmp.path().join("audit.jsonl").exists(),
        "--dry-run must not persist audit entries"
    );
    Ok(())
}

#[test]
fn exec_dry_run_unique_prefix_and_tag_selector_evaluate_all_targets() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let cfg = write_cfg(
        tmp.path(),
        r#"
schema_version = 1
security_level = 1

[guard]
notify_before_popup = false

[[ssh.hosts]]
alias = "dev-api"
environment = "dev"
target = "deploy@api.example.invalid"
tags = ["web"]

[[ssh.hosts]]
alias = "dev-worker"
environment = "dev"
target = "deploy@worker.example.invalid"
tags = ["web"]

[[ssh.hosts]]
alias = "staging-db"
environment = "staging"
target = "ops@db.example.invalid"
tags = ["db"]
"#,
    )?;

    let prefix = run_malo(
        &cfg,
        &["ssh", "exec", "--host", "dev-a", "--dry-run", "--", "pwd"],
    )?;
    assert_eq!(
        prefix.status.code(),
        Some(0),
        "stderr: {}",
        stderr_str(&prefix)
    );
    assert!(stdout_str(&prefix).contains("Hôte : dev-api [dev]"));

    let multi = run_malo(
        &cfg,
        &[
            "ssh",
            "exec",
            "--host",
            "#web,staging-db",
            "--dry-run",
            "--",
            "pwd",
        ],
    )?;
    assert_eq!(
        multi.status.code(),
        Some(0),
        "stderr: {}",
        stderr_str(&multi)
    );
    let stdout = stdout_str(&multi);
    assert!(stdout.contains("Hôte : dev-api [dev]"), "stdout: {stdout}");
    assert!(
        stdout.contains("Hôte : dev-worker [dev]"),
        "stdout: {stdout}"
    );
    assert!(
        stdout.contains("Hôte : staging-db [staging]"),
        "stdout: {stdout}"
    );
    Ok(())
}

#[test]
fn exec_multi_host_blocks_all_when_any_target_is_prod_by_default() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let cfg = write_cfg(
        tmp.path(),
        r#"
schema_version = 1
security_level = 1

[guard]
notify_before_popup = false

[[ssh.hosts]]
alias = "dev-api"
environment = "dev"
target = "deploy@dev.example.invalid"
tags = ["fleet"]

[[ssh.hosts]]
alias = "prod-api"
environment = "prod"
target = "ops@prod.example.invalid"
tags = ["fleet"]
"#,
    )?;

    let out = run_malo(
        &cfg,
        &["ssh", "exec", "--host", "#fleet", "--dry-run", "--", "uptime"],
    )?;
    assert_eq!(out.status.code(), Some(1));
    let stderr = stderr_str(&out);
    assert!(stderr.contains("malo ssh BLOQUÉ :"), "stderr: {stderr}");
    assert!(stderr.contains("PROD"), "stderr: {stderr}");
    let audit = fs::read_to_string(tmp.path().join("audit.jsonl"))?;
    assert!(audit.contains("ssh_blocked"), "audit: {audit}");
    assert!(audit.contains("prod-api"), "audit: {audit}");
    assert!(audit.contains("\"deny\""), "audit: {audit}");
    Ok(())
}

#[test]
fn exec_prod_allow_prod_approved_marks_critical_red_window() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let cfg = write_cfg(
        tmp.path(),
        r#"
schema_version = 1
security_level = 1

[guard]
notify_before_popup = false

[ssh]
allow_prod_approved = true

[[ssh.hosts]]
alias = "prod-api"
environment = "prod"
target = "ops@prod.example.invalid"
"#,
    )?;

    let out = run_malo(
        &cfg,
        &[
            "ssh", "exec", "--host", "prod-api", "--dry-run", "--", "uptime",
        ],
    )?;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr_str(&out));
    let stdout = stdout_str(&out);
    assert!(
        stdout.contains(
            "Hôte : prod-api [prod] · risque global : DANGEREUX · FENÊTRE CRITIQUE ROUGE (timer doublé, 0 TTL)"
        ),
        "stdout: {stdout}"
    );
    Ok(())
}

#[test]
fn exec_prod_legacy_allow_prod_readonly_preserves_allowlist_and_non_critical_dry_run() -> TestResult
{
    let tmp = tempfile::tempdir()?;
    let cfg = write_cfg(
        tmp.path(),
        r#"
schema_version = 1
security_level = 1

[guard]
notify_before_popup = false

[ssh]
allow_prod_readonly = true
allow_prod_approved = false
prod_readonly_allowlist = ["uptime"]

[[ssh.hosts]]
alias = "prod-api"
environment = "prod"
target = "ops@prod.example.invalid"
"#,
    )?;

    let allowed = run_malo(
        &cfg,
        &[
            "ssh", "exec", "--host", "prod-api", "--dry-run", "--", "uptime",
        ],
    )?;
    assert_eq!(
        allowed.status.code(),
        Some(0),
        "stderr: {}",
        stderr_str(&allowed)
    );
    let stdout = stdout_str(&allowed);
    assert!(
        stdout.contains("Hôte : prod-api [prod] · risque global : LECTURE"),
        "stdout: {stdout}"
    );
    assert!(
        !stdout.contains("FENÊTRE CRITIQUE ROUGE"),
        "stdout: {stdout}"
    );

    let denied = run_malo(
        &cfg,
        &["ssh", "exec", "--host", "prod-api", "--dry-run", "--", "id"],
    )?;
    assert_eq!(denied.status.code(), Some(1));
    assert!(
        stderr_str(&denied).contains("liste blanche lecture seule"),
        "stderr: {}",
        stderr_str(&denied)
    );
    Ok(())
}

#[test]
fn exec_raw_approved_opt_in_marks_critical_red_and_disabled_blocks_docker_compose() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let cfg_off = write_cfg(
        tmp.path(),
        r#"
schema_version = 1
security_level = 1

[guard]
notify_before_popup = false

[ssh]
allow_raw_approved = false

[[ssh.hosts]]
alias = "dev-api"
environment = "dev"
target = "deploy@dev.example.invalid"
"#,
    )?;
    let blocked = run_malo(
        &cfg_off,
        &[
            "ssh", "exec", "--host", "dev-api", "--dry-run", "--", "docker", "compose", "ps",
        ],
    )?;
    assert_eq!(blocked.status.code(), Some(1));
    let b_err = stderr_str(&blocked);
    assert!(b_err.contains("malo ssh BLOQUÉ :"), "stderr: {b_err}");
    assert!(
        b_err.contains("Docker Compose : le mode SSH avancé (allow_raw_approved) est désactivé"),
        "stderr: {b_err}"
    );

    let cfg_on = tmp.path().join("malo_raw.toml");
    fs::write(
        &cfg_on,
        r#"
schema_version = 1
security_level = 1

[guard]
notify_before_popup = false

[ssh]
allow_raw_approved = true

[[ssh.hosts]]
alias = "dev-api"
environment = "dev"
target = "deploy@dev.example.invalid"
"#,
    )?;
    let allowed = run_malo(
        &cfg_on,
        &[
            "ssh", "exec", "--host", "dev-api", "--dry-run", "--", "docker", "compose", "ps",
        ],
    )?;
    assert_eq!(
        allowed.status.code(),
        Some(0),
        "stderr: {}",
        stderr_str(&allowed)
    );
    assert!(
        stdout_str(&allowed).contains(
            "Hôte : dev-api [dev] · risque global : DANGEREUX · FENÊTRE CRITIQUE ROUGE (timer doublé, 0 TTL)"
        ),
        "stdout: {}",
        stdout_str(&allowed)
    );

    let obf = run_malo(
        &cfg_on,
        &[
            "ssh", "exec", "--host", "dev-api", "--dry-run", "--", "eval", "id",
        ],
    )?;
    assert_eq!(obf.status.code(), Some(1));
    assert!(
        stderr_str(&obf).contains("même en mode raw approuvé"),
        "stderr: {}",
        stderr_str(&obf)
    );
    Ok(())
}

#[test]
fn exec_mock_decision_allow_and_deny_exit_codes_and_audit() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let cfg = write_cfg(
        tmp.path(),
        r#"
schema_version = 1
security_level = 1

[guard]
notify_before_popup = false

[[ssh.hosts]]
alias = "dev-api"
environment = "dev"
target = "deploy@dev.example.invalid"
"#,
    )?;

    let allow = run_malo(
        &cfg,
        &[
            "ssh",
            "exec",
            "--host",
            "dev-api",
            "--mock-decision",
            "allow",
            "--",
            "uptime",
        ],
    )?;
    assert_eq!(
        allow.status.code(),
        Some(0),
        "stderr: {}",
        stderr_str(&allow)
    );
    let a_out = stdout_str(&allow);
    assert!(a_out.contains("Hôte : dev-api [dev]"), "stdout: {a_out}");
    assert!(
        a_out.contains("Mode --mock-decision allow : aucune exécution SSH réelle."),
        "stdout: {a_out}"
    );

    let deny = run_malo(
        &cfg,
        &[
            "ssh",
            "exec",
            "--host",
            "dev-api",
            "--mock-decision",
            "deny",
            "--",
            "uptime",
        ],
    )?;
    assert_eq!(deny.status.code(), Some(3));
    let d_err = stderr_str(&deny);
    assert!(d_err.contains("Refus humain :"), "stderr: {d_err}");
    assert!(d_err.contains("[DIRECTIVE AGENT IA]"), "stderr: {d_err}");
    assert!(d_err.contains("[ALTERNATIVES]"), "stderr: {d_err}");

    let audit = fs::read_to_string(tmp.path().join("audit.jsonl"))?;
    assert!(audit.contains("ssh_exec_mock"), "audit: {audit}");
    assert!(audit.contains("\"mock\""), "audit: {audit}");
    assert!(audit.contains("\"allow\""), "audit: {audit}");
    assert!(audit.contains("\"deny\""), "audit: {audit}");
    Ok(())
}

#[test]
fn exec_rejects_empty_segments_missing_reason_and_unknown_host_no_prompt() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let cfg = write_cfg(
        tmp.path(),
        r#"
schema_version = 1
security_level = 1

[guard]
notify_before_popup = false

[[ssh.hosts]]
alias = "dev-api"
environment = "dev"
target = "deploy@dev.example.invalid"
"#,
    )?;

    let empty_mid = run_malo(
        &cfg,
        &[
            "ssh", "exec", "--host", "dev-api", "--dry-run", "--", "pwd", "--", "--", "ls",
        ],
    )?;
    assert_eq!(empty_mid.status.code(), Some(1));
    assert!(
        stderr_str(&empty_mid).contains("segment de commande vide"),
        "stderr: {}",
        stderr_str(&empty_mid)
    );

    let empty_tail = run_malo(
        &cfg,
        &[
            "ssh", "exec", "--host", "dev-api", "--dry-run", "--", "ls", "--",
        ],
    )?;
    assert_eq!(empty_tail.status.code(), Some(1));
    assert!(
        stderr_str(&empty_tail).contains("commande SSH vide"),
        "stderr: {}",
        stderr_str(&empty_tail)
    );

    let no_reason = run_malo(
        &cfg,
        &[
            "ssh",
            "exec",
            "--host",
            "dev-api",
            "--no-prompt",
            "--",
            "uptime",
        ],
    )?;
    assert_eq!(no_reason.status.code(), Some(1));
    assert!(
        stderr_str(&no_reason).contains("motif obligatoire"),
        "stderr: {}",
        stderr_str(&no_reason)
    );

    let invisible_reason = run_malo(
        &cfg,
        &[
            "ssh",
            "exec",
            "--host",
            "dev-api",
            "--no-prompt",
            "-m",
            "\u{200b}",
            "--",
            "uptime",
        ],
    )?;
    assert_eq!(invisible_reason.status.code(), Some(1));
    assert!(
        stderr_str(&invisible_reason).contains("motif obligatoire"),
        "stderr: {}",
        stderr_str(&invisible_reason)
    );

    let unknown = run_malo(
        &cfg,
        &[
            "ssh",
            "exec",
            "--host",
            "missing-host",
            "--no-prompt",
            "-m",
            "diag",
            "--",
            "uptime",
        ],
    )?;
    assert_eq!(unknown.status.code(), Some(1));
    let u_err = stderr_str(&unknown);
    assert!(u_err.contains("hôte SSH inconnu"), "stderr: {u_err}");
    assert!(u_err.contains(path_str(&cfg)?), "stderr: {u_err}");
    Ok(())
}

#[test]
fn exec_dry_run_enforces_dev_vs_staging_limits_and_strips_ansi_on_block() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let cfg = write_cfg(
        tmp.path(),
        r#"
schema_version = 1
security_level = 1

[guard]
notify_before_popup = false

[[ssh.hosts]]
alias = "dev-api"
environment = "dev"
target = "deploy@dev.example.invalid"

[[ssh.hosts]]
alias = "staging-api"
environment = "staging"
target = "ops@staging.example.invalid"
"#,
    )?;

    let six_cmds = [
        "pwd", "--", "pwd", "--", "pwd", "--", "pwd", "--", "pwd", "--", "pwd",
    ];
    let mut dev_args = vec!["ssh", "exec", "--host", "dev-api", "--dry-run", "--"];
    dev_args.extend(six_cmds);
    let dev_ok = run_malo(&cfg, &dev_args)?;
    assert_eq!(
        dev_ok.status.code(),
        Some(0),
        "stderr: {}",
        stderr_str(&dev_ok)
    );

    let mut stg_args = vec!["ssh", "exec", "--host", "staging-api", "--dry-run", "--"];
    stg_args.extend(six_cmds);
    let stg_blk = run_malo(&cfg, &stg_args)?;
    assert_eq!(stg_blk.status.code(), Some(1));
    assert!(
        stderr_str(&stg_blk).contains("trop de commandes"),
        "stderr: {}",
        stderr_str(&stg_blk)
    );

    let mut mix_args = vec![
        "ssh",
        "exec",
        "--host",
        "dev-api,staging-api",
        "--dry-run",
        "--",
    ];
    mix_args.extend(six_cmds);
    let mix_blk = run_malo(&cfg, &mix_args)?;
    assert_eq!(mix_blk.status.code(), Some(1));

    let ansi = run_malo(
        &cfg,
        &[
            "ssh",
            "exec",
            "--host",
            "dev-api",
            "--dry-run",
            "--",
            "echo \u{001b}[31mhi",
        ],
    )?;
    assert_eq!(ansi.status.code(), Some(1));
    assert!(!stderr_str(&ansi).contains('\u{001b}'));
    Ok(())
}

#[test]
#[cfg(target_os = "linux")]
fn exec_and_host_request_fail_closed_exit_3_when_headless() -> TestResult {
    use crate::common::run_malo_env;
    let tmp = tempfile::tempdir()?;
    let cfg = write_cfg(
        tmp.path(),
        r#"
schema_version = 1
security_level = 1

[guard]
notify_before_popup = false

[[ssh.hosts]]
alias = "dev-api"
environment = "dev"
target = "deploy@dev.example.invalid"
"#,
    )?;
    let headless = [("DISPLAY", ""), ("WAYLAND_DISPLAY", "")];

    let exec_known = run_malo_env(
        &cfg,
        &["ssh", "exec", "--host", "dev-api", "-m", "diag", "--", "uptime"],
        &headless,
    )?;
    assert_eq!(exec_known.status.code(), Some(3));
    let k_err = stderr_str(&exec_known);
    assert!(k_err.contains("Refus humain :"), "stderr: {k_err}");
    assert!(k_err.contains("pop-up indisponible"), "stderr: {k_err}");
    assert!(k_err.contains("[DIRECTIVE AGENT IA]"), "stderr: {k_err}");

    let exec_missing = run_malo_env(
        &cfg,
        &[
            "ssh",
            "exec",
            "--host",
            "new-dev",
            "-m",
            "enregistrer",
            "--",
            "uptime",
        ],
        &headless,
    )?;
    assert_eq!(exec_missing.status.code(), Some(3));
    let m_err = stderr_str(&exec_missing);
    assert!(
        m_err.contains("pop-up hôte SSH indisponible"),
        "stderr: {m_err}"
    );
    assert!(m_err.contains("[DIRECTIVE AGENT IA]"), "stderr: {m_err}");

    let host_req = run_malo_env(
        &cfg,
        &[
            "ssh",
            "host",
            "request",
            "--alias",
            "req-dev",
            "--env",
            "dev",
            "--target",
            "deploy@req.example.invalid",
            "-m",
            "ajout",
        ],
        &headless,
    )?;
    assert_eq!(host_req.status.code(), Some(3));
    assert!(
        stderr_str(&host_req).contains("pop-up hôte SSH indisponible"),
        "stderr: {}",
        stderr_str(&host_req)
    );

    let audit = fs::read_to_string(tmp.path().join("audit.jsonl"))?;
    assert!(audit.contains("ssh_exec"), "audit: {audit}");
    assert!(audit.contains("ssh_host_prompt_missing"), "audit: {audit}");
    assert!(audit.contains("ssh_host_request"), "audit: {audit}");
    Ok(())
}
