use std::io::Write;
use std::path::Path;
use std::process::{Command, Output, Stdio};

use malo_core::config::MaloConfig;
use malo_os::fs_safe::{ensure_private_dir, write_atomic_nofollow};
use malo_os::vault_fs::{load_or_create_vault_key, load_vault_strict};

use crate::common::{TestResult, malo_bin, path_str, run_malo, run_malo_env, stderr_str, stdout_str};

const HEADLESS_ENV: &[(&str, &str)] = &[
    ("DISPLAY", ""),
    ("WAYLAND_DISPLAY", ""),
    ("XDG_RUNTIME_DIR", ""),
];

fn run_malo_stdin(cfg_path: &Path, args: &[&str], stdin_data: &str) -> std::io::Result<Output> {
    let mut child = Command::new(malo_bin())
        .arg("--config")
        .arg(cfg_path)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(stdin_data.as_bytes())?;
    }
    child.wait_with_output()
}

fn write_config(cfg_path: &Path, cfg: &MaloConfig) -> TestResult {
    if let Some(parent) = cfg_path.parent() {
        ensure_private_dir(parent)?;
    }
    let toml_text = cfg.to_toml_string()?;
    write_atomic_nofollow(cfg_path, &toml_text, false)?;
    Ok(())
}

#[test]
fn ssh_host_add_list_remove_lifecycle_and_jump_dependency_guard() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let cfg = tmp.path().join("malo").join("malo.toml");

    // Empty host list prints onboarding hint and exits 0.
    let empty_list = run_malo(&cfg, &["ssh", "host", "list"])?;
    assert_eq!(empty_list.status.code(), Some(0), "{}", stderr_str(&empty_list));
    assert!(stdout_str(&empty_list).contains("Aucun hôte SSH configuré."));

    // Add bastion via --target with duplicated/spaced tags and ANSI/newline in description.
    let desc = "Line1\u{001b}[31m\nLine2";
    let add_bastion = run_malo(
        &cfg,
        &[
            "ssh",
            "host",
            "add",
            "--alias",
            "bastion",
            "--env",
            "dev",
            "--target",
            "ops@bastion.example.invalid:2222",
            "--tags",
            " jump, core , jump ",
            "--description",
            desc,
        ],
    )?;
    assert_eq!(
        add_bastion.status.code(),
        Some(0),
        "{}",
        stderr_str(&add_bastion)
    );
    assert!(
        stdout_str(&add_bastion)
            .contains("Hôte SSH 'bastion' (dev) ajouté -> ops@bastion.example.invalid:2222")
    );

    // Add dependent host via structured --user/--host/--port 22 (canonical omits :22).
    let add_app = run_malo(
        &cfg,
        &[
            "ssh",
            "host",
            "add",
            "--alias",
            "app-dev",
            "--env",
            "dev",
            "--user",
            "deploy",
            "--host",
            "10.0.0.10",
            "--port",
            "22",
            "--tags",
            "web",
            "-J",
            "bastion",
            "-i",
            "~/.ssh/id_app",
        ],
    )?;
    assert_eq!(add_app.status.code(), Some(0), "{}", stderr_str(&add_app));
    assert!(stdout_str(&add_app).contains("Hôte SSH 'app-dev' (dev) ajouté -> deploy@10.0.0.10"));

    // Verify persisted TOML fields and sanitized description.
    let parsed = MaloConfig::from_toml_str(&std::fs::read_to_string(&cfg)?)?;
    assert_eq!(parsed.ssh.hosts.len(), 2);
    let bastion = parsed
        .ssh
        .hosts
        .iter()
        .find(|h| h.alias == "bastion")
        .ok_or("bastion missing")?;
    assert_eq!(bastion.tags, vec!["jump", "core"]);
    assert!(!bastion.description.contains('\u{001b}'));
    assert!(!bastion.description.contains('\n'));
    assert!(bastion.description.contains("Line1"));
    assert!(bastion.description.contains("Line2"));
    let app = parsed
        .ssh
        .hosts
        .iter()
        .find(|h| h.alias == "app-dev")
        .ok_or("app-dev missing")?;
    assert_eq!(app.target, "deploy@10.0.0.10");
    assert_eq!(app.jump_host.as_deref(), Some("bastion"));
    assert_eq!(app.identity_file.as_deref(), Some("~/.ssh/id_app"));

    // List all hosts and filter by tag (exact match; unsafe chars stripped from unknown tag).
    let list_all = run_malo(&cfg, &["ssh", "host", "list"])?;
    assert_eq!(list_all.status.code(), Some(0));
    let out_all = stdout_str(&list_all);
    assert!(out_all.contains("bastion [dev] -> ops@bastion.example.invalid:2222 [tags: jump,core]"));
    assert!(out_all.contains("app-dev [dev] -> deploy@10.0.0.10 via -J bastion [tags: web]"));

    let list_web = run_malo(&cfg, &["ssh", "host", "list", "--tag", "web"])?;
    assert_eq!(list_web.status.code(), Some(0));
    let out_web = stdout_str(&list_web);
    assert!(out_web.contains("app-dev [dev]"));
    assert!(!out_web.contains("bastion [dev]"));

    let list_missing = run_malo(&cfg, &["ssh", "host", "list", "--tag", "nope\u{001b}[31m"])?;
    assert_eq!(list_missing.status.code(), Some(0));
    let out_missing = stdout_str(&list_missing);
    assert!(out_missing.contains("Aucun hôte SSH trouvé pour le tag 'nope'."));
    assert!(!out_missing.contains('\u{001b}'));

    // Missing both --target and --host fails with rc=2 even if --user/--port are supplied.
    let no_host = run_malo(
        &cfg,
        &["ssh", "host", "add", "--alias", "no-host", "--env", "dev", "--user", "u", "--port", "2222"],
    )?;
    assert_eq!(no_host.status.code(), Some(2));

    // Duplicate alias fails with rc=2.
    let dup = run_malo(
        &cfg,
        &["ssh", "host", "add", "--alias", "app-dev", "--env", "dev", "--target", "x@y.invalid"],
    )?;
    assert_eq!(dup.status.code(), Some(2));

    // Remove requires exact alias (prefix fails) and blocks removal while referenced via -J.
    let rm_prefix = run_malo(&cfg, &["ssh", "host", "remove", "app-"])?;
    assert_eq!(rm_prefix.status.code(), Some(2));

    let rm_jump = run_malo(&cfg, &["ssh", "host", "remove", "bastion"])?;
    assert_eq!(rm_jump.status.code(), Some(2));
    assert!(stderr_str(&rm_jump).contains("référencé en ProxyJump (-J) par app-dev"));

    let rm_app = run_malo(&cfg, &["ssh", "host", "remove", "app-dev"])?;
    assert_eq!(rm_app.status.code(), Some(0), "{}", stderr_str(&rm_app));
    assert!(stdout_str(&rm_app).contains("Hôte SSH 'app-dev' retiré."));

    let rm_bastion = run_malo(&cfg, &["ssh", "host", "remove", "bastion"])?;
    assert_eq!(rm_bastion.status.code(), Some(0), "{}", stderr_str(&rm_bastion));

    let audit = std::fs::read_to_string(tmp.path().join("malo").join("audit.jsonl"))?;
    assert!(audit.contains("ssh_host_add"));
    assert!(audit.contains("ssh_host_remove"));
    Ok(())
}

#[test]
fn ssh_host_add_password_secret_validation_and_stdin_storage() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let cfg = tmp.path().join("malo").join("malo.toml");
    let synth_pw = ["alpha", "beta", "001"].join("-");

    // Invalid alias, jump, identity, and missing/invalid vault secret references return rc=2.
    for args in [
        &["ssh", "host", "add", "--alias=-bad", "--env", "dev", "--target", "u@h.invalid"][..],
        &["ssh", "host", "add", "--alias", "bad-jump", "--env", "dev", "--target", "u@h.invalid", "-J", "a b"][..],
        &["ssh", "host", "add", "--alias", "bad-id", "--env", "dev", "--target", "u@h.invalid", "-i=-bad"][..],
        &["ssh", "host", "add", "--alias", "bad-sec", "--env", "dev", "--target", "u@h.invalid", "--password-secret", "../bad"][..],
    ] {
        let out = run_malo(&cfg, args)?;
        assert_eq!(out.status.code(), Some(2), "args={args:?} stderr={}", stderr_str(&out));
    }

    let missing_sec = run_malo(
        &cfg,
        &[
            "ssh",
            "host",
            "add",
            "--alias",
            "missing-ref",
            "--env",
            "dev",
            "--target",
            "u@h.invalid",
            "--password-secret",
            "missing-sec",
        ],
    )?;
    assert_eq!(missing_sec.status.code(), Some(2));
    assert!(stderr_str(&missing_sec).contains("introuvable dans le coffre"));

    // --password-stdin stores encrypted secret under ssh-<alias> without leaking plaintext.
    let add_pw = run_malo_stdin(
        &cfg,
        &[
            "ssh",
            "host",
            "add",
            "--alias",
            "pw-host",
            "--env",
            "dev",
            "--target",
            "ops@pw.invalid",
            "--password-stdin",
        ],
        &format!("{synth_pw}\n"),
    )?;
    assert_eq!(add_pw.status.code(), Some(0), "{}", stderr_str(&add_pw));
    assert!(stdout_str(&add_pw).contains("[mot de passe chiffré dans le coffre]"));
    assert!(!stdout_str(&add_pw).contains(&synth_pw));
    assert!(!stderr_str(&add_pw).contains(&synth_pw));

    let toml_txt = std::fs::read_to_string(&cfg)?;
    let audit_txt = std::fs::read_to_string(tmp.path().join("malo").join("audit.jsonl"))?;
    assert!(!toml_txt.contains(&synth_pw));
    assert!(!audit_txt.contains(&synth_pw));

    let key = load_or_create_vault_key(&tmp.path().join("malo").join("vault.key"))?;
    let vault = load_vault_strict(&tmp.path().join("malo").join("vault.enc.json"))?;
    assert_eq!(vault.get_decrypted(&key, "ssh-pw-host")?.as_str(), synth_pw);

    // Explicit --password-secret allows sharing an existing vault entry across hosts.
    let add_share = run_malo(
        &cfg,
        &[
            "ssh",
            "host",
            "add",
            "--alias",
            "pw-share",
            "--env",
            "dev",
            "--target",
            "ops@pw2.invalid",
            "--password-secret",
            "ssh-pw-host",
        ],
    )?;
    assert_eq!(add_share.status.code(), Some(0), "{}", stderr_str(&add_share));
    let parsed = MaloConfig::from_toml_str(&std::fs::read_to_string(&cfg)?)?;
    let share = parsed
        .ssh
        .hosts
        .iter()
        .find(|h| h.alias == "pw-share")
        .ok_or("pw-share missing")?;
    assert_eq!(share.password_secret.as_deref(), Some("ssh-pw-host"));
    Ok(())
}

#[test]
fn ssh_host_request_existing_mock_and_missing_reason_behaviors() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let cfg = tmp.path().join("malo").join("malo.toml");

    // Validation runs before existing-host lookup and mock handling.
    let bad_alias = run_malo(&cfg, &["ssh", "host", "request", "--alias=-bad"])?;
    assert_eq!(bad_alias.status.code(), Some(2));
    let bad_target = run_malo(
        &cfg,
        &["ssh", "host", "request", "--alias", "req-1", "--target=-oProxyCommand=id"],
    )?;
    assert_eq!(bad_target.status.code(), Some(2));

    let add = run_malo(
        &cfg,
        &["ssh", "host", "add", "--alias", "existing-h", "--env", "dev", "--target", "ops@ex.invalid"],
    )?;
    assert_eq!(add.status.code(), Some(0), "{}", stderr_str(&add));

    // Existing alias short-circuits with rc=0 even under --mock-decision deny and empty reason.
    let existing = run_malo(
        &cfg,
        &["ssh", "host", "request", "--alias", "existing-h", "--mock-decision", "deny"],
    )?;
    assert_eq!(existing.status.code(), Some(0), "{}", stderr_str(&existing));
    assert!(stdout_str(&existing).contains("déjà configuré"));

    // --mock-decision allow simulates registration and exits 0.
    let mock_allow = run_malo(
        &cfg,
        &[
            "ssh",
            "host",
            "request",
            "--alias",
            "new-h",
            "--env",
            "staging",
            "--mock-decision",
            "allow",
        ],
    )?;
    assert_eq!(mock_allow.status.code(), Some(0), "{}", stderr_str(&mock_allow));
    let allow_out = stdout_str(&mock_allow);
    assert!(allow_out.contains("Simulation (--mock-decision allow)"));
    assert!(allow_out.contains("'new-h' [staging]"));

    // --mock-decision deny audits ssh_host_request_mock, prints directive, and exits 3.
    let mock_deny = run_malo(
        &cfg,
        &["ssh", "host", "request", "--alias", "new-h", "--mock-decision", "deny"],
    )?;
    assert_eq!(mock_deny.status.code(), Some(3));
    assert!(stderr_str(&mock_deny).contains("[DIRECTIVE AGENT IA]"));
    let audit_txt = std::fs::read_to_string(tmp.path().join("malo").join("audit.jsonl"))?;
    assert!(audit_txt.contains("ssh_host_request_mock"));

    // Missing or invisible/ANSI-only reason fails with rc=1 when non-interactive without mock.
    let no_reason = run_malo(&cfg, &["ssh", "host", "request", "--alias", "new-h"])?;
    assert_eq!(no_reason.status.code(), Some(1));
    assert!(stderr_str(&no_reason).contains("malo ssh host request BLOQUÉ"));

    let invis_reason = run_malo(
        &cfg,
        &["ssh", "host", "request", "--alias", "new-h", "-m", "\u{200b}\u{001b}[0m"],
    )?;
    assert_eq!(invis_reason.status.code(), Some(1));
    assert!(stderr_str(&invis_reason).contains("malo ssh host request BLOQUÉ"));

    // Headless request with valid reason fails closed with rc=3 (no hanging popup).
    let headless = run_malo_env(
        &cfg,
        &["ssh", "host", "request", "--alias", "new-h", "-m", "register staging"],
        HEADLESS_ENV,
    )?;
    assert_eq!(headless.status.code(), Some(3), "{}", stderr_str(&headless));
    assert!(stderr_str(&headless).contains("[DIRECTIVE AGENT IA]"));
    Ok(())
}

#[test]
fn ssh_exec_split_command_groups_and_precheck_for_missing_host() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let cfg = tmp.path().join("malo").join("malo.toml");
    let b64 = format!("base{}", "64");

    // split_command_groups rejects empty segments before touching host lookup.
    for (cmd_args, expected) in [
        (&["ssh", "exec", "--host", "dev-x", "-m", "test", "--", "--"][..], "segment de commande vide"),
        (&["ssh", "exec", "--host", "dev-x", "-m", "test", "--", "--", "uptime"][..], "segment de commande vide"),
        (&["ssh", "exec", "--host", "dev-x", "-m", "test", "--", "uptime", "--"][..], "commande SSH vide"),
        (&["ssh", "exec", "--host", "dev-x", "-m", "test", "--", "uptime", "--", "--", "whoami"][..], "segment de commande vide"),
    ] {
        let out = run_malo_env(&cfg, cmd_args, HEADLESS_ENV)?;
        assert_eq!(out.status.code(), Some(1), "args={cmd_args:?}");
        assert!(stderr_str(&out).contains(expected), "stderr={}", stderr_str(&out));
    }

    // Invalid alias blocks immediately (rc=1).
    let bad_host = run_malo_env(
        &cfg,
        &["ssh", "exec", "--host=-bad", "-m", "test", "--", "uptime"],
        HEADLESS_ENV,
    )?;
    assert_eq!(bad_host.status.code(), Some(1));
    assert!(stderr_str(&bad_host).contains("malo ssh BLOQUÉ"));

    // > max_commands (6 > 5) blocks before prompting and before requiring -m.
    let too_many = run_malo_env(
        &cfg,
        &[
            "ssh", "exec", "--host", "new-dev", "--", "uptime", "--", "pwd", "--", "id", "--",
            "whoami", "--", "date", "--", "hostname",
        ],
        HEADLESS_ENV,
    )?;
    assert_eq!(too_many.status.code(), Some(1));
    assert!(stderr_str(&too_many).contains("trop de commandes"));

    // > max_total_chars (1005 > 1000) blocks before prompting.
    let long_arg = "a".repeat(1000);
    let too_long = run_malo_env(
        &cfg,
        &["ssh", "exec", "--host", "new-dev", "--", "echo", &long_arg],
        HEADLESS_ENV,
    )?;
    assert_eq!(too_long.status.code(), Some(1));
    assert!(stderr_str(&too_long).contains("longueur totale excessive"));

    // Strictly blocked command on missing host with allow_raw_approved=false blocks immediately (rc=1) and audits ssh_blocked.
    let blocked_strict = run_malo_env(
        &cfg,
        &["ssh", "exec", "--host", "new-dev", "--", "sudo", "id"],
        HEADLESS_ENV,
    )?;
    assert_eq!(blocked_strict.status.code(), Some(1));
    assert!(stderr_str(&blocked_strict).contains("malo ssh BLOQUÉ"));
    let audit_txt = std::fs::read_to_string(tmp.path().join("malo").join("audit.jsonl"))?;
    assert!(audit_txt.contains("ssh_blocked"));

    // Opt-in allow_raw_approved=true still blocks opaque binary decoding before prompt,
    // while routing readable admin commands like `sudo id` to the host-registration prompt (rc=3 headless).
    let mut raw_cfg = MaloConfig::default();
    raw_cfg.ssh.allow_raw_approved = true;
    write_config(&cfg, &raw_cfg)?;

    let blocked_b64 = run_malo_env(
        &cfg,
        &["ssh", "exec", "--host", "new-dev", "-m", "check", "--", &b64, "-d"],
        HEADLESS_ENV,
    )?;
    assert_eq!(blocked_b64.status.code(), Some(1));
    assert!(stderr_str(&blocked_b64).contains("même en mode raw approuvé"));

    let raw_allowed = run_malo_env(
        &cfg,
        &["ssh", "exec", "--host", "new-dev", "-m", "check", "--", "sudo", "id"],
        HEADLESS_ENV,
    )?;
    assert_eq!(raw_allowed.status.code(), Some(3), "{}", stderr_str(&raw_allowed));
    Ok(())
}

#[test]
fn ssh_exec_print_ssh_blocked_dev_hints_and_unknown_host_config_path() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let cfg = tmp.path().join("malo").join("malo.toml");
    let cfg_s = path_str(&cfg)?;

    // Unknown host with --no-prompt prints active config path and safe alternatives.
    let unknown = run_malo(
        &cfg,
        &["ssh", "exec", "--host", "ghost-dev", "--no-prompt", "-m", "check", "--", "uptime"],
    )?;
    assert_eq!(unknown.status.code(), Some(1));
    let u_err = stderr_str(&unknown);
    assert!(u_err.contains("hôte SSH inconnu"));
    assert!(u_err.contains(&format!("Config active : {cfg_s}")));
    assert!(u_err.contains("[ALTERNATIVES SÛRES]"));

    let add = run_malo(
        &cfg,
        &["ssh", "host", "add", "--alias", "dev-box", "--env", "dev", "--target", "ops@dev.invalid"],
    )?;
    assert_eq!(add.status.code(), Some(0), "{}", stderr_str(&add));

    // Dev host with allow_raw_approved=false prints targeted Docker Compose and MariaDB hints.
    let dc = run_malo(
        &cfg,
        &["ssh", "exec", "--host", "dev-box", "-m", "check", "--", "docker", "compose", "ps"],
    )?;
    assert_eq!(dc.status.code(), Some(1));
    assert!(
        stderr_str(&dc)
            .contains("Docker Compose : le mode SSH avancé (allow_raw_approved) est désactivé.")
    );

    let db = run_malo(
        &cfg,
        &["ssh", "exec", "--host", "dev-box", "-m", "check", "--", "mariadb", "-e", "'SELECT 1'"],
    )?;
    assert_eq!(db.status.code(), Some(1));
    assert!(
        stderr_str(&db)
            .contains("MariaDB : le mode SSH avancé (allow_raw_approved) est désactivé.")
    );
    Ok(())
}

#[test]
fn ssh_exec_preview_len_cap_at_hard_max_for_missing_host() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let cfg = tmp.path().join("malo").join("malo.toml");
    let a = "a".repeat(495);
    let b = "b".repeat(495);

    // Total command lengths = 500 + 500 = 1000 (<= max_total_chars),
    // but joined preview (" && ") is 1004 bytes (> HARD_MAX_SSH_TOTAL_CHARS).
    let missing_out = run_malo_env(
        &cfg,
        &[
            "ssh", "exec", "--host", "new-cap", "-m", "cap check", "--", "echo", &a, "--", "echo",
            &b,
        ],
        HEADLESS_ENV,
    )?;
    assert_eq!(missing_out.status.code(), Some(1));
    assert!(stderr_str(&missing_out).contains("aperçu des commandes SSH trop long"));

    // On an existing dev host with --dry-run, the exact same 1000-byte batch succeeds.
    let add = run_malo(
        &cfg,
        &["ssh", "host", "add", "--alias", "dev-cap", "--env", "dev", "--target", "ops@dev.invalid"],
    )?;
    assert_eq!(add.status.code(), Some(0), "{}", stderr_str(&add));
    let dry = run_malo(
        &cfg,
        &[
            "ssh", "exec", "--host", "dev-cap", "--dry-run", "-m", "cap check", "--", "echo", &a,
            "--", "echo", &b,
        ],
    )?;
    assert_eq!(dry.status.code(), Some(0), "{}", stderr_str(&dry));
    Ok(())
}
