// Spec-lock tests for crates/malo-cli/src/commands/ssh_extra.rs (lines 1081..=1530):
// `run_cp`, `print_tunnel_dry_run`, `run_tunnel`, `run_copy_id`, `run_ssh_log`, `handle_simple_mock`.

use std::fs;
use std::path::PathBuf;

use malo_core::audit::{
    AuditCategory, AuditDecision, AuditEntry, AuditEventInput, AuditRisk, GENESIS_HASH,
    build_entry, compute_entry_hash, deserialize_entry_jsonl, serialize_entry_jsonl,
};
use tempfile::TempDir;

use crate::common::{TestResult, path_str, run_malo, stderr_str, stdout_str};

fn write_test_config(allow_prod_approved: bool) -> TestResult<(TempDir, PathBuf)> {
    let dir = tempfile::tempdir()?;
    let cfg_path = dir.path().join("malo.toml");
    let toml = format!(
        r#"schema_version = 1
security_level = 1

[guard]
notify_before_popup = false

[ssh]
allow_prod_approved = {allow_prod_approved}

[[ssh.hosts]]
alias = "dev-api"
environment = "dev"
target = "ops@10.0.0.1"

[[ssh.hosts]]
alias = "bastion-dev"
environment = "dev"
target = "ops@10.0.0.2"
jump_host = "dev-api"

[[ssh.hosts]]
alias = "prod-api"
environment = "prod"
target = "ops@prod.example.invalid"
"#
    );
    fs::write(&cfg_path, toml)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&cfg_path, fs::Permissions::from_mode(0o600))?;
    }
    Ok((dir, cfg_path))
}

fn read_audit_entries(dir: &TempDir) -> TestResult<Vec<AuditEntry>> {
    let content = fs::read_to_string(dir.path().join("audit.jsonl"))?;
    let mut entries = Vec::new();
    for line in content.lines() {
        let trimmed = line.trim();
        if !trimmed.is_empty() {
            entries.push(deserialize_entry_jsonl(trimmed)?);
        }
    }
    Ok(entries)
}

#[test]
fn cp_dry_run_upload_and_download_succeed_without_reason_or_audit() -> TestResult {
    let (dir, cfg) = write_test_config(false)?;
    let local = dir.path().join("payload.txt");
    fs::write(&local, "hello")?;
    let local_s = path_str(&local)?;

    let up = run_malo(&cfg, &["ssh", "cp", local_s, "dev-api:/tmp/out.txt", "-n"])?;
    assert_eq!(up.status.code(), Some(0));
    let up_out = stdout_str(&up);
    assert!(up_out.contains("Transfert SCP : dev-api [dev] (envoi (local -> distant))"));
    assert!(up_out.contains("Commande prévue : scp "));
    assert!(up_out.contains("-o ForwardAgent=no"));
    assert!(up_out.contains("-o ClearAllForwardings=yes"));
    assert!(up_out.contains("ops@10.0.0.1:/tmp/out.txt"));
    assert!(up_out.contains("Mode --dry-run : aucun pop-up ouvert, aucun transfert."));
    assert!(!dir.path().join("audit.jsonl").exists());

    let down = run_malo(&cfg, &["ssh", "cp", "dev-api:/tmp/in.txt", local_s, "-n"])?;
    assert_eq!(down.status.code(), Some(0));
    let down_out = stdout_str(&down);
    assert!(down_out.contains("Transfert SCP : dev-api [dev] (téléchargement (distant -> local))"));
    assert!(down_out.contains("ops@10.0.0.1:/tmp/in.txt"));
    Ok(())
}

#[test]
fn cp_blocks_missing_or_invisible_reason_noninteractive() -> TestResult {
    let (dir, cfg) = write_test_config(false)?;
    let local = dir.path().join("payload.txt");
    fs::write(&local, "hello")?;
    let local_s = path_str(&local)?;

    for reason_args in [
        vec!["ssh", "cp", local_s, "dev-api:/tmp/out.txt"],
        vec![
            "ssh",
            "cp",
            local_s,
            "dev-api:/tmp/out.txt",
            "-m",
            "\u{200B}",
        ],
        vec![
            "ssh",
            "cp",
            local_s,
            "dev-api:/tmp/out.txt",
            "-m",
            "\u{001B}[0m",
        ],
    ] {
        let out = run_malo(&cfg, &reason_args)?;
        assert_eq!(out.status.code(), Some(1));
        let err = stderr_str(&out);
        assert!(err.contains("malo ssh cp BLOQUÉ :"));
        assert!(err.contains("motif obligatoire"));
    }
    Ok(())
}

#[test]
fn cp_blocks_prod_even_with_allow_prod_approved_and_invalid_endpoints() -> TestResult {
    let (dir, cfg) = write_test_config(true)?;
    let local = dir.path().join("payload.txt");
    fs::write(&local, "hello")?;
    let local_s = path_str(&local)?;

    let prod = run_malo(&cfg, &["ssh", "cp", "prod-api:/tmp/x", local_s, "-n"])?;
    assert_eq!(prod.status.code(), Some(1));
    let prod_err = stderr_str(&prod);
    assert!(prod_err.contains("malo ssh cp BLOQUÉ :"));
    assert!(prod_err.contains("PROD"));

    let unknown = run_malo(&cfg, &["ssh", "cp", "ghost:/tmp/x", local_s, "-n"])?;
    assert_eq!(unknown.status.code(), Some(1));
    let unknown_err = stderr_str(&unknown);
    assert!(unknown_err.contains("malo ssh cp BLOQUÉ :"));
    assert!(unknown_err.contains("hôte SSH inconnu : 'ghost'"));
    assert!(unknown_err.contains("Config active :"));

    let r2r = run_malo(&cfg, &["ssh", "cp", "dev-api:/a", "dev-api:/b", "-n"])?;
    assert_eq!(r2r.status.code(), Some(1));
    assert!(stderr_str(&r2r).contains("distant-à-distant"));

    let l2l = run_malo(&cfg, &["ssh", "cp", local_s, local_s, "-n"])?;
    assert_eq!(l2l.status.code(), Some(1));
    assert!(stderr_str(&l2l).contains("aucun hôte distant"));
    Ok(())
}

#[test]
fn cp_mock_allow_and_deny_audit_contract_and_dry_run_precedence() -> TestResult {
    let (dir, cfg) = write_test_config(false)?;
    let local = dir.path().join("payload.txt");
    fs::write(&local, "hello")?;
    let local_s = path_str(&local)?;

    let both = run_malo(
        &cfg,
        &[
            "ssh",
            "cp",
            local_s,
            "dev-api:/tmp/out.txt",
            "--dry-run",
            "--mock-decision",
            "deny",
        ],
    )?;
    assert_eq!(both.status.code(), Some(0));
    assert!(stdout_str(&both).contains("Mode --dry-run : aucun pop-up ouvert, aucun transfert."));
    assert!(!dir.path().join("audit.jsonl").exists());

    let allow = run_malo(
        &cfg,
        &[
            "ssh",
            "cp",
            local_s,
            "dev-api:/tmp/out.txt",
            "--mock-decision",
            "allow",
        ],
    )?;
    assert_eq!(allow.status.code(), Some(0));
    let allow_out = stdout_str(&allow);
    assert!(allow_out.contains("Simulation (--mock-decision allow) : 'scp "));
    assert!(allow_out.contains("validé (aucune exécution réelle)."));

    let deny = run_malo(
        &cfg,
        &[
            "ssh",
            "cp",
            local_s,
            "dev-api:/tmp/out.txt",
            "--mock-decision",
            "deny",
        ],
    )?;
    assert_eq!(deny.status.code(), Some(3));
    let deny_err = stderr_str(&deny);
    assert!(deny_err.contains("Refus humain : refus simulé (--mock-decision deny)"));
    assert!(deny_err.contains("[DIRECTIVE AGENT IA]"));

    let entries = read_audit_entries(&dir)?;
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].seq, 1);
    assert_eq!(entries[0].category, AuditCategory::Ssh);
    assert_eq!(entries[0].action, "ssh_cp_mock");
    assert_eq!(entries[0].decision, AuditDecision::Allow);
    assert_eq!(entries[0].target, "dev-api");
    assert_eq!(entries[0].actor, "mock");
    assert_eq!(entries[0].risk, AuditRisk::Low);

    assert_eq!(entries[1].seq, 2);
    assert_eq!(entries[1].category, AuditCategory::Ssh);
    assert_eq!(entries[1].action, "ssh_cp_mock");
    assert_eq!(entries[1].decision, AuditDecision::Deny);
    assert_eq!(entries[1].target, "dev-api");
    assert_eq!(entries[1].actor, "mock");
    assert_eq!(entries[1].risk, AuditRisk::Medium);
    Ok(())
}

#[test]
fn tunnel_dry_run_loopback_prefix_and_privileged_port_warning() -> TestResult {
    let (dir, cfg) = write_test_config(false)?;

    let ok = run_malo(&cfg, &["ssh", "tunnel", "dev", "8080:5432", "-n"])?;
    assert_eq!(ok.status.code(), Some(0));
    let out = stdout_str(&ok);
    assert!(out.contains("Tunnel local loopback : 127.0.0.1:8080:127.0.0.1:5432 -> dev-api [dev]"));
    assert!(out.contains("-F none -N -T"));
    assert!(out.contains("GatewayPorts=no"));
    assert!(out.contains("ExitOnForwardFailure=yes"));
    assert!(out.contains("-L 127.0.0.1:8080:127.0.0.1:5432"));
    assert!(out.contains("Mode --dry-run : aucun pop-up ouvert, aucun tunnel ouvert."));
    assert!(!out.contains("AVERTISSEMENT"));
    assert!(!dir.path().join("audit.jsonl").exists());

    let priv_port = run_malo(&cfg, &["ssh", "tunnel", "dev-api", "443:127.0.0.1:8443", "-n"])?;
    assert_eq!(priv_port.status.code(), Some(0));
    let priv_out = stdout_str(&priv_port);
    assert!(priv_out.contains("AVERTISSEMENT : port local privilégié (443 < 1024)"));
    assert!(priv_out.contains("8443:127.0.0.1:443"));
    Ok(())
}

#[test]
fn tunnel_blocks_missing_reason_prod_host_and_prod_pivot() -> TestResult {
    let (_dir, cfg) = write_test_config(true)?;

    let no_reason = run_malo(&cfg, &["ssh", "tunnel", "dev-api", "8080:5432"])?;
    assert_eq!(no_reason.status.code(), Some(1));
    assert!(stderr_str(&no_reason).contains("malo ssh tunnel BLOQUÉ :"));
    assert!(stderr_str(&no_reason).contains("motif obligatoire"));

    let prod = run_malo(&cfg, &["ssh", "tunnel", "prod-api", "8080:5432", "-n"])?;
    assert_eq!(prod.status.code(), Some(1));
    assert!(stderr_str(&prod).contains("PROD"));

    let pivot_alias = run_malo(
        &cfg,
        &["ssh", "tunnel", "dev-api", "8080:PROD-API:5432", "-n"],
    )?;
    assert_eq!(pivot_alias.status.code(), Some(1));
    assert!(stderr_str(&pivot_alias).contains("pivot de tunnel SSH vers l'hôte PROD"));

    let pivot_host = run_malo(
        &cfg,
        &[
            "ssh",
            "tunnel",
            "dev-api",
            "8080:prod.example.invalid.:5432",
            "-n",
        ],
    )?;
    assert_eq!(pivot_host.status.code(), Some(1));
    assert!(stderr_str(&pivot_host).contains("pivot de tunnel SSH vers l'hôte PROD"));

    let unknown = run_malo(&cfg, &["ssh", "tunnel", "nope", "8080", "-n"])?;
    assert_eq!(unknown.status.code(), Some(1));
    let u_err = stderr_str(&unknown);
    assert!(u_err.contains("malo ssh tunnel BLOQUÉ :"));
    assert!(u_err.contains("Config active :"));
    Ok(())
}

#[test]
fn tunnel_mock_allow_and_deny_audit_contract() -> TestResult {
    let (dir, cfg) = write_test_config(false)?;

    let allow = run_malo(
        &cfg,
        &[
            "ssh",
            "tunnel",
            "dev-api",
            "8080:5432",
            "--mock-decision",
            "allow",
        ],
    )?;
    assert_eq!(allow.status.code(), Some(0));
    assert!(stdout_str(&allow).contains("Simulation (--mock-decision allow) : 'ssh "));

    let deny = run_malo(
        &cfg,
        &[
            "ssh",
            "tunnel",
            "dev-api",
            "8080:5432",
            "--mock-decision",
            "deny",
        ],
    )?;
    assert_eq!(deny.status.code(), Some(3));
    assert!(stderr_str(&deny).contains("[DIRECTIVE AGENT IA]"));

    let entries = read_audit_entries(&dir)?;
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].action, "ssh_tunnel_mock");
    assert_eq!(entries[0].decision, AuditDecision::Allow);
    assert_eq!(entries[0].risk, AuditRisk::Low);
    assert_eq!(entries[1].action, "ssh_tunnel_mock");
    assert_eq!(entries[1].decision, AuditDecision::Deny);
    assert_eq!(entries[1].risk, AuditRisk::Medium);
    Ok(())
}

#[test]
fn copy_id_dry_run_jump_and_blocks_prod_or_missing_reason() -> TestResult {
    let (dir, cfg) = write_test_config(true)?;

    let ok = run_malo(&cfg, &["ssh", "copy-id", "dev-api", "-n"])?;
    assert_eq!(ok.status.code(), Some(0));
    let out = stdout_str(&ok);
    assert!(out.contains("Installation clé publique : dev-api [dev] -> ops@10.0.0.1"));
    assert!(out.contains("Commande prévue : ssh-copy-id "));
    assert!(out.contains("-o ClearAllForwardings=yes"));
    assert!(out.contains("Mode --dry-run : aucun pop-up ouvert, aucune copie de clé."));
    assert!(!dir.path().join("audit.jsonl").exists());

    let jump = run_malo(&cfg, &["ssh", "copy-id", "bastion-dev", "-n"])?;
    assert_eq!(jump.status.code(), Some(0));
    assert!(stdout_str(&jump).contains("-o ProxyJump=ops@10.0.0.1"));

    let no_reason = run_malo(&cfg, &["ssh", "copy-id", "dev-api"])?;
    assert_eq!(no_reason.status.code(), Some(1));
    assert!(stderr_str(&no_reason).contains("malo ssh copy-id BLOQUÉ :"));
    assert!(stderr_str(&no_reason).contains("motif obligatoire"));

    let prod = run_malo(&cfg, &["ssh", "copy-id", "prod-api", "-n"])?;
    assert_eq!(prod.status.code(), Some(1));
    assert!(stderr_str(&prod).contains("PROD"));

    let unknown = run_malo(&cfg, &["ssh", "copy-id", "nope", "-n"])?;
    assert_eq!(unknown.status.code(), Some(1));
    let u_err = stderr_str(&unknown);
    assert!(u_err.contains("malo ssh copy-id BLOQUÉ :"));
    assert!(u_err.contains("Config active :"));
    Ok(())
}

#[test]
fn copy_id_mock_allow_and_deny_audit_contract() -> TestResult {
    let (dir, cfg) = write_test_config(false)?;

    let allow = run_malo(
        &cfg,
        &["ssh", "copy-id", "dev-api", "--mock-decision", "allow"],
    )?;
    assert_eq!(allow.status.code(), Some(0));
    assert!(stdout_str(&allow).contains("Simulation (--mock-decision allow) : 'ssh-copy-id "));

    let deny = run_malo(
        &cfg,
        &["ssh", "copy-id", "dev-api", "--mock-decision", "deny"],
    )?;
    assert_eq!(deny.status.code(), Some(3));
    assert!(stderr_str(&deny).contains("[DIRECTIVE AGENT IA]"));

    let entries = read_audit_entries(&dir)?;
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].action, "ssh_copy_id_mock");
    assert_eq!(entries[0].decision, AuditDecision::Allow);
    assert_eq!(entries[0].risk, AuditRisk::Low);
    assert_eq!(entries[1].action, "ssh_copy_id_mock");
    assert_eq!(entries[1].decision, AuditDecision::Deny);
    assert_eq!(entries[1].risk, AuditRisk::Medium);
    Ok(())
}

#[test]
fn ssh_log_zero_and_missing_audit_file() -> TestResult {
    let (_dir, cfg) = write_test_config(false)?;

    let zero = run_malo(&cfg, &["ssh", "log", "-n", "0"])?;
    assert_eq!(zero.status.code(), Some(0));
    assert!(stdout_str(&zero).contains("0 entrée demandée (-n 0)."));

    let missing = run_malo(&cfg, &["ssh", "log", "-n", "10"])?;
    assert_eq!(missing.status.code(), Some(0));
    assert!(stdout_str(&missing).contains("Aucune entrée SSH dans le journal d'audit."));
    Ok(())
}

#[test]
fn ssh_log_filters_ssh_category_tails_last_n_and_strips_ansi() -> TestResult {
    let (dir, cfg) = write_test_config(false)?;
    let e1 = build_entry(
        1,
        GENESIS_HASH,
        &AuditEventInput {
            category: AuditCategory::Guard,
            action: "guard_block",
            decision: AuditDecision::Deny,
            target: "/secret",
            actor: "daemon",
            risk: AuditRisk::High,
            detail: "blocked",
        },
    )?;
    let e2 = build_entry(
        2,
        &e1.entry_hash,
        &AuditEventInput {
            category: AuditCategory::Ssh,
            action: "ssh_exec",
            decision: AuditDecision::Allow,
            target: "dev-1",
            actor: "human",
            risk: AuditRisk::Low,
            detail: "first",
        },
    )?;
    let mut e3 = AuditEntry {
        seq: 3,
        timestamp: "2026-12-29T10:00:00Z".to_owned(),
        category: AuditCategory::Ssh,
        action: "ssh_cp_mock".to_owned(),
        decision: AuditDecision::Allow,
        target: "dev-2".to_owned(),
        actor: "mock".to_owned(),
        risk: AuditRisk::Low,
        detail: "second\u{001B}[31mRED\u{001B}[0m".to_owned(),
        prev_hash: e2.entry_hash.clone(),
        entry_hash: String::new(),
    };
    e3.entry_hash = compute_entry_hash(&e3)?;
    let e4 = build_entry(
        4,
        &e3.entry_hash,
        &AuditEventInput {
            category: AuditCategory::Ssh,
            action: "ssh_tunnel_mock",
            decision: AuditDecision::Deny,
            target: "dev-3",
            actor: "mock",
            risk: AuditRisk::Medium,
            detail: "third",
        },
    )?;
    let mut jsonl = String::new();
    for entry in [&e1, &e2, &e3, &e4] {
        jsonl.push_str(&serialize_entry_jsonl(entry)?);
    }
    fs::write(dir.path().join("audit.jsonl"), jsonl)?;

    let tail = run_malo(&cfg, &["ssh", "log", "-n", "2"])?;
    assert_eq!(tail.status.code(), Some(0));
    let tail_out = stdout_str(&tail);
    assert!(!tail_out.contains("guard_block"));
    assert!(!tail_out.contains("#2 ["));
    assert!(tail_out.contains("#3 [2026-12-29T10:00:00Z] ssh_cp_mock allow -> dev-2 (secondRED)"));
    assert!(tail_out.contains("#4 ["));
    assert!(tail_out.contains("ssh_tunnel_mock deny -> dev-3 (third)"));
    assert!(!tail_out.contains('\u{001B}'));

    let all = run_malo(&cfg, &["ssh", "log", "-n", "18446744073709551615"])?;
    assert_eq!(all.status.code(), Some(0));
    let all_out = stdout_str(&all);
    assert!(all_out.contains("#2 ["));
    assert!(all_out.contains("#3 ["));
    assert!(all_out.contains("#4 ["));
    Ok(())
}

#[test]
fn ssh_log_rejects_invalid_utf8_and_unix_symlink_audit_file() -> TestResult {
    let (dir, cfg) = write_test_config(false)?;
    let audit_path = dir.path().join("audit.jsonl");

    fs::write(&audit_path, [0xFF_u8, 0xFE_u8])?;
    let bad_utf8 = run_malo(&cfg, &["ssh", "log", "-n", "5"])?;
    assert_eq!(bad_utf8.status.code(), Some(1));
    assert!(stderr_str(&bad_utf8).contains("malo ssh log : impossible de lire"));

    #[cfg(unix)]
    {
        fs::remove_file(&audit_path)?;
        let real = dir.path().join("real-audit.jsonl");
        fs::write(&real, "")?;
        std::os::unix::fs::symlink(&real, &audit_path)?;
        let sym = run_malo(&cfg, &["ssh", "log", "-n", "5"])?;
        assert_eq!(sym.status.code(), Some(1));
        assert!(stderr_str(&sym).contains("malo ssh log : impossible de lire"));
    }
    Ok(())
}
