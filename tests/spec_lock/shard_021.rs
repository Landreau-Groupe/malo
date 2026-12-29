#[cfg(target_os = "linux")]
use std::io::Cursor;
use std::io::{Read, Write};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use malo_core::config::MaloConfig;
#[cfg(target_os = "linux")]
use malo_core::ipc_proto::{ApprovalDecision, SecretPromptDecision, SshHostPromptDecision};
use malo_core::ipc_proto::{IPC_PROTOCOL_VERSION, IpcMessage, encode_frame};
#[cfg(target_os = "linux")]
use malo_ipc::read_frame;
use malo_os::fs_safe::write_atomic_nofollow;
use malo_ui::popup::demo_popup_request;
#[cfg(target_os = "linux")]
use malo_ui::secret_popup::demo_secret_prompt_request;
#[cfg(target_os = "linux")]
use malo_ui::ssh_host_popup::demo_ssh_host_prompt_request;

#[cfg(target_os = "linux")]
use crate::common::run_malo_env;
use crate::common::{TestResult, malo_bin, path_str, repo_root, run_malo, stderr_str, stdout_str};

struct BoundedOutput {
    code: Option<i32>,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}

fn run_malo_stdin_bounded(
    args: &[&str],
    envs: &[(&str, &str)],
    stdin_bytes: &[u8],
    timeout: Duration,
) -> std::result::Result<BoundedOutput, Box<dyn std::error::Error>> {
    let mut cmd = Command::new(malo_bin());
    cmd.args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in envs {
        cmd.env(k, v);
    }
    let mut child = cmd.spawn()?;

    let payload = stdin_bytes.to_vec();
    let writer = child.stdin.take().map(|mut stdin| {
        std::thread::spawn(move || {
            let _ = stdin.write_all(&payload);
            let _ = stdin.flush();
        })
    });

    let stdout_reader = child.stdout.take().map(|mut stdout| {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = (&mut stdout).take(128 * 1024).read_to_end(&mut buf);
            buf
        })
    });
    let stderr_reader = child.stderr.take().map(|mut stderr| {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = (&mut stderr).take(128 * 1024).read_to_end(&mut buf);
            buf
        })
    });

    let deadline = Instant::now() + timeout;
    let status = loop {
        if let Some(st) = child.try_wait()? {
            break st;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            if let Some(h) = writer {
                let _ = h.join();
            }
            if let Some(h) = stdout_reader {
                let _ = h.join();
            }
            if let Some(h) = stderr_reader {
                let _ = h.join();
            }
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                format!("malo popup timeout après {}s", timeout.as_secs()),
            )
            .into());
        }
        std::thread::sleep(Duration::from_millis(20));
    };

    if let Some(h) = writer {
        let _ = h.join();
    }
    let stdout = stdout_reader
        .and_then(|h| h.join().ok())
        .unwrap_or_default();
    let stderr = stderr_reader
        .and_then(|h| h.join().ok())
        .unwrap_or_default();

    Ok(BoundedOutput {
        code: status.code(),
        stdout,
        stderr,
    })
}

#[cfg(target_os = "linux")]
fn decode_single_frame(bytes: &[u8]) -> std::result::Result<IpcMessage, Box<dyn std::error::Error>> {
    let mut cursor = Cursor::new(bytes);
    let msg = read_frame(&mut cursor)?;
    let consumed = usize::try_from(cursor.position())?;
    assert_eq!(
        consumed,
        bytes.len(),
        "aucun octet résiduel attendu après la trame IPC"
    );
    Ok(msg)
}

#[test]
fn main_help_version_and_cli_parse_exit_codes() -> TestResult {
    let help = Command::new(malo_bin()).arg("--help").output()?;
    assert_eq!(help.status.code(), Some(0), "{}", stderr_str(&help));
    let help_out = stdout_str(&help);
    assert!(help_out.contains("Guide express pour agents IA"));
    assert!(help_out.contains("Codes retour"));
    for sub in [
        "init", "check", "ssh", "vault", "sudo", "guard", "audit", "status", "level", "doctor",
        "gui", "popup",
    ] {
        assert!(
            help_out.contains(sub),
            "sous-commande '{sub}' absente de --help"
        );
    }
    assert!(
        !help_out.contains("__internal-ssh-askpass"),
        "helper interne ne doit pas apparaître dans --help"
    );

    let ver = Command::new(malo_bin()).arg("--version").output()?;
    assert_eq!(ver.status.code(), Some(0), "{}", stderr_str(&ver));
    assert!(stdout_str(&ver).starts_with("malo "));

    // Hors bundle macOS `.app/Contents/MacOS/`, lancer `malo` sans argument sort en code 2.
    let no_args = Command::new(malo_bin()).output()?;
    assert_eq!(no_args.status.code(), Some(2));

    let bad_sub = Command::new(malo_bin())
        .arg("sous-commande-inexistante")
        .output()?;
    assert_eq!(bad_sub.status.code(), Some(2));

    let tmp = tempfile::tempdir()?;
    let cfg = tmp.path().canonicalize()?.join("local").join("malo.toml");
    let conflict = Command::new(malo_bin())
        .args(["--portable", "--config", path_str(&cfg)?, "status"])
        .output()?;
    assert_eq!(conflict.status.code(), Some(2));
    Ok(())
}

#[test]
fn main_dispatch_error_sanitizes_stderr_and_exits_2() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let cfg = tmp.path().canonicalize()?.join("local").join("malo.toml");
    let bad_toml = "security_level = \"\u{001b}[31m\u{202e}invalide\"\n";
    write_atomic_nofollow(&cfg, bad_toml, false)?;

    let status_out = run_malo(&cfg, &["status"])?;
    assert_eq!(status_out.status.code(), Some(2));
    let err = stderr_str(&status_out);
    assert!(err.starts_with("malo erreur : "), "stderr inattendu: {err}");
    assert!(!err.contains('\u{001b}'), "échappement ANSI non nettoyé");
    assert!(!err.contains('\u{202e}'), "contrôle bidi non nettoyé");

    let doc_out = run_malo(&cfg, &["doctor"])?;
    assert_eq!(doc_out.status.code(), Some(2));
    assert!(stderr_str(&doc_out).starts_with("malo erreur : "));

    let missing_cfg = tmp.path().canonicalize()?.join("local").join("absent.toml");
    let dry_out = run_malo(&missing_cfg, &["guard", "dry-run"])?;
    assert_eq!(dry_out.status.code(), Some(2));
    assert!(stderr_str(&dry_out).starts_with("malo erreur : "));
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn dispatch_gui_and_demo_popups_bypass_invalid_config_headless() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let cfg = tmp.path().canonicalize()?.join("local").join("malo.toml");
    write_atomic_nofollow(&cfg, "not valid toml = [[[\n", false)?;
    let headless = [("DISPLAY", ""), ("WAYLAND_DISPLAY", ""), ("DBUS_SESSION_BUS_ADDRESS", "")];

    // `Command::Gui` passe par `resolve_paths_for_gui` : TOML invalide n'est pas rejeté avant `run_gui`.
    let gui_out = run_malo_env(&cfg, &["gui"], &headless)?;
    assert_eq!(gui_out.status.code(), Some(2));
    let gui_err = stderr_str(&gui_out);
    assert!(gui_err.starts_with("malo erreur : "), "{gui_err}");
    assert!(
        gui_err.contains("aucune session graphique interactive détectée"),
        "{gui_err}"
    );

    let demo = run_malo_env(&cfg, &["popup"], &headless)?;
    assert_eq!(demo.status.code(), Some(0), "{}", stderr_str(&demo));
    let demo_stdout = stdout_str(&demo);
    assert!(demo_stdout.starts_with("Décision pop-up : Refusé ("), "{demo_stdout}");
    assert!(demo_stdout.contains("fail-closed"), "{demo_stdout}");

    let demo_secret = run_malo_env(&cfg, &["popup", "--demo-secret"], &headless)?;
    assert_eq!(
        demo_secret.status.code(),
        Some(0),
        "{}",
        stderr_str(&demo_secret)
    );
    let ds_out = stdout_str(&demo_secret);
    assert!(ds_out.starts_with("Décision pop-up secret : Refusé ("), "{ds_out}");
    assert!(ds_out.contains("fail-closed"), "{ds_out}");

    let demo_ssh = run_malo_env(&cfg, &["popup", "--demo-ssh-host"], &headless)?;
    assert_eq!(demo_ssh.status.code(), Some(0), "{}", stderr_str(&demo_ssh));
    let dh_out = stdout_str(&demo_ssh);
    assert!(
        dh_out.starts_with("Décision pop-up hôte SSH : Refusé ("),
        "{dh_out}"
    );
    assert!(dh_out.contains("fail-closed"), "{dh_out}");
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn dispatch_popup_stdio_modes_fail_closed_headless() -> TestResult {
    let headless = [("DISPLAY", ""), ("WAYLAND_DISPLAY", ""), ("DBUS_SESSION_BUS_ADDRESS", "")];
    let timeout = Duration::from_secs(10);

    // 1. `--stdio-approval`
    let app_req = demo_popup_request()?;
    let app_frame = encode_frame(&IpcMessage::ApprovalRequest(Box::new(app_req.clone())))?;
    let out = run_malo_stdin_bounded(&["popup", "--stdio-approval"], &headless, &app_frame, timeout)?;
    assert_eq!(out.code, Some(0), "{}", String::from_utf8_lossy(&out.stderr));
    let IpcMessage::ApprovalResponse(app_resp) = decode_single_frame(&out.stdout)? else {
        return Err("ApprovalResponse attendu".into());
    };
    assert_eq!(app_resp.decision, ApprovalDecision::Deny);
    assert!(app_resp.matches_request(&app_req));
    assert!(app_resp.human_reason.contains("fail-closed"));

    // 2. `--stdio-approval-notify`
    let out_n = run_malo_stdin_bounded(
        &["popup", "--stdio-approval-notify"],
        &headless,
        &app_frame,
        timeout,
    )?;
    assert_eq!(
        out_n.code,
        Some(0),
        "{}",
        String::from_utf8_lossy(&out_n.stderr)
    );
    let IpcMessage::ApprovalResponse(resp_n) = decode_single_frame(&out_n.stdout)? else {
        return Err("ApprovalResponse attendu pour --stdio-approval-notify".into());
    };
    assert_eq!(resp_n.decision, ApprovalDecision::Deny);
    assert!(resp_n.matches_request(&app_req));
    assert_eq!(
        resp_n.human_reason,
        "session graphique indisponible ; lecture refusée"
    );

    // 3. `--stdio-secret-prompt`
    let sec_req = demo_secret_prompt_request()?;
    let sec_frame = encode_frame(&IpcMessage::SecretPromptRequest(Box::new(sec_req.clone())))?;
    let out_s = run_malo_stdin_bounded(
        &["popup", "--stdio-secret-prompt"],
        &headless,
        &sec_frame,
        timeout,
    )?;
    assert_eq!(
        out_s.code,
        Some(0),
        "{}",
        String::from_utf8_lossy(&out_s.stderr)
    );
    let IpcMessage::SecretPromptResponse(sec_resp) = decode_single_frame(&out_s.stdout)? else {
        return Err("SecretPromptResponse attendu".into());
    };
    assert_eq!(sec_resp.decision, SecretPromptDecision::Deny);
    assert!(sec_resp.secret_value.is_empty());
    assert!(sec_resp.matches_request(&sec_req));

    // 4. `--stdio-ssh-host-prompt`
    let ssh_req = demo_ssh_host_prompt_request()?;
    let ssh_frame = encode_frame(&IpcMessage::SshHostPromptRequest(Box::new(ssh_req.clone())))?;
    let out_h = run_malo_stdin_bounded(
        &["popup", "--stdio-ssh-host-prompt"],
        &headless,
        &ssh_frame,
        timeout,
    )?;
    assert_eq!(
        out_h.code,
        Some(0),
        "{}",
        String::from_utf8_lossy(&out_h.stderr)
    );
    let IpcMessage::SshHostPromptResponse(ssh_resp) = decode_single_frame(&out_h.stdout)? else {
        return Err("SshHostPromptResponse attendu".into());
    };
    assert_eq!(ssh_resp.decision, SshHostPromptDecision::Deny);
    assert!(ssh_resp.target.is_empty());
    assert!(ssh_resp.ssh_password.is_empty());
    assert!(ssh_resp.matches_request(&ssh_req));
    Ok(())
}

#[test]
fn dispatch_popup_rejects_conflicting_flags_and_invalid_stdio_frames() -> TestResult {
    let conflict = Command::new(malo_bin())
        .args(["popup", "--stdio-approval", "--stdio-approval-notify"])
        .output()?;
    assert_eq!(conflict.status.code(), Some(2));

    let conflict_demo = Command::new(malo_bin())
        .args(["popup", "--demo-secret", "--demo-ssh-host"])
        .output()?;
    assert_eq!(conflict_demo.status.code(), Some(2));

    let timeout = Duration::from_secs(10);
    let headless = [("DISPLAY", ""), ("WAYLAND_DISPLAY", ""), ("DBUS_SESSION_BUS_ADDRESS", "")];

    let empty = run_malo_stdin_bounded(&["popup", "--stdio-approval"], &headless, &[], timeout)?;
    assert_eq!(empty.code, Some(2));
    assert!(String::from_utf8_lossy(&empty.stderr).starts_with("malo erreur : "));

    let ping_frame = encode_frame(&IpcMessage::Ping {
        version: IPC_PROTOCOL_VERSION,
    })?;
    for (flag, expected) in [
        ("--stdio-approval", "ApprovalRequest attendu"),
        ("--stdio-approval-notify", "ApprovalRequest attendu"),
        ("--stdio-secret-prompt", "SecretPromptRequest attendu"),
        ("--stdio-ssh-host-prompt", "SshHostPromptRequest attendu"),
    ] {
        let out = run_malo_stdin_bounded(&["popup", flag], &headless, &ping_frame, timeout)?;
        assert_eq!(out.code, Some(2), "flag={flag}");
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(err.starts_with("malo erreur : "), "flag={flag}: {err}");
        assert!(err.contains(expected), "flag={flag}: {err}");
    }

    let req = demo_popup_request()?;
    let mut with_trailing = encode_frame(&IpcMessage::ApprovalRequest(Box::new(req)))?;
    with_trailing.push(b'X');
    let trail_out =
        run_malo_stdin_bounded(&["popup", "--stdio-approval"], &headless, &with_trailing, timeout)?;
    assert_eq!(trail_out.code, Some(2));
    let trail_err = String::from_utf8_lossy(&trail_out.stderr);
    assert!(trail_err.contains("octets résiduels"), "{trail_err}");
    Ok(())
}

#[test]
fn dispatch_internal_ssh_askpass_bypasses_config_and_fails_closed() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let cfg = tmp.path().canonicalize()?.join("local").join("malo.toml");
    write_atomic_nofollow(&cfg, "invalid toml = [[[\n", false)?;

    let host_key = run_malo(
        &cfg,
        &[
            "__internal-ssh-askpass",
            "Are you sure you want to continue connecting (yes/no)?",
        ],
    )?;
    assert_eq!(host_key.status.code(), Some(1), "{}", stderr_str(&host_key));
    assert!(host_key.stdout.is_empty());
    assert!(stderr_str(&host_key).contains("empreinte hôte refusée"));

    let passphrase = run_malo(
        &cfg,
        &[
            "__internal-ssh-askpass",
            "Enter passphrase for key '/home/u/.ssh/id_ed25519':",
        ],
    )?;
    assert_eq!(passphrase.status.code(), Some(1));
    assert!(passphrase.stdout.is_empty());
    assert!(stderr_str(&passphrase).contains("passphrase de clé privée refusée"));

    let no_sock = Command::new(malo_bin())
        .args(["__internal-ssh-askpass", "user@host's password:"])
        .env_remove("MALO_ASKPASS_SOCK")
        .env_remove("MALO_ASKPASS_TOKEN")
        .output()?;
    assert_eq!(no_sock.status.code(), Some(1));
    assert!(no_sock.stdout.is_empty());
    assert!(stderr_str(&no_sock).contains("socket IPC local manquant"));
    Ok(())
}

#[test]
fn dispatch_routes_standard_and_guard_daemon_subcommands() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path().canonicalize()?;
    let cfg = root.join("local").join("malo.toml");
    let repo_dir = root.join("repo");
    std::fs::create_dir(&repo_dir)?;
    write_atomic_nofollow(&cfg, &MaloConfig::default().to_toml_string()?, false)?;

    let status = run_malo(&cfg, &["status"])?;
    assert_eq!(status.status.code(), Some(0), "{}", stderr_str(&status));
    let status_out = stdout_str(&status);
    assert!(status_out.contains("config explicite (--config)"));
    assert!(status_out.contains("Niveau utilisateur : 1"));

    let level = run_malo(&cfg, &["level", "show"])?;
    assert_eq!(level.status.code(), Some(0), "{}", stderr_str(&level));
    assert!(stdout_str(&level).contains("Niveau 1"));

    let guard_status = run_malo(&cfg, &["guard", "status"])?;
    assert_eq!(
        guard_status.status.code(),
        Some(0),
        "{}",
        stderr_str(&guard_status)
    );

    let guard_dry = run_malo(&cfg, &["guard", "dry-run"])?;
    assert_eq!(guard_dry.status.code(), Some(0), "{}", stderr_str(&guard_dry));
    assert!(stdout_str(&guard_dry).contains("Simulation guard"));

    // `GuardSubcommand::Daemon` passe par `AppContext::load_for_guard_daemon`.
    let guard_daemon = run_malo(&cfg, &["guard", "daemon"])?;
    assert_eq!(guard_daemon.status.code(), Some(2));
    let gd_err = stderr_str(&guard_daemon);
    assert!(gd_err.starts_with("malo erreur : "), "{gd_err}");
    assert!(
        gd_err.contains("Niveau 1 (Portable)") || gd_err.contains("Niveau 3 système"),
        "{gd_err}"
    );

    let audit_tail = run_malo(&cfg, &["audit", "tail", "-n", "0"])?;
    assert_eq!(
        audit_tail.status.code(),
        Some(0),
        "{}",
        stderr_str(&audit_tail)
    );
    assert!(stdout_str(&audit_tail).contains("0 entrée demandée (-n 0)."));

    let audit_verify = run_malo(&cfg, &["audit", "verify"])?;
    assert_eq!(
        audit_verify.status.code(),
        Some(0),
        "{}",
        stderr_str(&audit_verify)
    );
    assert!(stdout_str(&audit_verify).contains("CHAÎNE VÉRIFIÉE"));

    let doctor = run_malo(&cfg, &["doctor"])?;
    assert!(matches!(doctor.status.code(), Some(0 | 1)));
    assert!(stdout_str(&doctor).contains("malo doctor — diagnostic déterministe"));

    let ssh_list = run_malo(&cfg, &["ssh", "host", "list"])?;
    assert_eq!(ssh_list.status.code(), Some(0), "{}", stderr_str(&ssh_list));

    let vault_list = run_malo(&cfg, &["vault", "list"])?;
    assert_eq!(
        vault_list.status.code(),
        Some(0),
        "{}",
        stderr_str(&vault_list)
    );
    assert!(stdout_str(&vault_list).contains("Coffre à secrets vide"));

    let sudo_dry = run_malo(&cfg, &["sudo", "exec", "-n", "--", "echo", "ok"])?;
    assert_eq!(sudo_dry.status.code(), Some(1));
    assert!(stderr_str(&sudo_dry).contains("malo sudo exec BLOQUÉ"));

    let init_dry = run_malo(&cfg, &["init", "--dry-run", path_str(&repo_dir)?])?;
    assert_eq!(init_dry.status.code(), Some(0), "{}", stderr_str(&init_dry));
    let init_dry_out = stdout_str(&init_dry);
    assert!(init_dry_out.contains("malo init (dry-run)"));
    assert!(init_dry_out.contains("Aucune modification effectuée (--dry-run)."));

    let init_run = run_malo(&cfg, &["init", path_str(&repo_dir)?])?;
    assert_eq!(init_run.status.code(), Some(0), "{}", stderr_str(&init_run));
    assert!(
        stdout_str(&init_run).contains("Synchronisation terminée et scellée dans .malo/manifest.sha256.")
    );

    let check_run = run_malo(&cfg, &["check", "--format", "json", path_str(&repo_dir)?])?;
    assert_eq!(check_run.status.code(), Some(0), "{}", stderr_str(&check_run));
    let parsed: serde_json::Value = serde_json::from_str(&stdout_str(&check_run))?;
    assert!(parsed.is_object());
    Ok(())
}

#[test]
fn main_and_commands_mod_structural_invariants() -> TestResult {
    let cli_src = repo_root().join("crates/malo-cli/src");
    let main_rs = std::fs::read_to_string(cli_src.join("main.rs"))?;
    let mod_rs = std::fs::read_to_string(cli_src.join("commands/mod.rs"))?;

    assert!(main_rs.starts_with("#![forbid(unsafe_code)]"));
    assert!(main_rs.contains("context::resolve_paths_for_gui"));
    assert!(main_rs.contains("AppContext::load_for_guard_daemon"));
    assert!(main_rs.contains("safe_err(&err)"));

    let expected_mods = [
        "audit_level",
        "doctor",
        "guard",
        "init_check",
        "ssh",
        "ssh_askpass",
        "ssh_extra",
        "sudo",
        "vault",
    ];
    let declared: Vec<&str> = mod_rs
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    assert_eq!(declared.len(), expected_mods.len());
    for name in expected_mods {
        let decl = format!("pub mod {name};");
        assert!(
            declared.contains(&decl.as_str()),
            "module manquant dans commands/mod.rs: {decl}"
        );
        assert!(
            cli_src.join("commands").join(format!("{name}.rs")).is_file(),
            "fichier module manquant: commands/{name}.rs"
        );
    }
    Ok(())
}
