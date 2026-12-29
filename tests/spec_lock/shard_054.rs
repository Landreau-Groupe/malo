#[cfg(unix)]
use std::path::Path;

use crate::common::TestResult;
use malo_core::error::MaloError;
use malo_core::hex::is_valid_nonce_hex;
use malo_core::levels::SecurityLevel;
use malo_core::paths::OsPathFlavor;
use malo_os::{
    KillswitchStatus, check_killswitch_level3, current_effective_uid, current_platform_info,
    generate_nonce_hex, generate_random_bytes, kill_process_group_id, probe_fanotify_support,
    read_process_info, resolve_app_paths, resolve_level3_system_paths,
    resolve_trusted_system_binary, trusted_system_binary_candidates,
    trusted_system_binary_dirs_display, windows_powershell_path,
};

#[test]
fn current_effective_uid_matches_platform_info_and_euid() {
    let info = current_platform_info();
    let euid_opt = current_effective_uid();

    #[cfg(unix)]
    {
        let euid = malo_os::current_euid();
        assert_eq!(euid_opt, Some(euid));
        assert_eq!(info.is_elevated, Some(euid == 0));
    }
    #[cfg(not(unix))]
    {
        assert_eq!(euid_opt, None);
    }

    #[cfg(target_os = "linux")]
    {
        assert_eq!(info.os_name, "linux");
        assert_eq!(info.flavor, OsPathFlavor::Linux);
    }
    #[cfg(target_os = "macos")]
    {
        assert_eq!(info.os_name, "macos");
        assert_eq!(info.flavor, OsPathFlavor::MacOs);
        assert!(!info.is_wsl2);
    }
    #[cfg(target_os = "windows")]
    {
        assert_eq!(info.os_name, "windows");
        assert_eq!(info.flavor, OsPathFlavor::Windows);
        assert!(!info.is_wsl2);
    }
}

#[test]
fn generate_random_bytes_and_nonce_hex_contract() -> TestResult {
    let empty = generate_random_bytes::<0>()?;
    assert!(empty.is_empty());

    let b1 = generate_random_bytes::<32>()?;
    let b2 = generate_random_bytes::<32>()?;
    assert_ne!(b1, b2);

    let n1 = generate_nonce_hex()?;
    let n2 = generate_nonce_hex()?;
    assert_eq!(n1.len(), 32);
    assert_eq!(n2.len(), 32);
    assert!(is_valid_nonce_hex(&n1));
    assert!(is_valid_nonce_hex(&n2));
    assert_ne!(n1, n2);
    Ok(())
}

#[test]
fn kill_process_group_id_ignores_zero_one_and_overflow() {
    let overflow_pgid = (i32::MAX as u32).wrapping_add(1);
    kill_process_group_id(0);
    kill_process_group_id(1);
    kill_process_group_id(overflow_pgid);
    kill_process_group_id(u32::MAX);
}

#[cfg(unix)]
#[test]
fn spawn_and_terminate_process_group_kills_child_and_grandchild() -> TestResult {
    use std::io::{BufRead, BufReader, Read};
    use std::path::PathBuf;
    use std::process::{Command, Stdio};
    use std::sync::mpsc;
    use std::time::Duration;

    let sh = resolve_trusted_system_binary("sh").unwrap_or_else(|| PathBuf::from("/bin/sh"));
    let mut cmd = Command::new(sh);
    cmd.args(["-c", "echo ready; sleep 30 & wait"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());

    let mut child = malo_os::spawn_process_group_command(&mut cmd)?;
    let child_pid = child.id();
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| std::io::Error::other("stdout pipe manquant"))?;

    let (ready_tx, ready_rx) = mpsc::sync_channel(1);
    let (eof_tx, eof_rx) = mpsc::sync_channel(1);
    let reader = std::thread::spawn(move || {
        let mut buf_reader = BufReader::new(stdout);
        let mut first_line = String::new();
        let read_first = buf_reader.read_line(&mut first_line);
        let _ = ready_tx.send(read_first.map(|_| first_line));
        let mut rest = Vec::new();
        let read_rest = buf_reader.read_to_end(&mut rest);
        let _ = eof_tx.send(read_rest.map(|_| rest));
    });

    let ready_res = ready_rx.recv_timeout(Duration::from_secs(3));
    if !matches!(&ready_res, Ok(Ok(line)) if line.trim() == "ready") {
        malo_os::terminate_process_group(&mut child);
        return Err(format!("signal ready inattendu : {ready_res:?}").into());
    }

    #[cfg(target_os = "linux")]
    {
        let stat_res = std::fs::read_to_string(format!("/proc/{child_pid}/stat"));
        let pgrp = stat_res
            .ok()
            .as_deref()
            .and_then(|stat| stat.rfind(')').and_then(|idx| stat.get(idx + 1..)))
            .and_then(|after| after.split_whitespace().nth(2))
            .and_then(|s| s.parse::<u32>().ok());
        if pgrp != Some(child_pid) {
            malo_os::terminate_process_group(&mut child);
            return Err(format!("pgrp attendu {child_pid}, obtenu {pgrp:?}").into());
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = child_pid;

    malo_os::terminate_process_group(&mut child);

    let eof_res = eof_rx
        .recv_timeout(Duration::from_secs(3))
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "stdout non fermé"))??;
    assert!(eof_res.is_empty());
    let _ = reader.join();
    assert!(matches!(child.try_wait(), Ok(Some(_))));
    Ok(())
}

#[cfg(unix)]
#[test]
fn authoritative_user_home_is_secure_and_outside_tmp_when_present() -> TestResult {
    if let Some(home) = malo_os::authoritative_user_home() {
        assert!(home.is_absolute());
        assert!(!std::fs::symlink_metadata(&home)?.file_type().is_symlink());
        malo_os::fs_safe::validate_secure_dir(&home)?;
        for forbidden in [
            "/tmp",
            "/var/tmp",
            "/dev/shm",
            "/private/tmp",
            "/private/var/tmp",
        ] {
            let fpath = Path::new(forbidden);
            assert!(
                !home.starts_with(fpath),
                "authoritative_user_home ne doit jamais pointer sous {forbidden} : {}",
                home.display()
            );
        }
    }
    Ok(())
}

#[test]
fn trusted_system_binary_resolution_rejects_unsafe_names_and_lists_dirs() {
    for bad in ["", "../ssh", "a/b", "-rf", ".ssh", "ssh;id", "ssh\0"] {
        assert!(trusted_system_binary_candidates(bad).is_empty());
    }
    assert_eq!(
        resolve_trusted_system_binary("malo-nonexistent-bin-shard054"),
        None
    );

    let display = trusted_system_binary_dirs_display();
    assert!(!display.is_empty());
    #[cfg(target_os = "linux")]
    {
        assert!(display.contains("/usr/bin"));
        assert!(display.contains("/bin"));
        assert!(display.contains("/usr/local/bin"));
        let sh_candidates = trusted_system_binary_candidates("sh");
        assert_eq!(
            sh_candidates,
            vec![
                std::path::PathBuf::from("/usr/bin/sh"),
                std::path::PathBuf::from("/bin/sh"),
                std::path::PathBuf::from("/usr/local/bin/sh"),
            ]
        );
        if let Some(resolved) = resolve_trusted_system_binary("sh") {
            assert!(sh_candidates.contains(&resolved));
            assert!(resolved.is_file());
        }
    }

    let ps = windows_powershell_path();
    let ps_s = ps.to_string_lossy();
    assert!(ps_s.contains("System32"));
    assert!(ps_s.contains("WindowsPowerShell"));
    assert!(ps_s.ends_with("powershell.exe"));
}

#[test]
fn resolve_level3_system_paths_and_app_paths_contract() -> TestResult {
    match resolve_app_paths(true, SecurityLevel::SystemShield) {
        Err(MaloError::Config(msg)) => {
            assert!(msg.contains("portable"));
            assert!(msg.contains("Niveau 3"));
        }
        other => return Err(format!("erreur Config attendue, obtenu {other:?}").into()),
    }

    let sys = resolve_level3_system_paths()?;
    let via_app = resolve_app_paths(false, SecurityLevel::SystemShield)?;
    assert_eq!(via_app, sys);
    assert!(!sys.portable);

    #[cfg(target_os = "linux")]
    {
        assert_eq!(sys.config_dir, Path::new("/etc/malo"));
        assert_eq!(sys.state_dir, Path::new("/var/lib/malo"));
        assert_eq!(sys.runtime_dir, Path::new("/run/malo"));
        assert_eq!(sys.config_file, Path::new("/etc/malo/malo.toml"));
        assert_eq!(sys.audit_file, Path::new("/var/lib/malo/audit.jsonl"));
        assert_eq!(sys.audit_state_file, Path::new("/var/lib/malo/audit.state"));
        assert_eq!(sys.audit_anchor_file, Path::new("/var/lib/malo/audit.head"));
        assert_eq!(sys.vault_file, Path::new("/var/lib/malo/vault.enc.json"));
        assert_eq!(sys.vault_key_file, Path::new("/var/lib/malo/vault.key"));
        assert_eq!(sys.socket_file, Path::new("/run/malo/malo.sock"));
    }
    #[cfg(target_os = "macos")]
    {
        let base = Path::new("/Library/Application Support/Malo");
        assert_eq!(sys.config_dir, base);
        assert_eq!(sys.state_dir, base);
        assert_eq!(sys.runtime_dir, Path::new("/private/var/run/malo"));
        assert_eq!(
            sys.socket_file,
            Path::new("/private/var/run/malo/malo.sock")
        );
    }
    #[cfg(target_os = "windows")]
    {
        assert_eq!(sys.socket_file, std::path::PathBuf::new());
        assert_eq!(sys.config_dir, sys.state_dir);
        assert_eq!(sys.config_dir, sys.runtime_dir);
        assert_eq!(
            sys.config_file.file_name().and_then(|s| s.to_str()),
            Some("malo.toml")
        );
        assert_eq!(
            sys.audit_file.file_name().and_then(|s| s.to_str()),
            Some("audit.jsonl")
        );
        assert_eq!(
            sys.audit_state_file.file_name().and_then(|s| s.to_str()),
            Some("audit.state")
        );
        assert_eq!(
            sys.audit_anchor_file.file_name().and_then(|s| s.to_str()),
            Some("audit.head")
        );
        assert_eq!(
            sys.vault_file.file_name().and_then(|s| s.to_str()),
            Some("vault.enc.json")
        );
        assert_eq!(
            sys.vault_key_file.file_name().and_then(|s| s.to_str()),
            Some("vault.key")
        );
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn resolve_standard_os_paths_rejects_missing_home_and_tmp_xdg_via_cli() -> TestResult {
    use std::process::Command;

    use crate::common::{malo_bin, stderr_str};

    let cases: &[(&str, Option<&str>, &[(&str, &str)], &str)] = &[
        ("missing-home", None, &[], "variable HOME absente"),
        (
            "relative-home",
            Some("relative/home"),
            &[],
            "variable XDG relative refusée",
        ),
        (
            "xdg-config-tmp",
            Some("/nonexistent/malo-shard054-home"),
            &[("XDG_CONFIG_HOME", "/tmp/malo-shard054")],
            "repli vers /tmp refusé",
        ),
        (
            "xdg-state-var-tmp",
            Some("/nonexistent/malo-shard054-home"),
            &[("XDG_STATE_HOME", "/var/tmp/malo-shard054")],
            "repli vers /var/tmp refusé",
        ),
        (
            "xdg-runtime-dev-shm",
            Some("/nonexistent/malo-shard054-home"),
            &[("XDG_RUNTIME_DIR", "/dev/shm/malo-shard054")],
            "repli vers /dev/shm refusé",
        ),
        (
            "xdg-config-relative",
            Some("/nonexistent/malo-shard054-home"),
            &[("XDG_CONFIG_HOME", "relative/dir")],
            "variable XDG relative refusée",
        ),
    ];

    for (label, home, extra_envs, expected_err) in cases {
        let mut cmd = Command::new(malo_bin());
        cmd.arg("doctor")
            .env_remove("XDG_CONFIG_HOME")
            .env_remove("XDG_STATE_HOME")
            .env_remove("XDG_RUNTIME_DIR");
        match home {
            Some(val) => {
                cmd.env("HOME", val);
            }
            None => {
                cmd.env_remove("HOME");
            }
        }
        for (k, v) in *extra_envs {
            cmd.env(k, v);
        }
        let out = cmd.output()?;
        let err = stderr_str(&out);
        assert_eq!(
            out.status.code(),
            Some(2),
            "cas {label} attendu rc=2, stderr={err}"
        );
        assert!(
            err.contains(expected_err),
            "cas {label} attendu '{expected_err}' dans stderr='{err}'"
        );
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn ipc_peer_creds_returns_current_uid_on_socketpair() -> TestResult {
    use std::os::unix::net::UnixStream;

    let (a, _b) = UnixStream::pair()?;
    let creds = malo_os::ipc_peer_creds(&a)?;
    assert_eq!(creds.uid, malo_os::current_euid());
    #[cfg(target_os = "linux")]
    assert_eq!(creds.pid, Some(std::process::id()));
    Ok(())
}

#[test]
fn read_process_info_probe_fanotify_and_killswitch_shapes() {
    let info = read_process_info(std::process::id());
    assert_eq!(info.pid, std::process::id());
    #[cfg(target_os = "linux")]
    {
        assert!(!info.name.is_empty());
        assert!(info.uid.is_some());
        assert!(info.gid.is_some());
    }

    let fan = probe_fanotify_support();
    assert!(!fan.detail.is_empty());
    #[cfg(not(target_os = "linux"))]
    {
        assert!(!fan.supported);
        assert_eq!(fan.access_permissions_enabled, None);
    }

    match check_killswitch_level3() {
        KillswitchStatus::Inactive
        | KillswitchStatus::Active { .. }
        | KillswitchStatus::Restricted { .. }
        | KillswitchStatus::TamperedOrInvalid { .. } => {}
    }

    #[cfg(not(target_os = "linux"))]
    {
        let has_gui = current_platform_info().has_gui_session;
        let res = malo_os::check_gui_runtime_prereqs();
        assert_eq!(res.is_ok(), has_gui);
    }
}
