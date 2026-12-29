use std::process::{Command, Output, Stdio};

use crate::common::{TestResult, malo_bin, stderr_str, stdout_str};

fn run_askpass(prompt_args: &[&str], envs: &[(&str, &str)]) -> std::io::Result<Output> {
    let mut cmd = Command::new(malo_bin());
    cmd.env_remove("MALO_ASKPASS_SOCK")
        .env_remove("MALO_ASKPASS_TOKEN")
        .arg("__internal-ssh-askpass")
        .args(prompt_args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in envs {
        cmd.env(k, v);
    }
    cmd.output()
}

fn valid_dummy_token() -> &'static str {
    "0123456789abcdef0123456789abcdef"
}

#[test]
fn internal_ssh_askpass_is_hidden_from_root_help() -> TestResult {
    let out = Command::new(malo_bin())
        .arg("--help")
        .stdin(Stdio::null())
        .output()?;
    assert_eq!(out.status.code(), Some(0));
    assert!(!stdout_str(&out).contains("__internal-ssh-askpass"));
    Ok(())
}

#[test]
fn askpass_rejects_hostkey_prompts_even_with_ipc_env_set() -> TestResult {
    let cases: &[&[&str]] = &[
        &["Are you sure you want to continue connecting (yes/no/[fingerprint])?"],
        &["continue connecting password?"],
        &["Server fingerprint SHA256:abc password:"],
        &["Confirm", "(yes/no)", "password:"],
    ];
    let dummy_envs = [
        ("MALO_ASKPASS_SOCK", "/nonexistent/ap.sock"),
        ("MALO_ASKPASS_TOKEN", valid_dummy_token()),
    ];
    for args in cases {
        let out = run_askpass(args, &dummy_envs)?;
        assert_eq!(out.status.code(), Some(1), "args={args:?}");
        assert!(stdout_str(&out).is_empty(), "args={args:?}");
        let err = stderr_str(&out);
        assert!(
            err.contains("vérification d'empreinte hôte refusée"),
            "args={args:?}, stderr={err}"
        );
    }
    Ok(())
}

#[test]
fn askpass_rejects_passphrase_prompts_even_with_password_substring() -> TestResult {
    let cases: &[&[&str]] = &[
        &["Enter passphrase for key '/home/u/.ssh/id_ed25519':"],
        &["Enter PASSPHRASE and password:"],
    ];
    let dummy_envs = [
        ("MALO_ASKPASS_SOCK", "/nonexistent/ap.sock"),
        ("MALO_ASKPASS_TOKEN", valid_dummy_token()),
    ];
    for args in cases {
        let out = run_askpass(args, &dummy_envs)?;
        assert_eq!(out.status.code(), Some(1), "args={args:?}");
        assert!(stdout_str(&out).is_empty(), "args={args:?}");
        let err = stderr_str(&out);
        assert!(
            err.contains("passphrase de clé privée refusée"),
            "args={args:?}, stderr={err}"
        );
    }
    Ok(())
}

#[test]
fn askpass_rejects_empty_and_unrecognized_prompts_fail_closed() -> TestResult {
    let cases: &[&[&str]] = &[
        &[],
        &["Username for host:"],
        &["Saisissez le code PIN :"],
        &["\u{200b}"],
        &["café résumé"],
        &["--not-a-valid-prompt"],
    ];
    for args in cases {
        let out = run_askpass(args, &[])?;
        assert_eq!(out.status.code(), Some(1), "args={args:?}");
        assert!(stdout_str(&out).is_empty(), "args={args:?}");
        let err = stderr_str(&out);
        assert!(
            err.contains("invite OpenSSH non reconnue refusée (fail-closed)"),
            "args={args:?}, stderr={err}"
        );
    }
    Ok(())
}

#[test]
fn askpass_rejects_missing_or_invalid_ipc_env_without_echoing_token() -> TestResult {
    let prompt = ["deploy@dev.example.invalid's password:"];

    let no_sock = run_askpass(&prompt, &[])?;
    assert_eq!(no_sock.status.code(), Some(1));
    assert!(stdout_str(&no_sock).is_empty());
    assert!(stderr_str(&no_sock).contains("socket IPC local manquant (fail-closed)"));

    let no_tok = run_askpass(&prompt, &[("MALO_ASKPASS_SOCK", "/nonexistent/ap.sock")])?;
    assert_eq!(no_tok.status.code(), Some(1));
    assert!(stdout_str(&no_tok).is_empty());
    assert!(stderr_str(&no_tok).contains("jeton de session manquant (fail-closed)"));

    let bad_tokens = [
        "",
        "deadbeef",
        "0123456789ABCDEF0123456789ABCDEF",
        "0123456789abcdef0123456789abcdef0",
        "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz",
        "0123456789abcdef0123456789abcdefmarker",
    ];
    for bad in bad_tokens {
        let out = run_askpass(
            &prompt,
            &[
                ("MALO_ASKPASS_SOCK", "/nonexistent/ap.sock"),
                ("MALO_ASKPASS_TOKEN", bad),
            ],
        )?;
        assert_eq!(out.status.code(), Some(1), "token={bad:?}");
        assert!(stdout_str(&out).is_empty(), "token={bad:?}");
        let err = stderr_str(&out);
        assert!(
            err.contains("jeton de session invalide (fail-closed)"),
            "token={bad:?}, stderr={err}"
        );
        if !bad.is_empty() {
            assert!(!err.contains(bad), "stderr echoed invalid token={bad:?}");
        }
    }

    let valid_tok = valid_dummy_token();
    let missing_sock = run_askpass(
        &prompt,
        &[
            ("MALO_ASKPASS_SOCK", "/nonexistent/malo-missing-ap.sock"),
            ("MALO_ASKPASS_TOKEN", valid_tok),
        ],
    )?;
    assert_eq!(missing_sock.status.code(), Some(1));
    assert!(stdout_str(&missing_sock).is_empty());
    let err = stderr_str(&missing_sock);
    assert!(err.contains("impossible de récupérer le mot de passe via IPC local (fail-closed)"));
    assert!(!err.contains(valid_tok));
    Ok(())
}

#[cfg(unix)]
mod unix_ipc {
    use std::io::{Read, Write};
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixListener;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};

    use super::{run_askpass, valid_dummy_token};
    use crate::common::{TestResult, path_str, stderr_str, stdout_str};

    struct MockServer {
        stop: Arc<AtomicBool>,
        handle: Option<std::thread::JoinHandle<Option<[u8; 32]>>>,
    }

    impl MockServer {
        fn spawn_once(sock_path: &std::path::Path, reply: Vec<u8>) -> TestResult<Self> {
            let listener = UnixListener::bind(sock_path)?;
            std::fs::set_permissions(sock_path, std::fs::Permissions::from_mode(0o600))?;
            listener.set_nonblocking(true)?;
            let stop = Arc::new(AtomicBool::new(false));
            let stop_bg = Arc::clone(&stop);
            let handle = std::thread::spawn(move || {
                let deadline = Instant::now() + Duration::from_secs(5);
                while !stop_bg.load(Ordering::Acquire) && Instant::now() < deadline {
                    match listener.accept() {
                        Ok((mut stream, _)) => {
                            let _ = stream.set_nonblocking(false);
                            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                            let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
                            let mut tok = [0_u8; 32];
                            if stream.read_exact(&mut tok).is_err() {
                                return None;
                            }
                            if !reply.is_empty() {
                                let _ = stream.write_all(&reply);
                                let _ = stream.flush();
                            }
                            return Some(tok);
                        }
                        Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                            std::thread::sleep(Duration::from_millis(10));
                        }
                        Err(_) => return None,
                    }
                }
                None
            });
            Ok(Self {
                stop,
                handle: Some(handle),
            })
        }

        fn finish(mut self) -> Option<[u8; 32]> {
            self.stop.store(true, Ordering::Release);
            self.handle.take().and_then(|h| h.join().ok().flatten())
        }
    }

    impl Drop for MockServer {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Release);
            if let Some(h) = self.handle.take() {
                let _ = h.join();
            }
        }
    }

    fn create_private_dir(base: &std::path::Path, name: &str) -> TestResult<std::path::PathBuf> {
        let dir = base.join(name);
        std::fs::create_dir(&dir)?;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
        Ok(dir)
    }

    #[test]
    fn askpass_unix_rejects_relative_root_insecure_dir_symlink_dir_and_regular_file() -> TestResult {
        let tmp = tempfile::tempdir()?;
        let prompt = ["deploy@dev.example.invalid's password:"];
        let tok = valid_dummy_token();

        for bad_path in ["ap.sock", "/"] {
            let out = run_askpass(
                &prompt,
                &[
                    ("MALO_ASKPASS_SOCK", bad_path),
                    ("MALO_ASKPASS_TOKEN", tok),
                ],
            )?;
            assert_eq!(out.status.code(), Some(1), "sock={bad_path:?}");
            assert!(stdout_str(&out).is_empty());
            assert!(
                stderr_str(&out)
                    .contains("impossible de récupérer le mot de passe via IPC local (fail-closed)")
            );
        }

        let open_dir = tmp.path().join("world_dir");
        std::fs::create_dir(&open_dir)?;
        std::fs::set_permissions(&open_dir, std::fs::Permissions::from_mode(0o777))?;
        let open_sock = open_dir.join("ap.sock");
        let _open_listener = UnixListener::bind(&open_sock)?;
        let out_open = run_askpass(
            &prompt,
            &[
                ("MALO_ASKPASS_SOCK", path_str(&open_sock)?),
                ("MALO_ASKPASS_TOKEN", tok),
            ],
        )?;
        assert_eq!(out_open.status.code(), Some(1));
        assert!(stdout_str(&out_open).is_empty());
        assert!(
            stderr_str(&out_open)
                .contains("impossible de récupérer le mot de passe via IPC local (fail-closed)")
        );

        let priv_dir = create_private_dir(tmp.path(), "priv_real")?;
        let real_sock = priv_dir.join("ap.sock");
        let _real_listener = UnixListener::bind(&real_sock)?;
        std::fs::set_permissions(&real_sock, std::fs::Permissions::from_mode(0o600))?;
        let link_dir = tmp.path().join("priv_link");
        std::os::unix::fs::symlink(&priv_dir, &link_dir)?;
        let link_sock = link_dir.join("ap.sock");
        let out_link = run_askpass(
            &prompt,
            &[
                ("MALO_ASKPASS_SOCK", path_str(&link_sock)?),
                ("MALO_ASKPASS_TOKEN", tok),
            ],
        )?;
        assert_eq!(out_link.status.code(), Some(1));
        assert!(stdout_str(&out_link).is_empty());
        assert!(
            stderr_str(&out_link)
                .contains("impossible de récupérer le mot de passe via IPC local (fail-closed)")
        );

        let reg_file = priv_dir.join("not_a_socket");
        std::fs::write(&reg_file, "x")?;
        let out_reg = run_askpass(
            &prompt,
            &[
                ("MALO_ASKPASS_SOCK", path_str(&reg_file)?),
                ("MALO_ASKPASS_TOKEN", tok),
            ],
        )?;
        assert_eq!(out_reg.status.code(), Some(1));
        assert!(stdout_str(&out_reg).is_empty());
        assert!(
            stderr_str(&out_reg)
                .contains("impossible de récupérer le mot de passe via IPC local (fail-closed)")
        );
        Ok(())
    }

    #[test]
    fn askpass_unix_roundtrip_and_response_bounds() -> TestResult {
        let tmp = tempfile::tempdir()?;
        let priv_dir = create_private_dir(tmp.path(), "ipc")?;
        let token_owned = "ab12cd34".repeat(4);
        let token = token_owned.as_str();

        // 1. Nominal English prompt.
        let synthetic = format!("{}{}", "mock_ssh_", "Pw_2026!");
        let sock1 = priv_dir.join("ap1.sock");
        let srv1 = MockServer::spawn_once(&sock1, synthetic.as_bytes().to_vec())?;
        let out1 = run_askpass(
            &["deploy@dev.example.invalid's password:"],
            &[
                ("MALO_ASKPASS_SOCK", path_str(&sock1)?),
                ("MALO_ASKPASS_TOKEN", token),
            ],
        )?;
        assert_eq!(srv1.finish().as_ref().map(|b| b.as_slice()), Some(token.as_bytes()));
        assert_eq!(out1.status.code(), Some(0));
        assert_eq!(out1.stdout, format!("{synthetic}\n").into_bytes());
        assert!(stderr_str(&out1).is_empty());

        // 2. Nominal French prompt split across multiple argv entries.
        let sock2 = priv_dir.join("ap2.sock");
        let srv2 = MockServer::spawn_once(&sock2, synthetic.as_bytes().to_vec())?;
        let out2 = run_askpass(
            &["Mot", "de", "passe", ":"],
            &[
                ("MALO_ASKPASS_SOCK", path_str(&sock2)?),
                ("MALO_ASKPASS_TOKEN", token),
            ],
        )?;
        assert_eq!(srv2.finish().as_ref().map(|b| b.as_slice()), Some(token.as_bytes()));
        assert_eq!(out2.status.code(), Some(0));
        assert_eq!(out2.stdout, format!("{synthetic}\n").into_bytes());
        assert!(stderr_str(&out2).is_empty());

        // 3. Empty reply is rejected fail-closed.
        let sock3 = priv_dir.join("ap3.sock");
        let srv3 = MockServer::spawn_once(&sock3, Vec::new())?;
        let out3 = run_askpass(
            &["PASSWORD:"],
            &[
                ("MALO_ASKPASS_SOCK", path_str(&sock3)?),
                ("MALO_ASKPASS_TOKEN", token),
            ],
        )?;
        assert_eq!(srv3.finish().as_ref().map(|b| b.as_slice()), Some(token.as_bytes()));
        assert_eq!(out3.status.code(), Some(1));
        assert!(out3.stdout.is_empty());
        assert!(
            stderr_str(&out3)
                .contains("impossible de récupérer le mot de passe via IPC local (fail-closed)")
        );

        // 4. Exact max bound (MAX_SECRET_VALUE_BYTES = 16_384) succeeds.
        let max_bytes = vec![b'b'; malo_core::vault::MAX_SECRET_VALUE_BYTES];
        let sock4 = priv_dir.join("ap4.sock");
        let srv4 = MockServer::spawn_once(&sock4, max_bytes.clone())?;
        let out4 = run_askpass(
            &["MOT DE PASSE :"],
            &[
                ("MALO_ASKPASS_SOCK", path_str(&sock4)?),
                ("MALO_ASKPASS_TOKEN", token),
            ],
        )?;
        assert_eq!(srv4.finish().as_ref().map(|b| b.as_slice()), Some(token.as_bytes()));
        assert_eq!(out4.status.code(), Some(0));
        assert_eq!(out4.stdout.len(), max_bytes.len() + 1);
        assert_eq!(out4.stdout.last(), Some(&b'\n'));
        assert!(stderr_str(&out4).is_empty());

        // 5. Oversized reply (MAX_SECRET_VALUE_BYTES + 1 = 16_385) is rejected fail-closed.
        let too_big = vec![b'a'; malo_core::vault::MAX_SECRET_VALUE_BYTES + 1];
        let sock5 = priv_dir.join("ap5.sock");
        let srv5 = MockServer::spawn_once(&sock5, too_big)?;
        let out5 = run_askpass(
            &["password:"],
            &[
                ("MALO_ASKPASS_SOCK", path_str(&sock5)?),
                ("MALO_ASKPASS_TOKEN", token),
            ],
        )?;
        assert_eq!(srv5.finish().as_ref().map(|b| b.as_slice()), Some(token.as_bytes()));
        assert_eq!(out5.status.code(), Some(1));
        assert!(out5.stdout.is_empty());
        assert!(
            stderr_str(&out5)
                .contains("impossible de récupérer le mot de passe via IPC local (fail-closed)")
        );

        // 6. Non-UTF-8 raw bytes are passed through with trailing LF (no UTF-8 panic).
        let raw_bytes = vec![0xFF, 0xFE, b'z'];
        let sock6 = priv_dir.join("ap6.sock");
        let srv6 = MockServer::spawn_once(&sock6, raw_bytes.clone())?;
        let out6 = run_askpass(
            &["password:"],
            &[
                ("MALO_ASKPASS_SOCK", path_str(&sock6)?),
                ("MALO_ASKPASS_TOKEN", token),
            ],
        )?;
        assert_eq!(srv6.finish().as_ref().map(|b| b.as_slice()), Some(token.as_bytes()));
        assert_eq!(out6.status.code(), Some(0));
        let mut expected = raw_bytes;
        expected.push(b'\n');
        assert_eq!(out6.stdout, expected);
        assert!(stderr_str(&out6).is_empty());
        Ok(())
    }
}
