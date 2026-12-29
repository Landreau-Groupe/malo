#[cfg(unix)]
mod unix_hardening {
    use std::io::{Read, Write};
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixListener;
    use std::process::{Child, Command, Stdio};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread::JoinHandle;
    use std::time::{Duration, Instant};

    use crate::common::{TestResult, malo_bin, path_str};

    struct ChildGuard(Option<Child>);

    impl ChildGuard {
        fn try_wait(&mut self) -> std::io::Result<Option<std::process::ExitStatus>> {
            match self.0.as_mut() {
                Some(child) => child.try_wait(),
                None => Ok(None),
            }
        }

        fn kill_and_wait(&mut self) {
            if let Some(mut child) = self.0.take() {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }

    impl Drop for ChildGuard {
        fn drop(&mut self) {
            self.kill_and_wait();
        }
    }

    struct ServerGuard {
        stop: Arc<AtomicBool>,
        handle: Option<JoinHandle<()>>,
    }

    impl ServerGuard {
        fn stop_and_join(&mut self) {
            self.stop.store(true, Ordering::Release);
            if let Some(handle) = self.handle.take() {
                let _ = handle.join();
            }
        }
    }

    impl Drop for ServerGuard {
        fn drop(&mut self) {
            self.stop_and_join();
        }
    }

    /// HARDENING-ID: shard_012-H03 | RISK: Timeout | TARGET: crates/malo-cli/src/commands/ssh_askpass.rs:446 fetch_password_from_local_ipc
    #[test]
    fn askpass_unix_client_enforces_total_deadline_on_slow_drip_server() -> TestResult {
        let tmp = tempfile::tempdir()?;
        let priv_dir = tmp.path().join("ap");
        std::fs::create_dir(&priv_dir)?;
        std::fs::set_permissions(&priv_dir, std::fs::Permissions::from_mode(0o700))?;
        let sock_path = priv_dir.join("ap.sock");
        let listener = UnixListener::bind(&sock_path)?;
        std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(0o600))?;
        listener.set_nonblocking(true)?;

        let stop = Arc::new(AtomicBool::new(false));
        let accepted = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let accepted_bg = Arc::clone(&accepted);
        let handle = std::thread::spawn(move || {
            let accept_deadline = Instant::now() + Duration::from_secs(5);
            while !stop_bg.load(Ordering::Acquire) && Instant::now() < accept_deadline {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                        let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
                        accepted_bg.store(true, Ordering::Release);
                        let mut tok = [0_u8; 32];
                        if stream.read_exact(&mut tok).is_err() {
                            return;
                        }
                        // Drip 1 byte every 1.0s (< 2s SO_RCVTIMEO) for 7 iterations (~7s total).
                        for _ in 0..7 {
                            if stop_bg.load(Ordering::Acquire) {
                                return;
                            }
                            if stream.write_all(b"x").is_err() || stream.flush().is_err() {
                                return;
                            }
                            for _ in 0..20 {
                                if stop_bg.load(Ordering::Acquire) {
                                    return;
                                }
                                std::thread::sleep(Duration::from_millis(50));
                            }
                        }
                        return;
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => return,
                }
            }
        });
        let mut server = ServerGuard {
            stop,
            handle: Some(handle),
        };

        let child = Command::new(malo_bin())
            .env_remove("MALO_ASKPASS_SOCK")
            .env_remove("MALO_ASKPASS_TOKEN")
            .env("MALO_ASKPASS_SOCK", path_str(&sock_path)?)
            .env("MALO_ASKPASS_TOKEN", "0123456789abcdef0123456789abcdef")
            .args([
                "__internal-ssh-askpass",
                "deploy@dev.example.invalid's password:",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let mut child_guard = ChildGuard(Some(child));

        let wait_accept = Instant::now() + Duration::from_secs(5);
        while !accepted.load(Ordering::Acquire) && Instant::now() < wait_accept {
            if let Some(status) = child_guard.try_wait()? {
                server.stop_and_join();
                return Err(
                    format!("malo __internal-ssh-askpass exited before connecting: {status}")
                        .into(),
                );
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(
            accepted.load(Ordering::Acquire),
            "client never connected to mock Unix askpass socket"
        );

        let drip_start = Instant::now();
        let max_wait = Duration::from_millis(6_200);
        while drip_start.elapsed() < max_wait {
            if let Some(status) = child_guard.try_wait()? {
                server.stop_and_join();
                assert_eq!(status.code(), Some(1));
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(25));
        }

        let elapsed = drip_start.elapsed();
        child_guard.kill_and_wait();
        server.stop_and_join();
        Err(format!(
            "fetch_password_from_local_ipc remained blocked for {elapsed:?} under 1-byte/s slow-drip server (per-read SO_RCVTIMEO resets without a total deadline)"
        )
        .into())
    }
}
