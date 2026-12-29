#[cfg(windows)]
mod windows_shard_062_hardening {
    use std::io::{Read, Write};
    use std::path::Path;
    use std::sync::mpsc;
    use std::time::Duration;

    use malo_core::error::MaloError;
    use malo_os::windows::{
        WindowsNamedPipeServer, build_icacls_preview, connect_named_pipe_client,
        current_user_sid_string, named_pipe_path_for_sid,
    };

    use crate::common::TestResult;

    /// HARDENING-ID: shard_062-H01 | RISK: Timeout | TARGET: crates/malo-os/src/windows.rs:796 flush_pipe_handle
    #[test]
    fn windows_named_pipe_flush_must_respect_deadline() -> TestResult {
        let pipe_name = format!(
            "{}-sh62-h01-{}",
            named_pipe_path_for_sid(&current_user_sid_string()?)?,
            std::process::id()
        );
        let server = WindowsNamedPipeServer::bind(&pipe_name)?;
        let (done_tx, done_rx) = mpsc::channel::<()>();
        let (release_tx, release_rx) = mpsc::channel::<()>();

        let client_pipe = pipe_name.clone();
        let client_thread = std::thread::spawn(move || -> std::io::Result<()> {
            let mut client = connect_named_pipe_client(&client_pipe)
                .map_err(|e| std::io::Error::other(e.to_string()))?;
            client.write_all(b"hi")?;
            client.flush()?;
            // Intentionally never read the server's reply until released, so FlushFileBuffers stalls.
            let _ = release_rx.recv_timeout(Duration::from_secs(12));
            drop(client);
            Ok(())
        });

        // Watchdog runs off the main thread because WindowsNamedPipeServer owns a !Send HANDLE.
        // 5s Named Pipe deadline + 2s grace margin.
        let watchdog_thread = std::thread::spawn(move || -> bool {
            let timed_out = matches!(
                done_rx.recv_timeout(Duration::from_secs(7)),
                Err(mpsc::RecvTimeoutError::Timeout)
            );
            let _ = release_tx.send(());
            timed_out
        });

        let mut flush_res: Option<std::io::Result<()>> = None;
        let accept_res = server.accept_one(|conn, _pid| {
            let mut req = [0_u8; 2];
            conn.read_exact(&mut req)
                .map_err(|e| MaloError::io("read hi", e))?;
            conn.write_all(b"pong")
                .map_err(|e| MaloError::io("write pong", e))?;
            let res = conn.flush();
            let _ = done_tx.send(());
            flush_res = Some(res);
            Ok(())
        });
        drop(done_tx);

        let timed_out = watchdog_thread
            .join()
            .map_err(|_| "watchdog thread panicked")?;
        let client_res = client_thread.join().map_err(|_| "client thread panicked")?;
        if timed_out {
            return Err(
                "flush() blocked beyond the 5s Named Pipe deadline (FlushFileBuffers ignores deadline)"
                    .into(),
            );
        }
        client_res?;
        accept_res?;
        match flush_res {
            Some(Ok(())) => Ok(()),
            Some(Err(err)) if err.kind() == std::io::ErrorKind::TimedOut => Ok(()),
            Some(Err(err)) => Err(Box::new(err)),
            None => Err("server handler did not reach flush()".into()),
        }
    }

    /// HARDENING-ID: shard_062-H02 | RISK: Injection | TARGET: crates/malo-os/src/windows.rs:852 WindowsNamedPipeServer::bind
    #[test]
    fn windows_named_pipe_rejects_embedded_nul_traversal_and_control_chars() -> TestResult {
        let sid = current_user_sid_string()?;
        let pid = std::process::id();
        let cases = [
            ("embedded_nul", format!("\\\\.\\pipe\\malo-{sid}-h02nul-{pid}\0ignored")),
            (
                "dotdot_traversal",
                format!(r"\\.\pipe\malo-{sid}-h02a-{pid}\..\malo-{sid}-h02esc-{pid}"),
            ),
            ("empty_suffix", r"\\.\pipe\malo-".to_owned()),
            (
                "ansi_control",
                format!("\\\\.\\pipe\\malo-{sid}-h02ctrl-{pid}\u{001B}[31m"),
            ),
        ];

        let mut failures = Vec::new();
        for (label, name) in &cases {
            match WindowsNamedPipeServer::bind(name) {
                Ok(server) => {
                    drop(server);
                    failures.push(format!("bind accepted {label}: {name:?}"));
                }
                Err(MaloError::Ipc(msg)) => {
                    if msg.contains('\u{001B}') || msg.contains('\0') {
                        failures.push(format!("bind Ipc error leaked control chars for {label}"));
                    }
                }
                Err(other) => {
                    failures.push(format!("bind did not return MaloError::Ipc for {label}: {other}"));
                }
            }

            match connect_named_pipe_client(name) {
                Ok(client) => {
                    drop(client);
                    failures.push(format!("connect accepted {label}: {name:?}"));
                }
                Err(MaloError::Ipc(msg)) => {
                    if msg.contains('\u{001B}') || msg.contains('\0') {
                        failures.push(format!("connect Ipc error leaked control chars for {label}"));
                    }
                }
                Err(other) => {
                    failures.push(format!(
                        "connect did not return MaloError::Ipc for {label}: {other}"
                    ));
                }
            }
        }

        if !failures.is_empty() {
            return Err(failures.join("; ").into());
        }
        Ok(())
    }

    /// HARDENING-ID: shard_062-H03 | RISK: Injection | TARGET: crates/malo-os/src/windows.rs:1121 build_icacls_preview
    #[test]
    fn windows_build_icacls_preview_trailing_backslash_must_not_escape_quote() -> TestResult {
        for dir in ["C:\\ProgramData\\Malo\\", "C:\\ProgramData\\Malo\\\\\\"] {
            match build_icacls_preview(Path::new(dir)) {
                Err(MaloError::InvalidPath { .. }) => {}
                Ok(cmds) => {
                    for cmd in &cmds {
                        assert!(
                            !cmd.contains("\\\""),
                            "trailing backslash in {dir:?} escapes closing quote in CommandLineToArgvW: {cmd}"
                        );
                    }
                }
                Err(other) => return Err(Box::new(other)),
            }
        }
        Ok(())
    }

    /// HARDENING-ID: shard_062-H04 | RISK: Injection | TARGET: crates/malo-os/src/windows.rs:1124 build_icacls_preview
    #[test]
    fn windows_build_icacls_preview_rejects_ntfs_wildcards_and_redirects() {
        for bad in [
            r"C:\ProgramData\Malo\*",
            r"C:\ProgramData\Malo\?",
            r"C:\ProgramData\Malo\<dir>",
            r"C:\ProgramData\Malo\a>b",
        ] {
            let res = build_icacls_preview(Path::new(bad));
            assert!(
                matches!(res, Err(MaloError::InvalidPath { .. })),
                "build_icacls_preview accepted NTFS-illegal wildcard/redirect {bad:?}: {res:?}"
            );
        }
    }
}
