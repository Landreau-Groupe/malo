#[cfg(windows)]
mod windows_shard_062 {
    use std::io::{Read, Write};
    use std::path::Path;
    use std::sync::mpsc;
    use std::time::Duration;

    use malo_core::error::MaloError;
    use malo_os::KillswitchStatus;
    use malo_os::windows::{
        WindowsNamedPipeServer, build_icacls_preview, check_killswitch_level3,
        connect_named_pipe_client, current_user_sid_string, named_pipe_path_for_sid,
    };

    use crate::common::TestResult;

    #[test]
    fn windows_named_pipe_rejects_invalid_prefixes() {
        for bad in [
            "",
            r"\\.\pipe\other",
            r"C:\pipe\malo-test",
            "/tmp/malo.sock",
        ] {
            let bind_err = WindowsNamedPipeServer::bind(bad);
            assert!(
                matches!(bind_err, Err(MaloError::Ipc(ref msg)) if msg == "nom de Named Pipe Malo invalide"),
                "unexpected bind result for {bad:?}: {bind_err:?}"
            );
            let conn_err = connect_named_pipe_client(bad);
            assert!(
                matches!(conn_err, Err(MaloError::Ipc(ref msg)) if msg == "nom de Named Pipe Malo invalide"),
                "unexpected connect result for {bad:?}: {conn_err:?}"
            );
        }
    }

    #[test]
    fn windows_named_pipe_exclusive_bind_roundtrip_and_sequential_reuse() -> TestResult {
        let pipe_name = format!(
            "{}-sl62-rt-{}",
            named_pipe_path_for_sid(&current_user_sid_string()?)?,
            std::process::id()
        );
        let server = WindowsNamedPipeServer::bind(&pipe_name)?;
        assert_eq!(server.pipe_name(), pipe_name);

        // FILE_FLAG_FIRST_PIPE_INSTANCE must reject a second live server on the same name.
        let dup = WindowsNamedPipeServer::bind(&pipe_name);
        assert!(
            matches!(dup, Err(MaloError::Io { .. })),
            "expected Io error on duplicate bind, got: {dup:?}"
        );

        let expected_pid = std::process::id();
        for seq in 0..2_u8 {
            let client_pipe = pipe_name.clone();
            let req = [b'p', b'i', b'n', b'0' + seq];
            let rep = [b'p', b'o', b'n', b'0' + seq];
            let client_thread = std::thread::spawn(move || -> std::io::Result<[u8; 4]> {
                let mut client = connect_named_pipe_client(&client_pipe)
                    .map_err(|e| std::io::Error::other(e.to_string()))?;
                client.write_all(&req)?;
                client.flush()?;
                let mut buf = [0_u8; 4];
                client.read_exact(&mut buf)?;
                Ok(buf)
            });

            server.accept_one(|conn, client_pid| {
                assert_eq!(client_pid, expected_pid);
                let mut got = [0_u8; 4];
                conn.read_exact(&mut got)
                    .map_err(|e| MaloError::io("read pipe", e))?;
                assert_eq!(got, req);
                conn.write_all(&rep)
                    .map_err(|e| MaloError::io("write pipe", e))?;
                conn.flush().map_err(|e| MaloError::io("flush pipe", e))?;
                Ok(())
            })?;

            let reply = client_thread
                .join()
                .map_err(|_| "client thread panicked")??;
            assert_eq!(reply, rep);
        }
        Ok(())
    }

    #[test]
    fn windows_named_pipe_handles_zero_byte_write_and_eof() -> TestResult {
        let pipe_name = format!(
            "{}-sl62-eof-{}",
            named_pipe_path_for_sid(&current_user_sid_string()?)?,
            std::process::id()
        );
        let server = WindowsNamedPipeServer::bind(&pipe_name)?;
        let (ack_tx, ack_rx) = mpsc::channel::<()>();
        let client_pipe = pipe_name.clone();

        let client_thread = std::thread::spawn(move || -> std::io::Result<()> {
            let mut client = connect_named_pipe_client(&client_pipe)
                .map_err(|e| std::io::Error::other(e.to_string()))?;
            let zero = client.write(&[])?;
            assert_eq!(zero, 0);
            client.write_all(b"x")?;
            client.flush()?;
            ack_rx
                .recv_timeout(Duration::from_secs(5))
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::TimedOut, e.to_string()))?;
            drop(client);
            Ok(())
        });

        server.accept_one(|conn, _pid| {
            let mut one = [0_u8; 1];
            conn.read_exact(&mut one)
                .map_err(|e| MaloError::io("read marker", e))?;
            assert_eq!(&one, b"x");
            ack_tx
                .send(())
                .map_err(|e| MaloError::Ipc(format!("ack send failed: {e}")))?;
            let mut eof_buf = [0_u8; 16];
            let n = conn
                .read(&mut eof_buf)
                .map_err(|e| MaloError::io("read eof", e))?;
            assert_eq!(n, 0);
            Ok(())
        })?;

        client_thread
            .join()
            .map_err(|_| "client thread panicked")??;
        Ok(())
    }

    #[test]
    fn windows_build_icacls_preview_exact_commands_and_rejected_chars() -> TestResult {
        let cmds = build_icacls_preview(Path::new(r"C:\ProgramData\Malo"))?;
        assert_eq!(
            cmds,
            vec![
                r#"icacls "C:\ProgramData\Malo" /save "malo-acl-backup.txt" /t"#.to_owned(),
                r#"icacls "C:\ProgramData\Malo" /inheritance:r"#.to_owned(),
                r#"icacls "C:\ProgramData\Malo" /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F""#
                    .to_owned(),
            ]
        );

        let with_space = build_icacls_preview(Path::new(r"C:\Program Files\Malo"))?;
        assert_eq!(with_space.len(), 3);
        assert!(with_space[0].contains(r#""C:\Program Files\Malo""#));

        let invalid_inputs = [
            "",
            r"C:\Malo\café",
            "C:\\Malo\nline",
            "C:\\Malo\tdir",
            "C:\\Malo\"x",
            r"C:\Malo\%TEMP%",
            r"C:\Malo\!VAR!",
            r"C:\Malo\a&b",
            r"C:\Malo\a|b",
            r"C:\Malo\$var",
            r"C:\Malo\`id`",
            r"C:\Malo\a;b",
        ];
        for bad in invalid_inputs {
            let res = build_icacls_preview(Path::new(bad));
            assert!(
                matches!(
                    res,
                    Err(MaloError::InvalidPath { ref path, ref reason })
                        if path == "<chemin Windows non sûr>"
                            && reason == "caractère interdit pour la génération icacls"
                ),
                "expected InvalidPath for {bad:?}, got: {res:?}"
            );
        }
        Ok(())
    }

    #[test]
    fn windows_check_killswitch_level3_returns_valid_variant() -> TestResult {
        match check_killswitch_level3() {
            KillswitchStatus::Inactive => Ok(()),
            KillswitchStatus::Active { path }
            | KillswitchStatus::TamperedOrInvalid { path, .. } => {
                let norm = path.replace('/', "\\");
                assert!(
                    norm.ends_with(r"Malo\disable"),
                    "unexpected kill-switch path: {path}"
                );
                Ok(())
            }
            KillswitchStatus::Restricted { .. } => Err(
                "windows check_killswitch_level3 currently returns Inactive, Active, or TamperedOrInvalid"
                    .into(),
            ),
        }
    }
}
