#[cfg(unix)]
mod unix_hardening {
    use std::io::Write;
    use std::net::Shutdown;
    use std::os::unix::net::UnixStream;
    use std::sync::mpsc;
    use std::time::{Duration, Instant};

    use crate::common::TestResult;
    use malo_core::ipc_proto::{IPC_PROTOCOL_VERSION, IpcMessage};
    use malo_ipc::{CONTROL_TIMEOUT_SECS, LocalIpcServer};

    /// HARDENING-ID: shard_047-H01 | RISK: Timeout | TARGET: crates/malo-ipc/src/lib.rs:257 read_exact_deadline
    #[test]
    fn slowloris_frame_header_near_deadline_must_respect_global_timeout() -> TestResult {
        let dir = tempfile::tempdir()?;
        let sock = dir.path().join("slow.sock");
        let server = LocalIpcServer::bind(&sock)?;

        let (ready_tx, ready_rx) = mpsc::channel();
        let (done_tx, done_rx) = mpsc::channel();
        let handle = std::thread::spawn(move || {
            let _ = ready_tx.send(());
            let start = Instant::now();
            let res = server.serve_one(|_| IpcMessage::Ack {
                version: IPC_PROTOCOL_VERSION,
                ok: true,
                message: String::new(),
            });
            let _ = done_tx.send((res.is_err(), start.elapsed()));
        });

        ready_rx.recv_timeout(Duration::from_secs(2))?;
        let mut client = UnixStream::connect(&sock)?;
        client.set_write_timeout(Some(Duration::from_secs(2)))?;

        // Deliver the 4-byte length prefix 3.0s into the 5.0s deadline, then stall before the payload.
        // Because `read_exact_deadline` resets `first_read = true` on the payload read, it skips
        // re-arming `SO_RCVTIMEO` to the remaining 2.0s and blocks for ~8.0s instead of ~5.0s.
        std::thread::sleep(Duration::from_millis(3_000));
        let send_res = client
            .write_all(&32_u32.to_be_bytes())
            .and_then(|()| client.flush());
        let outcome = done_rx.recv_timeout(Duration::from_secs(10));
        let _ = client.shutdown(Shutdown::Both);
        drop(client);
        let _ = handle.join();

        send_res?;
        let (returned_err, elapsed) = outcome?;
        assert!(
            returned_err,
            "serve_one must fail on incomplete slowloris frame"
        );
        let max_allowed = Duration::from_secs(CONTROL_TIMEOUT_SECS) + Duration::from_millis(1_000);
        assert!(
            elapsed <= max_allowed,
            "global read deadline ({CONTROL_TIMEOUT_SECS}s) exceeded: serve_one blocked for {elapsed:?}"
        );
        Ok(())
    }
}
