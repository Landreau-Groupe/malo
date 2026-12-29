use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use malo_core::audit::{
    AuditCategory, AuditDecision, AuditEventInput, AuditRisk, GENESIS_HASH, build_entry,
};
use malo_os::fs_safe::{
    append_audit_entry, append_audit_entry_with_limit, ensure_private_dir, verify_audit_files,
    write_atomic_nofollow,
};

use crate::common::TestResult;

fn ev(detail: &str) -> AuditEventInput<'_> {
    AuditEventInput {
        category: AuditCategory::Guard,
        action: "read",
        decision: AuditDecision::Deny,
        target: "/workspace/sample.txt",
        actor: "pid:42",
        risk: AuditRisk::High,
        detail,
    }
}

/// HARDENING-ID: shard_051-H01 | RISK: Race | TARGET: crates/malo-os/src/fs_safe.rs:1072 verify_audit_files
#[test]
fn h01_verify_audit_files_must_not_read_torn_snapshot_during_concurrent_append() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path().join("race_audit");
    ensure_private_dir(&dir)?;
    let audit_path = dir.join("audit.jsonl");
    let state_path = dir.join("audit.state");
    let anchor_path = dir.join("audit.head");

    let reader_ready = Arc::new(AtomicBool::new(false));
    let writer_done = Arc::new(AtomicBool::new(false));
    let stop_writer = Arc::new(AtomicBool::new(false));

    let w_audit = audit_path.clone();
    let w_state = state_path.clone();
    let w_anchor = anchor_path.clone();
    let w_ready = Arc::clone(&reader_ready);
    let w_done = Arc::clone(&writer_done);
    let w_stop = Arc::clone(&stop_writer);

    let writer = std::thread::spawn(move || -> std::result::Result<(), String> {
        let mut spins = 0_u32;
        while !w_ready.load(Ordering::Acquire) && spins < 10_000 {
            spins = spins.saturating_add(1);
            std::thread::yield_now();
        }
        for i in 0..120_u32 {
            if w_stop.load(Ordering::Acquire) {
                break;
            }
            let detail = format!("concurrent-{i}");
            if let Err(err) =
                append_audit_entry_with_limit(&w_audit, &w_state, &w_anchor, &ev(&detail), 2_000)
            {
                w_done.store(true, Ordering::Release);
                return Err(format!("writer failed at iteration {i}: {err}"));
            }
        }
        w_done.store(true, Ordering::Release);
        Ok(())
    });

    reader_ready.store(true, Ordering::Release);
    let mut failure: Option<String> = None;
    let mut checks = 0_usize;
    loop {
        checks = checks.saturating_add(1);
        match verify_audit_files(&audit_path, &state_path, &anchor_path) {
            Ok(report) if !report.ok => {
                failure = Some(format!(
                    "torn audit snapshot on check #{checks}: line={:?}, reason={:?}",
                    report.error_line, report.reason
                ));
                stop_writer.store(true, Ordering::Release);
                break;
            }
            Err(err) => {
                failure = Some(format!(
                    "verify_audit_files errored under concurrent append on check #{checks}: {err}"
                ));
                stop_writer.store(true, Ordering::Release);
                break;
            }
            Ok(_) => {}
        }
        if writer_done.load(Ordering::Acquire) {
            break;
        }
    }

    let writer_res = writer
        .join()
        .map_err(|_| "writer thread panicked unexpectedly")?;
    writer_res?;
    assert!(
        failure.is_none(),
        "{}",
        failure.unwrap_or_default()
    );
    Ok(())
}

/// HARDENING-ID: shard_051-H02 | RISK: Timeout | TARGET: crates/malo-os/src/fs_safe.rs:632 bind_unix_socket_0600
#[cfg(target_os = "linux")]
#[test]
fn h02_bind_unix_socket_0600_does_not_hang_or_unlink_live_full_backlog_socket() -> TestResult {
    use malo_os::fs_safe::bind_unix_socket_0600;
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::MetadataExt;
    use std::os::unix::io::RawFd;
    use std::sync::mpsc;
    use std::time::Duration;

    struct FdGuard(Vec<RawFd>);
    impl FdGuard {
        fn close_all(&mut self) {
            for fd in self.0.drain(..) {
                if fd >= 0 {
                    // SAFETY: each descriptor stored in `self.0` is uniquely owned by this guard.
                    unsafe {
                        let _ = libc::close(fd);
                    }
                }
            }
        }
    }
    impl Drop for FdGuard {
        fn drop(&mut self) {
            self.close_all();
        }
    }

    let tmp = tempfile::tempdir()?;
    let sock_path = tmp.path().join("s.sock");
    let c_path = CString::new(sock_path.as_os_str().as_bytes())?;

    // SAFETY: zero-initializing `libc::sockaddr_un` (plain C integer/byte fields) is valid.
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    addr.sun_family = u16::try_from(libc::AF_UNIX)?;
    let path_bytes = c_path.as_bytes_with_nul();
    assert!(
        path_bytes.len() <= addr.sun_path.len(),
        "temp socket path exceeds sun_path capacity"
    );
    // SAFETY: `path_bytes` is NUL-terminated and strictly fits in `addr.sun_path`.
    unsafe {
        std::ptr::copy_nonoverlapping(
            path_bytes.as_ptr().cast::<libc::c_char>(),
            addr.sun_path.as_mut_ptr(),
            path_bytes.len(),
        );
    }
    let addr_len = libc::socklen_t::try_from(std::mem::size_of::<libc::sockaddr_un>())?;

    let mut fds = FdGuard(Vec::new());
    // SAFETY: creating a local AF_UNIX stream socket with `SOCK_CLOEXEC`.
    let listener_fd =
        unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
    assert!(
        listener_fd >= 0,
        "socket() failed: {}",
        std::io::Error::last_os_error()
    );
    fds.0.push(listener_fd);

    // SAFETY: `addr` is initialized with `addr_len` bytes matching `sockaddr_un`.
    let bind_rc = unsafe {
        libc::bind(
            listener_fd,
            (&raw const addr).cast::<libc::sockaddr>(),
            addr_len,
        )
    };
    assert_eq!(
        bind_rc,
        0,
        "bind() failed: {}",
        std::io::Error::last_os_error()
    );
    // SAFETY: `listener_fd` is a bound AF_UNIX stream socket.
    let listen_rc = unsafe { libc::listen(listener_fd, 1) };
    assert_eq!(
        listen_rc,
        0,
        "listen() failed: {}",
        std::io::Error::last_os_error()
    );

    let mut backlog_full = false;
    for _ in 0..16 {
        // SAFETY: creating non-blocking probe socket so test setup cannot hang.
        let client_fd = unsafe {
            libc::socket(
                libc::AF_UNIX,
                libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                0,
            )
        };
        assert!(client_fd >= 0, "probe socket() failed");
        fds.0.push(client_fd);
        // SAFETY: `client_fd` is valid and `addr` matches `addr_len`.
        let rc = unsafe {
            libc::connect(
                client_fd,
                (&raw const addr).cast::<libc::sockaddr>(),
                addr_len,
            )
        };
        if rc != 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EAGAIN)
                || err.raw_os_error() == Some(libc::EWOULDBLOCK)
            {
                backlog_full = true;
                break;
            }
            return Err(format!("unexpected non-blocking connect error: {err}").into());
        }
    }
    assert!(backlog_full, "expected to fill AF_UNIX listen(1) backlog");

    let orig_ino = std::fs::symlink_metadata(&sock_path)?.ino();
    let sock_for_thread = sock_path.clone();
    let (tx, rx) = mpsc::channel();
    let worker = std::thread::spawn(move || {
        let res = bind_unix_socket_0600(&sock_for_thread).map(|_| ());
        let _ = tx.send(res);
    });

    let Ok(bind_outcome) = rx.recv_timeout(Duration::from_millis(500)) else {
        // Close listener and queued peers so blocking `unix_wait_for_peer` unblocks before join.
        fds.close_all();
        let _ = worker.join();
        return Err(
            "bind_unix_socket_0600 hung (>500ms) probing a live socket with full backlog".into(),
        );
    };
    let _ = worker.join();
    let after_ino = std::fs::symlink_metadata(&sock_path).ok().map(|m| m.ino());
    assert!(
        bind_outcome.is_err(),
        "bind_unix_socket_0600 must refuse to unlink or replace a live full-backlog socket"
    );
    assert_eq!(
        after_ino,
        Some(orig_ino),
        "live socket inode must remain intact after refused rebind"
    );
    Ok(())
}

/// HARDENING-ID: shard_051-H03 | RISK: IO | TARGET: crates/malo-os/src/fs_safe.rs:857 append_audit_entry_with_limit
#[cfg(unix)]
#[test]
fn h03_append_audit_entry_with_limit_must_secure_distinct_state_parent_dir() -> TestResult {
    use std::os::unix::fs::PermissionsExt;

    let tmp = tempfile::tempdir()?;
    let audit_dir = tmp.path().join("audit");
    let state_dir = tmp.path().join("state");
    let anchor_dir = tmp.path().join("anchor");
    std::fs::create_dir(&state_dir)?;
    std::fs::set_permissions(&state_dir, std::fs::Permissions::from_mode(0o777))?;

    let res = append_audit_entry_with_limit(
        &audit_dir.join("audit.jsonl"),
        &state_dir.join("audit.state"),
        &anchor_dir.join("audit.head"),
        &ev("distinct-state-dir"),
        10_000,
    );
    let state_mode = std::fs::symlink_metadata(&state_dir)?.permissions().mode() & 0o777;
    assert!(
        res.is_err() || (state_mode & 0o077 == 0),
        "distinct state_path parent directory remained group/world-accessible (mode {state_mode:o})"
    );
    Ok(())
}

/// HARDENING-ID: shard_051-H04 | RISK: Overflow | TARGET: crates/malo-os/src/fs_safe.rs:985 resolve_next_audit_state
#[test]
fn h04_append_audit_entry_with_limit_must_not_reuse_u64_max_sequence() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path().join("seq_max");
    let audit_path = dir.join("audit.jsonl");
    let state_path = dir.join("audit.state");
    let anchor_path = dir.join("audit.head");

    write_atomic_nofollow(&state_path, &format!("{} {GENESIS_HASH}\n", u64::MAX), false)?;
    write_atomic_nofollow(&anchor_path, &format!("{GENESIS_HASH}\n"), false)?;

    let Ok(e1) = append_audit_entry_with_limit(
        &audit_path,
        &state_path,
        &anchor_path,
        &ev("at-max"),
        10_000,
    ) else {
        return Ok(());
    };
    let e2_res = append_audit_entry_with_limit(
        &audit_path,
        &state_path,
        &anchor_path,
        &ev("past-max"),
        10_000,
    );
    if let Ok(e2) = e2_res {
        assert_ne!(
            e2.seq, e1.seq,
            "append_audit_entry_with_limit silently reused seq={} via saturating_add(1)",
            e1.seq
        );
    }
    Ok(())
}

/// HARDENING-ID: shard_051-H05 | RISK: IO | TARGET: crates/malo-os/src/fs_safe.rs:935 append_audit_entry_with_limit
#[test]
fn h05_append_audit_entry_must_not_corrupt_jsonl_when_last_line_lacks_newline() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path().join("no_nl");
    let audit_path = dir.join("audit.jsonl");
    let state_path = dir.join("audit.state");
    let anchor_path = dir.join("audit.head");

    let e1 = build_entry(1, GENESIS_HASH, &ev("without-trailing-newline"))?;
    let raw_line = serde_json::to_string(&e1)?;
    write_atomic_nofollow(&audit_path, &raw_line, false)?;
    write_atomic_nofollow(&state_path, &format!("1 {GENESIS_HASH}\n"), false)?;
    write_atomic_nofollow(&anchor_path, &format!("{}\n", e1.entry_hash), false)?;

    if append_audit_entry(&audit_path, &anchor_path, &ev("second")).is_ok() {
        let rep = verify_audit_files(&audit_path, &state_path, &anchor_path)?;
        assert!(
            rep.ok,
            "append_audit_entry corrupted JSONL by concatenating onto unterminated line: {:?}",
            rep.reason
        );
    }
    Ok(())
}
