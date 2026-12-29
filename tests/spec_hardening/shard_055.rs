use crate::common::TestResult;

#[cfg(target_os = "linux")]
struct ChildGuard(std::process::Child);

#[cfg(target_os = "linux")]
impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[cfg(target_os = "linux")]
struct ForkedChildGuard {
    pid: libc::pid_t,
    reaped: bool,
}

#[cfg(target_os = "linux")]
impl ForkedChildGuard {
    fn reap_bounded(&mut self, timeout: std::time::Duration) {
        if self.reaped {
            return;
        }
        let deadline = std::time::Instant::now() + timeout;
        loop {
            let mut status = 0_i32;
            // SAFETY: `self.pid` is a live child created by `fork()`; `status` is writable.
            let rc = unsafe { libc::waitpid(self.pid, &raw mut status, libc::WNOHANG) };
            if rc == self.pid || rc < 0 {
                self.reaped = true;
                return;
            }
            if std::time::Instant::now() >= deadline {
                // SAFETY: child failed to exit before deadline; kill and reap synchronously.
                unsafe {
                    let _ = libc::kill(self.pid, libc::SIGKILL);
                    let _ = libc::waitpid(self.pid, &raw mut status, 0);
                }
                self.reaped = true;
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    }
}

#[cfg(target_os = "linux")]
impl Drop for ForkedChildGuard {
    fn drop(&mut self) {
        if !self.reaped {
            let mut status = 0_i32;
            // SAFETY: `self.pid` is still unreaped and owned exclusively by this guard.
            unsafe {
                let _ = libc::kill(self.pid, libc::SIGKILL);
                let _ = libc::waitpid(self.pid, &raw mut status, 0);
            }
            self.reaped = true;
        }
    }
}

#[cfg(target_os = "linux")]
fn wait_fd_readable(fd: std::os::fd::RawFd, timeout_ms: i32) -> std::io::Result<()> {
    let deadline = std::time::Instant::now()
        + std::time::Duration::from_millis(u64::try_from(timeout_ms.max(0)).unwrap_or(0));
    loop {
        let rem = deadline.saturating_duration_since(std::time::Instant::now());
        if rem.is_zero() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "pipe ready timeout",
            ));
        }
        let rem_ms = i32::try_from(rem.as_millis().max(1)).unwrap_or(i32::MAX);
        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: `pfd` references a single valid `pollfd` entry for the open descriptor `fd`.
        let rc = unsafe { libc::poll(&raw mut pfd, 1, rem_ms) };
        if rc > 0 {
            return Ok(());
        }
        if rc == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "pipe ready timeout",
            ));
        }
        let err = std::io::Error::last_os_error();
        if err.kind() != std::io::ErrorKind::Interrupted {
            return Err(err);
        }
    }
}

/// HARDENING-ID: shard_055-H01 | RISK: IO | TARGET: crates/malo-os/src/linux.rs:257 read_process_info
#[test]
#[cfg(target_os = "linux")]
fn read_process_info_preserves_metadata_with_non_utf8_comm() -> TestResult {
    use std::io::{Read, Write};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    let mut ready_fds = [0_i32; 2];
    let mut release_fds = [0_i32; 2];

    // SAFETY: `ready_fds` is a valid 2-element writable buffer for `pipe2`.
    if unsafe { libc::pipe2(ready_fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    // SAFETY: `release_fds` is a valid 2-element writable buffer for `pipe2`.
    if unsafe { libc::pipe2(release_fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        let err = std::io::Error::last_os_error();
        // SAFETY: both descriptors were just created by `pipe2`.
        unsafe {
            let _ = libc::close(ready_fds[0]);
            let _ = libc::close(ready_fds[1]);
        }
        return Err(err.into());
    }

    // SAFETY: child executes only async-signal-safe raw libc calls and exits via `_exit`.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        let err = std::io::Error::last_os_error();
        // SAFETY: all four descriptors are open and owned here.
        unsafe {
            let _ = libc::close(ready_fds[0]);
            let _ = libc::close(ready_fds[1]);
            let _ = libc::close(release_fds[0]);
            let _ = libc::close(release_fds[1]);
        }
        return Err(err.into());
    }

    if pid == 0 {
        let bad_name = b"bad\xffname\0";
        // SAFETY: child branch uses only raw async-signal-safe syscalls and never returns.
        unsafe {
            let _ = libc::close(ready_fds[0]);
            let _ = libc::close(release_fds[1]);
            let rc = libc::prctl(
                libc::PR_SET_NAME,
                bad_name.as_ptr(),
                0 as libc::c_ulong,
                0 as libc::c_ulong,
                0 as libc::c_ulong,
            );
            let marker: u8 = if rc == 0 { b'R' } else { b'E' };
            let _ = libc::write(ready_fds[1], (&raw const marker).cast::<libc::c_void>(), 1);
            let mut ack = 0_u8;
            let _ = libc::read(release_fds[0], (&raw mut ack).cast::<libc::c_void>(), 1);
            let _ = libc::close(ready_fds[1]);
            let _ = libc::close(release_fds[0]);
            libc::_exit(0);
        }
    }

    // SAFETY: parent closes unused child ends and immediately wraps its ends in `OwnedFd`.
    let (ready_r, release_w) = unsafe {
        let _ = libc::close(ready_fds[1]);
        let _ = libc::close(release_fds[0]);
        (
            OwnedFd::from_raw_fd(ready_fds[0]),
            OwnedFd::from_raw_fd(release_fds[1]),
        )
    };
    let mut child = ForkedChildGuard { pid, reaped: false };
    let mut ready_file = std::fs::File::from(ready_r);
    let mut release_file = std::fs::File::from(release_w);

    wait_fd_readable(ready_file.as_raw_fd(), 2_000)?;
    let mut marker = [0_u8; 1];
    ready_file.read_exact(&mut marker)?;
    assert_eq!(marker[0], b'R', "prctl(PR_SET_NAME) failed in helper child");

    let child_pid = u32::try_from(pid)?;
    let info = malo_os::linux::read_process_info(child_pid);

    let _ = release_file.write_all(&[b'G']);
    drop(release_file);
    child.reap_bounded(std::time::Duration::from_secs(2));

    assert_eq!(info.pid, child_pid);
    assert_eq!(
        info.ppid,
        std::process::id(),
        "non-UTF-8 PR_SET_NAME caused read_process_info to discard all of /proc/<pid>/status: {info:?}"
    );
    assert!(
        info.uid.is_some() && info.gid.is_some(),
        "non-UTF-8 PR_SET_NAME wiped uid/gid metadata: {info:?}"
    );
    assert_ne!(
        info.name, "inconnu",
        "non-UTF-8 PR_SET_NAME replaced process name with 'inconnu': {info:?}"
    );
    Ok(())
}

/// HARDENING-ID: shard_055-H02 | RISK: IO | TARGET: crates/malo-os/src/linux.rs:324 extract_safe_display_env
#[test]
#[cfg(target_os = "linux")]
fn extract_safe_display_env_does_not_fabricate_truncated_display() -> TestResult {
    use std::io::Read;
    use std::os::fd::AsRawFd;
    use std::process::{Command, Stdio};

    // Total bytes before `DISPLAY=:10\0`:
    //   "A=" (2) + 100_000 + "\0" (1) = 100_003
    //   "B=" (2) + 100_000 + "\0" (1) = 100_003
    //   "C=" (2) +  62_125 + "\0" (1) =  62_128
    //   Sum                           = 262_134
    // Adding "DISPLAY=:1" (10 bytes) lands exactly on the 262_144-byte cap, cutting off "0\0".
    let pad_a = "a".repeat(100_000);
    let pad_b = "b".repeat(100_000);
    let pad_c = "c".repeat(62_125);

    let mut cmd = Command::new("/bin/sh");
    cmd.args(["-c", "echo R; read _"])
        .env_clear()
        .env("A", &pad_a)
        .env("B", &pad_b)
        .env("C", &pad_c)
        .env("DISPLAY", ":10")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());

    let mut child = ChildGuard(cmd.spawn()?);
    let stdout = child
        .0
        .stdout
        .as_mut()
        .ok_or("missing stdout pipe on helper child")?;
    wait_fd_readable(stdout.as_raw_fd(), 2_000)?;
    let mut ready = [0_u8; 1];
    stdout.read_exact(&mut ready)?;
    assert_eq!(ready[0], b'R');

    let child_pid = child.0.id();
    let raw_env = std::fs::read(format!("/proc/{child_pid}/environ"))?;
    assert_eq!(
        raw_env.len(),
        262_146,
        "unexpected /proc/<pid>/environ layout (len={})",
        raw_env.len()
    );
    assert!(raw_env.ends_with(b"DISPLAY=:10\0"));

    let parsed = malo_os::linux::extract_safe_display_env(child_pid, malo_os::linux::get_euid());
    let display_vals: Vec<&str> = parsed
        .iter()
        .filter(|(k, _)| k == "DISPLAY")
        .map(|(_, v)| v.as_str())
        .collect();
    assert!(
        !display_vals.contains(&":1"),
        "extract_safe_display_env fabricated DISPLAY=:1 by truncating DISPLAY=:10 at 262_144 bytes: {parsed:?}"
    );
    Ok(())
}
