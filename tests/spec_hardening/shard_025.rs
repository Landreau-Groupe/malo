#[cfg(unix)]
use std::ffi::CString;
#[cfg(unix)]
use std::os::unix::ffi::OsStrExt;
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
#[cfg(unix)]
use std::sync::mpsc;
#[cfg(unix)]
use std::time::Duration;

#[cfg(unix)]
use malo_core::check::run_check;
#[cfg(unix)]
use malo_core::init::{InitProfile, TargetKind, apply_init, plan_init};

#[cfg(unix)]
use crate::common::TestResult;

/// HARDENING-ID: shard_025-H01 | RISK: Timeout | TARGET: crates/malo-core/src/check.rs:1479 verify_sealed_file
#[cfg(unix)]
#[test]
fn verify_sealed_file_does_not_hang_on_fifo_replacing_sealed_target() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let plan = plan_init(
        tmp.path(),
        &[TargetKind::Agents],
        InitProfile::Standard,
        false,
    )?;
    apply_init(&plan)?;

    let agents_path = tmp.path().join("AGENTS.md");
    std::fs::remove_file(&agents_path)?;
    let c_path = CString::new(agents_path.as_os_str().as_bytes())?;
    // SAFETY: `c_path` is a valid NUL-terminated path buffer alive for the call duration.
    let rc = unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) };
    assert_eq!(rc, 0, "mkfifo failed: {}", std::io::Error::last_os_error());

    let repo_path = tmp.path().to_path_buf();
    let (tx, rx) = mpsc::channel();
    let handle = std::thread::spawn(move || {
        let res = run_check(&repo_path, None);
        let _ = tx.send(res);
    });

    match rx.recv_timeout(Duration::from_secs(2)) {
        Ok(res) => {
            let _ = handle.join();
            let report = res?;
            assert_eq!(report.exit_code(), 1);
            assert!(
                report
                    .findings
                    .iter()
                    .any(|f| f.path == "AGENTS.md" && f.rule_id == "MALO-TMP-004"),
                "expected MALO-TMP-004 for non-regular sealed file, got: {:?}",
                report.findings
            );
            Ok(())
        }
        Err(_) => {
            // Unblock the reader thread stuck inside `open(fifo, O_RDONLY)` so the test exits cleanly.
            if let Ok(writer) = std::fs::OpenOptions::new()
                .write(true)
                .custom_flags(libc::O_NONBLOCK)
                .open(&agents_path)
            {
                drop(writer);
                let _ = handle.join();
            }
            Err("run_check hung inside verify_sealed_file on a FIFO replacing AGENTS.md".into())
        }
    }
}
