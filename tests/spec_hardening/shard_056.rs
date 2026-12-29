#[cfg(target_os = "linux")]
use crate::common::TestResult;

/// HARDENING-ID: shard_056-H01 | RISK: Timeout | TARGET: crates/malo-os/src/linux.rs:1254 spawn_popup_mode_stdio
///
/// After `child.try_wait()` returns `Ok(Some(status))`, `spawn_popup_mode_stdio` exits the
/// deadline loop without calling `kill_child_process_group(&mut child)` and then blocks
/// unconditionally on `wh.join()` / `rh.join()` with no deadline. A descendant process in the
/// same process group (or a `setsid` grandchild after timeout) inheriting stdout holds the pipe
/// open past `deadline` (`2 * timeout_secs + 15` s = 15 s when `timeout_secs == 0`).
#[cfg(target_os = "linux")]
#[test]
fn hardening_h01_spawn_popup_does_not_block_past_deadline_on_inherited_stdout() -> TestResult {
    use std::os::unix::fs::PermissionsExt;
    use std::time::{Duration, Instant};

    use malo_os::linux::{PopupStdioMode, is_root, spawn_popup_mode_stdio};

    if is_root() {
        return Ok(());
    }

    let tmp = tempfile::tempdir()?;
    let script = tmp.path().join("orphan_stdout.sh");
    // In POSIX non-interactive `/bin/sh`, async `&` keeps stdout (fd 1) inherited from parent.
    std::fs::write(&script, "#!/bin/sh\nsleep 20 &\nexit 0\n")?;
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o700))?;

    let start = Instant::now();
    let _ = spawn_popup_mode_stdio(
        &script,
        PopupStdioMode::Approval,
        None,
        &[("DISPLAY", ":0")],
        b"",
        0,
        |_, _| {},
    );
    let elapsed = start.elapsed();
    assert!(
        elapsed <= Duration::from_secs(17),
        "spawn_popup_mode_stdio blocked {elapsed:?} past its 15s deadline waiting on inherited stdout"
    );
    Ok(())
}

/// HARDENING-ID: shard_056-H02 | RISK: Overflow | TARGET: crates/malo-os/src/linux.rs:1244 spawn_popup_mode_stdio
///
/// `spawn_popup_mode_stdio` calls `cmd.spawn()`, invokes `on_pid_change(pid, true)`, and spawns
/// both I/O threads before validating that `Instant::now().checked_add(...)` succeeds. Passing
/// `timeout_secs = u64::MAX` therefore executes the popup binary and detaches both I/O threads
/// before returning the invalid-deadline error.
#[cfg(target_os = "linux")]
#[test]
fn hardening_h02_spawn_popup_validates_deadline_before_spawning_child() -> TestResult {
    use std::path::Path;

    use malo_os::linux::{PopupStdioMode, is_root, spawn_popup_mode_stdio};

    if is_root() {
        return Ok(());
    }

    let true_bin = if Path::new("/usr/bin/true").is_file() {
        Path::new("/usr/bin/true")
    } else {
        Path::new("/bin/true")
    };

    let mut spawned_pids = Vec::new();
    let res = spawn_popup_mode_stdio(
        true_bin,
        PopupStdioMode::Approval,
        None,
        &[("DISPLAY", ":0")],
        b"",
        u64::MAX,
        |pid, active| {
            if active {
                spawned_pids.push(pid);
            }
        },
    );
    assert!(res.is_err(), "expected error on overflowing timeout_secs");
    assert!(
        spawned_pids.is_empty(),
        "child process spawned ({spawned_pids:?}) before overflowing deadline was rejected"
    );
    Ok(())
}
