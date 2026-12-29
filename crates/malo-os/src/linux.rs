use std::collections::BTreeMap;
use std::io::Read;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use malo_core::config::AccessKind;
use malo_core::error::{MaloError, Result};
use malo_core::ipc_proto::MAX_IPC_FRAME_BYTES;
use malo_core::sanitize::strip_unsafe_display_chars;

use crate::{FanotifySupport, KillswitchStatus, PeerCreds, ProcessInfo};

/// Immutable Level 3 emergency kill-switch path on Linux (never configurable via `malo.toml`).
pub const LEVEL3_KILLSWITCH_PATH: &str = "/run/malo/disable";

// Linux filesystem magic numbers from <linux/magic.h>.
// Note: `TMPFS_MAGIC` (`0x0102_1994`) matches `devtmpfs` under `/dev` and also rejects `tmpfs` mounts.
const PROC_SUPER_MAGIC: i64 = 0x9fa0;
const SYSFS_MAGIC: i64 = 0x6265_6572;
const TMPFS_MAGIC: i64 = 0x0102_1994;
const CGROUP_SUPER_MAGIC: i64 = 0x0027_e0eb;
const CGROUP2_SUPER_MAGIC: i64 = 0x6367_7270;

const IMMUTABLE_SYSTEM_DIRS: &[&str] = &[
    "/proc",
    "/sys",
    "/dev",
    "/usr/lib",
    "/usr/lib64",
    "/lib",
    "/lib64",
    "/etc/malo",
    "/var/lib/malo",
    "/run/malo",
    "/etc/fonts",
    "/var/cache/fontconfig",
];

const FORBIDDEN_MARK_EXACT_DIRS: &[&str] = &[
    "/", "/etc", "/var", "/run", "/usr", "/bin", "/sbin", "/boot", "/home",
];

#[must_use]
pub fn detect_wsl2() -> bool {
    let osrelease = std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default();
    let lower = osrelease.to_ascii_lowercase();
    lower.contains("microsoft") || lower.contains("wsl")
}

#[must_use]
pub fn get_euid() -> u32 {
    // SAFETY: `geteuid` takes no arguments, cannot fail, and has no memory safety preconditions.
    unsafe { libc::geteuid() }
}

#[must_use]
pub fn is_root() -> bool {
    get_euid() == 0
}

#[must_use]
pub fn has_gui_session() -> bool {
    // Wayland (incl. WSLg) sets WAYLAND_DISPLAY; X11/XWayland sets DISPLAY. SSH without either
    // variable remains headless (fail-closed pop-ups), while an explicitly forwarded DISPLAY
    // over SSH still counts as a usable GUI session (existing behavior preserved).
    let wayland = std::env::var("WAYLAND_DISPLAY").ok();
    let display = std::env::var("DISPLAY").ok();
    malo_core::paths::linux_has_gui_session(wayland.as_deref(), display.as_deref())
}

fn can_dlopen_soname(soname: &std::ffi::CStr) -> bool {
    // SAFETY: `soname` is a valid NUL-terminated static C string; `RTLD_LAZY | RTLD_LOCAL` probes
    // shared-library availability without exporting symbols globally, and non-null handles are
    // immediately released with `dlclose`.
    let handle = unsafe { libc::dlopen(soname.as_ptr(), libc::RTLD_LAZY | libc::RTLD_LOCAL) };
    if handle.is_null() {
        return false;
    }
    // SAFETY: `handle` was just returned non-null by `dlopen`.
    let _ = unsafe { libc::dlclose(handle) };
    true
}

/// Returns `true` when `libxkbcommon-x11.so.0` (or `.so`) can be loaded by the dynamic linker,
/// making `winit`'s X11 backend safe to initialize without an `xkbcommon-dl` panic.
#[must_use]
pub fn has_xkbcommon_x11() -> bool {
    can_dlopen_soname(c"libxkbcommon-x11.so.0") || can_dlopen_soname(c"libxkbcommon-x11.so")
}

/// Selected GUI backend strategy on Linux/WSL2.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinuxGuiBackend {
    /// Standard Slint `winit` backend (Wayland on desktop Linux, or X11 when `libxkbcommon-x11` is present).
    DefaultSlint,
    /// Native Wayland software fallback when `i-slint-backend-winit` would force X11 (WSL2)
    /// while `libxkbcommon-x11.so.0` is absent and a live Wayland session is available.
    WaylandFallback,
}

/// Determines which GUI backend can run safely on this Linux/WSL2 host without triggering
/// `xkbcommon-dl`'s unrecoverable panic on missing `libxkbcommon-x11.so.0`.
///
/// # Errors
/// Returns `MaloError::LevelUnavailable` if no usable GUI session or required library exists.
pub fn detect_linux_gui_backend() -> Result<LinuxGuiBackend> {
    let has_wayland = std::env::var_os("WAYLAND_DISPLAY").is_some_and(|v| !v.is_empty());
    let has_x11 = std::env::var_os("DISPLAY").is_some_and(|v| !v.is_empty());
    if !has_wayland && !has_x11 {
        return Err(MaloError::LevelUnavailable(
            "aucune session graphique détectée (DISPLAY et WAYLAND_DISPLAY absents)".to_owned(),
        ));
    }
    if !can_dlopen_soname(c"libxkbcommon.so.0") && !can_dlopen_soname(c"libxkbcommon.so") {
        return Err(MaloError::LevelUnavailable(
            "bibliothèque système libxkbcommon.so.0 absente — installez : sudo apt-get install -y libxkbcommon0"
                .to_owned(),
        ));
    }
    // `i-slint-backend-winit` forces X11/XWayland on WSL (`/proc/sys/fs/binfmt_misc/WSLInterop`
    // or `/run/WSL`) even when `WAYLAND_DISPLAY` is set. On WSLg, XWayland + `winit` creates a
    // 32-bit ARGB visual (`Depth: 32`) incompatible with `softbuffer` (leaving an invisible ghost
    // window with only a taskbar icon) and panics if `libxkbcommon-x11.so.0` is missing.
    // Prefer native Wayland (`Xrgb8888`, opaque) unconditionally on WSL2 whenever available.
    let is_wsl = detect_wsl2()
        || std::fs::metadata("/proc/sys/fs/binfmt_misc/WSLInterop").is_ok()
        || std::fs::metadata("/run/WSL").is_ok();
    let has_wayland_lib =
        can_dlopen_soname(c"libwayland-client.so.0") || can_dlopen_soname(c"libwayland-client.so");
    if is_wsl && has_wayland && has_wayland_lib {
        return Ok(LinuxGuiBackend::WaylandFallback);
    }

    let slint_would_force_x11 = !has_wayland || is_wsl;
    let has_xkb_x11 =
        can_dlopen_soname(c"libxkbcommon-x11.so.0") || can_dlopen_soname(c"libxkbcommon-x11.so");
    if slint_would_force_x11 && !has_xkb_x11 {
        if has_wayland && has_wayland_lib {
            return Ok(LinuxGuiBackend::WaylandFallback);
        }
        return Err(MaloError::LevelUnavailable(
            "session X11 sans Wayland et bibliothèque libxkbcommon-x11.so.0 absente — installez libxkbcommon-x11-0"
                .to_owned(),
        ));
    }
    Ok(LinuxGuiBackend::DefaultSlint)
}

/// Checks whether the Linux X11/Wayland shared libraries required by Slint or our native Wayland
/// fallback are available.
///
/// # Errors
/// Returns `MaloError::LevelUnavailable` if neither backend can start cleanly.
pub fn check_gui_runtime_prereqs() -> Result<()> {
    let _ = detect_linux_gui_backend()?;
    Ok(())
}

/// Sound RAII wrapper around `smithay-clipboard` owning a `HasDisplayHandle` display token
/// (such as `winit::event_loop::OwnedDisplayHandle`).
/// Because `HasDisplayHandle` is an `unsafe trait` and `inner` is declared strictly before
/// `_owner` (so Rust drops `inner` before `_owner`), safe callers in `malo-ui` cannot pass a
/// dangling `wl_display` or violate drop order.
pub struct WaylandClipboard<D: raw_window_handle::HasDisplayHandle> {
    inner: smithay_clipboard::Clipboard,
    _owner: D,
}

impl<D: raw_window_handle::HasDisplayHandle> WaylandClipboard<D> {
    /// Creates a Wayland clipboard bound to the lifetime of `owner`.
    #[must_use]
    pub fn new(owner: D) -> Option<Self> {
        let dh = owner.display_handle().ok()?;
        let raw_window_handle::RawDisplayHandle::Wayland(wl) = dh.as_raw() else {
            return None;
        };
        let ptr = wl.display.as_ptr();
        // SAFETY: `HasDisplayHandle` is an `unsafe trait` guaranteeing `wl.display` is valid
        // for the lifetime of `owner`. `inner` is dropped strictly before `_owner` by Rust
        // field-drop order, and `_owner` is never exposed mutably.
        let inner = unsafe { smithay_clipboard::Clipboard::new(ptr) };
        Some(Self {
            inner,
            _owner: owner,
        })
    }

    #[must_use]
    pub fn load(&self) -> Option<String> {
        self.inner.load().ok()
    }

    pub fn store(&self, text: &str) {
        self.inner.store(text);
    }

    #[must_use]
    pub fn load_primary(&self) -> Option<String> {
        self.inner.load_primary().ok()
    }

    pub fn store_primary(&self, text: &str) {
        self.inner.store_primary(text);
    }
}

/// Inspects kernel peer credentials via `SO_PEERCRED` on a connected Linux `AF_UNIX` stream socket.
///
/// # Errors
/// Returns an error if `getsockopt(SO_PEERCRED)` fails or returns incomplete credentials.
pub fn ipc_peer_creds(stream: &UnixStream) -> Result<PeerCreds> {
    let fd = stream.as_raw_fd();
    let expected_size = std::mem::size_of::<libc::ucred>();
    let mut cred = libc::ucred {
        pid: 0,
        uid: u32::MAX,
        gid: u32::MAX,
    };
    let mut len = u32::try_from(expected_size)
        .map_err(|_| MaloError::Ipc("taille ucred invalide".to_owned()))?;
    // SAFETY: `fd` is a live UnixStream descriptor; `cred` and `len` are valid initialized out-pointers
    // matching `libc::ucred` size.
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            std::ptr::from_mut(&mut cred).cast::<libc::c_void>(),
            &raw mut len,
        )
    };
    if rc != 0 {
        return Err(MaloError::io(
            "getsockopt SO_PEERCRED",
            std::io::Error::last_os_error(),
        ));
    }
    if usize::try_from(len).unwrap_or(0) != expected_size || cred.uid == u32::MAX {
        return Err(MaloError::Ipc(
            "structure ucred incomplète ou invalide".to_owned(),
        ));
    }
    Ok(PeerCreds {
        uid: cred.uid,
        gid: cred.gid,
        pid: if cred.pid > 0 {
            u32::try_from(cred.pid).ok()
        } else {
            None
        },
    })
}

/// Reads bounded process metadata from `/proc/<pid>`. Command line is explicitly marked untrusted
/// (`argv[0]`/`PR_SET_NAME` spoofable by caller).
#[must_use]
pub fn read_process_info(pid: u32) -> ProcessInfo {
    let raw_status = std::fs::File::open(format!("/proc/{pid}/status"))
        .ok()
        .and_then(|f| {
            let mut buf = Vec::new();
            f.take(8_192).read_to_end(&mut buf).ok()?;
            Some(buf)
        })
        .unwrap_or_default();
    let status = String::from_utf8_lossy(&raw_status);
    let mut parent_pid = 0_u32;
    let mut uid = None;
    let mut gid = None;
    let mut name = String::new();
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("PPid:") {
            parent_pid = rest.trim().parse().unwrap_or(0);
        } else if let Some(rest) = line.strip_prefix("Uid:") {
            uid = rest.split_whitespace().next().and_then(|s| s.parse().ok());
        } else if let Some(rest) = line.strip_prefix("Gid:") {
            gid = rest.split_whitespace().next().and_then(|s| s.parse().ok());
        } else if let Some(rest) = line.strip_prefix("Name:") {
            name = strip_unsafe_display_chars(rest.trim());
        }
    }

    let mut raw_cmd = Vec::new();
    if let Ok(file) = std::fs::File::open(format!("/proc/{pid}/cmdline")) {
        let _ = file.take(512).read_to_end(&mut raw_cmd);
    }
    let normalized_cmd: Vec<u8> = raw_cmd
        .into_iter()
        .map(|b| if b == 0 { b' ' } else { b })
        .collect();
    let cmdline_untrusted = strip_unsafe_display_chars(&String::from_utf8_lossy(&normalized_cmd))
        .trim()
        .to_owned();

    ProcessInfo {
        pid,
        ppid: parent_pid,
        uid,
        gid,
        name: if name.is_empty() {
            "inconnu".to_owned()
        } else {
            name
        },
        cmdline_untrusted,
    }
}

/// Extracts strictly validated display env vars (`DISPLAY`, `WAYLAND_DISPLAY`, `XDG_RUNTIME_DIR`)
/// from `/proc/<pid>/environ` opened with `O_NOFOLLOW | O_CLOEXEC`, checking `fstat().uid() == caller_uid`,
/// and keeping only the first valid occurrence per key.
#[must_use]
pub fn extract_safe_display_env(pid: u32, caller_uid: u32) -> Vec<(String, String)> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    let Ok(file) = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(format!("/proc/{pid}/environ"))
    else {
        return Vec::new();
    };
    let Ok(meta) = file.metadata() else {
        return Vec::new();
    };
    if meta.uid() != caller_uid {
        return Vec::new();
    }
    let mut raw = Vec::new();
    if file.take(262_144).read_to_end(&mut raw).is_err() {
        return Vec::new();
    }
    // Only parse complete NUL-terminated entries so truncation at the 256 KiB cap
    // (or a partial read) cannot turn e.g. `DISPLAY=:10\0` into `DISPLAY=:1`.
    let Some(complete) = raw.iter().rposition(|&b| b == 0).and_then(|i| raw.get(..i)) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let is_wsl2 = detect_wsl2();
    let mut seen_display = false;
    let mut seen_wayland = false;
    let mut seen_runtime = false;
    let mut seen_xauth = false;
    for entry in complete.split(|&b| b == 0) {
        let Ok(kv) = std::str::from_utf8(entry) else {
            continue;
        };
        let Some((k, v)) = kv.split_once('=') else {
            continue;
        };
        match k {
            "DISPLAY" if !seen_display && is_valid_x11_display(v) => {
                seen_display = true;
                out.push((k.to_owned(), v.to_owned()));
            }
            "WAYLAND_DISPLAY" if !seen_wayland && is_valid_wayland_display(v) => {
                seen_wayland = true;
                out.push((k.to_owned(), v.to_owned()));
            }
            "XDG_RUNTIME_DIR"
                if !seen_runtime && is_allowed_runtime_dir_for_uid(v, caller_uid, is_wsl2) =>
            {
                seen_runtime = true;
                out.push((k.to_owned(), v.to_owned()));
            }
            "XAUTHORITY"
                if !seen_xauth && is_valid_xauthority_for_uid(Path::new(v), caller_uid) =>
            {
                seen_xauth = true;
                out.push((k.to_owned(), v.to_owned()));
            }
            _ => {}
        }
    }
    out
}

/// Validates `XDG_RUNTIME_DIR` for a target user UID.
/// Standard Linux accepts only `/run/user/<uid>`. On WSL2 (`WSLg`) only, `/mnt/wslg/runtime-dir`
/// is also accepted when every path component is a real non-symlink directory and the leaf is
/// owned by `uid` or `root` (note: `WSLg` mounts `/mnt/wslg/runtime-dir` with mode `0777`, an
/// inherent `WSLg` limitation documented in `docs/INSTALL_LEVEL3.md`).
fn is_allowed_runtime_dir_for_uid(val: &str, uid: u32, is_wsl2: bool) -> bool {
    if val == format!("/run/user/{uid}") {
        return true;
    }
    if is_wsl2 && val == "/mnt/wslg/runtime-dir" {
        return is_valid_wslg_runtime_dir(uid);
    }
    false
}

fn is_valid_wslg_runtime_dir(expected_uid: u32) -> bool {
    use std::os::unix::fs::MetadataExt;
    for component in ["/mnt", "/mnt/wslg"] {
        let Ok(meta) = std::fs::symlink_metadata(component) else {
            return false;
        };
        if !meta.file_type().is_dir() || meta.file_type().is_symlink() {
            return false;
        }
    }
    let Ok(leaf) = std::fs::symlink_metadata("/mnt/wslg/runtime-dir") else {
        return false;
    };
    leaf.file_type().is_dir()
        && !leaf.file_type().is_symlink()
        && (leaf.uid() == expected_uid || leaf.uid() == 0)
}

fn is_valid_xauthority_for_uid(path: &Path, expected_uid: u32) -> bool {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    if !path.is_absolute() {
        return false;
    }
    let Ok(file) = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)
    else {
        return false;
    };
    let Ok(meta) = file.metadata() else {
        return false;
    };
    meta.file_type().is_file()
        && meta.uid() == expected_uid
        && meta.nlink() == 1
        && (meta.mode() & 0o7177 == 0)
}

fn is_valid_x11_display(val: &str) -> bool {
    let Some(rest) = val.strip_prefix(':') else {
        return false;
    };
    if rest.is_empty() || val.len() > 16 {
        return false;
    }
    match rest.split_once('.') {
        Some((num, screen)) => {
            !num.is_empty()
                && !screen.is_empty()
                && num.bytes().all(|b| b.is_ascii_digit())
                && screen.bytes().all(|b| b.is_ascii_digit())
        }
        None => rest.bytes().all(|b| b.is_ascii_digit()),
    }
}

fn is_valid_wayland_display(val: &str) -> bool {
    !val.is_empty()
        && val.len() <= 64
        && val != "."
        && val != ".."
        && !val.contains('/')
        && val
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// Probes kernel `fanotify` availability for `malo doctor` without requiring root.
#[must_use]
pub fn probe_fanotify_support() -> FanotifySupport {
    let sysctl_present = Path::new("/proc/sys/fs/fanotify/max_queued_events").is_file();
    if !sysctl_present {
        return FanotifySupport {
            supported: false,
            access_permissions_enabled: Some(false),
            detail: "interface /proc/sys/fs/fanotify absente dans ce noyau".to_owned(),
        };
    }
    let root_note = if is_root() {
        "processus privilégié actif"
    } else {
        "CAP_SYS_ADMIN requis pour FAN_OPEN_PERM (Niveau 3)"
    };
    FanotifySupport {
        supported: true,
        access_permissions_enabled: None,
        detail: format!(
            "fanotify détecté ({root_note}) ; CONFIG_FANOTIFY_ACCESS_PERMISSIONS vérifié au démarrage Niveau 3"
        ),
    }
}

/// Strictly validates the immutable Level 3 kill-switch `/run/malo/disable`.
#[must_use]
pub fn check_killswitch_level3() -> KillswitchStatus {
    crate::fs_safe::validate_unix_killswitch(Path::new(LEVEL3_KILLSWITCH_PATH), 0)
}

/// Lexical check for paths beneath `/proc` (used together with `fstatfs` `PROC_SUPER_MAGIC` in `mark_path`).
#[must_use]
pub fn is_procfs_path(path: &Path) -> bool {
    path.starts_with("/proc")
}

/// Checks via `fstatfs` whether an open descriptor resides on a forbidden pseudo-filesystem
/// (`procfs`, `sysfs`, `devtmpfs`, `cgroup`, `cgroup2`).
fn is_forbidden_pseudo_fs(fd: &OwnedFd) -> bool {
    let mut statfs_buf = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: `fd` is a live open descriptor; `statfs_buf` is a writable aligned out-pointer.
    let rc = unsafe { libc::fstatfs(fd.as_raw_fd(), statfs_buf.as_mut_ptr()) };
    if rc != 0 {
        // Fail-closed: refuse to mark filesystems whose magic type cannot be verified.
        return true;
    }
    // SAFETY: `fstatfs` returned 0 and fully initialized `statfs_buf`.
    let st = unsafe { statfs_buf.assume_init() };
    #[allow(
        clippy::unnecessary_cast,
        reason = "f_type est i64 sur x86_64 et u32/i32 sur d'autres architectures Linux"
    )]
    let f_type = st.f_type as i64;
    matches!(
        f_type,
        PROC_SUPER_MAGIC | SYSFS_MAGIC | TMPFS_MAGIC | CGROUP_SUPER_MAGIC | CGROUP2_SUPER_MAGIC
    )
}

/// RAII wrapper for a single pending `FAN_OPEN_PERM` event.
/// Holds `Arc<OwnedFd>` so `Drop` can never write to a closed or recycled descriptor even if
/// `FanotifyGuard` is dropped first. **Automatically sends `FAN_DENY` on `Drop`** (fail-closed).
#[derive(Debug)]
pub struct PendingFanotifyEvent {
    fanotify_fd: Arc<OwnedFd>,
    event_fd: OwnedFd,
    responded: bool,
    pub pid: u32,
    /// `FAN_OPEN_PERM` on Linux does NOT expose the caller's `O_RDONLY`/`O_WRONLY`/`O_RDWR` flags;
    /// `event_fd` always reflects `event_f_flags` passed to `fanotify_init`. Fail-closed: `Write`.
    pub access: AccessKind,
    pub resolved_path: Option<PathBuf>,
}

impl PendingFanotifyEvent {
    /// Sends `FAN_ALLOW` or `FAN_DENY` once and marks the event resolved.
    ///
    /// # Errors
    /// Returns an error if writing the response struct fails.
    pub fn respond(mut self, allow: bool) -> Result<()> {
        let res = write_fanotify_response(&self.fanotify_fd, self.event_fd.as_raw_fd(), allow);
        self.responded = res.is_ok();
        res
    }
}

impl Drop for PendingFanotifyEvent {
    fn drop(&mut self) {
        if !self.responded {
            // Fail-closed: ensure caller never hangs indefinitely on early return/error.
            let _ = write_fanotify_response(&self.fanotify_fd, self.event_fd.as_raw_fd(), false);
        }
    }
}

fn write_fanotify_response(
    fanotify_fd: &OwnedFd,
    event_fd: std::os::fd::RawFd,
    allow: bool,
) -> Result<()> {
    let decision = if allow {
        libc::FAN_ALLOW
    } else {
        libc::FAN_DENY
    };
    let resp = libc::fanotify_response {
        fd: event_fd,
        response: decision,
    };
    let size = std::mem::size_of::<libc::fanotify_response>();
    loop {
        // SAFETY: `fanotify_fd` is kept live by `Arc<OwnedFd>`; `resp` is a valid initialized struct.
        let written = unsafe {
            libc::write(
                fanotify_fd.as_raw_fd(),
                std::ptr::from_ref(&resp).cast::<libc::c_void>(),
                size,
            )
        };
        if written >= 0 {
            if usize::try_from(written).unwrap_or(0) != size {
                return Err(MaloError::Policy(
                    "écriture partielle fanotify_response".to_owned(),
                ));
            }
            return Ok(());
        }
        let err = std::io::Error::last_os_error();
        if err.kind() != std::io::ErrorKind::Interrupted {
            return Err(MaloError::io("write fanotify_response", err));
        }
    }
}

#[derive(Debug)]
pub enum PollOutcome {
    Event(PendingFanotifyEvent),
    QueueOverflow,
    Timeout,
}

/// Minimal, RAII-safe Linux `fanotify` (`FAN_OPEN_PERM`) guard for Level 3.
/// - Refuses `procfs`, `sysfs`, `devtmpfs`, `cgroup*` via `O_PATH | O_NOFOLLOW` + `fstatfs`.
/// - Refuses immutable system dirs (`/usr/lib`, `/lib`, etc.) and uses `FAN_MARK_DONT_FOLLOW`.
/// - Treats every `FAN_OPEN_PERM` event fail-closed as `AccessKind::Write` (kernel limitation:
///   `event_fd` reflects `event_f_flags`, never the caller's open flags).
/// - Note: kernel fails open if this process dies abruptly (`SIGKILL`/OOM/`panic = "abort"`).
pub struct FanotifyGuard {
    fd: Arc<OwnedFd>,
    self_pid: u32,
}

impl FanotifyGuard {
    /// Initializes a `FAN_CLASS_CONTENT` `fanotify` group (requires `CAP_SYS_ADMIN` / root).
    ///
    /// # Errors
    /// Returns an error if `fanotify_init` fails.
    pub fn init() -> Result<Self> {
        let flags = libc::FAN_CLASS_CONTENT | libc::FAN_CLOEXEC | libc::FAN_NONBLOCK;
        let event_f_flags = u32::try_from(libc::O_RDONLY | libc::O_LARGEFILE | libc::O_CLOEXEC)
            .map_err(|_| MaloError::LevelUnavailable("drapeaux fanotify invalides".to_owned()))?;
        // SAFETY: syscall with constant valid flags; returned fd is immediately checked and wrapped in `OwnedFd`.
        let raw_fd = unsafe { libc::fanotify_init(flags, event_f_flags) };
        if raw_fd < 0 {
            return Err(MaloError::LevelUnavailable(format!(
                "fanotify_init refusé (CAP_SYS_ADMIN / CONFIG_FANOTIFY_ACCESS_PERMISSIONS requis) : {}",
                std::io::Error::last_os_error()
            )));
        }
        // SAFETY: `raw_fd >= 0` is uniquely owned by this struct.
        let fd = Arc::new(unsafe { OwnedFd::from_raw_fd(raw_fd) });
        Ok(Self {
            fd,
            self_pid: std::process::id(),
        })
    }

    fn open_nofollow_and_stat(
        c_path: &std::ffi::CStr,
        path: &Path,
        flags: libc::c_int,
        label: &str,
    ) -> Result<(OwnedFd, libc::stat)> {
        // SAFETY: `c_path` is a live NUL-terminated string; returned fd is wrapped in `OwnedFd`.
        let raw = unsafe { libc::open(c_path.as_ptr(), flags) };
        if raw < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ELOOP) {
                return Err(MaloError::SymlinkRejected(path.to_path_buf()));
            }
            return Err(MaloError::io(
                format!(
                    "open {label} {}",
                    strip_unsafe_display_chars(&path.display().to_string())
                ),
                err,
            ));
        }
        // SAFETY: `raw >= 0` is uniquely owned by `fd`.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        // SAFETY: zeroed `libc::stat` is valid to initialize via `fstat`.
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: `fd` is a valid open descriptor; `st` is writable memory.
        if unsafe { libc::fstat(fd.as_raw_fd(), &raw mut st) } != 0 {
            return Err(MaloError::io(
                format!("fstat {label} avant fanotify_mark"),
                std::io::Error::last_os_error(),
            ));
        }
        Ok((fd, st))
    }

    fn validate_mark_probe(
        probe_fd: &OwnedFd,
        probe_st: &libc::stat,
        path: &Path,
        extra_exclusions: &[PathBuf],
    ) -> Result<libc::mode_t> {
        let probe_type = probe_st.st_mode & libc::S_IFMT;
        if probe_type == libc::S_IFLNK {
            return Err(MaloError::SymlinkRejected(path.to_path_buf()));
        }
        if probe_type != libc::S_IFDIR && probe_type != libc::S_IFREG {
            return Err(MaloError::Policy(format!(
                "refus de poser fanotify_mark sur un fichier spécial : {}",
                strip_unsafe_display_chars(&path.display().to_string())
            )));
        }
        let canon = std::fs::read_link(format!("/proc/self/fd/{}", probe_fd.as_raw_fd())).map_err(
            |err| {
                MaloError::io(
                    format!(
                        "résolution /proc/self/fd pour {}",
                        strip_unsafe_display_chars(&path.display().to_string())
                    ),
                    err,
                )
            },
        )?;
        for exact in FORBIDDEN_MARK_EXACT_DIRS {
            if canon == Path::new(exact) {
                return Err(MaloError::Policy(format!(
                    "refus de poser fanotify_mark sur la racine système large {exact}"
                )));
            }
        }
        for forbidden in IMMUTABLE_SYSTEM_DIRS {
            if canon.starts_with(forbidden) {
                return Err(MaloError::Policy(format!(
                    "refus de poser fanotify_mark sur le dossier système/runtime immuable {forbidden}"
                )));
            }
        }
        if extra_exclusions
            .iter()
            .any(|excl| canon == *excl || canon.starts_with(excl))
        {
            return Err(MaloError::Policy(
                "refus de poser fanotify_mark sur un dossier/binaire runtime Malo".to_owned(),
            ));
        }
        if is_forbidden_pseudo_fs(probe_fd) {
            return Err(MaloError::Policy(
                "refus de poser fanotify_mark sur pseudo-filesystem noyau (procfs/sysfs/devtmpfs/cgroup)".to_owned(),
            ));
        }
        Ok(probe_type)
    }

    fn open_verified_mark_fd(
        path: &Path,
        extra_exclusions: &[PathBuf],
    ) -> Result<(OwnedFd, libc::stat)> {
        let c_path = path_to_cstring(path)?;
        // Step 1: Probe safely via `O_PATH | O_NOFOLLOW | O_CLOEXEC` (no side-effects on FIFOs,
        // devices, or pseudo-filesystems) and validate type, canonical path, and filesystem type.
        let (probe_fd, probe_st) = Self::open_nofollow_and_stat(
            &c_path,
            path,
            libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            "O_PATH|O_NOFOLLOW",
        )?;
        let probe_type = Self::validate_mark_probe(&probe_fd, &probe_st, path, extra_exclusions)?;

        // Step 2: Reopen WITHOUT `O_PATH` because Linux `fanotify_find_path(..., NULL)` calls
        // `fdget()`, which rejects `O_PATH` descriptors with `-EBADF` (`os error 9`).
        // Verify `(st_dev, st_ino, file_type)` match identically against `probe_fd` (0 TOCTOU).
        let is_dir = probe_type == libc::S_IFDIR;
        let open_flags = libc::O_RDONLY
            | libc::O_NOFOLLOW
            | libc::O_CLOEXEC
            | libc::O_NONBLOCK
            | if is_dir { libc::O_DIRECTORY } else { 0 };
        let (mark_fd, mark_st) =
            Self::open_nofollow_and_stat(&c_path, path, open_flags, "O_RDONLY|O_NOFOLLOW")?;
        if mark_st.st_dev != probe_st.st_dev
            || mark_st.st_ino != probe_st.st_ino
            || (mark_st.st_mode & libc::S_IFMT) != probe_type
        {
            return Err(MaloError::Policy(format!(
                "altération TOCTOU détectée avant fanotify_mark sur {}",
                strip_unsafe_display_chars(&path.display().to_string())
            )));
        }
        Ok((mark_fd, mark_st))
    }

    /// Adds a `FAN_OPEN_PERM` mark (plus `FAN_EVENT_ON_CHILD` on directories) directly on the
    /// verified `O_RDONLY | O_NOFOLLOW` descriptor (`pathname == NULL`, zero path TOCTOU, non-`O_PATH`).
    ///
    /// # Errors
    /// Returns an error on forbidden filesystems/paths, symlinks, NUL bytes, or `fanotify_mark` failure.
    pub fn mark_path(&self, path: &Path, extra_exclusions: &[PathBuf]) -> Result<()> {
        let (check_fd, st) = Self::open_verified_mark_fd(path, extra_exclusions)?;
        let is_dir = (st.st_mode & libc::S_IFMT) == libc::S_IFDIR;
        let mask = if is_dir {
            libc::FAN_OPEN_PERM | libc::FAN_ONDIR | libc::FAN_EVENT_ON_CHILD
        } else {
            libc::FAN_OPEN_PERM
        };
        let flags = libc::FAN_MARK_ADD | libc::FAN_MARK_DONT_FOLLOW;
        // SAFETY: `self.fd` and `check_fd` are live non-`O_PATH` descriptors; Linux `fanotify_mark`
        // supports `pathname == NULL` with an `O_RDONLY` `dirfd` to mark the exact opened inode.
        let rc = unsafe {
            libc::fanotify_mark(
                self.fd.as_raw_fd(),
                flags,
                mask,
                check_fd.as_raw_fd(),
                std::ptr::null(),
            )
        };
        if rc != 0 {
            return Err(MaloError::io(
                format!(
                    "fanotify_mark {}",
                    strip_unsafe_display_chars(&path.display().to_string())
                ),
                std::io::Error::last_os_error(),
            ));
        }
        Ok(())
    }

    /// Marks the filesystem superblock containing `path` directly on its verified
    /// `O_RDONLY | O_NOFOLLOW` descriptor (`pathname == NULL`, zero path TOCTOU, non-`O_PATH`) and
    /// returns `st.st_dev`. Uses `FAN_MARK_FILESYSTEM` (Linux >= 4.20) so events stay visible across
    /// private mount namespaces created by systemd `ProtectSystem=strict` / `ProtectHome=read-only`.
    ///
    /// # Errors
    /// Returns an error if `path` is a symlink, forbidden path, pseudo-FS, or `fanotify_mark` fails.
    pub fn mark_mount(&self, path: &Path, extra_exclusions: &[PathBuf]) -> Result<u64> {
        let (check_fd, st) = Self::open_verified_mark_fd(path, extra_exclusions)?;
        self.mark_verified_mount(&check_fd, path)?;
        #[allow(
            clippy::unnecessary_cast,
            reason = "st_dev varie selon l'architecture Linux"
        )]
        Ok(st.st_dev as u64)
    }

    /// Open **all** mount descriptors before marking any of them. Once directory
    /// opens are covered, reopening a second directory on the same superblock
    /// would otherwise wait forever for the not-yet-running permission loop.
    ///
    /// # Errors
    /// Rejects an unsafe path, a non-directory, or a failed kernel mark.
    pub fn mark_mounts(&self, paths: &[PathBuf], exclusions: &[PathBuf]) -> Result<usize> {
        let mut mounts = BTreeMap::new();
        for path in paths {
            let (fd, st) = Self::open_verified_mark_fd(path, exclusions)?;
            if st.st_mode & libc::S_IFMT != libc::S_IFDIR {
                return Err(MaloError::Policy(
                    "la règle dossier ne cible pas un répertoire".to_owned(),
                ));
            }
            mounts.entry(st.st_dev).or_insert((fd, path));
        }
        for (fd, path) in mounts.values() {
            self.mark_verified_mount(fd, path)?;
        }
        Ok(mounts.len())
    }

    fn mark_verified_mount(&self, check_fd: &OwnedFd, path: &Path) -> Result<()> {
        let flags = libc::FAN_MARK_ADD | libc::FAN_MARK_FILESYSTEM | libc::FAN_MARK_DONT_FOLLOW;
        // SAFETY: `self.fd` and `check_fd` are live non-`O_PATH` descriptors; `pathname == NULL`
        // marks the exact filesystem superblock backing `check_fd` without re-traversing paths.
        let rc = unsafe {
            libc::fanotify_mark(
                self.fd.as_raw_fd(),
                flags,
                libc::FAN_OPEN_PERM | libc::FAN_ONDIR,
                check_fd.as_raw_fd(),
                std::ptr::null(),
            )
        };
        if rc != 0 {
            return Err(MaloError::io(
                format!(
                    "fanotify_mark FAN_MARK_FILESYSTEM {}",
                    strip_unsafe_display_chars(&path.display().to_string())
                ),
                std::io::Error::last_os_error(),
            ));
        }
        Ok(())
    }

    /// Polls for a single permission event with timeout (ms), strictly validating metadata headers.
    ///
    /// # Errors
    /// Returns an error if `poll`, `read`, or metadata header validation fails.
    pub fn poll_next(&self, timeout_ms: i32) -> Result<PollOutcome> {
        let mut pfd = libc::pollfd {
            fd: self.fd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: `pfd` references a valid single `pollfd` entry for `self.fd`.
        let ready = unsafe { libc::poll(&raw mut pfd, 1, timeout_ms) };
        if ready == 0 {
            return Ok(PollOutcome::Timeout);
        }
        if ready < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                return Ok(PollOutcome::Timeout);
            }
            return Err(MaloError::io("poll fanotify", err));
        }

        let mut meta = libc::fanotify_event_metadata {
            event_len: 0,
            vers: 0,
            reserved: 0,
            metadata_len: 0,
            mask: 0,
            fd: -1,
            pid: 0,
        };
        let meta_size = std::mem::size_of::<libc::fanotify_event_metadata>();
        // SAFETY: reads at most `size_of::<fanotify_event_metadata>()` bytes into aligned stack struct.
        let n = unsafe {
            libc::read(
                self.fd.as_raw_fd(),
                std::ptr::from_mut(&mut meta).cast::<libc::c_void>(),
                meta_size,
            )
        };
        if n < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::WouldBlock
                || err.kind() == std::io::ErrorKind::Interrupted
            {
                return Ok(PollOutcome::Timeout);
            }
            return Err(MaloError::io("read fanotify", err));
        }
        if usize::try_from(n).unwrap_or(0) < meta_size {
            return Ok(PollOutcome::Timeout);
        }
        if meta.vers != libc::FANOTIFY_METADATA_VERSION
            || usize::from(meta.metadata_len) < meta_size
            || usize::try_from(meta.event_len).unwrap_or(0) != meta_size
        {
            if meta.fd >= 0 {
                // SAFETY: `meta.fd >= 0` was returned exclusively by the kernel; close it via RAII.
                let _leaked = unsafe { OwnedFd::from_raw_fd(meta.fd) };
            }
            return Err(MaloError::Policy(
                "en-tête fanotify_event_metadata invalide ou version incompatible".to_owned(),
            ));
        }

        // Always wrap `meta.fd` immediately if non-negative (even on `FAN_Q_OVERFLOW`) so zero fd leaks.
        let wrapped_fd = if meta.fd >= 0 {
            // SAFETY: `meta.fd >= 0` was just returned exclusively for this event.
            Some(unsafe { OwnedFd::from_raw_fd(meta.fd) })
        } else {
            None
        };

        if (meta.mask & libc::FAN_Q_OVERFLOW) != 0 {
            return Ok(PollOutcome::QueueOverflow);
        }
        let Some(event_fd) = wrapped_fd else {
            return Err(MaloError::Policy(
                "événement fanotify sans descripteur valide hors FAN_Q_OVERFLOW".to_owned(),
            ));
        };

        let pid = u32::try_from(meta.pid).unwrap_or(0);
        let resolved_path =
            std::fs::read_link(format!("/proc/self/fd/{}", event_fd.as_raw_fd())).ok();

        Ok(PollOutcome::Event(PendingFanotifyEvent {
            fanotify_fd: Arc::clone(&self.fd),
            event_fd,
            responded: false,
            pid,
            // Fail-closed: `FAN_OPEN_PERM` does not expose caller open flags (`O_WRONLY`/`O_RDWR`).
            access: AccessKind::Write,
            resolved_path,
        }))
    }

    #[must_use]
    pub fn is_self(&self, event: &PendingFanotifyEvent) -> bool {
        event.pid == self.self_pid
    }
}

fn drop_privileges_ordered(uid: u32, gid: u32) -> std::io::Result<()> {
    // SAFETY: called strictly from `CommandExt::pre_exec` between `fork` and `exec` while still root;
    // strict POSIX order is `setgroups(0, null)` -> `setgid(gid)` -> `setuid(uid)` followed by
    // `PR_SET_NO_NEW_PRIVS` and `PR_SET_DUMPABLE=0`.
    if unsafe { libc::setgroups(0, std::ptr::null()) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: still root before dropping UID; sets primary GID permanently.
    if unsafe { libc::setgid(gid) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: final step dropping UID permanently; subsequent privileged calls fail.
    if unsafe { libc::setuid(uid) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `prctl(PR_SET_NO_NEW_PRIVS, 1)` is async-signal-safe and prevents privilege re-escalation.
    let _ = unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
    // SAFETY: `prctl(PR_SET_DUMPABLE, 0)` deters ptrace attachment by same-UID peers.
    let _ = unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) };
    Ok(())
}

fn path_to_cstring(path: &Path) -> Result<std::ffi::CString> {
    use std::os::unix::ffi::OsStrExt;
    std::ffi::CString::new(path.as_os_str().as_bytes()).map_err(|_| MaloError::InvalidPath {
        path: strip_unsafe_display_chars(&path.display().to_string()),
        reason: "octet NUL interdit dans un chemin fanotify".to_owned(),
    })
}

/// Validates privilege-drop target and executable safety before spawning `malo popup` as root.
fn validate_popup_spawn_params(
    malo_exe: &Path,
    target_uid_gid: Option<(u32, u32)>,
) -> Result<Option<(u32, u32)>> {
    use std::os::unix::fs::MetadataExt;
    if !is_root() {
        return Ok(None);
    }
    let Some((uid, gid)) = target_uid_gid else {
        return Err(MaloError::Policy(
            "refus d'exécuter malo popup en root sans UID/GID cible".to_owned(),
        ));
    };
    if uid == 0 || gid == 0 {
        return Err(MaloError::Policy(
            "refus d'exécuter malo popup avec UID 0 ou GID 0".to_owned(),
        ));
    }
    let meta = std::fs::symlink_metadata(malo_exe)
        .map_err(|err| MaloError::io("stat binaire malo pour popup", err))?;
    if meta.file_type().is_symlink()
        || !meta.file_type().is_file()
        || meta.uid() != 0
        || meta.nlink() != 1
        || (meta.mode() & 0o022 != 0)
    {
        return Err(MaloError::Policy(
            "binaire malo non sécurisé pour exécution depuis le démon root".to_owned(),
        ));
    }
    Ok(Some((uid, gid)))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PopupStdioMode {
    Approval,
    ApprovalNotify,
    SecretPrompt,
    SshHostPrompt,
}

impl PopupStdioMode {
    #[must_use]
    pub const fn cli_flag(self) -> &'static str {
        match self {
            Self::Approval => "--stdio-approval",
            Self::ApprovalNotify => "--stdio-approval-notify",
            Self::SecretPrompt => "--stdio-secret-prompt",
            Self::SshHostPrompt => "--stdio-ssh-host-prompt",
        }
    }
}

/// Spawns `malo popup --stdio-approval` over anonymous OS pipes (`O_CLOEXEC`), dropping privileges
/// completely (`uid`, `gid`, **and `groups(&[])`**) if running as root, passing ONLY explicit
/// caller display environment (never copying root's `HOME`/`DBUS`/`PATH`), writing stdin and
/// draining stdout concurrently to avoid the 64 KiB pipe deadlock, and requiring `status.success()`.
///
/// # Errors
/// Returns an error if privilege validation, spawn, timeout, or non-zero exit occurs.
pub fn spawn_popup_stdio<F>(
    malo_exe: &Path,
    target_uid_gid: Option<(u32, u32)>,
    caller_display_env: &[(&str, &str)],
    request_frame: &[u8],
    timeout_secs: u64,
    on_pid_change: F,
) -> Result<Vec<u8>>
where
    F: FnMut(u32, bool),
{
    let mut reply = spawn_popup_mode_stdio(
        malo_exe,
        PopupStdioMode::Approval,
        target_uid_gid,
        caller_display_env,
        request_frame,
        timeout_secs,
        on_pid_change,
    )?;
    Ok(std::mem::take(&mut *reply))
}

fn filter_validated_display_env(
    caller_display_env: &[(&str, &str)],
    target_uid_gid: Option<(u32, u32)>,
) -> Result<Vec<(&'static str, String)>> {
    let mut out = Vec::new();
    let mut seen_display = false;
    let mut seen_wayland = false;
    let mut seen_runtime = false;
    let mut seen_xauth = false;

    for &(key, val) in caller_display_env {
        match key {
            "DISPLAY" if !seen_display && is_valid_x11_display(val) => {
                seen_display = true;
                out.push(("DISPLAY", val.to_owned()));
            }
            "WAYLAND_DISPLAY" if !seen_wayland && is_valid_wayland_display(val) => {
                seen_wayland = true;
                out.push(("WAYLAND_DISPLAY", val.to_owned()));
            }
            "XDG_RUNTIME_DIR" if !seen_runtime => {
                let valid = if let Some((uid, _)) = target_uid_gid {
                    is_allowed_runtime_dir_for_uid(val, uid, detect_wsl2())
                } else {
                    malo_core::paths::validate_xdg_abs_path(
                        val,
                        malo_core::paths::OsPathFlavor::Linux,
                    )
                    .is_ok()
                        && crate::fs_safe::validate_secure_dir(Path::new(val)).is_ok()
                };
                if valid {
                    seen_runtime = true;
                    out.push(("XDG_RUNTIME_DIR", val.to_owned()));
                }
            }
            "XAUTHORITY" if !seen_xauth => {
                let owner_uid = target_uid_gid.map_or_else(crate::current_euid, |(u, _)| u);
                if is_valid_xauthority_for_uid(Path::new(val), owner_uid) {
                    seen_xauth = true;
                    out.push(("XAUTHORITY", val.to_owned()));
                }
            }
            _ => {}
        }
    }

    if !seen_display && !seen_wayland {
        return Err(MaloError::LevelUnavailable(
            "aucune variable d'affichage locale valide (DISPLAY/WAYLAND_DISPLAY) — refus fail-closed"
                .to_owned(),
        ));
    }
    Ok(out)
}

fn is_user_session_socket(path: &Path, uid: u32) -> bool {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_socket() && m.uid() == uid)
}

fn child_is_single_thread_zombie(pid: u32) -> Option<bool> {
    let mut buf = Vec::new();
    std::fs::File::open(format!("/proc/{pid}/status"))
        .ok()?
        .take(8_192)
        .read_to_end(&mut buf)
        .ok()?;
    let status = String::from_utf8_lossy(&buf);
    let mut state_is_dead = None;
    let mut thread_count = None;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("State:") {
            let code = rest.trim_start().chars().next();
            state_is_dead = code.map(|c| matches!(c, 'Z' | 'X'));
        } else if let Some(rest) = line.strip_prefix("Threads:") {
            thread_count = rest.trim().parse::<u64>().ok();
        }
    }
    Some(state_is_dead? && thread_count? == 1)
}

fn kill_child_process_group(
    child: &mut std::process::Child,
) -> std::io::Result<std::process::ExitStatus> {
    if let Ok(pgid) = i32::try_from(child.id())
        && pgid > 1
    {
        // SAFETY: `child` called `setpgid(0, 0)` in `pre_exec` and has not yet been reaped,
        // so `-pgid` (`pgid > 1`) targets exclusively the child process group.
        unsafe {
            let _ = libc::kill(-pgid, libc::SIGKILL);
        }
    }
    let _ = child.kill();
    child.wait()
}

fn prepare_popup_child(drop_ids: Option<(u32, u32)>) -> std::io::Result<()> {
    // SAFETY: `setpgid(0, 0)` is async-signal-safe and isolates the popup in its own process group.
    if unsafe { libc::setpgid(0, 0) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    if let Some((uid, gid)) = drop_ids {
        drop_privileges_ordered(uid, gid)?;
    }
    Ok(())
}

fn wait_popup_child(
    child: &mut std::process::Child,
    child_pid: u32,
    deadline: std::time::Instant,
) -> Result<std::process::ExitStatus> {
    loop {
        match child_is_single_thread_zombie(child_pid) {
            Some(true) => {
                return kill_child_process_group(child)
                    .map_err(|err| MaloError::io("wait malo popup", err));
            }
            Some(false) => {}
            None => match child.try_wait() {
                Ok(Some(status)) => return Ok(status),
                Ok(None) => {}
                Err(err) => {
                    let _ = kill_child_process_group(child);
                    return Err(MaloError::io("wait malo popup", err));
                }
            },
        }
        if std::time::Instant::now() >= deadline {
            let _ = kill_child_process_group(child);
            return Err(MaloError::Policy(
                "timeout pop-up dépassé (fail-closed)".to_owned(),
            ));
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
}

fn collect_popup_stdio(
    writer_rx: Option<std::sync::mpsc::Receiver<std::io::Result<()>>>,
    reader_rx: Option<std::sync::mpsc::Receiver<zeroize::Zeroizing<Vec<u8>>>>,
    wait_res: Result<std::process::ExitStatus>,
    deadline: std::time::Instant,
) -> Result<zeroize::Zeroizing<Vec<u8>>> {
    if let Some(wrx) = writer_rx {
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        match wrx.recv_timeout(remaining) {
            Ok(Ok(())) => {}
            Ok(Err(_)) | Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                return Err(MaloError::Policy(
                    "échec d'écriture de la demande vers malo popup (fail-closed)".to_owned(),
                ));
            }
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                return Err(wait_res.err().unwrap_or_else(|| {
                    MaloError::Policy("timeout pop-up dépassé (fail-closed)".to_owned())
                }));
            }
        }
    }

    let reply = match reader_rx {
        Some(rrx) => {
            let remaining = deadline.saturating_duration_since(std::time::Instant::now());
            match rrx.recv_timeout(remaining) {
                Ok(reply) => reply,
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                    return Err(MaloError::Policy("thread lecture popup paniqué".to_owned()));
                }
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                    return Err(wait_res.err().unwrap_or_else(|| {
                        MaloError::Policy("timeout pop-up dépassé (fail-closed)".to_owned())
                    }));
                }
            }
        }
        None => zeroize::Zeroizing::new(Vec::new()),
    };

    let status = wait_res?;
    if !status.success() {
        return Err(MaloError::Policy(format!(
            "malo popup s'est terminé en erreur ({status}) — refus fail-closed"
        )));
    }
    Ok(reply)
}

/// Spawns `malo popup --stdio-approval` or `malo popup --stdio-secret-prompt` over anonymous pipes,
/// validating every display variable before forwarding and zeroizing buffers on drop.
///
/// # Errors
/// Returns an error if privilege/display validation, spawn, timeout, or non-zero exit occurs.
pub fn spawn_popup_mode_stdio<F>(
    malo_exe: &Path,
    mode: PopupStdioMode,
    target_uid_gid: Option<(u32, u32)>,
    caller_display_env: &[(&str, &str)],
    request_frame: &[u8],
    timeout_secs: u64,
    mut on_pid_change: F,
) -> Result<zeroize::Zeroizing<Vec<u8>>>
where
    F: FnMut(u32, bool),
{
    use std::io::Write;
    use std::os::unix::process::CommandExt;
    use std::process::{Command, Stdio};
    use zeroize::Zeroizing;

    let drop_ids = validate_popup_spawn_params(malo_exe, target_uid_gid)?;
    let safe_display = filter_validated_display_env(caller_display_env, target_uid_gid)?;
    let max_reply_bytes =
        4_u64.saturating_add(u64::try_from(MAX_IPC_FRAME_BYTES).unwrap_or(65_536));
    if u64::try_from(request_frame.len()).unwrap_or(u64::MAX) > max_reply_bytes {
        return Err(MaloError::Ipc(
            "trame de demande pop-up trop volumineuse".to_owned(),
        ));
    }

    // Allow full toast phase + full popup phase (`2 * timeout + 15 s`) so clicking a notification
    // never suffers premature parent timeout while the user reviews the full approval window.
    // Validate before spawning the child process, invoking `on_pid_change`, or starting I/O threads.
    let deadline = timeout_secs
        .checked_mul(2)
        .and_then(|v| v.checked_add(15))
        .and_then(|secs| {
            std::time::Instant::now().checked_add(std::time::Duration::from_secs(secs))
        })
        .ok_or_else(|| {
            MaloError::Policy("calcul de deadline pop-up invalide (fail-closed)".to_owned())
        })?;

    let mut cmd = Command::new(malo_exe);
    cmd.arg("popup")
        .arg(mode.cli_flag())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());

    cmd.env_clear();
    cmd.env("PATH", "/usr/bin:/bin");
    for (key, val) in &safe_display {
        cmd.env(key, val);
    }

    // Never inherit arbitrary bus addresses from an agent or the root service.
    // For an official request use the authenticated user's standard session bus.
    if mode == PopupStdioMode::ApprovalNotify {
        let uid = drop_ids.map_or_else(crate::current_euid, |(uid, _)| uid);
        let bus = format!("/run/user/{uid}/bus");
        if is_user_session_socket(Path::new(&bus), uid) {
            cmd.env("DBUS_SESSION_BUS_ADDRESS", format!("unix:path={bus}"));
        }
    }

    // Place child in its own process group (`setpgid(0, 0)`) and drop privileges if running as root.
    // SAFETY: `pre_exec` executes async-signal-safe `prepare_popup_child` between fork and exec.
    unsafe {
        cmd.pre_exec(move || prepare_popup_child(drop_ids));
    }

    let mut child = cmd
        .spawn()
        .map_err(|err| MaloError::io("spawn malo popup", err))?;
    let child_pid = child.id();
    on_pid_change(child_pid, true);

    let frame_owned = Zeroizing::new(request_frame.to_vec());
    let writer_rx = child.stdin.take().map(|mut stdin| {
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        std::thread::spawn(move || {
            let res = stdin.write_all(&frame_owned).and_then(|()| stdin.flush());
            let _ = tx.send(res);
        });
        rx
    });

    let reader_rx = child.stdout.take().map(|stdout| {
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        std::thread::spawn(move || {
            let mut reply = Zeroizing::new(Vec::with_capacity(512));
            let _ = stdout.take(max_reply_bytes).read_to_end(&mut reply);
            let _ = tx.send(reply);
        });
        rx
    });

    let wait_res = wait_popup_child(&mut child, child_pid, deadline);
    on_pid_change(child_pid, false);
    collect_popup_stdio(writer_rx, reader_rx, wait_res, deadline)
}

#[cfg(test)]
mod tests {
    use super::*;

    type TestResult = std::result::Result<(), Box<dyn std::error::Error>>;

    #[test]
    fn rejects_procfs_and_reads_own_process_info() {
        assert!(is_procfs_path(Path::new("/proc")));
        assert!(is_procfs_path(Path::new("/proc/self/environ")));
        assert!(!is_procfs_path(Path::new("/tmp/proc_fake")));

        let info = read_process_info(std::process::id());
        assert_eq!(info.pid, std::process::id());
        assert_ne!(info.name, "");
    }

    #[test]
    fn peer_creds_on_socketpair_matches_current_uid() -> TestResult {
        let (a, _b) = UnixStream::pair()?;
        let creds = ipc_peer_creds(&a)?;
        assert_eq!(creds.uid, get_euid());
        assert!(creds.pid.is_some());
        Ok(())
    }

    #[test]
    fn validate_killswitch_detects_missing_and_symlink() -> TestResult {
        let tmp = tempfile::tempdir()?;
        let missing = tmp.path().join("disable");
        assert_eq!(
            crate::fs_safe::validate_unix_killswitch(&missing, get_euid()),
            KillswitchStatus::Inactive
        );

        let target = tmp.path().join("real");
        std::fs::write(&target, "")?;
        let link = tmp.path().join("disable");
        std::os::unix::fs::symlink(&target, &link)?;
        assert!(matches!(
            crate::fs_safe::validate_unix_killswitch(&link, get_euid()),
            KillswitchStatus::TamperedOrInvalid { .. }
        ));
        Ok(())
    }

    #[test]
    fn probe_fanotify_runs_without_root() {
        let probe = probe_fanotify_support();
        assert_ne!(probe.detail, "");
    }

    #[test]
    fn open_verified_mark_fd_returns_non_o_path_fd_and_rejects_symlinks_and_pseudo_fs() -> TestResult
    {
        // `/tmp` peut être en `tmpfs` (refusé par `is_forbidden_pseudo_fs`).
        let tmp_dir = tempfile::tempdir()?;
        let tmp_is_tmpfs = std::fs::File::open(tmp_dir.path())
            .map(OwnedFd::from)
            .is_ok_and(|fd| is_forbidden_pseudo_fs(&fd));
        let workspace_target = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target");
        let real_tmp = if tmp_is_tmpfs && workspace_target.is_dir() {
            tempfile::tempdir_in(workspace_target)?
        } else {
            tmp_dir
        };
        let dir_path = real_tmp.path().join("protege");
        std::fs::create_dir(&dir_path)?;
        let file_path = dir_path.join("secret.txt");
        std::fs::write(&file_path, "synth")?;
        let link_path = real_tmp.path().join("link");
        std::os::unix::fs::symlink(&file_path, &link_path)?;

        let dir_fd = OwnedFd::from(std::fs::File::open(&dir_path)?);
        if !is_forbidden_pseudo_fs(&dir_fd) {
            for target in [&dir_path, &file_path] {
                let (fd, _st) = FanotifyGuard::open_verified_mark_fd(target, &[])?;
                // SAFETY: `fd` is a valid open descriptor owned by this test.
                let fl = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFL) };
                assert!(fl >= 0);
                assert_eq!(
                    fl & libc::O_PATH,
                    0,
                    "fanotify_mark rejette O_PATH avec -EBADF ; le fd doit être O_RDONLY"
                );
            }
        }

        assert!(matches!(
            FanotifyGuard::open_verified_mark_fd(&link_path, &[]),
            Err(MaloError::SymlinkRejected(_))
        ));
        assert!(FanotifyGuard::open_verified_mark_fd(Path::new("/proc/version"), &[]).is_err());
        assert!(FanotifyGuard::open_verified_mark_fd(Path::new("/"), &[]).is_err());
        Ok(())
    }

    #[test]
    fn wslg_runtime_dir_is_strictly_gated_on_wsl2_and_uid() {
        let uid = get_euid();
        assert!(is_allowed_runtime_dir_for_uid(
            &format!("/run/user/{uid}"),
            uid,
            false
        ));
        assert!(!is_allowed_runtime_dir_for_uid(
            "/mnt/wslg/runtime-dir",
            uid,
            false
        ));
        assert!(!is_allowed_runtime_dir_for_uid("/tmp", uid, true));
        assert!(!is_allowed_runtime_dir_for_uid(
            "/mnt/wslg/runtime-dir/extra",
            uid,
            true
        ));
        assert!(!is_allowed_runtime_dir_for_uid(
            &format!("/run/user/{}", uid.saturating_add(1)),
            uid,
            true
        ));
        if detect_wsl2() && Path::new("/mnt/wslg/runtime-dir").is_dir() {
            assert!(is_allowed_runtime_dir_for_uid(
                "/mnt/wslg/runtime-dir",
                uid,
                true
            ));
        }
    }
}
