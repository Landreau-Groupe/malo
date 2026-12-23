use std::ffi::{OsStr, c_void};
use std::io::{Read, Write};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;
use std::path::Path;

use malo_core::error::{MaloError, Result};
use malo_core::hex::sha256_hex;
use malo_core::sanitize::{is_strict_printable_ascii, strip_unsafe_display_chars};
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_BROKEN_PIPE, ERROR_PIPE_BUSY, ERROR_PIPE_CONNECTED, ERROR_SUCCESS,
    GENERIC_READ, GENERIC_WRITE, GetLastError, HANDLE, HLOCAL, INVALID_HANDLE_VALUE, LocalFree,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo,
    SDDL_REVISION_1, SE_FILE_OBJECT,
};
use windows_sys::Win32::Security::{
    GetTokenInformation, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
    SECURITY_ATTRIBUTES, TOKEN_ELEVATION, TOKEN_QUERY, TOKEN_USER, TokenElevation, TokenUser,
};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, CreateFileW, FILE_ATTRIBUTE_DIRECTORY,
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OPEN_REPARSE_POINT,
    FlushFileBuffers, GetFileInformationByHandle, LOCKFILE_EXCLUSIVE_LOCK, LockFileEx,
    OPEN_EXISTING, PIPE_ACCESS_DUPLEX, ReadFile, SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT,
    UnlockFileEx, WriteFile,
};
use windows_sys::Win32::System::Console::{
    CONSOLE_MODE, ENABLE_ECHO_INPUT, GetConsoleMode, GetStdHandle, STD_INPUT_HANDLE, SetConsoleMode,
};
use windows_sys::Win32::System::IO::OVERLAPPED;
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, GetNamedPipeClientProcessId,
    PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT, WaitNamedPipeW,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION,
    QueryFullProcessImageNameW,
};

use crate::{KillswitchStatus, ProcessInfo};

/// Immutable Level 3 kill-switch path on Windows (`%ProgramData%\Malo\disable`, Admin/SYSTEM DACL).
pub const LEVEL3_KILLSWITCH_PATH: &str = r"C:\ProgramData\Malo\disable";
const LOCAL_SYSTEM_SID: &str = "S-1-5-18";
const BUILTIN_ADMINS_SID: &str = "S-1-5-32-544";
const NAMED_PIPE_BUF_BYTES: u32 = 65_536;
const NAMED_PIPE_DEFAULT_TIMEOUT_MS: u32 = 5_000;

struct OwnedWinHandle(HANDLE);

impl OwnedWinHandle {
    fn from_raw(raw: HANDLE) -> Option<Self> {
        if raw.is_null() || raw == INVALID_HANDLE_VALUE {
            None
        } else {
            Some(Self(raw))
        }
    }

    const fn as_raw(&self) -> HANDLE {
        self.0
    }
}

impl Drop for OwnedWinHandle {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            // SAFETY: `self.0` is an exclusively owned valid Win32 handle.
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

struct LocalAllocGuard(HLOCAL);

impl LocalAllocGuard {
    const fn new(ptr: HLOCAL) -> Self {
        Self(ptr)
    }

    const fn as_ptr(&self) -> HLOCAL {
        self.0
    }
}

impl Drop for LocalAllocGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` was allocated by a Win32 API requiring `LocalFree`.
            unsafe {
                let _ = LocalFree(self.0);
            }
        }
    }
}

fn to_wide_null(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(Some(0)).collect()
}

fn wide_ptr_to_string(ptr: *const u16) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let mut buf = Vec::with_capacity(64);
    for idx in 0..4_096_usize {
        // SAFETY: `ptr` points to a NUL-terminated UTF-16 string returned by Win32; `idx` advances
        // strictly within the live allocation until the NUL terminator or the 4096-unit cap.
        let elem = unsafe { ptr.add(idx) };
        // SAFETY: `elem` points to a readable aligned `u16` inside the same Win32 allocation.
        let unit = unsafe { *elem };
        if unit == 0 {
            break;
        }
        buf.push(unit);
    }
    String::from_utf16_lossy(&buf)
}

fn sid_ptr_to_string(sid: PSID) -> Result<String> {
    if sid.is_null() {
        return Err(MaloError::Ipc("SID Windows nul".to_owned()));
    }
    let mut wide_ptr: *mut u16 = std::ptr::null_mut();
    // SAFETY: `sid` is a valid non-null Win32 SID pointer; `wide_ptr` receives a `LocalAlloc` buffer.
    let ok = unsafe { ConvertSidToStringSidW(sid, &raw mut wide_ptr) };
    if ok == 0 || wide_ptr.is_null() {
        return Err(MaloError::io(
            "ConvertSidToStringSidW",
            std::io::Error::last_os_error(),
        ));
    }
    let _guard = LocalAllocGuard::new(wide_ptr.cast::<c_void>());
    Ok(wide_ptr_to_string(wide_ptr))
}

fn open_current_process_token() -> Result<OwnedWinHandle> {
    // SAFETY: `GetCurrentProcess` returns a pseudo-handle requiring no cleanup.
    let proc_handle = unsafe { GetCurrentProcess() };
    let mut raw_token: HANDLE = std::ptr::null_mut();
    // SAFETY: `proc_handle` is the current process pseudo-handle; `raw_token` is a valid out-pointer.
    let ok = unsafe { OpenProcessToken(proc_handle, TOKEN_QUERY, &raw mut raw_token) };
    if ok == 0 {
        return Err(MaloError::io(
            "OpenProcessToken",
            std::io::Error::last_os_error(),
        ));
    }
    OwnedWinHandle::from_raw(raw_token)
        .ok_or_else(|| MaloError::Policy("handle de jeton Windows invalide".to_owned()))
}

/// Builds a validated per-SID Windows Named Pipe path (`\\.\pipe\malo-<SID>`).
/// Avoids username collisions across local/domain accounts.
///
/// # Errors
/// Returns an error if `sid` is empty or contains invalid characters.
pub fn named_pipe_path_for_sid(sid: &str) -> Result<String> {
    if sid.is_empty()
        || sid.len() > 128
        || !sid.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        return Err(MaloError::Ipc(
            "SID Windows invalide pour Named Pipe".to_owned(),
        ));
    }
    Ok(format!(r"\\.\pipe\malo-{sid}"))
}

/// Queries the current Windows user SID string (e.g. `S-1-5-21-...`) via `GetTokenInformation(TokenUser)`.
///
/// # Errors
/// Returns an error if querying the process token or converting the SID fails.
pub fn current_user_sid_string() -> Result<String> {
    let token = open_current_process_token()?;
    let mut needed = 0_u32;
    // SAFETY: probing required buffer length with null buffer and zero length is documented Win32 behavior.
    let _ = unsafe {
        GetTokenInformation(
            token.as_raw(),
            TokenUser,
            std::ptr::null_mut(),
            0,
            &raw mut needed,
        )
    };
    if needed == 0 || needed > 65_536 {
        return Err(MaloError::Ipc(
            "taille TokenUser Windows invalide".to_owned(),
        ));
    }
    let words = usize::try_from(needed)
        .unwrap_or(0)
        .div_ceil(std::mem::size_of::<u64>())
        .max(1);
    let mut aligned_buf = vec![0_u64; words];
    let buf_bytes = u32::try_from(aligned_buf.len().saturating_mul(std::mem::size_of::<u64>()))
        .unwrap_or(needed);
    let mut returned = 0_u32;
    // SAFETY: `aligned_buf` is 8-byte aligned and holds at least `needed` writable bytes.
    let ok = unsafe {
        GetTokenInformation(
            token.as_raw(),
            TokenUser,
            aligned_buf.as_mut_ptr().cast::<c_void>(),
            buf_bytes,
            &raw mut returned,
        )
    };
    if ok == 0 || usize::try_from(returned).unwrap_or(0) < std::mem::size_of::<TOKEN_USER>() {
        return Err(MaloError::io(
            "GetTokenInformation(TokenUser)",
            std::io::Error::last_os_error(),
        ));
    }
    // SAFETY: `aligned_buf` is 8-byte aligned and initialized with a valid `TOKEN_USER` structure.
    let token_user = unsafe { std::ptr::read(aligned_buf.as_ptr().cast::<TOKEN_USER>()) };
    sid_ptr_to_string(token_user.User.Sid)
}

/// Resolves the deterministic local Named Pipe path (`\\.\pipe\malo-<SID>` or scoped by `socket_hint`).
///
/// # Errors
/// Returns an error if the current user SID cannot be queried or validated.
pub fn resolve_named_pipe_path(socket_hint: &Path) -> Result<String> {
    let sid = current_user_sid_string()?;
    let base = named_pipe_path_for_sid(&sid)?;
    if socket_hint.as_os_str().is_empty() {
        return Ok(base);
    }
    let digest = sha256_hex(socket_hint.to_string_lossy().as_bytes());
    let suffix = digest.get(..12).unwrap_or(&digest);
    Ok(format!("{base}-{suffix}"))
}

/// Queries native Win32 token elevation via `OpenProcessToken` + `GetTokenInformation(TokenElevation)`.
#[must_use]
pub fn is_elevated() -> Option<bool> {
    let token = open_current_process_token().ok()?;
    let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
    let mut ret_len = 0_u32;
    let size = u32::try_from(std::mem::size_of::<TOKEN_ELEVATION>()).ok()?;
    // SAFETY: `token` is a live handle and `elevation` is a valid aligned out-struct of size `size`.
    let ok = unsafe {
        GetTokenInformation(
            token.as_raw(),
            TokenElevation,
            std::ptr::from_mut(&mut elevation).cast::<c_void>(),
            size,
            &raw mut ret_len,
        )
    };
    if ok == 0 {
        return None;
    }
    Some(elevation.TokenIsElevated != 0)
}

#[must_use]
pub fn has_gui_session() -> bool {
    std::env::var_os("SESSIONNAME").is_some_and(|v| {
        let s = v.to_string_lossy();
        !s.is_empty() && !s.eq_ignore_ascii_case("Services")
    }) && std::env::var_os("SSH_TTY").is_none()
        && std::env::var_os("SSH_CONNECTION").is_none()
        && std::env::var_os("SSH_CLIENT").is_none()
}

/// Queries live Windows process image path via `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)`
/// and `QueryFullProcessImageNameW`.
#[must_use]
pub fn read_process_info(pid: u32) -> ProcessInfo {
    // SAFETY: `OpenProcess` with `PROCESS_QUERY_LIMITED_INFORMATION` is read-only and checked for null.
    let raw = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    let Some(handle) = OwnedWinHandle::from_raw(raw) else {
        return ProcessInfo {
            pid,
            ppid: 0,
            uid: None,
            gid: None,
            name: "processus Windows".to_owned(),
            cmdline_untrusted: String::new(),
        };
    };

    let mut buf = vec![0_u16; 1_024];
    let mut len = u32::try_from(buf.len()).unwrap_or(1_024);
    // SAFETY: `handle` is live and `buf` has writable capacity `len` UTF-16 code units.
    let ok =
        unsafe { QueryFullProcessImageNameW(handle.as_raw(), 0, buf.as_mut_ptr(), &raw mut len) };
    if ok == 0 || len == 0 {
        return ProcessInfo {
            pid,
            ppid: 0,
            uid: None,
            gid: None,
            name: "processus Windows".to_owned(),
            cmdline_untrusted: String::new(),
        };
    }
    let used = usize::try_from(len).unwrap_or(0).min(buf.len());
    let full_path =
        strip_unsafe_display_chars(&String::from_utf16_lossy(buf.get(..used).unwrap_or(&[])));
    let name = Path::new(&full_path)
        .file_name()
        .and_then(|n| n.to_str())
        .map(strip_unsafe_display_chars)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "processus Windows".to_owned());

    ProcessInfo {
        pid,
        ppid: 0,
        uid: None,
        gid: None,
        name,
        cmdline_untrusted: full_path,
    }
}

/// Verifies on an already-open Win32 file handle that it is a regular non-reparse file with `nNumberOfLinks == 1`.
///
/// # Errors
/// Returns an error if `GetFileInformationByHandle` fails, the handle is a reparse point/directory,
/// or hard-link count is not 1.
pub fn verify_handle_regular_and_nlink1(file: &std::fs::File, path: &Path) -> Result<()> {
    let mut info = std::mem::MaybeUninit::<BY_HANDLE_FILE_INFORMATION>::zeroed();
    let handle = file.as_raw_handle().cast::<c_void>();
    // SAFETY: `handle` is borrowed from a live `std::fs::File`; `info` is valid aligned out-memory.
    let ok = unsafe { GetFileInformationByHandle(handle, info.as_mut_ptr()) };
    if ok == 0 {
        return Err(MaloError::io(
            format!(
                "GetFileInformationByHandle {}",
                strip_unsafe_display_chars(&path.display().to_string())
            ),
            std::io::Error::last_os_error(),
        ));
    }
    // SAFETY: `GetFileInformationByHandle` returned non-zero and initialized `info`.
    let info = unsafe { info.assume_init() };
    if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        return Err(MaloError::SymlinkRejected(path.to_path_buf()));
    }
    if (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 {
        return Err(MaloError::InvalidPath {
            path: strip_unsafe_display_chars(&path.display().to_string()),
            reason: "fichier régulier attendu (répertoire refusé)".to_owned(),
        });
    }
    if info.nNumberOfLinks != 1 {
        return Err(MaloError::Policy(format!(
            "lien physique multiple (nNumberOfLinks={}) refusé sur {}",
            info.nNumberOfLinks,
            strip_unsafe_display_chars(&path.display().to_string())
        )));
    }
    Ok(())
}

/// Applies `FILE_FLAG_OPEN_REPARSE_POINT` on `OpenOptions` so symlinks/junctions are never followed silently.
pub fn apply_open_reparse_flag(opts: &mut std::fs::OpenOptions) {
    opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
}

/// Acquires a blocking exclusive Win32 file lock (`LockFileEx`) on the entire file.
///
/// # Errors
/// Returns an error if `LockFileEx` fails.
pub fn lock_file_exclusive(file: &std::fs::File) -> Result<()> {
    // SAFETY: `OVERLAPPED` is a plain C struct where all-zeroes represents offset 0 and no event handle.
    let mut ov: OVERLAPPED = unsafe { std::mem::zeroed() };
    let handle = file.as_raw_handle().cast::<c_void>();
    // SAFETY: `handle` is borrowed from live `file` and `ov` is valid zeroed memory.
    let ok = unsafe {
        LockFileEx(
            handle,
            LOCKFILE_EXCLUSIVE_LOCK,
            0,
            u32::MAX,
            u32::MAX,
            &raw mut ov,
        )
    };
    if ok == 0 {
        return Err(MaloError::io("LockFileEx", std::io::Error::last_os_error()));
    }
    Ok(())
}

/// Releases an exclusive Win32 file lock (`UnlockFileEx`).
pub fn unlock_file_exclusive(file: &std::fs::File) {
    // SAFETY: `OVERLAPPED` all-zeroes matches the offset locked in `lock_file_exclusive`.
    let mut ov: OVERLAPPED = unsafe { std::mem::zeroed() };
    let handle = file.as_raw_handle().cast::<c_void>();
    // SAFETY: `handle` is live and locked by caller.
    unsafe {
        let _ = UnlockFileEx(handle, 0, u32::MAX, u32::MAX, &raw mut ov);
    }
}

/// RAII console echo suppression guard for Windows (`SetConsoleMode` + readback verification).
pub struct ConsoleEchoGuard {
    handle: HANDLE,
    orig_mode: CONSOLE_MODE,
}

impl ConsoleEchoGuard {
    /// Disables `ENABLE_ECHO_INPUT` on `STD_INPUT_HANDLE` and verifies the change took effect.
    ///
    /// # Errors
    /// Returns an error if stdin is not a Windows console or echo suppression cannot be verified.
    pub fn disable_echo() -> Result<Self> {
        // SAFETY: `GetStdHandle(STD_INPUT_HANDLE)` is thread-safe and returns a non-owning handle.
        let handle = unsafe { GetStdHandle(STD_INPUT_HANDLE) };
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            return Err(MaloError::Vault(
                "console stdin Windows indisponible ; utilisez --from-stdin".to_owned(),
            ));
        }
        let mut orig_mode: CONSOLE_MODE = 0;
        // SAFETY: `handle` is valid and `orig_mode` is a writable out-pointer.
        if unsafe { GetConsoleMode(handle, &raw mut orig_mode) } == 0 {
            return Err(MaloError::Vault(
                "impossible de masquer l'écho console Windows (stdin non-TTY) ; utilisez --from-stdin"
                    .to_owned(),
            ));
        }
        let masked_mode = orig_mode & !ENABLE_ECHO_INPUT;
        // SAFETY: `handle` is a verified console input handle.
        if unsafe { SetConsoleMode(handle, masked_mode) } == 0 {
            return Err(MaloError::Vault(
                "échec SetConsoleMode pour masquer la saisie ; utilisez --from-stdin".to_owned(),
            ));
        }
        let mut verified: CONSOLE_MODE = ENABLE_ECHO_INPUT;
        // SAFETY: readback verification on the verified console handle.
        let readback_ok = unsafe { GetConsoleMode(handle, &raw mut verified) } != 0
            && (verified & ENABLE_ECHO_INPUT) == 0;
        if !readback_ok {
            // SAFETY: restore original console mode before failing closed.
            unsafe {
                let _ = SetConsoleMode(handle, orig_mode);
            }
            return Err(MaloError::Vault(
                "vérification de masquage console Windows échouée (fail-closed) ; utilisez --from-stdin"
                    .to_owned(),
            ));
        }
        Ok(Self { handle, orig_mode })
    }
}

impl Drop for ConsoleEchoGuard {
    fn drop(&mut self) {
        // SAFETY: restores the exact console mode captured in `disable_echo`.
        unsafe {
            let _ = SetConsoleMode(self.handle, self.orig_mode);
        }
    }
}

/// Strictly validates `%ProgramData%\Malo\disable` using `FILE_FLAG_OPEN_REPARSE_POINT`,
/// `GetFileInformationByHandle` (no reparse point, regular file, `nNumberOfLinks == 1`),
/// and `GetSecurityInfo` owner SID == `S-1-5-18` (SYSTEM) or `S-1-5-32-544` (Administrators).
#[must_use]
pub fn check_killswitch_level3() -> KillswitchStatus {
    let path = Path::new(LEVEL3_KILLSWITCH_PATH);
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    apply_open_reparse_flag(&mut opts);
    let file = match opts.open(path) {
        Ok(f) => f,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return KillswitchStatus::Inactive;
        }
        Err(err) => {
            return KillswitchStatus::TamperedOrInvalid {
                path: LEVEL3_KILLSWITCH_PATH.to_owned(),
                reason: format!("impossible d'ouvrir le kill-switch Windows : {err}"),
            };
        }
    };
    if let Err(err) = verify_handle_regular_and_nlink1(&file, path) {
        return KillswitchStatus::TamperedOrInvalid {
            path: LEVEL3_KILLSWITCH_PATH.to_owned(),
            reason: err.to_string(),
        };
    }

    let mut owner_sid: PSID = std::ptr::null_mut();
    let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    let handle = file.as_raw_handle().cast::<c_void>();
    // SAFETY: `handle` is a live open file handle; `owner_sid` and `sd` are valid out-pointers.
    let rc = unsafe {
        GetSecurityInfo(
            handle,
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &raw mut owner_sid,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &raw mut sd,
        )
    };
    let _sd_guard = LocalAllocGuard::new(sd);
    if rc != ERROR_SUCCESS {
        return KillswitchStatus::TamperedOrInvalid {
            path: LEVEL3_KILLSWITCH_PATH.to_owned(),
            reason: format!("GetSecurityInfo échoué (code {rc})"),
        };
    }
    match sid_ptr_to_string(owner_sid) {
        Ok(sid) if sid == LOCAL_SYSTEM_SID || sid == BUILTIN_ADMINS_SID => {
            KillswitchStatus::Active {
                path: LEVEL3_KILLSWITCH_PATH.to_owned(),
            }
        }
        Ok(sid) => KillswitchStatus::TamperedOrInvalid {
            path: LEVEL3_KILLSWITCH_PATH.to_owned(),
            reason: format!("propriétaire kill-switch non privilégié ({sid})"),
        },
        Err(err) => KillswitchStatus::TamperedOrInvalid {
            path: LEVEL3_KILLSWITCH_PATH.to_owned(),
            reason: err.to_string(),
        },
    }
}

/// Authenticated local Windows Named Pipe server (`PIPE_REJECT_REMOTE_CLIENTS`,
/// `FILE_FLAG_FIRST_PIPE_INSTANCE`, protected SDDL DACL restricted to SYSTEM + current user SID,
/// zero TCP ports).
pub struct WindowsNamedPipeServer {
    handle: OwnedWinHandle,
    pipe_name: String,
}

/// Connected client stream over a Windows Named Pipe (server side).
pub struct WindowsNamedPipeConn {
    handle: HANDLE,
}

/// Connected client stream over a Windows Named Pipe (client side, `SECURITY_IDENTIFICATION`).
pub struct WindowsNamedPipeClient {
    handle: OwnedWinHandle,
}

fn read_pipe_handle(handle: HANDLE, buf: &mut [u8]) -> std::io::Result<usize> {
    let to_read = u32::try_from(buf.len()).unwrap_or(u32::MAX);
    let mut read_bytes = 0_u32;
    // SAFETY: `handle` is live and `buf` provides `to_read` writable bytes.
    let ok = unsafe {
        ReadFile(
            handle,
            buf.as_mut_ptr(),
            to_read,
            &raw mut read_bytes,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == i32::try_from(ERROR_BROKEN_PIPE).ok() {
            return Ok(0);
        }
        return Err(err);
    }
    Ok(usize::try_from(read_bytes).unwrap_or(0))
}

fn write_pipe_handle(handle: HANDLE, buf: &[u8]) -> std::io::Result<usize> {
    let to_write = u32::try_from(buf.len()).unwrap_or(u32::MAX);
    let mut written = 0_u32;
    // SAFETY: `handle` is live and `buf` provides `to_write` readable bytes.
    let ok = unsafe {
        WriteFile(
            handle,
            buf.as_ptr(),
            to_write,
            &raw mut written,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(usize::try_from(written).unwrap_or(0))
}

fn flush_pipe_handle(handle: HANDLE) -> std::io::Result<()> {
    // SAFETY: `handle` is live.
    if unsafe { FlushFileBuffers(handle) } == 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

impl Read for WindowsNamedPipeConn {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        read_pipe_handle(self.handle, buf)
    }
}

impl Write for WindowsNamedPipeConn {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        write_pipe_handle(self.handle, buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        flush_pipe_handle(self.handle)
    }
}

impl Read for WindowsNamedPipeClient {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        read_pipe_handle(self.handle.as_raw(), buf)
    }
}

impl Write for WindowsNamedPipeClient {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        write_pipe_handle(self.handle.as_raw(), buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        flush_pipe_handle(self.handle.as_raw())
    }
}

struct DisconnectGuard(HANDLE);

impl Drop for DisconnectGuard {
    fn drop(&mut self) {
        // SAFETY: `self.0` is a live connected server pipe handle.
        unsafe {
            let _ = FlushFileBuffers(self.0);
        }
        // SAFETY: disconnects the client session so the single instance can accept the next client.
        unsafe {
            let _ = DisconnectNamedPipe(self.0);
        }
    }
}

impl WindowsNamedPipeServer {
    /// Creates an exclusive local Named Pipe with protected SDDL DACL (`SYSTEM` + current user SID)
    /// and `PIPE_REJECT_REMOTE_CLIENTS | FILE_FLAG_FIRST_PIPE_INSTANCE`.
    ///
    /// # Errors
    /// Returns an error if the pipe name, SID, security descriptor, or `CreateNamedPipeW` fails.
    pub fn bind(pipe_name: &str) -> Result<Self> {
        if !pipe_name.starts_with(r"\\.\pipe\malo-") {
            return Err(MaloError::Ipc("nom de Named Pipe Malo invalide".to_owned()));
        }
        let user_sid = current_user_sid_string()?;
        let sddl = format!("D:P(A;;GA;;;SY)(A;;GA;;;{user_sid})");
        let sddl_wide = to_wide_null(&sddl);
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        // SAFETY: `sddl_wide` is NUL-terminated UTF-16; `sd` receives a `LocalAlloc` descriptor.
        let sd_ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl_wide.as_ptr(),
                SDDL_REVISION_1,
                &raw mut sd,
                std::ptr::null_mut(),
            )
        };
        if sd_ok == 0 || sd.is_null() {
            return Err(MaloError::io(
                "ConvertStringSecurityDescriptorToSecurityDescriptorW",
                std::io::Error::last_os_error(),
            ));
        }
        let sd_guard = LocalAllocGuard::new(sd);
        let sa = SECURITY_ATTRIBUTES {
            nLength: u32::try_from(std::mem::size_of::<SECURITY_ATTRIBUTES>()).unwrap_or(0),
            lpSecurityDescriptor: sd_guard.as_ptr(),
            bInheritHandle: 0,
        };
        let pipe_wide = to_wide_null(pipe_name);
        // SAFETY: `pipe_wide` is NUL-terminated UTF-16 and `sa` points to a valid security descriptor
        // that lives across `CreateNamedPipeW`.
        let raw = unsafe {
            CreateNamedPipeW(
                pipe_wide.as_ptr(),
                PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                1,
                NAMED_PIPE_BUF_BYTES,
                NAMED_PIPE_BUF_BYTES,
                NAMED_PIPE_DEFAULT_TIMEOUT_MS,
                &raw const sa,
            )
        };
        let handle = OwnedWinHandle::from_raw(raw).ok_or_else(|| {
            MaloError::io(
                format!("CreateNamedPipeW {pipe_name}"),
                std::io::Error::last_os_error(),
            )
        })?;
        Ok(Self {
            handle,
            pipe_name: pipe_name.to_owned(),
        })
    }

    #[must_use]
    pub fn pipe_name(&self) -> &str {
        &self.pipe_name
    }

    /// Waits for one local client connection, verifies its PID, runs `handler`, and disconnects cleanly.
    ///
    /// # Errors
    /// Returns an error if accepting or validating the client fails, or if `handler` returns an error.
    pub fn accept_one<F>(&self, handler: F) -> Result<()>
    where
        F: FnOnce(&mut WindowsNamedPipeConn, u32) -> Result<()>,
    {
        // SAFETY: `self.handle` is a valid blocking server Named Pipe handle.
        let connected = unsafe { ConnectNamedPipe(self.handle.as_raw(), std::ptr::null_mut()) };
        if connected == 0 {
            // SAFETY: `GetLastError` retrieves the error code from the just-failed `ConnectNamedPipe`.
            let err_code = unsafe { GetLastError() };
            if err_code != ERROR_PIPE_CONNECTED {
                return Err(MaloError::io(
                    "ConnectNamedPipe",
                    std::io::Error::from_raw_os_error(i32::try_from(err_code).unwrap_or(-1)),
                ));
            }
        }
        let _disconnect = DisconnectGuard(self.handle.as_raw());
        let mut client_pid = 0_u32;
        // SAFETY: `self.handle` has a connected client and `client_pid` is a valid out-pointer.
        if unsafe { GetNamedPipeClientProcessId(self.handle.as_raw(), &raw mut client_pid) } == 0
            || client_pid == 0
        {
            return Err(MaloError::Policy(
                "impossible d'authentifier le PID client Named Pipe".to_owned(),
            ));
        }
        let mut conn = WindowsNamedPipeConn {
            handle: self.handle.as_raw(),
        };
        handler(&mut conn, client_pid)
    }
}

/// Connects to a local Malo Named Pipe using `SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION`
/// (preventing server impersonation of the client), retrying briefly via `WaitNamedPipeW` on
/// transient `ERROR_PIPE_BUSY` between sequential requests.
///
/// # Errors
/// Returns an error if the pipe name is invalid or the daemon is unreachable.
pub fn connect_named_pipe_client(pipe_name: &str) -> Result<WindowsNamedPipeClient> {
    if !pipe_name.starts_with(r"\\.\pipe\malo-") {
        return Err(MaloError::Ipc("nom de Named Pipe Malo invalide".to_owned()));
    }
    let pipe_wide = to_wide_null(pipe_name);
    for attempt in 0..25_u32 {
        // SAFETY: `pipe_wide` is NUL-terminated UTF-16; returned handle is immediately wrapped.
        let raw = unsafe {
            CreateFileW(
                pipe_wide.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                0,
                std::ptr::null(),
                OPEN_EXISTING,
                SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
                std::ptr::null_mut(),
            )
        };
        if let Some(handle) = OwnedWinHandle::from_raw(raw) {
            return Ok(WindowsNamedPipeClient { handle });
        }
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == i32::try_from(ERROR_PIPE_BUSY).ok() && attempt < 24 {
            // SAFETY: `pipe_wide` is NUL-terminated UTF-16; waits up to 200 ms for pipe availability.
            let waited = unsafe { WaitNamedPipeW(pipe_wide.as_ptr(), 200) };
            if waited == 0 {
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            continue;
        }
        return Err(MaloError::io(
            format!("CreateFileW Named Pipe {pipe_name}"),
            err,
        ));
    }
    Err(MaloError::Ipc(format!(
        "Named Pipe {pipe_name} occupé (délai d'attente dépassé)"
    )))
}

/// Returns human-reviewable `icacls` hardening commands for NTFS (never auto-executed, zero `-EncodedCommand`).
///
/// # Errors
/// Returns an error if `protected_dir` contains shell metacharacters or non-ASCII characters.
pub fn build_icacls_preview(protected_dir: &Path) -> Result<Vec<String>> {
    let raw = protected_dir.to_string_lossy();
    if !is_strict_printable_ascii(&raw)
        || raw
            .chars()
            .any(|c| matches!(c, '"' | '%' | '!' | '&' | '|' | '$' | '`' | ';'))
    {
        return Err(MaloError::InvalidPath {
            path: "<chemin Windows non sûr>".to_owned(),
            reason: "caractère interdit pour la génération icacls".to_owned(),
        });
    }
    Ok(vec![
        format!(r#"icacls "{raw}" /save "malo-acl-backup.txt" /t"#),
        format!(r#"icacls "{raw}" /inheritance:r"#),
        format!(r#"icacls "{raw}" /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F""#),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    type TestResult = std::result::Result<(), Box<dyn std::error::Error>>;

    #[test]
    fn windows_sid_elevation_and_process_info_work_natively() -> TestResult {
        let sid = current_user_sid_string()?;
        assert!(sid.starts_with("S-1-"));
        assert!(is_elevated().is_some());
        let info = read_process_info(std::process::id());
        assert_eq!(info.pid, std::process::id());
        assert_ne!(info.name, "");
        assert_ne!(info.name, "processus Windows");
        Ok(())
    }

    #[test]
    fn windows_named_pipe_roundtrips_locally() -> TestResult {
        let pipe_name = format!(
            "{}-ut-{}",
            named_pipe_path_for_sid(&current_user_sid_string()?)?,
            std::process::id()
        );
        let server = WindowsNamedPipeServer::bind(&pipe_name)?;
        let client_pipe = pipe_name.clone();
        let client_thread = std::thread::spawn(move || -> std::io::Result<Vec<u8>> {
            let mut client = connect_named_pipe_client(&client_pipe)
                .map_err(|e| std::io::Error::other(e.to_string()))?;
            client.write_all(b"ping")?;
            client.flush()?;
            let mut buf = [0_u8; 4];
            client.read_exact(&mut buf)?;
            Ok(buf.to_vec())
        });
        server.accept_one(|conn, pid| {
            assert_eq!(pid, std::process::id());
            let mut req = [0_u8; 4];
            conn.read_exact(&mut req)
                .map_err(|e| MaloError::io("read pipe", e))?;
            assert_eq!(&req, b"ping");
            conn.write_all(b"pong")
                .map_err(|e| MaloError::io("write pipe", e))?;
            conn.flush().map_err(|e| MaloError::io("flush pipe", e))?;
            Ok(())
        })?;
        let reply = client_thread
            .join()
            .map_err(|_| std::io::Error::other("client thread panicked"))??;
        assert_eq!(&reply, b"pong");
        Ok(())
    }
}
