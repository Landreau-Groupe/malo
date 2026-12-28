//! Lecture différée. Refus hors Linux faute de résolution équivalente vérifiée.
use malo_core::error::{MaloError, Result};
use std::path::Path;
use zeroize::Zeroizing;

pub const MAX_READ_BYTES: usize = 1_048_576;
fn denied() -> MaloError {
    MaloError::Policy("lecture stricte impossible ou fichier modifié".into())
}

pub struct PendingRead {
    #[cfg(target_os = "linux")]
    inner: linux::Held,
    #[cfg(not(target_os = "linux"))]
    _never: std::convert::Infallible,
}
impl PendingRead {
    /// Réserve le fichier sans lire son contenu.
    /// # Errors
    /// Refuse toute résolution ou identité non vérifiable.
    pub fn local(path: &Path) -> Result<Self> {
        #[cfg(target_os = "linux")]
        return linux::prepare(path, None);
        #[cfg(not(target_os = "linux"))]
        {
            let _ = path;
            Err(denied())
        }
    }
    /// Identité non privilégiée préalablement authentifiée par le démon.
    /// # Errors
    /// Refuse notamment si la perte des privilèges échoue.
    #[cfg(target_os = "linux")]
    pub fn for_peer(path: &Path, uid: u32, gid: u32) -> Result<Self> {
        linux::prepare(path, Some((uid, gid)))
    }
    /// À consommer uniquement après accord.
    /// # Errors
    /// Refuse en cas de changement détecté ou de lecture incomplète.
    pub fn finish(self) -> Result<Zeroizing<Vec<u8>>> {
        #[cfg(target_os = "linux")]
        return self.inner.finish();
        #[cfg(not(target_os = "linux"))]
        match self._never {}
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use super::{MAX_READ_BYTES, PendingRead, Result, Zeroizing, denied};
    use std::{
        ffi::{CStr, CString},
        fs::File,
        io::Read,
        os::{
            fd::{AsRawFd, FromRawFd},
            unix::fs::MetadataExt,
        },
        path::Path,
    };
    type Peer = Option<(u32, u32)>;
    // Les anciens ABI 32 bits ont des syscalls uid16 différents.
    #[cfg(not(target_pointer_width = "64"))]
    fn drop_rights(_: u32, _: u32) -> Result<()> {
        Err(denied())
    }
    #[cfg(target_pointer_width = "64")]
    fn drop_rights(uid: u32, gid: u32) -> Result<()> {
        if [uid, gid].iter().any(|&id| id == 0 || id == u32::MAX) {
            return Err(denied());
        }
        // SAFETY: getuid has no arguments.
        if unsafe { libc::getuid() } != 0 {
            return Err(denied());
        }
        // SAFETY: scalar prctl option, applies only to this disposable thread.
        if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1usize, 0usize, 0usize, 0usize) } != 0 {
            return Err(denied());
        }
        // SAFETY: zero count permits null pointer; raw syscall affects only caller.
        if unsafe { libc::syscall(libc::SYS_setgroups, 0usize, 0usize) } != 0 {
            return Err(denied());
        }
        // SAFETY: all three GIDs are scalar and non-sentinel, thread-local syscall.
        if unsafe { libc::syscall(libc::SYS_setresgid, gid, gid, gid) } != 0 {
            return Err(denied());
        }
        // SAFETY: replace real, effective and saved UIDs on this thread only.
        if unsafe { libc::syscall(libc::SYS_setresuid, uid, uid, uid) } != 0 {
            return Err(denied());
        }
        let mut header = [0x2008_0522u32, 0];
        let mut caps = [0u32; 6];
        // SAFETY: Linux capability ABI v3 header and two data records, pid zero.
        if unsafe { libc::syscall(libc::SYS_capset, header.as_mut_ptr(), caps.as_ptr()) } != 0 {
            return Err(denied());
        }
        caps.fill(u32::MAX);
        // SAFETY: writable v3 header and full output buffer.
        if unsafe { libc::syscall(libc::SYS_capget, header.as_mut_ptr(), caps.as_mut_ptr()) } != 0
            || caps != [0; 6]
        {
            return Err(denied());
        }
        // SAFETY: no pointer arguments.
        if unsafe { libc::geteuid() } != uid {
            return Err(denied());
        }
        // SAFETY: no pointer arguments.
        if unsafe { libc::getegid() } != gid {
            return Err(denied());
        }
        // SAFETY: zero size requests count only.
        if unsafe { libc::getgroups(0, std::ptr::null_mut()) } != 0 {
            return Err(denied());
        }
        Ok(())
    }
    fn run<T: Send + 'static>(
        peer: Peer,
        f: impl FnOnce() -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let Some((u, g)) = peer else { return f() };
        std::thread::Builder::new()
            .spawn(move || {
                drop_rights(u, g)?;
                f()
            })
            .map_err(|_| denied())?
            .join()
            .map_err(|_| denied())?
    }
    #[derive(PartialEq, Eq)]
    struct Stamp(u64, u64, u64, i64, i64, i64, i64);
    fn stamp(file: &File) -> Result<Stamp> {
        let m = file.metadata().map_err(|_| denied())?;
        if !m.is_file() || m.nlink() != 1 || m.len() > MAX_READ_BYTES as u64 {
            return Err(denied());
        }
        Ok(Stamp(
            m.dev(),
            m.ino(),
            m.len(),
            m.mtime(),
            m.mtime_nsec(),
            m.ctime(),
            m.ctime_nsec(),
        ))
    }
    // Le chemin fourni n'est jamais ouvert en lecture : O_PATH n'active pas
    // les pilotes et ne bloque pas sur FIFO. Un lien final éventuellement
    // épinglé par O_NOFOLLOW est rejeté par stamp, sans déréférencement.
    fn pin(path: &CStr) -> Result<File> {
        let flags = libc::O_PATH;
        let how = [
            u64::try_from(flags | libc::O_CLOEXEC | libc::O_NOFOLLOW).map_err(|_| denied())?,
            0,
            0x06,
        ]; // NO_MAGICLINKS | NO_SYMLINKS
        // SAFETY: NUL-terminated path and Linux open_how v0 (three u64 fields).
        let fd = unsafe {
            libc::syscall(
                libc::SYS_openat2,
                libc::AT_FDCWD,
                path.as_ptr(),
                how.as_ptr(),
                std::mem::size_of_val(&how),
            )
        };
        let fd = i32::try_from(fd).map_err(|_| denied())?;
        if fd < 0 {
            return Err(denied());
        }
        // SAFETY: successful syscall transferred a fresh owned fd.
        let file = unsafe { File::from_raw_fd(fd) };
        // ext*, XFS, Btrfs, overlayfs, tmpfs. Liste fermée, y compris pour FUSE.
        if !matches!(
            fs_type(&file)?,
            0xef53 | 0x5846_5342 | 0x9123_683e | 0x794c_7630 | 0x0102_1994
        ) {
            return Err(denied());
        }
        Ok(file)
    }
    fn fs_type(file: &File) -> Result<u64> {
        let mut stat = std::mem::MaybeUninit::<libc::statfs>::uninit();
        // SAFETY: valid fd and writable output storage.
        if unsafe { libc::fstatfs(file.as_raw_fd(), stat.as_mut_ptr()) } != 0 {
            return Err(denied());
        }
        // SAFETY: fstatfs succeeded.
        let fs = unsafe { stat.assume_init() };
        u64::try_from(fs.f_type).map_err(|_| denied())
    }
    // Seule exception aux liens : le lien magique construit par le noyau
    // pour notre propre descripteur encore vivant. Suppose un espace de
    // montage de confiance et aucun close externe des fd de ce processus.
    // Pas de repli vers le chemin initial si procfs est inaccessible.
    fn reopen(probe: &File) -> Result<File> {
        let flags = libc::O_DIRECTORY | libc::O_PATH | libc::O_CLOEXEC;
        // SAFETY: constant terminated path; no creation flags.
        let raw = unsafe { libc::open(c"/proc/thread-self/fd".as_ptr(), flags) };
        if raw < 0 {
            return Err(denied());
        }
        // SAFETY: successful open returns a fresh owned directory descriptor.
        let dir = unsafe { File::from_raw_fd(raw) };
        if fs_type(&dir)? != 0x9fa0 {
            return Err(denied());
        }
        let name = CString::new(probe.as_raw_fd().to_string()).map_err(|_| denied())?;
        let flags = libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NONBLOCK | libc::O_NOCTTY;
        // SAFETY: live procfs directory and NUL-terminated decimal fd, no creation.
        let raw = unsafe { libc::openat(dir.as_raw_fd(), name.as_ptr(), flags) };
        if raw < 0 {
            return Err(denied());
        }
        // SAFETY: successful openat transferred a distinct owned descriptor.
        Ok(unsafe { File::from_raw_fd(raw) })
    }
    // Aucun octet lu avant finish. Les deux phases utilisent la même
    // identité, chacune dans un thread jetable pour un pair. Les contrôles
    // encadrant la lecture détectent les changements observables par stat,
    // sans constituer un instantané transactionnel du système de fichiers.
    pub(super) struct Held {
        file: File,
        path: CString,
        before: Stamp,
        peer: Peer,
    }
    pub(super) fn prepare(path: &Path, peer: Peer) -> Result<PendingRead> {
        let raw = path.as_os_str().as_encoded_bytes();
        let tail = raw.strip_prefix(b"/").ok_or_else(denied)?;
        if tail
            .split(|&c| c == b'/')
            .any(|s| matches!(s, b"" | b"." | b".."))
        {
            return Err(denied());
        }
        let path = CString::new(raw).map_err(|_| denied())?;
        run(peer, move || {
            let probe = pin(&path)?;
            let before = stamp(&probe)?;
            let file = reopen(&probe)?;
            if stamp(&file)? != before {
                return Err(denied());
            }
            Ok(PendingRead {
                inner: Held {
                    file,
                    path,
                    before,
                    peer,
                },
            })
        })
    }
    impl Held {
        fn check(&self) -> Result<()> {
            if stamp(&pin(&self.path)?)? != self.before || stamp(&self.file)? != self.before {
                return Err(denied());
            }
            Ok(())
        }
        pub(super) fn finish(mut self) -> Result<Zeroizing<Vec<u8>>> {
            run(self.peer, move || {
                self.check()?;
                let mut data = Zeroizing::new(vec![
                    0;
                    usize::try_from(self.before.2)
                        .map_err(|_| denied())?
                ]);
                self.file.read_exact(&mut data).map_err(|_| denied())?;
                self.check()?;
                Ok(data)
            })
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::{MAX_READ_BYTES, PendingRead};
    use std::{fs, os::unix::fs::symlink};
    #[test]
    fn invalid_paths_and_peer() -> std::io::Result<()> {
        let d = tempfile::tempdir()?;
        let base = d.path();
        let p = base.join("a");
        fs::write(&p, b"abc")?;
        for name in ["./a", "../a", "a/", "a//a", "a\0"] {
            assert!(PendingRead::local(&base.join(name)).is_err());
        }
        assert!(PendingRead::local(std::path::Path::new("a")).is_err());
        assert!(PendingRead::local(base).is_err());
        symlink(base, base.join("alias"))?;
        assert!(PendingRead::local(&base.join("alias/a")).is_err());
        for (uid, gid) in [(0, 1), (1, 0), (u32::MAX, 1), (1, u32::MAX)] {
            assert!(PendingRead::for_peer(&p, uid, gid).is_err());
        }
        Ok(())
    }
    #[test]
    fn guard_read() -> std::io::Result<()> {
        let d = tempfile::tempdir()?;
        let p = d.path().join("a");
        let q = d.path().join("b");
        fs::write(&p, b"abc")?;
        let start = || PendingRead::local(&p).map_err(std::io::Error::other);
        assert_eq!(
            start()?.finish().map_err(std::io::Error::other)?.as_slice(),
            b"abc"
        );
        let held = start()?;
        fs::write(&p, b"xyz")?;
        assert!(held.finish().is_err());
        let held = start()?;
        fs::write(&q, b"abc")?;
        fs::rename(&q, &p)?;
        assert!(held.finish().is_err());
        symlink(&p, &q)?;
        assert!(PendingRead::local(&q).is_err());
        fs::remove_file(&q)?;
        fs::hard_link(&p, &q)?;
        assert!(start().is_err());
        fs::remove_file(&q)?;
        let held = start()?;
        fs::remove_file(&p)?;
        assert!(held.finish().is_err());
        fs::File::create(&p)?.set_len(MAX_READ_BYTES as u64 + 1)?;
        assert!(start().is_err());
        Ok(())
    }
}
