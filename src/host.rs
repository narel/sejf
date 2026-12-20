//! Pin each host directory before resolving a child. Recursive traversal refuses symlinks below the selected base.
use std::fs::{self, File, Metadata, OpenOptions};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};

use crate::secret::{hex, random};

pub struct Directory(File);

impl Directory {
    /// Follow the user-selected directory once. Later accesses use its descriptor.
    pub fn user_base(path: &Path, create: bool) -> io::Result<Self> {
        let path = if path.as_os_str().is_empty() { Path::new(".") } else { path };
        match OpenOptions::new().read(true).custom_flags(libc::O_DIRECTORY).open(path) {
            Ok(dir) => Ok(Self(dir)),
            Err(e) if create && e.kind() == io::ErrorKind::NotFound => {
                let name = path.file_name().ok_or(e)?;
                Self::user_base(path.parent().unwrap_or(Path::new(".")), true)?.descend(Path::new(name), true)
            }
            Err(e) => Err(e),
        }
    }

    pub fn open(path: &Path, create: bool) -> io::Result<Self> {
        // Internally anchored paths keep their owner alive for the operation.
        if let Ok(rel) = path.strip_prefix("/proc/self/fd")
            && let Some(Component::Normal(fd)) = rel.components().next()
            && fd.as_encoded_bytes().iter().all(u8::is_ascii_digit)
        {
            let base = Path::new("/proc/self/fd").join(fd);
            return Self(File::open(&base)?).descend(path.strip_prefix(base).unwrap(), create);
        }
        Self(File::open(if path.is_absolute() { "/" } else { "." })?).descend(path, create)
    }

    pub fn descend(&self, path: &Path, create: bool) -> io::Result<Self> {
        let mut dir = Self(self.0.try_clone()?);
        for part in path.components() {
            if matches!(part, Component::RootDir | Component::CurDir) {
                continue;
            }
            let child = dir.child(part.as_os_str());
            if create {
                match fs::DirBuilder::new().mode(0o700).create(&child) {
                    Ok(()) => dir.sync()?,
                    Err(e) if e.kind() == io::ErrorKind::AlreadyExists => (),
                    Err(e) => return Err(e),
                }
            }
            dir = Self(OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY).open(child)?);
        }
        Ok(dir)
    }

    pub fn child(&self, name: &std::ffi::OsStr) -> PathBuf {
        // The kernel resolves children against this open directory even if its pathname changes.
        PathBuf::from(format!("/proc/self/fd/{}", self.0.as_raw_fd())).join(name)
    }

    pub fn sync(&self) -> io::Result<()> {
        self.0.sync_all()
    }

    pub fn parent_of(path: &Path) -> io::Result<(Self, PathBuf)> {
        let name = path.file_name().ok_or_else(|| io::Error::other("expected a file name"))?;
        let dir = Self::open(path.parent().unwrap_or(Path::new(".")), false)?;
        let child = dir.child(name);
        Ok((dir, child))
    }
}

/// Render the pinned directory's filesystem name while the descriptor is live.
pub fn display_path(path: &Path) -> PathBuf {
    if let Ok(rel) = path.strip_prefix("/proc/self/fd")
        && let Some(Component::Normal(fd)) = rel.components().next()
        && fd.as_encoded_bytes().iter().all(u8::is_ascii_digit)
        && let Ok(base) = fs::read_link(Path::new("/proc/self/fd").join(fd))
        && let Ok(child) = rel.strip_prefix(fd)
    {
        return base.join(child);
    }
    path.to_owned()
}

pub fn rename_new(from: &Path, to: &Path) -> io::Result<()> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let source = CString::new(from.as_os_str().as_bytes())?;
    let target = CString::new(to.as_os_str().as_bytes())?;
    if unsafe {
        libc::renameat2(libc::AT_FDCWD, source.as_ptr(), libc::AT_FDCWD, target.as_ptr(), libc::RENAME_NOREPLACE)
    } == 0
    {
        Ok(())
    } else {
        let error = io::Error::last_os_error();
        if matches!(error.raw_os_error(), Some(libc::EINVAL | libc::ENOSYS | libc::EOPNOTSUPP)) {
            install_link(from, to)
        } else {
            Err(error)
        }
    }
}

// The source is private. Make its second name durable before removing the first.
fn install_link(from: &Path, to: &Path) -> io::Result<()> {
    fs::hard_link(from, to)?;
    let parent = to.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    File::open(parent)?.sync_all()?;
    fs::remove_file(from)
}

pub fn same_object(a: &Metadata, b: &Metadata) -> bool {
    (a.dev(), a.ino()) == (b.dev(), b.ino())
}

/// Take the current name into a private directory before deciding whether to delete it.
/// If a concurrent writer replaced it, preserve the replacement even when its old name is busy.
pub fn remove_imported(path: &Path, opened: &File, original: &Metadata) -> Result<(), String> {
    let (parent, source) = Directory::parent_of(path).map_err(|e| e.to_string())?;
    let name = format!(".sejf-move-{}", hex(&random::<16>()));
    let staging = parent.child(name.as_ref());
    fs::DirBuilder::new().mode(0o700).create(&staging).map_err(|e| e.to_string())?;
    let private = parent.descend(Path::new(&name), false).map_err(|e| e.to_string())?;
    let saved = private.child("source".as_ref());
    let recovery = path.with_file_name(name).join("source");
    let result = (|| -> Result<(), String> {
        fs::rename(&source, &saved).map_err(|e| e.to_string())?;
        let meta = fs::symlink_metadata(&saved).map_err(|e| e.to_string())?;
        let fd_meta = opened.metadata().map_err(|e| e.to_string())?;
        if !same_object(&meta, &fd_meta)
            || meta.len() != original.len()
            || (meta.mtime(), meta.mtime_nsec()) != (original.mtime(), original.mtime_nsec())
        {
            rename_new(&saved, &source)
                .map_err(|e| format!("source changed. Recover {}: {e}", display_path(&recovery).display()))?;
            return Err("source changed during import and was retained".into());
        }
        fs::remove_file(&saved).map_err(|e| format!("could not remove {}: {e}", display_path(&recovery).display()))?;
        Ok(())
    })();
    let _ = fs::remove_dir(&staging);
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::tests::temp_dir;

    #[test]
    fn exclusive_link_fallback_preserves_an_existing_target() {
        let base = temp_dir("link-install");
        let (source, target) = (base.join("private"), base.join("installed"));
        fs::write(&source, b"new").unwrap();
        fs::write(&target, b"existing").unwrap();
        assert_eq!(install_link(&source, &target).unwrap_err().kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(fs::read(&target).unwrap(), b"existing");
        fs::remove_file(&target).unwrap();
        install_link(&source, &target).unwrap();
        assert!(!source.exists());
        assert_eq!(fs::read(&target).unwrap(), b"new");
        fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn selected_symlink_is_pinned_and_child_symlinks_are_refused() {
        let base = temp_dir("linked-base");
        let first = base.join("first");
        let second = base.join("second");
        fs::create_dir(&first).unwrap();
        fs::create_dir(&second).unwrap();
        let link = base.join("link");
        std::os::unix::fs::symlink(&first, &link).unwrap();
        let dir = Directory::user_base(&link, false).unwrap();
        fs::remove_file(&link).unwrap();
        std::os::unix::fs::symlink(&second, &link).unwrap();
        fs::write(dir.child("file".as_ref()), b"original").unwrap();
        assert!(first.join("file").exists() && !second.join("file").exists());
        std::os::unix::fs::symlink(&second, first.join("child")).unwrap();
        assert!(dir.descend(Path::new("child"), false).is_err());
        fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn move_cleanup_preserves_a_replaced_source() {
        let base = temp_dir("move-replaced");
        let path = base.join("source");
        fs::write(&path, "original").unwrap();
        let fd = File::open(&path).unwrap();
        let original = fd.metadata().unwrap();
        let replacement = base.join("replacement");
        fs::write(&replacement, "replacement").unwrap();
        fs::rename(&replacement, &path).unwrap();
        assert!(remove_imported(&path, &fd, &original).is_err());
        assert_eq!(fs::read_to_string(&path).unwrap(), "replacement");
        fs::remove_dir_all(base).unwrap();
    }
}
