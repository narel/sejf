//! Sync with an untrusted remote that stores immutable revision files.
//!
//! The remote only ever gets ciphertext. Names and sizes that come back from
//! it are not trusted: every name must match `valid_name` exactly.

use crate::host::Directory;
use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use crate::format::MAX_FILE;
use crate::secret;
use crate::session::Session;

const SFTP: &str = "/usr/bin/sftp";
/// The idle lock cannot run while we wait for sftp, so the wait is bounded.
const SFTP_DEADLINE: Duration = Duration::from_secs(120);
/// Largest file the sftp child may write: one revision plus some room.
const SFTP_FSIZE: u64 = MAX_FILE as u64 + (1 << 20);
const MAX_LISTING: u64 = 1 << 20;
const MAX_STDERR: u64 = 4096;
/// Newest remote revisions that are never pruned.
const KEEP: usize = 10;

const MISSING_HINT: &str = "if the remote directory is new, `sync init <remote>` creates it";

pub trait Remote {
    /// Makes the remote directory. A normal sync never does this.
    fn create(&self) -> Result<(), String>;
    fn list(&self) -> Result<Vec<String>, String>;
    fn get(&self, name: &str) -> Result<Vec<u8>, String>;
    fn put(&self, name: &str, data: &[u8]) -> Result<(), String>;
    fn remove(&self, name: &str) -> Result<(), String>;
}

#[derive(Default, Debug)]
pub struct Report {
    /// Remote revisions skipped because an old data key wrote them.
    pub stale: usize,
    /// The remote had newer edits of this very device: it was restored from
    /// an old copy. It got a new device id.
    pub rolled_back: bool,
    pub downloaded: usize,
    pub uploaded: bool,
    pub conflicts: Vec<String>,
    pub removed: usize,
}

/// Parses `<12 digits>-<8 hex>-<8 hex>.sejf` into (generation, device).
pub fn valid_name(name: &str) -> Option<(u64, &str)> {
    let b = name.as_bytes();
    let hex = |r: std::ops::Range<usize>| b[r].iter().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'));
    let ok = b.len() == 35
        && b[..12].iter().all(u8::is_ascii_digit)
        && b[12] == b'-'
        && hex(13..21)
        && b[21] == b'-'
        && hex(22..30)
        && &b[30..] == b".sejf";
    if !ok {
        return None;
    }
    Some((name[..12].parse().ok()?, &name[13..21]))
}

fn check_name(name: &str) -> Result<(), String> {
    valid_name(name).map(|_| ()).ok_or_else(|| "invalid revision file name".to_string())
}

fn tmp_name(prefix: &str) -> String {
    format!("{prefix}{}", secret::hex(&secret::random::<8>()))
}

fn write_new(path: &Path, data: &[u8]) -> Result<(), String> {
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| format!("{}: {e}", crate::host::display_path(path).display()))?;
    f.write_all(data).and_then(|_| f.sync_all()).map_err(|e| {
        let _ = fs::remove_file(path);
        format!("{}: {e}", crate::host::display_path(path).display())
    })
}

/// Reads a regular file, refusing symlinks and files over the size limit.
fn read_limited(path: &Path) -> Result<Vec<u8>, String> {
    crate::session::read_regular(path).map_err(|e| format!("{}: {e}", crate::host::display_path(path).display()))
}

/// Local directory remote (USB disk, mounted share).
pub struct Dir(PathBuf, std::cell::OnceCell<Directory>);

impl Dir {
    fn new(path: PathBuf) -> Self {
        Self(path, std::cell::OnceCell::new())
    }

    fn directory(&self, create: bool) -> Result<&Directory, String> {
        if self.1.get().is_none() {
            let dir = Directory::user_base(&self.0, create)
                .map_err(|e| format!("{}: {e}. {MISSING_HINT}", self.0.display()))?;
            let _ = self.1.set(dir);
        }
        Ok(self.1.get().expect("directory initialized"))
    }
}

impl Remote for Dir {
    fn create(&self) -> Result<(), String> {
        self.directory(true).map(|_| ())
    }

    fn list(&self) -> Result<Vec<String>, String> {
        // Never created here: a path on a disk that is not mounted would
        // silently become a directory on the internal disk.
        let parent = self.directory(false)?;
        let dir = fs::read_dir(parent.child(".".as_ref()))
            .map_err(|e| format!("{}: {e}; {MISSING_HINT}", self.0.display()))?;
        let mut names = Vec::new();
        let mut bytes = 0;
        for entry in dir {
            let name = entry.map_err(|e| e.to_string())?.file_name();
            bytes += name.len() + 1;
            if bytes > MAX_LISTING as usize {
                return Err("remote listing exceeds limit".into());
            }
            if let Ok(name) = name.into_string() {
                names.push(name);
            }
        }
        Ok(names)
    }

    fn get(&self, name: &str) -> Result<Vec<u8>, String> {
        check_name(name)?;
        let parent = self.directory(false)?;
        read_limited(&parent.child(name.as_ref()))
    }

    fn put(&self, name: &str, data: &[u8]) -> Result<(), String> {
        check_name(name)?;
        let parent = self.directory(false)?;
        let tmp = parent.child(tmp_name(".tmp-").as_ref());
        write_new(&tmp, data)?;
        let installed = crate::host::rename_new(&tmp, &parent.child(name.as_ref()));
        if installed.is_err() {
            let _ = fs::remove_file(&tmp);
        }
        installed.and_then(|_| parent.sync()).map_err(|e| format!("{name}: {e}"))
    }

    fn remove(&self, name: &str) -> Result<(), String> {
        check_name(name)?;
        let parent = self.directory(false)?;
        fs::remove_file(parent.child(name.as_ref())).and_then(|_| parent.sync()).map_err(|e| format!("{name}: {e}"))
    }
}

/// OpenSSH sftp remote. The helper only sees ciphertext files.
pub struct Sftp {
    host: String,
    dir: String,
    tmp: PathBuf,
}

fn new_file(path: &Path) -> Result<fs::File, String> {
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| format!("{}: {e}", crate::host::display_path(path).display()))
}

/// Reads at most `cap` bytes. A missing or unreadable file reads as empty.
fn read_capped(path: &Path, cap: u64) -> Vec<u8> {
    let mut data = Vec::new();
    if let Ok(f) = fs::File::open(path) {
        let _ = f.take(cap).read_to_end(&mut data);
    }
    data
}

impl Sftp {
    /// Runs one batch. The working directory is `tmp`, so local file names
    /// in the batch are our own bare names and need no quoting.
    fn run(&self, batch: &str) -> Result<String, String> {
        // Output goes to files, not pipes: the file size limit then also
        // caps what a hostile server can make us hold.
        let out = self.tmp.join(tmp_name("out-"));
        let err = self.tmp.join(tmp_name("err-"));
        let res = self.run_logged(batch, &out, &err);
        let _ = fs::remove_file(&out);
        let _ = fs::remove_file(&err);
        res
    }

    fn run_logged(&self, batch: &str, out: &Path, err: &Path) -> Result<String, String> {
        let mut cmd = Command::new(SFTP);
        cmd.args([
            "-q",
            "-b",
            "-",
            "-oBatchMode=yes",
            "-oConnectTimeout=15",
            "-oServerAliveInterval=10",
            "-oServerAliveCountMax=2",
            "--",
            &self.host,
        ])
        .current_dir(&self.tmp)
        .stdin(Stdio::piped())
        .stdout(new_file(out)?)
        .stderr(new_file(err)?);
        // Only async-signal-safe calls are allowed between fork and exec.
        unsafe {
            cmd.pre_exec(|| {
                let lim = libc::rlimit { rlim_cur: SFTP_FSIZE, rlim_max: SFTP_FSIZE };
                if libc::setrlimit(libc::RLIMIT_FSIZE, &lim) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let mut child = cmd.spawn().map_err(|e| format!("cannot start {SFTP}: {e}"))?;
        if let Some(mut stdin) = child.stdin.take() {
            // A write error shows up as a failed exit status below.
            let _ = stdin.write_all(batch.as_bytes());
        }

        let deadline = Instant::now() + SFTP_DEADLINE;
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) if Instant::now() < deadline && !crate::term::signalled() => {
                    std::thread::sleep(Duration::from_millis(100))
                }
                waited => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(match waited {
                        Err(e) => format!("sftp: {e}"),
                        _ if crate::term::signalled() => "sftp was stopped by a signal".into(),
                        _ => format!("sftp did not finish in {} s and was stopped", SFTP_DEADLINE.as_secs()),
                    });
                }
            }
        };

        if !status.success() {
            let text: String = String::from_utf8_lossy(&read_capped(err, MAX_STDERR))
                .chars()
                .map(|c| if c.is_control() { ' ' } else { c })
                .take(300)
                .collect();
            return Err(format!("sftp failed: {}", text.trim()));
        }
        let mut listing = Vec::new();
        fs::File::open(out)
            .and_then(|f| f.take(MAX_LISTING + 1).read_to_end(&mut listing))
            .map_err(|e| format!("cannot read sftp listing: {e}"))?;
        if listing.len() > MAX_LISTING as usize {
            return Err("remote listing exceeds limit".into());
        }
        Ok(String::from_utf8_lossy(&listing).into_owned())
    }
}

impl Remote for Sftp {
    fn create(&self) -> Result<(), String> {
        // The `-` prefix lets the batch go on when the directory exists.
        self.run(&format!("-mkdir {0}\nls -1 {0}\n", self.dir)).map(|_| ())
    }

    fn list(&self) -> Result<Vec<String>, String> {
        let out = self.run(&format!("ls -1 {}\n", self.dir)).map_err(|e| format!("{e}; {MISSING_HINT}"))?;
        Ok(out
            .lines()
            .map(|l| l.trim().rsplit('/').next().unwrap_or("").to_string())
            .filter(|n| !n.is_empty())
            .collect())
    }

    fn get(&self, name: &str) -> Result<Vec<u8>, String> {
        check_name(name)?;
        let local = tmp_name("dl-");
        let path = self.tmp.join(&local);
        let res = self.run(&format!("get {}/{name} {local}\n", self.dir)).and_then(|_| read_limited(&path));
        let _ = fs::remove_file(&path);
        res
    }

    fn put(&self, name: &str, data: &[u8]) -> Result<(), String> {
        check_name(name)?;
        let local = tmp_name("ul-");
        let path = self.tmp.join(&local);
        write_new(&path, data)?;
        let remote_tmp = format!("{}/{}", self.dir, tmp_name(".tmp-"));
        let res = self.run(&format!("put {local} {remote_tmp}\nrename {remote_tmp} {}/{name}\n", self.dir));
        let _ = fs::remove_file(&path);
        res.map(|_| ())
    }

    fn remove(&self, name: &str) -> Result<(), String> {
        check_name(name)?;
        self.run(&format!("rm {}/{name}\n", self.dir)).map(|_| ())
    }
}

/// True if `s` is not empty, does not start with `-`, and uses only ASCII
/// letters, digits and the chars in `extra`. Keeps option and batch
/// injection out of the sftp call.
fn safe(s: &str, extra: &str) -> bool {
    !s.is_empty() && !s.starts_with('-') && s.chars().all(|c| c.is_ascii_alphanumeric() || extra.contains(c))
}

/// `spec` is `/local/dir`, `host:dir` or `user@host:dir`. `tmp` holds
/// temporary ciphertext files.
pub fn open_remote(spec: &str, tmp: &Path) -> Result<Box<dyn Remote>, String> {
    if spec.starts_with('/') {
        return Ok(Box::new(Dir::new(PathBuf::from(spec))));
    }
    let (host, dir) = spec.split_once(':').ok_or("remote must be /local/dir or [user@]host:dir")?;
    if host.len() > 255 || !safe(host, "._@-") {
        return Err("remote host: only letters, digits and . _ @ - are allowed".into());
    }
    if dir.len() > 1024 || !safe(dir, "._/~-") {
        return Err("remote directory: only letters, digits and . _ / ~ - are allowed".into());
    }
    Ok(Box::new(Sftp { host: host.into(), dir: dir.into(), tmp: tmp.into() }))
}

/// Makes the remote directory if needed and returns how many revisions it
/// holds. Only `sync init` calls this.
pub fn init_remote(remote: &dyn Remote) -> Result<usize, String> {
    remote.create()?;
    Ok(revisions(remote)?.len())
}

/// Valid revision names on the remote, oldest first.
fn revisions(remote: &dyn Remote) -> Result<Vec<String>, String> {
    let mut names: Vec<String> = remote.list()?.into_iter().filter(|n| valid_name(n).is_some()).collect();
    // Generations are zero-padded, so name order is generation order.
    names.sort();
    names.dedup();
    Ok(names)
}

/// Newest revision on the remote, for `sejf clone`.
pub fn fetch_newest(remote: &dyn Remote) -> Result<(String, Vec<u8>), String> {
    let names = revisions(remote)?;
    let name = names
        .last()
        .ok_or("no vault revisions on the remote; on the device that has the vault, run `sync init` with this remote and `sync` first")?;
    Ok((name.clone(), remote.get(name)?))
}

/// Start of the error that `sync` returns when a revision needs a key we do
/// not have: another device re-keyed the vault. The file name follows.
pub const REKEYED: &str = "re-keyed: ";

/// Decrypts a downloaded revision and checks it against its file name.
/// `None` for a revision written with a key from before a re-key.
fn decrypt_named(s: &Session, name: &str, data: &[u8]) -> Result<Option<crate::vault::Vault>, String> {
    let vault = match s.decrypt_revision(data) {
        Ok(vault) => vault,
        Err(e) if e == crate::session::OLD_KEY => return Ok(None),
        Err(e) if e == crate::format::OTHER_KEY => return Err(format!("{REKEYED}{name}")),
        Err(e) => return Err(format!("{name}: {e}")),
    };
    // The name picks heads and prune order, so the server must not be able
    // to put an old revision under a new name.
    if valid_name(name) != Some((vault.generation, vault.device.as_str())) {
        return Err(format!("{name}: the file name does not match its content"));
    }
    Ok(Some(vault))
}

/// Names that are safe to delete: merged by us, replaced by a newer file of
/// the same device, not uploaded in this run and not among the newest `KEEP`.
fn prunable(names: &[String], seen: &[String], uploaded: Option<&str>) -> Vec<String> {
    let mut newest: BTreeMap<&str, &str> = BTreeMap::new();
    for name in names {
        if let Some((_, device)) = valid_name(name) {
            // `names` is sorted, so the last one per device wins.
            newest.insert(device, name);
        }
    }
    let old = names.len().saturating_sub(KEEP);
    names[..old]
        .iter()
        .filter(|n| seen.contains(n) && Some(n.as_str()) != uploaded)
        .filter(|n| valid_name(n).is_some_and(|(_, device)| newest.get(device) != Some(&n.as_str())))
        .cloned()
        .collect()
}

pub fn sync(s: &mut Session, remote: &dyn Remote) -> Result<Report, String> {
    let mut report = Report::default();
    let result = reconcile(s, remote, &mut report);
    report.conflicts.sort();
    report.conflicts.dedup();
    if let Err(e) = result {
        // Completed batches can survive a later error. The caller only gets a report on success.
        s.notes
            .extend(report.conflicts.iter().map(|p| format!("sync conflict: {p}. Inspect the entry and its history.")));
        return Err(e);
    }
    Ok(report)
}

fn new_heads(s: &Session, remote: &dyn Remote, names: &[String]) -> Result<Vec<String>, String> {
    let mut heads: BTreeMap<&str, Vec<&String>> = BTreeMap::new();
    for name in names {
        let (_, writer) = valid_name(name).expect("filtered revision name");
        let heads = heads.entry(writer).or_default();
        if heads.last().is_some_and(|last| last[..12] != name[..12]) {
            heads.clear();
        }
        heads.push(name);
    }
    let mut new = Vec::new();
    for group in heads.into_values() {
        let first = group[0];
        if group.len() > 1 {
            let bytes = remote.get(first)?;
            decrypt_named(s, first, &bytes)?;
            for other in &group[1..] {
                if remote.get(other)? != bytes {
                    return Err(format!(
                        "Writer {} has two files at generation {}: {first} and {other}. Copy both into separate private directories and open each copy to inspect its entries. Recover any unique edits, then run `sync ignore {other}` to keep {first}, or `sync ignore {first}` to keep {other}. Run sync again.",
                        &first[13..21],
                        &first[..12]
                    ));
                }
            }
        }
        if !s.state.seen.contains(first) {
            new.push(first.clone());
        }
    }

    Ok(new)
}

fn fetch_batch(
    s: &Session,
    remote: &dyn Remote,
    batch: &[String],
    report: &mut Report,
) -> Result<Vec<(String, crate::vault::Vault)>, String> {
    let mut verified = Vec::new();
    for name in batch {
        let data = remote.get(name)?;
        if data.len() > MAX_FILE {
            return Err(format!("{name}: exceeds revision size limit"));
        }
        if let Some(vault) = decrypt_named(s, name, &data)? {
            verified.push((name.clone(), vault));
        } else {
            report.stale += 1;
        }
    }
    Ok(verified)
}

pub struct RotationPreview {
    pub vault: crate::vault::Vault,
    pub report: Report,
}

impl RotationPreview {
    pub fn rotate(
        self,
        s: &mut Session,
        password: &[u8],
        device: bool,
    ) -> Result<Option<zeroize::Zeroizing<String>>, String> {
        let original = std::mem::replace(&mut s.vault, self.vault);
        let writer = s.state.device.clone();
        if self.report.rolled_back {
            s.renew_device();
        }
        let result = s.rekey(password, device);
        if result.is_err() && s.vault.generation == original.generation {
            s.vault = original;
            s.state.device = writer;
        }
        result
    }
}

/// Stage the download in memory. Previewing or cancelling never changes the local checkpoint or the remote.
pub fn download_only(s: &Session, remote: &dyn Remote) -> Result<RotationPreview, String> {
    if s.unsaved {
        return Err("save pending changes before rotation".into());
    }
    let mut names = revisions(remote)?;
    names.retain(|n| !s.state.ignored.contains(n));
    let heads = new_heads(s, remote, &names)?;
    let mut preview = RotationPreview { vault: s.vault.clone(), report: Report::default() };
    for batch in heads.chunks(2) {
        for (_, vault) in fetch_batch(s, remote, batch, &mut preview.report)? {
            let merge = preview.vault.merge(vault);
            preview.report.conflicts.extend(merge.conflicts);
            preview.report.rolled_back |= merge.rolled_back;
            preview.report.downloaded += 1;
            if merge.changed {
                preview.vault.to_json()?;
            }
        }
    }
    preview.report.conflicts.sort();
    preview.report.conflicts.dedup();
    Ok(preview)
}

fn reconcile(s: &mut Session, remote: &dyn Remote, report: &mut Report) -> Result<(), String> {
    if s.unsaved {
        return Err("save pending changes before sync".into());
    }
    let listing = revisions(remote)?;
    let mut names: Vec<_> = listing.iter().filter(|n| !s.state.ignored.contains(n)).cloned().collect();
    let new = new_heads(s, remote, &names)?;
    let mut candidates = Vec::new();
    for batch in new.chunks(2) {
        let verified = fetch_batch(s, remote, batch, report)?;
        let mut changed = false;
        let mut rollback = false;
        for (name, vault) in verified {
            let covers = s.vault.contained_in(&vault);
            let merge = s.vault.merge(vault);
            if covers {
                candidates.push(name.clone());
            }
            changed |= merge.changed;
            rollback |= merge.rolled_back;
            report.downloaded += 1;
            for path in merge.conflicts {
                report.conflicts.push(path);
            }
        }
        if rollback {
            s.renew_device();
            report.rolled_back = true;
        }
        if changed || rollback {
            s.save()?;
        }
        s.state.seen.extend_from_slice(batch);
        s.save_state()?;
    }
    if let Some(previous) = &s.state.covering
        && names.contains(previous)
        && !names.iter().any(|name| name[13..21] == previous[13..21] && name[..12] > previous[..12])
    {
        candidates.push(previous.clone());
    }
    let mut contained = false;
    // This verifies what the server returns now. It cannot prove future availability
    // or that another client receives the same bytes.
    for name in candidates.into_iter().rev() {
        if decrypt_named(s, &name, &remote.get(&name)?)?.is_some_and(|v| s.vault.contained_in(&v)) {
            s.state.covering = Some(name);
            contained = true;
            break;
        }
    }
    let mut uploaded = None;
    if !contained {
        let highest = listing.iter().rev().find(|n| valid_name(n).is_some_and(|(_, writer)| writer == s.state.device));
        let mut floor = s.state.last_generation.max(s.vault.generation);
        let mut rewrite = s.vault.device != s.state.device;
        if let Some(head) = highest {
            let (generation, _) = valid_name(head).expect("filtered revision name");
            if generation >= s.vault.generation {
                // Ignored names and old-key files cannot set our generation counter.
                if s.state.ignored.contains(head) || decrypt_named(s, head, &remote.get(head)?)?.is_none() {
                    s.renew_device();
                } else {
                    floor = floor.max(generation);
                }
                rewrite = true;
            }
        }
        if rewrite {
            if floor >= 999_999_999_999 {
                return Err("the authenticated writer generation is exhausted".into());
            }
            s.state.last_generation = floor;
            s.save()?;
        }
        let name =
            format!("{:012}-{}-{}.sejf", s.vault.generation, s.state.device, secret::hex(&secret::random::<4>()));
        check_name(&name)?;
        let data = s.file_bytes()?;
        // Another process of this user can swap the file at that path. Upload
        // only what our own last save wrote: it must open with our key and
        // carry our device and generation.
        if !matches!(decrypt_named(s, &name, &data), Ok(Some(_))) {
            return Err("the vault file on disk is not what this session saved; nothing was uploaded".into());
        }
        remote.put(&name, &data)?;
        names.push(name.clone());
        names.sort();
        s.state.seen.push(name.clone());
        s.state.covering = Some(name.clone());
        uploaded = Some(name);
        report.uploaded = true;
    }
    s.state.synced_generation = s.vault.generation;
    s.state.seen.retain(|n| names.contains(n));
    // Save before pruning, so a failed delete does not cause a second upload.
    s.save_state()?;

    for name in prunable(&names, &s.state.seen, uploaded.as_deref()) {
        remote.remove(&name)?;
        s.state.seen.retain(|n| *n != name);
        report.removed += 1;
    }
    s.save_state()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const PW: &[u8] = b"correct horse";

    /// The data key is one per process, so tests that open vaults cannot run in parallel.
    static KEY_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    struct Fixture {
        root: PathBuf,
        remote: Dir,
        a: Session,
        b: Session,
        _key: std::sync::MutexGuard<'static, ()>,
    }

    /// Two devices with the same vault and an empty directory remote.
    fn fixture() -> Fixture {
        let _key = KEY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let root = std::env::temp_dir().join(tmp_name("sejf-sync-test-"));
        fs::create_dir_all(&root).unwrap();
        let (pa, pb) = (root.join("a.sejf"), root.join("b.sejf"));
        let a = Session::create(&pa, PW).unwrap();
        fs::copy(&pa, &pb).unwrap();
        let (b, _) = Session::open(&pb, PW).unwrap();
        assert_ne!(a.state.device, b.state.device);
        let remote = Dir::new(root.join("remote"));
        // A sync must not create the directory by itself.
        assert!(remote.list().unwrap_err().contains("sync init"));
        assert_eq!(init_remote(&remote).unwrap(), 0);
        Fixture { remote, root, a, b, _key }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    fn write(s: &mut Session, path: &str, text: &str) {
        s.vault.write(path, text).unwrap();
        s.save().unwrap();
    }

    fn read(s: &Session, path: &str) -> String {
        s.vault.read(path).unwrap().to_string()
    }

    fn remote_files(f: &Fixture) -> Vec<String> {
        revisions(&f.remote).unwrap()
    }

    #[test]
    fn more_than_256_writers_finish_in_one_sync_without_remote_changes() {
        let mut f = fixture();
        for n in 0..257 {
            f.a.state.device = format!("{n:08x}");
            f.a.save().unwrap();
            let name = format!("{:012}-{n:08x}-00000000.sejf", f.a.vault.generation);
            f.remote.put(&name, &f.a.file_bytes().unwrap()).unwrap();
        }
        let before = remote_files(&f);
        let report = download_only(&f.b, &f.remote).unwrap().report;
        assert_eq!(report.downloaded, 257);
        assert!(f.b.state.seen.is_empty() && !report.uploaded && report.removed == 0);
        assert_eq!(before, remote_files(&f));
    }

    #[test]
    fn ties_at_the_current_head_require_identical_bytes() {
        let mut f = fixture();
        write(&mut f.a, "/a", "secret");
        sync(&mut f.a, &f.remote).unwrap();
        let name = f.a.state.covering.clone().unwrap();
        let alias =
            format!("{}-{}.sejf", &name[..21], if &name[22..30] == "00000000" { "ffffffff" } else { "00000000" });
        let data = f.remote.get(&name).unwrap();
        f.remote.put(&alias, &data).unwrap();
        sync(&mut f.b, &f.remote).unwrap();
        assert_eq!(read(&f.b, "/a"), "secret");
        fs::write(f.remote.0.join(&alias), b"different").unwrap();
        assert!(sync(&mut f.a, &f.remote).is_err());
    }

    fn restore_below_remote_head(f: &mut Fixture, generation: u64) -> (Session, String) {
        write(&mut f.a, "/base", "preserved");
        let restored = f.root.join("restored");
        fs::copy(&f.a.path, &restored).unwrap();
        fs::copy(f.root.join("a.sejf.state"), f.root.join("restored.state")).unwrap();
        f.a.state.last_generation = generation - 1;
        f.a.save().unwrap();
        sync(&mut f.a, &f.remote).unwrap();
        let head = f.a.state.covering.clone().unwrap();
        let (client, _) = Session::open(&restored, PW).unwrap();
        assert_eq!(client.state.device, f.a.state.device);
        (client, head)
    }

    #[test]
    fn restored_writer_publishes_above_its_own_remote_head() {
        let mut f = fixture();
        let high = 8;
        let (mut client, _) = restore_below_remote_head(&mut f, high);
        write(&mut client, "/new", "after restore");
        assert!(client.vault.generation < high);
        let report = sync(&mut client, &f.remote).unwrap();
        assert!(report.uploaded && !report.rolled_back);
        assert!(client.vault.generation > high);
        assert_eq!(client.vault.device, f.a.vault.device);
        sync(&mut f.b, &f.remote).unwrap();
        assert_eq!(read(&f.b, "/new"), "after restore");
    }

    #[test]
    fn ignored_or_old_key_head_starts_a_new_writer_without_adopting_its_counter() {
        for ignore in [true, false] {
            let mut f = fixture();
            let high = 80;
            let (mut client, head) = restore_below_remote_head(&mut f, high);
            if ignore {
                client.state.ignored.push(head.clone());
            } else {
                client.rekey(b"new password", false).unwrap();
            }
            write(&mut client, "/new", "after restore");
            let previous_generation = client.vault.generation;
            assert!(sync(&mut client, &f.remote).unwrap().uploaded);
            let name = client.state.covering.as_ref().unwrap();
            assert_ne!(client.state.device, f.a.state.device);
            assert_eq!(valid_name(name), Some((previous_generation + 1, client.state.device.as_str())));
            assert!(client.vault.generation < high);
            let published = decrypt_named(&client, name, &f.remote.get(name).unwrap()).unwrap().unwrap();
            assert_eq!(&*published.read("/new").unwrap(), "after restore");
            assert!(remote_files(&f).contains(&head));
        }
    }

    #[test]
    fn exhausted_authenticated_writer_stops_before_upload() {
        let mut f = fixture();
        let (mut client, head) = restore_below_remote_head(&mut f, 999_999_999_999);
        write(&mut client, "/new", "pending publication");
        for _ in 0..2 {
            assert_eq!(
                sync(&mut client, &f.remote).err().as_deref(),
                Some("the authenticated writer generation is exhausted")
            );
            assert_eq!(client.state.device, f.a.state.device);
            assert_eq!(read(&client, "/new"), "pending publication");
            assert_eq!(remote_files(&f), std::slice::from_ref(&head));
        }
    }

    #[test]
    fn preview_lists_remote_changes_without_modifying_the_live_vault() {
        let mut f = fixture();
        write(&mut f.a, "/edit", "old");
        write(&mut f.a, "/remove", "old");
        sync(&mut f.a, &f.remote).unwrap();
        sync(&mut f.b, &f.remote).unwrap();
        write(&mut f.b, "/edit", "replacement");
        write(&mut f.b, "/add", "new");
        f.b.vault.remove("/remove", false).unwrap();
        f.b.save().unwrap();
        sync(&mut f.b, &f.remote).unwrap();
        let before = f.a.file_bytes().unwrap();
        let seen = f.a.state.seen.clone();
        let preview = download_only(&f.a, &f.remote).unwrap();
        assert_eq!(preview.vault.changes_from(&f.a.vault), ["added /add", "changed /edit", "removed /remove"]);
        assert_eq!(read(&f.a, "/edit"), "old");
        assert_eq!(f.a.state.seen, seen);
        assert_eq!(f.a.file_bytes().unwrap(), before);
        preview.rotate(&mut f.a, b"rotated", false).unwrap();
        assert_eq!(read(&f.a, "/edit"), "replacement");
        assert!(!f.a.vault.is_file("/remove"));
    }

    #[test]
    fn late_head_does_not_duplicate_a_generation_or_block_a_third_device() {
        let mut f = fixture();
        let third = f.root.join("c");
        fs::copy(&f.a.path, &third).unwrap();
        write(&mut f.b, "/b", "shared");
        sync(&mut f.b, &f.remote).unwrap();
        let late = f.b.state.covering.clone().unwrap();
        sync(&mut f.a, &f.remote).unwrap();
        let visible = f.remote.0.join(&late);
        let hidden = f.root.join("out-of-listing");
        fs::rename(&visible, &hidden).unwrap();
        write(&mut f.a, "/a", "new");
        sync(&mut f.a, &f.remote).unwrap();
        assert!(!f.a.state.seen.contains(&late));
        fs::rename(&hidden, &visible).unwrap();
        assert!(!sync(&mut f.a, &f.remote).unwrap().uploaded);
        let (mut c, _) = Session::open(&third, PW).unwrap();
        for client in [&mut c, &mut f.b, &mut f.a] {
            sync(client, &f.remote).unwrap();
            assert_eq!(read(client, "/a"), "new");
            assert_eq!(read(client, "/b"), "shared");
        }
        let count = remote_files(&f).len();
        let pairs: std::collections::BTreeSet<_> = remote_files(&f).into_iter().map(|n| n[..21].to_string()).collect();
        assert_eq!(pairs.len(), count);
    }

    #[test]
    fn sync_checkpoints_batches_and_resumes_after_a_bad_head() {
        let mut f = fixture();
        let mut names = Vec::new();
        for n in 1..=4 {
            f.a.state.device = format!("{n:08x}");
            write(&mut f.a, &format!("/item{n}"), "value");
            let name = format!("{:012}-{}-00000000.sejf", f.a.vault.generation, f.a.state.device);
            f.remote.put(&name, &f.a.file_bytes().unwrap()).unwrap();
            names.push(name);
        }
        let last = names.last().unwrap();
        let bytes = f.remote.get(last).unwrap();
        fs::write(f.remote.0.join(last), b"unreadable").unwrap();
        assert!(sync(&mut f.b, &f.remote).is_err());
        assert_eq!(f.b.state.seen, names[..2]);
        let resumed = f.root.join("resumed");
        fs::copy(&f.b.path, &resumed).unwrap();
        fs::copy(f.root.join("b.sejf.state"), f.root.join("resumed.state")).unwrap();
        let (mut client, _) = Session::open(&resumed, PW).unwrap();
        assert_eq!(client.state.seen, names[..2]);
        fs::write(f.remote.0.join(last), bytes).unwrap();
        assert_eq!(sync(&mut client, &f.remote).unwrap().downloaded, 2);
        assert_eq!(read(&client, "/item4"), "value");
        assert_eq!(remote_files(&f), names);
    }

    #[test]
    fn missing_covering_revision_is_republished() {
        let mut f = fixture();
        write(&mut f.a, "/x", "old");
        sync(&mut f.a, &f.remote).unwrap();
        write(&mut f.a, "/x", "latest");
        sync(&mut f.a, &f.remote).unwrap();
        f.remote.remove(f.a.state.covering.as_ref().unwrap()).unwrap();
        assert!(sync(&mut f.a, &f.remote).unwrap().uploaded);
        sync(&mut f.b, &f.remote).unwrap();
        assert_eq!(read(&f.b, "/x"), "latest");
    }

    #[test]
    fn unsaved_edits_never_publish() {
        let mut f = fixture();
        f.a.vault.write("/x", "pending").unwrap();
        f.a.unsaved = true;
        assert!(sync(&mut f.a, &f.remote).is_err());
        assert!(remote_files(&f).is_empty());
    }

    #[test]
    fn name_pattern_is_exact() {
        assert_eq!(valid_name("000000000042-0123abcd-deadbeef.sejf"), Some((42, "0123abcd")));
        for bad in [
            "",
            "00000000042-0123abcd-deadbeef.sejf",
            "000000000042-0123ABCD-deadbeef.sejf",
            "000000000042-0123abcd-deadbeef.sejf.bak",
            "000000000042_0123abcd-deadbeef.sejf",
            "../00000042-0123abcd-deadbeef.sejf",
            "00000000004é-0123abcd-deadbeef.sej",
        ] {
            assert_eq!(valid_name(bad), None, "{bad}");
        }
    }

    #[test]
    fn remote_spec_is_validated() {
        let tmp = Path::new("/tmp");
        for good in ["/mnt/usb/sejf", "host:dir", "user@host.example:~/sejf/v1"] {
            assert!(open_remote(good, tmp).is_ok(), "{good}");
        }
        for bad in [
            "host",
            "-oProxyCommand=x:dir",
            "host:-dir",
            "host:",
            ":dir",
            "host:a b",
            "host:a\nrm x",
            "ho st:dir",
            "host:\"x\"",
        ] {
            assert!(open_remote(bad, tmp).is_err(), "{bad}");
        }
    }

    #[test]
    fn edits_on_two_devices_converge() {
        let mut f = fixture();
        write(&mut f.a, "/mail", "a1\n");
        write(&mut f.b, "/bank", "b1\n");

        let r = sync(&mut f.a, &f.remote).unwrap();
        assert!(r.uploaded && r.downloaded == 0);
        let r = sync(&mut f.b, &f.remote).unwrap();
        assert!(r.uploaded && r.downloaded == 1 && r.conflicts.is_empty());
        let r = sync(&mut f.a, &f.remote).unwrap();
        // b's revision already holds everything a has.
        assert!(!r.uploaded && r.downloaded == 1);

        for s in [&f.a, &f.b] {
            assert_eq!(read(s, "/mail"), "a1\n");
            assert_eq!(read(s, "/bank"), "b1\n");
        }
    }

    #[test]
    fn nothing_changed_means_no_upload() {
        let mut f = fixture();
        write(&mut f.a, "/x", "1\n");
        assert!(sync(&mut f.a, &f.remote).unwrap().uploaded);
        let before = remote_files(&f);
        let r = sync(&mut f.a, &f.remote).unwrap();
        assert!(!r.uploaded && r.downloaded == 0 && r.removed == 0);
        assert_eq!(remote_files(&f), before);

        sync(&mut f.b, &f.remote).unwrap();
        let before = remote_files(&f);
        assert!(!sync(&mut f.b, &f.remote).unwrap().uploaded);
        assert_eq!(remote_files(&f), before);
    }

    #[test]
    fn concurrent_edit_is_reported_and_converges() {
        let mut f = fixture();
        write(&mut f.a, "/x", "base\n");
        sync(&mut f.a, &f.remote).unwrap();
        sync(&mut f.b, &f.remote).unwrap();

        write(&mut f.a, "/x", "from a\n");
        write(&mut f.b, "/x", "from b\n");
        sync(&mut f.a, &f.remote).unwrap();
        let r = sync(&mut f.b, &f.remote).unwrap();
        assert_eq!(r.conflicts.len(), 1);
        assert!(r.uploaded);
        sync(&mut f.a, &f.remote).unwrap();

        let (xa, xb) = (read(&f.a, "/x"), read(&f.b, "/x"));
        assert_eq!(xa, xb);
        // The losing text is kept in history on both devices.
        let loser = if xa == "from a\n" { "from b\n" } else { "from a\n" };
        for s in [&f.a, &f.b] {
            let hist = &s.vault.entry("/x").unwrap().history;
            assert!(hist.iter().any(|o| *o.content.open() == *loser));
        }
    }

    #[test]
    fn delete_syncs() {
        let mut f = fixture();
        write(&mut f.a, "/x", "1\n");
        sync(&mut f.a, &f.remote).unwrap();
        sync(&mut f.b, &f.remote).unwrap();
        f.b.vault.remove("/x", false).unwrap();
        f.b.save().unwrap();
        sync(&mut f.b, &f.remote).unwrap();
        sync(&mut f.a, &f.remote).unwrap();
        assert!(!f.a.vault.is_file("/x"));
    }

    #[test]
    fn junk_names_are_ignored() {
        let mut f = fixture();
        write(&mut f.a, "/x", "1\n");
        sync(&mut f.a, &f.remote).unwrap();
        for junk in ["notes.txt", "999999999999-zzzzzzzz-00000000.sejf", ".tmp-0011"] {
            fs::write(f.remote.0.join(junk), b"junk").unwrap();
        }
        let r = sync(&mut f.b, &f.remote).unwrap();
        assert_eq!(r.downloaded, 1);
        assert_eq!(read(&f.b, "/x"), "1\n");
        assert!(f.remote.0.join("notes.txt").exists());
    }

    #[test]
    fn bad_revision_stops_sync_before_any_change() {
        let mut f = fixture();
        write(&mut f.a, "/x", "1\n");
        sync(&mut f.a, &f.remote).unwrap();
        let bad = "999999999999-0badc0de-00000000.sejf";
        fs::write(f.remote.0.join(bad), b"not a vault").unwrap();

        write(&mut f.b, "/y", "2\n");
        let before = remote_files(&f);
        let err = sync(&mut f.b, &f.remote).unwrap_err();
        assert!(err.contains(bad), "{err}");
        assert_eq!(remote_files(&f), before);
        assert!(!f.b.vault.is_file("/x"));
    }

    #[test]
    fn revision_of_another_vault_is_refused() {
        let mut f = fixture();
        let other_path = f.root.join("other.sejf");
        let mut other = Session::create(&other_path, PW).unwrap();
        write(&mut other, "/evil", "x\n");
        sync(&mut other, &f.remote).unwrap();
        assert!(sync(&mut f.a, &f.remote).is_err());
        assert!(!f.a.vault.is_file("/evil"));
    }

    #[test]
    fn old_revisions_are_pruned() {
        let mut f = fixture();
        for i in 0..KEEP + 5 {
            write(&mut f.a, "/x", &format!("{i}\n"));
            assert!(sync(&mut f.a, &f.remote).unwrap().uploaded);
        }
        assert_eq!(remote_files(&f).len(), KEEP);
        // The newest revision is still complete.
        sync(&mut f.b, &f.remote).unwrap();
        assert_eq!(read(&f.b, "/x"), format!("{}\n", KEEP + 4));
    }

    #[test]
    fn low_generation_device_is_not_pruned() {
        let mut f = fixture();
        for i in 0..KEEP + 5 {
            write(&mut f.a, "/x", &format!("{i}\n"));
            sync(&mut f.a, &f.remote).unwrap();
        }
        // b is many generations behind, so its file name sorts first.
        write(&mut f.b, "/only-b", "keep me\n");
        f.b.state.seen = remote_files(&f);
        let r = sync(&mut f.b, &f.remote).unwrap();
        assert!(r.uploaded);
        let mine: Vec<String> =
            remote_files(&f).into_iter().filter(|n| valid_name(n).unwrap().1 == f.b.state.device).collect();
        assert_eq!(mine.len(), 1, "b's only revision must stay on the remote");
        sync(&mut f.a, &f.remote).unwrap();
        assert_eq!(read(&f.a, "/only-b"), "keep me\n");
    }

    #[test]
    fn prune_keeps_newest_per_device_and_this_upload() {
        let n = |generation: u64, device: &str| format!("{generation:012}-{device}-00000000.sejf");
        let mut names: Vec<String> = (1..=3).map(|g| n(g, "bbbbbbbb")).collect();
        names.extend((10..30).map(|g| n(g, "aaaaaaaa")));
        names.sort();
        // Everything seen: only b's older files and a's files outside the newest KEEP go.
        let gone = prunable(&names, &names, None);
        assert!(gone.contains(&n(1, "bbbbbbbb")) && gone.contains(&n(2, "bbbbbbbb")));
        assert!(!gone.contains(&n(3, "bbbbbbbb")));
        assert_eq!(gone.len(), 2 + 20 - KEEP);
        // Unseen files and the file uploaded in this run always stay.
        assert!(prunable(&names, &[], None).is_empty());
        assert!(!prunable(&names, &names, Some(&n(1, "bbbbbbbb"))).contains(&n(1, "bbbbbbbb")));
    }

    #[test]
    fn renamed_revision_is_refused() {
        let mut f = fixture();
        write(&mut f.a, "/x", "1\n");
        sync(&mut f.a, &f.remote).unwrap();
        let real = remote_files(&f).pop().unwrap();
        // The server offers a's old file as a newer one from another device.
        let fake = "999999999999-0badc0de-00000000.sejf";
        fs::copy(f.remote.0.join(&real), f.remote.0.join(fake)).unwrap();
        let err = sync(&mut f.b, &f.remote).unwrap_err();
        assert!(err.contains("does not match"), "{err}");
        assert!(!f.b.vault.is_file("/x"));
    }

    #[test]
    fn copied_vault_uploads_under_its_own_device() {
        let mut f = fixture();
        // b never saved: its file still says it was written by a.
        assert_ne!(f.b.vault.device, f.b.state.device);
        assert!(sync(&mut f.b, &f.remote).unwrap().uploaded);
        assert!(sync(&mut f.a, &f.remote).is_ok());
    }

    #[test]
    fn an_ignored_file_no_longer_blocks_sync() {
        let mut f = fixture();
        sync(&mut f.a, &f.remote).unwrap();
        let junk = "000000000099-cccccccc-dddddddd.sejf";
        fs::write(f.root.join("remote").join(junk), b"not a vault").unwrap();
        assert!(sync(&mut f.b, &f.remote).unwrap_err().contains(junk));
        f.b.state.ignored.push(junk.into());
        f.b.vault.write("/from-b", "x").unwrap();
        f.b.save().unwrap();
        assert!(sync(&mut f.b, &f.remote).unwrap().uploaded);
        // The junk file is left alone on the remote.
        assert!(f.root.join("remote").join(junk).exists());
    }

    #[test]
    fn a_swapped_vault_file_is_not_uploaded() {
        let mut f = fixture();
        let old = fs::read(&f.a.path).unwrap();
        f.a.vault.write("/f", "x").unwrap();
        f.a.save().unwrap();
        // Someone puts an older (still valid) file at the path.
        fs::write(&f.a.path, &old).unwrap();
        assert!(sync(&mut f.a, &f.remote).unwrap_err().contains("not what this session saved"));
        assert!(f.remote.list().unwrap().is_empty());
        // After our own next save the upload works again.
        f.a.save().unwrap();
        assert!(sync(&mut f.a, &f.remote).unwrap().uploaded);
    }

    #[test]
    fn fetch_newest_picks_highest_generation() {
        let mut f = fixture();
        assert!(fetch_newest(&f.remote).is_err());
        write(&mut f.a, "/x", "1\n");
        sync(&mut f.a, &f.remote).unwrap();
        write(&mut f.a, "/x", "2\n");
        sync(&mut f.a, &f.remote).unwrap();
        let (_, data) = fetch_newest(&f.remote).unwrap();
        assert_eq!(data, f.a.file_bytes().unwrap());
    }
}
