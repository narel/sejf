//! An open vault on disk: load, atomic save, state file, instance lock.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};

use blake2::{Blake2s256, Digest};
use chacha20poly1305::{
    XChaCha20Poly1305,
    aead::{Aead, KeyInit, Payload},
};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::format::{self, Header};
use crate::secret::{self, Sealed, hex, random};
use crate::vault::{self, Merge, Vault};

/// Device-local state authenticated under the current vault key.
#[derive(Clone, Serialize, Deserialize, Default)]
pub struct State {
    pub device: String,
    /// Highest generation this device has written or opened.
    pub last_generation: u64,
    /// Local generation that is known to be on the remote.
    pub synced_generation: u64,
    pub remote: Option<String>,
    #[serde(default)]
    pub covering: Option<String>,
    /// Remote revision files already merged.
    pub seen: Vec<String>,
    /// Remote files the user told us to skip (`sync ignore`): junk that
    /// cannot be decrypted would otherwise block every sync.
    #[serde(default)]
    pub ignored: Vec<String>,
}

const MAX_STATE: usize = 8 << 20;

fn decode_state(raw: &[u8], vault_id: &str, key: &[u8; 32]) -> Result<State, String> {
    let (nonce, ct) =
        raw.strip_prefix(b"SEJFS1").and_then(|b| b.split_first_chunk::<24>()).ok_or("damaged state header")?;
    let aad = format!("sejf/state/v1/{vault_id}");
    let json = XChaCha20Poly1305::new(key.into())
        .decrypt(nonce.into(), Payload { msg: ct, aad: aad.as_bytes() })
        .map_err(|_| "state authentication failed")?;
    let state: State = serde_json::from_slice(&json).map_err(|_| "invalid state")?;
    if state.device.len() != 8
        || !state.device.bytes().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
        || state.last_generation >= 1_000_000_000_000
        || !state.seen.iter().chain(&state.ignored).chain(&state.covering).all(|n| crate::sync::valid_name(n).is_some())
    {
        return Err("invalid sync state".into());
    }
    Ok(state)
}

pub struct Session {
    pub path: PathBuf,
    pub vault: Vault,
    pub state: State,
    /// True when a save failed and memory has changes that are not on disk.
    pub unsaved: bool,
    /// Problems that did not stop an operation. The shell shows and clears them.
    pub notes: Vec<String>,
    header: Header,
    factor_id: Option<String>,
    file_digest: [u8; 32],
    _lock: File,
}

fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut s = path.as_os_str().to_owned();
    s.push(suffix);
    PathBuf::from(s)
}

fn err(what: &str, path: &Path, e: std::io::Error) -> String {
    format!("{what} {}: {e}", crate::host::display_path(path).display())
}

/// Reads a file but refuses anything larger than a vault can be.
pub fn read_limited(path: &Path) -> Result<Vec<u8>, String> {
    read_regular(path).map_err(|e| err("cannot read", path, e))
}

/// Reads a regular file. Another process of the user could put a FIFO or a
/// device in place of one of our files; opening that must not block us (the
/// vault would stay unlocked) or feed us endless data.
pub(crate) fn read_regular(path: &Path) -> std::io::Result<Vec<u8>> {
    read_bounded(path, format::MAX_FILE)
}

fn read_bounded(path: &Path, limit: usize) -> std::io::Result<Vec<u8>> {
    let f = OpenOptions::new().read(true).custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW).open(path)?;
    if !f.metadata()?.is_file() {
        return Err(std::io::Error::other("not a regular file"));
    }
    let mut data = Vec::new();
    f.take(limit as u64 + 1).read_to_end(&mut data)?;
    if data.len() > limit {
        return Err(std::io::Error::other("file is too large"));
    }
    Ok(data)
}

/// Writes through a temp file and a rename, so a crash leaves the old file.
pub fn write_atomic(path: &Path, data: &[u8]) -> Result<(), String> {
    replace(path, data)?;
    sync_parent(path)
}

#[cfg(test)]
thread_local! {
    static FAIL_PARENT_SYNC: std::cell::RefCell<Option<PathBuf>> = const { std::cell::RefCell::new(None) };
}

pub fn sync_parent(path: &Path) -> Result<(), String> {
    #[cfg(test)]
    if FAIL_PARENT_SYNC.with(|slot| {
        let mut slot = slot.borrow_mut();
        if slot.as_deref() == Some(path) {
            slot.take();
            true
        } else {
            false
        }
    }) {
        return Err("injected directory sync failure".into());
    }
    let dir = path.parent().filter(|d| !d.as_os_str().is_empty()).unwrap_or(Path::new("."));
    File::open(dir).and_then(|d| d.sync_all()).map_err(|e| err("cannot confirm durability of", dir, e))
}

// Success means the rename is visible. Callers record the commit before syncing the directory.
fn replace(path: &Path, data: &[u8]) -> Result<(), String> {
    let tmp = with_suffix(path, &format!(".tmp-{}", hex(&random::<16>())));
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)
        .map_err(|e| err("cannot create", &tmp, e))?;
    f.write_all(data).and_then(|_| f.sync_all()).and_then(|_| fs::rename(&tmp, path)).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        err("cannot write", path, e)
    })
}

pub const VERIFY_ROTATION: &str =
    "the old password matches. Verify the new key fingerprint on the device that rotated it";

/// Error of `decrypt_revision` for a file written before a re-key.
pub const OLD_KEY: &str = "written with a data key from before the re-key";

fn crc16(data: &[u8]) -> u16 {
    let mut crc = 0xffffu16;
    for &b in data {
        crc ^= (b as u16) << 8;
        for _ in 0..8 {
            crc = if crc & 0x8000 != 0 { (crc << 1) ^ 0x1021 } else { crc << 1 };
        }
    }
    crc
}

fn unhex32(text: &str) -> Option<Zeroizing<[u8; 32]>> {
    let mut out = Zeroizing::new([0u8; 32]);
    if text.len() != 64 || !text.is_ascii() {
        return None;
    }
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

/// The device secret as text for typing on another device: 17 groups of
/// four hex digits. The last group is a checksum that catches typing mistakes.
pub fn encode_device_secret(secret: &[u8; 32]) -> Zeroizing<String> {
    let digits = Zeroizing::new(format!("{}{:04x}", hex(secret), crc16(secret)).to_uppercase());
    let mut text = Zeroizing::new(String::with_capacity(96));
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && i % 4 == 0 {
            text.push('-');
        }
        text.push(c);
    }
    text
}

pub fn decode_device_secret(text: &str) -> Result<Zeroizing<[u8; 32]>, String> {
    let mut digits = Zeroizing::new(String::with_capacity(96));
    for c in text.chars().filter(|c| !(c.is_whitespace() || *c == '-')) {
        if !c.is_ascii_hexdigit() || digits.len() >= 68 {
            return Err("the device secret has 68 hex digits (0-9, A-F)".into());
        }
        digits.push(c.to_ascii_lowercase());
    }
    let secret = (digits.len() == 68).then(|| unhex32(&digits[..64])).flatten();
    match secret {
        Some(s) if format!("{:04x}", crc16(&*s)) == digits[64..] => Ok(s),
        Some(_) => Err("the device secret has a typing mistake (checksum does not match)".into()),
        None => Err("the device secret has 68 hex digits (0-9, A-F)".into()),
    }
}

fn read_key_file(path: &Path) -> Result<Option<Zeroizing<[u8; 32]>>, String> {
    match read_bounded(path, 1024) {
        Ok(raw) => {
            let raw = Zeroizing::new(raw);
            let text = std::str::from_utf8(&raw)
                .map_err(|_| format!("{} is damaged", crate::host::display_path(path).display()))?;
            decode_device_secret(text)
                .map(Some)
                .map_err(|_| format!("{} is damaged", crate::host::display_path(path).display()))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(err("cannot read", path, e)),
    }
}

fn write_key_file(path: &Path, secret: &[u8; 32]) -> Result<(), String> {
    let mut text = encode_device_secret(secret);
    text.push('\n');
    write_atomic(path, text.as_bytes())
}

fn remove_if_there(path: &Path) -> Result<(), String> {
    match fs::remove_file(path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(err("cannot remove", path, e)),
        _ => Ok(()),
    }
}

/// Saves a device secret typed by the user (clone, or after a re-key elsewhere).
pub fn store_device_secret(vault: &Path, secret: &[u8; 32]) -> Result<(), String> {
    write_key_file(&with_suffix(vault, ".key"), secret)
}

/// True when the vault file needs a device secret and this device has none.
pub fn needs_device_secret(vault: &Path) -> Result<bool, String> {
    let file = read_limited(vault)?;
    let (header, _) = Header::parse(&file)?;
    let have = with_suffix(vault, ".key").exists() || with_suffix(vault, ".key.new").exists();
    Ok(header.needs_device_secret() && !have)
}

fn lock(path: &Path) -> Result<File, String> {
    let lock_path = with_suffix(path, ".lock");
    let f = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        // A FIFO put at this path must fail the open, not block it.
        .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW)
        .open(&lock_path)
        .map_err(|e| err("cannot open", &lock_path, e))?;
    if !f.metadata().map_err(|e| err("cannot inspect", &lock_path, e))?.is_file() {
        return Err("lock must be a regular file".into());
    }
    if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err("this vault is already open in another sejf".into());
    }
    Ok(f)
}

impl Session {
    /// Makes a new empty vault. Refuses to replace an existing file.
    pub fn create(path: &Path, password: &[u8]) -> Result<Session, String> {
        if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
            crate::host::Directory::open(dir, true).map_err(|e| err("cannot create", dir, e))?;
        }
        let _lock = lock(path)?;
        // Checked under the lock, so two `init` runs cannot replace each other.
        if path.exists() {
            return Err(format!("{} already exists", crate::host::display_path(path).display()));
        }
        // They can be the last copy of an earlier vault or its device secret.
        for suffix in ["", ".key", ".key.new", ".state", ".bak"] {
            let left = with_suffix(path, suffix);
            match fs::symlink_metadata(&left) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
                Err(e) => return Err(err("cannot inspect", &left, e)),
                Ok(_) => {
                    return Err(format!(
                        "{} is left from an earlier vault. Move it to a safe place first, or give another vault path",
                        crate::host::display_path(&left).display()
                    ));
                }
            }
        }
        let dk = Zeroizing::new(random::<32>());
        let header = Header::create(password, None, &dk)?;
        secret::set_data_key(&dk);
        let state = State { device: hex(&random::<4>()), ..State::default() };
        let vault = Vault::new(&state.device);
        let mut s = Session {
            path: path.to_path_buf(),
            vault,
            state,
            unsaved: false,
            notes: Vec::new(),
            header,
            factor_id: None,
            file_digest: [0; 32],
            _lock,
        };
        s.save()?;
        Ok(s)
    }

    /// Opens a vault. Also returns warnings the user should see.
    #[cfg(test)]
    pub fn open(path: &Path, password: &[u8]) -> Result<(Session, Vec<String>), String> {
        Self::open_with_secret(path, password, None, None)
    }

    pub fn open_with_secret(
        path: &Path,
        password: &[u8],
        supplied: Option<&[u8; 32]>,
        revision: Option<&str>,
    ) -> Result<(Session, Vec<String>), String> {
        let _lock = lock(path)?;
        let file = read_limited(path)?;
        let (header, body) = Header::parse(&file)?;
        // `.key.new` is left behind when a re-key was interrupted after the
        // vault was written but before the key file was renamed.
        let (key, staged) = (with_suffix(path, ".key"), with_suffix(path, ".key.new"));
        // The key files are read only when the header needs them, so a
        // damaged one cannot block a vault that does not use it.
        let mut staged_secret = None;
        let mut factor_id = supplied.map(secret::fingerprint);
        let dk = if !header.needs_device_secret() || supplied.is_some() {
            header.unwrap_key(password, supplied)?
        } else {
            let primary = read_key_file(&key).and_then(|d| {
                let k = header.unwrap_key(password, d.as_deref())?;
                factor_id = d.as_deref().map(secret::fingerprint);
                Ok(k)
            });
            match primary {
                Ok(k) => k,
                Err(primary_error) => {
                    let Some(candidate) = read_key_file(&staged)? else { return Err(primary_error) };

                    factor_id = Some(secret::fingerprint(&candidate));
                    let k = header.unwrap_key(password, Some(&candidate))?;
                    staged_secret = Some(candidate);
                    k
                }
            }
        };
        let json = format::open(&header, &dk, body)?;
        secret::set_data_key(&dk);

        let mut warnings = Vec::new();
        let state_path = with_suffix(path, ".state");
        let (mut vault, repaired) = Vault::decode(&json, "")?;
        if revision.is_some_and(|name| crate::sync::valid_name(name) != Some((vault.generation, vault.device.as_str())))
        {
            return Err("revision name differs from authenticated writer or generation".into());
        }
        let fresh = || State { device: hex(&random::<4>()), ..State::default() };
        let mut state = match read_bounded(&state_path, MAX_STATE) {
            Ok(raw) if raw.first() == Some(&b'{') => {
                warnings.push("Legacy unsigned sync settings discarded. Set your remote again with sync init.".into());
                fresh()
            }
            Ok(raw) => match decode_state(&raw, &vault.vault_id, &dk) {
                Ok(state) => state,
                Err(_)
                    if vault
                        .old_keys
                        .iter()
                        .filter_map(|k| unhex32(&k.open()))
                        .any(|old| decode_state(&raw, &vault.vault_id, &old).is_ok()) =>
                {
                    warnings.push("State predates key rotation. Configure the remote again with sync init.".into());
                    fresh()
                }
                Err(e) => {
                    return Err(format!(
                        "{}: {e}. Move the state file aside to reset sync settings",
                        crate::host::display_path(&state_path).display()
                    ));
                }
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => fresh(),
            Err(e) => return Err(err("cannot read", &state_path, e)),
        };
        if let Some(d) = supplied.filter(|_| header.needs_device_secret()) {
            store_device_secret(path, d)?;
        } else if let Some(candidate) = staged_secret {
            write_key_file(&key, &candidate)?;
            remove_if_there(&staged)?;
            sync_parent(&key)?;
        }
        if vault.generation < state.last_generation {
            warnings.push(format!(
                "the vault file is at generation {}, but this device has seen {}. \
                 Someone may have put back an old file.",
                vault.generation, state.last_generation
            ));
            // Edits made from an old file must not reuse the edit counters
            // of this device, or a merge could not tell them apart.
            state.device = hex(&random::<4>());
            // Fetch everything again, also the newer data this device wrote.
            state.seen.clear();
            state.synced_generation = 0;
        }
        state.last_generation = state.last_generation.max(vault.generation);
        vault.set_device(&state.device);
        let mut s = Session {
            path: path.to_path_buf(),
            vault,
            state,
            unsaved: false,
            notes: Vec::new(),
            header,
            factor_id,
            file_digest: Blake2s256::digest(&file).into(),
            _lock,
        };
        if repaired && revision.is_none() {
            let backup = with_suffix(path, &format!(".legacy-{}", hex(&random::<8>())));
            let mut original = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&backup)
                .map_err(|e| err("cannot preserve original", &backup, e))?;
            original
                .write_all(&file)
                .and_then(|_| original.sync_all())
                .map_err(|e| err("cannot preserve original", &backup, e))?;
            sync_parent(&backup)?;
            s.save()?;
            warnings.push(format!(
                "Recovered legacy entries. Check binary entries and .conflict files. Delete the original encrypted copy after verifying recovery: {}",
                crate::host::display_path(&backup).display()
            ));
        } else if repaired {
            // The original remote name was checked before this save assigns a local generation.
            s.save()?;
            warnings.push(
                "Recovered legacy entries from the downloaded revision. Check binary entries and .conflict files."
                    .into(),
            );
        } else {
            s.save_state()?;
        }
        Ok((s, warnings))
    }

    pub fn has_legacy_copy(&self) -> std::io::Result<bool> {
        let dir = self.path.parent().filter(|d| !d.as_os_str().is_empty()).unwrap_or(Path::new("."));
        let prefix = with_suffix(&self.path, ".legacy-");
        let prefix = prefix.file_name().expect("vault filename").as_encoded_bytes();
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let name = entry.file_name();
            if let Some(tag) = name.as_encoded_bytes().strip_prefix(prefix)
                && tag.len() == 16
                && tag.iter().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
                && entry.file_type()?.is_file()
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    pub fn reserved_file(&self, meta: &fs::Metadata) -> Result<bool, String> {
        for suffix in ["", ".key", ".key.new", ".bak", ".lock", ".state"] {
            let path = with_suffix(&self.path, suffix);
            match fs::metadata(&path) {
                Ok(m) if crate::host::same_object(meta, &m) => return Ok(true),
                Ok(_) => (),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
                Err(e) => return Err(err("cannot identify", &path, e)),
            }
        }
        Ok(false)
    }

    pub fn install_clone(&mut self, to: &Path, remote: &str) -> Result<(), String> {
        let guard = lock(to)?;
        for suffix in ["", ".key", ".key.new", ".state", ".bak"] {
            match fs::symlink_metadata(with_suffix(to, suffix)) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
                _ => {
                    return Err(format!(
                        "clone destination or sidecar exists: {}",
                        crate::host::display_path(to).display()
                    ));
                }
            }
        }
        if let Some(key) = self.device_secret()? {
            write_key_file(&with_suffix(to, ".key.new"), &key)?;
        }
        crate::host::rename_new(&self.path, to).map_err(|e| err("cannot install clone", to, e))?;
        self.path = to.to_owned();
        self._lock = guard;
        sync_parent(to)?;
        if self.uses_device_secret() {
            self.finish_key_file(true)?;
        }
        self.state.remote = Some(remote.to_owned());
        self.save_state()
    }

    /// Writes the vault to disk as a new generation.
    pub fn save(&mut self) -> Result<(), String> {
        self.unsaved = true;
        let before = (self.vault.generation, self.vault.device.clone(), self.vault.written);
        // Each generation must fit the revision filename.
        self.vault.generation = self
            .vault
            .generation
            .max(self.state.last_generation)
            .checked_add(1)
            .filter(|n| *n <= 999_999_999_999)
            .ok_or("the generation counter in the state file is damaged")?;
        self.vault.device = self.state.device.clone();
        self.vault.written = vault::now();
        if let Err(e) = self.write_vault() {
            // Memory must describe the file on disk: sync names uploads from it.
            (self.vault.generation, self.vault.device, self.vault.written) = before;
            self.unsaved = true;
            return Err(e);
        }
        sync_parent(&self.path)?;
        self.unsaved = false;
        self.state.last_generation = self.vault.generation;
        // The data is safe at this point; say so, or the user repeats the work.
        self.save_state().map_err(|e| format!("the vault was saved, but the state file was not: {e}"))
    }

    /// Makes `.bak` hold the content of the current vault file. A hard link
    /// costs no space and no time; the vault file is only ever replaced by a
    /// rename, so the link keeps the old content.
    fn backup(&self) -> Result<(), String> {
        if !self.path.exists() {
            return Ok(());
        }
        let bak = with_suffix(&self.path, ".bak");
        let tmp = with_suffix(&self.path, &format!(".bak-{}", hex(&random::<16>())));
        match fs::hard_link(&self.path, &tmp) {
            Ok(()) => {
                let renamed = fs::rename(&tmp, &bak);
                // rename is a no-op if both names already refer to the same inode.
                let _ = fs::remove_file(&tmp);
                renamed.map_err(|e| err("cannot replace", &bak, e))?;
                sync_parent(&bak)
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Err(err("backup collision", &tmp, e)),
            Err(_) => write_atomic(&bak, &read_limited(&self.path)?),
        }
    }

    fn write_vault(&mut self) -> Result<(), String> {
        let json = self.vault.to_json()?;
        let data = format::seal(&self.header, &secret::data_key(), &json);
        // Keep the previous version. A new program should not hold the only
        // copy. A failed backup must not stop the save itself.
        if let Err(e) = self.backup() {
            self.notes.push(format!("the previous version was not kept as a backup: {e}"));
        }
        if data.len() > format::MAX_FILE {
            return Err("vault file exceeds 64 MiB".into());
        }
        replace(&self.path, &data)?;
        self.file_digest = Blake2s256::digest(&data).into();
        Ok(())
    }

    pub fn save_state(&self) -> Result<(), String> {
        let raw = serde_json::to_vec_pretty(&self.state).expect("state serialization cannot fail");
        let nonce = random::<24>();
        let cipher = XChaCha20Poly1305::new((&*secret::data_key()).into());
        let aad = format!("sejf/state/v1/{}", self.vault.vault_id);
        let ct = cipher
            .encrypt((&nonce).into(), Payload { msg: &raw, aad: aad.as_bytes() })
            .map_err(|_| "cannot authenticate state")?;
        let mut file = b"SEJFS1".to_vec();
        file.extend_from_slice(&nonce);
        file.extend(ct);
        if file.len() > MAX_STATE {
            return Err("sync state exceeds 8 MiB".into());
        }
        write_atomic(&with_suffix(&self.path, ".state"), &file)
    }

    /// Wraps the same data key with a new password. Old copies of the file
    /// (backups, remote revisions) still open with the old password.
    pub fn change_password(&mut self, new: &[u8]) -> Result<(), String> {
        let device = self.device_secret()?;
        let new_header = self.header.with_password(new, device.as_deref(), &secret::data_key())?;
        let was_dirty = self.unsaved;
        let old_header = std::mem::replace(&mut self.header, new_header);
        let generation = self.vault.generation;
        if let Err(e) = self.save() {
            if self.vault.generation == generation {
                // The vault file was not written, so the old password stays.
                self.header = old_header;
                self.unsaved = was_dirty;
                return Err(format!("{e}; the password was not changed"));
            }
            if !self.unsaved {
                self.refresh_backup();
            }
            return Err(format!("the password was changed, but: {e}"));
        }
        self.refresh_backup();
        Ok(())
    }

    /// Gives this device a new id. Needed when it was put back to an old
    /// state: edits made from there must not reuse the old edit counters,
    /// and its uploads must not hide behind its own older, higher-numbered
    /// files on the remote.
    pub fn renew_device(&mut self) {
        self.state.device = hex(&random::<4>());
        self.vault.set_device(&self.state.device);
    }

    /// Checks the password against the key slots of the open vault.
    pub fn check_password(&self, password: &[u8]) -> Result<(), String> {
        self.header.unwrap_key(password, self.device_secret()?.as_deref()).map(|_| ())
    }

    pub fn uses_device_secret(&self) -> bool {
        self.header.needs_device_secret()
    }

    /// The device secret of this vault, read from the key file.
    pub fn device_secret(&self) -> Result<Option<Zeroizing<[u8; 32]>>, String> {
        if !self.uses_device_secret() {
            return Ok(None);
        }
        let key = with_suffix(&self.path, ".key");
        let device =
            read_key_file(&key)?.ok_or_else(|| format!("{} is missing", crate::host::display_path(&key).display()))?;
        if self.factor_id.as_deref() != Some(&secret::fingerprint(&device)) {
            return Err("device secret on disk differs from the verified unlock factor".into());
        }
        Ok(Some(device))
    }

    /// Moves the staged key file in place, or removes the key file when the
    /// vault no longer uses a device secret.
    fn finish_key_file(&self, uses_secret: bool) -> Result<(), String> {
        let (key, staged) = (with_suffix(&self.path, ".key"), with_suffix(&self.path, ".key.new"));
        if uses_secret {
            fs::rename(&staged, &key).map_err(|e| err("cannot rename", &staged, e))
        } else {
            remove_if_there(&key)
        }?;
        sync_parent(&key)
    }

    /// After a password or key change the old backup still opens with the
    /// old one, so replace it with the new file.
    fn refresh_backup(&mut self) {
        if let Err(e) = self.backup() {
            self.notes.push(format!("the backup file still opens with the old password or key: {e}"));
        }
    }

    /// New data key, new password slot and, when `use_device_secret`, a new
    /// device secret. Returns the device secret as text for the other devices.
    ///
    /// Revisions written before this stay readable for whoever has the old
    /// key; everything written from now on is not.
    pub fn rekey(&mut self, password: &[u8], use_device_secret: bool) -> Result<Option<Zeroizing<String>>, String> {
        let old_dk = secret::data_key();
        let new_dk = Zeroizing::new(random::<32>());
        let device = use_device_secret.then(|| Zeroizing::new(random::<32>()));
        let header = self.header.with_password(password, device.as_deref(), &new_dk)?;
        let staged = with_suffix(&self.path, ".key.new");
        if let Some(d) = &device {
            // Staged first: a crash after the vault write must not lose it.
            write_key_file(&staged, d)?;
        }
        let old_keys = self.vault.old_keys.clone();
        self.vault.old_keys.push(Sealed::new(hex(&*old_dk).as_bytes()));
        let extra = self.vault.old_keys.len().saturating_sub(vault::MAX_OLD_KEYS);
        self.vault.old_keys.drain(..extra);
        let old_header = std::mem::replace(&mut self.header, header);
        secret::set_data_key(&new_dk);
        let generation = self.vault.generation;
        let was_dirty = self.unsaved;
        let saved = self.save();
        if saved.is_err() && self.vault.generation == generation {
            // The vault file was not written: undo everything.
            secret::set_data_key(&old_dk);
            self.header = old_header;
            self.vault.old_keys = old_keys;
            self.unsaved = was_dirty;
            let _ = remove_if_there(&staged);
            return saved.map(|_| None).map_err(|e| format!("{e}; nothing was changed"));
        }
        self.factor_id = device.as_deref().map(secret::fingerprint);
        if self.unsaved {
            return Err(
                "The new vault is visible but its directory could not be saved to disk. Keep the staged key, reopen, and use devkey show if a device secret is enabled".into()
            );
        }
        self.refresh_backup();
        self.finish_key_file(use_device_secret)
            .map_err(|e| format!("new key committed. Reopen to finish key-file recovery: {e}"))?;
        saved.map_err(|e| format!("vault re-keyed. Read the device secret with devkey show. {e}"))?;
        Ok(device.map(|d| encode_device_secret(&d)))
    }

    /// Takes over the key of a revision that another device re-keyed.
    /// It is accepted only if it opens with the password (and device secret)
    /// and names our current data key as one of its earlier keys: that proves
    /// it was made by someone who had our key, so it continues our vault.
    pub fn adopt(
        &mut self,
        expected_name: Option<&str>,
        trusted_fingerprint: Option<&str>,
        file: &[u8],
        password: &[u8],
        device: Option<&[u8; 32]>,
    ) -> Result<Merge, String> {
        let (header, body) = Header::parse(file)?;
        // A holder of the old key can forge continuity. Require either a new
        // password or independent confirmation of the candidate key fingerprint.
        match self.check_password(password) {
            Err(e) if e == format::WRONG_PASSWORD || e == format::WRONG_PASSWORD_OR_SECRET => {}
            Ok(()) if trusted_fingerprint.is_none() => return Err(VERIFY_ROTATION.into()),
            Ok(()) => (),
            Err(e) => return Err(format!("cannot check the current password ({e})")),
        }
        let dk = header.unwrap_key(password, device)?;
        if let Some(id) = trusted_fingerprint {
            let id: String = id.chars().filter(|c| !matches!(c, ' ' | '-')).collect();
            if id.len() != 32 || !id.bytes().all(|c| c.is_ascii_hexdigit()) {
                return Err("enter the 32 hexadecimal digits shown by info on the trusted device".into());
            }
            if !id.eq_ignore_ascii_case(&secret::fingerprint(&dk)) {
                return Err("key fingerprint differs from the trusted device".into());
            }
        }
        let json = format::open(&header, &dk, body)?;
        let other = Vault::from_json(&json, &self.state.device)?;
        if expected_name
            .is_some_and(|name| crate::sync::valid_name(name) != Some((other.generation, other.device.as_str())))
        {
            return Err("revision name differs from authenticated writer or generation".into());
        }
        let ours = Zeroizing::new(hex(&*secret::data_key()));
        if *dk == *secret::data_key()
            || other.vault_id != self.vault.vault_id
            || !other.old_keys.iter().any(|k| *k.open() == *ours)
        {
            return Err("the file is not a re-keyed revision of this vault".into());
        }
        let uses_secret = header.needs_device_secret();
        if let (true, Some(d)) = (uses_secret, device) {
            write_key_file(&with_suffix(&self.path, ".key.new"), d)?;
        }
        let old_dk = secret::data_key();
        let before = self.vault.clone();
        let state = self.state.clone();
        let was_unsaved = self.unsaved;
        let old_header = std::mem::replace(&mut self.header, header);
        self.vault.old_keys = other.old_keys.clone();
        secret::set_data_key(&dk);
        let merge = self.vault.merge(other);
        if merge.rolled_back {
            self.renew_device();
        }
        let saved = self.save();
        if let Err(e) = &saved
            && self.vault.generation == before.generation
        {
            self.vault = before;
            self.header = old_header;
            self.state = state;
            self.unsaved = was_unsaved;
            secret::set_data_key(&old_dk);
            if uses_secret {
                let _ = remove_if_there(&with_suffix(&self.path, ".key.new"));
            }
            return Err(format!("adoption cancelled: {e}"));
        }
        self.factor_id = device.map(secret::fingerprint);
        if self.unsaved {
            return Err("new vault visible, durability unconfirmed. Keep staged credentials".into());
        }
        self.refresh_backup();
        self.finish_key_file(uses_secret)
            .map_err(|e| format!("new key committed. Reopen to finish key-file recovery: {e}"))?;
        saved.map_err(|e| format!("new key committed: {e}"))?;
        Ok(merge)
    }

    /// The current vault file as it is on disk (ciphertext).
    pub fn file_bytes(&self) -> Result<Vec<u8>, String> {
        let data = read_limited(&self.path)?;
        if self.file_digest != <[u8; 32]>::from(Blake2s256::digest(&data)) {
            return Err("the vault file on disk is not what this session saved; nothing was uploaded".into());
        }
        Ok(data)
    }

    /// Decrypts a revision file of this vault that came from somewhere else.
    pub fn decrypt_revision(&self, file: &[u8]) -> Result<Vault, String> {
        let (header, body) = Header::parse(file)?;
        let json = match format::open(&header, &secret::data_key(), body) {
            Ok(json) => json,
            Err(e) => {
                // An old key may have leaked (that is why one re-keys), so a
                // file under it is not trusted. Its device must take the new
                // key and upload again; its own edits are not lost.
                let old = self.vault.old_keys.iter().filter_map(|k| unhex32(&k.open()));
                let stale = old.into_iter().any(|k| format::open(&header, &k, body).is_ok());
                return Err(if stale { OLD_KEY.into() } else { e });
            }
        };
        let other = Vault::from_json(&json, &self.state.device)?;
        if other.vault_id != self.vault.vault_id {
            return Err("the file belongs to a different vault".into());
        }
        Ok(other)
    }

    /// Private directory for temporary ciphertext files during sync.
    pub fn sync_dir(&self) -> Result<PathBuf, String> {
        let dir = with_suffix(&self.path, ".sync");
        use std::os::unix::fs::MetadataExt;
        match fs::DirBuilder::new().mode(0o700).create(&dir) {
            Ok(()) => Ok(dir),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                // Someone else could have put a link or an open directory here.
                let ours = fs::symlink_metadata(&dir)
                    .is_ok_and(|m| m.is_dir() && m.uid() == unsafe { libc::getuid() } && m.mode() & 0o077 == 0);
                if ours {
                    Ok(dir)
                } else {
                    Err(format!("{} is not a private directory", crate::host::display_path(&dir).display()))
                }
            }
            Err(e) => Err(err("cannot create", &dir, e)),
        }
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;

    pub fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("sejf-test-{tag}-{}", hex(&random::<6>())));
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        dir
    }

    #[test]
    fn create_save_open() {
        let dir = temp_dir("session");
        let path = dir.join("v.sejf");
        let mut s = Session::create(&path, b"pw").unwrap();
        s.vault.write("/a/b", "secret text").unwrap();
        s.save().unwrap();
        let generation = s.vault.generation;
        assert!(Session::open(&path, b"pw").is_err(), "second instance must be refused");
        drop(s);

        let raw = fs::read(&path).unwrap();
        assert!(!raw.windows(6).any(|w| w == b"secret"));
        assert!(Session::open(&path, b"bad").is_err());
        let (s, warnings) = Session::open(&path, b"pw").unwrap();
        assert!(warnings.is_empty());
        assert_eq!(s.vault.generation, generation);
        assert_eq!(&*s.vault.read("/a/b").unwrap(), "secret text");
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn create_keeps_files_of_an_earlier_vault() {
        let dir = temp_dir("create-sidecar");
        let path = dir.join("v.sejf");
        for suffix in [".key", ".key.new", ".state", ".bak"] {
            let left = with_suffix(&path, suffix);
            fs::write(&left, "only copy").unwrap();
            assert!(Session::create(&path, b"pw").is_err(), "{suffix}");
            assert!(!path.exists());
            assert_eq!(fs::read(&left).unwrap(), b"only copy");
            fs::remove_file(&left).unwrap();
        }
        // A link to a disk that is not mounted does not "exist", but must stay.
        std::os::unix::fs::symlink(dir.join("not-mounted"), &path).unwrap();
        assert!(Session::create(&path, b"pw").is_err());
        assert!(fs::symlink_metadata(&path).unwrap().is_symlink());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn device_secret_text_round_trip() {
        let secret = random::<32>();
        let text = encode_device_secret(&secret);
        assert_eq!(text.len(), 17 * 4 + 16);
        assert_eq!(*decode_device_secret(&text).unwrap(), secret);
        assert_eq!(*decode_device_secret(&text.to_lowercase().replace('-', " ")).unwrap(), secret);
        let mut typo = text.to_string();
        typo.replace_range(0..1, if typo.starts_with('0') { "1" } else { "0" });
        assert!(decode_device_secret(&typo).unwrap_err().contains("typing mistake"));
        assert!(decode_device_secret("1234").is_err());
        assert!(decode_device_secret(&format!("{}00", *text)).is_err());
        assert!(decode_device_secret(&text.replace('-', "g")).is_err());
    }

    #[test]
    fn credential_rollback_preserves_prior_dirty_flag() {
        let dir = temp_dir("rollback-dirty");
        let path = dir.join("vault");
        let mut s = Session::create(&path, b"old").unwrap();
        let ciphertext = fs::read(&path).unwrap();
        s.state.last_generation = 999_999_999_999;
        for dirty in [true, false] {
            s.unsaved = dirty;
            assert!(s.change_password(b"new").is_err());
            assert_eq!(s.unsaved, dirty);
            assert!(s.rekey(b"new", true).is_err());
            assert_eq!(s.unsaved, dirty);
            assert!(s.check_password(b"old").is_ok());
            assert_eq!(fs::read(&path).unwrap(), ciphertext);
        }
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn legacy_local_repair_preserves_ciphertext_and_history_and_checks_revision_names() {
        let dir = temp_dir("legacy-repair");
        let p = dir.join("vault");
        let mut s = Session::create(&p, b"pw").unwrap();
        fs::write(dir.join("other.legacy-0123456789abcdef"), b"other").unwrap();
        fs::create_dir(dir.join("vault.legacy-0123456789abcdef")).unwrap();
        assert!(!s.has_legacy_copy().unwrap());
        s.vault.write("/note", "prior").unwrap();
        s.vault.write("/note", "current").unwrap();
        let mut entry = s.vault.entries.values().next().unwrap().clone();
        entry.content = Sealed::new(b"a\0b");
        entry.history[0].content = Sealed::new(b"c\0d");
        s.vault.entries.insert(hex(&random::<16>()), entry);
        let original = format::seal(&s.header, &secret::data_key(), &s.vault.to_json().unwrap());
        drop(s);
        fs::write(&p, &original).unwrap();
        assert!(Session::open_with_secret(&p, b"pw", None, Some("mislabeled")).is_err());
        let (s, notes) = Session::open(&p, b"pw").unwrap();
        assert!(notes.iter().any(|n| n.contains("Recovered legacy")));
        let binary = s.vault.entries.values().find(|e| vault::is_binary(&e.content.open())).unwrap();
        assert_eq!(&*vault::bytes_from_stored(&binary.content.open()).unwrap(), b"a\0b");
        assert_eq!(&*vault::bytes_from_stored(&binary.history[0].content.open()).unwrap(), b"c\0d");
        assert!(s.vault.entries.values().any(|e| e.path.contains(".conflict-")));
        let preserved = fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .find(|e| e.file_name().to_string_lossy().starts_with("vault.legacy-") && e.file_type().unwrap().is_file())
            .unwrap();
        assert_eq!(fs::read(preserved.path()).unwrap(), original);
        assert!(s.has_legacy_copy().unwrap());
        fs::remove_file(preserved.path()).unwrap();
        assert!(!s.has_legacy_copy().unwrap());
        drop(s);
        assert!(Session::open_with_secret(&p, b"pw", None, None).is_ok());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn failed_directory_sync_preserves_host_move_source() {
        let dir = temp_dir("move-fsync");
        let p = dir.join("v");
        let mut s = Session::create(&p, b"pw").unwrap();
        let src = dir.join("host");
        fs::write(&src, b"original").unwrap();
        FAIL_PARENT_SYNC.with(|slot| *slot.borrow_mut() = Some(p));
        assert!(crate::shell::test_move_source(&mut s, &src).is_err());
        assert_eq!(fs::read(src).unwrap(), b"original");
        assert!(s.unsaved);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn adoption_normalizes_authenticated_legacy_content_and_rejects_malformed_binary() {
        let dir = temp_dir("adopt-legacy");
        let primary = dir.join("a");
        let client = dir.join("b");
        let mut a = Session::create(&primary, b"old").unwrap();
        fs::copy(&primary, &client).unwrap();
        a.rekey(b"new", false).unwrap();
        a.vault.write("/legacy", "original").unwrap();
        let id = a.vault.entries.keys().next().unwrap().clone();
        let revision = |s: &Session| format::seal(&s.header, &secret::data_key(), &s.vault.to_json().unwrap());
        a.vault.entries.get_mut(&id).unwrap().content = Sealed::new(b"A\0B");
        let legacy = revision(&a);
        a.vault.entries.get_mut(&id).unwrap().content = Sealed::new(b"\0sejf-binary\0invalid-encoding");
        let malformed = revision(&a);
        let name = format!("{:012}-{}-00000000.sejf", a.vault.generation, a.vault.device);
        drop(a);
        let (mut b, _) = Session::open(&client, b"old").unwrap();
        assert!(b.adopt(Some(&name), None, &malformed, b"new", None).is_err());
        b.adopt(Some(&name), None, &legacy, b"new", None).unwrap();
        assert_eq!(&*vault::bytes_from_stored(&b.vault.entry("/legacy").unwrap().content.open()).unwrap(), b"A\0B");
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn adoption_recovers_on_both_sides_of_vault_replacement_and_factor_installation() {
        let dir = temp_dir("adopt-fail");
        let origin = dir.join("origin");
        let mut source = Session::create(&origin, b"old").unwrap();
        let old_file = source.file_bytes().unwrap();
        let factor = decode_device_secret(&source.rekey(b"new", true).unwrap().unwrap()).unwrap();
        let new_file = source.file_bytes().unwrap();
        drop(source);
        for stage in ["before", "after", "factor"] {
            let path = dir.join(stage);
            fs::write(&path, &old_file).unwrap();
            let (mut client, _) = Session::open(&path, b"old").unwrap();
            if stage == "before" {
                client.state.last_generation = 999_999_999_999;
            } else {
                let fail = if stage == "after" { path.clone() } else { with_suffix(&path, ".key") };
                FAIL_PARENT_SYNC.with(|slot| *slot.borrow_mut() = Some(fail));
            }
            assert!(client.adopt(None, None, &new_file, b"new", Some(&factor)).is_err());
            if stage == "before" {
                assert!(!client.unsaved);
            }
            drop(client);
            let password: &[u8] = if stage == "before" { b"old" } else { b"new" };
            let (reopened, _) = Session::open(&path, password).unwrap();
            assert_eq!(reopened.uses_device_secret(), stage != "before");
        }
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn rekey_with_device_secret_and_adopt_on_second_device() {
        let dir = temp_dir("rekey");
        let (pa, pb) = (dir.join("a.sejf"), dir.join("b.sejf"));
        let mut a = Session::create(&pa, b"pw").unwrap();
        a.vault.write("/f", "before").unwrap();
        a.save().unwrap();
        fs::copy(&pa, &pb).unwrap();
        let old_file = fs::read(&pa).unwrap();

        let code = a.rekey(b"pw2", true).unwrap().unwrap();
        a.vault.write("/f", "after").unwrap();
        a.save().unwrap();
        let new_file = a.file_bytes().unwrap();
        // A revision under the old key is recognised, but no longer trusted.
        assert_eq!(a.decrypt_revision(&old_file).err().unwrap(), OLD_KEY);
        drop(a);

        // Reopen: needs password and key file; the old password is useless.
        assert!(Session::open(&pa, b"pw").is_err());
        let key = fs::read_to_string(with_suffix(&pa, ".key")).unwrap();
        fs::rename(with_suffix(&pa, ".key"), dir.join("moved")).unwrap();
        assert_eq!(Session::open(&pa, b"pw2").err().unwrap(), format::NEEDS_DEVICE_SECRET);
        assert!(needs_device_secret(&pa).unwrap());
        // An interrupted re-key leaves the secret in `.key.new`; open recovers it.
        fs::write(with_suffix(&pa, ".key.new"), &key).unwrap();
        drop(Session::open(&pa, b"pw2").unwrap());
        assert!(with_suffix(&pa, ".key").exists() && !with_suffix(&pa, ".key.new").exists());

        // Device B still has the old key. It cannot read the new revision...
        let (mut b, _) = Session::open(&pb, b"pw").unwrap();
        b.vault.write("/g", "from b").unwrap();
        b.save().unwrap();
        assert_eq!(b.decrypt_revision(&new_file).err().unwrap(), format::OTHER_KEY);
        // ...until the user gives the new password and the device secret.
        let secret = decode_device_secret(&code).unwrap();
        assert!(b.adopt(None, None, &new_file, b"pw", Some(&secret)).is_err());
        assert_eq!(b.adopt(None, None, &new_file, b"pw2", None).unwrap_err(), format::NEEDS_DEVICE_SECRET);
        b.adopt(None, None, &new_file, b"pw2", Some(&secret)).unwrap();
        assert_eq!(&*b.vault.read("/f").unwrap(), "after");
        assert_eq!(&*b.vault.read("/g").unwrap(), "from b");
        assert!(b.uses_device_secret());
        drop(b);
        assert!(Session::open(&pb, b"pw").is_err());
        drop(Session::open(&pb, b"pw2").unwrap());

        // A revision of another vault, or one that does not name our key, is refused.
        let pc = dir.join("c.sejf");
        let mut c = Session::create(&pc, b"pw2").unwrap();
        c.rekey(b"other pw", false).unwrap();
        let foreign = c.file_bytes().unwrap();
        drop(c);
        let (mut b, _) = Session::open(&pb, b"pw2").unwrap();
        assert!(b.adopt(None, None, &foreign, b"other pw", None).unwrap_err().contains("not a re-keyed revision"));
        // Back to password only removes the key file.
        assert!(b.rekey(b"pw3", false).unwrap().is_none());
        drop(b);
        assert!(!with_suffix(&pb, ".key").exists());
        drop(Session::open(&pb, b"pw3").unwrap());
        // Without a device secret in the new slot, the old password is refused outright.
        let (mut b2, plain) = (Session::create(&dir.join("b2.sejf"), b"pw").unwrap(), dir.join("b2.sejf"));
        fs::copy(&plain, dir.join("b3.sejf")).unwrap();
        b2.rekey(b"pw", false).unwrap();
        let same_password = b2.file_bytes().unwrap();
        drop(b2);
        let (mut b3, _) = Session::open(&dir.join("b3.sejf"), b"pw").unwrap();
        assert!(b3.adopt(None, None, &same_password, b"pw", None).unwrap_err().contains("old password"));
        drop(b3);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn backup_is_the_previous_save_and_never_blocks_a_save() {
        let dir = temp_dir("backup");
        let path = dir.join("v.sejf");
        let bak = with_suffix(&path, ".bak");
        let mut s = Session::create(&path, b"pw").unwrap();
        s.vault.write("/f", "one").unwrap();
        s.save().unwrap();
        let first = fs::read(&path).unwrap();
        s.vault.write("/f", "two").unwrap();
        s.save().unwrap();
        assert_eq!(fs::read(&bak).unwrap(), first);
        assert!(s.notes.is_empty());

        // A backup that cannot be written is reported, but the save goes on.
        fs::remove_file(&bak).unwrap();
        fs::create_dir(&bak).unwrap();
        fs::write(bak.join("x"), "x").unwrap();
        s.vault.write("/f", "three").unwrap();
        s.save().unwrap();
        assert!(!s.unsaved && s.notes.len() == 1 && s.notes[0].contains("backup"));
        drop(s);
        let (s, _) = Session::open(&path, b"pw").unwrap();
        assert_eq!(&*s.vault.read("/f").unwrap(), "three");
        drop(s);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn failed_save_is_remembered_until_a_save_works() {
        let dir = temp_dir("unsaved");
        let path = dir.join("v.sejf");
        let mut s = Session::create(&path, b"pw").unwrap();
        for i in 0..70 {
            s.vault.write(&format!("/big{i}"), &"x".repeat(1 << 20)).unwrap();
        }
        assert!(s.save().is_err() && s.unsaved);
        s.vault.remove("/", true).unwrap_err();
        for i in 0..70 {
            s.vault.remove(&format!("/big{i}"), false).unwrap();
        }
        s.vault.write("/small", "kept").unwrap();
        s.save().unwrap();
        assert!(!s.unsaved);
        drop(s);
        let (s, _) = Session::open(&path, b"pw").unwrap();
        assert_eq!(&*s.vault.read("/small").unwrap(), "kept");
        drop(s);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn bare_file_name_and_size_limit() {
        let dir = temp_dir("bare");
        let old = std::env::current_dir().unwrap();
        std::env::set_current_dir(&dir).unwrap();
        let made = Session::create(Path::new("v.sejf"), b"pw");
        std::env::set_current_dir(old).unwrap();
        let mut s = made.unwrap();
        let generation = s.vault.generation;
        for i in 0..70 {
            s.vault.write(&format!("/big{i}"), &"x".repeat(1 << 20)).unwrap();
        }
        assert!(s.save().unwrap_err().contains("too large"));
        assert_eq!(s.vault.generation, generation, "a failed save must not count");
        drop(s);
        s = Session::open(&dir.join("v.sejf"), b"pw").unwrap().0;
        assert_eq!(s.vault.generation, generation);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn protected_vault_paths_include_hard_link_aliases() {
        let dir = temp_dir("reserved-paths");
        let p = dir.join("vault");
        let mut s = Session::create(&p, b"pw").unwrap();
        s.rekey(b"new", true).unwrap();
        for (i, suffix) in ["", ".key", ".bak", ".state", ".lock"].iter().enumerate() {
            let alias = dir.join(format!("alias{i}"));
            fs::hard_link(with_suffix(&p, suffix), &alias).unwrap();
            assert!(s.reserved_file(&fs::metadata(alias).unwrap()).unwrap());
        }
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn failed_state_write_after_rotation_preserves_new_credentials_and_backup() {
        let dir = temp_dir("postcommit");
        let p = dir.join("vault");
        let mut s = Session::create(&p, b"old").unwrap();
        let state = with_suffix(&p, ".state");
        let old_state = fs::read(&state).unwrap();
        fs::remove_file(&state).unwrap();
        fs::create_dir(&state).unwrap();
        assert!(s.rekey(b"new", true).unwrap_err().contains("re-keyed"));
        assert!(s.check_password(b"new").is_ok());
        assert_eq!(fs::read(&p).unwrap(), fs::read(with_suffix(&p, ".bak")).unwrap());
        drop(s);
        fs::remove_dir(&state).unwrap();
        fs::write(&state, old_state).unwrap();
        let (s, warnings) = Session::open(&p, b"new").unwrap();
        assert!(s.state.remote.is_none() && !warnings.is_empty());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn legacy_state_cannot_select_a_remote_and_ciphertext_tampering_is_rejected() {
        let dir = temp_dir("state-auth");
        let p = dir.join("vault");
        drop(Session::create(&p, b"pw").unwrap());
        let state = with_suffix(&p, ".state");
        fs::write(&state, br#"{"device":"ffffffff","remote":"other:place"}"#).unwrap();
        let (s, notes) = Session::open(&p, b"pw").unwrap();
        assert!(s.state.remote.is_none() && !notes.is_empty());
        drop(s);
        let mut data = fs::read(&state).unwrap();
        *data.last_mut().unwrap() ^= 1;
        fs::write(&state, data).unwrap();
        assert!(Session::open(&p, b"pw").err().unwrap().contains("authentication failed"));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn wrong_supplied_factor_leaves_no_key_file() {
        let dir = temp_dir("typed-factor");
        let p = dir.join("vault");
        let mut s = Session::create(&p, b"pw").unwrap();
        let code = s.rekey(b"new", true).unwrap().unwrap();
        drop(s);
        let key = with_suffix(&p, ".key");
        fs::remove_file(&key).unwrap();
        assert!(Session::open_with_secret(&p, b"new", Some(&[0; 32]), None).is_err());
        assert!(!key.exists());
        fs::write(&key, b"truncated").unwrap();
        fs::write(with_suffix(&p, ".key.new"), code.as_bytes()).unwrap();
        assert!(Session::open(&p, b"new").is_ok());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn rollback_is_reported_and_password_change_works() {
        let dir = temp_dir("rollback");
        let path = dir.join("v.sejf");
        let mut s = Session::create(&path, b"pw").unwrap();
        let old = fs::read(&path).unwrap();
        s.vault.write("/f", "x").unwrap();
        s.save().unwrap();
        s.change_password(b"new").unwrap();
        s.state.seen.push("000000000002-aaaaaaaa-bbbbbbbb.sejf".into());
        s.state.synced_generation = s.vault.generation;
        s.save_state().unwrap();
        let previous_device = s.state.device.clone();
        drop(s);
        assert!(Session::open(&path, b"pw").is_err());
        assert!(Session::open(&with_suffix(&path, ".bak"), b"pw").is_err());
        drop(Session::open(&path, b"new").unwrap());

        fs::write(&path, old).unwrap();
        let device = previous_device;
        let (s, warnings) = Session::open(&path, b"pw").unwrap();
        assert_eq!(warnings.len(), 1);
        assert_ne!(s.state.device, device, "a rolled back device gets a new id");
        assert!(s.state.seen.is_empty() && s.state.synced_generation == 0, "sync must fetch again");
        fs::remove_dir_all(dir).unwrap();
    }
}
