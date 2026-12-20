//! The tree of entries, path rules and the sync merge. No I/O here.

use std::borrow::Borrow;
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::ops::Bound;

use base64ct::{Base64, Encoding};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::secret::{Sealed, hex, random};

const MAX_HISTORY: usize = 10;
const MAX_NAME: usize = 255;
/// Enough for every re-key a vault will see; a limit keeps a hostile
/// payload from making merges and key checks slow.
pub const MAX_OLD_KEYS: usize = 16;

pub fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// Turns `arg` (absolute or relative to `cwd`) into a normalized absolute path.
pub fn resolve(cwd: &str, arg: &str) -> Result<String, String> {
    let mut parts: Vec<&str> =
        if arg.starts_with('/') { Vec::new() } else { cwd.split('/').filter(|s| !s.is_empty()).collect() };
    for part in arg.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            _ => {
                if part.len() > MAX_NAME || part.chars().any(char::is_control) {
                    return Err("bad name in path".into());
                }
                parts.push(part);
            }
        }
    }
    Ok(format!("/{}", parts.join("/")))
}

/// Start of the stored content of a binary file; base64 follows. Text
/// content can never start with it, because text may not contain NUL.
const BINARY_MARK: &str = "\0sejf-binary\0";

pub fn is_binary(stored: &str) -> bool {
    stored.starts_with(BINARY_MARK)
}

/// What the vault stores for the bytes of a host file: the text itself, or
/// marked base64 when the bytes are not plain UTF-8 text. One string form
/// for both keeps history, merge and the file format the same for all files.
pub fn stored_from_bytes(bytes: &[u8]) -> Zeroizing<String> {
    match std::str::from_utf8(bytes) {
        Ok(text) if !text.contains('\0') => Zeroizing::new(text.to_string()),
        _ => {
            let encoded = Zeroizing::new(Base64::encode_string(bytes));
            let mut stored = Zeroizing::new(String::with_capacity(BINARY_MARK.len() + encoded.len()));
            stored.push_str(BINARY_MARK);
            stored.push_str(&encoded);
            stored
        }
    }
}

/// The bytes of a file, exactly as they were imported.
pub fn bytes_from_stored(stored: &str) -> Result<Zeroizing<Vec<u8>>, String> {
    match stored.strip_prefix(BINARY_MARK) {
        Some(encoded) => {
            Base64::decode_vec(encoded).map(Zeroizing::new).map_err(|_| "the binary content is damaged".to_string())
        }
        None => Ok(Zeroizing::new(stored.as_bytes().to_vec())),
    }
}

/// Size in bytes of the file that `stored` holds.
pub fn stored_size(stored: &str) -> usize {
    match stored.strip_prefix(BINARY_MARK) {
        Some(encoded) => {
            (encoded.len() / 4 * 3).saturating_sub(encoded.bytes().rev().take_while(|b| *b == b'=').count().min(2))
        }
        None => stored.len(),
    }
}

/// True for a normalized absolute path that names a file or directory.
pub fn valid_path(path: &str) -> bool {
    path != "/" && resolve("/", path).as_deref() == Ok(path)
}

fn valid_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit())
}

/// `<path>.conflict-<id prefix>`, with the name cut so it stays a valid name.
fn conflict_path(path: &str, id: &str, attempt: usize) -> String {
    let mut suffix = format!(".conflict-{}", &id[..6]);
    if attempt > 0 {
        suffix.push_str(&format!("-{attempt}"));
    }
    let mut keep = name(path).len().min(MAX_NAME - suffix.len());
    while !path.is_char_boundary(path.len() - name(path).len() + keep) {
        keep -= 1;
    }
    format!("{}{suffix}", &path[..path.len() - name(path).len() + keep])
}

fn available_conflict_path(
    path: &str,
    id: &str,
    next_suffix: &mut BTreeMap<String, usize>,
    mut available: impl FnMut(&str) -> bool,
) -> String {
    let first = conflict_path(path, id, 0);
    if available(&first) {
        return first;
    }
    // Within a digit width, all numbers truncate the original name at the same byte.
    // Key by the rendered name so different long originals that truncate alike share progress.
    let mut start = 1;
    loop {
        let end = start * 10;
        let next = next_suffix.entry(conflict_path(path, id, start)).or_insert(start);
        while *next < end {
            let candidate = conflict_path(path, id, *next);
            *next += 1;
            if available(&candidate) {
                return candidate;
            }
        }
        start = end;
    }
}

/// True when `path` is `dir` or lies below it.
fn under(path: &str, dir: &str) -> bool {
    dir == "/" || path == dir || (path.starts_with(dir) && path.as_bytes()[dir.len()] == b'/')
}

/// True when some path in `paths` lies below `path`. One range lookup keeps
/// the cost linear in the path length, also for very deep remote paths.
fn has_children<T: Borrow<str> + Ord>(paths: &BTreeSet<T>, path: &str) -> bool {
    let prefix = format!("{path}/");
    paths
        .range::<str, _>((Bound::Included(prefix.as_str()), Bound::Unbounded))
        .next()
        .is_some_and(|p| p.borrow().starts_with(&prefix))
}

fn parent(path: &str) -> &str {
    match path.rfind('/') {
        Some(0) | None => "/",
        Some(i) => &path[..i],
    }
}

fn name(path: &str) -> &str {
    &path[path.rfind('/').map_or(0, |i| i + 1)..]
}

pub fn join(dir: &str, name: &str) -> String {
    if dir == "/" { format!("/{name}") } else { format!("{dir}/{name}") }
}

// Enforce the on-disk list limits while decoding, before sealing more secrets.
fn bounded_list<'de, D, T, const N: usize>(d: D) -> Result<Vec<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    struct List<T, const N: usize>(std::marker::PhantomData<T>);
    impl<'de, T: Deserialize<'de>, const N: usize> serde::de::Visitor<'de> for List<T, N> {
        type Value = Vec<T>;
        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            write!(f, "a list of at most {N} items")
        }
        fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<Vec<T>, A::Error> {
            let mut list = Vec::new();
            while list.len() < N {
                match seq.next_element()? {
                    Some(v) => list.push(v),
                    None => return Ok(list),
                }
            }
            if seq.next_element::<serde::de::IgnoredAny>()?.is_some() {
                return Err(serde::de::Error::custom("vault list exceeds limit"));
            }
            Ok(list)
        }
    }
    d.deserialize_seq(List::<T, N>(std::marker::PhantomData))
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Old {
    pub content: Sealed,
    pub mtime: u64,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Entry {
    pub path: String,
    pub content: Sealed,
    /// Version vector: edits per device.
    pub vv: BTreeMap<String, u64>,
    pub mtime: u64,
    #[serde(default)]
    pub deleted: bool,
    #[serde(default, deserialize_with = "bounded_list::<_, _, MAX_HISTORY>")]
    pub history: Vec<Old>,
}

impl Entry {
    /// True when `text` is the content or one of the kept older versions.
    fn knows(&self, text: &str) -> bool {
        *self.content.open() == *text || self.history.iter().any(|o| *o.content.open() == *text)
    }

    fn history_values(&self) -> Vec<(u64, Zeroizing<String>)> {
        self.history.iter().map(|o| (o.mtime, o.content.open())).collect()
    }

    fn keep_history(&mut self, other: &Entry) -> bool {
        if self.deleted || other.deleted {
            return false;
        }
        let before = self.history_values();
        let mut values = before.clone();
        values.extend(other.history_values());
        if !self.knows(&other.content.open()) {
            values.push((other.mtime, other.content.open()));
        }
        values.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.as_str().cmp(b.1.as_str())));
        values.dedup();
        values.drain(..values.len().saturating_sub(MAX_HISTORY));
        if values == before {
            return false;
        }
        self.history =
            values.into_iter().map(|(mtime, text)| Old { mtime, content: Sealed::new(text.as_bytes()) }).collect();
        true
    }

    fn remember(&mut self, content: Sealed, mtime: u64) {
        self.history.push(Old { content, mtime });
        if self.history.len() > MAX_HISTORY {
            self.history.remove(0);
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Vault {
    pub vault_id: String,
    pub generation: u64,
    /// Device that wrote this revision.
    pub device: String,
    pub written: u64,
    pub entries: BTreeMap<String, Entry>,
    /// Earlier data keys (hex), newest last. Identifies stale revisions
    /// after a re-key, and proves to other devices that a re-keyed revision
    /// continues the vault they know.
    #[serde(default, deserialize_with = "bounded_list::<_, _, MAX_OLD_KEYS>")]
    pub old_keys: Vec<Sealed>,
    /// This device. Not stored.
    #[serde(skip)]
    me: String,
    /// Empty directories made with `mkdir`. Not stored.
    #[serde(skip)]
    dirs: BTreeSet<String>,
}

#[derive(Debug)]
pub struct Merge {
    pub changed: bool,
    /// The other side has edits counted for this device that this device
    /// does not know: it was put back to an old state. It needs a new id.
    pub rolled_back: bool,
    /// Paths where both sides had changes, for the user to check.
    pub conflicts: Vec<String>,
}

fn cmp_vv(a: &BTreeMap<String, u64>, b: &BTreeMap<String, u64>) -> Option<Ordering> {
    let (mut less, mut greater) = (false, false);
    for k in a.keys().chain(b.keys()) {
        let (x, y) = (a.get(k).unwrap_or(&0), b.get(k).unwrap_or(&0));
        less |= x < y;
        greater |= x > y;
    }
    match (less, greater) {
        (false, false) => Some(Ordering::Equal),
        (true, false) => Some(Ordering::Less),
        (false, true) => Some(Ordering::Greater),
        (true, true) => None,
    }
}

impl Vault {
    pub fn new(me: &str) -> Vault {
        Vault {
            vault_id: hex(&random::<16>()),
            generation: 0,
            device: me.to_string(),
            written: now(),
            entries: BTreeMap::new(),
            old_keys: Vec::new(),
            me: me.to_string(),
            dirs: BTreeSet::new(),
        }
    }

    pub fn from_json(json: &[u8], me: &str) -> Result<Vault, String> {
        Self::decode(json, me).map(|(vault, _)| vault)
    }

    /// Normalize authenticated legacy entries identically on every input path.
    pub fn decode(json: &[u8], me: &str) -> Result<(Vault, bool), String> {
        let mut v: Vault = serde_json::from_slice(json).map_err(|_| "vault payload is not valid".to_string())?;
        let mut repaired = false;
        for (id, entry) in &mut v.entries {
            if !valid_id(id) || !valid_path(&entry.path) {
                return Err("vault payload has a bad path or entry id".into());
            }
            for value in std::iter::once(&mut entry.content).chain(entry.history.iter_mut().map(|h| &mut h.content)) {
                let text = value.open();
                if text.contains('\0') && !is_binary(&text) {
                    *value = Sealed::new(stored_from_bytes(text.as_bytes()).as_bytes());
                    repaired = true;
                }
            }
        }
        repaired |= v.separate_collisions(&mut Vec::new());
        v.validate(me)?;
        Ok((v, repaired))
    }

    fn validate(&mut self, me: &str) -> Result<(), String> {
        let v = self;
        // Paths decide what the shell shows and where merges land, so check them.
        if !v.entries.iter().all(|(id, e)| valid_id(id) && valid_path(&e.path)) {
            return Err("vault payload has a bad path or entry id".into());
        }
        let writer_ok =
            |id: &str| id.len() == 8 && id.bytes().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase());
        if !valid_id(&v.vault_id) || !writer_ok(&v.device) || v.generation > 999_999_999_999 {
            return Err("invalid vault identity or generation".into());
        }
        let mut paths = BTreeSet::new();
        for entry in v.entries.values() {
            if entry.history.len() > MAX_HISTORY
                || entry.vv.is_empty()
                || entry.vv.iter().any(|(id, n)| !writer_ok(id) || *n == 0 || *n > 999_999_999_999)
                || (!entry.deleted && !paths.insert(entry.path.as_str()))
            {
                return Err("invalid entry history, version vector or duplicate path".into());
            }
            for value in std::iter::once(&entry.content).chain(entry.history.iter().map(|old| &old.content)) {
                let text = value.open();
                if text.contains('\0') && (!is_binary(&text) || bytes_from_stored(&text).is_err()) {
                    return Err("invalid binary entry".into());
                }
            }
        }
        if paths.iter().any(|p| has_children(&paths, p)) {
            return Err("a file shadows a directory".into());
        }
        let key_ok = |k: &Sealed| k.len() == 64 && k.open().bytes().all(|b| b.is_ascii_hexdigit());
        if v.old_keys.len() > MAX_OLD_KEYS || !v.old_keys.iter().all(key_ok) {
            return Err("vault payload has a bad key list".into());
        }
        v.me = me.to_string();
        Ok(())
    }

    /// Changes the id used for edits made from now on.
    pub fn set_device(&mut self, me: &str) {
        self.me = me.to_string();
    }

    pub fn to_json(&self) -> Result<Zeroizing<Vec<u8>>, String> {
        struct Output(Zeroizing<Vec<u8>>);
        impl std::io::Write for Output {
            fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
                if data.len() > (crate::format::MAX_FILE - 8192).saturating_sub(self.0.len()) {
                    return Err(std::io::Error::other("vault is too large to save"));
                }
                self.0.extend_from_slice(data);
                Ok(data.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let mut out = Output(Zeroizing::new(Vec::new()));
        serde_json::to_writer(&mut out, self).map_err(|e| e.to_string())?;
        Ok(out.0)
    }

    fn live(&self) -> impl Iterator<Item = &Entry> {
        self.entries.values().filter(|e| !e.deleted)
    }

    fn id_of(&self, path: &str) -> Option<String> {
        self.entries.iter().find(|(_, e)| !e.deleted && e.path == path).map(|(id, _)| id.clone())
    }

    pub fn entry(&self, path: &str) -> Option<&Entry> {
        self.live().find(|e| e.path == path)
    }

    pub fn is_file(&self, path: &str) -> bool {
        self.entry(path).is_some()
    }

    pub fn is_dir(&self, path: &str) -> bool {
        path == "/"
            || self.dirs.iter().any(|d| under(d, path))
            || self.live().any(|e| e.path != path && under(&e.path, path))
    }

    /// Live files at or below `path`, sorted by path.
    pub fn files_under(&self, path: &str) -> Vec<&Entry> {
        let mut v: Vec<&Entry> = self.live().filter(|e| under(&e.path, path)).collect();
        v.sort_by(|a, b| a.path.cmp(&b.path));
        v
    }

    /// Names in `dir` with a flag that says if the name is a directory.
    pub fn list(&self, dir: &str) -> Result<Vec<(String, bool)>, String> {
        if !self.is_dir(dir) {
            return Err(format!("{dir}: not a directory"));
        }
        let skip = if dir == "/" { 1 } else { dir.len() + 1 };
        let mut names: BTreeMap<String, bool> = BTreeMap::new();
        let files = self.live().map(|e| (e.path.as_str(), false));
        let dirs = self.dirs.iter().map(|d| (d.as_str(), true));
        for (path, is_dir) in files.chain(dirs) {
            if path == dir || !under(path, dir) {
                continue;
            }
            let rest = &path[skip..];
            match rest.split_once('/') {
                Some((first, _)) => names.insert(first.to_string(), true),
                None => names.insert(rest.to_string(), is_dir),
            };
        }
        Ok(names.into_iter().collect())
    }

    /// The text of a file. Binary files are refused: they are not for the
    /// screen, the editor or the clipboard.
    pub fn read(&self, path: &str) -> Result<Zeroizing<String>, String> {
        let stored = self.read_stored(path)?;
        if is_binary(&stored) {
            return Err(format!(
                "{path}: binary file ({} bytes); copy it out with `cp {path} host:FILE`",
                stored_size(&stored)
            ));
        }
        Ok(stored)
    }

    /// The content of a file in its stored form (see `stored_from_bytes`).
    pub fn read_stored(&self, path: &str) -> Result<Zeroizing<String>, String> {
        match self.entry(path) {
            Some(e) => Ok(e.content.open()),
            None if self.is_dir(path) => Err(format!("{path}: is a directory")),
            None => Err(format!("{path}: no such file")),
        }
    }

    /// A new file or directory at `path` needs every parent to be a directory.
    fn check_free(&self, path: &str) -> Result<(), String> {
        // A bad path would make the saved vault unreadable.
        if path != "/" && !valid_path(path) {
            return Err("bad name in path".into());
        }
        if path == "/" || self.is_dir(path) {
            return Err(format!("{path}: is a directory"));
        }
        let mut dir = parent(path);
        while dir != "/" {
            if self.is_file(dir) {
                return Err(format!("{dir}: not a directory"));
            }
            dir = parent(dir);
        }
        Ok(())
    }

    fn touch(&mut self, id: &str) {
        let me = self.me.clone();
        let e = self.entries.get_mut(id).expect("entry exists");
        *e.vv.entry(me).or_insert(0) += 1;
        e.mtime = now();
    }

    /// Creates the file or replaces its content. The old content goes to history.
    pub fn write(&mut self, path: &str, text: &str) -> Result<(), String> {
        Self::check_text(text)?;
        self.put(path, text, true)
    }

    /// Like `write`, for content in its stored form (text or binary).
    pub fn write_stored(&mut self, path: &str, stored: &str) -> Result<(), String> {
        self.put(path, stored, true)
    }

    /// Text may not contain NUL, so it can never look like binary content.
    fn check_text(text: &str) -> Result<(), String> {
        if text.contains('\0') { Err("text cannot contain a NUL character".into()) } else { Ok(()) }
    }

    /// Like `write`, but the replaced content does not go to history. For
    /// the later saves of one editing session: ten `:w` in a row must not
    /// push the real old versions out of the history.
    pub fn rewrite(&mut self, path: &str, text: &str) -> Result<(), String> {
        Self::check_text(text)?;
        self.put(path, text, false)
    }

    fn put(&mut self, path: &str, text: &str, remember: bool) -> Result<(), String> {
        self.check_free(path)?;
        let id = match self.id_of(path) {
            Some(id) => {
                let e = self.entries.get_mut(&id).expect("entry exists");
                if *e.content.open() == text {
                    return Ok(());
                }
                let old = std::mem::replace(&mut e.content, Sealed::new(text.as_bytes()));
                let mtime = e.mtime;
                if remember {
                    e.remember(old, mtime);
                }
                id
            }
            None => {
                let id = hex(&random::<16>());
                let entry = Entry {
                    path: path.to_string(),
                    content: Sealed::new(text.as_bytes()),
                    vv: BTreeMap::new(),
                    mtime: 0,
                    deleted: false,
                    history: Vec::new(),
                };
                self.entries.insert(id.clone(), entry);
                id
            }
        };
        self.touch(&id);
        Ok(())
    }

    pub fn mkdir(&mut self, path: &str) -> Result<(), String> {
        if self.is_file(path) || self.is_dir(path) {
            return Err(format!("{path}: already exists"));
        }
        self.check_free(path)?;
        self.dirs.insert(path.to_string());
        Ok(())
    }

    /// Removes a file, or a directory with all files when `recursive`.
    /// Returns the number of files removed.
    pub fn remove(&mut self, path: &str, recursive: bool) -> Result<usize, String> {
        let ids: Vec<String> = if let Some(id) = self.id_of(path) {
            vec![id]
        } else if path == "/" {
            return Err("cannot remove /".into());
        } else if self.is_dir(path) {
            let ids: Vec<String> = self
                .entries
                .iter()
                .filter(|(_, e)| !e.deleted && under(&e.path, path))
                .map(|(id, _)| id.clone())
                .collect();
            if !recursive && !ids.is_empty() {
                return Err(format!("{path}: is a directory (use rm -r)"));
            }
            self.dirs.retain(|d| !under(d, path));
            ids
        } else {
            return Err(format!("{path}: no such file or directory"));
        };
        for id in &ids {
            let e = self.entries.get_mut(id).expect("entry exists");
            e.deleted = true;
            e.content = Sealed::new(b"");
            e.history.clear();
            self.touch(id);
        }
        Ok(ids.len())
    }

    /// Moves a file or directory. If `to` is a directory, the source goes into it.
    pub fn rename(&mut self, from: &str, to: &str) -> Result<(), String> {
        if from == "/" || !(self.is_file(from) || self.is_dir(from)) {
            return Err(format!("{from}: no such file or directory"));
        }
        let to = if self.is_dir(to) { join(to, name(from)) } else { to.to_string() };
        if to == from {
            return Ok(());
        }
        if under(&to, from) {
            return Err("cannot move a directory into itself".into());
        }
        if self.is_file(&to) || self.is_dir(&to) {
            return Err(format!("{to}: already exists"));
        }
        self.check_free(&to)?;

        let moved = |p: &str| format!("{to}{}", &p[from.len()..]);
        let ids: Vec<String> =
            self.entries.iter().filter(|(_, e)| !e.deleted && under(&e.path, from)).map(|(id, _)| id.clone()).collect();
        for id in &ids {
            let e = self.entries.get_mut(id).expect("entry exists");
            e.path = moved(&e.path);
            self.touch(id);
        }
        self.dirs = self.dirs.iter().map(|d| if under(d, from) { moved(d) } else { d.clone() }).collect();
        Ok(())
    }

    /// Merges another revision of the same vault into this one.
    /// See docs/DESIGN.md section 7 for the rules.
    pub fn merge(&mut self, other: Vault) -> Merge {
        let mut m = Merge { changed: false, rolled_back: false, conflicts: Vec::new() };
        let me = self.me.clone();
        for key in other.old_keys {
            if self.old_keys.len() < MAX_OLD_KEYS && !self.old_keys.iter().any(|k| *k.open() == *key.open()) {
                self.old_keys.push(key);
                m.changed = true;
            }
        }
        for (id, theirs) in other.entries {
            let Some(mine) = self.entries.get_mut(&id) else {
                self.entries.insert(id, theirs);
                m.changed = true;
                continue;
            };
            let same = mine.path == theirs.path
                && mine.deleted == theirs.deleted
                && *mine.content.open() == *theirs.content.open();
            m.rolled_back |= theirs.vv.get(&me) > mine.vv.get(&me);
            match cmp_vv(&mine.vv, &theirs.vv) {
                Some(Ordering::Greater) => {
                    let unseen = !mine.deleted && !theirs.deleted && !mine.knows(&theirs.content.open());
                    if unseen {
                        m.conflicts.push(mine.path.clone());
                    }
                    m.changed |= mine.keep_history(&theirs);
                }
                Some(Ordering::Equal) if same => {
                    m.changed |= mine.keep_history(&theirs);
                }
                // Equal counters with different data: a device was restored
                // from an old file and counted again. Treat as concurrent.
                Some(Ordering::Less) => {
                    let mut theirs = theirs;
                    if !theirs.deleted && !mine.deleted && !theirs.knows(&mine.content.open()) {
                        m.conflicts.push(theirs.path.clone());
                    }
                    theirs.keep_history(mine);
                    *mine = theirs;
                    m.changed = true;
                }
                Some(Ordering::Equal) | None => {
                    let (a, b) = (mine.content.open(), theirs.content.open());
                    // Same rule on every device, so all devices pick the same winner.
                    let theirs_wins = match (mine.deleted, theirs.deleted) {
                        (true, false) => true,
                        (false, true) => false,
                        _ => (theirs.mtime, &*b, &theirs.path) > (mine.mtime, &*a, &mine.path),
                    };
                    let mut vv = mine.vv.clone();
                    for (k, n) in &theirs.vv {
                        let slot = vv.entry(k.clone()).or_insert(0);
                        *slot = (*slot).max(*n);
                    }
                    // Only the path differs: one side already made a collision
                    // rename. Follow the fixed winner without a conflict report.
                    if mine.vv == theirs.vv && *a == *b && mine.deleted == theirs.deleted {
                        if theirs_wins {
                            mine.path = theirs.path;
                            m.changed = true;
                        }
                        continue;
                    }
                    let (mut winner, loser) = if theirs_wins { (theirs, mine.clone()) } else { (mine.clone(), theirs) };
                    if !winner.deleted {
                        winner.history.extend(loser.history);
                        if !loser.deleted && *a != *b {
                            winner.history.push(Old { content: loser.content, mtime: loser.mtime });
                        }
                        // A full order, so both devices end with the same list
                        // and equal versions become neighbours.
                        winner.history.sort_by_cached_key(|o| (o.mtime, o.content.open().to_string()));
                        // Both sides carry the versions from before the split.
                        winner.history.dedup_by(|x, y| x.mtime == y.mtime && *x.content.open() == *y.content.open());
                        let extra = winner.history.len().saturating_sub(MAX_HISTORY);
                        winner.history.drain(..extra);
                    }
                    winner.vv = vv;
                    if !winner.deleted {
                        m.conflicts.push(winner.path.clone());
                    }
                    *mine = winner;
                    m.changed = true;
                }
            }
        }
        m.changed |= self.separate_collisions(&mut m.conflicts);
        m
    }

    /// Two devices can create the same path, or a file where the other made a
    /// directory. Keep one in place and rename the rest, so nothing is hidden.
    fn separate_collisions(&mut self, conflicts: &mut Vec<String>) -> bool {
        let mut reserved: BTreeSet<String> = self.live().map(|e| e.path.clone()).collect();
        let mut used = BTreeSet::new();
        let mut next_suffix = BTreeMap::new();
        let mut changed = false;
        for (id, e) in self.entries.iter_mut().filter(|(_, e)| !e.deleted) {
            if !has_children(&reserved, &e.path) && used.insert(e.path.clone()) {
                continue;
            }
            let candidate = available_conflict_path(&e.path, id, &mut next_suffix, |p| {
                !reserved.contains(p) && !has_children(&reserved, p)
            });
            reserved.insert(candidate.clone());
            used.insert(candidate.clone());
            conflicts.push(candidate.clone());
            e.path = candidate;
            changed = true;
        }
        self.dirs
            .retain(|d| !reserved.contains(d) && !d.match_indices('/').skip(1).any(|(i, _)| used.contains(&d[..i])));
        changed
    }

    /// Describe live credential and history changes without displaying secret values.
    pub fn changes_from(&self, before: &Vault) -> Vec<String> {
        let mut changes = BTreeSet::new();
        for (id, old) in before.entries.iter().filter(|(_, e)| !e.deleted) {
            if !self.entries.get(id).is_some_and(|new| !new.deleted && new.path == old.path) {
                changes.insert(format!("removed {}", old.path));
            }
        }
        for (id, new) in self.entries.iter().filter(|(_, e)| !e.deleted) {
            match before.entries.get(id).filter(|old| !old.deleted && old.path == new.path) {
                None => {
                    changes.insert(format!("added {}", new.path));
                }
                Some(old)
                    if new.vv != old.vv
                        || new.mtime != old.mtime
                        || *old.content.open() != *new.content.open()
                        || old.history_values() != new.history_values() =>
                {
                    changes.insert(format!("changed {}", new.path));
                }
                _ => (),
            }
        }
        changes.into_iter().collect()
    }

    /// True when `other` already has every change this vault has.
    pub fn contained_in(&self, other: &Vault) -> bool {
        self.old_keys.iter().all(|k| other.old_keys.iter().any(|o| *k.open() == *o.open()))
            && self.entries.iter().all(|(id, mine)| {
                other.entries.get(id).is_some_and(|theirs| match cmp_vv(&mine.vv, &theirs.vv) {
                    Some(Ordering::Less) => true,
                    // Equal counters do not prove equal data (see `keep_unseen`).
                    Some(Ordering::Equal) => {
                        mine.path == theirs.path
                            && mine.deleted == theirs.deleted
                            && *mine.content.open() == *theirs.content.open()
                            && mine.history_values() == theirs.history_values()
                    }
                    _ => false,
                })
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn copy_for(v: &Vault, device: &str) -> Vault {
        Vault::from_json(&v.to_json().unwrap(), device).unwrap()
    }

    #[test]
    fn resolve_paths() {
        assert_eq!(resolve("/a/b", "c").unwrap(), "/a/b/c");
        assert_eq!(resolve("/a/b", "../c/./d/").unwrap(), "/a/c/d");
        assert_eq!(resolve("/a", "/x//y").unwrap(), "/x/y");
        assert_eq!(resolve("/", "../..").unwrap(), "/");
        assert!(resolve("/", "a\x1b[2J").is_err());
    }

    #[test]
    fn files_and_directories() {
        let mut v = Vault::new("aaaaaaaa");
        v.write("/mail/gmail", "one").unwrap();
        v.write("/mail/work/imap", "two").unwrap();
        v.write("/bank", "three").unwrap();
        v.mkdir("/empty").unwrap();
        let names = |v: &Vault, d: &str| v.list(d).unwrap();
        assert_eq!(names(&v, "/"), [("bank".into(), false), ("empty".into(), true), ("mail".into(), true)]);
        assert_eq!(names(&v, "/mail"), [("gmail".into(), false), ("work".into(), true)]);
        assert!(v.list("/bank").is_err());
        assert!(v.write("/mail", "x").is_err());
        assert!(v.write("/bank/pin", "x").is_err());
        assert!(v.mkdir("/mail").is_err());
        assert_eq!(&*v.read("/mail/gmail").unwrap(), "one");
        assert!(v.read("/mail").is_err());
        assert!(!v.is_dir("/mailx") && !v.is_dir("/mai"));
    }

    #[test]
    fn write_keeps_history() {
        let mut v = Vault::new("aaaaaaaa");
        for i in 0..15 {
            v.write("/f", &format!("v{i}")).unwrap();
        }
        v.write("/f", "v14").unwrap();
        let e = v.entry("/f").unwrap();
        assert_eq!(e.history.len(), MAX_HISTORY);
        assert_eq!(&*e.history.last().unwrap().content.open(), "v13");
        assert_eq!(e.vv["aaaaaaaa"], 15);
    }

    #[test]
    fn rewrite_adds_no_history() {
        let mut v = Vault::new("aaaaaaaa");
        v.write("/f", "before the session").unwrap();
        v.write("/f", "first save").unwrap();
        v.rewrite("/f", "second save").unwrap();
        v.rewrite("/f", "third save").unwrap();
        let e = v.entry("/f").unwrap();
        assert_eq!(&*e.content.open(), "third save");
        assert_eq!(e.history.len(), 1);
        assert_eq!(&*e.history[0].content.open(), "before the session");
        assert_eq!(e.vv["aaaaaaaa"], 4);
    }

    #[test]
    fn remove_and_rename() {
        let mut v = Vault::new("aaaaaaaa");
        v.write("/a/x", "1").unwrap();
        v.write("/a/y", "2").unwrap();
        v.write("/b", "3").unwrap();
        assert!(v.remove("/a", false).is_err());
        v.rename("/a", "/c").unwrap();
        assert_eq!(&*v.read("/c/x").unwrap(), "1");
        v.mkdir("/d").unwrap();
        v.rename("/b", "/d").unwrap();
        assert!(v.is_file("/d/b"));
        assert!(v.rename("/c", "/c/sub").is_err());
        assert!(v.rename("/c/x", "/c/y").is_err());
        assert_eq!(v.remove("/c", true).unwrap(), 2);
        assert!(!v.is_dir("/c") && v.remove("/c", true).is_err());
        assert!(v.entries.values().filter(|e| e.deleted).all(|e| e.content.len() == 0));
    }

    #[test]
    fn merge_takes_newer_and_new_entries() {
        let mut a = Vault::new("aaaaaaaa");
        a.write("/f", "1").unwrap();
        let mut b = copy_for(&a, "bbbbbbbb");
        b.write("/f", "2").unwrap();
        b.write("/g", "new").unwrap();
        let m = a.merge(copy_for(&b, "aaaaaaaa"));
        assert!(m.changed && m.conflicts.is_empty());
        assert_eq!(&*a.read("/f").unwrap(), "2");
        assert_eq!(&*a.read("/g").unwrap(), "new");
        assert!(!a.merge(copy_for(&b, "aaaaaaaa")).changed);
        assert!(b.contained_in(&a) && a.contained_in(&b));
    }

    #[test]
    fn concurrent_edits_converge_and_keep_the_loser() {
        let mut a = Vault::new("aaaaaaaa");
        a.write("/f", "base").unwrap();
        let mut b = copy_for(&a, "bbbbbbbb");
        a.write("/f", "from a").unwrap();
        b.write("/f", "from b").unwrap();
        b.write("/f", "from b again").unwrap();
        let (a0, b0) = (copy_for(&a, "bbbbbbbb"), copy_for(&b, "aaaaaaaa"));
        assert_eq!(a.merge(b0).conflicts, ["/f"]);
        assert_eq!(b.merge(a0).conflicts, ["/f"]);
        let (ea, eb) = (a.entry("/f").unwrap(), b.entry("/f").unwrap());
        assert_eq!(*ea.content.open(), *eb.content.open());
        assert_eq!(ea.vv, eb.vv);
        let texts: Vec<String> = ea.history.iter().map(|o| o.content.open().to_string()).collect();
        let kept = ea.content.open().to_string();
        let lost = if kept == "from a" { "from b again" } else { "from a" };
        assert!(texts.iter().any(|t| t == lost));
        assert!(a.contained_in(&b) && b.contained_in(&a));
    }

    #[test]
    fn edit_wins_over_concurrent_delete() {
        let mut a = Vault::new("aaaaaaaa");
        a.write("/f", "base").unwrap();
        let mut b = copy_for(&a, "bbbbbbbb");
        a.remove("/f", false).unwrap();
        b.write("/f", "edited").unwrap();
        let (a0, b0) = (copy_for(&a, "bbbbbbbb"), copy_for(&b, "aaaaaaaa"));
        a.merge(b0);
        b.merge(a0);
        assert_eq!(&*a.read("/f").unwrap(), "edited");
        assert_eq!(&*b.read("/f").unwrap(), "edited");
    }

    #[test]
    fn delete_syncs() {
        let mut a = Vault::new("aaaaaaaa");
        a.write("/f", "base").unwrap();
        let mut b = copy_for(&a, "bbbbbbbb");
        a.remove("/f", false).unwrap();
        assert!(b.merge(copy_for(&a, "bbbbbbbb")).changed);
        assert!(!b.is_file("/f"));
    }

    #[test]
    fn same_path_from_two_devices_is_separated() {
        let mut a = Vault::new("aaaaaaaa");
        let mut b = copy_for(&a, "bbbbbbbb");
        a.write("/f", "from a").unwrap();
        b.write("/f", "from b").unwrap();
        b.write("/dir/x", "x").unwrap();
        a.write("/dir", "a file").unwrap();
        let m = a.merge(copy_for(&b, "aaaaaaaa"));
        assert_eq!(m.conflicts.len(), 2);
        let paths: Vec<&str> = a.files_under("/").iter().map(|e| e.path.as_str()).collect();
        assert_eq!(paths.len(), 4);
        assert!(paths.contains(&"/f") && paths.contains(&"/dir/x"));
        assert!(paths.iter().any(|p| p.starts_with("/f.conflict-")));
        assert!(paths.iter().any(|p| p.starts_with("/dir.conflict-")));
    }

    #[test]
    fn occupied_suffix_at_the_name_limit_is_skipped_deterministically() {
        let path = format!("/{}x", "ż".repeat(127));
        let mut a = Vault::new("aaaaaaaa");
        a.write(&path, "one").unwrap();
        let other_id = "ffffffffffffffffffffffffffffffff";
        let occupied = conflict_path(&path, other_id, 0);
        a.write(&occupied, "reserved").unwrap();
        let mut duplicate = a.entry(&path).unwrap().clone();
        duplicate.content = Sealed::new(b"two");
        a.entries.insert(other_id.into(), duplicate);
        assert!(a.separate_collisions(&mut vec![]));
        assert_eq!(&*a.read(&occupied).unwrap(), "reserved");
        assert_eq!(&*a.read(&conflict_path(&path, other_id, 1)).unwrap(), "two");
        let _ = copy_for(&a, "cccccccc");
    }

    #[test]
    fn a_file_that_shadows_a_directory_is_refused() {
        let mut a = Vault::new("aaaaaaaa");
        for path in ["/a-b", "/a/b", "/a0"] {
            a.write(path, "x").unwrap();
        }
        assert_eq!(a.validate("aaaaaaaa"), Ok(()));
        let mut shadow = a.entry("/a0").unwrap().clone();
        shadow.path = "/a".into();
        a.entries.insert("ffffffffffffffffffffffffffffffff".into(), shadow);
        assert_eq!(a.validate("aaaaaaaa"), Err("a file shadows a directory".into()));
    }

    #[test]
    fn suffix_search_shares_progress_when_truncated_names_coincide() {
        let id = "abcdef00000000000000000000000000";
        let stem = format!("/{}", "x".repeat(238));
        let paths = [format!("{stem}a"), format!("{stem}b")];
        assert_ne!(conflict_path(&paths[0], id, 0), conflict_path(&paths[1], id, 0));
        assert_eq!(conflict_path(&paths[0], id, 1), conflict_path(&paths[1], id, 1));
        let mut occupied: BTreeSet<_> = paths.iter().map(|p| conflict_path(p, id, 0)).collect();
        occupied.insert(conflict_path(&paths[0], id, 9));
        let mut next = BTreeMap::new();
        let mut probes = 0;
        for (i, n) in (1..=12).filter(|n| *n != 9).enumerate() {
            let path = &paths[i % 2];
            let candidate = available_conflict_path(path, id, &mut next, |p| {
                probes += 1;
                !occupied.contains(p)
            });
            assert_eq!(candidate, conflict_path(path, id, n));
            assert!(occupied.insert(candidate));
        }
        // One unnumbered probe per repair and one numbered probe per suffix, including the reserved one.
        assert_eq!(probes, 11 + 12);
    }

    #[test]
    fn full_histories_converge_after_reopen() {
        let mut a = Vault::new("aaaaaaaa");
        a.write("/x", "common").unwrap();
        let mut b = copy_for(&a, "bbbbbbbb");
        for i in 0..MAX_HISTORY + 2 {
            a.write("/x", &format!("left{i}")).unwrap();
            b.write("/x", &format!("right{i}")).unwrap();
        }
        let (left, right) = (a.clone(), b.clone());
        a.merge(right);
        b.merge(left);
        let a = copy_for(&a, "aaaaaaaa");
        let b = copy_for(&b, "bbbbbbbb");
        assert!(a.contained_in(&b) && b.contained_in(&a));
        assert_eq!(a.entry("/x").unwrap().history.len(), MAX_HISTORY);
    }

    #[test]
    fn collisions_converge_also_with_long_names() {
        let long = format!("/{}", "ż".repeat(125));
        let mut a = Vault::new("aaaaaaaa");
        let mut b = copy_for(&a, "bbbbbbbb");
        a.write(&long, "from a").unwrap();
        b.write(&long, "from b").unwrap();
        let (a0, b0) = (copy_for(&a, "bbbbbbbb"), copy_for(&b, "aaaaaaaa"));
        a.merge(b0);
        b.merge(a0);
        let paths = |v: &Vault| v.files_under("/").iter().map(|e| e.path.clone()).collect::<Vec<_>>();
        assert_eq!(paths(&a), paths(&b));
        assert_eq!(paths(&a).len(), 2);
        // The merged vault must load again and a second round changes nothing.
        let again = copy_for(&a, "bbbbbbbb");
        assert!(!b.merge(again).changed);
        assert!(a.contained_in(&b) && b.contained_in(&a));
    }

    #[test]
    fn reused_counters_are_a_conflict_not_a_silent_loss() {
        let mut a = Vault::new("aaaaaaaa");
        a.write("/f", "base").unwrap();
        // The same device edits from the same old state twice (restored backup).
        let mut restored = copy_for(&a, "aaaaaaaa");
        a.write("/f", "first").unwrap();
        restored.write("/f", "second").unwrap();
        let m = a.merge(restored);
        assert_eq!(m.conflicts, ["/f"]);
        let e = a.entry("/f").unwrap();
        let mut all: Vec<String> = e.history.iter().map(|o| o.content.open().to_string()).collect();
        all.push(e.content.open().to_string());
        assert!(all.contains(&"first".to_string()) && all.contains(&"second".to_string()));
    }

    #[test]
    fn restored_device_does_not_lose_edits_silently() {
        // Device A syncs v2 to B, is then put back to v1 (backup with its
        // state file) and edits again. Its counter for /f repeats.
        let mut a = Vault::new("aaaaaaaa");
        a.write("/f", "v1").unwrap();
        let mut restored = copy_for(&a, "aaaaaaaa");
        a.write("/f", "v2 (before the restore)").unwrap();
        let mut b = copy_for(&a, "bbbbbbbb");
        b.write("/f", "v3 from b").unwrap();
        restored.write("/f", "v2 again (after the restore)").unwrap();

        // B's version is newer by the counters. The restored text must survive.
        let m = restored.merge(copy_for(&b, "aaaaaaaa"));
        assert_eq!(m.conflicts, ["/f"]);
        let e = restored.entry("/f").unwrap();
        assert_eq!(&*e.content.open(), "v3 from b");
        assert!(e.history.iter().any(|o| &*o.content.open() == "v2 again (after the restore)"));

        // The other way round: B gets the restored device's file, which looks older.
        let mut restored2 = copy_for(&a, "aaaaaaaa");
        restored2.entries.values_mut().for_each(|e| e.content = Sealed::new(b"other text, same counters"));
        let m = b.merge(restored2);
        assert_eq!(m.conflicts, ["/f"]);
        assert!(b.entry("/f").unwrap().history.iter().any(|o| &*o.content.open() == "other text, same counters"));

        // A device that sees its own counter ahead of what it has was rolled back.
        let mut old = Vault::new("aaaaaaaa");
        old.write("/g", "one").unwrap();
        let mut newer = copy_for(&old, "aaaaaaaa");
        newer.write("/g", "two").unwrap();
        assert!(old.merge(newer).rolled_back);
        assert!(!restored.merge(copy_for(&b, "aaaaaaaa")).rolled_back);
    }

    #[test]
    fn equal_counters_with_other_data_are_not_contained() {
        let mut a = Vault::new("aaaaaaaa");
        a.write("/f", "one").unwrap();
        let mut b = copy_for(&a, "aaaaaaaa");
        assert!(a.contained_in(&b));
        b.entries.values_mut().for_each(|e| e.content = Sealed::new(b"two"));
        assert!(!a.contained_in(&b));
    }

    #[test]
    fn binary_files_round_trip_and_stay_out_of_text_commands() {
        let all: Vec<u8> = (0..=255u8).cycle().take(1000).collect();
        for bytes in [&all[..], b"\xff\xfe", b"a\0b", b"", b"\0"] {
            let stored = stored_from_bytes(bytes);
            assert_eq!(&**bytes_from_stored(&stored).unwrap(), bytes);
            assert_eq!(stored_size(&stored), bytes.len());
            assert_eq!(is_binary(&stored), !bytes.is_empty());
        }
        let text = stored_from_bytes("zażółć\n".as_bytes());
        assert!(!is_binary(&text) && &*text == "zażółć\n");

        let mut v = Vault::new("aaaaaaaa");
        v.write_stored("/key.bin", &stored_from_bytes(&all)).unwrap();
        assert!(v.read("/key.bin").unwrap_err().contains("binary file (1000 bytes)"));
        assert_eq!(**bytes_from_stored(&v.read_stored("/key.bin").unwrap()).unwrap(), all);
        // Text can never be taken for binary content.
        assert!(v.write("/t", "\0sejf-binary\0AAAA").is_err());
        // It survives the file format.
        let again = Vault::from_json(&v.to_json().unwrap(), "aaaaaaaa").unwrap();
        assert_eq!(**bytes_from_stored(&again.read_stored("/key.bin").unwrap()).unwrap(), all);
    }

    #[test]
    fn bad_names_are_refused_on_write() {
        let mut v = Vault::new("aaaaaaaa");
        assert!(v.write("/a\x1b[2J", "x").is_err());
        assert!(v.write("/a/../b", "x").is_err());
        assert!(v.mkdir("/a\tb").is_err());
        v.write("/ok", "x").unwrap();
        assert!(v.rename("/ok", "/bad\nname").is_err());
        Vault::from_json(&v.to_json().unwrap(), "aaaaaaaa").unwrap();
    }

    #[test]
    fn bad_paths_in_payload_are_refused() {
        let mut v = Vault::new("aaaaaaaa");
        v.write("/f", "x").unwrap();
        let json = String::from_utf8(v.to_json().unwrap().to_vec()).unwrap();
        for bad in ["/a/../b", "relative", "/", "/a//b", "/a\\u001b[2J"] {
            let j = json.replace("\"path\":\"/f\"", &format!("\"path\":\"{bad}\""));
            assert!(Vault::from_json(j.as_bytes(), "aaaaaaaa").is_err(), "{bad}");
        }
    }
}
