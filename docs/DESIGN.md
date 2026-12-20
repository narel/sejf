# sejf design

Status: version 1, Linux only. This file is the source of truth. Change it
together with the code.

## 1. Goals

- A password manager that feels like a filesystem: `cd`, `ls`, `tree`, `cat`,
  `grep`, `cp`, `mv`, `rm`, and a small vi-like editor.
- While unlocked, other processes of the same user cannot read the secrets.
  For root it should be as hard as we can make it (see `SECURITY.md` for what
  is and is not possible).
- Password unlock now. More unlock methods later without a format break.
- Backup and multi-device use through an untrusted server.
- Linux first. The core must be reusable on Android.

## 2. Architecture

One process owns the vault keys. The Linux lock watcher reports events over a private Unix socket pair. The virtual filesystem lives in memory and OpenSSH handles network traffic.

A real mount cannot meet the main goal: any process of the same uid can read
a FUSE mount, plaintext lands in the kernel page cache, and external editors
leave swap and undo files. So the "filesystem" is a tree in our own memory,
and the shell and editor are built in.

The process starts the following helper programs, and they only ever get what
is listed here:

| Helper | Gets | Why |
|---|---|---|
| `/proc/self/exe --internal-logind` (Linux) | private socket | D-Bus parsing and sleep inhibitor in a process without vault keys. |
| `/usr/bin/sftp` | ciphertext files | Sync. OpenSSH does the network work, so the vault process has no network parser. |
| `/usr/bin/xclip` or `/usr/bin/wl-copy` | one secret, only on `clip` | Clipboard. This is an explicit leak the user asks for. |

Helpers are started by absolute path, never through a shell.

Open, clone, sync and key adoption use the same decoder after authentication. It converts legacy NUL text to binary and assigns deterministic names to colliding live paths. During each repair pass the decoder remembers the next conflict suffix for each truncated name and suffix width. Occupied numbered candidates are probed once per pass. All remaining schema checks apply. Local repair preserves the original ciphertext as `.legacy-<random>`. Clone checks the authenticated writer and generation before saving a repaired candidate.

## 3. Vault file format (version 1)

One file holds the whole tree. A single file leaks only its padded size and
write time. It is atomic and there is nothing to swap or delete in part.

```
magic "SEJF" (4) | version (1) = 1 | slot count (1)
slot*: type (1) | body length (2, LE) | body
payload nonce (24) | payload ciphertext (rest)
```

Everything before the payload nonce is the **header**.

### Keys

- **Data key (DK)**: 32 random bytes, made at `init`. It encrypts the payload.
- **Key slot**: one way to get the DK. Version 1 has two slot types, and a
  header has exactly one of them:

  Type 1, password, body is 100 bytes:
  `m_kib (4) | t (4) | p (4) | salt (16) | wrap nonce (24) | wrapped DK (48)`

  `KEK = Argon2id(password, salt, m, t, p)`, 32 bytes.
  `wrapped DK = XChaCha20-Poly1305(KEK, wrap nonce, DK, aad = magic | version | type | m | t | p | salt)`.

  Type 2, password plus device secret, has the same 100-byte body. The
  device secret (32 random bytes) is the Argon2 secret input ("K" in RFC
  9106), and the slot type is part of the wrap associated data. The secret is
  stored only in `vault.sejf.key` on each device, never on the sync server.
  A header never has a type 1 slot next to a type 2 slot: the weaker slot
  would decide the strength.

- Default KDF parameters: m = 256 MiB, t = 3, p = 4. On read we refuse
  parameters outside 64 MiB..1 GiB, t 1..8, p 1..16, and a header with more than one password
  slot. This blocks a
  downgrade and bounds what a hostile file can ask for. The upper end is
  still slow. The prompt shows unusual costs before the password is requested.
- Unknown slot types are skipped on unlock and kept on save. New unlock
  methods (FIDO2 hmac-secret, TPM) are new slot types. Adding a slot needs the
  DK, so an attacker cannot add one.

### Payload

`ciphertext = XChaCha20-Poly1305(DK, payload nonce, padded, aad = header)`

`padded = length (4, LE) | JSON | zero bytes up to a multiple of 4096`.

- The nonce is random for every write (192 bits, safe to pick at random).
- The header is the associated data, so any change to slots or KDF parameters
  makes decryption fail. There is no unauthenticated field in the file.
- A save reuses the header bytes as they are. Only a password change runs the
  KDF again.
- No compression.
- Format version 1 includes entries produced by earlier writers. Compatibility handling is limited to authenticated payloads.

### Payload JSON

```json
{
  "vault_id": "32 hex chars",
  "generation": 42,
  "device": "8 hex chars, last writer",
  "written": 1794650000,
  "entries": {
    "<entry id, 32 hex chars>": {
      "path": "/mail/gmail",
      "content": "user: bob\npass: ...\n",
      "vv": {"<device>": 3},
      "mtime": 1794650000,
      "deleted": false,
      "history": [{"content": "...", "mtime": 1794640000}]
    }
  }
}
```

- `content` is the text of the file. For a binary file it is the marker
  `\0sejf-binary\0` followed by base64. Text may not contain NUL, so text
  can never be taken for binary content. One string form for both keeps
  history, merge and the format the same for every file.
- An entry is a file. Its id never changes, so a rename is not a
  delete plus create.
- Directories are implied by paths. An empty directory made with `mkdir`
  is not stored: it lasts until the program exits or until it gets a file.
- `vv` is a version vector: one edit counter per device.
- A delete keeps a tombstone (`deleted: true`, empty content, no history) so
  the delete can sync.
- `history` keeps the last 10 older contents. One editing session adds one
  history entry (the text from before the session), however often it saves.
- `old_keys` (not shown above) lists earlier data keys as hex, newest last.
  See "Re-key" in section 7.

## 4. Local files

| File | Content |
|---|---|
| `vault.sejf` | the vault (default `$XDG_DATA_HOME/sejf/vault.sejf`) |
| `vault.sejf.bak` | the vault as it was before the last save, ciphertext. Made with a hard link, so it costs no space. Only one save back: every command that changes the vault replaces it. If it cannot be written, the save still goes on and the shell prints a warning. |
| `vault.sejf.state` | authenticated local state, including the remote and the revision that covers this generation |
| `vault.sejf.key` | the device secret as text, mode 0600; only when `devkey` is on |
| `vault.sejf.key.new` | staged device secret during a re-key; `open` recovers from it after a crash |
| `vault.sejf.lock` | `flock` so two instances do not write the same vault |
| `vault.sejf.sync/` | temporary ciphertext files during sync |

The state sidecar has its own format independent of vault v1. Its bytes are
`SEJFS1`, a random 24-byte nonce, then XChaCha20-Poly1305 ciphertext and tag
under the data key. Associated data is the UTF-8 concatenation of
`sejf/state/v1/` and the authenticated vault ID. Legacy JSON starts a fresh
device identity and requires the user to select a remote again. Tampered
authenticated state produces a recovery error. Deletion or replay of a matching
vault and sidecar can still erase the local rollback checkpoint.

Writes are atomic: temp file (0600) + `fsync` + `rename` + `fsync` of the
directory. If the opened vault has a lower generation than the state file
remembers, we warn about a possible rollback and give this device a new id,
so edits made from the old file cannot reuse old edit counters. A vault
larger than 64 MiB is refused on save, because it could not be opened again.

The data key is one per process (`secret.rs`). One process opens one vault.

## 5. Process hardening

Argument parsing and the internal watcher dispatch run first. Neither reads vault credentials. Vault commands run `harden::init()` before the first password prompt:

1. `prctl(PR_SET_DUMPABLE, 0)`; fail hard. Blocks ptrace, `/proc/<pid>/mem`
   and core dumps for other same-uid processes.
2. `setrlimit(RLIMIT_CORE, 0)`, `prctl(PR_SET_NO_NEW_PRIVS, 1)`.
3. Refuse to start if a tracer is attached or `LD_PRELOAD`/`LD_AUDIT` is set.
4. Warn if Yama `ptrace_scope` is 0.

Memory:

- The DK and a random **session key** live in one page from `memfd_secret(2)`
  (not swappable, removed from the kernel direct map). Fallback: an anonymous
  page with `mlock` + `MADV_DONTDUMP`.
- Entry contents stay encrypted in RAM under the session key (`Sealed`). They
  are decrypted only for the operation that needs them. The editor is the
  long one: the entry being edited, its undo copies (at most 8 MiB) and the
  yank buffer are plain text in our memory until the editor closes.
- A global allocator zeroes every block when it is freed, so moves and
  reallocations do not leave old copies.
- With an unlimited memlock limit the process requests `MCL_CURRENT | MCL_FUTURE`
  before reading credentials and holds the lock across KDF calls. Otherwise it
  requires disabled swap or verified RAM-only zram and reports the active mode.


Terminal:

- Always on the alternate screen, in raw mode. Nothing goes to scrollback.
  The screen is cleared on exit.
- Every string from the vault is cleaned of control characters before it is
  printed, so an entry cannot send escape sequences to the terminal.
- The password is read with no echo. Secrets are never taken from argv or env.
- Auto-lock: after 5 idle minutes (`--idle`) the keys are wiped and the
  process exits. The clock is `CLOCK_BOOTTIME`, so time in suspend counts.
- The main thread starts the watcher before password entry. Only the Linux helper
  opens the system bus. It subscribes, takes the sleep-delay inhibitor, checks the initial lock and sleep state,
  then signals readiness on a private Unix socket. A successful PID lookup scopes the
  watcher to that session. Otherwise it checks the initial lock hint for every session
  owned by the user and watches lock signals from those sessions and later ones.
  An unknown signal owner triggers a lock. A failed initial session list or lock-hint
  read stops startup.
  Setup failure or a three-second timeout gives an idle-only warning. After
  readiness, lock, suspend, unexpected bytes and channel loss request a lock.
  Parent death terminates the helper and releases the inhibitor.

- The terminal is taken in exclusive mode (`TIOCEXCL`), so another process
  of the user cannot open it and read the keys that are typed. A process
  that already has it open is not stopped, and root is not either.
- Passwords are read byte by byte from the terminal into one fixed buffer,
  not through the event parser, which would keep copies in its own buffers.
- Only keys and pastes count as activity for the idle lock. A window resize
  does not, so nobody can keep the vault open with resize signals.
- The watchdog terminates with `_exit` after consecutive overdue checks. It
  depends on neither stdout nor the key page. The kernel reclaims the process.
  Ordinary shutdown restores the terminal. After emergency termination the
  terminal may need a reset or reopening.
- The watcher requests logind's delay inhibitor and retains the returned file
  descriptor. Inhibitor failure is reported. The kernel can suspend the process
  before shutdown completes if it grants too little time.
- Files are opened non-blocking and must be regular files, so a FIFO put in
  place of the vault, state, key or lock file cannot hang the program.
- "Lock" always means: wipe the key page and exit.
- SIGTERM, SIGHUP, SIGINT, SIGTSTP and SIGCONT request an orderly exit. The main thread wipes the keys,
  restores the terminal, then clears the clipboard. A panic uses immediate process termination to avoid locks held by the panicking thread.

## 6. Commands

`ls [-l] [path]`, `tree [path]`, `cd`, `pwd`, `cat`, `edit` (`vi`, `vim`),
`grep [-i] text [path]`, `find [path] [text]`, `mkdir`, `rm [-r]`, `mv`, `cp [-r]`,
`clip file [key]`, `history file [n]`, `passwd`, `sync [init remote|status|ignore name]`,
`rekey`, `devkey [on|off|show]`, `info`, `help`, `clear`, `lock`/`exit`/`quit`.

The shell keeps typed text in memory only, and only for commands that do not
take secrets. Up and Down recall the last 64 `cd`, `ls`, `pwd`, `tree`, `help`
and `info` lines, also failed ones, so a secret pasted there by mistake stays
until `clear` or exit. Alt+. inserts the last argument of the previous line, quoted if
needed, when that line is `cd`, `ls`, `tree`, `mkdir`, `rm`, `mv`, `cp`, `cat`
or `edit` (all arguments are paths) and it succeeded. After any other line it
inserts nothing: `grep` and `find` take search text, and a failed command can
hold a mistaken paste. Options are not inserted. `clear` drops both.

`passwd` asks for the current password, then for the new one twice. It
replaces the password slot of this device's file and keeps other slots. It
does not change the data key and does not reach other devices (see
`SECURITY.md`).

### Host files: `cp` and `mv` with `host:`

A path that starts with `host:` is a path on the real filesystem. Everything
else is a vault path. This is the only way data crosses the border.

```
cp host:~/notes/wifi.txt /home/wifi      import
cp -r host:~/.password-store/x /old      import a directory
cp /mail/gmail host:/tmp/gmail.txt       export (plaintext leaves the vault)
mv host:~/secret.txt /bank/pin           import, then delete the host file
```

- Explicit host base directories may be symlinks. Pin the selected directory for the operation; recursive imports and exports refuse symlinks below it.
- Import: regular files only, any content, at most 8 MiB each. Symlinks
  are not followed. A file that is not plain UTF-8 text (or has a NUL byte)
  is stored as a binary file and comes back byte for byte on export.
- Binary files can be listed (`ls -l` marks them with `b`), copied, moved,
  removed and exported. `cat`, `edit`, `clip` and `history file n` refuse
  them, and `grep` skips them: they are never sent to the screen or the
  clipboard.
- Export: the file is created with mode 0600 and `O_EXCL | O_NOFOLLOW`. It
  never overwrites. The shell prints a warning that plaintext is now on disk.
- A relative `host:` path is taken from the directory sejf was started in,
  and every message shows the absolute path.
- These ask for the typed word `yes` first: `mv x host:y` (the entry and its
  history leave the vault), an export of `/` (the whole vault), `rm -r`, and
  an `rm` of more than one file. `rm` refuses `.`, `..`, `/` and the
  directory you are in.
- `mv host:x y` deletes the host file with `unlink`. This is not a secure
  erase, and the shell says so.
- `mv x host:y` exports, then removes the entry from the vault.
- `mv host:dir y` is refused: we never delete a directory tree on the host.
- A recursive import stops at 10 000 files or 32 levels and lists every file
  it skipped.
- `host:` to `host:` is refused.

## 7. Sync protocol revision 2

The server is untrusted. It stores immutable revision files:

```
<remote dir>/<generation, 12 digits>-<device, 8 hex>-<random, 8 hex>.sejf
```

Each file is a complete vault file. Nothing is ever overwritten, so there is
no locking. Uploads go to a `.tmp-…` name and are then renamed.

Version 0.2.1 corrects writer generation selection after restore and normalizes authenticated 0.1 entries on every ingestion path.
Revision 2 retains the revision-1 wire layout and authenticated vault format.
It changes local merge and publication rules. Update clients together to use
the same history and collision rules. Revisions still use 32-bit writer IDs.
Conflicting filenames at one writer and generation require inspection. A future
wire revision would be needed to enlarge writer IDs.

`sync`:

1. List the remote directory. Ignore every name that does not match the
   pattern exactly (names come from the server and are not trusted), and
   every name the user put on the ignore list with `sync ignore <name>`.
   A sync never creates the remote directory; only `sync init` does. A
   missing directory (a disk that is not mounted, a typo) is an error.
2. Require a complete listing (at most 1 MiB). For each writer take its newest file. Authenticate and merge two heads per batch (at most 128 MiB of ciphertext). Save the vault before advancing the checkpoint for that batch. An interrupted sync resumes from completed batches. Identical copies at the newest writer/generation are equivalent; differing copies require inspection.
3. Download, decrypt with the DK in memory, check `vault_id`, check that
   the device and generation inside the file match its name, merge.
4. If the merge changed anything, save locally.
5. Upload a new revision unless a downloaded revision already contains
   everything we have, or a recorded covering head still contains the local vault when fetched and authenticated. A new upload must exceed this writer’s highest remote generation, even after a restore. Ignored or old-key names cannot raise the local counter. A fresh writer ID is used when necessary.
6. Delete remote files that we have merged and that the same device has
   replaced with a newer file. Never delete a device's newest file, a file
   uploaded in this run, or one of the newest 10 files overall.

### Merge

Per entry id, compare version vectors:

- equal or ours newer: keep ours; theirs newer: take theirs;
- in both cases above, if the side that loses has text the winner has never
  seen (not its content and not in its history), that text is added to the
  winner's history and the path is reported. Counters alone cannot be
  trusted here: a device that was restored from a backup counts the same
  edits twice;
- if the other side knows more edits of this device than this device does,
  this device was put back to an old state. It takes a new device id, so its
  new edits and uploads cannot be mistaken for the old ones;
- concurrent: an edit wins over a delete (a rename counts as an edit, so a
  rename on one device brings back an entry deleted on another); else the
  later `mtime` wins, then
  the larger content, then the larger path (byte order) as fixed tie-breaks.
  The loser's content and its history go into `history` (sorted by time,
  duplicates removed, last 10 kept, so a losing text older than 10 other
  versions is dropped). The new vector is the element-wise
  maximum;
- equal vectors but different data: handled as concurrent. This happens when
  a device was restored from an old file and counted the same edits again.

The rule is symmetric, so two devices that merge the same pair get the same
result. After the merge, two live entries with the same path (or a file where
another entry needs a directory) are separated: the entry with the smallest
id keeps the path, the other becomes `<path>.conflict-<first 6 id chars>`
(the name is cut if needed to stay within 255 bytes). The rename does not
bump a counter, so every device makes the same rename. The shell lists every
conflict.

### Re-key and device secret

`rekey` makes a new data key and needs a new password that differs from the
current one. `devkey on` and `devkey off` are a re-key that also turns the
device secret on or off; `on` always makes a fresh secret. `devkey show`
prints the secret as 17 groups of four hex digits (the last group is a
checksum) after asking for the password.

Turning the device secret on must change the data key: revisions already on
the server wrap the old key under the password alone, so the old key has to
be treated as guessable.

Routine rotation offers an in-memory preview of remote changes. It lists added, changed and removed paths and conflicts, then asks for confirmation. The approved merge is saved with the new key. Cancellation discards it. After a compromise, rotate offline and review old remote edits independently.

After a re-key:

- The re-keyed payload lists the old data key in `old_keys`.
- A device that still has the old key cannot decrypt the new revision. `sync`
  then asks for the new password (and the device secret), unwraps the new key
  from that revision's header and takes it over (`Session::adopt`) only if
  1. the password does not open this device's current header. An attacker
     who has the old password and the old key can build a file that passes
     check 2. If the local password matches, adoption also requires the 128-bit
     BLAKE2s key fingerprint typed from `info` on the trusted rotating device;
  2. the payload has the same `vault_id` and lists this device's current data
     key in `old_keys`, so it continues the vault this device knows.
  The device then merges its own state, so edits made before it switched are
  kept, and uploads under the new key.
- Revisions that are encrypted with an old key are recognised and ignored,
  not merged: the old key may be in the wrong hands. `sync` reports how many.
- The key file is staged as `.key.new` before the vault is written and
  renamed after, so a crash cannot leave a vault without its secret.

`passwd` is lighter: it only replaces the slot (same data key, same device
secret) on this device.

### What the server can do

- Read: only padded size, write times, device ids, generation numbers.
- Rollback: an old revision merges into a known device without effect,
  because our vectors are newer. A new device cannot detect it, so `info`
  shows generation, last writer and time.
- Delete everything: yes. Each device keeps a full local copy.
- Guess the password offline: only when `devkey` is off. With a device
  secret the server copy cannot be guessed at all.
- Block sync with a file that looks like a re-keyed revision: yes. The user
  is asked for the new password, the file fails, and nothing changes.
- Block sync with a junk file under a valid name: yes, until the user runs
  `sync ignore <name>`. A file that cannot be decrypted stops the sync before
  anything is uploaded. Batches merged before it stay saved.

Remotes: `user@host:dir` (sftp, key or agent auth, batch mode) or a local
directory path (USB disk, mounted share). Host and directory strings are
checked against a strict character set and can never start with `-`.

## 8. Module map

| Module | Job |
|---|---|
| `main.rs` | zeroing allocator, arguments, start-up order |
| `harden.rs` | process hardening, memory locking |
| `secret.rs` | key page, `Sealed`, random bytes |
| `format.rs` | file format and crypto, no I/O |
| `vault.rs` | tree model, path rules, merge |
| `session.rs` | open/save/state/lock files |
| `term.rs` | screen guard, idle-aware input, password prompt, `clean()` |
| `editor.rs` | vi-like editor |
| `shell.rs` | prompt, commands, pager, host import/export |
| `host.rs` | host directories pinned by descriptor, safe rename and delete |
| `sync.rs` | remotes and the sync algorithm |
| `clip.rs` | clipboard helper and auto-clear |
| `logind.rs`, `logind_helper.rs` | one-byte lock protocol in the parent and Linux D-Bus watcher in a separate process |

`format.rs`, `vault.rs`, `secret.rs` and the merge are the future shared core
for Android. They have no terminal code.

### Internal API

All fallible functions return `Result<T, String>` unless they do terminal
I/O, which returns `io::Result<T>`.

```rust
// secret.rs
pub fn random<const N: usize>() -> [u8; N];
pub fn hex(bytes: &[u8]) -> String;
pub fn set_data_key(k: &[u8; 32]);
pub fn data_key() -> Zeroizing<[u8; 32]>;
pub fn uses_secretmem() -> bool;
pub fn wipe();
#[derive(Clone)] pub struct Sealed;          // serde: plain string in JSON
impl Sealed { pub fn new(plain: &[u8]) -> Self; pub fn open(&self) -> Zeroizing<String>; pub fn len(&self) -> usize; }

// format.rs
pub struct Header;                           // authenticated header bytes
impl Header {
    pub fn create(password: &[u8], device: Option<&[u8; 32]>, dk: &[u8; 32]) -> Result<Header, String>;
    pub fn parse(file: &[u8]) -> Result<(Header, &[u8]), String>;   // header, body
    pub fn unwrap_key(&self, password: &[u8], device: Option<&[u8; 32]>) -> Result<Zeroizing<[u8; 32]>, String>;
}
pub fn seal(header: &Header, dk: &[u8; 32], plain: &[u8]) -> Vec<u8>;       // whole file
pub fn open(header: &Header, dk: &[u8; 32], body: &[u8]) -> Result<Zeroizing<Vec<u8>>, String>;

// vault.rs
pub fn resolve(cwd: &str, arg: &str) -> Result<String, String>;  // absolute, normalized
pub fn now() -> u64;
pub struct Old { pub content: Sealed, pub mtime: u64 }
pub struct Entry { pub path: String, pub content: Sealed, pub vv: BTreeMap<String, u64>,
                   pub mtime: u64, pub deleted: bool, pub history: Vec<Old> }
pub struct Vault { pub vault_id: String, pub generation: u64, pub device: String,
                   pub written: u64, pub entries: BTreeMap<String, Entry>, /* + session-only fields */ }
pub struct Merge { pub changed: bool, pub rolled_back: bool, pub conflicts: Vec<String> }
impl Vault {
    pub fn new(me: &str) -> Vault;
    pub fn from_json(json: &[u8], me: &str) -> Result<Vault, String>;
    pub fn decode(json: &[u8], me: &str) -> Result<(Vault, bool), String>; // includes repair flag
    pub fn to_json(&self) -> Result<Zeroizing<Vec<u8>>, String>;
    pub fn is_dir(&self, path: &str) -> bool;
    pub fn is_file(&self, path: &str) -> bool;
    pub fn entry(&self, path: &str) -> Option<&Entry>;             // live file at path
    pub fn files_under(&self, path: &str) -> Vec<&Entry>;          // live, sorted by path; path may be a file
    pub fn list(&self, dir: &str) -> Result<Vec<(String, bool)>, String>;  // (name, is_dir), sorted
    pub fn read(&self, path: &str) -> Result<Zeroizing<String>, String>;
    pub fn write(&mut self, path: &str, text: &str) -> Result<(), String>; // create or replace
    pub fn mkdir(&mut self, path: &str) -> Result<(), String>;
    pub fn remove(&mut self, path: &str, recursive: bool) -> Result<usize, String>;
    pub fn rename(&mut self, from: &str, to: &str) -> Result<(), String>;  // `to` may be an existing dir
    pub fn merge(&mut self, other: Vault) -> Merge;
    pub fn contained_in(&self, other: &Vault) -> bool;             // other has everything we have
}

// session.rs
pub struct State { pub device: String, pub last_generation: u64, pub synced_generation: u64,
                   pub remote: Option<String>, pub covering: Option<String>, pub seen: Vec<String>, pub ignored: Vec<String> }
pub struct Session { pub path: PathBuf, pub vault: Vault, pub state: State, /* header, lock */ }
impl Session {
    pub fn create(path: &Path, password: &[u8]) -> Result<Session, String>;
    pub fn open_with_secret(path: &Path, password: &[u8], supplied: Option<&[u8; 32]>,
                            revision: Option<&str>) -> Result<(Session, Vec<String>), String>;
    pub fn install_clone(&mut self, to: &Path, remote: &str) -> Result<(), String>;
    pub fn rekey(&mut self, password: &[u8], use_device_secret: bool) -> Result<Option<Zeroizing<String>>, String>;
    pub fn adopt(&mut self, expected_name: Option<&str>, trusted_fingerprint: Option<&str>, file: &[u8],
                 password: &[u8], device: Option<&[u8; 32]>) -> Result<Merge, String>;
    pub fn save(&mut self) -> Result<(), String>;        // bumps generation, atomic write, state
    pub fn save_state(&self) -> Result<(), String>;
    pub fn change_password(&mut self, new: &[u8]) -> Result<(), String>;
    pub fn file_bytes(&self) -> Result<Vec<u8>, String>; // current vault file, ciphertext
    pub fn decrypt_revision(&self, file: &[u8]) -> Result<Vault, String>; // same vault_id checked
    pub fn sync_dir(&self) -> Result<PathBuf, String>;   // 0700 dir for temp ciphertext
}

// term.rs
pub fn set_idle_limit(secs: u64);
pub fn read_event() -> io::Result<Event>;    // Err(kind TimedOut) when idle too long
pub fn is_idle(e: &io::Error) -> bool;
pub fn read_password(out: &mut impl Write, prompt: &str) -> io::Result<Option<Zeroizing<String>>>; // None = cancelled
pub fn clean(s: &str) -> String;             // control chars replaced, safe to print
pub fn boottime() -> u64;

// editor.rs
pub fn edit(title: &str, text: &str, out: &mut impl Write, save: &mut SaveFn) -> io::Result<()>;

// sync.rs
pub struct Report { pub stale: usize, pub rolled_back: bool, pub downloaded: usize, pub uploaded: bool, pub conflicts: Vec<String>, pub removed: usize }
pub fn open_remote(spec: &str, tmp: &Path) -> Result<Box<dyn Remote>, String>;
pub fn sync(s: &mut Session, remote: &dyn Remote) -> Result<Report, String>;
pub fn download_only(s: &Session, remote: &dyn Remote) -> Result<RotationPreview, String>; // in-memory preview
pub fn fetch_newest(remote: &dyn Remote) -> Result<(String, Vec<u8>), String>;   // for `sejf clone`

// clip.rs
pub fn copy(secret: &[u8]) -> Result<(), String>;   // schedules a clear in 30 s
pub fn start_timer() -> std::io::Result<()>;         // independent clipboard expiration
pub fn clear_now() -> bool;                                 // on exit
```

## 9. Planned, not in version 1

- More key slots: FIDO2 hmac-secret, TPM.
- Fingerprint as a soft lock (see `SECURITY.md`).
- Landlock and seccomp. They need the sftp helper to be started from a
  separate broker process first.
- Tombstone cleanup.
- Android app on the shared core.
