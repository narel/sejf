# sejf security

Read this before you trust the program with real secrets. It says what sejf
protects against, what it cannot protect against, and why it is built the
way it is. The mechanisms are described in `DESIGN.md`.

sejf is new code and has had no outside audit. Keep a second copy of your
secrets until it has earned your trust.

## What an attacker can and cannot do

| Attacker | Vault locked | Vault unlocked |
|---|---|---|
| Has the vault file from the sync server or a backup | Must guess the password; each guess costs one Argon2id run (256 MiB, 3 passes). With `devkey on` guessing is impossible without the 256-bit device secret. Sees the padded size and the KDF settings, and on the server also device ids and generation numbers. Copies made before `devkey on` still need only the old password. | Same. |
| Has the disk of a device (vault file and `.key` file) | Must guess the password. The device secret does not help here. | Same. |
| Changes the vault file or a synced revision | Any edit is detected; the file is refused. An older complete copy is not an edit: it gives only a warning, and only while the `.state` file of this device still remembers a newer one. | Same. |
| Sync server | Can delete files, hold back new ones, send old ones, or add junk files. Cannot read or change content. | Same. An old revision merges with no effect on a device that has seen newer data. A junk file stops `sync` with an error; `sync ignore <name>` skips it. |
| Other process of the same user, started normally | Can copy the file and guess the password. If it already has our terminal open before sejf starts (for example the terminal program itself, or tmux), it can read what is typed, also the password. | Cannot ptrace us, read `/proc/<pid>/mem`, or get a core dump. Tested: `cat /proc/<pid>/mem`, `/proc/<pid>/environ` and `gdb -p` all fail with "permission denied". Cannot open our terminal to read keys (`TIOCEXCL`). Can kill us or our helpers; that only locks the vault. Can remove a state file or replay an older matching vault and state. The authenticated sidecar binds sync settings to the vault. |
| Other process of the same user that can change our environment | Can replace the binary, the shell alias, or `PATH`, and then read the password when you type it. | Same. No program can defend against a replaced copy of itself. |
| Any X11 client (X11 has no isolation) | Can log the keys you type, so it can get the password. | Can also read the screen and the clipboard. Wayland is better here. |
| root, or a kernel exploit | Can install a key logger or replace the binary. | Can read our memory. `memfd_secret` and a short unlock time only raise the cost. |
| Someone with the unlocked laptop | - | Has everything until the idle lock (5 minutes by default). |

The honest summary: sejf is strong against a stolen file and a hostile
server, and against other programs of your user that try to read the running
process. It cannot protect an unlocked vault from root, and it cannot protect
anything on a machine where the attacker controls what you run or sees what
you type.

## Limits you should know

- **Turn on the device secret before you sync to a server you do not own:**
  `devkey on`. Without it, the password is the only barrier for the server
  copy. Write the secret down and keep it apart from the vault backup; without
  it and without a device that has it, the vault cannot be opened. There is
  no recovery for a lost password or a lost secret.
- **The device secret protects only what is uploaded after `devkey on`.**
  Older revisions on the server still open with the old password alone, and
  sejf never deletes the newest 10 files there. Delete them yourself after
  every device has synced.
- **A conflict can drop the losing text.** It goes into the entry's history,
  which keeps 10 versions sorted by time. If it is older than 10 others, it is
  dropped. The conflict is still listed.
- **`passwd` changes this device's file only** and keeps the data key. It is
  for a routine change. **After a leak use `rekey`**: new data key, new
  password, and the other devices must enter the new password to follow.
  Everything written before the re-key stays readable for whoever has an old
  copy and the old password, so also change the passwords stored inside.
- **A device that never asked for the new password has not followed a
  re-key.** A server that holds the old key can hide the re-keyed revisions
  from a device; that device then keeps working under the old key. After a
  re-key, run `sync` on every device and check that each one asked for the
  new password. Two devices that re-key at the same time split the vault;
  re-key on one device only.
- **Screen lock and suspend.** The system bus and a locker that signals logind
  are required. Startup reports when only the idle lock is available. The watcher monitors suspend and the login session that logind identifies by process ID.
  If logind cannot map the process, startup reports that the watcher covers all sessions owned by the user.
  A locked session in that group prevents startup, and a lock in any of them, including a later login, closes the vault. SIGTSTP and SIGCONT request a lock. A stopped process resumes its checks upon continuation.
- **Fingerprint unlock is not offered.** A sensor answers yes or no; it
  cannot produce a key. So the key would have to stay in memory or be stored
  where the fingerprint check is not enforced (the mistake behind Bitwarden's
  CVE-2023-27706). A soft lock that keeps the process alive and asks polkit
  is possible, but it is a convenience gate with no cryptographic value;
  it is on the list, off by default.
- **Rotation after a leak or a stolen device.** A holder of the old key can author a revision that looks authentic. Rotate offline. For routine rotation, the optional download shows which paths and histories would change and requires confirmation before saving them under the new key.
- **Legacy recovery copies.** A `.legacy-*` file contains the original encrypted vault. Password changes and key rotation leave it under its original credentials. Verify the recovered entries and history, then delete the extra copy if it is no longer needed. Backups and snapshots may still contain it.
- **Old revisions stay on the sync server** until they are pruned, and
  backups of the server keep them forever.
- **A new device cannot detect a rollback** by the server. `info` shows the
  generation, the last writer and the time; check them after `clone`.
- **Clipboard.** `clip` hands one secret to `xclip` or `wl-copy`. Every
  program on the desktop can read it, and a clipboard manager may keep it.
  A foreground helper serves the selection for 30 seconds. It exits when sejf
  exits. During ordinary expiry or shutdown, sejf offers an empty selection while its owner is alive and waits for ownership transfer. A clipboard manager can retain earlier copies. A forced exit can only terminate the helper.
- **Export.** `cp x host:y` writes plaintext to the disk. Deleting that file
  later does not erase the blocks.
- **Terminal.** sejf uses the alternate screen and clears it on exit, but the
  terminal program holds what is on screen in its own memory. tmux and screen
  can keep their own scrollback.
- **Swap.** Before password entry, sejf attempts whole-process memory locking
  with unlimited memlock. Otherwise startup requires disabled swap or zram with
  no backing device. Keep that configuration throughout the session.
- **Hibernation.** The secretmem backend inhibits hibernation. On kernels
  using the ordinary locked-page fallback, disable hibernation or protect the
  hibernation image separately. Suspend depends on logind and its delay budget.
- **Empty vault copy with its `.state` file on two machines** makes both use
  the same device id. Use `clone` for a second device instead of copying.
- **Dependencies.** The crypto comes from the RustCrypto crates
  (`chacha20poly1305`, `argon2`, `blake2`). An earlier version of
  `chacha20poly1305` had an outside audit; `argon2` has not, as far as we know.
  Their `zeroize` features must stay on, and so must the one of `poly1305`,
  which `chacha20poly1305` does not turn on: without them the ciphers and
  hashes do not wipe key copies on drop. A unit test and a vault fixture
  written by 0.2.1 check that existing files still open. `Cargo.lock` is committed; run
  `cargo audit` before a release.

## Lessons from other password managers

Each rule below comes from a real incident, published research or our own
testing. Some of the reports are disputed by the vendor, for example the two
KeePassXC memory ones. The main sources are in the research notes at the end.

| Incident | What went wrong | Rule in sejf |
|---|---|---|
| FUSE-style tools, `pass edit` | Plaintext reachable by every process of the user; editor swap and undo files | No mount, no temp files, no `$EDITOR`, no `$PAGER`. Built-in editor with buffers in our own memory. |
| KeePass CVE-2023-32784, ISE 2019 study | Password and entries left in memory by GUI text boxes, also when locked | Lock means: wipe the key page and exit the process. The allocator zeroes every freed block. Entry text is sealed in RAM. |
| KeePassXC CVE-2024-33900/33901 | Same-user process dumps memory | `PR_SET_DUMPABLE=0` before any secret is read; refuse to run under a tracer or with `LD_PRELOAD`. |
| KeePass CVE-2023-24055, KeePassXC CVE-2023-35866 | Config file could export the vault; password change without asking | No config file that can run or export anything. `passwd` asks for the current password. |
| LastPass 2022 | URLs and metadata not encrypted; weak old KDF settings; stolen backups | Names, paths and structure are inside the encrypted payload. KDF limits are enforced on every open. Earlier writers’ entries undergo bounded compatibility checks after authentication. |
| ETH Zurich 2026 (Bitwarden, LastPass, Dashlane, 1Password) | A hostile server could swap or downgrade items because fields were not bound together | One AEAD over the whole tree with the header as associated data. KDF parameters are never taken from the server without the limit check. Revision file names are checked against the content. |
| pass CVE-2020-28086, scp CVE-2019-6111 | Client trusted file names from the server | Remote names must match one exact pattern. Local paths are never built from them. |
| git CVE-2017-1000117 | A host name starting with `-` became an ssh option | Helpers get an argument list, never a shell. Host and directory have a strict character set and cannot start with `-`. |
| Terminal escape injection | Untrusted text printed raw could write the clipboard or fake a prompt | Every string from the vault, the host or a helper goes through `term::clean` before it is printed. Bad characters cannot be saved in a path. |
| KeePassXC merge, Android KeePass apps | Sync conflicts lost edits without a word | Version vectors per entry. A conflict puts the losing text in the history and is always listed. Same-path entries are renamed, not dropped. |
| borg, AES-GCM tools | Nonce or counter reuse after a rollback | Random 192-bit nonce for every write. |
| Passwordstate 2021, malicious crates 2025 | Poisoned update or dependency | No self-update. Few dependencies, pinned in `Cargo.lock`. |
| 1Password/Okta 2023 | Secret in a support file | No logs, no debug output. Panics immediately terminate the process. |
| Bitwarden CVE-2023-27706 (Windows Hello) | Biometric key stored where any process of the user could ask for it | No stored unlock key. Lock means the key is gone. |
| Bitwarden key rotation data loss, ETH 2026 key-injection attacks | Rotation trusted server data; stale devices corrupted the vault | A re-keyed revision is accepted only with a secret an attacker cannot have (new password or device secret) and only if it continues our key. Files under an old key are ignored, not merged. |
| KeePass key files | Format guessed from content; a changed file locked users out | One strict text format with a checksum; staged write, recovered after a crash. |
| crossterm on a closed terminal (found in our own testing) | The input loop spun for ever, so no lock check ran | A watchdog thread locks when the main loop does not; a closed terminal is itself a reason to lock. |
| Any terminal program | Another process of the user can open the same tty and read keystrokes | Exclusive terminal mode; passwords read without the event parser. |
| System bus parser | Malformed input reaches a native parser | Only the Linux watcher parses D-Bus. The process holding the vault keys receives one-byte events over a private socket. |
| Clipboard history | Secret stays in clipboard managers | Clipboard is opt-in per secret, an empty replacement is requested at expiry and on orderly exit while its helper is alive. Clipboard history remains outside sejf’s control. |

## Reporting a problem

Report it in private first: on the GitHub page of the project, open the
**Security** tab and choose **Report a vulnerability**. Do not open a public
issue for it. Do not put secrets or vault files in a report; the format never
needs them to reproduce a problem.

## Research notes

- memfd_secret: https://man7.org/linux/man-pages/man2/memfd_secret.2.html
- PR_SET_DUMPABLE and ptrace access checks: https://man7.org/linux/man-pages/man2/ptrace.2.html
- FUSE access model: https://docs.kernel.org/filesystems/fuse/fuse.html
- KeePassXC process hardening: https://github.com/keepassxreboot/keepassxc/blob/develop/src/core/Bootstrap.cpp
- Bitwarden memory hardening: https://contributing.bitwarden.com/architecture/deep-dives/memory-hardening
- OpenSSH 8.1 in-memory key shielding: https://www.openssh.com/txt/release-8.1
- age format: https://github.com/C2SP/C2SP/blob/main/age.md
- KDBX4: https://keepass.info/help/kb/kdbx_4.html
- Argon2 parameters: https://www.rfc-editor.org/rfc/rfc9106.html
- ETH Zurich malicious-server paper: https://eprint.iacr.org/2026/058
- LastPass breach analysis: https://palant.info/2022/12/26/whats-in-a-pr-statement-lastpass-breach-explained/
- KeePass CVE-2023-32784: https://github.com/vdohney/keepass-password-dumper
- ISE 2019 memory study: https://ise.io/casestudies/password-manager-hacking/
- pass CVE-2020-28086: https://security-tracker.debian.org/tracker/CVE-2020-28086
- KeePass sync conflicts on Android: https://www.ctrl.blog/entry/keepass-file-conflicts-android/
- borg security notes: https://borgbackup.readthedocs.io/en/stable/internals/security.html
- 1Password security design: https://agilebits.github.io/security-design/1Password_Security_Design.pdf
