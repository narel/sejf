# sejf

A password manager for the terminal that works like a filesystem. Your
secrets are files in directories: you `cd`, `ls`, `grep` and edit them in a
small built-in vi-like editor. On disk, the whole vault is one encrypted file.

```
sejf:/> tree
/
├── bank/
│   └── pin
└── mail/
    └── gmail

2 directories, 2 files
sejf:/> cat mail/gmail
user: bob@example.com
pass: correct horse battery staple
url: https://mail.example.com

Recovery codes are in the drawer.
sejf:/> clip mail/gmail pass
copied for 30 s. Clipboard managers may keep a copy
```

**The name:** *sejf* is the Polish word for a safe, the steel box you keep
valuables in. It sounds almost the same as the English word "safe".

> **Status:** sejf is new and has had no outside security audit. Keep a second
> copy of your secrets until it has earned your trust.

## Features

- **Familiar.** Shell commands you know, Tab completion and vi keys.
- **Any file.** Passwords, notes, SSH keys, certificates: text or binary, up
  to 8 MiB each.
- **History.** sejf keeps the last 10 older versions of each entry.
- **Sync without a cloud account.** Use your own server over SFTP, or a USB
  disk. The server stores only encrypted files.
- **Conflicts are reported.** If two devices change the same entry, one version
  becomes current, the other goes to the entry's history, and sejf lists the
  conflict.
- **Locks itself** after 5 idle minutes. It also locks on screen lock and
  suspend, if your desktop reports them to systemd-logind.

## Install

sejf runs on Linux. First install the current stable Rust with
[rustup](https://rustup.rs). Then, on Debian or Ubuntu:

```sh
sudo apt install git build-essential pkg-config libdbus-1-dev
git clone https://github.com/narel/sejf.git
cd sejf
cargo install --locked --path .
```

Optional packages: `openssh-client` for sync to a server, and `xclip` (X11) or
`wl-clipboard` (Wayland) for `clip`.

**Check your swap first.** Many systems, such as a default Ubuntu, swap to
disk. There sejf does not start until you change one setting, because secrets
could end up in the swap. Run `swapon --show`: if it lists anything other than
zram, follow [Disk swap](docs/MANUAL.md#disk-swap).

## Quick start

Create a vault and choose a long passphrase (at least 15 characters).
**Nobody can recover a forgotten password.**

```sh
sejf init
```

This also opens the vault. Make your first entry with `edit mail/gmail`: press
`i`, type the text, press `Esc`, then type `:wq` and Enter to save and close.

```
user: bob@example.com
pass: correct horse battery staple
```

Now try these:

```
ls                              list a directory; tree shows everything
cat mail/gmail                  print an entry
grep -i bob                     search inside all entries
clip mail/gmail pass            copy the value of "pass:" for 30 seconds
cp host:~/notes.txt /notes      import a file from the disk
help                            list all commands
exit                            lock and leave (or Ctrl-D)
```

Next time, run `sejf` to open the vault.

To use the vault on more devices, first connect to your server once with
`sftp me@myserver` to accept its host key. Then, in sejf:

```
sejf:/> devkey on                     recommended first: see Security
sejf:/> sync init me@myserver:sejf    choose where to sync
sejf:/> sync                          upload
```

`devkey on` asks for your password and then for a new, different one, and prints
a secret to write down. On the other device, run
`sejf clone me@myserver:sejf` and enter the new password and the secret. The
[manual](docs/MANUAL.md) covers everything else.

## Security

- The whole vault, including names and directories, is encrypted with
  XChaCha20-Poly1305 under a random key. Your password protects that key
  through Argon2id, which makes each guess cost 256 MiB of memory.
- There is no mount, no plaintext temporary file and no external editor.
  Decrypted entries stay in one process, apart from what you show on the
  screen, copy or export.
- While sejf runs, the kernel stops other normal programs of your user from
  reading its memory or attaching a debugger.
- With `devkey on`, opening the vault also needs a random secret that never
  goes to the server. A copy that is uploaded after that cannot be opened by
  guessing your password.
- The cryptography comes from the [RustCrypto](https://github.com/RustCrypto)
  libraries. sejf does not invent its own algorithms.

sejf cannot protect you on a computer that an attacker already controls, for
example one with a keylogger or a hostile root user. Read the
[threat model](docs/SECURITY.md) before you trust it with real secrets. It
also says how to report a security problem.

## Documentation

- [Manual](docs/MANUAL.md): all features, sync, backup and recovery.
- [Security](docs/SECURITY.md): threat model and known limits.
- [Design](docs/DESIGN.md): file format, keys and sync protocol.
- [To do](docs/TODO.md): ideas and open points.

## License

sejf is free software under the [GNU General Public License v3.0](LICENSE)
(GPL-3.0-only). It comes with no warranty.
