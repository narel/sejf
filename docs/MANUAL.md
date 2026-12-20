# sejf manual

The [README](../README.md) shows how to install sejf and make a first vault.
This file explains the rest. Inside sejf, `help` lists every command.

- [Opening a vault](#opening-a-vault)
- [Commands](#commands)
- [Entries](#entries)
- [Editor](#editor)
- [Files on the real disk](#files-on-the-real-disk)
- [Sync](#sync)
- [Device secret](#device-secret)
- [Changing the password and the key](#changing-the-password-and-the-key)
- [Backup and undo](#backup-and-undo)
- [Disk swap](#disk-swap)
- [Development](#development)

## Opening a vault

```
sejf [VAULT]                 open a vault
sejf init [VAULT]            create a vault
sejf clone REMOTE [VAULT]    download a vault from a sync directory
```

The vault is `~/.local/share/sejf/vault.sejf` unless you give a path
(`$XDG_DATA_HOME` is respected).

Use a generated passphrase. A new password needs at least 15 characters and
can have up to 1,024 bytes. There is no way to recover a forgotten password.

sejf locks after 300 idle seconds. `--idle SECONDS` changes this; the minimum
is 10. It also locks on suspend and on screen lock, if your screen locker
reports to systemd-logind. If sejf cannot watch logind, it says at the start
that only the idle lock works. Locking wipes the keys and ends the program.

## Commands

```
sejf:/> edit mail/gmail          create or edit an entry
sejf:/> ls -l mail
sejf:/> tree
sejf:/> cat mail/gmail
sejf:/> grep -i bank             search in all entries below this directory
sejf:/> find gmail               search in paths
sejf:/> clip mail/gmail pass     copy the value of "pass:" for 30 s
sejf:/> mv mail/gmail mail/google
sejf:/> cp -r mail archive
sejf:/> history mail/google      list older versions; add a number to print one
sejf:/> info                     vault and security status
sejf:/> exit                     or Ctrl-D: wipe the keys and quit
```

An empty directory made with `mkdir` lasts only until you leave sejf.

Tab completes commands and paths. Up and Down recall the last 64 `cd`, `ls`,
`pwd`, `tree`, `help` and `info` lines, also failed ones. They are kept in
memory only. If you paste a secret into such a line by mistake, run `clear`.

Alt+. inserts the last argument of the previous command, for example
`mkdir mail/new`, then `cd ` and Alt+.. It works only after a command that
succeeded and that takes nothing but paths (`cd`, `ls`, `tree`, `mkdir`, `rm`,
`mv`, `cp`, `cat`, `edit`). It skips `grep` and `find`, because their search
text can be part of a secret.

## Entries

An entry is a text file. Put one `key: value` on each line at the top, so
that `clip file key` can copy one value:

```
user: bob@example.com
pass: correct horse battery staple
url: https://mail.example.com

Notes, commands, config. Not searched by clip.
```

- The first empty line ends the keys. A `pass:` line in the notes below it is
  never copied by mistake.
- One space after the colon separates the key from the value. More spaces
  belong to the value.
- If the same key is there twice, `clip` refuses to choose.
- `clip file` without a key copies the first line.

sejf tries to empty the clipboard after 30 seconds and on exit, and warns you
if that fails. A clipboard manager can still keep a copy. `clip` needs `xclip`
or `wl-copy` in `/usr/bin`.

## Editor

| Keys | Action |
|---|---|
| `i` `a` `o` `O` | insert text |
| `Esc` | back to normal mode |
| `h` `j` `k` `l`, arrows, `w` `b` `0` `$` `gg` `G` | move |
| `x` `dd` `yy` `p` `P` `u` | delete, copy, paste, undo |
| `/text`, then `n` `N` | search |
| `:w` `:q` `:wq` `:q!` | save, quit |

You can also paste from the terminal. Nothing is written to disk except the
encrypted vault on `:w`.

**Save before you walk away.** The idle lock, a screen lock and suspend close
sejf at once, and text that you did not save with `:w` is lost.

## Files on the real disk

A path that starts with `host:` is on the real filesystem:

```
cp host:~/notes/wifi.txt /home/wifi     import
cp -r host:~/old-passwords /old         import a directory
cp /mail/gmail host:/tmp/gmail.txt      export: plaintext leaves the vault
mv host:~/secret.txt /bank/pin          import, then delete the host file
```

- Import takes any file up to 8 MiB, also binary ones. It refuses a symlink, and
  skips symlinks inside an imported directory. `cat`, `edit`, `grep` and `clip` work on text files only. A binary
  file comes back byte for byte with `cp x host:y`.
- The whole vault file, with the history, can be 64 MiB, and every save
  rewrites it. It is not a place for big files.
- Export never overwrites a file, and creates files with mode 0600.
- A relative `host:` path starts in the directory you started sejf in.
- `mv` to `host:` and an export of the whole vault ask for the word `yes`.
- Deleting a plaintext file does not erase it from the disk. This is also true
  for `mv host:...`.

## Sync

On the device that has the vault:

```
sejf:/> sync init me@myserver:sejf      or a full local path: /media/me/usb/sejf
sejf:/> sync
```

sejf runs `/usr/bin/sftp` without any questions, so the login must already work
on its own. Before the first sync to a server, run `sftp me@myserver` once by
hand, check the host key and accept it. If your SSH key has a passphrase, load
it into the SSH agent.

On each other device, download it once:

```
sejf clone me@myserver:sejf
```

After that, run `sync` on every device when you want to exchange changes.

- The remote is a directory, not a vault file. It holds encrypted revisions. A
  relative directory is in your home directory on the server.
- `sync` downloads what other devices wrote, merges it and uploads the result.
  If two devices changed the same entry, one version wins, the other goes to
  the entry's `history`, and sejf lists the conflict. The history holds 10
  versions sorted by time, so a losing version that is older than 10 others is
  dropped. Sync often if you edit the same entries on several devices.
- If `sync` stops with an error, changes that it already merged are kept. The
  next `sync` goes on from there.
- `clone` never replaces a local vault. It downloads the revision with the
  highest number, and that one opens with the password of the device that wrote
  it. Run `sync` right after `clone` to get the changes of all other devices.
- `sync status` shows the sync state. `sync ignore NAME` skips a remote file
  that cannot be read.

## Device secret

Turn this on before you sync to a server that you do not fully control:

```
sejf:/> devkey on        new data key + a secret that stays on your devices
sejf:/> devkey show      print it again (asks for the password)
```

`devkey on` and `devkey off` re-key the vault, so they also ask for the current
password and for a new, different one. If you already sync, run `sync` on every
device afterwards.

A copy that is uploaded with the device secret cannot be opened by guessing the
password, however weak the password is.

**Revisions uploaded before `devkey on` are not protected by it.** They still
open with the old password alone, and the newest 10 files stay on the server.
If you synced before, first run `sync` on every device, then delete the older
files on the server yourself. If someone may already have a copy, also change
the passwords stored in the vault.

**Write the secret down.** A new device asks for it on `clone`. Without it, and
without a device that has it, the vault cannot be opened.

The secret is in `vault.sejf.key`, next to the vault. Do not store that file
together with a backup of the vault.

## Changing the password and the key

| Situation | Use |
|---|---|
| Routine password change | `passwd` on each device |
| The password leaked, or a device was stolen | `rekey` on one device |

`passwd` changes only the vault file on this device. The data key stays the
same. `sync` does not upload a vault just because its password changed, so until
the next change `clone` can still ask for the old password.

`rekey` makes a new data key and asks for a new password. Then run `sync` on
every device and enter the new password there. Do it on one device only: two
devices that re-key at the same time split the vault. After a leak, also
change the passwords that are stored in the vault.

If the device secret is on, `rekey` replaces it too. Write the new one down:
the other devices need both the new password and the new secret. A device can
follow only if it missed at most 16 re-keys.

Until every device has followed, `clone` can still get a revision with the old
key and ask for the old password. Run `sync` on all devices first.

Before `rekey` and `devkey on` or `off`, sejf offers to show changes that are
only on the server:

- For a routine change, check the listed paths, then confirm.
- After a leak or a stolen device, press Enter to skip this step. Someone with
  the old key could have written those changes. Edits that exist only in an
  old remote revision then stay there. To get them back, copy that revision to
  a private directory, open the copy with the old password and, if you use one,
  the old device secret, and move the entries by hand. Do not set up sync for
  that copy.

Other devices keep their own edits until they accept the new key and sync. If
a device asks you to verify the key, compare the key fingerprint with the one
that `info` shows on the device where you ran `rekey`.

## Backup and undo

The vault file is also the backup: copy `vault.sejf` anywhere. Do not copy the
`.state` file to another device; use `clone` for that.

`vault.sejf.bak` is the vault as it was before the last save. It is a safety
net for the last step only: the next command that changes something replaces
it, and a sync can save more than once. After `passwd`, `rekey` and `devkey` it
holds the new version, so that the old password does not open it.

To undo the last change, quit sejf at once. Keep the current file and put the
backup in its place:

```sh
cd "${XDG_DATA_HOME:-$HOME/.local/share}/sejf" &&
cp --backup=numbered vault.sejf vault.sejf.keep &&
cp vault.sejf.bak vault.sejf
```

sejf then warns that the file is older than what this device has seen. That is
expected here. Delete `vault.sejf.keep` when you no longer need it. If you
already synced the change, the next `sync` brings it back from the server.

`rm` deletes an entry together with its history. `rm -r`, and `rm` with
several files, ask first.

## Disk swap

Passwords and keys must not end up in swap on a disk. At the start, sejf either
locks its memory or checks that swap is off or is zram (compressed swap in RAM)
without a backing disk. If neither is possible, it does not start, and lists
the swap and the memory limits. Encrypted disk swap needs locked memory too.
`swapon --show` lists your swap.

### Option 1: allow sejf to lock memory

sejf needs an unlimited hard limit for locked memory and raises the soft limit
itself. The setting is for your user, so it also applies to your other programs.

```sh
printf '%s - memlock unlimited\n' "$(id -un)" | sudo tee "/etc/security/limits.d/90-sejf-$(id -u).conf"
```

Many desktop terminals are started by systemd and need this too. Run
`sudo systemctl edit "user@$(id -u).service"` and add:

```ini
[Service]
LimitMEMLOCK=infinity
```

Then add this to `~/.config/systemd/user.conf`, which sets the default for the
programs that your user manager starts. Create the file if it does not exist:

```ini
[Manager]
DefaultLimitMEMLOCK=infinity
```

Log out of all sessions and log in again, or reboot. In the terminal where you
run sejf, `ulimit -l` should print `unlimited`. See also
[PAM limits](https://manpages.debian.org/bookworm/libpam-modules/limits.conf.5.en.html)
and [systemd resource limits](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec).

### Option 2: no swap on disk

Check that you have enough free RAM, then turn off each disk swap with
`sudo swapoff <device-or-file>`. Disable its `/etc/fstab` entry or swap unit
too, or it comes back after a reboot. zram without a backing disk is fine.

## Development

```sh
cargo test
```

Tests run one at a time (set in `.cargo/config.toml`), because there is one
data key per process. Unlock your screen first: the CLI test needs an unlocked
session.

Run `scripts/check-release.sh` before a release. It needs `cargo-audit`,
`rustfmt`, Clippy and Python 3. It checks known vulnerabilities, formatting,
lints, unit tests and the release binary in a pseudoterminal.
