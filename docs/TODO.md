# To do

Ideas that are not built yet. `DESIGN.md` section 9 has the short list; this
file keeps the reasoning, so it is not lost.

## Fingerprint after a screen lock (soft lock)

Wanted: the screen is locked many times a day, and typing the vault password
after each screensaver is too much. After a screen lock, a fingerprint should
be enough. After suspend, the password is always needed.

Why it is not a normal unlock method: a fingerprint reader answers yes or
no. It cannot produce a key. So the key must either stay in memory, or be
stored somewhere the fingerprint check is not enforced. The second is the
mistake behind Bitwarden's CVE-2023-27706 and must never be done.

Design that is defensible:

- Opt-in (`--fingerprint`), off by default.
- On a screen lock (logind `Lock` or `LockedHint`) the process does not
  exit. It clears the screen, blocks all input, and keeps the keys in the
  `memfd_secret` page. This is the "soft lock".
- Resume: Enter, then `/usr/bin/pkcheck --action-id org.sejf.unlock
  --process <pid>,<start-time>,<uid> --allow-user-interaction`, run with an
  empty environment. The action uses `auth_self` (never `auth_self_keep`),
  so polkit asks through the user's PAM stack every time.
- Three failures, Esc, or any polkit error: full lock (wipe keys, exit).
- Suspend, a closed terminal, a signal, a dead lock watcher: always a full
  lock, also from the soft lock.
- Hard time limit in the soft lock (for example 8 hours), then a full lock.
- The watchdog must know the soft-lock state: a screen lock that the main
  thread does not handle in time is still a forced exit.
- A vault that is soft-locked while the editor has unsaved text keeps that
  text; the editor redraws after resume.

What it does and does not give:

- It is a convenience gate. It has no cryptographic value: in the soft lock
  the keys are in RAM exactly as when unlocked (root, cold boot).
- polkit accepts what the PAM stack accepts. That is the fingerprint, but
  also the login password, not the vault password.
- A fake polkit agent cannot approve a request, but it can show a prompt
  that asks for the login password.
- fprintd has no secure attention step (CVE-2024-37408): a touch can approve
  a prompt the user did not expect. Only our own Enter key starts a check.
- Fingerprint sensors have been bypassed with physical access ("A Touch of
  Pwn", 2023). Someone with the laptop and time is not stopped by this gate.
- Someone at an unlocked session can enrol another finger.

Needs before it can be built and tested:

- A polkit action file installed by root:
  `/usr/share/polkit-1/actions/org.sejf.unlock.policy` with
  `allow_active = auth_self`, `allow_inactive = no`, `allow_any = no`.
- A test on the real machine with the real reader. Check that the sandboxed
  `polkit-agent-helper` can reach `pam_fprintd`.

## Other open items

- Outside security audit.
- Keep the losing text of a sync conflict also when the history is full. The
  merge must still give the same result on every device, in any order.
- `clone`: the highest generation can belong to a revision from before a
  re-key. Find a safe way to pick the current one.
- Landlock and seccomp (needs a broker process for the sftp helper).
- FIDO2 and TPM key slots.
- Tombstone cleanup.
- Android app on the shared core.

## Open points

- Lock watcher: most GNOME and KDE terminals run under the user manager,
  so logind cannot map the process and the watcher covers all sessions.
  Every start then shows a line about it, and users learn to skip the
  startup lines. Consider showing nothing for this mode.
- Lock watcher: check whether a session that ended while locked (state
  `closing`) keeps `LockedHint`. If it does, sejf cannot start. Skip such
  sessions, and name the locked session in the startup message.
- Lock watcher: call `GetSessionByPID(0)`, so logind uses the caller's
  bus identity. Our own PID is wrong inside another PID namespace.
- Test conflict names against the plain smallest-free-number search on
  random vaults. All devices must pick the same names.
- Start the "generation is exhausted" sync error with the remote file
  name, so `sync ignore` can skip it.
- Before a release, test on real systems: clipboard expiry and lock on
  GNOME Wayland and X11 (also behind the lock screen), the memlock steps
  after a fresh login on Ubuntu, Debian and Fedora, NFS and sshfs remotes,
  real suspend.

## Up history keeps failed commands

Up and Down recall every `cd`, `ls`, `pwd`, `tree`, `help` and `info` line,
also when the command failed. A mistaken paste such as `cd <password>` stays
recallable until `clear` or exit. Alt+. already remembers only commands that
succeeded. Applying the same rule to Up history closes the gap, but a typo
like `cd mial` could then not be recalled and fixed, as it can in bash.
Decided to keep it for now.
