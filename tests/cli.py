"""Release-binary smoke test on a Linux pseudoterminal. Uses disposable vaults."""
import binascii
import errno
import fcntl
import os
from pathlib import Path
import pty
import select
import signal
import struct
import subprocess
import sys
import tempfile
import termios
import time

BINARY = Path(sys.argv[1] if len(sys.argv) > 1 else "target/release/sejf").resolve()
OLD = "disposable local passphrase"
NEW = "disposable rotated passphrase"


class Terminal:
    def __init__(self, *args, failure=None):
        self.failure = failure
        self.pid, self.fd = pty.fork()
        if self.pid == 0:
            fcntl.ioctl(0, termios.TIOCSWINSZ, struct.pack("HHHH", 50, 140, 0, 0))
            os.execv(BINARY, [str(BINARY), *map(str, args)])
        self.buffer = b""

    def expect(self, text):
        mark = text.encode()
        deadline = time.monotonic() + 30
        while mark not in self.buffer:
            if time.monotonic() >= deadline:
                raise TimeoutError(f"waiting for {text!r}; terminal output: {self.buffer[-2048:]!r}")
            if select.select([self.fd], [], [], 0.1)[0]:
                try:
                    chunk = os.read(self.fd, 8192)
                except OSError as error:
                    if error.errno != errno.EIO:
                        raise
                    chunk = b""
                if not chunk:
                    raise AssertionError(f"sejf exited before {text!r}; terminal output: {self.buffer[-2048:]!r}")
                self.buffer += chunk
        consumed, self.buffer = self.buffer.split(mark, 1)
        return consumed

    def line(self, text):
        os.write(self.fd, text.encode() + b"\r")

    def __enter__(self):
        return self

    def __exit__(self, exc, *_):
        try:
            if exc is None:
                self.expect(self.failure or "sejf: locked")
        finally:
            # Reap the child even if it exits early or a final expectation times out.
            if exc is not None or sys.exc_info()[0] is not None:
                try:
                    os.kill(self.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
            _, status = os.waitpid(self.pid, 0)
            os.close(self.fd)
        if exc is None:
            assert (os.waitstatus_to_exitcode(status) == 0) == (self.failure is None)


def check_session():
    def loginctl(*args):
        try:
            result = subprocess.run(["loginctl", *args], capture_output=True, text=True, timeout=3)
        except (OSError, subprocess.TimeoutExpired):
            return ""
        return result.stdout.strip() if result.returncode == 0 else ""

    session = loginctl("show-session", "self", "-p", "Id", "--value")
    sessions = [session] if session else loginctl("show-user", str(os.getuid()), "-p", "Sessions", "--value").split()
    if any(loginctl("show-session", sid, "-p", "LockedHint", "--value") == "yes" for sid in sessions):
        sys.exit("The login session is locked. Unlock it before running the interactive sejf tests.")


def run(root):
    # Created by "cp host:... /legacy" with an unmodified 0.1 binary.
    fixture = Path(__file__).parent / "fixtures" / "legacy-nul-v1.bin"
    legacy, exported = root / "legacy-vault", root / "restored-bytes"
    legacy.write_bytes(fixture.read_bytes())
    with Terminal(legacy) as t:
        t.expect("Password:")
        t.line(OLD)
        t.expect("Recovered legacy entries")
        t.expect("sejf:/>")
        t.line(f"cp /legacy host:{exported}")
        t.expect("written to")
        t.line("exit")
    assert exported.read_bytes() == b"A\0B\0"
    preserved, = root.glob("legacy-vault.legacy-*")
    assert preserved.read_bytes() == fixture.read_bytes()
    # Written by 0.2.1 with argon2 0.5 and chacha20poly1305 0.10, with a device
    # secret. The same device ID shows that the .state file still decodes.
    for suffix in ["", ".key", ".state"]:
        copy = root / f"devkey-v0.2.1{suffix}"
        copy.write_bytes((fixture.parent / copy.name).read_bytes())
        copy.chmod(0o600)
    with Terminal(root / "devkey-v0.2.1") as t:
        t.expect("Password:")
        t.line(NEW)
        t.expect("sejf:/>")
        t.line("info")
        t.expect("this device: 4b4171c3")
        t.line("cat /entry")
        t.expect("written by sejf 0.2.1")
        t.line("exit")
    legacy_remote = root / "legacy-remote"
    legacy_remote.mkdir()
    # Writer and generation are authenticated fields in the 0.1 fixture.
    (legacy_remote / "000000000002-93f81fc0-00000000.sejf").write_bytes(fixture.read_bytes())
    with Terminal(legacy) as t:
        t.expect("Password:")
        t.line(OLD)
        t.expect("sejf:/>")
        t.line(f"sync init {legacy_remote}")
        t.expect("remote set")
        t.line("sync")
        t.expect("downloaded 1")
        assert b"conflict:" not in t.expect("sejf:/>")
        t.line("exit")
    with Terminal("clone", legacy_remote, root / "from-legacy") as t:
        t.expect("Password:")
        t.line(OLD)
        t.expect("Recovered legacy entries")
        t.expect("sejf:/>")
        t.line(f"cp /legacy host:{root / 'clone-bytes'}")
        t.expect("written to")
        t.line("cp /legacy /remote-only")
        t.expect("sejf:/>")
        t.line("sync")
        t.expect("uploaded a new revision")
        t.line("exit")
    original_vault = legacy.read_bytes()
    with Terminal(legacy) as t:
        t.expect("Password:")
        t.line(OLD)
        t.expect("sejf:/>")
        t.line("rekey")
        t.expect("Current password:")
        t.line(OLD)
        t.expect("After a leak or a stolen device")
        t.expect("rotate offline:")
        t.line("yes")
        t.expect("added /remote-only")
        t.expect("Type yes to continue:")
        t.line("")
        t.expect("Preview discarded")
        t.line("exit")
    assert legacy.read_bytes() == original_vault
    with Terminal(legacy) as t:
        t.expect("Password:")
        t.line(OLD)
        t.expect("sejf:/>")
        t.line("passwd")
        t.expect("Current password:")
        t.line(OLD)
        t.expect("New password:")
        t.line(NEW)
        t.expect("Repeat password:")
        t.line(NEW)
        t.expect("Original .legacy-* recovery copies still use their original credentials")
        t.line("exit")
    assert (root / "clone-bytes").read_bytes() == exported.read_bytes()
    link = root / "linked-home"
    link.symlink_to(root, target_is_directory=True)
    vault, remote = link / "vault", link / "remote"
    source = root / "sample"
    source.write_bytes(b"sample without a final newline")
    with Terminal("init", vault) as t:
        t.expect("New password:")
        t.line(OLD)
        t.expect("Repeat password:")
        t.line(OLD)
        t.expect("sejf:/>")
        t.line(f"sync init {remote}")
        t.expect("remote set")
        t.line(f"mv host:{source} /item")
        t.expect("deleted ")
        assert not source.exists()
        t.line("devkey on")
        t.expect("Current password:")
        assert not list(remote.iterdir())
        t.line(OLD)
        t.expect("rotate offline:")
        t.line("")
        t.expect("New password:")
        t.line(NEW)
        t.expect("Repeat password:")
        t.line(NEW)
        assert b".legacy-" not in t.expect("Press Enter to clear")
        assert not list(remote.iterdir())
        t.line("")
        t.expect("sejf:/>")
        t.line("sync")
        t.expect("uploaded a new revision")
        t.line("exit")
    with Terminal("init", vault, failure="already exists") as t:
        assert b"/proc/self/fd/" not in t.expect(str(vault.resolve()))
    state = Path(str(vault) + ".state")
    valid_state = state.read_bytes()
    state.write_bytes(b"damaged test state")
    with Terminal(vault, failure="Move the state file aside") as t:
        t.expect("Password:")
        t.line(NEW)
        assert b"/proc/self/fd/" not in t.expect(str(state.resolve()))
    state.write_bytes(valid_state)
    factor = Path(str(vault) + ".key").read_text().strip()
    clone = root / "clone"
    with Terminal("clone", remote, clone) as t:
        t.expect("Device secret:")
        t.line(factor)
        t.expect("Password:")
        t.line(NEW)
        t.expect("sejf:/>")
        t.line("cp /item /to-remove/one")
        t.expect("sejf:/>")
        t.line("cp /item /to-remove/two")
        t.expect("sejf:/>")
        t.line("rm -r /to-remove/one /to-remove /to-remove /to-remove/two")
        t.expect("Type yes")
        t.line("yes")
        t.expect("removed 2 files")
        t.line(f"cp /item host:{root}/child/..")
        t.expect("give the directory name explicitly")
        assert not (root / "item").exists()
        t.line(f"cp /item host:{source}")
        t.expect("written to")
        t.line("exit")
    with Terminal("clone", remote, clone, failure="never replaces one") as t:
        assert b"/proc/self/fd/" not in t.expect(f"local vault {clone.resolve()} already exists")
    empty_remote = root / "empty-remote"
    empty_remote.mkdir()
    with Terminal("clone", empty_remote, root / "from-empty", failure="run `sync init`"):
        pass
    assert not (root / "from-empty").exists()
    race = root / "concurrent"
    with Terminal("clone", remote, race, failure="clone destination or sidecar exists") as t:
        t.expect("Device secret:")
        with Terminal("init", race) as initializer:
            initializer.expect("New password:")
            initializer.line(OLD)
            initializer.expect("Repeat password:")
            initializer.line(OLD)
            initializer.expect("sejf:/>")
            initializer.line("exit")
        initial = race.read_bytes()
        t.line(factor)
        t.expect("Password:")
        t.line(NEW)
    assert race.read_bytes() == initial
    revision, = remote.glob("*.sejf")
    wrong = remote / ("999999999999" + revision.name[12:])
    wrong.write_bytes(revision.read_bytes())
    wrong_clone = root / "mislabeled"
    with Terminal("clone", remote, wrong_clone, failure="revision name differs") as t:
        t.expect("Device secret:")
        t.line("00" * 32 + f"{binascii.crc_hqx(bytes(32), 0xffff):04x}")
        t.expect("Password:")
        t.line(NEW)
        t.expect("Device secret:")
        t.line(factor)
        t.expect("Password:")
        t.line(NEW)
    assert not wrong_clone.exists()
    assert source.read_bytes() == b"sample without a final newline"
    with Terminal(clone) as t:
        t.expect("Password:")
        t.line(NEW)
        t.expect("sejf:/>")
        t.line("mkdir /made")
        # Esc followed by "." in one read is Alt+.
        t.line("cd \x1b.")
        t.line("pwd")
        t.expect("\r\n/made\r\n")
        # After a search, a failed command or clear, Alt+. inserts nothing:
        # a stale /made would turn `cd /` into `cd //made`.
        for reset in ["grep no-such-text", "cd /no-such-dir", "clear"]:
            t.line("ls /made")
            t.line(reset)
            t.line("cd /\x1b.")
            t.line("pwd")
            t.expect("\r\n/\r\n")
        t.line("exit")


if __name__ == "__main__":
    check_session()
    with tempfile.TemporaryDirectory(prefix="sejf-cli-") as directory:
        run(Path(directory))
    print("Release CLI create, import, rotate, sync, clone, export and reopen passed")
