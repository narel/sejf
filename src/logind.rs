//! The vault process only reads single-byte notifications from its private socket.
use std::io::{self, Read};
use std::os::fd::OwnedFd;
use std::os::unix::{net::UnixStream, process::CommandExt};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU8, Ordering};
use std::time::Duration;

pub(crate) const READY: u8 = b'R';
pub(crate) const READY_ALL: u8 = b'A';
pub(crate) const LOCKED: u8 = b'L';
pub(crate) const SLEEP: u8 = b'S';
pub(crate) const DISCONNECTED: u8 = b'X';
static REASON: AtomicU8 = AtomicU8::new(0);

fn event(socket: &mut UnixStream) -> io::Result<u8> {
    let mut byte = [0];
    socket.read_exact(&mut byte)?;
    Ok(byte[0])
}

fn reason(byte: u8) -> u8 {
    match byte {
        LOCKED | SLEEP => byte,
        _ => DISCONNECTED,
    }
}

fn monitor(mut cmd: Command, timeout: Duration) -> io::Result<(bool, std::thread::JoinHandle<()>)> {
    let (mut socket, peer) = UnixStream::pair()?;
    let parent = std::process::id() as libc::pid_t;
    cmd.env_clear().stdin(Stdio::from(OwnedFd::from(peer))).stdout(Stdio::null()).stderr(Stdio::null());
    unsafe {
        cmd.pre_exec(move || {
            if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) < 0 {
                return Err(io::Error::last_os_error());
            }
            if libc::getppid() != parent {
                libc::_exit(1);
            }
            Ok(())
        });
    }
    let mut child = cmd.spawn()?;
    drop(cmd); // Release the parent’s copy of the peer so an early exit delivers EOF.
    let handshake = socket.set_read_timeout(Some(timeout)).and_then(|_| event(&mut socket));
    let all = match handshake {
        Ok(READY) => false,
        Ok(READY_ALL) => true,
        Ok(byte) => {
            REASON.store(reason(byte), Ordering::SeqCst);
            false
        }
        Err(e) => {
            let _ = child.kill();
            let _ = child.wait();
            return Err(e);
        }
    };
    socket.set_read_timeout(None)?;
    let watcher = std::thread::Builder::new().name("logind events".into()).spawn(move || {
        if REASON.load(Ordering::SeqCst) == 0 {
            REASON.store(reason(event(&mut socket).unwrap_or(DISCONNECTED)), Ordering::SeqCst);
        }
        // Keep the socket and inhibitor until process exit.
        let _ = child.wait();
    })?;
    Ok((all, watcher))
}

pub fn start() -> Option<String> {
    if !cfg!(target_os = "linux") {
        return Some("logind unavailable on this platform".into());
    }
    let mut cmd = Command::new("/proc/self/exe");
    cmd.arg("--internal-logind");
    match monitor(cmd, Duration::from_secs(3)) {
        Ok((true, _)) => {
            Some("The process has no mapped login session. Monitoring screen locks in all your login sessions.".into())
        }
        Ok((false, _)) => None,
        Err(_) => Some("The screen-lock watcher did not start. Only the idle lock is active.".into()),
    }
}

pub fn lock_requested() -> Option<&'static str> {
    match REASON.load(Ordering::SeqCst) {
        LOCKED => Some("screen lock"),
        SLEEP => Some("suspend"),
        DISCONNECTED => Some("lock watcher disconnected"),
        _ => None,
    }
}

pub fn startup_message() -> Option<&'static str> {
    match REASON.load(Ordering::SeqCst) {
        LOCKED => Some("A monitored login session is locked. Unlock it, then start sejf again."),
        SLEEP => Some("Your system is preparing to suspend. Start sejf again after it resumes."),
        DISCONNECTED => Some("The screen-lock watcher was lost during startup. Check logind and start sejf again."),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    #[test]
    fn monitor_handshake_and_child_lifecycle() {
        let root = crate::session::tests::temp_dir("watcher");
        let pidfile = root.join("pid");
        let stub = |script: &str| {
            let mut cmd = Command::new("/bin/sh");
            cmd.args(["-c", &format!("echo $$ > \"$1\"; {script}"), "watcher"]).arg(&pidfile);
            cmd
        };
        let reaped = || {
            let pid: i32 = std::fs::read_to_string(&pidfile).unwrap().trim().parse().unwrap();
            assert_eq!(unsafe { libc::waitpid(pid, std::ptr::null_mut(), libc::WNOHANG) }, -1);
            assert_eq!(io::Error::last_os_error().raw_os_error(), Some(libc::ECHILD));
        };
        let start = std::time::Instant::now();
        assert_eq!(monitor(stub("exit 0"), Duration::from_secs(3)).unwrap_err().kind(), io::ErrorKind::UnexpectedEof);
        assert!(start.elapsed() < Duration::from_secs(2));
        reaped();
        assert!(monitor(stub("exec /usr/bin/sleep 30"), Duration::from_millis(150)).is_err());
        reaped();
        for (bytes, all, expected) in [
            ("RL", false, LOCKED),
            ("AS", true, SLEEP),
            ("R?", false, DISCONNECTED),
            ("R", false, DISCONNECTED),
            ("L", false, LOCKED),
        ] {
            REASON.store(0, Ordering::SeqCst);
            let (fallback, watcher) = monitor(stub(&format!("printf {bytes} >&0")), Duration::from_secs(2)).unwrap();
            watcher.join().unwrap();
            assert_eq!(fallback, all);
            assert_eq!(REASON.load(Ordering::SeqCst), expected);
            assert!(lock_requested().is_some() && startup_message().is_some());
            reaped();
        }
        REASON.store(0, Ordering::SeqCst);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn private_socket_protocol() {
        let (mut parent, mut helper) = UnixStream::pair().unwrap();
        parent.set_read_timeout(Some(Duration::from_millis(15))).unwrap();
        assert!(event(&mut parent).is_err());
        helper.write_all(&[READY, LOCKED, SLEEP, 0]).unwrap();
        assert_eq!(event(&mut parent).unwrap(), READY);
        for expected in [LOCKED, SLEEP, DISCONNECTED] {
            assert_eq!(reason(event(&mut parent).unwrap()), expected);
        }
        drop(helper);
        assert!(event(&mut parent).is_err());
    }
}
