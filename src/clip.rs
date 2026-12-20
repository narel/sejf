//! Serve the selection from a foreground helper. On expiry, replace its offer
//! with an empty one while it still appears to own the selection.

use std::io::{self, Write};
use std::os::fd::AsRawFd;
use std::os::unix::process::CommandExt;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::{
    Mutex,
    atomic::{AtomicBool, Ordering},
};

static CLEAR_WARNING: AtomicBool = AtomicBool::new(false);
pub fn take_warning() -> bool {
    CLEAR_WARNING.swap(false, Ordering::Relaxed)
}
use std::time::{Duration, Instant};

static OWNER: Mutex<Option<(Child, u64)>> = Mutex::new(None);

fn stop(child: &mut Child) -> bool {
    if matches!(child.try_wait(), Ok(Some(_))) {
        return true;
    }
    child.kill().and_then(|_| child.wait()).is_ok()
}

fn replace_selection(owner: &mut Child, empty_owner: impl FnOnce() -> io::Result<Child>) -> bool {
    match owner.try_wait() {
        Ok(Some(_)) => return true, // Another application already owns the selection.
        Err(_) => return false,
        Ok(None) => (),
    }
    let Ok(mut empty) = empty_owner() else { return false };
    let deadline = Instant::now() + Duration::from_secs(2);
    // Loss of ownership makes the old foreground helper exit.
    let replaced = loop {
        if matches!(owner.try_wait(), Ok(Some(_))) {
            break true;
        }
        if Instant::now() >= deadline || matches!(empty.try_wait(), Ok(Some(_))) {
            break false;
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    if replaced {
        std::thread::sleep(Duration::from_millis(100));
    }
    let stopped = stop(&mut empty);
    replaced && stopped
}

fn release(slot: &mut Option<(Child, u64)>, empty: impl FnOnce() -> io::Result<Child>) -> bool {
    let Some((mut owner, _)) = slot.take() else { return true };
    if replace_selection(&mut owner, empty) {
        return true;
    }
    stop(&mut owner);
    CLEAR_WARNING.store(true, Ordering::Relaxed);
    false
}

pub fn clear_now() -> bool {
    release(&mut OWNER.lock().unwrap(), || spawn_owner(b""))
}

pub fn start_timer() -> io::Result<()> {
    std::thread::Builder::new()
        .name("clipboard expiry".into())
        .spawn(|| {
            loop {
                std::thread::sleep(Duration::from_millis(250));
                let mut slot = OWNER.lock().unwrap();
                if slot.as_ref().is_some_and(|(_, deadline)| crate::term::boottime() >= *deadline) {
                    release(&mut slot, || spawn_owner(b""));
                }
            }
        })
        .map(|_| ())
}

fn send(mut pipe: ChildStdin, mut bytes: &[u8]) -> io::Result<()> {
    let fd = pipe.as_raw_fd();
    if unsafe { libc::fcntl(fd, libc::F_SETFL, libc::O_NONBLOCK) } < 0 {
        return Err(io::Error::last_os_error());
    }
    let deadline = Instant::now() + Duration::from_secs(2);
    while !bytes.is_empty() {
        if Instant::now() >= deadline {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "clipboard write timed out"));
        }
        match pipe.write(bytes) {
            Ok(0) => return Err(io::Error::from(io::ErrorKind::WriteZero)),
            Ok(n) => bytes = &bytes[n..],
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => std::thread::sleep(Duration::from_millis(10)),
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

fn spawn_owner(secret: &[u8]) -> io::Result<Child> {
    let mut cmd = if std::env::var_os("WAYLAND_DISPLAY").is_some_and(|v| !v.is_empty()) {
        let mut c = Command::new("/usr/bin/wl-copy");
        c.args(["--foreground", "--type", "text/plain;charset=utf-8"]);
        c
    } else {
        let mut c = Command::new("/usr/bin/xclip");
        c.args(["-quiet", "-selection", "clipboard"]);
        c
    };
    let parent = std::process::id() as libc::pid_t;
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
    let mut child = cmd.stdin(Stdio::piped()).stderr(Stdio::null()).stdout(Stdio::null()).spawn()?;
    if let Err(e) = send(child.stdin.take().expect("piped stdin"), secret) {
        stop(&mut child);
        return Err(e);
    }
    Ok(child)
}

pub fn copy(secret: &[u8]) -> Result<(), String> {
    if !clear_now() {
        return Err("cannot release previous clipboard owner".into());
    }
    let mut child = spawn_owner(secret).map_err(|e| format!("cannot start clipboard owner: {e}"))?;
    std::thread::sleep(Duration::from_millis(30));
    if matches!(child.try_wait(), Ok(Some(_))) {
        return Err("clipboard owner exited".into());
    }
    *OWNER.lock().unwrap() = Some((child, crate::term::boottime() + 30));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failed_replacement_reaps_owner_and_reports_once() {
        let previous = Command::new("/usr/bin/sleep").arg("60").spawn().unwrap();
        let pid = previous.id();
        let mut slot = Some((previous, 0));
        assert!(!release(&mut slot, || Command::new("/usr/bin/true").spawn()));
        assert!(slot.is_none() && take_warning() && !take_warning());
        assert_eq!(unsafe { libc::waitpid(pid as i32, std::ptr::null_mut(), libc::WNOHANG) }, -1);
        assert!(release(&mut slot, || panic!("duplicate cleanup")));
    }

    #[test]
    fn newer_selection_survives_expiry() {
        let mut previous = Command::new("/usr/bin/true").spawn().unwrap();
        previous.wait().unwrap();
        assert!(replace_selection(&mut previous, || panic!("would replace the newer selection")));
    }

    #[test]
    fn empty_owner_replaces_a_live_owner() {
        let mut previous = Command::new("/usr/bin/sleep").arg("0.04").spawn().unwrap();
        assert!(replace_selection(&mut previous, || Command::new("/usr/bin/sleep").arg("10").spawn()));
    }
}
