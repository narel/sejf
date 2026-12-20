//! Subscribe on the system bus before checking initial lock and sleep state.
use std::sync::atomic::{AtomicU8, Ordering};
use std::time::Duration;

use dbus::arg::{OwnedFd, PropMap};
use dbus::blocking::{Connection, stdintf::org_freedesktop_dbus::Properties};
use dbus::channel::Channel;
use dbus::message::MatchRule;

const SERVICE: &str = "org.freedesktop.login1";
const MANAGER: &str = "org.freedesktop.login1.Manager";
const SESSION: &str = "org.freedesktop.login1.Session";
const TIMEOUT: Duration = Duration::from_secs(2);
use crate::logind::{DISCONNECTED, LOCKED, READY, READY_ALL, SLEEP};
use std::io::Write;
use std::os::fd::FromRawFd;
use std::os::unix::net::UnixStream;

static REASON: AtomicU8 = AtomicU8::new(0);
fn request(reason: u8) {
    let _ = REASON.compare_exchange(0, reason, Ordering::SeqCst, Ordering::SeqCst);
}

// A failed owner lookup can race with logout. Lock conservatively.
fn relevant_owner(uid: u32, owner: Option<u32>) -> bool {
    owner.is_none_or(|owner| owner == uid)
}

fn initially_locked<P, E>(
    session: Option<P>,
    uid: u32,
    list: impl FnOnce() -> Result<Vec<(u32, P)>, E>,
    mut locked: impl FnMut(P) -> Result<bool, E>,
) -> Result<bool, E> {
    if let Some(path) = session {
        return locked(path);
    }
    for (owner, path) in list()? {
        if owner == uid && locked(path)? {
            return Ok(true);
        }
    }
    Ok(false)
}

pub fn run() -> Result<(), String> {
    // The parent installs the private socket as stdin before exec.
    let mut socket = unsafe { UnixStream::from_raw_fd(0) };
    let mut channel = Channel::open_private("unix:path=/run/dbus/system_bus_socket").map_err(|e| e.to_string())?;
    channel.register().map_err(|e| e.to_string())?;
    let conn = Connection::from(channel);
    let manager = conn.with_proxy(SERVICE, "/org/freedesktop/login1", TIMEOUT);
    let manager_path = dbus::Path::new("/org/freedesktop/login1").unwrap();
    let session: Result<(dbus::Path<'static>,), _> =
        manager.method_call(MANAGER, "GetSessionByPID", (std::process::id(),));
    let uid = unsafe { libc::getuid() };
    // A user service can serve multiple desktops. Only a PID mapping identifies this one.
    let session = session.ok().map(|(path,)| path);
    let all = session.is_none();
    // In the fallback, check the signal's session owner, including sessions
    // created after startup. If the owner cannot be established, lock.
    let relevant = move |conn: &Connection, msg: &dbus::Message| {
        if !all {
            return true;
        }
        let Some(path) = msg.path() else {
            return true;
        };
        let owner: Result<(u32, dbus::Path<'static>), _> = conn.with_proxy(SERVICE, path, TIMEOUT).get(SESSION, "User");
        relevant_owner(uid, owner.ok().map(|(owner, _)| owner))
    };
    let mut lock = MatchRule::new_signal(SESSION, "Lock").with_sender(SERVICE);
    lock.path = session.clone();
    conn.add_match(lock, move |(): (), conn, msg| {
        if relevant(conn, msg) {
            request(LOCKED);
        }
        true
    })
    .map_err(|e| e.to_string())?;
    let mut hint = MatchRule::new_signal("org.freedesktop.DBus.Properties", "PropertiesChanged").with_sender(SERVICE);
    hint.path = session.clone();
    conn.add_match(hint, move |(iface, changed, invalidated): (String, PropMap, Vec<String>), conn, msg| {
        if iface == SESSION
            && (changed.get("LockedHint").and_then(|v| v.0.as_i64()) == Some(1)
                || invalidated.iter().any(|k| k == "LockedHint"))
            && relevant(conn, msg)
        {
            request(LOCKED);
        }
        true
    })
    .map_err(|e| e.to_string())?;
    conn.add_match(
        MatchRule::new_signal(MANAGER, "PrepareForSleep").with_sender(SERVICE).with_path(manager_path),
        |(sleep,): (bool,), _, _| {
            if sleep {
                request(SLEEP);
            }
            true
        },
    )
    .map_err(|e| e.to_string())?;
    conn.add_match(
        MatchRule::new_signal("org.freedesktop.DBus", "NameOwnerChanged").with_sender("org.freedesktop.DBus"),
        |(name, old, _): (String, String, String), _, _| {
            if name == SERVICE && !old.is_empty() {
                request(DISCONNECTED);
            }
            true
        },
    )
    .map_err(|e| e.to_string())?;

    let (_delay,): (OwnedFd,) = manager
        .method_call(MANAGER, "Inhibit", ("sleep", "sejf", "close the vault", "delay"))
        .map_err(|e| e.to_string())?;
    if manager.get::<bool>(MANAGER, "PreparingForSleep").map_err(|e| e.to_string())? {
        request(SLEEP);
    }
    match initially_locked(
        session,
        uid,
        || {
            type SessionRow = (String, u32, String, String, dbus::Path<'static>);
            let (sessions,): (Vec<SessionRow>,) = manager.method_call(MANAGER, "ListSessions", ())?;
            Ok(sessions.into_iter().map(|row| (row.1, row.4)).collect())
        },
        |path| conn.with_proxy(SERVICE, path, TIMEOUT).get::<bool>(SESSION, "LockedHint"),
    ) {
        Ok(true) => request(LOCKED),
        Ok(false) => (),
        Err(_) => request(DISCONNECTED),
    }
    let mut ready = false;
    loop {
        let event = REASON.load(Ordering::SeqCst);
        if event != 0 {
            socket.write_all(&[event]).map_err(|e| e.to_string())?;
            // Hold the sleep inhibitor until the parent drops the socket or exits.
            use std::io::Read;
            let _ = socket.read(&mut [0u8]);
            return Ok(());
        }
        if !ready {
            socket.write_all(&[if all { READY_ALL } else { READY }]).map_err(|e| e.to_string())?;
            ready = true;
        }
        let mut fd = libc::pollfd { fd: 0, events: libc::POLLIN, revents: 0 };
        if unsafe { libc::poll(&mut fd, 1, 0) } > 0 {
            return Ok(());
        }
        conn.process(Duration::from_millis(200)).map_err(|e| e.to_string())?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_known_foreign_owner_excludes_a_lock_signal() {
        assert!(relevant_owner(1000, Some(1000)));
        assert!(relevant_owner(1000, None));
        assert!(!relevant_owner(1000, Some(1001)));
    }

    #[test]
    fn pid_mapping_checks_only_the_mapped_session() {
        for locked in [true, false] {
            let result = initially_locked(
                Some("local"),
                1000,
                || panic!("unexpected listing"),
                |path| {
                    assert_eq!(path, "local");
                    Ok::<_, ()>(locked)
                },
            );
            assert_eq!(result, Ok(locked));
        }
    }

    #[test]
    fn without_pid_mapping_check_every_owned_session_until_a_lock_is_found() {
        let list = || Ok(vec![(1001, "other"), (1000, "local"), (1000, "remote")]);
        for remote_locked in [true, false] {
            let mut queried = Vec::new();
            let result = initially_locked(None, 1000, list, |path| {
                queried.push(path);
                Ok::<_, &str>(remote_locked && path == "remote")
            });
            assert_eq!(result, Ok(remote_locked));
            assert_eq!(queried, ["local", "remote"]);
        }
        assert_eq!(initially_locked(None, 1000, list, |_| Err("hint")), Err("hint"));
        assert_eq!(initially_locked(None::<&str>, 1000, || Err("list"), |_| panic!()), Err("list"));
    }
}
