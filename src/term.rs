//! Terminal handling: screen guard, idle-aware input, password prompt.

use std::io::{self, Write};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use crossterm::{
    cursor::MoveTo,
    event::{self, DisableBracketedPaste, EnableBracketedPaste, Event},
    execute,
    terminal::{self, Clear, ClearType, EnterAlternateScreen, LeaveAlternateScreen},
};
use zeroize::{Zeroize, Zeroizing};

static LAST_INPUT: AtomicU64 = AtomicU64::new(0);
static IDLE_LIMIT: AtomicU64 = AtomicU64::new(300);

/// Seconds since boot, counting time in suspend.
pub fn boottime() -> u64 {
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut ts) };
    ts.tv_sec as u64
}

pub fn set_idle_limit(secs: u64) {
    IDLE_LIMIT.store(secs, Ordering::Relaxed);
    LAST_INPUT.store(boottime(), Ordering::Relaxed);
}

fn idle_too_long() -> bool {
    let now = boottime();
    // Zero means no input was read yet: the idle clock starts now.
    let last = match LAST_INPUT.compare_exchange(0, now, Ordering::Relaxed, Ordering::Relaxed) {
        Ok(_) => now,
        Err(last) => last,
    };
    now.saturating_sub(last) > IDLE_LIMIT.load(Ordering::Relaxed)
}

pub fn is_idle(e: &io::Error) -> bool {
    e.kind() == io::ErrorKind::TimedOut
}

static SIGNALLED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

extern "C" fn on_signal(_: libc::c_int) {
    SIGNALLED.store(true, Ordering::Relaxed);
}

/// SIGTERM, SIGHUP, SIGINT, SIGTSTP and SIGCONT lock the vault through the normal exit path
/// (keys wiped, screen restored, clipboard cleared) instead of killing us.
pub fn lock_on_signals() -> io::Result<()> {
    for sig in [libc::SIGTERM, libc::SIGHUP, libc::SIGINT, libc::SIGTSTP, libc::SIGCONT] {
        if unsafe { libc::signal(sig, on_signal as extern "C" fn(libc::c_int) as libc::sighandler_t) } == libc::SIG_ERR
        {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

/// True after a termination signal. Long waits check this.
pub fn signalled() -> bool {
    SIGNALLED.load(Ordering::Relaxed) || crate::logind::lock_requested().is_some()
}

/// True for the error that `read_event` returns on a screen lock or suspend.
pub fn is_lock_event(e: &io::Error) -> bool {
    e.kind() == io::ErrorKind::ConnectionAborted
}

/// Record keyboard or paste activity.
pub fn touch() {
    LAST_INPUT.store(boottime(), Ordering::Relaxed);
}

pub fn is_signal(e: &io::Error) -> bool {
    e.kind() == io::ErrorKind::Interrupted
}

/// True when the terminal is gone (window closed, ssh link lost). Reading
/// from it would then return nothing for ever.
fn hung_up() -> bool {
    let mut fd = libc::pollfd { fd: 0, events: 0, revents: 0 };
    unsafe { libc::poll(&mut fd, 1, 0) };
    fd.revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL) != 0
}

/// The reason to lock now, if there is one.
fn lock_reason() -> Option<io::Error> {
    if SIGNALLED.load(Ordering::Relaxed) {
        return Some(io::Error::new(io::ErrorKind::Interrupted, "signal"));
    }
    if hung_up() {
        return Some(io::Error::new(io::ErrorKind::Interrupted, "terminal closed"));
    }
    if let Some(reason) = crate::logind::lock_requested() {
        return Some(io::Error::new(io::ErrorKind::ConnectionAborted, reason));
    }
    idle_too_long().then(|| io::Error::new(io::ErrorKind::TimedOut, "idle"))
}

/// Seconds the main thread gets to lock by itself before the watchdog does it.
const WATCHDOG_GRACE: u32 = 2;

/// The lock conditions are normally checked by the input loop. If that loop
/// is stuck (a read that never returns, a helper that hangs, a slow command),
/// this thread terminates the process. The kernel releases its memory.
pub fn start_watchdog() -> io::Result<()> {
    std::thread::Builder::new()
        .name("watchdog".into())
        .spawn(|| {
            let mut pending = 0;
            loop {
                std::thread::sleep(Duration::from_secs(1));
                pending = if lock_reason().is_some() { pending + 1 } else { 0 };
                if pending > WATCHDOG_GRACE {
                    // Do not wait on a lock or touch memory used by another thread.
                    unsafe { libc::_exit(1) }
                }
            }
        })
        .map(|_| ())
}

/// Waits for input. Fails with `TimedOut` when the user was away too long,
/// with `Interrupted` after a termination signal or when the terminal is
/// gone, and with `ConnectionAborted` on screen lock or suspend.
pub fn read_event() -> io::Result<Event> {
    loop {
        let ready = match event::poll(Duration::from_secs(1)) {
            Ok(ready) => ready,
            // A signal woke the poll; the check below decides what happens.
            Err(e) if e.kind() == io::ErrorKind::Interrupted => false,
            Err(e) => return Err(e),
        };
        // Checked before the event is used: a key pressed after a long
        // suspend must lock, not run.
        if let Some(reason) = lock_reason() {
            return Err(reason);
        }
        if ready {
            let event = event::read()?;
            // Only real input is activity. A resize is not: another process
            // could send window-size signals to keep the vault open.
            if matches!(event, Event::Key(_) | Event::Paste(_)) {
                touch();
            }
            return Ok(event);
        }
    }
}

/// Waits until the terminal has bytes to read, with the same lock checks.
fn wait_for_bytes() -> io::Result<()> {
    loop {
        let mut fd = libc::pollfd { fd: 0, events: libc::POLLIN, revents: 0 };
        let ready = unsafe { libc::poll(&mut fd, 1, 1000) } > 0 && fd.revents & libc::POLLIN != 0;
        if let Some(reason) = lock_reason() {
            return Err(reason);
        }
        if ready {
            return Ok(());
        }
    }
}

/// One byte from the terminal, or `None` if nothing comes within `wait_ms`.
fn read_byte(wait_ms: Option<i32>) -> io::Result<Option<u8>> {
    match wait_ms {
        Some(ms) => {
            let mut fd = libc::pollfd { fd: 0, events: libc::POLLIN, revents: 0 };
            if unsafe { libc::poll(&mut fd, 1, ms) } <= 0 || fd.revents & libc::POLLIN == 0 {
                return Ok(None);
            }
        }
        None => wait_for_bytes()?,
    }
    let mut byte = 0u8;
    match unsafe { libc::read(0, (&raw mut byte).cast(), 1) } {
        1 => Ok(Some(byte)),
        0 => Err(io::Error::new(io::ErrorKind::Interrupted, "terminal closed")),
        _ => Err(io::Error::last_os_error()),
    }
}

/// Makes one character safe to print: an entry must not be able to send
/// escape sequences to the terminal or reorder what the user sees.
pub fn clean_char(c: char) -> char {
    match c {
        '\t' => ' ',
        c if c.is_control() => '\u{fffd}',
        // Bidi overrides can make text look different from what it is.
        '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' => '\u{fffd}',
        c => c,
    }
}

pub fn clean(s: &str) -> String {
    s.chars().map(clean_char).collect()
}

pub const MIN_PASSWORD: usize = 15;

/// Asks for a new password twice. `None` means cancelled.
pub fn new_password(out: &mut impl Write) -> io::Result<Option<Zeroizing<String>>> {
    loop {
        let Some(first) = read_password(out, "New password: ")? else { return Ok(None) };
        if first.chars().count() < MIN_PASSWORD {
            write!(out, "Use at least {MIN_PASSWORD} characters. A long passphrase is best.\r\n")?;
            continue;
        }
        let Some(second) = read_password(out, "Repeat password: ")? else { return Ok(None) };
        if *first == *second {
            return Ok(Some(first));
        }
        write!(out, "The passwords do not match.\r\n")?;
    }
}

const MAX_PASSWORD_BYTES: usize = 1024;

/// What a byte typed at the password prompt means.
#[derive(Debug, PartialEq)]
enum PasswordKey {
    Done,
    Cancel,
    Continue,
}

#[derive(Default)]
struct PasswordInput {
    paste: bool,
    invalid: bool,
}

/// Applies one typed byte to the password buffer. `next` gives the bytes
/// that follow an ESC at once (an escape sequence), or `None` when the ESC
/// came alone.
fn password_byte(
    state: &mut PasswordInput,
    pw: &mut Vec<u8>,
    byte: u8,
    next: &mut dyn FnMut() -> io::Result<Option<u8>>,
) -> io::Result<PasswordKey> {
    if matches!(byte, 0x03 | 0x04) {
        return Ok(PasswordKey::Cancel);
    }
    if state.paste && (byte < 0x20 || byte == 0x7f) && byte != 0x1b {
        state.invalid = true;
        return Ok(PasswordKey::Continue);
    }
    match byte {
        b'\r' | b'\n' => return Ok(PasswordKey::Done),
        // Ctrl-U
        0x15 => pw.zeroize(),
        // Backspace: drop one whole UTF-8 character.
        0x7f | 0x08 => {
            while let Some(last) = pw.last_mut() {
                let continuation = *last & 0xc0 == 0x80;
                *last = 0;
                pw.pop();
                if !continuation {
                    break;
                }
            }
        }
        0x1b => match next()? {
            None if state.paste => {
                state.invalid = true;
            }
            None => return Ok(PasswordKey::Cancel),
            // A control sequence such as an arrow key or the paste markers
            // ESC[200~ and ESC[201~: skip it up to its final byte.
            Some(b'[') => {
                let mut sequence = Vec::new();
                while let Some(b) = next()? {
                    if matches!(b, 0x03 | 0x04) {
                        return Ok(PasswordKey::Cancel);
                    }
                    if sequence.len() < 5 {
                        sequence.push(b);
                    }
                    if (0x40..=0x7e).contains(&b) {
                        break;
                    }
                }
                match &sequence[..] {
                    b"200~" if !state.paste => state.paste = true,
                    b"201~" if state.paste => state.paste = false,
                    _ if state.paste => state.invalid = true,
                    _ => (),
                }
            }
            Some(0x03 | 0x04) => return Ok(PasswordKey::Cancel),
            Some(_) => {
                if matches!(next()?, Some(0x03 | 0x04)) {
                    return Ok(PasswordKey::Cancel);
                }
            }
        },
        b if b < 0x20 => {}
        b if pw.len() < MAX_PASSWORD_BYTES => pw.push(b),
        _ => state.invalid = true,
    }
    Ok(PasswordKey::Continue)
}

/// Reads a password with no echo. `None` means the user cancelled.
///
/// The bytes go straight from the terminal into one fixed buffer. They do
/// not pass through the event parser, which would keep copies in its own
/// buffers for the rest of the session.
pub fn read_password(out: &mut impl Write, prompt: &str) -> io::Result<Option<Zeroizing<String>>> {
    write!(out, "{prompt}")?;
    out.flush()?;
    // Reserved up front so typing does not move the bytes around in memory.
    let mut state = PasswordInput::default();
    let mut pw = Zeroizing::new(Vec::with_capacity(MAX_PASSWORD_BYTES));
    loop {
        let Some(byte) = read_byte(None)? else { continue };
        // Bytes of one escape sequence arrive together; a lone ESC does not.
        match password_byte(&mut state, &mut pw, byte, &mut || read_byte(Some(50)))? {
            PasswordKey::Done if state.invalid => {
                pw.zeroize();
                state = PasswordInput::default();
                write!(out, "\r\nPassword rejected (limit 1024 bytes, single line).\r\n{prompt}")?;
                out.flush()?;
            }
            PasswordKey::Done => break,
            PasswordKey::Cancel if state.paste => {
                // A missing end marker makes trailing bytes unsafe for the command prompt.
                unsafe {
                    libc::tcflush(0, libc::TCIFLUSH);
                }
                return Err(io::Error::new(io::ErrorKind::ConnectionAborted, "cancelled incomplete password paste"));
            }
            PasswordKey::Cancel => return cancelled(out),
            PasswordKey::Continue => touch(),
        }
    }
    write!(out, "\r\n")?;
    match String::from_utf8(std::mem::take(&mut *pw)) {
        Ok(text) => Ok(Some(Zeroizing::new(text))),
        Err(e) => {
            let mut bytes = e.into_bytes();
            bytes.zeroize();
            Err(io::Error::other("the password is not valid UTF-8 text"))
        }
    }
}

fn cancelled<T>(out: &mut impl Write) -> io::Result<Option<T>> {
    write!(out, "\r\n")?;
    Ok(None)
}

/// Raw mode on the alternate screen. Dropping it clears and restores.
pub struct Screen;

impl Screen {
    pub fn enter() -> io::Result<Screen> {
        terminal::enable_raw_mode()?;
        // No other process may open this terminal from now on: it could read
        // the keys the user types. (One that has it open already still can.)
        if unsafe { libc::ioctl(0, libc::TIOCEXCL) } != 0 {
            let error = io::Error::last_os_error();
            terminal::disable_raw_mode()?;
            return Err(error);
        }
        let guard = Screen;
        execute!(io::stdout(), EnterAlternateScreen, EnableBracketedPaste, Clear(ClearType::All), MoveTo(0, 0))?;
        Ok(guard)
    }

    pub fn restore() {
        // Once only: a second clear would erase the message printed after the first.
        static DONE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
        if DONE.swap(true, Ordering::Relaxed) {
            return;
        }
        let _ = execute!(
            io::stdout(),
            Clear(ClearType::All),
            Clear(ClearType::Purge),
            DisableBracketedPaste,
            LeaveAlternateScreen
        );
        let _ = terminal::disable_raw_mode();
        unsafe { libc::ioctl(0, libc::TIOCNXCL) };
    }
}

impl Drop for Screen {
    fn drop(&mut self) {
        Screen::restore();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn typed(bytes: &[u8]) -> (Vec<u8>, PasswordKey) {
        let mut pw = Vec::new();
        let mut state = PasswordInput::default();
        let mut rest = bytes.iter().copied();
        while let Some(b) = rest.next() {
            let mut next = || Ok(rest.next());
            match password_byte(&mut state, &mut pw, b, &mut next).unwrap() {
                PasswordKey::Continue => {}
                end => return (pw, end),
            }
        }
        (pw, PasswordKey::Continue)
    }

    #[test]
    fn password_bytes() {
        assert_eq!(typed(b"abc\r"), (b"abc".to_vec(), PasswordKey::Done));
        assert_eq!(typed("zaż\x7f\x7fx\n".as_bytes()), (b"zx".to_vec(), PasswordKey::Done));
        assert_eq!(typed(b"abc\x15de\r"), (b"de".to_vec(), PasswordKey::Done));
        assert_eq!(typed(b"ab\x03"), (b"ab".to_vec(), PasswordKey::Cancel));
        // A paste arrives between markers; arrows and other keys are ignored.
        assert_eq!(typed(b"\x1b[200~pa ss\x1b[201~\r"), (b"pa ss".to_vec(), PasswordKey::Done));
        assert_eq!(typed(b"a\x1b[Ab\x1bOPc\x01\r"), (b"abc".to_vec(), PasswordKey::Done));
        // A lone ESC cancels.
        assert_eq!(typed(b"ab\x1b"), (b"ab".to_vec(), PasswordKey::Cancel));
        assert_eq!(typed(&[b'x'; 2000]).0.len(), MAX_PASSWORD_BYTES);
    }

    #[test]
    fn watchdog_terminates_a_stalled_session() {
        const TEST: &str = "term::tests::watchdog_terminates_a_stalled_session";
        if std::env::var_os("SEJF_TEST_WATCHDOG_CHILD").is_some() {
            lock_on_signals().unwrap();
            start_watchdog().unwrap();
            on_signal(libc::SIGTERM);
            std::thread::sleep(Duration::from_secs(8));
            std::process::exit(2);
        }
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", TEST])
            .env("SEJF_TEST_WATCHDOG_CHILD", "1")
            .stdout(std::process::Stdio::null())
            .status()
            .unwrap();
        assert_eq!(status.code(), Some(1));
    }

    #[test]
    fn cancel_survives_a_delayed_or_partial_paste_marker() {
        for cancel in [0x03, 0x04] {
            let mut state = PasswordInput { paste: true, invalid: false };
            let mut pw = vec![];
            password_byte(&mut state, &mut pw, 0x1b, &mut || Ok(None)).unwrap();
            assert!(state.paste && state.invalid);
            assert_eq!(password_byte(&mut state, &mut pw, cancel, &mut || Ok(None)).unwrap(), PasswordKey::Cancel);
            let mut partial = [b'[', b'2', cancel].into_iter();
            assert_eq!(
                password_byte(&mut state, &mut pw, 0x1b, &mut || Ok(partial.next())).unwrap(),
                PasswordKey::Cancel
            );
        }
    }

    #[test]
    fn pasted_newline_cannot_submit_and_overflow_is_rejected() {
        let mut state = PasswordInput::default();
        let mut pw = Vec::new();
        let mut bytes = b"\x1b[200~alpha\nsecond\x1b[201~".iter().copied();
        while let Some(b) = bytes.next() {
            assert_eq!(password_byte(&mut state, &mut pw, b, &mut || Ok(bytes.next())).unwrap(), PasswordKey::Continue);
        }
        assert!(state.invalid && !state.paste);
        let mut state = PasswordInput::default();
        pw.resize(MAX_PASSWORD_BYTES, b'x');
        password_byte(&mut state, &mut pw, b'y', &mut || Ok(None)).unwrap();
        assert!(state.invalid);
    }

    #[test]
    fn clean_removes_escape_sequences() {
        assert_eq!(clean("a\x1b]52;c;AAAA\x07b\tc\r\n"), "a\u{fffd}]52;c;AAAA\u{fffd}b c\u{fffd}\u{fffd}");
        assert_eq!(clean("zażółć"), "zażółć");
        assert_eq!(clean("x\u{202e}y\u{9b}"), "x\u{fffd}y\u{fffd}");
    }
}
