//! sejf: a password manager that looks like a filesystem.
//! Design: docs/DESIGN.md. Threat model: docs/SECURITY.md.

mod clip;
mod editor;
mod format;
mod harden;
mod host;
mod logind;
#[cfg(target_os = "linux")]
mod logind_helper;
mod secret;
mod session;
mod shell;
mod sync;
mod term;
mod vault;

use std::alloc::{GlobalAlloc, Layout, System};
use std::io::{self, Write};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};

use session::Session;

/// Wipes every heap block when it is freed. `realloc` uses the default
/// alloc + copy + dealloc path, so a moved buffer leaves no old copy.
struct ZeroingAlloc;

unsafe impl GlobalAlloc for ZeroingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe {
            // Unlike a plain memset, this call may not be optimised away.
            libc::explicit_bzero(ptr.cast(), layout.size());
            System.dealloc(ptr, layout);
        }
    }
}

#[global_allocator]
static ALLOC: ZeroingAlloc = ZeroingAlloc;

const USAGE: &str = "\
usage: sejf [--idle SECONDS] [VAULT]              open a vault
       sejf [--idle SECONDS] init [VAULT]         create a new vault
       sejf [--idle SECONDS] clone REMOTE [VAULT] download a vault to a new local file

VAULT is the local vault file. It defaults to $XDG_DATA_HOME/sejf/vault.sejf.
REMOTE is a sync directory: user@host:dir (sftp) or a full local path.
A relative dir is in your home directory on the host. The directory holds
encrypted revisions, not a vault file. To fill it, open the vault on the
first device and run `sync init REMOTE` and `sync`. Then run clone on each
other device.
The password is always asked on the terminal.";

const TRIES: usize = 3;

enum Mode {
    Open,
    Init,
    Clone(String),
}

fn die(msg: &str) -> ! {
    eprintln!("sejf: {msg}");
    std::process::exit(1);
}

fn default_vault() -> PathBuf {
    let base = std::env::var_os("XDG_DATA_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/share")))
        .unwrap_or_else(|| die("HOME is not set; give the vault path"));
    base.join("sejf/vault.sejf")
}

fn parse_args() -> (Mode, PathBuf) {
    let mut args = std::env::args().skip(1);
    let mut words = Vec::new();
    while let Some(a) = args.next() {
        match a.as_str() {
            "-h" | "--help" => {
                println!("{USAGE}");
                std::process::exit(0);
            }
            "--version" => {
                println!("sejf {}", env!("CARGO_PKG_VERSION"));
                std::process::exit(0);
            }
            "--idle" => match args.next().and_then(|s| s.parse::<u64>().ok()) {
                Some(secs) if secs >= 10 => term::set_idle_limit(secs),
                _ => die("--idle needs a number of seconds, at least 10"),
            },
            _ if a.starts_with('-') => die(USAGE),
            _ => words.push(a),
        }
    }
    let mut words = words.into_iter();
    let (mode, path) = match words.next() {
        Some(w) if w == "init" => (Mode::Init, words.next()),
        Some(w) if w == "clone" => (Mode::Clone(words.next().unwrap_or_else(|| die(USAGE))), words.next()),
        first => (Mode::Open, first),
    };
    if words.next().is_some() {
        die(USAGE);
    }
    (mode, path.map(PathBuf::from).unwrap_or_else(default_vault))
}

fn fail<T>(msg: impl Into<String>) -> io::Result<T> {
    Err(io::Error::other(msg.into()))
}

fn say(out: &mut impl Write, text: &str) -> io::Result<()> {
    write!(out, "{}\r\n", term::clean(text))?;
    out.flush()
}

/// Asks for the device secret when the vault needs one and this device has
/// none yet (after `clone`, or when the key file was removed).
fn ask_device_secret(out: &mut impl Write) -> io::Result<Option<zeroize::Zeroizing<[u8; 32]>>> {
    loop {
        let Some(text) = term::read_password(out, "Device secret: ")? else { return Ok(None) };
        match session::decode_device_secret(&text) {
            Ok(secret) => return Ok(Some(secret)),
            Err(e) => say(out, &e)?,
        }
    }
}

fn unlock(out: &mut impl Write, path: &Path, revision: Option<&str>) -> io::Result<Option<(Session, Vec<String>)>> {
    let file = session::read_limited(path).or_else(fail)?;
    let (header, _) = format::Header::parse(&file).or_else(fail)?;
    if let Some(notice) = header.cost_notice() {
        say(out, &notice)?;
    }
    drop(file);
    let mut device = if session::needs_device_secret(path).or_else(fail)? {
        let Some(secret) = ask_device_secret(out)? else { return Ok(None) };
        Some(secret)
    } else {
        None
    };
    for attempt in 0..TRIES {
        let Some(pw) = term::read_password(out, "Password: ")? else { return Ok(None) };
        say(out, "Deriving key...")?;
        match Session::open_with_secret(path, pw.as_bytes(), device.as_deref(), revision) {
            Ok(opened) => return Ok(Some(opened)),
            Err(e) if e == format::WRONG_PASSWORD => say(out, "Wrong password.")?,
            Err(e) if e == format::WRONG_PASSWORD_OR_SECRET => {
                say(out, "Wrong password or device secret.")?;
                if device.is_some() && attempt + 1 < TRIES {
                    device = ask_device_secret(out)?;
                    if device.is_none() {
                        return Ok(None);
                    }
                }
            }
            Err(e) => return fail(e),
        }
    }
    fail("too many wrong passwords")
}

/// Downloads the newest revision from the remote as the local vault file.
fn download(out: &mut impl Write, remote: &str, path: &Path) -> io::Result<Option<(Session, Vec<String>)>> {
    if path.exists() {
        return fail(format!(
            "local vault {} already exists. clone downloads into a new file and never replaces one; \
             give another path: sejf clone REMOTE VAULT",
            crate::host::display_path(path).display()
        ));
    }
    let dir = path.parent().filter(|d| !d.as_os_str().is_empty()).unwrap_or(Path::new("."));
    let tmp = dir.join(format!(".sejf-clone-{}", secret::hex(&secret::random::<16>())));
    if !dir.exists() {
        host::Directory::open(dir, true)?;
    }
    // Must be new: a directory someone else prepared could hold links.
    std::fs::DirBuilder::new().mode(0o700).create(&tmp).or_else(|e| {
        fail(format!(
            "cannot create {} ({e}); remove it if it is left from an earlier run",
            crate::host::display_path(&tmp).display()
        ))
    })?;
    say(out, &format!("Downloading from {remote}..."))?;
    let candidate = tmp.join("candidate");
    let fetched = (|| {
        let r = sync::open_remote(remote, &tmp).or_else(fail)?;
        let (name, data) = sync::fetch_newest(r.as_ref()).or_else(fail)?;
        session::write_atomic(&candidate, &data).or_else(fail)?;
        let Some((mut session, notes)) = unlock(out, &candidate, Some(&name))? else { return Ok(None) };
        session.install_clone(path, remote).or_else(fail)?;
        Ok(Some((session, notes)))
    })();
    let _ = std::fs::remove_dir_all(&tmp);
    fetched
}

fn interact(out: &mut impl Write, mode: Mode, path: &Path, mut banner: Vec<String>) -> io::Result<()> {
    say(out, &format!("sejf {} - {}", env!("CARGO_PKG_VERSION"), crate::host::display_path(path).display()))?;
    for warning in &banner {
        say(out, warning)?;
    }
    let directory = path.parent().unwrap_or(Path::new("."));
    if matches!(mode, Mode::Open) && !path.try_exists()? {
        return fail(format!("no vault at {}. Create one with sejf init", crate::host::display_path(path).display()));
    }
    let base = host::Directory::user_base(directory, !matches!(mode, Mode::Open))
        .map_err(|e| io::Error::other(format!("cannot open vault directory {}: {e}", directory.display())))?;
    let anchored = base.child(path.file_name().ok_or_else(|| io::Error::other("expected a vault filename"))?);
    let path = anchored.as_path();
    let mut session = match &mode {
        Mode::Init => {
            if path.exists() {
                return fail(format!("{} already exists", crate::host::display_path(path).display()));
            }
            say(out, "There is no way to recover a forgotten password. Nobody can reset it.")?;
            let Some(pw) = term::new_password(out)? else { return Ok(()) };
            say(out, "Deriving key...")?;
            Session::create(path, pw.as_bytes()).or_else(fail)?
        }
        Mode::Open | Mode::Clone(_) => {
            let opened =
                if let Mode::Clone(remote) = &mode { download(out, remote, path)? } else { unlock(out, path, None)? };
            let Some((session, warnings)) = opened else { return Ok(()) };
            banner.extend(warnings);
            session
        }
    };
    shell::run(&mut session, out, &banner)
}

fn main() {
    #[cfg(target_os = "linux")]
    if std::env::args_os().nth(1).is_some_and(|arg| arg == "--internal-logind") {
        std::process::exit(if logind_helper::run().is_ok() { 0 } else { 1 });
    }
    let (mode, path) = parse_args();
    // Before any secret can enter the process.
    let mut warnings = harden::init().unwrap_or_else(|e| die(&e));
    if unsafe { libc::isatty(0) == 0 || libc::isatty(1) == 0 } {
        die("sejf needs a terminal");
    }
    term::lock_on_signals().unwrap_or_else(|e| die(&e.to_string()));
    clip::start_timer().unwrap_or_else(|e| die(&format!("cannot start clipboard timer: {e}")));
    term::start_watchdog().unwrap_or_else(|e| die(&format!("cannot start lock watchdog: {e}")));
    // Screen lock and suspend lock the vault at once.
    warnings.extend(logind::start());
    if let Some(reason) = logind::startup_message() {
        die(reason);
    }
    // A panic can originate on any thread or while a lock is held.
    std::panic::set_hook(Box::new(|_| unsafe { libc::_exit(1) }));

    let screen = term::Screen::enter().unwrap_or_else(|e| die(&format!("terminal: {e}")));
    let result = interact(&mut io::stdout(), mode, &path, warnings);
    secret::wipe();
    drop(screen);
    let clipboard_clean = clip::clear_now();
    if !clipboard_clean || clip::take_warning() {
        eprintln!("sejf: warning: the clipboard could not be cleared; it may still hold a secret");
    }

    match result {
        Ok(()) => println!("sejf: locked"),
        Err(e) if term::is_idle(&e) => println!("sejf: locked after idle time ({e})"),
        Err(e) if term::is_signal(&e) => println!("sejf: locked (signal)"),
        Err(e) if term::is_lock_event(&e) => println!("sejf: locked ({e})"),
        Err(e) => die(&term::clean(&e.to_string())),
    }
}
