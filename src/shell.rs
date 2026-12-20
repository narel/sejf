//! Built-in shell: prompt, line editor, pager and the commands.
//!
//! The terminal is in raw mode on the alternate screen, so lines end with
//! `\r\n` and there is no scrollback. All output goes through `page()`,
//! which cleans control characters, so vault or host data cannot send
//! escape sequences to the terminal.

use std::ffi::OsString;
use std::fs;
use std::io::{self, Read, Write};

use crate::host::Directory;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use crossterm::{
    cursor::{MoveTo, MoveToColumn},
    event::{Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers},
    queue,
    style::Print,
    terminal::{self, Clear, ClearType},
};
use unicode_width::{UnicodeWidthChar, UnicodeWidthStr};
use zeroize::Zeroizing;

use crate::session::{self, Session};
use crate::vault::{self, Vault, join};
use crate::{clip, editor, format, sync, term};

const HOST: &str = "host:";
const MAX_IMPORT: u64 = 8 << 20;
const MAX_IMPORT_FILES: usize = 10_000;
const MAX_DEPTH: usize = 32;

const COMMANDS: &[&str] = &[
    "cat", "cd", "clear", "clip", "cp", "devkey", "edit", "exit", "find", "grep", "help", "history", "info", "lock",
    "ls", "mkdir", "mv", "passwd", "pwd", "quit", "rekey", "rm", "sync", "tree", "vi", "vim",
];

const HELP: &[&str] = &[
    "ls [-l] [path]            list a directory",
    "tree [path]               show the tree",
    "cd [path], pwd            move around",
    "cat file...               print a file",
    "edit file                 open the editor (also: vi, vim); creates the file",
    "grep [-i] text [path]     search file contents",
    "find [path] [text]        list files whose path contains the text",
    "mkdir dir...              make a directory (an empty one lasts until you leave sejf)",
    "rm [-r] path...           delete (asks first for a directory or several files)",
    "mv from to                move or rename",
    "cp [-r] from to           copy",
    "  host:PATH is a path on the real disk, for cp and mv:",
    "    cp host:~/wifi.txt /home/wifi     import",
    "    cp /mail/gmail host:/tmp/g.txt    export (plaintext leaves the vault)",
    "clip file [key]           copy the first line, or the value of `key: value`",
    "                          (keys only above the first empty line)",
    "history file [n]          list old versions, or print version n",
    "passwd                    change the password",
    "rekey                     new data key and password (after a password leak)",
    "devkey [on|off|show]      device secret: a stolen server copy cannot be guessed",
    "                          (on and off re-key the vault)",
    "sync init REMOTE          set the remote: user@host:dir (sftp) or a local directory",
    "                          other devices then get the vault with `sejf clone REMOTE`",
    "sync                      download changes from other devices, merge, upload",
    "sync status               show the sync state",
    "sync ignore NAME          skip a remote file that cannot be read",
    "info                      vault and security status",
    "clear                     clear the screen",
    "lock, exit, quit          wipe the keys and leave",
];

type Lines = Result<Vec<String>, String>;

enum PrintError {
    Usage(String),
    Terminal(io::Error),
}
impl From<String> for PrintError {
    fn from(s: String) -> Self {
        Self::Usage(s)
    }
}
impl From<io::Error> for PrintError {
    fn from(e: io::Error) -> Self {
        Self::Terminal(e)
    }
}

struct Shell {
    cwd: String,
    /// Directory sejf was started in. Relative `host:` paths mean this.
    start_dir: PathBuf,
    /// In memory only. Never written to disk.
    history: Vec<String>,
    /// What Alt+. inserts. In memory only, like `history`.
    last_arg: Option<String>,
    banner: Vec<String>,
}

pub fn run(s: &mut Session, out: &mut impl Write, banner: &[String]) -> io::Result<()> {
    let start_dir = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/"));
    let mut sh = Shell { cwd: "/".into(), start_dir, history: Vec::new(), last_arg: None, banner: banner.to_vec() };
    let mut intro = sh.banner.clone();
    intro.push("type `help` for the commands".into());
    page(out, &intro)?;
    loop {
        if clip::take_warning() {
            page(
                out,
                &["Clipboard expiry could not replace the selection. Check your clipboard and its history.".into()],
            )?;
        }
        let line = sh.read_line(s, out)?;
        // A save that failed is tried again before anything else happens.
        if s.unsaved
            && let Err(e) = save(s)
        {
            page(out, &[format!("error: {e}")])?;
        }
        let leave = match line {
            None => true,
            Some(line) if line.trim().is_empty() => false,
            Some(line) => {
                if line.len() <= 1024
                    && matches!(line.split_whitespace().next(), Some("cd" | "ls" | "pwd" | "tree" | "help" | "info"))
                    && sh.history.last() != Some(&line)
                {
                    if sh.history.len() >= 64 {
                        sh.history.remove(0);
                    }
                    sh.history.push(line.clone());
                }
                sh.exec(s, out, &line)?
            }
        };
        let notes: Vec<String> = s.notes.drain(..).map(|n| format!("warning: {n}")).collect();
        page(out, &notes)?;
        if leave && (!s.unsaved || confirm(out, "changes that are not saved will be lost. Type yes to leave anyway: ")?)
        {
            return Ok(());
        }
    }
}

// ---------------------------------------------------------------- helpers

fn tokenize(line: &str) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quote = None;
    // An empty quoted string is still an argument.
    let mut started = false;
    for c in line.chars() {
        match quote {
            Some(q) if c == q => quote = None,
            Some(_) => cur.push(c),
            None if c == '"' || c == '\'' => {
                quote = Some(c);
                started = true;
            }
            None if c.is_whitespace() => {
                if started || !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                    started = false;
                }
            }
            None => cur.push(c),
        }
    }
    if quote.is_some() {
        return Err("unclosed quote".into());
    }
    if started || !cur.is_empty() {
        out.push(cur);
    }
    Ok(out)
}

/// A word that can be inserted into the line as it is, without quotes.
fn plain_word(w: &str) -> bool {
    !w.is_empty() && !w.chars().any(|c| c.is_whitespace() || c.is_control() || c == '"' || c == '\'')
}

/// What Alt+. inserts after a command that succeeded: its last argument,
/// quoted if needed, when all its arguments are paths. Other commands take
/// search text, which can be part of a secret.
fn recall_arg(cmd: &str, args: &[String]) -> Option<String> {
    if !matches!(cmd, "cd" | "ls" | "tree" | "mkdir" | "rm" | "mv" | "cp" | "cat" | "edit" | "vi" | "vim") {
        return None;
    }
    let arg = args.last()?;
    // Inserted again, a name given after `--` would become an option.
    if arg.starts_with('-') {
        None
    } else if plain_word(arg) {
        Some(arg.clone())
    } else if !arg.contains('\'') {
        Some(format!("'{arg}'"))
    } else if !arg.contains('"') {
        Some(format!("\"{arg}\""))
    } else {
        None
    }
}

/// Splits leading `-x` flags from the other arguments. `--` ends the flags.
fn split_flags<'a>(args: &'a [String], allowed: &str) -> Result<(Vec<char>, Vec<&'a str>), String> {
    let mut flags = Vec::new();
    let mut rest = Vec::new();
    let mut done = false;
    for a in args {
        if !done && a == "--" {
            done = true;
        } else if !done && a.len() > 1 && a.starts_with('-') {
            for c in a.chars().skip(1) {
                if !allowed.contains(c) {
                    return Err(format!("unknown option -{c}"));
                }
                flags.push(c);
            }
        } else {
            rest.push(a.as_str());
        }
    }
    Ok((flags, rest))
}

/// `Some` when the argument names a path on the real filesystem. The result
/// is absolute: a relative path is taken from `base`, the directory sejf was
/// started in, so the user always sees where plaintext goes.
fn parse_host(arg: &str, home: Option<&str>, base: &Path) -> Option<Result<PathBuf, String>> {
    let rest = arg.strip_prefix(HOST)?;
    Some(if rest.is_empty() {
        Err("host: needs a path".into())
    } else if matches!(rest.trim_end_matches('/').rsplit('/').next(), Some("." | "..")) {
        Err(format!("{rest}: give the directory name explicitly instead of a final . or .."))
    } else if rest == "~" || rest.starts_with("~/") {
        match home {
            Some(h) if !h.is_empty() => Ok(PathBuf::from(format!("{h}{}", &rest[1..]))),
            _ => Err("HOME is not set".into()),
        }
    } else {
        Ok(base.join(rest))
    })
}

/// Why `rm` must not remove this argument, if it must not.
fn rm_refusal(cwd: &str, arg: &str, path: &str) -> Option<String> {
    let bare = arg.trim_end_matches('/');
    if arg.is_empty() || bare == "." || bare == ".." || bare.ends_with("/.") || bare.ends_with("/..") {
        return Some(format!("refusing to remove `{arg}`: name the directory itself"));
    }
    if path == "/" {
        return Some("refusing to remove /".into());
    }
    if cwd == path || cwd.starts_with(&format!("{path}/")) {
        return Some(format!("refusing to remove {path}: you are in it; cd out first"));
    }
    None
}

/// The part of the line that fits on a `w` column screen with the cursor
/// in view, and the cursor column. Counts display width, so wide characters
/// do not move the cursor to the wrong place.
fn line_window(chars: &[char], cursor: usize, w: usize) -> (String, usize) {
    let width = |c: &char| c.width().unwrap_or(0);
    let room = w.saturating_sub(1).max(1);
    let mut col: usize = chars[..cursor].iter().map(width).sum();
    let mut off = 0;
    while col > room {
        col -= width(&chars[off]);
        off += 1;
    }
    let mut used = 0;
    let shown = chars[off..]
        .iter()
        .take_while(|c| {
            used += width(c);
            used <= room
        })
        .collect();
    (shown, col)
}

fn basename(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or("")
}

/// Path of `path` below `root`, without a leading slash.
fn relative<'a>(root: &str, path: &'a str) -> &'a str {
    if root == "/" { &path[1..] } else { path[root.len()..].trim_start_matches('/') }
}

/// A relative vault path that is safe to create below a host directory.
fn safe_rel(rel: &str) -> bool {
    !rel.is_empty() && rel.split('/').all(|c| !c.is_empty() && c != "." && c != ".." && !c.contains('\0'))
}

/// Keys are searched only above the first empty line, so a `pass:` line in
/// the notes below cannot be copied by mistake.
fn clip_value<'a>(text: &'a str, key: Option<&str>) -> Result<&'a str, &'static str> {
    let value = match key {
        None => text.lines().next().unwrap_or(""),
        Some(key) => {
            let mut matches = text
                .lines()
                .take_while(|l| !l.trim().is_empty())
                .filter_map(|line| line.split_once(':'))
                .filter(|(k, _)| k.trim().to_lowercase() == key.to_lowercase());
            let (_, value) = matches.next().ok_or("no such key above the first empty line")?;
            if matches.next().is_some() {
                return Err("duplicate clipboard field above the first empty line");
            }
            value.strip_prefix(' ').unwrap_or(value)
        }
    };
    (!value.is_empty()).then_some(value).ok_or("clipboard field is empty")
}

/// A value with a control character (a lone `\r`, ESC, ...) is not copied:
/// pasted into a shell or terminal it could run a command.
fn safe_to_paste(value: &str) -> bool {
    !value.chars().any(char::is_control)
}

fn grep_lines<'a>(path: &'a str, text: &'a str, pat: &str, ignore_case: bool) -> impl Iterator<Item = String> + 'a {
    let pat = if ignore_case { pat.to_lowercase() } else { pat.to_string() };
    text.lines()
        .enumerate()
        .filter(move |(_, l)| if ignore_case { l.to_lowercase().contains(&pat) } else { l.contains(&pat) })
        .map(move |(n, l)| format!("{path}:{}: {l}", n + 1))
}

fn tree_lines(root: &str, list: &dyn Fn(&str) -> Vec<(String, bool)>) -> Vec<String> {
    fn walk(
        dir: &str,
        prefix: &str,
        depth: usize,
        list: &dyn Fn(&str) -> Vec<(String, bool)>,
        out: &mut Vec<String>,
        counts: &mut (usize, usize),
    ) {
        let items = list(dir);
        for (i, (name, is_dir)) in items.iter().enumerate() {
            let last = i + 1 == items.len();
            let (branch, pad) = if last { ("└── ", "    ") } else { ("├── ", "│   ") };
            out.push(format!("{prefix}{branch}{name}{}", if *is_dir { "/" } else { "" }));
            if !*is_dir {
                counts.1 += 1;
                continue;
            }
            counts.0 += 1;
            if depth < 64 {
                walk(&join(dir, name), &format!("{prefix}{pad}"), depth + 1, list, out, counts);
            } else {
                out.push(format!("{prefix}  … depth limit reached"));
            }
        }
    }
    let mut out = vec![root.to_string()];
    let mut counts = (0, 0);
    walk(root, "", 0, list, &mut out, &mut counts);
    out.push(String::new());
    let dirs = if counts.0 == 1 { "1 directory".into() } else { format!("{} directories", counts.0) };
    out.push(format!("{dirs}, {}", plural(counts.1, "file")));
    out
}

fn fmt_time(secs: u64) -> String {
    let t = secs as libc::time_t;
    // SAFETY: `tm` is plain data and localtime_r only writes into it.
    let tm = unsafe {
        let mut tm: libc::tm = std::mem::zeroed();
        libc::localtime_r(&t, &mut tm);
        tm
    };
    format!("{:04}-{:02}-{:02} {:02}:{:02}", tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday, tm.tm_hour, tm.tm_min)
}

fn key_press(ev: Event) -> Option<KeyEvent> {
    match ev {
        Event::Key(k) if k.kind != KeyEventKind::Release => Some(k),
        _ => None,
    }
}

/// Screen rows a line takes when the terminal wraps it at `w` columns.
fn rows_needed(line: &str, w: usize) -> usize {
    line.width().max(1).div_ceil(w)
}

/// Prints lines, cleaned, and stops after each screenful.
fn page(out: &mut impl Write, lines: &[String]) -> io::Result<()> {
    let mut pager = Pager::new()?;
    for line in lines {
        if !pager.line(out, line)? {
            break;
        }
    }
    out.flush()
}

struct Pager {
    width: usize,
    rows: usize,
    used: usize,
}

impl Pager {
    fn new() -> io::Result<Self> {
        let (w, h) = terminal::size()?;
        Ok(Self { width: w.max(1) as usize, rows: (h.max(2) - 1) as usize, used: 0 })
    }

    fn line(&mut self, out: &mut impl Write, line: &str) -> io::Result<bool> {
        let line = term::clean(line);
        let need = rows_needed(&line, self.width);
        if self.used > 0 && self.used + need > self.rows {
            write!(out, "--more-- (q to stop)")?;
            out.flush()?;
            let stop = loop {
                let Some(k) = key_press(term::read_event()?) else { continue };
                let ctrl_c = k.code == KeyCode::Char('c') && k.modifiers.contains(KeyModifiers::CONTROL);
                break ctrl_c || matches!(k.code, KeyCode::Char('q') | KeyCode::Esc);
            };
            queue!(out, MoveToColumn(0), Clear(ClearType::CurrentLine))?;
            if stop {
                out.flush()?;
                return Ok(false);
            }
            self.used = 0;
        }
        write!(out, "{line}\r\n")?;
        self.used += need;

        Ok(true)
    }
}

/// Asks a question that must be answered with the word `yes`.
fn confirm(out: &mut impl Write, question: &str) -> io::Result<bool> {
    Ok(read_public(out, question)?.as_deref() == Some("yes"))
}

fn read_public(out: &mut impl Write, question: &str) -> io::Result<Option<String>> {
    write!(out, "{}", term::clean(question))?;
    out.flush()?;
    let mut answer = String::new();
    let mut overflow = false;
    loop {
        let event = term::read_event()?;
        if let Event::Paste(text) = &event {
            if text.chars().any(char::is_control) || answer.len() + text.len() > 128 {
                overflow = true;
            } else {
                answer.push_str(text);
                write!(out, "{}", term::clean(text))?;
                out.flush()?;
            }
            continue;
        }
        let Some(k) = key_press(event) else { continue };
        let ctrl = k.modifiers.contains(KeyModifiers::CONTROL);
        match k.code {
            KeyCode::Enter => break,
            KeyCode::Esc => {
                write!(out, "\r\n")?;
                return Ok(None);
            }
            KeyCode::Char('c' | 'd') if ctrl => {
                write!(out, "\r\n")?;
                return Ok(None);
            }
            KeyCode::Backspace => {
                if answer.pop().is_some() {
                    write!(out, "\x08 \x08")?;
                }
            }
            KeyCode::Char(c) if !ctrl && !c.is_control() && answer.len() < 128 => {
                answer.push(c);
                write!(out, "{c}")?;
            }
            KeyCode::Char(_) if !ctrl => overflow = true,
            _ => {}
        }
        out.flush()?;
    }
    write!(out, "\r\n")?;
    Ok((!overflow).then_some(answer))
}

fn clear_screen(out: &mut impl Write) -> io::Result<()> {
    queue!(out, Clear(ClearType::All), MoveTo(0, 0))?;
    out.flush()
}

/// What Tab can insert: where the replaced text starts (char index) and
/// the candidates with the char to add after a unique match.
fn completions(v: &Vault, cwd: &str, before: &[char]) -> (usize, Vec<(String, char)>) {
    let start = before.iter().rposition(|c| c.is_whitespace()).map_or(0, |i| i + 1);
    let token: String = before[start..].iter().collect();
    if start == 0 || before[..start].iter().all(|c| c.is_whitespace()) {
        let cmds = COMMANDS.iter().filter(|c| c.starts_with(&token));
        return (start, cmds.map(|c| (c.to_string(), ' ')).collect());
    }
    if token.starts_with(HOST) {
        return (start, Vec::new());
    }
    let (dir_part, prefix) = match token.rfind('/') {
        Some(i) => (&token[..=i], &token[i + 1..]),
        None => ("", &token[..]),
    };
    let name_start = before.len() - prefix.chars().count();
    let list = vault::resolve(cwd, if dir_part.is_empty() { "." } else { dir_part })
        .and_then(|dir| v.list(&dir))
        .unwrap_or_default();
    // Names that need quoting are left to the user.
    let found = list
        .into_iter()
        .filter(|(n, _)| n.starts_with(prefix) && plain_word(n))
        .map(|(n, is_dir)| (n, if is_dir { '/' } else { ' ' }))
        .collect();
    (name_start, found)
}

fn common_prefix(names: &[(String, char)]) -> Vec<char> {
    let mut prefix: Vec<char> = names[0].0.chars().collect();
    for (n, _) in &names[1..] {
        let same = prefix.iter().zip(n.chars()).take_while(|(a, b)| **a == *b).count();
        prefix.truncate(same);
    }
    prefix
}

// ------------------------------------------------------------- host files

fn open_host_file(path: &Path) -> Result<fs::File, String> {
    let (_parent, child) = Directory::parent_of(path).map_err(|e| e.to_string())?;
    let name = path.display();
    // O_NONBLOCK so opening a FIFO cannot hang; the type is checked on the fd.
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(child)
        .map_err(|e| format!("{name}: {e}"))?;
    Ok(file)
}

fn read_host_file(file: &fs::File) -> Result<Zeroizing<Vec<u8>>, String> {
    let name = "import";
    let meta = file.metadata().map_err(|e| format!("{name}: {e}"))?;
    if !meta.is_file() {
        return Err(format!("{name}: not a regular file"));
    }
    if meta.len() > MAX_IMPORT {
        return Err(format!("{name}: larger than 8 MiB"));
    }
    let mut buf = Zeroizing::new(Vec::with_capacity(meta.len() as usize + 1));
    file.take(MAX_IMPORT + 1).read_to_end(&mut buf).map_err(|e| format!("{name}: {e}"))?;
    if buf.len() as u64 > MAX_IMPORT {
        return Err(format!("{name}: larger than 8 MiB"));
    }
    Ok(buf)
}

fn write_host_file(path: &Path, data: &[u8]) -> Result<(), String> {
    write_host_file_with(path, |file| file.write_all(data))
}

fn write_host_file_with(path: &Path, write: impl FnOnce(&mut fs::File) -> io::Result<()>) -> Result<(), String> {
    let name = path.display();
    let (parent, child) = Directory::parent_of(path).map_err(|e| format!("{name}: {e}"))?;
    write_in_directory(&parent, &child, path, write)
}

fn write_in_directory(
    parent: &Directory,
    child: &Path,
    display: &Path,
    write: impl FnOnce(&mut fs::File) -> io::Result<()>,
) -> Result<(), String> {
    let name = display.display();
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(child)
        .map_err(|e| format!("{name}: {e}"))?;
    write(&mut file).and_then(|_| file.sync_all()).map_err(|e| {
        // We created the file (create_new), so it is ours to remove.
        match fs::remove_file(child) {
            Ok(()) => format!("{name}: {e}"),
            Err(cleanup) => format!("{name}: {e}. Partial plaintext may remain: {cleanup}"),
        }
    })?;
    parent.sync().map_err(|e| format!("plaintext at {name}, durability unconfirmed: {e}"))
}

/// Name a host file or directory gets in the vault.
fn host_name(host: &Path) -> Result<&str, String> {
    let name = host
        .file_name()
        .ok_or_else(|| format!("{}: give a file or directory name, not `/` or `..`", host.display()))?;
    name.to_str().ok_or_else(|| "the host file name is not UTF-8".into())
}

/// Names in a host directory. The directory is opened with O_NOFOLLOW, so a
/// symlink put in its place after our type check is not followed.
fn host_dir_names(dir: &Path) -> Result<Vec<OsString>, String> {
    let err = |e: io::Error| format!("{}: {e}", dir.display());
    let pinned = Directory::open(dir, false).map_err(err)?;
    let mut names = Vec::new();
    for entry in fs::read_dir(pinned.child(".".as_ref())).map_err(err)? {
        if names.len() >= MAX_IMPORT_FILES {
            return Err("directory exceeds entry limit".into());
        }
        names.push(entry.map_err(err)?.file_name());
    }
    names.sort();
    Ok(names)
}

/// Regular files below `dir` as (relative path, host path). Symlinks and
/// other file types are reported in `skipped`, not followed.
fn walk_host(
    dir: &Path,
    rel: &str,
    depth: usize,
    files: &mut Vec<(String, PathBuf)>,
    skipped: &mut Vec<String>,
    visited: &mut usize,
) -> Result<(), String> {
    if depth > MAX_DEPTH {
        return Err(format!("{}: directory tree is too deep", dir.display()));
    }
    for item in host_dir_names(dir)? {
        *visited += 1;
        if *visited > MAX_IMPORT_FILES {
            return Err("directory tree exceeds entry limit".into());
        }
        let path = dir.join(&item);
        let Some(name) = item.to_str().map(str::to_string) else {
            skipped.push(format!("skipped {}: name is not UTF-8", path.display()));
            continue;
        };
        let rel = if rel.is_empty() { name } else { format!("{rel}/{name}") };
        let kind = fs::symlink_metadata(&path).map_err(|e| format!("{}: {e}", path.display()))?.file_type();
        if kind.is_dir() {
            walk_host(&path, &rel, depth + 1, files, skipped, visited)?;
        } else if kind.is_file() {
            if files.len() == MAX_IMPORT_FILES {
                return Err(format!("more than {MAX_IMPORT_FILES} files"));
            }
            files.push((rel, path));
        } else {
            skipped.push(format!("skipped {}: not a regular file", path.display()));
        }
    }
    Ok(())
}

fn save(s: &mut Session) -> Result<(), String> {
    s.save().map_err(|e| {
        if s.unsaved {
            format!("THE CHANGE IS NOT SAVED TO DISK: {e} (the save is tried again before the next command)")
        } else {
            e
        }
    })
}

fn legacy_copy_notice(s: &Session) -> Option<String> {
    match s.has_legacy_copy() {
        Ok(false) => None,
        Ok(true) => Some("Original .legacy-* recovery copies still use their original credentials. Delete them after verifying recovery.".into()),
        Err(_) => Some("Could not check the vault directory for .legacy-* recovery copies. Check for copies that still use their original credentials.".into()),
    }
}

/// A bad remote file must not block sync for ever: tell the user the way out.
fn sync_hint(e: String) -> String {
    let name = e.split(':').next().unwrap_or("");
    if !e.starts_with(sync::REKEYED) && sync::valid_name(name).is_some() {
        format!("{e}; if that file is junk, `sync ignore {name}` skips it")
    } else {
        e
    }
}

fn plural(n: usize, what: &str) -> String {
    format!("{n} {what}{}", if n == 1 { "" } else { "s" })
}

// ------------------------------------------------------------------ shell

impl Shell {
    fn read_line(&self, s: &Session, out: &mut impl Write) -> io::Result<Option<String>> {
        let prompt: Vec<char> = format!("sejf:{}> ", term::clean(&self.cwd)).chars().collect();
        let mut buf: Vec<char> = Vec::new();
        let mut pos = 0;
        // Index into history; history.len() is the line being typed.
        let mut at = self.history.len();
        let mut draft: Vec<char> = Vec::new();
        loop {
            let w = terminal::size()?.0.max(2) as usize;
            // The typed text can hold names from the vault (Tab completion).
            let all: Vec<char> = prompt.iter().chain(&buf).map(|c| term::clean_char(*c)).collect();
            let (shown, col) = line_window(&all, prompt.len() + pos, w);
            queue!(out, MoveToColumn(0), Clear(ClearType::CurrentLine), Print(shown), MoveToColumn(col as u16))?;
            out.flush()?;

            let key = match term::read_event()? {
                Event::Paste(text) => {
                    // A paste can carry nested bracketed-paste markers; drop them whole.
                    let text = text.replace("\x1b[200~", "").replace("\x1b[201~", "");
                    for c in text.chars().filter(|c| !c.is_control()) {
                        buf.insert(pos, c);
                        pos += 1;
                    }
                    continue;
                }
                ev => match key_press(ev) {
                    Some(k) => k,
                    None => continue,
                },
            };
            if key.modifiers.contains(KeyModifiers::CONTROL) {
                match key.code {
                    KeyCode::Char('c') => {
                        write!(out, "^C\r\n")?;
                        buf.clear();
                        pos = 0;
                        at = self.history.len();
                    }
                    KeyCode::Char('d') if buf.is_empty() => {
                        write!(out, "\r\n")?;
                        return Ok(None);
                    }
                    KeyCode::Char('d') if pos < buf.len() => {
                        buf.remove(pos);
                    }
                    KeyCode::Char('l') => clear_screen(out)?,
                    KeyCode::Char('a') => pos = 0,
                    KeyCode::Char('e') => pos = buf.len(),
                    KeyCode::Char('u') => {
                        buf.drain(..pos);
                        pos = 0;
                    }
                    KeyCode::Char('k') => buf.truncate(pos),
                    KeyCode::Char('w') => {
                        let mut start = pos;
                        while start > 0 && buf[start - 1].is_whitespace() {
                            start -= 1;
                        }
                        while start > 0 && !buf[start - 1].is_whitespace() {
                            start -= 1;
                        }
                        buf.drain(start..pos);
                        pos = start;
                    }
                    _ => {}
                }
                continue;
            }
            match key.code {
                KeyCode::Enter => {
                    write!(out, "\r\n")?;
                    return Ok(Some(buf.into_iter().collect()));
                }
                KeyCode::Char('.') if key.modifiers.contains(KeyModifiers::ALT) => {
                    if let Some(arg) = &self.last_arg {
                        buf.splice(pos..pos, arg.chars());
                        pos += arg.chars().count();
                    }
                }
                KeyCode::Char(c) if !c.is_control() => {
                    buf.insert(pos, c);
                    pos += 1;
                }
                KeyCode::Backspace if pos > 0 => {
                    pos -= 1;
                    buf.remove(pos);
                }
                KeyCode::Delete if pos < buf.len() => {
                    buf.remove(pos);
                }
                KeyCode::Left => pos = pos.saturating_sub(1),
                KeyCode::Right => pos = (pos + 1).min(buf.len()),
                KeyCode::Home => pos = 0,
                KeyCode::End => pos = buf.len(),
                KeyCode::Up if at > 0 => {
                    if at == self.history.len() {
                        draft = buf.clone();
                    }
                    at -= 1;
                    buf = self.history[at].chars().collect();
                    pos = buf.len();
                }
                KeyCode::Down if at < self.history.len() => {
                    at += 1;
                    buf = match self.history.get(at) {
                        Some(h) => h.chars().collect(),
                        None => draft.clone(),
                    };
                    pos = buf.len();
                }
                KeyCode::Tab => {
                    let (start, found) = completions(&s.vault, &self.cwd, &buf[..pos]);
                    let insert: Vec<char> = match found.as_slice() {
                        [] => continue,
                        [(name, end)] => name.chars().chain([*end]).collect(),
                        many => {
                            let names: Vec<String> =
                                many.iter().map(|(n, e)| format!("{n}{}", if *e == '/' { "/" } else { "" })).collect();
                            write!(out, "\r\n")?;
                            page(out, &[names.join("  ")])?;
                            common_prefix(many)
                        }
                    };
                    buf.splice(start..pos, insert.iter().copied());
                    pos = start + insert.len();
                }
                _ => {}
            }
        }
    }

    /// Returns true when the shell should exit.
    fn exec(&mut self, s: &mut Session, out: &mut impl Write, line: &str) -> io::Result<bool> {
        self.last_arg = None;
        let args = match tokenize(line) {
            Ok(a) => a,
            Err(e) => {
                page(out, &[format!("error: {e}")])?;
                return Ok(false);
            }
        };
        let Some((cmd, args)) = args.split_first() else { return Ok(false) };
        if s.unsaved && matches!(cmd.as_str(), "sync" | "rekey" | "devkey" | "passwd") {
            page(out, &["Save pending changes before syncing or changing credentials.".into()])?;
            return Ok(false);
        }
        let result = match cmd.as_str() {
            "exit" | "quit" | "lock" => return Ok(true),
            "clear" => {
                self.history.clear();
                clear_screen(out)?;
                return Ok(false);
            }
            "cat" | "grep" => match self.print_entries(s, cmd, args, out) {
                Ok(()) => Ok(Vec::new()),
                Err(PrintError::Usage(message)) => Err(message),
                Err(PrintError::Terminal(e)) => return Err(e),
            },
            "edit" | "vi" | "vim" => self.edit(s, out, args)?,
            "rm" => self.rm(s, out, args)?,
            "cp" => self.copy_or_move(s, out, args, false)?,
            "mv" => self.copy_or_move(s, out, args, true)?,
            "passwd" => self.passwd(s, out)?,
            "rekey" => self.rekey(s, out, None)?,
            "devkey" => match args.first().map(String::as_str) {
                None => Ok(vec![format!("device secret: {}", if s.uses_device_secret() { "on" } else { "off" })]),
                Some("on") => self.rekey(s, out, Some(true))?,
                Some("off") => self.rekey(s, out, Some(false))?,
                Some("show") => self.show_device_secret(s, out)?,
                Some(_) => Err("usage: devkey [on|off|show]".into()),
            },
            "sync" if args.is_empty() => {
                // The sftp helper can take a while and the screen would look frozen.
                write!(out, "syncing...\r\n")?;
                out.flush()?;
                self.sync_and_follow_rekey(s, out)?
            }
            _ => self.command(s, cmd, args),
        };
        // A failed command can hold a mistaken paste, such as `cd <password>`.
        if result.is_ok() {
            self.last_arg = recall_arg(cmd, args);
        }
        // A sync, rm or mv can remove the directory we are in.
        if !s.vault.is_dir(&self.cwd) {
            self.cwd = "/".into();
        }
        match result {
            Ok(lines) => {
                if matches!(cmd.as_str(), "cp" | "mv") {
                    let end = lines.iter().take_while(|line| line.starts_with("skipped ")).count();
                    page(out, &lines[..end])?;
                    for status in &lines[end..] {
                        write!(out, "{}\r\n", term::clean(status))?;
                    }
                    out.flush()?;
                } else {
                    page(out, &lines)?;
                }
                let revealed_factor = s.uses_device_secret()
                    && (cmd == "rekey" || (cmd == "devkey" && args.first().is_some_and(|a| a == "on" || a == "show")));
                if revealed_factor {
                    write!(out, "Press Enter to clear the device secret.")?;
                    out.flush()?;
                    while !key_press(term::read_event()?).is_some_and(|k| k.code == KeyCode::Enter) {}
                    clear_screen(out)?;
                }
            }
            Err(e) => page(out, &[format!("error: {e}")])?,
        }
        Ok(false)
    }

    fn print_entries(&self, s: &Session, cmd: &str, args: &[String], out: &mut impl Write) -> Result<(), PrintError> {
        let mut pager = Pager::new()?;
        match cmd {
            "cat" => {
                let (_, files) = split_flags(args, "")?;
                if files.is_empty() {
                    return Err(PrintError::Usage("usage: cat file...".into()));
                }
                for file in files {
                    let path = self.path(file)?;
                    let text = s.vault.read(&path)?;
                    for line in text.lines() {
                        if !pager.line(out, line)? {
                            return Ok(());
                        }
                    }
                }
            }
            _ => {
                let (flags, rest) = split_flags(args, "i")?;
                let (pat, path) = match rest.as_slice() {
                    [pat] => (*pat, self.cwd.clone()),
                    [pat, path] => (*pat, self.path(path)?),
                    _ => return Err(PrintError::Usage("usage: grep [-i] text [path]".into())),
                };
                if !s.vault.is_file(&path) && !s.vault.is_dir(&path) {
                    return Err(PrintError::Usage(format!("{path}: no such path")));
                }
                for e in s.vault.files_under(&path) {
                    let text = e.content.open();
                    if vault::is_binary(&text) {
                        continue;
                    }
                    for line in grep_lines(&e.path, &text, pat, !flags.is_empty()) {
                        if !pager.line(out, &line)? {
                            return Ok(());
                        }
                    }
                }
            }
        }
        out.flush()?;
        Ok(())
    }

    fn path(&self, arg: &str) -> Result<String, String> {
        vault::resolve(&self.cwd, arg)
    }

    fn edit(&mut self, s: &mut Session, out: &mut impl Write, args: &[String]) -> io::Result<Lines> {
        let [arg] = args else { return Ok(Err("usage: edit file".into())) };
        let path = match self.path(arg) {
            Ok(p) => p,
            Err(e) => return Ok(Err(e)),
        };
        if s.vault.is_dir(&path) {
            return Ok(Err(format!("{path}: is a directory")));
        }
        let text = if s.vault.is_file(&path) {
            match s.vault.read(&path) {
                Ok(t) => t,
                Err(e) => return Ok(Err(e)),
            }
        } else {
            Zeroizing::new(String::new())
        };
        // One history entry per editing session, however often `:w` is used.
        let mut in_history = false;
        let result = editor::edit(&term::clean(&path), &text, out, &mut |t: &str| {
            let same = s.vault.entry(&path).is_some_and(|e| *e.content.open() == t);
            // Unchanged text makes no new generation. But if an earlier save
            // failed, the text is only in memory and must be saved now.
            if same && !s.unsaved {
                return Ok(());
            }
            if !same {
                if in_history {
                    s.vault.rewrite(&path, t)?;
                } else {
                    s.vault.write(&path, t)?;
                }
                in_history = true;
            }
            save(s)
        });
        // Do not leave the file content on the screen.
        clear_screen(out)?;
        result.map(|_| Ok(Vec::new()))
    }

    /// Asks for the current password and checks it. `Ok(Err(..))` is a
    /// message for the user.
    fn confirm_password(s: &Session, out: &mut impl Write) -> io::Result<Result<Zeroizing<String>, String>> {
        let Some(current) = term::read_password(out, "Current password: ")? else {
            return Ok(Err("cancelled; nothing changed".into()));
        };
        write!(out, "Deriving key...\r\n")?;
        out.flush()?;
        let checked = s.check_password(current.as_bytes());
        Ok(checked.map(|_| current).map_err(|e| format!("{e}; nothing changed")))
    }

    /// New data key and password. `device` turns the device secret on or
    /// off; `None` keeps the current mode.
    fn rekey(&mut self, s: &mut Session, out: &mut impl Write, device: Option<bool>) -> io::Result<Lines> {
        let use_device = device.unwrap_or(s.uses_device_secret());
        // A recovery command must never publish another snapshot under the old key.
        let current = match Self::confirm_password(s, out)? {
            Ok(current) => current,
            Err(e) => return Ok(Err(e)),
        };
        let mut preview = None;
        if let Some(spec) = &s.state.remote {
            write!(
                out,
                "After a leak or a stolen device, press Enter to rotate offline. Someone with the old key can change remote entries.\r\n"
            )?;
            if confirm(
                out,
                "For a routine rotation, type yes to preview remote edits, or press Enter to rotate offline: ",
            )? {
                let staged = s
                    .sync_dir()
                    .and_then(|dir| sync::open_remote(spec, &dir))
                    .and_then(|remote| sync::download_only(s, remote.as_ref()));
                let staged = match staged {
                    Ok(staged) => staged,
                    Err(e) => return Ok(Err(format!("Download stopped. The local vault is unchanged. {e}"))),
                };
                let changes = staged.vault.changes_from(&s.vault);
                let mut pager = Pager::new()?;
                if changes.is_empty() {
                    write!(out, "No credential paths changed.\r\n")?;
                }
                for change in
                    changes.into_iter().chain(staged.report.conflicts.iter().map(|p| format!("conflict: {p}")))
                {
                    if !pager.line(out, &change)? {
                        return Ok(Err("rotation cancelled. Preview discarded".into()));
                    }
                }
                if !confirm(out, "Trust these remote edits and rotate? Type yes to continue: ")? {
                    return Ok(Err("rotation cancelled. Preview discarded".into()));
                }
                preview = Some(staged);
            }
        }
        let Some(new) = term::new_password(out)? else {
            return Ok(Err("rotation cancelled. The current key still opens the vault".into()));
        };
        if *new == *current {
            // Other devices accept the new key only with a password that
            // someone who has the old one cannot know.
            return Ok(Err(
                "the new password must differ from the current one. The current key still opens the vault".into()
            ));
        }
        write!(out, "Deriving key...\r\n")?;
        out.flush()?;
        let done = match preview {
            Some(preview) => preview.rotate(s, new.as_bytes(), use_device),
            None => s.rekey(new.as_bytes(), use_device),
        };
        Ok(done.map(|code| {
            let mut lines = vec!["the vault has a new data key and a new password".to_string()];
            if let Some(code) = code {
                lines.push("device secret (other devices and `clone` ask for it; write it down):".into());
                lines.push(format!("  {}", *code));
                lines.push("keep the .key file out of synced folders and out of the backup of the vault".into());
            }
            lines.push("now run `sync` here, then `sync` on every other device and enter the new password".into());
            lines.extend(legacy_copy_notice(s));
            lines.push("copies made before this still open with the old password:".into());
            lines.push("if it leaked, change the passwords that are stored in the vault".into());
            lines
        }))
    }

    fn show_device_secret(&mut self, s: &mut Session, out: &mut impl Write) -> io::Result<Lines> {
        if !s.uses_device_secret() {
            return Ok(Err("this vault has no device secret; `devkey on` adds one".into()));
        }
        if let Err(e) = Self::confirm_password(s, out)? {
            return Ok(Err(e));
        }
        Ok(s.device_secret().map(|secret| match secret {
            Some(secret) => vec![format!("device secret: {}", &*session::encode_device_secret(&secret))],
            None => vec!["this vault has no device secret".into()],
        }))
    }

    /// Runs a sync. If another device re-keyed the vault, asks for the new
    /// password (and device secret), takes the new key and syncs again.
    fn sync_and_follow_rekey(&mut self, s: &mut Session, out: &mut impl Write) -> io::Result<Lines> {
        let first = self.sync(s, &[]);
        let Some(name) = first.as_ref().err().and_then(|e| e.strip_prefix(sync::REKEYED)) else {
            return Ok(first);
        };
        let fetched = s
            .state
            .remote
            .clone()
            .ok_or_else(|| "no remote".to_string())
            .and_then(|spec| sync::open_remote(&spec, &s.sync_dir()?))
            .and_then(|remote| remote.get(name));
        let data = match fetched {
            Ok(data) => data,
            Err(e) => return Ok(Err(e)),
        };
        let needs_secret = match format::Header::parse(&data) {
            Ok((header, _)) => {
                if let Some(notice) = header.cost_notice() {
                    page(out, &[notice])?;
                }
                header.needs_device_secret()
            }
            Err(e) => return Ok(Err(format!("{name}: {e}"))),
        };
        write!(out, "A remote revision cannot be authenticated with this key. If you re-keyed\r\n")?;
        write!(out, "on another device, enter its new password. Otherwise press Esc.\r\n")?;
        let Some(password) = term::read_password(out, "New password: ")? else {
            return Ok(Err("cancelled; nothing changed".into()));
        };
        let secret = if needs_secret {
            let Some(text) = term::read_password(out, "Device secret (from `devkey show` there): ")? else {
                return Ok(Err("cancelled; nothing changed".into()));
            };
            match session::decode_device_secret(&text) {
                Ok(secret) => Some(secret),
                Err(e) => return Ok(Err(format!("{e}; nothing changed"))),
            }
        } else {
            None
        };
        write!(out, "Deriving key...\r\n")?;
        out.flush()?;
        let mut adopted = s.adopt(Some(name), None, &data, password.as_bytes(), secret.as_deref());
        if adopted.as_ref().err().is_some_and(|e| e == session::VERIFY_ROTATION) {
            let Some(id) = read_public(out, "Type the key fingerprint from info on the trusted device: ")? else {
                return Ok(Err("cancelled".into()));
            };
            adopted = s.adopt(Some(name), Some(&id), &data, password.as_bytes(), secret.as_deref());
        }
        let merge = match adopted {
            Ok(merge) => merge,
            Err(e) => return Ok(Err(e)),
        };
        for path in merge.conflicts {
            page(out, &[format!("conflict during key adoption: {path}. Inspect the entry and its history.")])?;
        }
        write!(out, "this device now uses the new key; syncing again...\r\n")?;
        out.flush()?;
        Ok(self.sync(s, &[]))
    }

    fn passwd(&mut self, s: &mut Session, out: &mut impl Write) -> io::Result<Lines> {
        let cancelled = || Ok(Err("cancelled; nothing changed".to_string()));
        let Some(current) = term::read_password(out, "Current password: ")? else { return cancelled() };
        write!(out, "Deriving key...\r\n")?;
        out.flush()?;
        if let Err(e) = s.check_password(current.as_bytes()) {
            return Ok(Err(format!("{e}; nothing changed")));
        }
        let Some(new) = term::new_password(out)? else {
            return cancelled();
        };
        if *new == *current {
            return Ok(Err("that is the current password; nothing changed".into()));
        }
        write!(out, "Deriving key...\r\n")?;
        out.flush()?;
        let changed = s.change_password(new.as_bytes());
        Ok(changed.map(|_| {
            let mut lines = vec!["password changed".into()];
            lines.extend(legacy_copy_notice(s));
            lines.push("old revisions on the sync remote still open with the old password".into());
            lines
        }))
    }

    fn command(&mut self, s: &mut Session, cmd: &str, args: &[String]) -> Lines {
        match cmd {
            "help" => Ok(HELP.iter().map(|l| l.to_string()).collect()),
            "pwd" => Ok(vec![self.cwd.clone()]),
            "cd" => {
                let (_, rest) = split_flags(args, "")?;
                let path = match rest.as_slice() {
                    [] => "/".to_string(),
                    [dir] => self.path(dir)?,
                    _ => return Err("usage: cd [path]".into()),
                };
                if !s.vault.is_dir(&path) {
                    return Err(format!("{path}: not a directory"));
                }
                self.cwd = path;
                Ok(Vec::new())
            }
            "ls" => self.ls(s, args),
            "tree" => {
                let (_, rest) = split_flags(args, "")?;
                let path = match rest.as_slice() {
                    [] => self.cwd.clone(),
                    [dir] => self.path(dir)?,
                    _ => return Err("usage: tree [path]".into()),
                };
                if s.vault.is_file(&path) {
                    return Ok(vec![path]);
                }
                if !s.vault.is_dir(&path) {
                    return Err(format!("{path}: no such file or directory"));
                }
                Ok(tree_lines(&path, &|dir| s.vault.list(dir).unwrap_or_default()))
            }
            "find" => {
                let (_, rest) = split_flags(args, "")?;
                let (dir, text) = match rest.as_slice() {
                    [] => (self.cwd.clone(), String::new()),
                    [text] => (self.cwd.clone(), text.to_lowercase()),
                    [dir, text] => (self.path(dir)?, text.to_lowercase()),
                    _ => return Err("usage: find [path] [text]".into()),
                };
                if !s.vault.is_dir(&dir) {
                    return Err(format!("{dir}: not a directory"));
                }
                let files = s.vault.files_under(&dir);
                Ok(files.iter().filter(|e| e.path.to_lowercase().contains(&text)).map(|e| e.path.clone()).collect())
            }
            "mkdir" => {
                // `-p` is what mkdir always does here; accept it, do not
                // make a directory called "-p".
                let (_, dirs) = split_flags(args, "p")?;
                if dirs.is_empty() {
                    return Err("usage: mkdir dir...".into());
                }
                for a in dirs {
                    s.vault.mkdir(&self.path(a)?)?;
                }
                Ok(Vec::new())
            }
            "clip" => {
                let (file, key) = match args {
                    [file] => (file, None),
                    [file, key] => (file, Some(key.as_str())),
                    _ => return Err("usage: clip file [key]".into()),
                };
                let text = s.vault.read(&self.path(file)?)?;
                let value = clip_value(&text, key)?;
                if !safe_to_paste(value) {
                    return Err("not copied: the value has a control character, and pasting it into a shell \
                                could run a command. Fix the entry in the editor."
                        .into());
                }
                clip::copy(value.as_bytes())?;
                Ok(vec!["copied for 30 s. Clipboard managers may keep a copy".into()])
            }
            "history" => {
                let (file, n) = match args {
                    [file] => (file, None),
                    [file, n] => (file, Some(n.parse::<usize>().map_err(|_| "version must be a number")?)),
                    _ => return Err("usage: history file [n]".into()),
                };
                let path = self.path(file)?;
                let e = s.vault.entry(&path).ok_or(format!("{path}: no such file"))?;
                // Version 0 is the current content, 1 the one before it.
                let old = |n: usize| e.history.len().checked_sub(n).and_then(|i| e.history.get(i));
                match n {
                    Some(n) => {
                        let stored = match n {
                            0 => e.content.open(),
                            n => old(n).ok_or(format!("{path}: no version {n}"))?.content.open(),
                        };
                        if vault::is_binary(&stored) {
                            return Err(format!("{path}: version {n} is a binary file"));
                        }
                        Ok(stored.lines().map(str::to_string).collect())
                    }
                    None => {
                        let mut lines = vec![format!(
                            "0  {}  {:>7} bytes  (current)",
                            fmt_time(e.mtime),
                            vault::stored_size(&e.content.open())
                        )];
                        for n in 1..=e.history.len() {
                            let v = &e.history[e.history.len() - n];
                            lines.push(format!(
                                "{n}  {}  {:>7} bytes",
                                fmt_time(v.mtime),
                                vault::stored_size(&v.content.open())
                            ));
                        }
                        Ok(lines)
                    }
                }
            }
            "sync" => self.sync(s, args),
            "info" => {
                let mut lines = vec![
                    format!("vault:       {}", fs::canonicalize(&s.path).as_deref().unwrap_or(&s.path).display()),
                    format!(
                        "key fingerprint: {}",
                        crate::secret::fingerprint(&crate::secret::data_key())
                            .as_bytes()
                            .chunks(4)
                            .map(|g| std::str::from_utf8(g).unwrap())
                            .collect::<Vec<_>>()
                            .join("-")
                    ),
                    format!("generation:  {}", s.vault.generation),
                    format!("last writer: device {} at {}", s.vault.device, fmt_time(s.vault.written)),
                    format!("this device: {}", s.state.device),
                    format!("remote:      {}", s.state.remote.as_deref().unwrap_or("(none)")),
                ];
                lines.extend(self.banner.iter().cloned());
                Ok(lines)
            }
            _ => Err(format!("unknown command: {cmd} (try `help`)")),
        }
    }

    fn ls(&self, s: &Session, args: &[String]) -> Lines {
        let (flags, paths) = split_flags(args, "l")?;
        let long = !flags.is_empty();
        if paths.len() > 1 {
            return Err("usage: ls [-l] [path]".into());
        }
        let path = self.path(paths.first().copied().unwrap_or("."))?;
        let file_line = |path: &str, name: &str| match s.vault.entry(path) {
            Some(e) if long => {
                let stored = e.content.open();
                let kind = if vault::is_binary(&stored) { 'b' } else { '-' };
                format!("{kind} {:>7}  {}  {name}", vault::stored_size(&stored), fmt_time(e.mtime))
            }
            _ => name.to_string(),
        };
        if s.vault.is_file(&path) {
            return Ok(vec![file_line(&path, &path)]);
        }
        if !s.vault.is_dir(&path) {
            return Err(format!("{path}: no such file or directory"));
        }
        let mut lines = Vec::new();
        for (name, is_dir) in s.vault.list(&path)? {
            lines.push(match (is_dir, long) {
                (true, true) => format!("d {:>7}  {:16}  {name}/", "", ""),
                (true, false) => format!("{name}/"),
                (false, _) => file_line(&join(&path, &name), &name),
            });
        }
        Ok(lines)
    }

    fn sync(&mut self, s: &mut Session, args: &[String]) -> Lines {
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        match args.as_slice() {
            [] => {
                let spec = s.state.remote.clone().ok_or("no remote; run `sync init user@host:dir`")?;
                let remote = sync::open_remote(&spec, &s.sync_dir()?)?;
                let r = sync::sync(s, remote.as_ref()).map_err(sync_hint)?;
                let mut lines = Vec::new();
                if r.rolled_back {
                    lines.push(
                        "warning: the remote had newer edits made by this device: this vault file was restored \
                         from an old copy. Nothing was dropped; check the conflicts below and `history`."
                            .into(),
                    );
                }
                if r.stale > 0 {
                    lines.push(format!(
                        "ignored {} written with an old key; sync those devices and enter the new password there",
                        plural(r.stale, "revision")
                    ));
                }
                lines.push(format!(
                    "downloaded {}, {}, removed {}",
                    plural(r.downloaded, "revision"),
                    if r.uploaded { "uploaded a new revision" } else { "nothing to upload" },
                    plural(r.removed, "old remote file"),
                ));
                for c in &r.conflicts {
                    lines.push(format!(
                        "conflict: {c} (inspect history and .conflict files. Only ten historical versions are kept)"
                    ));
                }
                Ok(lines)
            }
            ["init", spec] => {
                // Check the spec now, so a bad one is never stored. This is
                // the only place that creates the remote directory.
                let remote = sync::open_remote(spec, &s.sync_dir()?)?;
                let found = sync::init_remote(remote.as_ref())?;
                if s.state.remote.as_deref() != Some(spec) {
                    s.state.seen.clear();
                    s.state.ignored.clear();
                    s.state.covering = None;
                    s.state.synced_generation = 0;
                }
                s.state.remote = Some(spec.to_string());
                s.save_state()?;
                Ok(vec![format!("remote set to {spec}; it holds {}; run `sync`", plural(found, "revision"))])
            }
            ["ignore", name] => {
                if sync::valid_name(name).is_none() {
                    return Err("that is not a revision file name".into());
                }
                if !s.state.ignored.iter().any(|n| n == name) {
                    s.state.ignored.push(name.to_string());
                    s.save_state()?;
                }
                Ok(vec![format!("{name} is skipped from now on; run `sync`")])
            }
            ["status"] => Ok(vec![
                format!("remote:            {}", s.state.remote.as_deref().unwrap_or("(none)")),
                format!("local generation:  {}", s.vault.generation),
                format!("synced generation: {}", s.state.synced_generation),
                if s.state.remote.is_some() && s.state.synced_generation == s.vault.generation {
                    "no local changes since the last sync".into()
                } else {
                    "local changes are not synced".into()
                },
            ]),
            _ => Err("usage: sync | sync init <remote> | sync status | sync ignore <name>".into()),
        }
    }

    fn rm(&mut self, s: &mut Session, out: &mut impl Write, args: &[String]) -> io::Result<Lines> {
        let plan = || -> Result<(bool, Vec<String>, usize), String> {
            let (flags, paths) = split_flags(args, "rR")?;
            if paths.is_empty() {
                return Err("usage: rm [-r] path...".into());
            }
            let recursive = !flags.is_empty();
            let (mut targets, mut files) = (Vec::new(), 0);
            for arg in paths {
                let path = self.path(arg)?;
                if let Some(why) = rm_refusal(&self.cwd, arg, &path) {
                    return Err(why);
                }
                if s.vault.is_dir(&path) && !recursive {
                    return Err(format!("{path}: is a directory (use rm -r)"));
                }
                if !s.vault.is_dir(&path) && !s.vault.is_file(&path) {
                    return Err(format!("{path}: no such file or directory"));
                }
                targets.push(path);
            }
            targets.sort();
            let mut disjoint: Vec<String> = Vec::new();
            for path in targets {
                if disjoint.iter().any(|p| path == *p || path.starts_with(&format!("{p}/"))) {
                    continue;
                }
                files += s.vault.files_under(&path).len();
                disjoint.push(path);
            }
            Ok((recursive, disjoint, files))
        };
        let (recursive, targets, files) = match plan() {
            Ok(plan) => plan,
            Err(e) => return Ok(Err(e)),
        };
        // A removed entry loses its history too, and the backup file holds
        // only the save before this one.
        let question = format!("this removes {} and their history. Type yes to go on: ", plural(files, "file"));
        if (targets.len() > 1 || recursive) && !confirm(out, &question)? {
            return Ok(Err("cancelled; nothing was removed".into()));
        }
        let mut staged = s.vault.clone();
        let mut removed = 0;
        for target in &targets {
            match staged.remove(target, recursive) {
                Ok(n) => removed += n,
                Err(e) => return Ok(Err(e)),
            }
        }
        s.vault = staged;
        Ok(if removed > 0 { save(s) } else { Ok(()) }.map(|_| vec![format!("removed {}", plural(removed, "file"))]))
    }

    /// The question to ask before an export that is easy to regret.
    fn export_question(&self, args: &[String], is_move: bool) -> Result<Option<String>, String> {
        let (_, paths) = split_flags(args, if is_move { "" } else { "rR" })?;
        let [src, dst] = paths.as_slice() else { return Ok(None) };
        let home = std::env::var("HOME").ok();
        if parse_host(src, home.as_deref(), &self.start_dir).is_some() {
            return Ok(None);
        }
        let Some(host) = parse_host(dst, home.as_deref(), &self.start_dir) else { return Ok(None) };
        let (host, from) = (host?, self.path(src)?);
        Ok(if is_move {
            Some(format!(
                "{from} and its history leave the vault; only the plaintext at {} stays. Type yes to go on: ",
                host.display()
            ))
        } else if from == "/" {
            Some(format!("this writes the WHOLE vault as plaintext to {}. Type yes to go on: ", host.display()))
        } else {
            None
        })
    }

    fn copy_or_move(
        &mut self,
        s: &mut Session,
        out: &mut impl Write,
        args: &[String],
        is_move: bool,
    ) -> io::Result<Lines> {
        let question = match self.export_question(args, is_move) {
            Ok(question) => question,
            Err(e) => return Ok(Err(e)),
        };
        if let Some(question) = question
            && !confirm(out, &question)?
        {
            return Ok(Err("cancelled; nothing changed".into()));
        }
        Ok(self.do_copy_or_move(s, args, is_move))
    }

    fn do_copy_or_move(&mut self, s: &mut Session, args: &[String], is_move: bool) -> Lines {
        let (flags, paths) = split_flags(args, if is_move { "" } else { "rR" })?;
        let [src, dst] = paths.as_slice() else {
            return Err(if is_move { "usage: mv from to" } else { "usage: cp [-r] from to" }.into());
        };
        let recursive = !flags.is_empty();
        let home = std::env::var("HOME").ok();
        let host = |arg| parse_host(arg, home.as_deref(), &self.start_dir);
        match (host(src), host(dst)) {
            (Some(_), Some(_)) => Err("host: to host: is not supported; use the system shell".into()),
            (Some(host), None) => self.host_transfer(s, &host?, &self.path(dst)?, recursive, is_move, true),
            (None, Some(host)) => self.host_transfer(s, &host?, &self.path(src)?, recursive, is_move, false),
            (None, None) => {
                let (from, to) = (self.path(src)?, self.path(dst)?);
                if is_move {
                    s.vault.rename(&from, &to)?;
                } else {
                    self.copy(s, &from, &to, recursive)?;
                }
                save(s)?;
                Ok(Vec::new())
            }
        }
    }

    fn copy(&self, s: &mut Session, from: &str, to: &str, recursive: bool) -> Result<(), String> {
        let v = &mut s.vault;
        let into_dir = v.is_dir(to);
        let base = if into_dir && from != "/" { join(to, basename(from)) } else { to.to_string() };
        let mut copies: Vec<(String, Zeroizing<String>)> = Vec::new();
        if v.is_file(from) {
            copies.push((base, v.read_stored(from)?));
        } else if v.is_dir(from) {
            if !recursive {
                return Err(format!("{from}: is a directory (use cp -r)"));
            }
            if from == "/" || base == from || base.starts_with(&format!("{from}/")) {
                return Err("cannot copy a directory into itself".into());
            }
            for e in v.files_under(from) {
                copies.push((join(&base, relative(from, &e.path)), e.content.open()));
            }
        } else {
            return Err(format!("{from}: no such file or directory"));
        }
        // Never overwrite: an edit should be a choice, not a side effect of cp.
        if let Some((target, _)) = copies.iter().find(|(t, _)| v.is_file(t) || v.is_dir(t)) {
            return Err(format!("{target}: already exists"));
        }
        // All or nothing: a later write can fail when a parent is a file.
        let mut staged = v.clone();
        for (target, text) in &copies {
            staged.write_stored(target, text)?;
        }
        *v = staged;
        Ok(())
    }

    fn host_transfer(
        &self,
        s: &mut Session,
        host: &Path,
        vault: &str,
        recursive: bool,
        moving: bool,
        import: bool,
    ) -> Lines {
        let parent = host.parent().unwrap_or(host);
        let base = Directory::user_base(parent, false).map_err(|e| format!("{}: {e}", parent.display()))?;
        let path = base.child(host.file_name().unwrap_or(".".as_ref()));
        let result = if import {
            self.import(s, &path, vault, recursive, moving)
        } else {
            self.export(s, vault, &path, recursive, moving)
        };
        let anchor = base.child("".as_ref());
        let prefix = format!("{}/", anchor.display().to_string().trim_end_matches('/'));
        let display =
            |line: String| line.replace(&prefix, &format!("{}/", parent.display().to_string().trim_end_matches('/')));
        result.map(|lines| lines.into_iter().map(display).collect()).map_err(display)
    }

    fn import(&self, s: &mut Session, host: &Path, to: &str, recursive: bool, is_move: bool) -> Lines {
        let meta = fs::symlink_metadata(host).map_err(|e| format!("{}: {e}", host.display()))?;
        let kind = meta.file_type();
        let base = if s.vault.is_dir(to) { join(to, host_name(host)?) } else { to.to_string() };
        let mut files = Vec::new();
        let mut lines = Vec::new();
        if kind.is_symlink() {
            return Err(format!("{}: symlinks are not followed", host.display()));
        } else if kind.is_file() {
            files.push((base, host.to_path_buf()));
        } else if kind.is_dir() {
            if is_move {
                return Err("mv from host: works on single files; use cp -r and delete the directory yourself".into());
            }
            if !recursive {
                return Err(format!("{}: is a directory (use cp -r)", host.display()));
            }
            let mut found = Vec::new();
            let mut visited = 0;
            walk_host(host, "", 0, &mut found, &mut lines, &mut visited)?;
            files.extend(found.into_iter().map(|(rel, path)| (join(&base, &rel), path)));
        } else {
            return Err(format!("{}: not a regular file", host.display()));
        }

        let single = kind.is_file();
        let mut imported = 0;
        let mut move_source = None;
        let mut remaining = format::MAX_FILE.saturating_sub(s.vault.to_json()?.len() + 8192);
        for (target, path) in &files {
            let done = if !vault::valid_path(target) {
                Err(format!("{target}: this name cannot be used in the vault (control character or too long)"))
            } else if s.vault.is_file(target) || s.vault.is_dir(target) {
                Err(format!("{target}: already exists"))
            } else {
                (|| {
                    let file = open_host_file(path)?;
                    let meta = file.metadata().map_err(|e| e.to_string())?;
                    if s.reserved_file(&meta)? {
                        return Err("reserved vault file".into());
                    }
                    let bytes = read_host_file(&file)?;
                    let stored = vault::stored_from_bytes(&bytes);
                    let size = serde_json::to_vec(&*stored).map_err(|e| e.to_string())?.len() + target.len() * 6 + 512;
                    remaining = remaining.checked_sub(size).ok_or("cumulative import exceeds vault size limit")?;
                    s.vault.write_stored(target, &stored)?;
                    if is_move {
                        move_source = Some((file, meta));
                    }
                    Ok(())
                })()
            };
            match done {
                Ok(()) => imported += 1,
                Err(e) if single => return Err(e),
                Err(e) => lines.push(format!("skipped {e}")),
            }
        }
        if imported > 0 {
            save(s)?;
        }
        lines.push(format!("imported {}", plural(imported, "file")));
        if let Some((file, meta)) = move_source {
            match crate::host::remove_imported(host, &file, &meta) {
                Ok(()) => lines.push(format!(
                    "deleted {} with unlink; this is not a secure erase, old blocks can stay on the disk",
                    host.display()
                )),
                Err(e) => lines.push(format!("warning: could not delete {}: {e}", host.display())),
            }
        } else if imported > 0 {
            lines.push("the host files are still on the disk in plaintext".into());
        }
        Ok(lines)
    }

    fn export(&self, s: &mut Session, from: &str, host: &Path, recursive: bool, is_move: bool) -> Lines {
        let host_is_dir = fs::symlink_metadata(host).map(|m| m.is_dir()).unwrap_or(false);
        let mut written = 0;
        let result: Result<PathBuf, String> = if s.vault.is_file(from) {
            let target = if host_is_dir { host.join(basename(from)) } else { host.to_path_buf() };
            let data = vault::bytes_from_stored(&s.vault.read_stored(from)?)?;
            write_host_file(&target, &data).map(|_| {
                written = 1;
                target
            })
        } else if s.vault.is_dir(from) {
            if from == "/" && is_move {
                return Err("cannot move the root out of the vault".into());
            }
            if !recursive && !is_move {
                return Err(format!("{from}: is a directory (use cp -r)"));
            }
            let base = if host_is_dir && from != "/" { host.join(basename(from)) } else { host.to_path_buf() };
            // A fresh directory, so nothing already inside it can redirect a write.
            let (parent, child) = Directory::parent_of(&base).map_err(|e| e.to_string())?;
            fs::DirBuilder::new()
                .mode(0o700)
                .create(child)
                .and_then(|_| parent.sync())
                .map_err(|e| format!("{}: {e}", base.display()))?;
            let root = parent
                .descend(Path::new(base.file_name().ok_or("missing directory name")?), false)
                .map_err(|e| e.to_string())?;
            let mut result = Ok(());
            for e in s.vault.files_under(from) {
                let rel = relative(from, &e.path);
                if !safe_rel(rel) {
                    result = Err(format!("{}: unsafe path, not exported", e.path));
                    break;
                }
                let target = base.join(rel);
                let relative = Path::new(rel);
                let exported = (|| {
                    let dir = root
                        .descend(relative.parent().unwrap_or(Path::new("")), true)
                        .map_err(|e| format!("{}: {e}", target.display()))?;
                    let child = dir.child(relative.file_name().ok_or("missing export name")?);
                    let data = vault::bytes_from_stored(&e.content.open())?;
                    write_in_directory(&dir, &child, &target, |f| f.write_all(&data))
                })();
                if let Err(e) = exported {
                    result = Err(e);
                    break;
                }
                written += 1;
            }
            result.map(|_| base)
        } else {
            return Err(format!("{from}: no such file or directory"));
        };

        let mut lines = Vec::new();
        if written > 0 {
            lines.push(format!("exported {}", plural(written, "file")));
            lines.push("warning: plaintext is now on the disk; delete it when you are done".into());
        }
        match result {
            Err(e) => {
                // Keep the warning visible: some files may already be on the disk.
                lines.push(format!("error: {e}"));
                if is_move {
                    lines.push("nothing was removed from the vault".into());
                }
            }
            Ok(target) => {
                lines.push(format!("written to {}", target.display()));
                if is_move {
                    // An error here must not hide the plaintext warning above.
                    match s.vault.remove(from, true).and_then(|_| save(s)) {
                        Ok(()) => lines.push(format!("removed {from} from the vault")),
                        Err(e) => lines.push(format!("error: {e}; the exported plaintext stays on the disk")),
                    }
                }
            }
        }
        Ok(lines)
    }
}

#[cfg(test)]
pub(crate) fn test_move_source(s: &mut Session, host: &Path) -> Lines {
    let sh = Shell { cwd: "/".into(), start_dir: "/".into(), history: vec![], last_arg: None, banner: vec![] };
    sh.import(s, host, "/saved", false, true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokenizer() {
        assert_eq!(tokenize("ls  -l /a").unwrap(), ["ls", "-l", "/a"]);
        assert_eq!(tokenize("cat 'my file' \"x y\"z").unwrap(), ["cat", "my file", "x yz"]);
        assert_eq!(tokenize("grep '' a").unwrap(), ["grep", "", "a"]);
        assert_eq!(tokenize("grep \"it's\"").unwrap(), ["grep", "it's"]);
        assert!(tokenize("   ").unwrap().is_empty());
        assert!(tokenize("cat 'open").is_err());
    }

    #[test]
    fn alt_dot_takes_only_path_arguments() {
        let recall = |line: &str| {
            let words = tokenize(line).unwrap();
            let (cmd, args) = words.split_first().unwrap();
            recall_arg(cmd, args)
        };
        assert_eq!(recall("mkdir mail/new").as_deref(), Some("mail/new"));
        assert_eq!(recall("cp -r mail archive").as_deref(), Some("archive"));
        assert_eq!(recall("cd"), None);
        // Search text can be part of a secret.
        assert_eq!(recall("grep hunter2"), None);
        assert_eq!(recall("find / hunter2"), None);
        assert_eq!(recall("clip mail/gmail pass"), None);
        assert_eq!(recall("ls -l"), None);
        assert_eq!(recall("mkdir -- -l"), None);
        // The inserted text must give the same argument back.
        for (line, name) in
            [("mkdir 'my bank'", "my bank"), ("mkdir \"bob's\"", "bob's"), ("mkdir 'say \"hi\"'", "say \"hi\"")]
        {
            let inserted = recall(line).unwrap();
            assert_eq!(tokenize(&format!("cd {inserted}")).unwrap(), ["cd", name]);
        }
        assert_eq!(recall("mkdir \"it's\"'\"'"), None);
    }

    #[test]
    fn flags() {
        let args: Vec<String> = ["-ri", "a", "--", "-b"].iter().map(|s| s.to_string()).collect();
        let (flags, rest) = split_flags(&args, "ri").unwrap();
        assert_eq!((flags, rest), (vec!['r', 'i'], vec!["a", "-b"]));
        assert!(split_flags(&args, "r").is_err());
    }

    #[test]
    fn host_paths() {
        let base = Path::new("/start/dir");
        assert!(parse_host("/mail/gmail", Some("/home/u"), base).is_none());
        assert!(parse_host("hosts", Some("/home/u"), base).is_none());
        let p = |a| parse_host(a, Some("/home/u"), base).unwrap();
        assert_eq!(p("host:/tmp/x").unwrap(), PathBuf::from("/tmp/x"));
        // A relative path is taken from the directory sejf was started in.
        assert_eq!(p("host:rel/x").unwrap(), PathBuf::from("/start/dir/rel/x"));
        assert_eq!(p("host:~").unwrap(), PathBuf::from("/home/u"));
        assert_eq!(p("host:~/a b").unwrap(), PathBuf::from("/home/u/a b"));
        assert_eq!(p("host:~user/x").unwrap(), PathBuf::from("/start/dir/~user/x"));
        assert!(p("host:").is_err());
        assert!(parse_host("host:~/x", None, base).unwrap().is_err());
    }

    #[test]
    fn clip_values() {
        let text = "hunter2\nUser: bob\nurl: https://a.example/x\nempty:\n";
        assert_eq!(clip_value(text, None).ok(), Some("hunter2"));
        assert_eq!(clip_value(text, Some("user")).ok(), Some("bob"));
        assert_eq!(clip_value(text, Some("URL")).ok(), Some("https://a.example/x"));
        assert_eq!(clip_value(text, Some("empty")).ok(), None);
        assert_eq!(clip_value(text, Some("nope")).ok(), None);
        assert_eq!(clip_value("", None).ok(), None);
        // Notes start at the first empty line; their `key:` lines are not fields.
        let text = "pass: right\n  \nnotes\npass: wrong\nuser: notes-user\n";
        assert_eq!(clip_value(text, Some("pass")).ok(), Some("right"));
        assert_eq!(clip_value(text, Some("user")).ok(), None);
        assert_eq!(clip_value("\npass: x\n", Some("pass")).ok(), None);
        assert_eq!(clip_value("  secret  \n", None).ok(), Some("  secret  "));
        assert_eq!(clip_value("pass:   secret  \n", Some("pass")).ok(), Some("  secret  "));
        assert_eq!(clip_value("pass: a\nPASS: b", Some("pass")).ok(), None);
        assert!(safe_to_paste("p@ss word ż"));
        // `lines()` leaves a lone carriage return and other controls in the value.
        assert_eq!(clip_value("pw\rrm -rf ~\n", None).ok(), Some("pw\rrm -rf ~"));
        for bad in ["pw\rrm -rf ~", "a\x1b[2Jb", "a\tb", "a\u{9b}b"] {
            assert!(!safe_to_paste(bad), "{bad:?}");
        }
    }

    #[test]
    fn grep_matching() {
        let text = "user: Bob\npass: x\nBOB again\n";
        assert_eq!(grep_lines("/a", text, "Bob", false).collect::<Vec<_>>(), ["/a:1: user: Bob"]);
        assert_eq!(grep_lines("/a", text, "bob", true).collect::<Vec<_>>(), ["/a:1: user: Bob", "/a:3: BOB again"]);
        assert!(grep_lines("/a", text, "bob", false).next().is_none());
    }

    #[test]
    fn failed_recursive_copy_changes_nothing() {
        let dir = crate::session::tests::temp_dir("copy");
        let mut s = Session::create(&dir.join("v.sejf"), b"pw").unwrap();
        for path in ["/src/a", "/src/b/c", "/dst/src/b"] {
            s.vault.write(path, "x").unwrap();
        }
        let sh = Shell {
            cwd: "/".into(),
            start_dir: PathBuf::from("/"),
            history: Vec::new(),
            last_arg: None,
            banner: Vec::new(),
        };
        // /dst/src/b is a file, so /dst/src/b/c cannot be written.
        assert!(sh.copy(&mut s, "/src", "/dst", true).is_err());
        assert!(!s.vault.is_file("/dst/src/a"));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn tree_rendering() {
        let list = |dir: &str| -> Vec<(String, bool)> {
            match dir {
                "/" => vec![("bank".into(), false), ("mail".into(), true)],
                "/mail" => vec![("gmail".into(), false), ("work".into(), true)],
                "/mail/work" => vec![("vpn".into(), false)],
                _ => vec![],
            }
        };
        assert_eq!(
            tree_lines("/", &list),
            [
                "/",
                "├── bank",
                "└── mail/",
                "    ├── gmail",
                "    └── work/",
                "        └── vpn",
                "",
                "2 directories, 3 files"
            ]
        );
    }

    #[test]
    fn path_helpers() {
        assert_eq!(join("/", "a"), "/a");
        assert_eq!(join("/a", "b"), "/a/b");
        assert_eq!(basename("/a/b"), "b");
        assert_eq!(relative("/", "/a/b"), "a/b");
        assert_eq!(relative("/a", "/a/b/c"), "b/c");
        assert!(safe_rel("a/b"));
        assert!(!safe_rel("../x") && !safe_rel("a//b") && !safe_rel(""));
    }

    #[test]
    fn import_names() {
        assert_eq!(host_name(Path::new("/tmp/wifi.txt")).unwrap(), "wifi.txt");
        assert_eq!(host_name(Path::new("/tmp/dir/")).unwrap(), "dir");
        assert!(host_name(Path::new("/")).unwrap_err().contains("give a file"));
        assert!(host_name(Path::new("..")).unwrap_err().contains("give a file"));
        assert!(vault::valid_path("/a/b c") && vault::valid_path("/zażółć"));
        for bad in ["/", "/a\x1b[2J", "/a\tb", "/a\nb", "/a//b", "/a/../b", "rel"] {
            assert!(!vault::valid_path(bad), "{bad:?}");
        }
        assert!(!vault::valid_path(&format!("/{}", "x".repeat(300))));
    }

    #[test]
    fn host_directory_listing_does_not_follow_symlinks() {
        let dir = session::tests::temp_dir("shell");
        fs::create_dir_all(dir.join("real")).unwrap();
        fs::write(dir.join("real/b"), "x").unwrap();
        fs::write(dir.join("real/a"), "x").unwrap();
        std::os::unix::fs::symlink(dir.join("real"), dir.join("link")).unwrap();
        assert_eq!(host_dir_names(&dir.join("real")).unwrap(), ["a", "b"]);
        assert!(host_dir_names(&dir.join("link")).is_err());
        assert!(host_dir_names(&dir.join("real/a")).is_err());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn failed_export_leaves_no_file_and_never_overwrites() {
        let dir = session::tests::temp_dir("export");
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join("out");
        assert!(
            write_host_file_with(&file, |f| {
                f.write_all(b"partial")?;
                Err(io::Error::other("simulated write failure"))
            })
            .is_err()
        );
        assert!(!file.exists());
        write_host_file(&file, b"secret").unwrap();
        assert!(write_host_file(&file, b"other").is_err());
        assert_eq!(fs::read_to_string(&file).unwrap(), "secret");
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn pager_counts_display_width() {
        assert_eq!(rows_needed("", 10), 1);
        assert_eq!(rows_needed("abcdefghij", 10), 1);
        assert_eq!(rows_needed("abcdefghijk", 10), 2);
        // Six wide characters take twelve columns.
        assert_eq!(rows_needed("日本語日本語", 10), 2);
    }

    #[test]
    fn rm_refuses_dots_root_and_the_current_directory() {
        for arg in ["", ".", "..", "./", "a/..", "a/."] {
            assert!(rm_refusal("/a/b", arg, "/x").is_some(), "{arg:?}");
        }
        assert!(rm_refusal("/a/b", "/", "/").is_some());
        assert!(rm_refusal("/a/b", "/a/b", "/a/b").unwrap().contains("you are in it"));
        assert!(rm_refusal("/a/b", "/a", "/a").is_some());
        assert!(rm_refusal("/a/b", "/ab", "/ab").is_none());
        assert!(rm_refusal("/a/b", "c", "/a/b/c").is_none());
        assert!(rm_refusal("/", "a", "/a").is_none());
    }

    #[test]
    fn line_window_counts_display_width() {
        let chars: Vec<char> = "sejf:/> 日本語abc".chars().collect();
        // Everything fits: the cursor column counts two cells per wide char.
        assert_eq!(line_window(&chars, chars.len(), 40), ("sejf:/> 日本語abc".to_string(), 17));
        assert_eq!(line_window(&chars, 9, 40).1, 10);
        // Too narrow: the start scrolls out, the cursor stays in view.
        let (shown, col) = line_window(&chars, chars.len(), 10);
        assert!(col <= 9 && shown.ends_with("abc") && UnicodeWidthStr::width(shown.as_str()) <= 9);
        assert_eq!(line_window(&[], 0, 1), (String::new(), 0));
    }

    #[test]
    fn sync_errors_name_the_way_out() {
        let name = "000000000002-aaaaaaaa-bbbbbbbb.sejf";
        assert!(sync_hint(format!("{name}: the file name does not match its content")).contains("sync ignore"));
        assert!(!sync_hint(format!("{}{name}", sync::REKEYED)).contains("sync ignore"));
        assert!(!sync_hint("sftp failed: no route".into()).contains("sync ignore"));
    }

    #[test]
    fn common_prefixes() {
        let names = vec![("gmail".to_string(), ' '), ("gmx".to_string(), ' '), ("gm".to_string(), '/')];
        assert_eq!(common_prefix(&names), ['g', 'm']);
    }
}
