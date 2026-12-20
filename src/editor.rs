//! Minimal vi-like editor that works on an in-memory buffer.
//!
//! The text never touches the disk: no swap file, no backup, no undo file.
//! The caller must have the terminal in raw mode on the alternate screen.
//! Freed buffers are wiped by the zeroing global allocator (see `main.rs`).

use std::io::{self, Write};

use crossterm::{
    cursor::{Hide, MoveTo, Show},
    event::{Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers},
    queue,
    style::Print,
    terminal::{self, Clear, ClearType},
};
use unicode_width::UnicodeWidthChar;

use crate::term;

const MAX_UNDO: usize = 200;
/// Each undo step is a full copy of the text, so also cap the total size.
const MAX_UNDO_BYTES: usize = 8 << 20;

type Line = Vec<char>;

#[derive(PartialEq, Clone, Copy)]
enum Mode {
    Normal,
    Insert,
}

struct Snapshot {
    single_newline: bool,
    bytes: usize,
    lines: Vec<Line>,
    cx: usize,
    cy: usize,
}

/// Called on `:w` with the full text. An `Err` is shown in the status line.
pub type SaveFn<'a> = dyn FnMut(&str) -> Result<(), String> + 'a;

pub struct Editor {
    title: String,
    lines: Vec<Line>,
    cx: usize,
    cy: usize,
    top: usize,
    left: usize,
    rows: usize,
    mode: Mode,
    /// First key of a two-key command (`gg`, `dd`, `yy`, `ZZ`).
    pending: Option<char>,
    /// Open `:` or `/` prompt and what was typed so far.
    cmdline: Option<(char, Line)>,
    undo: Vec<Snapshot>,
    yank: Vec<Line>,
    search: Line,
    msg: String,
    dirty: bool,
    /// The loaded text was a single newline. `lines` cannot tell that from
    /// an empty text, and an untouched buffer must give back what it got.
    trailing_newline: bool,
    single_newline: bool,
}

/// Runs the editor until the user quits.
pub fn edit(title: &str, text: &str, out: &mut impl Write, save: &mut SaveFn) -> io::Result<()> {
    let mut ed = Editor::new(title, text);
    loop {
        ed.draw(out)?;
        let ev = match term::read_event() {
            Ok(ev) => ev,
            // The idle lock drops the buffer. Say so, the caller can show it.
            Err(e) if term::is_idle(&e) && ed.dirty => {
                return Err(io::Error::new(e.kind(), "unsaved changes in the editor were dropped"));
            }
            Err(e) => return Err(e),
        };
        if ed.handle(ev, save) {
            return Ok(());
        }
    }
}

fn is_space(c: char) -> bool {
    c.is_whitespace()
}

impl Editor {
    pub fn new(title: &str, text: &str) -> Self {
        let mut lines: Vec<Line> = text.split('\n').map(|l| l.chars().collect()).collect();
        if lines.len() > 1 && lines.last().is_some_and(|l| l.is_empty()) {
            lines.pop();
        }
        Editor {
            title: title.to_string(),
            lines,
            cx: 0,
            cy: 0,
            top: 0,
            left: 0,
            rows: 24,
            mode: Mode::Normal,
            pending: None,
            cmdline: None,
            undo: Vec::new(),
            yank: Vec::new(),
            search: Vec::new(),
            msg: String::new(),
            dirty: false,
            single_newline: text == "\n",
            trailing_newline: text.ends_with('\n') || text.is_empty(),
        }
    }

    pub fn text(&self) -> String {
        let mut text = String::new();
        for (i, line) in self.lines.iter().enumerate() {
            if i > 0 {
                text.push('\n');
            }
            text.extend(line);
        }
        if self.trailing_newline && (!text.is_empty() || self.single_newline) {
            text.push('\n');
        }
        text
    }

    /// Returns true when the editor should close.
    pub fn handle(&mut self, ev: Event, save: &mut SaveFn) -> bool {
        match ev {
            Event::Key(k) if k.kind != KeyEventKind::Release => {
                self.msg.clear();
                let quit = if self.cmdline.is_some() {
                    self.cmdline_key(k, save)
                } else if self.mode == Mode::Insert {
                    self.insert_key(k);
                    false
                } else {
                    self.normal_key(k, save)
                };
                self.clamp();
                quit
            }
            Event::Paste(s) => {
                if let Some((_, buf)) = &mut self.cmdline {
                    buf.extend(s.chars().filter(|c| !c.is_control()));
                } else {
                    self.paste(&s);
                }
                false
            }
            _ => false,
        }
    }

    fn clamp(&mut self) {
        self.cy = self.cy.min(self.lines.len() - 1);
        let len = self.lines[self.cy].len();
        let max = if self.mode == Mode::Insert { len } else { len.saturating_sub(1) };
        self.cx = self.cx.min(max);
    }

    fn snapshot(&mut self) {
        let bytes = self.lines.iter().map(|l| size_of::<Line>() + l.len() * size_of::<char>()).sum::<usize>();
        let mut total = bytes + self.undo.iter().map(|s| s.bytes).sum::<usize>();
        while !self.undo.is_empty() && (self.undo.len() >= MAX_UNDO || total > MAX_UNDO_BYTES) {
            total -= self.undo.remove(0).bytes;
        }
        if bytes > MAX_UNDO_BYTES {
            return;
        }
        self.undo.push(Snapshot {
            single_newline: self.single_newline,
            bytes,
            lines: self.lines.clone(),
            cx: self.cx,
            cy: self.cy,
        });
    }

    fn insert_char(&mut self, c: char) {
        self.dirty |= c != '\r';
        match c {
            '\r' => {}
            '\n' => {
                let rest = self.lines[self.cy].split_off(self.cx);
                self.cy += 1;
                self.lines.insert(self.cy, rest);
                self.cx = 0;
            }
            _ => {
                self.lines[self.cy].insert(self.cx, c);
                self.cx += 1;
            }
        }
    }

    fn paste(&mut self, s: &str) {
        self.snapshot();
        // In Normal mode the cursor sits on a character, and a paste goes
        // after it (like `a`), so pasting at the end of a line appends. In
        // Insert mode it goes where the cursor is.
        if self.mode == Mode::Normal {
            self.cx += 1;
        }
        self.cx = self.cx.min(self.lines[self.cy].len());
        for c in s.chars() {
            self.insert_char(c);
        }
        self.clamp();
    }

    fn insert_key(&mut self, k: KeyEvent) {
        let ctrl = k.modifiers.contains(KeyModifiers::CONTROL);
        match k.code {
            KeyCode::Esc => {
                self.mode = Mode::Normal;
                self.cx = self.cx.saturating_sub(1);
            }
            KeyCode::Char('c') if ctrl => self.mode = Mode::Normal,
            KeyCode::Char(c) if !ctrl => self.insert_char(c),
            KeyCode::Tab => self.insert_char('\t'),
            KeyCode::Enter => self.insert_char('\n'),
            KeyCode::Backspace => {
                if self.cx > 0 {
                    self.cx -= 1;
                    self.lines[self.cy].remove(self.cx);
                    self.dirty = true;
                } else if self.cy > 0 {
                    let line = self.lines.remove(self.cy);
                    self.cy -= 1;
                    self.cx = self.lines[self.cy].len();
                    self.lines[self.cy].extend(line);
                    self.dirty = true;
                }
            }
            KeyCode::Delete => {
                if self.cx < self.lines[self.cy].len() {
                    self.lines[self.cy].remove(self.cx);
                    self.dirty = true;
                } else if self.cy + 1 < self.lines.len() {
                    let line = self.lines.remove(self.cy + 1);
                    self.lines[self.cy].extend(line);
                    self.dirty = true;
                }
            }
            _ => self.move_key(k.code),
        }
    }

    /// Movement keys shared by both modes. Returns nothing; unknown keys are ignored.
    fn move_key(&mut self, code: KeyCode) {
        match code {
            KeyCode::Left => self.cx = self.cx.saturating_sub(1),
            KeyCode::Right => self.cx += 1,
            KeyCode::Up => self.cy = self.cy.saturating_sub(1),
            KeyCode::Down => self.cy += 1,
            KeyCode::Home => self.cx = 0,
            KeyCode::End => self.cx = usize::MAX,
            KeyCode::PageUp => self.cy = self.cy.saturating_sub(self.rows),
            KeyCode::PageDown => self.cy += self.rows,
            _ => {}
        }
    }

    fn normal_key(&mut self, k: KeyEvent, save: &mut SaveFn) -> bool {
        let ctrl = k.modifiers.contains(KeyModifiers::CONTROL);
        let KeyCode::Char(c) = k.code else {
            self.pending = None;
            self.move_key(k.code);
            return false;
        };
        if ctrl {
            match c {
                'd' => self.cy += self.rows / 2,
                'u' => self.cy = self.cy.saturating_sub(self.rows / 2),
                'f' => self.cy += self.rows,
                'b' => self.cy = self.cy.saturating_sub(self.rows),
                _ => {}
            }
            return false;
        }
        if let Some(p) = self.pending.take() {
            match (p, c) {
                ('g', 'g') => self.cy = 0,
                ('d', 'd') => {
                    self.snapshot();
                    self.dirty = true;
                    self.yank = vec![self.lines.remove(self.cy)];
                    if self.lines.is_empty() {
                        self.single_newline = false;
                        self.lines.push(Vec::new());
                    }
                }
                ('y', 'y') => self.yank = vec![self.lines[self.cy].clone()],
                ('Z', 'Z') => return self.command("x", save),
                _ => {}
            }
            return false;
        }
        match c {
            'h' => self.cx = self.cx.saturating_sub(1),
            'l' => self.cx += 1,
            'j' => self.cy += 1,
            'k' => self.cy = self.cy.saturating_sub(1),
            '0' => self.cx = 0,
            '$' => self.cx = usize::MAX,
            '^' => self.cx = self.first_non_space(),
            'w' => self.word_forward(),
            'b' => self.word_back(),
            'G' => self.cy = usize::MAX - 1,
            'g' | 'd' | 'y' | 'Z' => self.pending = Some(c),
            'i' | 'a' | 'I' | 'A' | 'o' | 'O' => {
                self.snapshot();
                self.mode = Mode::Insert;
                match c {
                    'a' => self.cx += 1,
                    'I' => self.cx = self.first_non_space(),
                    'A' => self.cx = usize::MAX,
                    'o' | 'O' => {
                        self.dirty = true;
                        self.cy += (c == 'o') as usize;
                        self.lines.insert(self.cy, Vec::new());
                        self.cx = 0;
                    }
                    _ => {}
                }
            }
            'x' => {
                if !self.lines[self.cy].is_empty() {
                    self.snapshot();
                    self.dirty = true;
                    self.lines[self.cy].remove(self.cx);
                }
            }
            'p' | 'P' => {
                if !self.yank.is_empty() {
                    self.snapshot();
                    self.dirty = true;
                    self.cy += (c == 'p') as usize;
                    let at = self.cy;
                    self.lines.splice(at..at, self.yank.iter().cloned());
                    self.cx = 0;
                }
            }
            'u' => match self.undo.pop() {
                Some(s) => {
                    self.single_newline = s.single_newline;
                    self.lines = s.lines;
                    self.cx = s.cx;
                    self.cy = s.cy;
                    self.dirty = true;
                }
                None => self.msg = "nothing to undo".into(),
            },
            '/' | ':' => self.cmdline = Some((c, Vec::new())),
            'n' => self.find(true),
            'N' => self.find(false),
            _ => {}
        }
        false
    }

    fn first_non_space(&self) -> usize {
        self.lines[self.cy].iter().position(|&c| !is_space(c)).unwrap_or(0)
    }

    /// Start of the next whitespace-separated word, moving to later lines if needed.
    fn word_forward(&mut self) {
        let line = &self.lines[self.cy];
        let mut x = self.cx;
        while x < line.len() && !is_space(line[x]) {
            x += 1;
        }
        while x < line.len() && is_space(line[x]) {
            x += 1;
        }
        if x < line.len() {
            self.cx = x;
        } else if self.cy + 1 < self.lines.len() {
            self.cy += 1;
            self.cx = self.first_non_space();
        } else {
            self.cx = usize::MAX;
        }
    }

    fn word_back(&mut self) {
        if self.cx == 0 {
            if self.cy > 0 {
                self.cy -= 1;
                self.cx = self.lines[self.cy].len();
            } else {
                return;
            }
        }
        let line = &self.lines[self.cy];
        let mut x = self.cx.min(line.len());
        while x > 0 && is_space(line[x - 1]) {
            x -= 1;
        }
        while x > 0 && !is_space(line[x - 1]) {
            x -= 1;
        }
        self.cx = x;
    }

    fn cmdline_key(&mut self, k: KeyEvent, save: &mut SaveFn) -> bool {
        let Some((kind, buf)) = self.cmdline.as_mut() else { return false };
        match k.code {
            KeyCode::Esc => self.cmdline = None,
            KeyCode::Char('c') if k.modifiers.contains(KeyModifiers::CONTROL) => self.cmdline = None,
            KeyCode::Char(c) => buf.push(c),
            KeyCode::Backspace => {
                if buf.pop().is_none() {
                    self.cmdline = None;
                }
            }
            KeyCode::Enter => {
                let (kind, buf) = (*kind, std::mem::take(buf));
                self.cmdline = None;
                if kind == '/' {
                    if !buf.is_empty() {
                        self.search = buf;
                    }
                    self.find(true);
                } else {
                    let cmd: String = buf.iter().collect();
                    return self.command(cmd.trim(), save);
                }
            }
            _ => {}
        }
        false
    }

    fn command(&mut self, cmd: &str, save: &mut SaveFn) -> bool {
        match cmd {
            "" => false,
            "w" => {
                self.save(save);
                false
            }
            "wq" | "x" => {
                // Untouched text is not written: no new version for nothing.
                if self.dirty {
                    self.save(save);
                }
                !self.dirty
            }
            "q" => {
                if self.dirty {
                    self.msg = "unsaved changes (:q! to discard, :wq to save)".into();
                }
                !self.dirty
            }
            "q!" => true,
            _ => {
                match cmd.parse::<usize>() {
                    Ok(n) => {
                        self.cy = n.saturating_sub(1);
                        self.cx = 0;
                    }
                    Err(_) => self.msg = format!("unknown command: {cmd}"),
                }
                false
            }
        }
    }

    fn save(&mut self, save: &mut SaveFn) {
        match save(&self.text()) {
            Ok(()) => {
                self.dirty = false;
                self.msg = "written".into();
            }
            Err(e) => self.msg = format!("save failed: {e}"),
        }
    }

    /// Jumps to the next (or previous) match of the last search, wrapping around.
    fn find(&mut self, forward: bool) {
        let pat = &self.search;
        if pat.is_empty() {
            return;
        }
        let n = self.lines.len();
        for step in 0..=n {
            let y = if forward { (self.cy + step) % n } else { (self.cy + n - step % n) % n };
            let line = &self.lines[y];
            if line.len() < pat.len() {
                continue;
            }
            let mut hits = (0..=line.len() - pat.len()).filter(|&i| line[i..i + pat.len()] == pat[..]);
            let hit = match (step == 0, forward) {
                (true, true) => hits.find(|&i| i > self.cx),
                (true, false) => hits.rfind(|&i| i < self.cx),
                (false, true) => hits.next(),
                (false, false) => hits.next_back(),
            };
            if let Some(x) = hit {
                self.cy = y;
                self.cx = x;
                return;
            }
        }
        self.msg = "not found".into();
    }

    fn width(c: char) -> usize {
        term::clean_char(c).width().unwrap_or(0)
    }

    fn draw(&mut self, out: &mut impl Write) -> io::Result<()> {
        let (w, h) = terminal::size()?;
        let (w, h) = (w.max(1) as usize, h as usize);
        self.rows = h.saturating_sub(1).max(1);

        if self.cy < self.top {
            self.top = self.cy;
        } else if self.cy >= self.top + self.rows {
            self.top = self.cy + 1 - self.rows;
        }
        self.left = self.left.min(self.cx);
        // The cursor cell itself must fit, also when it sits after the last
        // char. One pass over the line, also for a very long line.
        let line = &self.lines[self.cy];
        let mut span = line[self.left..self.cx].iter().map(|&c| Self::width(c)).sum::<usize>() + 1;
        while span > w {
            span -= Self::width(line[self.left]);
            self.left += 1;
        }
        let cursor_x = span - 1;

        queue!(out, Hide)?;
        for r in 0..self.rows {
            queue!(out, MoveTo(0, r as u16), Clear(ClearType::CurrentLine))?;
            let Some(line) = self.lines.get(self.top + r) else {
                queue!(out, Print("~"))?;
                continue;
            };
            let mut shown = String::new();
            let mut used = 0;
            for &c in line.iter().skip(self.left) {
                let c = term::clean_char(c);
                used += Self::width(c);
                if used > w {
                    break;
                }
                shown.push(c);
            }
            queue!(out, Print(&shown))?;
        }

        let status: String = match &self.cmdline {
            Some((kind, buf)) => std::iter::once(*kind).chain(buf.iter().copied()).collect(),
            None => format!(
                "{} {}{}  {}:{}  {}",
                if self.mode == Mode::Insert { "-- INSERT --" } else { "-- NORMAL --" },
                self.title,
                if self.dirty { " [+]" } else { "" },
                self.cy + 1,
                self.cx + 1,
                self.msg
            ),
        };
        // The title, messages and the prompt text can hold vault or host names.
        let status: String = status.chars().map(term::clean_char).take(w).collect();
        queue!(out, MoveTo(0, self.rows as u16), Clear(ClearType::CurrentLine), Print(&status))?;
        if self.cmdline.is_some() {
            queue!(out, MoveTo(status.chars().count() as u16, self.rows as u16))?;
        } else {
            queue!(out, MoveTo(cursor_x as u16, (self.cy - self.top) as u16))?;
        }
        queue!(out, Show)?;
        out.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Feeds keys to the editor. `<esc>` and `<cr>` are special, the rest is typed as is.
    fn run(text: &str, keys: &str) -> (Editor, Vec<String>, bool) {
        let mut ed = Editor::new("t", text);
        let mut saved = Vec::new();
        let mut quit = false;
        let mut rest = keys;
        while !rest.is_empty() {
            let (code, len) = if rest.starts_with("<esc>") {
                (KeyCode::Esc, 5)
            } else if rest.starts_with("<cr>") {
                (KeyCode::Enter, 4)
            } else {
                let c = rest.chars().next().unwrap();
                (KeyCode::Char(c), c.len_utf8())
            };
            rest = &rest[len..];
            let ev = Event::Key(KeyEvent::new(code, KeyModifiers::NONE));
            quit = ed.handle(ev, &mut |t: &str| {
                saved.push(t.to_string());
                Ok(())
            });
        }
        (ed, saved, quit)
    }

    #[test]
    fn insert_and_save() {
        let (_, saved, quit) = run("", "iuser: bob<cr>pass: x<esc>:wq<cr>");
        assert_eq!(saved, ["user: bob\npass: x\n"]);
        assert!(quit);
    }

    #[test]
    fn text_round_trip() {
        for t in ["", "a\n", "a\nb\n", "a\n\nb\n"] {
            assert_eq!(Editor::new("t", t).text(), t);
        }
        assert_eq!(Editor::new("t", "no newline").text(), "no newline");
    }

    #[test]
    fn untouched_text_is_not_dirty_and_not_written() {
        // Going into Insert mode and back changes nothing.
        let (ed, saved, quit) = run("a\n", "i<esc>:q<cr>");
        assert!(quit && saved.is_empty() && !ed.dirty);
        let (_, saved, quit) = run("a\n", ":wq<cr>");
        assert!(quit && saved.is_empty());
        let (_, saved, quit) = run("a\n", "ZZ");
        assert!(quit && saved.is_empty());
        // `:w` still hands the text over, and it is the text that was loaded.
        for text in ["", "\n", "a\n"] {
            let (_, saved, _) = run(text, ":w<cr>");
            assert_eq!(saved, [text]);
        }
        // A real change is written.
        let (_, saved, quit) = run("\n", "ix<esc>:wq<cr>");
        assert!(quit);
        assert_eq!(saved, ["x\n"]);
    }

    #[test]
    fn paste_in_normal_mode_goes_after_the_cursor() {
        let mut ed = Editor::new("t", "ab\n");
        let mut save = |_: &str| Ok(());
        // The cursor is on `a`.
        ed.handle(Event::Paste("X".into()), &mut save);
        assert_eq!(ed.text(), "aXb\n");
        let mut ed = Editor::new("t", "ab\n");
        ed.handle(Event::Key(KeyEvent::new(KeyCode::Char('$'), KeyModifiers::NONE)), &mut save);
        ed.handle(Event::Paste("X".into()), &mut save);
        assert_eq!(ed.text(), "abX\n");
        let mut ed = Editor::new("t", "");
        ed.handle(Event::Paste("X".into()), &mut save);
        assert_eq!(ed.text(), "X\n");
        assert!(ed.dirty);
    }

    #[test]
    fn quit_refuses_unsaved_changes() {
        let (ed, saved, quit) = run("a\n", "x:q<cr>");
        assert!(!quit && saved.is_empty() && !ed.msg.is_empty());
        let (_, saved, quit) = run("a\n", "x:q!<cr>");
        assert!(quit && saved.is_empty());
    }

    #[test]
    fn delete_yank_paste_undo() {
        let (ed, ..) = run("one\ntwo\nthree\n", "ddjp");
        assert_eq!(ed.text(), "two\nthree\none\n");
        let (ed, ..) = run("one\ntwo\n", "yyPdddd");
        assert_eq!(ed.text(), "two\n");
        let (ed, ..) = run("one\ntwo\n", "ddxu");
        assert_eq!(ed.text(), "two\n");
        let (ed, ..) = run("one\n", "dd");
        assert_eq!(ed.text(), "");
    }

    #[test]
    fn search_wraps_and_reverses() {
        let (ed, ..) = run("foo bar\nbaz foo\n", "/foo<cr>");
        assert_eq!((ed.cy, ed.cx), (1, 4));
        let (ed, ..) = run("foo bar\nbaz foo\n", "/foo<cr>n");
        assert_eq!((ed.cy, ed.cx), (0, 0));
        let (ed, ..) = run("foo bar\nbaz foo\n", "/foo<cr>NN");
        assert_eq!((ed.cy, ed.cx), (1, 4));
        let (ed, ..) = run("foo\n", "/nope<cr>");
        assert_eq!(ed.msg, "not found");
    }

    #[test]
    fn paste_event_inserts_multiple_lines() {
        let mut ed = Editor::new("t", "ab\n");
        let mut save = |_: &str| Ok(());
        ed.handle(Event::Key(KeyEvent::new(KeyCode::Char('A'), KeyModifiers::NONE)), &mut save);
        ed.handle(Event::Paste("1\r\n2".into()), &mut save);
        assert_eq!(ed.text(), "ab1\n2\n");
    }

    #[test]
    fn undo_is_capped_by_size() {
        let big = "x".repeat(MAX_UNDO_BYTES / size_of::<char>() / 2 - 8);
        let (mut ed, ..) = run(&big, "xxxxx");
        assert_eq!(ed.undo.len(), 2);
        assert!(ed.undo.iter().map(|s| s.bytes).sum::<usize>() <= MAX_UNDO_BYTES);
        let before = ed.text().len();
        ed.handle(Event::Key(KeyEvent::new(KeyCode::Char('u'), KeyModifiers::NONE)), &mut |_: &str| Ok(()));
        assert_eq!(ed.text().len(), before + 1);
    }

    #[test]
    fn oversized_undo_and_search_paste_leave_entry_intact() {
        let mut ed = Editor::new("x", &"x".repeat(MAX_UNDO_BYTES / size_of::<char>()));
        ed.snapshot();
        assert!(ed.undo.is_empty());
        let mut ed = Editor::new("x", "original");
        ed.cmdline = Some(('/', Vec::new()));
        ed.handle(Event::Paste("query".into()), &mut |_| Ok(()));
        assert_eq!(ed.text(), "original");
        assert_eq!(ed.cmdline.unwrap().1.iter().collect::<String>(), "query");
    }

    #[test]
    fn control_and_bidi_characters_have_a_safe_width() {
        assert_eq!(Editor::width('\x1b'), 1);
        assert_eq!(Editor::width('\t'), 1);
        assert_eq!(Editor::width('\u{202e}'), 1);
        assert_eq!(Editor::width('日'), 2);
    }

    #[test]
    fn motions_stay_in_bounds() {
        let (ed, ..) = run("ab cd\n\nef\n", "wwwwwlllljjjj$");
        assert_eq!((ed.cy, ed.cx), (2, 1));
        let (ed, ..) = run("ab cd\n\nef\n", "Gbbbbbkkk0h");
        assert_eq!((ed.cy, ed.cx), (0, 0));
        let (ed, ..) = run("ab\n", "A<esc>ggG^");
        assert_eq!((ed.cy, ed.cx), (0, 0));
    }
}
