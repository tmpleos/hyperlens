//! `hyperlens browse PATH`: the kernel browser in a terminal, over a lens socket (`--lens
//! PATH`).
//!
//! It shows one page at a time (see `vmi::browse`), reads it again four times a second while
//! the guest runs on, and shows a value that changed in yellow for a moment. Lines with a `>`
//! lead to another page: Enter or a click opens it, and Backspace goes back. `:` takes an
//! expression to open, starting from the one shown.
//!
//! `w` or a right click watches the value on a line, wherever it is in the kernel's memory at
//! that moment (see `lens`), and again ends the watch; `W` ends them all. Every write to a
//! watched value goes in the log at the bottom: what it changed, from what to what, the task
//! that wrote it and the code it came from.

use std::collections::{HashMap, VecDeque};
use std::io::{self, Read, Write};
use std::path::Path;
use std::time::{Duration, Instant};

use crate::console::{RawTerminal, terminal_size};
use crate::lens::{Client, Writes};
use crate::vmi::browse::Page;

/// How often the page is read again.
const REFRESH: Duration = Duration::from_millis(250);
/// How long a changed value stays yellow.
const FLASH: Duration = Duration::from_millis(1500);
/// How long the reason a page didn't open stays on the status line.
const NOTICE: Duration = Duration::from_secs(4);
/// Rows above the lines (the title and what the page shows) and below them (the status).
const HEADER: usize = 2;
const FOOTER: usize = 1;
/// The most writes the log keeps.
const MAX_LOG: usize = 1000;
const HELP: &str = "up/down move  enter open  backspace back  w watch  : expression  \
                    p processes  space pause  q quit";

/// Where pages come from: the lens socket, or a test's pages. Each answer is hyperlens's
/// reason for refusing, or what it gave.
pub trait Source {
    /// The page for `expr`.
    fn page(&mut self, expr: &str) -> io::Result<Result<Page, String>>;
    /// Watches what `expr` names: the watch's number, and what it watches.
    fn watch(&mut self, expr: &str) -> io::Result<Result<(u32, String), String>>;
    fn unwatch(&mut self, id: u32) -> io::Result<Result<(), String>>;
    /// The writes to the watches since the last call.
    fn writes(&mut self) -> io::Result<Result<Writes, String>>;
}

impl Source for Client {
    fn page(&mut self, expr: &str) -> io::Result<Result<Page, String>> {
        Client::page(self, expr)
    }

    fn watch(&mut self, expr: &str) -> io::Result<Result<(u32, String), String>> {
        Client::watch(self, expr)
    }

    fn unwatch(&mut self, id: u32) -> io::Result<Result<(), String>> {
        Client::unwatch(self, id)
    }

    fn writes(&mut self) -> io::Result<Result<Writes, String>> {
        Client::writes(self)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Key {
    Up,
    Down,
    PageUp,
    PageDown,
    Home,
    End,
    Left,
    Right,
    Enter,
    Backspace,
    Escape,
    Char(char),
    /// A left click on this row of the screen, from 0.
    Click(usize),
    /// A right click on this row.
    RightClick(usize),
    WheelUp,
    WheelDown,
    Quit,
}

/// The keys in what the terminal sent. A sequence this doesn't know is dropped.
pub fn keys(input: &[u8]) -> Vec<Key> {
    let mut out = Vec::new();
    let text = String::from_utf8_lossy(input);
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        let key = match c {
            '\x1b' => match chars.peek() {
                Some('[' | 'O') => {
                    chars.next();
                    let mut seq = String::new();
                    while let Some(&c) = chars.peek() {
                        seq.push(c);
                        chars.next();
                        if c.is_ascii_alphabetic() || c == '~' {
                            break;
                        }
                    }
                    match seq.as_str() {
                        "A" => Some(Key::Up),
                        "B" => Some(Key::Down),
                        "C" => Some(Key::Right),
                        "D" => Some(Key::Left),
                        "H" | "1~" | "7~" => Some(Key::Home),
                        "F" | "4~" | "8~" => Some(Key::End),
                        "5~" => Some(Key::PageUp),
                        "6~" => Some(Key::PageDown),
                        mouse if mouse.starts_with('<') => mouse_key(&mouse[1..]),
                        _ => None,
                    }
                }
                _ => Some(Key::Escape),
            },
            '\r' | '\n' => Some(Key::Enter),
            '\x7f' | '\x08' => Some(Key::Backspace),
            '\x03' | '\x04' => Some(Key::Quit),
            c if !c.is_control() => Some(Key::Char(c)),
            _ => None,
        };
        out.extend(key);
    }
    out
}

/// An SGR mouse report, `B;X;Y` and `M` (pressed) or `m` (released).
fn mouse_key(report: &str) -> Option<Key> {
    let (fields, pressed) = match report.strip_suffix('M') {
        Some(f) => (f, true),
        None => (report.strip_suffix('m')?, false),
    };
    let mut numbers = fields.split(';').map(|n| n.parse::<usize>().ok());
    let (button, _x, y) = (numbers.next()??, numbers.next()??, numbers.next()??);
    match (button, pressed) {
        (0, true) => Some(Key::Click(y.checked_sub(1)?)),
        (2, true) => Some(Key::RightClick(y.checked_sub(1)?)),
        (64, _) => Some(Key::WheelUp),
        (65, _) => Some(Key::WheelDown),
        _ => None,
    }
}

/// A page and where on it the browser is.
#[derive(Debug, Clone)]
struct Place {
    expr: String,
    selected: usize,
    top: usize,
}

impl Place {
    fn new(expr: &str) -> Self {
        Place { expr: expr.to_owned(), selected: 0, top: 0 }
    }
}

/// What the browser shows, and what the keys do to it.
pub struct Browser {
    here: Place,
    back: Vec<Place>,
    page: Option<Page>,
    /// The last values, by line name, and when each one last changed.
    values: HashMap<String, String>,
    changed: HashMap<String, Instant>,
    /// Why the page shown couldn't be read again, until it can: what it shows is from before.
    stale: Option<String>,
    /// Why a page didn't open, or what a key did, and when; whether it went wrong.
    notice: Option<(String, Instant, bool)>,
    /// The watches by number, each with its expression.
    watches: Vec<(u32, String)>,
    /// The writes to them, oldest first, each with when it came.
    log: VecDeque<(Instant, String)>,
    /// Since when the log's times count.
    start: Instant,
    /// The expression being typed after `:`.
    prompt: Option<String>,
    paused: bool,
    /// Rows for lines, from the last frame.
    rows: usize,
}

impl Browser {
    pub fn new(expr: &str) -> Self {
        Browser {
            here: Place::new(expr),
            back: Vec::new(),
            page: None,
            values: HashMap::new(),
            changed: HashMap::new(),
            stale: None,
            notice: None,
            watches: Vec::new(),
            log: VecDeque::new(),
            start: Instant::now(),
            prompt: None,
            paused: false,
            rows: 20,
        }
    }

    fn fail(&mut self, message: String, now: Instant) {
        self.notice = Some((message, now, true));
    }

    /// Takes the writes to the watches into the log.
    pub fn take_writes(&mut self, source: &mut dyn Source, now: Instant) -> io::Result<()> {
        if self.watches.is_empty() {
            return Ok(());
        }
        let writes = match source.writes()? {
            Ok(writes) => writes,
            Err(e) => {
                self.fail(e, now);
                return Ok(());
            }
        };
        let t = now.saturating_duration_since(self.start).as_secs_f64();
        if writes.dropped > 0 {
            let line = format!("{t:9.3}  ... {} more writes, too many to keep", writes.dropped);
            self.log.push_back((now, line));
        }
        for w in writes.writes {
            let Some((_, expr)) = self.watches.iter().find(|(id, _)| *id == w.watch) else {
                continue;
            };
            let c = &w.change;
            let place = match c.place.chars().next() {
                None => String::new(),
                Some('[' | '+') => c.place.clone(),
                Some(_) => format!(".{}", c.place),
            };
            let values = if c.old == c.new {
                format!("{} (unchanged)", c.new)
            } else {
                format!("{} -> {}", c.old, c.new)
            };
            let line = format!("{t:9.3}  {expr}{place}  {values}  {} {}", w.who, w.from);
            self.log.push_back((now, line));
        }
        while self.log.len() > MAX_LOG {
            self.log.pop_front();
        }
        Ok(())
    }

    /// Watches the value on the selected line, or ends its watch.
    fn toggle_watch(&mut self, source: &mut dyn Source, now: Instant) -> io::Result<()> {
        let line = self.page.as_ref().and_then(|p| p.lines.get(self.here.selected));
        let Some(expr) = line.and_then(|l| l.watch.clone()) else {
            self.fail("nothing on this line to watch".into(), now);
            return Ok(());
        };
        if let Some(i) = self.watches.iter().position(|(_, e)| *e == expr) {
            let (id, _) = self.watches.remove(i);
            match source.unwatch(id)? {
                Ok(()) => self.notice = Some((format!("stopped watching {expr}"), now, false)),
                Err(e) => self.fail(e, now),
            }
            return Ok(());
        }
        match source.watch(&expr)? {
            Ok((id, what)) => {
                self.notice = Some((format!("watching {expr}: {what}"), now, false));
                self.watches.push((id, expr));
            }
            Err(e) => self.fail(e, now),
        }
        Ok(())
    }

    fn unwatch_all(&mut self, source: &mut dyn Source, now: Instant) -> io::Result<()> {
        for (id, _) in std::mem::take(&mut self.watches) {
            if let Err(e) = source.unwatch(id)? {
                self.fail(e, now);
            }
        }
        Ok(())
    }

    /// Reads the page again, noting which values changed since the last time.
    pub fn refresh(&mut self, source: &mut dyn Source, now: Instant) -> io::Result<()> {
        match source.page(&self.here.expr)? {
            Ok(page) => self.show(page, now),
            Err(e) => self.stale = Some(e),
        }
        Ok(())
    }

    fn show(&mut self, page: Page, now: Instant) {
        for line in &page.lines {
            if let Some(old) = self.values.get(&line.name)
                && *old != line.value
            {
                self.changed.insert(line.name.clone(), now);
            }
        }
        self.values = page.lines.iter().map(|l| (l.name.clone(), l.value.clone())).collect();
        self.stale = None;
        self.page = Some(page);
        self.clamp();
    }

    /// Opens a page, and keeps the one shown to come back to, unless it can't be opened.
    fn open(&mut self, source: &mut dyn Source, expr: &str, now: Instant) -> io::Result<()> {
        match source.page(expr)? {
            Ok(page) => {
                let here = std::mem::replace(&mut self.here, Place::new(expr));
                self.back.push(here);
                self.forget();
                self.show(page, now);
            }
            Err(e) => self.fail(e, now),
        }
        Ok(())
    }

    fn go_back(&mut self, source: &mut dyn Source, now: Instant) -> io::Result<()> {
        if let Some(place) = self.back.pop() {
            self.here = place;
            self.forget();
            self.refresh(source, now)?;
        }
        Ok(())
    }

    fn forget(&mut self) {
        self.page = None;
        self.values.clear();
        self.changed.clear();
        self.stale = None;
        self.notice = None;
    }

    fn len(&self) -> usize {
        self.page.as_ref().map_or(0, |p| p.lines.len())
    }

    fn clamp(&mut self) {
        let len = self.len();
        self.here.selected = self.here.selected.min(len.saturating_sub(1));
        let rows = self.rows.max(1);
        if self.here.selected < self.here.top {
            self.here.top = self.here.selected;
        } else if self.here.selected >= self.here.top + rows {
            self.here.top = self.here.selected + 1 - rows;
        }
        self.here.top = self.here.top.min(len.saturating_sub(rows));
    }

    fn step(&mut self, by: isize) {
        self.here.selected = self.here.selected.saturating_add_signed(by);
        self.clamp();
    }

    /// Acts on a key; false to quit.
    pub fn key(&mut self, key: Key, source: &mut dyn Source, now: Instant) -> io::Result<bool> {
        if let Some(prompt) = &mut self.prompt {
            match key {
                Key::Enter => {
                    let expr = self.prompt.take().expect("prompting");
                    self.open(source, &expr, now)?;
                }
                Key::Escape => self.prompt = None,
                Key::Backspace => {
                    prompt.pop();
                }
                Key::Char(c) => prompt.push(c),
                Key::Quit => return Ok(false),
                _ => {}
            }
            return Ok(true);
        }
        let page = self.rows.max(1) as isize;
        match key {
            Key::Quit | Key::Char('q') => return Ok(false),
            Key::Up | Key::Char('k') => self.step(-1),
            Key::Down | Key::Char('j') => self.step(1),
            Key::WheelUp => self.step(-3),
            Key::WheelDown => self.step(3),
            Key::PageUp => self.step(-page),
            Key::PageDown => self.step(page),
            Key::Home | Key::Char('g') => self.step(isize::MIN / 2),
            Key::End | Key::Char('G') => self.step(isize::MAX / 2),
            Key::Enter | Key::Right | Key::Char('l') => self.follow(source, now)?,
            Key::Left | Key::Backspace | Key::Char('h') => self.go_back(source, now)?,
            Key::Char(':' | '/') => self.prompt = Some(self.here.expr.clone()),
            Key::Char('p') => self.open(source, "tasks()", now)?,
            Key::Char(' ') => self.paused = !self.paused,
            Key::Char('w') => self.toggle_watch(source, now)?,
            Key::Char('W') => self.unwatch_all(source, now)?,
            Key::Click(row) | Key::RightClick(row) => {
                if let Some(i) = row.checked_sub(HEADER).filter(|&r| r < self.rows)
                    && let i = i + self.here.top
                    && i < self.len()
                {
                    self.here.selected = i;
                    if matches!(key, Key::Click(_)) {
                        self.follow(source, now)?;
                    } else {
                        self.toggle_watch(source, now)?;
                    }
                }
            }
            _ => {}
        }
        Ok(true)
    }

    fn follow(&mut self, source: &mut dyn Source, now: Instant) -> io::Result<()> {
        let link = self.page.as_ref().and_then(|p| p.lines.get(self.here.selected)?.link.clone());
        match link {
            Some(link) => self.open(source, &link, now),
            None => Ok(()),
        }
    }

    /// The screen, `width` by `height`, as what to write to the terminal.
    pub fn frame(&mut self, width: usize, height: usize, now: Instant) -> String {
        // The log's rows, its heading included, once there's something to show in it.
        let log_rows = if self.watches.is_empty() && self.log.is_empty() {
            0
        } else {
            (height / 3).clamp(3, 12).min(height.saturating_sub(HEADER + FOOTER + 1))
        };
        self.rows = height.saturating_sub(HEADER + FOOTER + log_rows).max(1);
        self.clamp();
        let mut out = String::from("\x1b[H");
        let row = |out: &mut String, style: &str, text: &str| {
            out.push_str(style);
            out.push_str(&fit(text, width));
            out.push_str("\x1b[0m\x1b[K\r\n");
        };
        let title = format!(" hyperlens browse: {}", self.here.expr);
        row(&mut out, "\x1b[7m", &format!("{title:width$}"));
        let what = self.page.as_ref().map_or("", |p| p.what.as_str());
        row(&mut out, "\x1b[2m", &format!(" {what}"));
        let lines = self.page.as_ref().map_or(&[][..], |p| &p.lines[..]);
        let name_w = lines.iter().map(|l| l.name.len()).max().unwrap_or(0).min(28);
        let ty_w = lines.iter().map(|l| l.ty.len()).max().unwrap_or(0).min(30);
        for i in self.here.top..self.here.top + self.rows {
            let Some(line) = lines.get(i) else {
                row(&mut out, "", "");
                continue;
            };
            let mark = if line.link.is_some() { '>' } else { ' ' };
            let watched =
                line.watch.as_ref().is_some_and(|w| self.watches.iter().any(|(_, e)| e == w));
            let watched = if watched { '*' } else { ' ' };
            let flash =
                self.changed.get(&line.name).is_some_and(|&t| now.duration_since(t) < FLASH);
            let head = format!(
                "{watched}{mark} {:name_w$}  {:ty_w$}  ",
                cut(&line.name, name_w),
                cut(&line.ty, ty_w)
            );
            let value = fit(&line.value, width.saturating_sub(head.chars().count()));
            let selected = if i == self.here.selected { "\x1b[7m" } else { "" };
            let value_style = if flash { "\x1b[1;33m" } else { "" };
            out.push_str(selected);
            out.push_str(&fit(&head, width));
            out.push_str(value_style);
            out.push_str(&value);
            out.push_str("\x1b[0m\x1b[K\r\n");
        }
        if log_rows > 0 {
            let names: Vec<&str> = self.watches.iter().map(|(_, e)| e.as_str()).collect();
            let heading = match names.len() {
                0 => " watching nothing; w on a line watches it".to_owned(),
                n => format!(" watching {n}: {}", names.join(", ")),
            };
            row(&mut out, "\x1b[2;7m", &format!("{heading:width$}"));
            let shown = log_rows - 1;
            let first = self.log.len().saturating_sub(shown);
            for i in first..first + shown {
                match self.log.get(i) {
                    Some((at, text)) => {
                        let fresh = now.saturating_duration_since(*at) < FLASH;
                        row(&mut out, if fresh { "\x1b[1;33m" } else { "" }, text);
                    }
                    None => row(&mut out, "", ""),
                }
            }
        }
        let notice = self.notice.as_ref().filter(|(_, at, _)| now.duration_since(*at) < NOTICE);
        let status = match (&self.prompt, notice, &self.stale) {
            (Some(p), ..) => format!(":{p}\x1b[7m \x1b[0m"),
            (None, Some((e, _, true)), _) => format!("\x1b[31m{}\x1b[0m", fit(e, width)),
            (None, Some((e, _, false)), _) => fit(e, width),
            (None, None, Some(e)) => {
                format!("\x1b[31m{}\x1b[0m", fit(&format!("not read again: {e}"), width))
            }
            (None, None, None) if self.paused => fit(&format!("paused  {HELP}"), width),
            (None, None, None) => fit(HELP, width),
        };
        out.push_str(&status);
        out.push_str("\x1b[K\x1b[J");
        out
    }
}

/// `s` cut to `width` characters, with `~` where it was cut.
fn cut(s: &str, width: usize) -> String {
    if s.chars().count() <= width {
        return s.to_owned();
    }
    let mut cut: String = s.chars().take(width.saturating_sub(1)).collect();
    cut.push('~');
    cut
}

/// `s` with no more than `width` characters.
fn fit(s: &str, width: usize) -> String {
    s.chars().take(width).collect()
}

/// Puts the terminal back as it was: the main screen, the cursor, and no mouse reports.
struct Screen;

impl Screen {
    fn enter() -> io::Result<Self> {
        io::stdout().write_all(b"\x1b[?1049h\x1b[?25l\x1b[?1000h\x1b[?1006h")?;
        io::stdout().flush()?;
        Ok(Screen)
    }
}

impl Drop for Screen {
    fn drop(&mut self) {
        let _ = io::stdout().write_all(b"\x1b[?1006l\x1b[?1000l\x1b[?25h\x1b[?1049l");
        let _ = io::stdout().flush();
    }
}

/// Whether stdin has something to read within `timeout`.
fn wait_for_input(timeout: Duration) -> bool {
    let mut fd = libc::pollfd { fd: 0, events: libc::POLLIN, revents: 0 };
    let ms = timeout.as_millis().min(i32::MAX as u128) as i32;
    // SAFETY: one valid pollfd, for the duration of the call.
    unsafe { libc::poll(&mut fd, 1, ms) > 0 }
}

/// Runs the browser on the terminal until `q`.
pub fn run(path: &Path, expr: &str) -> Result<(), String> {
    let mut client =
        Client::connect(path).map_err(|e| format!("can't connect to {}: {e}", path.display()))?;
    let gone = |e: io::Error| format!("lost the lens connection: {e}");
    // The first page, before taking over the terminal, so a mistake shows on it plainly.
    client.page(expr).map_err(gone)??;
    let _raw = RawTerminal::enter(0)
        .map_err(|e| format!("terminal: {e}"))?
        .ok_or("hyperlens browse needs a terminal")?;
    let _screen = Screen::enter().map_err(|e| format!("terminal: {e}"))?;
    let mut browser = Browser::new(expr);
    let mut next = Instant::now();
    let mut stdout = io::stdout();
    // What the terminal shows, to write only what changes it.
    let mut shown = String::new();
    loop {
        let now = Instant::now();
        if now >= next {
            if !browser.paused || browser.page.is_none() {
                browser.refresh(&mut client, now).map_err(gone)?;
            }
            browser.take_writes(&mut client, now).map_err(gone)?;
            next = now + REFRESH;
        }
        let (w, h) = terminal_size(1).unwrap_or((80, 24));
        let frame = browser.frame(w.into(), h.into(), now);
        if frame != shown {
            stdout.write_all(frame.as_bytes()).and_then(|()| stdout.flush()).map_err(gone)?;
            shown = frame;
        }
        if !wait_for_input(next.saturating_duration_since(Instant::now())) {
            continue;
        }
        let mut buf = [0; 256];
        let n = io::stdin().read(&mut buf).map_err(|e| format!("terminal: {e}"))?;
        if n == 0 {
            return Ok(());
        }
        for key in keys(&buf[..n]) {
            if !browser.key(key, &mut client, Instant::now()).map_err(gone)? {
                return Ok(());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lens::WatchWrite;
    use crate::vmi::browse::{Change, Line};

    /// Pages by expression, with a value that goes up each time it's read, and watches.
    #[derive(Default)]
    struct Pages {
        reads: u32,
        watches: Vec<u32>,
        writes: Vec<WatchWrite>,
    }

    impl Source for Pages {
        fn watch(&mut self, expr: &str) -> io::Result<Result<(u32, String), String>> {
            if expr != "task(2).utime" {
                return Ok(Err(format!("can't watch {expr}")));
            }
            self.watches.push(9);
            Ok(Ok((9, "int at 0x2008".into())))
        }

        fn unwatch(&mut self, id: u32) -> io::Result<Result<(), String>> {
            self.watches.retain(|&w| w != id);
            Ok(Ok(()))
        }

        fn writes(&mut self) -> io::Result<Result<Writes, String>> {
            Ok(Ok(Writes { dropped: 0, writes: std::mem::take(&mut self.writes) }))
        }

        fn page(&mut self, expr: &str) -> io::Result<Result<Page, String>> {
            self.reads += 1;
            let line = |name: &str, value: String, link: Option<&str>| Line {
                name: name.into(),
                ty: "int".into(),
                value,
                link: link.map(String::from),
                watch: Some(format!("{expr}.{name}")),
            };
            Ok(match expr {
                "tasks()" => Ok(Page {
                    title: expr.into(),
                    what: "2 processes".into(),
                    lines: vec![
                        line("1", "init".into(), Some("task(1)")),
                        line("2", "sh".into(), Some("task(2)")),
                    ],
                }),
                "task(2)" => Ok(Page {
                    title: expr.into(),
                    what: "struct task_struct".into(),
                    lines: vec![
                        line("pid", "2".into(), None),
                        line("utime", (self.reads / 2).to_string(), None),
                    ],
                }),
                e => Err(format!("no `{e}`")),
            })
        }
    }

    #[test]
    fn reads_keys_and_mouse_clicks() {
        assert_eq!(
            keys(b"\x1b[A\x1b[Bq\r\x7f\x1b[5~\x1b[6~:\x1b"),
            [
                Key::Up,
                Key::Down,
                Key::Char('q'),
                Key::Enter,
                Key::Backspace,
                Key::PageUp,
                Key::PageDown,
                Key::Char(':'),
                Key::Escape
            ]
        );
        assert_eq!(
            keys(b"\x1b[<0;10;5M\x1b[<0;10;5m\x1b[<65;1;1M\x1b[<2;3;4M\x03"),
            [Key::Click(4), Key::WheelDown, Key::RightClick(3), Key::Quit]
        );
        assert_eq!(keys(b"\x1b[99X"), []);
    }

    #[test]
    fn follows_links_and_comes_back() {
        let mut pages = Pages::default();
        let now = Instant::now();
        let mut b = Browser::new("tasks()");
        b.refresh(&mut pages, now).unwrap();
        b.key(Key::Down, &mut pages, now).unwrap();
        b.key(Key::Enter, &mut pages, now).unwrap();
        assert_eq!(b.here.expr, "task(2)");
        // A line without a link stays put; a bad expression keeps the page and says why.
        b.key(Key::Enter, &mut pages, now).unwrap();
        assert_eq!(b.here.expr, "task(2)");
        for key in [Key::Char(':'), Key::Backspace, Key::Char('9'), Key::Char(')'), Key::Enter] {
            b.key(key, &mut pages, now).unwrap();
        }
        assert_eq!(b.here.expr, "task(2)");
        assert_eq!(b.notice.as_ref().map(|(e, ..)| e.as_str()), Some("no `task(29)`"));
        assert!(b.frame(60, 10, now).contains("no `task(29)`"));
        b.refresh(&mut pages, now).unwrap();
        assert!(b.frame(60, 10, now).contains("no `task(29)`"), "a refresh keeps it");
        assert!(!b.frame(60, 10, now + NOTICE).contains("no `task(29)`"));
        b.key(Key::Backspace, &mut pages, now).unwrap();
        assert_eq!((b.here.expr.as_str(), b.here.selected), ("tasks()", 1));
        // A click on the first line's row opens it, or tries to.
        b.key(Key::Click(HEADER), &mut pages, now).unwrap();
        assert_eq!(b.here.selected, 0);
        assert_eq!(b.notice.as_ref().map(|(e, ..)| e.as_str()), Some("no `task(1)`"));
        assert!(!b.key(Key::Char('q'), &mut pages, now).unwrap());
    }

    #[test]
    fn flashes_what_changed() {
        let mut pages = Pages::default();
        let start = Instant::now();
        let mut b = Browser::new("task(2)");
        b.refresh(&mut pages, start).unwrap();
        let frame = b.frame(60, 10, start);
        assert!(frame.contains("pid    int  2"), "{frame:?}");
        assert!(!frame.contains("\x1b[1;33m"));
        b.refresh(&mut pages, start).unwrap();
        b.refresh(&mut pages, start).unwrap();
        assert!(b.changed.contains_key("utime") && !b.changed.contains_key("pid"));
        assert!(b.frame(60, 10, start).contains("\x1b[1;33m"));
        assert!(!b.frame(60, 10, start + FLASH).contains("\x1b[1;33m"));
    }

    #[test]
    fn watches_lines_and_logs_their_writes() {
        let mut pages = Pages::default();
        let now = Instant::now();
        let mut b = Browser::new("task(2)");
        b.refresh(&mut pages, now).unwrap();
        b.key(Key::Char('w'), &mut pages, now).unwrap();
        assert_eq!(b.notice.as_ref().map(|(e, ..)| e.as_str()), Some("can't watch task(2).pid"));
        assert!(b.watches.is_empty());
        // A right click on the second line watches it.
        b.key(Key::RightClick(HEADER + 1), &mut pages, now).unwrap();
        assert_eq!(b.watches, [(9, "task(2).utime".to_owned())]);
        assert_eq!(pages.watches, [9]);
        let frame = b.frame(80, 12, now);
        assert!(frame.contains("*  utime"), "{frame:?}");
        assert!(frame.contains("watching 1: task(2).utime"), "{frame:?}");
        let write = |place: &str, old: &str, new: &str| WatchWrite {
            watch: 9,
            change: Change { place: place.into(), old: old.into(), new: new.into() },
            who: "[sh 2]".into(),
            from: "account_user_time".into(),
        };
        pages.writes = vec![write("", "4", "5"), write("", "5", "5")];
        b.take_writes(&mut pages, now).unwrap();
        let frame = b.frame(80, 12, now);
        assert!(frame.contains("task(2).utime  4 -> 5  [sh 2] account_user_time"), "{frame:?}");
        assert!(frame.contains("task(2).utime  5 (unchanged)"), "{frame:?}");
        // `w` on it again ends it; the log stays.
        b.key(Key::Char('w'), &mut pages, now).unwrap();
        assert!(b.watches.is_empty() && pages.watches.is_empty());
        assert!(b.frame(80, 12, now).contains("4 -> 5"));
        b.key(Key::Char('w'), &mut pages, now).unwrap();
        b.key(Key::Char('W'), &mut pages, now).unwrap();
        assert!(b.watches.is_empty() && pages.watches.is_empty());
    }
}
