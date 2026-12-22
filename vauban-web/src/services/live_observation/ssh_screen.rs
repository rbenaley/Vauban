//! Server-side screen state of one SSH session.
//!
//! An operator who starts watching a session in the middle of `vim` must
//! see the screen as it is now, not a blank terminal waiting for the next
//! byte. The screen is therefore rebuilt in `vauban-web` from the bytes
//! the proxy sent, and never asked from the owner's browser: content
//! coming from the supervised workstation could be forged by it.
//!
//! [`SshScreen`] feeds every output byte to a VT emulator (`avt`) and
//! turns its state into a byte sequence a passive xterm.js instance
//! replays: both buffers (normal and alternate), colours, scroll
//! margins, modes, the cursor and an escape sequence cut in half by a
//! frame boundary. Nothing older than the visible grid is kept.
//!
//! # Why the dump is re-encoded
//!
//! `avt` can already dump its state, but for another `avt`: it restores
//! the cursor with a DEC report (DECRSPS) and writes colours with colon
//! separators, two forms xterm.js does not read the same way. The dump
//! is parsed back with `avt`'s own parser and every function is written
//! again in the plain 7-bit form xterm.js supports.
//!
//! # Two emulators, one layout
//!
//! The owner's terminal is the bundled xterm.js, which measures
//! characters with tables frozen at Unicode 6: an emoji takes one
//! column, a combining mark none. `avt` follows a recent Unicode and
//! gives the emoji two columns and the mark one. Fed the same bytes,
//! the two would disagree on where the cursor is.
//!
//! The text is therefore adapted before it reaches `avt`, so that `avt`
//! lays it out as the owner's terminal does (see [`super::xterm_width`]):
//! a character xterm.js shows on one column and `avt` on two is lent a
//! private-use code point that both show on one, and gets its own code
//! point back in the snapshot; a zero-width character, which xterm.js
//! merges into the cell before it, is left out.
//!
//! # Hostile output
//!
//! What a session prints is chosen by the remote host. A few bytes can
//! ask the emulator for a lot: `ESC[65535b` prints a character 65535
//! times, `ESC c` rebuilds the whole grid. And `avt` only drops the rows
//! that scrolled out at the end of a call, so one call with a whole
//! frame of such sequences would hold gigabytes. The output is therefore
//! given to `avt` in pieces that each add a bounded number of cells, and
//! the sequences that cost more than their own bytes are paid from a
//! credit that refills with time ([`WORK_BURST`], [`WORK_PER_MS`]). A
//! session that spends it is no longer tracked: it cannot be watched,
//! and its owner notices nothing.
//!
//! # Limits
//!
//! A combining mark is absent from the snapshot: `e` followed by a
//! combining acute is restored as `e`, until the line is printed again.
//! Precomposed characters are not concerned. At most
//! [`MAX_PLACEHOLDERS`] distinct characters are lent a code point over
//! the life of a screen; the next ones are restored as U+FFFD.
//!
//! Bytes the proxy dropped while the owner had no socket attached never
//! reached this emulator either. Attributes `avt` does not model
//! (underline styles, hyperlinks, mouse modes) are absent from the
//! snapshot and reappear with the next output that sets them.

use std::fmt::Write as _;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::time::{Duration, Instant};

use avt::ansi::{
    AnsiMode, AnsiModes, CtcOp, CursorPresentation, DecMode, DecModes, EdScope, ElScope, Function,
    OscOp, ParserState, SgrOp, ShellMarker, TbcScope, XtwinopsOp,
};
use avt::{Charset, Color, Pen, ScreenKind};
use unicode_width::UnicodeWidthChar;

use super::xterm_width;

/// Widest screen the emulator accepts. A resize beyond it is clamped.
pub const MAX_COLS: u16 = 500;
/// Tallest screen the emulator accepts. A resize beyond it is clamped.
pub const MAX_ROWS: u16 = 300;
/// Size used until the owner's terminal announces its own.
pub const DEFAULT_COLS: u16 = 80;
/// Size used until the owner's terminal announces its own.
pub const DEFAULT_ROWS: u16 = 24;

/// Most distinct characters lent a private-use code point by one screen.
pub const MAX_PLACEHOLDERS: usize = 4096;
/// First of the code points lent (Supplementary Private Use Area-B):
/// one column in both emulators.
const PLACEHOLDER_FIRST: u32 = 0x10_0000;
/// Last code point of that area.
const PLACEHOLDER_LAST: u32 = 0x10_FFFD;

/// Bytes charged to the memory budget for one cell of one buffer.
const CELL_COST_BYTES: usize = 24;

/// Cells the emulator may write at once for sequences that cost more
/// than their own bytes: some sixty full screens of the largest size,
/// thousands of an ordinary one.
pub const WORK_BURST: u64 = 10_000_000;
/// Cells of that credit given back every millisecond: a hundred full
/// screens of the largest size per second.
pub const WORK_PER_MS: u64 = 20_000;
/// Cells the emulator may add before it is made to drop the rows that
/// scrolled out. One function can add its own cells on top.
const PENDING_CELLS: usize = 65_536;
/// Longest run of text given to the emulator as one function.
const TEXT_RUN_BYTES: usize = 4096;

/// What a function asks of the emulator beyond the bytes it is made of:
/// the cells it writes, weighted by how slowly it writes them, and the
/// cells it may add to the buffer until the rows that scrolled out are
/// dropped.
fn cost(function: &Function<'_>, cols: usize, rows: usize) -> (u64, usize) {
    let screen = cols * rows;
    let lines = |n: u16| usize::from(n).clamp(1, rows) * cols;
    let (work, added) = match function {
        Function::Print(text) => (0, text.len() + cols),
        Function::Lf | Function::Nel => (0, cols),
        Function::Rep(n) => {
            let n = usize::from(*n).max(1);
            (n * 4, n + cols)
        }
        Function::Decaln => (screen * 4, 0),
        Function::Ris => (screen, screen),
        Function::Ed(_) => (screen, screen),
        Function::Il(n) | Function::Dl(n) | Function::Su(n) | Function::Sd(n) => {
            (lines(*n), lines(*n))
        }
        Function::Decset(modes) | Function::Decrst(modes) => {
            let switches = modes
                .as_slice()
                .iter()
                .filter(|mode| {
                    matches!(
                        mode,
                        DecMode::AltScreenBuffer | DecMode::SaveCursorAltScreenBuffer
                    )
                })
                .count();
            (switches * screen, switches * screen)
        }
        // At most one row, or the state of the terminal.
        _ => (0, 0),
    };
    (u64::try_from(work).unwrap_or(u64::MAX), added)
}

/// The credit costly sequences are paid from.
struct WorkCredit {
    left: u64,
    refilled_at: Option<Instant>,
}

impl WorkCredit {
    fn new() -> Self {
        Self {
            left: WORK_BURST,
            refilled_at: None,
        }
    }

    fn refill(&mut self, now: Instant) {
        let since = self
            .refilled_at
            .map_or(Duration::ZERO, |at| now.saturating_duration_since(at));
        let millis = u64::try_from(since.as_millis()).unwrap_or(u64::MAX);
        // A fraction of a millisecond is kept for the next refill.
        if self.refilled_at.is_none() || millis > 0 {
            self.refilled_at = Some(now);
        }
        self.left = self
            .left
            .saturating_add(millis.saturating_mul(WORK_PER_MS))
            .min(WORK_BURST);
    }

    /// Whether there was enough left.
    fn spend(&mut self, work: u64) -> bool {
        let rest = self.left.checked_sub(work);
        self.left = rest.unwrap_or(0);
        rest.is_some()
    }
}

/// The output asked for more work than the credit allows.
struct Overspent;

/// Give `text` to the emulator in pieces of bounded weight.
///
/// `meter` parses the same text one step ahead, to know what a sequence
/// asks for before the emulator does it.
fn feed_metered(
    term: &mut avt::Terminal,
    meter: &mut avt::Parser,
    credit: &mut WorkCredit,
    text: &str,
) -> Result<(), Overspent> {
    let (cols, rows) = term.size();
    let (mut fed, mut at, mut pending) = (0, 0, 0_usize);
    while let Some(rest) = text.get(at..).filter(|rest| !rest.is_empty()) {
        let run = if meter.state == ParserState::Ground {
            rest.find(is_control)
                .unwrap_or(rest.len())
                .min(rest.floor_char_boundary(TEXT_RUN_BYTES))
        } else {
            0
        };
        // Inside a sequence, one character at a time: it ends where the
        // meter says so.
        let step = match run {
            0 => rest.chars().next().map_or(rest.len(), char::len_utf8),
            run => run,
        };
        for function in meter.feed(rest.get(..step).unwrap_or(rest)) {
            let (work, added) = cost(&function, cols, rows);
            if !credit.spend(work) {
                return Err(Overspent);
            }
            pending = pending.saturating_add(added);
        }
        at += step;
        if pending >= PENDING_CELLS {
            term.feed(text.get(fed..at).unwrap_or_default());
            (fed, pending) = (at, 0);
        }
    }
    term.feed(text.get(fed..).unwrap_or_default());
    Ok(())
}

/// Whether `c` ends a run of printed text (C0, DEL and C1).
fn is_control(c: char) -> bool {
    c < '\u{20}' || ('\u{7f}'..='\u{9f}').contains(&c)
}

/// Upper bound of the memory one screen of this size holds: two buffers
/// (normal and alternate) of `cols x rows` cells.
pub fn memory_estimate(cols: u16, rows: u16) -> usize {
    let (cols, rows) = clamp_size(cols, rows);
    usize::from(cols) * usize::from(rows) * 2 * CELL_COST_BYTES
}

fn clamp_size(cols: u16, rows: u16) -> (u16, u16) {
    (cols.clamp(1, MAX_COLS), rows.clamp(1, MAX_ROWS))
}

/// Whether `avt` gives `c` two columns (its own rule, restated).
fn emulator_wide(c: char) -> bool {
    c > '\u{7e}' && c.width().unwrap_or(1) == 2
}

fn in_placeholder_area(c: char) -> bool {
    (PLACEHOLDER_FIRST..=PLACEHOLDER_LAST).contains(&u32::from(c))
}

/// The characters lent a code point, and which one.
#[derive(Default)]
struct Placeholders {
    lent: std::collections::HashMap<char, char>,
    originals: Vec<char>,
}

impl Placeholders {
    /// The code point standing for `c` in the emulator.
    fn lend(&mut self, c: char) -> char {
        if let Some(placeholder) = self.lent.get(&c) {
            return *placeholder;
        }
        let next = u32::try_from(self.originals.len())
            .ok()
            .filter(|_| self.originals.len() < MAX_PLACEHOLDERS)
            .and_then(|index| char::from_u32(PLACEHOLDER_FIRST + index));
        match next {
            Some(placeholder) => {
                self.lent.insert(c, placeholder);
                self.originals.push(c);
                placeholder
            }
            None => '\u{fffd}',
        }
    }

    /// The text as the emulator must see it to lay it out like the
    /// owner's terminal.
    fn adapt<'a>(&mut self, text: &'a str) -> std::borrow::Cow<'a, str> {
        if text.is_ascii() {
            return std::borrow::Cow::Borrowed(text);
        }
        let mut out = String::with_capacity(text.len());
        for c in text.chars() {
            // ASCII and the controls, C1 included, are the parser's.
            if u32::from(c) < 0xA0 {
                out.push(c);
            } else if in_placeholder_area(c) {
                // A character of the area itself is lent one too, so
                // that every code point of the area in the emulator is
                // one this table gave.
                out.push(self.lend(c));
            } else {
                match xterm_width::width(c) {
                    // Merged into the previous cell by xterm.js.
                    0 => {}
                    1 if emulator_wide(c) => out.push(self.lend(c)),
                    _ => out.push(c),
                }
            }
        }
        std::borrow::Cow::Owned(out)
    }

    /// Give every lent code point of `text` its character back.
    fn restore(&self, text: String) -> String {
        if self.originals.is_empty() || !text.chars().any(in_placeholder_area) {
            return text;
        }
        text.chars()
            .map(|c| {
                u32::from(c)
                    .checked_sub(PLACEHOLDER_FIRST)
                    .and_then(|index| self.originals.get(usize::try_from(index).ok()?))
                    .copied()
                    .unwrap_or(c)
            })
            .collect()
    }
}

/// Rewrite the one escape sequence the two parsers read differently.
///
/// `ESC k` opens a title string for the emulator (the screen and tmux
/// convention): it then ignores everything up to a terminator. The
/// bundled xterm.js gives `ESC k` no meaning and prints what follows.
/// Left alone, a session that emits it would show its output to its
/// owner and hide it from an operator who joins afterwards. `ESC \\`
/// leaves both parsers on the ground state, as `ESC k` leaves xterm.js.
///
/// `after_escape` carries "the last character was ESC" across calls: a
/// frame boundary may fall between the two.
fn align_escapes<'a>(text: &'a str, after_escape: &mut bool) -> std::borrow::Cow<'a, str> {
    let ends_with_escape = text.ends_with('\u{1b}');
    let starts_title = *after_escape && text.starts_with('k');
    if !starts_title && !text.contains("\u{1b}k") {
        if !text.is_empty() {
            *after_escape = ends_with_escape;
        }
        return std::borrow::Cow::Borrowed(text);
    }
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        out.push(if *after_escape && c == 'k' { '\\' } else { c });
        *after_escape = c == '\u{1b}';
    }
    std::borrow::Cow::Owned(out)
}

/// The visible state of one SSH terminal, rebuilt from the proxy output.
pub struct SshScreen {
    /// `None` once the emulator panicked or the output asked too much of
    /// it: the screen is lost for good and no snapshot is served from a
    /// state nobody can vouch for.
    term: Option<avt::Terminal>,
    /// Reads the output one step ahead of `term`.
    meter: avt::Parser,
    credit: WorkCredit,
    /// Bytes of a UTF-8 character cut by a frame boundary (at most 3).
    carry: Vec<u8>,
    /// Characters the emulator sees under another code point.
    placeholders: Placeholders,
    /// The last character given to the emulator was ESC.
    after_escape: bool,
}

impl SshScreen {
    /// A blank screen. Out-of-range sizes are clamped.
    pub fn new(cols: u16, rows: u16) -> Self {
        let (cols, rows) = clamp_size(cols, rows);
        Self {
            term: avt::Terminal::new(usize::from(cols), usize::from(rows)).ok(),
            meter: avt::Parser::new(),
            credit: WorkCredit::new(),
            carry: Vec::new(),
            placeholders: Placeholders::default(),
            after_escape: false,
        }
    }

    /// A screen that was never kept: no snapshot is served from it.
    pub fn lost() -> Self {
        Self {
            term: None,
            meter: avt::Parser::new(),
            credit: WorkCredit::new(),
            carry: Vec::new(),
            placeholders: Placeholders::default(),
            after_escape: false,
        }
    }

    /// Current size as `(cols, rows)`, or `None` when the screen is lost.
    pub fn size(&self) -> Option<(u16, u16)> {
        let (cols, rows) = self.term.as_ref()?.size();
        Some((u16::try_from(cols).ok()?, u16::try_from(rows).ok()?))
    }

    /// Whether the emulator is still usable.
    pub fn is_available(&self) -> bool {
        self.term.is_some()
    }

    /// Apply output bytes received from the proxy.
    ///
    /// A character split across two calls is completed by the second
    /// one. Invalid UTF-8 becomes U+FFFD, as in a browser terminal.
    ///
    /// Output that asks the emulator for more than [`WORK_BURST`] allows
    /// makes the screen unavailable.
    pub fn feed(&mut self, bytes: &[u8]) {
        self.feed_at(bytes, Instant::now());
    }

    fn feed_at(&mut self, bytes: &[u8], now: Instant) {
        self.credit.refill(now);
        let (meter, credit) = (&mut self.meter, &mut self.credit);
        let placeholders = &mut self.placeholders;
        let after_escape = &mut self.after_escape;
        let Some(term) = self.term.as_mut() else {
            return;
        };
        let mut data = std::mem::take(&mut self.carry);
        data.extend_from_slice(bytes);
        let mut carry = Vec::new();
        let fed = catch_unwind(AssertUnwindSafe(|| {
            let mut rest: &[u8] = &data;
            loop {
                match std::str::from_utf8(rest) {
                    Ok(text) => {
                        let text = align_escapes(text, after_escape);
                        feed_metered(term, meter, credit, &placeholders.adapt(&text))?;
                        break;
                    }
                    Err(error) => {
                        let (valid, after) = rest.split_at(error.valid_up_to());
                        if let Ok(text) = std::str::from_utf8(valid) {
                            let text = align_escapes(text, after_escape);
                            feed_metered(term, meter, credit, &placeholders.adapt(&text))?;
                        }
                        match error.error_len() {
                            Some(len) => {
                                feed_metered(term, meter, credit, "\u{fffd}")?;
                                *after_escape = false;
                                rest = after.get(len..).unwrap_or_default();
                            }
                            None => {
                                carry.extend_from_slice(after);
                                break;
                            }
                        }
                    }
                }
            }
            Ok(())
        }));
        match fed {
            Ok(Ok(())) => self.carry = carry,
            Ok(Err(Overspent)) | Err(_) => self.term = None,
        }
    }

    /// Follow a resize of the owner's terminal. Out-of-range sizes are
    /// clamped.
    pub fn resize(&mut self, cols: u16, rows: u16) {
        let (cols, rows) = clamp_size(cols, rows);
        let Some(term) = self.term.as_mut() else {
            return;
        };
        let resized = catch_unwind(AssertUnwindSafe(|| {
            term.resize(usize::from(cols), usize::from(rows));
        }));
        if resized.is_err() {
            self.term = None;
        }
    }

    /// Bytes that bring a blank terminal of the same size to the current
    /// visible state. `None` when the screen is lost.
    pub fn snapshot(&self) -> Option<Vec<u8>> {
        let term = self.term.as_ref()?;
        let encoded = catch_unwind(AssertUnwindSafe(|| encode_snapshot(term))).ok()?;
        let mut bytes = self.placeholders.restore(encoded).into_bytes();
        bytes.extend_from_slice(&self.carry);
        Some(bytes)
    }
}

/// Where the replay stands while the dump is re-encoded.
struct ReplayState {
    /// First row of the scroll region, 1-based, as last set by the dump.
    top_margin: u16,
    /// Whether the dump has switched to the alternate buffer.
    on_alternate: bool,
}

fn encode_snapshot(term: &avt::Terminal) -> String {
    let dump = term.dump();
    let mut out = String::with_capacity(dump.len() + 64);
    let mut replay = ReplayState {
        top_margin: 1,
        on_alternate: false,
    };
    let mut parser = avt::Parser::new();
    for function in parser.feed(&dump) {
        encode_function(&mut out, &function, term, &mut replay);
    }
    // The dump ends with the sequence the emulator was in the middle of.
    // The parser kept it; it starts at the last introducer of the dump.
    if parser.state != ParserState::Ground
        && let Some(start) = dump.rfind(is_introducer)
    {
        push_seven_bit(&mut out, dump.get(start..).unwrap_or_default());
    }
    out
}

fn is_introducer(c: char) -> bool {
    matches!(c, '\u{1b}' | '\u{90}' | '\u{98}' | '\u{9b}' | '\u{9d}')
}

/// Write `text` with every C1 control in its two-character 7-bit form.
fn push_seven_bit(out: &mut String, text: &str) {
    for c in text.chars() {
        match u32::from(c) {
            code @ 0x80..=0x9f => {
                out.push('\u{1b}');
                out.push(char::from_u32(code - 0x40).unwrap_or('?'));
            }
            _ => out.push(c),
        }
    }
}

fn csi(out: &mut String, body: std::fmt::Arguments<'_>) {
    out.push_str("\u{1b}[");
    // Writing to a String cannot fail.
    let _ = out.write_fmt(body);
}

fn dec_mode_number(mode: &DecMode) -> u16 {
    match mode {
        DecMode::CursorKeys => 1,
        DecMode::Origin => 6,
        DecMode::AutoWrap => 7,
        DecMode::TextCursorEnable => 25,
        DecMode::AltScreenBuffer => 1047,
        DecMode::SaveCursor => 1048,
        DecMode::SaveCursorAltScreenBuffer => 1049,
        DecMode::BracketedPaste => 2004,
    }
}

fn push_dec_modes(out: &mut String, modes: &DecModes, set: bool) {
    for mode in modes.as_slice() {
        csi(
            out,
            format_args!("?{}{}", dec_mode_number(mode), if set { 'h' } else { 'l' }),
        );
    }
}

fn push_ansi_modes(out: &mut String, modes: &AnsiModes, set: bool) {
    for mode in modes.as_slice() {
        let number = match mode {
            AnsiMode::Insert => 4,
            AnsiMode::NewLine => 20,
        };
        csi(out, format_args!("{number}{}", if set { 'h' } else { 'l' }));
    }
}

fn push_color(params: &mut Vec<String>, color: Color, base: u16) {
    match color {
        Color::Indexed(c) if c < 8 => params.push((base + u16::from(c)).to_string()),
        Color::Indexed(c) if c < 16 => params.push((base + 52 + u16::from(c)).to_string()),
        Color::Indexed(c) => params.push(format!("{};5;{c}", base + 8)),
        Color::RGB(rgb) => params.push(format!("{};2;{};{};{}", base + 8, rgb.r, rgb.g, rgb.b)),
    }
}

fn push_sgr(out: &mut String, ops: &[SgrOp]) {
    // An empty list changes nothing: write nothing.
    if ops.is_empty() {
        return;
    }
    let mut params = Vec::with_capacity(ops.len());
    for op in ops {
        match op {
            SgrOp::Reset => params.push("0".to_owned()),
            SgrOp::SetBoldIntensity => params.push("1".to_owned()),
            SgrOp::SetFaintIntensity => params.push("2".to_owned()),
            SgrOp::SetItalic => params.push("3".to_owned()),
            SgrOp::SetUnderline => params.push("4".to_owned()),
            SgrOp::SetBlink => params.push("5".to_owned()),
            SgrOp::SetInverse => params.push("7".to_owned()),
            SgrOp::SetStrikethrough => params.push("9".to_owned()),
            SgrOp::ResetIntensity => params.push("22".to_owned()),
            SgrOp::ResetItalic => params.push("23".to_owned()),
            SgrOp::ResetUnderline => params.push("24".to_owned()),
            SgrOp::ResetBlink => params.push("25".to_owned()),
            SgrOp::ResetInverse => params.push("27".to_owned()),
            SgrOp::ResetStrikethrough => params.push("29".to_owned()),
            SgrOp::SetForegroundColor(color) => push_color(&mut params, *color, 30),
            SgrOp::ResetForegroundColor => params.push("39".to_owned()),
            SgrOp::SetBackgroundColor(color) => push_color(&mut params, *color, 40),
            SgrOp::ResetBackgroundColor => params.push("49".to_owned()),
        }
    }
    csi(out, format_args!("{}m", params.join(";")));
}

/// The full attribute list of `pen`, starting from a reset.
fn pen_ops(pen: &Pen) -> Vec<SgrOp> {
    let mut ops = vec![SgrOp::Reset];
    if let Some(color) = pen.foreground() {
        ops.push(SgrOp::SetForegroundColor(color));
    }
    if let Some(color) = pen.background() {
        ops.push(SgrOp::SetBackgroundColor(color));
    }
    if pen.is_bold() {
        ops.push(SgrOp::SetBoldIntensity);
    }
    if pen.is_faint() {
        ops.push(SgrOp::SetFaintIntensity);
    }
    if pen.is_italic() {
        ops.push(SgrOp::SetItalic);
    }
    if pen.is_underline() {
        ops.push(SgrOp::SetUnderline);
    }
    if pen.is_strikethrough() {
        ops.push(SgrOp::SetStrikethrough);
    }
    if pen.is_blink() {
        ops.push(SgrOp::SetBlink);
    }
    if pen.is_inverse() {
        ops.push(SgrOp::SetInverse);
    }
    ops
}

/// Restore a cursor the dump describes with a DEC report.
///
/// xterm.js has no such report. The origin mode is set explicitly, then
/// the cursor is addressed, relative to the scroll region when the
/// origin mode is on. A cursor waiting to wrap past the last column is
/// rebuilt by printing that column's character again: this is the only
/// way to put a terminal in that state.
fn push_cursor(
    out: &mut String,
    cursor: &CursorPresentation,
    term: &avt::Terminal,
    replay: &ReplayState,
) {
    csi(
        out,
        format_args!("?6{}", if cursor.origin_mode { 'h' } else { 'l' }),
    );
    let row = if cursor.origin_mode {
        cursor
            .row
            .saturating_sub(replay.top_margin.saturating_sub(1))
            .max(1)
    } else {
        cursor.row
    };
    if !cursor.pending_wrap {
        csi(out, format_args!("{row};{}H", cursor.col));
        return;
    }

    let screen = if replay.on_alternate {
        (term.active_screen_kind() == ScreenKind::Alternate).then(|| term.screen())
    } else {
        Some(term.primary_screen())
    };
    let cells = screen
        .and_then(|screen| screen.row(usize::from(cursor.row.saturating_sub(1))))
        .map(avt::Row::cells)
        .unwrap_or_default();
    // The last column holds either a narrow character or the second half
    // of a wide one, whose first half sits one column to the left.
    let last = cells.len().saturating_sub(1);
    let head = match cells.get(last) {
        Some(cell) if cell.width() == 0 && last > 0 => last - 1,
        _ => last,
    };
    match cells.get(head) {
        Some(cell) => {
            csi(out, format_args!("{row};{}H", head + 1));
            push_sgr(out, &pen_ops(cell.pen()));
            out.push(cell.char());
        }
        None => {
            csi(out, format_args!("{row};{}H", cursor.col));
            push_sgr(out, &[SgrOp::Reset]);
            out.push(' ');
        }
    }
}

fn encode_function(
    out: &mut String,
    function: &Function<'_>,
    term: &avt::Terminal,
    replay: &mut ReplayState,
) {
    match function {
        Function::Bs => out.push('\u{08}'),
        Function::Cbt(n) => csi(out, format_args!("{n}Z")),
        Function::Cha(n) => csi(out, format_args!("{n}G")),
        Function::Cht(n) => csi(out, format_args!("{n}I")),
        Function::Cnl(n) => csi(out, format_args!("{n}E")),
        Function::Cpl(n) => csi(out, format_args!("{n}F")),
        Function::Cr => out.push('\r'),
        // xterm.js has no CTC: use the tab-stop controls it implements.
        Function::Ctc(CtcOp::Set) => out.push_str("\u{1b}H"),
        Function::Ctc(CtcOp::ClearCurrentColumn) => csi(out, format_args!("0g")),
        Function::Ctc(CtcOp::ClearAll) => csi(out, format_args!("3g")),
        Function::Cub(n) => csi(out, format_args!("{n}D")),
        Function::Cud(n) => csi(out, format_args!("{n}B")),
        Function::Cuf(n) => csi(out, format_args!("{n}C")),
        Function::Cup(row, col) => csi(out, format_args!("{row};{col}H")),
        Function::Cuu(n) => csi(out, format_args!("{n}A")),
        Function::Dch(n) => csi(out, format_args!("{n}P")),
        Function::Decaln => out.push_str("\u{1b}#8"),
        Function::Decrc => out.push_str("\u{1b}8"),
        Function::Decrsps(cursor) => push_cursor(out, cursor, term, replay),
        Function::Decrst(modes) => {
            if modes.as_slice().contains(&DecMode::AltScreenBuffer) {
                replay.on_alternate = false;
            }
            push_dec_modes(out, modes, false);
        }
        Function::Decsc => out.push_str("\u{1b}7"),
        Function::Decset(modes) => {
            if modes.as_slice().contains(&DecMode::AltScreenBuffer) {
                replay.on_alternate = true;
            }
            push_dec_modes(out, modes, true);
        }
        Function::Decst8c => csi(out, format_args!("?5W")),
        Function::Decstbm(top, bottom) => {
            replay.top_margin = (*top).max(1);
            csi(out, format_args!("{top};{bottom}r"));
        }
        Function::Decstr => csi(out, format_args!("!p")),
        Function::Dl(n) => csi(out, format_args!("{n}M")),
        Function::Ech(n) => csi(out, format_args!("{n}X")),
        Function::Ed(scope) => {
            let n = match scope {
                EdScope::Below => 0,
                EdScope::Above => 1,
                EdScope::All => 2,
                EdScope::SavedLines => 3,
                EdScope::ScrollAll => 22,
            };
            csi(out, format_args!("{n}J"));
        }
        Function::El(scope) => {
            let n = match scope {
                ElScope::ToRight => 0,
                ElScope::ToLeft => 1,
                ElScope::All => 2,
            };
            csi(out, format_args!("{n}K"));
        }
        Function::G1d4(charset) => {
            out.push_str("\u{1b})");
            out.push(charset_final(*charset));
        }
        Function::Gzd4(charset) => {
            out.push_str("\u{1b}(");
            out.push(charset_final(*charset));
        }
        Function::Ht => out.push('\t'),
        Function::Hts => out.push_str("\u{1b}H"),
        Function::Ich(n) => csi(out, format_args!("{n}@")),
        Function::Il(n) => csi(out, format_args!("{n}L")),
        Function::Lf => out.push('\n'),
        Function::Nel => out.push_str("\u{1b}E"),
        Function::Osc(OscOp::ShellIntegration(marker)) => {
            out.push_str("\u{1b}]133;");
            match marker {
                ShellMarker::PromptStart => out.push('A'),
                ShellMarker::CommandStart => out.push('B'),
                ShellMarker::CommandExecuted => out.push('C'),
                ShellMarker::CommandFinished { exit_status } => {
                    out.push('D');
                    if let Some(status) = exit_status {
                        let _ = write!(out, ";{status}");
                    }
                }
            }
            out.push_str("\u{1b}\\");
        }
        Function::Print(text) => out.push_str(text),
        Function::Rep(n) => csi(out, format_args!("{n}b")),
        Function::Ri => out.push_str("\u{1b}M"),
        Function::Ris => out.push_str("\u{1b}c"),
        Function::Rm(modes) => push_ansi_modes(out, modes, false),
        Function::Scorc => csi(out, format_args!("u")),
        Function::Scosc => csi(out, format_args!("s")),
        Function::Sd(n) => csi(out, format_args!("{n}T")),
        Function::Sgr(ops) => push_sgr(out, ops.as_slice()),
        Function::Si => out.push('\u{0f}'),
        Function::Sm(modes) => push_ansi_modes(out, modes, true),
        Function::So => out.push('\u{0e}'),
        Function::Su(n) => csi(out, format_args!("{n}S")),
        Function::Tbc(TbcScope::CurrentColumn) => csi(out, format_args!("0g")),
        Function::Tbc(TbcScope::All) => csi(out, format_args!("3g")),
        Function::Vpa(n) => csi(out, format_args!("{n}d")),
        Function::Vpr(n) => csi(out, format_args!("{n}e")),
        Function::Xtwinops(XtwinopsOp::Resize(cols, rows)) => {
            csi(out, format_args!("8;{rows};{cols}t"));
        }
    }
}

fn charset_final(charset: Charset) -> char {
    match charset {
        Charset::Drawing => '0',
        Charset::Ascii => 'B',
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    /// Replay `snapshot` on a blank emulator of the same size and return
    /// what it then dumps: equal dumps mean equal state.
    fn replayed_dump(cols: u16, rows: u16, snapshot: &[u8]) -> String {
        let mut replica = SshScreen::new(cols, rows);
        replica.feed(snapshot);
        replica.term.as_ref().unwrap().dump()
    }

    /// The late-joiner contract: the snapshot, replayed on a blank screen,
    /// yields the same state as the original, and keeps yielding it after
    /// the same later output.
    /// The whole state of a screen, with every character under its own
    /// code point: two screens may have lent theirs in another order.
    fn state(screen: &SshScreen) -> String {
        screen
            .placeholders
            .restore(screen.term.as_ref().unwrap().dump())
    }

    fn assert_late_join(cols: u16, rows: u16, before: &[u8], after: &[u8]) {
        let mut owner = SshScreen::new(cols, rows);
        owner.feed(before);
        let snapshot = owner.snapshot().expect("screen available");
        let mut observer = SshScreen::new(cols, rows);
        observer.feed(&snapshot);
        assert_eq!(
            state(&observer),
            state(&owner),
            "state right after the snapshot"
        );
        owner.feed(after);
        observer.feed(after);
        assert_eq!(
            state(&observer),
            state(&owner),
            "state after the same later output"
        );
    }

    /// Column of the cursor, from 0.
    fn cursor_col(screen: &SshScreen) -> usize {
        screen.term.as_ref().unwrap().cursor().col
    }

    #[test]
    fn gwt_emoji_takes_one_column_as_in_the_owner_terminal() {
        // xterm.js 5.5 shows an emoji on one column: after "🙂 ok" the
        // owner's cursor is on the fifth column, and so must ours be.
        let mut screen = SshScreen::new(20, 4);
        screen.feed("🙂 ok".as_bytes());
        assert_eq!(cursor_col(&screen), 4);
        // The operator gets the emoji itself, not what stood for it.
        let snapshot = String::from_utf8(screen.snapshot().unwrap()).unwrap();
        assert!(snapshot.contains("🙂 ok"), "{snapshot:?}");
        assert!(!snapshot.chars().any(in_placeholder_area));
        assert_late_join(20, 4, "✅ done 🙂🙂 ".as_bytes(), "next 🚀\r\n".as_bytes());
    }

    #[test]
    fn gwt_emoji_does_not_move_the_wrap_point() {
        // Ten emoji fill a line of ten columns exactly, as in xterm.js;
        // counted on two columns each they would wrap after five.
        let mut screen = SshScreen::new(10, 4);
        screen.feed("🙂".repeat(10).as_bytes());
        let term = screen.term.as_ref().unwrap();
        assert_eq!(term.cursor().row, 0);
        screen.feed(b"x");
        assert_eq!(screen.term.as_ref().unwrap().cursor().row, 1);
    }

    #[test]
    fn attack_title_escape_does_not_hide_output_from_a_late_operator() {
        // `ESC k` means nothing to the bundled xterm.js: the owner
        // sees what follows. The emulator would take it for a title
        // string and ignore the output up to the next terminator.
        let mut owner = SshScreen::new(40, 4);
        owner.feed(b"$ \x1bkrm -rf /srv/data\r\n");
        assert_eq!(text_rows(&owner)[0], "$ rm -rf /srv/data");
        // The snapshot leaves the operator's terminal on the ground
        // state: later output is shown as well.
        let snapshot = owner.snapshot().expect("screen available");
        assert!(!snapshot.windows(2).any(|w| w == b"\x1bX" || w == b"\x1bk"));
        assert_late_join(40, 4, b"$ \x1bkwhoami\r\n", b"root\r\n$ ");
    }

    #[test]
    fn attack_title_escape_cut_by_a_frame_is_still_harmless() {
        let mut owner = SshScreen::new(40, 4);
        owner.feed(b"a\x1b");
        owner.feed(b"kb");
        // An invalid byte between the two ends the escape sequence:
        // the `k` that follows is an ordinary letter and stays one.
        owner.feed(b"\x1b\xffkc");
        assert_eq!(text_rows(&owner)[0], "abkc");
    }

    #[test]
    fn title_escape_rewrite_leaves_other_sequences_alone() {
        let mut after = false;
        assert!(matches!(
            align_escapes("\u{1b}[1mk\u{1b}]0;k\u{7}", &mut after),
            std::borrow::Cow::Borrowed(_)
        ));
        assert!(!after);
        assert_eq!(align_escapes("x\u{1b}", &mut after), "x\u{1b}");
        assert!(after);
        assert_eq!(align_escapes("", &mut after), "");
        assert!(after, "an empty frame changes nothing");
        assert_eq!(
            align_escapes("kk\u{1b}\u{1b}k", &mut after),
            "\\k\u{1b}\u{1b}\\"
        );
        assert!(!after);
    }

    #[test]
    fn gwt_combining_mark_takes_no_column() {
        let mut screen = SshScreen::new(20, 4);
        screen.feed("e\u{301}t\u{e9} 👨\u{200d}👩 x\u{fe0f}".as_bytes());
        // e, t, é, space, man, woman, space, x: eight columns.
        assert_eq!(cursor_col(&screen), 8);
        let snapshot = String::from_utf8(screen.snapshot().unwrap()).unwrap();
        assert!(snapshot.contains("et\u{e9} 👨👩 x"), "{snapshot:?}");
    }

    #[test]
    fn gwt_wide_characters_keep_two_columns() {
        let mut screen = SshScreen::new(20, 4);
        screen.feed("日本 ｆ".as_bytes());
        assert_eq!(cursor_col(&screen), 7);
        assert!(screen.placeholders.originals.is_empty());
    }

    #[test]
    fn attack_private_use_characters_cannot_impersonate_a_lent_one() {
        // The session prints the very code point that stands for the
        // emoji in the emulator. It must come back as itself.
        let mut screen = SshScreen::new(20, 4);
        screen.feed("🙂".as_bytes());
        let lent = screen.placeholders.lent[&'🙂'];
        let mut text = String::new();
        text.push(lent);
        text.push('\u{10fffd}');
        screen.feed(text.as_bytes());
        let snapshot = String::from_utf8(screen.snapshot().unwrap()).unwrap();
        let mut expected = String::from("🙂");
        expected.push(lent);
        expected.push('\u{10fffd}');
        assert!(snapshot.contains(&expected), "{snapshot:?}");
    }

    #[test]
    fn limit_lent_code_points_are_bounded() {
        let mut screen = SshScreen::new(80, 24);
        let mut text = String::new();
        for index in 0..(MAX_PLACEHOLDERS as u32 + 500) {
            text.push(char::from_u32(PLACEHOLDER_FIRST + index).unwrap());
        }
        screen.feed(text.as_bytes());
        assert_eq!(screen.placeholders.originals.len(), MAX_PLACEHOLDERS);
        assert_eq!(screen.placeholders.lent.len(), MAX_PLACEHOLDERS);
        // Past the bound: the replacement character, one column wide.
        assert_eq!(screen.placeholders.lend('🙂'), '\u{fffd}');
        assert!(screen.snapshot().is_some());
    }

    #[test]
    fn adapted_text_has_the_same_width_in_both_emulators() {
        // Whatever comes in, what the emulator is fed is laid out by
        // it as xterm.js lays out the original.
        let mut placeholders = Placeholders::default();
        let original = "a🙂é e\u{301} 日本 ✅ \u{1f1eb}\u{1f1f7} \u{100003} ｆ ⭐ 👍\u{1f3fd}";
        let adapted = placeholders.adapt(original).into_owned();
        let xterm: usize = original
            .chars()
            .map(|c| usize::from(xterm_width::width(c)))
            .sum();
        let emulator: usize = adapted
            .chars()
            .map(|c| if emulator_wide(c) { 2 } else { 1 })
            .sum();
        assert_eq!(emulator, xterm);
        assert_eq!(
            placeholders.restore(adapted).chars().count(),
            original.chars().count() - 1
        );
    }

    fn text_rows(screen: &SshScreen) -> Vec<String> {
        screen
            .term
            .as_ref()
            .unwrap()
            .screen()
            .visible_rows()
            .map(|row| row.text().trim_end().to_owned())
            .collect()
    }

    #[test]
    fn snapshot_of_a_blank_screen_replays_to_a_blank_screen() {
        assert_late_join(80, 24, b"", b"hello");
    }

    #[test]
    fn snapshot_restores_text_colours_and_cursor() {
        assert_late_join(
            80,
            24,
            b"user@host:~$ ls\r\n\x1b[1;38;2;10;200;30mbold green\x1b[0m \x1b[48;5;196mred bg\x1b[0m\r\n\x1b[5;10H",
            b"X",
        );
    }

    #[test]
    fn snapshot_writes_colours_with_semicolons_only() {
        let mut screen = SshScreen::new(40, 5);
        screen.feed(b"\x1b[38;2;1;2;3mA\x1b[48;5;200mB");
        let snapshot = String::from_utf8(screen.snapshot().unwrap()).unwrap();
        assert!(snapshot.contains("38;2;1;2;3"), "{snapshot:?}");
        assert!(snapshot.contains("48;5;200"), "{snapshot:?}");
        // xterm.js reads `38:2:1:2:3` with a colour-space slot: wrong colour.
        assert!(!snapshot.contains(':'), "{snapshot:?}");
    }

    #[test]
    fn snapshot_is_seven_bit_controls_only() {
        let mut screen = SshScreen::new(20, 6);
        // Alternate screen, margins, origin mode, saved cursor, pending wrap.
        screen.feed(b"\x1b7\x1b[?1049h\x1b[2;5r\x1b[?6h\x1b[2;1H01234567890123456789");
        let snapshot = String::from_utf8(screen.snapshot().unwrap()).unwrap();
        assert!(
            !snapshot.chars().any(|c| ('\u{80}'..='\u{9f}').contains(&c)),
            "{snapshot:?}"
        );
        // No DEC cursor report: xterm.js would print it as garbage.
        assert!(!snapshot.contains("$t"), "{snapshot:?}");
    }

    #[test]
    fn snapshot_taken_inside_vim_restores_the_shell_on_exit() {
        let before = b"user@host:~$ vim notes\r\n\x1b[?1049h\x1b[2J\x1b[H\x1b[38;5;33mline one\x1b[0m\r\n~\r\n~";
        let mut owner = SshScreen::new(80, 24);
        owner.feed(before);
        let snapshot = owner.snapshot().unwrap();
        let mut observer = SshScreen::new(80, 24);
        observer.feed(&snapshot);
        assert_eq!(text_rows(&observer)[0], "line one");

        observer.feed(b"\x1b[?1049l");
        assert_eq!(text_rows(&observer)[0], "user@host:~$ vim notes");
        assert_late_join(80, 24, before, b"\x1b[?1049l");
    }

    #[test]
    fn snapshot_restores_scroll_margins_and_origin_mode() {
        // top-like layout: a fixed header, a scrolling region below.
        assert_late_join(
            40,
            10,
            b"header\x1b[3;9r\x1b[?6h\x1b[1;1Hrow a\r\nrow b",
            b"\r\nrow c\r\nrow d\r\nrow e\r\nrow f\r\nrow g\r\nrow h\r\nrow i",
        );
    }

    #[test]
    fn snapshot_restores_a_cursor_waiting_to_wrap() {
        // Ten characters on a ten-column screen: the cursor waits past the
        // last column and the next character must open the next row.
        assert_late_join(10, 4, b"0123456789", b"X");
        let mut owner = SshScreen::new(10, 4);
        owner.feed(b"0123456789");
        let mut observer = SshScreen::new(10, 4);
        observer.feed(&owner.snapshot().unwrap());
        observer.feed(b"X");
        assert_eq!(text_rows(&observer)[..2], ["0123456789", "X"]);
    }

    #[test]
    fn snapshot_restores_a_wide_character_waiting_to_wrap() {
        assert_late_join(10, 4, "01234567\u{4e16}".as_bytes(), b"X");
    }

    #[test]
    fn snapshot_restores_hidden_cursor_and_modes() {
        assert_late_join(
            30,
            6,
            b"\x1b[?25l\x1b[?1h\x1b[?2004h\x1b[4h\x1b[20h\x1b[?7l\x1b(0\x0eabc",
            b"qqq\x1b[?25h",
        );
    }

    #[test]
    fn snapshot_restores_custom_tab_stops() {
        assert_late_join(40, 4, b"\x1b[3g\x1b[5G\x1bH\x1b[12G\x1bH\r", b"\tA\tB");
    }

    #[test]
    fn snapshot_carries_an_escape_sequence_cut_in_half() {
        // The frame ends inside `CSI 3 1 m`: the rest arrives later.
        assert_late_join(20, 4, b"plain \x1b[3", b"1mred");
        assert_late_join(20, 4, b"plain \x1b", b"[31mred");
        assert_late_join(20, 4, b"plain \x1b]0;tit", b"le\x07after");
    }

    #[test]
    fn utf8_character_split_across_frames_is_completed() {
        let bytes = "h\u{e9}llo \u{4e16}\u{754c} \u{1f600}".as_bytes();
        for cut in 0..=bytes.len() {
            let mut split = SshScreen::new(40, 3);
            split.feed(&bytes[..cut]);
            split.feed(&bytes[cut..]);
            let mut whole = SshScreen::new(40, 3);
            whole.feed(bytes);
            assert_eq!(text_rows(&split), text_rows(&whole), "cut at {cut}");
        }
    }

    #[test]
    fn snapshot_carries_a_utf8_character_cut_in_half() {
        let bytes = "\u{4e16}".as_bytes();
        let mut owner = SshScreen::new(20, 3);
        owner.feed(&bytes[..2]);
        let mut observer = SshScreen::new(20, 3);
        observer.feed(&owner.snapshot().unwrap());
        owner.feed(&bytes[2..]);
        observer.feed(&bytes[2..]);
        assert_eq!(text_rows(&observer), text_rows(&owner));
        assert_eq!(text_rows(&observer)[0], "\u{4e16}");
    }

    #[test]
    fn invalid_utf8_becomes_a_replacement_character() {
        let mut screen = SshScreen::new(20, 3);
        screen.feed(b"a\xffb\xc3(c");
        assert_eq!(text_rows(&screen)[0], "a\u{fffd}b\u{fffd}(c");
        assert!(screen.carry.is_empty());
    }

    #[test]
    fn resize_is_followed_by_the_snapshot() {
        let mut owner = SshScreen::new(80, 24);
        owner.feed(b"one\r\ntwo\r\nthree");
        owner.resize(40, 10);
        assert_eq!(owner.size(), Some((40, 10)));
        let snapshot = owner.snapshot().unwrap();
        assert_eq!(
            replayed_dump(40, 10, &snapshot),
            owner.term.as_ref().unwrap().dump()
        );
    }

    #[test]
    fn limit_screen_size_is_clamped() {
        let mut screen = SshScreen::new(0, 0);
        assert_eq!(screen.size(), Some((1, 1)));
        screen.resize(u16::MAX, u16::MAX);
        assert_eq!(screen.size(), Some((MAX_COLS, MAX_ROWS)));
        assert_eq!(
            memory_estimate(u16::MAX, u16::MAX),
            usize::from(MAX_COLS) * usize::from(MAX_ROWS) * 2 * CELL_COST_BYTES
        );
        assert!(memory_estimate(u16::MAX, u16::MAX) < 8 * 1024 * 1024);
    }

    /// One frame of the largest size an IPC message carries.
    const FRAME: usize = 256 * 1024;

    /// Rows a call can leave behind before they are dropped.
    #[test]
    fn attack_repeated_character_cannot_exhaust_the_memory() {
        // Before the pieces: 32 KiB of these held more than 4 GiB.
        for (cols, rows) in [(1, 1), (80, 24), (MAX_COLS, MAX_ROWS)] {
            let mut screen = SshScreen::new(cols, rows);
            screen.feed(b"x");
            screen.feed("\x1b[65535b".repeat(FRAME / 8).as_bytes());
            assert!(!screen.is_available(), "{cols}x{rows}");
            assert!(screen.snapshot().is_none());
        }
    }

    #[test]
    fn attack_costly_sequences_are_cut_short() {
        for unit in [
            "\x1bc",
            "\x1b#8",
            "\x1b[2J",
            "\x1b[300L",
            "\x1b[300M",
            "\x1b[300S",
            "\x1b[300T",
            "\x1b[?1049h\x1b[?1049l",
            "\x1b[?1047h\x1b[?1047l",
        ] {
            let mut screen = SshScreen::new(MAX_COLS, MAX_ROWS);
            screen.feed(unit.repeat(FRAME / unit.len()).as_bytes());
            assert!(!screen.is_available(), "{unit:?} was never cut");
        }
    }

    #[test]
    fn attack_small_frames_do_not_renew_the_credit() {
        // The same sequence, one per frame, all within a second.
        let mut screen = SshScreen::new(MAX_COLS, MAX_ROWS);
        let t0 = Instant::now();
        let cut = (0..10_000_u64)
            .find(|n| {
                screen.feed_at(b"\x1bc", t0 + Duration::from_micros(n * 100));
                !screen.is_available()
            })
            .expect("never cut");
        let allowed = (WORK_BURST + 1000 * WORK_PER_MS) / 150_000;
        assert!(cut <= allowed, "{cut} full resets, {allowed} allowed");
    }

    #[test]
    fn limit_cells_waiting_to_be_dropped_are_bounded() {
        // What a piece can add on top of `PENDING_CELLS`: one function.
        for (cols, rows) in [(1_usize, 1_usize), (80, 24), (500, 300)] {
            for function in [
                Function::Print("x".repeat(TEXT_RUN_BYTES).into()),
                Function::Lf,
                Function::Rep(u16::MAX),
                Function::Su(u16::MAX),
                Function::Dl(u16::MAX),
                Function::Ed(EdScope::All),
                Function::Ris,
            ] {
                let (_, added) = cost(&function, cols, rows);
                assert!(added <= 150_000, "{function:?} adds {added} cells");
            }
        }
    }

    #[test]
    fn gwt_ordinary_output_never_spends_the_credit() {
        let t0 = Instant::now();
        // A long listing and blank lines, at the largest size.
        let mut screen = SshScreen::new(MAX_COLS, MAX_ROWS);
        screen.feed_at("\r\n".repeat(FRAME / 2).as_bytes(), t0);
        screen.feed_at("a line of a file\r\n".repeat(FRAME / 18).as_bytes(), t0);
        assert_eq!(screen.credit.left, WORK_BURST);
        assert!(screen.is_available());
        // `clear` in a loop, thousands of times at once.
        let mut screen = SshScreen::new(80, 24);
        screen.feed_at("\x1b[H\x1b[2J\x1b[3J".repeat(2000).as_bytes(), t0);
        assert!(screen.is_available());
        // A full-screen program that redraws everything 60 times a
        // second, for ten minutes, at the largest size.
        let mut screen = SshScreen::new(MAX_COLS, MAX_ROWS);
        for frame in 0..36_000_u64 {
            screen
                .credit
                .refill(t0 + Duration::from_micros(frame * 16_667));
            let (work, _) = cost(&Function::Ed(EdScope::All), 500, 300);
            assert!(screen.credit.spend(work), "frame {frame}");
        }
    }

    #[test]
    fn carry_never_exceeds_three_bytes() {
        let mut screen = SshScreen::new(20, 3);
        for byte in [0xf0u8, 0x9f, 0x98, 0xf0, 0x9f, 0x98, 0xf0] {
            screen.feed(&[byte]);
            assert!(screen.carry.len() <= 3);
        }
    }

    /// Terminal output made of the pieces real programs send, so that the
    /// generator reaches deep states far more often than random bytes do.
    fn fragment() -> impl Strategy<Value = Vec<u8>> {
        prop_oneof![
            8 => "[ -~]{0,12}".prop_map(String::into_bytes),
            2 => "[\u{e9}\u{4e16}\u{754c}\u{1f600}a ]{1,4}".prop_map(String::into_bytes),
            2 => Just(b"\r\n".to_vec()),
            1 => Just(b"\t".to_vec()),
            1 => Just(b"\x08".to_vec()),
            2 => (1u16..30, 1u16..90).prop_map(|(r, c)| format!("\x1b[{r};{c}H").into_bytes()),
            2 => (0u16..8, 0u8..=255, 0u8..=255, 0u8..=255).prop_map(|(a, r, g, b)| {
                format!("\x1b[{a};38;2;{r};{g};{b};48;5;{g}m").into_bytes()
            }),
            1 => Just(b"\x1b[0m".to_vec()),
            1 => (0u8..3).prop_map(|n| format!("\x1b[{n}J").into_bytes()),
            1 => (0u8..3).prop_map(|n| format!("\x1b[{n}K").into_bytes()),
            1 => (1u16..12, 1u16..30).prop_map(|(t, b)| format!("\x1b[{t};{b}r").into_bytes()),
            1 => prop_oneof![
                Just("\x1b[?1049h"), Just("\x1b[?1049l"), Just("\x1b[?1047h"),
                Just("\x1b[?1047l"), Just("\x1b[?6h"), Just("\x1b[?6l"),
                Just("\x1b[?7h"), Just("\x1b[?7l"), Just("\x1b[?25h"),
                Just("\x1b[?25l"), Just("\x1b[4h"), Just("\x1b[4l"),
                Just("\x1b7"), Just("\x1b8"), Just("\x1bM"), Just("\x1bH"),
                Just("\x1b[3g"), Just("\x1b(0"), Just("\x1b(B"), Just("\x0e"),
                Just("🙂"), Just("✅"), Just("e\u{301}"), Just("日本"), Just("\u{100001}"),
                Just("\x0f"), Just("\x1b[?1h"), Just("\x1b[?2004h"),
            ]
            .prop_map(|s| s.as_bytes().to_vec()),
            1 => (1u16..6).prop_map(|n| format!("\x1b[{n}L").into_bytes()),
            1 => (1u16..6).prop_map(|n| format!("\x1b[{n}M").into_bytes()),
            1 => (1u16..6).prop_map(|n| format!("\x1b[{n}S").into_bytes()),
            1 => proptest::collection::vec(any::<u8>(), 0..6),
        ]
    }

    fn stream() -> impl Strategy<Value = Vec<u8>> {
        proptest::collection::vec(fragment(), 0..40).prop_map(|parts| parts.concat())
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(400))]

        /// Whatever the output and wherever the frame boundary falls, an
        /// observer who joins there ends in the same state as the owner.
        #[test]
        fn prop_late_joiner_converges_with_the_owner(
            cols in 2u16..100,
            rows in 2u16..40,
            data in stream(),
            cut in any::<prop::sample::Index>(),
        ) {
            let cut = cut.index(data.len() + 1);
            let (before, after) = data.split_at(cut);
            let mut owner = SshScreen::new(cols, rows);
            owner.feed(before);
            let snapshot = owner.snapshot().expect("screen available");
            let mut observer = SshScreen::new(cols, rows);
            observer.feed(&snapshot);
            owner.feed(after);
            observer.feed(after);
            prop_assert_eq!(state(&observer), state(&owner));
        }

        /// Fragmentation never changes the result, and never panics.
        #[test]
        fn prop_fragmentation_is_invisible(
            data in stream(),
            cuts in proptest::collection::vec(any::<prop::sample::Index>(), 0..8),
        ) {
            let mut whole = SshScreen::new(80, 24);
            whole.feed(&data);
            let mut points: Vec<usize> = cuts.iter().map(|c| c.index(data.len() + 1)).collect();
            points.sort_unstable();
            let mut split = SshScreen::new(80, 24);
            let mut start = 0;
            for point in points {
                split.feed(&data[start..point]);
                prop_assert!(split.carry.len() <= 3);
                start = point;
            }
            split.feed(&data[start..]);
            prop_assert!(split.is_available());
            prop_assert_eq!(
                split.term.as_ref().unwrap().dump(),
                whole.term.as_ref().unwrap().dump()
            );
        }

        /// The pieces are invisible: the metered emulator ends where
        /// one that got the whole text in one call does.
        #[test]
        fn prop_metering_does_not_change_the_screen(
            output in stream(),
            repeats in proptest::collection::vec(0u16..2000, 0..6),
        ) {
            let mut bytes = output;
            for n in repeats {
                bytes.extend_from_slice(format!("z\x1b[{n}b\n\x1b[{n}S").as_bytes());
            }
            let text = String::from_utf8_lossy(&bytes).into_owned();
            let mut whole = avt::Terminal::new(37, 11).unwrap();
            whole.feed(&*text);
            let mut pieces = avt::Terminal::new(37, 11).unwrap();
            let fed = feed_metered(
                &mut pieces,
                &mut avt::Parser::new(),
                &mut WorkCredit::new(),
                &text,
            );
            prop_assert!(fed.is_ok());
            prop_assert_eq!(whole.dump(), pieces.dump());
        }

        /// Arbitrary bytes and arbitrary resizes: no panic, size bounded,
        /// snapshot never carries an 8-bit control or a colon.
        #[test]
        fn prop_arbitrary_bytes_and_resizes_stay_bounded(
            steps in proptest::collection::vec(
                (proptest::collection::vec(any::<u8>(), 0..64), any::<u16>(), any::<u16>(), any::<bool>()),
                0..24,
            ),
        ) {
            let mut screen = SshScreen::new(80, 24);
            for (bytes, cols, rows, resize) in steps {
                if resize {
                    screen.resize(cols, rows);
                }
                screen.feed(&bytes);
                prop_assert!(screen.is_available());
                let (c, r) = screen.size().unwrap();
                prop_assert!((1..=MAX_COLS).contains(&c) && (1..=MAX_ROWS).contains(&r));
                prop_assert!(screen.snapshot().is_some());
            }
        }
    }
}
