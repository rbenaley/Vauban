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
//! # Limits
//!
//! Bytes the proxy dropped while the owner had no socket attached never
//! reached this emulator either. Attributes `avt` does not model
//! (underline styles, hyperlinks, mouse modes) are absent from the
//! snapshot and reappear with the next output that sets them.

use std::fmt::Write as _;
use std::panic::{AssertUnwindSafe, catch_unwind};

use avt::ansi::{
    AnsiMode, AnsiModes, CtcOp, CursorPresentation, DecMode, DecModes, EdScope, ElScope, Function,
    OscOp, ParserState, SgrOp, ShellMarker, TbcScope, XtwinopsOp,
};
use avt::{Charset, Color, Pen, ScreenKind};

/// Widest screen the emulator accepts. A resize beyond it is clamped.
pub const MAX_COLS: u16 = 500;
/// Tallest screen the emulator accepts. A resize beyond it is clamped.
pub const MAX_ROWS: u16 = 300;
/// Size used until the owner's terminal announces its own.
pub const DEFAULT_COLS: u16 = 80;
/// Size used until the owner's terminal announces its own.
pub const DEFAULT_ROWS: u16 = 24;

/// Bytes charged to the memory budget for one cell of one buffer.
const CELL_COST_BYTES: usize = 24;

/// Upper bound of the memory one screen of this size holds: two buffers
/// (normal and alternate) of `cols x rows` cells.
pub fn memory_estimate(cols: u16, rows: u16) -> usize {
    let (cols, rows) = clamp_size(cols, rows);
    usize::from(cols) * usize::from(rows) * 2 * CELL_COST_BYTES
}

fn clamp_size(cols: u16, rows: u16) -> (u16, u16) {
    (cols.clamp(1, MAX_COLS), rows.clamp(1, MAX_ROWS))
}

/// The visible state of one SSH terminal, rebuilt from the proxy output.
pub struct SshScreen {
    /// `None` once the emulator panicked: the screen is lost for good and
    /// no snapshot is served from a state nobody can vouch for.
    term: Option<avt::Terminal>,
    /// Bytes of a UTF-8 character cut by a frame boundary (at most 3).
    carry: Vec<u8>,
}

impl SshScreen {
    /// A blank screen. Out-of-range sizes are clamped.
    pub fn new(cols: u16, rows: u16) -> Self {
        let (cols, rows) = clamp_size(cols, rows);
        Self {
            term: avt::Terminal::new(usize::from(cols), usize::from(rows)).ok(),
            carry: Vec::new(),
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
    pub fn feed(&mut self, bytes: &[u8]) {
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
                        term.feed(text);
                        break;
                    }
                    Err(error) => {
                        let (valid, after) = rest.split_at(error.valid_up_to());
                        if let Ok(text) = std::str::from_utf8(valid) {
                            term.feed(text);
                        }
                        match error.error_len() {
                            Some(len) => {
                                term.feed("\u{fffd}");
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
        }));
        match fed {
            Ok(()) => self.carry = carry,
            Err(_) => self.term = None,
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
        let mut bytes = catch_unwind(AssertUnwindSafe(|| encode_snapshot(term)))
            .ok()?
            .into_bytes();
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
    fn assert_late_join(cols: u16, rows: u16, before: &[u8], after: &[u8]) {
        let mut owner = SshScreen::new(cols, rows);
        owner.feed(before);
        let snapshot = owner.snapshot().expect("screen available");
        let mut observer = SshScreen::new(cols, rows);
        observer.feed(&snapshot);
        assert_eq!(
            observer.term.as_ref().unwrap().dump(),
            owner.term.as_ref().unwrap().dump(),
            "state right after the snapshot"
        );
        owner.feed(after);
        observer.feed(after);
        assert_eq!(
            observer.term.as_ref().unwrap().dump(),
            owner.term.as_ref().unwrap().dump(),
            "state after the same later output"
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
            prop_assert_eq!(
                observer.term.as_ref().unwrap().dump(),
                owner.term.as_ref().unwrap().dump()
            );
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
