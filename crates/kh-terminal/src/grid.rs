//! Bounded `vt100` terminal grid model, ANSI color resolution, selection extraction,
//! clickable HTTP/HTTPS URL detection, and VT100 keyboard/paste encoding (Feature F17.2).

use std::num::NonZeroU16;

use kh_core::theme::{AnsiPalette, RgbaColor};
use serde::{Deserialize, Serialize};
use vt100::{Color as VtColor, CursorStyle as VtCursorStyle, Parser};

/// Default scrollback history length (`5,000` lines).
pub const DEFAULT_SCROLLBACK_LEN: usize = 5_000;

/// Hard upper bound on scrollback history length (`5,000` lines) enforcing `< 2 MiB` per terminal tab.
pub const MAX_SCROLLBACK_LEN: usize = 5_000;

/// 6-level intensity table for the standard xterm 256-color 6x6x6 RGB cube (`Idx(16..=231)`).
const XTERM_CUBE_LEVELS: [u8; 6] = [0x00, 0x5f, 0x87, 0xaf, 0xd7, 0xff];

/// Visual cursor style mapped from VT100 DECSCUSR / `vt100::CursorStyle`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum TerminalCursorStyle {
    /// Block cursor.
    Block,
    /// Underline cursor.
    Underline,
    /// Vertical bar cursor (Lens default).
    #[default]
    Bar,
}

/// Cursor position, visibility, and visual style for rendering.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TerminalCursor {
    /// 0-indexed visible row.
    pub row: u16,
    /// 0-indexed visible column (clamped to `cols - 1` when deferred-wrap places cursor at `cols`).
    pub col: u16,
    /// `true` iff cursor is not hidden by DECTCEM AND viewport is at the live bottom (`scrollback_offset == 0`).
    pub visible: bool,
    /// Cursor shape.
    pub style: TerminalCursorStyle,
    /// Whether the cursor blinks.
    pub blinking: bool,
}

/// Resolved, render-ready cell inside a [`TerminalRow`].
///
/// When `inverse` is `true`, `fg` and `bg` are already swapped so UI renderers can paint directly.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TerminalCell {
    /// Cell text (empty string when blank/unwritten).
    pub contents: String,
    /// Resolved foreground RGBA color (already swapped when `inverse == true`).
    pub fg: RgbaColor,
    /// Resolved background RGBA color (already swapped when `inverse == true`).
    pub bg: RgbaColor,
    /// Bold / bright attribute.
    pub bold: bool,
    /// Dim / faint attribute.
    pub dim: bool,
    /// Italic attribute.
    pub italic: bool,
    /// Underline attribute.
    pub underline: bool,
    /// Inverse video attribute was active on the underlying VT100 cell.
    pub inverse: bool,
    /// Wide (2-column) character cell (e.g., CJK ideograph or wide emoji).
    pub wide: bool,
    /// Trailing placeholder cell occupying the second column of a preceding wide character.
    pub wide_continuation: bool,
}

/// Detected clickable HTTP/HTTPS URL span in terminal cell column coordinates (`start_col..end_col`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UrlSpan {
    /// Inclusive 0-indexed starting cell column.
    pub start_col: usize,
    /// Exclusive 0-indexed ending cell column.
    pub end_col: usize,
    /// Cleaned URL string (trailing punctuation and unmatched brackets stripped).
    pub url: String,
}

/// Single visible row in a [`TerminalGridSnapshot`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TerminalRow {
    /// Cells spanning `0..cols`.
    pub cells: Vec<TerminalCell>,
    /// `true` if this row soft-wrapped into the next row.
    pub wrapped: bool,
    /// Detected clickable HTTP/HTTPS URL spans on this row.
    pub urls: Vec<UrlSpan>,
}

impl TerminalRow {
    /// Returns the plain text of this row (skipping wide continuations and trimming trailing spaces
    /// on non-wrapped rows).
    #[must_use]
    pub fn plain_text(&self) -> String {
        let mut out = String::with_capacity(self.cells.len());
        for cell in &self.cells {
            if cell.wide_continuation {
                continue;
            }
            if cell.contents.is_empty() {
                out.push(' ');
            } else {
                out.push_str(&cell.contents);
            }
        }
        if !self.wrapped {
            let trimmed_len = out.trim_end_matches(' ').len();
            out.truncate(trimmed_len);
        }
        out
    }
}

/// Immutable, render-ready snapshot of the visible terminal grid and mode flags.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TerminalGridSnapshot {
    /// Visible column count (`>= 1`).
    pub cols: u16,
    /// Visible row count (`>= 1`).
    pub rows: u16,
    /// Visible rows (`len() == rows`).
    pub lines: Vec<TerminalRow>,
    /// Cursor position, visibility, and style.
    pub cursor: TerminalCursor,
    /// Whether the alternate screen buffer (`?1049h`) is active.
    pub alternate_screen: bool,
    /// Whether DECCKM application cursor key mode (`?1h`) is active.
    pub application_cursor: bool,
    /// Whether DECKPAM application keypad mode is active.
    pub application_keypad: bool,
    /// Whether bracketed paste mode (`?2004h`) is active.
    pub bracketed_paste: bool,
    /// Current scrollback viewport offset (`0` = live bottom).
    pub scrollback_offset: usize,
    /// Total rows currently stored in scrollback (`<= MAX_SCROLLBACK_LEN`).
    pub scrollback_len: usize,
    /// Configured scrollback capacity (`<= MAX_SCROLLBACK_LEN`).
    pub scrollback_capacity: usize,
    /// Default foreground color from the active [`AnsiPalette`].
    pub default_fg: RgbaColor,
    /// Default background color from the active [`AnsiPalette`].
    pub default_bg: RgbaColor,
    /// Cursor fill color from the active [`AnsiPalette`].
    pub cursor_color: RgbaColor,
    /// Cursor accent text color from the active [`AnsiPalette`].
    pub cursor_accent: RgbaColor,
    /// Selection highlight color from the active [`AnsiPalette`].
    pub selection_color: RgbaColor,
}

impl TerminalGridSnapshot {
    /// Extracts selected text from this snapshot using inclusive [`TerminalSelection`] bounds.
    #[must_use]
    pub fn extract_selection(&self, selection: &TerminalSelection) -> String {
        extract_selection_from_rows(&self.lines, self.cols as usize, selection)
    }
}

/// 0-indexed cell coordinate `(row, col)` ordered lexicographically by `row`, then `col`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct CellPos {
    /// 0-indexed visible row.
    pub row: usize,
    /// 0-indexed visible column.
    pub col: usize,
}

impl CellPos {
    /// Creates a new cell position.
    #[must_use]
    pub const fn new(row: usize, col: usize) -> Self {
        Self { row, col }
    }
}

/// Inclusive cell selection range (`start..=end`) across visible terminal rows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct TerminalSelection {
    /// Anchor cell position where selection started.
    pub start: CellPos,
    /// Active cell position where selection ended (may precede `start` on backward drag).
    pub end: CellPos,
}

impl TerminalSelection {
    /// Creates a new selection range.
    #[must_use]
    pub const fn new(start: CellPos, end: CellPos) -> Self {
        Self { start, end }
    }

    /// Returns `(low, high)` sorted so `low <= high` regardless of drag direction.
    #[must_use]
    pub fn normalized(&self) -> (CellPos, CellPos) {
        if self.start <= self.end {
            (self.start, self.end)
        } else {
            (self.end, self.start)
        }
    }
}

/// Resolves a `vt100::Color` through a [`kh_core::theme::AnsiPalette`].
///
/// Maps:
/// - `Default` -> `palette.foreground` / `palette.background`
/// - `Idx(0..=15)` -> `palette.ansi_16()`
/// - `Idx(16..=231)` -> 6x6x6 xterm RGB cube (`[0x00, 0x5f, 0x87, 0xaf, 0xd7, 0xff]`)
/// - `Idx(232..=255)` -> 24-step grayscale ramp (`8 + 10 * (idx - 232)`)
/// - `Rgb(r, g, b)` -> `RgbaColor::rgb(r, g, b)`
#[must_use]
pub fn resolve_ansi_color(
    color: VtColor,
    is_foreground: bool,
    palette: &AnsiPalette,
) -> RgbaColor {
    match color {
        VtColor::Default => {
            if is_foreground {
                palette.foreground
            } else {
                palette.background
            }
        }
        VtColor::Idx(idx @ 0..=15) => palette.ansi_16()[usize::from(idx)],
        VtColor::Idx(idx @ 16..=231) => {
            let cube = idx - 16;
            let r = XTERM_CUBE_LEVELS[usize::from(cube / 36)];
            let g = XTERM_CUBE_LEVELS[usize::from((cube / 6) % 6)];
            let b = XTERM_CUBE_LEVELS[usize::from(cube % 6)];
            RgbaColor::rgb(r, g, b)
        }
        VtColor::Idx(idx @ 232..=255) => {
            let gray = 8u8.saturating_add(10u8.saturating_mul(idx - 232));
            RgbaColor::rgb(gray, gray, gray)
        }
        VtColor::Rgb(r, g, b) => RgbaColor::rgb(r, g, b),
    }
}

fn non_zero_dim(value: u16) -> NonZeroU16 {
    NonZeroU16::new(value.max(1)).unwrap_or(NonZeroU16::MIN)
}

fn map_cursor_style(style: VtCursorStyle) -> (TerminalCursorStyle, bool) {
    match style {
        VtCursorStyle::Default => (TerminalCursorStyle::Bar, true),
        VtCursorStyle::BlinkBlock => (TerminalCursorStyle::Block, true),
        VtCursorStyle::SteadyBlock => (TerminalCursorStyle::Block, false),
        VtCursorStyle::BlinkUnderline => (TerminalCursorStyle::Underline, true),
        VtCursorStyle::SteadyUnderline => (TerminalCursorStyle::Underline, false),
        VtCursorStyle::BlinkVerticalBar => (TerminalCursorStyle::Bar, true),
        VtCursorStyle::SteadyVerticalBar => (TerminalCursorStyle::Bar, false),
    }
}

/// Hard-bounded `vt100` terminal grid state enforcing `scrollback_len <= 5_000`.
pub struct TerminalGrid {
    parser: Parser,
    scrollback_capacity: usize,
}

impl std::fmt::Debug for TerminalGrid {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (cols, rows) = self.size();
        f.debug_struct("TerminalGrid")
            .field("cols", &cols)
            .field("rows", &rows)
            .field("scrollback_len", &self.scrollback_len())
            .field("scrollback_capacity", &self.scrollback_capacity)
            .field("scrollback_offset", &self.scrollback_offset())
            .finish()
    }
}

impl TerminalGrid {
    /// Creates a new bounded terminal grid with dimensions `(cols, rows)` clamped to `>= 1`
    /// and scrollback clamped to [`MAX_SCROLLBACK_LEN`] (`5,000`).
    #[must_use]
    pub fn new(cols: u16, rows: u16, scrollback_len: usize) -> Self {
        let capped_scrollback = scrollback_len.min(MAX_SCROLLBACK_LEN);
        // CRITICAL: vt100::Parser::new takes (rows, cols, scrollback_capacity).
        let parser = Parser::new(non_zero_dim(rows), non_zero_dim(cols), capped_scrollback);
        Self {
            parser,
            scrollback_capacity: capped_scrollback,
        }
    }

    /// Feeds raw PTY output bytes into the `vt100` parser.
    pub fn process(&mut self, bytes: &[u8]) {
        self.parser.process(bytes);
    }

    /// Resizes the terminal grid to `(cols, rows)` (both clamped to `>= 1`).
    pub fn resize(&mut self, cols: u16, rows: u16) {
        self.parser.set_size(non_zero_dim(rows), non_zero_dim(cols));
    }

    /// Returns current terminal dimensions as `(cols, rows)`.
    #[must_use]
    pub fn size(&self) -> (u16, u16) {
        let (rows, cols) = self.parser.screen().size();
        (cols.get(), rows.get())
    }

    /// Returns the configured maximum scrollback capacity (always `<= MAX_SCROLLBACK_LEN`).
    #[must_use]
    pub fn scrollback_capacity(&self) -> usize {
        self.scrollback_capacity
    }

    /// Returns the number of rows currently stored in scrollback (`0` in alternate screen).
    #[must_use]
    pub fn scrollback_len(&self) -> usize {
        self.parser.screen().scrollback_len()
    }

    /// Returns the current scrollback viewport offset (`0` = live bottom view).
    #[must_use]
    pub fn scrollback_offset(&self) -> usize {
        self.parser.screen().scrollback()
    }

    /// Sets the scrollback viewport offset (clamped by `vt100` to `0..=scrollback_len()`).
    pub fn set_scrollback(&mut self, offset: usize) {
        self.parser.screen_mut().set_scrollback(offset);
    }

    /// Adjusts scrollback offset by `delta` (positive scrolls up into history, negative scrolls down).
    pub fn scroll_by(&mut self, delta: isize) {
        let current = self.scrollback_offset();
        let next = if delta >= 0 {
            current.saturating_add(delta.unsigned_abs())
        } else {
            current.saturating_sub(delta.unsigned_abs())
        };
        self.set_scrollback(next);
    }

    /// Snaps the viewport back to the live bottom (`offset = 0`).
    pub fn scroll_to_bottom(&mut self) {
        self.set_scrollback(0);
    }

    /// Clears all scrollback history (`Cmd+K`) and resets viewport offset to `0`.
    pub fn clear_scrollback(&mut self) {
        self.parser.screen_mut().clear_scrollback();
    }

    /// Replaces internal `vt100::Parser` with a minimal `1x1` zero-scrollback instance
    /// to release all grid/scrollback memory immediately on session close or drop.
    pub fn reset_and_release_memory(&mut self) {
        self.parser = Parser::new(NonZeroU16::MIN, NonZeroU16::MIN, 0);
        self.scrollback_capacity = 0;
    }

    /// Produces a complete, immutable [`TerminalGridSnapshot`] resolved through `palette`.
    #[must_use]
    pub fn snapshot(&self, palette: &AnsiPalette) -> TerminalGridSnapshot {
        let screen = self.parser.screen();
        let (rows_nz, cols_nz) = screen.size();
        let rows = rows_nz.get();
        let cols = cols_nz.get();
        let scrollback_offset = screen.scrollback();
        let scrollback_len = screen.scrollback_len();

        let mut lines = Vec::with_capacity(usize::from(rows));
        for row_idx in 0..rows {
            let mut cells = Vec::with_capacity(usize::from(cols));
            for col_idx in 0..cols {
                let cell = if let Some(vt_cell) = screen.cell(row_idx, col_idx) {
                    let mut fg = resolve_ansi_color(vt_cell.fgcolor(), true, palette);
                    let mut bg = resolve_ansi_color(vt_cell.bgcolor(), false, palette);
                    let inverse = vt_cell.inverse();
                    if inverse {
                        std::mem::swap(&mut fg, &mut bg);
                    }
                    TerminalCell {
                        contents: vt_cell.contents().to_string(),
                        fg,
                        bg,
                        bold: vt_cell.bold(),
                        dim: vt_cell.dim(),
                        italic: vt_cell.italic(),
                        underline: vt_cell.underline(),
                        inverse,
                        wide: vt_cell.is_wide(),
                        wide_continuation: vt_cell.is_wide_continuation(),
                    }
                } else {
                    TerminalCell {
                        contents: String::new(),
                        fg: palette.foreground,
                        bg: palette.background,
                        bold: false,
                        dim: false,
                        italic: false,
                        underline: false,
                        inverse: false,
                        wide: false,
                        wide_continuation: false,
                    }
                };
                cells.push(cell);
            }
            let urls = find_urls_in_cells(&cells);
            lines.push(TerminalRow {
                cells,
                wrapped: screen.row_wrapped(row_idx),
                urls,
            });
        }

        let (raw_cursor_row, raw_cursor_col) = screen.cursor_position();
        let cursor_row = raw_cursor_row.min(rows.saturating_sub(1));
        let cursor_col = raw_cursor_col.min(cols.saturating_sub(1));
        let (style, blinking) = map_cursor_style(screen.cursor_style());
        let cursor = TerminalCursor {
            row: cursor_row,
            col: cursor_col,
            visible: !screen.hide_cursor() && scrollback_offset == 0,
            style,
            blinking,
        };

        TerminalGridSnapshot {
            cols,
            rows,
            lines,
            cursor,
            alternate_screen: screen.alternate_screen(),
            application_cursor: screen.application_cursor(),
            application_keypad: screen.application_keypad(),
            bracketed_paste: screen.bracketed_paste(),
            scrollback_offset,
            scrollback_len,
            scrollback_capacity: self.scrollback_capacity,
            default_fg: palette.foreground,
            default_bg: palette.background,
            cursor_color: palette.cursor,
            cursor_accent: palette.cursor_accent,
            selection_color: palette.selection,
        }
    }

    /// Safely extracts selected text for an inclusive [`TerminalSelection`] range without ever
    /// invoking `vt100::Screen::contents_between`'s unchecked `cols - start_col` subtraction.
    ///
    /// - Normalizes reversed selections (`end < start`).
    /// - Clamps out-of-bounds rows and columns to visible grid bounds.
    /// - Skips wide-character continuation cells.
    /// - Preserves soft-wrapped lines without inserting spurious newlines, while joining
    ///   non-wrapped lines with `'\n'` and trimming trailing spaces on non-wrapped rows.
    #[must_use]
    pub fn extract_selection(&self, selection: &TerminalSelection) -> String {
        let screen = self.parser.screen();
        let (rows_nz, cols_nz) = screen.size();
        let rows = usize::from(rows_nz.get());
        let cols = usize::from(cols_nz.get());
        if rows == 0 || cols == 0 {
            return String::new();
        }

        let (start, end) = selection.normalized();
        let max_row = rows - 1;
        let max_col = cols - 1;
        let start_row = start.row.min(max_row);
        let end_row = end.row.min(max_row);
        let start_col = start.col.min(max_col);
        let end_col = end.col.min(max_col);

        let mut output = String::new();
        for row_idx in start_row..=end_row {
            let col_lo = if row_idx == start_row { start_col } else { 0 };
            let col_hi = if row_idx == end_row { end_col } else { max_col };
            if col_lo > col_hi {
                continue;
            }

            let row_u16 = u16::try_from(row_idx).unwrap_or(u16::MAX);
            let wrapped = screen.row_wrapped(row_u16);
            let mut row_text = String::new();
            let mut pending_unwritten_spaces = 0usize;

            for col_idx in col_lo..=col_hi {
                let col_u16 = u16::try_from(col_idx).unwrap_or(u16::MAX);
                if let Some(cell) = screen.cell(row_u16, col_u16) {
                    if cell.is_wide_continuation() {
                        continue;
                    }
                    let contents = cell.contents();
                    if contents.is_empty() {
                        pending_unwritten_spaces += 1;
                    } else {
                        if pending_unwritten_spaces > 0 {
                            row_text.extend(std::iter::repeat_n(' ', pending_unwritten_spaces));
                            pending_unwritten_spaces = 0;
                        }
                        row_text.push_str(contents);
                    }
                } else {
                    pending_unwritten_spaces += 1;
                }
            }

            if wrapped && pending_unwritten_spaces > 0 {
                row_text.extend(std::iter::repeat_n(' ', pending_unwritten_spaces));
            }

            if !wrapped && col_hi >= max_col {
                let trimmed_len = row_text.trim_end_matches(' ').len();
                row_text.truncate(trimmed_len);
            }

            output.push_str(&row_text);
            if row_idx < end_row && !wrapped {
                output.push('\n');
            }
        }

        output
    }

    /// Helper implementing `UserPreferences.terminal_copy_on_select`:
    /// returns `Some(trimmed_text)` only when `copy_on_select_enabled` is `true` and the
    /// selected text is non-empty after trimming whitespace.
    #[must_use]
    pub fn extract_copy_on_select(
        &self,
        selection: &TerminalSelection,
        copy_on_select_enabled: bool,
    ) -> Option<String> {
        if !copy_on_select_enabled {
            return None;
        }
        let extracted = self.extract_selection(selection);
        let trimmed = extracted.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_string())
        }
    }
}

fn extract_selection_from_rows(
    lines: &[TerminalRow],
    cols: usize,
    selection: &TerminalSelection,
) -> String {
    if lines.is_empty() || cols == 0 {
        return String::new();
    }

    let (start, end) = selection.normalized();
    let max_row = lines.len() - 1;
    let max_col = cols - 1;
    let start_row = start.row.min(max_row);
    let end_row = end.row.min(max_row);
    let start_col = start.col.min(max_col);
    let end_col = end.col.min(max_col);

    let mut output = String::new();
    for (row_idx, row) in lines.iter().enumerate().take(end_row + 1).skip(start_row) {
        let col_lo = if row_idx == start_row { start_col } else { 0 };
        let col_hi = if row_idx == end_row { end_col } else { max_col };
        if col_lo > col_hi {
            continue;
        }

        let mut row_text = String::new();
        let mut pending_unwritten_spaces = 0usize;
        for col_idx in col_lo..=col_hi {
            if let Some(cell) = row.cells.get(col_idx) {
                if cell.wide_continuation {
                    continue;
                }
                if cell.contents.is_empty() {
                    pending_unwritten_spaces += 1;
                } else {
                    if pending_unwritten_spaces > 0 {
                        row_text.extend(std::iter::repeat_n(' ', pending_unwritten_spaces));
                        pending_unwritten_spaces = 0;
                    }
                    row_text.push_str(&cell.contents);
                }
            } else {
                pending_unwritten_spaces += 1;
            }
        }

        if row.wrapped && pending_unwritten_spaces > 0 {
            row_text.extend(std::iter::repeat_n(' ', pending_unwritten_spaces));
        }

        if !row.wrapped && col_hi >= max_col {
            let trimmed_len = row_text.trim_end_matches(' ').len();
            row_text.truncate(trimmed_len);
        }

        output.push_str(&row_text);
        if row_idx < end_row && !row.wrapped {
            output.push('\n');
        }
    }

    output
}

/// Builds a per-byte `(start_col, end_col)` cell column map with 100% `vt100` parity.
///
/// - Pure ASCII rows take an $O(n)$ fast path with zero `vt100::Parser` allocation.
/// - Non-ASCII rows drive a tiny fixed `1 x 64` `vt100::Parser` oracle (~2 KiB) with rolling
///   cursor reset (supporting arbitrarily wide rows beyond `u16::MAX` columns) and printable-ASCII
///   bypass whenever the next byte is printable ASCII or EOF.
/// - C0 controls, DEL, C1 controls (`U+0080..=U+009F`), and `U+FFFD` are never fed to the VT100
///   escape parser: they map to width `0` (matching `vt100`'s `unhandled_char` / `calculate_width`)
///   so raw `\x1b`, `\r`, `\n`, `\t`, or `\x08` in plain text can never alter parser state.
fn build_vt100_col_map(row_text: &str) -> Vec<(usize, usize)> {
    let bytes = row_text.as_bytes();
    let mut byte_to_col = Vec::with_capacity(bytes.len());
    let mut current_col = 0usize;

    // Fast path: pure ASCII rows cannot contain wide chars, combining marks, or VS16.
    if row_text.is_ascii() {
        for &b in bytes {
            if b < 0x20 || b == 0x7F {
                byte_to_col.push((current_col, current_col));
            } else {
                let next_col = current_col + 1;
                byte_to_col.push((current_col, next_col));
                current_col = next_col;
            }
        }
        return byte_to_col;
    }

    const ORACLE_COLS: u16 = 64;
    const ORACLE_RESET_THRESHOLD: u16 = 60;
    let mut parser = Parser::new(NonZeroU16::MIN, non_zero_dim(ORACLE_COLS), 0);
    let mut parser_synced = true;
    let mut cell_start_col = 0usize;
    let mut cell_byte_start = 0usize;
    let mut utf8_buf = [0u8; 4];

    for (byte_idx, ch) in row_text.char_indices() {
        let utf8_len = ch.len_utf8();
        let next_byte = bytes.get(byte_idx + utf8_len).copied();

        // C0 controls, DEL, C1 controls, and U+FFFD have display width 0 in vt100 and must
        // not be interpreted as escape sequences or cursor moves in plain-text row scanning.
        if ch.is_ascii_control() || ('\u{80}'..'\u{a0}').contains(&ch) || ch == '\u{FFFD}' {
            for _ in 0..utf8_len {
                byte_to_col.push((current_col, current_col));
            }
            continue;
        }

        // Printable ASCII (0x20..=0x7E) always starts a new width-1 cell.
        if ch.is_ascii() {
            let next_is_printable_ascii_or_eof =
                next_byte.is_none_or(|b| (0x20..=0x7E).contains(&b));
            cell_start_col = current_col;
            cell_byte_start = byte_idx;
            let next_col = current_col + 1;
            byte_to_col.push((current_col, next_col));
            current_col = next_col;

            if next_is_printable_ascii_or_eof {
                // Next char is another printable ASCII base char (or EOF), so no combining mark
                // or VS16 can attach to this cell before it is superseded.
                parser_synced = false;
            } else {
                // Next char is control or non-ASCII (e.g. combining mark or VS16 keycap `1️⃣`):
                // seed this ASCII char cleanly at col 0 of the oracle.
                parser.process(b"\r\x1b[2K");
                parser.process(&[ch as u8]);
                parser_synced = true;
            }
            continue;
        }

        // By induction `parser_synced` is always true for non-ASCII chars (printable ASCII only
        // clears `parser_synced` when `next_byte` is printable ASCII or EOF). Guard defensively.
        if !parser_synced {
            parser.process(b"\r\x1b[2K");
            parser_synced = true;
        }

        let encoded = ch.encode_utf8(&mut utf8_buf).as_bytes();
        let prev_col = parser.screen().cursor_position().1;
        let prev_base_col = if prev_col > 0 {
            if parser
                .screen()
                .cell(0, prev_col - 1)
                .is_some_and(vt100::Cell::is_wide_continuation)
            {
                prev_col.saturating_sub(2)
            } else {
                prev_col - 1
            }
        } else {
            0
        };
        let prev_base_wide = prev_col > 0
            && parser
                .screen()
                .cell(0, prev_base_col)
                .is_some_and(vt100::Cell::is_wide);

        parser.process(encoded);

        let new_col = parser.screen().cursor_position().1;
        let now_base_wide = prev_col > 0
            && parser
                .screen()
                .cell(0, prev_base_col)
                .is_some_and(vt100::Cell::is_wide);

        if new_col == prev_col {
            // Width 0: either leading zero-width char (current_col == 0) or combining/format
            // mark appended to the current cell without changing its width.
            let span = if current_col == 0 {
                (0, 0)
            } else {
                (cell_start_col, current_col)
            };
            for _ in 0..utf8_len {
                byte_to_col.push(span);
            }
        } else if prev_col > 0 && !prev_base_wide && now_base_wide {
            // VS16 (`U+FE0F`) widened the preceding cell from 1 column to 2 columns.
            current_col += 1;
            for slot in &mut byte_to_col[cell_byte_start..] {
                if slot.0 == cell_start_col {
                    slot.1 = current_col;
                }
            }
            for _ in 0..utf8_len {
                byte_to_col.push((cell_start_col, current_col));
            }
        } else {
            // New cell of width `new_col - prev_col` (1 or 2).
            let width = usize::from(new_col.saturating_sub(prev_col));
            cell_start_col = current_col;
            cell_byte_start = byte_idx;
            let next_col = current_col + width;
            for _ in 0..utf8_len {
                byte_to_col.push((current_col, next_col));
            }
            current_col = next_col;
        }

        // Rolling reset well before ORACLE_COLS so rows > u16::MAX cols never wrap/overflow,
        // while keeping the exact last cell at col 0 in case combining marks or VS16 follow.
        if new_col >= ORACLE_RESET_THRESHOLD {
            let last_base_col = if parser
                .screen()
                .cell(0, new_col - 1)
                .is_some_and(vt100::Cell::is_wide_continuation)
            {
                new_col.saturating_sub(2)
            } else {
                new_col - 1
            };
            let saved = parser
                .screen()
                .cell(0, last_base_col)
                .map(|cell| cell.contents().to_string())
                .unwrap_or_default();
            parser.process(b"\r\x1b[2K");
            if !saved.is_empty() {
                parser.process(saved.as_bytes());
            }
        }
    }

    byte_to_col
}

/// Detects clickable HTTP/HTTPS URLs in a rendered [`TerminalCell`] slice, returning exact
/// terminal cell column ranges (`start_col..end_col`).
#[must_use]
pub fn find_urls_in_cells(cells: &[TerminalCell]) -> Vec<UrlSpan> {
    let mut text = String::with_capacity(cells.len());
    // Maps each byte index in `text` to `(cell_start_col, cell_end_col)`.
    let mut byte_to_col: Vec<(usize, usize)> = Vec::with_capacity(cells.len());

    for (col_idx, cell) in cells.iter().enumerate() {
        if cell.wide_continuation {
            continue;
        }
        let width = if cell.wide { 2 } else { 1 };
        let col_end = col_idx + width;
        if cell.contents.is_empty() {
            text.push(' ');
            byte_to_col.push((col_idx, col_end));
        } else {
            for _ in cell.contents.bytes() {
                byte_to_col.push((col_idx, col_end));
            }
            text.push_str(&cell.contents);
        }
    }

    scan_urls_with_col_map(&text, &byte_to_col)
}

/// Detects clickable HTTP/HTTPS URLs in a row string, returning terminal cell column spans
/// (`start_col..end_col`) accounting for multibyte UTF-8 and double-width CJK characters.
///
/// - Case-insensitive `http://` / `https://` scheme matching.
/// - Strips trailing `.`, `,`, `;`, `:`, `!`, `?`, `'`, `"`, `<`, `>`, and unbalanced `)`, `]`, `}`.
/// - Preserves balanced parentheses (e.g., `https://en.wikipedia.org/wiki/Rust_(lang)`).
/// - Rejects bare `http://` or `https://` without a valid host.
#[must_use]
pub fn find_urls_in_row(row_text: &str) -> Vec<UrlSpan> {
    let byte_to_col = build_vt100_col_map(row_text);
    scan_urls_with_col_map(row_text, &byte_to_col)
}

fn scan_urls_with_col_map(text: &str, byte_to_col: &[(usize, usize)]) -> Vec<UrlSpan> {
    let mut spans = Vec::new();
    let bytes = text.as_bytes();
    let mut idx = 0usize;

    while idx < bytes.len() {
        let scheme_len = if starts_with_ascii_ignore_case(&bytes[idx..], b"https://") {
            Some(8)
        } else if starts_with_ascii_ignore_case(&bytes[idx..], b"http://") {
            Some(7)
        } else {
            None
        };

        let Some(scheme_len) = scheme_len else {
            idx += 1;
            continue;
        };

        // Ensure scheme is not glued to the middle of an alphanumeric identifier (`foohttps://`).
        if idx > 0
            && let Some(prev_char) = text[..idx].chars().next_back()
            && prev_char.is_ascii_alphanumeric()
        {
            idx += 1;
            continue;
        }

        // Consume until whitespace, ASCII control char, RFC 3986 disallowed delimiter,
        // or a comma immediately followed by another `http://` / `https://` scheme.
        let mut end = idx + scheme_len;
        for (rel_offset, ch) in text[idx + scheme_len..].char_indices() {
            if ch.is_whitespace()
                || ch.is_ascii_control()
                || matches!(ch, '"' | '\'' | '<' | '>' | '`')
            {
                break;
            }
            if ch == ',' {
                let after_comma = &bytes[idx + scheme_len + rel_offset + 1..];
                if starts_with_ascii_ignore_case(after_comma, b"http://")
                    || starts_with_ascii_ignore_case(after_comma, b"https://")
                {
                    break;
                }
            }
            end = idx + scheme_len + rel_offset + ch.len_utf8();
        }

        let cleaned = trim_url_trailing_punctuation(&text[idx..end]);
        let cleaned_end = idx + cleaned.len();
        if is_valid_url_after_scheme(cleaned, scheme_len) && cleaned_end > idx {
            let start_col = byte_to_col[idx].0;
            let end_col = byte_to_col[cleaned_end - 1].1;
            spans.push(UrlSpan {
                start_col,
                end_col,
                url: cleaned.to_string(),
            });
            idx = cleaned_end;
        } else {
            idx = end;
        }
    }

    spans
}

fn starts_with_ascii_ignore_case(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.len() >= needle.len() && haystack[..needle.len()].eq_ignore_ascii_case(needle)
}

fn trim_url_trailing_punctuation(mut candidate: &str) -> &str {
    let mut open_paren = 0usize;
    let mut close_paren = 0usize;
    let mut open_bracket = 0usize;
    let mut close_bracket = 0usize;
    let mut open_brace = 0usize;
    let mut close_brace = 0usize;

    for ch in candidate.chars() {
        match ch {
            '(' => open_paren += 1,
            ')' => close_paren += 1,
            '[' => open_bracket += 1,
            ']' => close_bracket += 1,
            '{' => open_brace += 1,
            '}' => close_brace += 1,
            _ => {}
        }
    }

    while let Some(last) = candidate.chars().next_back() {
        let should_strip = match last {
            '.' | ',' | ';' | ':' | '!' | '?' | '\'' | '"' | '<' | '>' | '`' => true,
            ')' if open_paren < close_paren => {
                close_paren -= 1;
                true
            }
            ']' if open_bracket < close_bracket => {
                close_bracket -= 1;
                true
            }
            '}' if open_brace < close_brace => {
                close_brace -= 1;
                true
            }
            _ => false,
        };
        if should_strip {
            candidate = &candidate[..candidate.len() - last.len_utf8()];
        } else {
            break;
        }
    }
    candidate
}

fn is_valid_port(port: &str) -> bool {
    !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) && port.parse::<u16>().is_ok()
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn has_valid_pct_encoding(s: &str, reject_ctrl_or_space: bool) -> bool {
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return false;
            }
            let Some(hi) = hex_nibble(bytes[i + 1]) else {
                return false;
            };
            let Some(lo) = hex_nibble(bytes[i + 2]) else {
                return false;
            };
            let decoded = (hi << 4) | lo;
            if reject_ctrl_or_space && (decoded < 0x21 || decoded == 0x7F) {
                return false;
            }
            i += 3;
        } else {
            i += 1;
        }
    }
    true
}

fn is_valid_ipv6_zone(zone: &str) -> bool {
    if zone.is_empty() || !has_valid_pct_encoding(zone, true) {
        return false;
    }
    let bytes = zone.as_bytes();
    let mut has_alnum = false;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'%' {
            if let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2])) {
                let decoded = (hi << 4) | lo;
                if decoded.is_ascii_alphanumeric() {
                    has_alnum = true;
                }
            }
            i += 3;
        } else if b.is_ascii_alphanumeric() {
            has_alnum = true;
            i += 1;
        } else if matches!(b, b'-' | b'.' | b'_' | b'~') {
            i += 1;
        } else {
            return false;
        }
    }
    has_alnum
}

fn is_valid_userinfo_char(ch: char) -> bool {
    ch.is_ascii_alphanumeric()
        || matches!(
            ch,
            '-' | '.'
                | '_'
                | '~'
                | '%'
                | '!'
                | '$'
                | '&'
                | '\''
                | '('
                | ')'
                | '*'
                | '+'
                | ','
                | ';'
                | '='
                | ':'
        )
}

fn is_valid_reg_name_host(host: &str) -> bool {
    if host.is_empty()
        || host.starts_with('.')
        || host.contains("..")
        || !has_valid_pct_encoding(host, true)
    {
        return false;
    }
    let bytes = host.as_bytes();
    let mut has_alnum = false;
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2])) {
                let decoded = (hi << 4) | lo;
                if decoded.is_ascii_alphanumeric() {
                    has_alnum = true;
                }
            }
            i += 3;
            continue;
        }
        let Some(ch) = host[i..].chars().next() else {
            break;
        };
        if ch.is_ascii_alphanumeric() || (!ch.is_ascii() && ch.is_alphanumeric()) {
            has_alnum = true;
        } else if matches!(ch, '-' | '.' | '_' | '~') {
            // Valid DNS / RFC 3986 reg-name character.
        } else {
            return false;
        }
        i += ch.len_utf8();
    }
    has_alnum
}

fn is_valid_url_after_scheme(url: &str, scheme_len: usize) -> bool {
    if url.len() <= scheme_len {
        return false;
    }
    let after_scheme = &url[scheme_len..];
    let authority = after_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("");
    if authority.is_empty() {
        return false;
    }

    // Optional RFC 3986 `userinfo@` (reject empty userinfo, multiple `@`, or invalid chars/pct).
    let host_and_port = match authority.split_once('@') {
        Some((userinfo, rest)) => {
            if userinfo.is_empty()
                || rest.contains('@')
                || !has_valid_pct_encoding(userinfo, false)
                || !userinfo.chars().all(is_valid_userinfo_char)
            {
                return false;
            }
            rest
        }
        None => authority,
    };

    if let Some(after_open) = host_and_port.strip_prefix('[') {
        // Bracketed IPv6 literal (`[::1]`, `[2001:db8::1]:8443`, `[fe80::1%25eth0]`).
        let Some((ipv6_inner, remainder)) = after_open.split_once(']') else {
            return false;
        };
        if ipv6_inner.is_empty() {
            return false;
        }
        let (addr_part, zone_part) = match ipv6_inner.split_once('%') {
            Some((addr, zone)) => (addr, Some(zone)),
            None => (ipv6_inner, None),
        };
        if let Some(raw_zone) = zone_part {
            // RFC 6874 `%25<zone>` allows percent-encoded bytes inside `zone`;
            // unencoded OS `%<zone>` notation must not contain any additional `%`.
            let valid = match raw_zone.strip_prefix("25") {
                Some(zone) => is_valid_ipv6_zone(zone),
                None => !raw_zone.contains('%') && is_valid_ipv6_zone(raw_zone),
            };
            if !valid {
                return false;
            }
        }
        if addr_part.parse::<std::net::Ipv6Addr>().is_err() {
            return false;
        }
        if remainder.is_empty() {
            true
        } else if let Some(port) = remainder.strip_prefix(':') {
            is_valid_port(port)
        } else {
            false
        }
    } else {
        // Non-IPv6 host[:port]: allow at most one `:` and validate port as strict u16 digits.
        let (host, port) = match host_and_port.split_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (host_and_port, None),
        };
        if let Some(port) = port
            && !is_valid_port(port)
        {
            return false;
        }
        is_valid_reg_name_host(host)
    }
}

/// Keyboard modifier flags passed into [`handle_terminal_key`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct TerminalKeyModifiers {
    /// Control key held.
    pub ctrl: bool,
    /// Alt / Option key held.
    pub alt: bool,
    /// Shift key held.
    pub shift: bool,
    /// Meta / Command / Super key held.
    pub meta: bool,
}

/// GPUI-independent logical key event passed into [`handle_terminal_key`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TerminalKey {
    /// Single Unicode character key (e.g., `'c'`, `'w'`, `'k'`, `'a'`).
    Char(char),
    /// Composed printable UTF-8 text input.
    Text(String),
    /// Enter / Return.
    Enter,
    /// Backspace.
    Backspace,
    /// Tab.
    Tab,
    /// Shift+Tab (`BackTab`).
    BackTab,
    /// Escape.
    Escape,
    /// Up arrow.
    Up,
    /// Down arrow.
    Down,
    /// Left arrow.
    Left,
    /// Right arrow.
    Right,
    /// Home key.
    Home,
    /// End key.
    End,
    /// Insert key.
    Insert,
    /// Delete key.
    Delete,
    /// PageUp key.
    PageUp,
    /// PageDown key.
    PageDown,
    /// Function key `F1`–`F12` (`1..=12`).
    Function(u8),
}

/// Active terminal mode flags used to encode keys accurately.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct TerminalInputState {
    /// Whether the user currently has a non-empty text selection in the terminal.
    pub has_selection: bool,
    /// Whether DECCKM application cursor mode (`\x1bOA` vs `\x1b[A`) is active.
    pub application_cursor: bool,
    /// Whether bracketed paste mode (`\x1b[200~...\x1b[201~`) is active.
    pub bracketed_paste: bool,
}

/// Action emitted by [`handle_terminal_key`] for the terminal view / Dock container.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TerminalKeyAction {
    /// Send raw bytes to the PTY.
    ///
    /// `prevent_dock_close` is `true` for `Ctrl+W` (vim window prefix / bash backward-kill-word)
    /// so the Dock container does NOT close the terminal tab (Survey 3 EC#17).
    SendBytes {
        /// Encoded VT100/UTF-8 bytes to write to the PTY.
        bytes: Vec<u8>,
        /// Signal to the Dock shell to suppress global `Ctrl+W` tab-close shortcut.
        prevent_dock_close: bool,
    },
    /// Copy the active selection to the clipboard without sending `\x03` to the PTY.
    CopySelection,
    /// Clear scrollback buffer (`Cmd+K` / `Meta+K`).
    ClearScrollback,
    /// Paste clipboard text (encoded via [`encode_paste`]).
    PasteClipboard,
    /// Key was not handled by the terminal.
    Ignored,
}

impl TerminalKeyAction {
    /// Returns the raw PTY bytes if this action is [`Self::SendBytes`].
    #[must_use]
    pub fn bytes(&self) -> Option<&[u8]> {
        match self {
            Self::SendBytes { bytes, .. } => Some(bytes),
            _ => None,
        }
    }

    /// Returns `true` if this key event must prevent the Dock from closing the tab (`Ctrl+W` guard).
    #[must_use]
    pub const fn prevents_dock_close(&self) -> bool {
        matches!(
            self,
            Self::SendBytes {
                prevent_dock_close: true,
                ..
            }
        )
    }
}

fn xterm_modifier_code(modifiers: TerminalKeyModifiers) -> u8 {
    1 + u8::from(modifiers.shift) + 2 * u8::from(modifiers.alt) + 4 * u8::from(modifiers.ctrl)
}

fn encode_cursor_key(letter: char, modifiers: TerminalKeyModifiers, app_cursor: bool) -> Vec<u8> {
    let mod_code = xterm_modifier_code(modifiers);
    if mod_code > 1 {
        format!("\x1b[1;{mod_code}{letter}").into_bytes()
    } else if app_cursor {
        vec![0x1b, b'O', letter as u8]
    } else {
        vec![0x1b, b'[', letter as u8]
    }
}

fn encode_tilde_key(code: u8, modifiers: TerminalKeyModifiers) -> Vec<u8> {
    let mod_code = xterm_modifier_code(modifiers);
    if mod_code > 1 {
        format!("\x1b[{code};{mod_code}~").into_bytes()
    } else {
        format!("\x1b[{code}~").into_bytes()
    }
}

fn encode_function_key(num: u8, modifiers: TerminalKeyModifiers) -> Option<Vec<u8>> {
    let mod_code = xterm_modifier_code(modifiers);
    match num {
        1..=4 => {
            let letter = match num {
                1 => 'P',
                2 => 'Q',
                3 => 'R',
                _ => 'S',
            };
            if mod_code > 1 {
                Some(format!("\x1b[1;{mod_code}{letter}").into_bytes())
            } else {
                Some(vec![0x1b, b'O', letter as u8])
            }
        }
        5 => Some(encode_tilde_key(15, modifiers)),
        6 => Some(encode_tilde_key(17, modifiers)),
        7 => Some(encode_tilde_key(18, modifiers)),
        8 => Some(encode_tilde_key(19, modifiers)),
        9 => Some(encode_tilde_key(20, modifiers)),
        10 => Some(encode_tilde_key(21, modifiers)),
        11 => Some(encode_tilde_key(23, modifiers)),
        12 => Some(encode_tilde_key(24, modifiers)),
        _ => None,
    }
}

/// Maps a logical keyboard event and active terminal mode state to a [`TerminalKeyAction`].
///
/// Implements exact OpenLens terminal keybindings:
/// - `Ctrl+C`: [`TerminalKeyAction::CopySelection`] when `state.has_selection` is `true`, else `\x03`.
/// - `Ctrl+W`: `\x17` with `prevent_dock_close = true` (Survey 3 EC#17 vim guard).
/// - `Cmd+K` (`meta + k`): [`TerminalKeyAction::ClearScrollback`].
/// - `Ctrl+Shift+V` / `Cmd+V`: [`TerminalKeyAction::PasteClipboard`].
/// - Full `Ctrl+A..Z` & control punctuation, DECCKM arrow/Home/End keys, xterm modifiers, `F1`–`F12`,
///   and printable / Alt-prefixed chords.
#[must_use]
pub fn handle_terminal_key(
    key: &TerminalKey,
    modifiers: TerminalKeyModifiers,
    state: TerminalInputState,
) -> TerminalKeyAction {
    match key {
        TerminalKey::Char(ch) => {
            let lower = ch.to_ascii_lowercase();

            // macOS Cmd shortcuts.
            if modifiers.meta && !modifiers.ctrl && !modifiers.alt {
                return match lower {
                    'k' => TerminalKeyAction::ClearScrollback,
                    'v' => TerminalKeyAction::PasteClipboard,
                    'c' if state.has_selection => TerminalKeyAction::CopySelection,
                    _ => TerminalKeyAction::Ignored,
                };
            }

            // Ctrl shortcuts & ASCII control codes.
            if modifiers.ctrl && !modifiers.meta {
                if !modifiers.alt {
                    if modifiers.shift && lower == 'v' {
                        return TerminalKeyAction::PasteClipboard;
                    }
                    if modifiers.shift && lower == 'c' {
                        return TerminalKeyAction::CopySelection;
                    }
                    if lower == 'c' {
                        return if state.has_selection {
                            TerminalKeyAction::CopySelection
                        } else {
                            TerminalKeyAction::SendBytes {
                                bytes: vec![0x03],
                                prevent_dock_close: false,
                            }
                        };
                    }
                    if lower == 'w' {
                        return TerminalKeyAction::SendBytes {
                            bytes: vec![0x17],
                            prevent_dock_close: true,
                        };
                    }
                }

                let ctrl_byte = match lower {
                    'a'..='z' => Some((lower as u8) - b'a' + 1),
                    '@' | ' ' => Some(0x00),
                    '[' => Some(0x1b),
                    '\\' => Some(0x1c),
                    ']' => Some(0x1d),
                    '^' => Some(0x1e),
                    '_' => Some(0x1f),
                    '?' => Some(0x7f),
                    _ => None,
                };
                if let Some(byte) = ctrl_byte {
                    let mut bytes = Vec::with_capacity(2);
                    if modifiers.alt {
                        bytes.push(0x1b);
                    }
                    bytes.push(byte);
                    return TerminalKeyAction::SendBytes {
                        bytes,
                        prevent_dock_close: false,
                    };
                }
                return TerminalKeyAction::Ignored;
            }

            // Plain printable character or Alt+char chord.
            if modifiers.meta {
                return TerminalKeyAction::Ignored;
            }
            let mut bytes = Vec::with_capacity(5);
            if modifiers.alt {
                bytes.push(0x1b);
            }
            let mut utf8_buf = [0u8; 4];
            bytes.extend_from_slice(ch.encode_utf8(&mut utf8_buf).as_bytes());
            TerminalKeyAction::SendBytes {
                bytes,
                prevent_dock_close: false,
            }
        }
        TerminalKey::Text(text) => {
            if text.is_empty() || modifiers.ctrl || modifiers.meta {
                return TerminalKeyAction::Ignored;
            }
            let mut bytes = Vec::with_capacity(text.len() + usize::from(modifiers.alt));
            if modifiers.alt {
                bytes.push(0x1b);
            }
            bytes.extend_from_slice(text.as_bytes());
            TerminalKeyAction::SendBytes {
                bytes,
                prevent_dock_close: false,
            }
        }
        TerminalKey::Enter => {
            let bytes = if modifiers.alt {
                vec![0x1b, b'\r']
            } else {
                vec![b'\r']
            };
            TerminalKeyAction::SendBytes {
                bytes,
                prevent_dock_close: false,
            }
        }
        TerminalKey::Backspace => {
            let bytes = if modifiers.alt {
                vec![0x1b, 0x7f]
            } else {
                vec![0x7f]
            };
            TerminalKeyAction::SendBytes {
                bytes,
                prevent_dock_close: false,
            }
        }
        TerminalKey::Tab => {
            let bytes = if modifiers.shift {
                b"\x1b[Z".to_vec()
            } else {
                vec![b'\t']
            };
            TerminalKeyAction::SendBytes {
                bytes,
                prevent_dock_close: false,
            }
        }
        TerminalKey::BackTab => TerminalKeyAction::SendBytes {
            bytes: b"\x1b[Z".to_vec(),
            prevent_dock_close: false,
        },
        TerminalKey::Escape => TerminalKeyAction::SendBytes {
            bytes: vec![0x1b],
            prevent_dock_close: false,
        },
        TerminalKey::Up => TerminalKeyAction::SendBytes {
            bytes: encode_cursor_key('A', modifiers, state.application_cursor),
            prevent_dock_close: false,
        },
        TerminalKey::Down => TerminalKeyAction::SendBytes {
            bytes: encode_cursor_key('B', modifiers, state.application_cursor),
            prevent_dock_close: false,
        },
        TerminalKey::Right => TerminalKeyAction::SendBytes {
            bytes: encode_cursor_key('C', modifiers, state.application_cursor),
            prevent_dock_close: false,
        },
        TerminalKey::Left => TerminalKeyAction::SendBytes {
            bytes: encode_cursor_key('D', modifiers, state.application_cursor),
            prevent_dock_close: false,
        },
        TerminalKey::Home => TerminalKeyAction::SendBytes {
            bytes: encode_cursor_key('H', modifiers, state.application_cursor),
            prevent_dock_close: false,
        },
        TerminalKey::End => TerminalKeyAction::SendBytes {
            bytes: encode_cursor_key('F', modifiers, state.application_cursor),
            prevent_dock_close: false,
        },
        TerminalKey::Insert => TerminalKeyAction::SendBytes {
            bytes: encode_tilde_key(2, modifiers),
            prevent_dock_close: false,
        },
        TerminalKey::Delete => TerminalKeyAction::SendBytes {
            bytes: encode_tilde_key(3, modifiers),
            prevent_dock_close: false,
        },
        TerminalKey::PageUp => TerminalKeyAction::SendBytes {
            bytes: encode_tilde_key(5, modifiers),
            prevent_dock_close: false,
        },
        TerminalKey::PageDown => TerminalKeyAction::SendBytes {
            bytes: encode_tilde_key(6, modifiers),
            prevent_dock_close: false,
        },
        TerminalKey::Function(num) => match encode_function_key(*num, modifiers) {
            Some(bytes) => TerminalKeyAction::SendBytes {
                bytes,
                prevent_dock_close: false,
            },
            None => TerminalKeyAction::Ignored,
        },
    }
}

/// Encodes clipboard text for pasting into a PTY.
///
/// When `bracketed_paste` is `true`, strips all embedded and nested `\x1b[201~` and `\x1b[200~`
/// sequences in linear $O(n)$ time via a single-pass stack filter and wraps the sanitized text in
/// `\x1b[200~` ... `\x1b[201~`.
#[must_use]
pub fn encode_paste(text: &str, bracketed_paste: bool) -> Vec<u8> {
    if bracketed_paste {
        const START_MARKER: &[u8] = b"\x1b[200~";
        const END_MARKER: &[u8] = b"\x1b[201~";

        let mut out = Vec::with_capacity(text.len() + START_MARKER.len() + END_MARKER.len());
        out.extend_from_slice(START_MARKER);
        let body_start = out.len();

        for &byte in text.as_bytes() {
            out.push(byte);
            let body_len = out.len() - body_start;
            if body_len >= END_MARKER.len()
                && (out.ends_with(END_MARKER) || out.ends_with(START_MARKER))
            {
                out.truncate(out.len() - END_MARKER.len());
            }
        }

        out.extend_from_slice(END_MARKER);
        out
    } else {
        text.replace("\r\n", "\r").replace('\n', "\r").into_bytes()
    }
}
