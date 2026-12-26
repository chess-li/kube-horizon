//! Memory-bounded ring buffers for Kubernetes Pod Logs and Prometheus metric time-series.
//!
//! Enforces strict memory invariants (`len <= max_lines` and `total_bytes <= max_bytes`)
//! with valid UTF-8 truncation, incremental Unicode-safe case-insensitive non-overlapping
//! search, ANSI escape stripping, and finite-only metric extrema.

use std::borrow::Cow;
use std::collections::VecDeque;

use serde::{Deserialize, Serialize};

/// Default maximum buffered lines per Pod Logs tab (`10,000`).
pub const DEFAULT_LOG_MAX_LINES: usize = 10_000;

/// Default maximum buffered bytes per Pod Logs tab (`8 MiB`).
pub const DEFAULT_LOG_MAX_BYTES: usize = 8 * 1024 * 1024;

/// Default fixed window capacity for [`MetricSeriesRing`] (`120` points).
pub const DEFAULT_METRIC_RING_CAPACITY: usize = 120;

/// Single pod log entry with optional Kubernetes RFC 3339 timestamp.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogLine {
    /// Optional RFC 3339 timestamp prefix (e.g., `"2026-12-25T10:00:00.123456789Z"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timestamp: Option<String>,
    /// Raw log line text (may include ANSI SGR color sequences).
    pub text: String,
}

impl LogLine {
    /// Creates a new [`LogLine`].
    pub fn new(timestamp: Option<String>, text: impl Into<String>) -> Self {
        Self {
            timestamp,
            text: text.into(),
        }
    }

    /// Returns the exact UTF-8 byte footprint of `timestamp` + `text`.
    pub fn byte_len(&self) -> usize {
        self.timestamp.as_ref().map_or(0, String::len) + self.text.len()
    }

    /// Parses a Kubernetes `timestamps=true` log line (`"<RFC3339> <text>"`).
    ///
    /// Falls back to `timestamp: None` with the full unmodified `raw` text when
    /// no valid RFC 3339 timestamp prefix is present.
    pub fn parse_k8s_timestamped(raw: &str) -> Self {
        let (candidate, rest) = match raw.split_once(' ') {
            Some((ts, msg)) => (ts, msg),
            None => (raw, ""),
        };

        if looks_like_rfc3339(candidate) {
            Self {
                timestamp: Some(candidate.to_string()),
                text: rest.to_string(),
            }
        } else {
            Self {
                timestamp: None,
                text: raw.to_string(),
            }
        }
    }
}

fn parse_two_digits(d1: u8, d2: u8) -> Option<u8> {
    if d1.is_ascii_digit() && d2.is_ascii_digit() {
        Some((d1 - b'0') * 10 + (d2 - b'0'))
    } else {
        None
    }
}

fn looks_like_rfc3339(s: &str) -> bool {
    let b = s.as_bytes();
    // Minimum valid RFC 3339 timestamp: "YYYY-MM-DDTHH:MM:SSZ" (20 bytes).
    if b.len() < 20 {
        return false;
    }
    let year_and_seps_ok = b[0].is_ascii_digit()
        && b[1].is_ascii_digit()
        && b[2].is_ascii_digit()
        && b[3].is_ascii_digit()
        && b[4] == b'-'
        && b[7] == b'-'
        && (b[10] == b'T' || b[10] == b't')
        && b[13] == b':'
        && b[16] == b':';

    if !year_and_seps_ok {
        return false;
    }

    let month_ok = parse_two_digits(b[5], b[6]).is_some_and(|m| (1..=12).contains(&m));
    let day_ok = parse_two_digits(b[8], b[9]).is_some_and(|d| (1..=31).contains(&d));
    let hour_ok = parse_two_digits(b[11], b[12]).is_some_and(|h| h <= 23);
    let min_ok = parse_two_digits(b[14], b[15]).is_some_and(|m| m <= 59);
    let sec_ok = parse_two_digits(b[17], b[18]).is_some_and(|sec| sec <= 60);

    if !(month_ok && day_ok && hour_ok && min_ok && sec_ok) {
        return false;
    }

    let mut idx = 19;
    if idx < b.len() && b[idx] == b'.' {
        idx += 1;
        let frac_start = idx;
        while idx < b.len() && b[idx].is_ascii_digit() {
            idx += 1;
        }
        if idx == frac_start {
            return false;
        }
    }

    match b.get(idx..) {
        Some([b'Z' | b'z']) => true,
        Some([b'+' | b'-', h1, h2, b':', m1, m2]) => {
            parse_two_digits(*h1, *h2).is_some_and(|h| h <= 23)
                && parse_two_digits(*m1, *m2).is_some_and(|m| m <= 59)
        }
        _ => false,
    }
}

/// Byte-accurate search highlight span inside [`BoundedLogBuffer`].
///
/// Every [`LogMatch`] produced by [`BoundedLogBuffer`] guarantees:
/// - `line_index < buffer.len()`
/// - `byte_start < byte_end <= line.text.len()`
/// - Both `byte_start` and `byte_end` are valid UTF-8 char boundaries in `line.text`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct LogMatch {
    /// 0-based index of the matching line in the buffer.
    pub line_index: usize,
    /// Inclusive UTF-8 byte offset within `line.text`.
    pub byte_start: usize,
    /// Exclusive UTF-8 byte offset within `line.text`.
    pub byte_end: usize,
}

/// FIFO memory-bounded ring buffer for Kubernetes Pod Logs with integrated search.
#[derive(Debug, Clone)]
pub struct BoundedLogBuffer {
    lines: VecDeque<LogLine>,
    max_lines: usize,
    max_bytes: usize,
    total_bytes: usize,
    evicted_count: u64,
    search_query: String,
    matches: Vec<LogMatch>,
    active_match: Option<usize>,
}

impl Default for BoundedLogBuffer {
    fn default() -> Self {
        Self::new(DEFAULT_LOG_MAX_LINES, DEFAULT_LOG_MAX_BYTES)
    }
}

impl BoundedLogBuffer {
    /// Creates a new [`BoundedLogBuffer`] bounded by both `max_lines` and `max_bytes`.
    pub fn new(max_lines: usize, max_bytes: usize) -> Self {
        Self {
            lines: VecDeque::new(),
            max_lines,
            max_bytes,
            total_bytes: 0,
            evicted_count: 0,
            search_query: String::new(),
            matches: Vec::new(),
            active_match: None,
        }
    }

    /// Pushes a log line with optional timestamp and text, enforcing both line and byte caps.
    pub fn push(&mut self, timestamp: Option<String>, text: impl Into<String>) {
        self.push_line(LogLine::new(timestamp, text));
    }

    /// Pushes a [`LogLine`], truncating on a valid UTF-8 boundary if the single line
    /// exceeds `max_bytes` and evicting oldest lines FIFO as needed.
    pub fn push_line(&mut self, mut line: LogLine) {
        if self.max_lines == 0 || self.max_bytes == 0 {
            self.evicted_count = self.evicted_count.saturating_add(1);
            return;
        }

        self.fit_line_to_budget(&mut line);
        let line_bytes = line.byte_len();

        let mut evicted_now: usize = 0;
        while self.lines.len() >= self.max_lines
            || self.total_bytes.saturating_add(line_bytes) > self.max_bytes
        {
            let Some(oldest) = self.lines.pop_front() else {
                break;
            };
            self.total_bytes = self.total_bytes.saturating_sub(oldest.byte_len());
            evicted_now += 1;
            self.evicted_count = self.evicted_count.saturating_add(1);
        }

        self.lines.push_back(line);
        self.total_bytes += line_bytes;

        if !self.search_query.is_empty() {
            self.update_matches_after_push(evicted_now);
        }
    }

    /// Appends multiple `(timestamp, text)` log lines in order.
    pub fn extend_lines<I>(&mut self, iter: I)
    where
        I: IntoIterator<Item = (Option<String>, String)>,
    {
        for (ts, text) in iter {
            self.push(ts, text);
        }
    }

    /// Replaces all buffered lines (e.g., on `+500` historical reload or container switch)
    /// while preserving the active search query and rebuilding match offsets.
    pub fn replace_all<I>(&mut self, iter: I)
    where
        I: IntoIterator<Item = (Option<String>, String)>,
    {
        self.lines.clear();
        self.total_bytes = 0;
        self.matches.clear();
        self.active_match = None;

        if self.max_lines > 0 && self.max_bytes > 0 {
            for (timestamp, text) in iter {
                let mut line = LogLine::new(timestamp, text);
                self.fit_line_to_budget(&mut line);
                let line_bytes = line.byte_len();

                while self.lines.len() >= self.max_lines
                    || self.total_bytes.saturating_add(line_bytes) > self.max_bytes
                {
                    let Some(oldest) = self.lines.pop_front() else {
                        break;
                    };
                    self.total_bytes = self.total_bytes.saturating_sub(oldest.byte_len());
                    self.evicted_count = self.evicted_count.saturating_add(1);
                }

                self.lines.push_back(line);
                self.total_bytes += line_bytes;
            }
        } else {
            for _ in iter {
                self.evicted_count = self.evicted_count.saturating_add(1);
            }
        }

        if !self.search_query.is_empty() {
            self.rebuild_all_matches();
        }
    }

    /// Clears all buffered lines and search matches (retaining capacity settings and query text).
    pub fn clear(&mut self) {
        self.lines.clear();
        self.total_bytes = 0;
        self.matches.clear();
        self.active_match = None;
    }

    /// Number of currently stored lines.
    pub fn len(&self) -> usize {
        self.lines.len()
    }

    /// Returns `true` when no lines are stored.
    pub fn is_empty(&self) -> bool {
        self.lines.is_empty()
    }

    /// Configured line capacity ceiling.
    pub fn max_lines(&self) -> usize {
        self.max_lines
    }

    /// Configured total byte ceiling.
    pub fn max_bytes(&self) -> usize {
        self.max_bytes
    }

    /// Exact total UTF-8 byte count across all currently stored lines.
    pub fn total_bytes(&self) -> usize {
        self.total_bytes
    }

    /// Cumulative number of lines evicted or dropped due to capacity limits.
    pub fn evicted_count(&self) -> u64 {
        self.evicted_count
    }

    /// Returns a reference to the line at 0-based `index`.
    pub fn get(&self, index: usize) -> Option<&LogLine> {
        self.lines.get(index)
    }

    /// Iterates over stored lines from oldest to newest.
    pub fn iter(&self) -> std::collections::vec_deque::Iter<'_, LogLine> {
        self.lines.iter()
    }

    /// Sets the active case-insensitive search query and returns the total match count.
    pub fn set_search_query(&mut self, query: impl Into<String>) -> usize {
        self.search_query = query.into();
        self.rebuild_all_matches();
        self.matches.len()
    }

    /// Clears the active search query and all match highlights.
    pub fn clear_search(&mut self) {
        self.search_query.clear();
        self.matches.clear();
        self.active_match = None;
    }

    /// Returns the active search query string.
    pub fn search_query(&self) -> &str {
        &self.search_query
    }

    /// Returns all non-overlapping matches in document order.
    pub fn search_matches(&self) -> &[LogMatch] {
        &self.matches
    }

    /// Returns the total number of search matches.
    pub fn total_matches(&self) -> usize {
        self.matches.len()
    }

    /// Returns the 0-based index of the active search match.
    pub fn active_match_index(&self) -> Option<usize> {
        self.active_match
    }

    /// Returns the currently highlighted [`LogMatch`], if any.
    pub fn active_match(&self) -> Option<LogMatch> {
        self.active_match.and_then(|idx| self.matches.get(idx).copied())
    }

    /// Returns 1-based `(active, total)` for the Pod Logs search indicator (`(0, 0)` if empty).
    pub fn search_indicator(&self) -> (usize, usize) {
        match self.active_match {
            Some(idx) if !self.matches.is_empty() => (idx + 1, self.matches.len()),
            _ => (0, 0),
        }
    }

    /// Advances to the next search match with wrap-around from `total - 1` to `0`.
    pub fn next_match(&mut self) -> Option<LogMatch> {
        if self.matches.is_empty() {
            self.active_match = None;
            return None;
        }
        let next = match self.active_match {
            Some(idx) => (idx + 1) % self.matches.len(),
            None => 0,
        };
        self.active_match = Some(next);
        self.matches.get(next).copied()
    }

    /// Moves to the previous search match with wrap-around from `0` to `total - 1`.
    pub fn prev_match(&mut self) -> Option<LogMatch> {
        if self.matches.is_empty() {
            self.active_match = None;
            return None;
        }
        let prev = match self.active_match {
            Some(0) | None => self.matches.len() - 1,
            Some(idx) => idx - 1,
        };
        self.active_match = Some(prev);
        self.matches.get(prev).copied()
    }

    /// Exports all buffered lines as newline-delimited plain text.
    pub fn export_text(&self, include_timestamps: bool, strip_ansi: bool) -> String {
        let mut out = String::with_capacity(self.total_bytes + self.lines.len());
        for (idx, line) in self.lines.iter().enumerate() {
            if idx > 0 {
                out.push('\n');
            }
            if include_timestamps && let Some(ts) = &line.timestamp {
                out.push_str(ts);
                out.push(' ');
            }
            if strip_ansi {
                out.push_str(strip_ansi_codes(&line.text).as_ref());
            } else {
                out.push_str(&line.text);
            }
        }
        out
    }

    fn fit_line_to_budget(&self, line: &mut LogLine) {
        if line.byte_len() <= self.max_bytes {
            return;
        }
        if line
            .timestamp
            .as_ref()
            .is_some_and(|ts| ts.len() > self.max_bytes)
        {
            line.timestamp = None;
        }
        let ts_bytes = line.timestamp.as_ref().map_or(0, String::len);
        let remaining = self.max_bytes.saturating_sub(ts_bytes);
        if line.text.len() > remaining {
            let cut = line.text.floor_char_boundary(remaining);
            line.text.truncate(cut);
        }
    }

    fn rebuild_all_matches(&mut self) {
        self.matches.clear();
        if self.search_query.is_empty() {
            self.active_match = None;
            return;
        }

        for (line_idx, line) in self.lines.iter().enumerate() {
            find_line_matches(line_idx, &line.text, &self.search_query, &mut self.matches);
        }

        self.active_match = if self.matches.is_empty() {
            None
        } else {
            Some(0)
        };
    }

    fn update_matches_after_push(&mut self, evicted_lines: usize) {
        if evicted_lines > 0 {
            let removed_matches = self
                .matches
                .iter()
                .take_while(|m| m.line_index < evicted_lines)
                .count();
            if removed_matches > 0 {
                self.matches.drain(0..removed_matches);
            }
            for m in &mut self.matches {
                m.line_index -= evicted_lines;
            }
            if let Some(active) = self.active_match {
                if active >= removed_matches {
                    self.active_match = Some(active - removed_matches);
                } else {
                    self.active_match = None;
                }
            }
        }

        let new_line_index = self.lines.len().saturating_sub(1);
        if let Some(new_line) = self.lines.back() {
            find_line_matches(
                new_line_index,
                &new_line.text,
                &self.search_query,
                &mut self.matches,
            );
        }

        if self.matches.is_empty() {
            self.active_match = None;
        } else {
            self.active_match = Some(
                self.active_match
                    .map_or(0, |idx| idx.min(self.matches.len() - 1)),
            );
        }
    }
}

fn find_line_matches(line_index: usize, text: &str, query: &str, out: &mut Vec<LogMatch>) {
    if query.is_empty() || text.is_empty() {
        return;
    }

    // Fast path for pure ASCII text & query.
    if text.is_ascii() && query.is_ascii() {
        let t_bytes = text.as_bytes();
        let q_bytes = query.as_bytes();
        let q_len = q_bytes.len();
        if q_len > t_bytes.len() {
            return;
        }
        let mut i = 0;
        while i + q_len <= t_bytes.len() {
            if t_bytes[i..i + q_len].eq_ignore_ascii_case(q_bytes) {
                out.push(LogMatch {
                    line_index,
                    byte_start: i,
                    byte_end: i + q_len,
                });
                i += q_len;
            } else {
                i += 1;
            }
        }
        return;
    }

    // Full Unicode-safe case-folding path mapping every folded char back to original UTF-8 byte spans.
    let q_folded: Vec<char> = query.chars().flat_map(fold_search_char).collect();
    if q_folded.is_empty() {
        return;
    }

    let mut folded_chars: Vec<char> = Vec::with_capacity(text.len());
    let mut orig_spans: Vec<(usize, usize)> = Vec::with_capacity(text.len());
    for (byte_start, ch) in text.char_indices() {
        let byte_end = byte_start + ch.len_utf8();
        for lower in fold_search_char(ch) {
            folded_chars.push(lower);
            orig_spans.push((byte_start, byte_end));
        }
    }

    let q_len = q_folded.len();
    if q_len > folded_chars.len() {
        return;
    }

    let mut pos = 0;
    while pos + q_len <= folded_chars.len() {
        if folded_chars[pos..pos + q_len] == q_folded[..] {
            let byte_start = orig_spans[pos].0;
            let byte_end = orig_spans[pos + q_len - 1].1;
            out.push(LogMatch {
                line_index,
                byte_start,
                byte_end,
            });
            // Advance strictly past the original character span so overlapping matches
            // cannot be emitted even when one character folds to multiple chars
            // (e.g., 'İ' -> "i\u{307}") or changes UTF-8 byte length (e.g., 'ẞ' -> 'ß').
            pos += q_len;
            while pos < orig_spans.len() && orig_spans[pos].0 < byte_end {
                pos += 1;
            }
        } else {
            pos += 1;
        }
    }
}

fn fold_search_char(ch: char) -> impl Iterator<Item = char> {
    ch.to_lowercase()
        .map(|c| if c == '\u{03c2}' { '\u{03c3}' } else { c })
}

/// Strips ANSI CSI (`ESC [ ...`) and OSC (`ESC ] ... BEL/ST`) escape sequences from `input`.
///
/// Returns `Cow::Borrowed(input)` with zero allocation when no `ESC` byte (`0x1B`) is present.
/// Safe on truncated/malformed escape tails and arbitrary multi-byte UTF-8 text.
pub fn strip_ansi_codes(input: &str) -> Cow<'_, str> {
    let bytes = input.as_bytes();
    if !bytes.contains(&0x1b) {
        return Cow::Borrowed(input);
    }

    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    let mut seg_start = 0;

    while i < bytes.len() {
        if bytes[i] != 0x1b {
            i += 1;
            continue;
        }

        if seg_start < i {
            out.push_str(&input[seg_start..i]);
        }

        match bytes.get(i + 1) {
            // CSI: ESC [ <parameter/intermediate bytes 0x20..=0x3F>* <final byte 0x40..=0x7E>
            Some(&b'[') => {
                let mut j = i + 2;
                while j < bytes.len() && (0x20..=0x3f).contains(&bytes[j]) {
                    j += 1;
                }
                if j < bytes.len() && (0x40..=0x7e).contains(&bytes[j]) {
                    j += 1;
                }
                i = j;
            }
            // OSC: ESC ] ... (BEL 0x07 | ST ESC \)
            Some(&b']') => {
                let mut j = i + 2;
                while j < bytes.len() {
                    if bytes[j] == 0x07 {
                        j += 1;
                        break;
                    }
                    if bytes[j] == 0x1b && bytes.get(j + 1) == Some(&b'\\') {
                        j += 2;
                        break;
                    }
                    j += 1;
                }
                i = j;
            }
            // Character set designation: ESC ( X / ESC ) X / ESC * X / ESC + X
            Some(&(b'(' | b')' | b'*' | b'+')) => {
                if bytes.get(i + 2).is_some_and(u8::is_ascii) {
                    i += 3;
                } else {
                    i += 2;
                }
            }
            // Two-byte Fe/Fs/Fp ESC sequences
            Some(&b) if (0x40..=0x5f).contains(&b) || matches!(b, b'7' | b'8' | b'=' | b'>') => {
                i += 2;
            }
            // Dangling ESC at EOF or followed by non-escape / UTF-8 lead byte
            _ => {
                i += 1;
            }
        }

        seg_start = i;
    }

    if seg_start < bytes.len() {
        out.push_str(&input[seg_start..]);
    }

    Cow::Owned(out)
}

/// Fixed-capacity ring buffer for Prometheus time-series points `(unix_timestamp_secs, value)`.
#[derive(Debug, Clone, PartialEq)]
pub struct MetricSeriesRing {
    points: VecDeque<(i64, f32)>,
    capacity: usize,
}

impl Default for MetricSeriesRing {
    fn default() -> Self {
        Self::new(DEFAULT_METRIC_RING_CAPACITY)
    }
}

impl MetricSeriesRing {
    /// Creates an empty ring buffer with fixed `capacity`.
    pub fn new(capacity: usize) -> Self {
        Self {
            points: VecDeque::with_capacity(capacity.min(1024)),
            capacity,
        }
    }

    /// Pushes a `(timestamp, value)` data point, evicting the oldest point when at capacity.
    ///
    /// When `capacity == 0`, this is a safe no-op.
    pub fn push(&mut self, timestamp: i64, value: f32) {
        if self.capacity == 0 {
            return;
        }
        if self.points.len() >= self.capacity {
            self.points.pop_front();
        }
        self.points.push_back((timestamp, value));
    }

    /// Number of stored points.
    pub fn len(&self) -> usize {
        self.points.len()
    }

    /// Returns `true` when no points are stored.
    pub fn is_empty(&self) -> bool {
        self.points.is_empty()
    }

    /// Configured maximum point count.
    pub fn capacity(&self) -> usize {
        self.capacity
    }

    /// Clears all stored points.
    pub fn clear(&mut self) {
        self.points.clear();
    }

    /// Iterates over stored points from oldest to newest.
    pub fn iter(&self) -> std::collections::vec_deque::Iter<'_, (i64, f32)> {
        self.points.iter()
    }

    /// Returns the most recently pushed point, if any.
    pub fn latest(&self) -> Option<(i64, f32)> {
        self.points.back().copied()
    }

    /// Returns `(min, max)` across strictly finite values (`NaN` and `±Inf` are ignored).
    ///
    /// Returns `None` when the ring is empty or contains no finite values.
    pub fn min_max(&self) -> Option<(f32, f32)> {
        let mut iter = self.points.iter().map(|&(_, v)| v).filter(|v| v.is_finite());
        let first = iter.next()?;
        let mut min_val = first;
        let mut max_val = first;
        for v in iter {
            if v < min_val {
                min_val = v;
            }
            if v > max_val {
                max_val = v;
            }
        }
        Some((min_val, max_val))
    }

    /// Returns the minimum finite value in the ring, ignoring `NaN` and `±Inf`.
    pub fn min_value(&self) -> Option<f32> {
        self.min_max().map(|(min, _)| min)
    }

    /// Returns the maximum finite value in the ring, ignoring `NaN` and `±Inf`.
    pub fn max_value(&self) -> Option<f32> {
        self.min_max().map(|(_, max)| max)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_buffer_invariants(buf: &BoundedLogBuffer) {
        assert!(buf.len() <= buf.max_lines());
        assert!(buf.total_bytes() <= buf.max_bytes());
        let computed_bytes: usize = buf.iter().map(LogLine::byte_len).sum();
        assert_eq!(buf.total_bytes(), computed_bytes);

        let matches = buf.search_matches();
        for (i, m) in matches.iter().enumerate() {
            assert!(m.line_index < buf.len());
            let line = buf.get(m.line_index).unwrap();
            assert!(m.byte_start < m.byte_end);
            assert!(m.byte_end <= line.text.len());
            assert!(line.text.is_char_boundary(m.byte_start));
            assert!(line.text.is_char_boundary(m.byte_end));
            // Must slice without panicking!
            let _slice = &line.text[m.byte_start..m.byte_end];
            if i > 0 && matches[i - 1].line_index == m.line_index {
                assert!(matches[i - 1].byte_end <= m.byte_start);
            }
        }
    }

    #[test]
    fn zero_bounds_and_oversized_utf8_truncation_hold_hard_invariants() {
        // max_lines == 0
        let mut zero_lines = BoundedLogBuffer::new(0, 1024);
        zero_lines.push(Some("2026-01-01T00:00:00Z".into()), "hello");
        assert_eq!(zero_lines.len(), 0);
        assert_eq!(zero_lines.total_bytes(), 0);
        assert_eq!(zero_lines.evicted_count(), 1);
        assert_buffer_invariants(&zero_lines);

        // max_bytes == 0
        let mut zero_bytes = BoundedLogBuffer::new(100, 0);
        zero_bytes.push(None, "hello");
        assert_eq!(zero_bytes.len(), 0);
        assert_eq!(zero_bytes.total_bytes(), 0);
        assert_buffer_invariants(&zero_bytes);

        // Oversized multi-byte UTF-8 line + timestamp exceeding max_bytes
        let mut tight = BoundedLogBuffer::new(5, 10);
        tight.push(None, "12345");
        // Emoji 🚀 is 4 bytes; timestamp is 20 bytes (> 10 -> dropped), 3 emojis = 12 bytes -> cut at 8 bytes (2 emojis).
        tight.push(
            Some("2026-12-25T10:00:00Z".to_string()),
            "🚀🚀🚀",
        );
        assert_eq!(tight.len(), 1);
        assert_eq!(tight.get(0).unwrap().timestamp, None);
        assert_eq!(tight.get(0).unwrap().text, "🚀🚀");
        assert_eq!(tight.total_bytes(), 8);
        assert_buffer_invariants(&tight);
    }

    #[test]
    fn unicode_case_folding_search_navigation_and_eviction_sync() {
        let mut buf = BoundedLogBuffer::new(3, 1024);
        buf.push(None, "aaaa");
        buf.push(None, "Turkish İSTANBUL and German ẞ and Kelvin K");
        buf.push(None, "🚀error🚀ERROR 東京error");

        // Non-overlapping ASCII search: "aa" in "aaaa" -> 2 matches (0..2, 2..4)
        assert_eq!(buf.set_search_query("aa"), 2);
        assert_eq!(
            buf.search_matches(),
            &[
                LogMatch {
                    line_index: 0,
                    byte_start: 0,
                    byte_end: 2
                },
                LogMatch {
                    line_index: 0,
                    byte_start: 2,
                    byte_end: 4
                },
            ]
        );
        assert_buffer_invariants(&buf);

        // German 'ẞ' (3 bytes) lowercases to 'ß' (2 bytes) — unequal byte lengths!
        assert_eq!(buf.set_search_query("ß"), 1);
        let m = buf.active_match().unwrap();
        assert_eq!(
            &buf.get(m.line_index).unwrap().text[m.byte_start..m.byte_end],
            "ẞ"
        );
        assert_buffer_invariants(&buf);

        // Searching "kelvin" AFTER both 'İ' (2->3 bytes) and 'ẞ' (3->2 bytes) maps exact byte span!
        assert_eq!(buf.set_search_query("kelvin"), 1);
        let km = buf.active_match().unwrap();
        assert_eq!(
            &buf.get(km.line_index).unwrap().text[km.byte_start..km.byte_end],
            "Kelvin"
        );
        assert_buffer_invariants(&buf);

        // Turkish 'İ' (U+0130, 2 bytes) folds to 2 chars "i\u{307}" (3 bytes):
        // searching "İ" matches "İ", and searching "i" matches 'i', 'İ', and 'i' cleanly!
        assert_eq!(buf.set_search_query("İ"), 1);
        let tm = buf.active_match().unwrap();
        assert_eq!(
            &buf.get(tm.line_index).unwrap().text[tm.byte_start..tm.byte_end],
            "İ"
        );
        assert_buffer_invariants(&buf);

        assert_eq!(buf.set_search_query("i"), 3); // 'i' in Turkish, 'İ' in İSTANBUL, 'i' in Kelvin
        assert_buffer_invariants(&buf);

        // Kelvin 'K' (U+212A, 3 bytes) folds to 'k' (1 byte).
        assert_eq!(buf.set_search_query("k"), 3); // 'k' in Turkish, 'K' in Kelvin, 'K'
        assert_buffer_invariants(&buf);

        // Multi-byte emoji & CJK prefix with case-insensitive ASCII needle.
        assert_eq!(buf.set_search_query("error"), 3);
        assert_eq!(buf.search_indicator(), (1, 3));
        assert_buffer_invariants(&buf);

        // Wrap-around next/prev navigation.
        assert_eq!(buf.prev_match().map(|x| x.byte_start), Some(buf.search_matches()[2].byte_start));
        assert_eq!(buf.search_indicator(), (3, 3));
        assert_eq!(buf.next_match().map(|x| x.byte_start), Some(buf.search_matches()[0].byte_start));
        assert_eq!(buf.search_indicator(), (1, 3));
        let second = buf.next_match().unwrap();
        assert_eq!(buf.search_indicator(), (2, 3));
        assert_eq!(&buf.get(second.line_index).unwrap().text[second.byte_start..second.byte_end], "ERROR");

        // Push a new line evicting line 0 ("aaaa"); line 2 shifts to index 1, active match stays tracked!
        buf.push(None, "new ERROR here");
        assert_eq!(buf.len(), 3);
        assert_eq!(buf.total_matches(), 4);
        assert_eq!(buf.search_indicator(), (2, 4));
        assert_eq!(buf.active_match().unwrap().line_index, 1);
        assert_buffer_invariants(&buf);

        // Push 2 more lines so the previously active match gets evicted; active match clamps cleanly.
        buf.push(None, "quiet 1");
        buf.push(None, "quiet 2");
        assert_eq!(buf.total_matches(), 1);
        assert_eq!(buf.search_indicator(), (1, 1));
        assert_eq!(buf.active_match().unwrap().line_index, 0);
        assert_buffer_invariants(&buf);

        // replace_all preserves active search query and recomputes matches.
        buf.replace_all(vec![
            (None, "alpha ERROR".to_string()),
            (None, "beta".to_string()),
        ]);
        assert_eq!(buf.total_matches(), 1);
        assert_eq!(buf.search_indicator(), (1, 1));
        assert_buffer_invariants(&buf);

        // clear resets matches and active_match cleanly.
        buf.clear();
        assert!(buf.is_empty());
        assert_eq!(buf.total_matches(), 0);
        assert_eq!(buf.search_indicator(), (0, 0));
        assert_eq!(buf.next_match(), None);
        assert_eq!(buf.prev_match(), None);
        assert_buffer_invariants(&buf);

        buf.clear_search();
        assert_eq!(buf.search_query(), "");
    }

    #[test]
    fn ansi_stripping_timestamps_and_export() {
        // Zero-alloc borrowed fast path when no ESC byte.
        let plain = "hello world 東京";
        assert!(matches!(strip_ansi_codes(plain), Cow::Borrowed(_)));

        // CSI colors + OSC hyperlink + multi-byte UTF-8.
        let colored = "\x1b[31mERROR\x1b[0m: \x1b]8;;https://example.com\x07link\x1b]8;;\x1b\\ 日本語";
        assert_eq!(strip_ansi_codes(colored), "ERROR: link 日本語");

        // Truncated / malformed escape tails never panic or break UTF-8.
        assert_eq!(strip_ansi_codes("abc\x1b"), "abc");
        assert_eq!(strip_ansi_codes("abc\x1b["), "abc");
        assert_eq!(strip_ansi_codes("abc\x1b[31"), "abc");
        assert_eq!(strip_ansi_codes("abc\x1b]unterminated"), "abc");
        assert_eq!(strip_ansi_codes("abc\x1b🚀"), "abc🚀");

        // K8s timestamp parsing.
        let parsed = LogLine::parse_k8s_timestamped("2026-12-25T10:00:00.123456789Z started");
        assert_eq!(
            parsed.timestamp.as_deref(),
            Some("2026-12-25T10:00:00.123456789Z")
        );
        assert_eq!(parsed.text, "started");

        let unparsed = LogLine::parse_k8s_timestamped("not-a-timestamp hello");
        assert_eq!(unparsed.timestamp, None);
        assert_eq!(unparsed.text, "not-a-timestamp hello");

        let mut buf = BoundedLogBuffer::default();
        buf.push_line(parsed);
        buf.push(None, "\x1b[32mok\x1b[0m");
        assert_eq!(
            buf.export_text(true, true),
            "2026-12-25T10:00:00.123456789Z started\nok"
        );
        assert_eq!(buf.export_text(false, false), "started\n\x1b[32mok\x1b[0m");
    }

    #[test]
    fn metric_series_ring_capacity_eviction_and_non_finite_filtering() {
        let mut zero = MetricSeriesRing::new(0);
        zero.push(1, 10.0);
        assert!(zero.is_empty());
        assert_eq!(zero.latest(), None);
        assert_eq!(zero.min_value(), None);
        assert_eq!(zero.max_value(), None);
        assert_eq!(zero.min_max(), None);

        let mut ring = MetricSeriesRing::new(4);
        ring.push(1, f32::NAN);
        ring.push(2, f32::INFINITY);
        ring.push(3, f32::NEG_INFINITY);
        assert_eq!(ring.len(), 3);
        assert_eq!(ring.min_value(), None);
        assert_eq!(ring.max_value(), None);
        assert_eq!(ring.min_max(), None);

        ring.push(4, 2.5);
        assert_eq!(ring.min_max(), Some((2.5, 2.5)));

        // Pushing 5th point evicts oldest (ts=1, NaN).
        ring.push(5, -1.5);
        assert_eq!(ring.len(), 4);
        assert_eq!(ring.iter().next().unwrap().0, 2);
        assert_eq!(ring.latest(), Some((5, -1.5)));
        assert_eq!(ring.min_value(), Some(-1.5));
        assert_eq!(ring.max_value(), Some(2.5));

        ring.clear();
        assert!(ring.is_empty());
        assert_eq!(MetricSeriesRing::default().capacity(), DEFAULT_METRIC_RING_CAPACITY);
    }

    #[test]
    fn greek_final_sigma_search_folds_symmetrically() {
        for (line_text, query) in [
            ("ΕΛΛΑΣ", "ΕΛΛΑΣ"),
            ("ΕΛΛΑΣ", "ελλας"),
            ("ελλας", "ΕΛΛΑΣ"),
            ("χαος", "ΧΑΟΣ"),
            ("ΧΑΟΣ", "χαος"),
            ("οδυσσευς", "ΟΔΥΣΣΕΥΣ"),
            ("ΟΔΥΣΣΕΥΣ", "οδυσσευς"),
            ("ΣΟΣ", "ΣΟΣ"),
            ("ΣΟΣ", "σος"),
        ] {
            let mut buf = BoundedLogBuffer::new(10, 1024);
            buf.push(None, line_text);
            assert_eq!(
                buf.set_search_query(query),
                1,
                "expected 1 match for query {query:?} in {line_text:?}"
            );
            let m = buf.active_match().expect("active match");
            assert_eq!(m.byte_start, 0);
            assert_eq!(m.byte_end, line_text.len());
            assert_eq!(&buf.get(0).unwrap().text[m.byte_start..m.byte_end], line_text);
            assert_buffer_invariants(&buf);
        }
    }

    #[test]
    fn rfc3339_timestamp_parser_enforces_calendar_and_clock_bounds() {
        for bogus in [
            "9999-99-99T99:99:99Z hello",
            "2026-00-00T25:61:99+99:99 hello",
            "2026-13-01T10:00:00Z bad-month",
            "2026-12-00T10:00:00Z bad-day-low",
            "2026-12-32T10:00:00Z bad-day-high",
            "2026-12-25T24:00:00Z bad-hour",
            "2026-12-25T10:60:00Z bad-minute",
            "2026-12-25T10:00:61Z bad-second",
            "2026-12-25T10:00:00+24:00 bad-tz-hour",
            "2026-12-25T10:00:00-05:60 bad-tz-min",
        ] {
            let parsed = LogLine::parse_k8s_timestamped(bogus);
            assert_eq!(parsed.timestamp, None, "expected None timestamp for {bogus:?}");
            assert_eq!(parsed.text, bogus);
        }

        // Valid RFC 3339 timestamps including leap second and negative offset parse cleanly.
        let valid = LogLine::parse_k8s_timestamped("2026-12-25T23:59:60.5-05:30 leap-sec");
        assert_eq!(
            valid.timestamp.as_deref(),
            Some("2026-12-25T23:59:60.5-05:30")
        );
        assert_eq!(valid.text, "leap-sec");
    }
}
