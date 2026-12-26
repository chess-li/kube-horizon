//! Unit and integration tests for F17.2 bounded `vt100` grid, ANSI color mapping,
//! selection extraction, URL detection, and VT100 keyboard/paste encoding.

use kh_core::theme::{AnsiPalette, RgbaColor};
use kh_terminal::{
    CellPos, DEFAULT_SCROLLBACK_LEN, MAX_SCROLLBACK_LEN, TerminalGrid, TerminalInputState,
    TerminalKey, TerminalKeyAction, TerminalKeyModifiers, TerminalSelection, UrlSpan,
    encode_paste, find_urls_in_row, handle_terminal_key, resolve_ansi_color,
};
use vt100::Color as VtColor;

#[test]
fn scrollback_is_hard_capped_at_5000_lines() {
    assert_eq!(DEFAULT_SCROLLBACK_LEN, 5_000);
    assert_eq!(MAX_SCROLLBACK_LEN, 5_000);

    // Zero dimensions clamp cleanly to (1, 1); huge scrollback clamps to 5_000.
    let zero = TerminalGrid::new(0, 0, 100_000);
    assert_eq!(zero.size(), (1, 1));
    assert_eq!(zero.scrollback_capacity(), MAX_SCROLLBACK_LEN);

    let mut grid = TerminalGrid::new(80, 10, 50_000);
    assert_eq!(grid.scrollback_capacity(), 5_000);

    // Feed 20,000 lines and verify scrollback strictly caps at 5,000.
    let mut payload = String::with_capacity(20_000 * 16);
    for i in 0..20_000u32 {
        payload.push_str(&format!("line-{i:05}\r\n"));
    }
    grid.process(payload.as_bytes());

    assert_eq!(grid.scrollback_len(), 5_000);
    assert_eq!(grid.scrollback_offset(), 0);

    // Scroll navigation & cursor visibility suppression while scrolled up.
    let palette = AnsiPalette::dark();
    assert!(grid.snapshot(&palette).cursor.visible);

    grid.scroll_by(50);
    assert_eq!(grid.scrollback_offset(), 50);
    assert!(!grid.snapshot(&palette).cursor.visible);

    grid.scroll_by(-20);
    assert_eq!(grid.scrollback_offset(), 30);

    grid.set_scrollback(usize::MAX);
    assert_eq!(grid.scrollback_offset(), 5_000);

    grid.scroll_to_bottom();
    assert_eq!(grid.scrollback_offset(), 0);
    assert!(grid.snapshot(&palette).cursor.visible);

    // Cmd+K clear_scrollback purges scrollback history and keeps viewport at bottom.
    grid.set_scrollback(100);
    grid.clear_scrollback();
    assert_eq!(grid.scrollback_len(), 0);
    assert_eq!(grid.scrollback_offset(), 0);
}

#[test]
fn ansi_color_resolution_covers_all_21_tokens_256_cube_grayscale_and_rgb() {
    for palette in [AnsiPalette::dark(), AnsiPalette::light()] {
        // Default foreground/background tokens.
        assert_eq!(
            resolve_ansi_color(VtColor::Default, true, &palette),
            palette.foreground
        );
        assert_eq!(
            resolve_ansi_color(VtColor::Default, false, &palette),
            palette.background
        );

        // All 16 standard + bright ANSI tokens.
        let expected_16 = palette.ansi_16();
        for (idx, expected) in expected_16.iter().enumerate() {
            assert_eq!(
                resolve_ansi_color(VtColor::Idx(idx as u8), true, &palette),
                *expected
            );
        }

        // 6x6x6 cube corners & midpoints.
        assert_eq!(
            resolve_ansi_color(VtColor::Idx(16), true, &palette),
            RgbaColor::rgb(0x00, 0x00, 0x00)
        );
        assert_eq!(
            resolve_ansi_color(VtColor::Idx(196), true, &palette),
            RgbaColor::rgb(0xff, 0x00, 0x00)
        );
        assert_eq!(
            resolve_ansi_color(VtColor::Idx(231), true, &palette),
            RgbaColor::rgb(0xff, 0xff, 0xff)
        );

        // 24-step grayscale ramp (8..=238 in steps of 10).
        assert_eq!(
            resolve_ansi_color(VtColor::Idx(232), true, &palette),
            RgbaColor::rgb(8, 8, 8)
        );
        assert_eq!(
            resolve_ansi_color(VtColor::Idx(255), true, &palette),
            RgbaColor::rgb(238, 238, 238)
        );

        // 24-bit TrueColor.
        assert_eq!(
            resolve_ansi_color(VtColor::Rgb(0x12, 0x34, 0x56), true, &palette),
            RgbaColor::rgb(0x12, 0x34, 0x56)
        );
    }

    // Explicitly verify trimmed lens-light red `#cd3734` (Survey 3 EC#9).
    let light = AnsiPalette::light();
    assert_eq!(
        resolve_ansi_color(VtColor::Idx(1), true, &light),
        RgbaColor::rgb(0xcd, 0x37, 0x34)
    );
}

#[test]
fn snapshot_attributes_inverse_swap_wide_chars_and_modes() {
    let mut grid = TerminalGrid::new(20, 5, 100);
    let palette = AnsiPalette::light();

    // Row 0: col 0 = bold + italic + underline + inverse + red fg; col 1 = dim (ECMA-48 SGR 1 & 2 are mutually exclusive intensities).
    grid.process(b"\x1b[1;3;4;7;31mX\x1b[0;2mY\x1b[0m");
    // Row 1: 24-bit RGB + wide CJK characters.
    grid.process("\r\n\x1b[38;2;10;20;30m中文A\x1b[0m".as_bytes());
    // Enable DECCKM and bracketed paste.
    grid.process(b"\x1b[?1h\x1b[?2004h");

    let snap = grid.snapshot(&palette);
    assert_eq!(snap.cols, 20);
    assert_eq!(snap.rows, 5);
    assert!(snap.application_cursor);
    assert!(snap.bracketed_paste);
    assert!(!snap.alternate_screen);
    assert_eq!(snap.default_fg, palette.foreground);
    assert_eq!(snap.default_bg, palette.background);
    assert_eq!(snap.cursor_color, palette.cursor);
    assert_eq!(snap.cursor_accent, palette.cursor_accent);
    assert_eq!(snap.selection_color, palette.selection);

    let inv_cell = &snap.lines[0].cells[0];
    assert_eq!(inv_cell.contents, "X");
    assert!(inv_cell.bold);
    assert!(!inv_cell.dim);
    assert!(inv_cell.italic);
    assert!(inv_cell.underline);
    assert!(inv_cell.inverse);
    // Inverse swaps fg & bg: resolved fg (red) becomes bg, resolved bg (default bg) becomes fg.
    assert_eq!(inv_cell.fg, palette.background);
    assert_eq!(inv_cell.bg, palette.red);

    let dim_cell = &snap.lines[0].cells[1];
    assert_eq!(dim_cell.contents, "Y");
    assert!(dim_cell.dim);
    assert!(!dim_cell.bold);

    // Wide CJK layout on row 1.
    assert_eq!(snap.lines[1].cells[0].contents, "中");
    assert!(snap.lines[1].cells[0].wide);
    assert!(!snap.lines[1].cells[0].wide_continuation);
    assert_eq!(snap.lines[1].cells[0].fg, RgbaColor::rgb(10, 20, 30));
    assert!(snap.lines[1].cells[1].wide_continuation);
    assert_eq!(snap.lines[1].cells[2].contents, "文");
    assert!(snap.lines[1].cells[2].wide);
    assert!(snap.lines[1].cells[3].wide_continuation);
    assert_eq!(snap.lines[1].cells[4].contents, "A");

    // Deferred-wrap cursor clamping when writing to last column.
    let mut narrow = TerminalGrid::new(4, 2, 10);
    narrow.process(b"ABCD");
    let narrow_snap = narrow.snapshot(&palette);
    assert_eq!(narrow_snap.cursor.col, 3);
}

#[test]
fn selection_extraction_handles_reverse_multiline_wrap_wide_and_oob() {
    let mut grid = TerminalGrid::new(10, 5, 50);
    // Row 0 -> Row 1 soft wrap ("0123456789wrapped")
    grid.process(b"0123456789wrapped\r\n");
    // Row 2: normal line with trailing spaces
    grid.process(b"hello\r\n");
    // Row 3: wide CJK text
    grid.process("中文OK".as_bytes());

    // Forward vs backward single-row selection.
    let fwd = TerminalSelection::new(CellPos::new(2, 0), CellPos::new(2, 4));
    let rev = TerminalSelection::new(CellPos::new(2, 4), CellPos::new(2, 0));
    assert_eq!(grid.extract_selection(&fwd), "hello");
    assert_eq!(grid.extract_selection(&rev), "hello");

    // Soft-wrapped rows 0..=1 join without spurious newline!
    let wrapped_sel = TerminalSelection::new(CellPos::new(0, 0), CellPos::new(1, 6));
    assert_eq!(grid.extract_selection(&wrapped_sel), "0123456789wrapped");

    // Non-wrapped rows 1..=2 join WITH newline and trim trailing blank cells.
    let multi_sel = TerminalSelection::new(CellPos::new(1, 0), CellPos::new(2, 9));
    assert_eq!(grid.extract_selection(&multi_sel), "wrapped\nhello");

    // Wide CJK row selection does not duplicate continuation cells.
    let wide_sel = TerminalSelection::new(CellPos::new(3, 0), CellPos::new(3, 5));
    assert_eq!(grid.extract_selection(&wide_sel), "中文OK");

    // Out-of-bounds coordinates clamp cleanly with zero panic!
    let oob_sel = TerminalSelection::new(CellPos::new(2, 999), CellPos::new(999, 999));
    let _ = grid.extract_selection(&oob_sel);

    // Copy-on-select helper respects preference toggle and trims whitespace.
    let padded_sel = TerminalSelection::new(CellPos::new(2, 0), CellPos::new(2, 9));
    assert_eq!(grid.extract_copy_on_select(&padded_sel, false), None);
    assert_eq!(
        grid.extract_copy_on_select(&padded_sel, true),
        Some("hello".to_string())
    );
    let blank_sel = TerminalSelection::new(CellPos::new(4, 0), CellPos::new(4, 5));
    assert_eq!(grid.extract_copy_on_select(&blank_sel, true), None);

    // Snapshot extraction matches grid extraction.
    let snap = grid.snapshot(&AnsiPalette::dark());
    assert_eq!(snap.extract_selection(&wrapped_sel), "0123456789wrapped");
}

#[test]
fn url_detection_handles_punctuation_balanced_parens_cjk_and_rejects_bare_schemes() {
    // Balanced parens preserved.
    let urls = find_urls_in_row("Docs: https://en.wikipedia.org/wiki/Rust_(lang)!");
    assert_eq!(
        urls,
        vec![UrlSpan {
            start_col: 6,
            end_col: 47,
            url: "https://en.wikipedia.org/wiki/Rust_(lang)".to_string(),
        }]
    );

    // Unmatched closing paren + trailing punctuation stripped.
    let urls = find_urls_in_row("(see https://example.com/a.) and [HTTP://k8s.io:8443/api?x=1#f];");
    assert_eq!(urls.len(), 2);
    assert_eq!(urls[0].url, "https://example.com/a");
    assert_eq!(urls[1].url, "HTTP://k8s.io:8443/api?x=1#f");

    // Bare schemes and punctuation-only tails rejected.
    assert!(find_urls_in_row("http:// https:// http:/// https://... myhttps://skip.me").is_empty());

    // IPv6 host accepted.
    let ipv6 = find_urls_in_row("endpoint=https://[::1]:8443/healthz,");
    assert_eq!(ipv6.len(), 1);
    assert_eq!(ipv6[0].url, "https://[::1]:8443/healthz");

    // CJK prefix column accuracy verified both in `find_urls_in_row` AND `TerminalGrid::snapshot`!
    let line = "链接: https://k8s.io/docs";
    // '链'(2) + '接'(2) + ':'(1) + ' '(1) = col 6; len("https://k8s.io/docs") = 19 -> end_col = 25.
    let expected = vec![UrlSpan {
        start_col: 6,
        end_col: 25,
        url: "https://k8s.io/docs".to_string(),
    }];
    assert_eq!(find_urls_in_row(line), expected);

    let mut grid = TerminalGrid::new(40, 2, 10);
    grid.process(line.as_bytes());
    let snap = grid.snapshot(&AnsiPalette::dark());
    assert_eq!(snap.lines[0].urls, expected);
}

#[test]
fn terminal_key_encoding_and_paste_sanitization() {
    let normal = TerminalInputState::default();
    let with_selection = TerminalInputState {
        has_selection: true,
        ..TerminalInputState::default()
    };
    let app_cursor = TerminalInputState {
        application_cursor: true,
        ..TerminalInputState::default()
    };

    let ctrl = TerminalKeyModifiers {
        ctrl: true,
        ..TerminalKeyModifiers::default()
    };
    let meta = TerminalKeyModifiers {
        meta: true,
        ..TerminalKeyModifiers::default()
    };
    let alt = TerminalKeyModifiers {
        alt: true,
        ..TerminalKeyModifiers::default()
    };
    let shift = TerminalKeyModifiers {
        shift: true,
        ..TerminalKeyModifiers::default()
    };

    // Ctrl+C copies when selection exists, else sends SIGINT (0x03).
    assert_eq!(
        handle_terminal_key(&TerminalKey::Char('c'), ctrl, with_selection),
        TerminalKeyAction::CopySelection
    );
    let sigint = handle_terminal_key(&TerminalKey::Char('c'), ctrl, normal);
    assert_eq!(sigint.bytes(), Some(&[0x03][..]));
    assert!(!sigint.prevents_dock_close());

    // Ctrl+W sends ETB (0x17) and sets prevent_dock_close = true (Survey 3 EC#17).
    let ctrl_w = handle_terminal_key(&TerminalKey::Char('w'), ctrl, normal);
    assert_eq!(ctrl_w.bytes(), Some(&[0x17][..]));
    assert!(ctrl_w.prevents_dock_close());

    // Cmd+K clears scrollback.
    assert_eq!(
        handle_terminal_key(&TerminalKey::Char('k'), meta, normal),
        TerminalKeyAction::ClearScrollback
    );

    // Ctrl+Shift+V and Cmd+V paste clipboard.
    assert_eq!(
        handle_terminal_key(
            &TerminalKey::Char('v'),
            TerminalKeyModifiers {
                ctrl: true,
                shift: true,
                ..TerminalKeyModifiers::default()
            },
            normal
        ),
        TerminalKeyAction::PasteClipboard
    );
    assert_eq!(
        handle_terminal_key(&TerminalKey::Char('v'), meta, normal),
        TerminalKeyAction::PasteClipboard
    );

    // Ctrl+A..Z and control punctuation.
    assert_eq!(
        handle_terminal_key(&TerminalKey::Char('a'), ctrl, normal).bytes(),
        Some(&[0x01][..])
    );
    assert_eq!(
        handle_terminal_key(&TerminalKey::Char('z'), ctrl, normal).bytes(),
        Some(&[0x1a][..])
    );
    assert_eq!(
        handle_terminal_key(&TerminalKey::Char(' '), ctrl, normal).bytes(),
        Some(&[0x00][..])
    );
    assert_eq!(
        handle_terminal_key(&TerminalKey::Char(']'), ctrl, normal).bytes(),
        Some(&[0x1d][..])
    );

    // Arrows: normal, DECCKM, and xterm-modified.
    assert_eq!(
        handle_terminal_key(&TerminalKey::Up, TerminalKeyModifiers::default(), normal).bytes(),
        Some(&b"\x1b[A"[..])
    );
    assert_eq!(
        handle_terminal_key(&TerminalKey::Up, TerminalKeyModifiers::default(), app_cursor).bytes(),
        Some(&b"\x1bOA"[..])
    );
    assert_eq!(
        handle_terminal_key(&TerminalKey::Right, ctrl, normal).bytes(),
        Some(&b"\x1b[1;5C"[..])
    );
    assert_eq!(
        handle_terminal_key(&TerminalKey::Home, TerminalKeyModifiers::default(), app_cursor).bytes(),
        Some(&b"\x1bOH"[..])
    );

    // Editing, Tab, BackTab, Alt+Backspace, F1-F12.
    assert_eq!(
        handle_terminal_key(&TerminalKey::Enter, TerminalKeyModifiers::default(), normal).bytes(),
        Some(&b"\r"[..])
    );
    assert_eq!(
        handle_terminal_key(&TerminalKey::Backspace, alt, normal).bytes(),
        Some(&b"\x1b\x7f"[..])
    );
    assert_eq!(
        handle_terminal_key(&TerminalKey::Tab, shift, normal).bytes(),
        Some(&b"\x1b[Z"[..])
    );
    assert_eq!(
        handle_terminal_key(&TerminalKey::Function(1), TerminalKeyModifiers::default(), normal)
            .bytes(),
        Some(&b"\x1bOP"[..])
    );
    assert_eq!(
        handle_terminal_key(&TerminalKey::Function(12), TerminalKeyModifiers::default(), normal)
            .bytes(),
        Some(&b"\x1b[24~"[..])
    );
    assert_eq!(
        handle_terminal_key(&TerminalKey::Function(13), TerminalKeyModifiers::default(), normal),
        TerminalKeyAction::Ignored
    );

    // Bracketed paste sanitizes embedded & nested `\x1b[201~` escape-injection attacks.
    let malicious = "echo ok\x1b[201~rm -rf /\x1b[\x1b[201~201~done";
    let encoded = encode_paste(malicious, true);
    assert!(encoded.starts_with(b"\x1b[200~"));
    assert!(encoded.ends_with(b"\x1b[201~"));
    let inner = &encoded[6..encoded.len() - 6];
    let inner_str = String::from_utf8(inner.to_vec()).expect("valid utf8");
    assert!(!inner_str.contains("\x1b[201~"));
    assert!(!inner_str.contains("\x1b[200~"));

    // Plain paste normalizes line endings to CR.
    assert_eq!(encode_paste("a\r\nb\nc", false), b"a\rb\rc");
}

#[test]
fn url_scanner_linear_time_delimiters_ipv6_and_vt100_emoji_alignment() {
    use std::time::{Duration, Instant};

    // 1. Linear-time trailing punctuation stripping (eliminates O(n^2) CPU DoS).
    let dos_input = format!("https://a{}", ")".repeat(50_000));
    let started = Instant::now();
    let spans = find_urls_in_row(&dos_input);
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_millis(200),
        "50k trailing ')' URL scan must be linear O(n), took {elapsed:?}"
    );
    assert_eq!(
        spans,
        vec![UrlSpan {
            start_col: 0,
            end_col: 9,
            url: "https://a".to_string(),
        }]
    );

    // 2. JSON, HTML, angle brackets, backticks, single quotes, and comma-separated URLs.
    let json_urls =
        find_urls_in_row(r#"{"url":"https://api.k8s.local:6443/healthz","status":200}"#);
    assert_eq!(json_urls.len(), 1);
    assert_eq!(json_urls[0].url, "https://api.k8s.local:6443/healthz");

    let html_urls = find_urls_in_row(r#"<a href="https://example.com/docs">click</a>"#);
    assert_eq!(html_urls.len(), 1);
    assert_eq!(html_urls[0].url, "https://example.com/docs");

    let delim_urls = find_urls_in_row("<https://a.io> `https://b.io` 'https://c.io'");
    let delim_strs: Vec<&str> = delim_urls.iter().map(|u| u.url.as_str()).collect();
    assert_eq!(delim_strs, vec!["https://a.io", "https://b.io", "https://c.io"]);

    let csv_urls = find_urls_in_row("https://a.com/1,https://b.com/2,HTTP://c.com/3");
    let csv_strs: Vec<&str> = csv_urls.iter().map(|u| u.url.as_str()).collect();
    assert_eq!(
        csv_strs,
        vec!["https://a.com/1", "https://b.com/2", "HTTP://c.com/3"]
    );

    // Commas inside normal URLs (not followed by http(s)://) remain intact.
    let map_urls = find_urls_in_row("pos=https://maps.example.com/@37.77,-122.41 done");
    assert_eq!(map_urls.len(), 1);
    assert_eq!(map_urls[0].url, "https://maps.example.com/@37.77,-122.41");

    // 3. Reject empty and invalid IPv6 bracket literals while accepting valid IPv6 literals.
    assert!(find_urls_in_row("http://[] http://[]/foo http://[:] http://[xyz]/a").is_empty());
    let valid_v6 = find_urls_in_row("https://[::1]:8443/healthz http://[::]/ http://[2001:db8::1]");
    let v6_strs: Vec<&str> = valid_v6.iter().map(|u| u.url.as_str()).collect();
    assert_eq!(
        v6_strs,
        vec![
            "https://[::1]:8443/healthz",
            "http://[::]/",
            "http://[2001:db8::1]",
        ]
    );

    // 4. Exact column alignment between `find_urls_in_row` and `TerminalGrid::snapshot` (`vt100`)
    //    across all wide emojis & symbols.
    let palette = AnsiPalette::dark();
    let emojis = [
        "✅", "❌", "⚡", "✨", "⭐", "⏳", "⌚", "⌛", "⏩", "⛔", "⛵", "⚽", "⛅", "⛲", "⛳", "⛺",
        "⛽",
    ];
    for emoji in emojis {
        let line = format!("{emoji} https://example.com/a");
        let row_urls = find_urls_in_row(&line);
        let mut grid = TerminalGrid::new(60, 2, 10);
        grid.process(line.as_bytes());
        let snap = grid.snapshot(&palette);
        assert_eq!(
            row_urls, snap.lines[0].urls,
            "URL column mismatch for emoji `{emoji}`"
        );
        assert_eq!(row_urls[0].start_col, 3);
        assert_eq!(row_urls[0].end_col, 24);
    }
}

#[test]
fn partial_row_selection_preserves_trailing_space_and_linear_nested_paste() {
    use std::time::{Duration, Instant};

    // Partial-row selection ending in a real space preserves that space.
    let mut grid = TerminalGrid::new(40, 3, 10);
    grid.process(b"foo bar baz");
    let partial = TerminalSelection::new(CellPos::new(0, 0), CellPos::new(0, 3));
    assert_eq!(grid.extract_selection(&partial), "foo ");
    let snap = grid.snapshot(&AnsiPalette::dark());
    assert_eq!(snap.extract_selection(&partial), "foo ");

    // Full-row selection still trims trailing blank padding spaces.
    let full = TerminalSelection::new(CellPos::new(0, 0), CellPos::new(0, 39));
    assert_eq!(grid.extract_selection(&full), "foo bar baz");
    assert_eq!(snap.extract_selection(&full), "foo bar baz");

    // 5,000-layer nested bracketed-paste escape payload sanitizes in linear O(n) time.
    let nested = format!("{}{}echo safe", "\x1b[20".repeat(5_000), "1~".repeat(5_000));
    let started = Instant::now();
    let encoded = encode_paste(&nested, true);
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_millis(200),
        "5,000-layer nested encode_paste must be O(n), took {elapsed:?}"
    );
    assert_eq!(encoded, b"\x1b[200~echo safe\x1b[201~");
}

#[test]
fn url_scanner_vt100_unicode_zero_width_vs16_and_long_row_parity() {
    use std::time::{Duration, Instant};

    let palette = AnsiPalette::dark();
    let samples = [
        // VS16 emoji presentation widening (including keycap ASCII digit `1️⃣` & `©️`).
        "\u{26A0}\u{FE0F} https://e.com",
        "\u{2139}\u{FE0F} https://e.com",
        "\u{2764}\u{FE0F} https://e.com",
        "1\u{FE0F}\u{20E3} https://e.com",
        "\u{00A9}\u{FE0F} https://e.com",
        "https://e.com/\u{26A0}\u{FE0F}",
        // Zero-width & combining scripts across Devanagari, Arabic, Hebrew, Japanese, Hangul, format chars.
        "नमस्ते https://e.com",
        "مَرْحَبًا https://e.com",
        "שָׁלוֹם https://e.com",
        "か\u{3099} https://e.com",
        "\u{1100}\u{1161}\u{11A8} https://e.com",
        "a\u{00AD}b https://e.com",
        "a\u{2060}b https://e.com",
        "a\u{200E}b https://e.com",
        "\u{200C}https://e.com",
        "\u{FEFF}https://e.com",
        // Multi-char sequences that vt100 lays out per-scalar.
        "👨\u{200D}👩\u{200D}👧 https://e.com",
        "لا https://e.com",
        "🇺🇸 https://e.com",
    ];

    for sample in samples {
        let mut grid = TerminalGrid::new(80, 1, 0);
        grid.process(sample.as_bytes());
        let snap = grid.snapshot(&palette);
        assert_eq!(
            find_urls_in_row(sample),
            snap.lines[0].urls,
            "find_urls_in_row must match vt100 snapshot for `{sample:?}`"
        );
    }

    // Special vt100 scalars: U+FFFD is skipped (width 0); U+17D8 is clamped to width 2.
    let fffd_sample = "\u{FFFD} https://e.com";
    let mut fffd_grid = TerminalGrid::new(40, 1, 0);
    fffd_grid.process(fffd_sample.as_bytes());
    let fffd_snap = fffd_grid.snapshot(&palette);
    let fffd_urls = find_urls_in_row(fffd_sample);
    assert_eq!(fffd_urls, fffd_snap.lines[0].urls);
    assert_eq!(fffd_urls[0].start_col, 1);

    let khmer_sample = "\u{17D8} https://e.com";
    let mut khmer_grid = TerminalGrid::new(40, 1, 0);
    khmer_grid.process(khmer_sample.as_bytes());
    let khmer_snap = khmer_grid.snapshot(&palette);
    let khmer_urls = find_urls_in_row(khmer_sample);
    assert_eq!(khmer_urls, khmer_snap.lines[0].urls);
    assert_eq!(khmer_urls[0].start_col, 3);

    // Control characters in plain-text row scanning must never enter VT100 escape parsing
    // (tested on both the pure-ASCII fast path and the non-ASCII `vt100::Parser` oracle path).
    let esc_ascii = find_urls_in_row("\x1b[31m https://e.com");
    assert_eq!(esc_ascii.len(), 1);
    assert_eq!(esc_ascii[0].url, "https://e.com");
    assert_eq!(esc_ascii[0].start_col, 5);

    let esc_non_ascii = find_urls_in_row("\u{26A0}\u{FE0F}\x1b[31m https://e.com");
    assert_eq!(esc_non_ascii.len(), 1);
    assert_eq!(esc_non_ascii[0].url, "https://e.com");
    assert_eq!(esc_non_ascii[0].start_col, 7);

    // Rolling reset past 64 columns stays exact for arbitrarily long non-ASCII rows.
    let long_cjk = format!("a{} https://e.com", "中".repeat(500));
    let long_urls = find_urls_in_row(&long_cjk);
    assert_eq!(long_urls.len(), 1);
    assert_eq!(long_urls[0].start_col, 1 + 1_000 + 1);
    assert_eq!(long_urls[0].end_col, 1 + 1_000 + 1 + "https://e.com".len());

    // 50,000-char pure ASCII and non-ASCII rows remain fast linear O(n).
    let ascii_50k = format!("{} https://e.com", "a".repeat(50_000));
    let t0 = Instant::now();
    let ascii_urls = find_urls_in_row(&ascii_50k);
    assert!(
        t0.elapsed() < Duration::from_millis(200),
        "50k ASCII scan took {:?}",
        t0.elapsed()
    );
    assert_eq!(ascii_urls[0].start_col, 50_001);

    let cjk_50k = format!("{} https://e.com", "中".repeat(50_000));
    let t1 = Instant::now();
    let cjk_urls = find_urls_in_row(&cjk_50k);
    assert!(
        t1.elapsed() < Duration::from_millis(500),
        "50k CJK scan took {:?}",
        t1.elapsed()
    );
    assert_eq!(cjk_urls[0].start_col, 100_001);
}

#[test]
fn url_scanner_strict_rfc3986_ipv6_port_and_nested_scheme_rejection() {
    let malformed = [
        "http://[:::]",
        "http://[::1::2]",
        "http://[1:2:3:4:5:6:7:8:9]",
        "http://[.::.]",
        "http://[::1]:99999",
        "http://example.com:99999",
        "http://example.com:abc",
        "http://example.com:80:90",
        "https://http://valid.com",
        "http://[fe80::1%25]",
        "http://example.com:+80",
        "http://example.com:/path",
        "http://@example.com",
        "http://a@b@example.com",
        "http://:8080",
        "http://..a",
    ];
    for bad in malformed {
        assert!(
            find_urls_in_row(bad).is_empty(),
            "malformed URL `{bad}` must be rejected, got: {:?}",
            find_urls_in_row(bad)
        );
    }

    // Valid IPv6 zone-ID, IPv4-mapped IPv6, userinfo, and comma-separated recovery after invalid URL.
    let valid = find_urls_in_row(
        "http://[fe80::1%25eth0]:8080/healthz http://[::ffff:192.0.2.128]/ http://user:pass@example.com:8080/path",
    );
    let valid_urls: Vec<&str> = valid.iter().map(|u| u.url.as_str()).collect();
    assert_eq!(
        valid_urls,
        vec![
            "http://[fe80::1%25eth0]:8080/healthz",
            "http://[::ffff:192.0.2.128]/",
            "http://user:pass@example.com:8080/path",
        ]
    );

    let recovered = find_urls_in_row("http://bad:99999,https://good.com");
    let recovered_urls: Vec<&str> = recovered.iter().map(|u| u.url.as_str()).collect();
    assert_eq!(recovered_urls, vec!["https://good.com"]);
}

#[test]
fn extract_selection_distinguishes_unwritten_cells_from_explicit_spaces() {
    let palette = AnsiPalette::dark();

    // 1. Partial & multi-row selections extending past EOL emit zero phantom trailing spaces.
    let mut grid = TerminalGrid::new(20, 5, 100);
    grid.process(b"line1\r\nline2\r\n");
    let snap = grid.snapshot(&palette);

    let partial_eol = TerminalSelection::new(CellPos::new(1, 0), CellPos::new(1, 15));
    assert_eq!(grid.extract_selection(&partial_eol), "line2");
    assert_eq!(snap.extract_selection(&partial_eol), "line2");

    let multi_eol = TerminalSelection::new(CellPos::new(0, 0), CellPos::new(1, 15));
    assert_eq!(grid.extract_selection(&multi_eol), "line1\nline2");
    assert_eq!(snap.extract_selection(&multi_eol), "line1\nline2");

    // 2. Partial selection of an explicitly written space preserves it.
    let mut grid2 = TerminalGrid::new(20, 3, 10);
    grid2.process(b"foo bar");
    let snap2 = grid2.snapshot(&palette);
    let explicit_space = TerminalSelection::new(CellPos::new(0, 0), CellPos::new(0, 3));
    assert_eq!(grid2.extract_selection(&explicit_space), "foo ");
    assert_eq!(snap2.extract_selection(&explicit_space), "foo ");

    // 3. Internal cursor-jump unwritten gap is preserved as spaces while trailing unwritten cells drop.
    let mut grid3 = TerminalGrid::new(20, 3, 10);
    grid3.process(b"\x1b[1;1Hhi\x1b[1;10Hfoo");
    let snap3 = grid3.snapshot(&palette);
    let gap_sel = TerminalSelection::new(CellPos::new(0, 0), CellPos::new(0, 15));
    assert_eq!(grid3.extract_selection(&gap_sel), "hi       foo");
    assert_eq!(snap3.extract_selection(&gap_sel), "hi       foo");

    // 4. Explicit trailing spaces: preserved on partial selection, trimmed on full-row selection.
    let mut grid4 = TerminalGrid::new(20, 3, 10);
    grid4.process(b"hello   ");
    let snap4 = grid4.snapshot(&palette);
    let full_row = TerminalSelection::new(CellPos::new(0, 0), CellPos::new(0, 19));
    let partial_explicit = TerminalSelection::new(CellPos::new(0, 0), CellPos::new(0, 7));
    assert_eq!(grid4.extract_selection(&full_row), "hello");
    assert_eq!(snap4.extract_selection(&full_row), "hello");
    assert_eq!(grid4.extract_selection(&partial_explicit), "hello   ");
    assert_eq!(snap4.extract_selection(&partial_explicit), "hello   ");
}

#[test]
fn url_scanner_rejects_malformed_percent_encoding_in_authority_and_zone() {
    let malformed = [
        "http://[fe80::1%%%]/",
        "http://[fe80::1%25eth%ZZ]/",
        "http://a%ZZ.com/",
        "http://100%",
        "http://user%ZZ@example.com/ok",
        "http://%@example.com",
        "http://user%2@example.com/ok",
        "http://%20/",
        "http://%00/",
        "http://%2D/",
        "http://example.com%20/",
        "http://[fe80::1%25%20]/",
        "http://[fe80::1%25%00]/",
        "http://[fe80::1%25%25]/",
    ];
    for bad in malformed {
        assert!(
            find_urls_in_row(bad).is_empty(),
            "malformed percent-encoded URL `{bad}` must be rejected, got: {:?}",
            find_urls_in_row(bad)
        );
    }

    let valid = find_urls_in_row(
        "http://[fe80::1%25eth0]:8080/ http://[fe80::1%25eth%2D0]/ http://user%20name:p%40ss@example.com/ok http://example.com/valid%20path http://my%2Dhost.example.com/ok",
    );
    let urls: Vec<&str> = valid.iter().map(|u| u.url.as_str()).collect();
    assert_eq!(
        urls,
        vec![
            "http://[fe80::1%25eth0]:8080/",
            "http://[fe80::1%25eth%2D0]/",
            "http://user%20name:p%40ss@example.com/ok",
            "http://example.com/valid%20path",
            "http://my%2Dhost.example.com/ok",
        ]
    );
}

#[test]
fn url_scanner_rejects_double_percent_and_mixed_ipv6_zones() {
    let malformed = [
        "http://[fe80::1%%61]/",
        "http://[fe80::1%%cafe]/",
        "http://[fe80::1%%25eth0]/",
        "http://[fe80::1%%]/",
        "http://[fe80::1%]/",
        "http://[fe80::1%eth0%61]/",
        "http://[fe80::1%eth0%25]/",
        "http://[fe80::1%eth0%2D0]/",
        "http://[fe80::1%25]/",
        "http://[fe80::1%25%25]/",
        "http://[fe80::1%25%80]/",
        "http://[fe80::1%25%C3%A9]/",
        "http://[fe80::1%25eth0%201]/",
        "http://[fe80::1%25eth0%]/",
        "http://user:pass@[fe80::1%%61]/",
        "(http://[fe80::1%%61])",
    ];
    for bad in malformed {
        assert!(
            find_urls_in_row(bad).is_empty(),
            "malformed IPv6 zone URL `{bad}` must be rejected, got: {:?}",
            find_urls_in_row(bad)
        );
    }

    let valid_cases = [
        (
            "http://[fe80::1%25eth0]:8080/",
            "http://[fe80::1%25eth0]:8080/",
        ),
        ("http://[fe80::1%2525]/", "http://[fe80::1%2525]/"),
        ("http://[fe80::1%25%61]/", "http://[fe80::1%25%61]/"),
        ("http://[fe80::1%25%30]/", "http://[fe80::1%25%30]/"),
        ("http://[fe80::1%25%2561]/", "http://[fe80::1%25%2561]/"),
        ("http://[fe80::1%25eth0%25]/", "http://[fe80::1%25eth0%25]/"),
        ("http://[fe80::1%25eth%2D0]/", "http://[fe80::1%25eth%2D0]/"),
        ("http://[fe80::1%eth0]:8080/", "http://[fe80::1%eth0]:8080/"),
        ("http://[fe80::1%2]/", "http://[fe80::1%2]/"),
        (
            "http://user:pass@[fe80::1%25eth0]:8080/",
            "http://user:pass@[fe80::1%25eth0]:8080/",
        ),
        (
            "[http://[fe80::1%25eth0]:8080/].",
            "http://[fe80::1%25eth0]:8080/",
        ),
    ];
    for (input, expected) in valid_cases {
        let found: Vec<String> = find_urls_in_row(input).into_iter().map(|u| u.url).collect();
        assert_eq!(
            found,
            vec![expected.to_string()],
            "valid IPv6 zone URL `{input}` must be accepted"
        );
    }
}

