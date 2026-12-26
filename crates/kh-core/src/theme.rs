//! Complete Lens Dark & Light theme palettes, color parsing, workload status semantics,
//! container brick styles, layout geometry, typography, and z-index layering tokens.
//!
//! All 110 UI color tokens and 21 xterm ANSI terminal color tokens are extracted verbatim from
//! upstream OpenLens (`lensapp/lens` commit `f1a960fd785b62a118acd8b1525d879f39917e21`,
//! `packages/core/src/renderer/themes/lens-dark.injectable.ts` and `lens-light.injectable.ts`).

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

/// Concrete resolved built-in Lens theme identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum LensThemeId {
    /// Original Lens dark theme (`"lens-dark"`, display name `"Dark"`).
    #[default]
    #[serde(rename = "lens-dark", alias = "dark", alias = "Dark")]
    Dark,
    /// Original Lens light theme (`"lens-light"`, display name `"Light"`).
    #[serde(rename = "lens-light", alias = "light", alias = "Light")]
    Light,
}

impl LensThemeId {
    /// Default Lens theme identifier matching upstream `defaultThemeId`.
    pub const DEFAULT_ID: &'static str = "lens-dark";

    /// Returns the canonical serialized theme ID (`"lens-dark"` or `"lens-light"`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Dark => "lens-dark",
            Self::Light => "lens-light",
        }
    }

    /// Returns the upstream display name (`"Dark"` or `"Light"`).
    pub const fn display_name(self) -> &'static str {
        match self {
            Self::Dark => "Dark",
            Self::Light => "Light",
        }
    }

    /// Returns `true` for the dark theme.
    pub const fn is_dark(self) -> bool {
        matches!(self, Self::Dark)
    }

    /// Parses a stored theme ID (case-insensitive, accepts `"lens-dark"`, `"Dark"`,
    /// `"lens-light"`, `"Light"`), falling back to [`LensThemeId::Dark`] for unknown values
    /// (matching upstream `?? defaultLensTheme`).
    pub fn from_id_or_default(id: &str) -> Self {
        match id.trim().to_ascii_lowercase().as_str() {
            "lens-light" | "light" => Self::Light,
            _ => Self::Dark,
        }
    }
}

impl fmt::Display for LensThemeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// User preference for the application color theme (stored in `lens-user-store.json`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum ThemePreference {
    /// Follow the operating system's dark/light appearance (`"system"`).
    #[serde(rename = "system", alias = "System")]
    System,
    /// Always use Lens Dark (`"lens-dark"`).
    #[default]
    #[serde(rename = "lens-dark", alias = "dark", alias = "Dark")]
    Dark,
    /// Always use Lens Light (`"lens-light"`).
    #[serde(rename = "lens-light", alias = "light", alias = "Light")]
    Light,
}

impl ThemePreference {
    /// Resolves this user preference into a concrete [`LensThemeId`] given `os_is_dark`.
    pub const fn resolve(self, os_is_dark: bool) -> LensThemeId {
        match self {
            Self::System => {
                if os_is_dark {
                    LensThemeId::Dark
                } else {
                    LensThemeId::Light
                }
            }
            Self::Dark => LensThemeId::Dark,
            Self::Light => LensThemeId::Light,
        }
    }

    /// Returns the canonical serialized preference string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::System => "system",
            Self::Dark => "lens-dark",
            Self::Light => "lens-light",
        }
    }

    /// Returns the Preferences UI display label.
    pub const fn display_name(self) -> &'static str {
        match self {
            Self::System => "Sync with computer",
            Self::Dark => "Dark",
            Self::Light => "Light",
        }
    }

    /// Parses a stored preference string, falling back to [`ThemePreference::Dark`].
    pub fn from_str_or_default(value: &str) -> Self {
        match value.trim().to_ascii_lowercase().as_str() {
            "system" => Self::System,
            "lens-light" | "light" => Self::Light,
            _ => Self::Dark,
        }
    }
}

impl From<LensThemeId> for ThemePreference {
    fn from(id: LensThemeId) -> Self {
        match id {
            LensThemeId::Dark => Self::Dark,
            LensThemeId::Light => Self::Light,
        }
    }
}

impl fmt::Display for ThemePreference {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// User preference for the integrated terminal color scheme (`UserPreferences.terminal_theme`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum TerminalThemePreference {
    /// Match the active Lens UI theme (serialized as `""` to match upstream OpenLens).
    #[default]
    #[serde(rename = "", alias = "match-lens", alias = "MatchLens")]
    MatchLens,
    /// Force Lens Dark terminal ANSI colors.
    #[serde(rename = "lens-dark", alias = "dark", alias = "Dark")]
    Dark,
    /// Force Lens Light terminal ANSI colors.
    #[serde(rename = "lens-light", alias = "light", alias = "Light")]
    Light,
}

impl TerminalThemePreference {
    /// Resolves this terminal theme preference against the active UI [`LensThemeId`].
    pub const fn resolve(self, active_theme: LensThemeId) -> LensThemeId {
        match self {
            Self::MatchLens => active_theme,
            Self::Dark => LensThemeId::Dark,
            Self::Light => LensThemeId::Light,
        }
    }

    /// Returns the canonical serialized preference string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MatchLens => "",
            Self::Dark => "lens-dark",
            Self::Light => "lens-light",
        }
    }

    /// Returns the Preferences UI display label.
    pub const fn display_name(self) -> &'static str {
        match self {
            Self::MatchLens => "Match Lens Theme",
            Self::Dark => "Dark",
            Self::Light => "Light",
        }
    }

    /// Parses a stored terminal theme preference, falling back to [`Self::MatchLens`].
    pub fn from_str_or_default(value: &str) -> Self {
        match value.trim().to_ascii_lowercase().as_str() {
            "lens-dark" | "dark" => Self::Dark,
            "lens-light" | "light" => Self::Light,
            _ => Self::MatchLens,
        }
    }
}

impl From<LensThemeId> for TerminalThemePreference {
    fn from(id: LensThemeId) -> Self {
        match id {
            LensThemeId::Dark => Self::Dark,
            LensThemeId::Light => Self::Light,
        }
    }
}

impl fmt::Display for TerminalThemePreference {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Errors returned when parsing CSS hex color strings.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ColorParseError {
    /// Input (after trimming whitespace) did not begin with `'#'`.
    #[error("hex color '{0}' must start with '#'")]
    MissingHashPrefix(String),
    /// Hex digit count after `'#'` was not 3, 4, 6, or 8.
    #[error("hex color '{input}' has unsupported hex length {len} (expected 3, 4, 6, or 8 hex digits)")]
    InvalidLength { input: String, len: usize },
    /// Input contained a non-hexadecimal character.
    #[error("hex color '{input}' contains invalid hex digit '{ch}'")]
    InvalidHexDigit { input: String, ch: char },
}

/// 8-bit-per-channel RGBA color value (`r`, `g`, `b`, `a`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub struct RgbaColor {
    pub r: u8,
    pub g: u8,
    pub b: u8,
    pub a: u8,
}

impl RgbaColor {
    /// Fully transparent black (`#00000000`).
    pub const TRANSPARENT: Self = Self::new(0, 0, 0, 0);

    /// Constructs an RGBA color from explicit channel bytes.
    pub const fn new(r: u8, g: u8, b: u8, a: u8) -> Self {
        Self { r, g, b, a }
    }

    /// Constructs an opaque (`a = 0xFF`) RGB color.
    pub const fn rgb(r: u8, g: u8, b: u8) -> Self {
        Self { r, g, b, a: 0xFF }
    }

    /// Returns a copy of this color with its alpha channel replaced by `a`.
    pub const fn with_alpha(self, a: u8) -> Self {
        Self { a, ..self }
    }

    /// Parses `#rgb`, `#rgba`, `#rrggbb`, or `#rrggbbaa` (case-insensitive).
    ///
    /// Automatically trims leading and trailing CSS ASCII whitespace (`' '`, `'\t'`, `'\r'`, `'\n'`,
    /// fixing upstream Lens Light `terminalColors.red = "#cd3734 "`), rejects non-ASCII/control
    /// whitespace, and handles arbitrary UTF-8 input without panicking.
    pub fn from_hex(input: &str) -> Result<Self, ColorParseError> {
        let trimmed = input.trim_matches(|c| matches!(c, ' ' | '\t' | '\r' | '\n'));
        let Some(hex_digits) = trimmed.strip_prefix('#') else {
            return Err(ColorParseError::MissingHashPrefix(input.to_owned()));
        };

        let char_count = hex_digits.chars().count();
        if !matches!(char_count, 3 | 4 | 6 | 8) {
            return Err(ColorParseError::InvalidLength {
                input: input.to_owned(),
                len: char_count,
            });
        }

        let mut nibbles = [0u8; 8];
        for (idx, ch) in hex_digits.chars().enumerate() {
            nibbles[idx] = hex_nibble_char(ch).ok_or_else(|| ColorParseError::InvalidHexDigit {
                input: input.to_owned(),
                ch,
            })?;
        }

        Ok(match char_count {
            3 => Self::rgb(
                (nibbles[0] << 4) | nibbles[0],
                (nibbles[1] << 4) | nibbles[1],
                (nibbles[2] << 4) | nibbles[2],
            ),
            4 => Self::new(
                (nibbles[0] << 4) | nibbles[0],
                (nibbles[1] << 4) | nibbles[1],
                (nibbles[2] << 4) | nibbles[2],
                (nibbles[3] << 4) | nibbles[3],
            ),
            6 => Self::rgb(
                (nibbles[0] << 4) | nibbles[1],
                (nibbles[2] << 4) | nibbles[3],
                (nibbles[4] << 4) | nibbles[5],
            ),
            8 => Self::new(
                (nibbles[0] << 4) | nibbles[1],
                (nibbles[2] << 4) | nibbles[3],
                (nibbles[4] << 4) | nibbles[5],
                (nibbles[6] << 4) | nibbles[7],
            ),
            _ => unreachable!("hex digit length validated above"),
        })
    }

    /// Formats as lowercase `#rrggbb` when opaque (`a == 0xFF`), or `#rrggbbaa` when translucent.
    pub fn to_hex_string(self) -> String {
        if self.a == 0xFF {
            format!("#{:02x}{:02x}{:02x}", self.r, self.g, self.b)
        } else {
            self.to_hex_rgba_string()
        }
    }

    /// Always formats as 8-digit lowercase `#rrggbbaa`.
    pub fn to_hex_rgba_string(self) -> String {
        format!("#{:02x}{:02x}{:02x}{:02x}", self.r, self.g, self.b, self.a)
    }

    /// Packs into `0xRRGGBBAA` (`u32`) for direct use with `gpui::rgba(...)`.
    pub const fn to_u32_rgba(self) -> u32 {
        ((self.r as u32) << 24)
            | ((self.g as u32) << 16)
            | ((self.b as u32) << 8)
            | (self.a as u32)
    }

    /// Packs into `0x00RRGGBB` (`u32`) for direct use with `gpui::rgb(...)`.
    pub const fn to_u32_rgb(self) -> u32 {
        ((self.r as u32) << 16) | ((self.g as u32) << 8) | (self.b as u32)
    }

    /// Returns normalized `[r, g, b, a]` components in `0.0..=1.0`.
    pub fn to_f32_array(self) -> [f32; 4] {
        [
            f32::from(self.r) / 255.0,
            f32::from(self.g) / 255.0,
            f32::from(self.b) / 255.0,
            f32::from(self.a) / 255.0,
        ]
    }
}

impl fmt::Display for RgbaColor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex_string())
    }
}

impl FromStr for RgbaColor {
    type Err = ColorParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::from_hex(s)
    }
}

/// Parses a CSS hex color string (`#rgb`, `#rgba`, `#rrggbb`, or `#rrggbbaa`).
pub fn parse_hex_color(input: &str) -> Result<RgbaColor, ColorParseError> {
    RgbaColor::from_hex(input)
}

const fn hex_nibble_char(ch: char) -> Option<u8> {
    match ch {
        '0'..='9' => Some((ch as u32 - '0' as u32) as u8),
        'a'..='f' => Some((ch as u32 - 'a' as u32 + 10) as u8),
        'A'..='F' => Some((ch as u32 - 'A' as u32 + 10) as u8),
        _ => None,
    }
}

const fn hex_nibble_byte(b: u8) -> u8 {
    match b {
        b'0'..=b'9' => b - b'0',
        b'a'..=b'f' => b - b'a' + 10,
        b'A'..=b'F' => b - b'A' + 10,
        _ => panic!("invalid hex digit in compile-time color literal"),
    }
}

/// Compile-time hex parser used exclusively for static built-in theme palettes.
const fn hex(s: &str) -> RgbaColor {
    let bytes = s.as_bytes();
    let mut start = 0;
    let mut end = bytes.len();
    while start < end && matches!(bytes[start], b' ' | b'\t' | b'\r' | b'\n') {
        start += 1;
    }
    while end > start && matches!(bytes[end - 1], b' ' | b'\t' | b'\r' | b'\n') {
        end -= 1;
    }
    assert!(start < end && bytes[start] == b'#', "hex color literal must start with '#'");
    let digits_start = start + 1;
    let len = end - digits_start;
    match len {
        3 => {
            let r = hex_nibble_byte(bytes[digits_start]);
            let g = hex_nibble_byte(bytes[digits_start + 1]);
            let b = hex_nibble_byte(bytes[digits_start + 2]);
            RgbaColor::rgb((r << 4) | r, (g << 4) | g, (b << 4) | b)
        }
        4 => {
            let r = hex_nibble_byte(bytes[digits_start]);
            let g = hex_nibble_byte(bytes[digits_start + 1]);
            let b = hex_nibble_byte(bytes[digits_start + 2]);
            let a = hex_nibble_byte(bytes[digits_start + 3]);
            RgbaColor::new((r << 4) | r, (g << 4) | g, (b << 4) | b, (a << 4) | a)
        }
        6 => {
            let r = (hex_nibble_byte(bytes[digits_start]) << 4)
                | hex_nibble_byte(bytes[digits_start + 1]);
            let g = (hex_nibble_byte(bytes[digits_start + 2]) << 4)
                | hex_nibble_byte(bytes[digits_start + 3]);
            let b = (hex_nibble_byte(bytes[digits_start + 4]) << 4)
                | hex_nibble_byte(bytes[digits_start + 5]);
            RgbaColor::rgb(r, g, b)
        }
        8 => {
            let r = (hex_nibble_byte(bytes[digits_start]) << 4)
                | hex_nibble_byte(bytes[digits_start + 1]);
            let g = (hex_nibble_byte(bytes[digits_start + 2]) << 4)
                | hex_nibble_byte(bytes[digits_start + 3]);
            let b = (hex_nibble_byte(bytes[digits_start + 4]) << 4)
                | hex_nibble_byte(bytes[digits_start + 5]);
            let a = (hex_nibble_byte(bytes[digits_start + 6]) << 4)
                | hex_nibble_byte(bytes[digits_start + 7]);
            RgbaColor::new(r, g, b, a)
        }
        _ => panic!("hex color literal must have 3, 4, 6, or 8 hex digits"),
    }
}

/// Complete OpenLens UI color token palette (all 110 runtime CSS custom properties).
///
/// Upstream OpenLens (`lensapp/lens@f1a960fd785b62a118acd8b1525d879f39917e21`) declares 109 names
/// in the TypeScript `LensColorName` union (`lens-theme.ts:45-154`), omitting
/// `clusterMenuCellOutline`. However, BOTH `lens-dark.injectable.ts:100` (`#ffffff66`) and
/// `lens-light.injectable.ts:100` (`#22222266`) define `clusterMenuCellOutline`, `applyLensTheme`
/// emits `--clusterMenuCellOutline` at runtime, and `hotbar-icon.module.scss:9` consumes it.
/// Therefore `UiPalette` faithfully provides all **110** runtime UI color tokens.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct UiPalette {
    pub blue: RgbaColor,
    pub magenta: RgbaColor,
    pub golden: RgbaColor,
    pub half_gray: RgbaColor,
    pub primary: RgbaColor,
    pub text_color_primary: RgbaColor,
    pub text_color_secondary: RgbaColor,
    pub text_color_tertiary: RgbaColor,
    pub text_color_accent: RgbaColor,
    pub text_color_dimmed: RgbaColor,
    pub border_color: RgbaColor,
    pub border_faint_color: RgbaColor,
    pub main_background: RgbaColor,
    pub secondary_background: RgbaColor,
    pub content_color: RgbaColor,
    pub layout_background: RgbaColor,
    pub layout_tabs_background: RgbaColor,
    pub layout_tabs_active_color: RgbaColor,
    pub layout_tabs_line_color: RgbaColor,
    pub sidebar_background: RgbaColor,
    pub sidebar_logo_background: RgbaColor,
    pub sidebar_active_color: RgbaColor,
    pub sidebar_submenu_active_color: RgbaColor,
    pub sidebar_item_hover_background: RgbaColor,
    pub badge_background_color: RgbaColor,
    pub button_primary_background: RgbaColor,
    pub button_default_background: RgbaColor,
    pub button_light_background: RgbaColor,
    pub button_accent_background: RgbaColor,
    pub button_disabled_background: RgbaColor,
    pub table_bgc_stripe: RgbaColor,
    pub table_bgc_selected: RgbaColor,
    pub table_header_background: RgbaColor,
    pub table_header_color: RgbaColor,
    pub table_selected_row_color: RgbaColor,
    pub helm_logo_background: RgbaColor,
    pub helm_stable_repo: RgbaColor,
    pub helm_incubator_repo: RgbaColor,
    pub helm_description_hr: RgbaColor,
    pub helm_description_blockquote_color: RgbaColor,
    pub helm_description_blockquote_border: RgbaColor,
    pub helm_description_blockquote_background: RgbaColor,
    pub helm_description_headers: RgbaColor,
    pub helm_description_h6: RgbaColor,
    pub helm_description_td_border: RgbaColor,
    pub helm_description_tr_background: RgbaColor,
    pub helm_description_code_background: RgbaColor,
    pub helm_description_pre_background: RgbaColor,
    pub helm_description_pre_color: RgbaColor,
    pub color_success: RgbaColor,
    pub color_ok: RgbaColor,
    pub color_info: RgbaColor,
    pub color_error: RgbaColor,
    pub color_soft_error: RgbaColor,
    pub color_warning: RgbaColor,
    pub color_vague: RgbaColor,
    pub color_terminated: RgbaColor,
    pub dock_head_background: RgbaColor,
    pub dock_info_background: RgbaColor,
    pub dock_info_border_color: RgbaColor,
    pub dock_editor_background: RgbaColor,
    pub dock_editor_tag: RgbaColor,
    pub dock_editor_keyword: RgbaColor,
    pub dock_editor_comment: RgbaColor,
    pub dock_editor_active_line_background: RgbaColor,
    pub dock_badge_background: RgbaColor,
    pub dock_tab_border_color: RgbaColor,
    pub dock_tab_active_background: RgbaColor,
    pub logs_background: RgbaColor,
    pub logs_foreground: RgbaColor,
    pub log_row_hover_background: RgbaColor,
    pub dialog_text_color: RgbaColor,
    pub dialog_background: RgbaColor,
    pub dialog_header_background: RgbaColor,
    pub dialog_footer_background: RgbaColor,
    pub drawer_toggler_background: RgbaColor,
    pub drawer_title_text: RgbaColor,
    pub drawer_subtitle_background: RgbaColor,
    pub drawer_item_name_color: RgbaColor,
    pub drawer_item_value_color: RgbaColor,
    pub cluster_menu_background: RgbaColor,
    pub cluster_menu_border_color: RgbaColor,
    pub cluster_menu_cell_background: RgbaColor,
    /// 110th runtime CSS variable (`--clusterMenuCellOutline`), defined in both upstream theme
    /// files and consumed by `hotbar-icon.module.scss:9`, though omitted from upstream's
    /// 109-member `LensColorName` TypeScript union.
    pub cluster_menu_cell_outline: RgbaColor,
    pub cluster_settings_background: RgbaColor,
    pub add_cluster_icon_color: RgbaColor,
    pub box_shadow: RgbaColor,
    pub icon_active_color: RgbaColor,
    pub icon_active_background: RgbaColor,
    pub filter_area_background: RgbaColor,
    pub chart_live_bar_background: RgbaColor,
    pub chart_stripes_color: RgbaColor,
    pub chart_capacity_color: RgbaColor,
    pub pie_chart_default_color: RgbaColor,
    pub input_option_hover_color: RgbaColor,
    pub input_control_background: RgbaColor,
    pub input_control_border: RgbaColor,
    pub input_control_hover_border: RgbaColor,
    pub line_progress_background: RgbaColor,
    pub radio_active_background: RgbaColor,
    pub menu_active_background: RgbaColor,
    pub menu_selected_option_bgc: RgbaColor,
    pub canvas_background: RgbaColor,
    pub scroll_bar_color: RgbaColor,
    pub settings_background: RgbaColor,
    pub settings_color: RgbaColor,
    pub nav_selected_background: RgbaColor,
    pub nav_hover_color: RgbaColor,
    pub hr_color: RgbaColor,
    pub tooltip_background: RgbaColor,
}

const DARK_UI_PALETTE: UiPalette = UiPalette {
    blue: hex("#3d90ce"),
    magenta: hex("#c93dce"),
    golden: hex("#ffc63d"),
    half_gray: hex("#87909c80"),
    primary: hex("#3d90ce"),
    text_color_primary: hex("#8e9297"),
    text_color_secondary: hex("#a0a0a0"),
    text_color_tertiary: hex("#909ba6"),
    text_color_accent: hex("#ffffff"),
    text_color_dimmed: hex("#8e92978c"),
    border_color: hex("#4c5053"),
    border_faint_color: hex("#373a3e"),
    main_background: hex("#1e2124"),
    secondary_background: hex("#1e2125"),
    content_color: hex("#262b2f"),
    layout_background: hex("#2e3136"),
    layout_tabs_background: hex("#252729"),
    layout_tabs_active_color: hex("#ffffff"),
    layout_tabs_line_color: hex("#87909c80"),
    sidebar_background: hex("#36393e"),
    sidebar_logo_background: hex("#414448"),
    sidebar_active_color: hex("#ffffff"),
    sidebar_submenu_active_color: hex("#ffffff"),
    sidebar_item_hover_background: hex("#3a3e44"),
    badge_background_color: hex("#ffba44"),
    button_primary_background: hex("#3d90ce"),
    button_default_background: hex("#414448"),
    button_light_background: hex("#f1f1f1"),
    button_accent_background: hex("#e85555"),
    button_disabled_background: hex("#808080"),
    table_bgc_stripe: hex("#2a2d33"),
    table_bgc_selected: hex("#383c42"),
    table_header_background: hex("#262b2f"),
    table_header_color: hex("#ffffff"),
    table_selected_row_color: hex("#ffffff"),
    helm_logo_background: hex("#ffffff"),
    helm_stable_repo: hex("#3d90ce"),
    helm_incubator_repo: hex("#ff7043"),
    helm_description_hr: hex("#41474a"),
    helm_description_blockquote_color: hex("#bbb"),
    helm_description_blockquote_border: hex("#8a8f93"),
    helm_description_blockquote_background: hex("#3b4348"),
    helm_description_headers: hex("#3e4147"),
    helm_description_h6: hex("#6a737d"),
    helm_description_td_border: hex("#47494a"),
    helm_description_tr_background: hex("#1c2125"),
    helm_description_code_background: hex("#ffffff1a"),
    helm_description_pre_background: hex("#1b1f21"),
    helm_description_pre_color: hex("#b4b5b4"),
    color_success: hex("#43a047"),
    color_ok: hex("#4caf50"),
    color_info: hex("#3d90ce"),
    color_error: hex("#ce3933"),
    color_soft_error: hex("#e85555"),
    color_warning: hex("#ff9800"),
    color_vague: hex("#36393e"),
    color_terminated: hex("#4c5053"),
    dock_head_background: hex("#2e3136"),
    dock_info_background: hex("#1e2125"),
    dock_info_border_color: hex("#303136"),
    dock_editor_background: hex("#000000"),
    dock_editor_tag: hex("#8e97a3"),
    dock_editor_keyword: hex("#ffffff"),
    dock_editor_comment: hex("#808080"),
    dock_editor_active_line_background: hex("#3a3d41"),
    dock_badge_background: hex("#36393e"),
    dock_tab_border_color: hex("#43424d"),
    dock_tab_active_background: hex("#3a3e45"),
    logs_background: hex("#000000"),
    logs_foreground: hex("#ffffff"),
    log_row_hover_background: hex("#35373a"),
    dialog_text_color: hex("#87909c"),
    dialog_background: hex("#ffffff"),
    dialog_header_background: hex("#36393e"),
    dialog_footer_background: hex("#f4f4f4"),
    drawer_toggler_background: hex("#2f343a"),
    drawer_title_text: hex("#ffffff"),
    drawer_subtitle_background: hex("#373a3e"),
    drawer_item_name_color: hex("#87909c"),
    drawer_item_value_color: hex("#a0a0a0"),
    cluster_menu_background: hex("#252729"),
    cluster_menu_border_color: hex("#252729"),
    cluster_menu_cell_background: hex("#2e3136"),
    cluster_menu_cell_outline: hex("#ffffff66"),
    cluster_settings_background: hex("#1e2124"),
    add_cluster_icon_color: hex("#252729"),
    box_shadow: hex("#0000003a"),
    icon_active_color: hex("#ffffff"),
    icon_active_background: hex("#ffffff18"),
    filter_area_background: hex("#23272b"),
    chart_live_bar_background: hex("#00000033"),
    chart_stripes_color: hex("#ffffff08"),
    chart_capacity_color: hex("#4c545f"),
    pie_chart_default_color: hex("#30353a"),
    input_option_hover_color: hex("#87909c"),
    input_control_background: hex("#1e2125"),
    input_control_border: hex("#414448"),
    input_control_hover_border: hex("#474a4f"),
    line_progress_background: hex("#414448"),
    radio_active_background: hex("#36393e"),
    menu_active_background: hex("#3d90ce"),
    menu_selected_option_bgc: hex("#36393e"),
    canvas_background: hex("#24292e"),
    scroll_bar_color: hex("#5f6064"),
    settings_background: hex("#262b2e"),
    settings_color: hex("#909ba6"),
    nav_selected_background: hex("#262b2e"),
    nav_hover_color: hex("#dcddde"),
    hr_color: hex("#ffffff0f"),
    tooltip_background: hex("#18191c"),
};

const LIGHT_UI_PALETTE: UiPalette = UiPalette {
    blue: hex("#3d90ce"),
    magenta: hex("#c93dce"),
    golden: hex("#ffc63d"),
    half_gray: hex("#87909c80"),
    primary: hex("#3d90ce"),
    text_color_primary: hex("#555555"),
    text_color_secondary: hex("#51575d"),
    text_color_tertiary: hex("#555555"),
    text_color_accent: hex("#222222"),
    text_color_dimmed: hex("#5557598c"),
    border_color: hex("#c9cfd3"),
    border_faint_color: hex("#dfdfdf"),
    main_background: hex("#f1f1f1"),
    secondary_background: hex("#f2f3f5"),
    content_color: hex("#ffffff"),
    layout_background: hex("#e8e8e8"),
    layout_tabs_background: hex("#f8f8f8"),
    layout_tabs_active_color: hex("#333333"),
    layout_tabs_line_color: hex("#87909c80"),
    sidebar_background: hex("#e8e8e8"),
    sidebar_logo_background: hex("#f1f1f1"),
    sidebar_active_color: hex("#ffffff"),
    sidebar_submenu_active_color: hex("#3d90ce"),
    sidebar_item_hover_background: hex("#f0f2f5"),
    badge_background_color: hex("#ffba44"),
    button_primary_background: hex("#3d90ce"),
    button_default_background: hex("#414448"),
    button_light_background: hex("#f1f1f1"),
    button_accent_background: hex("#e85555"),
    button_disabled_background: hex("#808080"),
    table_bgc_stripe: hex("#f8f8f8"),
    table_bgc_selected: hex("#f4f5f5"),
    table_header_background: hex("#f1f1f1"),
    table_header_color: hex("#555555"),
    table_selected_row_color: hex("#222222"),
    helm_logo_background: hex("#ffffff"),
    helm_stable_repo: hex("#3d90ce"),
    helm_incubator_repo: hex("#ff7043"),
    helm_description_hr: hex("#dddddd"),
    helm_description_blockquote_color: hex("#555555"),
    helm_description_blockquote_border: hex("#8a8f93"),
    helm_description_blockquote_background: hex("#eeeeee"),
    helm_description_headers: hex("#3e4147"),
    helm_description_h6: hex("#6a737d"),
    helm_description_td_border: hex("#c6c6c6"),
    helm_description_tr_background: hex("#1c2125"),
    helm_description_code_background: hex("#ffffff1a"),
    helm_description_pre_background: hex("#eeeeee"),
    helm_description_pre_color: hex("#555555"),
    color_success: hex("#206923"),
    color_ok: hex("#399c3d"),
    color_info: hex("#2d71a4"),
    color_error: hex("#ce3933"),
    color_soft_error: hex("#e85555"),
    color_warning: hex("#ff9800"),
    color_vague: hex("#ededed"),
    color_terminated: hex("#9dabb5"),
    dock_head_background: hex("#e8e8e8"),
    dock_info_background: hex("#f3f3f3"),
    dock_info_border_color: hex("#c9cfd3"),
    dock_editor_background: hex("#24292e"),
    dock_editor_tag: hex("#8e97a3"),
    dock_editor_keyword: hex("#ffffff"),
    dock_editor_comment: hex("#808080"),
    dock_editor_active_line_background: hex("#3a3d41"),
    dock_badge_background: hex("#dedede"),
    dock_tab_border_color: hex("#d5d4de"),
    dock_tab_active_background: hex("#ffffff"),
    logs_background: hex("#24292e"),
    logs_foreground: hex("#ffffff"),
    log_row_hover_background: hex("#35373a"),
    dialog_text_color: hex("#87909c"),
    dialog_background: hex("#ffffff"),
    dialog_header_background: hex("#36393e"),
    dialog_footer_background: hex("#f4f4f4"),
    drawer_toggler_background: hex("#eaeced"),
    drawer_title_text: hex("#ffffff"),
    drawer_subtitle_background: hex("#f1f1f1"),
    drawer_item_name_color: hex("#727272"),
    drawer_item_value_color: hex("#555555"),
    cluster_menu_background: hex("#e2e2e2"),
    cluster_menu_border_color: hex("#c9cfd3"),
    cluster_menu_cell_background: hex("#d2d2d2"),
    cluster_menu_cell_outline: hex("#22222266"),
    cluster_settings_background: hex("#ffffff"),
    add_cluster_icon_color: hex("#8d8d8d"),
    box_shadow: hex("#0000003a"),
    icon_active_color: hex("#ffffff"),
    icon_active_background: hex("#a6a6a694"),
    filter_area_background: hex("#f7f7f7"),
    chart_live_bar_background: hex("#00000033"),
    chart_stripes_color: hex("#00000009"),
    chart_capacity_color: hex("#cccccc"),
    pie_chart_default_color: hex("#efefef"),
    input_option_hover_color: hex("#ffffff"),
    input_control_background: hex("#f6f6f7"),
    input_control_border: hex("#cccdcf"),
    input_control_hover_border: hex("#b9bbbe"),
    line_progress_background: hex("#e8e8e8"),
    radio_active_background: hex("#f1f1f1"),
    menu_active_background: hex("#3d90ce"),
    menu_selected_option_bgc: hex("#e8e8e8"),
    canvas_background: hex("#24292e"),
    scroll_bar_color: hex("#bbbbbb"),
    settings_background: hex("#ffffff"),
    settings_color: hex("#555555"),
    nav_selected_background: hex("#ffffff"),
    nav_hover_color: hex("#2e3135"),
    hr_color: hex("#06060714"),
    tooltip_background: hex("#ffffff"),
};

impl UiPalette {
    /// Total number of runtime UI color tokens defined in both upstream Lens themes.
    pub const TOKEN_COUNT: usize = 110;

    /// Member count of upstream's `LensColorName` TypeScript union (which omits
    /// `clusterMenuCellOutline`, even though both runtime themes define and use it).
    pub const LENS_COLOR_NAME_UNION_COUNT: usize = 109;

    /// Returns the compile-time verified Lens Dark UI color palette (110 tokens).
    pub const fn dark() -> Self {
        DARK_UI_PALETTE
    }

    /// Returns the compile-time verified Lens Light UI color palette (110 tokens).
    pub const fn light() -> Self {
        LIGHT_UI_PALETTE
    }

    /// Looks up a color token by its exact upstream camelCase CSS token name,
    /// optionally prefixed with `"--"` (e.g., `"textColorPrimary"` or `"--textColorPrimary"`).
    pub fn get_token(&self, css_name: &str) -> Option<RgbaColor> {
        let key = css_name.strip_prefix("--").unwrap_or(css_name);
        match key {
            "blue" => Some(self.blue),
            "magenta" => Some(self.magenta),
            "golden" => Some(self.golden),
            "halfGray" => Some(self.half_gray),
            "primary" => Some(self.primary),
            "textColorPrimary" => Some(self.text_color_primary),
            "textColorSecondary" => Some(self.text_color_secondary),
            "textColorTertiary" => Some(self.text_color_tertiary),
            "textColorAccent" => Some(self.text_color_accent),
            "textColorDimmed" => Some(self.text_color_dimmed),
            "borderColor" => Some(self.border_color),
            "borderFaintColor" => Some(self.border_faint_color),
            "mainBackground" => Some(self.main_background),
            "secondaryBackground" => Some(self.secondary_background),
            "contentColor" => Some(self.content_color),
            "layoutBackground" => Some(self.layout_background),
            "layoutTabsBackground" => Some(self.layout_tabs_background),
            "layoutTabsActiveColor" => Some(self.layout_tabs_active_color),
            "layoutTabsLineColor" => Some(self.layout_tabs_line_color),
            "sidebarBackground" => Some(self.sidebar_background),
            "sidebarLogoBackground" => Some(self.sidebar_logo_background),
            "sidebarActiveColor" => Some(self.sidebar_active_color),
            "sidebarSubmenuActiveColor" => Some(self.sidebar_submenu_active_color),
            "sidebarItemHoverBackground" => Some(self.sidebar_item_hover_background),
            "badgeBackgroundColor" => Some(self.badge_background_color),
            "buttonPrimaryBackground" => Some(self.button_primary_background),
            "buttonDefaultBackground" => Some(self.button_default_background),
            "buttonLightBackground" => Some(self.button_light_background),
            "buttonAccentBackground" => Some(self.button_accent_background),
            "buttonDisabledBackground" => Some(self.button_disabled_background),
            "tableBgcStripe" => Some(self.table_bgc_stripe),
            "tableBgcSelected" => Some(self.table_bgc_selected),
            "tableHeaderBackground" => Some(self.table_header_background),
            "tableHeaderColor" => Some(self.table_header_color),
            "tableSelectedRowColor" => Some(self.table_selected_row_color),
            "helmLogoBackground" => Some(self.helm_logo_background),
            "helmStableRepo" => Some(self.helm_stable_repo),
            "helmIncubatorRepo" => Some(self.helm_incubator_repo),
            "helmDescriptionHr" => Some(self.helm_description_hr),
            "helmDescriptionBlockquoteColor" => Some(self.helm_description_blockquote_color),
            "helmDescriptionBlockquoteBorder" => Some(self.helm_description_blockquote_border),
            "helmDescriptionBlockquoteBackground" => {
                Some(self.helm_description_blockquote_background)
            }
            "helmDescriptionHeaders" => Some(self.helm_description_headers),
            "helmDescriptionH6" => Some(self.helm_description_h6),
            "helmDescriptionTdBorder" => Some(self.helm_description_td_border),
            "helmDescriptionTrBackground" => Some(self.helm_description_tr_background),
            "helmDescriptionCodeBackground" => Some(self.helm_description_code_background),
            "helmDescriptionPreBackground" => Some(self.helm_description_pre_background),
            "helmDescriptionPreColor" => Some(self.helm_description_pre_color),
            "colorSuccess" => Some(self.color_success),
            "colorOk" => Some(self.color_ok),
            "colorInfo" => Some(self.color_info),
            "colorError" => Some(self.color_error),
            "colorSoftError" => Some(self.color_soft_error),
            "colorWarning" => Some(self.color_warning),
            "colorVague" => Some(self.color_vague),
            "colorTerminated" => Some(self.color_terminated),
            "dockHeadBackground" => Some(self.dock_head_background),
            "dockInfoBackground" => Some(self.dock_info_background),
            "dockInfoBorderColor" => Some(self.dock_info_border_color),
            "dockEditorBackground" => Some(self.dock_editor_background),
            "dockEditorTag" => Some(self.dock_editor_tag),
            "dockEditorKeyword" => Some(self.dock_editor_keyword),
            "dockEditorComment" => Some(self.dock_editor_comment),
            "dockEditorActiveLineBackground" => Some(self.dock_editor_active_line_background),
            "dockBadgeBackground" => Some(self.dock_badge_background),
            "dockTabBorderColor" => Some(self.dock_tab_border_color),
            "dockTabActiveBackground" => Some(self.dock_tab_active_background),
            "logsBackground" => Some(self.logs_background),
            "logsForeground" => Some(self.logs_foreground),
            "logRowHoverBackground" => Some(self.log_row_hover_background),
            "dialogTextColor" => Some(self.dialog_text_color),
            "dialogBackground" => Some(self.dialog_background),
            "dialogHeaderBackground" => Some(self.dialog_header_background),
            "dialogFooterBackground" => Some(self.dialog_footer_background),
            "drawerTogglerBackground" => Some(self.drawer_toggler_background),
            "drawerTitleText" => Some(self.drawer_title_text),
            "drawerSubtitleBackground" => Some(self.drawer_subtitle_background),
            "drawerItemNameColor" => Some(self.drawer_item_name_color),
            "drawerItemValueColor" => Some(self.drawer_item_value_color),
            "clusterMenuBackground" => Some(self.cluster_menu_background),
            "clusterMenuBorderColor" => Some(self.cluster_menu_border_color),
            "clusterMenuCellBackground" => Some(self.cluster_menu_cell_background),
            "clusterMenuCellOutline" => Some(self.cluster_menu_cell_outline),
            "clusterSettingsBackground" => Some(self.cluster_settings_background),
            "addClusterIconColor" => Some(self.add_cluster_icon_color),
            "boxShadow" => Some(self.box_shadow),
            "iconActiveColor" => Some(self.icon_active_color),
            "iconActiveBackground" => Some(self.icon_active_background),
            "filterAreaBackground" => Some(self.filter_area_background),
            "chartLiveBarBackground" => Some(self.chart_live_bar_background),
            "chartStripesColor" => Some(self.chart_stripes_color),
            "chartCapacityColor" => Some(self.chart_capacity_color),
            "pieChartDefaultColor" => Some(self.pie_chart_default_color),
            "inputOptionHoverColor" => Some(self.input_option_hover_color),
            "inputControlBackground" => Some(self.input_control_background),
            "inputControlBorder" => Some(self.input_control_border),
            "inputControlHoverBorder" => Some(self.input_control_hover_border),
            "lineProgressBackground" => Some(self.line_progress_background),
            "radioActiveBackground" => Some(self.radio_active_background),
            "menuActiveBackground" => Some(self.menu_active_background),
            "menuSelectedOptionBgc" => Some(self.menu_selected_option_bgc),
            "canvasBackground" => Some(self.canvas_background),
            "scrollBarColor" => Some(self.scroll_bar_color),
            "settingsBackground" => Some(self.settings_background),
            "settingsColor" => Some(self.settings_color),
            "navSelectedBackground" => Some(self.nav_selected_background),
            "navHoverColor" => Some(self.nav_hover_color),
            "hrColor" => Some(self.hr_color),
            "tooltipBackground" => Some(self.tooltip_background),
            _ => None,
        }
    }

    /// Returns all 110 `(upstream_camel_case_name, color)` pairs in exact `lens-dark.injectable.ts` order.
    pub fn all_tokens(&self) -> [(&'static str, RgbaColor); Self::TOKEN_COUNT] {
        [
            ("blue", self.blue),
            ("magenta", self.magenta),
            ("golden", self.golden),
            ("halfGray", self.half_gray),
            ("primary", self.primary),
            ("textColorPrimary", self.text_color_primary),
            ("textColorSecondary", self.text_color_secondary),
            ("textColorTertiary", self.text_color_tertiary),
            ("textColorAccent", self.text_color_accent),
            ("textColorDimmed", self.text_color_dimmed),
            ("borderColor", self.border_color),
            ("borderFaintColor", self.border_faint_color),
            ("mainBackground", self.main_background),
            ("secondaryBackground", self.secondary_background),
            ("contentColor", self.content_color),
            ("layoutBackground", self.layout_background),
            ("layoutTabsBackground", self.layout_tabs_background),
            ("layoutTabsActiveColor", self.layout_tabs_active_color),
            ("layoutTabsLineColor", self.layout_tabs_line_color),
            ("sidebarBackground", self.sidebar_background),
            ("sidebarLogoBackground", self.sidebar_logo_background),
            ("sidebarActiveColor", self.sidebar_active_color),
            ("sidebarSubmenuActiveColor", self.sidebar_submenu_active_color),
            ("sidebarItemHoverBackground", self.sidebar_item_hover_background),
            ("badgeBackgroundColor", self.badge_background_color),
            ("buttonPrimaryBackground", self.button_primary_background),
            ("buttonDefaultBackground", self.button_default_background),
            ("buttonLightBackground", self.button_light_background),
            ("buttonAccentBackground", self.button_accent_background),
            ("buttonDisabledBackground", self.button_disabled_background),
            ("tableBgcStripe", self.table_bgc_stripe),
            ("tableBgcSelected", self.table_bgc_selected),
            ("tableHeaderBackground", self.table_header_background),
            ("tableHeaderColor", self.table_header_color),
            ("tableSelectedRowColor", self.table_selected_row_color),
            ("helmLogoBackground", self.helm_logo_background),
            ("helmStableRepo", self.helm_stable_repo),
            ("helmIncubatorRepo", self.helm_incubator_repo),
            ("helmDescriptionHr", self.helm_description_hr),
            ("helmDescriptionBlockquoteColor", self.helm_description_blockquote_color),
            ("helmDescriptionBlockquoteBorder", self.helm_description_blockquote_border),
            (
                "helmDescriptionBlockquoteBackground",
                self.helm_description_blockquote_background,
            ),
            ("helmDescriptionHeaders", self.helm_description_headers),
            ("helmDescriptionH6", self.helm_description_h6),
            ("helmDescriptionTdBorder", self.helm_description_td_border),
            ("helmDescriptionTrBackground", self.helm_description_tr_background),
            ("helmDescriptionCodeBackground", self.helm_description_code_background),
            ("helmDescriptionPreBackground", self.helm_description_pre_background),
            ("helmDescriptionPreColor", self.helm_description_pre_color),
            ("colorSuccess", self.color_success),
            ("colorOk", self.color_ok),
            ("colorInfo", self.color_info),
            ("colorError", self.color_error),
            ("colorSoftError", self.color_soft_error),
            ("colorWarning", self.color_warning),
            ("colorVague", self.color_vague),
            ("colorTerminated", self.color_terminated),
            ("dockHeadBackground", self.dock_head_background),
            ("dockInfoBackground", self.dock_info_background),
            ("dockInfoBorderColor", self.dock_info_border_color),
            ("dockEditorBackground", self.dock_editor_background),
            ("dockEditorTag", self.dock_editor_tag),
            ("dockEditorKeyword", self.dock_editor_keyword),
            ("dockEditorComment", self.dock_editor_comment),
            (
                "dockEditorActiveLineBackground",
                self.dock_editor_active_line_background,
            ),
            ("dockBadgeBackground", self.dock_badge_background),
            ("dockTabBorderColor", self.dock_tab_border_color),
            ("dockTabActiveBackground", self.dock_tab_active_background),
            ("logsBackground", self.logs_background),
            ("logsForeground", self.logs_foreground),
            ("logRowHoverBackground", self.log_row_hover_background),
            ("dialogTextColor", self.dialog_text_color),
            ("dialogBackground", self.dialog_background),
            ("dialogHeaderBackground", self.dialog_header_background),
            ("dialogFooterBackground", self.dialog_footer_background),
            ("drawerTogglerBackground", self.drawer_toggler_background),
            ("drawerTitleText", self.drawer_title_text),
            ("drawerSubtitleBackground", self.drawer_subtitle_background),
            ("drawerItemNameColor", self.drawer_item_name_color),
            ("drawerItemValueColor", self.drawer_item_value_color),
            ("clusterMenuBackground", self.cluster_menu_background),
            ("clusterMenuBorderColor", self.cluster_menu_border_color),
            ("clusterMenuCellBackground", self.cluster_menu_cell_background),
            ("clusterMenuCellOutline", self.cluster_menu_cell_outline),
            ("clusterSettingsBackground", self.cluster_settings_background),
            ("addClusterIconColor", self.add_cluster_icon_color),
            ("boxShadow", self.box_shadow),
            ("iconActiveColor", self.icon_active_color),
            ("iconActiveBackground", self.icon_active_background),
            ("filterAreaBackground", self.filter_area_background),
            ("chartLiveBarBackground", self.chart_live_bar_background),
            ("chartStripesColor", self.chart_stripes_color),
            ("chartCapacityColor", self.chart_capacity_color),
            ("pieChartDefaultColor", self.pie_chart_default_color),
            ("inputOptionHoverColor", self.input_option_hover_color),
            ("inputControlBackground", self.input_control_background),
            ("inputControlBorder", self.input_control_border),
            ("inputControlHoverBorder", self.input_control_hover_border),
            ("lineProgressBackground", self.line_progress_background),
            ("radioActiveBackground", self.radio_active_background),
            ("menuActiveBackground", self.menu_active_background),
            ("menuSelectedOptionBgc", self.menu_selected_option_bgc),
            ("canvasBackground", self.canvas_background),
            ("scrollBarColor", self.scroll_bar_color),
            ("settingsBackground", self.settings_background),
            ("settingsColor", self.settings_color),
            ("navSelectedBackground", self.nav_selected_background),
            ("navHoverColor", self.nav_hover_color),
            ("hrColor", self.hr_color),
            ("tooltipBackground", self.tooltip_background),
        ]
    }
}

/// Complete OpenLens xterm ANSI terminal color palette (21 tokens).
///
/// Upstream `lens-light.injectable.ts:135` specifies `red: "#cd3734 "` with a trailing ASCII space;
/// this palette trims it to canonical `#cd3734` (`(205, 55, 52, 255)`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnsiPalette {
    pub background: RgbaColor,
    pub foreground: RgbaColor,
    pub cursor: RgbaColor,
    pub cursor_accent: RgbaColor,
    pub selection: RgbaColor,
    pub black: RgbaColor,
    pub red: RgbaColor,
    pub green: RgbaColor,
    pub yellow: RgbaColor,
    pub blue: RgbaColor,
    pub magenta: RgbaColor,
    pub cyan: RgbaColor,
    pub white: RgbaColor,
    pub bright_black: RgbaColor,
    pub bright_red: RgbaColor,
    pub bright_green: RgbaColor,
    pub bright_yellow: RgbaColor,
    pub bright_blue: RgbaColor,
    pub bright_magenta: RgbaColor,
    pub bright_cyan: RgbaColor,
    pub bright_white: RgbaColor,
}

const DARK_ANSI_PALETTE: AnsiPalette = AnsiPalette {
    background: hex("#000000"),
    foreground: hex("#ffffff"),
    cursor: hex("#ffffff"),
    cursor_accent: hex("#000000"),
    selection: hex("#ffffff77"),
    black: hex("#2e3436"),
    red: hex("#cc0000"),
    green: hex("#4e9a06"),
    yellow: hex("#c4a000"),
    blue: hex("#3465a4"),
    magenta: hex("#75507b"),
    cyan: hex("#06989a"),
    white: hex("#d3d7cf"),
    bright_black: hex("#555753"),
    bright_red: hex("#ef2929"),
    bright_green: hex("#8ae234"),
    bright_yellow: hex("#fce94f"),
    bright_blue: hex("#729fcf"),
    bright_magenta: hex("#ad7fa8"),
    bright_cyan: hex("#34e2e2"),
    bright_white: hex("#eeeeec"),
};

const LIGHT_ANSI_PALETTE: AnsiPalette = AnsiPalette {
    background: hex("#ffffff"),
    foreground: hex("#2d2d2d"),
    cursor: hex("#2d2d2d"),
    cursor_accent: hex("#ffffff"),
    selection: hex("#bfbfbf"),
    black: hex("#2d2d2d"),
    // Trimmed from upstream lens-light.injectable.ts:135 `"#cd3734 "`.
    red: hex("#cd3734"),
    green: hex("#18cf12"),
    yellow: hex("#acb300"),
    blue: hex("#3d90ce"),
    magenta: hex("#c100cd"),
    cyan: hex("#07c4b9"),
    white: hex("#d3d7cf"),
    bright_black: hex("#a8a8a8"),
    bright_red: hex("#ff6259"),
    bright_green: hex("#5cdb59"),
    bright_yellow: hex("#f8c000"),
    bright_blue: hex("#008db6"),
    bright_magenta: hex("#ee55f8"),
    bright_cyan: hex("#50e8df"),
    bright_white: hex("#eeeeec"),
};

impl AnsiPalette {
    /// Total number of xterm ANSI terminal color tokens defined in both upstream Lens themes.
    pub const TOKEN_COUNT: usize = 21;

    /// Returns the compile-time verified Lens Dark ANSI terminal palette (21 tokens).
    pub const fn dark() -> Self {
        DARK_ANSI_PALETTE
    }

    /// Returns the compile-time verified Lens Light ANSI terminal palette (21 tokens).
    pub const fn light() -> Self {
        LIGHT_ANSI_PALETTE
    }

    /// Looks up an ANSI color token by its exact upstream `terminalColors` camelCase name.
    pub fn get_token(&self, name: &str) -> Option<RgbaColor> {
        match name {
            "background" => Some(self.background),
            "foreground" => Some(self.foreground),
            "cursor" => Some(self.cursor),
            "cursorAccent" => Some(self.cursor_accent),
            "selection" => Some(self.selection),
            "black" => Some(self.black),
            "red" => Some(self.red),
            "green" => Some(self.green),
            "yellow" => Some(self.yellow),
            "blue" => Some(self.blue),
            "magenta" => Some(self.magenta),
            "cyan" => Some(self.cyan),
            "white" => Some(self.white),
            "brightBlack" => Some(self.bright_black),
            "brightRed" => Some(self.bright_red),
            "brightGreen" => Some(self.bright_green),
            "brightYellow" => Some(self.bright_yellow),
            "brightBlue" => Some(self.bright_blue),
            "brightMagenta" => Some(self.bright_magenta),
            "brightCyan" => Some(self.bright_cyan),
            "brightWhite" => Some(self.bright_white),
            _ => None,
        }
    }

    /// Returns all 21 `(upstream_camel_case_name, color)` pairs in exact upstream order.
    pub fn all_tokens(&self) -> [(&'static str, RgbaColor); Self::TOKEN_COUNT] {
        [
            ("background", self.background),
            ("foreground", self.foreground),
            ("cursor", self.cursor),
            ("cursorAccent", self.cursor_accent),
            ("selection", self.selection),
            ("black", self.black),
            ("red", self.red),
            ("green", self.green),
            ("yellow", self.yellow),
            ("blue", self.blue),
            ("magenta", self.magenta),
            ("cyan", self.cyan),
            ("white", self.white),
            ("brightBlack", self.bright_black),
            ("brightRed", self.bright_red),
            ("brightGreen", self.bright_green),
            ("brightYellow", self.bright_yellow),
            ("brightBlue", self.bright_blue),
            ("brightMagenta", self.bright_magenta),
            ("brightCyan", self.bright_cyan),
            ("brightWhite", self.bright_white),
        ]
    }

    /// Returns the 16 standard + bright ANSI colors (`0..15`) for VT100 terminal rendering.
    pub const fn ansi_16(&self) -> [RgbaColor; 16] {
        [
            self.black,
            self.red,
            self.green,
            self.yellow,
            self.blue,
            self.magenta,
            self.cyan,
            self.white,
            self.bright_black,
            self.bright_red,
            self.bright_green,
            self.bright_yellow,
            self.bright_blue,
            self.bright_magenta,
            self.bright_cyan,
            self.bright_white,
        ]
    }
}

/// Complete resolved Lens theme combining metadata, 110 UI color tokens, and 21 ANSI terminal colors.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LensTheme {
    pub id: LensThemeId,
    pub name: String,
    pub is_dark: bool,
    /// Upstream `monacoTheme`: `"clouds-midnight"` for Dark, `"vs"` for Light.
    pub editor_theme: String,
    pub ui: UiPalette,
    pub terminal: AnsiPalette,
}

impl LensTheme {
    /// Constructs the built-in Lens Dark theme.
    pub fn dark() -> Self {
        Self {
            id: LensThemeId::Dark,
            name: LensThemeId::Dark.display_name().to_owned(),
            is_dark: true,
            editor_theme: "clouds-midnight".to_owned(),
            ui: UiPalette::dark(),
            terminal: AnsiPalette::dark(),
        }
    }

    /// Constructs the built-in Lens Light theme.
    pub fn light() -> Self {
        Self {
            id: LensThemeId::Light,
            name: LensThemeId::Light.display_name().to_owned(),
            is_dark: false,
            editor_theme: "vs".to_owned(),
            ui: UiPalette::light(),
            terminal: AnsiPalette::light(),
        }
    }

    /// Constructs a theme from a concrete [`LensThemeId`].
    pub fn from_id(id: LensThemeId) -> Self {
        match id {
            LensThemeId::Dark => Self::dark(),
            LensThemeId::Light => Self::light(),
        }
    }

    /// Resolves a user [`ThemePreference`] against the OS appearance (`os_is_dark`).
    pub fn resolve(pref: ThemePreference, os_is_dark: bool) -> Self {
        Self::from_id(pref.resolve(os_is_dark))
    }

    /// Resolves the active terminal [`AnsiPalette`] honoring [`TerminalThemePreference`].
    ///
    /// On [`TerminalThemePreference::MatchLens`], returns `self.terminal` directly (matching
    /// upstream `activeTheme.get().terminalColors` and honoring customized `LensTheme` instances).
    pub const fn resolve_terminal(&self, pref: TerminalThemePreference) -> AnsiPalette {
        match pref {
            TerminalThemePreference::MatchLens => self.terminal,
            TerminalThemePreference::Dark => AnsiPalette::dark(),
            TerminalThemePreference::Light => AnsiPalette::light(),
        }
    }

    /// Resolves the semantic color for a Kubernetes workload status under this theme.
    pub const fn status_color(&self, kind: WorkloadStatusKind) -> RgbaColor {
        status_color(kind, &self.ui)
    }
}

impl Default for LensTheme {
    fn default() -> Self {
        Self::dark()
    }
}

/// Semantic Kubernetes workload / pod / job / cronjob / deployment status categories
/// matching upstream `workloads-mixins.scss`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum WorkloadStatusKind {
    // -> color_ok
    Running,
    Scheduled,
    Ready,
    Initialized,
    DeploymentAvailable,
    // -> color_success
    Succeeded,
    Completed,
    JobComplete,
    CronJobScheduled,
    // -> color_warning
    Pending,
    Waiting,
    // -> color_error
    Failed,
    Evicted,
    CrashLoopBackOff,
    Error,
    Unschedulable,
    DeploymentReplicaFailure,
    JobFailed,
    // -> color_terminated
    Terminating,
    Terminated,
    CronJobSuspended,
    // -> color_info
    ContainerCreating,
    ContainersReady,
    DeploymentProgressing,
    // -> color_vague
    Unknown,
}

impl WorkloadStatusKind {
    /// Lossy parser for Kubernetes status/phase/condition or CSS class strings.
    ///
    /// Case-insensitive and ignores ASCII `-`, `_`, and whitespace (so both `"CrashLoopBackOff"`
    /// and `"crash-loop-back-off"` resolve to [`Self::CrashLoopBackOff`]).
    pub fn from_status_str(status: &str) -> Self {
        let normalized: String = status
            .chars()
            .filter(|c| !matches!(c, '-' | '_') && !c.is_ascii_whitespace())
            .map(|c| c.to_ascii_lowercase())
            .collect();

        match normalized.as_str() {
            "running" => Self::Running,
            "scheduled" | "podscheduled" => Self::Scheduled,
            "ready" => Self::Ready,
            "initialized" => Self::Initialized,
            "deploymentavailable" | "available" => Self::DeploymentAvailable,
            "succeeded" => Self::Succeeded,
            "completed" | "complete" => Self::Completed,
            "jobcomplete" => Self::JobComplete,
            "cronjobscheduled" => Self::CronJobScheduled,
            "pending" => Self::Pending,
            "waiting" => Self::Waiting,
            "failed" => Self::Failed,
            "evicted" => Self::Evicted,
            "crashloopbackoff" => Self::CrashLoopBackOff,
            "error" => Self::Error,
            "unschedulable" => Self::Unschedulable,
            "deploymentreplicafailure" | "replicafailure" => Self::DeploymentReplicaFailure,
            "jobfailed" => Self::JobFailed,
            "terminating" => Self::Terminating,
            "terminated" => Self::Terminated,
            "cronjobsuspended" | "suspended" => Self::CronJobSuspended,
            "containercreating" => Self::ContainerCreating,
            "containersready" => Self::ContainersReady,
            "deploymentprogressing" | "progressing" => Self::DeploymentProgressing,
            _ => Self::Unknown,
        }
    }
}

/// Maps a [`WorkloadStatusKind`] to its exact upstream theme token color in `palette`.
pub const fn status_color(kind: WorkloadStatusKind, palette: &UiPalette) -> RgbaColor {
    match kind {
        WorkloadStatusKind::Running
        | WorkloadStatusKind::Scheduled
        | WorkloadStatusKind::Ready
        | WorkloadStatusKind::Initialized
        | WorkloadStatusKind::DeploymentAvailable => palette.color_ok,

        WorkloadStatusKind::Succeeded
        | WorkloadStatusKind::Completed
        | WorkloadStatusKind::JobComplete
        | WorkloadStatusKind::CronJobScheduled => palette.color_success,

        WorkloadStatusKind::Pending | WorkloadStatusKind::Waiting => palette.color_warning,

        WorkloadStatusKind::Failed
        | WorkloadStatusKind::Evicted
        | WorkloadStatusKind::CrashLoopBackOff
        | WorkloadStatusKind::Error
        | WorkloadStatusKind::Unschedulable
        | WorkloadStatusKind::DeploymentReplicaFailure
        | WorkloadStatusKind::JobFailed => palette.color_error,

        WorkloadStatusKind::Terminating
        | WorkloadStatusKind::Terminated
        | WorkloadStatusKind::CronJobSuspended => palette.color_terminated,

        WorkloadStatusKind::ContainerCreating
        | WorkloadStatusKind::ContainersReady
        | WorkloadStatusKind::DeploymentProgressing => palette.color_info,

        WorkloadStatusKind::Unknown => palette.color_vague,
    }
}

/// Inline SVG `×` icon fill color overlaid on failed container status bricks (`pods.scss:45`).
pub const BRICK_FAILED_ICON: RgbaColor = RgbaColor::rgb(0xf3, 0xb7, 0xb4);

/// Visual styling for a single Pods table container `<StatusBrick>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContainerBrickStyle {
    /// Background fill color (transparent `#00000000` for hollow outlined bricks).
    pub fill: RgbaColor,
    /// Optional `1px` border color.
    pub border: Option<RgbaColor>,
    /// Optional overlay icon fill color (e.g., [`BRICK_FAILED_ICON`] for failed containers).
    pub icon: Option<RgbaColor>,
}

/// Complete container `<StatusBrick>` styles matching upstream `pods.scss:26-53`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContainerBrickColors {
    /// `.running.ready`: solid `#49c54e`, no border.
    pub running_ready: ContainerBrickStyle,
    /// `.running:not(.ready)`: translucent `#ff9800a0` fill + `1px solid --colorWarning`.
    pub running_not_ready: ContainerBrickStyle,
    /// `.waiting`: translucent `#ff980090` fill + `1px solid --colorWarning`.
    pub waiting: ContainerBrickStyle,
    /// `.terminated`: hollow transparent fill + `1px solid --colorTerminated`.
    pub terminated: ContainerBrickStyle,
    /// `.failed`: `--colorError` fill + inline `×` icon in [`BRICK_FAILED_ICON`] (`#f3b7b4`).
    pub failed: ContainerBrickStyle,
    /// Unknown state: `--colorVague` fill, no border.
    pub unknown: ContainerBrickStyle,
}

impl ContainerBrickColors {
    /// Derives exact container brick styles for a given [`UiPalette`].
    pub const fn for_palette(palette: &UiPalette) -> Self {
        Self {
            running_ready: ContainerBrickStyle {
                fill: RgbaColor::rgb(0x49, 0xc5, 0x4e),
                border: None,
                icon: None,
            },
            running_not_ready: ContainerBrickStyle {
                fill: RgbaColor::new(0xff, 0x98, 0x00, 0xa0),
                border: Some(palette.color_warning),
                icon: None,
            },
            waiting: ContainerBrickStyle {
                fill: RgbaColor::new(0xff, 0x98, 0x00, 0x90),
                border: Some(palette.color_warning),
                icon: None,
            },
            terminated: ContainerBrickStyle {
                fill: RgbaColor::TRANSPARENT,
                border: Some(palette.color_terminated),
                icon: None,
            },
            failed: ContainerBrickStyle {
                fill: palette.color_error,
                border: None,
                icon: Some(BRICK_FAILED_ICON),
            },
            unknown: ContainerBrickStyle {
                fill: palette.color_vague,
                border: None,
                icon: None,
            },
        }
    }
}

/// Exact OpenLens layout geometry, panel bounds, and window dimension constants (in logical px).
pub mod layout {
    /// Base spacing unit (`--unit: 8px`).
    pub const UNIT: f32 = 8.0;
    /// Default padding (`--padding: 8px`).
    pub const PADDING: f32 = 8.0;
    /// Default margin (`--margin: 8px`).
    pub const MARGIN: f32 = 8.0;
    /// Default flex gap (`--flex-gap: 8px`).
    pub const FLEX_GAP: f32 = 8.0;
    /// Default border radius (`--border-radius: 3px`).
    pub const BORDER_RADIUS: f32 = 3.0;

    /// Top application header height (`--main-layout-header: 40px`).
    pub const TOPBAR_HEIGHT: f32 = 40.0;

    /// Hotbar rail width (`--hotbar-width: 75px`).
    pub const HOTBAR_WIDTH: f32 = 75.0;
    /// Hotbar cell width & height (`--cellWidth / --cellHeight: 40px`).
    pub const HOTBAR_CELL_SIZE: f32 = 40.0;
    /// Hotbar cell outer margin (`12px`).
    pub const HOTBAR_CELL_MARGIN: f32 = 12.0;
    /// Hotbar cell & icon corner radius (`6px`).
    pub const HOTBAR_CELL_RADIUS: f32 = 6.0;
    /// Hotbar selector footer height (`25px`).
    pub const HOTBAR_SELECTOR_HEIGHT: f32 = 25.0;
    /// Hotbar entity online LED dot diameter (`8px`).
    pub const HOTBAR_LED_SIZE: f32 = 8.0;
    /// Hotbar corner badge diameter (`15px`).
    pub const HOTBAR_CORNER_BADGE_SIZE: f32 = 15.0;

    /// Bottom status bar height (`--status-bar-height: 21px`).
    pub const STATUS_BAR_HEIGHT: f32 = 21.0;

    /// Cluster sidebar default width (`defaultSidebarWidth: 200px`).
    pub const SIDEBAR_DEFAULT: f32 = 200.0;
    /// Cluster sidebar minimum resize width (`minExtent: 150px`).
    pub const SIDEBAR_MIN: f32 = 150.0;
    /// Cluster sidebar maximum resize width (`maxExtent: 400px`).
    pub const SIDEBAR_MAX: f32 = 400.0;

    /// SiblingsInTabLayout / TabLayout top tab strip height (`34px`).
    pub const TAB_LAYOUT_BAR_HEIGHT: f32 = 34.0;

    /// Slide-over details drawer default width (`defaultDrawerWidth: 725px`).
    pub const DRAWER_DEFAULT: f32 = 725.0;
    /// Slide-over details drawer minimum resize width (`minExtent: 300px`).
    pub const DRAWER_MIN: f32 = 300.0;
    /// Slide-over details drawer maximum width ratio relative to viewport (`0.9` = 90%).
    pub const DRAWER_MAX_VIEWPORT_RATIO: f32 = 0.9;
    /// Slide-over details drawer header minimum height (`54px`).
    pub const DRAWER_TITLE_MIN_HEIGHT: f32 = 54.0;

    /// Bottom dock default height (`300px`).
    pub const DOCK_DEFAULT: f32 = 300.0;
    /// Bottom dock minimum height before auto-collapse (`100px`).
    pub const DOCK_MIN: f32 = 100.0;
    /// Vertical pixels reserved above maximum dock height (`40 + 33 + 16 + 33 = 122px`).
    pub const DOCK_TOP_RESERVED: f32 = 122.0;
    /// Dock tab bar & tab item height (`32px`).
    pub const DOCK_TAB_HEIGHT: f32 = 32.0;
    /// Dock tab minimum width (`120px`).
    pub const DOCK_TAB_MIN_WIDTH: f32 = 120.0;

    /// Default virtualized table row text line height (`17px`).
    pub const TABLE_ROW_LINE_HEIGHT: f32 = 17.0;
    /// Default virtualized table row vertical padding per side (`8px`).
    pub const TABLE_ROW_PADDING: f32 = 8.0;
    /// Default virtualized table row height (`17 + 8 * 2 = 33px`).
    pub const TABLE_ROW_HEIGHT: f32 = 33.0;
    /// Fixed Catalog table row height (`36px`).
    pub const CATALOG_ROW_HEIGHT: f32 = 36.0;

    /// Container `<StatusBrick>` square edge length (`8px`).
    pub const STATUS_BRICK_SIZE: f32 = 8.0;
    /// Container `<StatusBrick>` right spacing margin (`8px`).
    pub const STATUS_BRICK_MARGIN: f32 = 8.0;
    /// Container `<StatusBrick>` corner radius (`2px`).
    pub const STATUS_BRICK_RADIUS: f32 = 2.0;

    /// Default application window width (`1440px`).
    pub const WINDOW_DEFAULT_WIDTH: f32 = 1440.0;
    /// Default application window height (`900px`).
    pub const WINDOW_DEFAULT_HEIGHT: f32 = 900.0;
    /// Minimum application window width (`700px`).
    pub const WINDOW_MIN_WIDTH: f32 = 700.0;
    /// Minimum application window height (`500px`).
    pub const WINDOW_MIN_HEIGHT: f32 = 500.0;

    /// Splash loading window width (`500px`).
    pub const SPLASH_WIDTH: f32 = 500.0;
    /// Splash loading window height (`300px`).
    pub const SPLASH_HEIGHT: f32 = 300.0;

    /// Full-screen `SettingLayout` inner navigation sidebar width (`218px`).
    pub const SETTING_SIDEBAR_INNER_WIDTH: f32 = 218.0;
    /// Full-screen `SettingLayout` main content minimum width (`460px`).
    pub const SETTING_CONTENT_MIN_WIDTH: f32 = 460.0;
    /// Full-screen `SettingLayout` main content maximum width (`740px`).
    pub const SETTING_CONTENT_MAX_WIDTH: f32 = 740.0;
    /// Full-screen `SettingLayout` right close-tools column width (`45px`).
    pub const SETTING_TOOLS_WIDTH: f32 = 45.0;
    /// Full-screen `SettingLayout` circular close button diameter (`35px`).
    pub const SETTING_CLOSE_BUTTON_SIZE: f32 = 35.0;

    /// Resizing anchor hit-target thickness (`12px`).
    pub const RESIZING_ANCHOR_HIT_AREA: f32 = 12.0;
    /// Resizing anchor visible active highlight line thickness (`3px`).
    pub const RESIZING_ANCHOR_LINE_WIDTH: f32 = 3.0;

    /// Toast notification minimum width (`350px`).
    pub const TOAST_MIN_WIDTH: f32 = 350.0;
    /// Toast container outer padding (`16px`).
    pub const TOAST_PADDING: f32 = 16.0;
    /// Individual toast item inner padding (`12px`).
    pub const TOAST_ITEM_PADDING: f32 = 12.0;
    /// Vertical spacing gap between stacked toast notifications (`16px`).
    pub const TOAST_GAP: f32 = 16.0;

    /// Modal dialog outer viewport padding (`40px`).
    pub const DIALOG_PADDING: f32 = 40.0;
}

pub use layout::*;

/// Exact OpenLens typography font families, sizes, and weights.
pub mod typography {
    /// Primary UI font stack (`--font-main`).
    pub const FONT_MAIN: &str = "Roboto, Helvetica, Arial, sans-serif";
    /// Monospace code font stack (`--font-monospace`).
    pub const FONT_MONOSPACE: &str = "Lucida Console, Monaco, Consolas, monospace";
    /// Default YAML editor font family (`defaultEditorFontFamily`).
    pub const FONT_EDITOR_DEFAULT: &str = "RobotoMono";
    /// Default integrated terminal font family (`defaultTerminalFontFamily`).
    pub const FONT_TERMINAL_DEFAULT: &str = "RobotoMono";

    /// All 8 bundled terminal font family names from upstream OpenLens.
    pub const BUNDLED_TERMINAL_FONTS: [&str; 8] = [
        "RobotoMono",
        "Anonymous Pro",
        "IBM Plex Mono",
        "JetBrains Mono",
        "Red Hat Mono",
        "Source Code Pro",
        "Space Mono",
        "Ubuntu Mono",
    ];

    /// Small UI font size (`--font-size-small: 12px`).
    pub const FONT_SIZE_SMALL: f32 = 12.0;
    /// Default body UI font size (`--font-size: 14px`).
    pub const FONT_SIZE_BASE: f32 = 14.0;
    /// Large UI font size (`--font-size-big: 16px`).
    pub const FONT_SIZE_BIG: f32 = 16.0;

    /// Default YAML editor font size (`12px`).
    pub const FONT_SIZE_EDITOR_DEFAULT: f32 = 12.0;
    /// Minimum YAML editor font size (`10px`).
    pub const FONT_SIZE_EDITOR_MIN: f32 = 10.0;
    /// Default terminal font size (`12px`).
    pub const FONT_SIZE_TERMINAL_DEFAULT: f32 = 12.0;
    /// Minimum terminal font size (`10px`).
    pub const FONT_SIZE_TERMINAL_MIN: f32 = 10.0;
    /// Maximum terminal font size (`50px`).
    pub const FONT_SIZE_TERMINAL_MAX: f32 = 50.0;

    /// Heading `h1` size (`28px`).
    pub const FONT_SIZE_H1: f32 = 28.0;
    /// Heading `h2` size (`24px`).
    pub const FONT_SIZE_H2: f32 = 24.0;
    /// Heading `h3` size (`20px`).
    pub const FONT_SIZE_H3: f32 = 20.0;
    /// Heading `h4` size (`18px`).
    pub const FONT_SIZE_H4: f32 = 18.0;
    /// Heading `h5` size (`16px`).
    pub const FONT_SIZE_H5: f32 = 16.0;
    /// Heading `h6` size (`12px`).
    pub const FONT_SIZE_H6: f32 = 12.0;

    /// Thin font weight (`--font-weight-thin: 300`).
    pub const FONT_WEIGHT_THIN: u16 = 300;
    /// Normal font weight (`--font-weight-normal: 400`).
    pub const FONT_WEIGHT_NORMAL: u16 = 400;
    /// Medium/bold UI font weight (`--font-weight-bold: 500`).
    pub const FONT_WEIGHT_BOLD: u16 = 500;
    /// Semibold weight used by table headers and settings subheadings (`600`).
    pub const FONT_WEIGHT_SEMIBOLD: u16 = 600;
    /// Bundled Roboto Bold `@font-face` weight (`700`).
    pub const FONT_WEIGHT_ROBOTO_BOLD: u16 = 700;
}

/// Exact OpenLens z-index stacking order verified across all upstream stylesheets.
pub mod z_index {
    pub const MAIN_LAYOUT: i32 = 1;
    pub const TOPBAR: i32 = 2;
    pub const RESIZING_ANCHOR: i32 = 10;
    pub const SETTING_LAYOUT: i32 = 13;
    pub const NAMESPACE_FILTER: i32 = 20;
    pub const HOTBAR_DRAG_OVER: i32 = 50;
    pub const ADD_REMOVE_BUTTONS: i32 = 99;
    pub const DRAWER: i32 = 100;
    pub const KUBE_OBJECT_DETAILS: i32 = 101;
    pub const MENU: i32 = 101;
    pub const DIALOG: i32 = 200;
    pub const SELECT_PORTAL: i32 = 300;
    pub const SIDEBAR_HOVER: i32 = 500;
    pub const LOADING_OVERLAY: i32 = 1_000;
    pub const NOTIFICATIONS: i32 = 100_000;
    pub const TOOLTIP: i32 = 100_000;
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    /// Verbatim upstream 110 UI tokens from `lens-dark.injectable.ts:17-126` &
    /// `lens-light.injectable.ts:17-126` (`lensapp/lens@f1a960fd785b62a118acd8b1525d879f39917e21`).
    const UPSTREAM_UI_TOKENS: [(&str, &str, &str); UiPalette::TOKEN_COUNT] = [
        ("blue", "#3d90ce", "#3d90ce"),
        ("magenta", "#c93dce", "#c93dce"),
        ("golden", "#ffc63d", "#ffc63d"),
        ("halfGray", "#87909c80", "#87909c80"),
        ("primary", "#3d90ce", "#3d90ce"),
        ("textColorPrimary", "#8e9297", "#555555"),
        ("textColorSecondary", "#a0a0a0", "#51575d"),
        ("textColorTertiary", "#909ba6", "#555555"),
        ("textColorAccent", "#ffffff", "#222222"),
        ("textColorDimmed", "#8e92978c", "#5557598c"),
        ("borderColor", "#4c5053", "#c9cfd3"),
        ("borderFaintColor", "#373a3e", "#dfdfdf"),
        ("mainBackground", "#1e2124", "#f1f1f1"),
        ("secondaryBackground", "#1e2125", "#f2f3f5"),
        ("contentColor", "#262b2f", "#ffffff"),
        ("layoutBackground", "#2e3136", "#e8e8e8"),
        ("layoutTabsBackground", "#252729", "#f8f8f8"),
        ("layoutTabsActiveColor", "#ffffff", "#333333"),
        ("layoutTabsLineColor", "#87909c80", "#87909c80"),
        ("sidebarBackground", "#36393e", "#e8e8e8"),
        ("sidebarLogoBackground", "#414448", "#f1f1f1"),
        ("sidebarActiveColor", "#ffffff", "#ffffff"),
        ("sidebarSubmenuActiveColor", "#ffffff", "#3d90ce"),
        ("sidebarItemHoverBackground", "#3a3e44", "#f0f2f5"),
        ("badgeBackgroundColor", "#ffba44", "#ffba44"),
        ("buttonPrimaryBackground", "#3d90ce", "#3d90ce"),
        ("buttonDefaultBackground", "#414448", "#414448"),
        ("buttonLightBackground", "#f1f1f1", "#f1f1f1"),
        ("buttonAccentBackground", "#e85555", "#e85555"),
        ("buttonDisabledBackground", "#808080", "#808080"),
        ("tableBgcStripe", "#2a2d33", "#f8f8f8"),
        ("tableBgcSelected", "#383c42", "#f4f5f5"),
        ("tableHeaderBackground", "#262b2f", "#f1f1f1"),
        ("tableHeaderColor", "#ffffff", "#555555"),
        ("tableSelectedRowColor", "#ffffff", "#222222"),
        ("helmLogoBackground", "#ffffff", "#ffffff"),
        ("helmStableRepo", "#3d90ce", "#3d90ce"),
        ("helmIncubatorRepo", "#ff7043", "#ff7043"),
        ("helmDescriptionHr", "#41474a", "#dddddd"),
        ("helmDescriptionBlockquoteColor", "#bbb", "#555555"),
        ("helmDescriptionBlockquoteBorder", "#8a8f93", "#8a8f93"),
        ("helmDescriptionBlockquoteBackground", "#3b4348", "#eeeeee"),
        ("helmDescriptionHeaders", "#3e4147", "#3e4147"),
        ("helmDescriptionH6", "#6a737d", "#6a737d"),
        ("helmDescriptionTdBorder", "#47494a", "#c6c6c6"),
        ("helmDescriptionTrBackground", "#1c2125", "#1c2125"),
        ("helmDescriptionCodeBackground", "#ffffff1a", "#ffffff1a"),
        ("helmDescriptionPreBackground", "#1b1f21", "#eeeeee"),
        ("helmDescriptionPreColor", "#b4b5b4", "#555555"),
        ("colorSuccess", "#43a047", "#206923"),
        ("colorOk", "#4caf50", "#399c3d"),
        ("colorInfo", "#3d90ce", "#2d71a4"),
        ("colorError", "#ce3933", "#ce3933"),
        ("colorSoftError", "#e85555", "#e85555"),
        ("colorWarning", "#ff9800", "#ff9800"),
        ("colorVague", "#36393e", "#ededed"),
        ("colorTerminated", "#4c5053", "#9dabb5"),
        ("dockHeadBackground", "#2e3136", "#e8e8e8"),
        ("dockInfoBackground", "#1e2125", "#f3f3f3"),
        ("dockInfoBorderColor", "#303136", "#c9cfd3"),
        ("dockEditorBackground", "#000000", "#24292e"),
        ("dockEditorTag", "#8e97a3", "#8e97a3"),
        ("dockEditorKeyword", "#ffffff", "#ffffff"),
        ("dockEditorComment", "#808080", "#808080"),
        ("dockEditorActiveLineBackground", "#3a3d41", "#3a3d41"),
        ("dockBadgeBackground", "#36393e", "#dedede"),
        ("dockTabBorderColor", "#43424d", "#d5d4de"),
        ("dockTabActiveBackground", "#3a3e45", "#ffffff"),
        ("logsBackground", "#000000", "#24292e"),
        ("logsForeground", "#ffffff", "#ffffff"),
        ("logRowHoverBackground", "#35373a", "#35373a"),
        ("dialogTextColor", "#87909c", "#87909c"),
        ("dialogBackground", "#ffffff", "#ffffff"),
        ("dialogHeaderBackground", "#36393e", "#36393e"),
        ("dialogFooterBackground", "#f4f4f4", "#f4f4f4"),
        ("drawerTogglerBackground", "#2f343a", "#eaeced"),
        ("drawerTitleText", "#ffffff", "#ffffff"),
        ("drawerSubtitleBackground", "#373a3e", "#f1f1f1"),
        ("drawerItemNameColor", "#87909c", "#727272"),
        ("drawerItemValueColor", "#a0a0a0", "#555555"),
        ("clusterMenuBackground", "#252729", "#e2e2e2"),
        ("clusterMenuBorderColor", "#252729", "#c9cfd3"),
        ("clusterMenuCellBackground", "#2e3136", "#d2d2d2"),
        ("clusterMenuCellOutline", "#ffffff66", "#22222266"),
        ("clusterSettingsBackground", "#1e2124", "#ffffff"),
        ("addClusterIconColor", "#252729", "#8d8d8d"),
        ("boxShadow", "#0000003a", "#0000003a"),
        ("iconActiveColor", "#ffffff", "#ffffff"),
        ("iconActiveBackground", "#ffffff18", "#a6a6a694"),
        ("filterAreaBackground", "#23272b", "#f7f7f7"),
        ("chartLiveBarBackground", "#00000033", "#00000033"),
        ("chartStripesColor", "#ffffff08", "#00000009"),
        ("chartCapacityColor", "#4c545f", "#cccccc"),
        ("pieChartDefaultColor", "#30353a", "#efefef"),
        ("inputOptionHoverColor", "#87909c", "#ffffff"),
        ("inputControlBackground", "#1e2125", "#f6f6f7"),
        ("inputControlBorder", "#414448", "#cccdcf"),
        ("inputControlHoverBorder", "#474a4f", "#b9bbbe"),
        ("lineProgressBackground", "#414448", "#e8e8e8"),
        ("radioActiveBackground", "#36393e", "#f1f1f1"),
        ("menuActiveBackground", "#3d90ce", "#3d90ce"),
        ("menuSelectedOptionBgc", "#36393e", "#e8e8e8"),
        ("canvasBackground", "#24292e", "#24292e"),
        ("scrollBarColor", "#5f6064", "#bbbbbb"),
        ("settingsBackground", "#262b2e", "#ffffff"),
        ("settingsColor", "#909ba6", "#555555"),
        ("navSelectedBackground", "#262b2e", "#ffffff"),
        ("navHoverColor", "#dcddde", "#2e3135"),
        ("hrColor", "#ffffff0f", "#06060714"),
        ("tooltipBackground", "#18191c", "#ffffff"),
    ];

    /// Verbatim upstream 21 ANSI terminal tokens from `lens-dark.injectable.ts:129-149` &
    /// `lens-light.injectable.ts:129-149` (including upstream raw `"#cd3734 "` trailing space).
    const UPSTREAM_ANSI_TOKENS: [(&str, &str, &str); AnsiPalette::TOKEN_COUNT] = [
        ("background", "#000000", "#ffffff"),
        ("foreground", "#ffffff", "#2d2d2d"),
        ("cursor", "#ffffff", "#2d2d2d"),
        ("cursorAccent", "#000000", "#ffffff"),
        ("selection", "#ffffff77", "#bfbfbf"),
        ("black", "#2e3436", "#2d2d2d"),
        ("red", "#cc0000", "#cd3734 "),
        ("green", "#4e9a06", "#18cf12"),
        ("yellow", "#c4a000", "#acb300"),
        ("blue", "#3465a4", "#3d90ce"),
        ("magenta", "#75507b", "#c100cd"),
        ("cyan", "#06989a", "#07c4b9"),
        ("white", "#d3d7cf", "#d3d7cf"),
        ("brightBlack", "#555753", "#a8a8a8"),
        ("brightRed", "#ef2929", "#ff6259"),
        ("brightGreen", "#8ae234", "#5cdb59"),
        ("brightYellow", "#fce94f", "#f8c000"),
        ("brightBlue", "#729fcf", "#008db6"),
        ("brightMagenta", "#ad7fa8", "#ee55f8"),
        ("brightCyan", "#34e2e2", "#50e8df"),
        ("brightWhite", "#eeeeec", "#eeeeec"),
    ];

    #[test]
    fn all_110_ui_tokens_match_upstream_dark_and_light_verbatim() {
        assert_eq!(UiPalette::TOKEN_COUNT, 110);
        assert_eq!(UiPalette::LENS_COLOR_NAME_UNION_COUNT, 109);

        let dark = UiPalette::dark();
        let light = UiPalette::light();
        let dark_all = dark.all_tokens();
        let light_all = light.all_tokens();

        assert_eq!(dark_all.len(), 110);
        assert_eq!(light_all.len(), 110);

        let mut unique_keys = HashSet::new();
        let mut dark_alpha_count = 0usize;
        let mut light_alpha_count = 0usize;
        let mut identical_count = 0usize;

        for (idx, &(key, dark_raw, light_raw)) in UPSTREAM_UI_TOKENS.iter().enumerate() {
            assert!(unique_keys.insert(key), "duplicate UI token key: {key}");

            let expected_dark = parse_hex_color(dark_raw).expect("valid upstream dark hex");
            let expected_light = parse_hex_color(light_raw).expect("valid upstream light hex");

            assert_eq!(dark_all[idx], (key, expected_dark), "dark all_tokens[{idx}] mismatch for {key}");
            assert_eq!(light_all[idx], (key, expected_light), "light all_tokens[{idx}] mismatch for {key}");

            assert_eq!(dark.get_token(key), Some(expected_dark), "dark get_token({key})");
            assert_eq!(
                dark.get_token(&format!("--{key}")),
                Some(expected_dark),
                "dark get_token(--{key})"
            );
            assert_eq!(light.get_token(key), Some(expected_light), "light get_token({key})");
            assert_eq!(
                light.get_token(&format!("--{key}")),
                Some(expected_light),
                "light get_token(--{key})"
            );

            if expected_dark.a < 0xFF {
                dark_alpha_count += 1;
            }
            if expected_light.a < 0xFF {
                light_alpha_count += 1;
            }
            if expected_dark == expected_light {
                identical_count += 1;
            }
        }

        assert_eq!(unique_keys.len(), 110);
        assert_eq!(dark_alpha_count, 10);
        assert_eq!(light_alpha_count, 10);
        assert_eq!(identical_count, 40);

        // Spot-check upstream anomalies:
        assert_eq!(dark.helm_description_blockquote_color, RgbaColor::rgb(0xbb, 0xbb, 0xbb));
        assert_eq!(dark.helm_description_blockquote_color.to_hex_string(), "#bbbbbb");
        assert_eq!(dark.cluster_menu_cell_outline, RgbaColor::new(0xff, 0xff, 0xff, 0x66));
        assert_eq!(light.cluster_menu_cell_outline, RgbaColor::new(0x22, 0x22, 0x22, 0x66));

        assert_eq!(dark.get_token("nonExistentToken"), None);
        assert_eq!(dark.get_token("--nonExistentToken"), None);
        assert_eq!(dark.get_token(""), None);
    }

    #[test]
    fn all_21_ansi_tokens_match_upstream_dark_and_light_verbatim() {
        assert_eq!(AnsiPalette::TOKEN_COUNT, 21);

        let dark = AnsiPalette::dark();
        let light = AnsiPalette::light();
        let dark_all = dark.all_tokens();
        let light_all = light.all_tokens();

        assert_eq!(dark_all.len(), 21);
        assert_eq!(light_all.len(), 21);

        let mut unique_keys = HashSet::new();
        let mut dark_alpha_count = 0usize;
        let mut light_alpha_count = 0usize;
        let mut identical_count = 0usize;

        for (idx, &(key, dark_raw, light_raw)) in UPSTREAM_ANSI_TOKENS.iter().enumerate() {
            assert!(unique_keys.insert(key), "duplicate ANSI token key: {key}");

            let expected_dark = parse_hex_color(dark_raw).expect("valid upstream dark ANSI hex");
            let expected_light = parse_hex_color(light_raw).expect("valid upstream light ANSI hex");

            assert_eq!(dark_all[idx], (key, expected_dark), "dark ANSI all_tokens[{idx}] mismatch");
            assert_eq!(light_all[idx], (key, expected_light), "light ANSI all_tokens[{idx}] mismatch");
            assert_eq!(dark.get_token(key), Some(expected_dark));
            assert_eq!(light.get_token(key), Some(expected_light));

            if expected_dark.a < 0xFF {
                dark_alpha_count += 1;
            }
            if expected_light.a < 0xFF {
                light_alpha_count += 1;
            }
            if expected_dark == expected_light {
                identical_count += 1;
            }
        }

        assert_eq!(unique_keys.len(), 21);
        assert_eq!(dark_alpha_count, 1);
        assert_eq!(light_alpha_count, 0);
        assert_eq!(identical_count, 2);

        // Verify trimmed upstream Lens Light red (`"#cd3734 "` -> `#cd3734`).
        assert_eq!(light.red, RgbaColor::rgb(205, 55, 52));
        assert_eq!(light.red.to_hex_string(), "#cd3734");
        assert_eq!(light.red.to_u32_rgba(), 0xcd37_34ff);

        // Verify ansi_16 indexing order (0..7 normal, 8..15 bright).
        let dark16 = dark.ansi_16();
        assert_eq!(dark16[0], dark.black);
        assert_eq!(dark16[1], dark.red);
        assert_eq!(dark16[7], dark.white);
        assert_eq!(dark16[8], dark.bright_black);
        assert_eq!(dark16[15], dark.bright_white);

        assert_eq!(dark.get_token("selectionForeground"), None);
    }

    #[test]
    fn hex_parser_handles_all_formats_whitespace_and_invalid_utf8_safely() {
        assert_eq!(parse_hex_color("#bbb").unwrap(), RgbaColor::rgb(0xbb, 0xbb, 0xbb));
        assert_eq!(parse_hex_color("#3aF8").unwrap(), RgbaColor::new(0x33, 0xaa, 0xff, 0x88));
        assert_eq!(parse_hex_color("  #cd3734 \t\n").unwrap(), RgbaColor::rgb(0xcd, 0x37, 0x34));
        assert_eq!(parse_hex_color("#87909C80").unwrap(), RgbaColor::new(0x87, 0x90, 0x9c, 0x80));

        let c = "#1a2b3c4d".parse::<RgbaColor>().unwrap();
        assert_eq!(c, RgbaColor::new(0x1a, 0x2b, 0x3c, 0x4d));
        assert_eq!(c.to_hex_string(), "#1a2b3c4d");
        assert_eq!(c.to_hex_rgba_string(), "#1a2b3c4d");
        assert_eq!(c.to_string(), "#1a2b3c4d");
        assert_eq!(c.to_u32_rgba(), 0x1a2b_3c4d);
        assert_eq!(c.to_u32_rgb(), 0x001a_2b3c);

        let opaque = c.with_alpha(0xFF);
        assert_eq!(opaque.to_hex_string(), "#1a2b3c");
        assert_eq!(opaque.to_hex_rgba_string(), "#1a2b3cff");
        let f = RgbaColor::new(255, 0, 255, 0).to_f32_array();
        assert_eq!(f, [1.0, 0.0, 1.0, 0.0]);

        // Missing hash prefix
        for bad in ["", "   ", "3d90ce", "rgb(0,0,0)"] {
            assert!(matches!(
                parse_hex_color(bad),
                Err(ColorParseError::MissingHashPrefix(_))
            ));
        }

        // Invalid length
        for bad in ["#", "#1", "#12", "#12345", "#1234567", "#123456789"] {
            assert!(matches!(
                parse_hex_color(bad),
                Err(ColorParseError::InvalidLength { .. })
            ));
        }

        // Invalid digits including multi-byte UTF-8 (must NEVER panic!)
        for (bad, expected_ch) in [
            ("#ggg", 'g'),
            ("#12345z", 'z'),
            ("#🦀🦀🦀", '🦀'),
            ("#ééé", 'é'),
            ("#123🦀56", '🦀'),
        ] {
            assert_eq!(
                parse_hex_color(bad),
                Err(ColorParseError::InvalidHexDigit {
                    input: bad.to_owned(),
                    ch: expected_ch,
                })
            );
        }
    }

    #[test]
    fn theme_and_terminal_resolution_work_as_specified() {
        let dark = LensTheme::dark();
        let light = LensTheme::light();

        assert_eq!(LensTheme::default(), dark);
        assert_eq!(dark.id, LensThemeId::Dark);
        assert_eq!(dark.name, "Dark");
        assert!(dark.is_dark);
        assert_eq!(dark.editor_theme, "clouds-midnight");

        assert_eq!(light.id, LensThemeId::Light);
        assert_eq!(light.name, "Light");
        assert!(!light.is_dark);
        assert_eq!(light.editor_theme, "vs");

        assert_eq!(LensTheme::resolve(ThemePreference::System, true), dark);
        assert_eq!(LensTheme::resolve(ThemePreference::System, false), light);
        assert_eq!(LensTheme::resolve(ThemePreference::Dark, false), dark);
        assert_eq!(LensTheme::resolve(ThemePreference::Light, true), light);

        assert_eq!(
            dark.resolve_terminal(TerminalThemePreference::MatchLens),
            AnsiPalette::dark()
        );
        assert_eq!(
            light.resolve_terminal(TerminalThemePreference::MatchLens),
            AnsiPalette::light()
        );
        assert_eq!(
            dark.resolve_terminal(TerminalThemePreference::Light),
            AnsiPalette::light()
        );
        assert_eq!(
            light.resolve_terminal(TerminalThemePreference::Dark),
            AnsiPalette::dark()
        );

        // Upstream fallback behavior on unknown IDs
        assert_eq!(LensThemeId::from_id_or_default("Light"), LensThemeId::Light);
        assert_eq!(LensThemeId::from_id_or_default("lens-light"), LensThemeId::Light);
        assert_eq!(LensThemeId::from_id_or_default("unknown-theme"), LensThemeId::Dark);
        assert_eq!(ThemePreference::from_str_or_default("system"), ThemePreference::System);
        assert_eq!(ThemePreference::from_str_or_default("Dark"), ThemePreference::Dark);
        assert_eq!(ThemePreference::from_str_or_default("anything"), ThemePreference::Dark);
        assert_eq!(
            TerminalThemePreference::from_str_or_default(""),
            TerminalThemePreference::MatchLens
        );
        assert_eq!(
            TerminalThemePreference::from_str_or_default("Light"),
            TerminalThemePreference::Light
        );
    }

    #[test]
    fn workload_status_colors_and_container_bricks_match_upstream() {
        let dark = LensTheme::dark();
        let light = LensTheme::light();

        for kind in [
            WorkloadStatusKind::Running,
            WorkloadStatusKind::Scheduled,
            WorkloadStatusKind::Ready,
            WorkloadStatusKind::Initialized,
            WorkloadStatusKind::DeploymentAvailable,
        ] {
            assert_eq!(dark.status_color(kind), dark.ui.color_ok);
            assert_eq!(light.status_color(kind), light.ui.color_ok);
        }

        for kind in [
            WorkloadStatusKind::Succeeded,
            WorkloadStatusKind::Completed,
            WorkloadStatusKind::JobComplete,
            WorkloadStatusKind::CronJobScheduled,
        ] {
            assert_eq!(dark.status_color(kind), dark.ui.color_success);
            assert_eq!(light.status_color(kind), light.ui.color_success);
        }

        for kind in [WorkloadStatusKind::Pending, WorkloadStatusKind::Waiting] {
            assert_eq!(dark.status_color(kind), dark.ui.color_warning);
            assert_eq!(light.status_color(kind), light.ui.color_warning);
        }

        for kind in [
            WorkloadStatusKind::Failed,
            WorkloadStatusKind::Evicted,
            WorkloadStatusKind::CrashLoopBackOff,
            WorkloadStatusKind::Error,
            WorkloadStatusKind::Unschedulable,
            WorkloadStatusKind::DeploymentReplicaFailure,
            WorkloadStatusKind::JobFailed,
        ] {
            assert_eq!(dark.status_color(kind), dark.ui.color_error);
            assert_eq!(light.status_color(kind), light.ui.color_error);
        }

        for kind in [
            WorkloadStatusKind::Terminating,
            WorkloadStatusKind::Terminated,
            WorkloadStatusKind::CronJobSuspended,
        ] {
            assert_eq!(dark.status_color(kind), dark.ui.color_terminated);
            assert_eq!(light.status_color(kind), light.ui.color_terminated);
        }

        for kind in [
            WorkloadStatusKind::ContainerCreating,
            WorkloadStatusKind::ContainersReady,
            WorkloadStatusKind::DeploymentProgressing,
        ] {
            assert_eq!(dark.status_color(kind), dark.ui.color_info);
            assert_eq!(light.status_color(kind), light.ui.color_info);
        }

        assert_eq!(dark.status_color(WorkloadStatusKind::Unknown), dark.ui.color_vague);
        assert_eq!(light.status_color(WorkloadStatusKind::Unknown), light.ui.color_vague);

        // Lossy status parser checks
        assert_eq!(
            WorkloadStatusKind::from_status_str("CrashLoopBackOff"),
            WorkloadStatusKind::CrashLoopBackOff
        );
        assert_eq!(
            WorkloadStatusKind::from_status_str("crash-loop-back-off"),
            WorkloadStatusKind::CrashLoopBackOff
        );
        assert_eq!(
            WorkloadStatusKind::from_status_str("container-creating"),
            WorkloadStatusKind::ContainerCreating
        );
        assert_eq!(
            WorkloadStatusKind::from_status_str("ReplicaFailure"),
            WorkloadStatusKind::DeploymentReplicaFailure
        );
        assert_eq!(
            WorkloadStatusKind::from_status_str("Suspended"),
            WorkloadStatusKind::CronJobSuspended
        );
        assert_eq!(
            WorkloadStatusKind::from_status_str("NotAStatus"),
            WorkloadStatusKind::Unknown
        );

        // Container bricks per pods.scss:26-53
        let dark_bricks = ContainerBrickColors::for_palette(&dark.ui);
        let light_bricks = ContainerBrickColors::for_palette(&light.ui);

        assert_eq!(dark_bricks.running_ready.fill, RgbaColor::rgb(0x49, 0xc5, 0x4e));
        assert_eq!(dark_bricks.running_ready.border, None);
        assert_eq!(dark_bricks.running_not_ready.fill, RgbaColor::new(0xff, 0x98, 0x00, 0xa0));
        assert_eq!(dark_bricks.running_not_ready.border, Some(dark.ui.color_warning));
        assert_eq!(dark_bricks.waiting.fill, RgbaColor::new(0xff, 0x98, 0x00, 0x90));
        assert_eq!(dark_bricks.waiting.border, Some(dark.ui.color_warning));
        assert_eq!(dark_bricks.terminated.fill, RgbaColor::TRANSPARENT);
        assert_eq!(dark_bricks.terminated.border, Some(dark.ui.color_terminated));
        assert_eq!(light_bricks.terminated.border, Some(light.ui.color_terminated));
        assert_eq!(dark_bricks.failed.fill, dark.ui.color_error);
        assert_eq!(dark_bricks.failed.icon, Some(BRICK_FAILED_ICON));
        assert_eq!(BRICK_FAILED_ICON.to_hex_string(), "#f3b7b4");
        assert_eq!(dark_bricks.unknown.fill, dark.ui.color_vague);
        assert_eq!(light_bricks.unknown.fill, light.ui.color_vague);
    }

    #[test]
    fn layout_typography_and_z_index_invariants_hold() {
        assert_eq!(TOPBAR_HEIGHT, 40.0);
        assert_eq!(HOTBAR_WIDTH, 75.0);
        assert_eq!(HOTBAR_CELL_SIZE, 40.0);
        assert_eq!(HOTBAR_CELL_MARGIN, 12.0);
        assert_eq!(HOTBAR_CELL_RADIUS, 6.0);
        assert_eq!(STATUS_BAR_HEIGHT, 21.0);
        assert_eq!(SIDEBAR_MIN, 150.0);
        assert_eq!(SIDEBAR_DEFAULT, 200.0);
        assert_eq!(SIDEBAR_MAX, 400.0);
        assert_eq!(DRAWER_MIN, 300.0);
        assert_eq!(DRAWER_DEFAULT, 725.0);
        assert_eq!(DRAWER_MAX_VIEWPORT_RATIO, 0.9);
        assert_eq!(DOCK_MIN, 100.0);
        assert_eq!(DOCK_DEFAULT, 300.0);
        assert_eq!(DOCK_TOP_RESERVED, 122.0);
        assert_eq!(TABLE_ROW_HEIGHT, TABLE_ROW_LINE_HEIGHT + 2.0 * TABLE_ROW_PADDING);
        assert_eq!(TABLE_ROW_HEIGHT, 33.0);
        assert_eq!(CATALOG_ROW_HEIGHT, 36.0);
        assert_eq!(WINDOW_DEFAULT_WIDTH, 1440.0);
        assert_eq!(WINDOW_DEFAULT_HEIGHT, 900.0);
        assert_eq!(WINDOW_MIN_WIDTH, 700.0);
        assert_eq!(WINDOW_MIN_HEIGHT, 500.0);
        assert_eq!(UNIT, 8.0);
        assert_eq!(BORDER_RADIUS, 3.0);

        assert_eq!(typography::BUNDLED_TERMINAL_FONTS.len(), 8);
        assert_eq!(typography::BUNDLED_TERMINAL_FONTS[0], typography::FONT_TERMINAL_DEFAULT);

        const {
            assert!(SIDEBAR_MIN < SIDEBAR_DEFAULT && SIDEBAR_DEFAULT < SIDEBAR_MAX);
            assert!(DRAWER_MIN < DRAWER_DEFAULT);
            assert!(DOCK_MIN < DOCK_DEFAULT);
            assert!(WINDOW_MIN_WIDTH < WINDOW_DEFAULT_WIDTH);
            assert!(WINDOW_MIN_HEIGHT < WINDOW_DEFAULT_HEIGHT);
            assert!(typography::FONT_SIZE_TERMINAL_MIN <= typography::FONT_SIZE_TERMINAL_DEFAULT);
            assert!(typography::FONT_SIZE_TERMINAL_DEFAULT <= typography::FONT_SIZE_TERMINAL_MAX);
            assert!(z_index::MAIN_LAYOUT < z_index::TOPBAR);
            assert!(z_index::TOPBAR < z_index::RESIZING_ANCHOR);
            assert!(z_index::RESIZING_ANCHOR < z_index::SETTING_LAYOUT);
            assert!(z_index::SETTING_LAYOUT < z_index::DRAWER);
            assert!(z_index::DRAWER < z_index::KUBE_OBJECT_DETAILS);
            assert!(z_index::KUBE_OBJECT_DETAILS < z_index::DIALOG);
            assert!(z_index::DIALOG < z_index::SELECT_PORTAL);
            assert!(z_index::SELECT_PORTAL < z_index::SIDEBAR_HOVER);
            assert!(z_index::SIDEBAR_HOVER < z_index::LOADING_OVERLAY);
            assert!(z_index::LOADING_OVERLAY < z_index::NOTIFICATIONS);
        }
    }

    #[test]
    fn serde_round_trip_and_upstream_aliases() {
        // Canonical serialization
        assert_eq!(serde_json::to_string(&LensThemeId::Dark).unwrap(), "\"lens-dark\"");
        assert_eq!(serde_json::to_string(&LensThemeId::Light).unwrap(), "\"lens-light\"");
        assert_eq!(serde_json::to_string(&ThemePreference::System).unwrap(), "\"system\"");
        assert_eq!(
            serde_json::to_string(&TerminalThemePreference::MatchLens).unwrap(),
            "\"\""
        );

        // Upstream OpenLens aliases ("Dark", "Light", "system", "")
        assert_eq!(serde_json::from_str::<LensThemeId>("\"Dark\"").unwrap(), LensThemeId::Dark);
        assert_eq!(serde_json::from_str::<LensThemeId>("\"Light\"").unwrap(), LensThemeId::Light);
        assert_eq!(serde_json::from_str::<ThemePreference>("\"Dark\"").unwrap(), ThemePreference::Dark);
        assert_eq!(serde_json::from_str::<ThemePreference>("\"Light\"").unwrap(), ThemePreference::Light);
        assert_eq!(
            serde_json::from_str::<ThemePreference>("\"System\"").unwrap(),
            ThemePreference::System
        );
        assert_eq!(
            serde_json::from_str::<TerminalThemePreference>("\"\"").unwrap(),
            TerminalThemePreference::MatchLens
        );
        assert_eq!(
            serde_json::from_str::<TerminalThemePreference>("\"Dark\"").unwrap(),
            TerminalThemePreference::Dark
        );
        assert_eq!(
            serde_json::from_str::<TerminalThemePreference>("\"Light\"").unwrap(),
            TerminalThemePreference::Light
        );

        // Full LensTheme round-trip
        for theme in [LensTheme::dark(), LensTheme::light()] {
            let json = serde_json::to_string(&theme).expect("serialize LensTheme");
            let decoded: LensTheme = serde_json::from_str(&json).expect("deserialize LensTheme");
            assert_eq!(decoded, theme);
        }
    }

    #[test]
    fn hardening_custom_terminal_pod_scheduled_and_strict_hex_ascii_trim() {
        // 1. Custom LensTheme.terminal preserved on TerminalThemePreference::MatchLens
        let mut custom = LensTheme::dark();
        let custom_bg = RgbaColor::rgb(0x11, 0x22, 0x33);
        custom.terminal.background = custom_bg;
        assert_eq!(
            custom.resolve_terminal(TerminalThemePreference::MatchLens),
            custom.terminal
        );
        assert_eq!(
            custom.resolve_terminal(TerminalThemePreference::MatchLens).background,
            custom_bg
        );
        assert_eq!(
            custom.resolve_terminal(TerminalThemePreference::Dark),
            AnsiPalette::dark()
        );
        assert_eq!(
            custom.resolve_terminal(TerminalThemePreference::Light),
            AnsiPalette::light()
        );

        // 2. K8s PodCondition.type = "PodScheduled" and CSS class "pod-scheduled" -> Scheduled
        assert_eq!(
            WorkloadStatusKind::from_status_str("PodScheduled"),
            WorkloadStatusKind::Scheduled
        );
        assert_eq!(
            WorkloadStatusKind::from_status_str("pod-scheduled"),
            WorkloadStatusKind::Scheduled
        );
        assert_eq!(
            WorkloadStatusKind::from_status_str("pod_scheduled"),
            WorkloadStatusKind::Scheduled
        );

        // 3. CSS-standard ASCII whitespace trimmed; Unicode/control whitespace cleanly rejected
        assert_eq!(
            RgbaColor::from_hex("  \t\r\n#cd3734 \t\n ").unwrap(),
            RgbaColor::rgb(0xcd, 0x37, 0x34)
        );
        for bad in [
            "\u{00a0}#123456\u{00a0}",
            "\u{3000}#123456\u{3000}",
            "\x0b#123456\x0b",
            "\x0c#123456\x0c",
        ] {
            assert!(
                matches!(RgbaColor::from_hex(bad), Err(ColorParseError::MissingHashPrefix(_))),
                "expected MissingHashPrefix for {bad:?}"
            );
        }
        for bad in ["#123456\u{00a0}", "#123456\u{3000}", "#123456\x0b", "#123456\x0c"] {
            assert!(
                matches!(RgbaColor::from_hex(bad), Err(ColorParseError::InvalidLength { .. })),
                "expected InvalidLength for {bad:?}"
            );
        }
    }
}
