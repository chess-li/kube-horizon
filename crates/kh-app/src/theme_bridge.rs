//! Bridge converting `kh_core::LensTheme` (110 UI + 21 ANSI tokens) to GPUI `Hsla`/`Rgba`.

use gpui_kit::{Hsla, Rgba};
use kh_core::{AnsiPalette, LensTheme, LensThemeId, RgbaColor, StatusSeverity, ThemePreference};

/// Converts a `kh_core::RgbaColor` into a GPUI `Hsla`.
#[inline]
pub fn to_hsla(c: RgbaColor) -> Hsla {
    Rgba {
        r: f32::from(c.r) / 255.0,
        g: f32::from(c.g) / 255.0,
        b: f32::from(c.b) / 255.0,
        a: f32::from(c.a) / 255.0,
    }
    .into()
}

/// Resolved semantic color bundle for GPUI rendering, strictly backed by `LensTheme`.
#[derive(Debug, Clone)]
pub struct ThemeColors {
    pub theme_id: LensThemeId,
    pub theme: LensTheme,
}

impl ThemeColors {
    pub fn from_preference(pref: ThemePreference, os_is_dark: bool) -> Self {
        let theme_id = pref.resolve(os_is_dark);
        Self::from_id(theme_id)
    }

    pub fn from_id(theme_id: LensThemeId) -> Self {
        let theme = match theme_id {
            LensThemeId::Dark => LensTheme::dark(),
            LensThemeId::Light => LensTheme::light(),
        };
        Self { theme_id, theme }
    }

    pub fn is_dark(&self) -> bool {
        self.theme_id.is_dark()
    }

    pub fn ansi(&self) -> &AnsiPalette {
        &self.theme.terminal
    }

    pub fn main_bg(&self) -> Hsla {
        to_hsla(self.theme.ui.main_background)
    }

    pub fn secondary_bg(&self) -> Hsla {
        to_hsla(self.theme.ui.secondary_background)
    }

    pub fn content_bg(&self) -> Hsla {
        to_hsla(self.theme.ui.content_color)
    }

    pub fn layout_bg(&self) -> Hsla {
        to_hsla(self.theme.ui.layout_background)
    }

    pub fn sidebar_bg(&self) -> Hsla {
        to_hsla(self.theme.ui.sidebar_background)
    }

    pub fn sidebar_active(&self) -> Hsla {
        to_hsla(self.theme.ui.sidebar_active_color)
    }

    pub fn sidebar_hover(&self) -> Hsla {
        to_hsla(self.theme.ui.sidebar_item_hover_background)
    }

    pub fn topbar_bg(&self) -> Hsla {
        to_hsla(self.theme.ui.secondary_background)
    }

    pub fn header_bg(&self) -> Hsla {
        to_hsla(self.theme.ui.table_header_background)
    }

    pub fn table_stripe(&self) -> Hsla {
        to_hsla(self.theme.ui.table_bgc_stripe)
    }

    pub fn table_selected(&self) -> Hsla {
        to_hsla(self.theme.ui.table_bgc_selected)
    }

    pub fn dock_head_bg(&self) -> Hsla {
        to_hsla(self.theme.ui.dock_head_background)
    }

    pub fn dock_tab_active_bg(&self) -> Hsla {
        to_hsla(self.theme.ui.dock_tab_active_background)
    }

    pub fn logs_bg(&self) -> Hsla {
        to_hsla(self.theme.ui.logs_background)
    }

    pub fn logs_fg(&self) -> Hsla {
        to_hsla(self.theme.ui.logs_foreground)
    }

    pub fn dialog_bg(&self) -> Hsla {
        if self.is_dark() {
            to_hsla(self.theme.ui.secondary_background)
        } else {
            to_hsla(self.theme.ui.dialog_background)
        }
    }

    pub fn dialog_header_bg(&self) -> Hsla {
        to_hsla(self.theme.ui.dialog_header_background)
    }

    pub fn dialog_footer_bg(&self) -> Hsla {
        to_hsla(self.theme.ui.dialog_footer_background)
    }

    pub fn drawer_subtitle_bg(&self) -> Hsla {
        to_hsla(self.theme.ui.drawer_subtitle_background)
    }

    pub fn input_bg(&self) -> Hsla {
        to_hsla(self.theme.ui.input_control_background)
    }

    pub fn input_border(&self) -> Hsla {
        to_hsla(self.theme.ui.input_control_border)
    }

    pub fn button_primary_bg(&self) -> Hsla {
        to_hsla(self.theme.ui.button_primary_background)
    }

    pub fn button_default_bg(&self) -> Hsla {
        to_hsla(self.theme.ui.button_default_background)
    }

    pub fn hotbar_bg(&self) -> Hsla {
        to_hsla(self.theme.ui.cluster_menu_background)
    }

    pub fn hotbar_cell_bg(&self) -> Hsla {
        to_hsla(self.theme.ui.cluster_menu_cell_background)
    }

    pub fn hotbar_cell_outline(&self) -> Hsla {
        to_hsla(self.theme.ui.cluster_menu_cell_outline)
    }

    pub fn border(&self) -> Hsla {
        to_hsla(self.theme.ui.border_color)
    }

    pub fn border_faint(&self) -> Hsla {
        to_hsla(self.theme.ui.border_faint_color)
    }

    pub fn text_primary(&self) -> Hsla {
        to_hsla(self.theme.ui.text_color_primary)
    }

    pub fn text_secondary(&self) -> Hsla {
        to_hsla(self.theme.ui.text_color_secondary)
    }

    pub fn text_accent(&self) -> Hsla {
        to_hsla(self.theme.ui.text_color_accent)
    }

    pub fn text_dim(&self) -> Hsla {
        to_hsla(self.theme.ui.text_color_dimmed)
    }

    pub fn primary(&self) -> Hsla {
        to_hsla(self.theme.ui.primary)
    }

    pub fn info(&self) -> Hsla {
        to_hsla(self.theme.ui.color_info)
    }

    pub fn ok(&self) -> Hsla {
        to_hsla(self.theme.ui.color_ok)
    }

    pub fn warn(&self) -> Hsla {
        to_hsla(self.theme.ui.color_warning)
    }

    pub fn err(&self) -> Hsla {
        to_hsla(self.theme.ui.color_error)
    }

    pub fn soft(&self) -> Hsla {
        to_hsla(self.theme.ui.color_soft_error)
    }

    pub fn terminated(&self) -> Hsla {
        to_hsla(self.theme.ui.color_terminated)
    }

    pub fn hover_bg(&self) -> Hsla {
        if self.is_dark() {
            Rgba { r: 1.0, g: 1.0, b: 1.0, a: 0.06 }.into()
        } else {
            Rgba { r: 0.0, g: 0.0, b: 0.0, a: 0.05 }.into()
        }
    }

    pub fn active_row_bg(&self) -> Hsla {
        let c = self.theme.ui.primary;
        Rgba {
            r: f32::from(c.r) / 255.0,
            g: f32::from(c.g) / 255.0,
            b: f32::from(c.b) / 255.0,
            a: if self.is_dark() { 0.22 } else { 0.14 },
        }
        .into()
    }

    pub fn panel_elevated(&self) -> Hsla {
        to_hsla(self.theme.ui.layout_tabs_background)
    }

    pub fn severity_color(&self, sev: StatusSeverity) -> Hsla {
        match sev {
            StatusSeverity::Ok => self.ok(),
            StatusSeverity::Info => self.info(),
            StatusSeverity::Warning => self.warn(),
            StatusSeverity::Error => self.err(),
            StatusSeverity::Terminated => self.terminated(),
            StatusSeverity::Unknown => self.text_dim(),
        }
    }

    pub fn terminal_bg(&self) -> Hsla {
        to_hsla(self.theme.terminal.background)
    }

    pub fn terminal_fg(&self) -> Hsla {
        to_hsla(self.theme.terminal.foreground)
    }

    pub fn overlay_scrim(&self) -> Hsla {
        Rgba {
            r: 0.0,
            g: 0.0,
            b: 0.0,
            a: if self.is_dark() { 0.55 } else { 0.35 },
        }
        .into()
    }

    /// Synchronizes `gpui_kit::component::Theme` mode and palette tokens with the active `LensTheme`
    /// so built-in `Button`, `Input`, `Editor`, and scrollbar widgets match Dark/Light Lens themes.
    pub fn sync_gpui_theme(&self, cx: &mut gpui_kit::App) {
        use gpui_kit::component::{Theme, ThemeMode};
        let mode = if self.is_dark() {
            ThemeMode::Dark
        } else {
            ThemeMode::Light
        };
        Theme::change(mode, None, cx);
        let t = Theme::global_mut(cx);
        let c = &mut t.colors;
        c.background = self.main_bg();
        c.foreground = self.text_primary();
        c.border = self.border();
        c.input = self.input_border();
        c.popover = self.dialog_bg();
        c.popover_foreground = self.text_primary();
        c.muted = self.secondary_bg();
        c.muted_foreground = self.text_secondary();
        c.secondary = self.button_default_bg();
        c.secondary_foreground = self.text_primary();
        c.accent = self.hover_bg();
        c.accent_foreground = self.text_primary();
        c.list_hover = self.hover_bg();
        c.primary = self.primary();
        c.primary_foreground = gpui_kit::white();
        c.caret = self.text_primary();
        c.button = self.button_default_bg();
        c.button_foreground = self.text_primary();
        c.button_hover = self.hover_bg();
        c.button_active = self.active_row_bg();
        c.button_primary = self.primary();
        c.button_primary_foreground = gpui_kit::white();
        c.button_primary_hover = self.primary();
        c.button_primary_active = self.primary();
        c.danger = self.err();
        c.danger_foreground = gpui_kit::white();
        c.warning = self.warn();
        c.success = self.ok();
        c.info = self.info();
    }
}
