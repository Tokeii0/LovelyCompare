//! GPUI Kit 1.1 theme synchronization and semantic diff color helpers for all 4 built-in themes:
//! `PrecisionDark` (default), `PrecisionLight`, `WarmPaper`, and `WarmCharcoal`.

use gpui_kit::component::theme::{Theme, ThemeMode};
use gpui_kit::{App, Hsla, px, rgba};
use lc_core::{RgbaColor, SyntaxPalette, ThemeId, ThemePalette};

/// Convert an `lc_core::RgbaColor` into GPUI's `Hsla`.
#[inline]
pub fn rgba_to_hsla(color: RgbaColor) -> Hsla {
    rgba(color.to_u32_rgba()).into()
}

/// GPUI-ready 12-role semantic syntax highlighting colors derived from `lc_core::SyntaxPalette`.
#[derive(Debug, Clone, Copy)]
pub struct SyntaxThemeColors {
    pub keyword: Hsla,
    pub control_flow: Hsla,
    pub string: Hsla,
    pub number: Hsla,
    pub comment: Hsla,
    pub function: Hsla,
    pub type_name: Hsla,
    pub constant: Hsla,
    pub operator: Hsla,
    pub attribute: Hsla,
    pub variable: Hsla,
    pub punctuation: Hsla,
}

impl SyntaxThemeColors {
    pub fn from_theme_id(theme_id: ThemeId) -> Self {
        Self::from_palette(SyntaxPalette::for_theme(theme_id))
    }

    pub fn from_palette(p: SyntaxPalette) -> Self {
        Self {
            keyword: rgba_to_hsla(p.keyword),
            control_flow: rgba_to_hsla(p.control_flow),
            string: rgba_to_hsla(p.string),
            number: rgba_to_hsla(p.number),
            comment: rgba_to_hsla(p.comment),
            function: rgba_to_hsla(p.function),
            type_name: rgba_to_hsla(p.type_name),
            constant: rgba_to_hsla(p.constant),
            operator: rgba_to_hsla(p.operator),
            attribute: rgba_to_hsla(p.attribute),
            variable: rgba_to_hsla(p.variable),
            punctuation: rgba_to_hsla(p.punctuation),
        }
    }
}

/// Complete GPUI-ready semantic color set derived from `lc_core::ThemePalette`.
///
/// Exposed to the desktop shell and all Wave 3B comparison views so every surface,
/// hairline border, diff highlight, Bezier ribbon, and minimap marker stays strictly
/// inside the active theme's neutral ramp.
#[derive(Debug, Clone, Copy)]
pub struct DiffThemeColors {
    pub id: ThemeId,
    pub is_dark: bool,

    // Surfaces (ordered by elevation)
    pub surface_window: Hsla,
    pub surface_titlebar: Hsla,
    pub surface_toolbar: Hsla,
    pub surface_sidebar: Hsla,
    pub surface_panel: Hsla,
    pub surface_editor: Hsla,
    pub surface_gutter: Hsla,
    pub surface_elevated: Hsla,
    pub surface_statusbar: Hsla,
    pub surface_hover: Hsla,
    pub surface_active: Hsla,
    pub selection_bg: Hsla,

    // Hairline borders & focus
    pub border_default: Hsla,
    pub border_subtle: Hsla,
    pub border_strong: Hsla,
    pub focus_ring: Hsla,

    // Text hierarchy (3 quiet roles + disabled/inverse)
    pub text_primary: Hsla,
    pub text_secondary: Hsla,
    pub text_muted: Hsla,
    pub text_disabled: Hsla,
    pub text_inverse: Hsla,

    // Single disciplined accent + muted semantic states
    pub accent: Hsla,
    pub accent_hover: Hsla,
    pub accent_subtle: Hsla,
    pub accent_fg: Hsla,
    pub info: Hsla,
    pub success: Hsla,
    pub warning: Hsla,
    pub danger: Hsla,

    // Diff semantic tokens: Deleted / Removed
    pub del_bg: Hsla,
    pub del_word: Hsla,
    pub del_fg: Hsla,
    pub del_gutter: Hsla,

    // Diff semantic tokens: Added
    pub add_bg: Hsla,
    pub add_word: Hsla,
    pub add_fg: Hsla,
    pub add_gutter: Hsla,

    // Diff semantic tokens: Modified
    pub mod_bg: Hsla,
    pub mod_word: Hsla,
    pub mod_fg: Hsla,
    pub mod_gutter: Hsla,

    // Diff semantic tokens: Moved code block
    pub move_bg: Hsla,
    pub move_word: Hsla,
    pub move_fg: Hsla,
    pub move_gutter: Hsla,

    // Diff semantic tokens: 3-way conflict & alignment filler
    pub conflict_bg: Hsla,
    pub conflict_fg: Hsla,
    pub conflict_border: Hsla,
    pub empty_hatch: Hsla,

    // Bezier connector ribbons & Global Diff Minimap
    pub ribbon_add: Hsla,
    pub ribbon_del: Hsla,
    pub ribbon_mod: Hsla,
    pub ribbon_move: Hsla,
    pub ribbon_conflict: Hsla,
    pub minimap_bg: Hsla,
    pub minimap_viewport: Hsla,

    // AST / syntax accents
    pub ast_symbol: Hsla,
    pub ast_comment_muted: Hsla,

    // Universal 12-role syntax highlighting tokens
    pub syntax: SyntaxThemeColors,
}

impl DiffThemeColors {
    pub fn from_theme_id(theme_id: ThemeId) -> Self {
        Self::from_palette(theme_id.palette())
    }

    pub fn from_palette(p: ThemePalette) -> Self {
        Self {
            id: p.id,
            is_dark: p.is_dark,

            surface_window: rgba_to_hsla(p.window_bg),
            surface_titlebar: rgba_to_hsla(p.title_bar_bg),
            surface_toolbar: rgba_to_hsla(p.toolbar_bg),
            surface_sidebar: rgba_to_hsla(p.sidebar_bg),
            surface_panel: rgba_to_hsla(p.panel_bg),
            surface_editor: rgba_to_hsla(p.editor_bg),
            surface_gutter: rgba_to_hsla(p.gutter_bg),
            surface_elevated: rgba_to_hsla(p.elevated_bg),
            surface_statusbar: rgba_to_hsla(p.status_bar_bg),
            surface_hover: rgba_to_hsla(p.hover_bg),
            surface_active: rgba_to_hsla(p.active_bg),
            selection_bg: rgba_to_hsla(p.selection_bg),

            border_default: rgba_to_hsla(p.border),
            border_subtle: rgba_to_hsla(p.border_subtle),
            border_strong: rgba_to_hsla(p.border_strong),
            focus_ring: rgba_to_hsla(p.focus_ring),

            text_primary: rgba_to_hsla(p.text_primary),
            text_secondary: rgba_to_hsla(p.text_secondary),
            text_muted: rgba_to_hsla(p.text_muted),
            text_disabled: rgba_to_hsla(p.text_disabled),
            text_inverse: rgba_to_hsla(p.text_inverse),

            accent: rgba_to_hsla(p.accent),
            accent_hover: rgba_to_hsla(p.accent_hover),
            accent_subtle: rgba_to_hsla(p.accent_subtle),
            accent_fg: rgba_to_hsla(p.accent_foreground),
            info: rgba_to_hsla(p.info),
            success: rgba_to_hsla(p.success),
            warning: rgba_to_hsla(p.warning),
            danger: rgba_to_hsla(p.danger),

            del_bg: rgba_to_hsla(p.diff_del_bg),
            del_word: rgba_to_hsla(p.diff_del_inline_bg),
            del_fg: rgba_to_hsla(p.diff_del_fg),
            del_gutter: rgba_to_hsla(p.diff_del_gutter),

            add_bg: rgba_to_hsla(p.diff_add_bg),
            add_word: rgba_to_hsla(p.diff_add_inline_bg),
            add_fg: rgba_to_hsla(p.diff_add_fg),
            add_gutter: rgba_to_hsla(p.diff_add_gutter),

            mod_bg: rgba_to_hsla(p.diff_mod_bg),
            mod_word: rgba_to_hsla(p.diff_mod_inline_bg),
            mod_fg: rgba_to_hsla(p.diff_mod_fg),
            mod_gutter: rgba_to_hsla(p.diff_mod_gutter),

            move_bg: rgba_to_hsla(p.diff_move_bg),
            move_word: rgba_to_hsla(p.diff_move_inline_bg),
            move_fg: rgba_to_hsla(p.diff_move_fg),
            move_gutter: rgba_to_hsla(p.diff_move_gutter),

            conflict_bg: rgba_to_hsla(p.diff_conflict_bg),
            conflict_fg: rgba_to_hsla(p.diff_conflict_fg),
            conflict_border: rgba_to_hsla(p.diff_conflict_border),
            empty_hatch: rgba_to_hsla(p.diff_empty_hatch),

            ribbon_add: rgba_to_hsla(p.ribbon_add),
            ribbon_del: rgba_to_hsla(p.ribbon_del),
            ribbon_mod: rgba_to_hsla(p.ribbon_mod),
            ribbon_move: rgba_to_hsla(p.ribbon_move),
            ribbon_conflict: rgba_to_hsla(p.ribbon_conflict),
            minimap_bg: rgba_to_hsla(p.minimap_bg),
            minimap_viewport: rgba_to_hsla(p.minimap_viewport),

            ast_symbol: rgba_to_hsla(p.ast_symbol),
            ast_comment_muted: rgba_to_hsla(p.ast_comment_muted),

            syntax: SyntaxThemeColors::from_palette(p.syntax),
        }
    }

    /// Overlay backdrop scrim used behind floating modals and command palette.
    pub fn modal_scrim(&self) -> Hsla {
        if self.is_dark {
            rgba(0x0000_0088).into()
        } else {
            rgba(0x1014_1C52).into()
        }
    }
}

/// Synchronize a `ThemeId` into `gpui_kit::component::theme::Theme` and return its [`DiffThemeColors`].
///
/// Follows the GPUI Kit 1.1 `Theme::update` contract:
/// 1. `Theme::change(mode, None, cx)` first loads the light/dark base.
/// 2. `Theme::update(cx, |theme| ...)` applies our exact neutral ramp and semantic colors so
///    `ThemeTokens`, `gpui-base` scrollbars/resize handles, and all open windows stay in sync.
pub fn apply_theme(theme_id: ThemeId, cx: &mut App) -> DiffThemeColors {
    let colors = DiffThemeColors::from_theme_id(theme_id);
    let mode = if colors.is_dark {
        ThemeMode::Dark
    } else {
        ThemeMode::Light
    };

    Theme::change(mode, None, cx);
    Theme::update(cx, |theme| {
        theme.colors.background = colors.surface_window;
        theme.colors.foreground = colors.text_primary;
        theme.colors.muted = colors.surface_panel;
        theme.colors.muted_foreground = colors.text_secondary;
        theme.colors.border = colors.border_default;
        theme.colors.input = colors.border_strong;
        theme.colors.accent = colors.surface_hover;
        theme.colors.accent_foreground = colors.text_primary;

        theme.colors.primary = colors.accent;
        theme.colors.primary_hover = colors.accent_hover;
        theme.colors.primary_active = colors.accent;
        theme.colors.primary_foreground = colors.accent_fg;

        theme.colors.secondary = colors.surface_elevated;
        theme.colors.secondary_hover = colors.surface_hover;
        theme.colors.secondary_active = colors.surface_active;
        theme.colors.secondary_foreground = colors.text_primary;

        // `gpui-component` 1.1 `Button` reads `button_*` tokens directly (reconciled by `Theme::update`).
        theme.colors.button = colors.surface_panel;
        theme.colors.button_hover = colors.surface_hover;
        theme.colors.button_active = colors.surface_active;
        theme.colors.button_foreground = colors.text_primary;

        theme.colors.button_primary = colors.accent;
        theme.colors.button_primary_hover = colors.accent_hover;
        theme.colors.button_primary_active = colors.accent;
        theme.colors.button_primary_foreground = colors.accent_fg;

        theme.colors.button_secondary = colors.surface_elevated;
        theme.colors.button_secondary_hover = colors.surface_hover;
        theme.colors.button_secondary_active = colors.surface_active;
        theme.colors.button_secondary_foreground = colors.text_primary;

        theme.colors.button_danger = colors.danger;
        theme.colors.button_danger_hover = colors.danger;
        theme.colors.button_danger_active = colors.danger;
        theme.colors.button_danger_foreground = colors.accent_fg;

        theme.colors.button_warning = colors.warning;
        theme.colors.button_warning_hover = colors.warning;
        theme.colors.button_warning_active = colors.warning;
        theme.colors.button_warning_foreground = colors.text_inverse;

        theme.colors.button_success = colors.success;
        theme.colors.button_success_hover = colors.success;
        theme.colors.button_success_active = colors.success;
        theme.colors.button_success_foreground = colors.accent_fg;

        theme.colors.button_info = colors.info;
        theme.colors.button_info_hover = colors.info;
        theme.colors.button_info_active = colors.info;
        theme.colors.button_info_foreground = colors.accent_fg;

        theme.colors.title_bar = colors.surface_titlebar;
        theme.colors.title_bar_border = colors.border_default;
        theme.colors.sidebar = colors.surface_sidebar;
        theme.colors.sidebar_border = colors.border_default;
        theme.colors.sidebar_foreground = colors.text_primary;
        theme.colors.sidebar_accent = colors.surface_hover;
        theme.colors.sidebar_accent_foreground = colors.text_primary;
        theme.colors.sidebar_primary = colors.accent;
        theme.colors.sidebar_primary_foreground = colors.accent_fg;

        theme.colors.status_bar = colors.surface_statusbar;
        theme.colors.status_bar_border = colors.border_default;

        theme.colors.tab_bar = colors.surface_titlebar;
        theme.colors.tab_bar_segmented = colors.surface_panel;
        theme.colors.tab = colors.surface_titlebar;
        theme.colors.tab_foreground = colors.text_secondary;
        theme.colors.tab_active = colors.surface_editor;
        theme.colors.tab_active_foreground = colors.text_primary;

        theme.colors.list = colors.surface_sidebar;
        theme.colors.list_hover = colors.surface_hover;
        theme.colors.list_active = colors.accent_subtle;
        theme.colors.list_active_border = colors.accent;
        theme.colors.list_even = colors.surface_panel;
        theme.colors.list_head = colors.surface_toolbar;

        theme.colors.table = colors.surface_editor;
        theme.colors.table_head = colors.surface_toolbar;
        theme.colors.table_head_foreground = colors.text_secondary;
        theme.colors.table_hover = colors.surface_hover;
        theme.colors.table_active = colors.accent_subtle;
        theme.colors.table_active_border = colors.accent;
        theme.colors.table_even = colors.surface_panel;
        theme.colors.table_row_border = colors.border_subtle;

        theme.colors.popover = colors.surface_elevated;
        theme.colors.popover_foreground = colors.text_primary;

        theme.colors.ring = colors.focus_ring;
        theme.colors.selection = colors.selection_bg;
        theme.colors.caret = colors.accent;

        theme.colors.info = colors.info;
        theme.colors.success = colors.success;
        theme.colors.warning = colors.warning;
        theme.colors.danger = colors.danger;

        theme.colors.scrollbar = colors.surface_editor;
        theme.colors.scrollbar_thumb = colors.border_strong;
        theme.colors.scrollbar_thumb_hover = colors.text_muted;

        theme.radius = px(6.);
        theme.radius_lg = px(8.);
    });

    colors
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_four_themes_build_diff_theme_colors() {
        for theme_id in ThemeId::ALL {
            let colors = DiffThemeColors::from_theme_id(theme_id);
            assert_eq!(colors.id, theme_id);
            assert_eq!(colors.is_dark, theme_id.is_dark());
            assert_ne!(colors.surface_window, colors.text_primary);
            assert_ne!(colors.add_gutter, colors.del_gutter);
            assert_ne!(colors.mod_gutter, colors.move_gutter);
            assert_ne!(colors.syntax.keyword, colors.syntax.string);
            assert_ne!(colors.syntax.comment, colors.surface_editor);
        }
    }
}
