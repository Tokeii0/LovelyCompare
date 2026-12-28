use serde::{Deserialize, Serialize};

use crate::error::{CoreError, CoreResult};
use crate::i18n::{Locale, tr};

/// Built-in visual themes for LovelyCompare (Scheme A Precision Graphite + Scheme C Warm Eye-Care).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ThemeId {
    #[default]
    PrecisionDark,
    PrecisionLight,
    WarmPaper,
    WarmCharcoal,
}

impl ThemeId {
    pub const ALL: [Self; 4] = [
        Self::PrecisionDark,
        Self::PrecisionLight,
        Self::WarmPaper,
        Self::WarmCharcoal,
    ];

    pub const fn id_str(self) -> &'static str {
        match self {
            Self::PrecisionDark => "precision_dark",
            Self::PrecisionLight => "precision_light",
            Self::WarmPaper => "warm_paper",
            Self::WarmCharcoal => "warm_charcoal",
        }
    }

    pub const fn is_dark(self) -> bool {
        matches!(self, Self::PrecisionDark | Self::WarmCharcoal)
    }

    pub const fn label_key(self) -> &'static str {
        match self {
            Self::PrecisionDark => "theme.precision_dark",
            Self::PrecisionLight => "theme.precision_light",
            Self::WarmPaper => "theme.warm_paper",
            Self::WarmCharcoal => "theme.warm_charcoal",
        }
    }

    pub fn display_name(self, locale: Locale) -> &'static str {
        tr(locale, self.label_key())
    }

    /// Cycle to the next theme in order.
    pub const fn next(self) -> Self {
        match self {
            Self::PrecisionDark => Self::PrecisionLight,
            Self::PrecisionLight => Self::WarmPaper,
            Self::WarmPaper => Self::WarmCharcoal,
            Self::WarmCharcoal => Self::PrecisionDark,
        }
    }

    /// Return the full semantic color palette for this theme.
    pub const fn palette(self) -> ThemePalette {
        match self {
            Self::PrecisionDark => ThemePalette::precision_dark(),
            Self::PrecisionLight => ThemePalette::precision_light(),
            Self::WarmPaper => ThemePalette::warm_paper(),
            Self::WarmCharcoal => ThemePalette::warm_charcoal(),
        }
    }
}

/// UI-framework-independent sRGBA color token (`0..=255` channels).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct RgbaColor {
    pub r: u8,
    pub g: u8,
    pub b: u8,
    pub a: u8,
}

impl RgbaColor {
    pub const fn rgb(r: u8, g: u8, b: u8) -> Self {
        Self { r, g, b, a: 255 }
    }

    pub const fn rgba(r: u8, g: u8, b: u8, a: u8) -> Self {
        Self { r, g, b, a }
    }

    /// Return this color with a replaced alpha byte (`0..=255`).
    pub const fn with_alpha(self, a: u8) -> Self {
        Self { a, ..self }
    }

    /// Convert to normalized `[r, g, b, a]` floats in `0.0..=1.0`.
    pub fn to_f32_rgba(self) -> [f32; 4] {
        [
            self.r as f32 / 255.0,
            self.g as f32 / 255.0,
            self.b as f32 / 255.0,
            self.a as f32 / 255.0,
        ]
    }

    /// Convert to packed `0xRRGGBBAA` (`u32`) suitable for `gpui::rgba(hex)`.
    pub const fn to_u32_rgba(self) -> u32 {
        ((self.r as u32) << 24)
            | ((self.g as u32) << 16)
            | ((self.b as u32) << 8)
            | (self.a as u32)
    }

    /// Convert to CSS `#RRGGBB` or `rgba(r, g, b, a)` string.
    pub fn to_css(self) -> String {
        if self.a == 255 {
            format!("#{:02X}{:02X}{:02X}", self.r, self.g, self.b)
        } else {
            format!(
                "rgba({}, {}, {}, {:.3})",
                self.r,
                self.g,
                self.b,
                self.a as f32 / 255.0
            )
        }
    }

    /// Parse `#RRGGBB` or `#RRGGBBAA` hex string.
    pub fn from_hex(hex: &str) -> CoreResult<Self> {
        let s = hex.trim().trim_start_matches('#');
        match s.len() {
            6 => {
                let r = u8::from_str_radix(&s[0..2], 16)
                    .map_err(|_| CoreError::InvalidColor(hex.into()))?;
                let g = u8::from_str_radix(&s[2..4], 16)
                    .map_err(|_| CoreError::InvalidColor(hex.into()))?;
                let b = u8::from_str_radix(&s[4..6], 16)
                    .map_err(|_| CoreError::InvalidColor(hex.into()))?;
                Ok(Self::rgb(r, g, b))
            }
            8 => {
                let r = u8::from_str_radix(&s[0..2], 16)
                    .map_err(|_| CoreError::InvalidColor(hex.into()))?;
                let g = u8::from_str_radix(&s[2..4], 16)
                    .map_err(|_| CoreError::InvalidColor(hex.into()))?;
                let b = u8::from_str_radix(&s[4..6], 16)
                    .map_err(|_| CoreError::InvalidColor(hex.into()))?;
                let a = u8::from_str_radix(&s[6..8], 16)
                    .map_err(|_| CoreError::InvalidColor(hex.into()))?;
                Ok(Self::rgba(r, g, b, a))
            }
            _ => Err(CoreError::InvalidColor(hex.into())),
        }
    }

    /// Relative sRGB luminance in `0.0..=1.0` (WCAG 2.1 formula) for contrast checks.
    pub fn relative_luminance(self) -> f64 {
        fn linearize(c: u8) -> f64 {
            let s = c as f64 / 255.0;
            if s <= 0.03928 {
                s / 12.92
            } else {
                ((s + 0.055) / 1.055).powf(2.4)
            }
        }
        0.2126 * linearize(self.r) + 0.7152 * linearize(self.g) + 0.0722 * linearize(self.b)
    }

    /// WCAG contrast ratio between two opaque colors (`1.0..=21.0`).
    pub fn contrast_ratio(self, other: Self) -> f64 {
        let l1 = self.relative_luminance();
        let l2 = other.relative_luminance();
        let (hi, lo) = if l1 >= l2 { (l1, l2) } else { (l2, l1) };
        (hi + 0.05) / (lo + 0.05)
    }

    /// Alpha-composite `self` over an opaque `background` color (standard sRGB source-over).
    pub fn blend_over(self, background: Self) -> Self {
        if self.a == 255 {
            return self;
        }
        let alpha = self.a as f32 / 255.0;
        let inv = 1.0 - alpha;
        let r = (self.r as f32 * alpha + background.r as f32 * inv).round() as u8;
        let g = (self.g as f32 * alpha + background.g as f32 * inv).round() as u8;
        let b = (self.b as f32 * alpha + background.b as f32 * inv).round() as u8;
        Self::rgb(r, g, b)
    }
}

/// Twelve semantic syntax-highlighting token colors tuned per theme for WCAG AA legibility
/// over both `editor_bg` and diff row highlight tints (`add`/`del`/`mod`/`move`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyntaxPalette {
    pub keyword: RgbaColor,
    pub control_flow: RgbaColor,
    pub string: RgbaColor,
    pub number: RgbaColor,
    pub comment: RgbaColor,
    pub function: RgbaColor,
    pub type_name: RgbaColor,
    pub constant: RgbaColor,
    pub operator: RgbaColor,
    pub attribute: RgbaColor,
    pub variable: RgbaColor,
    pub punctuation: RgbaColor,
}

impl SyntaxPalette {
    /// Return all 12 semantic roles paired with their role name (useful for diagnostics and tests).
    pub const fn all_roles(self) -> [(&'static str, RgbaColor); 12] {
        [
            ("keyword", self.keyword),
            ("control_flow", self.control_flow),
            ("string", self.string),
            ("number", self.number),
            ("comment", self.comment),
            ("function", self.function),
            ("type_name", self.type_name),
            ("constant", self.constant),
            ("operator", self.operator),
            ("attribute", self.attribute),
            ("variable", self.variable),
            ("punctuation", self.punctuation),
        ]
    }

    /// Return the curated [`SyntaxPalette`] matching `id`.
    pub const fn for_theme(id: ThemeId) -> Self {
        match id {
            ThemeId::PrecisionDark => Self::precision_dark(),
            ThemeId::PrecisionLight => Self::precision_light(),
            ThemeId::WarmPaper => Self::warm_paper(),
            ThemeId::WarmCharcoal => Self::warm_charcoal(),
        }
    }

    /// Precision Graphite Studio Dark syntax tokens over `#111317`.
    pub const fn precision_dark() -> Self {
        Self {
            keyword: RgbaColor::rgb(0x78, 0xA9, 0xF6),
            control_flow: RgbaColor::rgb(0xD6, 0x96, 0xB4),
            string: RgbaColor::rgb(0x7B, 0xC9, 0x9A),
            number: RgbaColor::rgb(0xE2, 0xAD, 0x6B),
            comment: RgbaColor::rgb(0x82, 0x8D, 0x9E),
            function: RgbaColor::rgb(0x6E, 0xC4, 0xE0),
            type_name: RgbaColor::rgb(0xE5, 0xC5, 0x7A),
            constant: RgbaColor::rgb(0xDF, 0x99, 0x73),
            operator: RgbaColor::rgb(0x9E, 0xB0, 0xC7),
            attribute: RgbaColor::rgb(0x69, 0xC2, 0xB0),
            variable: RgbaColor::rgb(0xDD, 0xE3, 0xEC),
            punctuation: RgbaColor::rgb(0x8E, 0x9A, 0xAB),
        }
    }

    /// Precision Light drafting syntax tokens over `#FFFFFF`.
    pub const fn precision_light() -> Self {
        Self {
            keyword: RgbaColor::rgb(0x1D, 0x56, 0xB8),
            control_flow: RgbaColor::rgb(0x9E, 0x2F, 0x66),
            string: RgbaColor::rgb(0x1B, 0x73, 0x45),
            number: RgbaColor::rgb(0xA3, 0x57, 0x08),
            comment: RgbaColor::rgb(0x5E, 0x69, 0x7A),
            function: RgbaColor::rgb(0x0F, 0x68, 0x87),
            type_name: RgbaColor::rgb(0x7C, 0x53, 0x08),
            constant: RgbaColor::rgb(0xA6, 0x42, 0x1C),
            operator: RgbaColor::rgb(0x47, 0x55, 0x69),
            attribute: RgbaColor::rgb(0x13, 0x6D, 0x63),
            variable: RgbaColor::rgb(0x1E, 0x24, 0x30),
            punctuation: RgbaColor::rgb(0x56, 0x61, 0x73),
        }
    }

    /// Warm Paper letterpress syntax tokens over `#FAF7F0`.
    pub const fn warm_paper() -> Self {
        Self {
            keyword: RgbaColor::rgb(0x27, 0x55, 0x80),
            control_flow: RgbaColor::rgb(0x8C, 0x36, 0x54),
            string: RgbaColor::rgb(0x2B, 0x68, 0x44),
            number: RgbaColor::rgb(0x98, 0x57, 0x12),
            comment: RgbaColor::rgb(0x68, 0x5E, 0x52),
            function: RgbaColor::rgb(0x23, 0x63, 0x73),
            type_name: RgbaColor::rgb(0x78, 0x52, 0x14),
            constant: RgbaColor::rgb(0x9C, 0x41, 0x28),
            operator: RgbaColor::rgb(0x53, 0x4A, 0x3F),
            attribute: RgbaColor::rgb(0x2B, 0x66, 0x5A),
            variable: RgbaColor::rgb(0x2E, 0x28, 0x22),
            punctuation: RgbaColor::rgb(0x62, 0x58, 0x4D),
        }
    }

    /// Warm Charcoal candlelit studio syntax tokens over `#171512`.
    pub const fn warm_charcoal() -> Self {
        Self {
            keyword: RgbaColor::rgb(0x7E, 0xAE, 0xD4),
            control_flow: RgbaColor::rgb(0xD8, 0x96, 0xA6),
            string: RgbaColor::rgb(0x8E, 0xC2, 0x8F),
            number: RgbaColor::rgb(0xE0, 0xAE, 0x6A),
            comment: RgbaColor::rgb(0x96, 0x8C, 0x7E),
            function: RgbaColor::rgb(0x78, 0xBA, 0xC4),
            type_name: RgbaColor::rgb(0xE3, 0xC7, 0x84),
            constant: RgbaColor::rgb(0xDF, 0x96, 0x6E),
            operator: RgbaColor::rgb(0xB5, 0xAA, 0x9B),
            attribute: RgbaColor::rgb(0x7A, 0xB8, 0x9E),
            variable: RgbaColor::rgb(0xE5, 0xDD, 0xD0),
            punctuation: RgbaColor::rgb(0x9E, 0x94, 0x86),
        }
    }
}

/// Complete semantic color palette shared between GPUI views and exported HTML reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThemePalette {
    pub id: ThemeId,
    pub is_dark: bool,

    // Surfaces
    pub window_bg: RgbaColor,
    pub title_bar_bg: RgbaColor,
    pub toolbar_bg: RgbaColor,
    pub sidebar_bg: RgbaColor,
    pub panel_bg: RgbaColor,
    pub editor_bg: RgbaColor,
    pub gutter_bg: RgbaColor,
    pub elevated_bg: RgbaColor,
    pub status_bar_bg: RgbaColor,
    pub hover_bg: RgbaColor,
    pub active_bg: RgbaColor,
    pub selection_bg: RgbaColor,

    // Borders
    pub border: RgbaColor,
    pub border_subtle: RgbaColor,
    pub border_strong: RgbaColor,
    pub focus_ring: RgbaColor,

    // Text
    pub text_primary: RgbaColor,
    pub text_secondary: RgbaColor,
    pub text_muted: RgbaColor,
    pub text_disabled: RgbaColor,
    pub text_inverse: RgbaColor,

    // Accent & Semantic UI
    pub accent: RgbaColor,
    pub accent_hover: RgbaColor,
    pub accent_subtle: RgbaColor,
    pub accent_foreground: RgbaColor,
    pub info: RgbaColor,
    pub success: RgbaColor,
    pub warning: RgbaColor,
    pub danger: RgbaColor,

    // Diff semantics: Added
    pub diff_add_bg: RgbaColor,
    pub diff_add_inline_bg: RgbaColor,
    pub diff_add_fg: RgbaColor,
    pub diff_add_gutter: RgbaColor,

    // Diff semantics: Removed
    pub diff_del_bg: RgbaColor,
    pub diff_del_inline_bg: RgbaColor,
    pub diff_del_fg: RgbaColor,
    pub diff_del_gutter: RgbaColor,

    // Diff semantics: Modified
    pub diff_mod_bg: RgbaColor,
    pub diff_mod_inline_bg: RgbaColor,
    pub diff_mod_fg: RgbaColor,
    pub diff_mod_gutter: RgbaColor,

    // Diff semantics: Moved block (distinct cool teal/cyan tone, never purple)
    pub diff_move_bg: RgbaColor,
    pub diff_move_inline_bg: RgbaColor,
    pub diff_move_fg: RgbaColor,
    pub diff_move_gutter: RgbaColor,

    // Diff semantics: 3-way conflict & alignment filler
    pub diff_conflict_bg: RgbaColor,
    pub diff_conflict_fg: RgbaColor,
    pub diff_conflict_border: RgbaColor,
    pub diff_empty_hatch: RgbaColor,

    // Bezier connector ribbons & Global Diff Minimap
    pub ribbon_add: RgbaColor,
    pub ribbon_del: RgbaColor,
    pub ribbon_mod: RgbaColor,
    pub ribbon_move: RgbaColor,
    pub ribbon_conflict: RgbaColor,
    pub minimap_bg: RgbaColor,
    pub minimap_viewport: RgbaColor,

    // AST & code highlights
    pub ast_symbol: RgbaColor,
    pub ast_comment_muted: RgbaColor,

    // Universal syntax highlighting token palette (12 semantic roles)
    pub syntax: SyntaxPalette,
}

impl ThemePalette {
    /// Scheme A (Default): Precision Graphite Studio — dark low-noise graphite + precision blue accent.
    pub const fn precision_dark() -> Self {
        Self {
            id: ThemeId::PrecisionDark,
            is_dark: true,

            window_bg: RgbaColor::rgb(0x14, 0x16, 0x1A),
            title_bar_bg: RgbaColor::rgb(0x18, 0x1B, 0x20),
            toolbar_bg: RgbaColor::rgb(0x1B, 0x1F, 0x25),
            sidebar_bg: RgbaColor::rgb(0x17, 0x1A, 0x1F),
            panel_bg: RgbaColor::rgb(0x1C, 0x20, 0x26),
            editor_bg: RgbaColor::rgb(0x11, 0x13, 0x17),
            gutter_bg: RgbaColor::rgb(0x15, 0x18, 0x1D),
            elevated_bg: RgbaColor::rgb(0x22, 0x27, 0x2F),
            status_bar_bg: RgbaColor::rgb(0x16, 0x19, 0x1E),
            hover_bg: RgbaColor::rgb(0x25, 0x2B, 0x34),
            active_bg: RgbaColor::rgb(0x2B, 0x33, 0x3F),
            selection_bg: RgbaColor::rgba(0x3B, 0x82, 0xF6, 0x45),

            border: RgbaColor::rgb(0x2A, 0x2F, 0x38),
            border_subtle: RgbaColor::rgb(0x20, 0x24, 0x2C),
            border_strong: RgbaColor::rgb(0x3D, 0x45, 0x52),
            focus_ring: RgbaColor::rgb(0x4C, 0x8D, 0xF7),

            text_primary: RgbaColor::rgb(0xE6, 0xEA, 0xF0),
            text_secondary: RgbaColor::rgb(0xA4, 0xAE, 0xBC),
            text_muted: RgbaColor::rgb(0x70, 0x7A, 0x8A),
            text_disabled: RgbaColor::rgb(0x4E, 0x56, 0x64),
            text_inverse: RgbaColor::rgb(0x0E, 0x11, 0x16),

            accent: RgbaColor::rgb(0x3B, 0x82, 0xF6),
            accent_hover: RgbaColor::rgb(0x52, 0x94, 0xF9),
            accent_subtle: RgbaColor::rgba(0x3B, 0x82, 0xF6, 0x26),
            accent_foreground: RgbaColor::rgb(0xFF, 0xFF, 0xFF),
            info: RgbaColor::rgb(0x38, 0x98, 0xE6),
            success: RgbaColor::rgb(0x2E, 0xB8, 0x72),
            warning: RgbaColor::rgb(0xE0, 0x9F, 0x3E),
            danger: RgbaColor::rgb(0xE0, 0x5A, 0x5A),

            diff_add_bg: RgbaColor::rgba(0x22, 0x9E, 0x62, 0x26),
            diff_add_inline_bg: RgbaColor::rgba(0x2E, 0xB8, 0x72, 0x52),
            diff_add_fg: RgbaColor::rgb(0x63, 0xD9, 0x9A),
            diff_add_gutter: RgbaColor::rgb(0x2E, 0xB8, 0x72),

            diff_del_bg: RgbaColor::rgba(0xD9, 0x4E, 0x4E, 0x28),
            diff_del_inline_bg: RgbaColor::rgba(0xE0, 0x5A, 0x5A, 0x54),
            diff_del_fg: RgbaColor::rgb(0xF2, 0x8B, 0x8B),
            diff_del_gutter: RgbaColor::rgb(0xE0, 0x5A, 0x5A),

            diff_mod_bg: RgbaColor::rgba(0xD6, 0x94, 0x2E, 0x24),
            diff_mod_inline_bg: RgbaColor::rgba(0xE0, 0x9F, 0x3E, 0x4E),
            diff_mod_fg: RgbaColor::rgb(0xF2, 0xBE, 0x6B),
            diff_mod_gutter: RgbaColor::rgb(0xE0, 0x9F, 0x3E),

            diff_move_bg: RgbaColor::rgba(0x28, 0x9E, 0xB0, 0x26),
            diff_move_inline_bg: RgbaColor::rgba(0x32, 0xB8, 0xCC, 0x4E),
            diff_move_fg: RgbaColor::rgb(0x6D, 0xD5, 0xE6),
            diff_move_gutter: RgbaColor::rgb(0x32, 0xB8, 0xCC),

            diff_conflict_bg: RgbaColor::rgba(0xE0, 0x6D, 0x3B, 0x2E),
            diff_conflict_fg: RgbaColor::rgb(0xFA, 0x9C, 0x70),
            diff_conflict_border: RgbaColor::rgb(0xE0, 0x6D, 0x3B),
            diff_empty_hatch: RgbaColor::rgba(0x70, 0x7A, 0x8A, 0x1A),

            ribbon_add: RgbaColor::rgba(0x2E, 0xB8, 0x72, 0x58),
            ribbon_del: RgbaColor::rgba(0xE0, 0x5A, 0x5A, 0x58),
            ribbon_mod: RgbaColor::rgba(0xE0, 0x9F, 0x3E, 0x58),
            ribbon_move: RgbaColor::rgba(0x32, 0xB8, 0xCC, 0x60),
            ribbon_conflict: RgbaColor::rgba(0xE0, 0x6D, 0x3B, 0x70),
            minimap_bg: RgbaColor::rgb(0x14, 0x17, 0x1C),
            minimap_viewport: RgbaColor::rgba(0x9B, 0xA7, 0xB8, 0x28),

            ast_symbol: RgbaColor::rgb(0x69, 0xA7, 0xFA),
            ast_comment_muted: RgbaColor::rgb(0x67, 0x72, 0x82),

            syntax: SyntaxPalette::precision_dark(),
        }
    }

    /// Scheme A Light: Precision Light — crisp drafting surfaces with high-contrast slate ink.
    pub const fn precision_light() -> Self {
        Self {
            id: ThemeId::PrecisionLight,
            is_dark: false,

            window_bg: RgbaColor::rgb(0xF4, 0xF6, 0xF8),
            title_bar_bg: RgbaColor::rgb(0xEC, 0xEF, 0xF3),
            toolbar_bg: RgbaColor::rgb(0xF7, 0xF8, 0xFA),
            sidebar_bg: RgbaColor::rgb(0xEE, 0xF1, 0xF5),
            panel_bg: RgbaColor::rgb(0xF9, 0xFA, 0xFB),
            editor_bg: RgbaColor::rgb(0xFF, 0xFF, 0xFF),
            gutter_bg: RgbaColor::rgb(0xF6, 0xF8, 0xFA),
            elevated_bg: RgbaColor::rgb(0xFF, 0xFF, 0xFF),
            status_bar_bg: RgbaColor::rgb(0xEB, 0xEE, 0xF3),
            hover_bg: RgbaColor::rgb(0xE6, 0xEA, 0xF0),
            active_bg: RgbaColor::rgb(0xDC, 0xE2, 0xEC),
            selection_bg: RgbaColor::rgba(0x25, 0x63, 0xEB, 0x2E),

            border: RgbaColor::rgb(0xD6, 0xDC, 0xE5),
            border_subtle: RgbaColor::rgb(0xE5, 0xE9, 0xEF),
            border_strong: RgbaColor::rgb(0xB4, 0xBE, 0xCC),
            focus_ring: RgbaColor::rgb(0x25, 0x63, 0xEB),

            text_primary: RgbaColor::rgb(0x16, 0x1A, 0x22),
            text_secondary: RgbaColor::rgb(0x4A, 0x55, 0x66),
            text_muted: RgbaColor::rgb(0x74, 0x7F, 0x91),
            text_disabled: RgbaColor::rgb(0xA3, 0xAC, 0xBA),
            text_inverse: RgbaColor::rgb(0xFF, 0xFF, 0xFF),

            accent: RgbaColor::rgb(0x25, 0x63, 0xEB),
            accent_hover: RgbaColor::rgb(0x1D, 0x4E, 0xD8),
            accent_subtle: RgbaColor::rgba(0x25, 0x63, 0xEB, 0x1C),
            accent_foreground: RgbaColor::rgb(0xFF, 0xFF, 0xFF),
            info: RgbaColor::rgb(0x0E, 0x74, 0xC8),
            success: RgbaColor::rgb(0x18, 0x86, 0x4E),
            warning: RgbaColor::rgb(0xB8, 0x6E, 0x0B),
            danger: RgbaColor::rgb(0xC9, 0x36, 0x36),

            diff_add_bg: RgbaColor::rgb(0xE7, 0xF6, 0xED),
            diff_add_inline_bg: RgbaColor::rgb(0xB9, 0xE6, 0xCB),
            diff_add_fg: RgbaColor::rgb(0x14, 0x66, 0x3B),
            diff_add_gutter: RgbaColor::rgb(0x1D, 0x9A, 0x5B),

            diff_del_bg: RgbaColor::rgb(0xFC, 0xEA, 0xEA),
            diff_del_inline_bg: RgbaColor::rgb(0xF6, 0xC4, 0xC4),
            diff_del_fg: RgbaColor::rgb(0x9E, 0x24, 0x24),
            diff_del_gutter: RgbaColor::rgb(0xD1, 0x3B, 0x3B),

            diff_mod_bg: RgbaColor::rgb(0xFD, 0xF3, 0xDF),
            diff_mod_inline_bg: RgbaColor::rgb(0xF5, 0xD6, 0x9C),
            diff_mod_fg: RgbaColor::rgb(0x8C, 0x52, 0x06),
            diff_mod_gutter: RgbaColor::rgb(0xCC, 0x7F, 0x14),

            diff_move_bg: RgbaColor::rgb(0xE4, 0xF4, 0xF7),
            diff_move_inline_bg: RgbaColor::rgb(0xB8, 0xE2, 0xEA),
            diff_move_fg: RgbaColor::rgb(0x13, 0x60, 0x70),
            diff_move_gutter: RgbaColor::rgb(0x1B, 0x8C, 0xA1),

            diff_conflict_bg: RgbaColor::rgb(0xFD, 0xEC, 0xE4),
            diff_conflict_fg: RgbaColor::rgb(0x9E, 0x3D, 0x16),
            diff_conflict_border: RgbaColor::rgb(0xD4, 0x5A, 0x28),
            diff_empty_hatch: RgbaColor::rgba(0x74, 0x7F, 0x91, 0x1C),

            ribbon_add: RgbaColor::rgba(0x1D, 0x9A, 0x5B, 0x45),
            ribbon_del: RgbaColor::rgba(0xD1, 0x3B, 0x3B, 0x45),
            ribbon_mod: RgbaColor::rgba(0xCC, 0x7F, 0x14, 0x45),
            ribbon_move: RgbaColor::rgba(0x1B, 0x8C, 0xA1, 0x4C),
            ribbon_conflict: RgbaColor::rgba(0xD4, 0x5A, 0x28, 0x58),
            minimap_bg: RgbaColor::rgb(0xF0, 0xF2, 0xF6),
            minimap_viewport: RgbaColor::rgba(0x4A, 0x55, 0x66, 0x24),

            ast_symbol: RgbaColor::rgb(0x1D, 0x4E, 0xD8),
            ast_comment_muted: RgbaColor::rgb(0x6E, 0x79, 0x8A),

            syntax: SyntaxPalette::precision_light(),
        }
    }

    /// Scheme C Light: Warm Paper — low-glare reading paper with pine green, terracotta red, and warm ochre diffs.
    pub const fn warm_paper() -> Self {
        Self {
            id: ThemeId::WarmPaper,
            is_dark: false,

            window_bg: RgbaColor::rgb(0xF3, 0xEE, 0xE3),
            title_bar_bg: RgbaColor::rgb(0xEA, 0xE3, 0xD5),
            toolbar_bg: RgbaColor::rgb(0xF5, 0xF0, 0xE6),
            sidebar_bg: RgbaColor::rgb(0xEC, 0xE5, 0xD8),
            panel_bg: RgbaColor::rgb(0xF7, 0xF3, 0xEA),
            editor_bg: RgbaColor::rgb(0xFA, 0xF7, 0xF0),
            gutter_bg: RgbaColor::rgb(0xF1, 0xEB, 0xDF),
            elevated_bg: RgbaColor::rgb(0xFC, 0xFA, 0xF5),
            status_bar_bg: RgbaColor::rgb(0xE9, 0xE2, 0xD4),
            hover_bg: RgbaColor::rgb(0xE4, 0xDC, 0xCC),
            active_bg: RgbaColor::rgb(0xDA, 0xD0, 0xBD),
            selection_bg: RgbaColor::rgba(0x3B, 0x6E, 0x5C, 0x33),

            border: RgbaColor::rgb(0xD8, 0xCF, 0xBE),
            border_subtle: RgbaColor::rgb(0xE5, 0xDD, 0xCE),
            border_strong: RgbaColor::rgb(0xB8, 0xAC, 0x97),
            focus_ring: RgbaColor::rgb(0x3B, 0x6E, 0x5C),

            text_primary: RgbaColor::rgb(0x2B, 0x26, 0x20),
            text_secondary: RgbaColor::rgb(0x5C, 0x53, 0x48),
            text_muted: RgbaColor::rgb(0x82, 0x77, 0x69),
            text_disabled: RgbaColor::rgb(0xAD, 0xA2, 0x93),
            text_inverse: RgbaColor::rgb(0xFA, 0xF7, 0xF0),

            accent: RgbaColor::rgb(0x3B, 0x6E, 0x5C),
            accent_hover: RgbaColor::rgb(0x2F, 0x59, 0x4A),
            accent_subtle: RgbaColor::rgba(0x3B, 0x6E, 0x5C, 0x1F),
            accent_foreground: RgbaColor::rgb(0xFC, 0xFA, 0xF5),
            info: RgbaColor::rgb(0x2F, 0x6D, 0x80),
            success: RgbaColor::rgb(0x2F, 0x6F, 0x4E),
            warning: RgbaColor::rgb(0xAD, 0x6E, 0x18),
            danger: RgbaColor::rgb(0xB5, 0x46, 0x36),

            diff_add_bg: RgbaColor::rgb(0xE5, 0xF0, 0xE6),
            diff_add_inline_bg: RgbaColor::rgb(0xC2, 0xDC, 0xC6),
            diff_add_fg: RgbaColor::rgb(0x24, 0x57, 0x3C),
            diff_add_gutter: RgbaColor::rgb(0x35, 0x7A, 0x56),

            diff_del_bg: RgbaColor::rgb(0xF6, 0xE4, 0xDF),
            diff_del_inline_bg: RgbaColor::rgb(0xE8, 0xBE, 0xB3),
            diff_del_fg: RgbaColor::rgb(0x8E, 0x30, 0x22),
            diff_del_gutter: RgbaColor::rgb(0xB8, 0x4A, 0x39),

            diff_mod_bg: RgbaColor::rgb(0xF7, 0xEC, 0xD4),
            diff_mod_inline_bg: RgbaColor::rgb(0xEA, 0xCE, 0x98),
            diff_mod_fg: RgbaColor::rgb(0x82, 0x52, 0x0C),
            diff_mod_gutter: RgbaColor::rgb(0xB8, 0x7A, 0x1F),

            diff_move_bg: RgbaColor::rgb(0xE3, 0xEE, 0xEF),
            diff_move_inline_bg: RgbaColor::rgb(0xBD, 0xD8, 0xDC),
            diff_move_fg: RgbaColor::rgb(0x22, 0x56, 0x63),
            diff_move_gutter: RgbaColor::rgb(0x2E, 0x6F, 0x7E),

            diff_conflict_bg: RgbaColor::rgb(0xF6, 0xE2, 0xD6),
            diff_conflict_fg: RgbaColor::rgb(0x94, 0x3E, 0x19),
            diff_conflict_border: RgbaColor::rgb(0xC4, 0x5B, 0x2C),
            diff_empty_hatch: RgbaColor::rgba(0x82, 0x77, 0x69, 0x1F),

            ribbon_add: RgbaColor::rgba(0x35, 0x7A, 0x56, 0x45),
            ribbon_del: RgbaColor::rgba(0xB8, 0x4A, 0x39, 0x45),
            ribbon_mod: RgbaColor::rgba(0xB8, 0x7A, 0x1F, 0x45),
            ribbon_move: RgbaColor::rgba(0x2E, 0x6F, 0x7E, 0x4D),
            ribbon_conflict: RgbaColor::rgba(0xC4, 0x5B, 0x2C, 0x5A),
            minimap_bg: RgbaColor::rgb(0xEE, 0xE7, 0xDA),
            minimap_viewport: RgbaColor::rgba(0x5C, 0x53, 0x48, 0x24),

            ast_symbol: RgbaColor::rgb(0x2F, 0x6D, 0x80),
            ast_comment_muted: RgbaColor::rgb(0x84, 0x79, 0x6B),

            syntax: SyntaxPalette::warm_paper(),
        }
    }

    /// Scheme C Dark: Warm Charcoal — restful warm-toned dark charcoal with sage pine & terracotta accents.
    pub const fn warm_charcoal() -> Self {
        Self {
            id: ThemeId::WarmCharcoal,
            is_dark: true,

            window_bg: RgbaColor::rgb(0x1B, 0x19, 0x16),
            title_bar_bg: RgbaColor::rgb(0x21, 0x1E, 0x1A),
            toolbar_bg: RgbaColor::rgb(0x24, 0x21, 0x1D),
            sidebar_bg: RgbaColor::rgb(0x1F, 0x1C, 0x18),
            panel_bg: RgbaColor::rgb(0x25, 0x22, 0x1E),
            editor_bg: RgbaColor::rgb(0x17, 0x15, 0x12),
            gutter_bg: RgbaColor::rgb(0x1C, 0x19, 0x16),
            elevated_bg: RgbaColor::rgb(0x2D, 0x29, 0x24),
            status_bar_bg: RgbaColor::rgb(0x1E, 0x1B, 0x18),
            hover_bg: RgbaColor::rgb(0x31, 0x2C, 0x26),
            active_bg: RgbaColor::rgb(0x3B, 0x35, 0x2E),
            selection_bg: RgbaColor::rgba(0x63, 0x9E, 0x86, 0x44),

            border: RgbaColor::rgb(0x38, 0x32, 0x2B),
            border_subtle: RgbaColor::rgb(0x2A, 0x26, 0x21),
            border_strong: RgbaColor::rgb(0x4E, 0x46, 0x3D),
            focus_ring: RgbaColor::rgb(0x6B, 0xA8, 0x90),

            text_primary: RgbaColor::rgb(0xEA, 0xE3, 0xD7),
            text_secondary: RgbaColor::rgb(0xB3, 0xA9, 0x99),
            text_muted: RgbaColor::rgb(0x82, 0x79, 0x6B),
            text_disabled: RgbaColor::rgb(0x5A, 0x53, 0x49),
            text_inverse: RgbaColor::rgb(0x17, 0x15, 0x12),

            accent: RgbaColor::rgb(0x5E, 0x9E, 0x86),
            accent_hover: RgbaColor::rgb(0x72, 0xB0, 0x99),
            accent_subtle: RgbaColor::rgba(0x5E, 0x9E, 0x86, 0x28),
            accent_foreground: RgbaColor::rgb(0x12, 0x16, 0x14),
            info: RgbaColor::rgb(0x5D, 0xA3, 0xB8),
            success: RgbaColor::rgb(0x5A, 0xAB, 0x7A),
            warning: RgbaColor::rgb(0xD9, 0x9F, 0x48),
            danger: RgbaColor::rgb(0xD4, 0x6A, 0x5B),

            diff_add_bg: RgbaColor::rgba(0x4A, 0x99, 0x69, 0x28),
            diff_add_inline_bg: RgbaColor::rgba(0x5A, 0xAB, 0x7A, 0x52),
            diff_add_fg: RgbaColor::rgb(0x87, 0xCE, 0xA1),
            diff_add_gutter: RgbaColor::rgb(0x5A, 0xAB, 0x7A),

            diff_del_bg: RgbaColor::rgba(0xC9, 0x5C, 0x4D, 0x2B),
            diff_del_inline_bg: RgbaColor::rgba(0xD4, 0x6A, 0x5B, 0x56),
            diff_del_fg: RgbaColor::rgb(0xEC, 0x99, 0x8D),
            diff_del_gutter: RgbaColor::rgb(0xD4, 0x6A, 0x5B),

            diff_mod_bg: RgbaColor::rgba(0xCC, 0x8E, 0x35, 0x26),
            diff_mod_inline_bg: RgbaColor::rgba(0xD9, 0x9F, 0x48, 0x52),
            diff_mod_fg: RgbaColor::rgb(0xED, 0xC2, 0x7E),
            diff_mod_gutter: RgbaColor::rgb(0xD9, 0x9F, 0x48),

            diff_move_bg: RgbaColor::rgba(0x4C, 0x92, 0xA6, 0x28),
            diff_move_inline_bg: RgbaColor::rgba(0x5D, 0xA3, 0xB8, 0x52),
            diff_move_fg: RgbaColor::rgb(0x8D, 0xCC, 0xDE),
            diff_move_gutter: RgbaColor::rgb(0x5D, 0xA3, 0xB8),

            diff_conflict_bg: RgbaColor::rgba(0xD6, 0x74, 0x44, 0x30),
            diff_conflict_fg: RgbaColor::rgb(0xF2, 0xA5, 0x7E),
            diff_conflict_border: RgbaColor::rgb(0xD6, 0x74, 0x44),
            diff_empty_hatch: RgbaColor::rgba(0x82, 0x79, 0x6B, 0x1E),

            ribbon_add: RgbaColor::rgba(0x5A, 0xAB, 0x7A, 0x58),
            ribbon_del: RgbaColor::rgba(0xD4, 0x6A, 0x5B, 0x58),
            ribbon_mod: RgbaColor::rgba(0xD9, 0x9F, 0x48, 0x58),
            ribbon_move: RgbaColor::rgba(0x5D, 0xA3, 0xB8, 0x60),
            ribbon_conflict: RgbaColor::rgba(0xD6, 0x74, 0x44, 0x70),
            minimap_bg: RgbaColor::rgb(0x1B, 0x19, 0x16),
            minimap_viewport: RgbaColor::rgba(0xB3, 0xA9, 0x99, 0x26),

            ast_symbol: RgbaColor::rgb(0x7E, 0xBC, 0xCF),
            ast_comment_muted: RgbaColor::rgb(0x7A, 0x72, 0x65),

            syntax: SyntaxPalette::warm_charcoal(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_four_themes_have_wcag_aa_primary_text_contrast() {
        for theme in ThemeId::ALL {
            let p = theme.palette();
            assert_eq!(p.id, theme);
            assert_eq!(p.is_dark, theme.is_dark());
            let ratio_editor = p.text_primary.contrast_ratio(p.editor_bg);
            assert!(
                ratio_editor >= 7.0,
                "Theme {:?} primary text on editor_bg contrast too low: {:.2}",
                theme,
                ratio_editor
            );
            let ratio_panel = p.text_primary.contrast_ratio(p.panel_bg);
            assert!(
                ratio_panel >= 7.0,
                "Theme {:?} primary text on panel_bg contrast too low: {:.2}",
                theme,
                ratio_panel
            );
        }
    }

    #[test]
    fn hex_parsing_and_css_formatting() {
        let c = RgbaColor::from_hex("#3B82F6").unwrap();
        assert_eq!(c, RgbaColor::rgb(0x3B, 0x82, 0xF6));
        assert_eq!(c.to_css(), "#3B82F6");
        assert_eq!(c.to_u32_rgba(), 0x3B82_F6FF);

        let alpha = RgbaColor::from_hex("#3B82F680").unwrap();
        assert_eq!(alpha.a, 0x80);
        assert!(alpha.to_css().starts_with("rgba(59, 130, 246, "));

        assert!(RgbaColor::from_hex("#XYZ").is_err());
    }

    #[test]
    fn all_four_themes_have_wcag_aa_syntax_palette_contrast() {
        for theme in ThemeId::ALL {
            let p = theme.palette();
            assert_eq!(p.syntax, SyntaxPalette::for_theme(theme));

            let surfaces = [
                ("editor_bg", p.editor_bg),
                ("diff_add_bg", p.diff_add_bg.blend_over(p.editor_bg)),
                ("diff_del_bg", p.diff_del_bg.blend_over(p.editor_bg)),
                ("diff_mod_bg", p.diff_mod_bg.blend_over(p.editor_bg)),
                ("diff_move_bg", p.diff_move_bg.blend_over(p.editor_bg)),
            ];

            for (role, color) in p.syntax.all_roles() {
                let on_editor = color.contrast_ratio(p.editor_bg);
                assert!(
                    on_editor >= 4.5,
                    "Theme {:?} syntax.{role} contrast on editor_bg too low: {:.2}",
                    theme,
                    on_editor
                );
                for (surface_name, bg) in surfaces {
                    let ratio = color.contrast_ratio(bg);
                    assert!(
                        ratio >= 4.2,
                        "Theme {:?} syntax.{role} contrast on {surface_name} too low: {:.2}",
                        theme,
                        ratio
                    );
                }
            }
        }
    }
}
