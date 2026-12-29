//! Modular GPUI Kit 1.1 desktop UI components for LovelyCompare.

pub mod apk_view;
pub mod audio_view;
pub mod binary_view;
pub mod command_palette;
pub mod diff_scrollbar;
pub mod doc_view;
pub mod file_picker;
pub mod folder_view;
pub mod git_dialog;
pub mod hex_view;
pub mod home_view;
pub mod image_view;
pub mod merge_view;
pub mod plagiarism_view;
pub mod settings_dialog;
pub mod shell;
pub mod sqlite_view;
pub mod syntax_render;
pub mod table_view;
pub mod text_diff_view;
pub mod view_bridge;

use std::sync::{Arc, OnceLock};

use gpui_kit::assets::IconName;
use gpui_kit::component::{Icon, h_flex};
use gpui_kit::*;

use crate::theme::DiffThemeColors;

static BRAND_LOGO_IMAGE: OnceLock<Arc<Image>> = OnceLock::new();

/// Shared GPUI [`Image`] handle for the embedded `128×128` RGBA LovelyCompare mascot logo.
pub fn brand_logo_image() -> Arc<Image> {
    BRAND_LOGO_IMAGE
        .get_or_init(|| {
            Arc::new(Image::from_bytes(
                ImageFormat::Png,
                include_bytes!("../../../../assets/lovelycompare-logo-128.png").to_vec(),
            ))
        })
        .clone()
}

/// Crisp LovelyCompare mascot logo rendered via native GPUI `img` at a custom square size.
pub fn brand_mark_sized(size_px: Pixels) -> impl IntoElement {
    img(brand_logo_image())
        .w(size_px)
        .h(size_px)
        .rounded(px(4.))
        .object_fit(ObjectFit::Contain)
        .flex_shrink_0()
}

/// Compact `22×22` LovelyCompare mascot brand mark for the unified TitleBar.
pub fn brand_mark(_colors: &DiffThemeColors) -> impl IntoElement {
    brand_mark_sized(px(22.))
}

/// Uniform 16px Lucide icon tinted with the caller's text role.
pub fn icon_16(icon: IconName, color: Hsla) -> impl IntoElement {
    Icon::new(icon).size(px(16.)).text_color(color)
}

/// Compact 14px Lucide icon for dense toolbars, tabs, and 24px status bar.
pub fn icon_14(icon: IconName, color: Hsla) -> impl IntoElement {
    Icon::new(icon).size(px(14.)).text_color(color)
}

/// Signature monochrome keyboard shortcut keycap (`Ctrl+K`, `Esc`, `Enter`, etc.).
pub fn keycap(label: impl Into<SharedString>, colors: &DiffThemeColors) -> impl IntoElement {
    div()
        .h(px(18.))
        .flex()
        .items_center()
        .justify_center()
        .flex_shrink_0()
        .px(px(5.))
        .rounded(px(4.))
        .bg(colors.surface_panel)
        .border_1()
        .border_color(colors.border_default)
        .text_size(px(11.))
        .line_height(relative(1.))
        .text_color(colors.text_muted)
        .child(label.into())
}

/// Crisp 6px semantic indicator dot (never pulsing).
pub fn status_dot(color: Hsla) -> impl IntoElement {
    div()
        .w(px(6.))
        .h(px(6.))
        .rounded(px(9999.))
        .bg(color)
        .flex_shrink_0()
}

/// Horizontal 1px hairline separator.
pub fn hairline_h(colors: &DiffThemeColors) -> impl IntoElement {
    div().w_full().h(px(1.)).bg(colors.border_default).flex_shrink_0()
}

/// Vertical 1px hairline separator.
pub fn hairline_v(colors: &DiffThemeColors) -> impl IntoElement {
    div().w(px(1.)).h_full().bg(colors.border_default).flex_shrink_0()
}

/// Sentence-case section heading with optional muted count on the right.
pub fn section_heading(
    title: impl Into<SharedString>,
    count: Option<usize>,
    colors: &DiffThemeColors,
) -> impl IntoElement {
    let mut row = h_flex()
        .w_full()
        .items_center()
        .justify_between()
        .child(
            div()
                .text_xs()
                .font_weight(FontWeight::MEDIUM)
                .text_color(colors.text_secondary)
                .child(title.into()),
        );
    if let Some(n) = count {
        row = row.child(
            div()
                .text_xs()
                .text_color(colors.text_muted)
                .child(n.to_string()),
        );
    }
    row
}
