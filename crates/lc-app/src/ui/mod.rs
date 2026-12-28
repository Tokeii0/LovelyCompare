//! Modular GPUI Kit 1.1 desktop UI components for LovelyCompare.

pub mod apk_view;
pub mod audio_view;
pub mod binary_view;
pub mod command_palette;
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

use gpui_kit::assets::IconName;
use gpui_kit::component::{Icon, h_flex};
use gpui_kit::*;

use crate::theme::DiffThemeColors;

/// Flat geometric LovelyCompare twin-pane vector mark painted via GPUI `canvas`.
///
/// Strictly flat, two precision slabs with an alignment bridge in neutral + accent —
/// zero gradients, zero glows.
pub fn brand_mark(colors: &DiffThemeColors) -> impl IntoElement {
    let left_slab = colors.text_secondary;
    let right_slab = colors.accent;
    let bridge = colors.text_primary;

    canvas(
        |bounds, _, _| bounds,
        move |bounds, _, window, _| {
            let x = bounds.left();
            let y = bounds.top();
            let w = bounds.size.width;
            let h = bounds.size.height;

            // Left comparison slab
            let left_rect = Bounds::new(
                point(x + px(1.), y + px(2.)),
                size(w * 0.36, h - px(4.)),
            );
            window.paint_quad(fill(left_rect, left_slab));

            // Right comparison slab
            let right_rect = Bounds::new(
                point(x + w - w * 0.36 - px(1.), y + px(2.)),
                size(w * 0.36, h - px(4.)),
            );
            window.paint_quad(fill(right_rect, right_slab));

            // Precision horizontal comparison hairline bars
            let bar_x = x + w * 0.36 + px(2.);
            let bar_w = (w * 0.28 - px(4.)).max(px(2.));
            let upper_bar = Bounds::new(
                point(bar_x, y + h * 0.35),
                size(bar_w, px(1.5)),
            );
            let lower_bar = Bounds::new(
                point(bar_x, y + h * 0.62),
                size(bar_w, px(1.5)),
            );
            window.paint_quad(fill(upper_bar, bridge));
            window.paint_quad(fill(lower_bar, right_slab));
        },
    )
    .w(px(18.))
    .h(px(18.))
    .flex_shrink_0()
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
