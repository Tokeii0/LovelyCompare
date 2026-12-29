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
use gpui_kit::component::button::Button;
use gpui_kit::component::{Icon, Sizable as _, h_flex};
use gpui_kit::*;
use lc_core::Locale;

use crate::theme::DiffThemeColors;

/// Primary / main action button height (`30px`, `px(12.)`, `rounded(6.)`, `14px` icon).
pub const BTN_ACTION_H: f32 = 30.0;
/// Toolbar / secondary action button height (`28px`, `px(10.)`, `rounded(6.)`, `14px` icon).
pub const BTN_TOOLBAR_H: f32 = 28.0;
/// Filter pill / segmented toggle button height (`26px`, `px(9.)`, `rounded(5.)`, `12px` icon & text).
pub const BTN_CHIP_H: f32 = 26.0;
/// View sub-tab button height (`30px`, `px(10.)`, `rounded(6.)`, `14px` icon).
pub const BTN_SUBTAB_H: f32 = 30.0;
/// Square toolbar icon button dimension (`28×28px`, `14px` icon).
pub const BTN_ICON_SQ: f32 = 28.0;
/// Compact square icon button dimension (`24×24px`, `14px` icon — status bar & dense rows).
pub const BTN_ICON_SM_SQ: f32 = 24.0;
/// TitleBar square icon button dimension (`26×26px`, `14px` icon inside 34px TitleBar).
pub const BTN_ICON_TITLEBAR_SQ: f32 = 26.0;

/// Extension methods applying balanced, anti-flat ("anti-瘪长") LovelyCompare proportions
/// to `gpui_kit::component::button::Button` across both `gpui-pre` and `gpui-fast`.
pub trait LcButtonExt: Sized {
    /// Primary / main action button (`30px` tall, `12px` horizontal padding, `6px` radius).
    fn lc_action(self) -> Self;
    /// Toolbar / secondary button (`28px` tall, `10px` horizontal padding, `6px` radius).
    fn lc_toolbar(self) -> Self;
    /// Filter pill / segmented toggle button (`26px` tall, `9px` horizontal padding, `5px` radius).
    fn lc_chip(self) -> Self;
    /// View sub-tab button (`30px` tall, `10px` horizontal padding, `6px` radius).
    fn lc_subtab(self) -> Self;
    /// Square toolbar icon button (`28×28px`, `14px` icon, `6px` radius).
    fn lc_icon(self) -> Self;
    /// Compact square icon button (`24×24px`, `14px` icon, `5px` radius).
    fn lc_icon_sm(self) -> Self;
    /// TitleBar square icon button (`26×26px`, `14px` icon, `5px` radius).
    fn lc_icon_titlebar(self) -> Self;
}

impl LcButtonExt for Button {
    #[inline]
    fn lc_action(self) -> Self {
        self.small()
            .h(px(BTN_ACTION_H))
            .px(px(12.))
            .rounded(px(6.))
            .text_size(px(12.5))
    }

    #[inline]
    fn lc_toolbar(self) -> Self {
        self.small()
            .h(px(BTN_TOOLBAR_H))
            .px(px(10.))
            .rounded(px(6.))
            .text_size(px(12.))
    }

    #[inline]
    fn lc_chip(self) -> Self {
        self.xsmall()
            .h(px(BTN_CHIP_H))
            .px(px(9.))
            .rounded(px(5.))
            .text_size(px(12.))
    }

    #[inline]
    fn lc_subtab(self) -> Self {
        self.small()
            .h(px(BTN_SUBTAB_H))
            .px(px(10.))
            .rounded(px(6.))
            .text_size(px(12.5))
    }

    #[inline]
    fn lc_icon(self) -> Self {
        self.small()
            .w(px(BTN_ICON_SQ))
            .h(px(BTN_ICON_SQ))
            .p(px(0.))
            .rounded(px(6.))
    }

    #[inline]
    fn lc_icon_sm(self) -> Self {
        self.small()
            .w(px(BTN_ICON_SM_SQ))
            .h(px(BTN_ICON_SM_SQ))
            .p(px(0.))
            .rounded(px(5.))
    }

    #[inline]
    fn lc_icon_titlebar(self) -> Self {
        self.small()
            .w(px(BTN_ICON_TITLEBAR_SQ))
            .h(px(BTN_ICON_TITLEBAR_SQ))
            .p(px(0.))
            .rounded(px(5.))
    }
}

/// Functional alias for [`LcButtonExt::lc_action`].
#[inline]
pub fn style_action_btn(btn: Button) -> Button {
    btn.lc_action()
}

/// Functional alias for [`LcButtonExt::lc_toolbar`].
#[inline]
pub fn style_toolbar_btn(btn: Button) -> Button {
    btn.lc_toolbar()
}

/// Functional alias for [`LcButtonExt::lc_chip`].
#[inline]
pub fn style_chip_btn(btn: Button) -> Button {
    btn.lc_chip()
}

/// Functional alias for [`LcButtonExt::lc_subtab`].
#[inline]
pub fn style_subtab_btn(btn: Button) -> Button {
    btn.lc_subtab()
}

/// Functional alias for [`LcButtonExt::lc_icon`].
#[inline]
pub fn style_icon_btn(btn: Button) -> Button {
    btn.lc_icon()
}

/// Functional alias for [`LcButtonExt::lc_icon_sm`].
#[inline]
pub fn style_icon_sm_btn(btn: Button) -> Button {
    btn.lc_icon_sm()
}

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

/// Render a Lucide icon at an explicit pixel size with the caller's color role.
pub fn icon_sized(icon: IconName, px_val: f32, color: Hsla) -> impl IntoElement {
    Icon::new(icon).size(px(px_val)).text_color(color)
}

/// Micro 12px Lucide icon paired with `10.5px–11px` micro badges and tags.
pub fn icon_12(icon: IconName, color: Hsla) -> impl IntoElement {
    icon_sized(icon, 12., color)
}

/// Compact 14px Lucide icon paired with `12px` (`text_xs`) controls, sidebar items, filter pills, and status bar.
pub fn icon_14(icon: IconName, color: Hsla) -> impl IntoElement {
    icon_sized(icon, 14., color)
}

/// Balanced 15px Lucide icon paired with `13px` primary/toolbar buttons and view sub-tabs.
pub fn icon_15(icon: IconName, color: Hsla) -> impl IntoElement {
    icon_sized(icon, 15., color)
}

/// Uniform 16px Lucide icon paired with `14px` (`text_sm`) section titles, card headers, and dialogs.
pub fn icon_16(icon: IconName, color: Hsla) -> impl IntoElement {
    icon_sized(icon, 16., color)
}

/// Prominent 18px Lucide icon paired with `16px–18px` modal and page titles.
pub fn icon_18(icon: IconName, color: Hsla) -> impl IntoElement {
    icon_sized(icon, 18., color)
}

/// Unambiguous side-explicit comparison status for diff badges, filter chips, and tables.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SideDiffStatus {
    /// Present on Left, removed/missing on Right.
    LeftOnly,
    /// Present on Right, added relative to Left.
    RightOnly,
    /// Present on both sides, differs.
    Modified,
    /// Identical on both sides.
    Same,
    /// Moved across sides.
    Moved,
    /// Conflicting edits on both sides.
    Conflict,
}

/// Full side-explicit localized label for [`SideDiffStatus`].
pub const fn side_diff_label(status: SideDiffStatus, locale: Locale) -> &'static str {
    match (status, locale) {
        (SideDiffStatus::LeftOnly, Locale::ZhCn) => "仅左侧 (右删)",
        (SideDiffStatus::LeftOnly, Locale::EnUs) => "Left Only (-R)",
        (SideDiffStatus::RightOnly, Locale::ZhCn) => "仅右侧 (右增)",
        (SideDiffStatus::RightOnly, Locale::EnUs) => "Right Only (+R)",
        (SideDiffStatus::Modified, Locale::ZhCn) => "两侧修改",
        (SideDiffStatus::Modified, Locale::EnUs) => "Changed (L≠R)",
        (SideDiffStatus::Same, Locale::ZhCn) => "两侧相同",
        (SideDiffStatus::Same, Locale::EnUs) => "Same (L=R)",
        (SideDiffStatus::Moved, Locale::ZhCn) => "位置移动",
        (SideDiffStatus::Moved, Locale::EnUs) => "Moved",
        (SideDiffStatus::Conflict, Locale::ZhCn) => "两侧冲突",
        (SideDiffStatus::Conflict, Locale::EnUs) => "Conflict",
    }
}

/// Compact localized label for [`SideDiffStatus`] in dense filter pills and table cells.
pub const fn side_diff_short(status: SideDiffStatus, locale: Locale) -> &'static str {
    match (status, locale) {
        (SideDiffStatus::LeftOnly, Locale::ZhCn) => "仅左侧 (-)",
        (SideDiffStatus::LeftOnly, Locale::EnUs) => "Left Only (-)",
        (SideDiffStatus::RightOnly, Locale::ZhCn) => "仅右侧 (+)",
        (SideDiffStatus::RightOnly, Locale::EnUs) => "Right Only (+)",
        (SideDiffStatus::Modified, Locale::ZhCn) => "两侧修改",
        (SideDiffStatus::Modified, Locale::EnUs) => "Modified",
        (SideDiffStatus::Same, Locale::ZhCn) => "仅相同",
        (SideDiffStatus::Same, Locale::EnUs) => "Same",
        (SideDiffStatus::Moved, Locale::ZhCn) => "移动",
        (SideDiffStatus::Moved, Locale::EnUs) => "Moved",
        (SideDiffStatus::Conflict, Locale::ZhCn) => "冲突",
        (SideDiffStatus::Conflict, Locale::EnUs) => "Conflict",
    }
}

fn side_diff_palette(status: SideDiffStatus, colors: &DiffThemeColors) -> (Hsla, Hsla, Hsla, Hsla) {
    match status {
        SideDiffStatus::LeftOnly => (
            colors.del_gutter,
            colors.del_bg,
            colors.del_fg,
            colors.del_gutter.opacity(0.35),
        ),
        SideDiffStatus::RightOnly => (
            colors.add_gutter,
            colors.add_bg,
            colors.add_fg,
            colors.add_gutter.opacity(0.35),
        ),
        SideDiffStatus::Modified => (
            colors.mod_gutter,
            colors.mod_bg,
            colors.mod_fg,
            colors.mod_gutter.opacity(0.35),
        ),
        SideDiffStatus::Same => (
            colors.text_muted,
            colors.surface_panel,
            colors.text_secondary,
            colors.border_default,
        ),
        SideDiffStatus::Moved => (
            colors.move_gutter,
            colors.move_bg,
            colors.move_fg,
            colors.move_gutter.opacity(0.35),
        ),
        SideDiffStatus::Conflict => (
            colors.conflict_border,
            colors.conflict_bg,
            colors.conflict_fg,
            colors.conflict_border.opacity(0.45),
        ),
    }
}

/// Crisp side-explicit diff pill badge (`22px` tall, semantic 6px dot + unambiguous L/R label).
pub fn side_diff_badge(
    status: SideDiffStatus,
    locale: Locale,
    colors: &DiffThemeColors,
) -> impl IntoElement {
    let (dot, bg, fg, border) = side_diff_palette(status, colors);
    h_flex()
        .h(px(22.))
        .px(px(7.))
        .gap(px(5.))
        .rounded(px(4.))
        .bg(bg)
        .border_1()
        .border_color(border)
        .items_center()
        .flex_shrink_0()
        .child(status_dot(dot))
        .child(
            div()
                .text_size(px(11.5))
                .line_height(relative(1.))
                .font_weight(FontWeight::MEDIUM)
                .text_color(fg)
                .whitespace_nowrap()
                .child(side_diff_label(status, locale)),
        )
}

/// Ultra-compact side-explicit diff badge (`20px` tall) for dense comparison rows and table cells.
pub fn side_diff_badge_compact(
    status: SideDiffStatus,
    locale: Locale,
    colors: &DiffThemeColors,
) -> impl IntoElement {
    let (dot, bg, fg, border) = side_diff_palette(status, colors);
    h_flex()
        .h(px(20.))
        .px(px(6.))
        .gap(px(4.))
        .rounded(px(4.))
        .bg(bg)
        .border_1()
        .border_color(border)
        .items_center()
        .flex_shrink_0()
        .child(status_dot(dot))
        .child(
            div()
                .text_size(px(11.))
                .line_height(relative(1.))
                .font_weight(FontWeight::MEDIUM)
                .text_color(fg)
                .whitespace_nowrap()
                .child(side_diff_short(status, locale)),
        )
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

#[cfg(test)]
mod tests {
    use lc_core::Locale;

    use super::{
        BTN_ACTION_H, BTN_CHIP_H, BTN_ICON_SM_SQ, BTN_ICON_SQ, BTN_SUBTAB_H, BTN_TOOLBAR_H,
        SideDiffStatus, side_diff_label, side_diff_short,
    };

    #[test]
    fn button_sizing_constants_are_balanced_and_non_flat() {
        assert_eq!(BTN_ACTION_H, 30.0);
        assert_eq!(BTN_TOOLBAR_H, 28.0);
        assert_eq!(BTN_CHIP_H, 26.0);
        assert_eq!(BTN_SUBTAB_H, 30.0);
        assert_eq!(BTN_ICON_SQ, 28.0);
        assert_eq!(BTN_ICON_SM_SQ, 24.0);
    }

    #[test]
    fn side_diff_labels_are_explicit_in_both_locales() {
        assert_eq!(side_diff_label(SideDiffStatus::LeftOnly, Locale::ZhCn), "仅左侧 (右删)");
        assert_eq!(side_diff_label(SideDiffStatus::LeftOnly, Locale::EnUs), "Left Only (-R)");
        assert_eq!(side_diff_label(SideDiffStatus::RightOnly, Locale::ZhCn), "仅右侧 (右增)");
        assert_eq!(side_diff_label(SideDiffStatus::RightOnly, Locale::EnUs), "Right Only (+R)");
        assert_eq!(side_diff_label(SideDiffStatus::Modified, Locale::ZhCn), "两侧修改");
        assert_eq!(side_diff_label(SideDiffStatus::Modified, Locale::EnUs), "Changed (L≠R)");
        assert_eq!(side_diff_label(SideDiffStatus::Same, Locale::ZhCn), "两侧相同");
        assert_eq!(side_diff_label(SideDiffStatus::Same, Locale::EnUs), "Same (L=R)");
        assert_eq!(side_diff_label(SideDiffStatus::Moved, Locale::ZhCn), "位置移动");
        assert_eq!(side_diff_label(SideDiffStatus::Moved, Locale::EnUs), "Moved");
        assert_eq!(side_diff_label(SideDiffStatus::Conflict, Locale::ZhCn), "两侧冲突");
        assert_eq!(side_diff_label(SideDiffStatus::Conflict, Locale::EnUs), "Conflict");

        assert_eq!(side_diff_short(SideDiffStatus::LeftOnly, Locale::ZhCn), "仅左侧 (-)");
        assert_eq!(side_diff_short(SideDiffStatus::LeftOnly, Locale::EnUs), "Left Only (-)");
        assert_eq!(side_diff_short(SideDiffStatus::RightOnly, Locale::ZhCn), "仅右侧 (+)");
        assert_eq!(side_diff_short(SideDiffStatus::RightOnly, Locale::EnUs), "Right Only (+)");
        assert_eq!(side_diff_short(SideDiffStatus::Modified, Locale::ZhCn), "两侧修改");
        assert_eq!(side_diff_short(SideDiffStatus::Modified, Locale::EnUs), "Modified");
        assert_eq!(side_diff_short(SideDiffStatus::Same, Locale::ZhCn), "仅相同");
        assert_eq!(side_diff_short(SideDiffStatus::Same, Locale::EnUs), "Same");
        assert_eq!(side_diff_short(SideDiffStatus::Moved, Locale::ZhCn), "移动");
        assert_eq!(side_diff_short(SideDiffStatus::Moved, Locale::EnUs), "Moved");
        assert_eq!(side_diff_short(SideDiffStatus::Conflict, Locale::ZhCn), "冲突");
        assert_eq!(side_diff_short(SideDiffStatus::Conflict, Locale::EnUs), "Conflict");
    }
}
