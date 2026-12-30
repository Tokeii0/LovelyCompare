//! Shared view-entity bridge (`ViewRuntimeContext` + `ViewEvent`) decoupling all 9 flagship
//! session views (`TextDiffView`, `MergeView`, `FolderView`, `GitPanelView`, `TableView`,
//! `HexView`, `ImageView`, `PlagiarismView`, `ApkView`) from the desktop shell
//! (`LovelyCompareShell`).

use std::sync::Arc;

use gpui_kit::component::{h_flex, v_flex};
use gpui_kit::*;
use lc_core::{
    AiConfig, ComparisonRules, Locale, SessionProfile, SftpProfile, ThemeId, VfsUri,
};
use lc_vfs::VfsRouter;
use uuid::Uuid;

use crate::i18n::I18n;
use crate::state::{AstOutlineItem, FocusedLineDetail, TabKind, WorkspaceState};
use crate::theme::DiffThemeColors;
use crate::ui::{hairline_h, hairline_v, icon_16, status_dot};

/// Snapshot of runtime shell settings pushed into every active view entity on creation
/// and whenever theme, locale, or user preferences change (`sync_runtime`).
#[derive(Debug, Clone)]
pub struct ViewRuntimeContext {
    pub theme_id: ThemeId,
    pub colors: DiffThemeColors,
    pub locale: Locale,
    pub rules: ComparisonRules,
    pub ai_config: AiConfig,
    pub sftp_profiles: Vec<SftpProfile>,
    pub vfs_router: VfsRouter,
    pub show_line_numbers: bool,
    pub show_minimap: bool,
    pub show_bezier_ribbons: bool,
    pub show_line_detail_strip: bool,
    pub font_size: f32,
    pub editor_tab_size: u8,
}

impl ViewRuntimeContext {
    pub fn from_workspace(
        workspace: &WorkspaceState,
        colors: DiffThemeColors,
        vfs_router: VfsRouter,
    ) -> Self {
        Self {
            theme_id: workspace.config.theme,
            colors,
            locale: workspace.config.locale,
            rules: workspace.config.default_rules.clone(),
            ai_config: workspace.config.ai.clone(),
            sftp_profiles: workspace.config.sftp_profiles.clone(),
            vfs_router,
            show_line_numbers: workspace.config.show_line_numbers,
            show_minimap: workspace.config.show_minimap,
            show_bezier_ribbons: workspace.config.show_bezier_ribbons,
            show_line_detail_strip: workspace.config.show_line_detail_strip,
            font_size: workspace.config.font_size,
            editor_tab_size: workspace.config.editor_tab_size,
        }
    }

    #[inline]
    pub fn i18n(&self) -> I18n {
        I18n::new(self.locale)
    }
}

/// Convert tightly-packed RGBA8 pixel bytes directly into a GPUI BGRA [`RenderImage`] without
/// any PNG encode/decode round-trip.
///
/// Safe to execute on background worker threads (`RenderImage` is `Send + Sync`) and compiles
/// identically against both `gpui-pre` and `gpui-fast`.
pub fn rgba_to_render_image_direct(
    width: u32,
    height: u32,
    rgba: &[u8],
) -> Option<Arc<RenderImage>> {
    if width == 0 || height == 0 {
        return None;
    }
    let expected = (width as usize)
        .checked_mul(height as usize)?
        .checked_mul(4)?;
    if rgba.len() != expected {
        return None;
    }
    let mut bgra = vec![0u8; expected];
    for (src, dst) in rgba.chunks_exact(4).zip(bgra.chunks_exact_mut(4)) {
        dst[0] = src[2];
        dst[1] = src[1];
        dst[2] = src[0];
        dst[3] = src[3];
    }
    let buf = image::RgbaImage::from_raw(width, height, bgra)?;
    Some(Arc::new(RenderImage::new([image::Frame::new(buf)])))
}

/// In-place owned-buffer variant of [`rgba_to_render_image_direct`] that swaps R/B channels
/// without allocating a second pixel buffer.
pub fn rgba_vec_to_render_image_direct(
    width: u32,
    height: u32,
    mut rgba: Vec<u8>,
) -> Option<Arc<RenderImage>> {
    if width == 0 || height == 0 {
        return None;
    }
    let expected = (width as usize)
        .checked_mul(height as usize)?
        .checked_mul(4)?;
    if rgba.len() != expected {
        return None;
    }
    for px in rgba.chunks_exact_mut(4) {
        px.swap(0, 2);
    }
    let buf = image::RgbaImage::from_raw(width, height, rgba)?;
    Some(Arc::new(RenderImage::new([image::Frame::new(buf)])))
}

/// Unified event channel emitted by every session view entity (`EventEmitter<ViewEvent>`)
/// and handled centrally by `LovelyCompareShell`.
#[derive(Debug, Clone)]
pub enum ViewEvent {
    /// Open a new comparison or merge session tab (e.g. double-clicking a file in `FolderView`
    /// or selecting a branch diff in `GitPanelView`).
    OpenCompare {
        kind: TabKind,
        left: Option<VfsUri>,
        right: Option<VfsUri>,
        base: Option<VfsUri>,
        output: Option<VfsUri>,
        title: Option<String>,
    },
    /// Update the status bar summary, badge, encoding/EOL string, and dirty indicator for `tab_id`.
    UpdateStatus {
        tab_id: Uuid,
        badge: Option<String>,
        summary: String,
        encoding_eol: Option<String>,
        dirty: bool,
    },
    /// Update the Left Dock AST Outline list for `tab_id`.
    UpdateAstOutline {
        tab_id: Uuid,
        items: Vec<AstOutlineItem>,
    },
    /// Sync Scheme B's stacked character-level Line Detail Alignment Strip in the Bottom Dock.
    UpdateLineDetail(Option<FocusedLineDetail>),
    /// Feed the Bottom Dock AI Assistant with the active view's selected diff snippet
    /// (stored locally only — never transmitted until the user clicks an AI action button).
    UpdateAiContext {
        label: String,
        diff_text: String,
    },
    /// Manual user request from `MergeView` to ask `lc-ai` for a 3-way conflict resolution.
    RequestAiMergeAdvice {
        tab_id: Uuid,
        conflict_id: usize,
        left: String,
        base: String,
        right: String,
    },
    /// Append an entry to the Bottom Dock Operation Log.
    LogOperation(String),
    /// Show a non-blocking status toast in the bottom-right corner.
    Toast {
        is_error: bool,
        message: String,
    },
}

/// Shared clean starter frame rendered by initial view entities before Wave 3B fills in
/// each full interactive comparison UI.
pub fn render_view_stub_frame(
    kind: TabKind,
    profile: &SessionProfile,
    rt: &ViewRuntimeContext,
    subtitle: &'static str,
    capabilities: [&'static str; 3],
) -> impl IntoElement {
    let c = rt.colors;
    let i18n = rt.i18n();
    let left_label = profile
        .left
        .as_ref()
        .map(|u| u.display_short())
        .unwrap_or_else(|| i18n.pick("未选择左侧路径", "No left source selected").into());
    let right_label = profile
        .right
        .as_ref()
        .map(|u| u.display_short())
        .unwrap_or_else(|| i18n.pick("未选择右侧路径", "No right source selected").into());

    v_flex()
        .size_full()
        .bg(c.surface_editor)
        // Twin source strip
        .child(
            h_flex()
                .h(px(32.))
                .w_full()
                .bg(c.surface_panel)
                .items_center()
                .child(
                    h_flex()
                        .flex_1()
                        .px(px(12.))
                        .gap(px(8.))
                        .items_center()
                        .overflow_hidden()
                        .child(status_dot(c.del_gutter))
                        .child(
                            div()
                                .text_xs()
                                .text_color(c.text_secondary)
                                .truncate()
                                .child(left_label),
                        ),
                )
                .child(hairline_v(&c))
                .child(
                    h_flex()
                        .flex_1()
                        .px(px(12.))
                        .gap(px(8.))
                        .items_center()
                        .overflow_hidden()
                        .child(status_dot(c.add_gutter))
                        .child(
                            div()
                                .text_xs()
                                .text_color(c.text_secondary)
                                .truncate()
                                .child(right_label),
                        ),
                ),
        )
        .child(hairline_h(&c))
        .child(
            v_flex()
                .flex_1()
                .items_center()
                .justify_center()
                .p(px(24.))
                .child(
                    v_flex()
                        .w(px(480.))
                        .p(px(20.))
                        .gap(px(12.))
                        .rounded(px(8.))
                        .bg(c.surface_panel)
                        .border_1()
                        .border_color(c.border_default)
                        .child(
                            h_flex()
                                .gap(px(8.))
                                .items_center()
                                .child(icon_16(kind.icon(), c.accent))
                                .child(
                                    div()
                                        .text_sm()
                                        .font_weight(FontWeight::MEDIUM)
                                        .text_color(c.text_primary)
                                        .child(i18n.t(kind.label_key())),
                                ),
                        )
                        .child(
                            div()
                                .text_xs()
                                .text_color(c.text_secondary)
                                .child(subtitle),
                        )
                        .child(hairline_h(&c))
                        .child(
                            v_flex()
                                .gap(px(6.))
                                .children(capabilities.into_iter().map(|cap| {
                                    h_flex()
                                        .gap(px(8.))
                                        .items_center()
                                        .child(status_dot(c.accent))
                                        .child(
                                            div()
                                                .text_xs()
                                                .text_color(c.text_primary)
                                                .child(cap),
                                        )
                                })),
                        ),
                ),
        )
}

#[cfg(test)]
mod tests {
    use gpui_kit::{DevicePixels, Size};

    use super::{rgba_to_render_image_direct, rgba_vec_to_render_image_direct};

    #[test]
    fn direct_rgba_to_render_image_swaps_to_bgra_without_png() {
        let rgba = [10u8, 20, 30, 255, 200, 150, 100, 128];
        let img = rgba_to_render_image_direct(2, 1, &rgba).expect("valid 2x1 RGBA");
        assert_eq!(img.frame_count(), 1);
        assert_eq!(
            img.size(0),
            Size {
                width: DevicePixels(2),
                height: DevicePixels(1),
            }
        );
        assert_eq!(
            img.as_bytes(0),
            Some(&[30u8, 20, 10, 255, 100, 150, 200, 128][..])
        );

        let img_owned =
            rgba_vec_to_render_image_direct(2, 1, rgba.to_vec()).expect("valid owned RGBA");
        assert_eq!(img_owned.as_bytes(0), img.as_bytes(0));
    }

    #[test]
    fn direct_rgba_to_render_image_rejects_invalid_dimensions_or_length() {
        assert!(rgba_to_render_image_direct(0, 4, &[]).is_none());
        assert!(rgba_to_render_image_direct(4, 0, &[]).is_none());
        assert!(rgba_to_render_image_direct(2, 2, &[0u8; 12]).is_none());
        assert!(rgba_vec_to_render_image_direct(2, 2, vec![0u8; 8]).is_none());
    }
}
