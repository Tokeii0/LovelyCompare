//! Office Document Comparison View (`DocView`) stub for PDF, DOCX, and PPTX files.
//!
//! Powered by `lc-docs`; follows the standard `ViewRuntimeContext` + `EventEmitter<ViewEvent>`
//! shell bridge.

use gpui_kit::*;
use lc_core::SessionProfile;
use uuid::Uuid;

use crate::state::TabKind;
use crate::ui::view_bridge::{ViewEvent, ViewRuntimeContext, render_view_stub_frame};

/// GPUI view entity for PDF, DOCX, and PPTX structural and text comparison.
pub struct DocView {
    pub tab_id: Uuid,
    pub profile: SessionProfile,
    pub rt: ViewRuntimeContext,
}

impl EventEmitter<ViewEvent> for DocView {}

impl DocView {
    /// Backing office document comparison engine crate linked for this view.
    pub const ENGINE_CRATE: &'static str = lc_docs::CRATE_NAME;

    pub fn new(
        tab_id: Uuid,
        profile: SessionProfile,
        rt: ViewRuntimeContext,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Self {
        Self {
            tab_id,
            profile,
            rt,
        }
    }

    pub fn sync_runtime(&mut self, rt: ViewRuntimeContext, cx: &mut Context<Self>) {
        self.rt = rt;
        cx.notify();
    }
}

impl Render for DocView {
    fn render(&mut self, _window: &mut Window, _cx: &mut Context<Self>) -> impl IntoElement {
        let i18n = self.rt.i18n();
        render_view_stub_frame(
            TabKind::DocCompare,
            &self.profile,
            &self.rt,
            i18n.pick(
                "支持 PDF、Word (.docx) 与 PowerPoint (.pptx) 分页正文、段落表格与元数据语义对比",
                "Compare PDF, Word (.docx), and PowerPoint (.pptx) pages, paragraphs, embedded tables, and metadata",
            ),
            [
                i18n.t("doc.pages"),
                i18n.t("doc.paragraphs"),
                i18n.t("doc.metadata"),
            ],
        )
    }
}
