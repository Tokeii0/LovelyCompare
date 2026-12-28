//! Forensic Plagiarism & Batch Code Similarity View (`PlagiarismView`).
//!
//! Starter GPUI view entity stub wired into `LovelyCompareShell` for zero-collision
//! parallel implementation against `lc-plagiarism`.

use gpui_kit::*;
use lc_core::SessionProfile;
use uuid::Uuid;

use crate::state::TabKind;
use crate::ui::view_bridge::{ViewEvent, ViewRuntimeContext, render_view_stub_frame};

/// GPUI view entity for pairwise code plagiarism analysis and batch folder similarity matrices.
pub struct PlagiarismView {
    pub tab_id: Uuid,
    pub profile: SessionProfile,
    pub rt: ViewRuntimeContext,
}

impl EventEmitter<ViewEvent> for PlagiarismView {}

impl PlagiarismView {
    /// Backing analysis engine crate linked for this view.
    pub const ENGINE_CRATE: &'static str = lc_plagiarism::CRATE_NAME;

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

impl Render for PlagiarismView {
    fn render(&mut self, _window: &mut Window, _cx: &mut Context<Self>) -> impl IntoElement {
        let i18n = self.rt.i18n();
        render_view_stub_frame(
            TabKind::PlagiarismCompare,
            &self.profile,
            &self.rt,
            i18n.t("plagiarism.title"),
            [
                i18n.t("plagiarism.canonical_rename"),
                i18n.t("plagiarism.ast_structure"),
                i18n.t("plagiarism.chain_of_custody"),
            ],
        )
    }
}
