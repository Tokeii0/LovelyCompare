//! Android APK Forensic Comparison View (`ApkView`).
//!
//! Starter GPUI view entity stub wired into `LovelyCompareShell` for zero-collision
//! parallel implementation against `lc-apk`.

use gpui_kit::*;
use lc_core::SessionProfile;
use uuid::Uuid;

use crate::state::TabKind;
use crate::ui::view_bridge::{ViewEvent, ViewRuntimeContext, render_view_stub_frame};

/// GPUI view entity for Android APK/AAB/XAPK forensic comparison (Manifest, DEX, SO, Signatures).
pub struct ApkView {
    pub tab_id: Uuid,
    pub profile: SessionProfile,
    pub rt: ViewRuntimeContext,
}

impl EventEmitter<ViewEvent> for ApkView {}

impl ApkView {
    /// Backing forensic analysis engine crate linked for this view.
    pub const ENGINE_CRATE: &'static str = lc_apk::CRATE_NAME;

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

impl Render for ApkView {
    fn render(&mut self, _window: &mut Window, _cx: &mut Context<Self>) -> impl IntoElement {
        let i18n = self.rt.i18n();
        render_view_stub_frame(
            TabKind::ApkCompare,
            &self.profile,
            &self.rt,
            i18n.t("apk.title"),
            [
                i18n.t("apk.manifest"),
                i18n.t("apk.dex"),
                i18n.t("apk.signature"),
            ],
        )
    }
}
