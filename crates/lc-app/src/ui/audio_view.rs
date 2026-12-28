//! Audio Waveform, Spectral FFT, and Loudness Comparison View (`AudioView`) stub.
//!
//! Powered by `lc-media`; follows the standard `ViewRuntimeContext` + `EventEmitter<ViewEvent>`
//! shell bridge.

use gpui_kit::*;
use lc_core::SessionProfile;
use uuid::Uuid;

use crate::state::TabKind;
use crate::ui::view_bridge::{ViewEvent, ViewRuntimeContext, render_view_stub_frame};

/// GPUI view entity for audio waveform, FFT spectrum, loudness, and tag comparison.
pub struct AudioView {
    pub tab_id: Uuid,
    pub profile: SessionProfile,
    pub rt: ViewRuntimeContext,
}

impl EventEmitter<ViewEvent> for AudioView {}

impl AudioView {
    /// Backing audio analysis engine crate linked for this view.
    pub const ENGINE_CRATE: &'static str = lc_media::CRATE_NAME;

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

impl Render for AudioView {
    fn render(&mut self, _window: &mut Window, _cx: &mut Context<Self>) -> impl IntoElement {
        let i18n = self.rt.i18n();
        render_view_stub_frame(
            TabKind::AudioCompare,
            &self.profile,
            &self.rt,
            i18n.pick(
                "支持 WAV / MP3 / FLAC / OGG / M4A 双轨波形渲染、FFT 频谱差异热图与 RMS/Peak 响度统计",
                "Compare WAV / MP3 / FLAC / OGG / M4A waveforms, FFT spectral differences, and RMS/Peak loudness",
            ),
            [
                i18n.t("audio.waveform"),
                i18n.t("audio.spectrum"),
                i18n.t("audio.metadata"),
            ],
        )
    }
}
