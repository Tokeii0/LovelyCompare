//! Binary Executable & Package Forensics View (`BinaryView`) stub.
//!
//! Powered by `lc-binary` (PE/ELF/Mach-O/IPA/JAR/WAR); follows the standard
//! `ViewRuntimeContext` + `EventEmitter<ViewEvent>` shell bridge.

use gpui_kit::*;
use lc_core::SessionProfile;
use uuid::Uuid;

use crate::state::TabKind;
use crate::ui::view_bridge::{ViewEvent, ViewRuntimeContext, render_view_stub_frame};

/// GPUI view entity for executable (PE/ELF/Mach-O) and package (IPA/JAR/WAR) binary forensics.
pub struct BinaryView {
    pub tab_id: Uuid,
    pub profile: SessionProfile,
    pub rt: ViewRuntimeContext,
}

impl EventEmitter<ViewEvent> for BinaryView {}

impl BinaryView {
    /// Backing binary forensics engine crate linked for this view.
    pub const ENGINE_CRATE: &'static str = lc_binary::CRATE_NAME;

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

impl Render for BinaryView {
    fn render(&mut self, _window: &mut Window, _cx: &mut Context<Self>) -> impl IntoElement {
        let i18n = self.rt.i18n();
        render_view_stub_frame(
            TabKind::BinaryCompare,
            &self.profile,
            &self.rt,
            i18n.pick(
                "支持 PE (.exe/.dll/.sys)、ELF (.so/.elf/.o)、Mach-O (.dylib) 及 IPA/JAR/WAR 节区、导入导出与符号对比",
                "Inspect PE (.exe/.dll/.sys), ELF (.so/.elf/.o), Mach-O (.dylib), and IPA/JAR/WAR sections, imports, and symbols",
            ),
            [
                i18n.t("binary.sections"),
                i18n.t("binary.imports"),
                i18n.t("binary.archive_entries"),
            ],
        )
    }
}
