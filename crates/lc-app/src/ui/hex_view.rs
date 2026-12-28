//! Hex / Binary Compare View (`HexView`) — Wave 3B owns full interactive mmap hex grid,
//! byte editing, search, resync diff, and Multi-Endian Data Inspector sidebar.

use gpui_kit::*;
use lc_core::{Locale, SessionProfile};
use lc_data::DataInspectorValues;
use uuid::Uuid;

use crate::state::TabKind;
use crate::ui::view_bridge::{ViewEvent, ViewRuntimeContext, render_view_stub_frame};

pub struct HexView {
    pub tab_id: Uuid,
    pub profile: SessionProfile,
    pub rt: ViewRuntimeContext,
    pub inspector: Option<DataInspectorValues>,
}

impl EventEmitter<ViewEvent> for HexView {}

impl HexView {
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
            inspector: None,
        }
    }

    pub fn sync_runtime(&mut self, rt: ViewRuntimeContext, cx: &mut Context<Self>) {
        self.rt = rt;
        cx.notify();
    }
}

impl Render for HexView {
    fn render(&mut self, _window: &mut Window, _cx: &mut Context<Self>) -> impl IntoElement {
        let i18n = self.rt.i18n();
        let caps = if i18n.locale() == Locale::ZhCn {
            [
                "memmap2 大文件虚拟滚动（百 MB / GB 级文件零卡顿）",
                "同步双栏 Hex + ASCII 差异高亮与字节内联编辑",
                "多端序 Data Inspector（u8..f64 LE/BE + UTF-8/UTF-16）",
            ]
        } else {
            [
                "Memory-mapped virtual scrolling for multi-hundred-MB / GB files",
                "Synchronized dual Hex + ASCII diff highlighting and byte edits",
                "Multi-endian Data Inspector (u8..f64 LE/BE and UTF-8/UTF-16)",
            ]
        };
        render_view_stub_frame(
            TabKind::HexCompare,
            &self.profile,
            &self.rt,
            i18n.pick(
                "十六进制对比视图实体已就绪（接入 lc-data Hex 引擎）",
                "Hex Binary Compare view entity ready (binds lc-data hex engine)",
            ),
            caps,
        )
    }
}
