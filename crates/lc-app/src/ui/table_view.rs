//! Table (CSV/TSV/Excel) & Structured Data (JSON/YAML/TOML/XML) Compare View (`TableView`).
//! Wave 3B owns full interactive grid, key-column matching, Tree <-> Raw toggle, and cell edits.

use gpui_kit::*;
use lc_core::{Locale, SessionKind, SessionProfile};
use lc_data::{StructuredDiffResult, TableDiffResult};
use uuid::Uuid;

use crate::state::TabKind;
use crate::ui::view_bridge::{ViewEvent, ViewRuntimeContext, render_view_stub_frame};

pub struct TableView {
    pub tab_id: Uuid,
    pub profile: SessionProfile,
    pub rt: ViewRuntimeContext,
    pub is_structured: bool,
    pub last_table_diff: Option<TableDiffResult>,
    pub last_structured_diff: Option<StructuredDiffResult>,
}

impl EventEmitter<ViewEvent> for TableView {}

impl TableView {
    pub fn new(
        tab_id: Uuid,
        profile: SessionProfile,
        rt: ViewRuntimeContext,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Self {
        let is_structured = profile.kind == SessionKind::StructuredCompare;
        Self {
            tab_id,
            profile,
            rt,
            is_structured,
            last_table_diff: None,
            last_structured_diff: None,
        }
    }

    pub fn sync_runtime(&mut self, rt: ViewRuntimeContext, cx: &mut Context<Self>) {
        self.rt = rt;
        cx.notify();
    }
}

impl Render for TableView {
    fn render(&mut self, _window: &mut Window, _cx: &mut Context<Self>) -> impl IntoElement {
        let i18n = self.rt.i18n();
        let kind = if self.is_structured {
            TabKind::StructuredCompare
        } else {
            TabKind::TableCompare
        };
        let caps = if i18n.locale() == Locale::ZhCn {
            [
                "CSV / TSV / Excel 多工作表切换、主键列对齐与数值容差",
                "JSON / YAML / TOML / XML 键序无关树形对比与类型变化警示",
                "单元格内联编辑、结构树/原始文本一键切换与 CSV 导出",
            ]
        } else {
            [
                "CSV / TSV / Excel multi-sheet compare, key-column alignment and tolerance",
                "JSON / YAML / TOML / XML semantic tree diff with type-change alerts",
                "Inline cell editing, Tree/Raw view switch and CSV export",
            ]
        };
        render_view_stub_frame(
            kind,
            &self.profile,
            &self.rt,
            i18n.pick(
                "表格与结构化数据视图实体已就绪（接入 lc-data 引擎）",
                "Table & Structured Data view entity ready (binds lc-data engine)",
            ),
            caps,
        )
    }
}
