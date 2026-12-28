//! SQLite Database Schema, Row-Level Diff, and Migration SQL View (`SqliteView`) stub.
//!
//! Powered by `lc-sqlite`; follows the standard `ViewRuntimeContext` + `EventEmitter<ViewEvent>`
//! shell bridge so Wave B/C workers can implement the full interactive UI with zero shell edits.

use gpui_kit::*;
use lc_core::SessionProfile;
use uuid::Uuid;

use crate::state::TabKind;
use crate::ui::view_bridge::{ViewEvent, ViewRuntimeContext, render_view_stub_frame};

/// GPUI view entity for SQLite database schema, table/row diff, and migration SQL comparison.
pub struct SqliteView {
    pub tab_id: Uuid,
    pub profile: SessionProfile,
    pub rt: ViewRuntimeContext,
}

impl EventEmitter<ViewEvent> for SqliteView {}

impl SqliteView {
    /// Backing SQLite comparison engine crate linked for this view.
    pub const ENGINE_CRATE: &'static str = lc_sqlite::CRATE_NAME;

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

impl Render for SqliteView {
    fn render(&mut self, _window: &mut Window, _cx: &mut Context<Self>) -> impl IntoElement {
        let i18n = self.rt.i18n();
        render_view_stub_frame(
            TabKind::SqliteCompare,
            &self.profile,
            &self.rt,
            i18n.pick(
                "支持 .db / .sqlite / .sqlite3 / .db3 表结构 DDL 对比、主键对齐行级差异与迁移 SQL 生成",
                "Compare .db / .sqlite / .sqlite3 / .db3 schemas (DDL), key-aligned rows, and migration SQL",
            ),
            [
                i18n.t("sqlite.schema"),
                i18n.t("sqlite.rows"),
                i18n.t("sqlite.migration_sql"),
            ],
        )
    }
}
