//! Text Compare View (`TextDiffView`) — Wave 3B owns full interactive implementation
//! (editable dual panes, Bezier diff ribbons, Global Diff Minimap, AST outline, move detection).

use gpui_kit::*;
use lc_core::{Locale, SessionProfile};
use lc_diff::DiffResult;
use uuid::Uuid;

use crate::state::TabKind;
use crate::ui::view_bridge::{ViewEvent, ViewRuntimeContext, render_view_stub_frame};

pub struct TextDiffView {
    pub tab_id: Uuid,
    pub profile: SessionProfile,
    pub rt: ViewRuntimeContext,
    pub last_diff: Option<DiffResult>,
    pub focused_left_line: Option<usize>,
    pub focused_right_line: Option<usize>,
}

impl EventEmitter<ViewEvent> for TextDiffView {}

impl TextDiffView {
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
            last_diff: None,
            focused_left_line: None,
            focused_right_line: None,
        }
    }

    pub fn sync_runtime(&mut self, rt: ViewRuntimeContext, cx: &mut Context<Self>) {
        self.rt = rt;
        cx.notify();
    }

    pub fn jump_to_line(
        &mut self,
        left_line: Option<usize>,
        right_line: Option<usize>,
        cx: &mut Context<Self>,
    ) {
        self.focused_left_line = left_line;
        self.focused_right_line = right_line;
        cx.notify();
    }

    pub fn apply_ai_merge_suggestion(&mut self, _code: String, _cx: &mut Context<Self>) {}
}

impl Render for TextDiffView {
    fn render(&mut self, _window: &mut Window, _cx: &mut Context<Self>) -> impl IntoElement {
        let i18n = self.rt.i18n();
        let caps = if i18n.locale() == Locale::ZhCn {
            [
                "双栏实时编辑、Undo/Redo、贝塞尔连接带与全局差异缩略图",
                "Myers / Patience / Histogram + 行内词/字符高亮与块移动检测",
                "Tree-sitter AST 语义大纲与底部当前行字符放大镜联动",
            ]
        } else {
            [
                "Editable side-by-side panes, Bezier ribbons and Global Diff Minimap",
                "Myers / Patience / Histogram with inline diff and move detection",
                "Tree-sitter AST semantic outline synced with Line Detail Strip",
            ]
        };
        render_view_stub_frame(
            TabKind::TextCompare,
            &self.profile,
            &self.rt,
            i18n.pick(
                "文本对比视图实体已就绪（接入 lc-diff 引擎）",
                "Text Compare view entity ready (binds lc-diff engine)",
            ),
            caps,
        )
    }
}
