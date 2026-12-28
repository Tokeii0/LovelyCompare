//! 3-Way Text Merge View (`MergeView`) — Wave 3B owns full interactive implementation
//! (Left/Base/Right 3-pane top + editable Output pane + conflict resolution + AI suggestion).

use gpui_kit::*;
use lc_core::{Locale, SessionProfile};
use lc_diff::MergeResult;
use uuid::Uuid;

use crate::state::TabKind;
use crate::ui::view_bridge::{ViewEvent, ViewRuntimeContext, render_view_stub_frame};

pub struct MergeView {
    pub tab_id: Uuid,
    pub profile: SessionProfile,
    pub rt: ViewRuntimeContext,
    pub last_merge: Option<MergeResult>,
    pub last_ai_suggestion: Option<(usize, String)>,
}

impl EventEmitter<ViewEvent> for MergeView {}

impl MergeView {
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
            last_merge: None,
            last_ai_suggestion: None,
        }
    }

    pub fn sync_runtime(&mut self, rt: ViewRuntimeContext, cx: &mut Context<Self>) {
        self.rt = rt;
        cx.notify();
    }

    pub fn apply_ai_suggestion(
        &mut self,
        conflict_id: usize,
        code: String,
        cx: &mut Context<Self>,
    ) {
        self.last_ai_suggestion = Some((conflict_id, code));
        cx.notify();
    }
}

impl Render for MergeView {
    fn render(&mut self, _window: &mut Window, _cx: &mut Context<Self>) -> impl IntoElement {
        let i18n = self.rt.i18n();
        let caps = if i18n.locale() == Locale::ZhCn {
            [
                "顶部三栏 Left / Base / Right + 底部可编辑合并输出区",
                "一键 Take Left / Take Right / Take Both / Take Base / AI 建议",
                "未解决冲突跳转、保存前冲突检查与 git mergetool 兼容",
            ]
        } else {
            [
                "Top 3-pane Left / Base / Right + editable bottom Output pane",
                "One-click Take Left / Right / Both / Base / AI Suggest",
                "Unresolved conflict navigation and git mergetool workflow",
            ]
        };
        render_view_stub_frame(
            TabKind::TextMerge,
            &self.profile,
            &self.rt,
            i18n.pick(
                "三路合并视图实体已就绪（接入 lc-diff 三路合并引擎）",
                "3-Way Merge view entity ready (binds lc-diff merge engine)",
            ),
            caps,
        )
    }
}
