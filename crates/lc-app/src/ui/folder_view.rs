//! Folder Compare & Sync View (`FolderView`) — Wave 3B owns full interactive implementation
//! (parallel BLAKE3/timestamp/rules tree, filters, Dry-Run sync preview dialog, Recycle Bin).

use gpui_kit::*;
use lc_core::{Locale, SessionKind, SessionProfile};
use lc_vfs::{FolderCompareResult, SyncPlan};
use uuid::Uuid;

use crate::state::TabKind;
use crate::ui::view_bridge::{ViewEvent, ViewRuntimeContext, render_view_stub_frame};

pub struct FolderView {
    pub tab_id: Uuid,
    pub profile: SessionProfile,
    pub rt: ViewRuntimeContext,
    pub is_sync_mode: bool,
    pub last_compare: Option<FolderCompareResult>,
    pub pending_sync_plan: Option<SyncPlan>,
}

impl EventEmitter<ViewEvent> for FolderView {}

impl FolderView {
    pub fn new(
        tab_id: Uuid,
        profile: SessionProfile,
        rt: ViewRuntimeContext,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Self {
        let is_sync_mode = profile.kind == SessionKind::FolderSync;
        Self {
            tab_id,
            profile,
            rt,
            is_sync_mode,
            last_compare: None,
            pending_sync_plan: None,
        }
    }

    pub fn sync_runtime(&mut self, rt: ViewRuntimeContext, cx: &mut Context<Self>) {
        self.rt = rt;
        cx.notify();
    }
}

impl Render for FolderView {
    fn render(&mut self, _window: &mut Window, _cx: &mut Context<Self>) -> impl IntoElement {
        let i18n = self.rt.i18n();
        let kind = if self.is_sync_mode {
            TabKind::FolderSync
        } else {
            TabKind::FolderCompare
        };
        let caps = if i18n.locale() == Locale::ZhCn {
            [
                "并行 BLAKE3 / 时间戳大小 / 规则文本目录扫描",
                ".gitignore 与 Glob / 正则包含排除过滤",
                "同步前 Dry-Run 变更清单预览与系统回收站安全删除",
            ]
        } else {
            [
                "Parallel BLAKE3, timestamp/size and rules-based folder scan",
                ".gitignore and Glob/Regex include & exclude filters",
                "Mandatory Dry-Run change preview with Recycle Bin safe delete",
            ]
        };
        render_view_stub_frame(
            kind,
            &self.profile,
            &self.rt,
            i18n.pick(
                "文件夹对比与同步视图实体已就绪（接入 lc-vfs 引擎）",
                "Folder Compare & Sync view entity ready (binds lc-vfs engine)",
            ),
            caps,
        )
    }
}
