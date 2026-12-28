//! Git Quick Compare Panel (`GitPanelView`) mounted inside Left Dock's `Git` tab.
//! Wave 3B owns full interactive GitFS repo browser (branches, tags, commits, index, worktree).

use gpui_kit::assets::IconName;
use gpui_kit::component::button::{Button, ButtonVariants as _};
use gpui_kit::component::{Sizable as _, v_flex};
use gpui_kit::*;
use lc_vfs::GitRepoSummary;

use crate::state::TabKind;
use crate::ui::view_bridge::{ViewEvent, ViewRuntimeContext};

pub struct GitPanelView {
    pub rt: ViewRuntimeContext,
    pub repo_summary: Option<GitRepoSummary>,
}

impl EventEmitter<ViewEvent> for GitPanelView {}

impl GitPanelView {
    pub fn new(
        rt: ViewRuntimeContext,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Self {
        Self {
            rt,
            repo_summary: None,
        }
    }

    pub fn sync_runtime(&mut self, rt: ViewRuntimeContext, cx: &mut Context<Self>) {
        self.rt = rt;
        cx.notify();
    }
}

impl Render for GitPanelView {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let c = self.rt.colors;
        let i18n = self.rt.i18n();

        v_flex()
            .p(px(12.))
            .gap(px(12.))
            .child(
                div()
                    .text_xs()
                    .text_color(c.text_secondary)
                    .child(i18n.pick(
                        "快速对比本地 Git 仓库工作区、暂存区、分支与提交",
                        "Compare working tree, staged index, branches and commits",
                    )),
            )
            .child(
                v_flex()
                    .gap(px(6.))
                    .child(
                        Button::new("git-dock-worktree")
                            .secondary()
                            .small()
                            .w_full()
                            .icon(IconName::GitCompareArrows)
                            .label(format!("{} <-> HEAD", i18n.t("git.working_tree")))
                            .on_click(cx.listener(|_, _, _, cx| {
                                cx.emit(ViewEvent::OpenCompare {
                                    kind: TabKind::FolderCompare,
                                    left: None,
                                    right: None,
                                    base: None,
                                    output: None,
                                    title: None,
                                });
                            })),
                    )
                    .child(
                        Button::new("git-dock-staged")
                            .ghost()
                            .small()
                            .w_full()
                            .icon(IconName::GitBranch)
                            .label(format!("{} <-> HEAD", i18n.t("git.staged")))
                            .on_click(cx.listener(|_, _, _, cx| {
                                cx.emit(ViewEvent::OpenCompare {
                                    kind: TabKind::TextCompare,
                                    left: None,
                                    right: None,
                                    base: None,
                                    output: None,
                                    title: None,
                                });
                            })),
                    ),
            )
    }
}
