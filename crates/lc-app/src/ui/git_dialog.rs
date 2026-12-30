//! Native Git Quick Compare Panel (`GitPanelView`) mounted inside Left Dock's `Git` tab.
//!
//! Powered directly by `lc_vfs::GitFs`: auto-discovers the active Git repository, lists
//! branches, tags, and recent commits in the background, and opens live `git://` tree diffs
//! inside `FolderView` (Working Tree, Staged Index, Branches, Tags, Commits).

use std::path::PathBuf;

use chrono::Local;
use gpui_kit::assets::IconName;
use gpui_kit::component::button::{Button, ButtonVariants as _};
use gpui_kit::component::input::{Input, InputEvent, InputState};
use gpui_kit::component::{Disableable as _, Sizable as _, h_flex, v_flex};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;
use lc_core::VfsUri;
use lc_vfs::{
    GIT_REV_INDEX, GIT_REV_WORKTREE, GitChangeCategory, GitFs, GitRangeFileChange, GitRangeReview,
    GitRepoSummary, compare_git_range,
};

use crate::state::TabKind;
use crate::ui::view_bridge::{ViewEvent, ViewRuntimeContext};
use crate::ui::{BTN_CHIP_H, LcButtonExt as _, hairline_h, icon_14, status_dot};

/// Which side (`Left` or `Right`) receives the next clicked Git reference.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum RefPickTarget {
    Left,
    #[default]
    Right,
}

/// Active category tab inside the compact Left Dock Git browser.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum GitRefCategory {
    #[default]
    Branches,
    Tags,
    Commits,
}

/// Native Git quick-compare panel mounted inside Left Dock's `Git` tab.
pub struct GitPanelView {
    pub rt: ViewRuntimeContext,
    pub repo_summary: Option<GitRepoSummary>,

    repo_input: Entity<InputState>,
    left_ref: String,
    right_ref: String,
    pick_target: RefPickTarget,
    category: GitRefCategory,
    is_loading: bool,
    has_loaded_once: bool,
    load_error: Option<String>,
    load_generation: u64,

    // Multi-commit PR / range semantic review (`base..head`)
    range_review: Option<GitRangeReview>,
    range_loading: bool,
    range_error: Option<String>,
    range_generation: u64,
}

impl EventEmitter<ViewEvent> for GitPanelView {}

impl GitPanelView {
    pub fn new(rt: ViewRuntimeContext, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let initial_cwd = std::env::current_dir()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|_| ".".to_string());

        let repo_input = cx.new(|cx| {
            let mut s = InputState::new(window, cx).placeholder("E:/path/to/git-repo");
            s.set_value(initial_cwd, window, cx);
            s
        });

        cx.subscribe(&repo_input, |this, _, event: &InputEvent, cx| {
            if matches!(event, InputEvent::PressEnter { .. }) {
                this.refresh_repo(cx);
            }
        })
        .detach();

        Self {
            rt,
            repo_summary: None,
            repo_input,
            left_ref: "HEAD".to_string(),
            right_ref: GIT_REV_WORKTREE.to_string(),
            pick_target: RefPickTarget::Right,
            category: GitRefCategory::Branches,
            is_loading: false,
            has_loaded_once: false,
            load_error: None,
            load_generation: 0,
            range_review: None,
            range_loading: false,
            range_error: None,
            range_generation: 0,
        }
    }

    /// Lazily trigger the initial `GitFs::discover_repo` + `summarize_repo` scan the first time
    /// the Git panel becomes visible, keeping frame-1 startup I/O at zero when hidden.
    pub fn ensure_loaded(&mut self, cx: &mut Context<Self>) {
        if !self.has_loaded_once && !self.is_loading {
            self.refresh_repo(cx);
        }
    }

    pub fn sync_runtime(&mut self, rt: ViewRuntimeContext, cx: &mut Context<Self>) {
        self.rt = rt;
        cx.notify();
    }

    fn refresh_repo(&mut self, cx: &mut Context<Self>) {
        self.has_loaded_once = true;
        let raw_path = self.repo_input.read(cx).value().trim().to_string();
        let search_path = if raw_path.is_empty() {
            std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
        } else {
            PathBuf::from(raw_path)
        };

        self.load_generation += 1;
        let generation = self.load_generation;
        self.is_loading = true;
        self.load_error = None;
        self.range_generation += 1;
        self.range_loading = false;
        self.range_review = None;
        self.range_error = None;
        cx.notify();

        let bg = cx.background_executor().spawn(async move {
            let root = GitFs::discover_repo(&search_path)?;
            GitFs::summarize_repo(&root, 25)
        });

        cx.spawn(async move |this, cx| {
            let res = bg.await;
            let _ = this.update(cx, |view, cx| {
                if view.load_generation != generation {
                    return;
                }
                view.is_loading = false;
                match res {
                    Ok(summary) => {
                        let root_display = summary.repo_root.to_string_lossy().into_owned();
                        let branch_count = summary.branches.len();
                        let commit_count = summary.recent_commits.len();
                        view.repo_summary = Some(summary);
                        view.load_error = None;
                        cx.emit(ViewEvent::LogOperation(format!(
                            "GitFS: {} ({branch_count} branches, {commit_count} recent commits)",
                            root_display
                        )));
                    }
                    Err(err) => {
                        view.repo_summary = None;
                        view.load_error = Some(err.to_string());
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn launch_git_compare(
        &self,
        left_rev: &str,
        right_rev: &str,
        cx: &mut Context<Self>,
    ) {
        let i18n = self.rt.i18n();
        let Some(summary) = &self.repo_summary else {
            cx.emit(ViewEvent::Toast {
                is_error: true,
                message: i18n
                    .pick("请先加载有效的 Git 仓库路径", "Load a valid Git repository first")
                    .into(),
            });
            return;
        };

        let left_uri = VfsUri::git(&summary.repo_root, left_rev, "");
        let right_uri = VfsUri::git(&summary.repo_root, right_rev, "");
        let repo_name = summary
            .repo_root
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "repo".into());
        let title = format!("Git {repo_name}: {left_rev} <-> {right_rev}");

        cx.emit(ViewEvent::LogOperation(format!("Open {title}")));
        cx.emit(ViewEvent::OpenCompare {
            kind: TabKind::FolderCompare,
            left: Some(left_uri),
            right: Some(right_uri),
            base: None,
            output: None,
            title: Some(title),
        });
    }

    fn assign_ref(&mut self, rev: String, explicit: Option<RefPickTarget>, cx: &mut Context<Self>) {
        let target = explicit.unwrap_or(self.pick_target);
        match target {
            RefPickTarget::Left => self.left_ref = rev,
            RefPickTarget::Right => self.right_ref = rev,
        }
        cx.notify();
    }

    fn resolved_range_refs(&self) -> (String, String) {
        let is_virtual = |r: &str| r == GIT_REV_WORKTREE || r == GIT_REV_INDEX;
        if !is_virtual(&self.left_ref) && !is_virtual(&self.right_ref) {
            return (self.left_ref.clone(), self.right_ref.clone());
        }
        if let Some(summary) = &self.repo_summary
            && summary.recent_commits.len() >= 2
        {
            return (
                summary.recent_commits[1].short_id.clone(),
                summary.recent_commits[0].short_id.clone(),
            );
        }
        ("HEAD~1".to_string(), "HEAD".to_string())
    }

    fn run_range_review(&mut self, cx: &mut Context<Self>) {
        let i18n = self.rt.i18n();
        let Some(summary) = &self.repo_summary else {
            cx.emit(ViewEvent::Toast {
                is_error: true,
                message: i18n
                    .pick("请先加载有效的 Git 仓库路径", "Load a valid Git repository first")
                    .into(),
            });
            return;
        };

        let repo_root = summary.repo_root.clone();
        let (base_ref, head_ref) = self.resolved_range_refs();

        self.range_generation += 1;
        let generation = self.range_generation;
        self.range_loading = true;
        self.range_error = None;
        cx.notify();

        let base_bg = base_ref.clone();
        let head_bg = head_ref.clone();
        let bg = cx.background_executor().spawn(async move {
            compare_git_range(&repo_root, &base_bg, &head_bg)
        });

        cx.spawn(async move |this, cx| {
            let res = bg.await;
            let _ = this.update(cx, |view, cx| {
                if view.range_generation != generation {
                    return;
                }
                view.range_loading = false;
                match res {
                    Ok(review) => {
                        let summary_msg = format!(
                            "Git range {}..{}: {} commits, {} files (+{} -{} fmt={} mov={} mod={})",
                            review.base_ref,
                            review.head_ref,
                            review.commits.len(),
                            review.counts.total_files,
                            review.counts.added,
                            review.counts.removed,
                            review.counts.formatting_only,
                            review.counts.moved,
                            review.counts.logic_modified,
                        );
                        view.range_review = Some(review);
                        view.range_error = None;
                        cx.emit(ViewEvent::LogOperation(summary_msg));
                    }
                    Err(err) => {
                        view.range_error = Some(err.to_string());
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn open_range_file_diff(
        &self,
        review: &GitRangeReview,
        file: &GitRangeFileChange,
        cx: &mut Context<Self>,
    ) {
        let left_path = file.previous_path.as_deref().unwrap_or(&file.path);
        let left = if file.category == GitChangeCategory::Added {
            None
        } else {
            Some(VfsUri::git(&review.repo_root, &review.base_commit, left_path))
        };
        let right = if file.category == GitChangeCategory::Removed {
            None
        } else {
            Some(VfsUri::git(&review.repo_root, &review.head_commit, &file.path))
        };

        let base_short: String = review.base_commit.chars().take(7).collect();
        let head_short: String = review.head_commit.chars().take(7).collect();
        let file_name = file.path.rsplit('/').next().unwrap_or(&file.path);
        let title = format!("Git {base_short}..{head_short} · {file_name}");

        cx.emit(ViewEvent::LogOperation(format!(
            "Open Git range diff [{:?}] {}",
            file.category, file.path
        )));
        cx.emit(ViewEvent::OpenCompare {
            kind: TabKind::TextCompare,
            left,
            right,
            base: None,
            output: None,
            title: Some(title),
        });
    }

    fn render_category_tab(
        &self,
        id: &'static str,
        cat: GitRefCategory,
        label: String,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let c = self.rt.colors;
        let active = self.category == cat;
        div()
            .id(id)
            .flex_1()
            .h(px(BTN_CHIP_H))
            .rounded(px(5.))
            .flex()
            .items_center()
            .justify_center()
            .cursor_pointer()
            .text_xs()
            .font_weight(if active {
                FontWeight::MEDIUM
            } else {
                FontWeight::NORMAL
            })
            .bg(if active { c.accent_subtle } else { c.surface_panel })
            .text_color(if active { c.accent } else { c.text_secondary })
            .border_1()
            .border_color(if active { c.accent } else { c.border_subtle })
            .child(label)
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(move |this, _, _, cx| {
                    this.category = cat;
                    cx.notify();
                }),
            )
            .into_any_element()
    }

    fn render_ref_row(
        &self,
        id: (&'static str, usize),
        icon: IconName,
        primary: String,
        secondary: Option<String>,
        rev_token: String,
        highlight_head: bool,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let c = self.rt.colors;
        let is_left = self.left_ref == rev_token;
        let is_right = self.right_ref == rev_token;

        let rev_click = rev_token.clone();
        let rev_l = rev_token.clone();
        let rev_r = rev_token;

        h_flex()
            .id(id)
            .w_full()
            .px(px(6.))
            .py(px(5.))
            .gap(px(6.))
            .rounded(px(4.))
            .items_center()
            .cursor_pointer()
            .bg(if is_left || is_right {
                c.surface_active
            } else {
                c.surface_sidebar
            })
            .hover(|s| s.bg(c.surface_hover))
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(move |this, _, _, cx| {
                    this.assign_ref(rev_click.clone(), None, cx);
                }),
            )
            .child(icon_14(
                icon,
                if highlight_head {
                    c.accent
                } else {
                    c.text_muted
                },
            ))
            .child(
                v_flex()
                    .flex_1()
                    .overflow_hidden()
                    .child(
                        div()
                            .text_xs()
                            .font_weight(if highlight_head {
                                FontWeight::MEDIUM
                            } else {
                                FontWeight::NORMAL
                            })
                            .text_color(c.text_primary)
                            .truncate()
                            .child(primary),
                    )
                    .when_some(secondary, |el, sub| {
                        el.child(
                            div()
                                .text_xs()
                                .text_color(c.text_muted)
                                .truncate()
                                .child(sub),
                        )
                    }),
            )
            // Compact one-click L / R assigners
            .child(
                h_flex()
                    .gap(px(4.))
                    .flex_shrink_0()
                    .child(
                        div()
                            .id(("git-set-l", id.1))
                            .w(px(20.))
                            .h(px(20.))
                            .rounded(px(4.))
                            .flex()
                            .items_center()
                            .justify_center()
                            .text_size(px(11.))
                            .font_weight(FontWeight::SEMIBOLD)
                            .bg(if is_left { c.del_bg } else { c.surface_panel })
                            .text_color(if is_left { c.del_fg } else { c.text_muted })
                            .border_1()
                            .border_color(if is_left { c.del_gutter } else { c.border_subtle })
                            .child("L")
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(move |this, _, _, cx| {
                                    cx.stop_propagation();
                                    this.assign_ref(rev_l.clone(), Some(RefPickTarget::Left), cx);
                                }),
                            ),
                    )
                    .child(
                        div()
                            .id(("git-set-r", id.1))
                            .w(px(20.))
                            .h(px(20.))
                            .rounded(px(4.))
                            .flex()
                            .items_center()
                            .justify_center()
                            .text_size(px(11.))
                            .font_weight(FontWeight::SEMIBOLD)
                            .bg(if is_right { c.add_bg } else { c.surface_panel })
                            .text_color(if is_right { c.add_fg } else { c.text_muted })
                            .border_1()
                            .border_color(if is_right { c.add_gutter } else { c.border_subtle })
                            .child("R")
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(move |this, _, _, cx| {
                                    cx.stop_propagation();
                                    this.assign_ref(rev_r.clone(), Some(RefPickTarget::Right), cx);
                                }),
                            ),
                    ),
            )
            .into_any_element()
    }
}

impl Render for GitPanelView {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let c = self.rt.colors;
        let i18n = self.rt.i18n();
        let has_repo = self.repo_summary.is_some();

        let repo_header = self.repo_summary.as_ref().map(|s| {
            let repo_name = s
                .repo_root
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| s.repo_root.to_string_lossy().into_owned());
            let head_label = s.head_ref.clone().unwrap_or_else(|| {
                s.head_commit
                    .as_deref()
                    .map(|h| h.chars().take(7).collect())
                    .unwrap_or_else(|| "HEAD".into())
            });
            (
                repo_name,
                head_label,
                s.branches.len(),
                s.tags.len(),
                s.recent_commits.len(),
            )
        });

        let left_ref_now = self.left_ref.clone();
        let right_ref_now = self.right_ref.clone();
        let (range_base_label, range_head_label) = self.resolved_range_refs();

        let range_review_card = self.range_review.as_ref().map(|review| {
            let base_short: String = review.base_commit.chars().take(7).collect();
            let head_short: String = review.head_commit.chars().take(7).collect();
            let commit_count = review.commits.len();
            let counts = &review.counts;

            let badge_chip = |label: String, bg: Hsla, fg: Hsla| {
                div()
                    .px(px(5.))
                    .py(px(1.))
                    .rounded(px(3.))
                    .bg(bg)
                    .text_xs()
                    .text_color(fg)
                    .child(label)
            };

            let file_rows: Vec<AnyElement> = if review.files.is_empty() {
                vec![
                    div()
                        .text_xs()
                        .text_color(c.text_muted)
                        .py(px(4.))
                        .child(i18n.pick("该提交范围内无文件变更", "No changed files in range"))
                        .into_any_element(),
                ]
            } else {
                review
                    .files
                    .iter()
                    .enumerate()
                    .map(|(ix, file)| {
                        let (tag, tag_bg, tag_fg) = match file.category {
                            GitChangeCategory::Added => ("ADD", c.add_bg, c.add_fg),
                            GitChangeCategory::Removed => ("DEL", c.del_bg, c.del_fg),
                            GitChangeCategory::FormattingOnly => {
                                ("FMT", c.surface_editor, c.text_muted)
                            }
                            GitChangeCategory::Moved => ("MOV", c.accent_subtle, c.accent),
                            GitChangeCategory::LogicModified => ("MOD", c.mod_bg, c.mod_fg),
                        };
                        let stat_label = if file.is_binary {
                            "BIN".to_string()
                        } else {
                            format!("+{} -{}", file.lines_added, file.lines_removed)
                        };
                        let display_path = match &file.previous_path {
                            Some(prev) => format!("{} ← {}", file.path, prev),
                            None => file.path.clone(),
                        };
                        let review_clone = review.clone();
                        let file_clone = file.clone();

                        h_flex()
                            .id(("git-range-file", ix))
                            .w_full()
                            .px(px(6.))
                            .py(px(4.))
                            .gap(px(5.))
                            .rounded(px(4.))
                            .items_center()
                            .cursor_pointer()
                            .bg(c.surface_editor)
                            .hover(|s| s.bg(c.surface_hover))
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(move |this, _, _, cx| {
                                    this.open_range_file_diff(&review_clone, &file_clone, cx);
                                }),
                            )
                            .child(
                                div()
                                    .px(px(4.))
                                    .py(px(1.))
                                    .rounded(px(3.))
                                    .bg(tag_bg)
                                    .text_xs()
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(tag_fg)
                                    .flex_shrink_0()
                                    .child(tag),
                            )
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .text_xs()
                                    .text_color(c.text_primary)
                                    .truncate()
                                    .child(display_path),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(c.text_muted)
                                    .flex_shrink_0()
                                    .child(stat_label),
                            )
                            .into_any_element()
                    })
                    .collect()
            };

            v_flex()
                .w_full()
                .p(px(8.))
                .gap(px(6.))
                .rounded(px(6.))
                .bg(c.surface_panel)
                .border_1()
                .border_color(c.border_default)
                .child(
                    h_flex()
                        .items_center()
                        .justify_between()
                        .gap(px(4.))
                        .child(
                            h_flex()
                                .gap(px(5.))
                                .items_center()
                                .overflow_hidden()
                                .child(icon_14(IconName::GitCommitHorizontal, c.accent))
                                .child(
                                    div()
                                        .text_xs()
                                        .font_weight(FontWeight::MEDIUM)
                                        .text_color(c.text_primary)
                                        .truncate()
                                        .child(format!("{base_short}..{head_short}")),
                                ),
                        )
                        .child(
                            h_flex()
                                .gap(px(4.))
                                .items_center()
                                .flex_shrink_0()
                                .child(
                                    div()
                                        .px(px(5.))
                                        .py(px(1.))
                                        .rounded(px(3.))
                                        .bg(c.accent_subtle)
                                        .text_xs()
                                        .text_color(c.accent)
                                        .child(format!(
                                            "{commit_count} {}",
                                            i18n.pick("提交", "commits")
                                        )),
                                )
                                .child(
                                    Button::new("git-range-close")
                                        .ghost()
                                        .lc_icon_sm()
                                        .icon(IconName::X)
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.range_review = None;
                                            cx.notify();
                                        })),
                                ),
                        ),
                )
                .child(
                    h_flex()
                        .flex_wrap()
                        .gap(px(4.))
                        .child(badge_chip(
                            format!("{} {}", i18n.pick("新增", "Add"), counts.added),
                            c.add_bg,
                            c.add_fg,
                        ))
                        .child(badge_chip(
                            format!("{} {}", i18n.pick("删除", "Del"), counts.removed),
                            c.del_bg,
                            c.del_fg,
                        ))
                        .child(badge_chip(
                            format!("{} {}", i18n.pick("仅格式", "Fmt"), counts.formatting_only),
                            c.surface_editor,
                            c.text_muted,
                        ))
                        .child(badge_chip(
                            format!("{} {}", i18n.pick("移动", "Mov"), counts.moved),
                            c.accent_subtle,
                            c.accent,
                        ))
                        .child(badge_chip(
                            format!("{} {}", i18n.pick("逻辑改", "Logic"), counts.logic_modified),
                            c.mod_bg,
                            c.mod_fg,
                        )),
                )
                .child(
                    v_flex()
                        .id("git-range-file-list")
                        .max_h(px(210.))
                        .overflow_y_scroll()
                        .gap(px(3.))
                        .children(file_rows),
                )
        });

        // Pre-build virtual target rows and category list rows before chaining builders.
        let special_rows = if has_repo {
            Some(
                v_flex()
                    .gap(px(3.))
                    .child(self.render_ref_row(
                        ("git-special", 10_000),
                        IconName::FolderOpen,
                        i18n.pick("工作区 (WORKTREE)", "Working Tree (WORKTREE)").into(),
                        None,
                        GIT_REV_WORKTREE.into(),
                        false,
                        cx,
                    ))
                    .child(self.render_ref_row(
                        ("git-special", 10_001),
                        IconName::FileDiff,
                        i18n.pick("暂存区 (INDEX)", "Staged Index (INDEX)").into(),
                        None,
                        GIT_REV_INDEX.into(),
                        false,
                        cx,
                    )),
            )
        } else {
            None
        };

        let category_section = if let Some((_, _, n_br, n_tag, n_com)) = &repo_header {
            let tab_bar = h_flex()
                .gap(px(4.))
                .child(self.render_category_tab(
                    "git-cat-branches",
                    GitRefCategory::Branches,
                    format!("{} ({n_br})", i18n.pick("分支", "Branches")),
                    cx,
                ))
                .child(self.render_category_tab(
                    "git-cat-tags",
                    GitRefCategory::Tags,
                    format!("{} ({n_tag})", i18n.pick("标签", "Tags")),
                    cx,
                ))
                .child(self.render_category_tab(
                    "git-cat-commits",
                    GitRefCategory::Commits,
                    format!("{} ({n_com})", i18n.pick("提交", "Commits")),
                    cx,
                ));

            let list_el: AnyElement = match (self.category, self.repo_summary.clone()) {
                (GitRefCategory::Branches, Some(s)) => {
                    if s.branches.is_empty() {
                        div()
                            .text_xs()
                            .text_color(c.text_muted)
                            .child(i18n.pick("无分支", "No branches"))
                            .into_any_element()
                    } else {
                        let mut rows = Vec::with_capacity(s.branches.len());
                        for (ix, b) in s.branches.into_iter().enumerate() {
                            let sub = format!(
                                "{}{}",
                                b.short_id,
                                if b.is_remote { " · remote" } else { "" }
                            );
                            rows.push(self.render_ref_row(
                                ("git-br", ix),
                                IconName::GitBranch,
                                b.name.clone(),
                                Some(sub),
                                b.name,
                                b.is_head,
                                cx,
                            ));
                        }
                        v_flex().gap(px(2.)).children(rows).into_any_element()
                    }
                }
                (GitRefCategory::Tags, Some(s)) => {
                    if s.tags.is_empty() {
                        div()
                            .text_xs()
                            .text_color(c.text_muted)
                            .child(i18n.pick("暂无标签", "No tags"))
                            .into_any_element()
                    } else {
                        let mut rows = Vec::with_capacity(s.tags.len());
                        for (ix, t) in s.tags.into_iter().enumerate() {
                            let sub = match t.message {
                                Some(msg) => format!("{} · {}", t.short_id, msg),
                                None => t.short_id,
                            };
                            rows.push(self.render_ref_row(
                                ("git-tag", 2000 + ix),
                                IconName::Tag,
                                t.name.clone(),
                                Some(sub),
                                t.name,
                                false,
                                cx,
                            ));
                        }
                        v_flex().gap(px(2.)).children(rows).into_any_element()
                    }
                }
                (GitRefCategory::Commits, Some(s)) => {
                    if s.recent_commits.is_empty() {
                        div()
                            .text_xs()
                            .text_color(c.text_muted)
                            .child(i18n.pick("暂无提交记录", "No commits"))
                            .into_any_element()
                    } else {
                        let mut rows = Vec::with_capacity(s.recent_commits.len());
                        for (ix, cm) in s.recent_commits.into_iter().enumerate() {
                            let date = cm
                                .committed_at
                                .with_timezone(&Local)
                                .format("%m-%d %H:%M");
                            let sub = format!("{} · {} · {date}", cm.short_id, cm.author_name);
                            rows.push(self.render_ref_row(
                                ("git-commit", 4000 + ix),
                                IconName::GitCommitHorizontal,
                                cm.summary,
                                Some(sub),
                                cm.short_id,
                                ix == 0,
                                cx,
                            ));
                        }
                        v_flex().gap(px(2.)).children(rows).into_any_element()
                    }
                }
                _ => div().into_any_element(),
            };

            Some(v_flex().gap(px(6.)).child(tab_bar).child(list_el))
        } else {
            None
        };

        v_flex()
            .id("git-panel-scroll")
            .size_full()
            .overflow_y_scroll()
            .p(px(10.))
            .gap(px(10.))
            // Repository path input + Refresh
            .child(
                v_flex()
                    .gap(px(6.))
                    .child(
                        div()
                            .text_xs()
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(c.text_secondary)
                            .child(i18n.pick("Git 仓库路径", "Git Repository")),
                    )
                    .child(
                        h_flex()
                            .gap(px(4.))
                            .items_center()
                            .child(
                                div()
                                    .flex_1()
                                    .child(Input::new(&self.repo_input).small().cleanable(true)),
                            )
                            .child(
                                Button::new("git-repo-refresh")
                                    .ghost()
                                    .lc_icon()
                                    .icon(IconName::RefreshCw)
                                    .disabled(self.is_loading)
                                    .tooltip(i18n.pick("刷新仓库", "Refresh repository"))
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.refresh_repo(cx);
                                    })),
                            ),
                    ),
            )
            // Discovered repository badge or error notice
            .when_some(repo_header.clone(), |el, (repo_name, head_label, _, _, _)| {
                el.child(
                    h_flex()
                        .px(px(8.))
                        .py(px(6.))
                        .gap(px(6.))
                        .rounded(px(6.))
                        .bg(c.surface_panel)
                        .border_1()
                        .border_color(c.border_default)
                        .items_center()
                        .justify_between()
                        .child(
                            h_flex()
                                .gap(px(6.))
                                .items_center()
                                .overflow_hidden()
                                .child(icon_14(IconName::FolderGit2, c.accent))
                                .child(
                                    div()
                                        .text_xs()
                                        .font_weight(FontWeight::MEDIUM)
                                        .text_color(c.text_primary)
                                        .truncate()
                                        .child(repo_name),
                                ),
                        )
                        .child(
                            h_flex()
                                .px(px(6.))
                                .py(px(1.))
                                .gap(px(4.))
                                .rounded(px(4.))
                                .bg(c.accent_subtle)
                                .items_center()
                                .flex_shrink_0()
                                .child(status_dot(c.accent))
                                .child(
                                    div()
                                        .text_xs()
                                        .text_color(c.accent)
                                        .child(head_label),
                                ),
                        ),
                )
            })
            .when_some(self.load_error.clone(), |el, err| {
                el.child(
                    div()
                        .px(px(8.))
                        .py(px(6.))
                        .rounded(px(6.))
                        .bg(c.surface_panel)
                        .border_1()
                        .border_color(c.border_default)
                        .text_xs()
                        .text_color(c.text_muted)
                        .child(err),
                )
            })
            // One-click quick comparisons
            .child(
                v_flex()
                    .gap(px(6.))
                    .child(
                        Button::new("git-quick-worktree-head")
                            .secondary()
                            .lc_toolbar()
                            .w_full()
                            .icon(IconName::GitCompareArrows)
                            .label(i18n.pick("工作区 ↔ HEAD", "Worktree <-> HEAD"))
                            .disabled(!has_repo)
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.launch_git_compare("HEAD", GIT_REV_WORKTREE, cx);
                            })),
                    )
                    .child(
                        Button::new("git-quick-index-head")
                            .ghost()
                            .lc_toolbar()
                            .w_full()
                            .icon(IconName::GitBranch)
                            .label(i18n.pick("暂存区 ↔ HEAD", "Staged <-> HEAD"))
                            .disabled(!has_repo)
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.launch_git_compare("HEAD", GIT_REV_INDEX, cx);
                            })),
                    ),
            )
            .child(hairline_h(&c))
            // Selected Left / Right Ref slots
            .child(
                v_flex()
                    .gap(px(6.))
                    .child(
                        h_flex()
                            .items_center()
                            .justify_between()
                            .child(
                                div()
                                    .text_xs()
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(c.text_secondary)
                                    .child(i18n.pick("自定义双引用对比", "Compare Two Refs")),
                            )
                            .child(
                                Button::new("git-swap-refs")
                                    .ghost()
                                    .lc_icon_sm()
                                    .icon(IconName::ArrowLeftRight)
                                    .tooltip(i18n.pick("交换左右引用", "Swap refs"))
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        std::mem::swap(&mut this.left_ref, &mut this.right_ref);
                                        cx.notify();
                                    })),
                            ),
                    )
                    .child(
                        div()
                            .id("git-pick-left-slot")
                            .px(px(8.))
                            .py(px(5.))
                            .rounded(px(5.))
                            .cursor_pointer()
                            .bg(c.surface_panel)
                            .border_1()
                            .border_color(if self.pick_target == RefPickTarget::Left {
                                c.del_gutter
                            } else {
                                c.border_default
                            })
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(|this, _, _, cx| {
                                    this.pick_target = RefPickTarget::Left;
                                    cx.notify();
                                }),
                            )
                            .child(
                                h_flex()
                                    .gap(px(6.))
                                    .items_center()
                                    .child(status_dot(c.del_gutter))
                                    .child(
                                        div()
                                            .text_xs()
                                            .text_color(c.text_muted)
                                            .child(i18n.pick("左", "L")),
                                    )
                                    .child(
                                        div()
                                            .flex_1()
                                            .text_xs()
                                            .font_weight(FontWeight::MEDIUM)
                                            .text_color(c.text_primary)
                                            .truncate()
                                            .child(left_ref_now.clone()),
                                    ),
                            ),
                    )
                    .child(
                        div()
                            .id("git-pick-right-slot")
                            .px(px(8.))
                            .py(px(5.))
                            .rounded(px(5.))
                            .cursor_pointer()
                            .bg(c.surface_panel)
                            .border_1()
                            .border_color(if self.pick_target == RefPickTarget::Right {
                                c.add_gutter
                            } else {
                                c.border_default
                            })
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(|this, _, _, cx| {
                                    this.pick_target = RefPickTarget::Right;
                                    cx.notify();
                                }),
                            )
                            .child(
                                h_flex()
                                    .gap(px(6.))
                                    .items_center()
                                    .child(status_dot(c.add_gutter))
                                    .child(
                                        div()
                                            .text_xs()
                                            .text_color(c.text_muted)
                                            .child(i18n.pick("右", "R")),
                                    )
                                    .child(
                                        div()
                                            .flex_1()
                                            .text_xs()
                                            .font_weight(FontWeight::MEDIUM)
                                            .text_color(c.text_primary)
                                            .truncate()
                                            .child(right_ref_now.clone()),
                                    ),
                            ),
                    )
                    .child(
                        Button::new("git-compare-selected-refs")
                            .primary()
                            .lc_action()
                            .w_full()
                            .icon(IconName::GitCompareArrows)
                            .label(i18n.pick("对比所选双引用", "Compare Selected Refs"))
                            .disabled(!has_repo)
                            .on_click(cx.listener(move |this, _, _, cx| {
                                let l = this.left_ref.clone();
                                let r = this.right_ref.clone();
                                this.launch_git_compare(&l, &r, cx);
                            })),
                    )
                    .child(
                        Button::new("git-range-review-btn")
                            .secondary()
                            .lc_toolbar()
                            .w_full()
                            .icon(IconName::GitCommitHorizontal)
                            .disabled(!has_repo || self.range_loading)
                            .label(if self.range_loading {
                                i18n.pick("正在分析提交范围...", "Analyzing commit range...")
                                    .to_string()
                            } else {
                                format!(
                                    "{} ({range_base_label}..{range_head_label})",
                                    i18n.pick("提交范围审阅", "Range Review")
                                )
                            })
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.run_range_review(cx);
                            })),
                    ),
            )
            // Range review error or semantic classification card
            .when_some(self.range_error.clone(), |el, err| {
                el.child(
                    div()
                        .px(px(8.))
                        .py(px(6.))
                        .rounded(px(6.))
                        .bg(c.del_bg)
                        .border_1()
                        .border_color(c.del_gutter)
                        .text_xs()
                        .text_color(c.del_fg)
                        .child(err),
                )
            })
            .when_some(range_review_card, |el, card| el.child(card))
            // Virtual targets (WORKTREE / INDEX)
            .when_some(special_rows, |el, rows| el.child(rows))
            // Category selector & list of branches / tags / commits
            .when_some(category_section, |el, section| el.child(section))
    }
}
