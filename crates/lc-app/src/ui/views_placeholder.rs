//! Clean Wave 3B view-slot placeholders for all 6 comparison workspaces + Git Quick Compare dialog.
//!
//! Wave 3B workers can replace each submodule (`folder_view`, `text_diff_view`, `merge_view`,
//! `table_view`, `hex_view`, `image_view`, `git_dialog`) in place without rewriting `shell.rs`.

use gpui_kit::assets::IconName;
use gpui_kit::component::button::{Button, ButtonVariants as _};
use gpui_kit::component::{Sizable as _, h_flex, v_flex};
use gpui_kit::*;

use crate::i18n::I18n;
use crate::state::{BottomDockTab, SessionTab, ShellCommand, TabKind};
use crate::theme::DiffThemeColors;
use crate::ui::{hairline_h, hairline_v, icon_16, status_dot};

/// Typed context handed to every Wave 3B session view module (`folder_view`, `text_diff_view`,
/// `merge_view`, `table_view`, `hex_view`, `image_view`, `git_dialog`).
#[derive(Clone, Copy)]
pub struct ViewSlotContext<'a> {
    pub tab: &'a SessionTab,
    pub colors: &'a DiffThemeColors,
    pub i18n: I18n,
}

/// Dispatch the active non-Home session tab to its dedicated view slot.
pub fn render_session_slot<V: 'static>(
    ctx: ViewSlotContext<'_>,
    on_command: impl Fn(ShellCommand, &mut V, &mut Window, &mut Context<V>) + Clone + 'static,
    cx: &mut Context<V>,
) -> AnyElement {
    match ctx.tab.kind {
        TabKind::FolderCompare | TabKind::FolderSync => {
            folder_view::render(ctx.tab, ctx.colors, ctx.i18n, on_command, cx).into_any_element()
        }
        TabKind::TextCompare => {
            text_diff_view::render(ctx.tab, ctx.colors, ctx.i18n, on_command, cx).into_any_element()
        }
        TabKind::TextMerge => {
            merge_view::render(ctx.tab, ctx.colors, ctx.i18n, on_command, cx).into_any_element()
        }
        TabKind::TableCompare | TabKind::StructuredCompare => {
            table_view::render(ctx.tab, ctx.colors, ctx.i18n, on_command, cx).into_any_element()
        }
        TabKind::HexCompare => {
            hex_view::render(ctx.tab, ctx.colors, ctx.i18n, on_command, cx).into_any_element()
        }
        TabKind::ImageCompare => {
            image_view::render(ctx.tab, ctx.colors, ctx.i18n, on_command, cx).into_any_element()
        }
        TabKind::Home => div().into_any_element(),
    }
}

fn render_slot_frame<V: 'static>(
    tab: &SessionTab,
    subtitle: &'static str,
    capabilities: [&'static str; 3],
    colors: &DiffThemeColors,
    i18n: I18n,
    on_command: impl Fn(ShellCommand, &mut V, &mut Window, &mut Context<V>) + Clone + 'static,
    cx: &mut Context<V>,
) -> impl IntoElement {
    let left_label = tab
        .profile
        .left
        .as_ref()
        .map(|u| u.display_short())
        .unwrap_or_else(|| i18n.pick("未选择左侧路径", "No left source selected").into());
    let right_label = tab
        .profile
        .right
        .as_ref()
        .map(|u| u.display_short())
        .unwrap_or_else(|| i18n.pick("未选择右侧路径", "No right source selected").into());

    let save_cmd = on_command.clone();
    let ai_cmd = on_command.clone();
    let settings_cmd = on_command;

    v_flex()
        .size_full()
        .bg(colors.surface_editor)
        // Session secondary toolbar (36px)
        .child(
            h_flex()
                .h(px(36.))
                .px(px(12.))
                .bg(colors.surface_toolbar)
                .items_center()
                .justify_between()
                .gap(px(8.))
                .child(
                    h_flex()
                        .gap(px(8.))
                        .items_center()
                        .child(icon_16(tab.kind.icon(), colors.accent))
                        .child(
                            div()
                                .text_sm()
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(colors.text_primary)
                                .child(tab.title.clone()),
                        ),
                )
                .child(
                    h_flex()
                        .gap(px(4.))
                        .items_center()
                        .child(
                            Button::new("slot-save-session")
                                .ghost()
                                .xsmall()
                                .icon(IconName::Bookmark)
                                .label(i18n.t("session.save_session"))
                                .on_click(cx.listener(move |this, _, window, cx| {
                                    save_cmd(ShellCommand::SaveActiveSession, this, window, cx);
                                })),
                        )
                        .child(
                            Button::new("slot-open-ai")
                                .ghost()
                                .xsmall()
                                .icon(IconName::Sparkles)
                                .label(i18n.t("ai.summarize_diff"))
                                .on_click(cx.listener(move |this, _, window, cx| {
                                    ai_cmd(
                                        ShellCommand::SetBottomDockTab(BottomDockTab::AiAssistant),
                                        this,
                                        window,
                                        cx,
                                    );
                                })),
                        )
                        .child(
                            Button::new("slot-rules")
                                .ghost()
                                .xsmall()
                                .icon(IconName::SlidersHorizontal)
                                .label(i18n.t("toolbar.rules"))
                                .on_click(cx.listener(move |this, _, window, cx| {
                                    settings_cmd(ShellCommand::OpenSettings, this, window, cx);
                                })),
                        ),
                ),
        )
        .child(hairline_h(colors))
        // Twin path header bar (Left | Right)
        .child(
            h_flex()
                .h(px(32.))
                .w_full()
                .bg(colors.surface_panel)
                .items_center()
                .child(
                    h_flex()
                        .flex_1()
                        .px(px(12.))
                        .gap(px(8.))
                        .items_center()
                        .overflow_hidden()
                        .child(status_dot(colors.del_gutter))
                        .child(
                            div()
                                .text_xs()
                                .text_color(colors.text_secondary)
                                .truncate()
                                .child(left_label),
                        ),
                )
                .child(hairline_v(colors))
                .child(
                    h_flex()
                        .flex_1()
                        .px(px(12.))
                        .gap(px(8.))
                        .items_center()
                        .overflow_hidden()
                        .child(status_dot(colors.add_gutter))
                        .child(
                            div()
                                .text_xs()
                                .text_color(colors.text_secondary)
                                .truncate()
                                .child(right_label),
                        ),
                ),
        )
        .child(hairline_h(colors))
        // Workspace canvas ready for Wave 3B interactive engine
        .child(
            v_flex()
                .flex_1()
                .items_center()
                .justify_center()
                .p(px(24.))
                .child(
                    v_flex()
                        .w(px(480.))
                        .p(px(20.))
                        .gap(px(12.))
                        .rounded(px(8.))
                        .bg(colors.surface_panel)
                        .border_1()
                        .border_color(colors.border_default)
                        .child(
                            h_flex()
                                .gap(px(8.))
                                .items_center()
                                .child(icon_16(tab.kind.icon(), colors.accent))
                                .child(
                                    div()
                                        .text_sm()
                                        .font_weight(FontWeight::MEDIUM)
                                        .text_color(colors.text_primary)
                                        .child(i18n.t(tab.kind.label_key())),
                                ),
                        )
                        .child(
                            div()
                                .text_xs()
                                .text_color(colors.text_secondary)
                                .child(subtitle),
                        )
                        .child(hairline_h(colors))
                        .child(
                            v_flex()
                                .gap(px(6.))
                                .children(capabilities.iter().map(|cap| {
                                    h_flex()
                                        .gap(px(8.))
                                        .items_center()
                                        .child(status_dot(colors.accent))
                                        .child(
                                            div()
                                                .text_xs()
                                                .text_color(colors.text_primary)
                                                .child(*cap),
                                        )
                                })),
                        ),
                ),
        )
}

pub mod folder_view {
    use super::*;

    pub fn render<V: 'static>(
        tab: &SessionTab,
        colors: &DiffThemeColors,
        i18n: I18n,
        on_command: impl Fn(ShellCommand, &mut V, &mut Window, &mut Context<V>) + Clone + 'static,
        cx: &mut Context<V>,
    ) -> impl IntoElement {
        let caps = if i18n.locale() == lc_core::Locale::ZhCn {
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
        render_slot_frame(
            tab,
            i18n.pick(
                "文件夹对比与同步视图槽位（Wave 3B 接入 lc-vfs 引擎）",
                "Folder Compare & Sync slot (Wave 3B binds lc-vfs engine)",
            ),
            caps,
            colors,
            i18n,
            on_command,
            cx,
        )
    }
}

pub mod text_diff_view {
    use super::*;

    pub fn render<V: 'static>(
        tab: &SessionTab,
        colors: &DiffThemeColors,
        i18n: I18n,
        on_command: impl Fn(ShellCommand, &mut V, &mut Window, &mut Context<V>) + Clone + 'static,
        cx: &mut Context<V>,
    ) -> impl IntoElement {
        let caps = if i18n.locale() == lc_core::Locale::ZhCn {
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
        render_slot_frame(
            tab,
            i18n.pick(
                "文本对比视图槽位（Wave 3B 接入 lc-diff 引擎）",
                "Text Compare slot (Wave 3B binds lc-diff engine)",
            ),
            caps,
            colors,
            i18n,
            on_command,
            cx,
        )
    }
}

pub mod merge_view {
    use super::*;

    pub fn render<V: 'static>(
        tab: &SessionTab,
        colors: &DiffThemeColors,
        i18n: I18n,
        on_command: impl Fn(ShellCommand, &mut V, &mut Window, &mut Context<V>) + Clone + 'static,
        cx: &mut Context<V>,
    ) -> impl IntoElement {
        let caps = if i18n.locale() == lc_core::Locale::ZhCn {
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
        render_slot_frame(
            tab,
            i18n.pick(
                "三路合并视图槽位（Wave 3B 接入 lc-diff 三路合并引擎）",
                "3-Way Merge slot (Wave 3B binds lc-diff merge engine)",
            ),
            caps,
            colors,
            i18n,
            on_command,
            cx,
        )
    }
}

pub mod table_view {
    use super::*;

    pub fn render<V: 'static>(
        tab: &SessionTab,
        colors: &DiffThemeColors,
        i18n: I18n,
        on_command: impl Fn(ShellCommand, &mut V, &mut Window, &mut Context<V>) + Clone + 'static,
        cx: &mut Context<V>,
    ) -> impl IntoElement {
        let caps = if i18n.locale() == lc_core::Locale::ZhCn {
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
        render_slot_frame(
            tab,
            i18n.pick(
                "表格与结构化数据视图槽位（Wave 3B 接入 lc-data 引擎）",
                "Table & Structured Data slot (Wave 3B binds lc-data engine)",
            ),
            caps,
            colors,
            i18n,
            on_command,
            cx,
        )
    }
}

pub mod hex_view {
    use super::*;

    pub fn render<V: 'static>(
        tab: &SessionTab,
        colors: &DiffThemeColors,
        i18n: I18n,
        on_command: impl Fn(ShellCommand, &mut V, &mut Window, &mut Context<V>) + Clone + 'static,
        cx: &mut Context<V>,
    ) -> impl IntoElement {
        let caps = if i18n.locale() == lc_core::Locale::ZhCn {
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
        render_slot_frame(
            tab,
            i18n.pick(
                "十六进制对比视图槽位（Wave 3B 接入 lc-data Hex 引擎）",
                "Hex Binary Compare slot (Wave 3B binds lc-data hex engine)",
            ),
            caps,
            colors,
            i18n,
            on_command,
            cx,
        )
    }
}

pub mod image_view {
    use super::*;

    pub fn render<V: 'static>(
        tab: &SessionTab,
        colors: &DiffThemeColors,
        i18n: I18n,
        on_command: impl Fn(ShellCommand, &mut V, &mut Window, &mut Context<V>) + Clone + 'static,
        cx: &mut Context<V>,
    ) -> impl IntoElement {
        let caps = if i18n.locale() == lc_core::Locale::ZhCn {
            [
                "并排对比、卷帘滑块、透明叠加与像素差异热力图 4 种模式",
                "0-255 像素容差滑块、同步缩放平移与高倍像素网格",
                "实时 SSIM / PSNR / 差异像素占比与 EXIF 元数据对比",
            ]
        } else {
            [
                "4 modes: Side-by-Side, Split Curtain, Onion-Skin and Diff Heatmap",
                "0-255 pixel tolerance slider, synced zoom/pan and pixel grid",
                "Live SSIM / PSNR / diff pixel ratio and EXIF metadata table",
            ]
        };
        render_slot_frame(
            tab,
            i18n.pick(
                "图片像素对比视图槽位（Wave 3B 接入 lc-data Image 引擎）",
                "Image Pixel Compare slot (Wave 3B binds lc-data image engine)",
            ),
            caps,
            colors,
            i18n,
            on_command,
            cx,
        )
    }
}

pub mod git_dialog {
    use super::*;

    /// Left Dock Git Quick Compare slot (replaced / expanded by Wave 3B with live GitFS repo browser).
    pub fn render_left_dock_git_panel<V: 'static>(
        colors: &DiffThemeColors,
        i18n: I18n,
        on_command: impl Fn(ShellCommand, &mut V, &mut Window, &mut Context<V>) + Clone + 'static,
        cx: &mut Context<V>,
    ) -> impl IntoElement {
        let open_folder = on_command.clone();
        let open_text = on_command;

        v_flex()
            .p(px(12.))
            .gap(px(12.))
            .child(
                div()
                    .text_xs()
                    .text_color(colors.text_secondary)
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
                            .label(format!(
                                "{} <-> HEAD",
                                i18n.t("git.working_tree")
                            ))
                            .on_click(cx.listener(move |this, _, window, cx| {
                                open_folder(
                                    ShellCommand::NewSession(TabKind::FolderCompare),
                                    this,
                                    window,
                                    cx,
                                );
                            })),
                    )
                    .child(
                        Button::new("git-dock-staged")
                            .ghost()
                            .small()
                            .w_full()
                            .icon(IconName::GitBranch)
                            .label(format!("{} <-> HEAD", i18n.t("git.staged")))
                            .on_click(cx.listener(move |this, _, window, cx| {
                                open_text(
                                    ShellCommand::NewSession(TabKind::TextCompare),
                                    this,
                                    window,
                                    cx,
                                );
                            })),
                    ),
            )
    }
}
