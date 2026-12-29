//! Home Launcher view: 2 logical uniform session-type sections (8 Core & Data + 6 Forensics &
//! Specialized Analysis), Quick Compare path bar with native Browse pickers, Clipboard Quick
//! Compare, Saved Sessions, and Recent History.

use gpui_kit::assets::IconName;
use gpui_kit::component::button::{Button, ButtonVariants as _};
use gpui_kit::component::input::{Input, InputState};
use gpui_kit::component::{Sizable as _, h_flex, v_flex};
use gpui_kit::*;

use crate::i18n::I18n;
use crate::state::{DropSide, ShellCommand, TabKind, WorkspaceState};
use crate::theme::DiffThemeColors;
use crate::ui::file_picker::pick_file_async;
use crate::ui::{
    LcButtonExt as _, brand_mark_sized, hairline_h, icon_14, icon_16, keycap, section_heading,
    status_dot,
};

/// Persistent input handles for the Home Launcher Quick Compare bar.
pub struct HomeInputs {
    pub left: Entity<InputState>,
    pub right: Entity<InputState>,
}

impl HomeInputs {
    pub fn new(window: &mut Window, cx: &mut App) -> Self {
        let left = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("file:///E:/left  |  zip:// | tar:// | 7z:// | rar:// | git://")
        });
        let right = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("file:///E:/right  |  zip:// | tar:// | 7z:// | rar:// | sftp://")
        });
        Self { left, right }
    }
}

fn session_card_description(kind: TabKind, i18n: I18n) -> &'static str {
    match kind {
        TabKind::FolderCompare => i18n.pick(
            "BLAKE3 过滤与 ZIP/TAR/BZ2/XZ/ZST/7z/RAR/OCI 压缩包",
            "BLAKE3 filters & ZIP/TAR/BZ2/XZ/ZST/7z/RAR/OCI archives",
        ),
        TabKind::FolderSync => i18n.pick(
            "单向、镜像与双向同步，强制 Dry-Run 预览与回收站保护",
            "Update, mirror and two-way sync with Dry-Run preview and Recycle Bin",
        ),
        TabKind::TextCompare => i18n.pick(
            "双栏可编辑对比、块移动检测、AST 语义大纲与字符放大镜",
            "Editable side-by-side diff, move detection, AST outline and line strip",
        ),
        TabKind::TextMerge => i18n.pick(
            "三路冲突自动合并、独立输出区，原生兼容 git mergetool",
            "3-way conflict merge with live output pane and git mergetool support",
        ),
        TabKind::TableCompare => i18n.pick(
            "CSV/TSV/Excel 多工作表，主键列对齐与数值容差对比",
            "CSV/TSV/Excel multi-sheet compare with key-column match and tolerance",
        ),
        TabKind::StructuredCompare => i18n.pick(
            "JSON/YAML/TOML/XML 键序无关树形语义对比与类型警示",
            "Key-order-agnostic JSON/YAML/TOML/XML semantic tree diff",
        ),
        TabKind::HexCompare => i18n.pick(
            "mmap 大文件十六进制对比、字节编辑与多端序 Data Inspector",
            "Memory-mapped binary hex diff, byte edits and multi-endian inspector",
        ),
        TabKind::ImageCompare => i18n.pick(
            "并排、卷帘、透明叠加与差异热力图，实时 SSIM/PSNR 统计",
            "Side-by-side, curtain, overlay and diff heatmap with SSIM and PSNR",
        ),
        TabKind::PlagiarismCompare => i18n.pick(
            "AST 指纹、变量归一化与 ZIP/TAR/7z/RAR/OCI 批量查重取证",
            "AST fingerprints, rename detection & ZIP/TAR/7z/RAR/OCI scans",
        ),
        TabKind::ApkCompare => i18n.pick(
            "APK / 脱壳 DEX 字节码、Manifest 权限、SO 库与签名取证对比",
            "APK / unpacked DEX bytecode, Manifest, SO ABI & signature diff",
        ),
        TabKind::SqliteCompare => i18n.pick(
            "SQLite 表结构 DDL 对比、主键对齐行级差异与迁移 SQL 自动生成",
            "SQLite DDL schema diff, key-aligned row diff and migration SQL",
        ),
        TabKind::BinaryCompare => i18n.pick(
            "PE / ELF / Mach-O 节区导入导出与 IPA / JAR / WAR 包体结构取证",
            "PE / ELF / Mach-O sections & imports plus IPA / JAR / WAR analysis",
        ),
        TabKind::DocCompare => i18n.pick(
            "PDF、Word (.docx) 与 PPTX 分页正文、内嵌表格与元数据语义对比",
            "PDF, Word (.docx) and PPTX page text, tables and metadata diff",
        ),
        TabKind::AudioCompare => i18n.pick(
            "WAV / MP3 / FLAC / OGG 双轨波形渲染、FFT 频谱差异与响度分析",
            "WAV / MP3 / FLAC / OGG waveforms, FFT spectral diff and loudness",
        ),
        TabKind::Home => "",
    }
}

/// Render the full-viewport Home Launcher canvas.
pub fn render_home_view<V: 'static>(
    workspace: &WorkspaceState,
    home_inputs: &HomeInputs,
    colors: &DiffThemeColors,
    i18n: I18n,
    on_command: impl Fn(ShellCommand, &mut V, &mut Window, &mut Context<V>) + Clone + 'static,
    cx: &mut Context<V>,
) -> impl IntoElement {
    let left_input = home_inputs.left.clone();
    let right_input = home_inputs.right.clone();
    let launch_cmd = on_command.clone();

    let swap_left = home_inputs.left.clone();
    let swap_right = home_inputs.right.clone();

    v_flex()
        .id("home-launcher-scroll")
        .size_full()
        .min_w_0()
        .overflow_y_scroll()
        .bg(colors.surface_editor)
        .px(px(24.))
        .py(px(20.))
        .gap(px(20.))
        // Header & Quick Compare bar
        .child(
            v_flex()
                .w_full()
                .min_w_0()
                .gap(px(14.))
                .child(
                    h_flex()
                        .w_full()
                        .items_end()
                        .justify_between()
                        .child(
                            h_flex()
                                .items_center()
                                .gap(px(12.))
                                .child(brand_mark_sized(px(36.)))
                                .child(
                                    v_flex()
                                        .gap(px(4.))
                                        .child(
                                            div()
                                                .text_xl()
                                                .font_weight(FontWeight::SEMIBOLD)
                                                .text_color(colors.text_primary)
                                                .child(i18n.t("session.new_session")),
                                        )
                                        .child(
                                            div()
                                                .text_sm()
                                                .text_color(colors.text_secondary)
                                                .child(i18n.t("app.tagline")),
                                        ),
                                ),
                        )
                        .child(
                            h_flex()
                                .gap(px(8.))
                                .items_center()
                                .child(
                                    Button::new("home-clipboard-compare")
                                        .ghost()
                                        .lc_toolbar()
                                        .icon(IconName::ClipboardPaste)
                                        .label(i18n.t("clipboard.compare"))
                                        .tooltip("Ctrl+Shift+V")
                                        .on_click({
                                            let dispatch = on_command.clone();
                                            cx.listener(move |this, _, window, cx| {
                                                dispatch(
                                                    ShellCommand::CompareClipboard,
                                                    this,
                                                    window,
                                                    cx,
                                                );
                                            })
                                        }),
                                )
                                .child(
                                    Button::new("home-git-quick")
                                        .ghost()
                                        .lc_toolbar()
                                        .icon(IconName::GitCompareArrows)
                                        .label(i18n.t("git.quick_compare"))
                                        .on_click({
                                            let dispatch = on_command.clone();
                                            cx.listener(move |this, _, window, cx| {
                                                dispatch(
                                                    ShellCommand::OpenGitQuickCompare,
                                                    this,
                                                    window,
                                                    cx,
                                                );
                                            })
                                        }),
                                )
                                .child(
                                    h_flex()
                                        .gap(px(6.))
                                        .items_center()
                                        .pl(px(10.))
                                        .pr(px(6.))
                                        .h(px(28.))
                                        .rounded(px(6.))
                                        .bg(colors.surface_panel)
                                        .border_1()
                                        .border_color(colors.border_default)
                                        .hover(|s| {
                                            s.bg(colors.surface_hover)
                                                .border_color(colors.border_strong)
                                        })
                                        .cursor_pointer()
                                        .on_mouse_down(MouseButton::Left, {
                                            let dispatch = on_command.clone();
                                            cx.listener(move |this, _, window, cx| {
                                                dispatch(
                                                    ShellCommand::OpenCommandPalette,
                                                    this,
                                                    window,
                                                    cx,
                                                );
                                            })
                                        })
                                        .child(icon_14(IconName::Search, colors.text_muted))
                                        .child(
                                            div()
                                                .text_xs()
                                                .text_color(colors.text_secondary)
                                                .child(i18n.t("shell.command_palette")),
                                        )
                                        .child(keycap("Ctrl+K", colors)),
                                ),
                        ),
                )
                // Quick Compare dedicated L / R Drop Zones card
                .child({
                    let left_drag_bg = colors.del_bg;
                    let left_drag_border = colors.del_gutter;
                    let right_drag_bg = colors.add_bg;
                    let right_drag_border = colors.add_gutter;
                    let drop_left_cmd = on_command.clone();
                    let drop_right_cmd = on_command.clone();

                    h_flex()
                        .w_full()
                        .min_w_0()
                        .p(px(10.))
                        .gap(px(8.))
                        .items_stretch()
                        .rounded(px(8.))
                        .bg(colors.surface_panel)
                        .border_1()
                        .border_color(colors.border_default)
                        // Dedicated Left (L) Drop Target
                        .child(
                            v_flex()
                                .id("home-drop-zone-left")
                                .flex_1()
                                .w_0()
                                .min_w_0()
                                .px(px(10.))
                                .py(px(7.))
                                .gap(px(6.))
                                .rounded(px(6.))
                                .bg(colors.surface_editor)
                                .border_1()
                                .border_color(colors.border_default)
                                .drag_over::<ExternalPaths>(move |style, _, _, _| {
                                    style.bg(left_drag_bg).border_2().border_color(left_drag_border)
                                })
                                .on_drop(cx.listener(
                                    move |this, paths: &ExternalPaths, window, cx| {
                                        cx.stop_propagation();
                                        drop_left_cmd(
                                            ShellCommand::DropPathsOnSide {
                                                side: DropSide::Left,
                                                paths: paths.paths().to_vec(),
                                            },
                                            this,
                                            window,
                                            cx,
                                        );
                                    },
                                ))
                                .child(
                                    h_flex()
                                        .w_full()
                                        .min_w_0()
                                        .items_center()
                                        .justify_between()
                                        .gap(px(8.))
                                        .child(
                                            h_flex()
                                                .gap(px(6.))
                                                .items_center()
                                                .flex_shrink_0()
                                                .child(status_dot(colors.del_gutter))
                                                .child(
                                                    div()
                                                        .px(px(5.))
                                                        .py(px(1.))
                                                        .rounded(px(3.))
                                                        .bg(colors.del_bg)
                                                        .text_xs()
                                                        .font_weight(FontWeight::SEMIBOLD)
                                                        .text_color(colors.del_fg)
                                                        .child("L"),
                                                )
                                                .child(
                                                    div()
                                                        .text_xs()
                                                        .font_weight(FontWeight::MEDIUM)
                                                        .text_color(colors.text_secondary)
                                                        .child(i18n.pick("左侧", "Left")),
                                                ),
                                        )
                                        .child(
                                            h_flex()
                                                .min_w_0()
                                                .gap(px(4.))
                                                .items_center()
                                                .child(icon_14(IconName::Upload, colors.text_muted))
                                                .child(
                                                    div()
                                                        .min_w_0()
                                                        .truncate()
                                                        .text_xs()
                                                        .text_color(colors.text_muted)
                                                        .child(i18n.pick(
                                                            "拖入左侧文件/目录",
                                                            "Drop left file / folder",
                                                        )),
                                                ),
                                        ),
                                )
                                .child(
                                    h_flex()
                                        .w_full()
                                        .min_w_0()
                                        .gap(px(4.))
                                        .items_center()
                                        .child(
                                            div()
                                                .flex_1()
                                                .min_w_0()
                                                .child(
                                                    Input::new(&home_inputs.left)
                                                        .small()
                                                        .cleanable(true),
                                                ),
                                        )
                                        .child(
                                            Button::new("home-browse-left")
                                                .ghost()
                                                .lc_icon()
                                                .icon(IconName::FolderOpen)
                                                .tooltip(i18n.t("file.browse"))
                                                .on_click({
                                                    let dispatch = on_command.clone();
                                                    let title =
                                                        i18n.t("toolbar.open_left").to_string();
                                                    cx.listener(move |_, _, window, cx| {
                                                        let dispatch = dispatch.clone();
                                                        pick_file_async(
                                                            title.clone(),
                                                            &[],
                                                            window,
                                                            cx,
                                                            move |this, path, window, cx| {
                                                                dispatch(
                                                                    ShellCommand::PopulateHomePath {
                                                                        is_left: true,
                                                                        path: path
                                                                            .to_string_lossy()
                                                                            .into_owned(),
                                                                    },
                                                                    this,
                                                                    window,
                                                                    cx,
                                                                );
                                                            },
                                                        );
                                                    })
                                                }),
                                        ),
                                ),
                        )
                        // Center swap sides control
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .flex_shrink_0()
                                .child(
                                    Button::new("home-swap-paths")
                                        .ghost()
                                        .lc_icon()
                                        .icon(IconName::ArrowLeftRight)
                                        .tooltip(i18n.t("toolbar.swap_sides"))
                                        .on_click(cx.listener(move |_, _, window, cx| {
                                            let l = swap_left.read(cx).value();
                                            let r = swap_right.read(cx).value();
                                            swap_left.update(cx, |s, cx| s.set_value(r, window, cx));
                                            swap_right.update(cx, |s, cx| s.set_value(l, window, cx));
                                        })),
                                ),
                        )
                        // Dedicated Right (R) Drop Target
                        .child(
                            v_flex()
                                .id("home-drop-zone-right")
                                .flex_1()
                                .w_0()
                                .min_w_0()
                                .px(px(10.))
                                .py(px(7.))
                                .gap(px(6.))
                                .rounded(px(6.))
                                .bg(colors.surface_editor)
                                .border_1()
                                .border_color(colors.border_default)
                                .drag_over::<ExternalPaths>(move |style, _, _, _| {
                                    style
                                        .bg(right_drag_bg)
                                        .border_2()
                                        .border_color(right_drag_border)
                                })
                                .on_drop(cx.listener(
                                    move |this, paths: &ExternalPaths, window, cx| {
                                        cx.stop_propagation();
                                        drop_right_cmd(
                                            ShellCommand::DropPathsOnSide {
                                                side: DropSide::Right,
                                                paths: paths.paths().to_vec(),
                                            },
                                            this,
                                            window,
                                            cx,
                                        );
                                    },
                                ))
                                .child(
                                    h_flex()
                                        .w_full()
                                        .min_w_0()
                                        .items_center()
                                        .justify_between()
                                        .gap(px(8.))
                                        .child(
                                            h_flex()
                                                .gap(px(6.))
                                                .items_center()
                                                .flex_shrink_0()
                                                .child(status_dot(colors.add_gutter))
                                                .child(
                                                    div()
                                                        .px(px(5.))
                                                        .py(px(1.))
                                                        .rounded(px(3.))
                                                        .bg(colors.add_bg)
                                                        .text_xs()
                                                        .font_weight(FontWeight::SEMIBOLD)
                                                        .text_color(colors.add_fg)
                                                        .child("R"),
                                                )
                                                .child(
                                                    div()
                                                        .text_xs()
                                                        .font_weight(FontWeight::MEDIUM)
                                                        .text_color(colors.text_secondary)
                                                        .child(i18n.pick("右侧", "Right")),
                                                ),
                                        )
                                        .child(
                                            h_flex()
                                                .min_w_0()
                                                .gap(px(4.))
                                                .items_center()
                                                .child(icon_14(IconName::Upload, colors.text_muted))
                                                .child(
                                                    div()
                                                        .min_w_0()
                                                        .truncate()
                                                        .text_xs()
                                                        .text_color(colors.text_muted)
                                                        .child(i18n.pick(
                                                            "拖入右侧文件/目录",
                                                            "Drop right file / folder",
                                                        )),
                                                ),
                                        ),
                                )
                                .child(
                                    h_flex()
                                        .w_full()
                                        .min_w_0()
                                        .gap(px(4.))
                                        .items_center()
                                        .child(
                                            div()
                                                .flex_1()
                                                .min_w_0()
                                                .child(
                                                    Input::new(&home_inputs.right)
                                                        .small()
                                                        .cleanable(true),
                                                ),
                                        )
                                        .child(
                                            Button::new("home-browse-right")
                                                .ghost()
                                                .lc_icon()
                                                .icon(IconName::FolderOpen)
                                                .tooltip(i18n.t("file.browse"))
                                                .on_click({
                                                    let dispatch = on_command.clone();
                                                    let title =
                                                        i18n.t("toolbar.open_right").to_string();
                                                    cx.listener(move |_, _, window, cx| {
                                                        let dispatch = dispatch.clone();
                                                        pick_file_async(
                                                            title.clone(),
                                                            &[],
                                                            window,
                                                            cx,
                                                            move |this, path, window, cx| {
                                                                dispatch(
                                                                    ShellCommand::PopulateHomePath {
                                                                        is_left: false,
                                                                        path: path
                                                                            .to_string_lossy()
                                                                            .into_owned(),
                                                                    },
                                                                    this,
                                                                    window,
                                                                    cx,
                                                                );
                                                            },
                                                        );
                                                    })
                                                }),
                                        ),
                                ),
                        )
                        // Quick Compare launch CTA
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .flex_shrink_0()
                                .child(
                                    Button::new("home-quick-launch")
                                        .primary()
                                        .lc_action()
                                        .h(px(32.))
                                        .px(px(14.))
                                        .label(i18n.t("session.quick_compare"))
                                        .on_click(cx.listener(move |this, _, window, cx| {
                                            let l = left_input.read(cx).value().to_string();
                                            let r = right_input.read(cx).value().to_string();
                                            launch_cmd(
                                                ShellCommand::OpenQuickCompare {
                                                    left: l,
                                                    right: r,
                                                    explicit_kind: None,
                                                },
                                                this,
                                                window,
                                                cx,
                                            );
                                        })),
                                ),
                        )
                }),
        )
        // Section 1: Core & Data Compare (8 cards in a uniform 4x2 grid)
        .child(render_session_card_section(
            "core-modes",
            i18n.t("session.section_core"),
            &TabKind::CORE_SESSION_CARDS,
            4,
            colors,
            i18n,
            on_command.clone(),
            cx,
        ))
        // Section 2: Forensics & Specialized Analysis (6 cards in a uniform 3x2 grid)
        .child(render_session_card_section(
            "forensic-modes",
            i18n.t("session.section_forensics"),
            &TabKind::FORENSIC_SESSION_CARDS,
            3,
            colors,
            i18n,
            on_command.clone(),
            cx,
        ))
        // Bottom 2-column split: Saved Sessions & Recent Comparisons
        .child(
            h_flex()
                .w_full()
                .min_w_0()
                .gap(px(16.))
                .items_stretch()
                // Saved Sessions column
                .child(
                    v_flex()
                        .flex_1()
                        .w_0()
                        .min_w_0()
                        .min_h(px(140.))
                        .rounded(px(8.))
                        .bg(colors.surface_panel)
                        .border_1()
                        .border_color(colors.border_default)
                        .overflow_hidden()
                        .child(
                            div()
                                .px(px(16.))
                                .py(px(12.))
                                .child(section_heading(
                                    i18n.t("session.saved"),
                                    Some(workspace.saved_sessions.len()),
                                    colors,
                                )),
                        )
                        .child(hairline_h(colors))
                        .child(
                            v_flex()
                                .p(px(8.))
                                .gap(px(2.))
                                .children(if workspace.saved_sessions.is_empty() {
                                    vec![
                                        div()
                                            .py(px(24.))
                                            .px(px(12.))
                                            .text_xs()
                                            .text_color(colors.text_muted)
                                            .child(i18n.t("session.empty_saved"))
                                            .into_any_element(),
                                    ]
                                } else {
                                    workspace
                                        .saved_sessions
                                        .iter()
                                        .enumerate()
                                        .map(|(ix, session)| {
                                            let sid = session.id;
                                            let open_cmd = on_command.clone();
                                            let del_cmd = on_command.clone();
                                            let kind = TabKind::from_session_kind(session.profile.kind);

                                            h_flex()
                                                .id(("home-saved", ix))
                                                .h(px(34.))
                                                .px(px(8.))
                                                .rounded(px(6.))
                                                .items_center()
                                                .justify_between()
                                                .gap(px(8.))
                                                .hover(|s| s.bg(colors.surface_hover))
                                                .cursor_pointer()
                                                .on_click(cx.listener(move |this, _, window, cx| {
                                                    open_cmd(
                                                        ShellCommand::OpenSavedSession(sid),
                                                        this,
                                                        window,
                                                        cx,
                                                    );
                                                }))
                                                .child(
                                                    h_flex()
                                                        .gap(px(8.))
                                                        .items_center()
                                                        .overflow_hidden()
                                                        .child(icon_14(
                                                            kind.icon(),
                                                            colors.text_secondary,
                                                        ))
                                                        .child(
                                                            div()
                                                                .text_size(px(12.5))
                                                                .text_color(colors.text_primary)
                                                                .truncate()
                                                                .child(session.name.clone()),
                                                        ),
                                                )
                                                .child(
                                                    Button::new(("home-del-saved", ix))
                                                        .ghost()
                                                        .lc_icon_sm()
                                                        .icon(IconName::X)
                                                        .on_click(cx.listener(
                                                            move |this, _, window, cx| {
                                                                cx.stop_propagation();
                                                                del_cmd(
                                                                    ShellCommand::DeleteSavedSession(
                                                                        sid,
                                                                    ),
                                                                    this,
                                                                    window,
                                                                    cx,
                                                                );
                                                            },
                                                        )),
                                                )
                                                .into_any_element()
                                        })
                                        .collect()
                                }),
                        ),
                )
                // Recent Comparisons column
                .child(
                    v_flex()
                        .flex_1()
                        .w_0()
                        .min_w_0()
                        .min_h(px(140.))
                        .rounded(px(8.))
                        .bg(colors.surface_panel)
                        .border_1()
                        .border_color(colors.border_default)
                        .overflow_hidden()
                        .child(
                            div()
                                .px(px(16.))
                                .py(px(12.))
                                .child(section_heading(
                                    i18n.t("session.recent"),
                                    Some(workspace.recent_history.len()),
                                    colors,
                                )),
                        )
                        .child(hairline_h(colors))
                        .child(
                            v_flex()
                                .p(px(8.))
                                .gap(px(2.))
                                .children(if workspace.recent_history.is_empty() {
                                    vec![
                                        div()
                                            .py(px(24.))
                                            .px(px(12.))
                                            .text_xs()
                                            .text_color(colors.text_muted)
                                            .child(i18n.t("session.empty_recent"))
                                            .into_any_element(),
                                    ]
                                } else {
                                    workspace
                                        .recent_history
                                        .iter()
                                        .take(12)
                                        .enumerate()
                                        .map(|(ix, entry)| {
                                            let rid = entry.id;
                                            let open_cmd = on_command.clone();
                                            let kind = TabKind::from_session_kind(entry.kind);
                                            let time_str = entry
                                                .opened_at
                                                .format("%m-%d %H:%M")
                                                .to_string();

                                            h_flex()
                                                .id(("home-recent", ix))
                                                .h(px(34.))
                                                .px(px(8.))
                                                .rounded(px(6.))
                                                .items_center()
                                                .justify_between()
                                                .gap(px(8.))
                                                .hover(|s| s.bg(colors.surface_hover))
                                                .cursor_pointer()
                                                .on_click(cx.listener(move |this, _, window, cx| {
                                                    open_cmd(
                                                        ShellCommand::OpenRecent(rid),
                                                        this,
                                                        window,
                                                        cx,
                                                    );
                                                }))
                                                .child(
                                                    h_flex()
                                                        .gap(px(8.))
                                                        .items_center()
                                                        .overflow_hidden()
                                                        .child(icon_14(
                                                            kind.icon(),
                                                            colors.text_secondary,
                                                        ))
                                                        .child(
                                                            div()
                                                                .text_size(px(12.5))
                                                                .text_color(colors.text_primary)
                                                                .truncate()
                                                                .child(entry.label.clone()),
                                                        ),
                                                )
                                                .child(
                                                    div()
                                                        .text_xs()
                                                        .text_color(colors.text_muted)
                                                        .flex_shrink_0()
                                                        .child(time_str),
                                                )
                                                .into_any_element()
                                        })
                                        .collect()
                                }),
                        ),
                ),
        )
}

#[allow(clippy::too_many_arguments)]
fn render_session_card_section<V: 'static>(
    section_id: &'static str,
    title: &'static str,
    cards: &[TabKind],
    columns: usize,
    colors: &DiffThemeColors,
    i18n: I18n,
    on_command: impl Fn(ShellCommand, &mut V, &mut Window, &mut Context<V>) + Clone + 'static,
    cx: &mut Context<V>,
) -> impl IntoElement {
    let cols = columns.max(1);
    v_flex()
        .w_full()
        .min_w_0()
        .gap(px(10.))
        .child(section_heading(title, Some(cards.len()), colors))
        .child(
            v_flex()
                .w_full()
                .min_w_0()
                .gap(px(10.))
                .children(cards.chunks(cols).enumerate().map(|(row_ix, row_kinds)| {
                    h_flex()
                        .id((section_id, row_ix))
                        .w_full()
                        .min_w_0()
                        .items_stretch()
                        .overflow_hidden()
                        .gap(px(10.))
                        .children(row_kinds.iter().copied().enumerate().map(|(col_ix, kind)| {
                            let dispatch = on_command.clone();
                            let card_idx = row_ix * cols + col_ix;
                            v_flex()
                                .id((
                                    SharedString::from(format!("{section_id}-card")),
                                    card_idx,
                                ))
                                .flex_1()
                                .w_0()
                                .min_w_0()
                                .h(px(98.))
                                .justify_start()
                                .overflow_hidden()
                                .p(px(12.))
                                .gap(px(6.))
                                .rounded(px(8.))
                                .bg(colors.surface_panel)
                                .border_1()
                                .border_color(colors.border_default)
                                .hover(|s| {
                                    s.bg(colors.surface_hover)
                                        .border_color(colors.border_strong)
                                })
                                .cursor_pointer()
                                .on_click(cx.listener(move |this, _, window, cx| {
                                    dispatch(ShellCommand::NewSession(kind), this, window, cx);
                                }))
                                .child(
                                    h_flex()
                                        .w_full()
                                        .min_w_0()
                                        .gap(px(8.))
                                        .items_center()
                                        .child(icon_16(kind.icon(), colors.accent))
                                        .child(
                                            div()
                                                .flex_1()
                                                .min_w_0()
                                                .truncate()
                                                .text_sm()
                                                .font_weight(FontWeight::MEDIUM)
                                                .text_color(colors.text_primary)
                                                .child(i18n.t(kind.label_key())),
                                        ),
                                )
                                .child(
                                    div()
                                        .w_full()
                                        .min_w_0()
                                        .text_xs()
                                        .line_height(relative(1.4))
                                        .text_color(colors.text_secondary)
                                        .child(session_card_description(kind, i18n)),
                                )
                        }))
                })),
        )
}
