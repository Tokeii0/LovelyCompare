//! Raycast-style `Ctrl+K` floating Command Palette with live fuzzy filtering,
//! keyboard Up/Down/Enter/Escape navigation, keycap shortcut hints, and real command dispatch.

use gpui_kit::assets::IconName;
use gpui_kit::component::input::{Input, InputState};
use gpui_kit::component::{Sizable as _, h_flex, v_flex};
use gpui_kit::*;
use lc_core::{Locale, ThemeId};

use crate::i18n::I18n;
use crate::state::{BottomDockTab, LeftDockTab, ShellCommand, TabKind};
use crate::theme::DiffThemeColors;
use crate::ui::{hairline_h, icon_16, keycap};

/// Single actionable entry inside the Command Palette.
#[derive(Debug, Clone)]
pub struct PaletteEntry {
    pub id: &'static str,
    pub group: String,
    pub title: String,
    pub keywords: String,
    pub shortcut: Option<&'static str>,
    pub icon: IconName,
    pub command: ShellCommand,
}

/// Compute a fuzzy match score for `query` against `candidate` (case-insensitive).
/// Higher scores indicate stronger matches (prefix > word-start > contiguous > subsequence).
pub fn fuzzy_score(query: &str, candidate: &str) -> Option<i32> {
    let q = query.trim().to_lowercase();
    if q.is_empty() {
        return Some(0);
    }
    let c = candidate.to_lowercase();

    if c == q {
        return Some(1000);
    }
    if c.starts_with(&q) {
        return Some(850 - (c.len() as i32).min(200));
    }
    if let Some(pos) = c.find(&q) {
        let bonus = if pos == 0 || matches!(c.as_bytes()[pos - 1], b' ' | b'-' | b'_' | b'/') {
            120
        } else {
            0
        };
        return Some(650 + bonus - (pos as i32).min(200));
    }

    // Subsequence fuzzy scoring
    let q_chars: Vec<char> = q.chars().collect();
    let c_chars: Vec<char> = c.chars().collect();
    let mut qi = 0usize;
    let mut score = 0i32;
    let mut consecutive = 0i32;

    for (ci, &ch) in c_chars.iter().enumerate() {
        if qi < q_chars.len() && ch == q_chars[qi] {
            score += 18 + consecutive * 12;
            if ci == 0 || matches!(c_chars[ci - 1], ' ' | '-' | '_' | '/' | '.') {
                score += 20;
            }
            consecutive += 1;
            qi += 1;
        } else {
            consecutive = 0;
        }
    }

    if qi == q_chars.len() {
        Some(score - (c_chars.len() as i32).min(120))
    } else {
        None
    }
}

/// Build the full localized catalog of Command Palette actions.
pub fn build_palette_catalog(locale: Locale) -> Vec<PaletteEntry> {
    let i18n = I18n::new(locale);
    let g_sessions = i18n.t("palette.group_sessions").to_string();
    let g_view = i18n.t("palette.group_view").to_string();
    let g_actions = i18n.t("palette.group_actions").to_string();
    let g_git = i18n.t("palette.group_git").to_string();
    let g_ai = i18n.t("palette.group_ai").to_string();
    let g_theme = i18n.t("palette.group_theme").to_string();

    let mut items = vec![
        PaletteEntry {
            id: "new-folder-compare",
            group: g_sessions.clone(),
            title: i18n.t("session.folder_compare").into(),
            keywords: "folder directory compare diff 文件夹 对比".into(),
            shortcut: Some("Ctrl+Shift+F"),
            icon: TabKind::FolderCompare.icon(),
            command: ShellCommand::NewSession(TabKind::FolderCompare),
        },
        PaletteEntry {
            id: "new-folder-sync",
            group: g_sessions.clone(),
            title: i18n.t("session.folder_sync").into(),
            keywords: "folder sync mirror dry-run 文件夹 同步 镜像".into(),
            shortcut: None,
            icon: TabKind::FolderSync.icon(),
            command: ShellCommand::NewSession(TabKind::FolderSync),
        },
        PaletteEntry {
            id: "new-text-compare",
            group: g_sessions.clone(),
            title: i18n.t("session.text_compare").into(),
            keywords: "text code file diff ast 文本 代码 对比".into(),
            shortcut: Some("Ctrl+N"),
            icon: TabKind::TextCompare.icon(),
            command: ShellCommand::NewSession(TabKind::TextCompare),
        },
        PaletteEntry {
            id: "new-text-merge",
            group: g_sessions.clone(),
            title: i18n.t("session.text_merge").into(),
            keywords: "merge 3-way conflict mergetool 三路 合并 冲突".into(),
            shortcut: None,
            icon: TabKind::TextMerge.icon(),
            command: ShellCommand::NewSession(TabKind::TextMerge),
        },
        PaletteEntry {
            id: "new-table-compare",
            group: g_sessions.clone(),
            title: i18n.t("session.table_compare").into(),
            keywords: "table csv tsv excel xlsx key column 表格".into(),
            shortcut: None,
            icon: TabKind::TableCompare.icon(),
            command: ShellCommand::NewSession(TabKind::TableCompare),
        },
        PaletteEntry {
            id: "new-structured-compare",
            group: g_sessions.clone(),
            title: i18n.t("session.structured_compare").into(),
            keywords: "json yaml toml xml structured tree 结构化".into(),
            shortcut: None,
            icon: TabKind::StructuredCompare.icon(),
            command: ShellCommand::NewSession(TabKind::StructuredCompare),
        },
        PaletteEntry {
            id: "new-hex-compare",
            group: g_sessions.clone(),
            title: i18n.t("session.hex_compare").into(),
            keywords: "hex binary bytes mmap inspector 十六进制 二进制".into(),
            shortcut: None,
            icon: TabKind::HexCompare.icon(),
            command: ShellCommand::NewSession(TabKind::HexCompare),
        },
        PaletteEntry {
            id: "new-image-compare",
            group: g_sessions.clone(),
            title: i18n.t("session.image_compare").into(),
            keywords: "image picture png heatmap ssim curtain 图片 图像 像素".into(),
            shortcut: None,
            icon: TabKind::ImageCompare.icon(),
            command: ShellCommand::NewSession(TabKind::ImageCompare),
        },
        PaletteEntry {
            id: "new-plagiarism-compare",
            group: g_sessions.clone(),
            title: i18n.t("session.plagiarism_compare").into(),
            keywords: "plagiarism similarity forensics winnow ast batch 查重 相似性 取证".into(),
            shortcut: None,
            icon: TabKind::PlagiarismCompare.icon(),
            command: ShellCommand::NewSession(TabKind::PlagiarismCompare),
        },
        PaletteEntry {
            id: "new-apk-compare",
            group: g_sessions.clone(),
            title: i18n.t("session.apk_compare").into(),
            keywords: "apk aab xapk android manifest dex signature repackaging 安卓 签名".into(),
            shortcut: None,
            icon: TabKind::ApkCompare.icon(),
            command: ShellCommand::NewSession(TabKind::ApkCompare),
        },
        PaletteEntry {
            id: "new-sqlite-compare",
            group: g_sessions.clone(),
            title: i18n.t("session.sqlite_compare").into(),
            keywords: "sqlite db db3 sql schema table migration 数据库 表结构".into(),
            shortcut: None,
            icon: TabKind::SqliteCompare.icon(),
            command: ShellCommand::NewSession(TabKind::SqliteCompare),
        },
        PaletteEntry {
            id: "new-binary-compare",
            group: g_sessions.clone(),
            title: i18n.t("session.binary_compare").into(),
            keywords: "binary exe dll sys elf so dylib ipa jar war pe macho symbols 可执行 符号".into(),
            shortcut: None,
            icon: TabKind::BinaryCompare.icon(),
            command: ShellCommand::NewSession(TabKind::BinaryCompare),
        },
        PaletteEntry {
            id: "new-doc-compare",
            group: g_sessions.clone(),
            title: i18n.t("session.doc_compare").into(),
            keywords: "doc pdf docx pptx word powerpoint office document 办公 文档".into(),
            shortcut: None,
            icon: TabKind::DocCompare.icon(),
            command: ShellCommand::NewSession(TabKind::DocCompare),
        },
        PaletteEntry {
            id: "new-audio-compare",
            group: g_sessions.clone(),
            title: i18n.t("session.audio_compare").into(),
            keywords: "audio wav mp3 flac ogg m4a waveform spectrum fft loudness 音频 波形 频谱".into(),
            shortcut: None,
            icon: TabKind::AudioCompare.icon(),
            command: ShellCommand::NewSession(TabKind::AudioCompare),
        },
        PaletteEntry {
            id: "go-home",
            group: g_sessions,
            title: i18n.t("session.home").into(),
            keywords: "home launcher recent saved 主页".into(),
            shortcut: None,
            icon: IconName::House,
            command: ShellCommand::NewSession(TabKind::Home),
        },
        // View & Layout
        PaletteEntry {
            id: "toggle-left-dock",
            group: g_view.clone(),
            title: i18n.t("shell.toggle_left_dock").into(),
            keywords: "sidebar left dock sessions outline 左侧栏".into(),
            shortcut: Some("Ctrl+B"),
            icon: IconName::PanelLeft,
            command: ShellCommand::ToggleLeftDock,
        },
        PaletteEntry {
            id: "toggle-bottom-dock",
            group: g_view.clone(),
            title: i18n.t("shell.toggle_bottom_dock").into(),
            keywords: "bottom dock panel ai log line detail 底部栏".into(),
            shortcut: Some("Ctrl+J"),
            icon: IconName::PanelBottom,
            command: ShellCommand::ToggleBottomDock,
        },
        PaletteEntry {
            id: "focus-ast-outline",
            group: g_view.clone(),
            title: i18n.t("text.ast_outline").into(),
            keywords: "ast outline symbols tree-sitter 语义 大纲".into(),
            shortcut: None,
            icon: IconName::ListTree,
            command: ShellCommand::SetLeftDockTab(LeftDockTab::Outline),
        },
        PaletteEntry {
            id: "toggle-line-detail",
            group: g_view.clone(),
            title: i18n.t("text.line_detail_strip").into(),
            keywords: "line detail magnifier inline strip 放大镜".into(),
            shortcut: None,
            icon: IconName::Columns2,
            command: ShellCommand::ToggleLineDetailStrip,
        },
        PaletteEntry {
            id: "toggle-minimap",
            group: g_view.clone(),
            title: i18n.t("shell.toggle_minimap").into(),
            keywords: "minimap overview map 缩略图".into(),
            shortcut: None,
            icon: IconName::Layers,
            command: ShellCommand::ToggleMinimap,
        },
        PaletteEntry {
            id: "toggle-ribbons",
            group: g_view,
            title: i18n.t("text.bezier_ribbons").into(),
            keywords: "bezier ribbon connectors 贝塞尔 连接带".into(),
            shortcut: None,
            icon: IconName::Diff,
            command: ShellCommand::ToggleBezierRibbons,
        },
        // Actions
        PaletteEntry {
            id: "clipboard-quick-compare",
            group: g_actions.clone(),
            title: i18n.t("clipboard.compare").into(),
            keywords: "clipboard paste quick compare buffer text 剪贴板 快速 对比 粘贴".into(),
            shortcut: Some("Ctrl+Shift+V"),
            icon: IconName::ClipboardPaste,
            command: ShellCommand::CompareClipboard,
        },
        PaletteEntry {
            id: "open-settings",
            group: g_actions.clone(),
            title: i18n.t("settings.title").into(),
            keywords: "settings preferences config sftp rules 设置 偏好".into(),
            shortcut: Some("Ctrl+,"),
            icon: IconName::Settings,
            command: ShellCommand::OpenSettings,
        },
        PaletteEntry {
            id: "save-session",
            group: g_actions.clone(),
            title: i18n.t("session.save_session").into(),
            keywords: "save bookmark session 保存 会话".into(),
            shortcut: None,
            icon: IconName::Bookmark,
            command: ShellCommand::SaveActiveSession,
        },
        PaletteEntry {
            id: "close-tab",
            group: g_actions,
            title: i18n.t("shell.close_tab").into(),
            keywords: "close tab 关闭 标签页".into(),
            shortcut: Some("Ctrl+W"),
            icon: IconName::X,
            command: ShellCommand::CloseActiveTab,
        },
        // Git
        PaletteEntry {
            id: "git-quick-compare",
            group: g_git,
            title: i18n.t("git.quick_compare").into(),
            keywords: "git branch commit tag staged working tree 分支 提交".into(),
            shortcut: None,
            icon: IconName::GitCompareArrows,
            command: ShellCommand::OpenGitQuickCompare,
        },
        // AI
        PaletteEntry {
            id: "ai-summarize-diff",
            group: g_ai.clone(),
            title: i18n.t("ai.summarize_diff").into(),
            keywords: "ai summary explain diff openai 差异 摘要".into(),
            shortcut: None,
            icon: IconName::Sparkles,
            command: ShellCommand::TriggerAiSummary,
        },
        PaletteEntry {
            id: "ai-preview-payload",
            group: g_ai,
            title: i18n.pick("预览脱敏 AI 请求体", "Preview Redacted AI Payload").into(),
            keywords: "ai preview redact privacy payload 脱敏 预览".into(),
            shortcut: None,
            icon: IconName::ShieldCheck,
            command: ShellCommand::PreviewAiPayload,
        },
        // Theme & Language
        PaletteEntry {
            id: "toggle-language",
            group: g_theme.clone(),
            title: format!(
                "{} (中 / EN)",
                i18n.t("shell.language")
            ),
            keywords: "language locale chinese english zh en 语言 中文 英文".into(),
            shortcut: Some("Alt+L"),
            icon: IconName::Languages,
            command: ShellCommand::ToggleLocale,
        },
    ];

    for theme_id in ThemeId::ALL {
        items.push(PaletteEntry {
            id: match theme_id {
                ThemeId::PrecisionDark => "theme-precision-dark",
                ThemeId::PrecisionLight => "theme-precision-light",
                ThemeId::WarmPaper => "theme-warm-paper",
                ThemeId::WarmCharcoal => "theme-warm-charcoal",
            },
            group: g_theme.clone(),
            title: format!("{}: {}", i18n.t("shell.theme"), theme_id.display_name(locale)),
            keywords: format!("theme color {} 主题 配色", theme_id.id_str()),
            shortcut: None,
            icon: if theme_id.is_dark() {
                IconName::Moon
            } else {
                IconName::Sun
            },
            command: ShellCommand::SwitchTheme(theme_id),
        });
    }

    // Also provide direct bottom dock jump to operation log.
    items.push(PaletteEntry {
        id: "show-operation-log",
        group: i18n.t("palette.group_view").to_string(),
        title: i18n.t("shell.logs").into(),
        keywords: "log activity history 日志".into(),
        shortcut: None,
        icon: IconName::Terminal,
        command: ShellCommand::SetBottomDockTab(BottomDockTab::OperationLog),
    });

    items
}

/// Filter and rank palette entries for a search query.
pub fn filter_palette_entries(catalog: &[PaletteEntry], query: &str) -> Vec<PaletteEntry> {
    if query.trim().is_empty() {
        return catalog.to_vec();
    }
    let mut scored: Vec<(i32, usize, PaletteEntry)> = catalog
        .iter()
        .enumerate()
        .filter_map(|(ix, entry)| {
            let haystack = format!("{} {} {}", entry.title, entry.group, entry.keywords);
            let title_score = fuzzy_score(query, &entry.title).map(|s| s + 100);
            let full_score = fuzzy_score(query, &haystack);
            let best = match (title_score, full_score) {
                (Some(a), Some(b)) => Some(a.max(b)),
                (a, b) => a.or(b),
            }?;
            Some((best, ix, entry.clone()))
        })
        .collect();
    scored.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    scored.into_iter().map(|(_, _, item)| item).collect()
}

/// Persistent interactive state for the floating `Ctrl+K` Command Palette.
pub struct CommandPaletteState {
    pub is_open: bool,
    pub input: Entity<InputState>,
    pub filtered: Vec<PaletteEntry>,
    pub selected_index: usize,
}

impl CommandPaletteState {
    pub fn new(locale: Locale, window: &mut Window, cx: &mut App) -> Self {
        let placeholder = lc_core::tr(locale, "palette.placeholder");
        let input = cx.new(|cx| InputState::new(window, cx).placeholder(placeholder));
        let catalog = build_palette_catalog(locale);
        Self {
            is_open: false,
            input,
            filtered: catalog,
            selected_index: 0,
        }
    }

    pub fn open(&mut self, locale: Locale, window: &mut Window, cx: &mut App) {
        self.is_open = true;
        self.selected_index = 0;
        self.input.update(cx, |state, cx| {
            state.set_value("", window, cx);
            state.focus(window, cx);
        });
        self.refresh_filter(locale, cx);
    }

    pub fn close(&mut self) {
        self.is_open = false;
    }

    pub fn refresh_filter(&mut self, locale: Locale, cx: &App) {
        let query = self.input.read(cx).value();
        let catalog = build_palette_catalog(locale);
        self.filtered = filter_palette_entries(&catalog, &query);
        if self.filtered.is_empty() {
            self.selected_index = 0;
        } else {
            self.selected_index = self.selected_index.min(self.filtered.len() - 1);
        }
    }

    pub fn move_up(&mut self) {
        if self.filtered.is_empty() {
            return;
        }
        if self.selected_index == 0 {
            self.selected_index = self.filtered.len() - 1;
        } else {
            self.selected_index -= 1;
        }
    }

    pub fn move_down(&mut self) {
        if self.filtered.is_empty() {
            return;
        }
        self.selected_index = (self.selected_index + 1) % self.filtered.len();
    }

    pub fn selected_command(&self) -> Option<ShellCommand> {
        self.filtered
            .get(self.selected_index)
            .map(|entry| entry.command.clone())
    }
}

/// Render the floating Raycast-style Command Palette modal overlay.
pub fn render_command_palette<V: 'static>(
    palette: &CommandPaletteState,
    colors: &DiffThemeColors,
    i18n: I18n,
    on_command: impl Fn(ShellCommand, &mut V, &mut Window, &mut Context<V>) + Clone + 'static,
    cx: &mut Context<V>,
) -> impl IntoElement {
    let on_scrim_close = on_command.clone();
    let on_keydown = on_command.clone();

    div()
        .id("command-palette-backdrop")
        .absolute()
        .inset_0()
        .bg(colors.modal_scrim())
        .flex()
        .flex_col()
        .items_center()
        .pt(px(88.))
        .occlude()
        .on_mouse_down(
            MouseButton::Left,
            cx.listener(move |this, _, window, cx| {
                cx.stop_propagation();
                on_scrim_close(ShellCommand::CloseCommandPalette, this, window, cx);
            }),
        )
        .on_key_down(cx.listener(move |this, event: &KeyDownEvent, window, cx| {
            if event.keystroke.key == "escape" {
                on_keydown(ShellCommand::CloseCommandPalette, this, window, cx);
            }
        }))
        .child(
            v_flex()
                .id("command-palette-card")
                .w(px(580.))
                .max_h(px(460.))
                .rounded(px(8.))
                .bg(colors.surface_elevated)
                .border_1()
                .border_color(colors.border_strong)
                .overflow_hidden()
                .on_mouse_down(MouseButton::Left, |_, _, cx| {
                    cx.stop_propagation();
                })
                // Search row
                .child(
                    h_flex()
                        .h(px(46.))
                        .px(px(14.))
                        .gap(px(10.))
                        .items_center()
                        .child(icon_16(IconName::Search, colors.text_muted))
                        .child(
                            div()
                                .flex_1()
                                .child(Input::new(&palette.input).appearance(false).small()),
                        )
                        .child(keycap("Esc", colors)),
                )
                .child(hairline_h(colors))
                // Results list
                .child(
                    v_flex()
                        .id("command-palette-list")
                        .flex_1()
                        .max_h(px(368.))
                        .overflow_y_scroll()
                        .py(px(6.))
                        .px(px(6.))
                        .gap(px(2.))
                        .children(if palette.filtered.is_empty() {
                            vec![
                                div()
                                    .py(px(28.))
                                    .flex()
                                    .justify_center()
                                    .text_sm()
                                    .text_color(colors.text_muted)
                                    .child(i18n.t("palette.no_results"))
                                    .into_any_element(),
                            ]
                        } else {
                            let mut rows = Vec::with_capacity(palette.filtered.len());
                            let mut last_group = String::new();
                            for (ix, item) in palette.filtered.iter().enumerate() {
                                if item.group != last_group {
                                    last_group = item.group.clone();
                                    rows.push(
                                        div()
                                            .px(px(10.))
                                            .pt(if ix == 0 { px(4.) } else { px(10.) })
                                            .pb(px(4.))
                                            .text_size(px(11.5))
                                            .font_weight(FontWeight::MEDIUM)
                                            .text_color(colors.text_muted)
                                            .child(item.group.clone())
                                            .into_any_element(),
                                    );
                                }

                                let selected = ix == palette.selected_index;
                                let cmd = item.command.clone();
                                let dispatch = on_command.clone();
                                let row_bg = if selected {
                                    colors.surface_active
                                } else {
                                    rgba(0x0000_0000).into()
                                };
                                let icon_color = if selected {
                                    colors.accent
                                } else {
                                    colors.text_secondary
                                };

                                let mut row = h_flex()
                                    .id(("palette-item", ix))
                                    .h(px(36.))
                                    .px(px(10.))
                                    .rounded(px(6.))
                                    .gap(px(10.))
                                    .items_center()
                                    .justify_between()
                                    .bg(row_bg)
                                    .border_1()
                                    .border_color(if selected {
                                        colors.border_strong
                                    } else {
                                        rgba(0x0000_0000).into()
                                    })
                                    .hover(|s| s.bg(colors.surface_hover))
                                    .cursor_pointer()
                                    .on_click(cx.listener(move |this, _, window, cx| {
                                        dispatch(cmd.clone(), this, window, cx);
                                    }))
                                    .child(
                                        h_flex()
                                            .gap(px(10.))
                                            .items_center()
                                            .child(icon_16(item.icon, icon_color))
                                            .child(
                                                div()
                                                    .text_sm()
                                                    .text_color(colors.text_primary)
                                                    .child(item.title.clone()),
                                            ),
                                    );

                                if let Some(shortcut) = item.shortcut {
                                    row = row.child(keycap(shortcut, colors));
                                }

                                rows.push(row.into_any_element());
                            }
                            rows
                        }),
                )
                .child(hairline_h(colors))
                // Footer key hint bar
                .child(
                    h_flex()
                        .h(px(34.))
                        .px(px(12.))
                        .bg(colors.surface_panel)
                        .items_center()
                        .justify_between()
                        .child(
                            h_flex()
                                .gap(px(12.))
                                .items_center()
                                .child(
                                    h_flex()
                                        .gap(px(4.))
                                        .items_center()
                                        .child(keycap("Up/Down", colors))
                                        .child(
                                            div()
                                                .text_xs()
                                                .text_color(colors.text_muted)
                                                .child(i18n.pick("导航", "Navigate")),
                                        ),
                                )
                                .child(
                                    h_flex()
                                        .gap(px(4.))
                                        .items_center()
                                        .child(keycap("Enter", colors))
                                        .child(
                                            div()
                                                .text_xs()
                                                .text_color(colors.text_muted)
                                                .child(i18n.pick("执行", "Run")),
                                        ),
                                ),
                        )
                        .child(
                            div()
                                .text_xs()
                                .text_color(colors.text_muted)
                                .child(format!(
                                    "{} {}",
                                    palette.filtered.len(),
                                    i18n.pick("条命令", "commands")
                                )),
                        ),
                ),
        )
}

#[cfg(test)]
mod tests {
    use lc_core::Locale;

    use super::{build_palette_catalog, filter_palette_entries, fuzzy_score};

    #[test]
    fn fuzzy_matcher_ranks_prefix_and_subsequence_matches() {
        let exact = fuzzy_score("hex", "hex").unwrap();
        let prefix = fuzzy_score("hex", "Hex Compare").unwrap();
        let subseq = fuzzy_score("hc", "Hex Compare").unwrap();
        assert!(exact > prefix);
        assert!(prefix > subseq);
        assert!(fuzzy_score("zzz", "Hex Compare").is_none());
    }

    #[test]
    fn palette_catalog_filters_bilingual_queries() {
        let zh_catalog = build_palette_catalog(Locale::ZhCn);
        let matches = filter_palette_entries(&zh_catalog, "三路");
        assert!(!matches.is_empty());
        assert_eq!(matches[0].id, "new-text-merge");

        let en_catalog = build_palette_catalog(Locale::EnUs);
        let warm = filter_palette_entries(&en_catalog, "warm paper");
        assert!(!warm.is_empty());
        assert_eq!(warm[0].id, "theme-warm-paper");
    }
}
