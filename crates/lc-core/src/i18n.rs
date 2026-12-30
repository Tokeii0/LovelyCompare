use std::collections::HashMap;
use std::sync::OnceLock;

use serde::{Deserialize, Serialize};

/// Supported UI locales in LovelyCompare.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum Locale {
    #[default]
    ZhCn,
    EnUs,
}

impl Locale {
    pub const ALL: [Self; 2] = [Self::ZhCn, Self::EnUs];

    pub const fn code(self) -> &'static str {
        match self {
            Self::ZhCn => "zh-CN",
            Self::EnUs => "en-US",
        }
    }

    pub const fn short_label(self) -> &'static str {
        match self {
            Self::ZhCn => "中",
            Self::EnUs => "EN",
        }
    }

    pub const fn native_name(self) -> &'static str {
        match self {
            Self::ZhCn => "简体中文",
            Self::EnUs => "English",
        }
    }

    pub const fn toggle(self) -> Self {
        match self {
            Self::ZhCn => Self::EnUs,
            Self::EnUs => Self::ZhCn,
        }
    }
}

/// Translation catalog entry `(key, zh_cn, en_us)`.
const TRANSLATIONS: &[(&str, &str, &str)] = &[
    // 1. Shell & Window
    ("app.name", "LovelyCompare", "LovelyCompare"),
    (
        "app.tagline",
        "高精度文件、代码、数据与图像对比合并工作台",
        "Precision File, Code, Data & Image Comparison Studio",
    ),
    ("shell.new_tab", "新建标签页", "New Tab"),
    ("shell.close_tab", "关闭标签页", "Close Tab"),
    ("shell.close_other_tabs", "关闭其他标签页", "Close Other Tabs"),
    ("shell.toggle_left_dock", "切换左侧栏", "Toggle Left Dock"),
    ("shell.toggle_bottom_dock", "切换底部栏", "Toggle Bottom Dock"),
    ("shell.toggle_minimap", "切换差异缩略图", "Toggle Diff Minimap"),
    ("shell.language", "界面语言", "Language"),
    ("shell.theme", "主题配色", "Theme"),
    ("shell.command_palette", "命令面板", "Command Palette"),
    ("shell.settings", "设置", "Settings"),
    ("shell.ready", "就绪", "Ready"),
    ("shell.unsaved_changes", "有未保存更改", "Unsaved Changes"),
    ("shell.logs", "操作日志", "Activity Log"),
    // 2. Toolbar & Actions
    ("toolbar.open_left", "打开左侧", "Open Left"),
    ("toolbar.open_right", "打开右侧", "Open Right"),
    ("toolbar.open_base", "打开基准", "Open Base"),
    ("toolbar.swap_sides", "交换左右", "Swap Sides"),
    ("toolbar.refresh", "重新对比", "Refresh Compare"),
    ("toolbar.save_left", "保存左侧", "Save Left"),
    ("toolbar.save_right", "保存右侧", "Save Right"),
    ("toolbar.save_output", "保存输出", "Save Output"),
    ("toolbar.undo", "撤销", "Undo"),
    ("toolbar.redo", "重做", "Redo"),
    ("toolbar.prev_diff", "上一处差异", "Previous Diff"),
    ("toolbar.next_diff", "下一处差异", "Next Diff"),
    ("toolbar.copy_left_to_right", "拷贝到右侧", "Copy Left to Right"),
    ("toolbar.copy_right_to_left", "拷贝到左侧", "Copy Right to Left"),
    ("toolbar.delete_diff", "删除差异块", "Delete Diff Block"),
    ("toolbar.export_report", "导出报告", "Export Report"),
    ("toolbar.filter", "过滤器", "Filter"),
    ("toolbar.rules", "对比规则", "Comparison Rules"),
    ("toolbar.search", "查找", "Find"),
    // 3. Sessions & Home
    ("session.home", "主页", "Home"),
    ("session.folder_compare", "文件夹对比", "Folder Compare"),
    ("session.folder_sync", "文件夹同步", "Folder Sync"),
    ("session.text_compare", "文本对比", "Text Compare"),
    ("session.text_merge", "三路合并", "3-Way Merge"),
    ("session.table_compare", "表格对比", "Table Compare"),
    ("session.structured_compare", "结构化对比", "Structured Compare"),
    ("session.hex_compare", "十六进制对比", "Hex Compare"),
    ("session.image_compare", "图片对比", "Image Compare"),
    ("session.plagiarism_compare", "代码查重", "Plagiarism Compare"),
    ("session.apk_compare", "APK 对比", "APK Compare"),
    ("session.sqlite_compare", "SQLite 数据库", "SQLite Compare"),
    ("session.binary_compare", "可执行 / IPA / JAR", "Binary / IPA / JAR"),
    ("session.doc_compare", "办公文档 PDF / Word", "Office Docs (PDF/Word)"),
    ("session.audio_compare", "音频波形频谱", "Audio Waveform & FFT"),
    ("session.section_core", "核心与数据对比", "Core & Data Compare"),
    ("session.section_forensics", "取证与专项分析", "Forensics & Specialized Analysis"),
    ("session.saved", "已保存会话", "Saved Sessions"),
    ("session.recent", "最近打开", "Recent Comparisons"),
    ("session.new_session", "新建会话", "New Session"),
    ("session.save_session", "保存会话", "Save Session"),
    ("session.quick_compare", "快速对比", "Quick Compare"),
    ("session.empty_recent", "暂无最近对比记录", "No recent comparisons yet"),
    ("session.empty_saved", "暂无已保存会话", "No saved sessions yet"),
    // 4. Folder Compare & Sync
    ("folder.left_only", "仅左侧存在", "Left Only"),
    ("folder.right_only", "仅右侧存在", "Right Only"),
    ("folder.newer_left", "左侧较新", "Left Newer"),
    ("folder.newer_right", "右侧较新", "Right Newer"),
    ("folder.different", "内容不同", "Different"),
    ("folder.equal", "完全相同", "Equal"),
    ("folder.compare_timestamp", "时间戳 + 大小", "Timestamp & Size"),
    ("folder.compare_binary", "二进制 BLAKE3", "Binary BLAKE3"),
    ("folder.compare_rules", "规则文本对比", "Rules-Based Text"),
    ("folder.filter_all", "全部项目", "All Items"),
    ("folder.filter_diffs", "仅差异项", "Differences Only"),
    ("folder.filter_orphans", "仅孤立项", "Orphans Only"),
    ("folder.filter_same", "仅相同项", "Same Only"),
    ("folder.gitignore", "遵循 .gitignore", "Respect .gitignore"),
    ("folder.sync_preview", "预览同步变更", "Preview Sync"),
    ("folder.sync_dry_run_title", "同步变更预览 (Dry-Run)", "Sync Dry-Run Preview"),
    ("folder.sync_execute", "确认执行同步", "Execute Sync"),
    ("folder.sync_cancel", "取消同步", "Cancel Sync"),
    ("folder.sync_direction_lr", "更新：左 → 右", "Update: Left -> Right"),
    ("folder.sync_direction_rl", "更新：右 → 左", "Update: Right -> Left"),
    ("folder.sync_mirror_lr", "镜像：左 → 右", "Mirror: Left -> Right"),
    ("folder.sync_mirror_rl", "镜像：右 → 左", "Mirror: Right -> Left"),
    ("folder.sync_two_way", "双向同步", "Two-Way Sync"),
    ("folder.sync_use_trash", "删除时移至系统回收站", "Move deleted files to Recycle Bin"),
    ("folder.sync_stats_create", "新增文件", "Files to Create"),
    ("folder.sync_stats_update", "更新文件", "Files to Update"),
    ("folder.sync_stats_delete", "删除文件", "Files to Delete"),
    ("folder.sync_progress", "正在同步...", "Synchronizing..."),
    // 5. Text Diff
    ("text.algorithm", "差异算法", "Diff Algorithm"),
    ("text.algo_myers", "Myers", "Myers"),
    ("text.algo_patience", "Patience", "Patience"),
    ("text.algo_histogram", "Histogram", "Histogram"),
    ("text.ignore_whitespace", "忽略空白", "Ignore Whitespace"),
    ("text.ignore_comments", "忽略注释", "Ignore Comments"),
    ("text.ignore_case", "忽略大小写", "Ignore Case"),
    ("text.ignore_eol", "忽略换行符", "Ignore Line Endings"),
    ("text.ast_semantic", "AST 语义对比", "AST Semantic Diff"),
    ("text.ast_outline", "AST 语义大纲", "AST Semantic Outline"),
    ("text.move_detection", "代码块移动检测", "Move Detection"),
    ("text.manual_align", "手动对齐行", "Align Line Manually"),
    ("text.line_detail_strip", "当前行字符级放大镜", "Line Detail Strip"),
    ("text.bezier_ribbons", "贝塞尔连接带", "Bezier Diff Ribbons"),
    ("text.encoding", "文件编码", "Encoding"),
    ("text.eol", "换行符", "Line Ending"),
    ("text.syntax_highlight", "语法高亮", "Syntax Highlight"),
    ("text.language_auto", "自动识别语言", "Auto-detect Language"),
    ("text.language", "编程语言", "Language"),
    ("text.diff_count", "差异块数", "Diff Hunks"),
    ("text.lines_added", "新增行", "Added Lines"),
    ("text.lines_removed", "删除行", "Removed Lines"),
    ("text.lines_modified", "修改行", "Modified Lines"),
    ("text.lines_moved", "移动块", "Moved Blocks"),
    // 6. 3-Way Merge
    ("merge.left", "左侧 (Ours)", "Left (Ours)"),
    ("merge.base", "共同基准 (Base)", "Base (Ancestor)"),
    ("merge.right", "右侧 (Theirs)", "Right (Theirs)"),
    ("merge.output", "合并输出 (Output)", "Merged Output"),
    ("merge.take_left", "采纳左侧", "Take Left"),
    ("merge.take_right", "采纳右侧", "Take Right"),
    ("merge.take_both", "保留双方", "Take Both"),
    ("merge.take_base", "还原基准", "Take Base"),
    ("merge.ai_suggest", "AI 冲突建议", "AI Suggest"),
    ("merge.prev_conflict", "上一冲突", "Previous Conflict"),
    ("merge.next_conflict", "下一冲突", "Next Conflict"),
    ("merge.unresolved_count", "未解决冲突", "Unresolved Conflicts"),
    ("merge.all_resolved", "所有冲突已解决", "All Conflicts Resolved"),
    (
        "merge.save_warning_unresolved",
        "仍存在未解决的合并冲突，确定要保存吗？",
        "Unresolved merge conflicts remain. Save anyway?",
    ),
    // 7. Table & Structured Compare
    ("table.sheet", "工作表", "Sheet"),
    ("table.key_column", "主键对齐列", "Key Column"),
    ("table.tolerance", "数值容差", "Numeric Tolerance"),
    ("table.export_csv", "导出 CSV", "Export CSV"),
    ("table.rows_matched", "匹配行", "Matched Rows"),
    ("table.rows_added", "新增行", "Added Rows"),
    ("table.rows_removed", "删除行", "Removed Rows"),
    ("table.cells_modified", "变更单元格", "Modified Cells"),
    ("table.sort_before_compare", "对比前排序", "Sort Before Compare"),
    ("structured.tree_view", "结构树视图", "Tree View"),
    ("structured.raw_view", "原始文本视图", "Raw Text View"),
    ("structured.ignore_key_order", "忽略键顺序", "Ignore Key Order"),
    ("structured.type_changed", "类型变更", "Type Changed"),
    ("structured.array_align_id", "数组按 ID 对齐", "Align Arrays by ID"),
    // 8. Hex Compare
    ("hex.offset", "偏移量", "Offset"),
    ("hex.bytes", "十六进制字节", "Hex Bytes"),
    ("hex.ascii", "ASCII 文本", "ASCII"),
    ("hex.data_inspector", "数据解析器 (Data Inspector)", "Data Inspector"),
    ("hex.little_endian", "小端序 (LE)", "Little Endian (LE)"),
    ("hex.big_endian", "大端序 (BE)", "Big Endian (BE)"),
    ("hex.file_size", "文件大小", "File Size"),
    ("hex.diff_bytes", "差异字节", "Differing Bytes"),
    ("hex.copy_bytes_lr", "拷贝选中字节至右侧", "Copy Bytes Left -> Right"),
    ("hex.copy_bytes_rl", "拷贝选中字节至左侧", "Copy Bytes Right -> Left"),
    ("hex.goto_offset", "跳转到偏移量", "Go to Offset"),
    // 9. Image Compare
    ("image.side_by_side", "并排对比", "Side-by-Side"),
    ("image.split_curtain", "卷帘滑块", "Split Curtain"),
    ("image.onion_skin", "透明叠加", "Onion-Skin Overlay"),
    ("image.diff_heatmap", "像素差异热力图", "Pixel Diff Heatmap"),
    ("image.tolerance", "像素容差", "Pixel Tolerance"),
    ("image.zoom", "缩放倍率", "Zoom"),
    ("image.reset_view", "重置视图", "Reset View"),
    ("image.ssim", "SSIM 结构相似度", "SSIM"),
    ("image.psnr", "PSNR 峰值信噪比", "PSNR"),
    ("image.diff_ratio", "差异像素占比", "Diff Pixel Ratio"),
    ("image.dimensions", "图像尺寸", "Dimensions"),
    ("image.metadata", "元数据 / EXIF", "Metadata / EXIF"),
    // 10. VFS & Git
    ("git.quick_compare", "Git 快捷对比", "Git Quick Compare"),
    ("git.working_tree", "工作区", "Working Tree"),
    ("git.staged", "暂存区", "Staged Index"),
    ("git.branch", "分支", "Branch"),
    ("git.commit", "提交", "Commit"),
    ("git.tag", "标签", "Tag"),
    ("git.setup_tools", "配置 Git Diff/Merge 工具", "Configure Git Tools"),
    ("vfs.local", "本地文件", "Local FS"),
    ("vfs.archive", "压缩包 (ZIP/TAR)", "Archive (ZIP/TAR)"),
    ("vfs.sftp", "远程 SFTP", "Remote SFTP"),
    ("vfs.git", "Git 对象", "Git Revision"),
    ("vfs.connect_sftp", "连接 SFTP 服务器", "Connect SFTP Server"),
    // 11. AI Assistant
    ("ai.panel_title", "AI 辅助分析", "AI Assistant"),
    ("ai.summarize_diff", "AI 差异摘要", "Summarize Diff"),
    ("ai.suggest_merge", "AI 冲突建议", "Suggest Merge"),
    (
        "ai.manual_only_notice",
        "隐私保护：仅在您手动点击按钮时发送当前选中的差异片段，绝不自动上传。",
        "Privacy First: Diff snippets are sent only when you click manually — never automatically.",
    ),
    (
        "ai.not_configured",
        "未配置 API Key（可在设置填写或设置环境变量 LOVELYCOMPARE_AI_KEY / OPENAI_API_KEY）",
        "API key not configured (set in Settings or LOVELYCOMPARE_AI_KEY / OPENAI_API_KEY)",
    ),
    ("ai.loading", "正在分析选中差异...", "Analyzing selected diff..."),
    ("ai.base_url", "接口地址 (Base URL)", "API Base URL"),
    ("ai.model", "模型名称", "Model"),
    ("ai.api_key", "API Key", "API Key"),
    (
        "ai.env_fallback_hint",
        "留空将自动回退读取 LOVELYCOMPARE_AI_KEY 或 OPENAI_API_KEY",
        "Leave empty to fall back to LOVELYCOMPARE_AI_KEY or OPENAI_API_KEY",
    ),
    ("ai.send_selected", "发送选中差异进行分析", "Analyze Selected Diff"),
    // 12. Settings & Themes
    ("settings.title", "偏好设置", "Settings"),
    ("settings.general", "常规", "General"),
    ("settings.appearance", "外观与主题", "Appearance & Theme"),
    ("settings.rules", "文件格式与语法规则", "File Formats & Rules"),
    ("settings.ai", "AI 辅助 (BYOK)", "AI Assistant (BYOK)"),
    ("settings.sftp", "SFTP 连接配置", "SFTP Profiles"),
    ("settings.shortcuts", "快捷键", "Keyboard Shortcuts"),
    ("settings.save", "保存设置", "Save Settings"),
    ("settings.reset", "恢复默认", "Reset Defaults"),
    ("theme.precision_dark", "精工石墨暗色 (Precision Dark)", "Precision Dark"),
    ("theme.precision_light", "精工浅色 (Precision Light)", "Precision Light"),
    ("theme.warm_paper", "温润暖纸 (Warm Paper)", "Warm Paper"),
    ("theme.warm_charcoal", "温润暖炭 (Warm Charcoal)", "Warm Charcoal"),
    // 13. Command Palette & Common
    (
        "palette.placeholder",
        "输入命令、切换会话、主题、Git 对比或 AI 操作...",
        "Type a command, switch session, theme, Git diff, or AI action...",
    ),
    ("palette.no_results", "未找到匹配的命令", "No matching commands"),
    ("palette.group_sessions", "会话模式", "Sessions"),
    ("palette.group_view", "视图与布局", "View & Layout"),
    ("palette.group_actions", "对比操作", "Compare Actions"),
    ("palette.group_git", "Git 工作流", "Git Workflow"),
    ("palette.group_ai", "AI 辅助", "AI Assistant"),
    ("palette.group_theme", "主题与语言", "Theme & Language"),
    ("report.html", "HTML 报告", "HTML Report"),
    ("report.markdown", "Markdown 报告", "Markdown Report"),
    ("report.json", "JSON 报告", "JSON Report"),
    ("report.patch", "Unified Patch 补丁", "Unified Patch"),
    ("common.ok", "确定", "OK"),
    ("common.cancel", "取消", "Cancel"),
    ("common.apply", "应用", "Apply"),
    ("common.close", "关闭", "Close"),
    ("common.confirm", "确认", "Confirm"),
    ("common.delete", "删除", "Delete"),
    ("common.browse", "浏览...", "Browse..."),
    ("common.copy", "复制", "Copy"),
    ("common.export", "导出", "Export"),
    ("common.error", "错误", "Error"),
    // 14. Forensic Plagiarism & Batch Similarity
    ("plagiarism.title", "代码查重与相似性取证", "Code Plagiarism & Similarity Forensics"),
    ("plagiarism.snippet_mode", "双片段深度比对", "Pairwise Snippet Mode"),
    ("plagiarism.batch_mode", "批量文件夹矩阵", "Batch Folder Matrix"),
    ("plagiarism.run_scan", "开始查重分析", "Run Plagiarism Scan"),
    ("plagiarism.export_report", "导出取证报告", "Export Forensic Report"),
    ("plagiarism.threshold", "相似度阈值", "Similarity Threshold"),
    ("plagiarism.canonical_rename", "变量重命名归一化", "Canonical Rename Normalization"),
    ("plagiarism.ast_structure", "AST 结构指纹", "AST Structural Fingerprint"),
    ("plagiarism.containment", "包含度", "Containment"),
    ("plagiarism.jaccard", "Jaccard 相似度", "Jaccard Similarity"),
    ("plagiarism.matched_passages", "匹配代码片段", "Matched Passages"),
    ("plagiarism.chain_of_custody", "取证证据链 (SHA-256)", "Chain of Custody (SHA-256)"),
    ("plagiarism.suspicious_pairs", "高危相似对", "Suspicious Pairs"),
    ("plagiarism.similarity_matrix", "两两相似度矩阵", "Pairwise Similarity Matrix"),
    ("plagiarism.verdict_identical", "高度雷同", "Near-Identical"),
    ("plagiarism.verdict_high", "高度疑似抄袭", "High Similarity"),
    ("plagiarism.verdict_moderate", "中度相似", "Moderate Similarity"),
    ("plagiarism.verdict_low", "低相似度", "Low Similarity"),
    ("plagiarism.kgram_size", "K-Gram 窗口", "K-Gram Size"),
    ("plagiarism.winnow_window", "Winnowing 窗口", "Winnowing Window"),
    ("plagiarism.add_files", "选择待检目录或文件", "Select Folder or Files"),
    // 15. Android APK Forensic Compare
    ("apk.title", "Android APK 深度取证对比", "Android APK Forensic Compare"),
    ("apk.overview", "概览", "Overview"),
    ("apk.manifest", "Manifest 清单", "Manifest"),
    ("apk.dex", "DEX 字节码", "DEX Bytecode"),
    ("apk.files_so", "文件与 SO 库", "Files & Native SO"),
    ("apk.signature", "签名证书", "Signatures"),
    ("apk.permissions", "权限声明", "Permissions"),
    ("apk.dangerous_perm", "危险权限", "Dangerous Permission"),
    ("apk.components", "四大组件", "Components"),
    ("apk.repackaging_alert", "疑似二次打包告警", "Repackaging Alert"),
    ("apk.abi_breakdown", "ABI 架构分布", "ABI Breakdown"),
    ("apk.package_id", "应用包名", "Package Name"),
    ("apk.version_info", "版本信息", "Version Info"),
    ("apk.sdk_levels", "SDK 版本", "SDK Levels"),
    ("apk.size_delta", "体积变化", "Size Delta"),
    ("apk.dex_classes", "DEX 类与方法", "DEX Classes & Methods"),
    ("apk.cert_fingerprint", "证书 SHA-256 指纹", "Certificate SHA-256"),
    ("apk.exported_components", "导出组件", "Exported Components"),
    ("apk.resources", "资源与 Assets", "Resources & Assets"),
    ("apk.compare_now", "开始 APK 分析", "Analyze APKs"),
    // 16. Clipboard, Native File Picker & Drag-and-Drop
    ("clipboard.compare", "剪贴板快速对比", "Clipboard Quick Compare"),
    ("clipboard.paste_left", "粘贴剪贴板到左侧", "Paste Clipboard to Left"),
    ("clipboard.paste_right", "粘贴剪贴板到右侧", "Paste Clipboard to Right"),
    ("clipboard.empty", "系统剪贴板为空，请先复制文本后再试", "System clipboard is empty; copy text first"),
    (
        "clipboard.captured_first",
        "已捕获剪贴板首段文本到左侧，复制第二段后再按 Ctrl+Shift+V 即可即时对比",
        "Captured first clipboard snippet to Left; copy a second snippet and press Ctrl+Shift+V to compare",
    ),
    ("clipboard.comparing", "已载入最近两次剪贴板快照进行对比", "Comparing last 2 clipboard snapshots"),
    ("file.browse", "浏览文件...", "Browse File..."),
    ("file.browse_folder", "浏览文件夹...", "Browse Folder..."),
    ("file.save_as", "另存为...", "Save As..."),
    (
        "drop.hint",
        "支持直接拖放 1 或 2 个文件 / 文件夹到窗口中自动识别并开启对比",
        "Drag & drop 1 or 2 files or folders anywhere onto the window to auto-detect and compare",
    ),
    ("drop.single_loaded", "已拖入路径到快速对比栏", "Loaded dropped path into Quick Compare"),
    ("drop.pair_launched", "已自动识别并打开拖放对比会话", "Auto-detected and launched comparison from dropped items"),
    // 17. Advanced Text Compare Controls
    ("text.find_placeholder", "查找文本或正则表达式...", "Find text or regex..."),
    ("text.replace_placeholder", "替换为...", "Replace with..."),
    ("text.fold_unchanged", "折叠相同代码块", "Fold Unchanged Blocks"),
    ("text.unfold_all", "展开全部折叠", "Unfold All"),
    ("text.bookmark", "差异书签", "Bookmark"),
    ("text.annotation", "批注", "Annotation"),
    // 18. SQLite Database Compare
    ("sqlite.title", "SQLite 数据库结构与数据对比", "SQLite Schema & Row Compare"),
    ("sqlite.tables", "数据表", "Tables"),
    ("sqlite.schema", "表结构 (DDL)", "Schema (DDL)"),
    ("sqlite.rows", "行级数据对比", "Row Diff"),
    ("sqlite.migration_sql", "迁移 SQL 生成", "Migration SQL"),
    ("sqlite.primary_key", "主键列", "Primary Key"),
    ("sqlite.indexes", "索引", "Indexes"),
    ("sqlite.triggers", "触发器", "Triggers"),
    ("sqlite.views", "视图", "Views"),
    ("sqlite.row_count", "总行数", "Row Count"),
    ("sqlite.export_sql", "导出迁移 SQL", "Export Migration SQL"),
    ("sqlite.compare_now", "开始数据库对比", "Compare Databases"),
    // 19. Executable / Package Binary Forensics (PE/ELF/Mach-O/IPA/JAR/WAR)
    ("binary.title", "可执行文件与包体深度取证", "Executable & Package Binary Forensics"),
    ("binary.overview", "概览", "Overview"),
    ("binary.sections", "节区 / 段表", "Sections & Segments"),
    ("binary.imports", "导入表", "Imports"),
    ("binary.exports", "导出符号", "Exports"),
    ("binary.symbols", "符号表", "Symbols"),
    ("binary.strings", "字符串提取", "Extracted Strings"),
    ("binary.archive_entries", "包内条目 (IPA / JAR / WAR)", "Package Entries (IPA / JAR / WAR)"),
    ("binary.architecture", "目标架构", "Architecture"),
    ("binary.format", "二进制格式", "Binary Format"),
    ("binary.entropy", "节区熵值", "Section Entropy"),
    ("binary.compare_now", "开始二进制分析", "Analyze Binaries"),
    // 20. Office Documents (PDF / DOCX / PPTX)
    ("doc.title", "办公文档 (PDF / Word / PPTX) 对比", "Office Document (PDF / DOCX / PPTX) Compare"),
    ("doc.pages", "页面", "Pages"),
    ("doc.paragraphs", "段落结构", "Paragraphs"),
    ("doc.slides", "幻灯片", "Slides"),
    ("doc.tables", "内嵌表格", "Embedded Tables"),
    ("doc.metadata", "文档属性与元数据", "Document Metadata"),
    ("doc.outline", "目录大纲", "Outline"),
    ("doc.visual_diff", "版面视觉对比", "Visual Diff"),
    ("doc.text_diff", "正文语义对比", "Text Diff"),
    ("doc.compare_now", "开始文档对比", "Compare Documents"),
    // 21. Audio Waveform & Spectral FFT Compare
    ("audio.title", "音频波形、频谱与响度对比", "Audio Waveform, Spectrum & Loudness Compare"),
    ("audio.waveform", "双轨波形对比", "Dual Waveform"),
    ("audio.spectrum", "FFT 频谱对比", "FFT Spectrum"),
    ("audio.metadata", "音频标签与元数据", "Audio Metadata"),
    ("audio.channels", "声道数", "Channels"),
    ("audio.sample_rate", "采样率", "Sample Rate"),
    ("audio.duration", "时长", "Duration"),
    ("audio.rms_db", "均方根响度 (RMS dB)", "RMS Loudness (dB)"),
    ("audio.peak_db", "峰值电平 (Peak dB)", "Peak Level (dB)"),
    ("audio.spectral_diff", "频谱差异热图", "Spectral Diff"),
    ("audio.play", "试听播放", "Play"),
    ("audio.pause", "暂停", "Pause"),
    ("audio.compare_now", "开始音频分析", "Analyze Audio"),
    // 22. Local Offline AI Presets & File Watch
    ("ai.offline_local", "本地离线 AI (零外发)", "Local Offline AI (Zero Cloud)"),
    ("ai.ollama_preset", "Ollama 本地预设 (127.0.0.1:11434)", "Ollama Local Preset (127.0.0.1:11434)"),
    ("ai.lm_studio_preset", "LM Studio 本地预设 (127.0.0.1:1234)", "LM Studio Local Preset (127.0.0.1:1234)"),
    ("ai.openai_preset", "OpenAI 兼容云端 API", "OpenAI-Compatible Cloud API"),
    (
        "ai.local_no_key_needed",
        "本地离线模式无需 API Key，所有数据均在 127.0.0.1 本机处理",
        "Local offline mode requires no API key; all data stays on 127.0.0.1",
    ),
    ("watch.enable", "开启实时文件监听", "Enable Live Watch"),
    ("watch.disable", "停止文件监听", "Stop Watching"),
    ("watch.watching", "正在监听变更", "Watching for Changes"),
    ("watch.auto_reload", "检测到变更自动刷新", "Auto-Reload on Change"),
    ("watch.changed_reloaded", "检测到文件变更，已自动重新对比", "File change detected; comparison reloaded"),
    ("watch.paused", "监听已暂停", "Watch Paused"),
];

static TRANSLATION_MAP: OnceLock<HashMap<&'static str, (&'static str, &'static str)>> =
    OnceLock::new();

#[inline]
fn translation_map() -> &'static HashMap<&'static str, (&'static str, &'static str)> {
    TRANSLATION_MAP.get_or_init(|| {
        let mut map = HashMap::with_capacity(TRANSLATIONS.len());
        for &(key, zh, en) in TRANSLATIONS {
            map.entry(key).or_insert((zh, en));
        }
        map
    })
}

/// Look up a localized string for `locale` and `key` in O(1) time.
/// Returns `""` when unknown (see [`tr_or_key`] for key fallback).
pub fn tr(locale: Locale, key: &str) -> &'static str {
    match translation_map().get(key) {
        Some(&(zh, en)) => match locale {
            Locale::ZhCn => zh,
            Locale::EnUs => en,
        },
        None => "",
    }
}

/// Look up a localized string, returning `key` itself as an owned fallback if unknown.
pub fn tr_or_key(locale: Locale, key: &str) -> String {
    let found = tr(locale, key);
    if found.is_empty() {
        key.to_string()
    } else {
        found.to_string()
    }
}

/// Return an iterator over all registered localization keys.
pub fn all_i18n_keys() -> impl Iterator<Item = &'static str> {
    TRANSLATIONS.iter().map(|&(k, _, _)| k)
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    #[test]
    fn all_keys_are_unique_and_non_empty_in_both_locales() {
        let mut seen = HashSet::new();
        for key in all_i18n_keys() {
            assert!(seen.insert(key), "duplicate i18n key: {key}");
            let zh = tr(Locale::ZhCn, key);
            let en = tr(Locale::EnUs, key);
            assert!(!zh.is_empty(), "empty zh-CN translation for {key}");
            assert!(!en.is_empty(), "empty en-US translation for {key}");
        }
        assert!(seen.len() >= 120, "expected rich localization catalog");
    }

    #[test]
    fn locale_toggle_and_lookup() {
        assert_eq!(Locale::ZhCn.toggle(), Locale::EnUs);
        assert_eq!(Locale::EnUs.toggle(), Locale::ZhCn);
        assert_eq!(tr(Locale::ZhCn, "session.text_merge"), "三路合并");
        assert_eq!(tr(Locale::EnUs, "session.text_merge"), "3-Way Merge");
        assert_eq!(tr(Locale::ZhCn, "unknown.key"), "");
        assert_eq!(tr(Locale::EnUs, "unknown.key"), "");
        assert_eq!(tr_or_key(Locale::EnUs, "unknown.key"), "unknown.key");
        assert_eq!(translation_map().len(), TRANSLATIONS.len());
    }
}
