//! LovelyCompare desktop & headless CLI binary entrypoint built on GPUI Kit 1.1.

#![cfg_attr(all(target_os = "windows", not(test)), windows_subsystem = "windows")]

use std::borrow::Cow;

use gpui_kit::component::TitleBar;
use gpui_kit::*;
use lc_app::ui::shell::{LovelyCompareShell, bind_shell_keys};
use lc_cli::CliOutcome;

#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

gpui_kit::assets::icon_assets!(
    AppIcons,
    [
        Anchor,
        ArrowDown,
        ArrowDownAZ,
        ArrowLeft,
        ArrowLeftRight,
        ArrowRight,
        ArrowUp,
        AudioWaveform,
        Binary,
        Bookmark,
        Braces,
        Check,
        CheckCheck,
        ChevronDown,
        ChevronRight,
        ChevronsDownUp,
        ChevronsUpDown,
        ChevronUp,
        ClipboardPaste,
        Code,
        Columns2,
        Cpu,
        Database,
        Diff,
        Download,
        Eye,
        EyeOff,
        File,
        FileArchive,
        FileDiff,
        FileDown,
        FileSpreadsheet,
        FileText,
        Flame,
        Folder,
        FolderGit2,
        FolderOpen,
        FolderSync,
        GitBranch,
        GitCommitHorizontal,
        GitCompareArrows,
        GitMerge,
        Globe,
        Grid2x2,
        House,
        Images,
        Info,
        KeyRound,
        Languages,
        Layers,
        ListTree,
        Moon,
        Palette,
        PanelBottom,
        PanelLeft,
        Pencil,
        Play,
        Plus,
        Redo2,
        RefreshCw,
        RotateCcw,
        Save,
        ScanSearch,
        Search,
        Server,
        Settings,
        ShieldCheck,
        SlidersHorizontal,
        Smartphone,
        Sparkles,
        Split,
        Square,
        Sun,
        Table,
        Tag,
        Terminal,
        Trash,
        TriangleAlert,
        Undo2,
        Upload,
        X,
        Zap,
        ZoomIn,
        ZoomOut,
    ]
);

/// Composite asset source combining our exact used Lucide icon subset (`AppIcons`) with
/// GPUI Kit's built-in component chrome bundle (`gpui_kit::assets::Assets`), avoiding
/// embedding the unused ~1,700 SVGs from `AllAssets`.
#[derive(Clone, Copy, Debug, Default)]
struct LovelyCompareAssets;

impl AssetSource for LovelyCompareAssets {
    fn load(&self, path: &str) -> Result<Option<Cow<'static, [u8]>>> {
        if path.is_empty() {
            return Ok(None);
        }
        if let Some(bytes) = AppIcons.load(path)? {
            return Ok(Some(bytes));
        }
        gpui_kit::assets::Assets.load(path)
    }

    fn list(&self, path: &str) -> Result<Vec<SharedString>> {
        let mut items = AppIcons.list(path)?;
        for item in gpui_kit::assets::Assets.list(path)? {
            if !items.contains(&item) {
                items.push(item);
            }
        }
        Ok(items)
    }
}

fn main() {
    let args: Vec<std::ffi::OsString> = std::env::args_os().collect();

    #[cfg(target_os = "windows")]
    if args.len() > 1 {
        const ATTACH_PARENT_PROCESS: u32 = 0xFFFF_FFFF;
        unsafe extern "system" {
            fn AttachConsole(dw_process_id: u32) -> i32;
        }
        // Attach to the invoking terminal (if any) when CLI arguments are passed so
        // headless commands, `--help`, and errors write to stdout/stderr without ever
        // creating a new console window on GUI launches.
        unsafe {
            let _ = AttachConsole(ATTACH_PARENT_PROCESS);
        }
    }

    let launch_request = match lc_cli::run_cli(args) {
        CliOutcome::Exit(code) => std::process::exit(code),
        CliOutcome::LaunchGui(req) => req,
    };

    let app = gpui_kit::application().with_assets(LovelyCompareAssets);
    app.run(move |cx| {
        gpui_kit::init(cx);
        bind_shell_keys(cx);

        let bounds = Bounds::centered(None, size(px(1400.), px(880.)), cx);
        let options = WindowOptions {
            window_bounds: Some(WindowBounds::Windowed(bounds)),
            window_min_size: Some(size(px(960.), px(620.))),
            ..TitleBar::window_options()
        };

        gpui_kit::open_window(options, cx, move |window, cx| {
            cx.new(|cx| LovelyCompareShell::new_with_launch(launch_request, window, cx))
        })
        .detach_and_log_err(cx);
    });
}

#[cfg(test)]
mod tests {
    use gpui_kit::AssetSource as _;
    use gpui_kit::assets::IconName;

    use super::LovelyCompareAssets;

    #[test]
    fn all_referenced_app_and_component_icons_resolve() {
        let required = [
            IconName::Anchor,
            IconName::ArrowDown,
            IconName::ArrowDownAZ,
            IconName::ArrowLeft,
            IconName::ArrowLeftRight,
            IconName::ArrowRight,
            IconName::ArrowUp,
            IconName::AudioWaveform,
            IconName::Binary,
            IconName::Bookmark,
            IconName::Braces,
            IconName::Check,
            IconName::CheckCheck,
            IconName::ChevronDown,
            IconName::ChevronRight,
            IconName::ChevronsDownUp,
            IconName::ChevronsUpDown,
            IconName::ChevronUp,
            IconName::ClipboardPaste,
            IconName::Code,
            IconName::Columns2,
            IconName::Cpu,
            IconName::Database,
            IconName::Diff,
            IconName::Download,
            IconName::Eye,
            IconName::EyeOff,
            IconName::File,
            IconName::FileArchive,
            IconName::FileDiff,
            IconName::FileDown,
            IconName::FileSpreadsheet,
            IconName::FileText,
            IconName::Flame,
            IconName::Folder,
            IconName::FolderGit2,
            IconName::FolderOpen,
            IconName::FolderSync,
            IconName::GitBranch,
            IconName::GitCommitHorizontal,
            IconName::GitCompareArrows,
            IconName::GitMerge,
            IconName::Globe,
            IconName::Grid2x2,
            IconName::House,
            IconName::Images,
            IconName::Info,
            IconName::KeyRound,
            IconName::Languages,
            IconName::Layers,
            IconName::ListTree,
            IconName::Moon,
            IconName::Palette,
            IconName::PanelBottom,
            IconName::PanelLeft,
            IconName::Pencil,
            IconName::Play,
            IconName::Plus,
            IconName::Redo2,
            IconName::RefreshCw,
            IconName::RotateCcw,
            IconName::Save,
            IconName::ScanSearch,
            IconName::Search,
            IconName::Server,
            IconName::Settings,
            IconName::ShieldCheck,
            IconName::SlidersHorizontal,
            IconName::Smartphone,
            IconName::Sparkles,
            IconName::Split,
            IconName::Square,
            IconName::Sun,
            IconName::Table,
            IconName::Tag,
            IconName::Terminal,
            IconName::Trash,
            IconName::TriangleAlert,
            IconName::Undo2,
            IconName::Upload,
            IconName::X,
            IconName::Zap,
            IconName::ZoomIn,
            IconName::ZoomOut,
            // Built-in GPUI component chrome icons provided via gpui_kit::assets::Assets
            IconName::WindowClose,
            IconName::WindowMaximize,
            IconName::WindowMinimize,
            IconName::WindowRestore,
            IconName::CircleX,
            IconName::LoaderCircle,
        ];

        for icon in required {
            let path = icon.path();
            let loaded = LovelyCompareAssets
                .load(path.as_ref())
                .unwrap_or_else(|e| panic!("failed to load icon {icon:?} ({path}): {e}"));
            let bytes = loaded
                .unwrap_or_else(|| panic!("missing SVG asset for icon {icon:?} ({path})"));
            assert!(
                !bytes.is_empty(),
                "empty SVG bytes for icon {icon:?} ({path})"
            );
        }
    }
}
