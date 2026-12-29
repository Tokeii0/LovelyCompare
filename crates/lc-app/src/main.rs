//! LovelyCompare desktop & headless CLI binary entrypoint built on GPUI Kit 1.1.

#![cfg_attr(all(target_os = "windows", not(test)), windows_subsystem = "windows")]

use gpui_kit::component::TitleBar;
use gpui_kit::*;
use lc_app::ui::shell::{LovelyCompareShell, bind_shell_keys};
use lc_cli::CliOutcome;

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

    let app = gpui_kit::application().with_assets(gpui_kit::assets::AllAssets);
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
