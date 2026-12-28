//! LovelyCompare desktop & headless CLI binary entrypoint built on GPUI Kit 1.1.

use gpui_kit::component::TitleBar;
use gpui_kit::*;
use lc_app::ui::shell::{LovelyCompareShell, bind_shell_keys};
use lc_cli::CliOutcome;

fn main() {
    let launch_request = match lc_cli::run_cli(std::env::args_os()) {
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
