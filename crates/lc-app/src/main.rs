//! LovelyCompare desktop binary entrypoint built on GPUI Kit 1.1.

use gpui_kit::component::TitleBar;
use gpui_kit::*;
use lc_app::ui::shell::{LovelyCompareShell, bind_shell_keys};

fn main() {
    let app = gpui_kit::application().with_assets(gpui_kit::assets::AllAssets);
    app.run(|cx| {
        gpui_kit::init(cx);
        bind_shell_keys(cx);

        let bounds = Bounds::centered(None, size(px(1400.), px(880.)), cx);
        let options = WindowOptions {
            window_bounds: Some(WindowBounds::Windowed(bounds)),
            window_min_size: Some(size(px(960.), px(620.))),
            ..TitleBar::window_options()
        };

        gpui_kit::open_window(options, cx, |window, cx| {
            cx.new(|cx| LovelyCompareShell::new(window, cx))
        })
        .detach_and_log_err(cx);
    });
}
