//! LovelyCompare desktop application bootstrap on GPUI Kit 1.1.
//! Minimal compiling shell ready for Wave 3 UI views.

use gpui_kit::component::{
    ActiveTheme as _, Sizable as _, TitleBar,
    button::{Button, ButtonVariants as _},
    h_flex,
    theme::{Theme, ThemeMode},
    v_flex,
};
use gpui_kit::*;
use lc_core::{AppConfig, ConfigStore, Locale, RgbaColor, ThemeId, ThemePalette, tr};

actions!(lovelycompare, [Quit, OpenCommandPalette, ToggleLanguage]);

fn rgba_to_hsla(c: RgbaColor) -> Hsla {
    rgba(c.to_u32_rgba()).into()
}

/// Apply a LovelyCompare [`ThemePalette`] onto GPUI Component's global [`Theme`].
///
/// Note: Per `gpui-component` 1.1's `Theme::update` contract, switch `ThemeMode` first
/// so the mode's default theme loads before applying custom palette colors.
fn apply_theme_palette(theme_id: ThemeId, cx: &mut App) {
    let palette = theme_id.palette();
    let mode = if palette.is_dark {
        ThemeMode::Dark
    } else {
        ThemeMode::Light
    };
    Theme::change(mode, None, cx);
    Theme::update(cx, |theme| {
        theme.colors.background = rgba_to_hsla(palette.window_bg);
        theme.colors.foreground = rgba_to_hsla(palette.text_primary);
        theme.colors.muted = rgba_to_hsla(palette.panel_bg);
        theme.colors.muted_foreground = rgba_to_hsla(palette.text_secondary);
        theme.colors.border = rgba_to_hsla(palette.border);
        theme.colors.accent = rgba_to_hsla(palette.hover_bg);
        theme.colors.accent_foreground = rgba_to_hsla(palette.text_primary);
        theme.colors.primary = rgba_to_hsla(palette.accent);
        theme.colors.primary_hover = rgba_to_hsla(palette.accent_hover);
        theme.colors.primary_foreground = rgba_to_hsla(palette.accent_foreground);
        theme.colors.title_bar = rgba_to_hsla(palette.title_bar_bg);
        theme.colors.title_bar_border = rgba_to_hsla(palette.border);
        theme.colors.sidebar = rgba_to_hsla(palette.sidebar_bg);
        theme.colors.sidebar_border = rgba_to_hsla(palette.border);
        theme.colors.sidebar_foreground = rgba_to_hsla(palette.text_primary);
        theme.colors.status_bar = rgba_to_hsla(palette.status_bar_bg);
        theme.colors.status_bar_border = rgba_to_hsla(palette.border);
        theme.colors.ring = rgba_to_hsla(palette.focus_ring);
        theme.colors.selection = rgba_to_hsla(palette.selection_bg);
        theme.colors.success = rgba_to_hsla(palette.success);
        theme.colors.warning = rgba_to_hsla(palette.warning);
        theme.colors.danger = rgba_to_hsla(palette.danger);
        theme.colors.info = rgba_to_hsla(palette.info);
        theme.radius = px(6.);
    });
}

struct LovelyCompareApp {
    config: AppConfig,
    palette: ThemePalette,
    locale: Locale,
}

impl LovelyCompareApp {
    fn new(_window: &mut Window, cx: &mut Context<Self>) -> Self {
        let config = ConfigStore::new()
            .and_then(|s| s.load_config())
            .unwrap_or_default();
        let palette = config.theme.palette();
        let locale = config.locale;
        apply_theme_palette(config.theme, cx);
        Self {
            config,
            palette,
            locale,
        }
    }

    fn toggle_locale(&mut self, cx: &mut Context<Self>) {
        self.locale = self.locale.toggle();
        self.config.locale = self.locale;
        cx.notify();
    }

    fn cycle_theme(&mut self, cx: &mut Context<Self>) {
        self.config.theme = self.config.theme.next();
        self.palette = self.config.theme.palette();
        apply_theme_palette(self.config.theme, cx);
        cx.notify();
    }
}

impl Render for LovelyCompareApp {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let p = self.palette;
        let locale = self.locale;

        v_flex()
            .size_full()
            .bg(rgba_to_hsla(p.window_bg))
            .text_color(rgba_to_hsla(p.text_primary))
            .on_action(cx.listener(|_, _: &Quit, _, cx| cx.quit()))
            .on_action(cx.listener(|this, _: &ToggleLanguage, _, cx| this.toggle_locale(cx)))
            .child(
                TitleBar::new().child(
                    h_flex()
                        .w_full()
                        .items_center()
                        .justify_between()
                        .pr_2()
                        .child(
                            div()
                                .text_sm()
                                .font_weight(FontWeight::SEMIBOLD)
                                .child(tr(locale, "app.name")),
                        )
                        .child(
                            h_flex()
                                .gap_2()
                                .items_center()
                                .child(
                                    Button::new("switch-theme")
                                        .ghost()
                                        .xsmall()
                                        .label(self.config.theme.display_name(locale))
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.cycle_theme(cx);
                                        })),
                                )
                                .child(
                                    Button::new("switch-locale")
                                        .ghost()
                                        .xsmall()
                                        .label(locale.short_label())
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.toggle_locale(cx);
                                        })),
                                ),
                        ),
                ),
            )
            .child(
                v_flex()
                    .flex_1()
                    .items_center()
                    .justify_center()
                    .gap_2()
                    .bg(rgba_to_hsla(p.editor_bg))
                    .child(
                        div()
                            .text_lg()
                            .font_weight(FontWeight::SEMIBOLD)
                            .child(tr(locale, "app.name")),
                    )
                    .child(
                        div()
                            .text_sm()
                            .text_color(cx.theme().muted_foreground)
                            .child(tr(locale, "app.tagline")),
                    ),
            )
    }
}

fn main() {
    let app = gpui_kit::application().with_assets(gpui_kit::assets::AllAssets);
    app.run(|cx| {
        gpui_kit::init(cx);
        cx.bind_keys([
            KeyBinding::new("ctrl-q", Quit, None),
            KeyBinding::new("ctrl-k", OpenCommandPalette, None),
        ]);

        let bounds = Bounds::centered(None, size(px(1360.), px(860.)), cx);
        let options = WindowOptions {
            window_bounds: Some(WindowBounds::Windowed(bounds)),
            window_min_size: Some(size(px(960.), px(600.))),
            ..TitleBar::window_options()
        };

        gpui_kit::open_window(options, cx, |window, cx| {
            cx.new(|cx| LovelyCompareApp::new(window, cx))
        })
        .detach_and_log_err(cx);
    });
}
