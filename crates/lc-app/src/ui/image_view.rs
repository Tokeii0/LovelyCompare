//! Picture / Image Pixel Compare View (`ImageView`) — 4 interactive modes
//! (Side-by-Side, Split Curtain, Onion-Skin Overlay, Pixel Diff Heatmap),
//! zero-PNG-roundtrip direct BGRA GPUI `RenderImage` uploads, GPU-composited Split Curtain &
//! Onion-Skin (120fps scrubbing, zero CPU compositing), async VFS load & heatmap diffing,
//! viewport-clipped pixel grid, SSIM/PSNR/BBox metrics, and Basic + EXIF Metadata Diff sidebar.

use std::cell::Cell;
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::Arc;

use gpui_kit::assets::IconName;
use gpui_kit::component::button::{Button, ButtonVariants as _};
use gpui_kit::component::input::{Input, InputEvent, InputState};
use gpui_kit::component::{Sizable as _, h_flex, v_flex};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;
use lc_core::{DiffKind, SessionProfile, VfsUri};
use lc_data::{
    ImageCompareOptions, ImageCompareResult, ImageDiffMode, LoadedImage, MetadataCategory,
    ToleranceMetric, compare_images,
};
use lc_vfs::{VfsProvider as _, VfsRouter};
use uuid::Uuid;

use crate::theme::DiffThemeColors;
use crate::ui::file_picker::{FileFilter, pick_file_async};
use crate::ui::view_bridge::{
    ViewEvent, ViewRuntimeContext, rgba_to_render_image_direct, rgba_vec_to_render_image_direct,
};
use crate::ui::{
    BTN_CHIP_H, LcButtonExt as _, SideDiffStatus, hairline_h, hairline_v, icon_14,
    side_diff_badge_compact, status_dot,
};

const IMAGE_PICK_FILTERS: &[FileFilter] = &[FileFilter::new(
    "Images",
    &["png", "jpg", "jpeg", "webp", "gif", "bmp", "tif", "tiff", "ico"],
)];

const ZOOM_PRESETS: [f32; 5] = [0.25, 0.5, 1.0, 2.0, 4.0];

pub struct ImageView {
    pub tab_id: Uuid,
    pub profile: SessionProfile,
    pub rt: ViewRuntimeContext,
    pub last_result: Option<ImageCompareResult>,

    left_path_input: Entity<InputState>,
    right_path_input: Entity<InputState>,

    left_image: Arc<LoadedImage>,
    right_image: Arc<LoadedImage>,

    mode: ImageDiffMode,
    options: ImageCompareOptions,
    split_ratio: f32,
    onion_opacity: f32,
    zoom: f32,
    pan_x: f32,
    pan_y: f32,
    show_pixel_grid: bool,
    show_diff_bbox: bool,

    // GPU-ready cached BGRA RenderImages (direct RGBA->BGRA upload, zero PNG roundtrip;
    // Onion-Skin and Split Curtain composite `left_render` + `right_render` directly in GPUI).
    left_render: Option<Arc<RenderImage>>,
    right_render: Option<Arc<RenderImage>>,
    heatmap_render: Option<Arc<RenderImage>>,

    load_generation: u64,
    heatmap_generation: u64,
    is_loading: bool,
    is_computing_heatmap: bool,

    status_error: Option<String>,
    _subscriptions: Vec<Subscription>,
}

impl EventEmitter<ViewEvent> for ImageView {}

impl ImageView {
    pub fn new(
        tab_id: Uuid,
        profile: SessionProfile,
        rt: ViewRuntimeContext,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let left_init = profile
            .left
            .as_ref()
            .map(ToString::to_string)
            .unwrap_or_default();
        let right_init = profile
            .right
            .as_ref()
            .map(ToString::to_string)
            .unwrap_or_default();

        let i18n = rt.i18n();
        let left_ph = i18n.pick(
            "左侧图片路径 (PNG / JPEG / WebP / GIF / BMP / TIFF / ICO)...",
            "Left PNG / JPEG / WebP / GIF / BMP / TIFF / ICO...",
        );
        let right_ph = i18n.pick(
            "右侧图片路径 (PNG / JPEG / WebP / GIF / BMP / TIFF / ICO)...",
            "Right PNG / JPEG / WebP / GIF / BMP / TIFF / ICO...",
        );

        let left_path_input = cx.new(|cx| {
            let mut s = InputState::new(window, cx).placeholder(left_ph);
            if !left_init.is_empty() {
                s.set_value(left_init, window, cx);
            }
            s
        });
        let right_path_input = cx.new(|cx| {
            let mut s = InputState::new(window, cx).placeholder(right_ph);
            if !right_init.is_empty() {
                s.set_value(right_init, window, cx);
            }
            s
        });

        let sub_left = cx.subscribe_in(
            &left_path_input,
            window,
            |this, _, ev: &InputEvent, window, cx| {
                if matches!(ev, InputEvent::PressEnter { .. }) {
                    this.load_from_inputs(window, cx);
                }
            },
        );
        let sub_right = cx.subscribe_in(
            &right_path_input,
            window,
            |this, _, ev: &InputEvent, window, cx| {
                if matches!(ev, InputEvent::PressEnter { .. }) {
                    this.load_from_inputs(window, cx);
                }
            },
        );

        let has_real_paths = profile.left.is_some() || profile.right.is_some();
        let (init_l, init_r) = if has_real_paths {
            (empty_loaded_image(), empty_loaded_image())
        } else {
            build_architectural_ui_sample_images()
        };
        let initial_tol = profile.image_tolerance;

        let mut view = Self {
            tab_id,
            profile,
            rt,
            last_result: None,
            left_path_input,
            right_path_input,
            left_image: Arc::new(init_l),
            right_image: Arc::new(init_r),
            mode: ImageDiffMode::SideBySide,
            options: ImageCompareOptions {
                tolerance: initial_tol,
                ..Default::default()
            },
            split_ratio: 0.5,
            onion_opacity: 0.5,
            zoom: 1.0,
            pan_x: 0.0,
            pan_y: 0.0,
            show_pixel_grid: true,
            show_diff_bbox: true,
            left_render: None,
            right_render: None,
            heatmap_render: None,
            load_generation: 0,
            heatmap_generation: 0,
            is_loading: false,
            is_computing_heatmap: false,
            status_error: None,
            _subscriptions: vec![sub_left, sub_right],
        };

        if has_real_paths {
            view.load_from_inputs(window, cx);
        } else {
            view.left_render = rgba_to_render_image_direct(
                view.left_image.width,
                view.left_image.height,
                &view.left_image.rgba,
            );
            view.right_render = rgba_to_render_image_direct(
                view.right_image.width,
                view.right_image.height,
                &view.right_image.rgba,
            );
            view.rebuild_heatmap_async(cx);
        }

        // Defer initial status & AI context emission until after shell subscribes to `ViewEvent`.
        cx.spawn(async move |this, cx| {
            let _ = this.update(cx, |view, cx| {
                view.emit_status(cx);
            });
        })
        .detach();

        view
    }

    pub fn sync_runtime(&mut self, rt: ViewRuntimeContext, cx: &mut Context<Self>) {
        let locale_changed = self.rt.locale != rt.locale;
        self.rt = rt;
        if locale_changed {
            self.emit_status(cx);
        }
        cx.notify();
    }

    /// Update either the Left (`is_right = false`) or Right (`is_right = true`) image path in
    /// place and reload/re-compare when both real sides are ready.
    pub fn set_side_path(
        &mut self,
        is_right: bool,
        path: PathBuf,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let display = path.to_string_lossy().into_owned();
        let opposite_raw = if is_right {
            self.profile.right = Some(VfsUri::from_local_path(&path));
            self.right_path_input
                .update(cx, |s, cx| s.set_value(display, window, cx));
            self.left_path_input.read(cx).value().to_string()
        } else {
            self.profile.left = Some(VfsUri::from_local_path(&path));
            self.left_path_input
                .update(cx, |s, cx| s.set_value(display, window, cx));
            self.right_path_input.read(cx).value().to_string()
        };
        let (clear_opposite, ready) = crate::state::plan_side_path_update(&opposite_raw);
        if clear_opposite {
            if is_right {
                self.left_path_input
                    .update(cx, |s, cx| s.set_value("", window, cx));
                self.profile.left = None;
            } else {
                self.right_path_input
                    .update(cx, |s, cx| s.set_value("", window, cx));
                self.profile.right = None;
            }
        }
        if ready {
            self.load_from_inputs(window, cx);
        } else {
            cx.notify();
        }
    }

    /// Replace both Left and Right image paths in place and reload once.
    pub fn set_both_paths(
        &mut self,
        left: PathBuf,
        right: PathBuf,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let l_display = left.to_string_lossy().into_owned();
        let r_display = right.to_string_lossy().into_owned();
        self.profile.left = Some(VfsUri::from_local_path(&left));
        self.profile.right = Some(VfsUri::from_local_path(&right));
        self.left_path_input
            .update(cx, |s, cx| s.set_value(l_display, window, cx));
        self.right_path_input
            .update(cx, |s, cx| s.set_value(r_display, window, cx));
        self.load_from_inputs(window, cx);
    }

    fn load_sample(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.load_generation = self.load_generation.wrapping_add(1);
        self.is_loading = false;
        let (l, r) = build_architectural_ui_sample_images();
        self.left_render = rgba_to_render_image_direct(l.width, l.height, &l.rgba);
        self.right_render = rgba_to_render_image_direct(r.width, r.height, &r.rgba);
        self.left_image = Arc::new(l);
        self.right_image = Arc::new(r);
        self.status_error = None;
        self.pan_x = 0.0;
        self.pan_y = 0.0;
        self.zoom = 1.0;
        self.left_path_input
            .update(cx, |s, cx| s.set_value("dashboard_v1.png (sample)", window, cx));
        self.right_path_input
            .update(cx, |s, cx| s.set_value("dashboard_v2.png (sample)", window, cx));
        self.rebuild_heatmap_async(cx);
        cx.notify();
    }

    fn swap_images(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let l = self.left_path_input.read(cx).value().to_string();
        let r = self.right_path_input.read(cx).value().to_string();
        self.left_path_input
            .update(cx, |s, cx| s.set_value(r, window, cx));
        self.right_path_input
            .update(cx, |s, cx| s.set_value(l, window, cx));
        std::mem::swap(&mut self.left_image, &mut self.right_image);
        std::mem::swap(&mut self.left_render, &mut self.right_render);
        self.rebuild_heatmap_async(cx);
        cx.notify();
    }

    fn load_from_inputs(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let left_str = self.left_path_input.read(cx).value().trim().to_string();
        let right_str = self.right_path_input.read(cx).value().trim().to_string();
        if left_str.is_empty() && right_str.is_empty() {
            return;
        }
        if left_str.ends_with("(sample)") || right_str.ends_with("(sample)") {
            self.load_sample(window, cx);
            return;
        }

        self.load_generation = self.load_generation.wrapping_add(1);
        self.heatmap_generation = self.heatmap_generation.wrapping_add(1);
        let load_gen = self.load_generation;
        let hm_gen = self.heatmap_generation;
        self.is_loading = true;
        self.is_computing_heatmap = true;
        self.status_error = None;
        cx.notify();

        let router = self.rt.vfs_router.clone();
        let options = self.options.clone();
        let bg = cx.background_executor().spawn(async move {
            let l_img = load_image_uri(&router, &left_str)?;
            let r_img = load_image_uri(&router, &right_str)?;
            let left_render = rgba_to_render_image_direct(l_img.width, l_img.height, &l_img.rgba);
            let right_render = rgba_to_render_image_direct(r_img.width, r_img.height, &r_img.rgba);
            let mut res = compare_images(&l_img, &r_img, &options);
            let heatmap_rgba = std::mem::take(&mut res.heatmap.rgba);
            let heatmap_render =
                rgba_vec_to_render_image_direct(res.heatmap.width, res.heatmap.height, heatmap_rgba);
            Ok::<_, String>((
                Arc::new(l_img),
                Arc::new(r_img),
                left_render,
                right_render,
                heatmap_render,
                res,
            ))
        });

        cx.spawn(async move |this, cx| {
            let result = bg.await;
            let _ = this.update(cx, |view, cx| {
                if view.load_generation != load_gen {
                    return;
                }
                view.is_loading = false;
                if view.heatmap_generation == hm_gen {
                    view.is_computing_heatmap = false;
                }
                match result {
                    Ok((l_img, r_img, left_render, right_render, heatmap_render, res)) => {
                        view.left_image = l_img;
                        view.right_image = r_img;
                        view.left_render = left_render;
                        view.right_render = right_render;
                        view.heatmap_render = heatmap_render;
                        view.last_result = Some(res);
                        view.status_error = None;
                        view.pan_x = 0.0;
                        view.pan_y = 0.0;
                        view.emit_status(cx);
                        cx.emit(ViewEvent::LogOperation(format!(
                            "Loaded image compare: {}x{} vs {}x{}",
                            view.left_image.width,
                            view.left_image.height,
                            view.right_image.width,
                            view.right_image.height
                        )));
                    }
                    Err(e) => {
                        view.status_error = Some(e.clone());
                        cx.emit(ViewEvent::Toast {
                            is_error: true,
                            message: e,
                        });
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn rebuild_heatmap_async(&mut self, cx: &mut Context<Self>) {
        if self.left_image.width == 0 && self.right_image.width == 0 {
            return;
        }
        self.heatmap_generation = self.heatmap_generation.wrapping_add(1);
        let hm_gen = self.heatmap_generation;
        self.is_computing_heatmap = true;

        let left = Arc::clone(&self.left_image);
        let right = Arc::clone(&self.right_image);
        let options = self.options.clone();

        let bg = cx.background_executor().spawn(async move {
            let mut res = compare_images(&left, &right, &options);
            let heatmap_rgba = std::mem::take(&mut res.heatmap.rgba);
            let heatmap_render =
                rgba_vec_to_render_image_direct(res.heatmap.width, res.heatmap.height, heatmap_rgba);
            (heatmap_render, res)
        });

        cx.spawn(async move |this, cx| {
            let (heatmap_render, res) = bg.await;
            let _ = this.update(cx, |view, cx| {
                if view.heatmap_generation != hm_gen {
                    return;
                }
                view.is_computing_heatmap = false;
                view.heatmap_render = heatmap_render;
                view.last_result = Some(res);
                view.emit_status(cx);
                cx.notify();
            });
        })
        .detach();
    }

    fn set_tolerance(&mut self, tol: u8, cx: &mut Context<Self>) {
        if self.options.tolerance == tol {
            return;
        }
        self.options.tolerance = tol;
        self.rebuild_heatmap_async(cx);
        cx.notify();
    }

    fn set_split_ratio(&mut self, ratio: f32, cx: &mut Context<Self>) {
        self.split_ratio = ratio.clamp(0.0, 1.0);
        cx.notify();
    }

    fn set_onion_opacity(&mut self, opacity: f32, cx: &mut Context<Self>) {
        self.onion_opacity = opacity.clamp(0.0, 1.0);
        cx.notify();
    }

    fn emit_status(&self, cx: &mut Context<Self>) {
        let Some(res) = &self.last_result else {
            return;
        };
        let m = &res.metrics;
        let psnr_txt = if m.psnr_db.is_infinite() {
            "∞ dB".to_string()
        } else {
            format!("{:.2} dB", m.psnr_db)
        };
        let summary = format!(
            "Image · {}×{} · SSIM {:.4} · PSNR {} · Diff {:.2}% ({} px) · Tol {}",
            m.canvas_width,
            m.canvas_height,
            m.ssim,
            psnr_txt,
            m.diff_percentage,
            m.diff_pixels,
            self.options.tolerance
        );
        cx.emit(ViewEvent::UpdateStatus {
            tab_id: self.tab_id,
            badge: (m.diff_pixels > 0).then(|| format!("{:.1}%", m.diff_percentage)),
            summary: summary.clone(),
            encoding_eol: Some(format!(
                "{} / {}",
                self.left_image.format.as_deref().unwrap_or("IMG"),
                self.right_image.format.as_deref().unwrap_or("IMG")
            )),
            dirty: false,
        });

        let mut meta_lines = vec![summary];
        for row in res
            .metadata_diffs
            .iter()
            .filter(|r| r.status != DiffKind::Unchanged)
            .take(20)
        {
            meta_lines.push(format!(
                "{}: {} -> {}",
                row.key,
                row.left_value.as_deref().unwrap_or("-"),
                row.right_value.as_deref().unwrap_or("-")
            ));
        }
        cx.emit(ViewEvent::UpdateAiContext {
            label: "Image Compare Metrics & Metadata".into(),
            diff_text: meta_lines.join("\n"),
        });
    }

    fn browse_image_file(&mut self, is_left: bool, window: &Window, cx: &mut Context<Self>) {
        let i18n = self.rt.i18n();
        let title = if is_left {
            i18n.pick("选择左侧图片文件", "Select Left Image File")
        } else {
            i18n.pick("选择右侧图片文件", "Select Right Image File")
        };
        pick_file_async(
            title,
            IMAGE_PICK_FILTERS,
            window,
            cx,
            move |this, path, window, cx| {
                let display = path.to_string_lossy().into_owned();
                if is_left {
                    this.profile.left = Some(VfsUri::from_local_path(&path));
                    this.left_path_input
                        .update(cx, |s, cx| s.set_value(display, window, cx));
                } else {
                    this.profile.right = Some(VfsUri::from_local_path(&path));
                    this.right_path_input
                        .update(cx, |s, cx| s.set_value(display, window, cx));
                }
                let l_val = this.left_path_input.read(cx).value().trim().to_string();
                let r_val = this.right_path_input.read(cx).value().trim().to_string();
                if !l_val.is_empty()
                    && !r_val.is_empty()
                    && !l_val.ends_with("(sample)")
                    && !r_val.ends_with("(sample)")
                {
                    this.load_from_inputs(window, cx);
                } else {
                    cx.notify();
                }
            },
        );
    }

    fn render_path_bar(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let c = self.rt.colors;
        let i18n = self.rt.i18n();

        h_flex()
            .h(px(40.))
            .w_full()
            .px(px(8.))
            .gap(px(6.))
            .items_center()
            .bg(c.surface_panel)
            .child(status_dot(c.del_gutter))
            .child(div().flex_1().child(Input::new(&self.left_path_input).small()))
            .child(
                Button::new("img-browse-left")
                    .ghost()
                    .lc_icon()
                    .icon(IconName::FolderOpen)
                    .tooltip(i18n.t("file.browse"))
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.browse_image_file(true, window, cx);
                    })),
            )
            .child(
                Button::new("img-swap")
                    .ghost()
                    .lc_icon()
                    .icon(IconName::ArrowLeftRight)
                    .tooltip(i18n.pick("交换左右图片", "Swap left and right images"))
                    .on_click(cx.listener(|this, _, window, cx| this.swap_images(window, cx))),
            )
            .child(status_dot(c.add_gutter))
            .child(div().flex_1().child(Input::new(&self.right_path_input).small()))
            .child(
                Button::new("img-browse-right")
                    .ghost()
                    .lc_icon()
                    .icon(IconName::FolderOpen)
                    .tooltip(i18n.t("file.browse"))
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.browse_image_file(false, window, cx);
                    })),
            )
            .child(
                Button::new("img-load")
                    .primary()
                    .lc_action()
                    .icon(IconName::RefreshCw)
                    .label(i18n.pick("加载", "Load"))
                    .on_click(cx.listener(|this, _, window, cx| this.load_from_inputs(window, cx))),
            )
            .child(
                Button::new("img-sample")
                    .ghost()
                    .lc_toolbar()
                    .label(i18n.pick("示例", "Sample"))
                    .on_click(cx.listener(|this, _, window, cx| this.load_sample(window, cx))),
            )
    }

    fn render_toolbar(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let c = self.rt.colors;
        let i18n = self.rt.i18n();

        let modes: [(ImageDiffMode, &'static str, IconName, &'static str); 4] = [
            (
                ImageDiffMode::SideBySide,
                "mode-sbs",
                IconName::Columns2,
                i18n.pick("并排对比", "Side-by-Side"),
            ),
            (
                ImageDiffMode::SplitCurtain,
                "mode-curtain",
                IconName::Split,
                i18n.pick("卷帘滑块", "Split Curtain"),
            ),
            (
                ImageDiffMode::OnionSkin,
                "mode-onion",
                IconName::Layers,
                i18n.pick("透明叠加", "Onion-Skin"),
            ),
            (
                ImageDiffMode::PixelHeatmap,
                "mode-heatmap",
                IconName::Flame,
                i18n.pick("差异热力图", "Diff Heatmap"),
            ),
        ];

        v_flex()
            .w_full()
            .bg(c.surface_toolbar)
            // Row 1: 4 comparison modes + Zoom + Pan + Pixel Grid
            .child(
                h_flex()
                    .min_h(px(42.))
                    .w_full()
                    .px(px(8.))
                    .py(px(6.))
                    .gap(px(6.))
                    .items_center()
                    .flex_wrap()
                    .child(
                        h_flex()
                            .p(px(2.))
                            .gap(px(2.))
                            .rounded(px(6.))
                            .bg(c.surface_panel)
                            .border_1()
                            .border_color(c.border_default)
                            .children(modes.into_iter().map(|(m, id, ic, lbl)| {
                                let active = self.mode == m;
                                h_flex()
                                    .id(id)
                                    .h(px(BTN_CHIP_H))
                                    .px(px(10.))
                                    .gap(px(5.))
                                    .items_center()
                                    .rounded(px(5.))
                                    .cursor_pointer()
                                    .bg(if active {
                                        c.surface_elevated
                                    } else {
                                        c.surface_panel
                                    })
                                    .border_1()
                                    .border_color(if active {
                                        c.border_strong
                                    } else {
                                        c.surface_panel
                                    })
                                    .child(icon_14(ic, if active { c.accent } else { c.text_muted }))
                                    .child(
                                        div()
                                            .text_xs()
                                            .whitespace_nowrap()
                                            .font_weight(if active {
                                                FontWeight::MEDIUM
                                            } else {
                                                FontWeight::NORMAL
                                            })
                                            .text_color(if active {
                                                c.text_primary
                                            } else {
                                                c.text_secondary
                                            })
                                            .child(lbl),
                                    )
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        this.mode = m;
                                        cx.notify();
                                    }))
                            })),
                    )
                    .child(div().w(px(1.)).h(px(18.)).bg(c.border_default))
                    // Zoom presets
                    .child(
                        Button::new("img-zoom-out")
                            .lc_icon()
                            .ghost()
                            .icon(IconName::ZoomOut)
                            .tooltip(i18n.pick("缩小", "Zoom Out"))
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.zoom = (this.zoom * 0.5).clamp(0.25, 4.0);
                                cx.notify();
                            })),
                    )
                    .children(ZOOM_PRESETS.into_iter().enumerate().map(|(ix, z)| {
                        let active = (self.zoom - z).abs() < 0.01;
                        Button::new(("zoom-preset", ix))
                            .lc_chip()
                            .when(active, |b| b.secondary())
                            .when(!active, |b| b.ghost())
                            .label(format!("{}%", (z * 100.0).round() as u32))
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.zoom = z;
                                cx.notify();
                            }))
                    }))
                    .child(
                        Button::new("img-zoom-in")
                            .lc_icon()
                            .ghost()
                            .icon(IconName::ZoomIn)
                            .tooltip(i18n.pick("放大", "Zoom In"))
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.zoom = (this.zoom * 2.0).clamp(0.25, 4.0);
                                cx.notify();
                            })),
                    )
                    .child(div().w(px(1.)).h(px(18.)).bg(c.border_default))
                    // Pan & Grid
                    .child(
                        Button::new("img-pan-left")
                            .lc_icon_sm()
                            .ghost()
                            .icon(IconName::ArrowLeft)
                            .tooltip(i18n.pick("向左平移", "Pan Left"))
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.pan_x += 32.0;
                                cx.notify();
                            })),
                    )
                    .child(
                        Button::new("img-pan-up")
                            .lc_icon_sm()
                            .ghost()
                            .icon(IconName::ArrowUp)
                            .tooltip(i18n.pick("向上平移", "Pan Up"))
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.pan_y += 32.0;
                                cx.notify();
                            })),
                    )
                    .child(
                        Button::new("img-pan-down")
                            .lc_icon_sm()
                            .ghost()
                            .icon(IconName::ArrowDown)
                            .tooltip(i18n.pick("向下平移", "Pan Down"))
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.pan_y -= 32.0;
                                cx.notify();
                            })),
                    )
                    .child(
                        Button::new("img-pan-right")
                            .lc_icon_sm()
                            .ghost()
                            .icon(IconName::ArrowRight)
                            .tooltip(i18n.pick("向右平移", "Pan Right"))
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.pan_x -= 32.0;
                                cx.notify();
                            })),
                    )
                    .child(
                        Button::new("img-pan-reset")
                            .lc_icon_sm()
                            .ghost()
                            .icon(IconName::RotateCcw)
                            .tooltip(i18n.pick("重置平移与缩放", "Reset pan & zoom"))
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.pan_x = 0.0;
                                this.pan_y = 0.0;
                                this.zoom = 1.0;
                                cx.notify();
                            })),
                    )
                    .child(
                        Button::new("img-grid-toggle")
                            .lc_chip()
                            .when(self.show_pixel_grid, |b| b.secondary())
                            .when(!self.show_pixel_grid, |b| b.ghost())
                            .icon(IconName::Grid2x2)
                            .label(i18n.pick("像素网格", "Grid"))
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.show_pixel_grid = !this.show_pixel_grid;
                                cx.notify();
                            })),
                    ),
            )
            .child(hairline_h(&c))
            // Row 2: Active Mode Parameter Controls (Split Ratio / Onion Opacity / Heatmap Tolerance)
            .child(self.render_parameter_bar(cx))
    }

    fn render_parameter_bar(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let c = self.rt.colors;
        let i18n = self.rt.i18n();
        let tol = self.options.tolerance;
        let is_euclid = self.options.tolerance_metric == ToleranceMetric::Euclidean;

        let mut bar = h_flex()
            .min_h(px(38.))
            .w_full()
            .px(px(10.))
            .py(px(5.))
            .gap(px(6.))
            .items_center()
            .flex_wrap()
            .bg(c.surface_panel);

        // Always show tolerance controls (live metrics depend on tolerance across all modes)
        bar = bar
            .child(
                div()
                    .text_xs()
                    .text_color(c.text_secondary)
                    .child(format!("{}:", i18n.pick("像素容差 (0-255)", "Tolerance (0-255)"))),
            )
            .child(
                Button::new("tol-dec10")
                    .lc_chip()
                    .ghost()
                    .label("-10")
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.set_tolerance(this.options.tolerance.saturating_sub(10), cx);
                    })),
            )
            .child(
                Button::new("tol-dec1")
                    .lc_chip()
                    .ghost()
                    .label("-1")
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.set_tolerance(this.options.tolerance.saturating_sub(1), cx);
                    })),
            )
            .child(
                div()
                    .w(px(34.))
                    .text_center()
                    .text_xs()
                    .font_family("Cascadia Code")
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(c.accent)
                    .child(tol.to_string()),
            )
            .child(
                Button::new("tol-inc1")
                    .lc_chip()
                    .ghost()
                    .label("+1")
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.set_tolerance(this.options.tolerance.saturating_add(1), cx);
                    })),
            )
            .child(
                Button::new("tol-inc10")
                    .lc_chip()
                    .ghost()
                    .label("+10")
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.set_tolerance(this.options.tolerance.saturating_add(10), cx);
                    })),
            )
            .children([0u8, 4, 16, 32, 64].into_iter().map(|preset| {
                Button::new(("tol-p", preset as usize))
                    .lc_chip()
                    .when(tol == preset, |b| b.secondary())
                    .when(tol != preset, |b| b.ghost())
                    .label(preset.to_string())
                    .on_click(cx.listener(move |this, _, _, cx| this.set_tolerance(preset, cx)))
            }))
            .child(
                Button::new("tol-metric")
                    .lc_chip()
                    .ghost()
                    .label(if is_euclid {
                        i18n.pick("欧氏距离", "Euclidean")
                    } else {
                        i18n.pick("逐通道", "Per-Channel")
                    })
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.options.tolerance_metric = match this.options.tolerance_metric {
                            ToleranceMetric::PerChannel => ToleranceMetric::Euclidean,
                            ToleranceMetric::Euclidean => ToleranceMetric::PerChannel,
                        };
                        this.rebuild_heatmap_async(cx);
                        cx.notify();
                    })),
            );

        match self.mode {
            ImageDiffMode::SplitCurtain => {
                bar = bar
                    .child(div().w(px(1.)).h(px(16.)).bg(c.border_default))
                    .child(
                        div()
                            .text_xs()
                            .text_color(c.text_secondary)
                            .child(format!(
                                "{}: {}%",
                                i18n.pick("卷帘位置", "Curtain"),
                                (self.split_ratio * 100.0).round() as u32
                            )),
                    )
                    .child(
                        Button::new("curtain-dec")
                            .lc_chip()
                            .ghost()
                            .label("-10%")
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.set_split_ratio(this.split_ratio - 0.10, cx);
                            })),
                    )
                    .child(
                        Button::new("curtain-dec2")
                            .lc_chip()
                            .ghost()
                            .label("-2%")
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.set_split_ratio(this.split_ratio - 0.02, cx);
                            })),
                    )
                    .children([0.0f32, 0.25, 0.5, 0.75, 1.0].into_iter().enumerate().map(
                        |(ix, r)| {
                            let active = (self.split_ratio - r).abs() < 0.02;
                            Button::new(("curtain-p", ix))
                                .lc_chip()
                                .when(active, |b| b.secondary())
                                .when(!active, |b| b.ghost())
                                .label(format!("{}%", (r * 100.0).round() as u32))
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    this.set_split_ratio(r, cx);
                                }))
                        },
                    ))
                    .child(
                        Button::new("curtain-inc2")
                            .lc_chip()
                            .ghost()
                            .label("+2%")
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.set_split_ratio(this.split_ratio + 0.02, cx);
                            })),
                    )
                    .child(
                        Button::new("curtain-inc")
                            .lc_chip()
                            .ghost()
                            .label("+10%")
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.set_split_ratio(this.split_ratio + 0.10, cx);
                            })),
                    );
            }
            ImageDiffMode::OnionSkin => {
                bar = bar
                    .child(div().w(px(1.)).h(px(16.)).bg(c.border_default))
                    .child(
                        div()
                            .text_xs()
                            .text_color(c.text_secondary)
                            .child(format!(
                                "{}: {}%",
                                i18n.pick("右侧不透明度", "Right Opacity"),
                                (self.onion_opacity * 100.0).round() as u32
                            )),
                    )
                    .child(
                        Button::new("onion-dec")
                            .lc_chip()
                            .ghost()
                            .label("-10%")
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.set_onion_opacity(this.onion_opacity - 0.10, cx);
                            })),
                    )
                    .children([0.0f32, 0.25, 0.5, 0.75, 1.0].into_iter().enumerate().map(
                        |(ix, op)| {
                            let active = (self.onion_opacity - op).abs() < 0.02;
                            Button::new(("onion-p", ix))
                                .lc_chip()
                                .when(active, |b| b.secondary())
                                .when(!active, |b| b.ghost())
                                .label(format!("{}%", (op * 100.0).round() as u32))
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    this.set_onion_opacity(op, cx);
                                }))
                        },
                    ))
                    .child(
                        Button::new("onion-inc")
                            .lc_chip()
                            .ghost()
                            .label("+10%")
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.set_onion_opacity(this.onion_opacity + 0.10, cx);
                            })),
                    );
            }
            ImageDiffMode::PixelHeatmap => {
                bar = bar
                    .child(div().w(px(1.)).h(px(16.)).bg(c.border_default))
                    .child(
                        Button::new("heatmap-bbox")
                            .lc_chip()
                            .when(self.show_diff_bbox, |b| b.secondary())
                            .when(!self.show_diff_bbox, |b| b.ghost())
                            .label(i18n.pick("显示差异框 (BBox)", "Diff BBox"))
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.show_diff_bbox = !this.show_diff_bbox;
                                cx.notify();
                            })),
                    );
            }
            ImageDiffMode::SideBySide => {}
        }

        bar
    }

    fn render_metrics_strip(&self) -> impl IntoElement {
        let c = self.rt.colors;
        let i18n = self.rt.i18n();

        if self.is_loading {
            return h_flex()
                .h(px(32.))
                .w_full()
                .px(px(12.))
                .gap(px(8.))
                .items_center()
                .bg(c.surface_panel)
                .child(icon_14(IconName::RefreshCw, c.accent))
                .child(
                    div()
                        .text_xs()
                        .text_color(c.text_secondary)
                        .child(i18n.pick("正在后台解码与比对图像...", "Decoding and comparing images in background...")),
                )
                .into_any_element();
        }

        let Some(res) = &self.last_result else {
            return h_flex().h(px(32.)).w_full().bg(c.surface_panel).into_any_element();
        };
        let m = &res.metrics;

        let ssim_color = if m.ssim >= 0.995 {
            c.success
        } else if m.ssim >= 0.90 {
            c.warning
        } else {
            c.danger
        };
        let psnr_val = if m.psnr_db.is_infinite() {
            "∞ dB".into()
        } else {
            format!("{:.2} dB", m.psnr_db)
        };
        let bbox_val = match m.diff_bbox {
            Some(b) => format!("({},{}) {}×{}", b.x, b.y, b.width, b.height),
            None => i18n.pick("无差异", "None").into(),
        };

        h_flex()
            .h(px(32.))
            .w_full()
            .px(px(12.))
            .gap(px(16.))
            .items_center()
            .bg(c.surface_panel)
            .child(metric_chip("SSIM", format!("{:.4}", m.ssim), ssim_color, &c))
            .child(metric_chip("PSNR", psnr_val, c.text_primary, &c))
            .child(metric_chip(
                i18n.pick("差异像素", "Diff Pixels"),
                format!("{} ({:.2}%)", m.diff_pixels, m.diff_percentage),
                if m.diff_pixels == 0 { c.success } else { c.mod_fg },
                &c,
            ))
            .child(metric_chip("Max Δ", m.max_channel_delta.to_string(), c.text_primary, &c))
            .child(metric_chip("BBox", bbox_val, c.text_secondary, &c))
            .child(div().flex_1())
            .when(self.is_computing_heatmap, |row| {
                row.child(
                    div()
                        .text_xs()
                        .text_color(c.accent)
                        .child(i18n.pick("更新热力图...", "Updating heatmap...")),
                )
            })
            .when(!m.same_dimensions, |row| {
                row.child(
                    div()
                        .h(px(22.))
                        .px(px(7.))
                        .flex()
                        .items_center()
                        .rounded(px(4.))
                        .bg(c.conflict_bg)
                        .border_1()
                        .border_color(c.conflict_border)
                        .text_xs()
                        .text_color(c.conflict_fg)
                        .child(format!(
                            "{}: {}×{} ≠ {}×{}",
                            i18n.pick("尺寸不一致", "Size Mismatch"),
                            self.left_image.width,
                            self.left_image.height,
                            self.right_image.width,
                            self.right_image.height
                        )),
                )
            })
            .into_any_element()
    }

    fn render_viewport_shell(
        &self,
        img_w: u32,
        img_h: u32,
        content: AnyElement,
        overlay: Option<AnyElement>,
    ) -> AnyElement {
        let c = self.rt.colors;
        let display_w = (img_w as f32 * self.zoom).max(1.0);
        let display_h = (img_h as f32 * self.zoom).max(1.0);
        let show_grid = self.show_pixel_grid && self.zoom >= 2.0;
        let zoom = self.zoom;
        let grid_color: Hsla = if c.is_dark {
            rgba(0xFFFF_FF24).into()
        } else {
            rgba(0x0000_0024).into()
        };

        // Capture the outer viewport bounds during prepaint so the pixel-grid canvas
        // strictly clips grid lines to the visible viewport instead of painting thousands of
        // off-screen quads on zoomed 4K images.
        let viewport_bounds: Rc<Cell<Bounds<Pixels>>> = Rc::new(Cell::new(Bounds::default()));
        let capture_bounds = Rc::clone(&viewport_bounds);
        let read_bounds = Rc::clone(&viewport_bounds);

        div()
            .relative()
            .size_full()
            .overflow_hidden()
            .bg(c.surface_editor)
            .flex()
            .items_center()
            .justify_center()
            .when(show_grid, |d| {
                d.child(
                    div().absolute().inset_0().child(
                        canvas(
                            move |bounds, _, _| {
                                capture_bounds.set(bounds);
                            },
                            |_, _, _, _| {},
                        )
                        .size_full(),
                    ),
                )
            })
            .child(
                div()
                    .relative()
                    .ml(px(self.pan_x))
                    .mt(px(self.pan_y))
                    .w(px(display_w))
                    .h(px(display_h))
                    .flex_shrink_0()
                    .border_1()
                    .border_color(c.border_strong)
                    .bg(c.surface_panel)
                    .child(content)
                    .when(show_grid, |d| {
                        d.child(
                            div().absolute().inset_0().child(
                                canvas(
                                    |bounds, _, _| bounds,
                                    move |bounds, _, window, _| {
                                        let vp = read_bounds.get();
                                        let clip_vp = if f32::from(vp.size.width) > 1.0
                                            && f32::from(vp.size.height) > 1.0
                                        {
                                            vp
                                        } else {
                                            Bounds::new(Point::default(), window.viewport_size())
                                        };
                                        let vis = bounds.intersect(&clip_vp);
                                        let vis_left = vis.left().as_f32();
                                        let vis_right = vis.right().as_f32();
                                        let vis_top = vis.top().as_f32();
                                        let vis_bottom = vis.bottom().as_f32();
                                        if vis_right <= vis_left || vis_bottom <= vis_top {
                                            return;
                                        }

                                        let step = zoom.max(2.0);
                                        let origin_x = bounds.left().as_f32();
                                        let first_col =
                                            ((vis_left - origin_x) / step).floor().max(0.0);
                                        let mut x = origin_x + first_col * step;
                                        if x < vis_left {
                                            x += step;
                                        }
                                        let vis_h = px(vis_bottom - vis_top);
                                        let top_px = px(vis_top);
                                        while x <= vis_right {
                                            window.paint_quad(fill(
                                                Bounds::new(point(px(x), top_px), size(px(1.), vis_h)),
                                                grid_color,
                                            ));
                                            x += step;
                                        }

                                        let origin_y = bounds.top().as_f32();
                                        let first_row =
                                            ((vis_top - origin_y) / step).floor().max(0.0);
                                        let mut y = origin_y + first_row * step;
                                        if y < vis_top {
                                            y += step;
                                        }
                                        let vis_w = px(vis_right - vis_left);
                                        let left_px = px(vis_left);
                                        while y <= vis_bottom {
                                            window.paint_quad(fill(
                                                Bounds::new(point(left_px, px(y)), size(vis_w, px(1.))),
                                                grid_color,
                                            ));
                                            y += step;
                                        }
                                    },
                                )
                                .size_full(),
                            ),
                        )
                    })
                    .when_some(overlay, |d, ov| d.child(ov)),
            )
            .into_any_element()
    }

    fn render_single_viewport(
        &self,
        render_img: Option<Arc<RenderImage>>,
        img_w: u32,
        img_h: u32,
        overlay: Option<AnyElement>,
    ) -> AnyElement {
        let display_w = (img_w as f32 * self.zoom).max(1.0);
        let display_h = (img_h as f32 * self.zoom).max(1.0);
        let content = div()
            .size_full()
            .when_some(render_img, |d, rimg| {
                d.child(img(rimg).w(px(display_w)).h(px(display_h)))
            })
            .into_any_element();
        self.render_viewport_shell(img_w, img_h, content, overlay)
    }

    fn render_canvas_area(&self, cx: &mut Context<Self>) -> AnyElement {
        let c = self.rt.colors;
        let i18n = self.rt.i18n();
        let canvas_w = self.left_image.width.max(self.right_image.width);
        let canvas_h = self.left_image.height.max(self.right_image.height);

        match self.mode {
            ImageDiffMode::SideBySide => h_flex()
                .flex_1()
                .h_full()
                .overflow_hidden()
                .child(
                    v_flex()
                        .flex_1()
                        .h_full()
                        .overflow_hidden()
                        .child(
                            h_flex()
                                .h(px(24.))
                                .px(px(10.))
                                .gap(px(6.))
                                .items_center()
                                .bg(c.surface_panel)
                                .child(status_dot(c.del_gutter))
                                .child(
                                    div()
                                        .text_xs()
                                        .font_family("Cascadia Code")
                                        .text_color(c.text_secondary)
                                        .child(format!(
                                            "{} · {}×{} · {}",
                                            i18n.pick("左侧", "Left"),
                                            self.left_image.width,
                                            self.left_image.height,
                                            self.left_image.format.as_deref().unwrap_or("RAW")
                                        )),
                                ),
                        )
                        .child(hairline_h(&c))
                        .child(div().flex_1().w_full().overflow_hidden().child(
                            self.render_single_viewport(
                                self.left_render.clone(),
                                self.left_image.width,
                                self.left_image.height,
                                None,
                            ),
                        )),
                )
                .child(hairline_v(&c))
                .child(
                    v_flex()
                        .flex_1()
                        .h_full()
                        .overflow_hidden()
                        .child(
                            h_flex()
                                .h(px(24.))
                                .px(px(10.))
                                .gap(px(6.))
                                .items_center()
                                .bg(c.surface_panel)
                                .child(status_dot(c.add_gutter))
                                .child(
                                    div()
                                        .text_xs()
                                        .font_family("Cascadia Code")
                                        .text_color(c.text_secondary)
                                        .child(format!(
                                            "{} · {}×{} · {}",
                                            i18n.pick("右侧", "Right"),
                                            self.right_image.width,
                                            self.right_image.height,
                                            self.right_image.format.as_deref().unwrap_or("RAW")
                                        )),
                                ),
                        )
                        .child(hairline_h(&c))
                        .child(div().flex_1().w_full().overflow_hidden().child(
                            self.render_single_viewport(
                                self.right_render.clone(),
                                self.right_image.width,
                                self.right_image.height,
                                None,
                            ),
                        )),
                )
                .into_any_element(),

            ImageDiffMode::SplitCurtain => {
                let ratio = self.split_ratio;
                let accent = c.accent;
                let divider_overlay = div()
                    .absolute()
                    .inset_0()
                    .child(
                        canvas(
                            |bounds, _, _| bounds,
                            move |bounds, _, window, _| {
                                let x = bounds.left() + bounds.size.width * ratio;
                                // Crisp 2px vertical curtain divider
                                window.paint_quad(fill(
                                    Bounds::new(
                                        point(x - px(1.), bounds.top()),
                                        size(px(2.), bounds.size.height),
                                    ),
                                    accent,
                                ));
                                // Centered handle block
                                let mid_y = bounds.top() + bounds.size.height * 0.5 - px(14.);
                                window.paint_quad(fill(
                                    Bounds::new(point(x - px(6.), mid_y), size(px(12.), px(28.))),
                                    accent,
                                ));
                            },
                        )
                        .size_full(),
                    )
                    .into_any_element();

                // Clickable curtain scrubber bar right above the composited image
                v_flex()
                    .flex_1()
                    .h_full()
                    .overflow_hidden()
                    .child(
                        h_flex()
                            .h(px(24.))
                            .px(px(10.))
                            .gap(px(8.))
                            .items_center()
                            .bg(c.surface_panel)
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(c.text_secondary)
                                    .child(i18n.pick(
                                        "左侧 ← 卷帘分割线 → 右侧（点击下方刻度条快速定位）",
                                        "Left ← Curtain Divider → Right (click track to scrub)",
                                    )),
                            )
                            .child(
                                h_flex()
                                    .flex_1()
                                    .max_w(px(240.))
                                    .h(px(12.))
                                    .rounded(px(3.))
                                    .overflow_hidden()
                                    .border_1()
                                    .border_color(c.border_default)
                                    .children((0..=20usize).map(|step| {
                                        let r = step as f32 / 20.0;
                                        let filled = r <= self.split_ratio;
                                        div()
                                            .id(("curtain-track", step))
                                            .flex_1()
                                            .h_full()
                                            .cursor_pointer()
                                            .bg(if filled { c.accent } else { c.surface_editor })
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                this.set_split_ratio(r, cx);
                                            }))
                                    })),
                            ),
                    )
                    .child(hairline_h(&c))
                    .child(div().flex_1().w_full().overflow_hidden().child({
                        let display_w = (canvas_w as f32 * self.zoom).max(1.0);
                        let display_h = (canvas_h as f32 * self.zoom).max(1.0);
                        let left_w = (self.left_image.width as f32 * self.zoom).max(1.0);
                        let left_h = (self.left_image.height as f32 * self.zoom).max(1.0);
                        let right_w = (self.right_image.width as f32 * self.zoom).max(1.0);
                        let right_h = (self.right_image.height as f32 * self.zoom).max(1.0);
                        let clip_w = (display_w * self.split_ratio).clamp(0.0, display_w);

                        // GPU-composited Split Curtain: Right image behind an overflow_hidden clip
                        // container showing Left image up to `display_w * split_ratio` (0 CPU copy).
                        let curtain_content = div()
                            .relative()
                            .size_full()
                            .when_some(self.right_render.clone(), |d, rimg| {
                                d.child(
                                    div()
                                        .absolute()
                                        .top_0()
                                        .left_0()
                                        .w(px(right_w))
                                        .h(px(right_h))
                                        .child(img(rimg).w(px(right_w)).h(px(right_h))),
                                )
                            })
                            .child(
                                div()
                                    .absolute()
                                    .top_0()
                                    .left_0()
                                    .w(px(clip_w))
                                    .h(px(display_h))
                                    .overflow_hidden()
                                    .when_some(self.left_render.clone(), |d, limg| {
                                        d.child(
                                            div()
                                                .absolute()
                                                .top_0()
                                                .left_0()
                                                .w(px(left_w))
                                                .h(px(left_h))
                                                .child(img(limg).w(px(left_w)).h(px(left_h))),
                                        )
                                    }),
                            )
                            .into_any_element();

                        self.render_viewport_shell(
                            canvas_w,
                            canvas_h,
                            curtain_content,
                            Some(divider_overlay),
                        )
                    }))
                    .into_any_element()
            }

            ImageDiffMode::OnionSkin => v_flex()
                .flex_1()
                .h_full()
                .overflow_hidden()
                .child(
                    h_flex()
                        .h(px(26.))
                        .px(px(10.))
                        .gap(px(8.))
                        .items_center()
                        .bg(c.surface_panel)
                        .child(
                            h_flex()
                                .gap(px(6.))
                                .items_center()
                                .child(status_dot(c.del_gutter))
                                .child(
                                    div()
                                        .text_xs()
                                        .font_family("Cascadia Code")
                                        .text_color(c.text_secondary)
                                        .child(format!(
                                            "{} {}%",
                                            i18n.pick("左侧", "Left"),
                                            ((1.0 - self.onion_opacity) * 100.0).round() as u32
                                        )),
                                )
                                .child(div().text_xs().text_color(c.text_muted).child("+"))
                                .child(status_dot(c.add_gutter))
                                .child(
                                    div()
                                        .text_xs()
                                        .font_family("Cascadia Code")
                                        .text_color(c.text_secondary)
                                        .child(format!(
                                            "{} {}%",
                                            i18n.pick("右侧", "Right"),
                                            (self.onion_opacity * 100.0).round() as u32
                                        )),
                                ),
                        )
                        .child(
                            h_flex()
                                .flex_1()
                                .max_w(px(240.))
                                .h(px(12.))
                                .rounded(px(3.))
                                .overflow_hidden()
                                .border_1()
                                .border_color(c.border_default)
                                .children((0..=20usize).map(|step| {
                                    let op = step as f32 / 20.0;
                                    let filled = op <= self.onion_opacity;
                                    div()
                                        .id(("onion-track", step))
                                        .flex_1()
                                        .h_full()
                                        .cursor_pointer()
                                        .bg(if filled { c.accent } else { c.surface_editor })
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            this.set_onion_opacity(op, cx);
                                        }))
                                })),
                        ),
                )
                .child(hairline_h(&c))
                .child(div().flex_1().w_full().overflow_hidden().child({
                    let left_w = (self.left_image.width as f32 * self.zoom).max(1.0);
                    let left_h = (self.left_image.height as f32 * self.zoom).max(1.0);
                    let right_w = (self.right_image.width as f32 * self.zoom).max(1.0);
                    let right_h = (self.right_image.height as f32 * self.zoom).max(1.0);

                    // GPU-composited Onion-Skin: stack `left_render` and `right_render` with
                    // `.opacity(self.onion_opacity)` (zero CPU pixel blending, 0 extra textures).
                    let onion_content = div()
                        .relative()
                        .size_full()
                        .when_some(self.left_render.clone(), |d, limg| {
                            d.child(
                                div()
                                    .absolute()
                                    .top_0()
                                    .left_0()
                                    .w(px(left_w))
                                    .h(px(left_h))
                                    .child(img(limg).w(px(left_w)).h(px(left_h))),
                            )
                        })
                        .when_some(self.right_render.clone(), |d, rimg| {
                            d.child(
                                div()
                                    .absolute()
                                    .top_0()
                                    .left_0()
                                    .w(px(right_w))
                                    .h(px(right_h))
                                    .opacity(self.onion_opacity)
                                    .child(img(rimg).w(px(right_w)).h(px(right_h))),
                            )
                        })
                        .into_any_element();

                    self.render_viewport_shell(canvas_w, canvas_h, onion_content, None)
                }))
                .into_any_element(),

            ImageDiffMode::PixelHeatmap => {
                let bbox_overlay = if self.show_diff_bbox
                    && let Some(bbox) = self.last_result.as_ref().and_then(|r| r.metrics.diff_bbox)
                {
                    let zoom = self.zoom;
                    let border_col = c.accent;
                    Some(
                        div()
                            .absolute()
                            .inset_0()
                            .child(
                                canvas(
                                    |bounds, _, _| bounds,
                                    move |bounds, _, window, _| {
                                        let bx = bounds.left() + px(bbox.x as f32 * zoom);
                                        let by = bounds.top() + px(bbox.y as f32 * zoom);
                                        let bw = px((bbox.width as f32 * zoom).max(2.0));
                                        let bh = px((bbox.height as f32 * zoom).max(2.0));
                                        // 4 crisp 1.5px border edges of the diff bounding box
                                        window.paint_quad(fill(
                                            Bounds::new(point(bx, by), size(bw, px(1.5))),
                                            border_col,
                                        ));
                                        window.paint_quad(fill(
                                            Bounds::new(point(bx, by + bh - px(1.5)), size(bw, px(1.5))),
                                            border_col,
                                        ));
                                        window.paint_quad(fill(
                                            Bounds::new(point(bx, by), size(px(1.5), bh)),
                                            border_col,
                                        ));
                                        window.paint_quad(fill(
                                            Bounds::new(point(bx + bw - px(1.5), by), size(px(1.5), bh)),
                                            border_col,
                                        ));
                                    },
                                )
                                .size_full(),
                            )
                            .into_any_element(),
                    )
                } else {
                    None
                };

                v_flex()
                    .flex_1()
                    .h_full()
                    .overflow_hidden()
                    .child(
                        h_flex()
                            .h(px(24.))
                            .px(px(10.))
                            .gap(px(12.))
                            .items_center()
                            .bg(c.surface_panel)
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(c.text_secondary)
                                    .child(i18n.pick(
                                        "像素差异热力图（灰阶=一致 · 琥珀=轻微差异 · 深红=强差异）",
                                        "Pixel Diff Heatmap (Gray=Match · Amber=Minor · Crimson=Major)",
                                    )),
                            ),
                    )
                    .child(hairline_h(&c))
                    .child(div().flex_1().w_full().overflow_hidden().child(
                        self.render_single_viewport(
                            self.heatmap_render.clone(),
                            canvas_w,
                            canvas_h,
                            bbox_overlay,
                        ),
                    ))
                    .into_any_element()
            }
        }
    }

    fn render_metadata_sidebar(&self) -> impl IntoElement {
        let c = self.rt.colors;
        let i18n = self.rt.i18n();
        let rows = self
            .last_result
            .as_ref()
            .map(|r| r.metadata_diffs.clone())
            .unwrap_or_default();
        let has_exif = rows.iter().any(|r| r.category == MetadataCategory::Exif);

        v_flex()
            .w(px(268.))
            .h_full()
            .flex_shrink_0()
            .bg(c.surface_sidebar)
            .child(
                h_flex()
                    .h(px(28.))
                    .w_full()
                    .px(px(10.))
                    .gap(px(6.))
                    .items_center()
                    .bg(c.surface_panel)
                    .child(icon_14(IconName::Info, c.accent))
                    .child(
                        div()
                            .text_xs()
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(c.text_primary)
                            .child(i18n.pick("元数据与 EXIF 对比", "Metadata & EXIF Diff")),
                    ),
            )
            .child(hairline_h(&c))
            .child(
                h_flex()
                    .h(px(26.))
                    .w_full()
                    .px(px(8.))
                    .gap(px(4.))
                    .items_center()
                    .bg(c.surface_toolbar)
                    .child(
                        div()
                            .w(px(80.))
                            .text_xs()
                            .text_color(c.text_muted)
                            .child(i18n.pick("标签", "Tag")),
                    )
                    .child(
                        h_flex()
                            .flex_1()
                            .min_w_0()
                            .gap(px(4.))
                            .items_center()
                            .child(status_dot(c.del_gutter))
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(c.del_fg)
                                    .child(i18n.pick("左侧", "Left")),
                            ),
                    )
                    .child(
                        h_flex()
                            .flex_1()
                            .min_w_0()
                            .gap(px(4.))
                            .items_center()
                            .child(status_dot(c.add_gutter))
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(c.add_fg)
                                    .child(i18n.pick("右侧", "Right")),
                            ),
                    ),
            )
            .child(hairline_h(&c))
            .child(
                v_flex()
                    .id("img-meta-scroll")
                    .flex_1()
                    .overflow_y_scroll()
                    .children(rows.into_iter().map(|row| {
                        let (row_bg, diff_status) = match row.status {
                            DiffKind::Unchanged => (c.surface_sidebar, None),
                            DiffKind::Modified => (c.mod_bg, Some(SideDiffStatus::Modified)),
                            DiffKind::Added => (c.add_bg, Some(SideDiffStatus::RightOnly)),
                            DiffKind::Removed => (c.del_bg, Some(SideDiffStatus::LeftOnly)),
                            _ => (c.surface_sidebar, None),
                        };
                        let is_exif = row.category == MetadataCategory::Exif;
                        v_flex()
                            .w_full()
                            .px(px(8.))
                            .py(px(4.))
                            .gap(px(3.))
                            .bg(row_bg)
                            .border_b_1()
                            .border_color(c.border_subtle)
                            .child(
                                h_flex()
                                    .w_full()
                                    .gap(px(4.))
                                    .items_center()
                                    .child(
                                        div()
                                            .w(px(80.))
                                            .flex_shrink_0()
                                            .text_xs()
                                            .font_weight(if is_exif {
                                                FontWeight::MEDIUM
                                            } else {
                                                FontWeight::NORMAL
                                            })
                                            .text_color(if is_exif {
                                                c.accent
                                            } else {
                                                c.text_secondary
                                            })
                                            .truncate()
                                            .child(row.key),
                                    )
                                    .child(
                                        div()
                                            .flex_1()
                                            .min_w_0()
                                            .text_xs()
                                            .font_family("Cascadia Code")
                                            .text_color(c.text_primary)
                                            .truncate()
                                            .child(row.left_value.unwrap_or_else(|| "—".into())),
                                    )
                                    .child(
                                        div()
                                            .flex_1()
                                            .min_w_0()
                                            .text_xs()
                                            .font_family("Cascadia Code")
                                            .text_color(c.text_primary)
                                            .truncate()
                                            .child(row.right_value.unwrap_or_else(|| "—".into())),
                                    ),
                            )
                            .when_some(diff_status, |col, st| {
                                col.child(h_flex().items_center().child(side_diff_badge_compact(
                                    st,
                                    self.rt.locale,
                                    &c,
                                )))
                            })
                    }))
                    .when(!has_exif, |col| {
                        col.child(
                            div()
                                .p(px(10.))
                                .text_xs()
                                .text_color(c.text_muted)
                                .child(i18n.pick(
                                    "当前图片未包含 EXIF 标签（加载带 EXIF 的 JPEG/TIFF/PNG/WebP 将自动解析对比）。",
                                    "No EXIF tags in current images (JPEG/TIFF/PNG/WebP with EXIF will auto-populate here).",
                                )),
                        )
                    }),
            )
    }
}

impl Render for ImageView {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let c = self.rt.colors;

        v_flex()
            .size_full()
            .bg(c.surface_editor)
            .overflow_hidden()
            .child(self.render_path_bar(cx))
            .child(hairline_h(&c))
            .child(self.render_toolbar(cx))
            .child(hairline_h(&c))
            .child(self.render_metrics_strip())
            .child(hairline_h(&c))
            .when_some(self.status_error.clone(), |col, err| {
                col.child(
                    h_flex()
                        .w_full()
                        .px(px(12.))
                        .py(px(6.))
                        .gap(px(8.))
                        .items_center()
                        .bg(c.conflict_bg)
                        .border_b_1()
                        .border_color(c.conflict_border)
                        .child(icon_14(IconName::TriangleAlert, c.conflict_fg))
                        .child(div().text_xs().text_color(c.conflict_fg).child(err)),
                )
            })
            .child(
                h_flex()
                    .flex_1()
                    .w_full()
                    .overflow_hidden()
                    .child(self.render_canvas_area(cx))
                    .child(hairline_v(&c))
                    .child(self.render_metadata_sidebar()),
            )
    }
}

fn metric_chip(
    label: &'static str,
    value: String,
    val_color: Hsla,
    c: &DiffThemeColors,
) -> impl IntoElement {
    h_flex()
        .gap(px(5.))
        .items_center()
        .child(div().text_xs().text_color(c.text_muted).child(label))
        .child(
            div()
                .text_xs()
                .font_family("Cascadia Code")
                .font_weight(FontWeight::MEDIUM)
                .text_color(val_color)
                .child(value),
        )
}

fn empty_loaded_image() -> LoadedImage {
    LoadedImage {
        path: None,
        width: 0,
        height: 0,
        color_type: "Rgba8".into(),
        format: None,
        file_size: 0,
        rgba: Vec::new(),
        exif: Default::default(),
    }
}

fn load_image_uri(router: &VfsRouter, raw: &str) -> Result<LoadedImage, String> {
    if raw.is_empty() {
        return Err("image path is empty".into());
    }
    let uri = VfsUri::parse(raw).map_err(|e| format!("{raw}: {e}"))?;
    if let Some(local) = uri.local_path() {
        return LoadedImage::from_file(local).map_err(|e| format!("{}: {e}", local.display()));
    }
    let bytes = router
        .read_bytes(&uri)
        .map_err(|e| format!("{}: {e}", uri.display_short()))?;
    let ext = uri.extension();
    LoadedImage::from_bytes(&bytes, ext.as_deref()).map_err(|e| e.to_string())
}

/// Generate a crisp pair of `320×200` architectural UI dashboard mockups encoded as real PNGs
/// so all 4 comparison modes, tolerance slider (subtle +8 drift vs strong UI card change),
/// SSIM/PSNR, Diff BBox, and metadata diff work immediately on tab open.
fn build_architectural_ui_sample_images() -> (LoadedImage, LoadedImage) {
    let w = 320u32;
    let h = 200u32;

    let draw_rect = |buf: &mut [u8], x0: u32, y0: u32, rw: u32, rh: u32, col: [u8; 4]| {
        for y in y0..(y0 + rh).min(h) {
            for x in x0..(x0 + rw).min(w) {
                let idx = ((y * w + x) * 4) as usize;
                buf[idx..idx + 4].copy_from_slice(&col);
            }
        }
    };

    let mut left_rgba = vec![0u8; (w * h * 4) as usize];
    // Graphite background + top chrome + left sidebar + 3 metric cards + bar chart
    draw_rect(&mut left_rgba, 0, 0, w, h, [22, 24, 29, 255]);
    draw_rect(&mut left_rgba, 0, 0, w, 24, [31, 35, 42, 255]);
    draw_rect(&mut left_rgba, 0, 24, 68, h - 24, [27, 30, 36, 255]);
    // Cards
    draw_rect(&mut left_rgba, 82, 38, 68, 44, [36, 41, 49, 255]);
    draw_rect(&mut left_rgba, 160, 38, 68, 44, [36, 41, 49, 255]);
    draw_rect(&mut left_rgba, 238, 38, 68, 44, [36, 41, 49, 255]);
    // Accent bar inside card 1 & 2
    draw_rect(&mut left_rgba, 88, 68, 46, 6, [59, 130, 246, 255]);
    draw_rect(&mut left_rgba, 166, 68, 34, 6, [34, 197, 94, 255]);
    draw_rect(&mut left_rgba, 244, 68, 48, 6, [245, 158, 11, 255]);
    // Chart panel + bars
    draw_rect(&mut left_rgba, 82, 96, 224, 90, [31, 35, 42, 255]);
    for (i, bar_h) in [28u32, 46, 38, 62, 50, 42, 56].into_iter().enumerate() {
        let bx = 98 + (i as u32) * 28;
        draw_rect(&mut left_rgba, bx, 174 - bar_h, 16, bar_h, [71, 132, 235, 255]);
    }

    let mut right_rgba = left_rgba.clone();
    // 1. Subtle +8 anti-aliasing/tone shift on card 1 (filtered out when Tolerance >= 10!)
    draw_rect(&mut right_rgba, 82, 38, 68, 44, [44, 49, 57, 255]);
    draw_rect(&mut right_rgba, 88, 68, 46, 6, [59, 130, 246, 255]);
    // 2. Real structural UI diff: Card 2 status pill changed to coral-red & bar 5 taller
    draw_rect(&mut right_rgba, 166, 68, 52, 6, [239, 68, 68, 255]);
    draw_rect(&mut right_rgba, 98 + 4 * 28, 174 - 72, 16, 72, [34, 197, 94, 255]);

    let make_png_loaded = |rgba: Vec<u8>| -> LoadedImage {
        if let Ok(raw) = LoadedImage::from_rgba(w, h, rgba.clone())
            && let Ok(png) = raw.to_png_bytes()
            && let Ok(decoded) = LoadedImage::from_bytes(&png, Some("png"))
        {
            return decoded;
        }
        LoadedImage {
            path: None,
            width: w,
            height: h,
            color_type: "Rgba8".into(),
            format: Some("PNG".into()),
            file_size: rgba.len() as u64,
            rgba,
            exif: Default::default(),
        }
    };

    (make_png_loaded(left_rgba), make_png_loaded(right_rgba))
}
