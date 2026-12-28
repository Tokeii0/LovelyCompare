//! Picture / Image Pixel Compare View (`ImageView`) — Wave 3B owns full 4-mode interactive
//! canvas (Side-by-Side, Split Curtain, Onion-Skin Overlay, Pixel Diff Heatmap + SSIM/PSNR/EXIF).

use gpui_kit::*;
use lc_core::{Locale, SessionProfile};
use lc_data::ImageCompareResult;
use uuid::Uuid;

use crate::state::TabKind;
use crate::ui::view_bridge::{ViewEvent, ViewRuntimeContext, render_view_stub_frame};

pub struct ImageView {
    pub tab_id: Uuid,
    pub profile: SessionProfile,
    pub rt: ViewRuntimeContext,
    pub last_result: Option<ImageCompareResult>,
}

impl EventEmitter<ViewEvent> for ImageView {}

impl ImageView {
    pub fn new(
        tab_id: Uuid,
        profile: SessionProfile,
        rt: ViewRuntimeContext,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Self {
        Self {
            tab_id,
            profile,
            rt,
            last_result: None,
        }
    }

    pub fn sync_runtime(&mut self, rt: ViewRuntimeContext, cx: &mut Context<Self>) {
        self.rt = rt;
        cx.notify();
    }
}

impl Render for ImageView {
    fn render(&mut self, _window: &mut Window, _cx: &mut Context<Self>) -> impl IntoElement {
        let i18n = self.rt.i18n();
        let caps = if i18n.locale() == Locale::ZhCn {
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
        render_view_stub_frame(
            TabKind::ImageCompare,
            &self.profile,
            &self.rt,
            i18n.pick(
                "图片像素对比视图实体已就绪（接入 lc-data Image 引擎）",
                "Image Pixel Compare view entity ready (binds lc-data image engine)",
            ),
            caps,
        )
    }
}
