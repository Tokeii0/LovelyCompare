//! Beyond Compare–style Wide Diff-Overview Scrollbar (`diff_scrollbar`) and slim
//! standard `ScrollHandle` scrollbar for GPUI Kit 1.1 (`gpui-pre` and `gpui-fast`).
//!
//! Features:
//! - `20px` wide track with crisp dual-lane semantic diff bands:
//!   - `Removed`: left lane (`x + 2px`, width `7px`) in `del_gutter`
//!   - `Added`: right lane (`x + 11px`, width `7px`) in `add_gutter`
//!   - `Modified` / `Moved` / `Conflict`: full inner width (`x + 2px`, width `w - 4px`)
//!   - `Warning` / `Bookmark`: `2.5px` high-contrast horizontal ticks
//!   - Optional `cursor_ratio`: `2px` full-width `accent` indicator line
//! - Translucent draggable viewport thumb (`min_height = 28px`, `1px` crisp border, `3px` radius)
//!   supporting click-to-jump and smooth window-tracked mouse dragging even on 716k+ row lists.
//! - O(1) bounded bucketing (`<= 512` buckets) for arbitrarily large tables, folders, and binaries.

use std::cell::Cell;
use std::rc::Rc;
use std::sync::Arc;

use gpui_kit::*;
use lc_core::DiffKind;
use lc_data::HexOverviewBucket;

use crate::theme::DiffThemeColors;

/// Width of the Beyond Compare–style wide diff-overview scrollbar in pixels.
pub const WIDE_SCROLLBAR_WIDTH_PX: f32 = 20.0;

/// Width of the slim scrollbar for auxiliary `ScrollHandle` containers (e.g. Data Inspector).
pub const SLIM_SCROLLBAR_WIDTH_PX: f32 = 10.0;

const MIN_THUMB_HEIGHT_PX: f32 = 28.0;
const MIN_SLIM_THUMB_HEIGHT_PX: f32 = 24.0;
const MIN_MARKER_HEIGHT_PX: f32 = 2.5;
const MAX_OVERVIEW_BUCKETS: usize = 512;

/// Lightweight per-list interactive drag & layout state for [`render_diff_scrollbar`] and
/// [`render_scroll_handle_bar`].
#[derive(Clone)]
pub struct DiffScrollbarState {
    pub bounds: Rc<Cell<Bounds<Pixels>>>,
    pub dragging: Rc<Cell<bool>>,
    pub drag_grab_offset_y: Rc<Cell<f32>>,
}

impl Default for DiffScrollbarState {
    fn default() -> Self {
        Self::new()
    }
}

impl DiffScrollbarState {
    pub fn new() -> Self {
        Self {
            bounds: Rc::new(Cell::new(Bounds::default())),
            dragging: Rc::new(Cell::new(false)),
            drag_grab_offset_y: Rc::new(Cell::new(0.0)),
        }
    }
}

/// Semantic highlight kind painted inside the wide diff-overview scrollbar track.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DiffTrackKind {
    Removed,
    Added,
    Modified,
    Moved,
    Conflict,
    Warning,
    Bookmark,
}

impl DiffTrackKind {
    #[inline]
    pub const fn from_diff_kind(kind: DiffKind) -> Option<Self> {
        match kind {
            DiffKind::Unchanged => None,
            DiffKind::Removed => Some(Self::Removed),
            DiffKind::Added => Some(Self::Added),
            DiffKind::Modified => Some(Self::Modified),
            DiffKind::Moved => Some(Self::Moved),
            DiffKind::Conflict => Some(Self::Conflict),
        }
    }

    #[inline]
    const fn bit(self) -> u8 {
        match self {
            Self::Removed => 1 << 0,
            Self::Added => 1 << 1,
            Self::Modified => 1 << 2,
            Self::Moved => 1 << 3,
            Self::Conflict => 1 << 4,
            Self::Warning => 1 << 5,
            Self::Bookmark => 1 << 6,
        }
    }
}

/// Normalized vertical segment (`0.0..=1.0`) rendered on the diff-overview track.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct DiffTrackSegment {
    pub start_ratio: f32,
    pub end_ratio: f32,
    pub kind: DiffTrackKind,
    pub muted: bool,
}

impl DiffTrackSegment {
    #[inline]
    pub fn new(start_ratio: f32, end_ratio: f32, kind: DiffTrackKind, muted: bool) -> Self {
        Self {
            start_ratio: start_ratio.clamp(0.0, 1.0),
            end_ratio: end_ratio.clamp(0.0, 1.0),
            kind,
            muted,
        }
    }

    /// Build a single point/tick marker at `index / total`.
    #[inline]
    pub fn point_at(index: usize, total: usize, kind: DiffTrackKind) -> Self {
        let total_f = total.max(1) as f32;
        let start = (index as f32 / total_f).clamp(0.0, 1.0);
        let end = ((index + 1) as f32 / total_f).clamp(start, 1.0);
        Self {
            start_ratio: start,
            end_ratio: end,
            kind,
            muted: false,
        }
    }
}

/// Convert a sequence of optional [`DiffTrackKind`]s into bounded, coalesced [`DiffTrackSegment`]s
/// (`<= 512` buckets) so painting stays O(1) even on 100k+ row tables and directory trees.
pub fn segments_from_statuses<I>(total: usize, items: I) -> Vec<DiffTrackSegment>
where
    I: IntoIterator<Item = Option<DiffTrackKind>>,
{
    segments_from_flagged_statuses(total, items.into_iter().map(|opt| opt.map(|k| (k, false))))
}

/// Convert a sequence of `(DiffKind, muted)` entries into bounded [`DiffTrackSegment`]s.
pub fn segments_from_diff_kinds<I>(total: usize, items: I) -> Vec<DiffTrackSegment>
where
    I: IntoIterator<Item = (DiffKind, bool)>,
{
    segments_from_flagged_statuses(
        total,
        items
            .into_iter()
            .map(|(k, muted)| DiffTrackKind::from_diff_kind(k).map(|tk| (tk, muted))),
    )
}

/// Convert a sequence of `Option<(DiffTrackKind, muted)>` entries into bounded, coalesced
/// [`DiffTrackSegment`]s (`<= 512` buckets).
pub fn segments_from_flagged_statuses<I>(total: usize, items: I) -> Vec<DiffTrackSegment>
where
    I: IntoIterator<Item = Option<(DiffTrackKind, bool)>>,
{
    if total == 0 {
        return Vec::new();
    }

    if total <= MAX_OVERVIEW_BUCKETS {
        let total_f = total as f32;
        let mut out = Vec::new();
        let mut cur: Option<(usize, usize, DiffTrackKind, bool)> = None;

        for (idx, item) in items.into_iter().take(total).enumerate() {
            match (cur, item) {
                (Some((s, e, ck, cm)), Some((k, m))) if ck == k && cm == m && e == idx => {
                    cur = Some((s, idx + 1, ck, cm));
                }
                (prev, next) => {
                    if let Some((s, e, ck, cm)) = prev {
                        out.push(DiffTrackSegment {
                            start_ratio: s as f32 / total_f,
                            end_ratio: e as f32 / total_f,
                            kind: ck,
                            muted: cm,
                        });
                    }
                    cur = next.map(|(k, m)| (idx, idx + 1, k, m));
                }
            }
        }
        if let Some((s, e, ck, cm)) = cur {
            out.push(DiffTrackSegment {
                start_ratio: s as f32 / total_f,
                end_ratio: e as f32 / total_f,
                kind: ck,
                muted: cm,
            });
        }
        return out;
    }

    // Large list (> 512 items): fold into 512 bitmask buckets preserving dual-lane kinds.
    let mut active_masks = [0u8; MAX_OVERVIEW_BUCKETS];
    let mut muted_masks = [0u8; MAX_OVERVIEW_BUCKETS];
    let total_u128 = total as u128;
    let nb_u128 = MAX_OVERVIEW_BUCKETS as u128;

    for (idx, item) in items.into_iter().take(total).enumerate() {
        let Some((kind, muted)) = item else {
            continue;
        };
        let b = (((idx as u128) * nb_u128) / total_u128).min(nb_u128 - 1) as usize;
        let bit = kind.bit();
        if muted {
            muted_masks[b] |= bit;
        } else {
            active_masks[b] |= bit;
        }
    }

    let ordered_kinds = [
        DiffTrackKind::Modified,
        DiffTrackKind::Moved,
        DiffTrackKind::Conflict,
        DiffTrackKind::Removed,
        DiffTrackKind::Added,
        DiffTrackKind::Warning,
        DiffTrackKind::Bookmark,
    ];

    let nb_f = MAX_OVERVIEW_BUCKETS as f32;
    let mut out = Vec::new();
    for kind in ordered_kinds {
        let bit = kind.bit();
        let mut run: Option<(usize, usize, bool)> = None;
        for b in 0..MAX_OVERVIEW_BUCKETS {
            let state = if (active_masks[b] & bit) != 0 {
                Some(false)
            } else if (muted_masks[b] & bit) != 0 {
                Some(true)
            } else {
                None
            };
            match (run, state) {
                (Some((s, e, rm)), Some(m)) if rm == m && e == b => {
                    run = Some((s, b + 1, rm));
                }
                (prev, next) => {
                    if let Some((s, e, rm)) = prev {
                        out.push(DiffTrackSegment {
                            start_ratio: s as f32 / nb_f,
                            end_ratio: e as f32 / nb_f,
                            kind,
                            muted: rm,
                        });
                    }
                    run = next.map(|m| (b, b + 1, m));
                }
            }
        }
        if let Some((s, e, rm)) = run {
            out.push(DiffTrackSegment {
                start_ratio: s as f32 / nb_f,
                end_ratio: e as f32 / nb_f,
                kind,
                muted: rm,
            });
        }
    }
    out
}

/// Convert [`HexOverviewBucket`]s from `lc_data` into coalesced [`DiffTrackSegment`]s.
pub fn segments_from_hex_buckets(buckets: &[HexOverviewBucket]) -> Vec<DiffTrackSegment> {
    let n = buckets.len();
    if n == 0 {
        return Vec::new();
    }
    let nf = n as f32;
    let mut out = Vec::new();

    let mut push_runs = |kind: DiffTrackKind, pred: fn(&HexOverviewBucket) -> bool| {
        let mut run_start: Option<usize> = None;
        for (idx, b) in buckets.iter().enumerate() {
            if pred(b) {
                if run_start.is_none() {
                    run_start = Some(idx);
                }
            } else if let Some(s) = run_start.take() {
                out.push(DiffTrackSegment {
                    start_ratio: s as f32 / nf,
                    end_ratio: idx as f32 / nf,
                    kind,
                    muted: false,
                });
            }
        }
        if let Some(s) = run_start {
            out.push(DiffTrackSegment {
                start_ratio: s as f32 / nf,
                end_ratio: 1.0,
                kind,
                muted: false,
            });
        }
    };

    push_runs(DiffTrackKind::Modified, |b| b.has_modified);
    push_runs(DiffTrackKind::Removed, |b| b.has_removed);
    push_runs(DiffTrackKind::Added, |b| b.has_added);
    out
}

/// Matching `20px` right header cap placed at the right end of column header strips so table/hex
/// headers align 1:1 with the [`WIDE_SCROLLBAR_WIDTH_PX`] scrollbar below.
pub fn diff_scrollbar_header_cap(colors: &DiffThemeColors) -> impl IntoElement {
    div()
        .w(px(WIDE_SCROLLBAR_WIDTH_PX))
        .h_full()
        .flex_shrink_0()
        .bg(colors.minimap_bg)
        .border_l_1()
        .border_color(colors.border_subtle)
}

#[derive(Debug, Clone, Copy)]
struct ThumbMetrics {
    thumb_y: f32,
    thumb_h: f32,
    scrollable_track: f32,
    max_scroll: f32,
    live_max_offset: f32,
}

fn compute_uniform_thumb_metrics(
    scroll_handle: &UniformListScrollHandle,
    total_items: usize,
    row_height_px: f32,
    track_h: f32,
) -> ThumbMetrics {
    let track_h = track_h.max(1.0);
    let base = &scroll_handle.0.borrow().base_handle;
    let scroll_y = (-f32::from(base.offset().y)).max(0.0);
    let live_max = f32::from(base.max_offset().y).max(0.0);
    let raw_vp = f32::from(base.bounds().size.height);
    let vp_h = if raw_vp > 1.0 { raw_vp } else { track_h };
    let est_content_h = (total_items as f32 * row_height_px.max(1.0)).max(vp_h);
    let max_scroll = if live_max > 0.5 {
        live_max
    } else {
        (est_content_h - vp_h).max(0.0)
    };
    let content_h = (vp_h + max_scroll).max(track_h);
    let thumb_h = ((vp_h / content_h) * track_h).clamp(MIN_THUMB_HEIGHT_PX.min(track_h), track_h);
    let scrollable_track = (track_h - thumb_h).max(0.0);
    let progress = if max_scroll > 0.5 {
        (scroll_y / max_scroll).clamp(0.0, 1.0)
    } else {
        0.0
    };
    ThumbMetrics {
        thumb_y: progress * scrollable_track,
        thumb_h,
        scrollable_track,
        max_scroll,
        live_max_offset: live_max,
    }
}

fn compute_scroll_handle_thumb_metrics(
    scroll_handle: &ScrollHandle,
    track_h: f32,
    min_thumb_h: f32,
) -> ThumbMetrics {
    let track_h = track_h.max(1.0);
    let scroll_y = (-f32::from(scroll_handle.offset().y)).max(0.0);
    let live_max = f32::from(scroll_handle.max_offset().y).max(0.0);
    let raw_vp = f32::from(scroll_handle.bounds().size.height);
    let vp_h = if raw_vp > 1.0 { raw_vp } else { track_h };
    let content_h = (vp_h + live_max).max(track_h);
    let thumb_h = ((vp_h / content_h) * track_h).clamp(min_thumb_h.min(track_h), track_h);
    let scrollable_track = (track_h - thumb_h).max(0.0);
    let progress = if live_max > 0.5 {
        (scroll_y / live_max).clamp(0.0, 1.0)
    } else {
        0.0
    };
    ThumbMetrics {
        thumb_y: progress * scrollable_track,
        thumb_h,
        scrollable_track,
        max_scroll: live_max,
        live_max_offset: live_max,
    }
}

fn apply_uniform_scroll_progress(
    scroll_handle: &UniformListScrollHandle,
    total_items: usize,
    row_height_px: f32,
    track_h: f32,
    progress: f32,
) {
    let progress = progress.clamp(0.0, 1.0);
    let metrics = compute_uniform_thumb_metrics(scroll_handle, total_items, row_height_px, track_h);
    if metrics.live_max_offset > 0.5 {
        let target_y = (progress * metrics.live_max_offset).clamp(0.0, metrics.live_max_offset);
        let mut inner = scroll_handle.0.borrow_mut();
        inner.deferred_scroll_to_item = None;
        let cur_x = inner.base_handle.offset().x;
        inner.base_handle.set_offset(point(cur_x, px(-target_y)));
    } else if total_items > 0 {
        let target_idx = ((progress * total_items.saturating_sub(1) as f32).round() as usize)
            .min(total_items - 1);
        scroll_handle.scroll_to_item(target_idx, ScrollStrategy::Top);
    }
}

fn apply_scroll_handle_progress(scroll_handle: &ScrollHandle, progress: f32) {
    let progress = progress.clamp(0.0, 1.0);
    let max_y = f32::from(scroll_handle.max_offset().y).max(0.0);
    if max_y > 0.5 {
        let cur_x = scroll_handle.offset().x;
        scroll_handle.set_offset(point(cur_x, px(-(progress * max_y))));
    }
}

fn paint_diff_track_segments(
    bounds: Bounds<Pixels>,
    segments: &[DiffTrackSegment],
    cursor_ratio: Option<f32>,
    c: &DiffThemeColors,
    window: &mut Window,
) {
    let h = f32::from(bounds.size.height);
    let w = f32::from(bounds.size.width);
    if h <= 1.0 || w <= 2.0 {
        return;
    }

    // Crisp 1px left track border
    window.paint_quad(fill(
        Bounds::new(bounds.origin, size(px(1.), bounds.size.height)),
        c.border_subtle,
    ));

    let full_x = bounds.left() + px(2.);
    let full_w = px((w - 4.0).max(4.0));
    let left_lane_x = bounds.left() + px(2.);
    let right_lane_x = bounds.left() + px(11.);
    let lane_w = px(7.0_f32.min(((w - 5.0) * 0.5).max(3.0)));

    // Pass 1: Full-width semantic bands (Modified / Moved / Conflict)
    for seg in segments {
        let base_color = match seg.kind {
            DiffTrackKind::Modified => c.mod_gutter,
            DiffTrackKind::Moved => c.move_gutter,
            DiffTrackKind::Conflict => c.conflict_border,
            _ => continue,
        };
        let color = if seg.muted {
            base_color.opacity(0.38)
        } else {
            base_color
        };
        let y0 = (seg.start_ratio * h).clamp(0.0, (h - MIN_MARKER_HEIGHT_PX).max(0.0));
        let y1 = (seg.end_ratio * h).clamp(y0, h);
        let bh = (y1 - y0).max(MIN_MARKER_HEIGHT_PX).min((h - y0).max(0.0));
        window.paint_quad(fill(
            Bounds::new(point(full_x, bounds.top() + px(y0)), size(full_w, px(bh))),
            color,
        ));
    }

    // Pass 2: Dual-lane Removed (left) and Added (right) bands
    for seg in segments {
        let (x, base_color) = match seg.kind {
            DiffTrackKind::Removed => (left_lane_x, c.del_gutter),
            DiffTrackKind::Added => (right_lane_x, c.add_gutter),
            _ => continue,
        };
        let color = if seg.muted {
            base_color.opacity(0.38)
        } else {
            base_color
        };
        let y0 = (seg.start_ratio * h).clamp(0.0, (h - MIN_MARKER_HEIGHT_PX).max(0.0));
        let y1 = (seg.end_ratio * h).clamp(y0, h);
        let bh = (y1 - y0).max(MIN_MARKER_HEIGHT_PX).min((h - y0).max(0.0));
        window.paint_quad(fill(
            Bounds::new(point(x, bounds.top() + px(y0)), size(lane_w, px(bh))),
            color,
        ));
    }

    // Pass 3: High-contrast Warning (search / entropy / packed) & Bookmark ticks
    for seg in segments {
        match seg.kind {
            DiffTrackKind::Warning => {
                let y0 = (seg.start_ratio * h).clamp(0.0, (h - MIN_MARKER_HEIGHT_PX).max(0.0));
                window.paint_quad(fill(
                    Bounds::new(
                        point(bounds.left() + px(1.), bounds.top() + px(y0)),
                        size(px((w - 2.0).max(2.0)), px(MIN_MARKER_HEIGHT_PX)),
                    ),
                    c.warning,
                ));
            }
            DiffTrackKind::Bookmark => {
                let y0 = (seg.start_ratio * h).clamp(0.0, (h - MIN_MARKER_HEIGHT_PX).max(0.0));
                window.paint_quad(fill(
                    Bounds::new(
                        point(bounds.left() + px(3.), bounds.top() + px(y0)),
                        size(px((w - 6.0).max(2.0)), px(MIN_MARKER_HEIGHT_PX)),
                    ),
                    c.accent,
                ));
            }
            _ => {}
        }
    }

    // Pass 4: Optional active cursor indicator line (2px full-width accent)
    if let Some(ratio) = cursor_ratio {
        let y = (ratio.clamp(0.0, 1.0) * (h - 2.0).max(0.0)).clamp(0.0, (h - 2.0).max(0.0));
        window.paint_quad(fill(
            Bounds::new(
                point(bounds.left() + px(1.), bounds.top() + px(y)),
                size(px((w - 2.0).max(2.0)), px(2.0)),
            ),
            c.accent,
        ));
    }
}

fn paint_wide_viewport_thumb(
    bounds: Bounds<Pixels>,
    thumb_y: f32,
    thumb_h: f32,
    dragging: bool,
    c: &DiffThemeColors,
    window: &mut Window,
) {
    let w = f32::from(bounds.size.width);
    if w <= 2.0 || thumb_h <= 0.5 {
        return;
    }
    let fill_color = if dragging {
        c.minimap_viewport.opacity(1.35)
    } else {
        c.minimap_viewport
    };
    let border_color = if dragging {
        c.accent.opacity(0.85)
    } else {
        c.border_strong.opacity(0.75)
    };
    window.paint_quad(quad(
        Bounds::new(
            point(bounds.left() + px(1.), bounds.top() + px(thumb_y)),
            size(px((w - 2.0).max(2.0)), px(thumb_h)),
        ),
        Corners::all(px(3.)),
        fill_color,
        Edges::all(px(1.)),
        border_color,
        BorderStyle::Solid,
    ));
}

/// Render a `20px` Beyond Compare–style wide diff-overview scrollbar attached to a
/// [`UniformListScrollHandle`].
///
/// Accepts either a cached [`Arc<[DiffTrackSegment]>`] (zero per-frame vector cloning) or an
/// owned [`Vec<DiffTrackSegment>`].
#[allow(clippy::too_many_arguments)]
pub fn render_diff_scrollbar<V: 'static>(
    id: impl Into<ElementId>,
    scroll_handle: &UniformListScrollHandle,
    state: &DiffScrollbarState,
    total_items: usize,
    row_height_px: f32,
    segments: impl Into<Arc<[DiffTrackSegment]>>,
    cursor_ratio: Option<f32>,
    colors: &DiffThemeColors,
    cx: &mut Context<V>,
) -> AnyElement {
    render_diff_scrollbar_with_click::<V, fn(&mut V, f32, &mut Window, &mut Context<V>)>(
        id,
        scroll_handle,
        state,
        total_items,
        row_height_px,
        segments,
        cursor_ratio,
        colors,
        None,
        cx,
    )
}

/// Render a `20px` wide diff-overview scrollbar attached to a [`UniformListScrollHandle`] with
/// an optional callback invoked when the user clicks on the track outside the viewport thumb.
///
/// Accepts either a cached [`Arc<[DiffTrackSegment]>`] (zero per-frame vector cloning) or an
/// owned [`Vec<DiffTrackSegment>`].
#[allow(clippy::too_many_arguments)]
pub fn render_diff_scrollbar_with_click<V, F>(
    id: impl Into<ElementId>,
    scroll_handle: &UniformListScrollHandle,
    state: &DiffScrollbarState,
    total_items: usize,
    row_height_px: f32,
    segments: impl Into<Arc<[DiffTrackSegment]>>,
    cursor_ratio: Option<f32>,
    colors: &DiffThemeColors,
    on_click_ratio: Option<F>,
    cx: &mut Context<V>,
) -> AnyElement
where
    V: 'static,
    F: Fn(&mut V, f32, &mut Window, &mut Context<V>) + 'static,
{
    let segments: Arc<[DiffTrackSegment]> = segments.into();
    let c = *colors;
    let view_id = cx.entity_id();

    let down_state = state.clone();
    let down_handle = scroll_handle.clone();
    let up_state = state.clone();
    let up_out_state = state.clone();

    let paint_state = state.clone();
    let paint_handle = scroll_handle.clone();

    div()
        .id(id.into())
        .w(px(WIDE_SCROLLBAR_WIDTH_PX))
        .h_full()
        .flex_shrink_0()
        .bg(c.minimap_bg)
        .cursor_pointer()
        .on_mouse_down(
            MouseButton::Left,
            cx.listener(move |this, ev: &MouseDownEvent, window, cx| {
                cx.stop_propagation();
                let b = down_state.bounds.get();
                let track_h = f32::from(b.size.height);
                if track_h <= 1.0 {
                    return;
                }
                let local_y = (f32::from(ev.position.y) - f32::from(b.top())).clamp(0.0, track_h);
                let metrics = compute_uniform_thumb_metrics(
                    &down_handle,
                    total_items,
                    row_height_px,
                    track_h,
                );

                if local_y >= metrics.thumb_y && local_y <= metrics.thumb_y + metrics.thumb_h {
                    // Grabbed directly on the viewport thumb — preserve grab point without jumping.
                    down_state.drag_grab_offset_y.set(local_y - metrics.thumb_y);
                    down_state.dragging.set(true);
                } else {
                    // Clicked on the track outside the thumb — center thumb at click & start drag.
                    let grab = metrics.thumb_h * 0.5;
                    down_state.drag_grab_offset_y.set(grab);
                    down_state.dragging.set(true);
                    let target_thumb_y = (local_y - grab).clamp(0.0, metrics.scrollable_track);
                    let progress = if metrics.scrollable_track > 0.5 {
                        target_thumb_y / metrics.scrollable_track
                    } else {
                        (local_y / track_h).clamp(0.0, 1.0)
                    };
                    apply_uniform_scroll_progress(
                        &down_handle,
                        total_items,
                        row_height_px,
                        track_h,
                        progress,
                    );
                    if let Some(ref cb) = on_click_ratio {
                        let click_ratio = (local_y / track_h).clamp(0.0, 1.0);
                        cb(this, click_ratio, window, cx);
                    }
                }
                cx.notify();
            }),
        )
        .on_mouse_up(
            MouseButton::Left,
            cx.listener(move |_, _, _, cx| {
                if up_state.dragging.replace(false) {
                    cx.notify();
                }
            }),
        )
        .on_mouse_up_out(
            MouseButton::Left,
            cx.listener(move |_, _, _, cx| {
                if up_out_state.dragging.replace(false) {
                    cx.notify();
                }
            }),
        )
        .child(
            canvas(
                {
                    let bounds_cell = paint_state.bounds.clone();
                    move |bounds, _, _| {
                        bounds_cell.set(bounds);
                        bounds
                    }
                },
                move |bounds, _, window, _| {
                    paint_diff_track_segments(bounds, &segments, cursor_ratio, &c, window);

                    let track_h = f32::from(bounds.size.height);
                    let metrics = compute_uniform_thumb_metrics(
                        &paint_handle,
                        total_items,
                        row_height_px,
                        track_h,
                    );
                    paint_wide_viewport_thumb(
                        bounds,
                        metrics.thumb_y,
                        metrics.thumb_h,
                        paint_state.dragging.get(),
                        &c,
                        window,
                    );

                    // Window-level mouse move / mouse up handlers keep dragging silky smooth even
                    // if the pointer drifts horizontally outside the 20px track.
                    let move_state = paint_state.clone();
                    let move_handle = paint_handle.clone();
                    window.on_mouse_event(move |ev: &MouseMoveEvent, phase, _, cx| {
                        if !phase.bubble() || !move_state.dragging.get() {
                            return;
                        }
                        if ev.pressed_button != Some(MouseButton::Left) {
                            move_state.dragging.set(false);
                            cx.notify(view_id);
                            return;
                        }
                        cx.stop_propagation();
                        let b = move_state.bounds.get();
                        let h = f32::from(b.size.height);
                        if h <= 1.0 {
                            return;
                        }
                        let m = compute_uniform_thumb_metrics(
                            &move_handle,
                            total_items,
                            row_height_px,
                            h,
                        );
                        let local_y = f32::from(ev.position.y) - f32::from(b.top());
                        let target_thumb_y = (local_y - move_state.drag_grab_offset_y.get())
                            .clamp(0.0, m.scrollable_track);
                        let progress = if m.scrollable_track > 0.5 {
                            target_thumb_y / m.scrollable_track
                        } else {
                            0.0
                        };
                        apply_uniform_scroll_progress(
                            &move_handle,
                            total_items,
                            row_height_px,
                            h,
                            progress,
                        );
                        cx.notify(view_id);
                    });

                    let release_state = paint_state.clone();
                    window.on_mouse_event(move |ev: &MouseUpEvent, phase, _, cx| {
                        if phase.bubble()
                            && ev.button == MouseButton::Left
                            && release_state.dragging.replace(false)
                        {
                            cx.notify(view_id);
                        }
                    });
                },
            )
            .size_full(),
        )
        .into_any_element()
}

/// Render a `20px` wide diff-overview scrollbar attached to a standard [`ScrollHandle`]
/// (e.g. `MergeView`'s synchronized 3-pane diff container).
///
/// Accepts either a cached [`Arc<[DiffTrackSegment]>`] (zero per-frame vector cloning) or an
/// owned [`Vec<DiffTrackSegment>`].
#[allow(clippy::too_many_arguments)]
pub fn render_scroll_handle_diff_bar<V: 'static>(
    id: impl Into<ElementId>,
    scroll_handle: &ScrollHandle,
    state: &DiffScrollbarState,
    segments: impl Into<Arc<[DiffTrackSegment]>>,
    cursor_ratio: Option<f32>,
    colors: &DiffThemeColors,
    cx: &mut Context<V>,
) -> AnyElement {
    let segments: Arc<[DiffTrackSegment]> = segments.into();
    let c = *colors;
    let view_id = cx.entity_id();

    let down_state = state.clone();
    let down_handle = scroll_handle.clone();
    let up_state = state.clone();
    let up_out_state = state.clone();
    let paint_state = state.clone();
    let paint_handle = scroll_handle.clone();

    div()
        .id(id.into())
        .w(px(WIDE_SCROLLBAR_WIDTH_PX))
        .h_full()
        .flex_shrink_0()
        .bg(c.minimap_bg)
        .cursor_pointer()
        .on_mouse_down(
            MouseButton::Left,
            cx.listener(move |_, ev: &MouseDownEvent, _, cx| {
                cx.stop_propagation();
                let b = down_state.bounds.get();
                let track_h = f32::from(b.size.height);
                if track_h <= 1.0 {
                    return;
                }
                let local_y = (f32::from(ev.position.y) - f32::from(b.top())).clamp(0.0, track_h);
                let metrics = compute_scroll_handle_thumb_metrics(
                    &down_handle,
                    track_h,
                    MIN_THUMB_HEIGHT_PX,
                );
                if local_y >= metrics.thumb_y && local_y <= metrics.thumb_y + metrics.thumb_h {
                    down_state.drag_grab_offset_y.set(local_y - metrics.thumb_y);
                    down_state.dragging.set(true);
                } else {
                    let grab = metrics.thumb_h * 0.5;
                    down_state.drag_grab_offset_y.set(grab);
                    down_state.dragging.set(true);
                    let target_thumb_y = (local_y - grab).clamp(0.0, metrics.scrollable_track);
                    let progress = if metrics.scrollable_track > 0.5 {
                        target_thumb_y / metrics.scrollable_track
                    } else {
                        0.0
                    };
                    apply_scroll_handle_progress(&down_handle, progress);
                }
                cx.notify();
            }),
        )
        .on_mouse_up(
            MouseButton::Left,
            cx.listener(move |_, _, _, cx| {
                if up_state.dragging.replace(false) {
                    cx.notify();
                }
            }),
        )
        .on_mouse_up_out(
            MouseButton::Left,
            cx.listener(move |_, _, _, cx| {
                if up_out_state.dragging.replace(false) {
                    cx.notify();
                }
            }),
        )
        .child(
            canvas(
                {
                    let bounds_cell = paint_state.bounds.clone();
                    move |bounds, _, _| {
                        bounds_cell.set(bounds);
                        bounds
                    }
                },
                move |bounds, _, window, _| {
                    paint_diff_track_segments(bounds, &segments, cursor_ratio, &c, window);

                    let track_h = f32::from(bounds.size.height);
                    let metrics = compute_scroll_handle_thumb_metrics(
                        &paint_handle,
                        track_h,
                        MIN_THUMB_HEIGHT_PX,
                    );
                    paint_wide_viewport_thumb(
                        bounds,
                        metrics.thumb_y,
                        metrics.thumb_h,
                        paint_state.dragging.get(),
                        &c,
                        window,
                    );

                    let move_state = paint_state.clone();
                    let move_handle = paint_handle.clone();
                    window.on_mouse_event(move |ev: &MouseMoveEvent, phase, _, cx| {
                        if !phase.bubble() || !move_state.dragging.get() {
                            return;
                        }
                        if ev.pressed_button != Some(MouseButton::Left) {
                            move_state.dragging.set(false);
                            cx.notify(view_id);
                            return;
                        }
                        cx.stop_propagation();
                        let b = move_state.bounds.get();
                        let h = f32::from(b.size.height);
                        if h <= 1.0 {
                            return;
                        }
                        let m = compute_scroll_handle_thumb_metrics(
                            &move_handle,
                            h,
                            MIN_THUMB_HEIGHT_PX,
                        );
                        let local_y = f32::from(ev.position.y) - f32::from(b.top());
                        let target_thumb_y = (local_y - move_state.drag_grab_offset_y.get())
                            .clamp(0.0, m.scrollable_track);
                        let progress = if m.scrollable_track > 0.5 {
                            target_thumb_y / m.scrollable_track
                        } else {
                            0.0
                        };
                        apply_scroll_handle_progress(&move_handle, progress);
                        cx.notify(view_id);
                    });

                    let release_state = paint_state.clone();
                    window.on_mouse_event(move |ev: &MouseUpEvent, phase, _, cx| {
                        if phase.bubble()
                            && ev.button == MouseButton::Left
                            && release_state.dragging.replace(false)
                        {
                            cx.notify(view_id);
                        }
                    });
                },
            )
            .size_full(),
        )
        .into_any_element()
}

/// Render a slim (`10px`) interactive vertical scrollbar for standard [`ScrollHandle`] containers
/// (such as `HexView`'s right-side Multi-Endian Data Inspector).
pub fn render_scroll_handle_bar<V: 'static>(
    id: impl Into<ElementId>,
    scroll_handle: &ScrollHandle,
    state: &DiffScrollbarState,
    colors: &DiffThemeColors,
    cx: &mut Context<V>,
) -> AnyElement {
    let c = *colors;
    let view_id = cx.entity_id();

    let down_state = state.clone();
    let down_handle = scroll_handle.clone();
    let up_state = state.clone();
    let up_out_state = state.clone();
    let paint_state = state.clone();
    let paint_handle = scroll_handle.clone();

    div()
        .id(id.into())
        .w(px(SLIM_SCROLLBAR_WIDTH_PX))
        .h_full()
        .flex_shrink_0()
        .bg(c.surface_sidebar)
        .cursor_pointer()
        .on_mouse_down(
            MouseButton::Left,
            cx.listener(move |_, ev: &MouseDownEvent, _, cx| {
                cx.stop_propagation();
                let b = down_state.bounds.get();
                let track_h = f32::from(b.size.height);
                if track_h <= 1.0 {
                    return;
                }
                let metrics = compute_scroll_handle_thumb_metrics(
                    &down_handle,
                    track_h,
                    MIN_SLIM_THUMB_HEIGHT_PX,
                );
                if metrics.max_scroll <= 0.5 {
                    return;
                }
                let local_y = (f32::from(ev.position.y) - f32::from(b.top())).clamp(0.0, track_h);
                if local_y >= metrics.thumb_y && local_y <= metrics.thumb_y + metrics.thumb_h {
                    down_state.drag_grab_offset_y.set(local_y - metrics.thumb_y);
                    down_state.dragging.set(true);
                } else {
                    let grab = metrics.thumb_h * 0.5;
                    down_state.drag_grab_offset_y.set(grab);
                    down_state.dragging.set(true);
                    let target_thumb_y = (local_y - grab).clamp(0.0, metrics.scrollable_track);
                    let progress = if metrics.scrollable_track > 0.5 {
                        target_thumb_y / metrics.scrollable_track
                    } else {
                        0.0
                    };
                    apply_scroll_handle_progress(&down_handle, progress);
                }
                cx.notify();
            }),
        )
        .on_mouse_up(
            MouseButton::Left,
            cx.listener(move |_, _, _, cx| {
                if up_state.dragging.replace(false) {
                    cx.notify();
                }
            }),
        )
        .on_mouse_up_out(
            MouseButton::Left,
            cx.listener(move |_, _, _, cx| {
                if up_out_state.dragging.replace(false) {
                    cx.notify();
                }
            }),
        )
        .child(
            canvas(
                {
                    let bounds_cell = paint_state.bounds.clone();
                    move |bounds, _, _| {
                        bounds_cell.set(bounds);
                        bounds
                    }
                },
                move |bounds, _, window, _| {
                    let track_h = f32::from(bounds.size.height);
                    let w = f32::from(bounds.size.width);
                    if track_h <= 1.0 || w <= 2.0 {
                        return;
                    }

                    // Quiet 1px left divider
                    window.paint_quad(fill(
                        Bounds::new(bounds.origin, size(px(1.), bounds.size.height)),
                        c.border_subtle,
                    ));

                    let metrics = compute_scroll_handle_thumb_metrics(
                        &paint_handle,
                        track_h,
                        MIN_SLIM_THUMB_HEIGHT_PX,
                    );
                    if metrics.max_scroll > 0.5 {
                        let dragging = paint_state.dragging.get();
                        let thumb_color = if dragging {
                            c.accent.opacity(0.85)
                        } else {
                            c.border_strong.opacity(0.75)
                        };
                        window.paint_quad(quad(
                            Bounds::new(
                                point(bounds.left() + px(2.5), bounds.top() + px(metrics.thumb_y + 1.0)),
                                size(px((w - 4.0).max(4.0)), px((metrics.thumb_h - 2.0).max(12.0))),
                            ),
                            Corners::all(px(3.)),
                            thumb_color,
                            Edges::all(px(0.)),
                            Hsla::transparent_black(),
                            BorderStyle::Solid,
                        ));
                    }

                    let move_state = paint_state.clone();
                    let move_handle = paint_handle.clone();
                    window.on_mouse_event(move |ev: &MouseMoveEvent, phase, _, cx| {
                        if !phase.bubble() || !move_state.dragging.get() {
                            return;
                        }
                        if ev.pressed_button != Some(MouseButton::Left) {
                            move_state.dragging.set(false);
                            cx.notify(view_id);
                            return;
                        }
                        cx.stop_propagation();
                        let b = move_state.bounds.get();
                        let h = f32::from(b.size.height);
                        if h <= 1.0 {
                            return;
                        }
                        let m = compute_scroll_handle_thumb_metrics(
                            &move_handle,
                            h,
                            MIN_SLIM_THUMB_HEIGHT_PX,
                        );
                        let local_y = f32::from(ev.position.y) - f32::from(b.top());
                        let target_thumb_y = (local_y - move_state.drag_grab_offset_y.get())
                            .clamp(0.0, m.scrollable_track);
                        let progress = if m.scrollable_track > 0.5 {
                            target_thumb_y / m.scrollable_track
                        } else {
                            0.0
                        };
                        apply_scroll_handle_progress(&move_handle, progress);
                        cx.notify(view_id);
                    });

                    let release_state = paint_state.clone();
                    window.on_mouse_event(move |ev: &MouseUpEvent, phase, _, cx| {
                        if phase.bubble()
                            && ev.button == MouseButton::Left
                            && release_state.dragging.replace(false)
                        {
                            cx.notify(view_id);
                        }
                    });
                },
            )
            .size_full(),
        )
        .into_any_element()
}

#[cfg(test)]
mod tests {
    use lc_data::HexOverviewBucket;

    use super::{DiffTrackKind, segments_from_hex_buckets, segments_from_statuses};

    #[test]
    fn segments_from_statuses_coalesces_small_lists() {
        let items = vec![
            None,
            Some(DiffTrackKind::Removed),
            Some(DiffTrackKind::Removed),
            Some(DiffTrackKind::Added),
            None,
            Some(DiffTrackKind::Modified),
        ];
        let segs = segments_from_statuses(items.len(), items);
        assert_eq!(segs.len(), 3);
        assert_eq!(segs[0].kind, DiffTrackKind::Removed);
        assert!((segs[0].start_ratio - (1.0 / 6.0)).abs() < 1e-5);
        assert!((segs[0].end_ratio - (3.0 / 6.0)).abs() < 1e-5);
        assert_eq!(segs[1].kind, DiffTrackKind::Added);
        assert_eq!(segs[2].kind, DiffTrackKind::Modified);
    }

    #[test]
    fn segments_from_statuses_buckets_large_lists_with_dual_lane_fidelity() {
        let total = 100_000usize;
        let items = (0..total).map(|i| match i {
            10 => Some(DiffTrackKind::Removed),
            11 => Some(DiffTrackKind::Added),
            50_000 => Some(DiffTrackKind::Modified),
            99_999 => Some(DiffTrackKind::Conflict),
            _ => None,
        });
        let segs = segments_from_statuses(total, items);
        assert!(segs.len() <= 8);
        assert!(segs.iter().any(|s| s.kind == DiffTrackKind::Removed));
        assert!(segs.iter().any(|s| s.kind == DiffTrackKind::Added));
        assert!(segs.iter().any(|s| s.kind == DiffTrackKind::Modified));
        assert!(segs.iter().any(|s| s.kind == DiffTrackKind::Conflict));
    }

    #[test]
    fn segments_from_hex_buckets_maps_all_three_lanes() {
        let mut buckets = vec![HexOverviewBucket::default(); 16];
        buckets[2].has_modified = true;
        buckets[3].has_modified = true;
        buckets[8].has_removed = true;
        buckets[14].has_added = true;
        buckets[15].has_added = true;

        let segs = segments_from_hex_buckets(&buckets);
        assert_eq!(segs.len(), 3);
        assert_eq!(segs[0].kind, DiffTrackKind::Modified);
        assert_eq!(segs[1].kind, DiffTrackKind::Removed);
        assert_eq!(segs[2].kind, DiffTrackKind::Added);
    }

    #[test]
    fn segments_convert_seamlessly_into_arc_slice() {
        use std::sync::Arc;

        use super::DiffTrackSegment;

        let vec_segs = vec![DiffTrackSegment::new(0.1, 0.2, DiffTrackKind::Added, false)];
        let from_vec: Arc<[DiffTrackSegment]> = vec_segs.into();
        let cloned_arc: Arc<[DiffTrackSegment]> = Arc::clone(&from_vec).into();
        assert!(Arc::ptr_eq(&from_vec, &cloned_arc));
        assert_eq!(cloned_arc.len(), 1);
    }
}
