//! Hex / Binary Compare View (`HexView`) — O(1)-RAM `memmap2` virtualized dual Hex + ASCII
//! comparison, byte-by-byte & windowed insert/delete resync diff, hex/UTF-8 search, sparse
//! patch inline editing with Undo/Redo & atomic save, and live Multi-Endian Data Inspector.

use std::collections::BTreeMap;
use std::ops::Range;
use std::path::PathBuf;
use std::sync::Arc;

use gpui_kit::assets::IconName;
use gpui_kit::component::button::{Button, ButtonVariants as _};
use gpui_kit::component::input::{Input, InputEvent, InputState};
use gpui_kit::component::{Disableable as _, Sizable as _, h_flex, v_flex};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;
use lc_core::{SessionProfile, VfsUri};
use lc_data::{
    BytesPerRow, DataInspectorValues, HexByteStatus, HexCompareSession, HexDiffMode, HexDocument,
    HexOverviewBucket, HexRow, HexSearchQuery, HexSide, search_document,
};
use lc_vfs::{VfsProvider as _, VfsRouter};
use uuid::Uuid;

use crate::ui::diff_scrollbar::{
    DiffScrollbarState, DiffTrackKind, DiffTrackSegment, SLIM_SCROLLBAR_WIDTH_PX,
    diff_scrollbar_header_cap, render_diff_scrollbar, render_scroll_handle_bar,
    segments_from_hex_buckets,
};
use crate::ui::file_picker::pick_file_async;
use crate::ui::view_bridge::{ViewEvent, ViewRuntimeContext};
use crate::ui::{
    LcButtonExt as _, SideDiffStatus, hairline_h, hairline_v, icon_14, side_diff_badge_compact,
    status_dot,
};

const HEX_ROW_HEIGHT_PX: f32 = 24.0;
const HEX_OVERVIEW_BUCKETS: usize = 512;
const HEX_ASYNC_OVERVIEW_THRESHOLD_BYTES: u64 = 4 * 1024 * 1024;
const HEX_EXHAUSTIVE_OVERVIEW_LIMIT_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SearchInputMode {
    HexPattern,
    Utf8Text,
}

/// Lightweight, `Send + Sync` backing descriptor allowing background diff-navigation and search
/// tasks to re-open local files via O(1)-RAM `mmap` or reuse in-memory buffers without cloning
/// or blocking the UI thread.
#[derive(Clone)]
enum HexBackingRef {
    Empty,
    File(PathBuf),
    Memory(Arc<Vec<u8>>),
}

struct HexDocSnapshot {
    backing: HexBackingRef,
    patches: BTreeMap<u64, u8>,
    logical_len: u64,
}

impl HexDocSnapshot {
    fn from_doc(doc: &HexDocument, backing: &HexBackingRef) -> Self {
        Self {
            backing: backing.clone(),
            patches: doc.patches().clone(),
            logical_len: doc.len(),
        }
    }

    fn materialize(&self) -> Result<HexDocument, String> {
        let mut doc = match &self.backing {
            HexBackingRef::Empty => HexDocument::from_bytes(Vec::new()),
            HexBackingRef::File(path) => {
                HexDocument::open_file(path).map_err(|e| format!("{}: {e}", path.display()))?
            }
            HexBackingRef::Memory(bytes) => HexDocument::from_bytes((**bytes).clone()),
        };
        for (&off, &val) in &self.patches {
            let _ = doc.set_byte(off, val);
        }
        if self.logical_len > doc.len() {
            let _ = doc.set_byte(self.logical_len - 1, 0);
        }
        Ok(doc)
    }
}

pub struct HexView {
    pub tab_id: Uuid,
    pub profile: SessionProfile,
    pub rt: ViewRuntimeContext,
    pub inspector: Option<DataInspectorValues>,

    left_path_input: Entity<InputState>,
    right_path_input: Entity<InputState>,
    offset_input: Entity<InputState>,
    search_input: Entity<InputState>,
    byte_edit_input: Entity<InputState>,

    session: HexCompareSession,
    left_backing: HexBackingRef,
    right_backing: HexBackingRef,
    cursor_offset: u64,
    cursor_side: HexSide,
    inspector_left: DataInspectorValues,
    inspector_right: DataInspectorValues,
    search_mode: SearchInputMode,
    last_search_hit: Option<u64>,
    has_any_diff: bool,
    overview_buckets: Vec<HexOverviewBucket>,
    cached_scrollbar_segments: Arc<[DiffTrackSegment]>,
    overview_generation: u64,
    load_generation: u64,
    nav_generation: u64,
    search_generation: u64,
    save_generation: u64,
    is_loading: bool,
    saving_side: Option<HexSide>,
    scroll_handle: UniformListScrollHandle,
    scrollbar_state: DiffScrollbarState,
    inspector_scroll: ScrollHandle,
    inspector_scrollbar_state: DiffScrollbarState,
    status_error: Option<String>,
    _subscriptions: Vec<Subscription>,
}

impl EventEmitter<ViewEvent> for HexView {}

impl HexView {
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
        let left_ph = i18n.pick("左侧二进制文件路径或 VFS URI...", "Left binary path or VFS URI...");
        let right_ph = i18n.pick("右侧二进制文件路径或 VFS URI...", "Right binary path or VFS URI...");
        let search_ph = i18n.pick("7F 45 4C 46 或文本...", "7F 45 4C 46 or text...");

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
        let offset_input = cx.new(|cx| InputState::new(window, cx).placeholder("0x0000"));
        let search_input = cx.new(|cx| InputState::new(window, cx).placeholder(search_ph));
        let byte_edit_input = cx.new(|cx| InputState::new(window, cx).placeholder("FF"));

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
        let sub_off = cx.subscribe_in(
            &offset_input,
            window,
            |this, _, ev: &InputEvent, window, cx| {
                if matches!(ev, InputEvent::PressEnter { .. }) {
                    this.jump_to_input_offset(window, cx);
                }
            },
        );
        let sub_search = cx.subscribe_in(
            &search_input,
            window,
            |this, _, ev: &InputEvent, window, cx| {
                if matches!(ev, InputEvent::PressEnter { .. }) {
                    this.run_search(window, cx);
                }
            },
        );
        let sub_byte = cx.subscribe_in(
            &byte_edit_input,
            window,
            |this, _, ev: &InputEvent, window, cx| {
                if matches!(ev, InputEvent::PressEnter { .. }) {
                    this.apply_byte_patch(window, cx);
                }
            },
        );

        let has_real_paths = profile.left.is_some() || profile.right.is_some();
        let (session, left_backing, right_backing, initial_cursor) = if has_real_paths {
            (
                HexCompareSession::new(
                    HexDocument::from_bytes(Vec::new()),
                    HexDocument::from_bytes(Vec::new()),
                ),
                HexBackingRef::Empty,
                HexBackingRef::Empty,
                0u64,
            )
        } else {
            let (sample_l, sample_r) = build_elf_sample_pair();
            let l_arc = Arc::new(sample_l);
            let r_arc = Arc::new(sample_r);
            (
                HexCompareSession::new(
                    HexDocument::from_bytes((*l_arc).clone()),
                    HexDocument::from_bytes((*r_arc).clone()),
                ),
                HexBackingRef::Memory(l_arc),
                HexBackingRef::Memory(r_arc),
                0x18u64,
            )
        };
        let inspector_left = session.inspect_at(HexSide::Left, initial_cursor);
        let inspector_right = session.inspect_at(HexSide::Right, initial_cursor);

        let mut view = Self {
            tab_id,
            profile,
            rt,
            inspector: Some(inspector_left.clone()),
            left_path_input,
            right_path_input,
            offset_input,
            search_input,
            byte_edit_input,
            session,
            left_backing,
            right_backing,
            cursor_offset: initial_cursor,
            cursor_side: HexSide::Left,
            inspector_left,
            inspector_right,
            search_mode: SearchInputMode::HexPattern,
            last_search_hit: None,
            has_any_diff: false,
            overview_buckets: Vec::new(),
            cached_scrollbar_segments: Arc::from([]),
            overview_generation: 0,
            load_generation: 0,
            nav_generation: 0,
            search_generation: 0,
            save_generation: 0,
            is_loading: false,
            saving_side: None,
            scroll_handle: UniformListScrollHandle::new(),
            scrollbar_state: DiffScrollbarState::new(),
            inspector_scroll: ScrollHandle::new(),
            inspector_scrollbar_state: DiffScrollbarState::new(),
            status_error: None,
            _subscriptions: vec![sub_left, sub_right, sub_off, sub_search, sub_byte],
        };

        if has_real_paths {
            view.load_from_inputs(window, cx);
        } else {
            view.refresh_overview_buckets(cx);
            view.refresh_cursor_inspector(window, cx);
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

    /// Update either the Left (`is_right = false`) or Right (`is_right = true`) hex file path in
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

    /// Replace both Left and Right hex file paths in place and reload once.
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

    fn rebuild_cached_scrollbar_segments(&mut self) {
        let mut segs = segments_from_hex_buckets(&self.overview_buckets);
        let max_len = self.session.left.len().max(self.session.right.len());
        if let Some(hit) = self.last_search_hit
            && max_len > 0
        {
            let ratio = (hit as f64 / max_len as f64).clamp(0.0, 1.0) as f32;
            segs.push(DiffTrackSegment::new(
                ratio,
                ratio,
                DiffTrackKind::Warning,
                false,
            ));
        }
        self.cached_scrollbar_segments = Arc::from(segs);
    }

    fn refresh_overview_buckets(&mut self, cx: &mut Context<Self>) {
        self.overview_generation = self.overview_generation.wrapping_add(1);
        let generation = self.overview_generation;
        let max_len = self.session.left.len().max(self.session.right.len());

        if max_len <= HEX_ASYNC_OVERVIEW_THRESHOLD_BYTES {
            self.overview_buckets = self.session.compute_overview_buckets(HEX_OVERVIEW_BUCKETS);
            self.has_any_diff = self.overview_buckets.iter().any(|b| b.has_diff());
            self.rebuild_cached_scrollbar_segments();
            return;
        }

        // Large files (> 4 MiB, e.g. 11.4 MB+ PE binaries): scan off the UI thread with zero stutter.
        let snapshot = self.session.overview_snapshot();
        let bg = cx
            .background_executor()
            .spawn(async move { snapshot.compute_overview_buckets(HEX_OVERVIEW_BUCKETS) });
        cx.spawn(async move |this, cx| {
            let buckets = bg.await;
            let _ = this.update(cx, |view, cx| {
                if view.overview_generation == generation {
                    let any_diff = buckets.iter().any(|b| b.has_diff());
                    let prev_diff = view.has_any_diff;
                    let cur_max_len = view.session.left.len().max(view.session.right.len());
                    if cur_max_len <= HEX_EXHAUSTIVE_OVERVIEW_LIMIT_BYTES {
                        view.has_any_diff = any_diff;
                    } else if any_diff {
                        view.has_any_diff = true;
                    }
                    view.overview_buckets = buckets;
                    view.rebuild_cached_scrollbar_segments();
                    if view.has_any_diff != prev_diff {
                        view.emit_status(cx);
                    }
                    cx.notify();
                }
            });
        })
        .detach();
    }

    fn load_sample(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.load_generation = self.load_generation.wrapping_add(1);
        self.nav_generation = self.nav_generation.wrapping_add(1);
        self.search_generation = self.search_generation.wrapping_add(1);
        self.is_loading = false;
        self.saving_side = None;

        let (l, r) = build_elf_sample_pair();
        let l_arc = Arc::new(l);
        let r_arc = Arc::new(r);
        self.session = HexCompareSession::new(
            HexDocument::from_bytes((*l_arc).clone()),
            HexDocument::from_bytes((*r_arc).clone()),
        );
        self.left_backing = HexBackingRef::Memory(l_arc);
        self.right_backing = HexBackingRef::Memory(r_arc);
        self.left_path_input
            .update(cx, |s, cx| s.set_value("build_v1.elf (sample)", window, cx));
        self.right_path_input
            .update(cx, |s, cx| s.set_value("build_v2.elf (sample)", window, cx));
        self.cursor_offset = 0x18; // ELF entry point diff
        self.last_search_hit = None;
        self.status_error = None;
        self.refresh_overview_buckets(cx);
        self.refresh_cursor_inspector(window, cx);
        self.emit_status(cx);
        cx.notify();
    }

    fn swap_sides(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.saving_side.is_some() {
            return;
        }
        self.nav_generation = self.nav_generation.wrapping_add(1);
        self.search_generation = self.search_generation.wrapping_add(1);
        let l = self.left_path_input.read(cx).value().to_string();
        let r = self.right_path_input.read(cx).value().to_string();
        self.left_path_input
            .update(cx, |s, cx| s.set_value(r, window, cx));
        self.right_path_input
            .update(cx, |s, cx| s.set_value(l, window, cx));
        std::mem::swap(&mut self.session.left, &mut self.session.right);
        std::mem::swap(&mut self.left_backing, &mut self.right_backing);
        self.refresh_overview_buckets(cx);
        self.refresh_cursor_inspector(window, cx);
        self.emit_status(cx);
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
        self.nav_generation = self.nav_generation.wrapping_add(1);
        self.search_generation = self.search_generation.wrapping_add(1);
        self.overview_generation = self.overview_generation.wrapping_add(1);
        let load_gen = self.load_generation;
        self.is_loading = true;
        self.saving_side = None;
        self.status_error = None;
        cx.notify();

        let router = self.rt.vfs_router.clone();
        let bpr = self.session.bytes_per_row;
        let mode = self.session.mode;

        let bg = cx.background_executor().spawn(async move {
            let (ld, lb) = load_hex_doc_with_backing(&router, &left_str)?;
            let (rd, rb) = load_hex_doc_with_backing(&router, &right_str)?;
            let mut session = HexCompareSession::new(ld, rd);
            session.set_bytes_per_row(bpr);
            session.set_mode(mode);
            let first_diff = session.first_diff_offset();
            let max_len = session.left.len().max(session.right.len());
            let initial_buckets = if max_len <= HEX_ASYNC_OVERVIEW_THRESHOLD_BYTES {
                Some(session.compute_overview_buckets(HEX_OVERVIEW_BUCKETS))
            } else {
                None
            };
            Ok::<_, String>((session, lb, rb, first_diff, initial_buckets))
        });

        cx.spawn_in(window, async move |this, cx| {
            let result = bg.await;
            let _ = this.update_in(cx, |view, window, cx| {
                if view.load_generation != load_gen {
                    return;
                }
                view.is_loading = false;
                match result {
                    Ok((session, lb, rb, first_diff, initial_buckets)) => {
                        view.session = session;
                        view.left_backing = lb;
                        view.right_backing = rb;
                        view.has_any_diff = first_diff.is_some();
                        view.cursor_offset = first_diff.unwrap_or(0);
                        view.last_search_hit = None;
                        view.status_error = None;
                        if let Some(buckets) = initial_buckets {
                            view.overview_buckets = buckets;
                            view.rebuild_cached_scrollbar_segments();
                        } else {
                            view.overview_buckets.clear();
                            view.rebuild_cached_scrollbar_segments();
                            view.refresh_overview_buckets(cx);
                        }
                        view.scroll_to_offset(view.cursor_offset);
                        view.refresh_cursor_inspector(window, cx);
                        view.emit_status(cx);
                        cx.emit(ViewEvent::LogOperation(format!(
                            "Opened hex compare ({} B vs {} B)",
                            view.session.left.len(),
                            view.session.right.len()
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

    fn select_byte(
        &mut self,
        offset: u64,
        side: HexSide,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.cursor_offset = offset;
        self.cursor_side = side;
        self.refresh_cursor_inspector(window, cx);
        cx.notify();
    }

    fn refresh_cursor_inspector(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.inspector_left = self.session.inspect_at(HexSide::Left, self.cursor_offset);
        self.inspector_right = self.session.inspect_at(HexSide::Right, self.cursor_offset);
        self.inspector = Some(match self.cursor_side {
            HexSide::Left => self.inspector_left.clone(),
            HexSide::Right => self.inspector_right.clone(),
        });

        let cur_hex = self
            .session
            .document(self.cursor_side)
            .byte_at(self.cursor_offset)
            .map(|b| format!("{b:02X}"))
            .unwrap_or_default();
        self.byte_edit_input
            .update(cx, |s, cx| s.set_value(cur_hex, window, cx));
    }

    fn scroll_to_offset(&self, offset: u64) {
        let row = (offset / self.session.bytes_per_row.as_u64()) as usize;
        self.scroll_handle.scroll_to_item(row, ScrollStrategy::Center);
    }

    fn jump_next_diff(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.is_loading || self.saving_side.is_some() {
            return;
        }
        self.nav_generation = self.nav_generation.wrapping_add(1);
        let nav_gen = self.nav_generation;
        let load_gen = self.load_generation;
        let cursor = self.cursor_offset;
        let left_snap = HexDocSnapshot::from_doc(&self.session.left, &self.left_backing);
        let right_snap = HexDocSnapshot::from_doc(&self.session.right, &self.right_backing);
        let bpr = self.session.bytes_per_row;
        let mode = self.session.mode;

        let bg = cx.background_executor().spawn(async move {
            let ld = left_snap.materialize()?;
            let rd = right_snap.materialize()?;
            let mut session = HexCompareSession::new(ld, rd);
            session.set_bytes_per_row(bpr);
            session.set_mode(mode);
            let target = session
                .next_diff_offset(cursor)
                .or_else(|| session.first_diff_offset());
            Ok::<_, String>(target)
        });

        cx.spawn_in(window, async move |this, cx| {
            let result = bg.await;
            let _ = this.update_in(cx, |view, window, cx| {
                if view.nav_generation != nav_gen || view.load_generation != load_gen {
                    return;
                }
                match result {
                    Ok(Some(off)) => {
                        let prev_diff = view.has_any_diff;
                        view.has_any_diff = true;
                        view.cursor_offset = off;
                        view.scroll_to_offset(off);
                        view.refresh_cursor_inspector(window, cx);
                        if !prev_diff {
                            view.emit_status(cx);
                        }
                        cx.notify();
                    }
                    Ok(None) => {
                        let prev_diff = view.has_any_diff;
                        view.has_any_diff = false;
                        if prev_diff {
                            view.emit_status(cx);
                        }
                        cx.emit(ViewEvent::Toast {
                            is_error: false,
                            message: view
                                .rt
                                .i18n()
                                .pick("两个二进制文件完全一致", "Binary files are identical")
                                .into(),
                        });
                    }
                    Err(e) => {
                        cx.emit(ViewEvent::Toast {
                            is_error: true,
                            message: e,
                        });
                    }
                }
            });
        })
        .detach();
    }

    fn jump_prev_diff(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.is_loading || self.saving_side.is_some() {
            return;
        }
        self.nav_generation = self.nav_generation.wrapping_add(1);
        let nav_gen = self.nav_generation;
        let load_gen = self.load_generation;
        let cursor = self.cursor_offset;
        let left_snap = HexDocSnapshot::from_doc(&self.session.left, &self.left_backing);
        let right_snap = HexDocSnapshot::from_doc(&self.session.right, &self.right_backing);
        let bpr = self.session.bytes_per_row;
        let mode = self.session.mode;

        let bg = cx.background_executor().spawn(async move {
            let ld = left_snap.materialize()?;
            let rd = right_snap.materialize()?;
            let mut session = HexCompareSession::new(ld, rd);
            session.set_bytes_per_row(bpr);
            session.set_mode(mode);
            Ok::<_, String>(session.prev_diff_offset(cursor))
        });

        cx.spawn_in(window, async move |this, cx| {
            let result = bg.await;
            let _ = this.update_in(cx, |view, window, cx| {
                if view.nav_generation != nav_gen || view.load_generation != load_gen {
                    return;
                }
                match result {
                    Ok(Some(off)) => {
                        view.has_any_diff = true;
                        view.cursor_offset = off;
                        view.scroll_to_offset(off);
                        view.refresh_cursor_inspector(window, cx);
                        cx.notify();
                    }
                    Ok(None) => {
                        cx.emit(ViewEvent::Toast {
                            is_error: false,
                            message: view
                                .rt
                                .i18n()
                                .pick("已到达首个差异字节", "Already at first difference")
                                .into(),
                        });
                    }
                    Err(e) => {
                        cx.emit(ViewEvent::Toast {
                            is_error: true,
                            message: e,
                        });
                    }
                }
            });
        })
        .detach();
    }

    fn jump_to_input_offset(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let raw = self.offset_input.read(cx).value().trim().to_string();
        if raw.is_empty() {
            return;
        }
        let parsed = if let Some(hex_str) = raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X"))
        {
            u64::from_str_radix(hex_str, 16)
        } else {
            raw.parse::<u64>()
                .or_else(|_| u64::from_str_radix(&raw, 16))
        };

        match parsed {
            Ok(off) => {
                let max_len = self.session.left.len().max(self.session.right.len());
                let clamped = off.min(max_len.saturating_sub(1));
                self.cursor_offset = clamped;
                self.scroll_to_offset(clamped);
                self.refresh_cursor_inspector(window, cx);
                cx.notify();
            }
            Err(_) => {
                cx.emit(ViewEvent::Toast {
                    is_error: true,
                    message: format!("Invalid offset: {raw}"),
                });
            }
        }
    }

    fn run_search(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.is_loading || self.saving_side.is_some() {
            return;
        }
        let raw = self.search_input.read(cx).value().trim().to_string();
        if raw.is_empty() {
            return;
        }
        let query = match self.search_mode {
            SearchInputMode::HexPattern => HexSearchQuery::HexPattern(raw),
            SearchInputMode::Utf8Text => HexSearchQuery::Utf8 {
                text: raw,
                case_sensitive: false,
            },
        };
        let start = self
            .last_search_hit
            .map(|h| h.saturating_add(1))
            .unwrap_or(self.cursor_offset);

        self.search_generation = self.search_generation.wrapping_add(1);
        let search_gen = self.search_generation;
        let load_gen = self.load_generation;
        let side = self.cursor_side;
        let backing = match side {
            HexSide::Left => &self.left_backing,
            HexSide::Right => &self.right_backing,
        };
        let snap = HexDocSnapshot::from_doc(self.session.document(side), backing);

        let bg = cx.background_executor().spawn(async move {
            let doc = snap.materialize()?;
            match search_document(&doc, &query, start) {
                Ok(Some(found)) => Ok(Some(found)),
                Ok(None) if start > 0 => {
                    search_document(&doc, &query, 0).map_err(|e| e.to_string())
                }
                Ok(None) => Ok(None),
                Err(e) => Err(e.to_string()),
            }
        });

        cx.spawn_in(window, async move |this, cx| {
            let result = bg.await;
            let _ = this.update_in(cx, |view, window, cx| {
                if view.search_generation != search_gen || view.load_generation != load_gen {
                    return;
                }
                match result {
                    Ok(Some(found)) => {
                        view.last_search_hit = Some(found);
                        view.cursor_offset = found;
                        view.rebuild_cached_scrollbar_segments();
                        view.scroll_to_offset(found);
                        view.refresh_cursor_inspector(window, cx);
                        cx.notify();
                    }
                    Ok(None) => {
                        view.last_search_hit = None;
                        view.rebuild_cached_scrollbar_segments();
                        cx.emit(ViewEvent::Toast {
                            is_error: false,
                            message: view
                                .rt
                                .i18n()
                                .pick("未找到匹配的字节序列", "Pattern not found")
                                .into(),
                        });
                        cx.notify();
                    }
                    Err(e) => {
                        cx.emit(ViewEvent::Toast {
                            is_error: true,
                            message: e,
                        });
                    }
                }
            });
        })
        .detach();
    }

    fn apply_byte_patch(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.saving_side.is_some() || self.is_loading {
            return;
        }
        let raw = self.byte_edit_input.read(cx).value().trim().to_string();
        let hex_clean = raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X")).unwrap_or(&raw);
        let Ok(byte_val) = u8::from_str_radix(hex_clean, 16) else {
            cx.emit(ViewEvent::Toast {
                is_error: true,
                message: self
                    .rt
                    .i18n()
                    .pick("请输入 00-FF 十六进制字节", "Enter a 00-FF hex byte")
                    .into(),
            });
            return;
        };

        let off = self.cursor_offset;
        let side = self.cursor_side;
        if let Err(e) = self.session.document_mut(side).set_byte(off, byte_val) {
            cx.emit(ViewEvent::Toast {
                is_error: true,
                message: e.to_string(),
            });
            return;
        }
        cx.emit(ViewEvent::LogOperation(format!(
            "Patched {:?} @ 0x{off:08X} = 0x{byte_val:02X}",
            side
        )));
        self.refresh_overview_buckets(cx);
        self.refresh_cursor_inspector(window, cx);
        self.emit_status(cx);
        cx.notify();
    }

    fn copy_row_range(&mut self, from: HexSide, window: &mut Window, cx: &mut Context<Self>) {
        if self.saving_side.is_some() || self.is_loading {
            return;
        }
        let bpr = self.session.bytes_per_row.as_usize();
        let row_start = (self.cursor_offset / bpr as u64) * bpr as u64;
        if let Err(e) = self.session.copy_range(from, row_start, bpr) {
            cx.emit(ViewEvent::Toast {
                is_error: true,
                message: e.to_string(),
            });
            return;
        }
        cx.emit(ViewEvent::LogOperation(format!(
            "Copied {bpr} bytes @ 0x{row_start:08X} {:?} -> {:?}",
            from,
            from.opposite()
        )));
        self.refresh_overview_buckets(cx);
        self.refresh_cursor_inspector(window, cx);
        self.emit_status(cx);
        cx.notify();
    }

    fn save_active_side(&mut self, cx: &mut Context<Self>) {
        if self.saving_side.is_some() || self.is_loading {
            return;
        }
        let side = self.cursor_side;
        let dest: PathBuf = self
            .session
            .document(side)
            .file_path()
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                std::env::temp_dir().join(match side {
                    HexSide::Left => "lovelycompare_left_patched.bin",
                    HexSide::Right => "lovelycompare_right_patched.bin",
                })
            });

        self.save_generation = self.save_generation.wrapping_add(1);
        let save_gen = self.save_generation;
        let load_gen = self.load_generation;
        self.saving_side = Some(side);

        // Move the owned HexDocument onto the background worker so `save_to` can stream,
        // drop its Windows Mmap handle cleanly before atomic swap, and re-map off the UI thread.
        let mut doc = std::mem::replace(
            self.session.document_mut(side),
            HexDocument::from_bytes(Vec::new()),
        );
        cx.notify();

        let bg = cx.background_executor().spawn(async move {
            let res = doc.save_to(&dest).map_err(|e| e.to_string());
            (doc, dest, res)
        });

        cx.spawn(async move |this, cx| {
            let (doc, dest, res) = bg.await;
            let _ = this.update(cx, |view, cx| {
                if view.save_generation == save_gen {
                    view.saving_side = None;
                }
                if view.load_generation != load_gen {
                    if let Err(e) = res {
                        cx.emit(ViewEvent::Toast {
                            is_error: true,
                            message: e,
                        });
                    }
                    cx.notify();
                    return;
                }

                *view.session.document_mut(side) = doc;
                match res {
                    Ok(()) => {
                        match side {
                            HexSide::Left => view.left_backing = HexBackingRef::File(dest.clone()),
                            HexSide::Right => view.right_backing = HexBackingRef::File(dest.clone()),
                        }
                        let msg = format!("Saved binary: {}", dest.display());
                        cx.emit(ViewEvent::LogOperation(msg.clone()));
                        cx.emit(ViewEvent::Toast {
                            is_error: false,
                            message: msg,
                        });
                        view.emit_status(cx);
                    }
                    Err(e) => {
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

    fn emit_status(&self, cx: &mut Context<Self>) {
        let l_len = self.session.left.len();
        let r_len = self.session.right.len();
        let dirty = self.session.left.is_dirty() || self.session.right.is_dirty();
        let patches = self.session.left.patch_count() + self.session.right.patch_count();
        let mode_str = match self.session.mode {
            HexDiffMode::ByteByByte => "Byte",
            HexDiffMode::Resync { .. } => "Resync",
        };
        let summary = format!(
            "Hex · L {} B / R {} B · @0x{:08X} · {}B/row · {}{}",
            l_len,
            r_len,
            self.cursor_offset,
            self.session.bytes_per_row.as_usize(),
            mode_str,
            if patches > 0 {
                format!(" · {patches} patched")
            } else {
                String::new()
            }
        );

        cx.emit(ViewEvent::UpdateStatus {
            tab_id: self.tab_id,
            badge: self.has_any_diff.then(|| "DIFF".into()),
            summary,
            encoding_eol: Some(format!("mmap {}B", self.session.bytes_per_row.as_usize())),
            dirty,
        });

        let sample_rows = self.session.row_window(self.cursor_offset / self.session.bytes_per_row.as_u64(), 6);
        let snippet: Vec<String> = sample_rows
            .iter()
            .filter(|r| r.has_diff)
            .map(|r| {
                format!(
                    "0x{:08X}: L[{}] ({}) | R[{}] ({})",
                    r.left_offset.or(r.right_offset).unwrap_or(0),
                    r.left_hex,
                    r.left_ascii,
                    r.right_hex,
                    r.right_ascii
                )
            })
            .collect();
        cx.emit(ViewEvent::UpdateAiContext {
            label: format!("Hex @ 0x{:08X}", self.cursor_offset),
            diff_text: snippet.join("\n"),
        });
    }

    fn browse_hex_file(&mut self, is_left: bool, window: &Window, cx: &mut Context<Self>) {
        let i18n = self.rt.i18n();
        let title = if is_left {
            i18n.pick("选择左侧二进制文件", "Select Left Binary File")
        } else {
            i18n.pick("选择右侧二进制文件", "Select Right Binary File")
        };
        pick_file_async(title, &[], window, cx, move |this, path, window, cx| {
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
        });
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
                Button::new("hex-browse-left")
                    .ghost()
                    .lc_icon()
                    .icon(IconName::FolderOpen)
                    .tooltip(i18n.t("file.browse"))
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.browse_hex_file(true, window, cx);
                    })),
            )
            .child(
                Button::new("hex-swap")
                    .ghost()
                    .lc_icon()
                    .icon(IconName::ArrowLeftRight)
                    .tooltip(i18n.pick("交换左右路径", "Swap left and right"))
                    .on_click(cx.listener(|this, _, window, cx| this.swap_sides(window, cx))),
            )
            .child(status_dot(c.add_gutter))
            .child(div().flex_1().child(Input::new(&self.right_path_input).small()))
            .child(
                Button::new("hex-browse-right")
                    .ghost()
                    .lc_icon()
                    .icon(IconName::FolderOpen)
                    .tooltip(i18n.t("file.browse"))
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.browse_hex_file(false, window, cx);
                    })),
            )
            .child(
                Button::new("hex-load")
                    .primary()
                    .lc_action()
                    .icon(IconName::RefreshCw)
                    .label(i18n.pick("加载", "Load"))
                    .on_click(cx.listener(|this, _, window, cx| this.load_from_inputs(window, cx))),
            )
            .child(
                Button::new("hex-sample")
                    .ghost()
                    .lc_toolbar()
                    .label(i18n.pick("ELF 示例", "ELF Sample"))
                    .on_click(cx.listener(|this, _, window, cx| this.load_sample(window, cx))),
            )
    }

    fn render_toolbar(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let c = self.rt.colors;
        let i18n = self.rt.i18n();
        let bpr = self.session.bytes_per_row;
        let is_resync = matches!(self.session.mode, HexDiffMode::Resync { .. });
        let active_doc = self.session.document(self.cursor_side);
        let can_undo = active_doc.can_undo();
        let can_redo = active_doc.can_redo();
        let dirty = active_doc.is_dirty();

        v_flex()
            .w_full()
            .bg(c.surface_toolbar)
            // Primary toolbar: Bytes/row, Resync, Diff Jump, Offset, Search
            .child(
                h_flex()
                    .h(px(40.))
                    .w_full()
                    .px(px(8.))
                    .gap(px(6.))
                    .items_center()
                    .child(
                        div()
                            .text_xs()
                            .text_color(c.text_muted)
                            .child(i18n.pick("每行:", "Width:")),
                    )
                    .children([BytesPerRow::B8, BytesPerRow::B16, BytesPerRow::B32].into_iter().map(
                        |w| {
                            let active = w == bpr;
                            Button::new(("bpr", w.as_usize()))
                                .lc_chip()
                                .when(active, |b| b.secondary())
                                .when(!active, |b| b.ghost())
                                .label(format!("{}B", w.as_usize()))
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    this.session.set_bytes_per_row(w);
                                    if matches!(this.session.mode, HexDiffMode::Resync { .. }) {
                                        this.refresh_overview_buckets(cx);
                                    }
                                    this.emit_status(cx);
                                    cx.notify();
                                }))
                        },
                    ))
                    .child(div().w(px(1.)).h(px(16.)).bg(c.border_default))
                    .child(
                        Button::new("hex-resync-toggle")
                            .lc_chip()
                            .when(is_resync, |b| b.secondary())
                            .when(!is_resync, |b| b.ghost())
                            .label(i18n.pick("插入重同步", "Resync Diff"))
                            .on_click(cx.listener(|this, _, _, cx| {
                                let next = if matches!(this.session.mode, HexDiffMode::Resync { .. })
                                {
                                    HexDiffMode::ByteByByte
                                } else {
                                    HexDiffMode::Resync {
                                        lookahead: 256,
                                        min_sync_bytes: 4,
                                    }
                                };
                                this.session.set_mode(next);
                                this.refresh_overview_buckets(cx);
                                this.emit_status(cx);
                                cx.notify();
                            })),
                    )
                    .child(
                        Button::new("hex-prev-diff")
                            .lc_toolbar()
                            .ghost()
                            .icon(IconName::ChevronUp)
                            .label(i18n.pick("上个差异", "Prev"))
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.jump_prev_diff(window, cx);
                            })),
                    )
                    .child(
                        Button::new("hex-next-diff")
                            .lc_toolbar()
                            .ghost()
                            .icon(IconName::ChevronDown)
                            .label(i18n.pick("下个差异", "Next"))
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.jump_next_diff(window, cx);
                            })),
                    )
                    .child(div().w(px(1.)).h(px(16.)).bg(c.border_default))
                    .child(div().w(px(90.)).child(Input::new(&self.offset_input).small()))
                    .child(
                        Button::new("hex-goto")
                            .lc_toolbar()
                            .ghost()
                            .label(i18n.pick("跳转", "Go"))
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.jump_to_input_offset(window, cx);
                            })),
                    )
                    .child(div().flex_1())
                    .child(
                        Button::new("hex-search-mode")
                            .lc_chip()
                            .ghost()
                            .label(match self.search_mode {
                                SearchInputMode::HexPattern => "HEX",
                                SearchInputMode::Utf8Text => "UTF-8",
                            })
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.search_mode = match this.search_mode {
                                    SearchInputMode::HexPattern => SearchInputMode::Utf8Text,
                                    SearchInputMode::Utf8Text => SearchInputMode::HexPattern,
                                };
                                this.last_search_hit = None;
                                this.rebuild_cached_scrollbar_segments();
                                cx.notify();
                            })),
                    )
                    .child(div().w(px(172.)).child(Input::new(&self.search_input).small()))
                    .child(
                        Button::new("hex-find")
                            .lc_toolbar()
                            .secondary()
                            .icon(IconName::Search)
                            .label(i18n.pick("查找", "Find"))
                            .on_click(cx.listener(|this, _, window, cx| this.run_search(window, cx))),
                    ),
            )
            .child(hairline_h(&c))
            // Secondary edit strip: Cursor Offset, Inline Byte Patch, Copy Row, Side Legend, Undo/Redo, Save
            .child(
                h_flex()
                    .h(px(40.))
                    .w_full()
                    .px(px(8.))
                    .gap(px(6.))
                    .items_center()
                    .bg(c.surface_panel)
                    .child(
                        div()
                            .text_xs()
                            .font_family("Cascadia Code")
                            .text_color(c.text_secondary)
                            .child(format!(
                                "@ 0x{:08X} ({})",
                                self.cursor_offset,
                                match self.cursor_side {
                                    HexSide::Left => i18n.pick("左侧", "Left"),
                                    HexSide::Right => i18n.pick("右侧", "Right"),
                                }
                            )),
                    )
                    .child(div().w(px(58.)).child(Input::new(&self.byte_edit_input).small()))
                    .child(
                        Button::new("hex-patch")
                            .lc_action()
                            .primary()
                            .label(i18n.pick("写入字节", "Patch"))
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.apply_byte_patch(window, cx);
                            })),
                    )
                    .child(
                        Button::new("hex-copy-lr")
                            .lc_toolbar()
                            .ghost()
                            .icon(IconName::ArrowRight)
                            .label(i18n.pick("拷至右侧", "Copy to R"))
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.copy_row_range(HexSide::Left, window, cx);
                            })),
                    )
                    .child(
                        Button::new("hex-copy-rl")
                            .lc_toolbar()
                            .ghost()
                            .icon(IconName::ArrowLeft)
                            .label(i18n.pick("拷至左侧", "Copy to L"))
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.copy_row_range(HexSide::Right, window, cx);
                            })),
                    )
                    .child(div().flex_1())
                    // Explicit L/R byte color legend
                    .child(
                        h_flex()
                            .gap(px(5.))
                            .items_center()
                            .child(side_diff_badge_compact(
                                SideDiffStatus::LeftOnly,
                                self.rt.locale,
                                &c,
                            ))
                            .child(side_diff_badge_compact(
                                SideDiffStatus::RightOnly,
                                self.rt.locale,
                                &c,
                            ))
                            .child(side_diff_badge_compact(
                                SideDiffStatus::Modified,
                                self.rt.locale,
                                &c,
                            )),
                    )
                    .child(div().w(px(1.)).h(px(16.)).bg(c.border_default))
                    .child(
                        Button::new("hex-undo")
                            .lc_icon()
                            .ghost()
                            .icon(IconName::Undo2)
                            .tooltip(i18n.pick("撤销", "Undo"))
                            .disabled(!can_undo || self.saving_side.is_some() || self.is_loading)
                            .on_click(cx.listener(|this, _, window, cx| {
                                if this.saving_side.is_some() || this.is_loading {
                                    return;
                                }
                                if this.session.document_mut(this.cursor_side).undo() {
                                    this.refresh_overview_buckets(cx);
                                    this.refresh_cursor_inspector(window, cx);
                                    this.emit_status(cx);
                                    cx.notify();
                                }
                            })),
                    )
                    .child(
                        Button::new("hex-redo")
                            .lc_icon()
                            .ghost()
                            .icon(IconName::Redo2)
                            .tooltip(i18n.pick("重做", "Redo"))
                            .disabled(!can_redo || self.saving_side.is_some() || self.is_loading)
                            .on_click(cx.listener(|this, _, window, cx| {
                                if this.saving_side.is_some() || this.is_loading {
                                    return;
                                }
                                if this.session.document_mut(this.cursor_side).redo() {
                                    this.refresh_overview_buckets(cx);
                                    this.refresh_cursor_inspector(window, cx);
                                    this.emit_status(cx);
                                    cx.notify();
                                }
                            })),
                    )
                    .child(
                        Button::new("hex-save")
                            .lc_action()
                            .when(dirty, |b| b.primary())
                            .when(!dirty, |b| b.secondary())
                            .disabled(self.saving_side.is_some() || self.is_loading)
                            .icon(IconName::Save)
                            .label(if self.saving_side.is_some() {
                                i18n.pick("保存中...", "Saving...")
                            } else if dirty {
                                i18n.pick("保存*", "Save*")
                            } else {
                                i18n.pick("保存", "Save")
                            })
                            .on_click(cx.listener(|this, _, _, cx| this.save_active_side(cx))),
                    ),
            )
    }

    fn render_hex_rows_range(&self, range: Range<usize>, cx: &mut Context<Self>) -> Vec<AnyElement> {
        let mut out = Vec::with_capacity(range.len());
        let start = range.start as u64;
        let rows = self.session.row_window(start, range.len());
        for row in rows {
            out.push(self.render_hex_row(row, cx));
        }
        out
    }

    fn render_hex_row(&self, row: HexRow, cx: &mut Context<Self>) -> AnyElement {
        let c = self.rt.colors;
        let bpr = self.session.bytes_per_row.as_usize();
        let base_off = row.left_offset.or(row.right_offset).unwrap_or(row.row_index * bpr as u64);
        let row_bg = if row.has_diff {
            c.surface_panel
        } else {
            c.surface_editor
        };

        let left_patches = self.session.left.patches();
        let right_patches = self.session.right.patches();

        let render_byte_strip = |side: HexSide,
                                 bytes: &[Option<u8>],
                                 row_off_opt: Option<u64>,
                                 statuses: &[HexByteStatus],
                                 patches: &std::collections::BTreeMap<u64, u8>| {
            let strip_base = row_off_opt.unwrap_or(base_off);
            let mut elems = Vec::with_capacity(bytes.len());
            for (col, (&byte_opt, &st)) in bytes.iter().zip(statuses.iter()).enumerate() {
                let off = strip_base + col as u64;
                let is_cursor = self.cursor_offset == off && self.cursor_side == side;
                let is_peer_cursor = self.cursor_offset == off && self.cursor_side != side;
                let is_patched = patches.contains_key(&off);

                let (bg, fg) = if is_cursor {
                    (c.accent, c.accent_fg)
                } else if is_peer_cursor {
                    (c.selection_bg, c.text_primary)
                } else {
                    match st {
                        HexByteStatus::Equal => (row_bg, c.text_primary),
                        HexByteStatus::Modified => (c.mod_word, c.mod_fg),
                        HexByteStatus::LeftOnly | HexByteStatus::Deleted => (c.del_word, c.del_fg),
                        HexByteStatus::RightOnly | HexByteStatus::Inserted => (c.add_word, c.add_fg),
                    }
                };

                let label = byte_opt
                    .map(|b| format!("{b:02X}"))
                    .unwrap_or_else(|| "  ".into());

                let side_bit: usize = match side {
                    HexSide::Left => 0,
                    HexSide::Right => 1,
                };
                let elem_id = ((row.row_index as usize).wrapping_mul(128)) + col * 2 + side_bit;

                let mid_gap = if col + 1 < bpr && (col == 7 || col == 15 || col == 23) {
                    px(4.)
                } else {
                    px(0.)
                };

                elems.push(
                    div()
                        .id(("hex-b", elem_id))
                        .w(px(17.5))
                        .h(px(20.))
                        .mr(mid_gap)
                        .flex_shrink_0()
                        .rounded(px(2.))
                        .flex()
                        .items_center()
                        .justify_center()
                        .cursor_pointer()
                        .bg(bg)
                        .when(is_patched && !is_cursor, |d| {
                            d.border_1().border_color(c.accent)
                        })
                        .text_size(px(10.5))
                        .font_family("Cascadia Code")
                        .text_color(fg)
                        .child(label)
                        .on_click(cx.listener(move |this, _, window, cx| {
                            this.select_byte(off, side, window, cx);
                        })),
                );
            }
            elems
        };

        h_flex()
            .h(px(HEX_ROW_HEIGHT_PX))
            .w_full()
            .items_center()
            .bg(row_bg)
            .border_b_1()
            .border_color(c.border_subtle)
            // Offset gutter (compact 66px for 8 hex digits)
            .child(
                div()
                    .w(px(66.))
                    .h_full()
                    .px(px(5.))
                    .flex_shrink_0()
                    .flex()
                    .items_center()
                    .bg(c.surface_gutter)
                    .border_r_1()
                    .border_color(c.border_default)
                    .text_size(px(10.5))
                    .font_family("Cascadia Code")
                    .text_color(if row.has_diff { c.mod_fg } else { c.text_muted })
                    .child(format!("{base_off:08X}")),
            )
            // Left Hex + ASCII
            .child(
                h_flex()
                    .flex_1()
                    .min_w_0()
                    .h_full()
                    .px(px(3.))
                    .items_center()
                    .overflow_hidden()
                    .children(render_byte_strip(
                        HexSide::Left,
                        &row.left_bytes,
                        row.left_offset,
                        &row.statuses,
                        left_patches,
                    ))
                    .child(
                        div()
                            .ml(px(3.))
                            .pl(px(4.))
                            .flex_1()
                            .min_w_0()
                            .border_l_1()
                            .border_color(c.border_subtle)
                            .text_size(px(10.5))
                            .font_family("Cascadia Code")
                            .text_color(c.text_secondary)
                            .truncate()
                            .child(row.left_ascii),
                    ),
            )
            .child(hairline_v(&c))
            // Right Hex + ASCII
            .child(
                h_flex()
                    .flex_1()
                    .min_w_0()
                    .h_full()
                    .px(px(3.))
                    .items_center()
                    .overflow_hidden()
                    .children(render_byte_strip(
                        HexSide::Right,
                        &row.right_bytes,
                        row.right_offset,
                        &row.statuses,
                        right_patches,
                    ))
                    .child(
                        div()
                            .ml(px(3.))
                            .pl(px(4.))
                            .flex_1()
                            .min_w_0()
                            .border_l_1()
                            .border_color(c.border_subtle)
                            .text_size(px(10.5))
                            .font_family("Cascadia Code")
                            .text_color(c.text_secondary)
                            .truncate()
                            .child(row.right_ascii),
                    ),
            )
            .into_any_element()
    }

    fn render_data_inspector(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let c = self.rt.colors;
        let i18n = self.rt.i18n();
        let l = &self.inspector_left;
        let r = &self.inspector_right;

        let fmt_opt = |v: Option<String>| v.unwrap_or_else(|| "—".into());

        let rows: Vec<(&'static str, String, String)> = vec![
            ("Binary", fmt_opt(l.binary_bits.clone()), fmt_opt(r.binary_bits.clone())),
            ("u8", opt_disp(l.u8_val), opt_disp(r.u8_val)),
            ("i8", opt_disp(l.i8_val), opt_disp(r.i8_val)),
            ("u16 LE", opt_disp(l.u16_le), opt_disp(r.u16_le)),
            ("u16 BE", opt_disp(l.u16_be), opt_disp(r.u16_be)),
            ("i16 LE", opt_disp(l.i16_le), opt_disp(r.i16_le)),
            ("i16 BE", opt_disp(l.i16_be), opt_disp(r.i16_be)),
            ("u32 LE", opt_disp(l.u32_le), opt_disp(r.u32_le)),
            ("u32 BE", opt_disp(l.u32_be), opt_disp(r.u32_be)),
            ("i32 LE", opt_disp(l.i32_le), opt_disp(r.i32_le)),
            ("i32 BE", opt_disp(l.i32_be), opt_disp(r.i32_be)),
            ("u64 LE", opt_disp(l.u64_le), opt_disp(r.u64_le)),
            ("u64 BE", opt_disp(l.u64_be), opt_disp(r.u64_be)),
            ("i64 LE", opt_disp(l.i64_le), opt_disp(r.i64_le)),
            ("i64 BE", opt_disp(l.i64_be), opt_disp(r.i64_be)),
            ("f32 LE", opt_float32(l.f32_le), opt_float32(r.f32_le)),
            ("f32 BE", opt_float32(l.f32_be), opt_float32(r.f32_be)),
            ("f64 LE", opt_float64(l.f64_le), opt_float64(r.f64_le)),
            ("f64 BE", opt_float64(l.f64_be), opt_float64(r.f64_be)),
            ("UTF-8", l.utf8_preview.clone(), r.utf8_preview.clone()),
            ("UTF-16 LE", fmt_opt(l.utf16_le.clone()), fmt_opt(r.utf16_le.clone())),
            ("UTF-16 BE", fmt_opt(l.utf16_be.clone()), fmt_opt(r.utf16_be.clone())),
        ];

        v_flex()
            .w(px(224.))
            .h_full()
            .flex_shrink_0()
            .bg(c.surface_sidebar)
            .child(
                h_flex()
                    .h(px(28.))
                    .w_full()
                    .px(px(8.))
                    .items_center()
                    .justify_between()
                    .bg(c.surface_panel)
                    .child(
                        h_flex()
                            .gap(px(5.))
                            .items_center()
                            .child(icon_14(IconName::Binary, c.accent))
                            .child(
                                div()
                                    .text_xs()
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(c.text_primary)
                                    .child(i18n.pick("多端序解析", "Data Inspector")),
                            ),
                    )
                    .child(
                        div()
                            .text_size(px(11.))
                            .font_family("Cascadia Code")
                            .text_color(c.accent)
                            .child(format!("0x{:08X}", self.cursor_offset)),
                    ),
            )
            .child(hairline_h(&c))
            .child(
                h_flex()
                    .h(px(26.))
                    .w_full()
                    .pl(px(6.))
                    .gap(px(4.))
                    .items_center()
                    .bg(c.surface_toolbar)
                    .child(
                        div()
                            .w(px(58.))
                            .text_xs()
                            .text_color(c.text_muted)
                            .child(i18n.pick("类型", "Type")),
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
                    )
                    .child(div().w(px(SLIM_SCROLLBAR_WIDTH_PX)).flex_shrink_0()),
            )
            .child(hairline_h(&c))
            .child(
                h_flex()
                    .flex_1()
                    .min_h_0()
                    .w_full()
                    .overflow_hidden()
                    .child(
                        v_flex()
                            .id("hex-inspector-scroll")
                            .flex_1()
                            .min_w_0()
                            .h_full()
                            .overflow_y_scroll()
                            .track_scroll(&self.inspector_scroll)
                            .children(rows.into_iter().map(|(label, lv, rv)| {
                                let differs = lv != rv;
                                h_flex()
                                    .min_h(px(24.))
                                    .w_full()
                                    .px(px(6.))
                                    .py(px(2.))
                                    .gap(px(4.))
                                    .items_center()
                                    .bg(if differs { c.mod_bg } else { c.surface_sidebar })
                                    .border_b_1()
                                    .border_color(c.border_subtle)
                                    .child(
                                        div()
                                            .w(px(58.))
                                            .flex_shrink_0()
                                            .text_size(px(10.5))
                                            .font_family("Cascadia Code")
                                            .text_color(c.text_secondary)
                                            .child(label),
                                    )
                                    .child(
                                        div()
                                            .flex_1()
                                            .min_w_0()
                                            .text_size(px(10.5))
                                            .font_family("Cascadia Code")
                                            .text_color(if differs {
                                                c.del_fg
                                            } else {
                                                c.text_primary
                                            })
                                            .truncate()
                                            .child(lv),
                                    )
                                    .child(
                                        div()
                                            .flex_1()
                                            .min_w_0()
                                            .text_size(px(10.5))
                                            .font_family("Cascadia Code")
                                            .text_color(if differs {
                                                c.add_fg
                                            } else {
                                                c.text_primary
                                            })
                                            .truncate()
                                            .child(rv),
                                    )
                            })),
                    )
                    .child(render_scroll_handle_bar(
                        "hex-inspector-scrollbar",
                        &self.inspector_scroll,
                        &self.inspector_scrollbar_state,
                        &c,
                        cx,
                    )),
            )
    }
}

impl Render for HexView {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let c = self.rt.colors;
        let total_rows = self.session.total_rows().min(usize::MAX as u64) as usize;
        let bpr = self.session.bytes_per_row.as_usize();
        let max_len = self.session.left.len().max(self.session.right.len());

        let scrollbar_segments = Arc::clone(&self.cached_scrollbar_segments);
        let cursor_ratio = (max_len > 0)
            .then(|| (self.cursor_offset as f64 / max_len as f64).clamp(0.0, 1.0) as f32);

        let render_col_header = |side_dot: Hsla, ascii_label: &'static str| {
            h_flex()
                .flex_1()
                .min_w_0()
                .h_full()
                .px(px(3.))
                .items_center()
                .overflow_hidden()
                .children((0..bpr).map(|col| {
                    let mid_gap = if col + 1 < bpr && (col == 7 || col == 15 || col == 23) {
                        px(4.)
                    } else {
                        px(0.)
                    };
                    div()
                        .w(px(17.5))
                        .mr(mid_gap)
                        .flex_shrink_0()
                        .text_center()
                        .text_size(px(10.5))
                        .font_family("Cascadia Code")
                        .text_color(c.text_muted)
                        .child(format!("{col:02X}"))
                }))
                .child(
                    h_flex()
                        .ml(px(3.))
                        .pl(px(4.))
                        .flex_1()
                        .min_w_0()
                        .gap(px(4.))
                        .items_center()
                        .border_l_1()
                        .border_color(c.border_subtle)
                        .child(status_dot(side_dot))
                        .child(
                            div()
                                .text_size(px(10.5))
                                .font_family("Cascadia Code")
                                .text_color(c.text_secondary)
                                .truncate()
                                .child(ascii_label),
                        ),
                )
        };

        v_flex()
            .size_full()
            .bg(c.surface_editor)
            .overflow_hidden()
            .child(self.render_path_bar(cx))
            .child(hairline_h(&c))
            .child(self.render_toolbar(cx))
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
                    .min_h_0()
                    .overflow_hidden()
                    // Left/Center Virtualized Hex + ASCII Pane + Wide Diff-Overview Scrollbar
                    .child(
                        v_flex()
                            .flex_1()
                            .min_w_0()
                            .h_full()
                            .overflow_hidden()
                            .child(
                                h_flex()
                                    .h(px(28.))
                                    .w_full()
                                    .bg(c.surface_panel)
                                    .items_center()
                                    .child(
                                        div()
                                            .w(px(66.))
                                            .h_full()
                                            .px(px(5.))
                                            .flex_shrink_0()
                                            .flex()
                                            .items_center()
                                            .border_r_1()
                                            .border_color(c.border_default)
                                            .text_size(px(10.5))
                                            .font_family("Cascadia Code")
                                            .text_color(c.text_muted)
                                            .child("Offset"),
                                    )
                                    .child(render_col_header(c.del_gutter, "ASCII (L)"))
                                    .child(hairline_v(&c))
                                    .child(render_col_header(c.add_gutter, "ASCII (R)"))
                                    .child(diff_scrollbar_header_cap(&c)),
                            )
                            .child(hairline_h(&c))
                            .child(
                                h_flex()
                                    .flex_1()
                                    .w_full()
                                    .min_h_0()
                                    .overflow_hidden()
                                    .child(
                                        div().flex_1().min_w_0().h_full().overflow_hidden().child(
                                            uniform_list(
                                                "lc-hex-grid",
                                                total_rows,
                                                cx.processor(
                                                    |this, range: Range<usize>, _window, cx| {
                                                        this.render_hex_rows_range(range, cx)
                                                    },
                                                ),
                                            )
                                            .track_scroll(&self.scroll_handle)
                                            .size_full(),
                                        ),
                                    )
                                    .child(render_diff_scrollbar(
                                        "hex-diff-scrollbar",
                                        &self.scroll_handle,
                                        &self.scrollbar_state,
                                        total_rows,
                                        HEX_ROW_HEIGHT_PX,
                                        scrollbar_segments,
                                        cursor_ratio,
                                        &c,
                                        cx,
                                    )),
                            ),
                    )
                    .child(hairline_v(&c))
                    // Right Multi-Endian Data Inspector
                    .child(self.render_data_inspector(cx)),
            )
    }
}

fn opt_disp<T: std::fmt::Display>(v: Option<T>) -> String {
    v.map(|x| x.to_string()).unwrap_or_else(|| "—".into())
}

fn opt_float32(v: Option<f32>) -> String {
    match v {
        Some(x) if x.is_finite() => format!("{x:.5}"),
        Some(x) => format!("{x}"),
        None => "—".into(),
    }
}

fn opt_float64(v: Option<f64>) -> String {
    match v {
        Some(x) if x.is_finite() => format!("{x:.6}"),
        Some(x) => format!("{x}"),
        None => "—".into(),
    }
}

fn load_hex_doc_with_backing(
    router: &VfsRouter,
    raw: &str,
) -> Result<(HexDocument, HexBackingRef), String> {
    if raw.is_empty() {
        return Ok((HexDocument::from_bytes(Vec::new()), HexBackingRef::Empty));
    }
    let uri = VfsUri::parse(raw).map_err(|e| format!("{raw}: {e}"))?;
    if let Some(local) = uri.local_path() {
        let path = local.to_path_buf();
        let doc = HexDocument::open_file(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        return Ok((doc, HexBackingRef::File(path)));
    }
    let bytes = router
        .read_bytes(&uri)
        .map_err(|e| format!("{}: {e}", uri.display_short()))?;
    let arc_bytes = Arc::new(bytes);
    let doc = HexDocument::from_bytes((*arc_bytes).clone());
    Ok((doc, HexBackingRef::Memory(arc_bytes)))
}

/// Build a realistic 512-byte ELF64 binary sample pair with header differences,
/// IEEE-754 floats, UTF-8/UTF-16 tags, and a mid-file shifted payload for Resync Diff.
fn build_elf_sample_pair() -> (Vec<u8>, Vec<u8>) {
    let mut left = vec![0u8; 512];
    // ELF64 Magic & Header
    left[0..4].copy_from_slice(&[0x7F, b'E', b'L', b'F']);
    left[4] = 2; // 64-bit
    left[5] = 1; // Little-Endian
    left[6] = 1; // ELF v1
    left[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    left[18..20].copy_from_slice(&0x003Eu16.to_le_bytes()); // EM_X86_64
    left[20..24].copy_from_slice(&1u32.to_le_bytes()); // EV_CURRENT
    left[24..32].copy_from_slice(&0x0000_0000_0040_1000u64.to_le_bytes()); // e_entry
    left[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
    left[40..48].copy_from_slice(&0x0180u64.to_le_bytes()); // e_shoff

    // Embedded IEEE-754 constants at 0x40
    left[0x40..0x44].copy_from_slice(&3.1415927f32.to_le_bytes());
    left[0x48..0x50].copy_from_slice(&2.718281828459045f64.to_le_bytes());

    // Embedded UTF-8 build string at 0x60
    let tag_l = b"LovelyCompare Engine v1.0.0\0";
    left[0x60..0x60 + tag_l.len()].copy_from_slice(tag_l);

    // Embedded UTF-16 LE label "WIN64" at 0x80
    for (i, ch) in "WIN64".encode_utf16().enumerate() {
        left[0x80 + i * 2..0x82 + i * 2].copy_from_slice(&ch.to_le_bytes());
    }

    // Machine-code-like payload pattern at 0xA0..0x180
    for i in 0xA0..0x180usize {
        left[i] = ((i.wrapping_mul(17) ^ 0x5A) & 0xFF) as u8;
    }

    // Section table signature at 0x180
    let shdr = b".text\0.rodata\0.data\0.bss\0.shstrtab\0";
    left[0x180..0x180 + shdr.len()].copy_from_slice(shdr);

    // Construct right binary with targeted, realistic differences:
    let mut right = left.clone();
    // 1. Entry point shifted by +0x80
    right[24..32].copy_from_slice(&0x0000_0000_0040_1080u64.to_le_bytes());
    // 2. Float constant bumped to 6.2831855 (2*pi)
    right[0x40..0x44].copy_from_slice(&6.2831855f32.to_le_bytes());
    // 3. Version string updated to v1.1.0
    let tag_r = b"LovelyCompare Engine v1.1.0\0";
    right[0x60..0x60 + tag_r.len()].copy_from_slice(tag_r);
    // 4. Patch 4 bytes inside .text payload at 0xB4
    right[0xB4..0xB8].copy_from_slice(&[0x90, 0x90, 0xCC, 0xC3]);

    (left, right)
}
