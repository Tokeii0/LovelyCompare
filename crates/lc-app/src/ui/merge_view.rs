//! Flagship 3-Way Text Merge View (`MergeView`) built on GPUI Kit 1.1.
//!
//! Features:
//! - Real 3-way file/VFS loading (`Left` / `Base` / `Right` / `Output`) with realistic
//!   preloaded `scheduler.rs` conflict sample when opened empty.
//! - Top synchronized 3-pane diff view (`Left` | `Base` | `Right`) separating auto-merged
//!   `Clean` regions (`Base`, `Left`, `Right`, `BothIdentical`) from interactive `Conflict` blocks.
//! - Per-conflict one-click resolution: `Take Left`, `Take Right`, `L+R`, `R+L`, `Take Base`,
//!   and `AI 建议` (`ViewEvent::RequestAiMergeAdvice` -> `apply_ai_suggestion`).
//! - Unresolved conflict counter, Prev/Next conflict navigation, live editable bottom Output
//!   `Textarea`, and unresolved-conflict guard before saving (`git mergetool` ready).

use std::cell::Cell;
use std::path::PathBuf;
use std::rc::Rc;

use gpui_kit::assets::IconName;
use gpui_kit::component::button::{Button, ButtonVariants as _};
use gpui_kit::component::input::{Input, InputEvent, InputState, Textarea, TextareaState};
use gpui_kit::component::{Disableable as _, Sizable as _, h_flex, v_flex};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;
use lc_core::{SessionProfile, VfsUri};
use lc_diff::{
    ConflictRegion, LineEnding, MergeOrigin, MergeRegion, MergeResult, ResolveChoice, SyntaxSpan,
    TextEncoding, decode_bytes, detect_language, encode_text, highlight_text, merge_three_way,
};
use lc_vfs::{VfsProvider as _, VfsRouter};
use uuid::Uuid;

use crate::theme::DiffThemeColors;
use crate::ui::diff_scrollbar::{
    DiffScrollbarState, DiffTrackKind, DiffTrackSegment, diff_scrollbar_header_cap,
    render_scroll_handle_diff_bar,
};
use crate::ui::file_picker::{pick_file_async, save_file_async};
use crate::ui::syntax_render::{build_styled_code_line, language_display_name};
use crate::ui::view_bridge::{ViewEvent, ViewRuntimeContext};
use crate::ui::{
    LcButtonExt as _, SideDiffStatus, hairline_h, hairline_v, icon_14, side_diff_badge_compact,
    status_dot,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MergePathSlot {
    Left,
    Base,
    Right,
    Output,
}

pub struct MergeView {
    pub tab_id: Uuid,
    pub profile: SessionProfile,
    pub rt: ViewRuntimeContext,
    pub last_merge: Option<MergeResult>,
    pub last_ai_suggestion: Option<(usize, String)>,

    left_path_input: Entity<InputState>,
    base_path_input: Entity<InputState>,
    right_path_input: Entity<InputState>,
    output_path_input: Entity<InputState>,
    output_editor: Entity<TextareaState>,

    left_text: String,
    base_text: String,
    right_text: String,
    output_encoding: TextEncoding,
    output_eol: LineEnding,

    syntax_enabled: bool,
    language_id: String,
    left_syntax: Vec<Vec<SyntaxSpan>>,
    base_syntax: Vec<Vec<SyntaxSpan>>,
    right_syntax: Vec<Vec<SyntaxSpan>>,

    active_conflict_id: Option<usize>,
    dirty: bool,
    confirm_save_with_conflicts: bool,
    ai_loading_conflict: Option<usize>,
    pending_output_sync: Option<String>,
    suppress_editor_change: Rc<Cell<bool>>,
    is_sample: bool,
    top_scroll: ScrollHandle,
    top_scrollbar_state: DiffScrollbarState,

    _subscriptions: Vec<Subscription>,
}

impl EventEmitter<ViewEvent> for MergeView {}

impl MergeView {
    pub fn new(
        tab_id: Uuid,
        profile: SessionProfile,
        rt: ViewRuntimeContext,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let l_uri = profile.left.as_ref().map(ToString::to_string).unwrap_or_default();
        let b_uri = profile.base.as_ref().map(ToString::to_string).unwrap_or_default();
        let r_uri = profile.right.as_ref().map(ToString::to_string).unwrap_or_default();
        let o_uri = profile.output.as_ref().map(ToString::to_string).unwrap_or_default();

        let left_path_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("Left (Ours)")
                .default_value(l_uri)
        });
        let base_path_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("Base (Ancestor)")
                .default_value(b_uri)
        });
        let right_path_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("Right (Theirs)")
                .default_value(r_uri)
        });
        let output_path_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("Merged output file path...")
                .default_value(o_uri)
        });

        let (left_text, base_text, right_text, encoding, eol, is_sample, load_err) =
            if profile.left.is_some() || profile.base.is_some() || profile.right.is_some() {
                let (l, b, r, enc, eol, err) = Self::read_three_way_docs(&profile);
                (l, b, r, enc, eol, false, err)
            } else {
                (
                    SAMPLE_MERGE_LEFT.to_string(),
                    SAMPLE_MERGE_BASE.to_string(),
                    SAMPLE_MERGE_RIGHT.to_string(),
                    TextEncoding::Utf8,
                    LineEnding::Lf,
                    true,
                    None,
                )
            };

        let merge = merge_three_way(&left_text, &base_text, &right_text);
        let initial_output = merge.render_output();
        let first_conflict = merge.next_unresolved_conflict(None);

        let output_editor = cx.new(|cx| TextareaState::new(window, cx).default_value(initial_output));
        let suppress_editor_change = Rc::new(Cell::new(false));

        let suppress_clone = suppress_editor_change.clone();
        let sub_output = cx.subscribe_in(
            &output_editor,
            window,
            move |this, state, ev: &InputEvent, _window, cx| {
                if matches!(ev, InputEvent::Change) && !suppress_clone.get() {
                    let val = state.read(cx).value().to_string();
                    if let Some(m) = this.last_merge.as_mut() {
                        m.set_custom_output(val);
                    }
                    this.dirty = true;
                    this.emit_status(cx);
                    cx.notify();
                }
            },
        );

        let sub_l = cx.subscribe_in(&left_path_input, window, |this, _, ev: &InputEvent, w, cx| {
            if matches!(ev, InputEvent::PressEnter { .. }) {
                this.load_from_inputs(w, cx);
            }
        });
        let sub_b = cx.subscribe_in(&base_path_input, window, |this, _, ev: &InputEvent, w, cx| {
            if matches!(ev, InputEvent::PressEnter { .. }) {
                this.load_from_inputs(w, cx);
            }
        });
        let sub_r = cx.subscribe_in(&right_path_input, window, |this, _, ev: &InputEvent, w, cx| {
            if matches!(ev, InputEvent::PressEnter { .. }) {
                this.load_from_inputs(w, cx);
            }
        });

        let mut view = Self {
            tab_id,
            profile,
            rt,
            last_merge: Some(merge),
            last_ai_suggestion: None,
            left_path_input,
            base_path_input,
            right_path_input,
            output_path_input,
            output_editor,
            left_text,
            base_text,
            right_text,
            output_encoding: encoding,
            output_eol: eol,
            syntax_enabled: true,
            language_id: "plain".into(),
            left_syntax: Vec::new(),
            base_syntax: Vec::new(),
            right_syntax: Vec::new(),
            active_conflict_id: first_conflict,
            dirty: false,
            confirm_save_with_conflicts: false,
            ai_loading_conflict: None,
            pending_output_sync: None,
            suppress_editor_change,
            is_sample,
            top_scroll: ScrollHandle::new(),
            top_scrollbar_state: DiffScrollbarState::new(),
            _subscriptions: vec![sub_output, sub_l, sub_b, sub_r],
        };
        view.recompute_syntax();

        cx.spawn(async move |this, cx| {
            let _ = this.update(cx, |this, cx| {
                this.emit_status(cx);
                this.emit_ai_context(cx);
                if let Some(err) = load_err {
                    cx.emit(ViewEvent::Toast {
                        is_error: true,
                        message: err,
                    });
                }
            });
        })
        .detach();

        view
    }

    pub fn sync_runtime(&mut self, rt: ViewRuntimeContext, cx: &mut Context<Self>) {
        self.rt = rt;
        cx.notify();
    }

    /// Update either the Left (`is_right = false`) or Right (`is_right = true`) merge path in place
    /// and re-run 3-way merge immediately.
    pub fn set_side_path(
        &mut self,
        is_right: bool,
        path: PathBuf,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let uri = VfsUri::from_local_path(&path);
        let display = uri.to_string();
        if is_right {
            self.profile.right = Some(uri);
            self.right_path_input
                .update(cx, |s, cx| s.set_value(display, window, cx));
        } else {
            self.profile.left = Some(uri);
            self.left_path_input
                .update(cx, |s, cx| s.set_value(display, window, cx));
        }
        self.load_from_inputs(window, cx);
    }

    /// Replace both Left and Right merge paths in place and re-run 3-way merge once.
    pub fn set_both_paths(
        &mut self,
        left: PathBuf,
        right: PathBuf,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let left_uri = VfsUri::from_local_path(&left);
        let right_uri = VfsUri::from_local_path(&right);
        let left_display = left_uri.to_string();
        let right_display = right_uri.to_string();
        self.profile.left = Some(left_uri);
        self.profile.right = Some(right_uri);
        self.left_path_input
            .update(cx, |s, cx| s.set_value(left_display, window, cx));
        self.right_path_input
            .update(cx, |s, cx| s.set_value(right_display, window, cx));
        self.load_from_inputs(window, cx);
    }

    /// Receive a manual AI conflict resolution suggestion from the shell and apply it cleanly.
    pub fn apply_ai_suggestion(
        &mut self,
        conflict_id: usize,
        code: String,
        cx: &mut Context<Self>,
    ) {
        self.ai_loading_conflict = None;
        self.last_ai_suggestion = Some((conflict_id, code.clone()));
        if let Some(merge) = self.last_merge.as_mut() {
            if merge.resolve(conflict_id, ResolveChoice::Custom(code)).is_ok() {
                let rendered = merge.render_output();
                self.pending_output_sync = Some(rendered);
                self.dirty = true;
                self.confirm_save_with_conflicts = false;
                self.active_conflict_id = merge
                    .next_unresolved_conflict(Some(conflict_id))
                    .or_else(|| merge.next_unresolved_conflict(None));
            }
        }
        self.emit_status(cx);
        self.emit_ai_context(cx);
        cx.notify();
    }

    fn read_three_way_docs(
        profile: &SessionProfile,
    ) -> (
        String,
        String,
        String,
        TextEncoding,
        LineEnding,
        Option<String>,
    ) {
        let router = VfsRouter::new();
        let mut errors = Vec::new();
        let mut detected_enc = TextEncoding::Utf8;
        let mut detected_eol = LineEnding::Lf;

        let mut read_one = |label: &str, uri: Option<&VfsUri>, capture_meta: bool| -> String {
            let Some(u) = uri else {
                return String::new();
            };
            match router.read_bytes(u) {
                Ok(bytes) => {
                    let dec = decode_bytes(&bytes, None);
                    if capture_meta {
                        detected_enc = dec.encoding;
                        detected_eol = dec.line_ending;
                    }
                    dec.text
                }
                Err(err) => {
                    errors.push(format!("{label}: {err}"));
                    String::new()
                }
            }
        };

        let base = read_one("Base", profile.base.as_ref(), true);
        let left = read_one("Left", profile.left.as_ref(), profile.base.is_none());
        let right = read_one("Right", profile.right.as_ref(), false);
        let err = if errors.is_empty() {
            None
        } else {
            Some(errors.join(" | "))
        };
        (left, base, right, detected_enc, detected_eol, err)
    }

    fn load_from_inputs(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let i18n = self.rt.i18n();
        let parse_opt = |raw: &str| -> Result<Option<VfsUri>, String> {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                Ok(None)
            } else {
                VfsUri::parse(trimmed).map(Some).map_err(|e| e.to_string())
            }
        };

        let left_raw = self.left_path_input.read(cx).value().to_string();
        let base_raw = self.base_path_input.read(cx).value().to_string();
        let right_raw = self.right_path_input.read(cx).value().to_string();
        let out_raw = self.output_path_input.read(cx).value().to_string();

        let (l_uri, b_uri, r_uri, o_uri) = match (
            parse_opt(&left_raw),
            parse_opt(&base_raw),
            parse_opt(&right_raw),
            parse_opt(&out_raw),
        ) {
            (Ok(l), Ok(b), Ok(r), Ok(o)) => (l, b, r, o),
            (Err(e), _, _, _) | (_, Err(e), _, _) | (_, _, Err(e), _) | (_, _, _, Err(e)) => {
                cx.emit(ViewEvent::Toast {
                    is_error: true,
                    message: format!("URI parse error: {e}"),
                });
                return;
            }
        };

        self.profile.left = l_uri;
        self.profile.base = b_uri;
        self.profile.right = r_uri;
        self.profile.output = o_uri;

        if self.profile.left.is_none() && self.profile.base.is_none() && self.profile.right.is_none()
        {
            self.left_text = SAMPLE_MERGE_LEFT.into();
            self.base_text = SAMPLE_MERGE_BASE.into();
            self.right_text = SAMPLE_MERGE_RIGHT.into();
            self.output_encoding = TextEncoding::Utf8;
            self.output_eol = LineEnding::Lf;
            self.is_sample = true;
        } else {
            let (l, b, r, enc, eol, err) = Self::read_three_way_docs(&self.profile);
            self.left_text = l;
            self.base_text = b;
            self.right_text = r;
            self.output_encoding = enc;
            self.output_eol = eol;
            self.is_sample = false;
            if let Some(err_msg) = err {
                cx.emit(ViewEvent::Toast {
                    is_error: true,
                    message: err_msg,
                });
            }
        }

        let merge = merge_three_way(&self.left_text, &self.base_text, &self.right_text);
        let rendered = merge.render_output();
        self.active_conflict_id = merge.next_unresolved_conflict(None);
        self.last_merge = Some(merge);
        self.recompute_syntax();
        self.dirty = false;
        self.confirm_save_with_conflicts = false;
        self.sync_output_editor_now(rendered, window, cx);
        self.emit_status(cx);
        self.emit_ai_context(cx);

        cx.emit(ViewEvent::LogOperation(
            i18n.pick("已重新计算三路合并结果", "Recomputed 3-way merge")
                .into(),
        ));
        cx.notify();
    }

    fn sync_output_editor_now(&mut self, text: String, window: &mut Window, cx: &mut Context<Self>) {
        self.suppress_editor_change.set(true);
        self.output_editor
            .update(cx, |s, cx| s.set_value(text, window, cx));
        self.suppress_editor_change.set(false);
    }

    fn detect_merge_language(&self) -> String {
        if self.is_sample {
            return "rust".into();
        }
        let path_hint = self
            .profile
            .left
            .as_ref()
            .or(self.profile.base.as_ref())
            .or(self.profile.right.as_ref())
            .or(self.profile.output.as_ref())
            .and_then(VfsUri::file_name);
        let first_line = self
            .left_text
            .lines()
            .next()
            .or_else(|| self.base_text.lines().next())
            .or_else(|| self.right_text.lines().next());
        detect_language(path_hint.as_deref(), first_line)
    }

    fn recompute_syntax(&mut self) {
        self.language_id = self.detect_merge_language();
        if self.syntax_enabled && self.language_id != "plain" {
            self.left_syntax = highlight_text(&self.language_id, &self.left_text);
            self.base_syntax = highlight_text(&self.language_id, &self.base_text);
            self.right_syntax = highlight_text(&self.language_id, &self.right_text);
        } else {
            self.left_syntax.clear();
            self.base_syntax.clear();
            self.right_syntax.clear();
        }
    }

    fn resolve_conflict(
        &mut self,
        conflict_id: usize,
        choice: ResolveChoice,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(merge) = self.last_merge.as_mut() else {
            return;
        };
        if let Err(err) = merge.resolve(conflict_id, choice) {
            cx.emit(ViewEvent::Toast {
                is_error: true,
                message: err.to_string(),
            });
            return;
        }
        let rendered = merge.render_output();
        self.active_conflict_id = merge
            .next_unresolved_conflict(Some(conflict_id))
            .or_else(|| merge.next_unresolved_conflict(None));
        self.dirty = true;
        self.confirm_save_with_conflicts = false;
        self.sync_output_editor_now(rendered, window, cx);
        self.emit_status(cx);
        self.emit_ai_context(cx);
        cx.emit(ViewEvent::LogOperation(format!(
            "{} #{conflict_id}",
            self.rt.i18n().pick("已解决冲突", "Resolved conflict")
        )));
        cx.notify();
    }

    fn unresolve_conflict(
        &mut self,
        conflict_id: usize,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(merge) = self.last_merge.as_mut() else {
            return;
        };
        if merge.unresolve(conflict_id).is_ok() {
            let rendered = merge.render_output();
            self.active_conflict_id = Some(conflict_id);
            self.dirty = true;
            self.sync_output_editor_now(rendered, window, cx);
            self.emit_status(cx);
            cx.notify();
        }
    }

    fn resolve_all(&mut self, choice: ResolveChoice, window: &mut Window, cx: &mut Context<Self>) {
        let Some(merge) = self.last_merge.as_mut() else {
            return;
        };
        merge.resolve_all_unresolved(choice);
        let rendered = merge.render_output();
        self.active_conflict_id = None;
        self.dirty = true;
        self.confirm_save_with_conflicts = false;
        self.sync_output_editor_now(rendered, window, cx);
        self.emit_status(cx);
        self.emit_ai_context(cx);
        cx.notify();
    }

    fn reset_output_to_merge(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(merge) = self.last_merge.as_mut() else {
            return;
        };
        merge.custom_output_override = None;
        let rendered = merge.render_output();
        self.sync_output_editor_now(rendered, window, cx);
        cx.notify();
    }

    fn request_ai_advice(&mut self, conflict_id: usize, cx: &mut Context<Self>) {
        let Some(conflict) = self
            .last_merge
            .as_ref()
            .and_then(|m| m.conflict(conflict_id))
        else {
            return;
        };
        self.ai_loading_conflict = Some(conflict_id);
        cx.emit(ViewEvent::RequestAiMergeAdvice {
            tab_id: self.tab_id,
            conflict_id,
            left: conflict.left_lines.join("\n"),
            base: conflict.base_lines.join("\n"),
            right: conflict.right_lines.join("\n"),
        });
        cx.notify();
    }

    fn jump_conflict(&mut self, forward: bool, cx: &mut Context<Self>) {
        let Some(merge) = &self.last_merge else {
            return;
        };
        let next = if forward {
            merge
                .next_unresolved_conflict(self.active_conflict_id)
                .or_else(|| merge.next_unresolved_conflict(None))
                .or_else(|| merge.conflict_ids().first().copied())
        } else {
            merge
                .prev_unresolved_conflict(self.active_conflict_id)
                .or_else(|| merge.prev_unresolved_conflict(None))
                .or_else(|| merge.conflict_ids().last().copied())
        };
        if next.is_some() {
            self.active_conflict_id = next;
            self.emit_ai_context(cx);
            cx.notify();
        }
    }

    fn attempt_save_output(&mut self, force_with_conflicts: bool, cx: &mut Context<Self>) {
        let i18n = self.rt.i18n();
        let unresolved = self
            .last_merge
            .as_ref()
            .map_or(0, MergeResult::unresolved_conflict_count);
        let has_override = self
            .last_merge
            .as_ref()
            .is_some_and(|m| m.custom_output_override.is_some());

        if unresolved > 0 && !has_override && !force_with_conflicts {
            self.confirm_save_with_conflicts = true;
            cx.notify();
            return;
        }

        let out_raw = self.output_path_input.read(cx).value().trim().to_string();
        let target_uri = if out_raw.is_empty() {
            let fallback = std::env::temp_dir().join(format!(
                "lovelycompare_merged_{}.rs",
                chrono::Local::now().format("%H%M%S")
            ));
            VfsUri::from_local_path(fallback)
        } else {
            match VfsUri::parse(&out_raw) {
                Ok(u) => u,
                Err(err) => {
                    cx.emit(ViewEvent::Toast {
                        is_error: true,
                        message: format!("Output path error: {err}"),
                    });
                    return;
                }
            }
        };

        let text = self.output_editor.read(cx).value().to_string();
        let router = VfsRouter::new();
        match encode_text(&text, self.output_encoding).and_then(|bytes| {
            router
                .write_bytes(&target_uri, &bytes)
                .map_err(|e| lc_diff::DiffError::Io(std::io::Error::other(e.to_string())))
        }) {
            Ok(()) => {
                self.dirty = false;
                self.confirm_save_with_conflicts = false;
                self.profile.output = Some(target_uri.clone());
                self.emit_status(cx);
                let msg = format!(
                    "{}: {}",
                    i18n.pick("已保存合并输出", "Saved merged output"),
                    target_uri.display_short()
                );
                cx.emit(ViewEvent::LogOperation(msg.clone()));
                cx.emit(ViewEvent::Toast {
                    is_error: false,
                    message: msg,
                });
                cx.notify();
            }
            Err(err) => {
                cx.emit(ViewEvent::Toast {
                    is_error: true,
                    message: format!("Save failed: {err}"),
                });
            }
        }
    }

    fn emit_status(&self, cx: &mut Context<Self>) {
        let i18n = self.rt.i18n();
        let (badge, summary) = if let Some(merge) = &self.last_merge {
            let s = merge.stats();
            let badge = if s.unresolved_conflicts == 0 {
                Some(i18n.pick("已全部解决", "Resolved").into())
            } else {
                Some(format!(
                    "{} {}",
                    s.unresolved_conflicts,
                    i18n.pick("处冲突", "conflicts")
                ))
            };
            let summary = format!(
                "{} {}/{} · {} L:{} R:{} =:{}",
                i18n.pick("冲突", "Conflicts"),
                s.resolved_conflicts,
                s.total_conflicts,
                i18n.pick("自动合并", "Auto"),
                s.auto_merged_from_left,
                s.auto_merged_from_right,
                s.auto_merged_both_identical
            );
            (badge, summary)
        } else {
            (None, String::new())
        };

        cx.emit(ViewEvent::UpdateStatus {
            tab_id: self.tab_id,
            badge,
            summary,
            encoding_eol: Some(format!(
                "{} {}",
                self.output_encoding.name().replace(' ', "-"),
                self.output_eol.label()
            )),
            dirty: self.dirty,
        });
    }

    fn emit_ai_context(&self, cx: &mut Context<Self>) {
        let Some(merge) = &self.last_merge else {
            return;
        };
        let label = self
            .profile
            .output
            .as_ref()
            .or(self.profile.left.as_ref())
            .and_then(VfsUri::file_name)
            .unwrap_or_else(|| "scheduler.rs".into());
        let diff_text = merge.render_output();
        cx.emit(ViewEvent::UpdateAiContext { label, diff_text });
    }

    // =========================================================================
    // Rendering
    // =========================================================================

    fn browse_merge_path(&mut self, slot: MergePathSlot, window: &Window, cx: &mut Context<Self>) {
        let i18n = self.rt.i18n();
        match slot {
            MergePathSlot::Output => {
                let default_name = self
                    .profile
                    .output
                    .as_ref()
                    .or(self.profile.left.as_ref())
                    .and_then(VfsUri::file_name)
                    .unwrap_or_else(|| "merged_output.txt".to_string());
                save_file_async(
                    i18n.pick("选择合并输出文件路径", "Select Merged Output File"),
                    default_name,
                    &[],
                    window,
                    cx,
                    |this, path, window, cx| {
                        let uri = VfsUri::from_local_path(&path);
                        let display = uri.to_string();
                        this.profile.output = Some(uri);
                        this.output_path_input
                            .update(cx, |s, cx| s.set_value(display, window, cx));
                        cx.notify();
                    },
                );
            }
            MergePathSlot::Left | MergePathSlot::Base | MergePathSlot::Right => {
                let title = match slot {
                    MergePathSlot::Left => i18n.pick("选择左侧文件 (Ours)", "Select Left File (Ours)"),
                    MergePathSlot::Base => i18n.pick("选择基准文件 (Base)", "Select Base File (Ancestor)"),
                    MergePathSlot::Right => i18n.pick("选择右侧文件 (Theirs)", "Select Right File (Theirs)"),
                    MergePathSlot::Output => "",
                };
                pick_file_async(title, &[], window, cx, move |this, path, window, cx| {
                    let uri = VfsUri::from_local_path(&path);
                    let display = uri.to_string();
                    match slot {
                        MergePathSlot::Left => {
                            this.profile.left = Some(uri);
                            this.left_path_input
                                .update(cx, |s, cx| s.set_value(display, window, cx));
                        }
                        MergePathSlot::Base => {
                            this.profile.base = Some(uri);
                            this.base_path_input
                                .update(cx, |s, cx| s.set_value(display, window, cx));
                        }
                        MergePathSlot::Right => {
                            this.profile.right = Some(uri);
                            this.right_path_input
                                .update(cx, |s, cx| s.set_value(display, window, cx));
                        }
                        MergePathSlot::Output => {}
                    }
                    let has_l = !this.left_path_input.read(cx).value().trim().is_empty();
                    let has_r = !this.right_path_input.read(cx).value().trim().is_empty();
                    if has_l && has_r {
                        this.load_from_inputs(window, cx);
                    } else {
                        cx.notify();
                    }
                });
            }
        }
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
            .child(self.path_field(
                i18n.pick("左", "L"),
                c.del_gutter,
                &self.left_path_input,
                "mv-browse-left",
                MergePathSlot::Left,
                cx,
            ))
            .child(self.path_field(
                i18n.pick("基", "B"),
                c.text_muted,
                &self.base_path_input,
                "mv-browse-base",
                MergePathSlot::Base,
                cx,
            ))
            .child(self.path_field(
                i18n.pick("右", "R"),
                c.add_gutter,
                &self.right_path_input,
                "mv-browse-right",
                MergePathSlot::Right,
                cx,
            ))
            .child(self.path_field(
                i18n.pick("输出", "Out"),
                c.accent,
                &self.output_path_input,
                "mv-browse-output",
                MergePathSlot::Output,
                cx,
            ))
            .child(
                Button::new("mv-load")
                    .secondary()
                    .lc_action()
                    .icon(IconName::RefreshCw)
                    .label(i18n.pick("加载", "Load"))
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.load_from_inputs(window, cx);
                    })),
            )
    }

    fn path_field(
        &self,
        tag: &'static str,
        dot: Hsla,
        input: &Entity<InputState>,
        browse_id: &'static str,
        slot: MergePathSlot,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let c = self.rt.colors;
        let i18n = self.rt.i18n();
        h_flex()
            .flex_1()
            .min_w_0()
            .gap(px(5.))
            .items_center()
            .child(status_dot(dot))
            .child(
                div()
                    .text_xs()
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(c.text_secondary)
                    .child(tag),
            )
            .child(div().flex_1().min_w_0().child(Input::new(input).small()))
            .child(
                Button::new(browse_id)
                    .ghost()
                    .lc_icon()
                    .icon(IconName::FolderOpen)
                    .tooltip(i18n.t("file.browse"))
                    .on_click(cx.listener(move |this, _, window, cx| {
                        this.browse_merge_path(slot, window, cx);
                    })),
            )
    }

    fn render_toolbar(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let c = self.rt.colors;
        let i18n = self.rt.i18n();
        let stats = self
            .last_merge
            .as_ref()
            .map(MergeResult::stats)
            .unwrap_or_default();
        let unresolved = stats.unresolved_conflicts;
        let has_override = self
            .last_merge
            .as_ref()
            .is_some_and(|m| m.custom_output_override.is_some());

        h_flex()
            .h(px(40.))
            .w_full()
            .px(px(8.))
            .gap(px(6.))
            .items_center()
            .justify_between()
            .bg(c.surface_toolbar)
            .child(
                h_flex()
                    .gap(px(6.))
                    .items_center()
                    // Unresolved conflict counter badge
                    .child(
                        h_flex()
                            .px(px(9.))
                            .h(px(26.))
                            .gap(px(5.))
                            .items_center()
                            .rounded(px(5.))
                            .bg(if unresolved > 0 {
                                c.conflict_bg
                            } else {
                                c.add_bg
                            })
                            .border_1()
                            .border_color(if unresolved > 0 {
                                c.conflict_border
                            } else {
                                c.add_gutter
                            })
                            .child(icon_14(
                                if unresolved > 0 {
                                    IconName::TriangleAlert
                                } else {
                                    IconName::CheckCheck
                                },
                                if unresolved > 0 {
                                    c.conflict_fg
                                } else {
                                    c.add_fg
                                },
                            ))
                            .child(
                                div()
                                    .text_xs()
                                    .font_weight(FontWeight::MEDIUM)
                                    .whitespace_nowrap()
                                    .text_color(if unresolved > 0 {
                                        c.conflict_fg
                                    } else {
                                        c.add_fg
                                    })
                                    .child(if unresolved > 0 {
                                        format!(
                                            "{}: {unresolved}/{}",
                                            i18n.pick("两侧冲突", "Conflicts"),
                                            stats.total_conflicts
                                        )
                                    } else {
                                        format!(
                                            "{} ({}/{})",
                                            i18n.pick("全部冲突已解决", "All Resolved"),
                                            stats.resolved_conflicts,
                                            stats.total_conflicts
                                        )
                                    }),
                            ),
                    )
                    // Auto-merged stats
                    .child(
                        div()
                            .text_xs()
                            .whitespace_nowrap()
                            .text_color(c.text_muted)
                            .child(if i18n.locale() == lc_core::Locale::ZhCn {
                                format!(
                                    "自动合并 左:{} 右:{} 相同:{}",
                                    stats.auto_merged_from_left,
                                    stats.auto_merged_from_right,
                                    stats.auto_merged_both_identical
                                )
                            } else {
                                format!(
                                    "Auto L:{} R:{} =:{}",
                                    stats.auto_merged_from_left,
                                    stats.auto_merged_from_right,
                                    stats.auto_merged_both_identical
                                )
                            }),
                    )
                    .child(div().w(px(1.)).h(px(16.)).bg(c.border_default).mx(px(2.)))
                    .child(
                        Button::new("mv-prev-conflict")
                            .ghost()
                            .lc_toolbar()
                            .icon(IconName::ChevronUp)
                            .label(i18n.pick("上一冲突", "Prev"))
                            .disabled(stats.total_conflicts == 0)
                            .on_click(cx.listener(|this, _, _, cx| this.jump_conflict(false, cx))),
                    )
                    .child(
                        Button::new("mv-next-conflict")
                            .ghost()
                            .lc_toolbar()
                            .icon(IconName::ChevronDown)
                            .label(i18n.pick("下一冲突", "Next"))
                            .disabled(stats.total_conflicts == 0)
                            .on_click(cx.listener(|this, _, _, cx| this.jump_conflict(true, cx))),
                    )
                    .child(div().w(px(1.)).h(px(16.)).bg(c.border_default).mx(px(2.)))
                    .child(
                        Button::new("mv-syntax-lang")
                            .map(|b| if self.syntax_enabled { b.secondary() } else { b.ghost() })
                            .lc_chip()
                            .icon(IconName::Code)
                            .label(language_display_name(&self.language_id))
                            .tooltip(i18n.t("text.syntax_highlight"))
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.syntax_enabled = !this.syntax_enabled;
                                this.recompute_syntax();
                                cx.notify();
                            })),
                    ),
            )
            .child(
                h_flex()
                    .gap(px(5.))
                    .items_center()
                    .child(
                        Button::new("mv-all-left")
                            .ghost()
                            .lc_toolbar()
                            .label(i18n.pick("剩余全选左", "All Left"))
                            .disabled(unresolved == 0)
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.resolve_all(ResolveChoice::TakeLeft, window, cx);
                            })),
                    )
                    .child(
                        Button::new("mv-all-right")
                            .ghost()
                            .lc_toolbar()
                            .label(i18n.pick("剩余全选右", "All Right"))
                            .disabled(unresolved == 0)
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.resolve_all(ResolveChoice::TakeRight, window, cx);
                            })),
                    )
                    .when(has_override, |el| {
                        el.child(
                            Button::new("mv-reset-out")
                                .ghost()
                                .lc_toolbar()
                                .label(i18n.pick("重置输出", "Reset Output"))
                                .on_click(cx.listener(|this, _, window, cx| {
                                    this.reset_output_to_merge(window, cx);
                                })),
                        )
                    })
                    .child(
                        Button::new("mv-save-output")
                            .primary()
                            .lc_action()
                            .icon(IconName::Save)
                            .label(i18n.pick("保存合并结果", "Save Output"))
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.attempt_save_output(false, cx);
                            })),
                    ),
            )
    }

    fn render_unresolved_warning_banner(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let c = self.rt.colors;
        let i18n = self.rt.i18n();
        let unresolved = self
            .last_merge
            .as_ref()
            .map_or(0, MergeResult::unresolved_conflict_count);

        h_flex()
            .h(px(40.))
            .w_full()
            .px(px(12.))
            .gap(px(8.))
            .items_center()
            .justify_between()
            .bg(c.conflict_bg)
            .child(
                h_flex()
                    .gap(px(6.))
                    .items_center()
                    .child(icon_14(IconName::TriangleAlert, c.conflict_fg))
                    .child(
                        div()
                            .text_xs()
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(c.conflict_fg)
                            .child(format!(
                                "{} {unresolved} {}",
                                i18n.pick("尚有", "There are still"),
                                i18n.pick(
                                    "处未解决冲突，建议先逐项解决后再保存！",
                                    "unresolved conflict(s). Resolve them before saving or save with conflict markers."
                                )
                            )),
                    ),
            )
            .child(
                h_flex()
                    .gap(px(6.))
                    .items_center()
                    .child(
                        Button::new("mv-warn-jump")
                            .secondary()
                            .lc_toolbar()
                            .label(i18n.pick("跳转未解决冲突", "Jump to Conflict"))
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.confirm_save_with_conflicts = false;
                                this.jump_conflict(true, cx);
                            })),
                    )
                    .child(
                        Button::new("mv-warn-force-save")
                            .danger()
                            .lc_toolbar()
                            .label(i18n.pick("仍带标记保存", "Save with Markers"))
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.attempt_save_output(true, cx);
                            })),
                    )
                    .child(
                        Button::new("mv-warn-dismiss")
                            .ghost()
                            .lc_icon_sm()
                            .icon(IconName::X)
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.confirm_save_with_conflicts = false;
                                cx.notify();
                            })),
                    ),
            )
    }

    fn render_three_pane_headers(&self) -> impl IntoElement {
        let c = self.rt.colors;
        let i18n = self.rt.i18n();
        let l_title = if self.is_sample {
            format!("scheduler.rs · {}", i18n.pick("Left (本地分支)", "Left (Ours)"))
        } else {
            self.profile
                .left
                .as_ref()
                .map(VfsUri::display_short)
                .unwrap_or_else(|| "Left (Ours)".into())
        };
        let b_title = if self.is_sample {
            format!("scheduler.rs · {}", i18n.pick("Base (共同祖先)", "Base (Ancestor)"))
        } else {
            self.profile
                .base
                .as_ref()
                .map(VfsUri::display_short)
                .unwrap_or_else(|| "Base (Ancestor)".into())
        };
        let r_title = if self.is_sample {
            format!("scheduler.rs · {}", i18n.pick("Right (远端分支)", "Right (Theirs)"))
        } else {
            self.profile
                .right
                .as_ref()
                .map(VfsUri::display_short)
                .unwrap_or_else(|| "Right (Theirs)".into())
        };

        h_flex()
            .h(px(24.))
            .w_full()
            .bg(c.surface_panel)
            .items_center()
            .child(self.pane_header_cell(l_title, c.del_gutter))
            .child(hairline_v(&c))
            .child(self.pane_header_cell(b_title, c.text_muted))
            .child(hairline_v(&c))
            .child(self.pane_header_cell(r_title, c.add_gutter))
            .child(diff_scrollbar_header_cap(&c))
    }

    fn pane_header_cell(&self, title: String, dot: Hsla) -> impl IntoElement {
        let c = self.rt.colors;
        h_flex()
            .flex_1()
            .min_w_0()
            .px(px(10.))
            .gap(px(6.))
            .items_center()
            .child(status_dot(dot))
            .child(
                div()
                    .text_xs()
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(c.text_secondary)
                    .truncate()
                    .child(title),
            )
    }

    fn render_top_three_panes(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let c = self.rt.colors;
        let regions = self
            .last_merge
            .as_ref()
            .map(|m| m.regions.clone())
            .unwrap_or_default();

        // Build proportional diff-overview segments across clean auto-merged & conflict regions
        let region_weights: Vec<usize> = regions
            .iter()
            .map(|r| match r {
                MergeRegion::Clean {
                    lines,
                    base_range,
                    left_range,
                    right_range,
                    ..
                } => left_range
                    .len()
                    .max(base_range.len())
                    .max(right_range.len())
                    .max(lines.len())
                    .max(1),
                MergeRegion::Conflict(conf) => conf
                    .left_lines
                    .len()
                    .max(conf.base_lines.len())
                    .max(conf.right_lines.len())
                    .max(1)
                    + 2, // account for conflict header bar height
            })
            .collect();
        let total_weight: usize = region_weights.iter().sum();
        let mut segments = Vec::new();
        let mut cursor_ratio = None;
        if total_weight > 0 {
            let total_f = total_weight as f32;
            let mut acc = 0usize;
            for (region, &w) in regions.iter().zip(region_weights.iter()) {
                let start = acc as f32 / total_f;
                let end = (acc + w) as f32 / total_f;
                match region {
                    MergeRegion::Clean { origin, .. } => match origin {
                        MergeOrigin::Base => {}
                        MergeOrigin::Left => segments.push(DiffTrackSegment::new(
                            start,
                            end,
                            DiffTrackKind::Modified,
                            false,
                        )),
                        MergeOrigin::Right | MergeOrigin::BothIdentical => segments.push(
                            DiffTrackSegment::new(start, end, DiffTrackKind::Added, false),
                        ),
                    },
                    MergeRegion::Conflict(conf) => {
                        if self.active_conflict_id == Some(conf.id) {
                            cursor_ratio = Some((start + end) * 0.5);
                        }
                        if conf.is_resolved() {
                            segments.push(DiffTrackSegment::new(
                                start,
                                end,
                                DiffTrackKind::Added,
                                true,
                            ));
                        } else {
                            segments.push(DiffTrackSegment::new(
                                start,
                                end,
                                DiffTrackKind::Conflict,
                                false,
                            ));
                        }
                    }
                }
                acc += w;
            }
        }

        h_flex()
            .flex_1()
            .w_full()
            .min_h(px(160.))
            .overflow_hidden()
            .bg(c.surface_editor)
            .child(
                v_flex()
                    .id("merge-top-3pane-scroll")
                    .flex_1()
                    .min_w_0()
                    .h_full()
                    .overflow_y_scroll()
                    .track_scroll(&self.top_scroll)
                    .bg(c.surface_editor)
                    .children(regions.into_iter().enumerate().map(|(reg_ix, region)| {
                        match region {
                            MergeRegion::Clean {
                                origin,
                                lines,
                                base_range,
                                left_range,
                                right_range,
                            } => self
                                .render_clean_region(
                                    reg_ix,
                                    origin,
                                    &lines,
                                    base_range,
                                    left_range,
                                    right_range,
                                )
                                .into_any_element(),
                            MergeRegion::Conflict(conflict) => self
                                .render_conflict_region(conflict, cx)
                                .into_any_element(),
                        }
                    })),
            )
            .child(render_scroll_handle_diff_bar(
                "merge-top-scrollbar",
                &self.top_scroll,
                &self.top_scrollbar_state,
                segments,
                cursor_ratio,
                &c,
                cx,
            ))
    }

    fn render_clean_region(
        &self,
        reg_ix: usize,
        origin: MergeOrigin,
        lines: &[String],
        base_range: std::ops::Range<usize>,
        left_range: std::ops::Range<usize>,
        right_range: std::ops::Range<usize>,
    ) -> impl IntoElement {
        let c = self.rt.colors;
        let i18n = self.rt.i18n();

        let (left_bg, base_bg, right_bg, origin_tag) = match origin {
            MergeOrigin::Base => (c.surface_editor, c.surface_panel, c.surface_editor, None),
            MergeOrigin::Left => (
                c.mod_bg,
                c.surface_panel,
                c.surface_editor,
                Some((i18n.pick("自动合并 · 仅左侧修改", "Auto · Left Only"), c.mod_gutter)),
            ),
            MergeOrigin::Right => (
                c.surface_editor,
                c.surface_panel,
                c.add_bg,
                Some((i18n.pick("自动合并 · 仅右侧修改", "Auto · Right Only"), c.add_gutter)),
            ),
            MergeOrigin::BothIdentical => (
                c.add_bg,
                c.surface_panel,
                c.add_bg,
                Some((i18n.pick("自动合并 · 两侧一致", "Auto · Both Same"), c.success)),
            ),
        };

        let left_src: Vec<&str> = self.left_text.lines().collect();
        let base_src: Vec<&str> = self.base_text.lines().collect();
        let right_src: Vec<&str> = self.right_text.lines().collect();
        let row_count = left_range
            .len()
            .max(base_range.len())
            .max(right_range.len())
            .max(lines.len());

        v_flex()
            .id(("merge-clean", reg_ix))
            .w_full()
            .when_some(origin_tag, |el, (label, color)| {
                el.child(
                    h_flex()
                        .h(px(20.))
                        .w_full()
                        .px(px(10.))
                        .gap(px(6.))
                        .items_center()
                        .bg(c.surface_panel)
                        .border_y_1()
                        .border_color(c.border_subtle)
                        .child(status_dot(color))
                        .child(div().text_xs().text_color(c.text_muted).child(label)),
                )
            })
            .children((0..row_count).map(|i| {
                let l_ln = (i < left_range.len()).then(|| left_range.start + i);
                let b_ln = (i < base_range.len()).then(|| base_range.start + i);
                let r_ln = (i < right_range.len()).then(|| right_range.start + i);

                let l_txt = l_ln
                    .and_then(|idx| left_src.get(idx).copied())
                    .unwrap_or("");
                let b_txt = b_ln
                    .and_then(|idx| base_src.get(idx).copied())
                    .unwrap_or("");
                let r_txt = r_ln
                    .and_then(|idx| right_src.get(idx).copied())
                    .unwrap_or("");

                let l_spans = l_ln
                    .and_then(|idx| self.left_syntax.get(idx))
                    .map(Vec::as_slice)
                    .unwrap_or(&[]);
                let b_spans = b_ln
                    .and_then(|idx| self.base_syntax.get(idx))
                    .map(Vec::as_slice)
                    .unwrap_or(&[]);
                let r_spans = r_ln
                    .and_then(|idx| self.right_syntax.get(idx))
                    .map(Vec::as_slice)
                    .unwrap_or(&[]);

                h_flex()
                    .h(px(21.))
                    .w_full()
                    .items_center()
                    .child(merge_code_col(l_ln, l_txt, l_spans, left_bg, &c))
                    .child(hairline_v(&c))
                    .child(merge_code_col(b_ln, b_txt, b_spans, base_bg, &c))
                    .child(hairline_v(&c))
                    .child(merge_code_col(r_ln, r_txt, r_spans, right_bg, &c))
            }))
    }

    fn render_conflict_region(
        &self,
        conflict: ConflictRegion,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let c = self.rt.colors;
        let i18n = self.rt.i18n();
        let cid = conflict.id;
        let is_active = self.active_conflict_id == Some(cid);
        let is_resolved = conflict.is_resolved();
        let ai_busy = self.ai_loading_conflict == Some(cid);
        let current_res = conflict.resolution.clone();

        let row_count = conflict
            .left_lines
            .len()
            .max(conflict.base_lines.len())
            .max(conflict.right_lines.len())
            .max(1);

        let header_bg = if is_resolved {
            c.surface_elevated
        } else {
            c.conflict_bg
        };
        let border_col = if is_active {
            c.accent
        } else if is_resolved {
            c.add_gutter
        } else {
            c.conflict_border
        };

        let is_choice = |check: &ResolveChoice| current_res.as_ref() == Some(check);
        let is_custom = matches!(current_res, Some(ResolveChoice::Custom(_)));

        v_flex()
            .id(("merge-conflict", cid))
            .w_full()
            .border_y_1()
            .border_color(border_col)
            // Conflict action header bar
            .child(
                h_flex()
                    .h(px(36.))
                    .w_full()
                    .px(px(10.))
                    .gap(px(6.))
                    .items_center()
                    .justify_between()
                    .bg(header_bg)
                    .child(
                        h_flex()
                            .gap(px(6.))
                            .items_center()
                            .when(!is_resolved, |el| {
                                el.child(side_diff_badge_compact(
                                    SideDiffStatus::Conflict,
                                    self.rt.locale,
                                    &c,
                                ))
                            })
                            .when(is_resolved, |el| el.child(icon_14(IconName::Check, c.add_fg)))
                            .child(
                                div()
                                    .text_xs()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(if is_resolved {
                                        c.add_fg
                                    } else {
                                        c.conflict_fg
                                    })
                                    .child(format!(
                                        "#{} · {}",
                                        cid + 1,
                                        match &current_res {
                                            None => i18n.pick("待解决", "Unresolved"),
                                            Some(ResolveChoice::TakeLeft) => {
                                                i18n.pick("已选左侧", "Took Left")
                                            }
                                            Some(ResolveChoice::TakeRight) => {
                                                i18n.pick("已选右侧", "Took Right")
                                            }
                                            Some(ResolveChoice::TakeBothLeftFirst) => {
                                                i18n.pick("已选双侧 (L+R)", "Took Both L+R")
                                            }
                                            Some(ResolveChoice::TakeBothRightFirst) => {
                                                i18n.pick("已选双侧 (R+L)", "Took Both R+L")
                                            }
                                            Some(ResolveChoice::TakeBase) => {
                                                i18n.pick("已选基线", "Took Base")
                                            }
                                            Some(ResolveChoice::Custom(_)) => {
                                                i18n.pick("已采用 AI/自定义", "Custom / AI")
                                            }
                                        }
                                    )),
                            ),
                    )
                    // One-click resolution buttons
                    .child(
                        h_flex()
                            .gap(px(4.))
                            .items_center()
                            .child(
                                Button::new(("mc-left", cid))
                                    .map(|b| {
                                        if is_choice(&ResolveChoice::TakeLeft) {
                                            b.primary()
                                        } else {
                                            b.secondary()
                                        }
                                    })
                                    .lc_chip()
                                    .label(i18n.pick("选左", "Take Left"))
                                    .on_click(cx.listener(move |this, _, window, cx| {
                                        this.resolve_conflict(
                                            cid,
                                            ResolveChoice::TakeLeft,
                                            window,
                                            cx,
                                        );
                                    })),
                            )
                            .child(
                                Button::new(("mc-right", cid))
                                    .map(|b| {
                                        if is_choice(&ResolveChoice::TakeRight) {
                                            b.primary()
                                        } else {
                                            b.secondary()
                                        }
                                    })
                                    .lc_chip()
                                    .label(i18n.pick("选右", "Take Right"))
                                    .on_click(cx.listener(move |this, _, window, cx| {
                                        this.resolve_conflict(
                                            cid,
                                            ResolveChoice::TakeRight,
                                            window,
                                            cx,
                                        );
                                    })),
                            )
                            .child(
                                Button::new(("mc-lr", cid))
                                    .map(|b| {
                                        if is_choice(&ResolveChoice::TakeBothLeftFirst) {
                                            b.primary()
                                        } else {
                                            b.ghost()
                                        }
                                    })
                                    .lc_chip()
                                    .label("L+R")
                                    .on_click(cx.listener(move |this, _, window, cx| {
                                        this.resolve_conflict(
                                            cid,
                                            ResolveChoice::TakeBothLeftFirst,
                                            window,
                                            cx,
                                        );
                                    })),
                            )
                            .child(
                                Button::new(("mc-rl", cid))
                                    .map(|b| {
                                        if is_choice(&ResolveChoice::TakeBothRightFirst) {
                                            b.primary()
                                        } else {
                                            b.ghost()
                                        }
                                    })
                                    .lc_chip()
                                    .label("R+L")
                                    .on_click(cx.listener(move |this, _, window, cx| {
                                        this.resolve_conflict(
                                            cid,
                                            ResolveChoice::TakeBothRightFirst,
                                            window,
                                            cx,
                                        );
                                    })),
                            )
                            .child(
                                Button::new(("mc-base", cid))
                                    .map(|b| {
                                        if is_choice(&ResolveChoice::TakeBase) {
                                            b.primary()
                                        } else {
                                            b.ghost()
                                        }
                                    })
                                    .lc_chip()
                                    .label(i18n.pick("基线", "Base"))
                                    .on_click(cx.listener(move |this, _, window, cx| {
                                        this.resolve_conflict(
                                            cid,
                                            ResolveChoice::TakeBase,
                                            window,
                                            cx,
                                        );
                                    })),
                            )
                            .child(
                                Button::new(("mc-ai", cid))
                                    .map(|b| if is_custom { b.primary() } else { b.secondary() })
                                    .lc_chip()
                                    .icon(IconName::Sparkles)
                                    .label(if ai_busy {
                                        i18n.pick("请求中...", "Thinking...")
                                    } else {
                                        i18n.pick("AI 建议", "AI Suggest")
                                    })
                                    .disabled(ai_busy)
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        this.request_ai_advice(cid, cx);
                                    })),
                            )
                            .when(is_resolved, |el| {
                                el.child(
                                    Button::new(("mc-unres", cid))
                                        .ghost()
                                        .lc_icon_sm()
                                        .icon(IconName::Undo2)
                                        .tooltip(i18n.pick("撤销解决状态", "Unresolve conflict"))
                                        .on_click(cx.listener(move |this, _, window, cx| {
                                            this.unresolve_conflict(cid, window, cx);
                                        })),
                                )
                            }),
                    ),
            )
            // 3 synchronized conflict body columns
            .children((0..row_count).map(|i| {
                let l_ln = (i < conflict.left_lines.len()).then(|| conflict.left_range.start + i);
                let b_ln = (i < conflict.base_lines.len()).then(|| conflict.base_range.start + i);
                let r_ln = (i < conflict.right_lines.len()).then(|| conflict.right_range.start + i);

                let l_txt = conflict.left_lines.get(i).map(String::as_str).unwrap_or("");
                let b_txt = conflict.base_lines.get(i).map(String::as_str).unwrap_or("");
                let r_txt = conflict.right_lines.get(i).map(String::as_str).unwrap_or("");

                let l_spans = l_ln
                    .and_then(|idx| self.left_syntax.get(idx))
                    .map(Vec::as_slice)
                    .unwrap_or(&[]);
                let b_spans = b_ln
                    .and_then(|idx| self.base_syntax.get(idx))
                    .map(Vec::as_slice)
                    .unwrap_or(&[]);
                let r_spans = r_ln
                    .and_then(|idx| self.right_syntax.get(idx))
                    .map(Vec::as_slice)
                    .unwrap_or(&[]);

                h_flex()
                    .h(px(22.))
                    .w_full()
                    .items_center()
                    .child(merge_code_col(
                        l_ln,
                        l_txt,
                        l_spans,
                        if l_ln.is_some() {
                            c.del_bg
                        } else {
                            c.empty_hatch
                        },
                        &c,
                    ))
                    .child(hairline_v(&c))
                    .child(merge_code_col(
                        b_ln,
                        b_txt,
                        b_spans,
                        if b_ln.is_some() {
                            c.conflict_bg.opacity(0.6)
                        } else {
                            c.empty_hatch
                        },
                        &c,
                    ))
                    .child(hairline_v(&c))
                    .child(merge_code_col(
                        r_ln,
                        r_txt,
                        r_spans,
                        if r_ln.is_some() {
                            c.add_bg
                        } else {
                            c.empty_hatch
                        },
                        &c,
                    ))
            }))
    }

    fn render_bottom_output_pane(&self) -> impl IntoElement {
        let c = self.rt.colors;
        let i18n = self.rt.i18n();
        let has_override = self
            .last_merge
            .as_ref()
            .is_some_and(|m| m.custom_output_override.is_some());

        v_flex()
            .h(px(230.))
            .w_full()
            .flex_shrink_0()
            .bg(c.surface_panel)
            // Output header bar
            .child(
                h_flex()
                    .h(px(30.))
                    .w_full()
                    .px(px(10.))
                    .items_center()
                    .justify_between()
                    .bg(c.surface_toolbar)
                    .child(
                        h_flex()
                            .gap(px(8.))
                            .items_center()
                            .child(icon_14(IconName::GitMerge, c.accent))
                            .child(
                                div()
                                    .text_xs()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(c.text_primary)
                                    .child(i18n.pick(
                                        "合并输出区（可实时编辑）",
                                        "Merged Output (Live Editable)",
                                    )),
                            )
                            .when(self.dirty, |el| {
                                el.child(
                                    div()
                                        .px(px(5.))
                                        .py(px(1.))
                                        .rounded(px(3.))
                                        .bg(c.mod_bg)
                                        .text_xs()
                                        .text_color(c.warning)
                                        .child(i18n.pick("未保存", "Unsaved")),
                                )
                            })
                            .when(has_override, |el| {
                                el.child(
                                    div()
                                        .px(px(5.))
                                        .py(px(1.))
                                        .rounded(px(3.))
                                        .bg(c.accent_subtle)
                                        .text_xs()
                                        .text_color(c.accent)
                                        .child(i18n.pick("手动编辑覆盖", "Manual Edit")),
                                )
                            }),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(c.text_muted)
                            .child(format!(
                                "{} · {}",
                                self.output_encoding.name(),
                                self.output_eol.label()
                            )),
                    ),
            )
            .child(hairline_h(&c))
            // Editable Textarea
            .child(
                div()
                    .flex_1()
                    .w_full()
                    .p(px(6.))
                    .bg(c.surface_editor)
                    .child(
                        Textarea::new(&self.output_editor)
                            .h(px(184.))
                            .bordered(true),
                    ),
            )
    }
}

impl Render for MergeView {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        if let Some(pending) = self.pending_output_sync.take() {
            self.sync_output_editor_now(pending, window, cx);
        }
        let c = self.rt.colors;

        v_flex()
            .size_full()
            .bg(c.surface_editor)
            .overflow_hidden()
            .child(self.render_path_bar(cx))
            .child(hairline_h(&c))
            .child(self.render_toolbar(cx))
            .child(hairline_h(&c))
            .when(self.confirm_save_with_conflicts, |el| {
                el.child(self.render_unresolved_warning_banner(cx))
                    .child(hairline_h(&c))
            })
            .child(self.render_three_pane_headers())
            .child(hairline_h(&c))
            .child(self.render_top_three_panes(cx))
            .child(hairline_h(&c))
            .child(self.render_bottom_output_pane())
    }
}

fn merge_code_col(
    line_idx: Option<usize>,
    text: &str,
    syntax_spans: &[SyntaxSpan],
    bg: Hsla,
    c: &DiffThemeColors,
) -> impl IntoElement {
    h_flex()
        .flex_1()
        .min_w_0()
        .h_full()
        .bg(bg)
        .items_center()
        .overflow_hidden()
        .child(
            div()
                .w(px(36.))
                .h_full()
                .px(px(5.))
                .flex_shrink_0()
                .flex()
                .items_center()
                .justify_end()
                .bg(c.surface_gutter)
                .border_r_1()
                .border_color(c.border_subtle)
                .text_xs()
                .text_color(c.text_muted)
                .child(line_idx.map(|n| (n + 1).to_string()).unwrap_or_default()),
        )
        .child(
            div()
                .flex_1()
                .min_w_0()
                .px(px(6.))
                .whitespace_nowrap()
                .overflow_hidden()
                .font_family("Cascadia Code")
                .text_xs()
                .text_color(c.text_primary)
                .child(build_styled_code_line(
                    text,
                    syntax_spans,
                    &[],
                    c.text_primary,
                    &c.syntax,
                )),
        )
}

const SAMPLE_MERGE_BASE: &str = r#"use std::time::Duration;

pub struct SchedulerConfig {
    pub worker_threads: usize,
    pub max_retries: u32,
    pub base_backoff_ms: u64,
    pub queue_capacity: usize,
}

impl Default for SchedulerConfig {
    fn default() -> Self {
        Self {
            worker_threads: 4,
            max_retries: 3,
            base_backoff_ms: 100,
            queue_capacity: 512,
        }
    }
}

pub fn compute_backoff(cfg: &SchedulerConfig, attempt: u32) -> Duration {
    Duration::from_millis(cfg.base_backoff_ms * (attempt as u64 + 1))
}

pub fn shutdown_grace_period() -> Duration {
    Duration::from_secs(5)
}
"#;

const SAMPLE_MERGE_LEFT: &str = r#"use std::time::Duration;

/// Adaptive scheduler configuration tuned for high-throughput I/O.
pub struct SchedulerConfig {
    pub worker_threads: usize,
    pub max_retries: u32,
    pub base_backoff_ms: u64,
    pub queue_capacity: usize,
}

impl Default for SchedulerConfig {
    fn default() -> Self {
        Self {
            worker_threads: 8,
            max_retries: 5,
            base_backoff_ms: 100,
            queue_capacity: 512,
        }
    }
}

pub fn compute_backoff(cfg: &SchedulerConfig, attempt: u32) -> Duration {
    let exp = 1u64 << attempt.min(6);
    Duration::from_millis(cfg.base_backoff_ms.saturating_mul(exp))
}

pub fn shutdown_grace_period() -> Duration {
    Duration::from_secs(10)
}
"#;

const SAMPLE_MERGE_RIGHT: &str = r#"use std::time::Duration;

pub struct SchedulerConfig {
    pub worker_threads: usize,
    pub max_retries: u32,
    pub base_backoff_ms: u64,
    pub queue_capacity: usize,
    pub enable_metrics: bool,
}

impl Default for SchedulerConfig {
    fn default() -> Self {
        Self {
            worker_threads: num_cpus(),
            max_retries: 4,
            base_backoff_ms: 100,
            queue_capacity: 1024,
            enable_metrics: true,
        }
    }
}

pub fn compute_backoff(cfg: &SchedulerConfig, attempt: u32) -> Duration {
    let linear = cfg.base_backoff_ms.saturating_mul(attempt as u64 + 1);
    Duration::from_millis(linear.min(5_000))
}

pub fn shutdown_grace_period() -> Duration {
    Duration::from_secs(10)
}
"#;

#[cfg(test)]
mod tests {
    use lc_diff::{ResolveChoice, merge_three_way};

    use super::{SAMPLE_MERGE_BASE, SAMPLE_MERGE_LEFT, SAMPLE_MERGE_RIGHT};

    #[test]
    fn sample_scheduler_three_way_merge_exercises_auto_merge_and_conflicts() {
        let mut merge = merge_three_way(SAMPLE_MERGE_LEFT, SAMPLE_MERGE_BASE, SAMPLE_MERGE_RIGHT);
        let stats = merge.stats();
        assert_eq!(stats.total_conflicts, 2);
        assert_eq!(stats.unresolved_conflicts, 2);
        assert!(stats.auto_merged_from_left >= 1);
        assert!(stats.auto_merged_from_right >= 1);
        assert!(stats.auto_merged_both_identical >= 1);

        merge.resolve(0, ResolveChoice::TakeBothLeftFirst).unwrap();
        merge.resolve(1, ResolveChoice::TakeLeft).unwrap();
        assert!(merge.is_fully_resolved());
        let out = merge.render_clean_output().unwrap();
        assert!(out.contains("Duration::from_secs(10)"));
        assert!(out.contains("enable_metrics"));
    }
}
