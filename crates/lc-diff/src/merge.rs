use std::ops::Range;

use lc_core::DiffAlgorithmKind;
use serde::{Deserialize, Serialize};

use crate::algorithms::{DiffOp, diff_slices, intern_pair};
use crate::encoding::{LineEnding, detect_line_ending, join_lines, split_lines_with_eol};
use crate::error::{DiffError, Result};

/// Resolution strategy chosen for a 3-way merge conflict region.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "strategy", content = "text", rename_all = "snake_case")]
pub enum ResolveChoice {
    TakeLeft,
    TakeRight,
    TakeBothLeftFirst,
    TakeBothRightFirst,
    TakeBase,
    Custom(String),
}

/// Source that contributed an auto-merged clean region.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MergeOrigin {
    Base,
    Left,
    Right,
    BothIdentical,
}

/// A conflicting 3-way region awaiting or holding a user resolution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConflictRegion {
    pub id: usize,
    pub base_range: Range<usize>,
    pub left_range: Range<usize>,
    pub right_range: Range<usize>,
    pub base_lines: Vec<String>,
    pub left_lines: Vec<String>,
    pub right_lines: Vec<String>,
    pub resolution: Option<ResolveChoice>,
}

impl ConflictRegion {
    pub fn is_resolved(&self) -> bool {
        self.resolution.is_some()
    }

    /// Return the resolved lines if this conflict has been resolved.
    pub fn resolved_lines(&self) -> Option<Vec<String>> {
        let choice = self.resolution.as_ref()?;
        let lines = match choice {
            ResolveChoice::TakeLeft => self.left_lines.clone(),
            ResolveChoice::TakeRight => self.right_lines.clone(),
            ResolveChoice::TakeBothLeftFirst => {
                let mut combined = self.left_lines.clone();
                combined.extend(self.right_lines.iter().cloned());
                combined
            }
            ResolveChoice::TakeBothRightFirst => {
                let mut combined = self.right_lines.clone();
                combined.extend(self.left_lines.iter().cloned());
                combined
            }
            ResolveChoice::TakeBase => self.base_lines.clone(),
            ResolveChoice::Custom(text) => {
                if text.is_empty() {
                    Vec::new()
                } else {
                    split_lines_with_eol(text)
                        .0
                        .into_iter()
                        .map(|s| s.content.to_string())
                        .collect()
                }
            }
        };
        Some(lines)
    }
}

/// Either a clean auto-merged region or a conflict region in a 3-way merge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum MergeRegion {
    Clean {
        origin: MergeOrigin,
        lines: Vec<String>,
        base_range: Range<usize>,
        left_range: Range<usize>,
        right_range: Range<usize>,
    },
    Conflict(ConflictRegion),
}

/// Summary counters for a 3-way merge result.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MergeStats {
    pub total_regions: usize,
    pub clean_regions: usize,
    pub total_conflicts: usize,
    pub resolved_conflicts: usize,
    pub unresolved_conflicts: usize,
    pub auto_merged_from_left: usize,
    pub auto_merged_from_right: usize,
    pub auto_merged_both_identical: usize,
}

/// Complete interactive 3-way merge state supporting conflict resolution and output rendering.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MergeResult {
    pub regions: Vec<MergeRegion>,
    pub line_ending: LineEnding,
    pub trailing_newline: bool,
    /// Optional manual free-text override when the user directly edits the merged output pane.
    pub custom_output_override: Option<String>,
}

impl MergeResult {
    pub fn stats(&self) -> MergeStats {
        let mut s = MergeStats {
            total_regions: self.regions.len(),
            ..MergeStats::default()
        };
        for region in &self.regions {
            match region {
                MergeRegion::Clean { origin, .. } => {
                    s.clean_regions += 1;
                    match origin {
                        MergeOrigin::Left => s.auto_merged_from_left += 1,
                        MergeOrigin::Right => s.auto_merged_from_right += 1,
                        MergeOrigin::BothIdentical => s.auto_merged_both_identical += 1,
                        MergeOrigin::Base => {}
                    }
                }
                MergeRegion::Conflict(c) => {
                    s.total_conflicts += 1;
                    if c.is_resolved() {
                        s.resolved_conflicts += 1;
                    } else {
                        s.unresolved_conflicts += 1;
                    }
                }
            }
        }
        s
    }

    pub fn unresolved_conflict_count(&self) -> usize {
        self.regions
            .iter()
            .filter(|r| matches!(r, MergeRegion::Conflict(c) if !c.is_resolved()))
            .count()
    }

    pub fn is_fully_resolved(&self) -> bool {
        self.unresolved_conflict_count() == 0
    }

    pub fn conflict_ids(&self) -> Vec<usize> {
        self.regions
            .iter()
            .filter_map(|r| match r {
                MergeRegion::Conflict(c) => Some(c.id),
                MergeRegion::Clean { .. } => None,
            })
            .collect()
    }

    pub fn conflict(&self, conflict_id: usize) -> Option<&ConflictRegion> {
        self.regions.iter().find_map(|r| match r {
            MergeRegion::Conflict(c) if c.id == conflict_id => Some(c),
            _ => None,
        })
    }

    /// Resolve a specific conflict by ID. Clears any whole-file `custom_output_override`.
    pub fn resolve(&mut self, conflict_id: usize, choice: ResolveChoice) -> Result<()> {
        for region in &mut self.regions {
            if let MergeRegion::Conflict(c) = region
                && c.id == conflict_id
            {
                c.resolution = Some(choice);
                self.custom_output_override = None;
                return Ok(());
            }
        }
        Err(DiffError::ConflictNotFound(conflict_id))
    }

    /// Clear resolution on a specific conflict, returning it to unresolved state.
    pub fn unresolve(&mut self, conflict_id: usize) -> Result<()> {
        for region in &mut self.regions {
            if let MergeRegion::Conflict(c) = region
                && c.id == conflict_id
            {
                c.resolution = None;
                self.custom_output_override = None;
                return Ok(());
            }
        }
        Err(DiffError::ConflictNotFound(conflict_id))
    }

    /// Apply a resolution choice to all unresolved conflicts.
    pub fn resolve_all_unresolved(&mut self, choice: ResolveChoice) {
        for region in &mut self.regions {
            if let MergeRegion::Conflict(c) = region
                && c.resolution.is_none()
            {
                c.resolution = Some(choice.clone());
            }
        }
        self.custom_output_override = None;
    }

    /// Find the next unresolved conflict ID strictly after `after_id` (or first if `None`).
    pub fn next_unresolved_conflict(&self, after_id: Option<usize>) -> Option<usize> {
        self.regions.iter().find_map(|r| match r {
            MergeRegion::Conflict(c)
                if !c.is_resolved() && after_id.is_none_or(|after| c.id > after) =>
            {
                Some(c.id)
            }
            _ => None,
        })
    }

    /// Find the previous unresolved conflict ID strictly before `before_id` (or last if `None`).
    pub fn prev_unresolved_conflict(&self, before_id: Option<usize>) -> Option<usize> {
        self.regions.iter().rev().find_map(|r| match r {
            MergeRegion::Conflict(c)
                if !c.is_resolved() && before_id.is_none_or(|before| c.id < before) =>
            {
                Some(c.id)
            }
            _ => None,
        })
    }

    /// Set a direct free-text edit override for the output buffer.
    pub fn set_custom_output(&mut self, text: impl Into<String>) {
        self.custom_output_override = Some(text.into());
    }

    /// Render the merged output text, inserting diff3 conflict markers for unresolved conflicts.
    pub fn render_output(&self) -> String {
        self.render_output_with_labels("LEFT", "BASE", "RIGHT", true)
    }

    /// Render the merged output text with customizable conflict marker labels (`git mergetool` compatible).
    pub fn render_output_with_labels(
        &self,
        left_label: &str,
        base_label: &str,
        right_label: &str,
        include_base_marker: bool,
    ) -> String {
        if let Some(ref custom) = self.custom_output_override {
            return custom.clone();
        }

        let mut lines: Vec<String> = Vec::new();
        for region in &self.regions {
            match region {
                MergeRegion::Clean { lines: seg, .. } => {
                    lines.extend(seg.iter().cloned());
                }
                MergeRegion::Conflict(c) => {
                    if let Some(resolved) = c.resolved_lines() {
                        lines.extend(resolved);
                    } else {
                        lines.push(format!("<<<<<<< {left_label}"));
                        lines.extend(c.left_lines.iter().cloned());
                        if include_base_marker {
                            lines.push(format!("||||||| {base_label}"));
                            lines.extend(c.base_lines.iter().cloned());
                        }
                        lines.push("=======".to_string());
                        lines.extend(c.right_lines.iter().cloned());
                        lines.push(format!(">>>>>>> {right_label}"));
                    }
                }
            }
        }

        join_lines(&lines, self.line_ending, self.trailing_newline)
    }

    /// Render the final merged text only if zero conflicts remain unresolved.
    pub fn render_clean_output(&self) -> Result<String> {
        let unresolved = self.unresolved_conflict_count();
        if unresolved > 0 && self.custom_output_override.is_none() {
            return Err(DiffError::UnresolvedConflicts(unresolved));
        }
        Ok(self.render_output())
    }
}

/// Run a 3-way merge using the default Histogram algorithm.
pub fn merge_three_way(left: &str, base: &str, right: &str) -> MergeResult {
    merge_three_way_with_algorithm(left, base, right, DiffAlgorithmKind::Histogram)
}

/// Run a 3-way text merge taking `(left, base, right)` using the specified diff algorithm.
///
/// Non-conflicting edits from either side and identical convergent edits from both sides are
/// auto-merged into [`MergeRegion::Clean`]; overlapping divergent edits become [`MergeRegion::Conflict`].
pub fn merge_three_way_with_algorithm(
    left: &str,
    base: &str,
    right: &str,
    algorithm: DiffAlgorithmKind,
) -> MergeResult {
    let line_ending = if !base.is_empty() {
        detect_line_ending(base)
    } else if !left.is_empty() {
        detect_line_ending(left)
    } else {
        detect_line_ending(right)
    };

    let (left_slices, left_tnl) = split_lines_with_eol(left);
    let (base_slices, base_tnl) = split_lines_with_eol(base);
    let (right_slices, right_tnl) = split_lines_with_eol(right);
    let trailing_newline = base_tnl || left_tnl || right_tnl;

    let left_lines: Vec<String> = left_slices.iter().map(|s| s.content.to_string()).collect();
    let base_lines: Vec<String> = base_slices.iter().map(|s| s.content.to_string()).collect();
    let right_lines: Vec<String> = right_slices.iter().map(|s| s.content.to_string()).collect();

    let left_edits = extract_side_edits(&base_lines, &left_lines, algorithm);
    let right_edits = extract_side_edits(&base_lines, &right_lines, algorithm);

    let mut regions: Vec<MergeRegion> = Vec::new();
    let mut base_pos = 0usize;
    let mut left_pos = 0usize;
    let mut right_pos = 0usize;
    let mut li = 0usize;
    let mut ri = 0usize;
    let mut next_conflict_id = 0usize;

    while li < left_edits.len() || ri < right_edits.len() {
        let next_l_start = left_edits.get(li).map(|e| e.base.start).unwrap_or(usize::MAX);
        let next_r_start = right_edits.get(ri).map(|e| e.base.start).unwrap_or(usize::MAX);
        let next_base = next_l_start.min(next_r_start);

        // Emit unchanged base chunk before the next edit on either side.
        if next_base > base_pos {
            let count = next_base - base_pos;
            push_clean_region(
                &mut regions,
                MergeOrigin::Base,
                base_lines[base_pos..next_base].to_vec(),
                base_pos..next_base,
                left_pos..left_pos + count,
                right_pos..right_pos + count,
            );
            base_pos = next_base;
            left_pos += count;
            right_pos += count;
        }

        let left_active = li < left_edits.len() && left_edits[li].base.start == base_pos;
        let right_active = ri < right_edits.len() && right_edits[ri].base.start == base_pos;

        // Check if only one side edits here without overlapping the other side's next edit.
        if left_active
            && (!right_active
                && right_edits
                    .get(ri)
                    .is_none_or(|re| !edits_overlap(&left_edits[li].base, &re.base)))
        {
            let le = &left_edits[li];
            let base_adv = le.base.len();
            let r_end = right_pos + base_adv;
            push_clean_region(
                &mut regions,
                MergeOrigin::Left,
                left_lines[le.side.clone()].to_vec(),
                le.base.clone(),
                le.side.clone(),
                right_pos..r_end,
            );
            base_pos = le.base.end;
            left_pos = le.side.end;
            right_pos = r_end;
            li += 1;
            continue;
        }

        if right_active
            && (!left_active
                && left_edits
                    .get(li)
                    .is_none_or(|le| !edits_overlap(&right_edits[ri].base, &le.base)))
        {
            let re = &right_edits[ri];
            let base_adv = re.base.len();
            let l_end = left_pos + base_adv;
            push_clean_region(
                &mut regions,
                MergeOrigin::Right,
                right_lines[re.side.clone()].to_vec(),
                re.base.clone(),
                left_pos..l_end,
                re.side.clone(),
            );
            base_pos = re.base.end;
            left_pos = l_end;
            right_pos = re.side.end;
            ri += 1;
            continue;
        }

        // Overlapping edits from both sides: expand to a synchronized base boundary.
        let win_base_start = base_pos;
        let win_left_start = left_pos;
        let win_right_start = right_pos;
        let mut win_base_end = base_pos;
        let mut win_left_end = left_pos;
        let mut win_right_end = right_pos;

        let mut consumed_any = true;
        while consumed_any {
            consumed_any = false;
            while li < left_edits.len()
                && edits_overlap(&(win_base_start..win_base_end), &left_edits[li].base)
            {
                win_base_end = win_base_end.max(left_edits[li].base.end);
                win_left_end = left_edits[li].side.end;
                li += 1;
                consumed_any = true;
            }
            while ri < right_edits.len()
                && edits_overlap(&(win_base_start..win_base_end), &right_edits[ri].base)
            {
                win_base_end = win_base_end.max(right_edits[ri].base.end);
                win_right_end = right_edits[ri].side.end;
                ri += 1;
                consumed_any = true;
            }
        }

        // Reconcile any trailing base lines inside the window past the last edit on either side.
        let last_l_base_end = if li > 0 && left_edits[li - 1].base.start >= win_base_start {
            left_edits[li - 1].base.end
        } else {
            win_base_start
        };
        if win_base_end > last_l_base_end {
            win_left_end += win_base_end - last_l_base_end;
        }

        let last_r_base_end = if ri > 0 && right_edits[ri - 1].base.start >= win_base_start {
            right_edits[ri - 1].base.end
        } else {
            win_base_start
        };
        if win_base_end > last_r_base_end {
            win_right_end += win_base_end - last_r_base_end;
        }

        let b_slice = &base_lines[win_base_start..win_base_end];
        let l_slice = &left_lines[win_left_start..win_left_end];
        let r_slice = &right_lines[win_right_start..win_right_end];

        if l_slice == r_slice {
            push_clean_region(
                &mut regions,
                MergeOrigin::BothIdentical,
                l_slice.to_vec(),
                win_base_start..win_base_end,
                win_left_start..win_left_end,
                win_right_start..win_right_end,
            );
        } else {
            // Shrink conflict by trimming identical convergent prefix/suffix lines.
            let prefix = l_slice
                .iter()
                .zip(r_slice.iter())
                .take_while(|(a, b)| a == b)
                .count();
            let l_rem = &l_slice[prefix..];
            let r_rem = &r_slice[prefix..];
            let suffix = l_rem
                .iter()
                .rev()
                .zip(r_rem.iter().rev())
                .take_while(|(a, b)| a == b)
                .count();

            let b_prefix = prefix.min(b_slice.len());
            let b_suffix = suffix.min(b_slice.len().saturating_sub(b_prefix));

            if prefix > 0 {
                let origin = if b_slice[..b_prefix] == l_slice[..prefix] {
                    MergeOrigin::Base
                } else {
                    MergeOrigin::BothIdentical
                };
                push_clean_region(
                    &mut regions,
                    origin,
                    l_slice[..prefix].to_vec(),
                    win_base_start..win_base_start + b_prefix,
                    win_left_start..win_left_start + prefix,
                    win_right_start..win_right_start + prefix,
                );
            }

            let core_l_start = win_left_start + prefix;
            let core_l_end = win_left_end - suffix;
            let core_r_start = win_right_start + prefix;
            let core_r_end = win_right_end - suffix;
            let core_b_start = win_base_start + b_prefix;
            let core_b_end = win_base_end - b_suffix;

            regions.push(MergeRegion::Conflict(ConflictRegion {
                id: next_conflict_id,
                base_range: core_b_start..core_b_end,
                left_range: core_l_start..core_l_end,
                right_range: core_r_start..core_r_end,
                base_lines: base_lines[core_b_start..core_b_end].to_vec(),
                left_lines: left_lines[core_l_start..core_l_end].to_vec(),
                right_lines: right_lines[core_r_start..core_r_end].to_vec(),
                resolution: None,
            }));
            next_conflict_id += 1;

            if suffix > 0 {
                let l_suf = &left_lines[core_l_end..win_left_end];
                let b_suf = &base_lines[core_b_end..win_base_end];
                let origin = if b_suf == l_suf {
                    MergeOrigin::Base
                } else {
                    MergeOrigin::BothIdentical
                };
                push_clean_region(
                    &mut regions,
                    origin,
                    l_suf.to_vec(),
                    core_b_end..win_base_end,
                    core_l_end..win_left_end,
                    core_r_end..win_right_end,
                );
            }
        }

        base_pos = win_base_end;
        left_pos = win_left_end;
        right_pos = win_right_end;
    }

    // Emit trailing unchanged base tail.
    if base_pos < base_lines.len() {
        let rem = base_lines.len() - base_pos;
        push_clean_region(
            &mut regions,
            MergeOrigin::Base,
            base_lines[base_pos..].to_vec(),
            base_pos..base_lines.len(),
            left_pos..left_pos + rem,
            right_pos..right_pos + rem,
        );
    }

    MergeResult {
        regions,
        line_ending,
        trailing_newline,
        custom_output_override: None,
    }
}

#[derive(Debug, Clone)]
struct SideEdit {
    base: Range<usize>,
    side: Range<usize>,
}

fn extract_side_edits(
    base: &[String],
    side: &[String],
    algorithm: DiffAlgorithmKind,
) -> Vec<SideEdit> {
    let (b_ids, s_ids) = intern_pair(base, side);
    let ops = diff_slices(algorithm, &b_ids, &s_ids);
    let mut edits = Vec::new();
    for op in ops {
        match op {
            DiffOp::Equal { .. } => {}
            DiffOp::Delete { left, right_pos } => edits.push(SideEdit {
                base: left,
                side: right_pos..right_pos,
            }),
            DiffOp::Insert { left_pos, right } => edits.push(SideEdit {
                base: left_pos..left_pos,
                side: right,
            }),
            DiffOp::Replace { left, right } => edits.push(SideEdit {
                base: left,
                side: right,
            }),
        }
    }
    edits
}

fn edits_overlap(a: &Range<usize>, b: &Range<usize>) -> bool {
    let a_empty = a.start == a.end;
    let b_empty = b.start == b.end;
    match (a_empty, b_empty) {
        (true, true) => a.start == b.start,
        (true, false) => b.start <= a.start && a.start <= b.end,
        (false, true) => a.start <= b.start && b.start <= a.end,
        (false, false) => a.start < b.end && b.start < a.end,
    }
}

fn push_clean_region(
    regions: &mut Vec<MergeRegion>,
    origin: MergeOrigin,
    lines: Vec<String>,
    base_range: Range<usize>,
    left_range: Range<usize>,
    right_range: Range<usize>,
) {
    if let Some(MergeRegion::Clean {
        origin: prev_origin,
        lines: prev_lines,
        base_range: prev_b,
        left_range: prev_l,
        right_range: prev_r,
    }) = regions.last_mut()
        && *prev_origin == origin
        && prev_b.end == base_range.start
        && prev_l.end == left_range.start
        && prev_r.end == right_range.start
    {
        prev_lines.extend(lines);
        prev_b.end = base_range.end;
        prev_l.end = left_range.end;
        prev_r.end = right_range.end;
    } else {
        regions.push(MergeRegion::Clean {
            origin,
            lines,
            base_range,
            left_range,
            right_range,
        });
    }
}
