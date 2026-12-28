use std::ops::Range;

use serde::{Deserialize, Serialize};

use crate::encoding::{
    LineEnding, TextEncoding, decode_bytes, detect_line_ending, encode_text, join_lines,
    split_lines_with_eol,
};
use crate::error::{DiffError, Result};
use crate::text_diff::DiffHunk;

/// Which pane of a side-by-side comparison an edit targets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiffSide {
    Left,
    Right,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct LinePatch {
    start: usize,
    old_lines: Vec<String>,
    new_lines: Vec<String>,
    prev_trailing_newline: bool,
    next_trailing_newline: bool,
    prev_revision: u64,
    next_revision: u64,
}

/// Live-editable text document with compact Undo/Redo history, dirty state tracking,
/// encoding/EOL metadata, and hunk-level copy/delete operations.
#[derive(Debug, Clone)]
pub struct EditableTextDoc {
    lines: Vec<String>,
    encoding: TextEncoding,
    line_ending: LineEnding,
    trailing_newline: bool,
    undo_stack: Vec<LinePatch>,
    redo_stack: Vec<LinePatch>,
    current_revision: u64,
    saved_revision: u64,
    next_revision_id: u64,
    metadata_dirty: bool,
}

impl EditableTextDoc {
    /// Construct an editable document from an in-memory UTF-8 string.
    pub fn from_text(text: &str) -> Self {
        let line_ending = detect_line_ending(text);
        let (slices, trailing_newline) = split_lines_with_eol(text);
        let lines = slices.into_iter().map(|s| s.content.to_string()).collect();
        Self {
            lines,
            encoding: TextEncoding::Utf8,
            line_ending,
            trailing_newline,
            undo_stack: Vec::new(),
            redo_stack: Vec::new(),
            current_revision: 0,
            saved_revision: 0,
            next_revision_id: 1,
            metadata_dirty: false,
        }
    }

    /// Construct an editable document by decoding raw file bytes with encoding & EOL detection.
    pub fn from_bytes(bytes: &[u8], encoding_hint: Option<TextEncoding>) -> Self {
        let decoded = decode_bytes(bytes, encoding_hint);
        let (slices, trailing_newline) = split_lines_with_eol(&decoded.text);
        let lines = slices.into_iter().map(|s| s.content.to_string()).collect();
        Self {
            lines,
            encoding: decoded.encoding,
            line_ending: decoded.line_ending,
            trailing_newline,
            undo_stack: Vec::new(),
            redo_stack: Vec::new(),
            current_revision: 0,
            saved_revision: 0,
            next_revision_id: 1,
            metadata_dirty: false,
        }
    }

    pub fn lines(&self) -> &[String] {
        &self.lines
    }

    pub fn line_count(&self) -> usize {
        self.lines.len()
    }

    pub fn line(&self, index: usize) -> Option<&str> {
        self.lines.get(index).map(String::as_str)
    }

    pub fn encoding(&self) -> TextEncoding {
        self.encoding
    }

    pub fn set_encoding(&mut self, encoding: TextEncoding) {
        if self.encoding != encoding {
            self.encoding = encoding;
            self.metadata_dirty = true;
        }
    }

    pub fn line_ending(&self) -> LineEnding {
        self.line_ending
    }

    pub fn set_line_ending(&mut self, line_ending: LineEnding) {
        if self.line_ending != line_ending {
            self.line_ending = line_ending;
            self.metadata_dirty = true;
        }
    }

    pub fn trailing_newline(&self) -> bool {
        self.trailing_newline
    }

    /// Render the current document into a string with its active [`LineEnding`].
    pub fn to_text(&self) -> String {
        join_lines(&self.lines, self.line_ending, self.trailing_newline)
    }

    /// Encode the current document into bytes using its active [`TextEncoding`].
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        let text = self.to_text();
        encode_text(&text, self.encoding)
    }

    /// True if the document has unsaved content or encoding/EOL modifications.
    pub fn is_dirty(&self) -> bool {
        self.current_revision != self.saved_revision || self.metadata_dirty
    }

    /// Mark the current document revision as cleanly saved.
    pub fn mark_saved(&mut self) {
        self.saved_revision = self.current_revision;
        self.metadata_dirty = false;
    }

    pub fn can_undo(&self) -> bool {
        !self.undo_stack.is_empty()
    }

    pub fn can_redo(&self) -> bool {
        !self.redo_stack.is_empty()
    }

    pub fn undo_depth(&self) -> usize {
        self.undo_stack.len()
    }

    pub fn redo_depth(&self) -> usize {
        self.redo_stack.len()
    }

    /// Replace a single existing line.
    pub fn replace_line(&mut self, line_idx: usize, content: impl Into<String>) -> Result<()> {
        if line_idx >= self.lines.len() {
            return Err(DiffError::InvalidLineRange {
                start: line_idx,
                end: line_idx + 1,
                line_count: self.lines.len(),
            });
        }
        self.replace_range(line_idx..line_idx + 1, vec![content.into()])
    }

    /// Insert new lines at `at` (may equal `self.line_count()` to append).
    pub fn insert_lines(&mut self, at: usize, new_lines: Vec<String>) -> Result<()> {
        if at > self.lines.len() {
            return Err(DiffError::InvalidLineRange {
                start: at,
                end: at,
                line_count: self.lines.len(),
            });
        }
        self.replace_range(at..at, new_lines)
    }

    /// Delete lines in `range`.
    pub fn delete_lines(&mut self, range: Range<usize>) -> Result<()> {
        self.replace_range(range, Vec::new())
    }

    /// Replace `range` of lines with `new_lines`, recording an undoable patch.
    pub fn replace_range(&mut self, range: Range<usize>, new_lines: Vec<String>) -> Result<()> {
        if range.start > range.end || range.end > self.lines.len() {
            return Err(DiffError::InvalidLineRange {
                start: range.start,
                end: range.end,
                line_count: self.lines.len(),
            });
        }
        let old_lines = self.lines[range.clone()].to_vec();
        if old_lines == new_lines {
            return Ok(());
        }

        let prev_trailing = self.trailing_newline;
        let next_trailing = if self.lines.len() - old_lines.len() + new_lines.len() == 0 {
            false
        } else {
            self.trailing_newline
        };

        let next_rev = self.next_revision_id;
        self.next_revision_id += 1;

        self.lines.splice(range.clone(), new_lines.iter().cloned());
        self.trailing_newline = next_trailing;

        self.undo_stack.push(LinePatch {
            start: range.start,
            old_lines,
            new_lines,
            prev_trailing_newline: prev_trailing,
            next_trailing_newline: next_trailing,
            prev_revision: self.current_revision,
            next_revision: next_rev,
        });
        self.redo_stack.clear();
        self.current_revision = next_rev;
        Ok(())
    }

    /// Replace the entire text buffer (recording a single undoable edit).
    pub fn set_text(&mut self, new_text: &str) {
        let (slices, trailing_newline) = split_lines_with_eol(new_text);
        let new_lines: Vec<String> = slices.into_iter().map(|s| s.content.to_string()).collect();
        if new_lines == self.lines && trailing_newline == self.trailing_newline {
            return;
        }
        let old_lines = std::mem::replace(&mut self.lines, new_lines.clone());
        let prev_trailing = self.trailing_newline;
        self.trailing_newline = trailing_newline;

        let next_rev = self.next_revision_id;
        self.next_revision_id += 1;

        self.undo_stack.push(LinePatch {
            start: 0,
            old_lines,
            new_lines,
            prev_trailing_newline: prev_trailing,
            next_trailing_newline: trailing_newline,
            prev_revision: self.current_revision,
            next_revision: next_rev,
        });
        self.redo_stack.clear();
        self.current_revision = next_rev;
    }

    /// Undo the most recent edit. Returns `true` if an edit was undone.
    pub fn undo(&mut self) -> bool {
        let Some(patch) = self.undo_stack.pop() else {
            return false;
        };
        let end = patch.start + patch.new_lines.len();
        self.lines
            .splice(patch.start..end, patch.old_lines.iter().cloned());
        self.trailing_newline = patch.prev_trailing_newline;
        self.current_revision = patch.prev_revision;
        self.redo_stack.push(patch);
        true
    }

    /// Redo the most recently undone edit. Returns `true` if an edit was redone.
    pub fn redo(&mut self) -> bool {
        let Some(patch) = self.redo_stack.pop() else {
            return false;
        };
        let end = patch.start + patch.old_lines.len();
        self.lines
            .splice(patch.start..end, patch.new_lines.iter().cloned());
        self.trailing_newline = patch.next_trailing_newline;
        self.current_revision = patch.next_revision;
        self.undo_stack.push(patch);
        true
    }

    /// Copy `hunk` from `left` into `self` (when `self` is the right document).
    pub fn apply_hunk_from_left(&mut self, left: &EditableTextDoc, hunk: &DiffHunk) -> Result<()> {
        copy_hunk_left_to_right(left, self, hunk)
    }

    /// Copy `hunk` from `right` into `self` (when `self` is the left document).
    pub fn apply_hunk_from_right(
        &mut self,
        right: &EditableTextDoc,
        hunk: &DiffHunk,
    ) -> Result<()> {
        copy_hunk_right_to_left(self, right, hunk)
    }

    /// Delete the lines belonging to `hunk` on `side` of `self`.
    pub fn delete_hunk_on_side(&mut self, side: DiffSide, hunk: &DiffHunk) -> Result<()> {
        delete_hunk(self, side, hunk)
    }
}

/// Copy the content of `hunk` from the left document into the right document (`→`).
pub fn copy_hunk_left_to_right(
    left: &EditableTextDoc,
    right: &mut EditableTextDoc,
    hunk: &DiffHunk,
) -> Result<()> {
    if hunk.left_range.end > left.line_count() {
        return Err(DiffError::InvalidLineRange {
            start: hunk.left_range.start,
            end: hunk.left_range.end,
            line_count: left.line_count(),
        });
    }
    let copied = left.lines()[hunk.left_range.clone()].to_vec();
    right.replace_range(hunk.right_range.clone(), copied)
}

/// Copy the content of `hunk` from the right document into the left document (`←`).
pub fn copy_hunk_right_to_left(
    left: &mut EditableTextDoc,
    right: &EditableTextDoc,
    hunk: &DiffHunk,
) -> Result<()> {
    if hunk.right_range.end > right.line_count() {
        return Err(DiffError::InvalidLineRange {
            start: hunk.right_range.start,
            end: hunk.right_range.end,
            line_count: right.line_count(),
        });
    }
    let copied = right.lines()[hunk.right_range.clone()].to_vec();
    left.replace_range(hunk.left_range.clone(), copied)
}

/// Delete the lines belonging to `hunk` on the specified [`DiffSide`] (`Left` or `Right`).
pub fn delete_hunk(doc: &mut EditableTextDoc, side: DiffSide, hunk: &DiffHunk) -> Result<()> {
    let range = match side {
        DiffSide::Left => hunk.left_range.clone(),
        DiffSide::Right => hunk.right_range.clone(),
    };
    doc.delete_lines(range)
}
