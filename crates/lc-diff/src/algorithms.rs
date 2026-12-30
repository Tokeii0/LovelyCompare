use std::collections::HashMap;
use std::ops::Range;

use lc_core::DiffAlgorithmKind;

/// Normalized edit operation emitted by Myers, Patience, and Histogram algorithms.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DiffOp {
    Equal {
        left: Range<usize>,
        right: Range<usize>,
    },
    Delete {
        left: Range<usize>,
        right_pos: usize,
    },
    Insert {
        left_pos: usize,
        right: Range<usize>,
    },
    Replace {
        left: Range<usize>,
        right: Range<usize>,
    },
}

/// Intern string keys into compact `u32` token IDs for high-speed diffing.
pub fn intern_pair<'a, S: AsRef<str>>(left: &'a [S], right: &'a [S]) -> (Vec<u32>, Vec<u32>) {
    let mut table: HashMap<&'a str, u32> =
        HashMap::with_capacity((left.len() + right.len()).min(131_072));
    let mut next_id = 0u32;

    let mut intern = |s: &'a str| -> u32 {
        if let Some(&id) = table.get(s) {
            id
        } else {
            let id = next_id;
            next_id = next_id.wrapping_add(1);
            table.insert(s, id);
            id
        }
    };

    let left_ids: Vec<u32> = left.iter().map(|s| intern(s.as_ref())).collect();
    let right_ids: Vec<u32> = right.iter().map(|s| intern(s.as_ref())).collect();
    (left_ids, right_ids)
}

/// Run the selected line diff algorithm (`Myers`, `Patience`, or `Histogram`) on interned tokens.
pub fn diff_slices(algorithm: DiffAlgorithmKind, left: &[u32], right: &[u32]) -> Vec<DiffOp> {
    let mut raw = Vec::new();
    let mut scratch = MyersScratch::new();
    match algorithm {
        DiffAlgorithmKind::Myers => myers_iterative(left, 0, right, 0, &mut scratch, &mut raw),
        DiffAlgorithmKind::Patience => {
            patience_iterative(left, 0, right, 0, &mut scratch, &mut raw)
        }
        DiffAlgorithmKind::Histogram => {
            histogram_iterative(left, 0, right, 0, &mut scratch, &mut raw)
        }
    }
    let shifted = shift_equal_boundaries(left, right, raw);
    coalesce_ops(shifted)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RawOp {
    Equal {
        left_start: usize,
        right_start: usize,
        len: usize,
    },
    Delete {
        left_start: usize,
        right_pos: usize,
        len: usize,
    },
    Insert {
        left_pos: usize,
        right_start: usize,
        len: usize,
    },
}

fn common_prefix_len(a: &[u32], b: &[u32]) -> usize {
    a.iter().zip(b.iter()).take_while(|(x, y)| x == y).count()
}

fn common_suffix_len(a: &[u32], b: &[u32]) -> usize {
    a.iter()
        .rev()
        .zip(b.iter().rev())
        .take_while(|(x, y)| x == y)
        .count()
}

// =============================================================================
// 1. Myers Linear-Space Divide-and-Conquer Diff (iterative heap work stack)
// =============================================================================

#[derive(Debug, Clone, Copy)]
enum MyersTask {
    Range {
        a_start: usize,
        a_end: usize,
        b_start: usize,
        b_end: usize,
    },
    EmitEqual {
        left_start: usize,
        right_start: usize,
        len: usize,
    },
}

/// Reusable forward/reverse diagonal frontier buffers for [`myers_iterative`].
struct MyersScratch {
    vf: Vec<isize>,
    vb: Vec<isize>,
}

impl MyersScratch {
    fn new() -> Self {
        Self {
            vf: Vec::new(),
            vb: Vec::new(),
        }
    }

    fn prepare(&mut self, v_len: usize) {
        if self.vf.len() < v_len {
            self.vf.resize(v_len, -1);
            self.vb.resize(v_len, -1);
        }
        self.vf[..v_len].fill(-1);
        self.vb[..v_len].fill(-1);
    }
}

fn myers_iterative(
    a_all: &[u32],
    a_base: usize,
    b_all: &[u32],
    b_base: usize,
    scratch: &mut MyersScratch,
    out: &mut Vec<RawOp>,
) {
    let mut stack = vec![MyersTask::Range {
        a_start: 0,
        a_end: a_all.len(),
        b_start: 0,
        b_end: b_all.len(),
    }];

    while let Some(task) = stack.pop() {
        match task {
            MyersTask::EmitEqual {
                left_start,
                right_start,
                len,
            } => {
                if len > 0 {
                    out.push(RawOp::Equal {
                        left_start,
                        right_start,
                        len,
                    });
                }
            }
            MyersTask::Range {
                a_start,
                a_end,
                b_start,
                b_end,
            } => {
                let a = &a_all[a_start..a_end];
                let b = &b_all[b_start..b_end];
                let a_off = a_base + a_start;
                let b_off = b_base + b_start;

                let prefix = common_prefix_len(a, b);
                if prefix > 0 {
                    out.push(RawOp::Equal {
                        left_start: a_off,
                        right_start: b_off,
                        len: prefix,
                    });
                }

                let a_rem = &a[prefix..];
                let b_rem = &b[prefix..];
                let suffix = common_suffix_len(a_rem, b_rem);

                let a_mid_len = a_rem.len() - suffix;
                let b_mid_len = b_rem.len() - suffix;
                let a_mid_start = a_start + prefix;
                let b_mid_start = b_start + prefix;
                let a_mid_off = a_base + a_mid_start;
                let b_mid_off = b_base + b_mid_start;

                // Push suffix first so it executes last (LIFO).
                if suffix > 0 {
                    stack.push(MyersTask::EmitEqual {
                        left_start: a_mid_off + a_mid_len,
                        right_start: b_mid_off + b_mid_len,
                        len: suffix,
                    });
                }

                let a_mid = &a_rem[..a_mid_len];
                let b_mid = &b_rem[..b_mid_len];

                if a_mid.is_empty() {
                    if !b_mid.is_empty() {
                        out.push(RawOp::Insert {
                            left_pos: a_mid_off,
                            right_start: b_mid_off,
                            len: b_mid.len(),
                        });
                    }
                } else if b_mid.is_empty() {
                    out.push(RawOp::Delete {
                        left_start: a_mid_off,
                        right_pos: b_mid_off,
                        len: a_mid.len(),
                    });
                } else {
                    match find_middle_snake(a_mid, b_mid, scratch) {
                        Some(snake) => {
                            let left_size = snake.x + snake.y;
                            let right_size = (a_mid.len() - snake.u) + (b_mid.len() - snake.v);
                            if left_size == a_mid.len() + b_mid.len()
                                || right_size == a_mid.len() + b_mid.len()
                            {
                                emit_replace_raw(
                                    a_mid_off,
                                    a_mid.len(),
                                    b_mid_off,
                                    b_mid.len(),
                                    out,
                                );
                            } else {
                                // Push right half, middle snake, then left half (LIFO executes left -> mid -> right).
                                if snake.u < a_mid.len() || snake.v < b_mid.len() {
                                    stack.push(MyersTask::Range {
                                        a_start: a_mid_start + snake.u,
                                        a_end: a_mid_start + a_mid.len(),
                                        b_start: b_mid_start + snake.v,
                                        b_end: b_mid_start + b_mid.len(),
                                    });
                                }
                                if snake.u > snake.x {
                                    stack.push(MyersTask::EmitEqual {
                                        left_start: a_mid_off + snake.x,
                                        right_start: b_mid_off + snake.y,
                                        len: snake.u - snake.x,
                                    });
                                }
                                if snake.x > 0 || snake.y > 0 {
                                    stack.push(MyersTask::Range {
                                        a_start: a_mid_start,
                                        a_end: a_mid_start + snake.x,
                                        b_start: b_mid_start,
                                        b_end: b_mid_start + snake.y,
                                    });
                                }
                            }
                        }
                        None => {
                            emit_replace_raw(a_mid_off, a_mid.len(), b_mid_off, b_mid.len(), out);
                        }
                    }
                }
            }
        }
    }
}

fn emit_replace_raw(
    a_off: usize,
    a_len: usize,
    b_off: usize,
    b_len: usize,
    out: &mut Vec<RawOp>,
) {
    if a_len > 0 {
        out.push(RawOp::Delete {
            left_start: a_off,
            right_pos: b_off,
            len: a_len,
        });
    }
    if b_len > 0 {
        out.push(RawOp::Insert {
            left_pos: a_off + a_len,
            right_start: b_off,
            len: b_len,
        });
    }
}

#[derive(Debug, Clone, Copy)]
struct MiddleSnake {
    x: usize,
    y: usize,
    u: usize,
    v: usize,
}

fn find_middle_snake(a: &[u32], b: &[u32], scratch: &mut MyersScratch) -> Option<MiddleSnake> {
    let n = a.len() as isize;
    let m = b.len() as isize;
    let delta = n - m;
    let odd = (delta & 1) != 0;
    let max_d = ((n + m + 1) / 2) as usize;

    // Tight bounded heuristic budget prevents O(N^2) blowups when diffing large unrelated inputs.
    // On budget exhaustion, return `None` so `myers_iterative` cleanly emits a single Replace
    // instead of degenerate tiny splits.
    let sqrt_nm = ((n + m) as f64).sqrt() as usize;
    let heuristic_limit = max_d.min(512.max(sqrt_nm.saturating_mul(4)).min(2048));

    let v_len = 2 * heuristic_limit + 3;
    let offset = (heuristic_limit + 1) as isize;
    scratch.prepare(v_len);
    let vf = &mut scratch.vf[..v_len];
    let vb = &mut scratch.vb[..v_len];

    for d in 0..=heuristic_limit as isize {
        // Forward step (k_fwd = x - y; matching reverse diagonal is k_rev = delta - k_fwd).
        let mut k = -d;
        while k <= d {
            let x_start = if d == 0 {
                0
            } else {
                let from_left = if k > -d {
                    let prev = vf[(k - 1 + offset) as usize];
                    if prev >= 0 && prev < n && (prev + 1 - k) >= 0 && (prev + 1 - k) <= m {
                        prev + 1
                    } else {
                        -1
                    }
                } else {
                    -1
                };
                let from_top = if k < d {
                    let prev = vf[(k + 1 + offset) as usize];
                    if prev >= 0 && prev <= n && (prev - k) >= 0 && (prev - k) <= m {
                        prev
                    } else {
                        -1
                    }
                } else {
                    -1
                };
                from_left.max(from_top)
            };

            if x_start < 0 {
                vf[(k + offset) as usize] = -1;
                k += 2;
                continue;
            }

            let y_start = x_start - k;
            let mut x = x_start;
            let mut y = y_start;

            while x < n && y < m && a[x as usize] == b[y as usize] {
                x += 1;
                y += 1;
            }
            vf[(k + offset) as usize] = x;

            if odd {
                let rev_k = delta - k;
                if rev_k.abs() < d {
                    let rev_rx = vb[(rev_k + offset) as usize];
                    if rev_rx >= 0 && x >= n - rev_rx {
                        return Some(MiddleSnake {
                            x: x_start as usize,
                            y: y_start as usize,
                            u: x as usize,
                            v: y as usize,
                        });
                    }
                }
            }

            k += 2;
        }

        // Reverse step (k_rev = rx - ry; matching forward diagonal is k_fwd = delta - k_rev).
        let mut k = -d;
        while k <= d {
            let rx_start = if d == 0 {
                0
            } else {
                let from_left = if k > -d {
                    let prev = vb[(k - 1 + offset) as usize];
                    if prev >= 0 && prev < n && (prev + 1 - k) >= 0 && (prev + 1 - k) <= m {
                        prev + 1
                    } else {
                        -1
                    }
                } else {
                    -1
                };
                let from_top = if k < d {
                    let prev = vb[(k + 1 + offset) as usize];
                    if prev >= 0 && prev <= n && (prev - k) >= 0 && (prev - k) <= m {
                        prev
                    } else {
                        -1
                    }
                } else {
                    -1
                };
                from_left.max(from_top)
            };

            if rx_start < 0 {
                vb[(k + offset) as usize] = -1;
                k += 2;
                continue;
            }

            let ry_start = rx_start - k;
            let mut rx = rx_start;
            let mut ry = ry_start;

            while rx < n && ry < m && a[(n - 1 - rx) as usize] == b[(m - 1 - ry) as usize] {
                rx += 1;
                ry += 1;
            }
            vb[(k + offset) as usize] = rx;

            if !odd {
                let fwd_k = delta - k;
                if fwd_k.abs() <= d {
                    let fwd_x = vf[(fwd_k + offset) as usize];
                    if fwd_x >= 0 && fwd_x >= n - rx {
                        return Some(MiddleSnake {
                            x: (n - rx) as usize,
                            y: (m - ry) as usize,
                            u: (n - rx_start) as usize,
                            v: (m - ry_start) as usize,
                        });
                    }
                }
            }

            k += 2;
        }
    }

    // Budget exceeded: cleanly fall back to a single Replace in `myers_iterative`.
    None
}

// =============================================================================
// 2. Patience Diff (Unique Common Elements + O(K log K) Patience LIS, Iterative)
// =============================================================================

#[derive(Debug, Clone, Copy)]
enum PatienceTask {
    Range {
        a_start: usize,
        a_end: usize,
        b_start: usize,
        b_end: usize,
        depth: usize,
    },
    EmitEqual {
        left_start: usize,
        right_start: usize,
        len: usize,
    },
}

fn patience_iterative(
    a_all: &[u32],
    a_base: usize,
    b_all: &[u32],
    b_base: usize,
    scratch: &mut MyersScratch,
    out: &mut Vec<RawOp>,
) {
    let mut stack = vec![PatienceTask::Range {
        a_start: 0,
        a_end: a_all.len(),
        b_start: 0,
        b_end: b_all.len(),
        depth: 0,
    }];

    while let Some(task) = stack.pop() {
        match task {
            PatienceTask::EmitEqual {
                left_start,
                right_start,
                len,
            } => {
                if len > 0 {
                    out.push(RawOp::Equal {
                        left_start,
                        right_start,
                        len,
                    });
                }
            }
            PatienceTask::Range {
                a_start,
                a_end,
                b_start,
                b_end,
                depth,
            } => {
                let a = &a_all[a_start..a_end];
                let b = &b_all[b_start..b_end];
                let a_off = a_base + a_start;
                let b_off = b_base + b_start;

                let prefix = common_prefix_len(a, b);
                if prefix > 0 {
                    out.push(RawOp::Equal {
                        left_start: a_off,
                        right_start: b_off,
                        len: prefix,
                    });
                }

                let a_rem = &a[prefix..];
                let b_rem = &b[prefix..];
                let suffix = common_suffix_len(a_rem, b_rem);

                let a_mid_len = a_rem.len() - suffix;
                let b_mid_len = b_rem.len() - suffix;
                let a_mid_start = a_start + prefix;
                let b_mid_start = b_start + prefix;
                let a_mid_off = a_base + a_mid_start;
                let b_mid_off = b_base + b_mid_start;

                if suffix > 0 {
                    stack.push(PatienceTask::EmitEqual {
                        left_start: a_mid_off + a_mid_len,
                        right_start: b_mid_off + b_mid_len,
                        len: suffix,
                    });
                }

                let a_mid = &a_rem[..a_mid_len];
                let b_mid = &b_rem[..b_mid_len];

                if a_mid.is_empty() {
                    if !b_mid.is_empty() {
                        out.push(RawOp::Insert {
                            left_pos: a_mid_off,
                            right_start: b_mid_off,
                            len: b_mid.len(),
                        });
                    }
                } else if b_mid.is_empty() {
                    out.push(RawOp::Delete {
                        left_start: a_mid_off,
                        right_pos: b_mid_off,
                        len: a_mid.len(),
                    });
                } else if depth >= 32 {
                    myers_iterative(a_mid, a_mid_off, b_mid, b_mid_off, scratch, out);
                } else {
                    let anchors = unique_common_lis(a_mid, b_mid);
                    if anchors.is_empty() {
                        myers_iterative(a_mid, a_mid_off, b_mid, b_mid_off, scratch, out);
                    } else {
                        // Push tasks in reverse order so LIFO executes strictly left-to-right.
                        let next_depth = if anchors.len() <= 1 { depth + 1 } else { 0 };
                        let last = anchors[anchors.len() - 1];
                        if last.0 + 1 < a_mid_len || last.1 + 1 < b_mid_len {
                            stack.push(PatienceTask::Range {
                                a_start: a_mid_start + last.0 + 1,
                                a_end: a_mid_start + a_mid_len,
                                b_start: b_mid_start + last.1 + 1,
                                b_end: b_mid_start + b_mid_len,
                                depth: next_depth,
                            });
                        }
                        for idx in (0..anchors.len()).rev() {
                            let (ia, ib) = anchors[idx];
                            stack.push(PatienceTask::EmitEqual {
                                left_start: a_mid_off + ia,
                                right_start: b_mid_off + ib,
                                len: 1,
                            });
                            let prev_a = if idx == 0 { 0 } else { anchors[idx - 1].0 + 1 };
                            let prev_b = if idx == 0 { 0 } else { anchors[idx - 1].1 + 1 };
                            if ia > prev_a || ib > prev_b {
                                stack.push(PatienceTask::Range {
                                    a_start: a_mid_start + prev_a,
                                    a_end: a_mid_start + ia,
                                    b_start: b_mid_start + prev_b,
                                    b_end: b_mid_start + ib,
                                    depth: next_depth,
                                });
                            }
                        }
                    }
                }
            }
        }
    }
}

/// Find all `(ia, ib)` pairs where token `a[ia] == b[ib]` occurs exactly once in both `a` and `b`,
/// ordered by `ia`. Uses O(1) flat array lookup when token IDs are dense.
fn find_unique_common_pairs(a: &[u32], b: &[u32]) -> Vec<(usize, usize)> {
    const EMPTY: u32 = u32::MAX;
    const DUP: u32 = u32::MAX - 1;

    let max_tok = a.iter().chain(b.iter()).copied().max().unwrap_or(0) as usize;
    let dense_limit = (a.len() + b.len()).saturating_mul(4).saturating_add(256);

    if max_tok <= dense_limit && a.len() < (DUP as usize) && b.len() < (DUP as usize) {
        let mut pos_a = vec![EMPTY; max_tok + 1];
        for (idx, &tok) in a.iter().enumerate() {
            let slot = &mut pos_a[tok as usize];
            if *slot == EMPTY {
                *slot = idx as u32;
            } else {
                *slot = DUP;
            }
        }

        let mut pos_b = vec![EMPTY; max_tok + 1];
        for (idx, &tok) in b.iter().enumerate() {
            let pa = pos_a[tok as usize];
            if pa != EMPTY && pa != DUP {
                let slot = &mut pos_b[tok as usize];
                if *slot == EMPTY {
                    *slot = idx as u32;
                } else {
                    *slot = DUP;
                }
            }
        }

        let mut pairs = Vec::new();
        for (ia, &tok) in a.iter().enumerate() {
            let t = tok as usize;
            if pos_a[t] == ia as u32 {
                let ib = pos_b[t];
                if ib != EMPTY && ib != DUP {
                    pairs.push((ia, ib as usize));
                }
            }
        }
        return pairs;
    }

    const DUPLICATE: usize = usize::MAX;
    let mut pos_a: HashMap<u32, usize> = HashMap::with_capacity(a.len());
    for (idx, &tok) in a.iter().enumerate() {
        pos_a
            .entry(tok)
            .and_modify(|slot| *slot = DUPLICATE)
            .or_insert(idx);
    }

    let mut pos_b: HashMap<u32, usize> = HashMap::with_capacity(b.len());
    for (idx, &tok) in b.iter().enumerate() {
        if let Some(&ia) = pos_a.get(&tok)
            && ia != DUPLICATE
        {
            pos_b
                .entry(tok)
                .and_modify(|slot| *slot = DUPLICATE)
                .or_insert(idx);
        }
    }

    let mut pairs: Vec<(usize, usize)> = Vec::new();
    for (ia, &tok) in a.iter().enumerate() {
        if let Some(&ib) = pos_b.get(&tok)
            && ib != DUPLICATE
            && pos_a.get(&tok) == Some(&ia)
        {
            pairs.push((ia, ib));
        }
    }
    pairs
}

/// Find unique common elements between `a` and `b` and return their longest increasing subsequence.
fn unique_common_lis(a: &[u32], b: &[u32]) -> Vec<(usize, usize)> {
    let pairs = find_unique_common_pairs(a, b);
    if pairs.is_empty() {
        return Vec::new();
    }

    // Fast path when all unique common anchors are already strictly monotonic in `b`.
    if pairs.windows(2).all(|w| w[0].1 < w[1].1) {
        return pairs;
    }

    // Standard O(K log K) Patience Sorting LIS over `ib`.
    let mut tail_indices: Vec<usize> = Vec::with_capacity(pairs.len());
    let mut prev_link: Vec<Option<usize>> = vec![None; pairs.len()];

    for (i, &(_, ib)) in pairs.iter().enumerate() {
        let pos = tail_indices.partition_point(|&ti| pairs[ti].1 < ib);
        if pos > 0 {
            prev_link[i] = Some(tail_indices[pos - 1]);
        }
        if pos == tail_indices.len() {
            tail_indices.push(i);
        } else {
            tail_indices[pos] = i;
        }
    }

    let mut lis = Vec::with_capacity(tail_indices.len());
    let mut cur = tail_indices.last().copied();
    while let Some(idx) = cur {
        lis.push(pairs[idx]);
        cur = prev_link[idx];
    }
    lis.reverse();
    lis
}

// =============================================================================
// 3. Histogram Diff (Weighted Maximal-Run Multi-Anchor + Lowest-Frequency LCS)
// =============================================================================

const HISTOGRAM_MAX_CHAIN: usize = 64;

#[derive(Debug, Clone, Copy)]
struct MatchRun {
    a_start: usize,
    b_start: usize,
    len: usize,
}

#[derive(Debug, Clone, Copy)]
enum HistogramTask {
    Range {
        a_start: usize,
        a_end: usize,
        b_start: usize,
        b_end: usize,
        phase2_depth: usize,
    },
    EmitEqual {
        left_start: usize,
        right_start: usize,
        len: usize,
    },
}

fn histogram_iterative(
    a_all: &[u32],
    a_base: usize,
    b_all: &[u32],
    b_base: usize,
    scratch: &mut MyersScratch,
    out: &mut Vec<RawOp>,
) {
    let mut stack = vec![HistogramTask::Range {
        a_start: 0,
        a_end: a_all.len(),
        b_start: 0,
        b_end: b_all.len(),
        phase2_depth: 0,
    }];

    while let Some(task) = stack.pop() {
        match task {
            HistogramTask::EmitEqual {
                left_start,
                right_start,
                len,
            } => {
                if len > 0 {
                    out.push(RawOp::Equal {
                        left_start,
                        right_start,
                        len,
                    });
                }
            }
            HistogramTask::Range {
                a_start,
                a_end,
                b_start,
                b_end,
                phase2_depth,
            } => {
                let a = &a_all[a_start..a_end];
                let b = &b_all[b_start..b_end];
                let a_off = a_base + a_start;
                let b_off = b_base + b_start;

                let prefix = common_prefix_len(a, b);
                if prefix > 0 {
                    out.push(RawOp::Equal {
                        left_start: a_off,
                        right_start: b_off,
                        len: prefix,
                    });
                }

                let a_rem = &a[prefix..];
                let b_rem = &b[prefix..];
                let suffix = common_suffix_len(a_rem, b_rem);

                let a_mid_len = a_rem.len() - suffix;
                let b_mid_len = b_rem.len() - suffix;
                let a_mid_start = a_start + prefix;
                let b_mid_start = b_start + prefix;
                let a_mid_off = a_base + a_mid_start;
                let b_mid_off = b_base + b_mid_start;

                if suffix > 0 {
                    stack.push(HistogramTask::EmitEqual {
                        left_start: a_mid_off + a_mid_len,
                        right_start: b_mid_off + b_mid_len,
                        len: suffix,
                    });
                }

                let a_mid = &a_rem[..a_mid_len];
                let b_mid = &b_rem[..b_mid_len];

                if a_mid.is_empty() {
                    if !b_mid.is_empty() {
                        out.push(RawOp::Insert {
                            left_pos: a_mid_off,
                            right_start: b_mid_off,
                            len: b_mid.len(),
                        });
                    }
                } else if b_mid.is_empty() {
                    out.push(RawOp::Delete {
                        left_start: a_mid_off,
                        right_pos: b_mid_off,
                        len: a_mid.len(),
                    });
                } else {
                    // Phase 1: Expand unique common anchors into full maximal contiguous runs and select the
                    // maximum-total-length non-overlapping increasing chain in one O(N + R log R) pass.
                    let runs = unique_weighted_anchor_runs(a_mid, b_mid);
                    if !runs.is_empty() {
                        let last = runs[runs.len() - 1];
                        let tail_a = last.a_start + last.len;
                        let tail_b = last.b_start + last.len;
                        if tail_a < a_mid_len || tail_b < b_mid_len {
                            stack.push(HistogramTask::Range {
                                a_start: a_mid_start + tail_a,
                                a_end: a_mid_start + a_mid_len,
                                b_start: b_mid_start + tail_b,
                                b_end: b_mid_start + b_mid_len,
                                phase2_depth: 0,
                            });
                        }
                        for idx in (0..runs.len()).rev() {
                            let run = runs[idx];
                            stack.push(HistogramTask::EmitEqual {
                                left_start: a_mid_off + run.a_start,
                                right_start: b_mid_off + run.b_start,
                                len: run.len,
                            });
                            let prev_a = if idx == 0 {
                                0
                            } else {
                                runs[idx - 1].a_start + runs[idx - 1].len
                            };
                            let prev_b = if idx == 0 {
                                0
                            } else {
                                runs[idx - 1].b_start + runs[idx - 1].len
                            };
                            if run.a_start > prev_a || run.b_start > prev_b {
                                stack.push(HistogramTask::Range {
                                    a_start: a_mid_start + prev_a,
                                    a_end: a_mid_start + run.a_start,
                                    b_start: b_mid_start + prev_b,
                                    b_end: b_mid_start + run.b_start,
                                    phase2_depth: 0,
                                });
                            }
                        }
                    } else if phase2_depth >= 12
                        || (phase2_depth >= 4 && a_mid_len + b_mid_len > 2048)
                    {
                        // Anchor progress degraded (no unique tokens across repeated splits): fall back to Myers.
                        myers_iterative(a_mid, a_mid_off, b_mid, b_mid_off, scratch, out);
                    } else {
                        // Phase 2: No unique common tokens exist; fall back to lowest-frequency anchor (count <= 64).
                        match find_histogram_anchor(a_mid, b_mid) {
                            Some((anchor_a, anchor_b, anchor_len)) => {
                                let total = a_mid_len + b_mid_len;
                                let left_sub = anchor_a + anchor_b;
                                let right_sub =
                                    (a_mid_len - anchor_a - anchor_len)
                                        + (b_mid_len - anchor_b - anchor_len);
                                let poor_split = total > 2048
                                    && anchor_len < 4
                                    && left_sub.max(right_sub) * 10 >= total * 9;

                                if poor_split && phase2_depth >= 2 {
                                    myers_iterative(
                                        a_mid, a_mid_off, b_mid, b_mid_off, scratch, out,
                                    );
                                } else {
                                    let next_p2 = phase2_depth + 1;
                                    if anchor_a + anchor_len < a_mid_len
                                        || anchor_b + anchor_len < b_mid_len
                                    {
                                        stack.push(HistogramTask::Range {
                                            a_start: a_mid_start + anchor_a + anchor_len,
                                            a_end: a_mid_start + a_mid_len,
                                            b_start: b_mid_start + anchor_b + anchor_len,
                                            b_end: b_mid_start + b_mid_len,
                                            phase2_depth: next_p2,
                                        });
                                    }
                                    stack.push(HistogramTask::EmitEqual {
                                        left_start: a_mid_off + anchor_a,
                                        right_start: b_mid_off + anchor_b,
                                        len: anchor_len,
                                    });
                                    if anchor_a > 0 || anchor_b > 0 {
                                        stack.push(HistogramTask::Range {
                                            a_start: a_mid_start,
                                            a_end: a_mid_start + anchor_a,
                                            b_start: b_mid_start,
                                            b_end: b_mid_start + anchor_b,
                                            phase2_depth: next_p2,
                                        });
                                    }
                                }
                            }
                            None => {
                                myers_iterative(a_mid, a_mid_off, b_mid, b_mid_off, scratch, out);
                            }
                        }
                    }
                }
            }
        }
    }
}

/// Expand unique common token matches into maximal contiguous runs (including adjacent non-unique
/// lines such as braces/blank lines), then select the maximum-weight non-overlapping increasing chain.
fn unique_weighted_anchor_runs(a: &[u32], b: &[u32]) -> Vec<MatchRun> {
    let pairs = find_unique_common_pairs(a, b);
    if pairs.is_empty() {
        return Vec::new();
    }

    // Expand each uncovered unique pair into its maximal contiguous matching run.
    let mut runs: Vec<MatchRun> = Vec::new();
    let mut covered_a_end = 0usize;

    for (ia, ib) in pairs {
        if ia < covered_a_end {
            continue;
        }
        let mut sa = ia;
        let mut sb = ib;
        while sa > 0 && sb > 0 && a[sa - 1] == b[sb - 1] {
            sa -= 1;
            sb -= 1;
        }
        let mut ea = ia + 1;
        let mut eb = ib + 1;
        while ea < a.len() && eb < b.len() && a[ea] == b[eb] {
            ea += 1;
            eb += 1;
        }
        // Trim start if expansion overlapped the previous run in `a`.
        if sa < covered_a_end {
            let trim = covered_a_end - sa;
            sa += trim;
            sb += trim;
        }
        if sa < ea {
            runs.push(MatchRun {
                a_start: sa,
                b_start: sb,
                len: ea - sa,
            });
            covered_a_end = ea;
        }
    }

    if runs.is_empty() {
        return Vec::new();
    }

    // Fast path when all runs are already non-overlapping and strictly increasing in `b`.
    if runs
        .windows(2)
        .all(|w| w[0].b_start + w[0].len <= w[1].b_start)
    {
        return runs;
    }

    // Maximum-weight strictly increasing chain of non-overlapping runs via Fenwick tree (O(R log R)).
    let r_count = runs.len();
    let mut b_coords: Vec<usize> = Vec::with_capacity(r_count * 2);
    for r in &runs {
        b_coords.push(r.b_start);
        b_coords.push(r.b_start + r.len);
    }
    b_coords.sort_unstable();
    b_coords.dedup();

    let bit_size = b_coords.len();
    let mut bit_val: Vec<(usize, usize)> = vec![(0, usize::MAX); bit_size + 1];
    let mut prev_run: Vec<Option<usize>> = vec![None; r_count];
    let mut best_total = 0usize;
    let mut best_end_idx = 0usize;

    for (i, run) in runs.iter().enumerate() {
        // Query max weight among runs whose `b_end <= run.b_start`.
        let q_idx = b_coords.partition_point(|&x| x <= run.b_start);
        let mut best_prev_w = 0usize;
        let mut best_prev_i = usize::MAX;
        let mut idx = q_idx;
        while idx > 0 {
            let (w, pi) = bit_val[idx];
            if w > best_prev_w {
                best_prev_w = w;
                best_prev_i = pi;
            }
            idx &= idx - 1;
        }

        let cur_w = best_prev_w + run.len;
        if best_prev_i != usize::MAX {
            prev_run[i] = Some(best_prev_i);
        }
        if cur_w > best_total {
            best_total = cur_w;
            best_end_idx = i;
        }

        // Update BIT at compressed position of `run.b_start + run.len`.
        let u_idx = b_coords.partition_point(|&x| x < run.b_start + run.len) + 1;
        let mut idx = u_idx;
        while idx <= bit_size {
            if cur_w > bit_val[idx].0 {
                bit_val[idx] = (cur_w, i);
            }
            idx += idx.isolate_lowest_one();
        }
    }

    let mut chosen = Vec::new();
    let mut cur = Some(best_end_idx);
    while let Some(idx) = cur {
        chosen.push(runs[idx]);
        cur = prev_run[idx];
    }
    chosen.reverse();
    chosen
}

/// Find the common run containing the rarest token in `a` (up to `HISTOGRAM_MAX_CHAIN`).
/// Uses O(1) flat dense arrays when token IDs are compact.
fn find_histogram_anchor(a: &[u32], b: &[u32]) -> Option<(usize, usize, usize)> {
    let max_tok = a.iter().copied().max().unwrap_or(0) as usize;
    let dense_limit = (a.len() + b.len()).saturating_mul(4).saturating_add(256);

    if max_tok <= dense_limit && a.len() < u32::MAX as usize {
        return find_histogram_anchor_dense(a, b, max_tok);
    }

    let mut head: HashMap<u32, usize> = HashMap::with_capacity(a.len());
    let mut counts: HashMap<u32, usize> = HashMap::with_capacity(a.len());
    let mut next_occ: Vec<usize> = vec![usize::MAX; a.len()];

    for (idx, &tok) in a.iter().enumerate().rev() {
        let count = counts.entry(tok).or_insert(0);
        *count += 1;
        if *count <= HISTOGRAM_MAX_CHAIN {
            let prev = head.insert(tok, idx);
            if let Some(p) = prev {
                next_occ[idx] = p;
            }
        } else {
            head.remove(&tok);
        }
    }

    let mut best: Option<(usize, usize, usize)> = None;
    let mut best_count = HISTOGRAM_MAX_CHAIN + 1;
    let mut best_len = 0usize;

    let mut b_idx = 0usize;
    while b_idx < b.len() {
        let tok = b[b_idx];
        let Some(&start_a) = head.get(&tok) else {
            b_idx += 1;
            continue;
        };
        let occ_count = counts.get(&tok).copied().unwrap_or(HISTOGRAM_MAX_CHAIN + 1);
        if occ_count > best_count {
            b_idx += 1;
            continue;
        }

        let mut next_b = b_idx + 1;
        let mut cur_a = start_a;
        while cur_a != usize::MAX {
            let mut sa = cur_a;
            let mut sb = b_idx;
            let mut min_c = occ_count;

            while sa > 0 && sb > 0 && a[sa - 1] == b[sb - 1] {
                sa -= 1;
                sb -= 1;
                let c = counts.get(&a[sa]).copied().unwrap_or(HISTOGRAM_MAX_CHAIN + 1);
                if c < min_c {
                    min_c = c;
                }
            }

            let mut ea = cur_a + 1;
            let mut eb = b_idx + 1;
            while ea < a.len() && eb < b.len() && a[ea] == b[eb] {
                let c = counts.get(&a[ea]).copied().unwrap_or(HISTOGRAM_MAX_CHAIN + 1);
                if c < min_c {
                    min_c = c;
                }
                ea += 1;
                eb += 1;
            }

            if eb > next_b {
                next_b = eb;
            }

            let run_len = ea - sa;
            if min_c < best_count || (min_c == best_count && run_len > best_len) {
                best = Some((sa, sb, run_len));
                best_count = min_c;
                best_len = run_len;
            }

            while cur_a != usize::MAX && cur_a < ea {
                cur_a = next_occ[cur_a];
            }
        }

        b_idx = next_b;
    }

    best
}

fn find_histogram_anchor_dense(
    a: &[u32],
    b: &[u32],
    max_tok: usize,
) -> Option<(usize, usize, usize)> {
    const NONE: u32 = u32::MAX;
    const CAP: u16 = (HISTOGRAM_MAX_CHAIN + 1) as u16;

    let mut head = vec![NONE; max_tok + 1];
    let mut counts = vec![0u16; max_tok + 1];
    let mut next_occ = vec![NONE; a.len()];

    for (idx, &tok) in a.iter().enumerate().rev() {
        let t = tok as usize;
        let c = counts[t].saturating_add(1).min(CAP);
        counts[t] = c;
        if (c as usize) <= HISTOGRAM_MAX_CHAIN {
            next_occ[idx] = head[t];
            head[t] = idx as u32;
        } else {
            head[t] = NONE;
        }
    }

    let mut best: Option<(usize, usize, usize)> = None;
    let mut best_count = HISTOGRAM_MAX_CHAIN + 1;
    let mut best_len = 0usize;

    let mut b_idx = 0usize;
    while b_idx < b.len() {
        let t = b[b_idx] as usize;
        if t > max_tok {
            b_idx += 1;
            continue;
        }
        let start_a = head[t];
        if start_a == NONE {
            b_idx += 1;
            continue;
        }
        let occ_count = counts[t] as usize;
        if occ_count > best_count {
            b_idx += 1;
            continue;
        }

        let mut next_b = b_idx + 1;
        let mut cur_a = start_a;
        while cur_a != NONE {
            let mut sa = cur_a as usize;
            let mut sb = b_idx;
            let mut min_c = occ_count;

            while sa > 0 && sb > 0 && a[sa - 1] == b[sb - 1] {
                sa -= 1;
                sb -= 1;
                let c = counts[a[sa] as usize] as usize;
                if c < min_c {
                    min_c = c;
                }
            }

            let mut ea = cur_a as usize + 1;
            let mut eb = b_idx + 1;
            while ea < a.len() && eb < b.len() && a[ea] == b[eb] {
                let c = counts[a[ea] as usize] as usize;
                if c < min_c {
                    min_c = c;
                }
                ea += 1;
                eb += 1;
            }

            if eb > next_b {
                next_b = eb;
            }

            let run_len = ea - sa;
            if min_c < best_count || (min_c == best_count && run_len > best_len) {
                best = Some((sa, sb, run_len));
                best_count = min_c;
                best_len = run_len;
            }

            while cur_a != NONE && (cur_a as usize) < ea {
                cur_a = next_occ[cur_a as usize];
            }
        }

        b_idx = next_b;
    }

    best
}

// =============================================================================
// Coalescing & Boundary Shifting
// =============================================================================

/// Shift pure Delete/Insert chunks downward when leading and trailing tokens match,
/// producing cleaner human-readable hunk boundaries (e.g. closing braces stay attached).
fn shift_equal_boundaries(left: &[u32], right: &[u32], raw: Vec<RawOp>) -> Vec<RawOp> {
    let mut merged: Vec<RawOp> = Vec::with_capacity(raw.len());
    for op in raw {
        match (merged.last_mut(), op) {
            (
                Some(RawOp::Equal {
                    left_start: ls,
                    right_start: rs,
                    len,
                }),
                RawOp::Equal {
                    left_start: ls2,
                    right_start: rs2,
                    len: len2,
                },
            ) if *ls + *len == ls2 && *rs + *len == rs2 => {
                *len += len2;
            }
            (
                Some(RawOp::Delete {
                    left_start: ls,
                    right_pos: rp,
                    len,
                }),
                RawOp::Delete {
                    left_start: ls2,
                    right_pos: rp2,
                    len: len2,
                },
            ) if *ls + *len == ls2 && *rp == rp2 => {
                *len += len2;
            }
            (
                Some(RawOp::Insert {
                    left_pos: lp,
                    right_start: rs,
                    len,
                }),
                RawOp::Insert {
                    left_pos: lp2,
                    right_start: rs2,
                    len: len2,
                },
            ) if *lp == lp2 && *rs + *len == rs2 => {
                *len += len2;
            }
            (_, op) => merged.push(op),
        }
    }

    for i in 1..merged.len().saturating_sub(1) {
        let prev = merged[i - 1];
        let curr = merged[i];
        let next = merged[i + 1];

        match (prev, curr, next) {
            (
                RawOp::Equal {
                    left_start: pls,
                    right_start: prs,
                    len: plen,
                },
                RawOp::Insert {
                    left_pos: lp,
                    right_start: rs,
                    len: ilen,
                },
                RawOp::Equal {
                    left_start: nls,
                    right_start: nrs,
                    len: nlen,
                },
            ) => {
                let mut shift = 0usize;
                while shift < nlen && right[rs + shift] == right[nrs + shift] {
                    shift += 1;
                }
                if shift > 0 {
                    merged[i - 1] = RawOp::Equal {
                        left_start: pls,
                        right_start: prs,
                        len: plen + shift,
                    };
                    merged[i] = RawOp::Insert {
                        left_pos: lp + shift,
                        right_start: rs + shift,
                        len: ilen,
                    };
                    merged[i + 1] = RawOp::Equal {
                        left_start: nls + shift,
                        right_start: nrs + shift,
                        len: nlen - shift,
                    };
                }
            }
            (
                RawOp::Equal {
                    left_start: pls,
                    right_start: prs,
                    len: plen,
                },
                RawOp::Delete {
                    left_start: ls,
                    right_pos: rp,
                    len: dlen,
                },
                RawOp::Equal {
                    left_start: nls,
                    right_start: nrs,
                    len: nlen,
                },
            ) => {
                let mut shift = 0usize;
                while shift < nlen && left[ls + shift] == left[nls + shift] {
                    shift += 1;
                }
                if shift > 0 {
                    merged[i - 1] = RawOp::Equal {
                        left_start: pls,
                        right_start: prs,
                        len: plen + shift,
                    };
                    merged[i] = RawOp::Delete {
                        left_start: ls + shift,
                        right_pos: rp + shift,
                        len: dlen,
                    };
                    merged[i + 1] = RawOp::Equal {
                        left_start: nls + shift,
                        right_start: nrs + shift,
                        len: nlen - shift,
                    };
                }
            }
            _ => {}
        }
    }

    merged
        .into_iter()
        .filter(|op| match *op {
            RawOp::Equal { len, .. } | RawOp::Delete { len, .. } | RawOp::Insert { len, .. } => {
                len > 0
            }
        })
        .collect()
}

fn coalesce_ops(raw: Vec<RawOp>) -> Vec<DiffOp> {
    let mut ops: Vec<DiffOp> = Vec::with_capacity(raw.len());
    let mut i = 0usize;

    while i < raw.len() {
        match raw[i] {
            RawOp::Equal {
                left_start,
                right_start,
                len,
            } => {
                let l_range = left_start..left_start + len;
                let r_range = right_start..right_start + len;
                if let Some(DiffOp::Equal { left, right }) = ops.last_mut()
                    && left.end == l_range.start
                    && right.end == r_range.start
                {
                    left.end = l_range.end;
                    right.end = r_range.end;
                } else {
                    ops.push(DiffOp::Equal {
                        left: l_range,
                        right: r_range,
                    });
                }
                i += 1;
            }
            RawOp::Delete { .. } | RawOp::Insert { .. } => {
                let mut del_start: Option<usize> = None;
                let mut del_end = 0usize;
                let mut ins_start: Option<usize> = None;
                let mut ins_end = 0usize;
                let mut left_pos_anchor = 0usize;
                let mut right_pos_anchor = 0usize;

                while i < raw.len() {
                    match raw[i] {
                        RawOp::Delete {
                            left_start,
                            right_pos,
                            len,
                        } => {
                            if del_start.is_none() {
                                del_start = Some(left_start);
                                right_pos_anchor = right_pos;
                            }
                            del_end = left_start + len;
                            i += 1;
                        }
                        RawOp::Insert {
                            left_pos,
                            right_start,
                            len,
                        } => {
                            if ins_start.is_none() {
                                ins_start = Some(right_start);
                                left_pos_anchor = left_pos;
                            }
                            ins_end = right_start + len;
                            i += 1;
                        }
                        RawOp::Equal { .. } => break,
                    }
                }

                match (del_start, ins_start) {
                    (Some(ds), Some(is)) => ops.push(DiffOp::Replace {
                        left: ds..del_end,
                        right: is..ins_end,
                    }),
                    (Some(ds), None) => ops.push(DiffOp::Delete {
                        left: ds..del_end,
                        right_pos: right_pos_anchor,
                    }),
                    (None, Some(is)) => ops.push(DiffOp::Insert {
                        left_pos: left_pos_anchor,
                        right: is..ins_end,
                    }),
                    (None, None) => {}
                }
            }
        }
    }

    ops
}
