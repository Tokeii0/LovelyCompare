//! Specialized data comparison engines for LovelyCompare:
//! - [`table`]: CSV/TSV & Excel/ODS multi-sheet comparison with composite key-column matching,
//!   numeric tolerance, live cell editing, Undo/Redo, and CSV/TSV export.
//! - [`structured`]: JSON/YAML/TOML/XML key-order-insensitive tree diff, array ID/LCS alignment,
//!   explicit type-change detection, flattened dotted-path rows, and pretty raw output.
//! - [`hex`]: `memmap2` O(1)-RAM large-file binary diff, windowed insert/delete resync,
//!   Multi-Endian Data Inspector, sparse patch editing with Undo/Redo, and atomic save.
//! - [`image_cmp`]: 7-format image loader, Pixel Diff Heatmap, Onion-Skin Overlay, Split Curtain,
//!   PSNR/SSIM metrics, diff bounding box, and basic + EXIF metadata diff.

pub mod error;
pub mod hex;
pub mod image_cmp;
pub mod structured;
pub mod table;

pub use error::{DataError, DataResult};
pub use lc_core::{ComparisonRules, DiffKind, SessionKind};

pub use hex::{
    BytesPerRow, DataInspectorValues, HexByteStatus, HexCompareSession, HexDiffMode, HexDocument,
    HexResyncChunk, HexRow, HexSearchQuery, HexSide, inspect_bytes, parse_hex_pattern,
    search_document,
};
pub use image_cmp::{
    DiffBoundingBox, ImageCompareOptions, ImageCompareResult, ImageDiffMetrics, ImageDiffMode,
    LoadedImage, MetadataCategory, MetadataDiffRow, RgbaImageBuffer, ToleranceMetric,
    compare_images, diff_metadata, render_onion_skin, render_split_curtain,
};
pub use structured::{
    FlatStructuredRow, StructuredDiffNode, StructuredDiffOptions, StructuredDiffResult,
    StructuredDiffStats, StructuredFormat, StructuredNodeStatus, StructuredValue,
    StructuredValueType, compare_structured_files, compare_structured_str,
    compare_structured_values, format_pretty, parse_structured,
};
pub use table::{
    AlignedTableCell, AlignedTableRow, CellDiffStatus, RowAlignmentMode, RowDiffStatus,
    TableCompareOptions, TableCompareSession, TableDiffResult, TableDiffStats, TableFormat,
    TableSheet, TableSide, TableWorkbook, compare_tables, detect_delimiter, export_sheet_csv,
    export_sheet_delimited, export_sheet_tsv,
};

/// Crate identifier marker.
pub const CRATE_NAME: &str = "lc-data";
