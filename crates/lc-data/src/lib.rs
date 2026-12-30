//! Specialized data comparison engines for LovelyCompare:
//! - [`table`]: CSV/TSV, Excel/ODS, Apache Parquet, NDJSON/JSONL, and SQL Dump multi-sheet
//!   comparison with composite key-column matching, numeric tolerance, live cell editing,
//!   Undo/Redo, and CSV/TSV export.
//! - [`ndjson`]: Streaming NDJSON / JSONL record loader with unioned schema discovery and row caps.
//! - [`sql_dump`]: Pure-Rust SQL dump (`CREATE TABLE` + multi-row `INSERT`) multi-sheet parser.
//! - [`parquet_cmp`]: Apache Parquet schema evolution diff and bounded/sampled row loader.
//! - [`structured`]: JSON/YAML/TOML/XML key-order-insensitive tree diff, array ID/LCS alignment,
//!   explicit type-change detection, flattened dotted-path rows, and pretty raw output.
//! - [`hex`]: `memmap2` O(1)-RAM large-file binary diff, windowed insert/delete resync,
//!   Multi-Endian Data Inspector, sparse patch editing with Undo/Redo, and atomic save.
//! - [`image_cmp`]: 7-format image loader, Pixel Diff Heatmap, Onion-Skin Overlay, Split Curtain,
//!   PSNR/SSIM metrics, diff bounding box, and basic + EXIF metadata diff.

pub mod error;
pub mod hex;
pub mod image_cmp;
pub mod ndjson;
pub mod parquet_cmp;
pub mod sql_dump;
pub mod structured;
pub mod table;

pub use error::{DataError, DataResult};
pub use lc_core::{ComparisonRules, DiffKind, SessionKind};

pub use hex::{
    BytesPerRow, DataInspectorValues, HexByteStatus, HexCompareSession, HexDiffMode, HexDocument,
    HexOverviewBucket, HexOverviewSnapshot, HexResyncChunk, HexRow, HexSearchQuery, HexSide,
    inspect_bytes, parse_hex_pattern, search_document,
};
pub use image_cmp::{
    DiffBoundingBox, ImageCompareOptions, ImageCompareResult, ImageDiffMetrics, ImageDiffMode,
    LoadedImage, MetadataCategory, MetadataDiffRow, RgbaImageBuffer, ToleranceMetric,
    compare_images, diff_metadata, render_onion_skin, render_split_curtain,
};
pub use ndjson::{
    DEFAULT_NDJSON_MAX_ROWS, NdjsonLoadOptions, NdjsonLoadResult, is_ndjson_extension,
    load_ndjson_bytes, load_ndjson_bytes_with_options, load_ndjson_file,
    load_ndjson_file_with_options, load_ndjson_reader, load_ndjson_str,
};
pub use parquet_cmp::{
    DEFAULT_PARQUET_MAX_ROWS, ParquetColumnChangeKind, ParquetColumnSchema,
    ParquetColumnSchemaDiff, ParquetCompareResult, ParquetFileSummary, ParquetLoadOptions,
    ParquetLoadResult, ParquetSchemaDiff, compare_parquet_files, compare_parquet_schemas_bytes,
    compare_parquet_schemas_files, compare_parquet_schemas_only, diff_parquet_schemas,
    inspect_parquet_bytes, inspect_parquet_file, is_parquet_extension, is_parquet_magic,
    load_parquet_bytes, load_parquet_bytes_with_options, load_parquet_file,
    load_parquet_file_with_options,
};
pub use sql_dump::{
    DEFAULT_SQL_MAX_ROWS, SqlColumnDef, SqlDumpParseResult, SqlLoadOptions, SqlTableSchema,
    is_sql_extension, load_sql_dump_bytes, load_sql_dump_bytes_with_options, load_sql_dump_file,
    load_sql_dump_file_with_options, load_sql_dump_str, load_sql_dump_str_with_options,
    parse_sql_dump, parse_sql_dump_with_options,
};
pub use structured::{
    FlatStructuredRow, StructuredDiffNode, StructuredDiffOptions, StructuredDiffResult,
    StructuredDiffStats, StructuredFormat, StructuredNodeStatus, StructuredValue,
    StructuredValueType, compare_structured_files, compare_structured_str,
    compare_structured_values, compare_structured_values_owned, format_pretty, parse_structured,
};
pub use table::{
    AlignedTableCell, AlignedTableRow, CellDiffStatus, RowAlignmentMode, RowDiffStatus,
    TableCompareOptions, TableCompareSession, TableDiffResult, TableDiffStats, TableFormat,
    TableSheet, TableSide, TableWorkbook, compare_tables, detect_delimiter, export_sheet_csv,
    export_sheet_delimited, export_sheet_tsv,
};

/// Crate identifier marker.
pub const CRATE_NAME: &str = "lc-data";
