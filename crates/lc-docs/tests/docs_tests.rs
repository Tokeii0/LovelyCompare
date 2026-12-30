use std::io::{Cursor, Write};

use lc_core::{Locale, ThemeId};
use lc_diff::InlineTag;
use lc_docs::{
    DocBlockKind, DocBlockStatus, DocCompareReport, DocFormat, PdfBuildSpec, PptxSlideInput,
    RevisionKind, build_demo_docx_pair, build_demo_pdf_pair, build_demo_pptx_pair, build_pdf_bytes,
    build_pptx_zip, compare_document_bytes, compare_document_files, compare_documents,
    export_doc_html, export_doc_json, export_doc_markdown, extract_document_bytes,
};
use lopdf::content::{Content, Operation};
use lopdf::{Document, Object, Stream, StringFormat, dictionary};
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

#[test]
fn docx_forensic_extraction_and_diff() {
    let (left_bytes, right_bytes) = build_demo_docx_pair().expect("demo docx pair");

    let left = extract_document_bytes("contract_v1.docx", &left_bytes).expect("extract left docx");
    let right =
        extract_document_bytes("contract_v2.docx", &right_bytes).expect("extract right docx");

    assert_eq!(left.format, DocFormat::Docx);
    assert_eq!(right.format, DocFormat::Docx);
    assert_eq!(left.sha256.len(), 64);
    assert_eq!(left.blake3.len(), 64);
    assert_ne!(left.sha256, right.sha256);

    // Headings & outline
    assert!(left.blocks.iter().any(|b| b.kind == DocBlockKind::Heading
        && b.heading_level == Some(1)
        && b.text.contains("Master Cloud Infrastructure")));
    assert_eq!(left.outline.len(), 3);
    assert_eq!(left.outline[0].level, 1);
    assert_eq!(left.outline[1].level, 2);

    // Embedded pricing table (4 rows x 4 cols)
    assert_eq!(left.tables.len(), 1);
    assert_eq!(left.tables[0].row_count(), 4);
    assert_eq!(left.tables[0].col_count(), 4);
    assert_eq!(left.tables[0].rows[3][3], "$180,000");
    assert_eq!(right.tables[0].rows[3][3], "$210,000");

    // Tracked changes (w:ins & w:del with author & date)
    assert_eq!(left.tracked_changes.len(), 2);
    assert_eq!(left.tracked_changes[0].kind, RevisionKind::Insertion);
    assert_eq!(
        left.tracked_changes[0].author.as_deref(),
        Some("Alice Mercer")
    );
    assert!(left.tracked_changes[0].text.contains("99.95%"));
    assert_eq!(left.tracked_changes[1].kind, RevisionKind::Deletion);
    assert!(left.tracked_changes[1].text.contains("99.90%"));

    assert_eq!(right.tracked_changes.len(), 2);
    assert_eq!(
        right.tracked_changes[0].author.as_deref(),
        Some("Marcus Vance")
    );
    assert!(right.tracked_changes[0].text.contains("99.50%"));

    // Comments (word/comments.xml)
    assert_eq!(left.comments.len(), 1);
    assert_eq!(right.comments.len(), 2);
    assert_eq!(right.comments[1].author.as_deref(), Some("Marcus Vance"));
    assert!(right.comments[1].text.contains("midnight review"));

    // Metadata (docProps/core.xml & docProps/app.xml)
    assert_eq!(left.metadata.creator.as_deref(), Some("Alice Mercer"));
    assert_eq!(
        right.metadata.last_modified_by.as_deref(),
        Some("Marcus Vance")
    );
    assert_eq!(
        left.metadata.application.as_deref(),
        Some("Microsoft Office Word")
    );
    assert_eq!(
        right.metadata.application.as_deref(),
        Some("LibreOffice/24.8")
    );
    assert_eq!(left.metadata.pages, Some(2));
    assert_eq!(left.metadata.words, Some(118));

    // Full diff report
    let report = compare_documents(&left, &right).expect("compare docx");
    assert!(!report.identical_bytes);
    assert!(report.summary.forensic_tamper_flags >= 4);
    assert!(report.metadata_diffs.iter().any(|m| m.key == "Last Modified By" && m.forensic_flag));
    assert!(report.metadata_diffs.iter().any(|m| m.key == "Modified" && m.forensic_flag));
    assert!(report.metadata_diffs.iter().any(|m| m.key == "Application" && m.forensic_flag));

    // Block diffs: modified paragraphs, modified table, added liability waiver paragraph
    assert!(report.summary.equal_blocks >= 3);
    assert!(report.summary.modified_blocks >= 3);
    assert_eq!(report.summary.added_blocks, 1);

    let net_payment_diff = report
        .block_diffs
        .iter()
        .find(|b| {
            b.status == DocBlockStatus::Modified
                && b.left_text.as_deref().unwrap_or("").contains("Net 30")
        })
        .expect("expected Net 30 -> Net 60 modified paragraph");
    let inline = net_payment_diff
        .inline_diff
        .as_ref()
        .expect("inline word diff spans");
    assert!(
        inline
            .left_spans
            .iter()
            .any(|s| s.tag == InlineTag::Delete && s.text.contains("30"))
    );
    assert!(
        inline
            .right_spans
            .iter()
            .any(|s| s.tag == InlineTag::Insert && s.text.contains("60"))
    );

    // Table diff present and modified
    assert!(report
        .block_diffs
        .iter()
        .any(|b| b.kind == DocBlockKind::Table && b.status == DocBlockStatus::Modified));

    // Added liability waiver paragraph
    assert!(report.block_diffs.iter().any(|b| {
        b.status == DocBlockStatus::Added
            && b.right_text
                .as_deref()
                .unwrap_or("")
                .contains("consequential damages")
    }));

    // Tracked changes & comments diff
    assert_eq!(report.tracked_changes_diff.left_only.len(), 2);
    assert_eq!(report.tracked_changes_diff.right_only.len(), 2);
    assert_eq!(report.comments_diff.common.len(), 1);
    assert_eq!(report.comments_diff.right_only.len(), 1);
}

#[test]
fn docx_magic_byte_detection_disk_roundtrip_and_sdt_table_revisions() {
    let (left_bytes, right_bytes) = build_demo_docx_pair().expect("demo docx pair");

    // Auto-detect DOCX by PK ZIP interior even with misleading/missing extension
    let detected = extract_document_bytes("unknown_payload.bin", &left_bytes)
        .expect("magic-byte docx detection");
    assert_eq!(detected.format, DocFormat::Docx);

    // Round-trip through real files on disk via compare_document_files
    let dir = tempfile::tempdir().expect("temp dir");
    let left_path = dir.path().join("bid_left.docx");
    let right_path = dir.path().join("bid_right.docx");
    std::fs::write(&left_path, &left_bytes).expect("write left");
    std::fs::write(&right_path, &right_bytes).expect("write right");

    let file_report = compare_document_files(&left_path, &right_path).expect("compare files");
    assert_eq!(file_report.left.file_name, "bid_left.docx");
    assert!(file_report.left.file_path.is_some());
    assert_eq!(file_report.summary.added_blocks, 1);

    // Custom DOCX containing <w:sdt> content control and tracked changes inside a table cell
    let mut cursor = Cursor::new(Vec::new());
    {
        let mut zip = ZipWriter::new(&mut cursor);
        let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
        zip.start_file("word/document.xml", opts).expect("start");
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:body>
    <w:sdt>
      <w:sdtContent>
        <w:p>
          <w:pPr><w:outlineLvl w:val="0"/></w:pPr>
          <w:r><w:t>Content Control Heading</w:t></w:r>
        </w:p>
      </w:sdtContent>
    </w:sdt>
    <w:tbl>
      <w:tr>
        <w:tc>
          <w:p>
            <w:r><w:t>Rate: </w:t></w:r>
            <w:del w:id="1" w:author="Auditor" w:date="2026-05-01T12:00:00Z"><w:r><w:delText>$100</w:delText></w:r></w:del>
            <w:ins w:id="2" w:author="Auditor" w:date="2026-05-01T12:01:00Z"><w:r><w:t>$125</w:t></w:r></w:ins>
          </w:p>
        </w:tc>
      </w:tr>
    </w:tbl>
  </w:body>
</w:document>"#;
        zip.write_all(xml.as_bytes()).expect("write");
        zip.finish().expect("finish");
    }
    let custom = extract_document_bytes("sdt_table.docx", &cursor.into_inner())
        .expect("extract custom docx");
    assert_eq!(custom.blocks.len(), 2);
    assert_eq!(custom.blocks[0].kind, DocBlockKind::Heading);
    assert_eq!(custom.blocks[0].heading_level, Some(1));
    assert_eq!(custom.blocks[1].kind, DocBlockKind::Table);
    assert!(custom.blocks[1].text.contains("Rate: $125"));
    assert_eq!(custom.tracked_changes.len(), 2);
}

#[test]
fn pptx_forensic_extraction_numeric_slide_order_and_notes_diff() {
    let (left_bytes, right_bytes) = build_demo_pptx_pair().expect("demo pptx pair");

    // Verify magic-byte auto-detection without extension
    let left = extract_document_bytes("deck_without_ext", &left_bytes).expect("extract pptx");
    assert_eq!(left.format, DocFormat::Pptx);
    assert_eq!(left.slides.len(), 3);
    assert_eq!(
        left.slides[0].title.as_deref(),
        Some("Q4 Architecture & Security Review")
    );
    assert_eq!(
        left.slides[0].notes.as_deref(),
        Some("Emphasize zero downtime during eu-central migration.")
    );
    // Ensure slide number placeholder (sldNum) was not leaked into speaker notes
    assert!(!left.slides[0].notes.as_deref().unwrap_or("").contains('\n'));

    let report = compare_document_bytes("deck_v1.pptx", &left_bytes, "deck_v2.pptx", &right_bytes)
        .expect("compare pptx");
    assert_eq!(report.left.slides.len(), 3);
    assert_eq!(report.right.slides.len(), 4);
    assert_eq!(report.summary.equal_blocks, 2);
    assert_eq!(report.summary.modified_blocks, 1);
    assert_eq!(report.summary.added_blocks, 1);
    assert!(report.summary.forensic_tamper_flags >= 3);

    // Slide 2 should be Modified with both text inline diff and speaker notes inline diff
    let slide2 = report
        .block_diffs
        .iter()
        .find(|b| b.status == DocBlockStatus::Modified)
        .expect("modified slide 2");
    assert_eq!(slide2.kind, DocBlockKind::Slide);
    assert!(slide2.inline_diff.is_some());
    assert!(slide2.notes_inline_diff.is_some());
    assert!(slide2.right_notes.as_deref().unwrap_or("").contains("18% GPU burst"));

    // Verify strict numeric slide ordering across >= 11 slides (slide10 must come AFTER slide2..9!)
    let mut slides_11 = Vec::new();
    // Intentionally supply slides in reverse order when creating the ZIP archive
    for n in (1..=11u32).rev() {
        slides_11.push(PptxSlideInput {
            number: n,
            title: format!("Chapter {n}"),
            bullets: vec![format!("Slide body number {n}")],
            notes: Some(format!("Speaker note for slide {n}")),
        });
    }
    let deck_bytes = build_pptx_zip(
        &slides_11,
        "11-Slide Ordering Test",
        "Tester",
        "Tester",
        "2026-01-01T00:00:00Z",
        "2026-01-01T00:00:00Z",
        "1",
        "LovelyTest",
    )
    .expect("build 11-slide pptx");
    let parsed_11 = extract_document_bytes("ordered.pptx", &deck_bytes).expect("extract 11 slides");
    let numbers: Vec<u32> = parsed_11.slides.iter().map(|s| s.number).collect();
    assert_eq!(numbers, vec![1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]);
    assert_eq!(parsed_11.slides[1].title.as_deref(), Some("Chapter 2"));
    assert_eq!(parsed_11.slides[9].title.as_deref(), Some("Chapter 10"));
    assert_eq!(
        parsed_11.slides[10].notes.as_deref(),
        Some("Speaker note for slide 11")
    );
}

#[test]
fn pdf_forensic_extraction_info_metadata_and_diff() {
    let (left_bytes, right_bytes) = build_demo_pdf_pair().expect("demo pdf pair");

    // Auto-detect PDF by %PDF magic bytes even without .pdf extension
    let left = extract_document_bytes("audit_raw_blob", &left_bytes).expect("extract left pdf");
    assert_eq!(left.format, DocFormat::Pdf);
    assert_eq!(left.pages.len(), 2);
    assert_eq!(left.metadata.pdf_version.as_deref(), Some("1.7"));
    assert!(!left.metadata.encrypted);
    assert_eq!(
        left.metadata.title.as_deref(),
        Some("Annual Financial Audit Statement 2026")
    );
    assert_eq!(
        left.metadata.creator.as_deref(),
        Some("Sarah Jenkins, CPA")
    );
    assert_eq!(left.metadata.producer.as_deref(), Some("pdfTeX-1.40.26"));
    assert!(left.pages[0].text.contains("USD 14,250,000"));
    assert!(left.pages[1].text.contains("Internal Control Attestation"));

    let report =
        compare_document_bytes("audit_orig.pdf", &left_bytes, "audit_mod.pdf", &right_bytes)
            .expect("compare pdf");
    assert_eq!(report.left.pages.len(), 2);
    assert_eq!(report.right.pages.len(), 3);
    assert_eq!(report.summary.modified_blocks, 1);
    assert_eq!(report.summary.equal_blocks, 1);
    assert_eq!(report.summary.added_blocks, 1);

    // Forensic PDF metadata tampering flags (Author, Producer, Modified)
    assert!(report.metadata_diffs.iter().any(|m| m.key == "Author" && m.forensic_flag));
    assert!(report.metadata_diffs.iter().any(|m| m.key == "Producer" && m.forensic_flag));
    assert!(report.metadata_diffs.iter().any(|m| m.key == "Modified" && m.forensic_flag));

    let page1_diff = report
        .block_diffs
        .iter()
        .find(|b| b.kind == DocBlockKind::Page && b.status == DocBlockStatus::Modified)
        .expect("modified page 1");
    let inline = page1_diff.inline_diff.as_ref().expect("inline pdf diff");
    assert!(
        inline
            .left_spans
            .iter()
            .any(|s| s.tag == InlineTag::Delete && s.text.contains("14"))
    );
    assert!(
        inline
            .right_spans
            .iter()
            .any(|s| s.tag == InlineTag::Insert && s.text.contains("18"))
    );

    assert!(report.block_diffs.iter().any(|b| {
        b.status == DocBlockStatus::Added
            && b.right_text
                .as_deref()
                .unwrap_or("")
                .contains("Supplemental Addendum")
    }));
}

#[test]
fn pdf_tj_array_fallback_and_utf16be_metadata() {
    // Construct a minimal PDF with NO font dictionary (forcing fallback Tj/TJ stream parser)
    // and UTF-16BE BOM encoded /Title in /Info.
    let mut doc = Document::with_version("1.5");
    let pages_id = doc.new_object_id();

    let ops = vec![
        Operation::new("BT", vec![]),
        Operation::new("Td", vec![Object::Integer(50), Object::Integer(700)]),
        Operation::new(
            "TJ",
            vec![Object::Array(vec![
                Object::string_literal("Forensic"),
                Object::Integer(-180),
                Object::string_literal("PDF"),
                Object::Integer(-180),
                Object::string_literal("Fallback"),
            ])],
        ),
        Operation::new("T*", vec![]),
        Operation::new("Tj", vec![Object::string_literal("Line Two Verified")]),
        Operation::new("ET", vec![]),
    ];
    let encoded = Content { operations: ops }.encode().expect("encode");
    let content_id = doc.add_object(Stream::new(dictionary! {}, encoded));
    let page_id = doc.add_object(dictionary! {
        "Type" => "Page",
        "Parent" => pages_id,
        "MediaBox" => vec![0.into(), 0.into(), 612.into(), 792.into()],
        "Contents" => content_id,
    });
    doc.objects.insert(
        pages_id,
        Object::Dictionary(dictionary! {
            "Type" => "Pages",
            "Kids" => vec![page_id.into()],
            "Count" => 1,
        }),
    );
    let catalog_id = doc.add_object(dictionary! {
        "Type" => "Catalog",
        "Pages" => pages_id,
    });

    // UTF-16BE BOM + "审计报告"
    let mut utf16_title: Vec<u8> = vec![0xFE, 0xFF];
    for unit in "审计报告".encode_utf16() {
        utf16_title.extend_from_slice(&unit.to_be_bytes());
    }
    let info_id = doc.add_object(dictionary! {
        "Title" => Object::String(utf16_title, StringFormat::Hexadecimal),
        "Author" => Object::string_literal("Forensic Unit"),
    });
    doc.trailer.set("Root", catalog_id);
    doc.trailer.set("Info", info_id);

    let mut pdf_bytes = Vec::new();
    doc.save_to(&mut pdf_bytes).expect("save pdf");

    let extracted = extract_document_bytes("fallback.pdf", &pdf_bytes).expect("extract fallback");
    assert_eq!(extracted.metadata.title.as_deref(), Some("审计报告"));
    assert_eq!(extracted.pages.len(), 1);
    assert!(extracted.pages[0].text.contains("Forensic PDF Fallback"));
    assert!(extracted.pages[0].text.contains("Line Two Verified"));
}

#[test]
fn report_exporters_xss_escaping_and_plagiarism_plain_text_bridge() {
    let (left_bytes, right_bytes) = build_demo_docx_pair().expect("demo docx");
    let report =
        compare_document_bytes("left.docx", &left_bytes, "right.docx", &right_bytes)
            .expect("compare");

    // Plagiarism bridge: clean text, no XML tags
    let left_plain = report.left_plain_text_for_plagiarism();
    let right_plain = report.right_plain_text_for_plagiarism();
    assert!(left_plain.contains("Master Cloud Infrastructure Supply Agreement"));
    assert!(left_plain.contains("Net 30 days"));
    assert!(right_plain.contains("Net 60 days"));
    assert!(left_plain.contains("$180,000"));
    assert!(!left_plain.contains("<w:"));
    assert!(!right_plain.contains("</w:"));

    // HTML export (EN + ZH, dark + warm themes)
    let html_en = export_doc_html(&report, ThemeId::PrecisionDark, Locale::EnUs);
    assert!(html_en.starts_with("<!DOCTYPE html>"));
    assert!(html_en.contains("lang=\"en-US\""));
    assert!(html_en.contains(&report.left_sha256));
    assert!(html_en.contains(&report.right_blake3));
    assert!(html_en.contains("FORENSIC DIFF"));
    assert!(html_en.contains("<del class=\"w-del\">"));
    assert!(html_en.contains("<ins class=\"w-ins\">"));
    assert!(html_en.contains("Alice Mercer"));
    assert!(html_en.contains("Marcus Vance"));

    let html_zh = export_doc_html(&report, ThemeId::WarmPaper, Locale::ZhCn);
    assert!(html_zh.contains("lang=\"zh-CN\""));
    assert!(html_zh.contains("取证告警"));
    assert!(html_zh.contains("Word 修订记录"));

    // Markdown export
    let md = export_doc_markdown(&report);
    assert!(md.contains("# Office Document Forensic Comparison Report"));
    assert!(md.contains("## Forensic Metadata Diff"));
    assert!(md.contains("## Word Tracked Changes (w:ins / w:del)"));
    assert!(md.contains("## Reviewer Comments"));
    assert!(md.contains(&report.left_sha256));

    // JSON export round-trip
    let json = export_doc_json(&report).expect("json export");
    let roundtrip: DocCompareReport = serde_json::from_str(&json).expect("deserialize json");
    assert_eq!(roundtrip.left_sha256, report.left_sha256);
    assert_eq!(roundtrip.block_diffs.len(), report.block_diffs.len());
    assert_eq!(roundtrip.metadata_diffs.len(), report.metadata_diffs.len());

    // XSS escaping check in HTML export using malicious PDF metadata & body text
    let xss_spec = PdfBuildSpec {
        title: "<script>alert(1)</script>".into(),
        author: "<b>Evil</b>".into(),
        subject: "XSS Test".into(),
        keywords: "security".into(),
        creator: "Test".into(),
        producer: "Test".into(),
        creation_date: "D:20260101000000Z".into(),
        mod_date: "D:20260101000000Z".into(),
        pages: vec![vec!["Payload <img src=x onerror=alert(1)> end".into()]],
    };
    let xss_bytes = build_pdf_bytes(&xss_spec).expect("xss pdf");
    let xss_report = compare_document_bytes("a.pdf", &xss_bytes, "b.pdf", &xss_bytes)
        .expect("identical xss report");
    assert!(xss_report.identical_bytes);
    assert!((xss_report.summary.overall_similarity - 1.0).abs() < 1e-6);

    let xss_html = export_doc_html(&xss_report, ThemeId::PrecisionLight, Locale::EnUs);
    assert!(!xss_html.contains("<script>alert(1)</script>"));
    assert!(!xss_html.contains("<img src=x onerror=alert(1)>"));
    assert!(xss_html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
    assert!(xss_html.contains("&lt;img src=x onerror=alert(1)&gt;"));
}

#[test]
fn invalid_and_corrupted_inputs_return_errors_without_panicking() {
    assert!(extract_document_bytes("random.txt", b"just plain text").is_err());
    assert!(extract_document_bytes("broken.pdf", b"%PDF-1.7\ngarbage bytes").is_err());
    assert!(extract_document_bytes("broken.docx", b"PK\x03\x04corrupted_zip").is_err());
    assert!(extract_document_bytes("broken.pptx", b"not a zip at all").is_err());

    // Valid ZIP that is neither DOCX nor PPTX
    let mut cursor = Cursor::new(Vec::new());
    {
        let mut zip = ZipWriter::new(&mut cursor);
        let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
        zip.start_file("hello.txt", opts).expect("start");
        zip.write_all(b"not office").expect("write");
        zip.finish().expect("finish");
    }
    assert!(extract_document_bytes("plain.zip", &cursor.into_inner()).is_err());
}

#[test]
fn pptx_embedded_table_grouped_shape_and_fallback_notes_without_rels() {
    let mut cursor = Cursor::new(Vec::new());
    {
        let mut zip = ZipWriter::new(&mut cursor);
        let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
        zip.start_file("ppt/presentation.xml", opts).expect("start");
        zip.write_all(b"<p:presentation xmlns:p=\"http://schemas.openxmlformats.org/presentationml/2006/main\"/>")
            .expect("write");
        zip.start_file("ppt/slides/slide1.xml", opts).expect("start");
        let slide_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<p:sld xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main"
       xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main">
  <p:cSld>
    <p:spTree>
      <p:grpSp>
        <p:sp>
          <p:nvSpPr><p:cNvPr id="2" name="Title Box"/><p:nvPr><p:ph type="ctrTitle"/></p:nvPr></p:nvSpPr>
          <p:txBody><a:p><a:r><a:t>Grouped Executive Summary</a:t></a:r></a:p></p:txBody>
        </p:sp>
      </p:grpSp>
      <p:graphicFrame>
        <a:tbl>
          <a:tr>
            <a:tc><a:txBody><a:p><a:r><a:t>Metric</a:t></a:r></a:p></a:txBody></a:tc>
            <a:tc><a:txBody><a:p><a:r><a:t>Q4 Value</a:t></a:r></a:p></a:txBody></a:tc>
          </a:tr>
          <a:tr>
            <a:tc><a:txBody><a:p><a:r><a:t>Latency p99</a:t></a:r></a:p></a:txBody></a:tc>
            <a:tc><a:txBody><a:p><a:r><a:t>18 ms</a:t></a:r></a:p></a:txBody></a:tc>
          </a:tr>
        </a:tbl>
      </p:graphicFrame>
    </p:spTree>
  </p:cSld>
</p:sld>"#;
        zip.write_all(slide_xml.as_bytes()).expect("write");

        // Notes provided directly at ppt/notesSlides/notesSlide1.xml without .rels mapping
        zip.start_file("ppt/notesSlides/notesSlide1.xml", opts)
            .expect("start");
        let notes_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<p:notes xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main"
         xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main">
  <p:cSld>
    <p:spTree>
      <p:sp>
        <p:nvSpPr><p:cNvPr id="2" name="Notes"/><p:nvPr><p:ph type="body"/></p:nvPr></p:nvSpPr>
        <p:txBody><a:p><a:r><a:t>Fallback numeric notes lookup works cleanly.</a:t></a:r></a:p></p:txBody>
      </p:sp>
    </p:spTree>
  </p:cSld>
</p:notes>"#;
        zip.write_all(notes_xml.as_bytes()).expect("write");
        zip.finish().expect("finish");
    }

    let doc = extract_document_bytes("grouped.pptx", &cursor.into_inner()).expect("extract");
    assert_eq!(doc.slides.len(), 1);
    assert_eq!(
        doc.slides[0].title.as_deref(),
        Some("Grouped Executive Summary")
    );
    assert_eq!(doc.tables.len(), 1);
    assert_eq!(doc.tables[0].rows[1][1], "18 ms");
    assert_eq!(
        doc.slides[0].notes.as_deref(),
        Some("Fallback numeric notes lookup works cleanly.")
    );

    let plain = doc.plain_text_for_plagiarism();
    assert!(plain.contains("Grouped Executive Summary"));
    assert!(plain.contains("Latency p99 | 18 ms"));
    assert!(plain.contains("Fallback numeric notes lookup works cleanly."));
}

#[test]
fn pdf_flate_compressed_and_multi_stream_contents_array() {
    let mut doc = Document::with_version("1.7");
    let pages_id = doc.new_object_id();

    let s1_bytes = Content {
        operations: vec![
            Operation::new("BT", vec![]),
            Operation::new("Tj", vec![Object::string_literal("Stream One Alpha")]),
            Operation::new("ET", vec![]),
        ],
    }
    .encode()
    .expect("encode s1");
    let s2_bytes = Content {
        operations: vec![
            Operation::new("BT", vec![]),
            Operation::new("Tj", vec![Object::string_literal("Stream Two Beta")]),
            Operation::new("ET", vec![]),
        ],
    }
    .encode()
    .expect("encode s2");

    let s1_id = doc.add_object(Stream::new(dictionary! {}, s1_bytes));
    let s2_id = doc.add_object(Stream::new(dictionary! {}, s2_bytes));
    let page_id = doc.add_object(dictionary! {
        "Type" => "Page",
        "Parent" => pages_id,
        "MediaBox" => vec![0.into(), 0.into(), 612.into(), 792.into()],
        "Contents" => vec![s1_id.into(), s2_id.into()],
    });
    doc.objects.insert(
        pages_id,
        Object::Dictionary(dictionary! {
            "Type" => "Pages",
            "Kids" => vec![page_id.into()],
            "Count" => 1,
        }),
    );
    let catalog_id = doc.add_object(dictionary! {
        "Type" => "Catalog",
        "Pages" => pages_id,
    });
    doc.trailer.set("Root", catalog_id);
    doc.compress();

    let mut pdf_bytes = Vec::new();
    doc.save_to(&mut pdf_bytes).expect("save compressed pdf");

    let extracted =
        extract_document_bytes("compressed_multi.pdf", &pdf_bytes).expect("extract compressed");
    assert_eq!(extracted.pages.len(), 1);
    assert!(extracted.pages[0].text.contains("Stream One Alpha"));
    assert!(extracted.pages[0].text.contains("Stream Two Beta"));
    let plain = extracted.plain_text_for_plagiarism();
    assert!(plain.contains("Stream One Alpha"));
    assert!(plain.contains("Stream Two Beta"));
}

#[test]
fn cross_format_docx_vs_pdf_and_identical_baselines() {
    let (docx_left, _) = build_demo_docx_pair().expect("demo docx");
    let (pptx_left, _) = build_demo_pptx_pair().expect("demo pptx");
    let (pdf_left, _) = build_demo_pdf_pair().expect("demo pdf");

    // Identical DOCX, PPTX, PDF checks
    for (name, bytes) in [
        ("same.docx", &docx_left),
        ("same.pptx", &pptx_left),
        ("same.pdf", &pdf_left),
    ] {
        let rep = compare_document_bytes(name, bytes, name, bytes).expect("identical compare");
        assert!(rep.identical_bytes, "{name} should report identical_bytes");
        assert_eq!(rep.summary.modified_blocks, 0);
        assert_eq!(rep.summary.added_blocks, 0);
        assert_eq!(rep.summary.removed_blocks, 0);
        assert_eq!(rep.summary.metadata_changed_count, 0);
        assert!((rep.summary.overall_similarity - 1.0).abs() < 1e-6);
    }

    // Cross-format comparison (DOCX vs PDF) completes cleanly with valid reports
    let cross = compare_document_bytes("spec.docx", &docx_left, "spec.pdf", &pdf_left)
        .expect("cross-format compare");
    assert_eq!(cross.left.format, DocFormat::Docx);
    assert_eq!(cross.right.format, DocFormat::Pdf);
    assert!(!cross.block_diffs.is_empty());
    let html = export_doc_html(&cross, ThemeId::WarmCharcoal, Locale::EnUs);
    assert!(html.contains("[DOCX]"));
    assert!(html.contains("[PDF]"));
}

#[test]
fn multipage_pdf_parallel_extraction_and_large_replace_window_dp_alignment() {
    let mut left_pages = Vec::with_capacity(120);
    let mut right_pages = Vec::with_capacity(125);
    for i in 1..=120usize {
        let base_line = format!(
            "Section {i} forensic ledger verification summary token_{i} quarterly audit compliance record."
        );
        left_pages.push(vec![base_line.clone()]);
        if i % 4 == 0 {
            right_pages.push(vec![format!(
                "Section {i} forensic ledger verification summary token_{i} REVISED quarterly audit compliance record."
            )]);
        } else {
            right_pages.push(vec![base_line]);
        }
        if i % 25 == 0 {
            right_pages.push(vec![format!("Inserted supplemental appendix after section {i}.")]);
        }
    }

    let left_spec = PdfBuildSpec {
        title: "Large Audit v1".into(),
        author: "Auditor".into(),
        subject: "Perf".into(),
        keywords: "pdf".into(),
        creator: "Test".into(),
        producer: "Test".into(),
        creation_date: "D:20260101000000Z".into(),
        mod_date: "D:20260101000000Z".into(),
        pages: left_pages,
    };
    let right_spec = PdfBuildSpec {
        title: "Large Audit v2".into(),
        pages: right_pages,
        ..left_spec.clone()
    };

    let left_bytes = build_pdf_bytes(&left_spec).expect("build left 120p pdf");
    let right_bytes = build_pdf_bytes(&right_spec).expect("build right 124p pdf");

    let report =
        compare_document_bytes("v1.pdf", &left_bytes, "v2.pdf", &right_bytes).expect("compare");
    assert_eq!(report.left.pages.len(), 120);
    assert_eq!(report.right.pages.len(), 124);
    assert_eq!(report.summary.equal_blocks, 90);
    assert_eq!(report.summary.modified_blocks, 30);
    assert_eq!(report.summary.added_blocks, 4);
    assert_eq!(report.summary.removed_blocks, 0);
    // Verify page ordering preserved across parallel rayon extraction
    assert_eq!(report.left.pages[0].number, 1);
    assert_eq!(report.left.pages[119].number, 120);
    assert!(
        report
            .block_diffs
            .iter()
            .filter(|b| b.status == DocBlockStatus::Modified)
            .all(|b| b.inline_diff.is_some())
    );
}
