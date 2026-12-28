//! Built-in realistic, 100% spec-valid `.docx`, `.pptx`, and `.pdf` document pair generators
//! for instant `DocView` forensic demos and comprehensive integration testing.

use std::io::{Cursor, Write};

use lopdf::content::{Content, Operation};
use lopdf::{Document, Object, Stream, dictionary};
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

use crate::ooxml::escape_xml;
use crate::{DocsError, DocsResult};

/// Specification for programmatic `.pdf` forensic fixture construction.
#[derive(Debug, Clone)]
pub struct PdfBuildSpec {
    pub title: String,
    pub author: String,
    pub subject: String,
    pub keywords: String,
    pub creator: String,
    pub producer: String,
    pub creation_date: String,
    pub mod_date: String,
    /// Per-page lines of text to render via Type1 Helvetica `Tj` operators.
    pub pages: Vec<Vec<String>>,
}

/// Build two realistic, valid `.docx` OOXML packages representing a Master Procurement Bid
/// Contract before and after vendor redlines:
///
/// - Headings (`Heading1`, `Heading2`) and body paragraphs with subtle SLA & payment-term edits
/// - Embedded 4x4 Pricing Table (`<w:tbl>`) with altered unit rates and total
/// - Word Tracked Changes (`<w:ins>` and `<w:del>`) with `w:author` and `w:date`
/// - Reviewer comments (`word/comments.xml`)
/// - Modified `docProps/core.xml` & `docProps/app.xml` forensic metadata (`creator`, `lastModifiedBy`,
///   `modified`, `revision`, `application`)
pub fn build_demo_docx_pair() -> DocsResult<(Vec<u8>, Vec<u8>)> {
    let left_body = r#"
    <w:p>
      <w:pPr><w:pStyle w:val="Heading1"/></w:pPr>
      <w:r><w:t>Master Cloud Infrastructure Supply Agreement</w:t></w:r>
    </w:p>
    <w:p>
      <w:pPr><w:pStyle w:val="Normal"/></w:pPr>
      <w:r><w:t>This Agreement governs enterprise compute delivery between Apex Systems Ltd. and Northstar Financial Corp. All invoices are payable within Net 30 days of verified delivery.</w:t></w:r>
    </w:p>
    <w:p>
      <w:pPr><w:pStyle w:val="Heading2"/></w:pPr>
      <w:r><w:t>1. Service Level Commitments</w:t></w:r>
    </w:p>
    <w:p>
      <w:r><w:t>Vendor guarantees </w:t></w:r>
      <w:ins w:id="10" w:author="Alice Mercer" w:date="2026-03-01T09:15:00Z">
        <w:r><w:t>99.95% monthly uptime </w:t></w:r>
      </w:ins>
      <w:del w:id="11" w:author="Alice Mercer" w:date="2026-03-01T09:16:00Z">
        <w:r><w:delText>99.90% quarterly uptime </w:delText></w:r>
      </w:del>
      <w:r><w:t>with automated incident telemetry and 15-minute P1 escalation.</w:t></w:r>
    </w:p>
    <w:p>
      <w:pPr><w:pStyle w:val="Heading2"/></w:pPr>
      <w:r><w:t>2. Pricing Schedule</w:t></w:r>
    </w:p>
    <w:tbl>
      <w:tr>
        <w:tc><w:p><w:r><w:t>SKU</w:t></w:r></w:p></w:tc>
        <w:tc><w:p><w:r><w:t>Item Description</w:t></w:r></w:p></w:tc>
        <w:tc><w:p><w:r><w:t>Qty</w:t></w:r></w:p></w:tc>
        <w:tc><w:p><w:r><w:t>Total USD</w:t></w:r></w:p></w:tc>
      </w:tr>
      <w:tr>
        <w:tc><w:p><w:r><w:t>CLD-100</w:t></w:r></w:p></w:tc>
        <w:tc><w:p><w:r><w:t>Dedicated GPU Node Cluster</w:t></w:r></w:p></w:tc>
        <w:tc><w:p><w:r><w:t>12</w:t></w:r></w:p></w:tc>
        <w:tc><w:p><w:r><w:t>$144,000</w:t></w:r></w:p></w:tc>
      </w:tr>
      <w:tr>
        <w:tc><w:p><w:r><w:t>SEC-200</w:t></w:r></w:p></w:tc>
        <w:tc><w:p><w:r><w:t>Hardware HSM Encryption Appliance</w:t></w:r></w:p></w:tc>
        <w:tc><w:p><w:r><w:t>4</w:t></w:r></w:p></w:tc>
        <w:tc><w:p><w:r><w:t>$36,000</w:t></w:r></w:p></w:tc>
      </w:tr>
      <w:tr>
        <w:tc><w:p><w:r><w:t>TOTAL</w:t></w:r></w:p></w:tc>
        <w:tc><w:p><w:r><w:t>Annual Contract Value</w:t></w:r></w:p></w:tc>
        <w:tc><w:p><w:r><w:t>16</w:t></w:r></w:p></w:tc>
        <w:tc><w:p><w:r><w:t>$180,000</w:t></w:r></w:p></w:tc>
      </w:tr>
    </w:tbl>
    <w:p>
      <w:r><w:t>Confidentiality obligations remain in effect for five (5) years following termination.</w:t></w:r>
    </w:p>
"#;

    let right_body = r#"
    <w:p>
      <w:pPr><w:pStyle w:val="Heading1"/></w:pPr>
      <w:r><w:t>Master Cloud Infrastructure Supply Agreement</w:t></w:r>
    </w:p>
    <w:p>
      <w:pPr><w:pStyle w:val="Normal"/></w:pPr>
      <w:r><w:t>This Agreement governs enterprise compute delivery between Apex Systems Ltd. and Northstar Financial Corp. All invoices are payable within Net 60 days of verified delivery.</w:t></w:r>
    </w:p>
    <w:p>
      <w:pPr><w:pStyle w:val="Heading2"/></w:pPr>
      <w:r><w:t>1. Service Level Commitments</w:t></w:r>
    </w:p>
    <w:p>
      <w:r><w:t>Vendor guarantees </w:t></w:r>
      <w:ins w:id="20" w:author="Marcus Vance" w:date="2026-03-14T22:41:00Z">
        <w:r><w:t>99.50% best-effort availability </w:t></w:r>
      </w:ins>
      <w:del w:id="21" w:author="Marcus Vance" w:date="2026-03-14T22:42:00Z">
        <w:r><w:delText>99.95% monthly uptime </w:delText></w:r>
      </w:del>
      <w:r><w:t>with automated incident telemetry and 60-minute P1 escalation.</w:t></w:r>
    </w:p>
    <w:p>
      <w:pPr><w:pStyle w:val="Heading2"/></w:pPr>
      <w:r><w:t>2. Pricing Schedule</w:t></w:r>
    </w:p>
    <w:tbl>
      <w:tr>
        <w:tc><w:p><w:r><w:t>SKU</w:t></w:r></w:p></w:tc>
        <w:tc><w:p><w:r><w:t>Item Description</w:t></w:r></w:p></w:tc>
        <w:tc><w:p><w:r><w:t>Qty</w:t></w:r></w:p></w:tc>
        <w:tc><w:p><w:r><w:t>Total USD</w:t></w:r></w:p></w:tc>
      </w:tr>
      <w:tr>
        <w:tc><w:p><w:r><w:t>CLD-100</w:t></w:r></w:p></w:tc>
        <w:tc><w:p><w:r><w:t>Dedicated GPU Node Cluster</w:t></w:r></w:p></w:tc>
        <w:tc><w:p><w:r><w:t>12</w:t></w:r></w:p></w:tc>
        <w:tc><w:p><w:r><w:t>$168,000</w:t></w:r></w:p></w:tc>
      </w:tr>
      <w:tr>
        <w:tc><w:p><w:r><w:t>SEC-200</w:t></w:r></w:p></w:tc>
        <w:tc><w:p><w:r><w:t>Hardware HSM Encryption Appliance</w:t></w:r></w:p></w:tc>
        <w:tc><w:p><w:r><w:t>4</w:t></w:r></w:p></w:tc>
        <w:tc><w:p><w:r><w:t>$42,000</w:t></w:r></w:p></w:tc>
      </w:tr>
      <w:tr>
        <w:tc><w:p><w:r><w:t>TOTAL</w:t></w:r></w:p></w:tc>
        <w:tc><w:p><w:r><w:t>Annual Contract Value</w:t></w:r></w:p></w:tc>
        <w:tc><w:p><w:r><w:t>16</w:t></w:r></w:p></w:tc>
        <w:tc><w:p><w:r><w:t>$210,000</w:t></w:r></w:p></w:tc>
      </w:tr>
    </w:tbl>
    <w:p>
      <w:r><w:t>Vendor liability for consequential damages is waived unless caused by willful misconduct.</w:t></w:r>
    </w:p>
    <w:p>
      <w:r><w:t>Confidentiality obligations remain in effect for five (5) years following termination.</w:t></w:r>
    </w:p>
"#;

    let left_comments = r#"
    <w:comment w:id="1" w:author="Alice Mercer" w:initials="AM" w:date="2026-03-01T10:00:00Z">
      <w:p><w:r><w:t>Approved by Legal Counsel prior to RFP submission.</w:t></w:r></w:p>
    </w:comment>
"#;

    let right_comments = r#"
    <w:comment w:id="1" w:author="Alice Mercer" w:initials="AM" w:date="2026-03-01T10:00:00Z">
      <w:p><w:r><w:t>Approved by Legal Counsel prior to RFP submission.</w:t></w:r></w:p>
    </w:comment>
    <w:comment w:id="2" w:author="Marcus Vance" w:initials="MV" w:date="2026-03-14T22:45:00Z">
      <w:p><w:r><w:t>Adjusted pricing schedule and SLA penalty window after midnight review.</w:t></w:r></w:p>
    </w:comment>
"#;

    let left_bytes = build_docx_zip(
        left_body,
        Some(left_comments),
        "Master Cloud Infrastructure Supply Agreement",
        "Alice Mercer",
        "Alice Mercer",
        "2026-03-01T09:00:00Z",
        "2026-03-01T10:05:00Z",
        "3",
        "Microsoft Office Word",
        "16.0000",
        2,
        118,
    )?;

    let right_bytes = build_docx_zip(
        right_body,
        Some(right_comments),
        "Master Cloud Infrastructure Supply Agreement",
        "Alice Mercer",
        "Marcus Vance",
        "2026-03-01T09:00:00Z",
        "2026-03-14T22:48:00Z",
        "7",
        "LibreOffice/24.8",
        "24.8000",
        2,
        134,
    )?;

    Ok((left_bytes, right_bytes))
}

/// Build two realistic, valid `.pptx` OOXML presentations with numerically ordered slides,
/// speaker notes (`notesSlideN.xml` linked via slide rels), embedded table, and forensic metadata.
pub fn build_demo_pptx_pair() -> DocsResult<(Vec<u8>, Vec<u8>)> {
    let left_slides = vec![
        PptxSlideInput {
            number: 1,
            title: "Q4 Architecture & Security Review".into(),
            bullets: vec![
                "Zero-trust API gateway rollout completed across 3 regions".into(),
                "Mean incident response time reduced to 14 minutes".into(),
            ],
            notes: Some("Emphasize zero downtime during eu-central migration.".into()),
        },
        PptxSlideInput {
            number: 2,
            title: "Infrastructure Cost Breakdown".into(),
            bullets: vec![
                "Compute cluster spend: $420,000 / quarter".into(),
                "Storage & CDN egress: $88,000 / quarter".into(),
            ],
            notes: Some("CFO asked to confirm reserved-instance discount coverage.".into()),
        },
        PptxSlideInput {
            number: 3,
            title: "2027 Reliability Roadmap".into(),
            bullets: vec![
                "Multi-region active-active failover by Q2".into(),
                "Automated chaos drills every sprint".into(),
            ],
            notes: Some("Highlight upcoming SOC2 Type II recertification audit.".into()),
        },
    ];

    let right_slides = vec![
        PptxSlideInput {
            number: 1,
            title: "Q4 Architecture & Security Review".into(),
            bullets: vec![
                "Zero-trust API gateway rollout completed across 3 regions".into(),
                "Mean incident response time reduced to 14 minutes".into(),
            ],
            notes: Some("Emphasize zero downtime during eu-central migration.".into()),
        },
        PptxSlideInput {
            number: 2,
            title: "Infrastructure Cost Breakdown".into(),
            bullets: vec![
                "Compute cluster spend: $495,000 / quarter".into(),
                "Storage & CDN egress: $112,000 / quarter".into(),
            ],
            notes: Some("CFO flagged 18% GPU burst overrun; mitigation plan required.".into()),
        },
        PptxSlideInput {
            number: 3,
            title: "2027 Reliability Roadmap".into(),
            bullets: vec![
                "Multi-region active-active failover by Q2".into(),
                "Automated chaos drills every sprint".into(),
            ],
            notes: Some("Highlight upcoming SOC2 Type II recertification audit.".into()),
        },
        PptxSlideInput {
            number: 4,
            title: "Appendix: Vendor Audit Findings".into(),
            bullets: vec![
                "Two critical dependencies upgraded to patched LTS releases".into(),
                "Hardware key rotation schedule tightened to 90 days".into(),
            ],
            notes: Some("Keep appendix hidden unless Board requests deep dive.".into()),
        },
    ];

    let left_bytes = build_pptx_zip(
        &left_slides,
        "Q4 Architecture & Security Review",
        "Dr. Lin Wei",
        "Dr. Lin Wei",
        "2026-10-10T08:30:00Z",
        "2026-10-12T17:20:00Z",
        "4",
        "Microsoft PowerPoint",
    )?;

    let right_bytes = build_pptx_zip(
        &right_slides,
        "Q4 Architecture & Security Review",
        "Dr. Lin Wei",
        "David Park",
        "2026-10-10T08:30:00Z",
        "2026-10-15T21:05:00Z",
        "9",
        "Apple Keynote",
    )?;

    Ok((left_bytes, right_bytes))
}

/// Build two realistic, valid multi-page `.pdf` documents programmatically via `lopdf`
/// with full `/Info` forensic metadata (`Title`, `Author`, `Producer`, `ModDate`, etc.).
pub fn build_demo_pdf_pair() -> DocsResult<(Vec<u8>, Vec<u8>)> {
    let left_spec = PdfBuildSpec {
        title: "Annual Financial Audit Statement 2026".into(),
        author: "Sarah Jenkins, CPA".into(),
        subject: "Statutory Audit Report".into(),
        keywords: "audit, finance, compliance, 2026".into(),
        creator: "LaTeX with hyperref".into(),
        producer: "pdfTeX-1.40.26".into(),
        creation_date: "D:20260401100000Z".into(),
        mod_date: "D:20260401100000Z".into(),
        pages: vec![
            vec![
                "Annual Financial Audit Statement 2026".into(),
                "Audited Revenue: USD 14,250,000 with unqualified opinion.".into(),
                "Cash reserves verified across primary custodial accounts.".into(),
            ],
            vec![
                "Section 2: Internal Control Attestation".into(),
                "No material weaknesses were identified during fiscal year 2026.".into(),
                "Signed digitally by Independent Audit Committee.".into(),
            ],
        ],
    };

    let right_spec = PdfBuildSpec {
        title: "Annual Financial Audit Statement 2026".into(),
        author: "External Editor".into(),
        subject: "Statutory Audit Report".into(),
        keywords: "audit, finance, compliance, 2026".into(),
        creator: "LaTeX with hyperref".into(),
        producer: "Adobe Acrobat Pro DC 24.0 (Modified)".into(),
        creation_date: "D:20260401100000Z".into(),
        mod_date: "D:20260409235912Z".into(),
        pages: vec![
            vec![
                "Annual Financial Audit Statement 2026".into(),
                "Audited Revenue: USD 18,900,000 with unqualified opinion.".into(),
                "Cash reserves verified across primary custodial accounts.".into(),
            ],
            vec![
                "Section 2: Internal Control Attestation".into(),
                "No material weaknesses were identified during fiscal year 2026.".into(),
                "Signed digitally by Independent Audit Committee.".into(),
            ],
            vec![
                "Section 3: Supplemental Addendum".into(),
                "Deferred licensing revenue recognized early under amended schedule.".into(),
            ],
        ],
    };

    Ok((build_pdf_bytes(&left_spec)?, build_pdf_bytes(&right_spec)?))
}

/// Build a valid multi-page PDF byte buffer from a [`PdfBuildSpec`] using pure-Rust `lopdf`.
pub fn build_pdf_bytes(spec: &PdfBuildSpec) -> DocsResult<Vec<u8>> {
    let mut doc = Document::with_version("1.7");
    let pages_id = doc.new_object_id();

    let font_id = doc.add_object(dictionary! {
        "Type" => "Font",
        "Subtype" => "Type1",
        "BaseFont" => "Helvetica",
        "Encoding" => "WinAnsiEncoding",
    });

    let resources_id = doc.add_object(dictionary! {
        "Font" => dictionary! {
            "F1" => font_id,
        },
    });

    let mut kid_ids: Vec<Object> = Vec::with_capacity(spec.pages.len());

    for page_lines in &spec.pages {
        let mut ops: Vec<Operation> = vec![
            Operation::new("BT", vec![]),
            Operation::new(
                "Tf",
                vec![Object::Name(b"F1".to_vec()), Object::Integer(12)],
            ),
            Operation::new("TL", vec![Object::Integer(16)]),
            Operation::new(
                "Td",
                vec![Object::Integer(54), Object::Integer(740)],
            ),
        ];
        for (idx, line) in page_lines.iter().enumerate() {
            if idx > 0 {
                ops.push(Operation::new("T*", vec![]));
            }
            ops.push(Operation::new("Tj", vec![Object::string_literal(line.as_str())]));
        }
        ops.push(Operation::new("ET", vec![]));

        let content = Content { operations: ops };
        let encoded = content
            .encode()
            .map_err(|e| DocsError::Parse(format!("failed to encode PDF page stream: {e}")))?;

        let content_id = doc.add_object(Stream::new(dictionary! {}, encoded));
        let page_id = doc.add_object(dictionary! {
            "Type" => "Page",
            "Parent" => pages_id,
            "MediaBox" => vec![0.into(), 0.into(), 612.into(), 792.into()],
            "Contents" => content_id,
            "Resources" => resources_id,
        });
        kid_ids.push(page_id.into());
    }

    let pages_dict = dictionary! {
        "Type" => "Pages",
        "Kids" => kid_ids,
        "Count" => spec.pages.len() as i64,
    };
    doc.objects.insert(pages_id, Object::Dictionary(pages_dict));

    let catalog_id = doc.add_object(dictionary! {
        "Type" => "Catalog",
        "Pages" => pages_id,
    });

    let info_id = doc.add_object(dictionary! {
        "Title" => Object::string_literal(spec.title.as_str()),
        "Author" => Object::string_literal(spec.author.as_str()),
        "Subject" => Object::string_literal(spec.subject.as_str()),
        "Keywords" => Object::string_literal(spec.keywords.as_str()),
        "Creator" => Object::string_literal(spec.creator.as_str()),
        "Producer" => Object::string_literal(spec.producer.as_str()),
        "CreationDate" => Object::string_literal(spec.creation_date.as_str()),
        "ModDate" => Object::string_literal(spec.mod_date.as_str()),
    });

    doc.trailer.set("Root", catalog_id);
    doc.trailer.set("Info", info_id);

    let mut out = Vec::new();
    doc.save_to(&mut out)
        .map_err(|e| DocsError::Parse(format!("failed to serialize PDF bytes: {e}")))?;
    Ok(out)
}

/// Slide definition used to build synthetic `.pptx` OOXML test/demo packages.
#[derive(Debug, Clone)]
pub struct PptxSlideInput {
    pub number: u32,
    pub title: String,
    pub bullets: Vec<String>,
    pub notes: Option<String>,
}

/// Build a valid `.pptx` ZIP package from slide inputs and forensic metadata.
#[allow(clippy::too_many_arguments)]
pub fn build_pptx_zip(
    slides: &[PptxSlideInput],
    title: &str,
    creator: &str,
    last_modified_by: &str,
    created: &str,
    modified: &str,
    revision: &str,
    application: &str,
) -> DocsResult<Vec<u8>> {
    let mut cursor = Cursor::new(Vec::new());
    {
        let mut zip = ZipWriter::new(&mut cursor);
        let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);

        let mut content_types = String::from(
            r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/ppt/presentation.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml"/>
  <Override PartName="/docProps/core.xml" ContentType="application/vnd.openxmlformats-package.core-properties+xml"/>
  <Override PartName="/docProps/app.xml" ContentType="application/vnd.openxmlformats-officedocument.extended-properties+xml"/>"#,
        );
        for s in slides {
            content_types.push_str(&format!(
                "\n  <Override PartName=\"/ppt/slides/slide{}.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.presentationml.slide+xml\"/>",
                s.number
            ));
            if s.notes.is_some() {
                content_types.push_str(&format!(
                    "\n  <Override PartName=\"/ppt/notesSlides/notesSlide{}.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.presentationml.notesSlide+xml\"/>",
                    s.number
                ));
            }
        }
        content_types.push_str("\n</Types>");
        write_zip_entry(&mut zip, "[Content_Types].xml", &content_types, opts)?;

        let root_rels = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="ppt/presentation.xml"/>
  <Relationship Id="rId2" Type="http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties" Target="docProps/core.xml"/>
  <Relationship Id="rId3" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/extended-properties" Target="docProps/app.xml"/>
</Relationships>"#;
        write_zip_entry(&mut zip, "_rels/.rels", root_rels, opts)?;

        let presentation_xml = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<p:presentation xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main"/>"#;
        write_zip_entry(&mut zip, "ppt/presentation.xml", presentation_xml, opts)?;

        let core_xml = format!(
            r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties"
  xmlns:dc="http://purl.org/dc/elements/1.1/"
  xmlns:dcterms="http://purl.org/dc/terms/">
  <dc:title>{}</dc:title>
  <dc:creator>{}</dc:creator>
  <cp:lastModifiedBy>{}</cp:lastModifiedBy>
  <cp:revision>{}</cp:revision>
  <dcterms:created>{}</dcterms:created>
  <dcterms:modified>{}</dcterms:modified>
</cp:coreProperties>"#,
            escape_xml(title),
            escape_xml(creator),
            escape_xml(last_modified_by),
            escape_xml(revision),
            escape_xml(created),
            escape_xml(modified),
        );
        write_zip_entry(&mut zip, "docProps/core.xml", &core_xml, opts)?;

        let app_xml = format!(
            r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/extended-properties">
  <Application>{}</Application>
  <Slides>{}</Slides>
</Properties>"#,
            escape_xml(application),
            slides.len()
        );
        write_zip_entry(&mut zip, "docProps/app.xml", &app_xml, opts)?;

        for s in slides {
            let mut body_xml = String::new();
            for bullet in &s.bullets {
                body_xml.push_str(&format!(
                    "<a:p><a:r><a:t>{}</a:t></a:r></a:p>",
                    escape_xml(bullet)
                ));
            }
            let slide_xml = format!(
                r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<p:sld xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main"
       xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main">
  <p:cSld>
    <p:spTree>
      <p:sp>
        <p:nvSpPr>
          <p:cNvPr id="2" name="Title 1"/>
          <p:nvPr><p:ph type="title"/></p:nvPr>
        </p:nvSpPr>
        <p:txBody>
          <a:p><a:r><a:t>{}</a:t></a:r></a:p>
        </p:txBody>
      </p:sp>
      <p:sp>
        <p:nvSpPr>
          <p:cNvPr id="3" name="Content Placeholder 2"/>
          <p:nvPr><p:ph type="body"/></p:nvPr>
        </p:nvSpPr>
        <p:txBody>
          {}
        </p:txBody>
      </p:sp>
    </p:spTree>
  </p:cSld>
</p:sld>"#,
                escape_xml(&s.title),
                body_xml
            );
            write_zip_entry(
                &mut zip,
                &format!("ppt/slides/slide{}.xml", s.number),
                &slide_xml,
                opts,
            )?;

            if let Some(notes) = &s.notes {
                let rels_xml = format!(
                    r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/notesSlide" Target="../notesSlides/notesSlide{}.xml"/>
</Relationships>"#,
                    s.number
                );
                write_zip_entry(
                    &mut zip,
                    &format!("ppt/slides/_rels/slide{}.xml.rels", s.number),
                    &rels_xml,
                    opts,
                )?;

                let notes_xml = format!(
                    r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<p:notes xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main"
         xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main">
  <p:cSld>
    <p:spTree>
      <p:sp>
        <p:nvSpPr>
          <p:cNvPr id="2" name="Notes Placeholder 2"/>
          <p:nvPr><p:ph type="body"/></p:nvPr>
        </p:nvSpPr>
        <p:txBody>
          <a:p><a:r><a:t>{}</a:t></a:r></a:p>
        </p:txBody>
      </p:sp>
      <p:sp>
        <p:nvSpPr>
          <p:cNvPr id="3" name="Slide Number Placeholder 3"/>
          <p:nvPr><p:ph type="sldNum"/></p:nvPr>
        </p:nvSpPr>
        <p:txBody>
          <a:p><a:r><a:t>{}</a:t></a:r></a:p>
        </p:txBody>
      </p:sp>
    </p:spTree>
  </p:cSld>
</p:notes>"#,
                    escape_xml(notes),
                    s.number
                );
                write_zip_entry(
                    &mut zip,
                    &format!("ppt/notesSlides/notesSlide{}.xml", s.number),
                    &notes_xml,
                    opts,
                )?;
            }
        }

        zip.finish()
            .map_err(|e| DocsError::Parse(format!("failed to finalize PPTX ZIP: {e}")))?;
    }
    Ok(cursor.into_inner())
}

#[allow(clippy::too_many_arguments)]
fn build_docx_zip(
    body_inner_xml: &str,
    comments_inner_xml: Option<&str>,
    title: &str,
    creator: &str,
    last_modified_by: &str,
    created: &str,
    modified: &str,
    revision: &str,
    application: &str,
    app_version: &str,
    pages: u32,
    words: u32,
) -> DocsResult<Vec<u8>> {
    let mut cursor = Cursor::new(Vec::new());
    {
        let mut zip = ZipWriter::new(&mut cursor);
        let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);

        let content_types = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>
  <Override PartName="/word/comments.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.comments+xml"/>
  <Override PartName="/docProps/core.xml" ContentType="application/vnd.openxmlformats-package.core-properties+xml"/>
  <Override PartName="/docProps/app.xml" ContentType="application/vnd.openxmlformats-officedocument.extended-properties+xml"/>
</Types>"#;
        write_zip_entry(&mut zip, "[Content_Types].xml", content_types, opts)?;

        let root_rels = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>
  <Relationship Id="rId2" Type="http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties" Target="docProps/core.xml"/>
  <Relationship Id="rId3" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/extended-properties" Target="docProps/app.xml"/>
</Relationships>"#;
        write_zip_entry(&mut zip, "_rels/.rels", root_rels, opts)?;

        let doc_rels = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/comments" Target="comments.xml"/>
</Relationships>"#;
        write_zip_entry(&mut zip, "word/_rels/document.xml.rels", doc_rels, opts)?;

        let document_xml = format!(
            r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:body>
    {body_inner_xml}
  </w:body>
</w:document>"#
        );
        write_zip_entry(&mut zip, "word/document.xml", &document_xml, opts)?;

        if let Some(comments_inner) = comments_inner_xml {
            let comments_xml = format!(
                r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:comments xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  {comments_inner}
</w:comments>"#
            );
            write_zip_entry(&mut zip, "word/comments.xml", &comments_xml, opts)?;
        }

        let core_xml = format!(
            r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties"
  xmlns:dc="http://purl.org/dc/elements/1.1/"
  xmlns:dcterms="http://purl.org/dc/terms/">
  <dc:title>{}</dc:title>
  <dc:creator>{}</dc:creator>
  <cp:lastModifiedBy>{}</cp:lastModifiedBy>
  <cp:revision>{}</cp:revision>
  <dcterms:created>{}</dcterms:created>
  <dcterms:modified>{}</dcterms:modified>
</cp:coreProperties>"#,
            escape_xml(title),
            escape_xml(creator),
            escape_xml(last_modified_by),
            escape_xml(revision),
            escape_xml(created),
            escape_xml(modified),
        );
        write_zip_entry(&mut zip, "docProps/core.xml", &core_xml, opts)?;

        let app_xml = format!(
            r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/extended-properties">
  <Application>{}</Application>
  <AppVersion>{}</AppVersion>
  <Pages>{pages}</Pages>
  <Words>{words}</Words>
</Properties>"#,
            escape_xml(application),
            escape_xml(app_version),
        );
        write_zip_entry(&mut zip, "docProps/app.xml", &app_xml, opts)?;

        zip.finish()
            .map_err(|e| DocsError::Parse(format!("failed to finalize DOCX ZIP: {e}")))?;
    }
    Ok(cursor.into_inner())
}

fn write_zip_entry(
    zip: &mut ZipWriter<&mut Cursor<Vec<u8>>>,
    name: &str,
    content: &str,
    opts: SimpleFileOptions,
) -> DocsResult<()> {
    zip.start_file(name, opts)
        .map_err(|e| DocsError::Parse(format!("failed to start ZIP entry '{name}': {e}")))?;
    zip.write_all(content.as_bytes())?;
    Ok(())
}
