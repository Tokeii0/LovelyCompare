use std::collections::HashSet;
use std::time::Instant;

use lc_core::ThemeId;
use lc_diff::{
    SyntaxRole, SyntaxSpan, detect_language, highlight_document_for_path, highlight_lines,
    highlight_text, supported_languages,
};

fn assert_span_invariants(lines: &[&str], highlighted: &[Vec<SyntaxSpan>]) {
    assert_eq!(
        lines.len(),
        highlighted.len(),
        "highlighted line count must equal input line count"
    );
    for (line_idx, (line, spans)) in lines.iter().zip(highlighted.iter()).enumerate() {
        let mut prev_end = 0usize;
        for span in spans {
            assert_ne!(
                span.role,
                SyntaxRole::Plain,
                "Plain spans should not be emitted explicitly (line {line_idx})"
            );
            assert!(
                span.range.start < span.range.end,
                "empty/inverted span {:?} on line {line_idx}",
                span.range
            );
            assert!(
                span.range.end <= line.len(),
                "span {:?} exceeds line byte length {} on line {line_idx}",
                span.range,
                line.len()
            );
            assert!(
                span.range.start >= prev_end,
                "overlapping/unsorted span {:?} after {prev_end} on line {line_idx}",
                span.range
            );
            assert!(
                line.is_char_boundary(span.range.start),
                "span start {} is not a UTF-8 char boundary on line {line_idx}: {:?}",
                span.range.start,
                line
            );
            assert!(
                line.is_char_boundary(span.range.end),
                "span end {} is not a UTF-8 char boundary on line {line_idx}: {:?}",
                span.range.end,
                line
            );
            prev_end = span.range.end;
        }
    }
}

fn collect_roles(spans_per_line: &[Vec<SyntaxSpan>]) -> HashSet<SyntaxRole> {
    spans_per_line
        .iter()
        .flat_map(|line| line.iter().map(|s| s.role))
        .collect()
}

fn has_token_with_role(
    lines: &[&str],
    highlighted: &[Vec<SyntaxSpan>],
    needle: &str,
    expected_role: SyntaxRole,
) -> bool {
    for (line, spans) in lines.iter().zip(highlighted.iter()) {
        for span in spans {
            if span.role == expected_role && line[span.range.clone()].contains(needle) {
                return true;
            }
        }
    }
    false
}

#[test]
fn supported_languages_catalog_has_70_plus_unique_entries() {
    let langs = supported_languages();
    eprintln!("supported_languages() count: {}", langs.len());
    assert!(
        langs.len() >= 70,
        "expected 70+ supported languages (got {})",
        langs.len()
    );
    assert_eq!(langs[0].id, "auto");
    assert_eq!(langs[1].id, "plain");

    let mut seen = HashSet::new();
    for info in &langs {
        assert!(
            seen.insert(info.id.clone()),
            "duplicate language id in supported_languages(): {}",
            info.id
        );
        assert!(!info.display_name.is_empty());
    }

    for required in [
        "rust",
        "typescript",
        "tsx",
        "kotlin",
        "swift",
        "dart",
        "go",
        "zig",
        "smali",
        "toml",
        "dockerfile",
        "protobuf",
        "powershell",
        "vue",
        "svelte",
        "nix",
        "hcl",
        "graphql",
        "scss",
        "less",
        "ini",
        "assembly",
        "cmake",
        "gradle",
        "python",
        "java",
        "cpp",
        "json",
        "yaml",
        "xml",
        "sql",
        "bash",
        "markdown",
    ] {
        assert!(
            seen.contains(required),
            "missing required language `{required}` in supported_languages()"
        );
    }
}

#[test]
fn syntax_role_maps_to_all_four_theme_palettes() {
    let non_plain = [
        SyntaxRole::Keyword,
        SyntaxRole::ControlFlow,
        SyntaxRole::String,
        SyntaxRole::Number,
        SyntaxRole::Comment,
        SyntaxRole::Function,
        SyntaxRole::TypeName,
        SyntaxRole::Constant,
        SyntaxRole::Operator,
        SyntaxRole::Attribute,
        SyntaxRole::Variable,
        SyntaxRole::Punctuation,
    ];
    for theme_id in ThemeId::ALL {
        let palette = theme_id.palette().syntax;
        assert!(SyntaxRole::Plain.color(&palette).is_none());
        for role in non_plain {
            assert!(
                role.color(&palette).is_some(),
                "role {:?} missing color in theme {:?}",
                role,
                theme_id
            );
        }
    }
}

#[test]
fn detect_language_across_extensions_filenames_uris_and_shebangs() {
    let path_cases = [
        ("src/main.rs", "rust"),
        ("web/app.ts", "typescript"),
        ("web/App.tsx", "tsx"),
        ("web/Widget.jsx", "jsx"),
        ("android/MainActivity.kt", "kotlin"),
        ("android/build.gradle.kts", "kotlin"),
        ("android/build.gradle", "gradle"),
        ("ios/AppDelegate.swift", "swift"),
        ("mobile/main.dart", "dart"),
        ("cmd/server/main.go", "go"),
        ("src/kernel.zig", "zig"),
        ("smali/com/example/Auth.smali", "smali"),
        ("Cargo.toml", "toml"),
        ("Dockerfile", "dockerfile"),
        ("deploy/Dockerfile.prod", "dockerfile"),
        ("Makefile", "makefile"),
        ("CMakeLists.txt", "cmake"),
        ("api/service.proto", "protobuf"),
        ("scripts/deploy.ps1", "powershell"),
        ("ui/Panel.vue", "vue"),
        ("ui/Panel.svelte", "svelte"),
        ("flake.nix", "nix"),
        ("infra/main.tf", "hcl"),
        ("api/schema.graphql", "graphql"),
        ("styles/theme.scss", "scss"),
        ("styles/theme.less", "less"),
        (".env.local", "ini"),
        ("config/app.ini", "ini"),
        ("arch/boot.asm", "assembly"),
        ("app/AndroidManifest.xml", "xml"),
        ("zip:///E:/builds/app.apk!/AndroidManifest.xml", "xml"),
        ("git:///E:/repo@HEAD!/crates/lc-diff/src/syntax.rs", "rust"),
        ("scripts/train.py", "python"),
        ("src/Service.java", "java"),
        ("native/engine.cpp", "cpp"),
        ("native/bridge.hpp", "cpp"),
        ("data/schema.json", "json"),
        ("tsconfig.json", "jsonc"),
        ("ci/pipeline.yml", "yaml"),
        ("db/migration.sql", "sql"),
        ("scripts/build.sh", "bash"),
        ("README.md", "markdown"),
        ("notes.unknownext", "plain"),
    ];

    for (path, expected) in path_cases {
        assert_eq!(
            detect_language(Some(path), None),
            expected,
            "unexpected language detection for path `{path}`"
        );
    }

    // Shebang & first-line heuristics
    assert_eq!(
        detect_language(Some("tool"), Some("#!/usr/bin/env python3")),
        "python"
    );
    assert_eq!(
        detect_language(Some("run"), Some("#!/bin/bash")),
        "bash"
    );
    assert_eq!(
        detect_language(None, Some("#!/usr/bin/env pwsh")),
        "powershell"
    );
    assert_eq!(
        detect_language(None, Some("#!/usr/bin/env node")),
        "javascript"
    );
    assert_eq!(
        detect_language(None, Some("<?xml version=\"1.0\" encoding=\"utf-8\"?>")),
        "xml"
    );
    assert_eq!(
        detect_language(None, Some(".class public Lcom/example/Demo;")),
        "smali"
    );
    assert_eq!(detect_language(None, Some("just plain notes")), "plain");
}

#[test]
fn highlights_20_plus_languages_with_multi_role_semantic_tokens() {
    let samples: &[(&str, &str, &[SyntaxRole])] = &[
        (
            "rust",
            "#[derive(Debug)]\npub fn compute<'a>(n: usize) -> bool {\n    // comment\n    if n > 42 { println!(\"ok\"); return true; }\n    false\n}",
            &[
                SyntaxRole::Attribute,
                SyntaxRole::Keyword,
                SyntaxRole::ControlFlow,
                SyntaxRole::Function,
                SyntaxRole::TypeName,
                SyntaxRole::Comment,
                SyntaxRole::Number,
                SyntaxRole::String,
                SyntaxRole::Constant,
            ],
        ),
        (
            "tsx",
            "import React from 'react';\n@sealed\nexport const App = (count: number) => {\n  if (count === 1) return <Badge label=\"hi\" />;\n  return null;\n};",
            &[
                SyntaxRole::ControlFlow,
                SyntaxRole::Keyword,
                SyntaxRole::Attribute,
                SyntaxRole::TypeName,
                SyntaxRole::Number,
                SyntaxRole::String,
                SyntaxRole::Constant,
            ],
        ),
        (
            "kotlin",
            "@Composable\nfun greet(name: String, count: Int): Boolean {\n    // greet user\n    if (count > 0) return true\n    println(\"hello\")\n    return false\n}",
            &[
                SyntaxRole::Attribute,
                SyntaxRole::Keyword,
                SyntaxRole::ControlFlow,
                SyntaxRole::Function,
                SyntaxRole::TypeName,
                SyntaxRole::Comment,
                SyntaxRole::Number,
                SyntaxRole::String,
                SyntaxRole::Constant,
            ],
        ),
        (
            "smali",
            ".class public Lcom/demo/Auth;\n.super Ljava/lang/Object;\n.method public static check(I)Z\n    .locals 2\n    # verify token\n    const-string v0, \"secret\"\n    if-eqz p0, :cond_0\n    invoke-virtual {v0}, Ljava/lang/String;->length()I\n    return v1\n    :cond_0\n    const/4 v1, 0x0\n    return v1\n.end method",
            &[
                SyntaxRole::Keyword,
                SyntaxRole::Attribute,
                SyntaxRole::TypeName,
                SyntaxRole::Comment,
                SyntaxRole::Function,
                SyntaxRole::Variable,
                SyntaxRole::String,
                SyntaxRole::ControlFlow,
                SyntaxRole::Constant,
                SyntaxRole::Number,
            ],
        ),
        (
            "python",
            "# compute sum\ndef compute(items: list[int]) -> int:\n    if not items:\n        return 0\n    msg = \"total\"\n    return len(items) + 1",
            &[
                SyntaxRole::Comment,
                SyntaxRole::Keyword,
                SyntaxRole::ControlFlow,
                SyntaxRole::Function,
                SyntaxRole::Number,
                SyntaxRole::String,
            ],
        ),
        (
            "java",
            "public class Demo {\n    // entry\n    public static int run(String name) {\n        if (name == null) return 0;\n        return name.length() + 1;\n    }\n}",
            &[
                SyntaxRole::Keyword,
                SyntaxRole::Comment,
                SyntaxRole::ControlFlow,
                SyntaxRole::Number,
            ],
        ),
        (
            "go",
            "package main\n// handler\nfunc serve(port int) error {\n    if port <= 0 { return nil }\n    println(\"listening\")\n    return nil\n}",
            &[
                SyntaxRole::Keyword,
                SyntaxRole::Comment,
                SyntaxRole::Function,
                SyntaxRole::TypeName,
                SyntaxRole::ControlFlow,
                SyntaxRole::Number,
                SyntaxRole::Constant,
                SyntaxRole::String,
            ],
        ),
        (
            "cpp",
            "#include <vector>\n// fast path\nint sum(const std::vector<int>& xs) {\n    if (xs.empty()) return 0;\n    return 42;\n}",
            &[
                SyntaxRole::Comment,
                SyntaxRole::Keyword,
                SyntaxRole::ControlFlow,
                SyntaxRole::Number,
            ],
        ),
        (
            "json",
            "{\n  \"name\": \"LovelyCompare\",\n  \"version\": 2,\n  \"enabled\": true\n}",
            &[SyntaxRole::Attribute, SyntaxRole::String, SyntaxRole::Number, SyntaxRole::Constant],
        ),
        (
            "yaml",
            "# CI config\nname: build\nretries: 3\nenabled: true\nsteps:\n  - run: \"cargo test\"",
            &[SyntaxRole::Comment, SyntaxRole::Number, SyntaxRole::String],
        ),
        (
            "toml",
            "[package]\nname = \"lovelycompare\"\nversion = \"0.1.0\"\nedition = 2024\npublish = false # local",
            &[
                SyntaxRole::TypeName,
                SyntaxRole::Attribute,
                SyntaxRole::Operator,
                SyntaxRole::String,
                SyntaxRole::Number,
                SyntaxRole::Constant,
                SyntaxRole::Comment,
            ],
        ),
        (
            "xml",
            "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<manifest package=\"com.example.app\">\n  <!-- camera -->\n  <uses-permission android:name=\"android.permission.CAMERA\" />\n</manifest>",
            &[
                SyntaxRole::TypeName,
                SyntaxRole::Attribute,
                SyntaxRole::String,
                SyntaxRole::Comment,
            ],
        ),
        (
            "sql",
            "-- top users\nSELECT id, name FROM users WHERE score >= 95 AND active = 1;",
            &[SyntaxRole::Comment, SyntaxRole::Keyword, SyntaxRole::Number],
        ),
        (
            "powershell",
            "<# script #>\nfunction Test-Build {\n    param([string]$Target = \"release\")\n    if ($Target -eq \"release\" -and $true) {\n        Write-Host \"Building\" -ForegroundColor Green\n        return 0\n    }\n}",
            &[
                SyntaxRole::Comment,
                SyntaxRole::Keyword,
                SyntaxRole::TypeName,
                SyntaxRole::Variable,
                SyntaxRole::String,
                SyntaxRole::ControlFlow,
                SyntaxRole::Operator,
                SyntaxRole::Constant,
                SyntaxRole::Function,
                SyntaxRole::Attribute,
                SyntaxRole::Number,
            ],
        ),
        (
            "bash",
            "#!/bin/bash\n# deploy\nif [ \"$ENV\" = \"prod\" ]; then\n  echo \"ok\"\nfi",
            &[SyntaxRole::Comment, SyntaxRole::ControlFlow, SyntaxRole::String],
        ),
        (
            "markdown",
            "# LovelyCompare\n\nUse `cargo test` with **zero warnings** and [docs](https://example.com).",
            &[SyntaxRole::Keyword, SyntaxRole::String],
        ),
        (
            "zig",
            "const std = @import(\"std\");\npub fn add(a: u32, b: u32) u32 {\n    if (a == 0) return b;\n    return a + b;\n}",
            &[
                SyntaxRole::Keyword,
                SyntaxRole::Attribute,
                SyntaxRole::String,
                SyntaxRole::Function,
                SyntaxRole::TypeName,
                SyntaxRole::ControlFlow,
                SyntaxRole::Number,
            ],
        ),
        (
            "swift",
            "@MainActor\nstruct Session {\n    let timeout: Int = 30\n    func start() async {\n        guard timeout > 0 else { return }\n        print(\"started\")\n    }\n}",
            &[
                SyntaxRole::Attribute,
                SyntaxRole::Keyword,
                SyntaxRole::TypeName,
                SyntaxRole::Number,
                SyntaxRole::Function,
                SyntaxRole::ControlFlow,
                SyntaxRole::String,
            ],
        ),
        (
            "dart",
            "@override\nFuture<void> syncAll(int retries) async {\n  if (retries <= 0) return;\n  print('syncing');\n}",
            &[
                SyntaxRole::Attribute,
                SyntaxRole::TypeName,
                SyntaxRole::Function,
                SyntaxRole::Keyword,
                SyntaxRole::ControlFlow,
                SyntaxRole::Number,
                SyntaxRole::String,
            ],
        ),
        (
            "protobuf",
            "syntax = \"proto3\";\n// RPC contract\nmessage DiffRequest {\n  string left_uri = 1;\n  repeated int32 flags = 2;\n}\nservice Comparer {\n  rpc Run(DiffRequest) returns (DiffRequest);\n}",
            &[
                SyntaxRole::Keyword,
                SyntaxRole::String,
                SyntaxRole::Comment,
                SyntaxRole::TypeName,
                SyntaxRole::Number,
                SyntaxRole::ControlFlow,
            ],
        ),
        (
            "dockerfile",
            "# builder\nFROM rust:1.85 AS builder\nWORKDIR /app\nCOPY --chown=root:root . .\nENV RUST_LOG=\"info\"\nEXPOSE 8080",
            &[
                SyntaxRole::Comment,
                SyntaxRole::Keyword,
                SyntaxRole::ControlFlow,
                SyntaxRole::Attribute,
                SyntaxRole::String,
                SyntaxRole::Number,
            ],
        ),
        (
            "hcl",
            "# infra\nresource \"aws_s3_bucket\" \"logs\" {\n  count = 2\n  acl   = \"private\"\n  force_destroy = true\n}",
            &[
                SyntaxRole::Comment,
                SyntaxRole::Keyword,
                SyntaxRole::String,
                SyntaxRole::ControlFlow,
                SyntaxRole::Number,
                SyntaxRole::Constant,
            ],
        ),
        (
            "cmake",
            "# build\ncmake_minimum_required(VERSION 3.28)\nproject(Demo)\nif(BUILD_TESTS)\n  add_executable(demo ${SOURCES} \"main.cpp\")\nendif()",
            &[
                SyntaxRole::Comment,
                SyntaxRole::Keyword,
                SyntaxRole::ControlFlow,
                SyntaxRole::Constant,
                SyntaxRole::Variable,
                SyntaxRole::String,
            ],
        ),
        (
            "assembly",
            ".text\n.globl main\nmain:\n    mov rax, 0x10 ; load\n    call helper\n    ret",
            &[
                SyntaxRole::Attribute,
                SyntaxRole::Function,
                SyntaxRole::Keyword,
                SyntaxRole::Variable,
                SyntaxRole::Number,
                SyntaxRole::Comment,
                SyntaxRole::ControlFlow,
            ],
        ),
    ];

    for &(lang, code, expected_roles) in samples {
        let lines: Vec<&str> = code.lines().collect();
        let highlighted = highlight_lines(lang, &lines);
        assert_span_invariants(&lines, &highlighted);

        let found = collect_roles(&highlighted);
        for &role in expected_roles {
            assert!(
                found.contains(&role),
                "language `{lang}` expected role {:?}, found {:?}",
                role,
                found
            );
        }
    }
}

#[test]
fn multiline_comments_and_strings_preserve_state_across_lines() {
    // 1. Rust nested block comment + multi-line raw string
    let rust_lines = [
        "/* outer comment",
        "   /* nested comment */",
        "   still inside outer comment",
        "*/ let raw = r#\"first line",
        "second raw line with \"quotes\"",
        "third line\"#; let ok = true;",
    ];
    let rust_spans = highlight_lines("rust", &rust_lines);
    assert_span_invariants(&rust_lines, &rust_spans);
    assert!(has_token_with_role(
        &[rust_lines[2]],
        &[rust_spans[2].clone()],
        "still inside outer comment",
        SyntaxRole::Comment
    ));
    assert!(has_token_with_role(
        &[rust_lines[4]],
        &[rust_spans[4].clone()],
        "second raw line",
        SyntaxRole::String
    ));
    assert!(has_token_with_role(
        &[rust_lines[5]],
        &[rust_spans[5].clone()],
        "true",
        SyntaxRole::Constant
    ));

    // 2. Kotlin multi-line triple-quoted string
    let kt_lines = [
        "val sql = \"\"\"",
        "    SELECT * FROM audit_logs",
        "\"\"\"",
        "val count = 7",
    ];
    let kt_spans = highlight_lines("kotlin", &kt_lines);
    assert_span_invariants(&kt_lines, &kt_spans);
    assert!(has_token_with_role(
        &[kt_lines[1]],
        &[kt_spans[1].clone()],
        "SELECT * FROM audit_logs",
        SyntaxRole::String
    ));
    assert!(has_token_with_role(
        &[kt_lines[3]],
        &[kt_spans[3].clone()],
        "7",
        SyntaxRole::Number
    ));

    // 3. Python multi-line triple-quoted docstring via syntect
    let py_lines = [
        "doc = \"\"\"",
        "still inside python triple quote",
        "\"\"\"",
        "x = 99",
    ];
    let py_spans = highlight_lines("python", &py_lines);
    assert_span_invariants(&py_lines, &py_spans);
    assert!(has_token_with_role(
        &[py_lines[1]],
        &[py_spans[1].clone()],
        "still inside python triple quote",
        SyntaxRole::String
    ));
    assert!(has_token_with_role(
        &[py_lines[3]],
        &[py_spans[3].clone()],
        "99",
        SyntaxRole::Number
    ));

    // 4. Vue multi-line HTML comment
    let vue_lines = [
        "<!-- header",
        "  multi-line html comment",
        "-->",
        "<template><MyView /></template>",
    ];
    let vue_spans = highlight_lines("vue", &vue_lines);
    assert_span_invariants(&vue_lines, &vue_spans);
    assert!(has_token_with_role(
        &[vue_lines[1]],
        &[vue_spans[1].clone()],
        "multi-line html comment",
        SyntaxRole::Comment
    ));
    assert!(has_token_with_role(
        &[vue_lines[3]],
        &[vue_spans[3].clone()],
        "MyView",
        SyntaxRole::TypeName
    ));

    // 5. PowerShell multi-line block comment & here-string
    let ps_lines = [
        "<#",
        "  block doc comment",
        "#>",
        "$body = @\"",
        "  here-string line",
        "\"@",
        "return $true",
    ];
    let ps_spans = highlight_lines("powershell", &ps_lines);
    assert_span_invariants(&ps_lines, &ps_spans);
    assert!(has_token_with_role(
        &[ps_lines[1]],
        &[ps_spans[1].clone()],
        "block doc comment",
        SyntaxRole::Comment
    ));
    assert!(has_token_with_role(
        &[ps_lines[4]],
        &[ps_spans[4].clone()],
        "here-string line",
        SyntaxRole::String
    ));
    assert!(has_token_with_role(
        &[ps_lines[6]],
        &[ps_spans[6].clone()],
        "return",
        SyntaxRole::ControlFlow
    ));

    // 6. Java multi-line block comment via syntect
    let java_lines = [
        "/* start",
        " * middle comment line",
        " */",
        "int answer = 42;",
    ];
    let java_spans = highlight_lines("java", &java_lines);
    assert_span_invariants(&java_lines, &java_spans);
    assert!(has_token_with_role(
        &[java_lines[1]],
        &[java_spans[1].clone()],
        "middle comment line",
        SyntaxRole::Comment
    ));
}

#[test]
fn utf8_cjk_emoji_empty_and_huge_lines_are_safe() {
    let unicode_rust = concat!(
        "// 中文注释：高精度文件对比 🚀✨\n",
        "let 标题 = \"你好，世界 🌍🎉\";\n",
        "\n",
        "/* 多行中文注释\n",
        "   第二行 🔬 */\n",
        "let ch = '中';\n",
    );
    let (lang, spans) = highlight_document_for_path(Some("src/测试.rs"), unicode_rust);
    assert_eq!(lang, "rust");
    let lines: Vec<&str> = unicode_rust.lines().collect();
    assert_span_invariants(&lines, &spans);
    assert!(has_token_with_role(
        &[lines[0]],
        &[spans[0].clone()],
        "中文注释",
        SyntaxRole::Comment
    ));
    assert!(has_token_with_role(
        &[lines[1]],
        &[spans[1].clone()],
        "🌍🎉",
        SyntaxRole::String
    ));

    // Unicode through syntect (Python)
    let unicode_py = "# 中文注释 🔥\nmsg = \"こんにちは 🌟\"\n";
    let py_spans = highlight_text("python", unicode_py);
    let py_lines: Vec<&str> = unicode_py.lines().collect();
    assert_span_invariants(&py_lines, &py_spans);

    // Empty inputs
    assert!(highlight_lines("rust", &[]).is_empty());
    assert!(highlight_text("rust", "").is_empty());
    assert_eq!(highlight_lines("plain", &["abc", "def"]), vec![vec![], vec![]]);

    // Huge minified single line (> 100 KB with multi-byte UTF-8) must never panic or stall
    let huge_chunk = "const 键 = \"值🚀\"; ";
    let huge_line = huge_chunk.repeat(5_000);
    let huge_rust = highlight_lines("typescript", &[huge_line.as_str()]);
    assert_span_invariants(&[huge_line.as_str()], &huge_rust);
    let huge_js = highlight_lines("javascript", &[huge_line.as_str()]);
    assert_span_invariants(&[huge_line.as_str()], &huge_js);

    // Regression: truncated Assembly immediates (`$-`, `$-foo`) and partial delimiters never panic
    let asm_edge = ["mov rax, $-", "mov rax, $-foo", "mov rax, $-0x10", "$-"];
    let asm_spans = highlight_lines("assembly", &asm_edge);
    assert_span_invariants(&asm_edge, &asm_spans);
    assert!(!has_token_with_role(
        &[asm_edge[1]],
        &[asm_spans[1].clone()],
        "$-",
        SyntaxRole::Number
    ));
    assert!(has_token_with_role(
        &[asm_edge[2]],
        &[asm_spans[2].clone()],
        "$-0x10",
        SyntaxRole::Number
    ));

    for (lang, tricky) in [
        ("rust", "r# #[ ' \\"),
        ("powershell", "<# @\" $ -"),
        ("cmake", "#[[ ${ $<"),
        ("smali", "L [ : . -"),
        ("toml", "\"\"\" [ = -"),
    ] {
        let out = highlight_lines(lang, &[tricky]);
        assert_span_invariants(&[tricky], &out);
    }
}

#[test]
fn performance_highlights_10000_lines_sub_second() {
    let mut lines: Vec<String> = Vec::with_capacity(10_000);
    for i in 0..10_000usize {
        match i % 5 {
            0 => lines.push(format!("// line {i}: compute forensic fingerprint")),
            1 => lines.push(format!("pub fn verify_block_{i}(len: usize) -> bool {{")),
            2 => lines.push(format!("    let tag = \"chunk_{i}\"; let limit = 0x1000 + {i};")),
            3 => lines.push("    if len > limit { return true; }".to_string()),
            _ => lines.push("    false\n}".replace('\n', " ")),
        }
    }
    let line_refs: Vec<&str> = lines.iter().map(String::as_str).collect();

    let t0 = Instant::now();
    let result = highlight_lines("rust", &line_refs);
    let elapsed = t0.elapsed();

    assert_eq!(result.len(), 10_000);
    assert_span_invariants(&line_refs[..50], &result[..50]);
    assert!(
        elapsed.as_millis() < 1000,
        "10,000-line Rust highlight took {:?} (expected < 1s)",
        elapsed
    );
    eprintln!("10,000-line Rust highlight elapsed: {:?}", elapsed);

    // Also benchmark 10,000 lines of JSON through syntect
    let mut json_lines: Vec<String> = Vec::with_capacity(10_000);
    json_lines.push("{".into());
    for i in 1..9_998 {
        json_lines.push(format!("  \"key_{i}\": {i},"));
    }
    json_lines.push("  \"last\": true".into());
    json_lines.push("}".into());
    assert_eq!(json_lines.len(), 10_000);
    let json_refs: Vec<&str> = json_lines.iter().map(String::as_str).collect();

    let t1 = Instant::now();
    let json_res = highlight_lines("json", &json_refs);
    let json_elapsed = t1.elapsed();
    assert_eq!(json_res.len(), 10_000);
    assert!(
        json_elapsed.as_millis() < 2000,
        "10,000-line JSON syntect highlight took {:?} (expected < 2s)",
        json_elapsed
    );
    eprintln!("10,000-line JSON (syntect) highlight elapsed: {:?}", json_elapsed);
}

#[test]
fn covers_all_remaining_extended_languages() {
    let extra: &[(&str, &str, &[SyntaxRole])] = &[
        (
            "typescript",
            "export interface User { readonly id: number; }\nconst active: boolean = true; // ok",
            &[
                SyntaxRole::ControlFlow,
                SyntaxRole::Keyword,
                SyntaxRole::TypeName,
                SyntaxRole::Constant,
                SyntaxRole::Comment,
            ],
        ),
        (
            "jsx",
            "export function Card() { return <Panel title=\"hello\" />; }",
            &[
                SyntaxRole::ControlFlow,
                SyntaxRole::Keyword,
                SyntaxRole::Function,
                SyntaxRole::TypeName,
                SyntaxRole::String,
            ],
        ),
        (
            "svelte",
            "<script>let count = 1;</script>\n<button on:click={inc}>Click</button>",
            &[SyntaxRole::TypeName, SyntaxRole::Keyword, SyntaxRole::Number, SyntaxRole::Attribute],
        ),
        (
            "nix",
            "# pkg\nlet x = ''multi\nline''; in if true then x else null",
            &[
                SyntaxRole::Comment,
                SyntaxRole::Keyword,
                SyntaxRole::String,
                SyntaxRole::ControlFlow,
                SyntaxRole::Constant,
            ],
        ),
        (
            "graphql",
            "# schema\ntype User { id: ID! @deprecated name: String }\nquery Q($id: ID!) { user(id: $id) { name } }",
            &[
                SyntaxRole::Comment,
                SyntaxRole::Keyword,
                SyntaxRole::TypeName,
                SyntaxRole::Attribute,
                SyntaxRole::Variable,
            ],
        ),
        (
            "scss",
            "$bg: #111317;\n@mixin pad($n) { padding: 12px; @if $n > 0 { margin: 4px; } }",
            &[
                SyntaxRole::Variable,
                SyntaxRole::Number,
                SyntaxRole::Attribute,
                SyntaxRole::ControlFlow,
            ],
        ),
        (
            "less",
            "@accent: #3b82f6;\n.btn { width: 100%; }",
            &[SyntaxRole::Attribute, SyntaxRole::Number],
        ),
        (
            "ini",
            "; comment\n[server]\nport = 8080\nenabled = true\nhost = \"127.0.0.1\"",
            &[
                SyntaxRole::Comment,
                SyntaxRole::TypeName,
                SyntaxRole::Attribute,
                SyntaxRole::Number,
                SyntaxRole::Constant,
                SyntaxRole::String,
            ],
        ),
        (
            "gradle",
            "plugins { id \"com.android.application\" }\ndependencies { implementation(\"org.test:1.0\") }",
            &[SyntaxRole::Keyword, SyntaxRole::String],
        ),
        (
            "jsonc",
            "{\n  // compiler options\n  \"strict\": true,\n  \"target\": 2024\n}",
            &[
                SyntaxRole::Comment,
                SyntaxRole::Attribute,
                SyntaxRole::Constant,
                SyntaxRole::Number,
            ],
        ),
    ];

    for &(lang, code, expected_roles) in extra {
        let lines: Vec<&str> = code.lines().collect();
        let highlighted = highlight_lines(lang, &lines);
        assert_span_invariants(&lines, &highlighted);
        let found = collect_roles(&highlighted);
        for &role in expected_roles {
            assert!(
                found.contains(&role),
                "extended language `{lang}` expected role {:?}, found {:?}",
                role,
                found
            );
        }
    }
}

#[test]
fn smali_pathological_bracket_run_is_linear_and_instant() {
    let evil = "[".repeat(64 * 1024);
    let t0 = Instant::now();
    let res = highlight_lines("smali", &[evil.as_str()]);
    let elapsed = t0.elapsed();

    assert_span_invariants(&[evil.as_str()], &res);
    assert_eq!(res[0].len(), 1);
    assert_eq!(res[0][0].role, SyntaxRole::Punctuation);
    assert_eq!(res[0][0].range, 0..evil.len());
    assert!(
        elapsed.as_millis() < 250,
        "64 KiB `[[[[` Smali line took {:?} (expected O(L) < 250ms)",
        elapsed
    );

    // Valid nested Dalvik array descriptor still highlights as TypeName.
    let valid = "    check-cast v0, [[[Ljava/lang/String;";
    let vres = highlight_lines("smali", &[valid]);
    assert_span_invariants(&[valid], &vres);
    assert!(has_token_with_role(
        &[valid],
        &vres,
        "[[[Ljava/lang/String;",
        SyntaxRole::TypeName
    ));
}

#[test]
fn native_routed_mainstream_languages_highlight_fast_with_rich_roles() {
    let samples: &[(&str, &str, &[SyntaxRole])] = &[
        (
            "javascript",
            "// bundle\nexport async function fetchItem(id) {\n  const msg = `item:${id}`;\n  if (!id) return null;\n  return 42;\n}",
            &[
                SyntaxRole::Comment,
                SyntaxRole::ControlFlow,
                SyntaxRole::Keyword,
                SyntaxRole::Function,
                SyntaxRole::String,
                SyntaxRole::Constant,
                SyntaxRole::Number,
            ],
        ),
        (
            "c",
            "#include <stdint.h>\n/* fast */\nstatic uint32_t sum(const int *xs, size_t n) {\n  if (n == 0) return 0;\n  return 1;\n}",
            &[
                SyntaxRole::Attribute,
                SyntaxRole::String,
                SyntaxRole::Comment,
                SyntaxRole::Keyword,
                SyntaxRole::TypeName,
                SyntaxRole::ControlFlow,
                SyntaxRole::Number,
            ],
        ),
        (
            "sql",
            "/* report */\nSELECT COUNT(id), 'active''s' FROM users WHERE deleted_at IS NULL AND score >= 100;",
            &[
                SyntaxRole::Comment,
                SyntaxRole::Keyword,
                SyntaxRole::Function,
                SyntaxRole::String,
                SyntaxRole::Constant,
                SyntaxRole::Number,
            ],
        ),
        (
            "python",
            "@dataclass\nclass Item:\n    def render(self):\n        s = rf\"\"\"raw {1}\"\"\"\n        return True if s else None",
            &[
                SyntaxRole::Attribute,
                SyntaxRole::Keyword,
                SyntaxRole::TypeName,
                SyntaxRole::Function,
                SyntaxRole::String,
                SyntaxRole::ControlFlow,
                SyntaxRole::Constant,
            ],
        ),
    ];

    for &(lang, code, expected_roles) in samples {
        let lines: Vec<&str> = code.lines().collect();
        let res = highlight_lines(lang, &lines);
        assert_span_invariants(&lines, &res);
        let found = collect_roles(&res);
        for &role in expected_roles {
            assert!(
                found.contains(&role),
                "native language `{lang}` missing role {:?}, got {:?}",
                role,
                found
            );
        }
    }
}

