//! Comprehensive integration test suite for `lc-binary` covering ELF64, Windows PE32+
//! (synthetic + live host executable), macOS/iOS Mach-O (single & universal fat), iOS `.ipa`,
//! Java `.jar`/`.war`, ASCII/UTF-16LE strings & forensic IOCs, malformed input resilience, and
//! HTML / Markdown / JSON report exports.

use lc_binary::{
    BinaryCompareReport, BinaryFormat, ForensicRiskLevel, HIGH_ENTROPY_THRESHOLD, IocKind,
    RelroLevel, StringEncoding, StringsConfig, analyze_binary_bytes, build_demo_elf_pair,
    build_demo_ipa_pair, build_demo_jar_pair, build_demo_pe_pair, build_synthetic_arm64_macho,
    classify_ioc, compare_binary_bytes, compare_binary_files, export_binary_html,
    export_binary_json, export_binary_markdown, extract_strings, jvm_major_to_java_version,
    parse_classfile_version, parse_manifest_mf, shannon_entropy,
};
use lc_core::{DiffKind, Locale, ThemeId};

#[test]
fn elf64_demo_pair_sections_entropy_mitigations_symbols_and_iocs() {
    let (left, right) = build_demo_elf_pair();
    let report = compare_binary_bytes(
        "libtelemetry_v1.so",
        &left,
        "libtelemetry_v2_packed.so",
        &right,
    )
    .expect("valid demo ELF64 pair must analyze cleanly");

    assert_eq!(report.left.format, BinaryFormat::Elf);
    assert_eq!(report.right.format, BinaryFormat::Elf);
    assert_eq!(report.left.architectures, vec!["x86_64".to_string()]);
    assert_eq!(report.left.sha256.len(), 64);
    assert_eq!(report.left.blake3.len(), 64);
    assert_ne!(report.left.sha256, report.right.sha256);

    // ELF metadata & security mitigations
    let le = report.left.elf.as_ref().expect("left ELF metadata");
    let re = report.right.elf.as_ref().expect("right ELF metadata");
    assert_eq!(le.soname.as_deref(), Some("libtelemetry.so.1"));
    assert!(le.mitigations.pie);
    assert!(le.mitigations.nx);
    assert_eq!(le.mitigations.relro, RelroLevel::Full);
    assert!(le.mitigations.stack_canary);

    assert!(!re.mitigations.nx, "right ELF has executable stack");
    assert_eq!(re.mitigations.relro, RelroLevel::None);
    assert!(!re.mitigations.stack_canary);
    assert_eq!(re.runpath, vec!["/tmp/plugins".to_string()]);

    // DT_NEEDED diff
    assert!(
        report
            .imports_diff
            .added_dependencies
            .contains(&"libcurl.so.4".to_string())
    );
    assert!(
        report
            .imports_diff
            .shared_dependencies
            .contains(&"libc.so.6".to_string())
    );

    // Exports & imports diff
    assert!(
        report
            .symbols_diff
            .added_exports
            .iter()
            .any(|s| s.name == "telemetry_exfil_beacon")
    );
    assert!(
        report
            .symbols_diff
            .removed_exports
            .iter()
            .any(|s| s.name == "telemetry_version")
    );
    assert!(
        report
            .imports_diff
            .removed_imports
            .iter()
            .any(|i| i.symbol == "__stack_chk_fail")
    );
    assert!(
        report
            .imports_diff
            .added_imports
            .iter()
            .any(|i| i.symbol == "curl_easy_perform")
    );

    // High-entropy packed section `.upx_payload`
    let packed = report
        .section_diffs
        .iter()
        .find(|s| s.name == ".upx_payload")
        .expect("packed section diff must be present");
    assert_eq!(packed.status, DiffKind::Added);
    assert!(packed.packing_alert);
    assert!(packed.right_entropy.unwrap_or(0.0) >= HIGH_ENTROPY_THRESHOLD);

    // Added forensic IOC strings (URL, IPv4, Unix path)
    let added_ioc_values: Vec<&str> = report
        .strings_diff
        .added_iocs
        .iter()
        .map(|s| s.value.as_str())
        .collect();
    assert!(added_ioc_values.contains(&"https://c2.evil-beacon.example/collect"));
    assert!(added_ioc_values.contains(&"185.220.101.42"));
    assert!(added_ioc_values.contains(&"/etc/passwd"));

    // Shared / identical imports, exports, strings, and IOCs exposed for Same-Only views
    assert!(
        report
            .imports_diff
            .shared_imports
            .iter()
            .any(|i| i.symbol == "malloc")
    );
    assert_eq!(
        report.imports_diff.shared_imports.len(),
        report.imports_diff.shared_import_count
    );
    assert!(
        report
            .symbols_diff
            .shared_exports
            .iter()
            .any(|s| s.name == "telemetry_init")
    );
    assert_eq!(
        report.symbols_diff.shared_exports.len(),
        report.symbols_diff.shared_export_count
    );
    assert!(
        report
            .strings_diff
            .shared_iocs
            .iter()
            .any(|s| s.value == "https://metrics.lovelycompare.dev/v1/health")
    );
    assert!(
        report
            .strings_diff
            .shared
            .first()
            .is_some_and(|s| s.ioc_kind.is_some()),
        "shared IOCs must be prioritized at the front of StringsDiff::shared"
    );
    assert!(report.strings_diff.shared.len() <= lc_binary::MAX_SHARED_STRINGS);

    // Verdict & Jaccard similarity
    assert_eq!(report.verdict.risk_level, ForensicRiskLevel::Critical);
    assert!(!report.verdict.packing_alerts.is_empty());
    assert!(report.verdict.security_regressions.len() >= 3);
    assert!(report.verdict.symbol_jaccard > 0.0 && report.verdict.symbol_jaccard < 1.0);
    assert!(report.verdict.string_jaccard > 0.0 && report.verdict.string_jaccard < 1.0);
}

#[test]
fn pe64_demo_pair_authenticode_version_imports_and_packing() {
    let (left, right) = build_demo_pe_pair();
    let report = compare_binary_bytes("agent_v1.exe", &left, "agent_v2_packed.exe", &right)
        .expect("valid demo PE32+ pair must analyze cleanly");

    assert_eq!(report.left.format, BinaryFormat::Pe);
    assert_eq!(report.right.format, BinaryFormat::Pe);
    assert_eq!(report.left.architectures, vec!["x64".to_string()]);

    let lp = report.left.pe.as_ref().expect("left PE metadata");
    let rp = report.right.pe.as_ref().expect("right PE metadata");
    assert!(lp.is_64bit);
    assert_eq!(lp.subsystem, "Windows CUI");
    assert_eq!(lp.entry_point, 0x1000);
    assert!(lp.security.aslr && lp.security.dep_nx && lp.security.cfg);
    assert!(!rp.security.dep_nx && !rp.security.cfg);

    // Authenticode Security Directory + embedded X.509 certificate SHA-256
    assert!(lp.security.security_directory_present);
    assert!(rp.security.security_directory_present);
    assert!(lp.security.security_directory_size > 0);
    assert_eq!(lp.security.certificates.len(), 1);
    assert_eq!(rp.security.certificates.len(), 1);
    assert_eq!(lp.security.certificates[0].sha256.len(), 64);
    assert_ne!(
        lp.security.certificates[0].sha256,
        rp.security.certificates[0].sha256
    );
    assert!(
        lp.security.certificates[0]
            .subject_hint
            .as_deref()
            .unwrap_or("")
            .contains("LovelyCompare")
    );

    // PE RT_VERSION (`VS_FIXEDFILEINFO` + UTF-16LE `StringFileInfo`)
    let lv = lp.version_info.as_ref().expect("left PE version info");
    let rv = rp.version_info.as_ref().expect("right PE version info");
    assert_eq!(lv.file_version.as_deref(), Some("1.0.0.100"));
    assert_eq!(rv.file_version.as_deref(), Some("2.0.0.205"));
    assert_eq!(
        lv.strings.get("CompanyName").map(String::as_str),
        Some("LovelyCompare Inc.")
    );
    assert_eq!(
        lv.strings.get("ProductName").map(String::as_str),
        Some("LovelyAgent")
    );

    // Imports & exports diff
    assert!(
        report
            .imports_diff
            .added_dependencies
            .contains(&"WINHTTP.dll".to_string())
    );
    assert!(
        report
            .imports_diff
            .added_imports
            .iter()
            .any(|i| i.library == "WINHTTP.dll" && i.symbol == "WinHttpSendRequest")
    );
    assert!(
        report
            .symbols_diff
            .added_exports
            .iter()
            .any(|s| s.name == "AgentInjectShellcode")
    );

    // Packed `.vmp0` section + Registry key / URL IOCs
    let vmp = report
        .section_diffs
        .iter()
        .find(|s| s.name == ".vmp0")
        .expect(".vmp0 section diff");
    assert!(vmp.packing_alert);
    assert!(vmp.right_entropy.unwrap_or(0.0) >= HIGH_ENTROPY_THRESHOLD);

    assert!(report.strings_diff.added_iocs.iter().any(|s| {
        s.ioc_kind == Some(IocKind::RegistryKey)
            && s.value.contains("CurrentVersion\\Run")
    }));
    assert!(report.strings_diff.added_iocs.iter().any(|s| {
        s.ioc_kind == Some(IocKind::Url)
            && s.value == "https://dropper.malicious-cdn.example/payload.bin"
    }));
    assert_eq!(report.verdict.risk_level, ForensicRiskLevel::Critical);
}

#[test]
fn real_current_test_binary_self_and_modified_file_comparison() {
    let exe_path = std::env::current_exe().expect("current test executable path");
    let self_report =
        compare_binary_files(&exe_path, &exe_path).expect("self comparison of host executable");

    assert!(self_report.verdict.identical_bytes);
    assert_eq!(self_report.verdict.risk_level, ForensicRiskLevel::Identical);
    assert_eq!(self_report.verdict.symbol_jaccard, 1.0);
    assert_eq!(self_report.verdict.string_jaccard, 1.0);
    assert_eq!(self_report.verdict.overall_similarity, 1.0);
    assert!(!self_report.left.sections.is_empty());
    assert!(self_report.left.overall_entropy > 0.0 && self_report.left.overall_entropy <= 8.0);
    if cfg!(windows) {
        assert_eq!(self_report.left.format, BinaryFormat::Pe);
        assert!(!self_report.left.dependencies.is_empty());
    }

    // Create a modified copy in a temp dir with an appended dynamically-constructed IOC string
    // (constructed at runtime so the exact literal is not already embedded in `current_exe()`).
    let tmp = tempfile::tempdir().expect("tempdir");
    let mod_path = tmp.path().join("modified_binary.bin");
    let mut mod_bytes = std::fs::read(&exe_path).expect("read current exe");
    let runtime_url = format!(
        "https://forensic-{}-{}.example/beacon",
        "trailer",
        0xCAFE_1337u32
    );
    mod_bytes.push(0);
    mod_bytes.extend_from_slice(runtime_url.as_bytes());
    mod_bytes.push(0);
    std::fs::write(&mod_path, &mod_bytes).expect("write modified copy");

    let mod_report =
        compare_binary_files(&exe_path, &mod_path).expect("compare original vs modified copy");
    assert!(!mod_report.verdict.identical_bytes);
    assert!(mod_report.size_delta > 0);
    assert!(
        mod_report
            .strings_diff
            .added_iocs
            .iter()
            .any(|s| s.value == runtime_url)
    );
}

#[test]
fn ipa_demo_pair_binary_plist_mobileprovision_and_embedded_macho() {
    let (left, right) = build_demo_ipa_pair();
    let report = compare_binary_bytes("LovelyApp_1.0.ipa", &left, "LovelyApp_1.1.ipa", &right)
        .expect("valid demo IPA pair must analyze cleanly");

    assert_eq!(report.left.format, BinaryFormat::Ipa);
    assert_eq!(report.right.format, BinaryFormat::Ipa);
    assert_eq!(report.left.architectures, vec!["arm64".to_string()]);

    let li = report.left.ipa.as_ref().expect("left IPA metadata");
    let ri = report.right.ipa.as_ref().expect("right IPA metadata");

    let lp = li.info_plist.as_ref().expect("left Info.plist");
    let rp = ri.info_plist.as_ref().expect("right Info.plist");
    assert_eq!(lp.bundle_identifier.as_deref(), Some("com.lovelycompare.ios"));
    assert_eq!(lp.short_version.as_deref(), Some("1.0.0"));
    assert_eq!(rp.short_version.as_deref(), Some("1.1.0"));
    assert_eq!(lp.minimum_os_version.as_deref(), Some("15.0"));
    assert!(!lp.ats_allows_arbitrary_loads);
    assert!(rp.ats_allows_arbitrary_loads);

    let lm = li.mobile_provision.as_ref().expect("left mobileprovision");
    let rm = ri.mobile_provision.as_ref().expect("right mobileprovision");
    assert_eq!(lm.team_identifiers, vec!["TEAM1234AB".to_string()]);
    assert_eq!(rm.team_identifiers, vec!["ROGUE999ZZ".to_string()]);
    assert_eq!(lm.provisioned_devices_count, 3);
    assert_eq!(rm.provisioned_devices_count, 12);
    assert_eq!(lm.get_task_allow, Some(false));
    assert_eq!(rm.get_task_allow, Some(true));
    assert_eq!(lm.developer_cert_sha256.len(), 1);
    assert_ne!(lm.developer_cert_sha256, rm.developer_cert_sha256);

    let ipa_diff = report
        .metadata_diff
        .ipa_diff
        .as_ref()
        .expect("IPA diff details");
    assert!(ipa_diff.version_changed);
    assert!(ipa_diff.ats_weakened);
    assert!(ipa_diff.team_id_changed);
    assert!(ipa_diff.get_task_allow_enabled);
    assert_eq!(ipa_diff.provisioned_devices_delta, 9);
    assert!(
        ipa_diff
            .added_url_schemes
            .contains(&"lovelyapp-debug".to_string())
    );
    assert!(
        ipa_diff
            .added_frameworks
            .contains(&"ShadowAnalytics.framework".to_string())
    );
    assert!(ipa_diff.permission_diffs.iter().any(|p| {
        p.key == "NSLocationAlwaysAndWhenInUseUsageDescription" && p.status == DiffKind::Added
    }));

    // Embedded ARM64 Mach-O analysis: linked dylibs + packed section + IOC URL
    assert!(
        report
            .imports_diff
            .added_dependencies
            .iter()
            .any(|d| d.contains("CoreLocation.framework"))
    );
    assert!(
        report
            .section_diffs
            .iter()
            .any(|s| s.name == "__DATA,__packed" && s.packing_alert)
    );
    assert!(
        report
            .strings_diff
            .added_iocs
            .iter()
            .any(|s| s.value == "https://track.shadow-sdk.example/ios/upload")
    );
    assert!(report.archive_diff.is_some());
    assert_eq!(report.verdict.risk_level, ForensicRiskLevel::Critical);
}

#[test]
fn jar_demo_pair_manifest_classfile_versions_and_embedded_libs() {
    let (left, right) = build_demo_jar_pair();
    let report = compare_binary_bytes("service-core-1.0.war", &left, "service-core-2.0.war", &right)
        .expect("valid demo JAR/WAR pair must analyze cleanly");

    assert_eq!(report.left.format, BinaryFormat::War);
    assert_eq!(report.right.format, BinaryFormat::War);

    let lj = report.left.jar.as_ref().expect("left JAR metadata");
    let rj = report.right.jar.as_ref().expect("right JAR metadata");
    assert_eq!(lj.main_class.as_deref(), Some("com.lovelycompare.App"));
    assert_eq!(lj.implementation_version.as_deref(), Some("1.0.0"));
    assert_eq!(rj.implementation_version.as_deref(), Some("2.0.0"));
    assert_eq!(
        lj.bundle_symbolic_name.as_deref(),
        Some("com.lovelycompare.core")
    );
    assert!(lj.jvm_versions.iter().any(|v| v.contains("Java 17")));
    assert!(rj.jvm_versions.iter().any(|v| v.contains("Java 21")));

    let jar_diff = report
        .metadata_diff
        .jar_diff
        .as_ref()
        .expect("JAR diff details");
    assert!(jar_diff.jvm_version_changed);
    assert!(
        jar_diff
            .added_classes
            .iter()
            .any(|c| c.class_name == "com.lovelycompare.RemoteExecFilter" && c.right_major == Some(65))
    );
    assert!(
        jar_diff
            .removed_classes
            .iter()
            .any(|c| c.class_name == "com.lovelycompare.LegacyHelper" && c.left_major == Some(61))
    );
    assert!(
        jar_diff
            .modified_classes
            .iter()
            .any(|c| c.class_name == "com.lovelycompare.AuthService")
    );
    assert!(
        jar_diff
            .manifest_diffs
            .iter()
            .any(|m| m.key == "Implementation-Version" && m.status == DiffKind::Modified)
    );
    assert!(
        jar_diff
            .manifest_diffs
            .iter()
            .any(|m| m.key == "Automatic-Module-Name" && m.status == DiffKind::Added)
    );
    assert!(
        jar_diff
            .added_libs
            .iter()
            .any(|l| l.file_name == "commons-collections-3.2.1.jar")
    );
    assert!(
        jar_diff
            .removed_libs
            .iter()
            .any(|l| l.file_name == "slf4j-api-2.0.9.jar")
    );

    // Extracted IOC URL inside RemoteExecFilter.class
    assert!(
        report
            .strings_diff
            .added_iocs
            .iter()
            .any(|s| s.value == "http://198.51.100.77:8080/stage2")
    );
}

#[test]
fn universal_fat_macho_multi_arch_parsing_and_diff() {
    let slice_arm64 = build_synthetic_arm64_macho(
        &["/usr/lib/libSystem.B.dylib"],
        &["Universal Arm64 Slice"],
        true,
        None,
    );
    // Construct a second slice with x86_64 cputype (0x01000007) by patching cputype in header
    let mut slice_x64 = build_synthetic_arm64_macho(
        &["/usr/lib/libSystem.B.dylib", "/usr/lib/libc++.1.dylib"],
        &["Universal X86_64 Slice"],
        true,
        None,
    );
    slice_x64[4..8].copy_from_slice(&0x0100_0007u32.to_le_bytes());

    // Build Universal Fat Mach-O container (big-endian fat_header + 2 fat_arch descriptors)
    let align = 0x1000usize;
    let off1 = align;
    let off2 = ((off1 + slice_arm64.len()) + align - 1) & !(align - 1);
    let total = off2 + slice_x64.len();
    let mut fat = vec![0u8; total];

    fat[0..4].copy_from_slice(&0xCAFE_BABEu32.to_be_bytes()); // FAT_MAGIC
    fat[4..8].copy_from_slice(&2u32.to_be_bytes()); // nfat_arch = 2

    // fat_arch #0 (arm64)
    fat[8..12].copy_from_slice(&0x0100_000Cu32.to_be_bytes());
    fat[12..16].copy_from_slice(&0u32.to_be_bytes());
    fat[16..20].copy_from_slice(&(off1 as u32).to_be_bytes());
    fat[20..24].copy_from_slice(&(slice_arm64.len() as u32).to_be_bytes());
    fat[24..28].copy_from_slice(&12u32.to_be_bytes());

    // fat_arch #1 (x86_64)
    fat[28..32].copy_from_slice(&0x0100_0007u32.to_be_bytes());
    fat[32..36].copy_from_slice(&3u32.to_be_bytes());
    fat[36..40].copy_from_slice(&(off2 as u32).to_be_bytes());
    fat[40..44].copy_from_slice(&(slice_x64.len() as u32).to_be_bytes());
    fat[44..48].copy_from_slice(&12u32.to_be_bytes());

    fat[off1..off1 + slice_arm64.len()].copy_from_slice(&slice_arm64);
    fat[off2..off2 + slice_x64.len()].copy_from_slice(&slice_x64);

    let analysis =
        analyze_binary_bytes("libuniversal.dylib", &fat).expect("fat Mach-O must parse");
    assert_eq!(analysis.format, BinaryFormat::MachO);
    let m = analysis.macho.as_ref().expect("Mach-O metadata");
    assert!(m.is_fat);
    assert_eq!(m.architectures, vec!["arm64".to_string(), "x86_64".to_string()]);
    assert!(m.has_code_signature);
    assert!(m.pie);
    assert!(m.linked_dylibs.contains(&"/usr/lib/libc++.1.dylib".to_string()));
    assert!(analysis.sections.iter().any(|s| s.name == "arm64:__TEXT,__text"));
    assert!(analysis.sections.iter().any(|s| s.name == "x86_64:__TEXT,__text"));
}

#[test]
fn strings_utf16le_iocs_bounds_and_manifest_parsing() {
    // Combine ASCII and UTF-16LE strings including IOCs and non-IOC version strings
    let mut payload = Vec::new();
    payload.extend_from_slice(
        b"normal_symbol_name\x00https://example.org/hook\x00192.168.10.25\x00v1.2.3.4\x000.0.0.0\x00",
    );
    payload.push(0); // odd byte padding to test UTF-16LE odd alignment too
    for ch in "C:\\Windows\\System32\\powershell.exe".encode_utf16() {
        payload.extend_from_slice(&ch.to_le_bytes());
    }
    payload.extend_from_slice(&[0, 0]);
    for ch in "HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services".encode_utf16() {
        payload.extend_from_slice(&ch.to_le_bytes());
    }
    payload.extend_from_slice(&[0, 0]);

    let summary = extract_strings(&payload, &StringsConfig::default());
    assert!(summary.ascii_count > 0);
    assert!(summary.utf16le_count >= 2);

    assert!(summary.entries.iter().any(|e| {
        e.value == "C:\\Windows\\System32\\powershell.exe"
            && e.encoding == StringEncoding::Utf16Le
            && e.ioc_kind == Some(IocKind::FilePath)
    }));
    assert!(summary.entries.iter().any(|e| {
        e.value == "HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services"
            && e.encoding == StringEncoding::Utf16Le
            && e.ioc_kind == Some(IocKind::RegistryKey)
    }));
    assert_eq!(classify_ioc("https://example.org/hook"), Some(IocKind::Url));
    assert_eq!(classify_ioc("192.168.10.25"), Some(IocKind::IpAddress));
    assert_eq!(classify_ioc("v1.2.3.4"), None);
    assert_eq!(classify_ioc("0.0.0.0"), None);

    // Bounded max_strings cap test
    let capped = extract_strings(
        &payload,
        &StringsConfig {
            min_length: 4,
            max_string_length: 128,
            max_strings: 2,
            extract_utf16le: true,
        },
    );
    assert!(capped.truncated);
    assert_eq!(capped.total_unique, 2);

    // JAR Manifest 72-byte continuation folding & classfile version helper
    let manifest = "Manifest-Version: 1.0\r\nClass-Path: lib/a.jar lib/b\r\n .jar\r\nMain-Class: com.demo.Main\r\n";
    let attrs = parse_manifest_mf(manifest);
    assert_eq!(
        attrs.get("Class-Path").map(String::as_str),
        Some("lib/a.jar lib/b.jar")
    );
    assert_eq!(parse_classfile_version(&[0xCA, 0xFE, 0xBA, 0xBE, 0, 0, 0, 65]), Some((0, 65)));
    assert_eq!(jvm_major_to_java_version(65), "Java 21");
    assert_eq!(parse_classfile_version(b"notclass"), None);

    // Entropy sanity
    assert_eq!(shannon_entropy(&[]), 0.0);
    assert_eq!(shannon_entropy(&[0xAA; 1024]), 0.0);
    let uniform: Vec<u8> = (0u8..=255).collect();
    assert!((shannon_entropy(&uniform) - 8.0).abs() < 1e-9);
}

#[test]
fn malformed_and_raw_firmware_inputs_never_panic() {
    assert!(analyze_binary_bytes("empty.bin", &[]).is_err());
    assert!(analyze_binary_bytes("bad.elf", b"\x7fELF\x02\x01").is_err());
    assert!(analyze_binary_bytes("bad.exe", b"MZ\x90\x00\x03").is_err());
    assert!(analyze_binary_bytes("bad.dylib", &[0xCF, 0xFA, 0xED, 0xFE, 0x01]).is_err());
    assert!(analyze_binary_bytes("bad.jar", b"PK\x03\x04truncated").is_err());

    // Arbitrary raw firmware blob falls back cleanly to BinaryFormat::Unknown
    let raw = b"\xAA\x55\x00\x01FIRMWARE_V1_BOOTLOADER https://ota.device.local/fw.bin\x00";
    let fw = analyze_binary_bytes("router_fw.bin", raw).expect("raw firmware analyzes cleanly");
    assert_eq!(fw.format, BinaryFormat::Unknown);
    assert_eq!(fw.sha256.len(), 64);
    assert!(fw.strings.ioc_count() >= 1);
}

#[test]
fn html_markdown_and_json_report_exports_with_xss_escaping_and_themes() {
    let (left, right) = build_demo_elf_pair();
    let report = compare_binary_bytes(
        "left<script>alert(1)</script>.so",
        &left,
        "right\"v2\".so",
        &right,
    )
    .expect("demo ELF comparison");

    for theme in ThemeId::ALL {
        for locale in Locale::ALL {
            let html = export_binary_html(&report, theme, locale);
            assert!(html.starts_with("<!DOCTYPE html>"));
            assert!(html.contains("<style>"));
            assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
            assert!(!html.contains("<script>alert(1)</script>"));
            assert!(html.contains(".upx_payload"));
            assert!(html.contains("PACKED"));
            assert!(html.contains("libcurl.so.4"));
            assert!(html.contains("https://c2.evil-beacon.example/collect"));
        }
    }

    let md = export_binary_markdown(&report);
    assert!(md.contains("# Binary Forensic Compare:"));
    assert!(md.contains("## Forensic Risk Alerts"));
    assert!(md.contains("## Sections & Shannon Entropy"));
    assert!(md.contains(".upx_payload"));
    assert!(md.contains("PACKED"));
    assert!(md.contains("libcurl.so.4"));
    assert!(md.contains("https://c2.evil-beacon.example/collect"));

    let json = export_binary_json(&report).expect("serialize JSON report");
    let decoded: BinaryCompareReport =
        serde_json::from_str(&json).expect("round-trip BinaryCompareReport from JSON");
    assert_eq!(decoded.left.sha256, report.left.sha256);
    assert_eq!(decoded.right.sha256, report.right.sha256);
    assert_eq!(decoded.verdict.risk_level, report.verdict.risk_level);
    assert_eq!(decoded.section_diffs.len(), report.section_diffs.len());
}

#[test]
fn ipa_and_jar_reports_and_cross_format_comparison() {
    // 1. IPA report exports include permissions, entitlements, and archive entries
    let (ipa_l, ipa_r) = build_demo_ipa_pair();
    let ipa_rep =
        compare_binary_bytes("app_v1.ipa", &ipa_l, "app_v2.ipa", &ipa_r).expect("IPA diff");
    let ipa_html = export_binary_html(&ipa_rep, ThemeId::WarmPaper, Locale::ZhCn);
    let ipa_md = export_binary_markdown(&ipa_rep);
    assert!(ipa_html.contains("NSLocationAlwaysAndWhenInUseUsageDescription"));
    assert!(ipa_html.contains("get-task-allow"));
    assert!(ipa_md.contains("## iOS IPA Permissions & Entitlements"));
    assert!(ipa_md.contains("ROGUE999ZZ"));

    // 2. JAR report exports include class and manifest diffs
    let (jar_l, jar_r) = build_demo_jar_pair();
    let jar_rep =
        compare_binary_bytes("svc_1.jar", &jar_l, "svc_2.jar", &jar_r).expect("JAR diff");
    let jar_html = export_binary_html(&jar_rep, ThemeId::PrecisionDark, Locale::EnUs);
    let jar_md = export_binary_markdown(&jar_rep);
    assert!(jar_html.contains("com.lovelycompare.RemoteExecFilter"));
    assert!(jar_md.contains("## Java JAR / WAR Classes & Manifest Diff"));
    assert!(jar_md.contains("Implementation-Version"));

    // 3. Cross-format comparison (ELF vs PE) flags format & architecture change cleanly
    let (elf_l, _) = build_demo_elf_pair();
    let (pe_l, _) = build_demo_pe_pair();
    let cross =
        compare_binary_bytes("linux.so", &elf_l, "windows.exe", &pe_l).expect("cross-format diff");
    assert!(cross.metadata_diff.format_changed);
    assert!(cross.metadata_diff.architecture_changed);
    assert!(
        cross
            .verdict
            .risk_flags
            .iter()
            .any(|f| f.contains("Binary format changed"))
    );
    let cross_json = export_binary_json(&cross).expect("cross-format JSON");
    assert!(cross_json.contains("format_changed"));
}

#[test]
fn shared_strings_prioritize_iocs_under_cap_and_jar_tracks_unchanged_classes() {
    use lc_binary::{MAX_SHARED_STRINGS, diff_strings};

    // Build payload with > MAX_SHARED_STRINGS identical non-IOC strings plus 2 shared IOCs
    let mut payload = Vec::new();
    for idx in 0..(MAX_SHARED_STRINGS + 120) {
        let s = format!("common_string_entry_{idx:05}");
        payload.extend_from_slice(s.as_bytes());
        payload.push(0);
    }
    payload.extend_from_slice(b"https://shared-ioc.example/v1\x00198.51.100.22\x00");

    let summary = extract_strings(&payload, &StringsConfig::default());
    let diff = diff_strings(&summary, &summary);
    assert_eq!(diff.shared_count, summary.total_unique);
    assert!(diff.shared_count > MAX_SHARED_STRINGS);
    assert_eq!(diff.shared.len(), MAX_SHARED_STRINGS);
    assert_eq!(diff.shared_iocs.len(), 2);
    assert!(
        diff.shared
            .iter()
            .take(2)
            .all(|entry| entry.ioc_kind.is_some()),
        "shared IOCs must be prioritized before ordinary shared strings when capped"
    );

    // Self-comparing a JAR exposes all classes under `unchanged_classes`
    let (jar_bytes, _) = build_demo_jar_pair();
    let self_jar = compare_binary_bytes("a.war", &jar_bytes, "b.war", &jar_bytes)
        .expect("self JAR compare");
    let jar_diff = self_jar.metadata_diff.jar_diff.as_ref().expect("jar_diff");
    assert_eq!(jar_diff.unchanged_classes.len(), jar_diff.unchanged_class_count);
    assert!(jar_diff.unchanged_class_count >= 3);
    assert!(
        jar_diff
            .unchanged_classes
            .iter()
            .all(|c| c.status == DiffKind::Unchanged)
    );
}

#[test]
fn real_world_spring_boot_fat_jar_smoke() {
    use std::path::Path;
    use std::time::Instant;

    let sample_jar = Path::new(r"E:\相似性\样本\app.jar");
    let evidence_jar = Path::new(r"E:\相似性\检材\app.jar");
    if !sample_jar.exists() || !evidence_jar.exists() {
        return;
    }

    let t0 = Instant::now();
    let report = compare_binary_files(sample_jar, evidence_jar)
        .expect("real Spring Boot fat JAR comparison must succeed");
    let elapsed = t0.elapsed();

    let lj = report.left.jar.as_ref().expect("left JAR metadata");
    let rj = report.right.jar.as_ref().expect("right JAR metadata");
    let jd = report.metadata_diff.jar_diff.as_ref().expect("jar_diff");

    let l_boot_classes = lj
        .classes
        .keys()
        .filter(|k| k.starts_with("BOOT-INF/classes/"))
        .count();
    let r_boot_classes = rj
        .classes
        .keys()
        .filter(|k| k.starts_with("BOOT-INF/classes/"))
        .count();

    eprintln!(
        "[REAL FAT JAR] {:?} | format={:?} | L: entries={} classes={} (boot={}) libs={} jvm={:?} warns={:?} | R: entries={} classes={} (boot={}) libs={} jvm={:?} warns={:?} | class_diff: +{} -{} ~{} ={} | lib_diff: +{} -{} ~{} | manifest_diffs={} | sim={:.3}",
        elapsed,
        report.left.format,
        lj.total_entry_count,
        lj.total_class_count,
        l_boot_classes,
        lj.embedded_libs.len(),
        lj.jvm_versions,
        report.left.warnings,
        rj.total_entry_count,
        rj.total_class_count,
        r_boot_classes,
        rj.embedded_libs.len(),
        rj.jvm_versions,
        report.right.warnings,
        jd.added_classes.len(),
        jd.removed_classes.len(),
        jd.modified_classes.len(),
        jd.unchanged_class_count,
        jd.added_libs.len(),
        jd.removed_libs.len(),
        jd.modified_libs.len(),
        jd.manifest_diffs.len(),
        report.verdict.overall_similarity,
    );

    assert_eq!(report.left.format, BinaryFormat::Jar);
    assert_eq!(report.right.format, BinaryFormat::Jar);
    assert!(lj.manifest_present && rj.manifest_present);
    assert!(l_boot_classes > 0 && r_boot_classes > 0);
    assert!(lj.embedded_libs.len() >= 100);
    assert!(rj.embedded_libs.len() >= 100);
    assert!(report.left.warnings.is_empty(), "left warnings: {:?}", report.left.warnings);
    assert!(report.right.warnings.is_empty(), "right warnings: {:?}", report.right.warnings);
    assert!(
        jd.manifest_diffs.iter().any(|m| m.key == "Start-Class"),
        "Start-Class manifest change must be detected"
    );
}

#[test]
fn jar_gbk_entry_filename_decodes_cleanly() {
    use std::io::{Cursor, Write};

    // Build a minimal valid JAR with a GBK-encoded `说明.txt` entry name (0xCB 0xB5 0xC3 0xF7)
    let mut cursor = Cursor::new(Vec::new());
    {
        let mut zw = zip::ZipWriter::new(&mut cursor);
        let opts = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Stored);
        zw.start_file("META-INF/MANIFEST.MF", opts).unwrap();
        zw.write_all(b"Manifest-Version: 1.0\r\nMain-Class: com.demo.App\r\n")
            .unwrap();
        zw.start_file("BOOT-INF/classes/com/demo/App.class", opts)
            .unwrap();
        zw.write_all(&[0xCA, 0xFE, 0xBA, 0xBE, 0, 0, 0, 61]).unwrap();
        zw.start_file("GBK_NAME", opts).unwrap();
        zw.write_all("中文说明".as_bytes()).unwrap();
        zw.finish().unwrap();
    }
    let mut jar_bytes = cursor.into_inner();
    let gbk_name: [u8; 8] = [0xCB, 0xB5, 0xC3, 0xF7, b'.', b't', b'x', b't'];
    let needle = b"GBK_NAME";
    let mut patched = 0usize;
    for i in 0..=jar_bytes.len().saturating_sub(needle.len()) {
        if &jar_bytes[i..i + needle.len()] == needle {
            jar_bytes[i..i + needle.len()].copy_from_slice(&gbk_name);
            patched += 1;
        }
    }
    assert_eq!(patched, 2);

    let analysis = analyze_binary_bytes("gbk-app.jar", &jar_bytes).expect("GBK JAR must parse");
    assert_eq!(analysis.format, BinaryFormat::Jar);
    assert!(
        analysis.archive_entries.contains_key("说明.txt"),
        "expected GBK entry decoded as 说明.txt, got {:?}",
        analysis.archive_entries.keys().collect::<Vec<_>>()
    );
}

#[test]
fn strings_accumulator_zero_alloc_iocs_and_unrolled_entropy_parity() {
    use lc_binary::{IocKind, StringsAccumulator, StringsConfig, classify_ioc, shannon_entropy};

    // 1. Zero-alloc classify_ioc handles mixed-case URLs, Registry keys, IPv4, Win & Unix paths
    assert_eq!(classify_ioc("HTTPS://Example.COM/v1/api"), Some(IocKind::Url));
    assert_eq!(
        classify_ioc("HKEY_LOCAL_MACHINE\\Software\\Demo\\Run"),
        Some(IocKind::RegistryKey)
    );
    assert_eq!(classify_ioc("beacon 192.168.10.42:8443"), Some(IocKind::IpAddress));
    assert_eq!(
        classify_ioc("C:\\Windows\\System32\\cmd.exe"),
        Some(IocKind::FilePath)
    );
    assert_eq!(classify_ioc("/etc/shadow"), Some(IocKind::FilePath));
    assert_eq!(classify_ioc("ordinary_identifier_12345"), None);

    // 2. StringsAccumulator accumulates incrementally & halts cleanly at max_strings
    let cfg = StringsConfig {
        min_length: 6,
        max_string_length: 128,
        max_strings: 25,
        extract_utf16le: true,
    };
    let mut acc = StringsAccumulator::new(&cfg);
    for chunk_idx in 0..10 {
        let mut buf = Vec::new();
        for item in 0..10 {
            buf.extend_from_slice(format!("token_{chunk_idx:02}_{item:02}\0").as_bytes());
        }
        buf.extend_from_slice(format!("https://c2-{chunk_idx}.invalid/p\0").as_bytes());
        acc.push_bytes(&buf);
    }
    let summary = acc.finalize();
    assert_eq!(summary.total_unique, 25);
    assert!(summary.truncated);
    assert!(summary.ioc_count() >= 1);

    // 3. 4-way unrolled shannon_entropy matches analytical bounds for aligned and non-aligned lengths
    assert_eq!(shannon_entropy(&[]), 0.0);
    assert_eq!(shannon_entropy(&[0xAA; 1027]), 0.0);
    let uniform: Vec<u8> = (0..=255u8).cycle().take(4096).collect();
    assert!((shannon_entropy(&uniform) - 8.0).abs() < 1e-9);
}
