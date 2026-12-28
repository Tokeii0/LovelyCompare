use std::io::{Cursor, Write};

use lc_apk::{
    APK_SIG_SCHEME_V2_ID, APK_SIG_SCHEME_V3_1_ID, APK_SIG_SCHEME_V3_ID, ApkEntryCategory,
    ApkCompareReport, AxmlBuildAttr, AxmlBuildElement, AxmlBuildValue, ComponentKind,
    DexBuildClass, DexBuildField, DexBuildMethod, SignatureDiffStatus, aggregate_dex_files,
    analyze_apk_bytes, build_demo_apk_pair, build_der_x509_cert, build_dex_bytes,
    build_resources_arsc, compare_apk_bytes, compare_apk_files, detect_elf_arch, diff_dex_summaries,
    diff_signatures, encode_axml, export_apk_html, export_apk_json, export_apk_markdown,
    extract_pkcs7_certificates, format_dex_descriptor, inject_apk_signing_block,
    inspect_apk_signatures, is_dangerous_permission, parse_android_manifest, parse_dex_file,
    parse_resources_arsc, parse_x509_certificate, wrap_pkcs7_signed_data,
};
use lc_core::{DiffKind, Locale, ThemeId};
use sha1::Digest as _;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

fn sample_manifest_tree() -> AxmlBuildElement {
    AxmlBuildElement::new("manifest")
        .attr(AxmlBuildAttr::plain_str("package", "com.forensic.sample"))
        .attr(AxmlBuildAttr::android_int("versionCode", 0x0101_021b, 42))
        .attr(AxmlBuildAttr::android_str("versionName", 0x0101_021c, "2.4.1"))
        .attr(AxmlBuildAttr::android_int(
            "compileSdkVersion",
            0x0101_0572,
            35,
        ))
        .child(
            AxmlBuildElement::new("uses-sdk")
                .attr(AxmlBuildAttr::android_int("minSdkVersion", 0x0101_020c, 23))
                .attr(AxmlBuildAttr::android_int("targetSdkVersion", 0x0101_0270, 34)),
        )
        .child(
            AxmlBuildElement::new("uses-permission").attr(AxmlBuildAttr::android_str(
                "name",
                0x0101_0003,
                "android.permission.INTERNET",
            )),
        )
        .child(
            AxmlBuildElement::new("uses-permission").attr(AxmlBuildAttr::android_str(
                "name",
                0x0101_0003,
                "android.permission.READ_CONTACTS",
            )),
        )
        .child(
            AxmlBuildElement::new("uses-permission").attr(AxmlBuildAttr::android_str(
                "name",
                0x0101_0003,
                "android.permission.CAMERA",
            )),
        )
        .child(
            AxmlBuildElement::new("uses-permission").attr(AxmlBuildAttr::android_str(
                "name",
                0x0101_0003,
                "android.permission.BIND_ACCESSIBILITY_SERVICE",
            )),
        )
        .child(
            AxmlBuildElement::new("application")
                .attr(AxmlBuildAttr::android_str("label", 0x0101_0001, "ForensicApp 测试"))
                .attr(AxmlBuildAttr::android_bool("debuggable", 0x0101_000f, true))
                .attr(AxmlBuildAttr::android_bool("allowBackup", 0x0101_0280, false))
                .child(
                    AxmlBuildElement::new("activity")
                        .attr(AxmlBuildAttr::android_str("name", 0x0101_0003, ".MainActivity"))
                        .attr(AxmlBuildAttr::android_bool("exported", 0x0101_0010, true))
                        .child(
                            AxmlBuildElement::new("intent-filter").child(
                                AxmlBuildElement::new("action").attr(AxmlBuildAttr::android_str(
                                    "name",
                                    0x0101_0003,
                                    "android.intent.action.MAIN",
                                )),
                            ),
                        ),
                )
                .child(
                    AxmlBuildElement::new("service")
                        .attr(AxmlBuildAttr::android_str(
                            "name",
                            0x0101_0003,
                            "com.forensic.sample.BgService",
                        ))
                        .attr(AxmlBuildAttr::android_bool("exported", 0x0101_0010, false))
                        .attr(AxmlBuildAttr::android_str(
                            "permission",
                            0x0101_0006,
                            "com.forensic.PERM_INTERNAL",
                        )),
                )
                .child(
                    AxmlBuildElement::new("receiver")
                        .attr(AxmlBuildAttr::android_str("name", 0x0101_0003, ".BootRx"))
                        .attr(AxmlBuildAttr::android_bool("exported", 0x0101_0010, true)),
                )
                .child(
                    AxmlBuildElement::new("provider")
                        .attr(AxmlBuildAttr::android_str("name", 0x0101_0003, ".DataProvider"))
                        .attr(AxmlBuildAttr::android_bool("exported", 0x0101_0010, false)),
                )
                .child(
                    AxmlBuildElement::new("meta-data")
                        .attr(AxmlBuildAttr::android_str("name", 0x0101_0003, "typed_showcase"))
                        .attr(AxmlBuildAttr {
                            android_ns: true,
                            name: "refAttr".into(),
                            res_id: None,
                            value: AxmlBuildValue::Reference(0x7F01_0002),
                        })
                        .attr(AxmlBuildAttr {
                            android_ns: true,
                            name: "hexAttr".into(),
                            res_id: None,
                            value: AxmlBuildValue::IntHex(0xDEAD_BEEF),
                        })
                        .attr(AxmlBuildAttr {
                            android_ns: true,
                            name: "floatAttr".into(),
                            res_id: None,
                            value: AxmlBuildValue::Float(1.5),
                        })
                        .attr(AxmlBuildAttr {
                            android_ns: true,
                            name: "dimAttr".into(),
                            res_id: None,
                            // 16dp: mantissa=16, radix=0 (23p0), unit=1 (dp)
                            value: AxmlBuildValue::Dimension((16 << 8) | 1),
                        })
                        .attr(AxmlBuildAttr {
                            android_ns: true,
                            name: "fracAttr".into(),
                            res_id: None,
                            // 50%: mantissa=0x400000 (0.5 * 2^23), radix=3 (0p23), unit=0 (%)
                            value: AxmlBuildValue::Fraction((0x0040_0000 << 8) | (3 << 4)),
                        })
                        .attr(AxmlBuildAttr {
                            android_ns: true,
                            name: "colorAttr".into(),
                            res_id: None,
                            value: AxmlBuildValue::ColorArgb8(0xFF3B_82F6),
                        })
                        .with_cdata("inline_cdata_payload"),
                ),
        )
}

#[test]
fn axml_decodes_both_utf16le_and_utf8_string_pools_and_all_res_values() {
    let tree = sample_manifest_tree();

    for utf8_mode in [false, true] {
        let encoded = encode_axml(&tree, utf8_mode);
        let parsed = parse_android_manifest(&encoded).expect("binary AXML must parse cleanly");

        assert!(parsed.is_binary_axml);
        assert_eq!(parsed.package, "com.forensic.sample");
        assert_eq!(parsed.version_code, Some(42));
        assert_eq!(parsed.version_name.as_deref(), Some("2.4.1"));
        assert_eq!(parsed.min_sdk, Some(23));
        assert_eq!(parsed.target_sdk, Some(34));
        assert_eq!(parsed.compile_sdk, Some(35));
        assert_eq!(parsed.debuggable, Some(true));
        assert_eq!(parsed.allow_backup, Some(false));
        assert_eq!(parsed.application_label.as_deref(), Some("ForensicApp 测试"));

        assert_eq!(parsed.permissions.len(), 4);
        let internet = parsed
            .permissions
            .iter()
            .find(|p| p.name.ends_with("INTERNET"))
            .unwrap();
        assert!(!internet.dangerous);
        let dangerous_count = parsed.permissions.iter().filter(|p| p.dangerous).count();
        assert_eq!(dangerous_count, 3);

        assert_eq!(parsed.components.len(), 4);
        assert_eq!(parsed.components[0].kind, ComponentKind::Activity);
        assert_eq!(
            parsed.components[0].name,
            "com.forensic.sample.MainActivity"
        );
        assert_eq!(parsed.components[0].exported, Some(true));
        assert_eq!(
            parsed.components[0].intent_actions,
            vec!["android.intent.action.MAIN".to_string()]
        );
        assert_eq!(parsed.components[1].kind, ComponentKind::Service);
        assert_eq!(
            parsed.components[1].permission.as_deref(),
            Some("com.forensic.PERM_INTERNAL")
        );
        assert_eq!(parsed.components[2].kind, ComponentKind::Receiver);
        assert_eq!(parsed.components[3].kind, ComponentKind::Provider);

        // Verify typed Res_value formatting & CDATA in pretty_xml
        assert!(parsed.pretty_xml.contains("xmlns:android=\"http://schemas.android.com/apk/res/android\""));
        assert!(parsed.pretty_xml.contains("android:refAttr=\"@0x7f010002\""));
        assert!(parsed.pretty_xml.contains("android:hexAttr=\"0xdeadbeef\""));
        assert!(parsed.pretty_xml.contains("android:floatAttr=\"1.5\""));
        assert!(parsed.pretty_xml.contains("android:dimAttr=\"16dp\""));
        assert!(parsed.pretty_xml.contains("android:fracAttr=\"50%\""));
        assert!(parsed.pretty_xml.contains("android:colorAttr=\"#ff3b82f6\""));
        assert!(parsed.pretty_xml.contains("inline_cdata_payload"));
    }
}

#[test]
fn axml_plain_utf8_xml_fallback_and_dangerous_permission_catalog() {
    let xml = "\u{FEFF}<?xml version=\"1.0\" encoding=\"utf-8\"?>
<manifest xmlns:android=\"http://schemas.android.com/apk/res/android\"
    package=\"org.plain.app\"
    android:versionCode=\"7\"
    android:versionName=\"0.7.0\">
    <uses-sdk android:minSdkVersion=\"21\" android:targetSdkVersion=\"33\" />
    <uses-permission android:name=\"android.permission.SEND_SMS\" />
    <uses-permission android:name=\"android.permission.REQUEST_INSTALL_PACKAGES\" />
    <uses-permission android:name=\"android.permission.WAKE_LOCK\" />
    <application android:debuggable=\"false\" android:allowBackup=\"true\">
        <activity android:name=\".Launcher\" android:exported=\"true\">
            <intent-filter>
                <action android:name=\"android.intent.action.MAIN\" />
            </intent-filter>
        </activity>
    </application>
</manifest>";

    let parsed = parse_android_manifest(xml.as_bytes()).expect("plain XML fallback must succeed");
    assert!(!parsed.is_binary_axml);
    assert_eq!(parsed.package, "org.plain.app");
    assert_eq!(parsed.version_code, Some(7));
    assert_eq!(parsed.min_sdk, Some(21));
    assert_eq!(parsed.target_sdk, Some(33));
    assert_eq!(parsed.debuggable, Some(false));
    assert_eq!(parsed.allow_backup, Some(true));
    assert_eq!(parsed.permissions.len(), 3);
    assert_eq!(parsed.permissions.iter().filter(|p| p.dangerous).count(), 2);
    assert_eq!(parsed.components.len(), 1);
    assert_eq!(parsed.components[0].name, "org.plain.app.Launcher");

    for perm in [
        "android.permission.READ_CONTACTS",
        "android.permission.CAMERA",
        "android.permission.RECORD_AUDIO",
        "android.permission.ACCESS_FINE_LOCATION",
        "android.permission.READ_SMS",
        "android.permission.SEND_SMS",
        "android.permission.READ_CALL_LOG",
        "android.permission.READ_EXTERNAL_STORAGE",
        "android.permission.WRITE_EXTERNAL_STORAGE",
        "android.permission.READ_PHONE_STATE",
        "android.permission.SYSTEM_ALERT_WINDOW",
        "android.permission.REQUEST_INSTALL_PACKAGES",
        "android.permission.BIND_ACCESSIBILITY_SERVICE",
    ] {
        assert!(is_dangerous_permission(perm), "{perm} must be flagged dangerous");
    }
    for safe in [
        "android.permission.INTERNET",
        "android.permission.ACCESS_NETWORK_STATE",
        "android.permission.VIBRATE",
    ] {
        assert!(!is_dangerous_permission(safe), "{safe} must not be dangerous");
    }
}

#[test]
fn dex_descriptor_formatting_and_mutf8_parsing() {
    assert_eq!(format_dex_descriptor("Lcom/foo/Bar;"), "com.foo.Bar");
    assert_eq!(format_dex_descriptor("[I"), "int[]");
    assert_eq!(
        format_dex_descriptor("[[Ljava/lang/String;"),
        "java.lang.String[][]"
    );
    assert_eq!(format_dex_descriptor("V"), "void");
    assert_eq!(format_dex_descriptor("Z"), "boolean");

    let dex_bytes = build_dex_bytes(
        &[DexBuildClass {
            descriptor: "Lcom/example/Alpha;".into(),
            superclass_descriptor: Some("Ljava/lang/Object;".into()),
            source_file: Some("Alpha.kt".into()),
            access_flags: 0x0001,
            fields: vec![DexBuildField {
                name: "count".into(),
                type_descriptor: "I".into(),
                access_flags: 0x0002,
                is_static: false,
            }],
            methods: vec![DexBuildMethod {
                name: "compute".into(),
                return_descriptor: "J".into(),
                param_descriptors: vec!["[I".into(), "Ljava/lang/String;".into()],
                access_flags: 0x0001,
                is_direct: false,
                registers_size: 4,
                insns: vec![0x0013, 0x0007, 0x00b0, 0x0010],
            }],
        }],
        &["Hello 世界 🚀", "https://example.org/api"],
    );

    let parsed = parse_dex_file("classes.dex", &dex_bytes).expect("DEX 035 must parse");
    assert_eq!(parsed.summary.version, "035");
    assert!(parsed.summary.checksum_valid);
    assert!(parsed.summary.signature_valid);
    assert_eq!(parsed.classes.len(), 1);
    assert_eq!(parsed.classes[0].name, "com.example.Alpha");
    assert_eq!(parsed.classes[0].methods.len(), 1);
    assert_eq!(
        parsed.classes[0].methods[0].signature,
        "(int[], java.lang.String) -> long"
    );
    assert_eq!(parsed.classes[0].methods[0].insns_size, 4);
    assert!(parsed.classes[0].methods[0].bytecode_hash.is_some());
    assert!(parsed.classes[0].methods[0].opcode_hash.is_some());
    assert!(parsed.strings.iter().any(|s| s == "Hello 世界 🚀"));
}

#[test]
fn dex_diff_detects_class_method_deltas_and_obfuscation_resistant_opcode_similarity() {
    // Original APK DEX
    let dex_left = build_dex_bytes(
        &[
            DexBuildClass {
                descriptor: "Lcom/app/AuthManager;".into(),
                superclass_descriptor: Some("Ljava/lang/Object;".into()),
                source_file: Some("AuthManager.java".into()),
                access_flags: 1,
                fields: vec![],
                methods: vec![
                    DexBuildMethod {
                        name: "checkLicense".into(),
                        return_descriptor: "Z".into(),
                        param_descriptors: vec!["Ljava/lang/String;".into()],
                        access_flags: 1,
                        is_direct: false,
                        registers_size: 3,
                        // const-string (0x1a, 2 units) + const/4 (0x12, 1 unit) + return (0x0f, 1 unit)
                        insns: vec![0x001a, 0x0001, 0x1012, 0x000f],
                    },
                    DexBuildMethod {
                        name: "legacyCleanup".into(),
                        return_descriptor: "V".into(),
                        param_descriptors: vec![],
                        access_flags: 1,
                        is_direct: false,
                        registers_size: 1,
                        insns: vec![0x000e],
                    },
                ],
            },
            DexBuildClass {
                descriptor: "Lcom/app/RemovedUtil;".into(),
                superclass_descriptor: Some("Ljava/lang/Object;".into()),
                source_file: None,
                access_flags: 1,
                fields: vec![],
                methods: vec![DexBuildMethod {
                    name: "noop".into(),
                    return_descriptor: "V".into(),
                    param_descriptors: vec![],
                    access_flags: 1,
                    is_direct: true,
                    registers_size: 1,
                    insns: vec![0x0000, 0x000e],
                }],
            },
        ],
        &["shared_key_a", "shared_key_b", "left_only_str"],
    );

    // Modified APK DEX: AuthManager.checkLicense modified, legacyCleanup removed, AddedHook added, RemovedUtil removed
    let dex_right = build_dex_bytes(
        &[
            DexBuildClass {
                descriptor: "Lcom/app/AuthManager;".into(),
                superclass_descriptor: Some("Ljava/lang/Object;".into()),
                source_file: Some("AuthManager.java".into()),
                access_flags: 1,
                fields: vec![],
                methods: vec![
                    DexBuildMethod {
                        name: "checkLicense".into(),
                        return_descriptor: "Z".into(),
                        param_descriptors: vec!["Ljava/lang/String;".into()],
                        access_flags: 1,
                        is_direct: false,
                        registers_size: 3,
                        // Different string index operand (#2 vs #1) AND added nop
                        insns: vec![0x001a, 0x0002, 0x0000, 0x1012, 0x000f],
                    },
                    DexBuildMethod {
                        name: "bypassCheck".into(),
                        return_descriptor: "Z".into(),
                        param_descriptors: vec![],
                        access_flags: 1,
                        is_direct: false,
                        registers_size: 2,
                        insns: vec![0x1012, 0x000f],
                    },
                ],
            },
            DexBuildClass {
                descriptor: "Lcom/app/AddedHook;".into(),
                superclass_descriptor: Some("Ljava/lang/Object;".into()),
                source_file: None,
                access_flags: 1,
                fields: vec![],
                methods: vec![DexBuildMethod {
                    name: "inject".into(),
                    return_descriptor: "V".into(),
                    param_descriptors: vec![],
                    access_flags: 1,
                    is_direct: true,
                    registers_size: 2,
                    insns: vec![0x0013, 0x0005, 0x000e],
                }],
            },
        ],
        &["shared_key_a", "shared_key_b", "right_only_str"],
    );

    let left_sum = aggregate_dex_files(vec![parse_dex_file("classes.dex", &dex_left).unwrap()]);
    let right_sum = aggregate_dex_files(vec![parse_dex_file("classes.dex", &dex_right).unwrap()]);
    let diff = diff_dex_summaries(&left_sum, &right_sum);

    assert_eq!(diff.added_classes, vec!["com.app.AddedHook"]);
    assert_eq!(diff.removed_classes, vec!["com.app.RemovedUtil"]);
    assert_eq!(diff.modified_classes.len(), 1);
    let auth_diff = &diff.modified_classes[0];
    assert_eq!(auth_diff.class_name, "com.app.AuthManager");
    assert_eq!(auth_diff.added_methods.len(), 1);
    assert_eq!(auth_diff.removed_methods.len(), 1);
    assert_eq!(auth_diff.modified_methods.len(), 1);
    assert!(auth_diff.modified_methods[0].bytecode_changed);
    assert!(diff.string_similarity > 0.0 && diff.string_similarity < 1.0);
    assert!(diff.dex_similarity > 0.0 && diff.dex_similarity < 1.0);

    // Obfuscation resistance test: rename class & method AND change const-string operand index,
    // keeping identical Dalvik opcode sequence -> opcode_similarity MUST be 1.0!
    let obf_a = build_dex_bytes(
        &[DexBuildClass {
            descriptor: "Lcom/orig/Engine;".into(),
            superclass_descriptor: Some("Ljava/lang/Object;".into()),
            source_file: None,
            access_flags: 1,
            fields: vec![],
            methods: vec![DexBuildMethod {
                name: "runTask".into(),
                return_descriptor: "I".into(),
                param_descriptors: vec![],
                access_flags: 1,
                is_direct: false,
                registers_size: 2,
                // const-string (0x1a, operand 0x0001) + const/16 (0x13, operand 0x000a) + return (0x0f)
                insns: vec![0x001a, 0x0001, 0x0013, 0x000a, 0x000f],
            }],
        }],
        &["orig_str"],
    );
    let obf_b = build_dex_bytes(
        &[DexBuildClass {
            descriptor: "La/b/c;".into(),
            superclass_descriptor: Some("Ljava/lang/Object;".into()),
            source_file: None,
            access_flags: 1,
            fields: vec![],
            methods: vec![DexBuildMethod {
                name: "a".into(),
                return_descriptor: "I".into(),
                param_descriptors: vec![],
                access_flags: 1,
                is_direct: false,
                registers_size: 2,
                // Exact same Dalvik opcodes (0x1a, 0x13, 0x0f), different operands!
                insns: vec![0x001a, 0x0003, 0x0013, 0x00ff, 0x000f],
            }],
        }],
        &["renamed_str"],
    );
    let sum_a = aggregate_dex_files(vec![parse_dex_file("classes.dex", &obf_a).unwrap()]);
    let sum_b = aggregate_dex_files(vec![parse_dex_file("classes.dex", &obf_b).unwrap()]);
    let obf_diff = diff_dex_summaries(&sum_a, &sum_b);
    assert_eq!(obf_diff.class_similarity, 0.0);
    assert!(
        (obf_diff.opcode_similarity - 1.0).abs() < 1e-9,
        "renamed class with same Dalvik opcodes must achieve 1.0 opcode similarity"
    );
}

#[test]
fn signature_v1_v2_v3_v31_detection_x509_fingerprints_and_repackaging_verdicts() {
    let cert_a = build_der_x509_cert(
        "Acme Signer",
        "Acme Corp",
        "US",
        &[0x0A, 0x1B, 0x2C, 0x3D],
        "240101000000Z",
        "340101000000Z",
        0x22,
    );
    let cert_b = build_der_x509_cert(
        "Rogue Repacker",
        "Rogue Ltd",
        "XX",
        &[0x99, 0x88, 0x77],
        "260601120000Z",
        "360601120000Z",
        0x77,
    );

    // Independently compute expected SHA-256 fingerprint of cert_a DER bytes
    let expected_sha256: String = sha2::Sha256::digest(&cert_a)
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":");
    let expected_sha1: String = sha1::Sha1::digest(&cert_a)
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":");

    let parsed_cert = parse_x509_certificate(&cert_a).expect("X.509 DER cert must parse");
    assert_eq!(parsed_cert.subject, "CN=Acme Signer, O=Acme Corp, C=US");
    assert_eq!(parsed_cert.issuer, "CN=Acme Signer, O=Acme Corp, C=US");
    assert_eq!(parsed_cert.serial_hex, "0A1B2C3D");
    assert_eq!(parsed_cert.not_before, "2024-01-01T00:00:00Z");
    assert_eq!(parsed_cert.not_after, "2034-01-01T00:00:00Z");
    assert_eq!(parsed_cert.key_algorithm, "RSA (2048-bit)");
    assert_eq!(parsed_cert.sha256_fingerprint, expected_sha256);
    assert_eq!(parsed_cert.sha1_fingerprint, expected_sha1);

    // Verify PKCS#7 extraction
    let pkcs7 = wrap_pkcs7_signed_data(&[&cert_a]);
    let p7_certs = extract_pkcs7_certificates(&pkcs7).expect("PKCS#7 must extract cert");
    assert_eq!(p7_certs.len(), 1);
    assert_eq!(p7_certs[0].sha256_fingerprint, expected_sha256);

    // Build minimal unsigned ZIP
    let cursor = Cursor::new(Vec::new());
    let mut zw = ZipWriter::new(cursor);
    zw.start_file(
        "assets/hello.txt",
        SimpleFileOptions::default().compression_method(CompressionMethod::Stored),
    )
    .unwrap();
    zw.write_all(b"hello").unwrap();
    let unsigned_zip = zw.finish().unwrap().into_inner();

    // Inject v2 + v3 + v3.1 signing block with cert_a
    let signed_v23_31 =
        inject_apk_signing_block(&unsigned_zip, &[&cert_a], &[&cert_a], &[&cert_a]).unwrap();
    let sig_all = inspect_apk_signatures(&signed_v23_31, &[], false);
    assert!(!sig_all.v1_jar);
    assert!(sig_all.v2_apk_sig);
    assert!(sig_all.v3_apk_sig);
    assert!(sig_all.v3_1_apk_sig);
    assert!(sig_all.signing_block_present);
    assert!(sig_all.signing_block_ids.contains(&APK_SIG_SCHEME_V2_ID));
    assert!(sig_all.signing_block_ids.contains(&APK_SIG_SCHEME_V3_ID));
    assert!(sig_all.signing_block_ids.contains(&APK_SIG_SCHEME_V3_1_ID));
    assert_eq!(sig_all.certificates.len(), 1);
    assert_eq!(sig_all.certificates[0].sha256_fingerprint, expected_sha256);

    // Same cert, v2 only -> SchemeChanged (NO repackaging alert)
    let signed_v2_only = inject_apk_signing_block(&unsigned_zip, &[&cert_a], &[], &[]).unwrap();
    let sig_v2 = inspect_apk_signatures(&signed_v2_only, &[], false);
    let scheme_diff = diff_signatures(&sig_all, &sig_v2);
    assert_eq!(scheme_diff.status, SignatureDiffStatus::SchemeChanged);
    assert!(!scheme_diff.repackaging_alert);

    // Identical
    let identical_diff = diff_signatures(&sig_v2, &sig_v2);
    assert_eq!(identical_diff.status, SignatureDiffStatus::Identical);
    assert!(!identical_diff.repackaging_alert);

    // Different cert -> CertificateChanged (repackaging_alert = true!)
    let signed_rogue = inject_apk_signing_block(&unsigned_zip, &[&cert_b], &[], &[]).unwrap();
    let sig_rogue = inspect_apk_signatures(&signed_rogue, &[], false);
    let cert_diff = diff_signatures(&sig_v2, &sig_rogue);
    assert_eq!(cert_diff.status, SignatureDiffStatus::CertificateChanged);
    assert!(cert_diff.repackaging_alert);

    // Unsigned vs Unsigned & Signed vs Unsigned
    let sig_unsigned = inspect_apk_signatures(&unsigned_zip, &[], false);
    assert_eq!(
        diff_signatures(&sig_unsigned, &sig_unsigned).status,
        SignatureDiffStatus::Unsigned
    );
    let one_side = diff_signatures(&sig_v2, &sig_unsigned);
    assert_eq!(one_side.status, SignatureDiffStatus::OneSideUnsigned);
    assert!(one_side.repackaging_alert);
}

#[test]
fn resources_arsc_roundtrip_and_elf_detection() {
    let arsc = build_resources_arsc("com.example.res", &["App Title", "res/layout/main.xml"], true);
    let summary = parse_resources_arsc(&arsc).expect("resources.arsc must parse");
    assert_eq!(summary.package_count, 1);
    assert_eq!(summary.string_pool_count, 2);
    assert!(summary.string_pool_utf8);
    assert_eq!(summary.packages.len(), 1);
    assert_eq!(summary.packages[0].name, "com.example.res");
    assert_eq!(summary.packages[0].id, 0x7F);
    assert_eq!(summary.total_type_specs, 1);

    let mut elf = vec![0u8; 32];
    elf[0..4].copy_from_slice(b"\x7FELF");
    elf[4] = 2; // 64-bit
    elf[5] = 1; // LE
    elf[18..20].copy_from_slice(&183u16.to_le_bytes()); // AArch64
    assert_eq!(detect_elf_arch(&elf).as_deref(), Some("AArch64 (64-bit LE)"));
    assert_eq!(detect_elf_arch(b"not-elf"), None);
}

#[test]
fn demo_apk_pair_full_compare_files_and_report_exports() {
    let (left_bytes, right_bytes) = build_demo_apk_pair();
    assert!(!left_bytes.is_empty());
    assert!(!right_bytes.is_empty());

    // 1. In-memory compare
    let report = compare_apk_bytes(
        "official-v1.0.0.apk",
        &left_bytes,
        "repacked-v1.1.0.apk",
        &right_bytes,
    )
    .expect("demo APK pair must compare cleanly");

    // Chain-of-custody hashes
    assert_eq!(report.left.sha256.len(), 64);
    assert_eq!(report.right.sha256.len(), 64);
    assert_eq!(report.left.blake3.len(), 64);
    assert_ne!(report.left.sha256, report.right.sha256);

    // Manifest diff assertions
    assert!(!report.manifest_diff.package_changed);
    assert!(report.manifest_diff.version_code_changed);
    assert!(report.manifest_diff.version_name_changed);
    assert!(report.manifest_diff.target_sdk_changed);
    assert!(report.manifest_diff.debuggable_changed);
    assert_eq!(report.manifest_diff.new_dangerous_permissions.len(), 3);
    assert_eq!(report.manifest_diff.modified_components.len(), 1);
    assert_eq!(
        report.manifest_diff.modified_components[0].name,
        "com.lovelycompare.demo.SyncService"
    );
    assert_eq!(report.manifest_diff.modified_components[0].left_exported, Some(false));
    assert_eq!(report.manifest_diff.modified_components[0].right_exported, Some(true));
    assert_eq!(report.manifest_diff.new_exported_components.len(), 2);

    // Multi-DEX diff assertions (1 DEX -> 2 DEX)
    assert_eq!(report.dex_diff.left_dex_count, 1);
    assert_eq!(report.dex_diff.right_dex_count, 2);
    assert!(
        report
            .dex_diff
            .added_classes
            .contains(&"com.lovelycompare.demo.AdInjector".to_string())
    );
    assert_eq!(report.dex_diff.modified_classes.len(), 1);
    assert_eq!(
        report.dex_diff.modified_classes[0].class_name,
        "com.lovelycompare.demo.ApiClient"
    );
    assert!(report.dex_diff.opcode_similarity > 0.4);
    assert!(report.dex_diff.string_similarity > 0.3);

    // Signature & repackaging alert assertions
    assert!(report.left.signature.v1_jar);
    assert!(report.left.signature.v2_apk_sig);
    assert!(report.left.signature.v3_apk_sig);
    assert!(report.right.signature.v1_jar);
    assert!(report.right.signature.v2_apk_sig);
    assert!(!report.right.signature.v3_apk_sig);
    assert_eq!(
        report.signature_diff.status,
        SignatureDiffStatus::CertificateChanged
    );
    assert!(report.signature_diff.repackaging_alert);
    assert!(report.forensic_verdict.repackaging_alert);
    assert!(!report.forensic_verdict.risk_flags.is_empty());

    // Native .so ABI diff assertions
    assert_eq!(report.native_lib_diff.removed_abis, vec!["armeabi-v7a"]);
    assert!(
        report
            .native_lib_diff
            .entries
            .iter()
            .any(|e| e.name == "libtracker.so" && e.status == DiffKind::Added)
    );
    assert!(
        report
            .native_lib_diff
            .entries
            .iter()
            .any(|e| e.abi == "arm64-v8a"
                && e.name == "libcore.so"
                && e.status == DiffKind::Modified
                && e.elf_arch.as_deref() == Some("AArch64 (64-bit LE)"))
    );

    // Category breakdown & resources diff
    assert_eq!(report.category_deltas.len(), ApkEntryCategory::ALL.len());
    let res_diff = report.resources_diff.as_ref().expect("resources diff expected");
    assert_eq!(res_diff.string_count_delta, 1);

    // 2. On-disk compare_apk_files roundtrip
    let dir = tempfile::tempdir().unwrap();
    let l_path = dir.path().join("left.apk");
    let r_path = dir.path().join("right.apk");
    std::fs::write(&l_path, &left_bytes).unwrap();
    std::fs::write(&r_path, &right_bytes).unwrap();
    let file_report = compare_apk_files(&l_path, &r_path).expect("file compare must succeed");
    assert_eq!(file_report.left.sha256, report.left.sha256);
    assert!(file_report.left.file_path.is_some());
    assert!(file_report.right.file_path.is_some());

    // 3. Report exports: HTML (all 4 themes + both locales + XSS escape), Markdown, JSON roundtrip
    for theme in ThemeId::ALL {
        for locale in Locale::ALL {
            let html = export_apk_html(&report, theme, locale);
            assert!(html.starts_with("<!DOCTYPE html>"));
            assert!(html.contains("com.lovelycompare.demo"));
            assert!(html.contains(&report.left.sha256));
        }
    }

    // XSS safety check in HTML export
    let mut xss_report = report.clone();
    xss_report.left.file_name = "<script>alert(1)</script>.apk".into();
    let xss_html = export_apk_html(&xss_report, ThemeId::PrecisionDark, Locale::EnUs);
    assert!(xss_html.contains("&lt;script&gt;alert(1)&lt;/script&gt;.apk"));
    assert!(!xss_html.contains("<script>alert(1)</script>"));

    let md = export_apk_markdown(&report);
    assert!(md.contains("# Android APK Forensic Compare"));
    assert!(md.contains("com.lovelycompare.demo.AdInjector"));
    assert!(md.contains("Repackaging Alert: `true`"));

    let json = export_apk_json(&report).expect("JSON export must succeed");
    let decoded: ApkCompareReport =
        serde_json::from_str(&json).expect("JSON report must deserialize cleanly");
    assert_eq!(decoded.left.sha256, report.left.sha256);
    assert_eq!(decoded.dex_diff.added_classes, report.dex_diff.added_classes);
    assert_eq!(decoded.signature_diff.status, SignatureDiffStatus::CertificateChanged);
}

#[test]
fn axml_long_strings_and_64bit_version_code_major() {
    let long_label = "A".repeat(200);
    let tree = AxmlBuildElement::new("manifest")
        .attr(AxmlBuildAttr::plain_str("package", "com.long.test"))
        .attr(AxmlBuildAttr::android_int("versionCode", 0x0101_021b, 5))
        .attr(AxmlBuildAttr::android_int("versionCodeMajor", 0x0101_0576, 2))
        .child(
            AxmlBuildElement::new("application")
                .attr(AxmlBuildAttr::android_str("label", 0x0101_0001, &long_label)),
        );

    for utf8_mode in [false, true] {
        let encoded = encode_axml(&tree, utf8_mode);
        let parsed = parse_android_manifest(&encoded).expect("long-string AXML must parse");
        assert_eq!(parsed.version_code, Some((2i64 << 32) | 5));
        assert_eq!(parsed.application_label.as_deref(), Some(long_label.as_str()));
    }
}

#[test]
fn dex_versions_035_through_041_and_switch_payload_bytecode() {
    let mut base_dex = build_dex_bytes(
        &[DexBuildClass {
            descriptor: "Lcom/switch/Demo;".into(),
            superclass_descriptor: Some("Ljava/lang/Object;".into()),
            source_file: None,
            access_flags: 1,
            fields: vec![],
            methods: vec![DexBuildMethod {
                name: "dispatch".into(),
                return_descriptor: "V".into(),
                param_descriptors: vec!["I".into()],
                access_flags: 1,
                is_direct: false,
                registers_size: 2,
                // packed-switch (0x2b, 3 units) + return-void (0x0e, 1 unit)
                // + packed-switch-payload (0x0100, size=2 -> 4 + 2*2 = 8 units)
                insns: vec![
                    0x002b, 0x0004, 0x0000, 0x000e, 0x0100, 0x0002, 0x0000, 0x0000, 0x0001, 0x0000,
                    0x0002, 0x0000,
                ],
            }],
        }],
        &[],
    );

    for ver in ["035", "037", "038", "039", "040", "041"] {
        base_dex[4..7].copy_from_slice(ver.as_bytes());
        let parsed = parse_dex_file("classes.dex", &base_dex)
            .unwrap_or_else(|e| panic!("DEX {ver} should parse: {e}"));
        assert_eq!(parsed.summary.version, ver);
        assert_eq!(parsed.classes[0].methods[0].insns_size, 12);
        assert!(parsed.classes[0].methods[0].opcode_hash.is_some());
    }
}

#[test]
fn ber_indefinite_length_pkcs7_and_adversarial_der_resilience() {
    let cert = build_der_x509_cert(
        "BER Indefinite Signer",
        "Legacy Jarsigner Org",
        "DE",
        &[0x42],
        "250101000000Z",
        "491231235959Z",
        0x33,
    );

    // Construct a BER indefinite-length ContentInfo -> [0] -> SignedData -> [0] -> cert
    let oid_signed_data: &[u8] = &[0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02];
    let mut ber = Vec::new();
    ber.extend_from_slice(&[0x30, 0x80]); // ContentInfo SEQUENCE (indefinite)
    ber.extend_from_slice(oid_signed_data);
    ber.extend_from_slice(&[0xA0, 0x80]); // [0] EXPLICIT (indefinite)
    ber.extend_from_slice(&[0x30, 0x80]); // SignedData SEQUENCE (indefinite)
    ber.extend_from_slice(&[0x02, 0x01, 0x01]); // version = 1
    ber.extend_from_slice(&[0x31, 0x00]); // digestAlgorithms = empty SET
    ber.extend_from_slice(&[0x30, 0x00]); // encapContentInfo = empty SEQUENCE
    ber.extend_from_slice(&[0xA0, 0x80]); // certificates [0] IMPLICIT (indefinite)
    ber.extend_from_slice(&cert);
    ber.extend_from_slice(&[0x00, 0x00]); // end certificates
    ber.extend_from_slice(&[0x00, 0x00]); // end SignedData
    ber.extend_from_slice(&[0x00, 0x00]); // end [0]
    ber.extend_from_slice(&[0x00, 0x00]); // end ContentInfo

    let extracted =
        extract_pkcs7_certificates(&ber).expect("BER indefinite-length PKCS#7 must extract cert");
    assert_eq!(extracted.len(), 1);
    assert_eq!(
        extracted[0].subject,
        "CN=BER Indefinite Signer, O=Legacy Jarsigner Org, C=DE"
    );

    // Deeply nested indefinite-length DER must NEVER stack-overflow
    let mut deep = Vec::new();
    for _ in 0..500 {
        deep.extend_from_slice(&[0x30, 0x80]);
    }
    assert!(extract_pkcs7_certificates(&deep).is_err());
    assert!(parse_x509_certificate(&deep).is_err());
}

#[test]
fn defensive_error_handling_on_malformed_inputs_never_panics() {
    assert!(analyze_apk_bytes("corrupt.apk", b"not a zip archive").is_err());
    assert!(parse_android_manifest(b"").is_err());
    assert!(parse_android_manifest(&[0x03, 0x00, 0x08, 0x00, 0x08, 0x00, 0x00, 0x00]).is_err());
    assert!(parse_dex_file("bad.dex", b"dex\n099\0short").is_err());
    assert!(parse_dex_file("bad.dex", &[0u8; 112]).is_err());
    assert!(parse_resources_arsc(b"nope").is_err());
    assert!(parse_x509_certificate(b"\x30\x02\x00\x00").is_err());
    assert!(extract_pkcs7_certificates(b"\x30\x00").is_err());
}
