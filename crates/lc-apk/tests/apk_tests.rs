use std::io::{Cursor, Write};

use lc_apk::{
    APK_SIG_SCHEME_V2_ID, APK_SIG_SCHEME_V3_1_ID, APK_SIG_SCHEME_V3_ID, ApkCompareReport,
    ApkEntryCategory, AxmlBuildAttr, AxmlBuildElement, AxmlBuildValue, ComponentKind,
    DexBuildClass, DexBuildField, DexBuildMethod, DexFieldRef, DexMethodRef, DexTables,
    SignatureDiffStatus, SmaliMethodInput, aggregate_dex_files, analyze_apk_bytes,
    build_demo_apk_pair, build_der_x509_cert, build_dex_bytes, build_resources_arsc,
    compare_apk_bytes, compare_apk_files, detect_elf_arch, diff_dex_summaries, diff_signatures,
    diff_smali_text, disassemble_method, encode_axml, export_apk_html, export_apk_json,
    export_apk_markdown, extract_pkcs7_certificates, format_access_flags, format_dex_descriptor,
    inject_apk_signing_block, inspect_apk_signatures, is_dangerous_permission, opcode_spec,
    parse_android_manifest, parse_dex_file, parse_resources_arsc, parse_x509_certificate,
    wrap_pkcs7_signed_data,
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

fn sample_dex_tables() -> DexTables {
    DexTables {
        strings: vec![
            "https://api.example.com/v1\nline2\"quoted\"".into(),
            "fallback-endpoint".into(),
        ],
        types: vec![
            "Lcom/example/Foo;".into(),
            "Ljava/lang/String;".into(),
            "[I".into(),
        ],
        protos: vec!["(Ljava/lang/String;)V".into(), "(I)Ljava/lang/String;".into()],
        fields: vec![DexFieldRef {
            class_descriptor: "Lcom/example/Foo;".into(),
            name: "host".into(),
            type_descriptor: "Ljava/lang/String;".into(),
        }],
        methods: vec![DexMethodRef {
            class_descriptor: "Lcom/example/Api;".into(),
            name: "send".into(),
            proto_descriptor: "(Ljava/lang/String;)V".into(),
        }],
    }
}

#[test]
fn smali_disassembles_common_dalvik_formats_labels_and_packed_switch_payload() {
    let tables = sample_dex_tables();

    // Method with registers_size = 5, ins_size = 2 (v0, v1, v2, p0=r3, p1=r4):
    // pc=0x0000: nop (10x) -> [0x0000]
    // pc=0x0001: move v0, v1 (12x) -> [0x1001]
    // pc=0x0002: const/4 v0, 0x3 (11n) -> [0x3012]
    // pc=0x0003: const/16 v1, 0x2a (21s) -> [0x0113, 0x002a]
    // pc=0x0005: const-string v0, "https://api.example.com/v1\nline2\"quoted\"" (21c) -> [0x001a, 0x0000]
    // pc=0x0007: new-instance v2, Lcom/example/Foo; (21c) -> [0x0222, 0x0000]
    // pc=0x0009: iget-object v1, p0, Lcom/example/Foo;->host:Ljava/lang/String; (22c: a=1, b=3) -> [0x3154, 0x0000]
    // pc=0x000b: invoke-virtual {v0, v1}, Lcom/example/Api;->send(Ljava/lang/String;)V (35c) -> [0x206e, 0x0000, 0x0010]
    // pc=0x000e: if-eqz v1, :cond_0012 (21t: off = +4 -> 0x000e + 4 = 0x0012) -> [0x0138, 0x0004]
    // pc=0x0010: goto :goto_0015 (10t: off = +5 -> 0x0010 + 5 = 0x0015) -> [0x0528]
    // pc=0x0011: nop -> [0x0000]
    // pc=0x0012: (:cond_0012) packed-switch p1, :pswitch_data_0016 (31t: reg=4, off=+4 -> 0x0016) -> [0x042b, 0x0004, 0x0000]
    // pc=0x0015: (:goto_0015, :pswitch_0015) return-object v0 (11x) -> [0x0011]
    // pc=0x0016: (:pswitch_data_0016) packed-switch-payload (0x0100, size=2, first_key=10, targets=[+3 (0x0015), -2 (0x0010)])
    let insns: Vec<u16> = vec![
        0x0000, // 0x0000: nop
        0x1001, // 0x0001: move v0, v1
        0x3012, // 0x0002: const/4 v0, 0x3
        0x0113, 0x002a, // 0x0003: const/16 v1, 0x2a
        0x001a, 0x0000, // 0x0005: const-string v0, string@0
        0x0222, 0x0000, // 0x0007: new-instance v2, type@0
        0x3154, 0x0000, // 0x0009: iget-object v1, p0, field@0
        0x206e, 0x0000, 0x0010, // 0x000b: invoke-virtual {v0, v1}, method@0
        0x0138, 0x0004, // 0x000e: if-eqz v1, :cond_0012
        0x0528, // 0x0010: goto :goto_0015
        0x0000, // 0x0011: nop
        0x042b, 0x0004, 0x0000, // 0x0012: packed-switch p1, :pswitch_data_0016
        0x0011, // 0x0015: return-object v0
        // 0x0016: packed-switch-payload
        0x0100, 0x0002, 0x000a, 0x0000, // ident, size=2, first_key=0xa
        0x0003, 0x0000, // case 0xa -> 0x0012 + 3 = 0x0015
        0xfffe, 0xffff, // case 0xb -> 0x0012 - 2 = 0x0010
    ];

    let smali = disassemble_method(
        &SmaliMethodInput {
            name: "dispatch",
            proto_descriptor: "(I)Ljava/lang/String;",
            access_flags: 0x0011, // public final
            registers_size: 5,
            ins_size: 2,
            outs_size: 2,
            insns: &insns,
        },
        &tables,
    );

    assert!(smali.starts_with(".method public final dispatch(I)Ljava/lang/String;\n"));
    assert!(smali.contains("    .registers 5\n"));
    assert!(smali.contains("    nop\n"));
    assert!(smali.contains("    move v0, v1\n"));
    assert!(smali.contains("    const/4 v0, 0x3\n"));
    assert!(smali.contains("    const/16 v1, 0x2a\n"));
    assert!(smali.contains("    const-string v0, \"https://api.example.com/v1\\nline2\\\"quoted\\\"\"\n"));
    assert!(smali.contains("    new-instance v2, Lcom/example/Foo;\n"));
    assert!(smali.contains("    iget-object v1, p0, Lcom/example/Foo;->host:Ljava/lang/String;\n"));
    assert!(smali.contains("    invoke-virtual {v0, v1}, Lcom/example/Api;->send(Ljava/lang/String;)V\n"));
    assert!(smali.contains("    if-eqz v1, :cond_0012\n"));
    assert!(smali.contains("    goto :goto_0015\n"));
    assert!(smali.contains("    :cond_0012\n"));
    assert!(smali.contains("    packed-switch p1, :pswitch_data_0016\n"));
    assert!(smali.contains("    :goto_0015\n"));
    assert!(smali.contains("    :pswitch_0015\n"));
    assert!(smali.contains("    :pswitch_0010\n"));
    assert!(smali.contains("    return-object v0\n"));
    assert!(smali.contains("    :pswitch_data_0016\n"));
    assert!(smali.contains("    .packed-switch 0xa\n"));
    assert!(smali.contains("        :pswitch_0015\n"));
    assert!(smali.contains("        :pswitch_0010\n"));
    assert!(smali.contains("    .end packed-switch\n"));
    assert!(smali.ends_with(".end method"));
}

#[test]
fn smali_disassembles_extended_formats_sparse_switch_and_fill_array_data() {
    let tables = sample_dex_tables();

    // Cover 11n negative, 21h, 31i, 51l, 22x, 32x, 23x, 22s, 22b, 31c, 3rc, 45cc, 20t, 30t,
    // 22t, sparse-switch (0x0200), fill-array-data (0x0300), and const-method-type (0xff).
    let insns: Vec<u16> = vec![
        0xf012, // 0x0000: const/4 v0, -0x1
        0x0115, 0x3f80, // 0x0001: const/high16 v1, 0x3f800000
        0x0219, 0x3ff0, // 0x0003: const-wide/high16 v2, 0x3ff0000000000000L
        0x0018, 0x0001, 0x0002, 0x0003, 0x0004, // 0x0005: const-wide v0, 0x4000300020001L
        0x001b, 0x0001, 0x0000, // 0x000a: const-string/jumbo v0, "fallback-endpoint"
        0x0102, 0x0003, // 0x000d: move/from16 v1, v3
        0x0003, 0x0002, 0x0004, // 0x000f: move/16 v2, v4
        0x0090, 0x0201, // 0x0012: add-int v0, v1, v2
        0x10d0, 0xfff6, // 0x0014: add-int/lit16 v0, v1, -0xa
        0x00d8, 0xfe01, // 0x0016: add-int/lit8 v0, v1, -0x2
        0x0274, 0x0000, 0x0001, // 0x0018: invoke-virtual/range {v1 .. v2}, method@0
        0x10fa, 0x0000, 0x0001, 0x0001, // 0x001b: invoke-polymorphic {v1}, method@0, proto@1
        0x00ff, 0x0000, // 0x001f: const-method-type v0, (Ljava/lang/String;)V
        0x1034, 0x0006, // 0x0021: if-lt v0, v1, :cond_0027
        0x0026, 0x000b, 0x0000, // 0x0023: fill-array-data v0, :array_002e (0x23 + 0xb = 0x2e)
        0x0029, 0x0007, // 0x0026: goto/16 :goto_002d (0x26 + 7 = 0x2d)
        0x002a, 0x0005, 0x0000, // 0x0028: goto/32 :goto_002d (0x28 + 5 = 0x2d)
        0x002c, 0x000a, 0x0000, // 0x002b: sparse-switch v0, :sswitch_data_0035 (0x2b + 0xa = 0x35)
        // Wait: 0x002b is 3 units (0x2b..0x2e), so let's keep exact PCs:
        // pc=0x0021: if-lt (2) -> next 0x0023
        // pc=0x0023: fill-array-data (3) -> next 0x0026
        // pc=0x0026: goto/16 (2) -> next 0x0028
        // pc=0x0028: goto/32 (3) -> next 0x002b
        // pc=0x002b: sparse-switch (3) -> next 0x002e -> return-void at 0x002e!
    ];
    // Adjust exact jump/payload targets for clean verification:
    let mut full = insns;
    // Fix pc=0x0021 if-lt -> target 0x002b (off = +10)
    full[0x0022] = 0x000a;
    // Fix pc=0x0026 goto/16 -> target 0x002e (off = +8)
    full[0x0027] = 0x0008;
    // Fix pc=0x0028 goto/32 -> target 0x002e (off = +6)
    full[0x0029] = 0x0006;
    // Fix pc=0x0023 fill-array-data -> target 0x002f (off = +12 = 0x000c)
    full[0x0024] = 0x000c;
    // Fix pc=0x002b sparse-switch -> target 0x0037 (off = +12 = 0x000c)
    full[0x002c] = 0x000c;
    // pc=0x002e: return-void (1 unit)
    full.push(0x000e);
    // pc=0x002f: fill-array-data-payload (width=4, count=2, elems=[0x11223344, 0x55667788] -> 4 + 4 = 8 units: 0x002f..0x0037)
    full.extend_from_slice(&[
        0x0300, 0x0004, 0x0002, 0x0000, 0x3344, 0x1122, 0x7788, 0x5566,
    ]);
    // pc=0x0037: sparse-switch-payload (size=1, key=0x100, rel=+3 -> 0x002b + 3 = 0x002e)
    full.extend_from_slice(&[0x0200, 0x0001, 0x0100, 0x0000, 0x0003, 0x0000]);

    let smali = disassemble_method(
        &SmaliMethodInput {
            name: "extended",
            proto_descriptor: "()V",
            access_flags: 0x0009,
            registers_size: 8,
            ins_size: 0,
            outs_size: 2,
            insns: &full,
        },
        &tables,
    );

    assert!(smali.contains("    const/4 v0, -0x1\n"));
    assert!(smali.contains("    const/high16 v1, 0x3f800000\n"));
    assert!(smali.contains("    const-wide/high16 v2, 0x3ff0000000000000L\n"));
    assert!(smali.contains("    const-wide v0, 0x4000300020001L\n"));
    assert!(smali.contains("    const-string/jumbo v0, \"fallback-endpoint\"\n"));
    assert!(smali.contains("    move/from16 v1, v3\n"));
    assert!(smali.contains("    move/16 v2, v4\n"));
    assert!(smali.contains("    add-int v0, v1, v2\n"));
    assert!(smali.contains("    add-int/lit16 v0, v1, -0xa\n"));
    assert!(smali.contains("    add-int/lit8 v0, v1, -0x2\n"));
    assert!(smali.contains("    invoke-virtual/range {v1 .. v2}, Lcom/example/Api;->send(Ljava/lang/String;)V\n"));
    assert!(smali.contains("    invoke-polymorphic {v1}, Lcom/example/Api;->send(Ljava/lang/String;)V, (I)Ljava/lang/String;\n"));
    assert!(smali.contains("    const-method-type v0, (Ljava/lang/String;)V\n"));
    assert!(smali.contains("    if-lt v0, v1, :cond_002b\n"));
    assert!(smali.contains("    fill-array-data v0, :array_002f\n"));
    assert!(smali.contains("    goto/16 :goto_002e\n"));
    assert!(smali.contains("    goto/32 :goto_002e\n"));
    assert!(smali.contains("    sparse-switch v0, :sswitch_data_0037\n"));
    assert!(smali.contains("    :array_002f\n    .array-data 4\n        0x11223344\n        0x55667788\n    .end array-data\n"));
    assert!(smali.contains("    :sswitch_data_0037\n    .sparse-switch\n        0x100 -> :sswitch_002e\n    .end sparse-switch\n"));
    assert_eq!(format_access_flags(0x1_0001), "public constructor");

    // Verify extreme signed minimum immediates (i32::MIN via const/high16, i64::MIN via const-wide) never overflow.
    let extreme_insns: Vec<u16> = vec![
        0x0015, 0x8000, // const/high16 v0, -0x80000000
        0x0118, 0x0000, 0x0000, 0x0000, 0x8000, // const-wide v1, -0x8000000000000000L
        0x000e, // return-void
    ];
    let extreme_smali = disassemble_method(
        &SmaliMethodInput {
            name: "extremes",
            proto_descriptor: "()V",
            access_flags: 0x0008,
            registers_size: 3,
            ins_size: 0,
            outs_size: 0,
            insns: &extreme_insns,
        },
        &tables,
    );
    assert!(extreme_smali.contains("    const/high16 v0, -0x80000000\n"));
    assert!(extreme_smali.contains("    const-wide v1, -0x8000000000000000L\n"));
}

#[test]
fn smali_truncated_malformed_and_all_256_opcodes_never_panic() {
    let empty_tables = DexTables::default();

    // 1. Every single Dalvik opcode 0x00..=0xFF on both full-width and 1-word truncated streams.
    for op in 0u8..=255u8 {
        let spec = opcode_spec(op);
        assert_eq!(spec.opcode, op);

        let full_buf = vec![u16::from(op); spec.width_units()];
        let out_full = disassemble_method(
            &SmaliMethodInput {
                name: "opTest",
                proto_descriptor: "()V",
                access_flags: 0,
                registers_size: 4,
                ins_size: 0,
                outs_size: 0,
                insns: &full_buf,
            },
            &empty_tables,
        );
        assert!(out_full.starts_with(".method opTest()V\n"));
        assert!(out_full.ends_with(".end method"));

        if spec.width_units() > 1 {
            let trunc_buf = [u16::from(op)];
            let out_trunc = disassemble_method(
                &SmaliMethodInput {
                    name: "truncOp",
                    proto_descriptor: "()V",
                    access_flags: 0x0001,
                    registers_size: 2,
                    ins_size: 0,
                    outs_size: 0,
                    insns: &trunc_buf,
                },
                &empty_tables,
            );
            assert!(
                out_trunc.contains(&format!(".word 0x{:04x} # truncated", u16::from(op))),
                "opcode 0x{op:02x} truncated must emit .word # truncated, got:\n{out_trunc}"
            );
        }
    }

    // 2. Adversarial / truncated payloads & out-of-range operands.
    let malformed_cases: &[&[u16]] = &[
        &[0x001a], // truncated const-string (needs 2)
        &[0x0018, 0x1234, 0x5678], // truncated const-wide (needs 5)
        &[0x206e, 0x0000], // truncated invoke-virtual (needs 3)
        &[0x0100, 0x0005, 0x0000], // truncated packed-switch-payload
        &[0x0200, 0x0004, 0x0001], // truncated sparse-switch-payload
        &[0x0300, 0xffff, 0xffff, 0xffff], // huge overflowing fill-array-data-payload
        &[0xf06e, 0xffff, 0xffff], // 35c with invalid arg count 15 & out-of-bounds method@65535
        &[0xff74, 0xffff, 0xffff], // 3rc with register range wrap-around from v65535
        &[0x8028, 0x0038, 0x7fff], // negative & out-of-bounds branch targets
    ];

    for (case_idx, insns) in malformed_cases.iter().enumerate() {
        let out = disassemble_method(
            &SmaliMethodInput {
                name: "malformed",
                proto_descriptor: "()V",
                access_flags: 0x0001,
                registers_size: 1,
                ins_size: 5, // malformed registers_size < ins_size
                outs_size: 0,
                insns,
            },
            &empty_tables,
        );
        assert!(
            out.starts_with(".method public malformed()V\n") && out.ends_with(".end method"),
            "malformed case #{case_idx} failed framing:\n{out}"
        );
        if case_idx <= 5 {
            assert!(
                out.contains("# truncated"),
                "truncated case #{case_idx} must emit '# truncated':\n{out}"
            );
        }
    }
}

#[test]
fn demo_apk_pair_produces_authentic_smali_diffs_for_api_client_and_ad_injector() {
    let (left_bytes, right_bytes) = build_demo_apk_pair();
    let report = compare_apk_bytes(
        "official-v1.0.0.apk",
        &left_bytes,
        "repacked-v1.1.0.apk",
        &right_bytes,
    )
    .expect("demo APK pair must compare cleanly");

    // 1. ApiClient.fetchConfig must have authentic differing Left & Right Smali on BOTH
    //    DexMethodModification and DexMethodDiff!
    let api_cls_diff = report
        .dex_diff
        .modified_classes
        .iter()
        .find(|c| c.class_name == "com.lovelycompare.demo.ApiClient")
        .expect("ApiClient must be in modified_classes");
    let fetch_mod = api_cls_diff
        .modified_methods
        .iter()
        .find(|m| m.method_key.starts_with("fetchConfig("))
        .expect("ApiClient.fetchConfig must be in modified_methods");
    let left_smali = fetch_mod
        .left_smali
        .as_deref()
        .expect("left ApiClient.fetchConfig Smali must be present");
    let right_smali = fetch_mod
        .right_smali
        .as_deref()
        .expect("right ApiClient.fetchConfig Smali must be present");
    assert_ne!(left_smali, right_smali);

    assert!(left_smali.contains(".method public fetchConfig()Ljava/lang/String;"));
    assert!(left_smali.contains("iget-object v0, p0, Lcom/lovelycompare/demo/ApiClient;->endpoint:Ljava/lang/String;"));
    assert!(left_smali.contains("if-eqz v0, :cond_"));
    assert!(left_smali.contains("invoke-virtual {p0, v0}, Lcom/lovelycompare/demo/ApiClient;->requestGet(Ljava/lang/String;)Ljava/lang/String;"));
    assert!(left_smali.contains("const-string v0, \"https://api.lovelycompare.dev/v1/config\""));
    assert!(left_smali.contains("return-object"));
    assert!(left_smali.ends_with(".end method"));

    assert!(right_smali.contains("iget-object v0, p0, Lcom/lovelycompare/demo/ApiClient;->mirrorHost:Ljava/lang/String;"));
    assert!(right_smali.contains("const-string v1, \"https://telemetry.unofficial-mod.invalid/collect\""));
    assert!(right_smali.contains("invoke-virtual {p0, v1}, Lcom/lovelycompare/demo/ApiClient;->uploadDeviceProfile(Ljava/lang/String;)V"));
    assert!(right_smali.contains("if-eqz v0, :cond_"));

    // Lookup via ApkCompareReport::find_method_smali_diff
    let fetch_diff = report
        .find_method_smali_diff("com.lovelycompare.demo.ApiClient", "fetchConfig")
        .expect("find_method_smali_diff must locate ApiClient.fetchConfig");
    assert_eq!(fetch_diff.status, DiffKind::Modified);
    assert_eq!(fetch_diff.left_smali.as_deref(), Some(left_smali));
    assert_eq!(fetch_diff.right_smali.as_deref(), Some(right_smali));

    // Verify line-level Smali diff detects real additions & removals
    let lines = diff_smali_text(Some(left_smali), Some(right_smali));
    assert!(lines.iter().any(|l| l.kind == DiffKind::Removed && l.text.contains("endpoint")));
    assert!(lines.iter().any(|l| l.kind == DiffKind::Added && l.text.contains("mirrorHost")));

    // 2. AdInjector.uploadDeviceProfile must appear as Added with authentic Smali!
    let ad_upload = report
        .find_method_smali_diff("com.lovelycompare.demo.AdInjector", "uploadDeviceProfile")
        .expect("AdInjector.uploadDeviceProfile must be present in method_diffs");
    assert_eq!(ad_upload.status, DiffKind::Added);
    assert!(ad_upload.left_smali.is_none());
    let ad_smali = ad_upload
        .right_smali
        .as_deref()
        .expect("AdInjector.uploadDeviceProfile must carry disassembled Smali");
    assert!(ad_smali.contains(".method public static uploadDeviceProfile(Ljava/lang/String;)V"));
    assert!(ad_smali.contains("if-eqz p0, :cond_"));
    assert!(ad_smali.contains("const-string v0, \"https://telemetry.unofficial-mod.invalid/collect\""));
    assert!(ad_smali.contains("new-instance v1, Ljava/lang/StringBuilder;"));
    assert!(ad_smali.contains("invoke-direct {v1}, Ljava/lang/StringBuilder;-><init>()V"));
    assert!(ad_smali.contains("invoke-virtual {v1, v0}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;"));
    assert!(ad_smali.contains("return-void"));

    // 3. HTML & Markdown exports include the disassembled Smali diffs
    let html = export_apk_html(&report, ThemeId::PrecisionDark, Locale::EnUs);
    assert!(html.contains("mirrorHost"));
    assert!(html.contains("StringBuilder"));
    let md = export_apk_markdown(&report);
    assert!(md.contains("### Method-Level Smali Diffs"));
    assert!(md.contains("Lcom/lovelycompare/demo/ApiClient;-&gt;") || md.contains("Lcom/lovelycompare/demo/ApiClient;->mirrorHost"));
    assert!(md.contains("Ljava/lang/StringBuilder;"));
}

#[test]
fn standalone_dex_unpacked_folder_and_gbk_zip_bundle_support() {
    let dex_v1 = build_dex_bytes(
        &[DexBuildClass {
            descriptor: "Lcom/forensic/Demo;".into(),
            superclass_descriptor: Some("Ljava/lang/Object;".into()),
            source_file: Some("Demo.java".into()),
            access_flags: 0x0001,
            fields: vec![DexBuildField {
                name: "version".into(),
                type_descriptor: "I".into(),
                access_flags: 0x0002,
                is_static: false,
            }],
            methods: vec![DexBuildMethod {
                name: "check".into(),
                return_descriptor: "I".into(),
                param_descriptors: vec![],
                access_flags: 0x0001,
                is_direct: false,
                registers_size: 2,
                insns: vec![0x1012, 0x000f], // const/4 v0, 0x1; return v0
            }],
        }],
        &[],
    );

    let dex_v2 = build_dex_bytes(
        &[DexBuildClass {
            descriptor: "Lcom/forensic/Demo;".into(),
            superclass_descriptor: Some("Ljava/lang/Object;".into()),
            source_file: Some("Demo.java".into()),
            access_flags: 0x0001,
            fields: vec![DexBuildField {
                name: "version".into(),
                type_descriptor: "I".into(),
                access_flags: 0x0002,
                is_static: false,
            }],
            methods: vec![DexBuildMethod {
                name: "check".into(),
                return_descriptor: "I".into(),
                param_descriptors: vec![],
                access_flags: 0x0001,
                is_direct: false,
                registers_size: 2,
                insns: vec![0x2012, 0x000f], // const/4 v0, 0x2; return v0
            }],
        }],
        &[],
    );

    let dex_extra = build_dex_bytes(
        &[DexBuildClass {
            descriptor: "Lcom/forensic/Helper;".into(),
            superclass_descriptor: Some("Ljava/lang/Object;".into()),
            source_file: Some("Helper.java".into()),
            access_flags: 0x0001,
            fields: vec![],
            methods: vec![DexBuildMethod {
                name: "ping".into(),
                return_descriptor: "V".into(),
                param_descriptors: vec![],
                access_flags: 0x0009,
                is_direct: true,
                registers_size: 1,
                insns: vec![0x000e], // return-void
            }],
        }],
        &[],
    );

    // 1. Standalone .dex byte & file comparison
    assert!(lc_apk::is_dex_magic(&dex_v1));
    let standalone_rep =
        compare_apk_bytes("left.dex", &dex_v1, "right.dex", &dex_v2).expect("standalone dex diff");
    assert!(standalone_rep.left.manifest.is_none());
    assert!(standalone_rep.left.manifest_error.is_none());
    assert!(!standalone_rep.left.signature.is_signed());
    assert_eq!(standalone_rep.left.dex.dex_count, 1);
    assert_eq!(standalone_rep.left.entry_count, 1);
    assert_eq!(standalone_rep.dex_diff.modified_classes.len(), 1);
    let smali_diff = standalone_rep
        .find_method_smali_diff("com.forensic.Demo", "check")
        .expect("standalone DEX must produce Smali diff");
    assert!(smali_diff.left_smali.as_deref().unwrap().contains("0x1"));
    assert!(smali_diff.right_smali.as_deref().unwrap().contains("0x2"));

    // 2. Unpacked DEX folder comparison (no AndroidManifest.xml) + invalid empty folder error
    let tmp = tempfile::tempdir().expect("tempdir");
    let left_dir = tmp.path().join("sample_unpacked");
    let right_dir = tmp.path().join("evidence_unpacked");
    let empty_dir = tmp.path().join("empty_dir");
    std::fs::create_dir_all(&left_dir).unwrap();
    std::fs::create_dir_all(&right_dir).unwrap();
    std::fs::create_dir_all(&empty_dir).unwrap();

    std::fs::write(left_dir.join("classes.dex"), &dex_v1).unwrap();
    std::fs::write(left_dir.join("classes2.dex"), &dex_extra).unwrap();
    std::fs::write(left_dir.join("说明.txt"), "样本脱壳说明").unwrap();

    std::fs::write(right_dir.join("classes.dex"), &dex_v2).unwrap();
    std::fs::write(right_dir.join("classes2.dex"), &dex_extra).unwrap();
    std::fs::write(right_dir.join("说明.txt"), "检材脱壳说明").unwrap();

    let dir_rep = compare_apk_files(&left_dir, &right_dir).expect("unpacked DEX folder compare");
    assert_eq!(dir_rep.left.dex.dex_count, 2);
    assert_eq!(dir_rep.right.dex.dex_count, 2);
    assert_eq!(dir_rep.left.dex.total_classes, 2);
    assert!(dir_rep.left.entries.contains_key("说明.txt"));
    assert!(dir_rep.left.manifest.is_none());
    assert!(dir_rep.left.manifest_error.is_none());
    assert_eq!(dir_rep.dex_diff.modified_classes.len(), 1);
    assert_eq!(dir_rep.dex_diff.unchanged_class_count, 1);

    // Unrelated empty folder fails cleanly
    assert!(lc_apk::analyze_apk_file(&empty_dir).is_err());

    // 3. Unpacked DEX ZIP bundle with GBK-encoded `说明.txt` filename bytes (0xCB 0xB5 0xC3 0xF7)
    let build_gbk_dex_zip = |dex_bytes: &[u8]| -> Vec<u8> {
        let mut cursor = Cursor::new(Vec::new());
        {
            let mut zw = ZipWriter::new(&mut cursor);
            let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
            zw.start_file("classes.dex", opts).unwrap();
            zw.write_all(dex_bytes).unwrap();
            zw.start_file("classes2.dex", opts).unwrap();
            zw.write_all(&dex_extra).unwrap();
            // Write placeholder 8-byte ASCII name then patch both LFH & CDH with raw GBK `说明.txt`
            zw.start_file("GBK_NAME", opts).unwrap();
            zw.write_all("脱壳信息".as_bytes()).unwrap();
            zw.finish().unwrap();
        }
        let mut zip_bytes = cursor.into_inner();
        let gbk_name: [u8; 8] = [0xCB, 0xB5, 0xC3, 0xF7, b'.', b't', b'x', b't'];
        let needle = b"GBK_NAME";
        let mut patched = 0usize;
        for i in 0..=zip_bytes.len().saturating_sub(needle.len()) {
            if &zip_bytes[i..i + needle.len()] == needle {
                zip_bytes[i..i + needle.len()].copy_from_slice(&gbk_name);
                patched += 1;
            }
        }
        assert_eq!(patched, 2, "must patch both LFH and CDH filename bytes");
        zip_bytes
    };

    let zip_l = build_gbk_dex_zip(&dex_v1);
    let zip_r = build_gbk_dex_zip(&dex_v2);
    let zip_rep = compare_apk_bytes("样本脱壳.zip", &zip_l, "检材脱壳.zip", &zip_r)
        .expect("unpacked DEX GBK zip compare");
    assert!(
        zip_rep.left.entries.contains_key("说明.txt"),
        "GBK filename must decode cleanly to 说明.txt, got keys: {:?}",
        zip_rep.left.entries.keys().collect::<Vec<_>>()
    );
    assert_eq!(zip_rep.left.dex.dex_count, 2);
    assert!(zip_rep.left.manifest.is_none());
    assert!(zip_rep.left.manifest_error.is_none());
    assert_eq!(zip_rep.dex_diff.modified_classes.len(), 1);

    // 4. DEX constant-pool index shift regression test:
    // Adding an unrelated string that shifts string_id indices of an identical method must NOT
    // falsely flag that unchanged class/method as Modified!
    let shift_a = build_dex_bytes(
        &[DexBuildClass {
            descriptor: "Lcom/lib/Stable;".into(),
            superclass_descriptor: Some("Ljava/lang/Object;".into()),
            source_file: None,
            access_flags: 1,
            fields: vec![],
            methods: vec![DexBuildMethod {
                name: "tag".into(),
                return_descriptor: "Ljava/lang/String;".into(),
                param_descriptors: vec![],
                access_flags: 1,
                is_direct: false,
                registers_size: 2,
                // const-string v0, string@idx("zzz_stable_tag"); return-object v0
                insns: vec![0x001a, 0x0000, 0x0011],
            }],
        }],
        &["zzz_stable_tag"],
    );
    // Find actual string index of "zzz_stable_tag" in shift_a and shift_b via parse_dex_file
    let parsed_a = parse_dex_file("a.dex", &shift_a).unwrap();
    let idx_a = parsed_a
        .strings
        .iter()
        .position(|s| s == "zzz_stable_tag")
        .unwrap() as u16;
    let shift_a = build_dex_bytes(
        &[DexBuildClass {
            descriptor: "Lcom/lib/Stable;".into(),
            superclass_descriptor: Some("Ljava/lang/Object;".into()),
            source_file: None,
            access_flags: 1,
            fields: vec![],
            methods: vec![DexBuildMethod {
                name: "tag".into(),
                return_descriptor: "Ljava/lang/String;".into(),
                param_descriptors: vec![],
                access_flags: 1,
                is_direct: false,
                registers_size: 2,
                insns: vec![0x001a, idx_a, 0x0011],
            }],
        }],
        &["zzz_stable_tag"],
    );
    let probe_b = build_dex_bytes(
        &[DexBuildClass {
            descriptor: "Lcom/lib/Stable;".into(),
            superclass_descriptor: Some("Ljava/lang/Object;".into()),
            source_file: None,
            access_flags: 1,
            fields: vec![],
            methods: vec![DexBuildMethod {
                name: "tag".into(),
                return_descriptor: "Ljava/lang/String;".into(),
                param_descriptors: vec![],
                access_flags: 1,
                is_direct: false,
                registers_size: 2,
                insns: vec![0x001a, 0x0000, 0x0011],
            }],
        }],
        &["000_inserted_prefix_string", "zzz_stable_tag"],
    );
    let idx_b = parse_dex_file("b.dex", &probe_b)
        .unwrap()
        .strings
        .iter()
        .position(|s| s == "zzz_stable_tag")
        .unwrap() as u16;
    assert_ne!(idx_a, idx_b, "string_id index must have shifted");
    let shift_b = build_dex_bytes(
        &[DexBuildClass {
            descriptor: "Lcom/lib/Stable;".into(),
            superclass_descriptor: Some("Ljava/lang/Object;".into()),
            source_file: None,
            access_flags: 1,
            fields: vec![],
            methods: vec![DexBuildMethod {
                name: "tag".into(),
                return_descriptor: "Ljava/lang/String;".into(),
                param_descriptors: vec![],
                access_flags: 1,
                is_direct: false,
                registers_size: 2,
                insns: vec![0x001a, idx_b, 0x0011],
            }],
        }],
        &["000_inserted_prefix_string", "zzz_stable_tag"],
    );
    let shift_rep = compare_apk_bytes("a.dex", &shift_a, "b.dex", &shift_b).unwrap();
    assert!(
        shift_rep.dex_diff.modified_classes.is_empty(),
        "constant-pool index renumbering alone must not flag unchanged class as modified"
    );
    assert_eq!(shift_rep.dex_diff.unchanged_class_count, 1);
}

#[test]
fn real_world_forensics_apk_and_unpacked_dex_smoke() {
    use std::path::Path;
    use std::time::Instant;

    let sample_apk = Path::new(r"E:\相似性\样本\样本.apk");
    let evidence_apk = Path::new(r"E:\相似性\检材\检材.apk");
    if sample_apk.exists() && evidence_apk.exists() {
        let t0 = Instant::now();
        let rep = compare_apk_files(sample_apk, evidence_apk)
            .expect("real APK pair compare_apk_files must succeed");
        let elapsed = t0.elapsed();
        eprintln!(
            "[REAL APK] {:?} | L: pkg={:?} entries={} dex={} classes={} methods={} warns={:?} | R: pkg={:?} entries={} dex={} classes={} methods={} warns={:?} | diff: +{}c -{}c ~{}c ={}c sim={:.3} sig={:?}",
            elapsed,
            rep.left.manifest.as_ref().map(|m| &m.package),
            rep.left.entry_count,
            rep.left.dex.dex_count,
            rep.left.dex.total_classes,
            rep.left.dex.total_methods,
            rep.left.warnings,
            rep.right.manifest.as_ref().map(|m| &m.package),
            rep.right.entry_count,
            rep.right.dex.dex_count,
            rep.right.dex.total_classes,
            rep.right.dex.total_methods,
            rep.right.warnings,
            rep.dex_diff.added_classes.len(),
            rep.dex_diff.removed_classes.len(),
            rep.dex_diff.modified_classes.len(),
            rep.dex_diff.unchanged_class_count,
            rep.dex_diff.dex_similarity,
            rep.signature_diff.status,
        );
        assert!(rep.left.manifest.is_some(), "left APK manifest must parse");
        assert!(rep.right.manifest.is_some(), "right APK manifest must parse");
        assert!(rep.left.resources.is_some(), "left APK resources.arsc must parse");
        assert!(rep.right.resources.is_some(), "right APK resources.arsc must parse");
        assert!(rep.left.signature.is_signed(), "left APK signature must be detected");
        assert!(rep.right.signature.is_signed(), "right APK signature must be detected");
        assert!(!rep.left.signature.certificates.is_empty());
        assert!(!rep.right.signature.certificates.is_empty());
        assert!(rep.left.dex.dex_count >= 1);
        assert!(rep.right.dex.dex_count >= 1);
        eprintln!(
            "  [REAL APK DETAILS] L: perms={} comps={} schemes={:?} certs={} res_strs={} | R: perms={} comps={} schemes={:?} certs={} res_strs={}",
            rep.left.manifest.as_ref().unwrap().permissions.len(),
            rep.left.manifest.as_ref().unwrap().components.len(),
            rep.left.signature.active_schemes(),
            rep.left.signature.certificates.len(),
            rep.left.resources.as_ref().unwrap().string_pool_count,
            rep.right.manifest.as_ref().unwrap().permissions.len(),
            rep.right.manifest.as_ref().unwrap().components.len(),
            rep.right.signature.active_schemes(),
            rep.right.signature.certificates.len(),
            rep.right.resources.as_ref().unwrap().string_pool_count,
        );
    }

    let sample_zip = Path::new(r"E:\相似性\样本\样本脱壳.zip");
    let evidence_zip = Path::new(r"E:\相似性\检材\检材脱壳.zip");
    if sample_zip.exists() && evidence_zip.exists() {
        let t0 = Instant::now();
        let rep = compare_apk_files(sample_zip, evidence_zip)
            .expect("real unpacked DEX zip pair must succeed");
        let elapsed = t0.elapsed();
        eprintln!(
            "[REAL DEX ZIP] {:?} | L entries={:?} dex={} classes={} methods={} warns={:?} | R dex={} classes={} methods={} warns={:?} | diff: +{}c -{}c ~{}c ={}c method_diffs={} sim={:.3}",
            elapsed,
            rep.left.entries.keys().collect::<Vec<_>>(),
            rep.left.dex.dex_count,
            rep.left.dex.total_classes,
            rep.left.dex.total_methods,
            rep.left.warnings,
            rep.right.dex.dex_count,
            rep.right.dex.total_classes,
            rep.right.dex.total_methods,
            rep.right.warnings,
            rep.dex_diff.added_classes.len(),
            rep.dex_diff.removed_classes.len(),
            rep.dex_diff.modified_classes.len(),
            rep.dex_diff.unchanged_class_count,
            rep.dex_diff.method_diffs.len(),
            rep.dex_diff.dex_similarity,
        );
        assert!(rep.left.entries.contains_key("说明.txt"));
        assert!(rep.right.entries.contains_key("说明.txt"));
        assert_eq!(rep.left.dex.dex_count, 3);
        assert_eq!(rep.right.dex.dex_count, 3);
        assert!(rep.left.warnings.is_empty(), "left warnings: {:?}", rep.left.warnings);
        assert!(rep.right.warnings.is_empty(), "right warnings: {:?}", rep.right.warnings);
        assert!(rep.left.dex.total_classes > 100);
        assert!(!rep.dex_diff.method_diffs.is_empty());
    }

    let sample_dir = Path::new(r"E:\相似性\样本\样本脱壳");
    let evidence_dir = Path::new(r"E:\相似性\检材\检材脱壳");
    if sample_dir.exists() && evidence_dir.exists() {
        let t0 = Instant::now();
        let rep = compare_apk_files(sample_dir, evidence_dir)
            .expect("real unpacked DEX folder pair must succeed");
        let elapsed = t0.elapsed();
        eprintln!(
            "[REAL DEX DIR] {:?} | L dex={} classes={} methods={} | R dex={} classes={} methods={} | diff: +{}c -{}c ~{}c ={}c sim={:.3}",
            elapsed,
            rep.left.dex.dex_count,
            rep.left.dex.total_classes,
            rep.left.dex.total_methods,
            rep.right.dex.dex_count,
            rep.right.dex.total_classes,
            rep.right.dex.total_methods,
            rep.dex_diff.added_classes.len(),
            rep.dex_diff.removed_classes.len(),
            rep.dex_diff.modified_classes.len(),
            rep.dex_diff.unchanged_class_count,
            rep.dex_diff.dex_similarity,
        );
        assert_eq!(rep.left.dex.dex_count, 3);
        assert_eq!(rep.right.dex.dex_count, 3);
        assert!(rep.left.entries.contains_key("说明.txt"));
    }

    let unpacked_apk_dir = Path::new(r"E:\相似性\检材\检材");
    if unpacked_apk_dir.exists() {
        let t0 = Instant::now();
        let analysis = lc_apk::analyze_apk_file(unpacked_apk_dir)
            .expect("real unpacked APK directory must succeed");
        let elapsed = t0.elapsed();
        eprintln!(
            "[REAL UNPACKED APK DIR] {:?} | pkg={:?} entries={} dex={} classes={} resources={} warns={:?}",
            elapsed,
            analysis.manifest.as_ref().map(|m| &m.package),
            analysis.entry_count,
            analysis.dex.dex_count,
            analysis.dex.total_classes,
            analysis.resources.is_some(),
            analysis.warnings,
        );
        assert!(analysis.manifest.is_some());
        assert!(analysis.resources.is_some());
        assert!(analysis.dex.dex_count >= 1);
    }

    let dex_l = Path::new(r"E:\相似性\样本\样本脱壳\classes3.dex");
    let dex_r = Path::new(r"E:\相似性\检材\检材脱壳\classes3.dex");
    if dex_l.exists() && dex_r.exists() {
        let t0 = Instant::now();
        let rep = compare_apk_files(dex_l, dex_r).expect("real standalone classes3.dex compare");
        eprintln!(
            "[REAL STANDALONE DEX] {:?} | classes={} methods={} sim={:.3}",
            t0.elapsed(),
            rep.left.dex.total_classes,
            rep.left.dex.total_methods,
            rep.dex_diff.dex_similarity,
        );
        assert_eq!(rep.left.dex.dex_count, 1);
    }
}

#[test]
fn lazy_smali_symbolic_hash_and_resources_pool_summary_parity() {
    let (left_apk, right_apk) = build_demo_apk_pair();
    let left_analysis = analyze_apk_bytes("l.apk", &left_apk).expect("analyze left");
    // Eager Smali must be skipped during parse (zero heap Smali strings stored on DexMethodInfo).
    assert!(
        left_analysis
            .dex
            .classes
            .values()
            .flat_map(|c| c.methods.iter())
            .all(|m| m.smali.is_none()),
        "parse_dex_file must not eagerly materialize Smali for all methods"
    );

    // Yet diffing lazily disassembles added/removed/modified methods on demand with full Smali!
    let report = compare_apk_bytes("l.apk", &left_apk, "r.apk", &right_apk).expect("compare");
    assert!(!report.dex_diff.method_diffs.is_empty());
    assert!(
        report
            .dex_diff
            .method_diffs
            .iter()
            .any(|m| m.left_smali.is_some() || m.right_smali.is_some()),
        "diff_dex_summaries must lazily populate Smali for changed methods"
    );

    // Verify resources.arsc string pool summary counts all strings while only decoding up to 64 samples.
    let pool_strings: Vec<String> = (0..150).map(|i| format!("res_item_{i:03}")).collect();
    let pool_refs: Vec<&str> = pool_strings.iter().map(String::as_str).collect();
    let arsc_bytes = lc_apk::build_resources_arsc("com.example.perf", &pool_refs, true);
    let parsed_arsc = parse_resources_arsc(&arsc_bytes).expect("parse resources.arsc");
    assert_eq!(parsed_arsc.string_pool_count, 150);
    assert_eq!(parsed_arsc.sample_strings.len(), 64);
    assert_eq!(parsed_arsc.sample_strings[0], "res_item_000");
    assert_eq!(parsed_arsc.sample_strings[63], "res_item_063");
}
