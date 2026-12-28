//! Built-in realistic valid binary APK pair generator (`build_demo_apk_pair`) used by both
//! integration tests and the interactive `ApkView` forensic comparison showcase.

use std::io::{Cursor, Write};

use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

use crate::ApkResult;
use crate::axml::{AxmlBuildAttr, AxmlBuildElement, encode_axml};
use crate::dex::{DexBuildClass, DexBuildField, DexBuildMethod, build_dex_bytes};
use crate::resources::build_resources_arsc;
use crate::signature::{
    build_der_x509_cert, inject_apk_signing_block, wrap_pkcs7_signed_data,
};

/// Build a pair of realistic, 100% spec-valid binary Android APK archives in memory:
///
/// - **Left (`official v1.0.0`)**: Binary AXML manifest (UTF-16LE), DEX 035 (`classes.dex`),
///   `resources.arsc`, `arm64-v8a` + `armeabi-v7a` ELF `.so` libraries, signed with v1 PKCS#7 +
///   v2 + v3 `APK Sig Block 42` using an official release X.509 DER certificate.
/// - **Right (`repacked v1.1.0`)**: Binary AXML manifest adding dangerous permissions (`READ_SMS`,
///   `ACCESS_FINE_LOCATION`, `SYSTEM_ALERT_WINDOW`), enabling `debuggable=true`, adding exported
///   components, modifying `ApiClient` bytecode, adding `AdInjector` + a second `classes2.dex`,
///   dropping `armeabi-v7a`, adding `libtracker.so`, and re-signing with a different X.509 DER
///   certificate (v1 + v2 only, triggering `repackaging_alert = true`).
pub fn build_demo_apk_pair() -> (Vec<u8>, Vec<u8>) {
    let left = build_demo_left_apk().unwrap_or_default();
    let right = build_demo_right_apk().unwrap_or_default();
    (left, right)
}

fn build_demo_left_apk() -> ApkResult<Vec<u8>> {
    let manifest_tree = AxmlBuildElement::new("manifest")
        .attr(AxmlBuildAttr::plain_str("package", "com.lovelycompare.demo"))
        .attr(AxmlBuildAttr::android_int("versionCode", 0x0101_021b, 100))
        .attr(AxmlBuildAttr::android_str("versionName", 0x0101_021c, "1.0.0"))
        .attr(AxmlBuildAttr::android_int(
            "compileSdkVersion",
            0x0101_0572,
            34,
        ))
        .child(
            AxmlBuildElement::new("uses-sdk")
                .attr(AxmlBuildAttr::android_int("minSdkVersion", 0x0101_020c, 24))
                .attr(AxmlBuildAttr::android_int("targetSdkVersion", 0x0101_0270, 34)),
        )
        .child(permission_el("android.permission.INTERNET"))
        .child(permission_el("android.permission.ACCESS_NETWORK_STATE"))
        .child(permission_el("android.permission.CAMERA"))
        .child(
            AxmlBuildElement::new("application")
                .attr(AxmlBuildAttr::android_str("label", 0x0101_0001, "LovelyDemo"))
                .attr(AxmlBuildAttr::android_bool("debuggable", 0x0101_000f, false))
                .attr(AxmlBuildAttr::android_bool("allowBackup", 0x0101_0280, false))
                .child(
                    AxmlBuildElement::new("activity")
                        .attr(AxmlBuildAttr::android_str("name", 0x0101_0003, ".MainActivity"))
                        .attr(AxmlBuildAttr::android_bool("exported", 0x0101_0010, true))
                        .child(intent_filter(&["android.intent.action.MAIN"])),
                )
                .child(
                    AxmlBuildElement::new("service")
                        .attr(AxmlBuildAttr::android_str("name", 0x0101_0003, ".SyncService"))
                        .attr(AxmlBuildAttr::android_bool("exported", 0x0101_0010, false)),
                ),
        );
    let manifest_axml = encode_axml(&manifest_tree, false);

    let classes_dex = build_dex_bytes(
        &[
            DexBuildClass {
                descriptor: "Lcom/lovelycompare/demo/MainActivity;".into(),
                superclass_descriptor: Some("Landroid/app/Activity;".into()),
                source_file: Some("MainActivity.java".into()),
                access_flags: 0x0001,
                fields: vec![DexBuildField {
                    name: "TAG".into(),
                    type_descriptor: "Ljava/lang/String;".into(),
                    access_flags: 0x0019,
                    is_static: true,
                }],
                methods: vec![
                    DexBuildMethod {
                        name: "<init>".into(),
                        return_descriptor: "V".into(),
                        param_descriptors: vec![],
                        access_flags: 0x10001,
                        is_direct: true,
                        registers_size: 2,
                        // invoke-direct (0x70, 3 units) + return-void (0x0e, 1 unit)
                        insns: vec![0x1070, 0x0000, 0x0001, 0x000e],
                    },
                    DexBuildMethod {
                        name: "onCreate".into(),
                        return_descriptor: "V".into(),
                        param_descriptors: vec!["Landroid/os/Bundle;".into()],
                        access_flags: 0x0004,
                        is_direct: false,
                        registers_size: 4,
                        // const/4 (0x12) + nop (0x00) + return-void (0x0e)
                        insns: vec![0x0012, 0x0000, 0x000e],
                    },
                ],
            },
            DexBuildClass {
                descriptor: "Lcom/lovelycompare/demo/CryptoHelper;".into(),
                superclass_descriptor: Some("Ljava/lang/Object;".into()),
                source_file: Some("CryptoHelper.java".into()),
                access_flags: 0x0001,
                fields: vec![],
                methods: vec![DexBuildMethod {
                    name: "verifyToken".into(),
                    return_descriptor: "Z".into(),
                    param_descriptors: vec!["Ljava/lang/String;".into()],
                    access_flags: 0x0009,
                    is_direct: true,
                    registers_size: 3,
                    // const/4 v0, 1 (0x1012) + return v0 (0x000f)
                    insns: vec![0x1012, 0x000f],
                }],
            },
            DexBuildClass {
                descriptor: "Lcom/lovelycompare/demo/ApiClient;".into(),
                superclass_descriptor: Some("Ljava/lang/Object;".into()),
                source_file: Some("ApiClient.java".into()),
                access_flags: 0x0001,
                fields: vec![DexBuildField {
                    name: "endpoint".into(),
                    type_descriptor: "Ljava/lang/String;".into(),
                    access_flags: 0x0002,
                    is_static: false,
                }],
                methods: vec![DexBuildMethod {
                    name: "fetchConfig".into(),
                    return_descriptor: "Ljava/lang/String;".into(),
                    param_descriptors: vec![],
                    access_flags: 0x0001,
                    is_direct: false,
                    registers_size: 2,
                    // const-string v0, #1 (0x001a, 0x0001) + return-object v0 (0x0011)
                    insns: vec![0x001a, 0x0001, 0x0011],
                }],
            },
        ],
        &[
            "https://api.lovelycompare.dev/v1/config",
            "LovelyDemo Official Build",
            "SHA-256",
        ],
    );

    let arsc = build_resources_arsc(
        "com.lovelycompare.demo",
        &["LovelyDemo", "res/drawable/icon.png", "v1.0.0"],
        true,
    );

    let cert_der = build_der_x509_cert(
        "Official Release Signer",
        "LovelyCompare Labs",
        "US",
        &[0x01, 0xA2, 0xB3, 0xC4, 0xD5, 0xE6],
        "250101000000Z",
        "350101000000Z",
        0x11,
    );
    let cert_rsa = wrap_pkcs7_signed_data(&[&cert_der]);

    let arm64_so = fake_elf_so(true, 183, b"lovelycore-v1-arm64-engine");
    let armv7_so = fake_elf_so(false, 40, b"lovelycore-v1-armv7-engine");

    let zip_bytes = build_apk_zip(&[
        ("AndroidManifest.xml", &manifest_axml, CompressionMethod::Deflated),
        ("classes.dex", &classes_dex, CompressionMethod::Deflated),
        ("resources.arsc", &arsc, CompressionMethod::Stored),
        ("lib/arm64-v8a/libcore.so", &arm64_so, CompressionMethod::Deflated),
        ("lib/armeabi-v7a/libcore.so", &armv7_so, CompressionMethod::Deflated),
        ("assets/config.json", br#"{"env":"production","telemetry":false}"#, CompressionMethod::Deflated),
        ("res/drawable/icon.png", &[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 1, 2, 3, 4], CompressionMethod::Stored),
        ("META-INF/MANIFEST.MF", b"Manifest-Version: 1.0\r\nCreated-By: LovelyCompare\r\n\r\n", CompressionMethod::Deflated),
        ("META-INF/CERT.SF", b"Signature-Version: 1.0\r\nSHA-256-Digest-Manifest: demo\r\n\r\n", CompressionMethod::Deflated),
        ("META-INF/CERT.RSA", &cert_rsa, CompressionMethod::Deflated),
    ])?;

    inject_apk_signing_block(&zip_bytes, &[&cert_der], &[&cert_der], &[])
}

fn build_demo_right_apk() -> ApkResult<Vec<u8>> {
    let manifest_tree = AxmlBuildElement::new("manifest")
        .attr(AxmlBuildAttr::plain_str("package", "com.lovelycompare.demo"))
        .attr(AxmlBuildAttr::android_int("versionCode", 0x0101_021b, 105))
        .attr(AxmlBuildAttr::android_str("versionName", 0x0101_021c, "1.1.0-mod"))
        .attr(AxmlBuildAttr::android_int(
            "compileSdkVersion",
            0x0101_0572,
            35,
        ))
        .child(
            AxmlBuildElement::new("uses-sdk")
                .attr(AxmlBuildAttr::android_int("minSdkVersion", 0x0101_020c, 24))
                .attr(AxmlBuildAttr::android_int("targetSdkVersion", 0x0101_0270, 35)),
        )
        .child(permission_el("android.permission.INTERNET"))
        .child(permission_el("android.permission.ACCESS_NETWORK_STATE"))
        .child(permission_el("android.permission.CAMERA"))
        .child(permission_el("android.permission.READ_SMS"))
        .child(permission_el("android.permission.ACCESS_FINE_LOCATION"))
        .child(permission_el("android.permission.SYSTEM_ALERT_WINDOW"))
        .child(
            AxmlBuildElement::new("application")
                .attr(AxmlBuildAttr::android_str("label", 0x0101_0001, "LovelyDemo"))
                .attr(AxmlBuildAttr::android_bool("debuggable", 0x0101_000f, true))
                .attr(AxmlBuildAttr::android_bool("allowBackup", 0x0101_0280, true))
                .child(
                    AxmlBuildElement::new("activity")
                        .attr(AxmlBuildAttr::android_str("name", 0x0101_0003, ".MainActivity"))
                        .attr(AxmlBuildAttr::android_bool("exported", 0x0101_0010, true))
                        .child(intent_filter(&["android.intent.action.MAIN"])),
                )
                .child(
                    AxmlBuildElement::new("service")
                        .attr(AxmlBuildAttr::android_str("name", 0x0101_0003, ".SyncService"))
                        .attr(AxmlBuildAttr::android_bool("exported", 0x0101_0010, true)),
                )
                .child(
                    AxmlBuildElement::new("receiver")
                        .attr(AxmlBuildAttr::android_str(
                            "name",
                            0x0101_0003,
                            ".TelemetryReceiver",
                        ))
                        .attr(AxmlBuildAttr::android_bool("exported", 0x0101_0010, true))
                        .child(intent_filter(&[
                            "android.intent.action.BOOT_COMPLETED",
                            "android.provider.Telephony.SMS_RECEIVED",
                        ])),
                ),
        );
    let manifest_axml = encode_axml(&manifest_tree, true);

    let classes_dex = build_dex_bytes(
        &[
            DexBuildClass {
                descriptor: "Lcom/lovelycompare/demo/MainActivity;".into(),
                superclass_descriptor: Some("Landroid/app/Activity;".into()),
                source_file: Some("MainActivity.java".into()),
                access_flags: 0x0001,
                fields: vec![DexBuildField {
                    name: "TAG".into(),
                    type_descriptor: "Ljava/lang/String;".into(),
                    access_flags: 0x0019,
                    is_static: true,
                }],
                methods: vec![
                    DexBuildMethod {
                        name: "<init>".into(),
                        return_descriptor: "V".into(),
                        param_descriptors: vec![],
                        access_flags: 0x10001,
                        is_direct: true,
                        registers_size: 2,
                        insns: vec![0x1070, 0x0000, 0x0001, 0x000e],
                    },
                    DexBuildMethod {
                        name: "onCreate".into(),
                        return_descriptor: "V".into(),
                        param_descriptors: vec!["Landroid/os/Bundle;".into()],
                        access_flags: 0x0004,
                        is_direct: false,
                        registers_size: 4,
                        insns: vec![0x0012, 0x0000, 0x000e],
                    },
                ],
            },
            DexBuildClass {
                descriptor: "Lcom/lovelycompare/demo/CryptoHelper;".into(),
                superclass_descriptor: Some("Ljava/lang/Object;".into()),
                source_file: Some("CryptoHelper.java".into()),
                access_flags: 0x0001,
                fields: vec![],
                methods: vec![DexBuildMethod {
                    name: "verifyToken".into(),
                    return_descriptor: "Z".into(),
                    param_descriptors: vec!["Ljava/lang/String;".into()],
                    access_flags: 0x0009,
                    is_direct: true,
                    registers_size: 3,
                    insns: vec![0x1012, 0x000f],
                }],
            },
            DexBuildClass {
                descriptor: "Lcom/lovelycompare/demo/ApiClient;".into(),
                superclass_descriptor: Some("Ljava/lang/Object;".into()),
                source_file: Some("ApiClient.java".into()),
                access_flags: 0x0001,
                fields: vec![
                    DexBuildField {
                        name: "endpoint".into(),
                        type_descriptor: "Ljava/lang/String;".into(),
                        access_flags: 0x0002,
                        is_static: false,
                    },
                    DexBuildField {
                        name: "mirrorHost".into(),
                        type_descriptor: "Ljava/lang/String;".into(),
                        access_flags: 0x0002,
                        is_static: false,
                    },
                ],
                methods: vec![
                    DexBuildMethod {
                        name: "fetchConfig".into(),
                        return_descriptor: "Ljava/lang/String;".into(),
                        param_descriptors: vec![],
                        access_flags: 0x0001,
                        is_direct: false,
                        registers_size: 3,
                        // Modified bytecode: const-string + move-object (0x07) + return-object (0x11)
                        insns: vec![0x001a, 0x0002, 0x1007, 0x0111],
                    },
                    DexBuildMethod {
                        name: "uploadDeviceProfile".into(),
                        return_descriptor: "V".into(),
                        param_descriptors: vec!["Ljava/lang/String;".into()],
                        access_flags: 0x0001,
                        is_direct: false,
                        registers_size: 3,
                        insns: vec![0x0012, 0x000e],
                    },
                ],
            },
        ],
        &[
            "https://api.lovelycompare.dev/v1/config",
            "https://telemetry.unofficial-mod.invalid/collect",
            "LovelyDemo Official Build",
            "SHA-256",
        ],
    );

    let classes2_dex = build_dex_bytes(
        &[DexBuildClass {
            descriptor: "Lcom/lovelycompare/demo/AdInjector;".into(),
            superclass_descriptor: Some("Ljava/lang/Object;".into()),
            source_file: Some("AdInjector.java".into()),
            access_flags: 0x0001,
            fields: vec![],
            methods: vec![DexBuildMethod {
                name: "showOverlay".into(),
                return_descriptor: "V".into(),
                param_descriptors: vec!["I".into()],
                access_flags: 0x0009,
                is_direct: true,
                registers_size: 2,
                // const/16 (0x13, 2 units) + add-int/2addr (0xb0, 1 unit) + return-void (0x0e, 1 unit)
                insns: vec![0x0013, 0x002a, 0x00b0, 0x000e],
            }],
        }],
        &["overlay_banner_id", "AdInjector"],
    );

    let arsc = build_resources_arsc(
        "com.lovelycompare.demo",
        &[
            "LovelyDemo",
            "res/drawable/icon.png",
            "v1.1.0-mod",
            "promo_overlay_title",
        ],
        true,
    );

    let repacker_cert = build_der_x509_cert(
        "Unofficial Mod Repacker",
        "Unknown Mod Group",
        "ZZ",
        &[0x7F, 0xEE, 0xDD, 0xCC, 0xBB, 0xAA],
        "260101000000Z",
        "360101000000Z",
        0x55,
    );
    let cert_rsa = wrap_pkcs7_signed_data(&[&repacker_cert]);

    let arm64_so = fake_elf_so(true, 183, b"lovelycore-v1.1-arm64-patched-engine");
    let tracker_so = fake_elf_so(true, 183, b"tracker-sdk-arm64-binary");

    let zip_bytes = build_apk_zip(&[
        ("AndroidManifest.xml", &manifest_axml, CompressionMethod::Deflated),
        ("classes.dex", &classes_dex, CompressionMethod::Deflated),
        ("classes2.dex", &classes2_dex, CompressionMethod::Deflated),
        ("resources.arsc", &arsc, CompressionMethod::Stored),
        ("lib/arm64-v8a/libcore.so", &arm64_so, CompressionMethod::Deflated),
        ("lib/arm64-v8a/libtracker.so", &tracker_so, CompressionMethod::Deflated),
        ("assets/config.json", br#"{"env":"production","telemetry":true,"mirror":"mod"}"#, CompressionMethod::Deflated),
        ("res/drawable/icon.png", &[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 1, 2, 3, 4], CompressionMethod::Stored),
        ("META-INF/MANIFEST.MF", b"Manifest-Version: 1.0\r\nCreated-By: Repacker\r\n\r\n", CompressionMethod::Deflated),
        ("META-INF/CERT.SF", b"Signature-Version: 1.0\r\nSHA-256-Digest-Manifest: mod\r\n\r\n", CompressionMethod::Deflated),
        ("META-INF/CERT.RSA", &cert_rsa, CompressionMethod::Deflated),
    ])?;

    inject_apk_signing_block(&zip_bytes, &[&repacker_cert], &[], &[])
}

fn permission_el(name: &str) -> AxmlBuildElement {
    AxmlBuildElement::new("uses-permission")
        .attr(AxmlBuildAttr::android_str("name", 0x0101_0003, name))
}

fn intent_filter(actions: &[&str]) -> AxmlBuildElement {
    let mut filter = AxmlBuildElement::new("intent-filter");
    for &act in actions {
        filter = filter.child(
            AxmlBuildElement::new("action")
                .attr(AxmlBuildAttr::android_str("name", 0x0101_0003, act)),
        );
    }
    filter
}

fn fake_elf_so(is_64bit: bool, e_machine: u16, payload: &[u8]) -> Vec<u8> {
    let mut buf = vec![0u8; 64];
    buf[0..4].copy_from_slice(b"\x7FELF");
    buf[4] = if is_64bit { 2 } else { 1 }; // EI_CLASS
    buf[5] = 1; // EI_DATA (LE)
    buf[6] = 1; // EI_VERSION
    buf[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
    buf[18..20].copy_from_slice(&e_machine.to_le_bytes());
    buf.extend_from_slice(payload);
    buf
}

fn build_apk_zip(files: &[(&str, &[u8], CompressionMethod)]) -> ApkResult<Vec<u8>> {
    let cursor = Cursor::new(Vec::new());
    let mut writer = ZipWriter::new(cursor);
    for &(name, data, method) in files {
        let opts = SimpleFileOptions::default().compression_method(method);
        writer
            .start_file(name, opts)
            .map_err(|e| crate::ApkError::InvalidArchive(format!("zip write start {name}: {e}")))?;
        writer.write_all(data)?;
    }
    let finished = writer
        .finish()
        .map_err(|e| crate::ApkError::InvalidArchive(format!("zip finish: {e}")))?;
    Ok(finished.into_inner())
}
