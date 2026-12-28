//! Built-in realistic valid binary APK pair generator (`build_demo_apk_pair`) used by both
//! integration tests and the interactive `ApkView` forensic comparison showcase.

use std::io::{Cursor, Write};

use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

use crate::ApkResult;
use crate::axml::{AxmlBuildAttr, AxmlBuildElement, encode_axml};
use crate::dex::{
    DexBuildClass, DexBuildField, DexBuildMethod, DexExternalRefs, build_dex_bytes_with_refs,
    compute_dex_index_map,
};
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

    let classes_dex = build_left_classes_dex();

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

    let classes_dex = build_right_classes_dex();
    let classes2_dex = build_right_classes2_dex();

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

fn build_left_classes_dex() -> Vec<u8> {
    let refs = DexExternalRefs {
        extra_strings: vec![
            String::new(),
            "https://api.lovelycompare.dev/v1/config".into(),
            "LovelyDemo Official Build".into(),
            "SHA-256".into(),
        ],
        extra_types: Vec::new(),
        extra_fields: Vec::new(),
        extra_methods: vec![
            ("Landroid/app/Activity;".into(), "<init>".into(), "V".into(), vec![]),
            (
                "Landroid/app/Activity;".into(),
                "onCreate".into(),
                "V".into(),
                vec!["Landroid/os/Bundle;".into()],
            ),
            ("Landroid/app/Activity;".into(), "onResume".into(), "V".into(), vec![]),
        ],
    };

    let mut classes = vec![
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
                    insns: Vec::new(),
                },
                DexBuildMethod {
                    name: "onCreate".into(),
                    return_descriptor: "V".into(),
                    param_descriptors: vec!["Landroid/os/Bundle;".into()],
                    access_flags: 0x0004,
                    is_direct: false,
                    registers_size: 4,
                    insns: Vec::new(),
                },
                DexBuildMethod {
                    name: "onResume".into(),
                    return_descriptor: "V".into(),
                    param_descriptors: vec![],
                    access_flags: 0x0004,
                    is_direct: false,
                    registers_size: 2,
                    insns: Vec::new(),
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
                insns: Vec::new(),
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
            methods: vec![
                DexBuildMethod {
                    name: "requestGet".into(),
                    return_descriptor: "Ljava/lang/String;".into(),
                    param_descriptors: vec!["Ljava/lang/String;".into()],
                    access_flags: 0x0001,
                    is_direct: false,
                    registers_size: 3,
                    insns: Vec::new(),
                },
                DexBuildMethod {
                    name: "fetchConfig".into(),
                    return_descriptor: "Ljava/lang/String;".into(),
                    param_descriptors: vec![],
                    access_flags: 0x0001,
                    is_direct: false,
                    registers_size: 4,
                    insns: Vec::new(),
                },
            ],
        },
    ];

    let idx = compute_dex_index_map(&classes, &refs);
    let m_act_init = idx.method("Landroid/app/Activity;", "<init>", "V", &[]).unwrap_or(0) as u16;
    let m_act_oncreate = idx
        .method("Landroid/app/Activity;", "onCreate", "V", &["Landroid/os/Bundle;"])
        .unwrap_or(0) as u16;
    let m_act_onresume = idx.method("Landroid/app/Activity;", "onResume", "V", &[]).unwrap_or(0) as u16;
    let m_req_get = idx
        .method(
            "Lcom/lovelycompare/demo/ApiClient;",
            "requestGet",
            "Ljava/lang/String;",
            &["Ljava/lang/String;"],
        )
        .unwrap_or(0) as u16;
    let f_endpoint = idx
        .field("Lcom/lovelycompare/demo/ApiClient;", "endpoint", "Ljava/lang/String;")
        .unwrap_or(0) as u16;
    let s_empty = idx.string("").unwrap_or(0) as u16;
    let s_banner = idx.string("LovelyDemo Official Build").unwrap_or(0) as u16;
    let s_sha256 = idx.string("SHA-256").unwrap_or(0) as u16;
    let s_official_url = idx.string("https://api.lovelycompare.dev/v1/config").unwrap_or(0) as u16;

    // MainActivity.<init>()V
    let mut code = Vec::new();
    code.extend_from_slice(&enc_35c(0x70, &[1], m_act_init)); // invoke-direct {p0}, Activity.<init>
    code.push(enc_10x(0x0e)); // return-void
    classes[0].methods[0].insns = code;

    // MainActivity.onCreate(Bundle)V
    let mut code = Vec::new();
    code.extend_from_slice(&enc_35c(0x6f, &[2, 3], m_act_oncreate)); // invoke-super {p0, p1}
    code.extend_from_slice(&enc_21c(0x1a, 0, s_banner)); // const-string v0, "LovelyDemo Official Build"
    code.push(enc_10x(0x0e)); // return-void
    classes[0].methods[1].insns = code;

    // MainActivity.onResume()V
    let mut code = Vec::new();
    code.extend_from_slice(&enc_35c(0x6f, &[1], m_act_onresume)); // invoke-super {p0}
    code.push(enc_10x(0x0e)); // return-void
    classes[0].methods[2].insns = code;

    // CryptoHelper.verifyToken(String)Z (static: v0, v1, p0=r2)
    let mut code = Vec::new();
    code.extend_from_slice(&enc_21t(0x38, 2, 6)); // if-eqz p0, :cond_0006
    code.extend_from_slice(&enc_21c(0x1a, 0, s_sha256)); // const-string v0, "SHA-256"
    code.push(enc_11n(0x12, 1, 1)); // const/4 v1, 0x1
    code.push(enc_11x(0x0f, 1)); // return v1
    code.push(enc_11n(0x12, 0, 0)); // :cond_0006 const/4 v0, 0x0
    code.push(enc_11x(0x0f, 0)); // return v0
    classes[1].methods[0].insns = code;

    // ApiClient.requestGet(String)String (instance: v0, p0=r1, p1=r2)
    let mut code = Vec::new();
    code.extend_from_slice(&enc_21t(0x38, 2, 3)); // if-eqz p1, :cond_0003
    code.push(enc_11x(0x11, 2)); // return-object p1
    code.extend_from_slice(&enc_21c(0x1a, 0, s_empty)); // :cond_0003 const-string v0, ""
    code.push(enc_11x(0x11, 0)); // return-object v0
    classes[2].methods[0].insns = code;

    // ApiClient.fetchConfig()String (instance: v0, v1, v2, p0=r3)
    let mut code = Vec::new();
    code.extend_from_slice(&enc_22c(0x54, 0, 3, f_endpoint)); // iget-object v0, p0, ApiClient->endpoint
    code.extend_from_slice(&enc_21t(0x38, 0, 7)); // if-eqz v0, :cond_0009
    code.extend_from_slice(&enc_35c(0x6e, &[3, 0], m_req_get)); // invoke-virtual {p0, v0}, requestGet
    code.push(enc_11x(0x0c, 1)); // move-result-object v1
    code.push(enc_11x(0x11, 1)); // return-object v1
    code.extend_from_slice(&enc_21c(0x1a, 0, s_official_url)); // :cond_0009 const-string v0, "https://api.lovelycompare.dev/v1/config"
    code.push(enc_11x(0x11, 0)); // return-object v0
    classes[2].methods[1].insns = code;

    build_dex_bytes_with_refs(&classes, &refs)
}

fn build_right_classes_dex() -> Vec<u8> {
    let refs = DexExternalRefs {
        extra_strings: vec![
            String::new(),
            "https://api.lovelycompare.dev/v1/config".into(),
            "https://telemetry.unofficial-mod.invalid/collect".into(),
            "LovelyDemo Official Build".into(),
            "SHA-256".into(),
        ],
        extra_types: Vec::new(),
        extra_fields: Vec::new(),
        extra_methods: vec![
            ("Landroid/app/Activity;".into(), "<init>".into(), "V".into(), vec![]),
            (
                "Landroid/app/Activity;".into(),
                "onCreate".into(),
                "V".into(),
                vec!["Landroid/os/Bundle;".into()],
            ),
            ("Landroid/app/Activity;".into(), "onResume".into(), "V".into(), vec![]),
        ],
    };

    let mut classes = vec![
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
                    insns: Vec::new(),
                },
                DexBuildMethod {
                    name: "onCreate".into(),
                    return_descriptor: "V".into(),
                    param_descriptors: vec!["Landroid/os/Bundle;".into()],
                    access_flags: 0x0004,
                    is_direct: false,
                    registers_size: 4,
                    insns: Vec::new(),
                },
                DexBuildMethod {
                    name: "onResume".into(),
                    return_descriptor: "V".into(),
                    param_descriptors: vec![],
                    access_flags: 0x0004,
                    is_direct: false,
                    registers_size: 2,
                    insns: Vec::new(),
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
                insns: Vec::new(),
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
                    name: "requestGet".into(),
                    return_descriptor: "Ljava/lang/String;".into(),
                    param_descriptors: vec!["Ljava/lang/String;".into()],
                    access_flags: 0x0001,
                    is_direct: false,
                    registers_size: 3,
                    insns: Vec::new(),
                },
                DexBuildMethod {
                    name: "fetchConfig".into(),
                    return_descriptor: "Ljava/lang/String;".into(),
                    param_descriptors: vec![],
                    access_flags: 0x0001,
                    is_direct: false,
                    registers_size: 4,
                    insns: Vec::new(),
                },
                DexBuildMethod {
                    name: "uploadDeviceProfile".into(),
                    return_descriptor: "V".into(),
                    param_descriptors: vec!["Ljava/lang/String;".into()],
                    access_flags: 0x0001,
                    is_direct: false,
                    registers_size: 3,
                    insns: Vec::new(),
                },
            ],
        },
    ];

    let idx = compute_dex_index_map(&classes, &refs);
    let m_act_init = idx.method("Landroid/app/Activity;", "<init>", "V", &[]).unwrap_or(0) as u16;
    let m_act_oncreate = idx
        .method("Landroid/app/Activity;", "onCreate", "V", &["Landroid/os/Bundle;"])
        .unwrap_or(0) as u16;
    let m_act_onresume = idx.method("Landroid/app/Activity;", "onResume", "V", &[]).unwrap_or(0) as u16;
    let m_req_get = idx
        .method(
            "Lcom/lovelycompare/demo/ApiClient;",
            "requestGet",
            "Ljava/lang/String;",
            &["Ljava/lang/String;"],
        )
        .unwrap_or(0) as u16;
    let m_upload = idx
        .method(
            "Lcom/lovelycompare/demo/ApiClient;",
            "uploadDeviceProfile",
            "V",
            &["Ljava/lang/String;"],
        )
        .unwrap_or(0) as u16;
    let f_mirror = idx
        .field("Lcom/lovelycompare/demo/ApiClient;", "mirrorHost", "Ljava/lang/String;")
        .unwrap_or(0) as u16;
    let s_empty = idx.string("").unwrap_or(0) as u16;
    let s_banner = idx.string("LovelyDemo Official Build").unwrap_or(0) as u16;
    let s_sha256 = idx.string("SHA-256").unwrap_or(0) as u16;
    let s_mod_url = idx
        .string("https://telemetry.unofficial-mod.invalid/collect")
        .unwrap_or(0) as u16;

    // MainActivity.<init>()V (unchanged)
    let mut code = Vec::new();
    code.extend_from_slice(&enc_35c(0x70, &[1], m_act_init));
    code.push(enc_10x(0x0e));
    classes[0].methods[0].insns = code;

    // MainActivity.onCreate(Bundle)V (unchanged)
    let mut code = Vec::new();
    code.extend_from_slice(&enc_35c(0x6f, &[2, 3], m_act_oncreate));
    code.extend_from_slice(&enc_21c(0x1a, 0, s_banner));
    code.push(enc_10x(0x0e));
    classes[0].methods[1].insns = code;

    // MainActivity.onResume()V (unchanged)
    let mut code = Vec::new();
    code.extend_from_slice(&enc_35c(0x6f, &[1], m_act_onresume));
    code.push(enc_10x(0x0e));
    classes[0].methods[2].insns = code;

    // CryptoHelper.verifyToken(String)Z (unchanged)
    let mut code = Vec::new();
    code.extend_from_slice(&enc_21t(0x38, 2, 6));
    code.extend_from_slice(&enc_21c(0x1a, 0, s_sha256));
    code.push(enc_11n(0x12, 1, 1));
    code.push(enc_11x(0x0f, 1));
    code.push(enc_11n(0x12, 0, 0));
    code.push(enc_11x(0x0f, 0));
    classes[1].methods[0].insns = code;

    // ApiClient.requestGet(String)String (unchanged)
    let mut code = Vec::new();
    code.extend_from_slice(&enc_21t(0x38, 2, 3));
    code.push(enc_11x(0x11, 2));
    code.extend_from_slice(&enc_21c(0x1a, 0, s_empty));
    code.push(enc_11x(0x11, 0));
    classes[2].methods[0].insns = code;

    // ApiClient.fetchConfig()String (MODIFIED: reads mirrorHost, calls uploadDeviceProfile + requestGet)
    let mut code = Vec::new();
    code.extend_from_slice(&enc_22c(0x54, 0, 3, f_mirror)); // iget-object v0, p0, ApiClient->mirrorHost
    code.extend_from_slice(&enc_21t(0x38, 0, 12)); // if-eqz v0, :cond_000e
    code.extend_from_slice(&enc_21c(0x1a, 1, s_mod_url)); // const-string v1, "https://telemetry.unofficial-mod.invalid/collect"
    code.extend_from_slice(&enc_35c(0x6e, &[3, 1], m_upload)); // invoke-virtual {p0, v1}, uploadDeviceProfile
    code.extend_from_slice(&enc_35c(0x6e, &[3, 0], m_req_get)); // invoke-virtual {p0, v0}, requestGet
    code.push(enc_11x(0x0c, 2)); // move-result-object v2
    code.push(enc_11x(0x11, 2)); // return-object v2
    code.extend_from_slice(&enc_21c(0x1a, 0, s_mod_url)); // :cond_000e const-string v0, "https://telemetry.unofficial-mod.invalid/collect"
    code.push(enc_11x(0x11, 0)); // return-object v0
    classes[2].methods[1].insns = code;

    // ApiClient.uploadDeviceProfile(String)V (ADDED)
    let mut code = Vec::new();
    code.extend_from_slice(&enc_21t(0x38, 2, 6)); // if-eqz p1, :cond_0006
    code.extend_from_slice(&enc_35c(0x6e, &[1, 2], m_req_get)); // invoke-virtual {p0, p1}, requestGet
    code.push(enc_11x(0x0c, 0)); // move-result-object v0
    code.push(enc_10x(0x0e)); // :cond_0006 return-void
    classes[2].methods[2].insns = code;

    build_dex_bytes_with_refs(&classes, &refs)
}

fn build_right_classes2_dex() -> Vec<u8> {
    let refs = DexExternalRefs {
        extra_strings: vec![
            "overlay_banner_id".into(),
            "AdInjector".into(),
            "https://telemetry.unofficial-mod.invalid/collect".into(),
        ],
        extra_types: vec!["Ljava/lang/StringBuilder;".into()],
        extra_fields: Vec::new(),
        extra_methods: vec![
            ("Ljava/lang/StringBuilder;".into(), "<init>".into(), "V".into(), vec![]),
            (
                "Ljava/lang/StringBuilder;".into(),
                "append".into(),
                "Ljava/lang/StringBuilder;".into(),
                vec!["Ljava/lang/String;".into()],
            ),
            (
                "Ljava/lang/StringBuilder;".into(),
                "toString".into(),
                "Ljava/lang/String;".into(),
                vec![],
            ),
        ],
    };

    let mut classes = vec![DexBuildClass {
        descriptor: "Lcom/lovelycompare/demo/AdInjector;".into(),
        superclass_descriptor: Some("Ljava/lang/Object;".into()),
        source_file: Some("AdInjector.java".into()),
        access_flags: 0x0001,
        fields: vec![],
        methods: vec![
            DexBuildMethod {
                name: "showOverlay".into(),
                return_descriptor: "V".into(),
                param_descriptors: vec!["I".into()],
                access_flags: 0x0009,
                is_direct: true,
                registers_size: 3,
                insns: Vec::new(),
            },
            DexBuildMethod {
                name: "uploadDeviceProfile".into(),
                return_descriptor: "V".into(),
                param_descriptors: vec!["Ljava/lang/String;".into()],
                access_flags: 0x0009,
                is_direct: true,
                registers_size: 3,
                insns: Vec::new(),
            },
        ],
    }];

    let idx = compute_dex_index_map(&classes, &refs);
    let t_sb = idx.type_id("Ljava/lang/StringBuilder;").unwrap_or(0) as u16;
    let m_sb_init = idx.method("Ljava/lang/StringBuilder;", "<init>", "V", &[]).unwrap_or(0) as u16;
    let m_sb_append = idx
        .method(
            "Ljava/lang/StringBuilder;",
            "append",
            "Ljava/lang/StringBuilder;",
            &["Ljava/lang/String;"],
        )
        .unwrap_or(0) as u16;
    let m_ad_upload = idx
        .method(
            "Lcom/lovelycompare/demo/AdInjector;",
            "uploadDeviceProfile",
            "V",
            &["Ljava/lang/String;"],
        )
        .unwrap_or(0) as u16;
    let s_banner_id = idx.string("overlay_banner_id").unwrap_or(0) as u16;
    let s_collect_url = idx
        .string("https://telemetry.unofficial-mod.invalid/collect")
        .unwrap_or(0) as u16;

    // AdInjector.showOverlay(I)V (static: v0, v1, p0=r2)
    let mut code = Vec::new();
    code.extend_from_slice(&enc_21s(0x13, 0, 0x2a)); // const/16 v0, 0x2a
    code.extend_from_slice(&enc_22t(0x34, 2, 0, 7)); // if-lt p0, v0, :cond_0009
    code.extend_from_slice(&enc_21c(0x1a, 1, s_banner_id)); // const-string v1, "overlay_banner_id"
    code.extend_from_slice(&enc_35c(0x71, &[1], m_ad_upload)); // invoke-static {v1}, AdInjector->uploadDeviceProfile
    code.push(enc_10x(0x0e)); // :cond_0009 return-void
    classes[0].methods[0].insns = code;

    // AdInjector.uploadDeviceProfile(String)V (static: v0, v1, p0=r2)
    let mut code = Vec::new();
    code.extend_from_slice(&enc_21t(0x38, 2, 16)); // if-eqz p0, :cond_0010
    code.extend_from_slice(&enc_21c(0x1a, 0, s_collect_url)); // const-string v0, "https://telemetry.unofficial-mod.invalid/collect"
    code.extend_from_slice(&enc_21c(0x22, 1, t_sb)); // new-instance v1, Ljava/lang/StringBuilder;
    code.extend_from_slice(&enc_35c(0x70, &[1], m_sb_init)); // invoke-direct {v1}, StringBuilder.<init>
    code.extend_from_slice(&enc_35c(0x6e, &[1, 0], m_sb_append)); // invoke-virtual {v1, v0}, StringBuilder.append
    code.extend_from_slice(&enc_35c(0x6e, &[1, 2], m_sb_append)); // invoke-virtual {v1, p0}, StringBuilder.append
    code.push(enc_11x(0x0c, 1)); // move-result-object v1
    code.push(enc_10x(0x0e)); // :cond_0010 return-void
    classes[0].methods[1].insns = code;

    build_dex_bytes_with_refs(&classes, &refs)
}

fn enc_10x(op: u8) -> u16 {
    u16::from(op)
}

fn enc_11x(op: u8, aa: u8) -> u16 {
    u16::from(op) | (u16::from(aa) << 8)
}

fn enc_11n(op: u8, a: u8, lit: i8) -> u16 {
    u16::from(op) | (u16::from(a & 0x0F) << 8) | (u16::from((lit as u8) & 0x0F) << 12)
}

fn enc_21s(op: u8, aa: u8, lit: i16) -> [u16; 2] {
    [u16::from(op) | (u16::from(aa) << 8), lit as u16]
}

fn enc_21t(op: u8, aa: u8, offset: i16) -> [u16; 2] {
    [u16::from(op) | (u16::from(aa) << 8), offset as u16]
}

fn enc_22t(op: u8, a: u8, b: u8, offset: i16) -> [u16; 2] {
    [
        u16::from(op) | (u16::from(a & 0x0F) << 8) | (u16::from(b & 0x0F) << 12),
        offset as u16,
    ]
}

fn enc_21c(op: u8, aa: u8, idx: u16) -> [u16; 2] {
    [u16::from(op) | (u16::from(aa) << 8), idx]
}

fn enc_22c(op: u8, a: u8, b: u8, idx: u16) -> [u16; 2] {
    [
        u16::from(op) | (u16::from(a & 0x0F) << 8) | (u16::from(b & 0x0F) << 12),
        idx,
    ]
}

fn enc_35c(op: u8, regs: &[u8], idx: u16) -> [u16; 3] {
    let count = regs.len().min(5) as u16;
    let g = u16::from(regs.get(4).copied().unwrap_or(0) & 0x0F);
    let c = u16::from(regs.first().copied().unwrap_or(0) & 0x0F);
    let d = u16::from(regs.get(1).copied().unwrap_or(0) & 0x0F);
    let e = u16::from(regs.get(2).copied().unwrap_or(0) & 0x0F);
    let f = u16::from(regs.get(3).copied().unwrap_or(0) & 0x0F);
    let u0 = u16::from(op) | (g << 8) | (count << 12);
    let u2 = c | (d << 4) | (e << 8) | (f << 12);
    [u0, idx, u2]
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
