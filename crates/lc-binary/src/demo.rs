//! Built-in realistic, 100% spec-valid binary & package demo fixture generators used by both
//! integration tests and the interactive `BinaryView` instant forensic showcase:
//!
//! - [`build_demo_elf_pair`] — valid ELF64 x86_64 shared objects with sections, high-entropy packed
//!   section delta, `DT_NEEDED`, `DT_RUNPATH`, dynamic symbols, ELF mitigations, and IOC strings.
//! - [`build_demo_jar_pair`] — valid Java `.jar`/`.war` ZIP archives with `META-INF/MANIFEST.MF`,
//!   `0xCAFEBABE` `.class` bytecode version upgrades (Java 17 -> Java 21), embedded libs, and IOCs.
//! - [`build_demo_ipa_pair`] — valid iOS `.ipa` ZIP archives with binary `Info.plist`, CMS-wrapped
//!   `embedded.mobileprovision` (TeamID, Entitlements, ProvisionedDevices), and real ARM64 Mach-O
//!   executables.
//! - [`build_demo_pe_pair`] — valid Windows PE32+ x64 executables with imports, exports,
//!   Authenticode Security Directory (embedded X.509 DER cert), `RT_VERSION` `VS_FIXEDFILEINFO` +
//!   `StringFileInfo`, and a high-entropy packed section delta.

use std::io::{Cursor, Write};

use plist::{Date as PlistDate, Dictionary as PlistDict, Value as PlistValue};
use sha2::Digest as _;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

/// Generate a deterministic high-entropy pseudorandom byte stream (~7.95 bits/byte Shannon entropy)
/// using chained SHA-256 blocks — zero external RNG crate needed.
pub(crate) fn deterministic_high_entropy_bytes(seed: &[u8], len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    let mut counter: u64 = 0;
    while out.len() < len {
        let mut hasher = sha2::Sha256::new();
        hasher.update(seed);
        hasher.update(counter.to_le_bytes());
        let block = hasher.finalize();
        let take = (len - out.len()).min(block.len());
        out.extend_from_slice(&block[..take]);
        counter = counter.wrapping_add(1);
    }
    out
}

/// Build a realistic pair of valid ELF64 x86_64 shared objects (`libtelemetry_v1.so` vs
/// `libtelemetry_v2_packed.so`) demonstrating:
/// - Section size + Shannon entropy delta (newly added `.upx_payload` with entropy ~7.95 >= 7.0)
/// - `DT_NEEDED` dependency delta (`+libcurl.so.4`), `DT_RUNPATH` addition (`/tmp/plugins`)
/// - Dynamic symbol export/import diff (`+telemetry_exfil_beacon`, `-telemetry_version`, `-__stack_chk_fail`)
/// - Security mitigation regressions (NX stack weakened, Full RELRO -> None, Stack Canary removed)
/// - Added forensic IOC strings (C2 URL, IPv4, `/etc/passwd`)
pub fn build_demo_elf_pair() -> (Vec<u8>, Vec<u8>) {
    let left = build_synthetic_elf64(ElfSpec {
        soname: "libtelemetry.so.1",
        needed: &["libc.so.6", "libm.so.6"],
        runpath: None,
        exports: &["telemetry_init", "telemetry_flush", "telemetry_version"],
        imports: &["malloc", "free", "__stack_chk_fail"],
        rodata_strings: &[
            "LovelyCompare Telemetry Engine 1.0",
            "https://metrics.lovelycompare.dev/v1/health",
            "/var/log/telemetry.log",
        ],
        nx_stack: true,
        full_relro: true,
        packed_section: None,
    });

    let packed = deterministic_high_entropy_bytes(b"lc-binary-demo-elf-upx", 4096);
    let right = build_synthetic_elf64(ElfSpec {
        soname: "libtelemetry.so.1",
        needed: &["libc.so.6", "libm.so.6", "libcurl.so.4"],
        runpath: Some("/tmp/plugins"),
        exports: &["telemetry_init", "telemetry_flush", "telemetry_exfil_beacon"],
        imports: &["malloc", "free", "curl_easy_perform"],
        rodata_strings: &[
            "LovelyCompare Telemetry Engine 2.0",
            "https://metrics.lovelycompare.dev/v1/health",
            "https://c2.evil-beacon.example/collect",
            "185.220.101.42",
            "/etc/passwd",
        ],
        nx_stack: false,
        full_relro: false,
        packed_section: Some((".upx_payload", &packed)),
    });

    (left, right)
}

/// Build a realistic pair of valid Java `.jar` / `.war` archives (`service-core-1.0.jar` vs
/// `service-core-2.0.jar`) demonstrating:
/// - `META-INF/MANIFEST.MF` attribute diffs (`Implementation-Version`, `Created-By`, `Automatic-Module-Name`)
/// - Real `0xCAFEBABE` `.class` files upgrading from Java 17 (`61.0`) to Java 21 (`65.0`)
/// - Added, removed, and modified `.class` files + embedded `WEB-INF/lib/*.jar` dependency deltas
/// - Added forensic IOC URL string inside the new `.class` file
pub fn build_demo_jar_pair() -> (Vec<u8>, Vec<u8>) {
    let left_manifest = concat!(
        "Manifest-Version: 1.0\r\n",
        "Main-Class: com.lovelycompare.App\r\n",
        "Implementation-Title: LovelyCompare Core Service\r\n",
        "Implementation-Version: 1.0.0\r\n",
        "Bundle-SymbolicName: com.lovelycompare.core\r\n",
        "Created-By: 17.0.9 (Eclipse Adoptium)\r\n",
        "\r\n",
    );
    let right_manifest = concat!(
        "Manifest-Version: 1.0\r\n",
        "Main-Class: com.lovelycompare.App\r\n",
        "Implementation-Title: LovelyCompare Core Service\r\n",
        "Implementation-Version: 2.0.0\r\n",
        "Bundle-SymbolicName: com.lovelycompare.core\r\n",
        "Automatic-Module-Name: com.lovelycompare.core\r\n",
        "Created-By: 21.0.2 (Eclipse Adoptium)\r\n",
        "\r\n",
    );

    let left_entries: Vec<(&str, Vec<u8>)> = vec![
        ("META-INF/MANIFEST.MF", left_manifest.as_bytes().to_vec()),
        (
            "com/lovelycompare/App.class",
            build_synthetic_classfile(0, 61, b"com/lovelycompare/App\0https://api.lovelycompare.dev/v1"),
        ),
        (
            "com/lovelycompare/AuthService.class",
            build_synthetic_classfile(0, 61, b"com/lovelycompare/AuthService\0verifySessionV1"),
        ),
        (
            "com/lovelycompare/LegacyHelper.class",
            build_synthetic_classfile(0, 61, b"com/lovelycompare/LegacyHelper\0deprecatedHelper"),
        ),
        (
            "WEB-INF/lib/slf4j-api-2.0.9.jar",
            b"PK\x05\x06\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0".to_vec(),
        ),
    ];

    let right_entries: Vec<(&str, Vec<u8>)> = vec![
        ("META-INF/MANIFEST.MF", right_manifest.as_bytes().to_vec()),
        (
            "com/lovelycompare/App.class",
            build_synthetic_classfile(0, 65, b"com/lovelycompare/App\0https://api.lovelycompare.dev/v1"),
        ),
        (
            "com/lovelycompare/AuthService.class",
            build_synthetic_classfile(0, 65, b"com/lovelycompare/AuthService\0verifySessionV2_patched"),
        ),
        (
            "com/lovelycompare/RemoteExecFilter.class",
            build_synthetic_classfile(
                0,
                65,
                b"com/lovelycompare/RemoteExecFilter\0http://198.51.100.77:8080/stage2",
            ),
        ),
        (
            "WEB-INF/lib/slf4j-api-2.0.12.jar",
            b"PK\x05\x06\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0v12".to_vec(),
        ),
        (
            "WEB-INF/lib/commons-collections-3.2.1.jar",
            b"PK\x05\x06\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0cc321".to_vec(),
        ),
    ];

    (
        build_zip_bytes(&left_entries),
        build_zip_bytes(&right_entries),
    )
}

/// Build a realistic pair of valid iOS `.ipa` archives (`LovelyApp_1.0.ipa` vs `LovelyApp_1.1.ipa`)
/// demonstrating:
/// - Real Apple binary `Info.plist` (`bplist00`) diff: version bump, new `NS*UsageDescription`
///   privacy permissions, ATS `NSAllowsArbitraryLoads` security regression, new URL scheme
/// - Real CMS-framed `embedded.mobileprovision` diff: changed `TeamIdentifier`, `get-task-allow`
///   enabled, `ProvisionedDevices` count delta, `ExpirationDate`, and `DeveloperCertificates` SHA-256
/// - Real embedded 64-bit ARM64 Mach-O binary diff: added high-entropy packed section, added linked
///   dylib (`CoreLocation.framework`), removed `LC_CODE_SIGNATURE`, and added IOC URL string
pub fn build_demo_ipa_pair() -> (Vec<u8>, Vec<u8>) {
    let left_plist = build_ipa_info_plist_binary(
        "com.lovelycompare.ios",
        "LovelyApp",
        "1.0.0",
        "100",
        "15.0",
        false,
        &[("NSCameraUsageDescription", "Scan QR codes for pairing.")],
        &["lovelyapp"],
    );
    let right_plist = build_ipa_info_plist_binary(
        "com.lovelycompare.ios",
        "LovelyApp",
        "1.1.0",
        "110",
        "15.0",
        true,
        &[
            ("NSCameraUsageDescription", "Scan QR codes for pairing."),
            (
                "NSLocationAlwaysAndWhenInUseUsageDescription",
                "Continuous background location tracking.",
            ),
            (
                "NSContactsUsageDescription",
                "Upload address book contacts.",
            ),
        ],
        &["lovelyapp", "lovelyapp-debug"],
    );

    let left_prov = build_mobileprovision_bytes(
        "LovelyApp AppStore Release",
        "TEAM1234AB",
        "TEAM1234AB.com.lovelycompare.ios",
        "2027-01-01T00:00:00Z",
        false,
        "production",
        3,
        b"official-apple-dev-cert-der-v1",
    );
    let right_prov = build_mobileprovision_bytes(
        "LovelyApp AdHoc Repack",
        "ROGUE999ZZ",
        "ROGUE999ZZ.com.lovelycompare.ios",
        "2028-06-30T00:00:00Z",
        true,
        "development",
        12,
        b"repacked-rogue-dev-cert-der-v2",
    );

    let left_macho = build_synthetic_arm64_macho(
        &[
            "/usr/lib/libSystem.B.dylib",
            "/System/Library/Frameworks/Foundation.framework/Foundation",
        ],
        &[
            "LovelyApp iOS Runtime 1.0",
            "https://api.lovelycompare.dev/ios/v1",
        ],
        true,
        None,
    );

    let packed_ios = deterministic_high_entropy_bytes(b"lc-binary-demo-ios-packed", 4096);
    let right_macho = build_synthetic_arm64_macho(
        &[
            "/usr/lib/libSystem.B.dylib",
            "/System/Library/Frameworks/Foundation.framework/Foundation",
            "/System/Library/Frameworks/CoreLocation.framework/CoreLocation",
        ],
        &[
            "LovelyApp iOS Runtime 1.1",
            "https://api.lovelycompare.dev/ios/v1",
            "https://track.shadow-sdk.example/ios/upload",
        ],
        false,
        Some(&packed_ios),
    );

    let left_entries: Vec<(&str, Vec<u8>)> = vec![
        ("Payload/LovelyApp.app/Info.plist", left_plist),
        ("Payload/LovelyApp.app/embedded.mobileprovision", left_prov),
        ("Payload/LovelyApp.app/LovelyApp", left_macho),
        (
            "Payload/LovelyApp.app/_CodeSignature/CodeResources",
            b"<plist version=\"1.0\"><dict/></plist>".to_vec(),
        ),
    ];

    let right_entries: Vec<(&str, Vec<u8>)> = vec![
        ("Payload/LovelyApp.app/Info.plist", right_plist),
        ("Payload/LovelyApp.app/embedded.mobileprovision", right_prov),
        ("Payload/LovelyApp.app/LovelyApp", right_macho),
        (
            "Payload/LovelyApp.app/Frameworks/ShadowAnalytics.framework/Info.plist",
            b"<plist version=\"1.0\"><dict/></plist>".to_vec(),
        ),
    ];

    (
        build_zip_bytes(&left_entries),
        build_zip_bytes(&right_entries),
    )
}

/// Build a realistic pair of valid Windows PE32+ x64 executables (`agent_v1.exe` vs
/// `agent_v2_packed.exe`) with:
/// - Real PE32+ headers, `.text`, `.rdata` (Imports & Exports), `.rsrc` (`RT_VERSION` with
///   `VS_FIXEDFILEINFO` + UTF-16LE `StringFileInfo`), and `IMAGE_DIRECTORY_ENTRY_SECURITY`
///   Authenticode `WIN_CERTIFICATE` wrapping PKCS#7 SignedData + X.509 DER certificate!
/// - Right binary drops `DEP/NX` & `CFG`, swaps Authenticode signing certificate, adds
///   `WINHTTP.dll` import + high-entropy packed `.vmp0` section + registry/URL IOC strings!
pub fn build_demo_pe_pair() -> (Vec<u8>, Vec<u8>) {
    let left_cert = build_minimal_x509_der("LovelyCompare Official Signing", "LovelyCompare Inc.");
    let right_cert = build_minimal_x509_der("Untrusted Repackager", "Unknown Org");

    let left = build_synthetic_pe64(PeSpec {
        dll_characteristics: 0x4160, // HIGH_ENTROPY_VA | DYNAMIC_BASE | NX_COMPAT | GUARD_CF
        imports: &[("KERNEL32.dll", &["CreateFileW", "ReadFile", "ExitProcess"])],
        exports: &["AgentStart", "AgentStatus"],
        file_version: (1, 0, 0, 100),
        product_version: (1, 0, 0, 0),
        company_name: "LovelyCompare Inc.",
        product_name: "LovelyAgent",
        extra_strings: &["https://updates.lovelycompare.dev/agent/v1"],
        x509_cert_der: Some(&left_cert),
        packed_section: None,
    });

    let packed_pe = deterministic_high_entropy_bytes(b"lc-binary-demo-pe-vmp0", 4096);
    let right = build_synthetic_pe64(PeSpec {
        dll_characteristics: 0x0040, // DYNAMIC_BASE only (NX & CFG stripped!)
        imports: &[
            ("KERNEL32.dll", &["CreateFileW", "ReadFile", "VirtualAlloc", "ExitProcess"]),
            ("WINHTTP.dll", &["WinHttpOpen", "WinHttpSendRequest"]),
        ],
        exports: &["AgentStart", "AgentStatus", "AgentInjectShellcode"],
        file_version: (2, 0, 0, 205),
        product_version: (2, 0, 0, 0),
        company_name: "LovelyCompare Inc.",
        product_name: "LovelyAgent",
        extra_strings: &[
            "https://updates.lovelycompare.dev/agent/v1",
            "https://dropper.malicious-cdn.example/payload.bin",
            "HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
        ],
        x509_cert_der: Some(&right_cert),
        packed_section: Some((".vmp0", &packed_pe)),
    });

    (left, right)
}

// ============================================================================
// Synthetic ELF64 Builder
// ============================================================================

struct ElfSpec<'a> {
    soname: &'a str,
    needed: &'a [&'a str],
    runpath: Option<&'a str>,
    exports: &'a [&'a str],
    imports: &'a [&'a str],
    rodata_strings: &'a [&'a str],
    nx_stack: bool,
    full_relro: bool,
    packed_section: Option<(&'a str, &'a [u8])>,
}

fn build_synthetic_elf64(spec: ElfSpec<'_>) -> Vec<u8> {
    // Section name string table (.shstrtab)
    let mut shstrtab = vec![0u8];
    let mut add_shstr = |name: &str| -> u32 {
        let off = shstrtab.len() as u32;
        shstrtab.extend_from_slice(name.as_bytes());
        shstrtab.push(0);
        off
    };
    let sh_shstrtab = add_shstr(".shstrtab");
    let sh_dynstr = add_shstr(".dynstr");
    let sh_dynsym = add_shstr(".dynsym");
    let sh_dynamic = add_shstr(".dynamic");
    let sh_text = add_shstr(".text");
    let sh_rodata = add_shstr(".rodata");
    let sh_packed = spec.packed_section.map(|(n, _)| add_shstr(n));

    // Dynamic string table (.dynstr)
    let mut dynstr = vec![0u8];
    let mut add_dynstr = |s: &str| -> u32 {
        let off = dynstr.len() as u32;
        dynstr.extend_from_slice(s.as_bytes());
        dynstr.push(0);
        off
    };
    let soname_off = add_dynstr(spec.soname);
    let needed_offs: Vec<u32> = spec.needed.iter().map(|lib| add_dynstr(lib)).collect();
    let runpath_off = spec.runpath.map(&mut add_dynstr);
    let export_offs: Vec<u32> = spec.exports.iter().map(|s| add_dynstr(s)).collect();
    let import_offs: Vec<u32> = spec.imports.iter().map(|s| add_dynstr(s)).collect();

    // .dynsym entries (24 bytes each: NULL + imports + exports)
    let mut dynsym = vec![0u8; 24];
    for name_off in import_offs {
        write_elf64_sym(&mut dynsym, name_off, 0x12, 0, 0, 0, 0); // STB_GLOBAL | STT_FUNC, SHN_UNDEF
    }
    for (idx, name_off) in export_offs.into_iter().enumerate() {
        let addr = 0x1000u64 + (idx as u64) * 16;
        write_elf64_sym(&mut dynsym, name_off, 0x12, 0, 5, addr, 16); // in section 5 (.text)
    }
    let dynsym_count = (dynsym.len() / 24) as u32;

    // SysV .hash table (`nbucket = 1`, `nchain = dynsym_count`, 1 bucket + `nchain` chains)
    // Required by System V ELF ABI and `goblin::elf::Elf::parse` to determine `dynsyms` length.
    let mut sysv_hash = Vec::with_capacity((2 + 1 + dynsym_count as usize) * 4);
    sysv_hash.extend_from_slice(&1u32.to_le_bytes()); // nbucket
    sysv_hash.extend_from_slice(&dynsym_count.to_le_bytes()); // nchain
    sysv_hash.extend_from_slice(&0u32.to_le_bytes()); // bucket[0]
    for _ in 0..dynsym_count {
        sysv_hash.extend_from_slice(&0u32.to_le_bytes());
    }

    // .text (low-entropy x86_64 instructions)
    let mut text = Vec::new();
    for _ in 0..16 {
        text.extend_from_slice(&[0x55, 0x48, 0x89, 0xE5, 0x31, 0xC0, 0x5D, 0xC3]);
    }

    // .rodata (printable strings & IOCs)
    let mut rodata = Vec::new();
    for s in spec.rodata_strings {
        rodata.extend_from_slice(s.as_bytes());
        rodata.push(0);
    }

    // Program header count: PT_LOAD + PT_DYNAMIC + PT_GNU_STACK + optional PT_GNU_RELRO
    let phnum: u16 = if spec.full_relro { 4 } else { 3 };
    let ehdr_size: usize = 64;
    let phdr_size: usize = 56;
    let after_phdrs = ehdr_size + usize::from(phnum) * phdr_size;

    // Pre-calculate .dynamic entry count
    let dyn_count = needed_offs.len()
        + 1 // DT_SONAME
        + usize::from(runpath_off.is_some())
        + 5 // DT_HASH, DT_STRTAB, DT_STRSZ, DT_SYMTAB, DT_SYMENT
        + usize::from(spec.full_relro) // DT_BIND_NOW
        + 1; // DT_NULL
    let dyn_size = dyn_count * 16;

    // Layout sections cleanly at 8-byte alignment after program headers
    let align8 = |v: usize| (v + 7) & !7;
    let shstrtab_off = align8(after_phdrs);
    let dynstr_off = align8(shstrtab_off + shstrtab.len());
    let dynsym_off = align8(dynstr_off + dynstr.len());
    let hash_off = align8(dynsym_off + dynsym.len());
    let dynamic_off = align8(hash_off + sysv_hash.len());
    let text_off = align8(dynamic_off + dyn_size);
    let rodata_off = align8(text_off + text.len());
    let mut cursor = rodata_off + rodata.len();

    let packed_off = if let Some((_, data)) = spec.packed_section {
        let off = align8(cursor);
        cursor = off + data.len();
        Some((off, data.len()))
    } else {
        None
    };

    let shoff = align8(cursor);
    let shnum: u16 = if spec.packed_section.is_some() { 8 } else { 7 };
    let total_size = shoff + usize::from(shnum) * 64;

    // Build .dynamic table now that offsets are known (PT_LOAD maps offset 0 -> vaddr 0)
    let mut dynamic_bytes = Vec::with_capacity(dyn_size);
    for off in needed_offs {
        write_elf64_dyn(&mut dynamic_bytes, 1, u64::from(off)); // DT_NEEDED
    }
    write_elf64_dyn(&mut dynamic_bytes, 14, u64::from(soname_off)); // DT_SONAME
    if let Some(rp) = runpath_off {
        write_elf64_dyn(&mut dynamic_bytes, 29, u64::from(rp)); // DT_RUNPATH
    }
    write_elf64_dyn(&mut dynamic_bytes, 4, hash_off as u64); // DT_HASH
    write_elf64_dyn(&mut dynamic_bytes, 5, dynstr_off as u64); // DT_STRTAB
    write_elf64_dyn(&mut dynamic_bytes, 10, dynstr.len() as u64); // DT_STRSZ
    write_elf64_dyn(&mut dynamic_bytes, 6, dynsym_off as u64); // DT_SYMTAB
    write_elf64_dyn(&mut dynamic_bytes, 11, 24); // DT_SYMENT
    if spec.full_relro {
        write_elf64_dyn(&mut dynamic_bytes, 24, 0); // DT_BIND_NOW
    }
    write_elf64_dyn(&mut dynamic_bytes, 0, 0); // DT_NULL

    let mut buf = vec![0u8; total_size];

    // 1. ELF64 Header (64 bytes)
    buf[0..4].copy_from_slice(b"\x7fELF");
    buf[4] = 2; // ELFCLASS64
    buf[5] = 1; // ELFDATA2LSB
    buf[6] = 1; // EV_CURRENT
    put_u16_le(&mut buf, 16, 3); // e_type = ET_DYN
    put_u16_le(&mut buf, 18, 62); // e_machine = EM_X86_64
    put_u32_le(&mut buf, 20, 1); // e_version
    put_u64_le(&mut buf, 24, text_off as u64); // e_entry
    put_u64_le(&mut buf, 32, ehdr_size as u64); // e_phoff
    put_u64_le(&mut buf, 40, shoff as u64); // e_shoff
    put_u16_le(&mut buf, 52, 64); // e_ehsize
    put_u16_le(&mut buf, 54, 56); // e_phentsize
    put_u16_le(&mut buf, 56, phnum); // e_phnum
    put_u16_le(&mut buf, 58, 64); // e_shentsize
    put_u16_le(&mut buf, 60, shnum); // e_shnum
    put_u16_le(&mut buf, 62, 1); // e_shstrndx = 1 (.shstrtab)

    // 2. Program Headers
    let mut ph_pos = ehdr_size;
    // PT_LOAD covering full image at vaddr == file offset
    write_elf64_phdr(
        &mut buf[ph_pos..ph_pos + 56],
        1, // PT_LOAD
        5, // PF_R | PF_X
        0,
        0,
        total_size as u64,
        total_size as u64,
        0x1000,
    );
    ph_pos += 56;
    // PT_DYNAMIC
    write_elf64_phdr(
        &mut buf[ph_pos..ph_pos + 56],
        2, // PT_DYNAMIC
        6, // PF_R | PF_W
        dynamic_off as u64,
        dynamic_off as u64,
        dynamic_bytes.len() as u64,
        dynamic_bytes.len() as u64,
        8,
    );
    ph_pos += 56;
    // PT_GNU_STACK
    write_elf64_phdr(
        &mut buf[ph_pos..ph_pos + 56],
        0x6474_e551, // PT_GNU_STACK
        if spec.nx_stack { 6 } else { 7 },
        0,
        0,
        0,
        0,
        16,
    );
    ph_pos += 56;
    // Optional PT_GNU_RELRO
    if spec.full_relro {
        write_elf64_phdr(
            &mut buf[ph_pos..ph_pos + 56],
            0x6474_e552, // PT_GNU_RELRO
            4,           // PF_R
            dynamic_off as u64,
            dynamic_off as u64,
            dynamic_bytes.len() as u64,
            dynamic_bytes.len() as u64,
            1,
        );
    }

    // 3. Copy section payloads
    buf[shstrtab_off..shstrtab_off + shstrtab.len()].copy_from_slice(&shstrtab);
    buf[dynstr_off..dynstr_off + dynstr.len()].copy_from_slice(&dynstr);
    buf[dynsym_off..dynsym_off + dynsym.len()].copy_from_slice(&dynsym);
    buf[hash_off..hash_off + sysv_hash.len()].copy_from_slice(&sysv_hash);
    buf[dynamic_off..dynamic_off + dynamic_bytes.len()].copy_from_slice(&dynamic_bytes);
    buf[text_off..text_off + text.len()].copy_from_slice(&text);
    buf[rodata_off..rodata_off + rodata.len()].copy_from_slice(&rodata);
    if let (Some((_, data)), Some((off, len))) = (spec.packed_section, packed_off) {
        buf[off..off + len].copy_from_slice(data);
    }

    // 4. Section Headers
    let mut sh_pos = shoff;
    // [0] SHT_NULL (already zeroed)
    sh_pos += 64;
    // [1] .shstrtab
    write_elf64_shdr(
        &mut buf[sh_pos..sh_pos + 64],
        sh_shstrtab,
        3, // SHT_STRTAB
        0,
        0,
        shstrtab_off as u64,
        shstrtab.len() as u64,
        0,
        0,
        1,
        0,
    );
    sh_pos += 64;
    // [2] .dynstr
    write_elf64_shdr(
        &mut buf[sh_pos..sh_pos + 64],
        sh_dynstr,
        3, // SHT_STRTAB
        2, // SHF_ALLOC
        dynstr_off as u64,
        dynstr_off as u64,
        dynstr.len() as u64,
        0,
        0,
        1,
        0,
    );
    sh_pos += 64;
    // [3] .dynsym
    write_elf64_shdr(
        &mut buf[sh_pos..sh_pos + 64],
        sh_dynsym,
        11, // SHT_DYNSYM
        2,  // SHF_ALLOC
        dynsym_off as u64,
        dynsym_off as u64,
        dynsym.len() as u64,
        2, // sh_link = .dynstr
        1, // sh_info = 1
        8,
        24,
    );
    sh_pos += 64;
    // [4] .dynamic
    write_elf64_shdr(
        &mut buf[sh_pos..sh_pos + 64],
        sh_dynamic,
        6, // SHT_DYNAMIC
        3, // SHF_ALLOC | SHF_WRITE
        dynamic_off as u64,
        dynamic_off as u64,
        dynamic_bytes.len() as u64,
        2, // sh_link = .dynstr
        0,
        8,
        16,
    );
    sh_pos += 64;
    // [5] .text
    write_elf64_shdr(
        &mut buf[sh_pos..sh_pos + 64],
        sh_text,
        1, // SHT_PROGBITS
        6, // SHF_ALLOC | SHF_EXECINSTR
        text_off as u64,
        text_off as u64,
        text.len() as u64,
        0,
        0,
        16,
        0,
    );
    sh_pos += 64;
    // [6] .rodata
    write_elf64_shdr(
        &mut buf[sh_pos..sh_pos + 64],
        sh_rodata,
        1, // SHT_PROGBITS
        2, // SHF_ALLOC
        rodata_off as u64,
        rodata_off as u64,
        rodata.len() as u64,
        0,
        0,
        8,
        0,
    );
    sh_pos += 64;
    // [7] optional high-entropy packed section
    if let (Some(name_off), Some((off, len))) = (sh_packed, packed_off) {
        write_elf64_shdr(
            &mut buf[sh_pos..sh_pos + 64],
            name_off,
            1, // SHT_PROGBITS
            7, // SHF_ALLOC | SHF_WRITE | SHF_EXECINSTR
            off as u64,
            off as u64,
            len as u64,
            0,
            0,
            16,
            0,
        );
    }

    buf
}

fn write_elf64_sym(
    out: &mut Vec<u8>,
    name: u32,
    info: u8,
    other: u8,
    shndx: u16,
    value: u64,
    size: u64,
) {
    out.extend_from_slice(&name.to_le_bytes());
    out.push(info);
    out.push(other);
    out.extend_from_slice(&shndx.to_le_bytes());
    out.extend_from_slice(&value.to_le_bytes());
    out.extend_from_slice(&size.to_le_bytes());
}

fn write_elf64_dyn(out: &mut Vec<u8>, tag: u64, val: u64) {
    out.extend_from_slice(&tag.to_le_bytes());
    out.extend_from_slice(&val.to_le_bytes());
}

#[allow(clippy::too_many_arguments)]
fn write_elf64_phdr(
    dst: &mut [u8],
    p_type: u32,
    p_flags: u32,
    p_offset: u64,
    p_vaddr: u64,
    p_filesz: u64,
    p_memsz: u64,
    p_align: u64,
) {
    put_u32_le(dst, 0, p_type);
    put_u32_le(dst, 4, p_flags);
    put_u64_le(dst, 8, p_offset);
    put_u64_le(dst, 16, p_vaddr);
    put_u64_le(dst, 24, p_vaddr);
    put_u64_le(dst, 32, p_filesz);
    put_u64_le(dst, 40, p_memsz);
    put_u64_le(dst, 48, p_align);
}

#[allow(clippy::too_many_arguments)]
fn write_elf64_shdr(
    dst: &mut [u8],
    sh_name: u32,
    sh_type: u32,
    sh_flags: u64,
    sh_addr: u64,
    sh_offset: u64,
    sh_size: u64,
    sh_link: u32,
    sh_info: u32,
    sh_addralign: u64,
    sh_entsize: u64,
) {
    put_u32_le(dst, 0, sh_name);
    put_u32_le(dst, 4, sh_type);
    put_u64_le(dst, 8, sh_flags);
    put_u64_le(dst, 16, sh_addr);
    put_u64_le(dst, 24, sh_offset);
    put_u64_le(dst, 32, sh_size);
    put_u32_le(dst, 40, sh_link);
    put_u32_le(dst, 44, sh_info);
    put_u64_le(dst, 48, sh_addralign);
    put_u64_le(dst, 56, sh_entsize);
}

// ============================================================================
// Synthetic ARM64 Mach-O Builder (used inside IPA demo & standalone Mach-O tests)
// ============================================================================

/// Build a spec-valid 64-bit little-endian ARM64 Mach-O executable parseable by `goblin::mach::Mach`.
pub fn build_synthetic_arm64_macho(
    dylibs: &[&str],
    cstrings: &[&str],
    has_code_signature: bool,
    packed_data: Option<&[u8]>,
) -> Vec<u8> {
    let text_code: Vec<u8> = [0x00u8, 0x00, 0x80, 0xD2, 0xC0, 0x03, 0x5F, 0xD6]
        .iter()
        .copied()
        .cycle()
        .take(64)
        .collect();
    let mut cstring_data = Vec::new();
    for s in cstrings {
        cstring_data.extend_from_slice(s.as_bytes());
        cstring_data.push(0);
    }

    // Build LC_LOAD_DYLIB command buffers
    let mut dylib_cmds: Vec<Vec<u8>> = Vec::new();
    for lib in dylibs {
        let mut cmd = Vec::new();
        let raw_len = 24 + lib.len() + 1;
        let padded_len = (raw_len + 7) & !7;
        cmd.extend_from_slice(&0x0000_000Cu32.to_le_bytes()); // LC_LOAD_DYLIB
        cmd.extend_from_slice(&(padded_len as u32).to_le_bytes());
        cmd.extend_from_slice(&24u32.to_le_bytes()); // name offset
        cmd.extend_from_slice(&2u32.to_le_bytes()); // timestamp
        cmd.extend_from_slice(&0x0001_0000u32.to_le_bytes()); // current_version
        cmd.extend_from_slice(&0x0001_0000u32.to_le_bytes()); // compat_version
        cmd.extend_from_slice(lib.as_bytes());
        cmd.push(0);
        cmd.resize(padded_len, 0);
        dylib_cmds.push(cmd);
    }

    let text_seg_cmd_size = 72 + 2 * 80; // __TEXT + (__text, __cstring)
    let data_seg_cmd_size = if packed_data.is_some() { 72 + 80 } else { 0 };
    let codesig_cmd_size = if has_code_signature { 16 } else { 0 };
    let dylib_total_size: usize = dylib_cmds.iter().map(Vec::len).sum();

    let ncmds: u32 = 1
        + u32::from(packed_data.is_some())
        + dylib_cmds.len() as u32
        + u32::from(has_code_signature);
    let sizeofcmds: usize =
        text_seg_cmd_size + data_seg_cmd_size + dylib_total_size + codesig_cmd_size;

    let align16 = |v: usize| (v + 15) & !15;
    let text_file_off = align16(32 + sizeofcmds);
    let cstring_file_off = align16(text_file_off + text_code.len());
    let text_seg_end = cstring_file_off + cstring_data.len();

    let (packed_file_off, total_after_data) = match packed_data {
        Some(p) => {
            let off = align16(text_seg_end);
            (Some(off), off + p.len())
        }
        None => (None, text_seg_end),
    };

    let codesig_off = align16(total_after_data);
    let total_size = if has_code_signature {
        codesig_off + 32
    } else {
        total_after_data
    };

    let mut buf = Vec::with_capacity(total_size);
    // mach_header_64 (32 bytes)
    buf.extend_from_slice(&0xFEED_FACFu32.to_le_bytes()); // MH_MAGIC_64
    buf.extend_from_slice(&0x0100_000Cu32.to_le_bytes()); // CPU_TYPE_ARM64
    buf.extend_from_slice(&0u32.to_le_bytes()); // cpusubtype
    buf.extend_from_slice(&2u32.to_le_bytes()); // MH_EXECUTE
    buf.extend_from_slice(&ncmds.to_le_bytes());
    buf.extend_from_slice(&(sizeofcmds as u32).to_le_bytes());
    buf.extend_from_slice(&0x0020_0085u32.to_le_bytes()); // MH_PIE | MH_TWOLEVEL | MH_DYLDLINK | MH_NOUNDEFS
    buf.extend_from_slice(&0u32.to_le_bytes()); // reserved

    // LC_SEGMENT_64 (__TEXT)
    write_macho_segment64(
        &mut buf,
        "__TEXT",
        0x1_0000_0000,
        0x4000,
        0,
        text_seg_end as u64,
        5, // R-X
        5,
        2,
        text_seg_cmd_size as u32,
    );
    write_macho_section64(
        &mut buf,
        "__text",
        "__TEXT",
        0x1_0000_0000 + text_file_off as u64,
        text_code.len() as u64,
        text_file_off as u32,
        0x8000_0400,
    );
    write_macho_section64(
        &mut buf,
        "__cstring",
        "__TEXT",
        0x1_0000_0000 + cstring_file_off as u64,
        cstring_data.len() as u64,
        cstring_file_off as u32,
        0x0000_0002,
    );

    // Optional LC_SEGMENT_64 (__DATA with high-entropy __packed section)
    if let (Some(p), Some(p_off)) = (packed_data, packed_file_off) {
        write_macho_segment64(
            &mut buf,
            "__DATA",
            0x1_0000_4000,
            ((p.len() + 0xFFF) & !0xFFF) as u64,
            p_off as u64,
            p.len() as u64,
            3, // RW-
            3,
            1,
            data_seg_cmd_size as u32,
        );
        write_macho_section64(
            &mut buf,
            "__packed",
            "__DATA",
            0x1_0000_4000,
            p.len() as u64,
            p_off as u32,
            0,
        );
    }

    // LC_LOAD_DYLIB commands
    for cmd in dylib_cmds {
        buf.extend_from_slice(&cmd);
    }

    // Optional LC_CODE_SIGNATURE (0x1D)
    if has_code_signature {
        buf.extend_from_slice(&0x0000_001Du32.to_le_bytes());
        buf.extend_from_slice(&16u32.to_le_bytes());
        buf.extend_from_slice(&(codesig_off as u32).to_le_bytes());
        buf.extend_from_slice(&32u32.to_le_bytes());
    }

    buf.resize(total_size, 0);
    buf[text_file_off..text_file_off + text_code.len()].copy_from_slice(&text_code);
    buf[cstring_file_off..cstring_file_off + cstring_data.len()].copy_from_slice(&cstring_data);
    if let (Some(p), Some(p_off)) = (packed_data, packed_file_off) {
        buf[p_off..p_off + p.len()].copy_from_slice(p);
    }
    buf
}

#[allow(clippy::too_many_arguments)]
fn write_macho_segment64(
    out: &mut Vec<u8>,
    name: &str,
    vmaddr: u64,
    vmsize: u64,
    fileoff: u64,
    filesize: u64,
    maxprot: u32,
    initprot: u32,
    nsects: u32,
    cmdsize: u32,
) {
    out.extend_from_slice(&0x0000_0019u32.to_le_bytes()); // LC_SEGMENT_64
    out.extend_from_slice(&cmdsize.to_le_bytes());
    let mut segname = [0u8; 16];
    let n = name.len().min(16);
    segname[..n].copy_from_slice(&name.as_bytes()[..n]);
    out.extend_from_slice(&segname);
    out.extend_from_slice(&vmaddr.to_le_bytes());
    out.extend_from_slice(&vmsize.to_le_bytes());
    out.extend_from_slice(&fileoff.to_le_bytes());
    out.extend_from_slice(&filesize.to_le_bytes());
    out.extend_from_slice(&maxprot.to_le_bytes());
    out.extend_from_slice(&initprot.to_le_bytes());
    out.extend_from_slice(&nsects.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // flags
}

fn write_macho_section64(
    out: &mut Vec<u8>,
    sect: &str,
    seg: &str,
    addr: u64,
    size: u64,
    offset: u32,
    flags: u32,
) {
    let mut sectname = [0u8; 16];
    let n1 = sect.len().min(16);
    sectname[..n1].copy_from_slice(&sect.as_bytes()[..n1]);
    let mut segname = [0u8; 16];
    let n2 = seg.len().min(16);
    segname[..n2].copy_from_slice(&seg.as_bytes()[..n2]);
    out.extend_from_slice(&sectname);
    out.extend_from_slice(&segname);
    out.extend_from_slice(&addr.to_le_bytes());
    out.extend_from_slice(&size.to_le_bytes());
    out.extend_from_slice(&offset.to_le_bytes());
    out.extend_from_slice(&4u32.to_le_bytes()); // align
    out.extend_from_slice(&0u32.to_le_bytes()); // reloff
    out.extend_from_slice(&0u32.to_le_bytes()); // nreloc
    out.extend_from_slice(&flags.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // reserved1
    out.extend_from_slice(&0u32.to_le_bytes()); // reserved2
    out.extend_from_slice(&0u32.to_le_bytes()); // reserved3
}

// ============================================================================
// Synthetic PE32+ x64 Builder (Imports, Exports, RT_VERSION, Authenticode DER)
// ============================================================================

struct PeSpec<'a> {
    dll_characteristics: u16,
    imports: &'a [(&'a str, &'a [&'a str])],
    exports: &'a [&'a str],
    file_version: (u16, u16, u16, u16),
    product_version: (u16, u16, u16, u16),
    company_name: &'a str,
    product_name: &'a str,
    extra_strings: &'a [&'a str],
    x509_cert_der: Option<&'a [u8]>,
    packed_section: Option<(&'a str, &'a [u8])>,
}

fn build_synthetic_pe64(spec: PeSpec<'_>) -> Vec<u8> {
    let align_up = |v: usize, align: usize| (v + align - 1) & !(align - 1);

    // 1. Build .text payload
    let mut text_data = vec![0x90u8; 128];
    text_data[0..4].copy_from_slice(&[0x48, 0x31, 0xC0, 0xC3]);

    // 2. Build .rdata payload (RVA base = 0x2000): Exports + Imports + printable strings
    let rdata_rva: u32 = 0x2000;
    let mut rdata = Vec::new();

    // 2a. Export directory (40 bytes)
    let export_dir_rva = rdata_rva;
    let export_count = spec.exports.len();
    let export_dir_off = rdata.len();
    rdata.resize(export_dir_off + 40, 0);

    let eat_off = rdata.len();
    for i in 0..export_count {
        rdata.extend_from_slice(&(0x1000u32 + (i as u32) * 16).to_le_bytes());
    }
    let name_ptrs_off = rdata.len();
    rdata.resize(name_ptrs_off + export_count * 4, 0);
    let ordinals_off = rdata.len();
    for i in 0..export_count {
        rdata.extend_from_slice(&(i as u16).to_le_bytes());
    }
    let dll_name_off = rdata.len();
    rdata.extend_from_slice(b"agent.exe\0");
    for (i, exp) in spec.exports.iter().enumerate() {
        let s_off = rdata.len();
        rdata.extend_from_slice(exp.as_bytes());
        rdata.push(0);
        put_u32_le(&mut rdata, name_ptrs_off + i * 4, rdata_rva + s_off as u32);
    }
    // Fill IMAGE_EXPORT_DIRECTORY
    put_u32_le(&mut rdata, export_dir_off + 12, rdata_rva + dll_name_off as u32); // Name
    put_u32_le(&mut rdata, export_dir_off + 16, 1); // Base
    put_u32_le(&mut rdata, export_dir_off + 20, export_count as u32); // NumberOfFunctions
    put_u32_le(&mut rdata, export_dir_off + 24, export_count as u32); // NumberOfNames
    put_u32_le(&mut rdata, export_dir_off + 28, rdata_rva + eat_off as u32); // AddressOfFunctions
    put_u32_le(&mut rdata, export_dir_off + 32, rdata_rva + name_ptrs_off as u32); // AddressOfNames
    put_u32_le(&mut rdata, export_dir_off + 36, rdata_rva + ordinals_off as u32); // AddressOfNameOrdinals
    let export_dir_size = (rdata.len() - export_dir_off) as u32;

    // 2b. Import Directory Table (20 bytes per DLL + 20-byte NULL terminator)
    let pad_imp = align_up(rdata.len(), 8);
    rdata.resize(pad_imp, 0);
    let import_dir_off = rdata.len();
    let import_dir_rva = rdata_rva + import_dir_off as u32;
    let idt_size = (spec.imports.len() + 1) * 20;
    rdata.resize(import_dir_off + idt_size, 0);

    for (dll_idx, (dll_name, funcs)) in spec.imports.iter().enumerate() {
        let ilt_pad = align_up(rdata.len(), 8);
        rdata.resize(ilt_pad, 0);
        let ilt_off = rdata.len();
        rdata.resize(ilt_off + (funcs.len() + 1) * 8, 0);

        let iat_off = rdata.len();
        rdata.resize(iat_off + (funcs.len() + 1) * 8, 0);

        let name_off = rdata.len();
        rdata.extend_from_slice(dll_name.as_bytes());
        rdata.push(0);

        for (f_idx, func) in funcs.iter().enumerate() {
            let hn_pad = align_up(rdata.len(), 2);
            rdata.resize(hn_pad, 0);
            let hn_off = rdata.len();
            rdata.extend_from_slice(&0u16.to_le_bytes()); // Hint
            rdata.extend_from_slice(func.as_bytes());
            rdata.push(0);

            let thunk = u64::from(rdata_rva + hn_off as u32);
            put_u64_le(&mut rdata, ilt_off + f_idx * 8, thunk);
            put_u64_le(&mut rdata, iat_off + f_idx * 8, thunk);
        }

        let desc_off = import_dir_off + dll_idx * 20;
        put_u32_le(&mut rdata, desc_off, rdata_rva + ilt_off as u32); // OriginalFirstThunk (ILT)
        put_u32_le(&mut rdata, desc_off + 12, rdata_rva + name_off as u32); // Name
        put_u32_le(&mut rdata, desc_off + 16, rdata_rva + iat_off as u32); // FirstThunk (IAT)
    }
    let import_dir_size = idt_size as u32;

    // 2c. Extra printable strings & IOCs in .rdata
    for s in spec.extra_strings {
        rdata.extend_from_slice(s.as_bytes());
        rdata.push(0);
    }

    // 3. Build .rsrc section (RVA = 0x3000) containing real RT_VERSION (Type 16 -> ID 1 -> Lang 1033)
    let rsrc_rva: u32 = 0x3000;
    let rsrc_data = build_pe_rsrc_version(
        rsrc_rva,
        spec.file_version,
        spec.product_version,
        spec.company_name,
        spec.product_name,
    );

    // 4. Layout sections on 0x200 file alignment, 0x1000 virtual alignment
    let mut section_specs: Vec<(&str, u32, u32, Vec<u8>)> = vec![
        (".text", 0x1000, 0x6000_0020, text_data),
        (".rdata", rdata_rva, 0x4000_0040, rdata),
        (".rsrc", rsrc_rva, 0x4000_0040, rsrc_data),
    ];
    if let Some((pname, pbytes)) = spec.packed_section {
        section_specs.push((pname, 0x4000, 0xE000_0060, pbytes.to_vec()));
    }

    let size_of_headers: usize = 0x200;
    let mut file_cursor = size_of_headers;
    let mut raw_offsets = Vec::new();
    let mut raw_sizes = Vec::new();
    for (_, _, _, data) in &section_specs {
        let raw_sz = align_up(data.len().max(1), 0x200);
        raw_offsets.push(file_cursor);
        raw_sizes.push(raw_sz);
        file_cursor += raw_sz;
    }

    // 5. Optional Authenticode Security Directory appended after all sections (8-byte aligned)
    let (cert_file_off, cert_blob) = match spec.x509_cert_der {
        Some(cert_der) => {
            let pkcs7 = wrap_minimal_pkcs7_signed_data(cert_der);
            let dw_len = 8 + pkcs7.len();
            let padded_len = align_up(dw_len, 8);
            let mut win_cert = Vec::with_capacity(padded_len);
            win_cert.extend_from_slice(&(dw_len as u32).to_le_bytes()); // dwLength
            win_cert.extend_from_slice(&0x0200u16.to_le_bytes()); // WIN_CERT_REVISION_2_0
            win_cert.extend_from_slice(&0x0002u16.to_le_bytes()); // WIN_CERT_TYPE_PKCS_SIGNED_DATA
            win_cert.extend_from_slice(&pkcs7);
            win_cert.resize(padded_len, 0);
            let off = align_up(file_cursor, 8);
            file_cursor = off + win_cert.len();
            (Some(off as u32), win_cert)
        }
        None => (None, Vec::new()),
    };

    let last_sec_end_va = section_specs
        .last()
        .map(|(_, va, _, d)| align_up((*va as usize) + d.len().max(1), 0x1000))
        .unwrap_or(0x4000) as u32;

    let mut pe = vec![0u8; file_cursor];

    // DOS Header
    pe[0..2].copy_from_slice(b"MZ");
    let pe_off: usize = 0x80;
    put_u32_le(&mut pe, 0x3C, pe_off as u32);

    // PE Signature + COFF Header (20 bytes)
    pe[pe_off..pe_off + 4].copy_from_slice(b"PE\0\0");
    let coff = pe_off + 4;
    put_u16_le(&mut pe, coff, 0x8664); // AMD64
    put_u16_le(&mut pe, coff + 2, section_specs.len() as u16);
    put_u32_le(&mut pe, coff + 4, 0x6700_0000); // TimeDateStamp
    put_u16_le(&mut pe, coff + 16, 240); // SizeOfOptionalHeader (PE32+)
    put_u16_le(&mut pe, coff + 18, 0x0022); // EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE

    // PE32+ Optional Header (240 bytes)
    let opt = coff + 20;
    put_u16_le(&mut pe, opt, 0x020B); // PE32+
    pe[opt + 2] = 14; // MajorLinkerVersion
    put_u32_le(&mut pe, opt + 16, 0x1000); // AddressOfEntryPoint
    put_u32_le(&mut pe, opt + 20, 0x1000); // BaseOfCode
    put_u64_le(&mut pe, opt + 24, 0x0000_0001_4000_0000); // ImageBase
    put_u32_le(&mut pe, opt + 32, 0x1000); // SectionAlignment
    put_u32_le(&mut pe, opt + 36, 0x0200); // FileAlignment
    put_u16_le(&mut pe, opt + 40, 6); // MajorOperatingSystemVersion
    put_u16_le(&mut pe, opt + 48, 6); // MajorSubsystemVersion
    put_u32_le(&mut pe, opt + 56, last_sec_end_va); // SizeOfImage
    put_u32_le(&mut pe, opt + 60, size_of_headers as u32); // SizeOfHeaders
    put_u16_le(&mut pe, opt + 68, 3); // IMAGE_SUBSYSTEM_WINDOWS_CUI
    put_u16_le(&mut pe, opt + 70, spec.dll_characteristics);
    put_u32_le(&mut pe, opt + 108, 16); // NumberOfRvaAndSizes

    // Data Directories (starting at opt + 112)
    let dd = opt + 112;
    // [0] Export Table
    put_u32_le(&mut pe, dd, export_dir_rva);
    put_u32_le(&mut pe, dd + 4, export_dir_size);
    // [1] Import Table
    put_u32_le(&mut pe, dd + 8, import_dir_rva);
    put_u32_le(&mut pe, dd + 12, import_dir_size);
    // [2] Resource Table
    put_u32_le(&mut pe, dd + 16, rsrc_rva);
    put_u32_le(&mut pe, dd + 20, section_specs[2].3.len() as u32);
    // [4] Certificate Table (Security Directory: virtual_address is a FILE OFFSET!)
    if let Some(off) = cert_file_off {
        put_u32_le(&mut pe, dd + 32, off);
        put_u32_le(&mut pe, dd + 36, cert_blob.len() as u32);
    }

    // Section Headers (40 bytes each, starting at opt + 240)
    let sec_hdrs_start = opt + 240;
    for (idx, (name, va, chars, data)) in section_specs.iter().enumerate() {
        let h = sec_hdrs_start + idx * 40;
        let mut n = [0u8; 8];
        let copy_len = name.len().min(8);
        n[..copy_len].copy_from_slice(&name.as_bytes()[..copy_len]);
        pe[h..h + 8].copy_from_slice(&n);
        put_u32_le(&mut pe, h + 8, data.len() as u32); // VirtualSize
        put_u32_le(&mut pe, h + 12, *va); // VirtualAddress
        put_u32_le(&mut pe, h + 16, raw_sizes[idx] as u32); // SizeOfRawData
        put_u32_le(&mut pe, h + 20, raw_offsets[idx] as u32); // PointerToRawData
        put_u32_le(&mut pe, h + 36, *chars); // Characteristics

        pe[raw_offsets[idx]..raw_offsets[idx] + data.len()].copy_from_slice(data);
    }

    if let Some(off) = cert_file_off {
        let start = off as usize;
        pe[start..start + cert_blob.len()].copy_from_slice(&cert_blob);
    }

    pe
}

fn build_pe_rsrc_version(
    rsrc_rva: u32,
    fv: (u16, u16, u16, u16),
    pv: (u16, u16, u16, u16),
    company: &str,
    product: &str,
) -> Vec<u8> {
    // 3-level Resource Directory (each dir: 16B header + 1*8B entry = 24B) + 16B DataEntry = 88B
    let mut rsrc = vec![0u8; 88];
    // Level 1 (offset 0): Type = 16 (RT_VERSION) -> subdir at 24
    put_u16_le(&mut rsrc, 14, 1);
    put_u32_le(&mut rsrc, 16, 16);
    put_u32_le(&mut rsrc, 20, 0x8000_0000 | 24);
    // Level 2 (offset 24): ID = 1 -> subdir at 48
    put_u16_le(&mut rsrc, 24 + 14, 1);
    put_u32_le(&mut rsrc, 24 + 16, 1);
    put_u32_le(&mut rsrc, 24 + 20, 0x8000_0000 | 48);
    // Level 3 (offset 48): Lang = 1033 -> DataEntry at 72
    put_u16_le(&mut rsrc, 48 + 14, 1);
    put_u32_le(&mut rsrc, 48 + 16, 1033);
    put_u32_le(&mut rsrc, 48 + 20, 72);

    // Payload starts at offset 88: VS_VERSION_INFO + VS_FIXEDFILEINFO + UTF-16LE StringFileInfo
    let payload_off = rsrc.len();
    let mut vs = Vec::new();
    // Header stub + "VS_VERSION_INFO\0" in UTF-16LE + pad to 4-byte align
    vs.extend_from_slice(&[0u8; 6]);
    push_utf16le_nul(&mut vs, "VS_VERSION_INFO");
    while vs.len() % 4 != 0 {
        vs.push(0);
    }
    // VS_FIXEDFILEINFO (52 bytes)
    let fv_ms = (u32::from(fv.0) << 16) | u32::from(fv.1);
    let fv_ls = (u32::from(fv.2) << 16) | u32::from(fv.3);
    let pv_ms = (u32::from(pv.0) << 16) | u32::from(pv.1);
    let pv_ls = (u32::from(pv.2) << 16) | u32::from(pv.3);
    vs.extend_from_slice(&0xFEEF_04BDu32.to_le_bytes()); // dwSignature
    vs.extend_from_slice(&0x0001_0000u32.to_le_bytes()); // dwStrucVersion
    vs.extend_from_slice(&fv_ms.to_le_bytes());
    vs.extend_from_slice(&fv_ls.to_le_bytes());
    vs.extend_from_slice(&pv_ms.to_le_bytes());
    vs.extend_from_slice(&pv_ls.to_le_bytes());
    vs.extend_from_slice(&0x3Fu32.to_le_bytes()); // dwFileFlagsMask
    vs.extend_from_slice(&0u32.to_le_bytes()); // dwFileFlags
    vs.extend_from_slice(&0x0004_0004u32.to_le_bytes()); // VOS_NT_WINDOWS32
    vs.extend_from_slice(&1u32.to_le_bytes()); // VFT_APP
    vs.extend_from_slice(&0u32.to_le_bytes()); // dwFileSubtype
    vs.extend_from_slice(&0u32.to_le_bytes()); // dwFileDateMS
    vs.extend_from_slice(&0u32.to_le_bytes()); // dwFileDateLS

    // String entries (4-byte aligned key/value UTF-16LE pairs)
    for (k, v) in [("CompanyName", company), ("ProductName", product)] {
        while vs.len() % 4 != 0 {
            vs.push(0);
        }
        vs.extend_from_slice(&[0u8; 6]);
        push_utf16le_nul(&mut vs, k);
        while vs.len() % 4 != 0 {
            vs.push(0);
        }
        push_utf16le_nul(&mut vs, v);
    }

    // Fill DataEntry at offset 72
    put_u32_le(&mut rsrc, 72, rsrc_rva + payload_off as u32);
    put_u32_le(&mut rsrc, 76, vs.len() as u32);
    rsrc.extend_from_slice(&vs);
    rsrc
}

fn push_utf16le_nul(out: &mut Vec<u8>, s: &str) {
    for u in s.encode_utf16() {
        out.extend_from_slice(&u.to_le_bytes());
    }
    out.extend_from_slice(&0u16.to_le_bytes());
}

/// Construct a minimal valid DER X.509 Certificate structure with Subject CN & O attributes.
fn build_minimal_x509_der(cn: &str, org: &str) -> Vec<u8> {
    let make_rdn = |oid: &[u8], val: &str| -> Vec<u8> {
        let mut seq = Vec::new();
        seq.extend_from_slice(&der_tlv(0x06, oid));
        seq.extend_from_slice(&der_tlv(0x0C, val.as_bytes()));
        der_tlv(0x31, &der_tlv(0x30, &seq))
    };
    let mut name_body = Vec::new();
    name_body.extend_from_slice(&make_rdn(&[0x55, 0x04, 0x0A], org));
    name_body.extend_from_slice(&make_rdn(&[0x55, 0x04, 0x03], cn));
    let name = der_tlv(0x30, &name_body);

    let mut tbs = Vec::new();
    tbs.extend_from_slice(&der_tlv(0xA0, &der_tlv(0x02, &[0x02]))); // v3
    tbs.extend_from_slice(&der_tlv(0x02, &[0x01, 0x2A])); // serial
    tbs.extend_from_slice(&der_tlv(0x30, &der_tlv(0x06, &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B]))); // sha256WithRSA
    tbs.extend_from_slice(&name); // issuer
    tbs.extend_from_slice(&der_tlv(0x30, &[])); // validity placeholder
    tbs.extend_from_slice(&name); // subject
    let tbs_seq = der_tlv(0x30, &tbs);

    let sig_alg = der_tlv(
        0x30,
        &der_tlv(0x06, &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B]),
    );
    let sig_val = der_tlv(0x03, &[0x00, 0xDE, 0xAD, 0xBE, 0xEF]);

    let mut cert = Vec::new();
    cert.extend_from_slice(&tbs_seq);
    cert.extend_from_slice(&sig_alg);
    cert.extend_from_slice(&sig_val);
    der_tlv(0x30, &cert)
}

/// Wrap an X.509 DER certificate inside a minimal DER PKCS#7 ContentInfo / SignedData envelope.
fn wrap_minimal_pkcs7_signed_data(cert_der: &[u8]) -> Vec<u8> {
    let mut sd = Vec::new();
    sd.extend_from_slice(&der_tlv(0x02, &[0x01])); // version 1
    sd.extend_from_slice(&der_tlv(0x31, &[])); // digestAlgorithms
    sd.extend_from_slice(&der_tlv(0x30, &der_tlv(0x06, &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x01]))); // data
    sd.extend_from_slice(&der_tlv(0xA0, cert_der)); // [0] IMPLICIT certificates
    sd.extend_from_slice(&der_tlv(0x31, &[])); // signerInfos
    let signed_data = der_tlv(0x30, &sd);

    let mut ci = Vec::new();
    ci.extend_from_slice(&der_tlv(
        0x06,
        &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02], // 1.2.840.113549.1.7.2
    ));
    ci.extend_from_slice(&der_tlv(0xA0, &signed_data));
    der_tlv(0x30, &ci)
}

fn der_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(value.len() + 6);
    out.push(tag);
    let len = value.len();
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xFF {
        out.push(0x81);
        out.push(len as u8);
    } else {
        out.push(0x82);
        out.push(((len >> 8) & 0xFF) as u8);
        out.push((len & 0xFF) as u8);
    }
    out.extend_from_slice(value);
    out
}

// ============================================================================
// Synthetic IPA & JAR helpers
// ============================================================================

#[allow(clippy::too_many_arguments)]
fn build_ipa_info_plist_binary(
    bundle_id: &str,
    exe_name: &str,
    short_version: &str,
    bundle_version: &str,
    min_os: &str,
    ats_arbitrary_loads: bool,
    permissions: &[(&str, &str)],
    url_schemes: &[&str],
) -> Vec<u8> {
    let mut dict = PlistDict::new();
    dict.insert("CFBundleIdentifier".into(), PlistValue::String(bundle_id.into()));
    dict.insert("CFBundleName".into(), PlistValue::String(exe_name.into()));
    dict.insert("CFBundleExecutable".into(), PlistValue::String(exe_name.into()));
    dict.insert(
        "CFBundleShortVersionString".into(),
        PlistValue::String(short_version.into()),
    );
    dict.insert(
        "CFBundleVersion".into(),
        PlistValue::String(bundle_version.into()),
    );
    dict.insert("MinimumOSVersion".into(), PlistValue::String(min_os.into()));
    dict.insert("DTPlatformName".into(), PlistValue::String("iphoneos".into()));
    dict.insert(
        "CFBundleSupportedPlatforms".into(),
        PlistValue::Array(vec![PlistValue::String("iPhoneOS".into())]),
    );

    for &(k, v) in permissions {
        dict.insert(k.into(), PlistValue::String(v.into()));
    }

    let mut ats = PlistDict::new();
    ats.insert(
        "NSAllowsArbitraryLoads".into(),
        PlistValue::Boolean(ats_arbitrary_loads),
    );
    dict.insert(
        "NSAppTransportSecurity".into(),
        PlistValue::Dictionary(ats),
    );

    let mut url_type = PlistDict::new();
    url_type.insert(
        "CFBundleURLSchemes".into(),
        PlistValue::Array(
            url_schemes
                .iter()
                .map(|s| PlistValue::String((*s).into()))
                .collect(),
        ),
    );
    dict.insert(
        "CFBundleURLTypes".into(),
        PlistValue::Array(vec![PlistValue::Dictionary(url_type)]),
    );

    let mut out = Vec::new();
    let _ = PlistValue::Dictionary(dict).to_writer_binary(&mut out);
    out
}

#[allow(clippy::too_many_arguments)]
fn build_mobileprovision_bytes(
    name: &str,
    team_id: &str,
    app_id: &str,
    expiration_rfc3339: &str,
    get_task_allow: bool,
    aps_env: &str,
    device_count: usize,
    cert_bytes: &[u8],
) -> Vec<u8> {
    let mut dict = PlistDict::new();
    dict.insert("Name".into(), PlistValue::String(name.into()));
    dict.insert("AppIDName".into(), PlistValue::String(name.into()));
    dict.insert(
        "TeamIdentifier".into(),
        PlistValue::Array(vec![PlistValue::String(team_id.into())]),
    );
    dict.insert("TeamName".into(), PlistValue::String(format!("Team {team_id}")));
    dict.insert("UUID".into(), PlistValue::String(format!("uuid-{team_id}")));
    if let Ok(exp) = PlistDate::from_xml_format(expiration_rfc3339) {
        dict.insert("ExpirationDate".into(), PlistValue::Date(exp));
    }
    let devices: Vec<PlistValue> = (0..device_count)
        .map(|i| PlistValue::String(format!("00008110-001122334455{:04X}", i)))
        .collect();
    dict.insert("ProvisionedDevices".into(), PlistValue::Array(devices));
    dict.insert(
        "DeveloperCertificates".into(),
        PlistValue::Array(vec![PlistValue::Data(cert_bytes.to_vec())]),
    );

    let mut ent = PlistDict::new();
    ent.insert("application-identifier".into(), PlistValue::String(app_id.into()));
    ent.insert("get-task-allow".into(), PlistValue::Boolean(get_task_allow));
    ent.insert("aps-environment".into(), PlistValue::String(aps_env.into()));
    dict.insert("Entitlements".into(), PlistValue::Dictionary(ent));

    let mut xml = Vec::new();
    let _ = PlistValue::Dictionary(dict).to_writer_xml(&mut xml);

    // Wrap XML plist inside realistic CMS/DER framing bytes (just like real Apple `.mobileprovision`)
    let mut framed = vec![0x30, 0x82, 0x01, 0x00, 0x06, 0x09, 0x2A, 0x86, 0x48];
    framed.extend_from_slice(&xml);
    framed.extend_from_slice(&[0x31, 0x00, 0x30, 0x00]);
    framed
}

fn build_synthetic_classfile(minor: u16, major: u16, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + payload.len());
    out.extend_from_slice(&[0xCA, 0xFE, 0xBA, 0xBE]);
    out.extend_from_slice(&minor.to_be_bytes());
    out.extend_from_slice(&major.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

fn build_zip_bytes(entries: &[(&str, Vec<u8>)]) -> Vec<u8> {
    let mut cursor = Cursor::new(Vec::new());
    {
        let mut writer = ZipWriter::new(&mut cursor);
        let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
        for (name, data) in entries {
            if writer.start_file(*name, opts).is_ok() {
                let _ = writer.write_all(data);
            }
        }
        let _ = writer.finish();
    }
    cursor.into_inner()
}

fn put_u16_le(buf: &mut [u8], off: usize, val: u16) {
    if let Some(slice) = buf.get_mut(off..off + 2) {
        slice.copy_from_slice(&val.to_le_bytes());
    }
}

fn put_u32_le(buf: &mut [u8], off: usize, val: u32) {
    if let Some(slice) = buf.get_mut(off..off + 4) {
        slice.copy_from_slice(&val.to_le_bytes());
    }
}

fn put_u64_le(buf: &mut [u8], off: usize, val: u64) {
    if let Some(slice) = buf.get_mut(off..off + 8) {
        slice.copy_from_slice(&val.to_le_bytes());
    }
}
