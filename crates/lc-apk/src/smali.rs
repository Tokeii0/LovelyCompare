//! Complete Pure-Rust Dalvik Bytecode (`code_item.insns`) -> Smali Disassembler & Method-Level
//! Line Diff Engine.
//!
//! Covers all 256 Dalvik opcodes (`0x00..=0xFF`) across every Dalvik instruction format (`10x`,
//! `12x`, `11n`, `11x`, `10t`, `20t`, `22x`, `21t`, `21s`, `21h`, `21c`, `23x`, `22b`, `22t`,
//! `22s`, `22c`, `30t`, `32x`, `31i`, `31t`, `31c`, `35c`, `3rc`, `45cc`, `4rcc`, `51l`) plus
//! pseudo-instruction payload tables (`packed-switch-payload` `0x0100`, `sparse-switch-payload`
//! `0x0200`, `fill-array-data-payload` `0x0300`).
//!
//! All decoding is strictly bounds-checked: malformed or truncated bytecode emits
//! `.word 0xXXXX # truncated` (or diagnostic comments) and **never panics**.

use std::fmt::{self, Write as _};

use lc_core::DiffKind;
use serde::{Deserialize, Serialize};

/// Maximum number of elements printed inline for a single `fill-array-data-payload`.
const MAX_ARRAY_DATA_PREVIEW_ELEMS: usize = 256;

/// Resolved DEX `field_id_item` entry using raw Dalvik type descriptors.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DexFieldRef {
    pub class_descriptor: String,
    pub name: String,
    pub type_descriptor: String,
}

impl DexFieldRef {
    /// Format as Smali field reference: `Lcom/example/Foo;->host:Ljava/lang/String;`.
    pub fn to_smali(&self) -> String {
        format!(
            "{}->{}:{}",
            self.class_descriptor, self.name, self.type_descriptor
        )
    }
}

/// Resolved DEX `method_id_item` entry using raw Dalvik descriptors.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DexMethodRef {
    pub class_descriptor: String,
    pub name: String,
    /// Raw Dalvik proto descriptor, e.g. `(Ljava/lang/String;)V`.
    pub proto_descriptor: String,
}

impl DexMethodRef {
    /// Format as Smali method reference: `Lcom/example/Api;->send(Ljava/lang/String;)V`.
    pub fn to_smali(&self) -> String {
        format!(
            "{}->{}{}",
            self.class_descriptor, self.name, self.proto_descriptor
        )
    }
}

/// Owning DEX file's decoded reference tables used to resolve instruction operands into authentic
/// Smali literals, type descriptors, fields, methods, and prototypes.
#[derive(Debug, Clone, Default)]
pub struct DexTables {
    /// `string_ids` decoded MUTF-8 strings.
    pub strings: Vec<String>,
    /// `type_ids` raw Dalvik type descriptors (e.g. `Lcom/example/Foo;`, `[I`, `V`).
    pub types: Vec<String>,
    /// `proto_ids` raw Dalvik prototype descriptors (e.g. `(Ljava/lang/String;I)Z`).
    pub protos: Vec<String>,
    /// `field_ids` resolved class + name + type descriptor triples.
    pub fields: Vec<DexFieldRef>,
    /// `method_ids` resolved class + name + proto descriptor triples.
    pub methods: Vec<DexMethodRef>,
}

impl DexTables {
    /// Format a `string_ids` entry as a Smali quoted string literal.
    pub fn format_string(&self, idx: usize) -> String {
        match self.strings.get(idx) {
            Some(s) => format!("\"{}\"", escape_smali_string(s)),
            None => format!("string@{idx} # out-of-bounds"),
        }
    }

    /// Format a `type_ids` entry as a raw Dalvik type descriptor.
    pub fn format_type(&self, idx: usize) -> String {
        match self.types.get(idx) {
            Some(t) if !t.is_empty() => t.clone(),
            _ => format!("type@{idx}"),
        }
    }

    /// Format a `proto_ids` entry as a raw Dalvik prototype descriptor.
    pub fn format_proto(&self, idx: usize) -> String {
        match self.protos.get(idx) {
            Some(p) if !p.is_empty() => p.clone(),
            _ => format!("proto@{idx}"),
        }
    }

    /// Format a `field_ids` entry in Smali `Lcls;->name:Ltype;` notation.
    pub fn format_field(&self, idx: usize) -> String {
        match self.fields.get(idx) {
            Some(f) => f.to_smali(),
            None => format!("field@{idx}"),
        }
    }

    /// Format a `method_ids` entry in Smali `Lcls;->name(params)ret` notation.
    pub fn format_method(&self, idx: usize) -> String {
        match self.methods.get(idx) {
            Some(m) => m.to_smali(),
            None => format!("method@{idx}"),
        }
    }
}

/// Zero-allocation symbol resolver trait abstracting over public [`DexTables`] and compact
/// internal `IndexedDexTables` for both direct `fmt::Write` Smali disassembly and zero-alloc
/// symbolic bytecode BLAKE3 hashing.
pub(crate) trait DexSymbolResolver {
    fn write_string(&self, out: &mut String, idx: usize);
    fn write_type(&self, out: &mut String, idx: usize);
    fn write_proto(&self, out: &mut String, idx: usize);
    fn write_field(&self, out: &mut String, idx: usize);
    fn write_method(&self, out: &mut String, idx: usize);

    fn hash_string(&self, hasher: &mut blake3::Hasher, idx: usize);
    fn hash_type(&self, hasher: &mut blake3::Hasher, idx: usize);
    fn hash_proto(&self, hasher: &mut blake3::Hasher, idx: usize);
    fn hash_field(&self, hasher: &mut blake3::Hasher, idx: usize);
    fn hash_method(&self, hasher: &mut blake3::Hasher, idx: usize);
}

impl DexSymbolResolver for DexTables {
    fn write_string(&self, out: &mut String, idx: usize) {
        match self.strings.get(idx) {
            Some(s) => {
                out.push('"');
                escape_smali_string_into(s, out);
                out.push('"');
            }
            None => {
                let _ = write!(out, "string@{idx} # out-of-bounds");
            }
        }
    }

    fn write_type(&self, out: &mut String, idx: usize) {
        match self.types.get(idx) {
            Some(t) if !t.is_empty() => out.push_str(t),
            _ => {
                let _ = write!(out, "type@{idx}");
            }
        }
    }

    fn write_proto(&self, out: &mut String, idx: usize) {
        match self.protos.get(idx) {
            Some(p) if !p.is_empty() => out.push_str(p),
            _ => {
                let _ = write!(out, "proto@{idx}");
            }
        }
    }

    fn write_field(&self, out: &mut String, idx: usize) {
        match self.fields.get(idx) {
            Some(f) => {
                out.push_str(&f.class_descriptor);
                out.push_str("->");
                out.push_str(&f.name);
                out.push(':');
                out.push_str(&f.type_descriptor);
            }
            None => {
                let _ = write!(out, "field@{idx}");
            }
        }
    }

    fn write_method(&self, out: &mut String, idx: usize) {
        match self.methods.get(idx) {
            Some(m) => {
                out.push_str(&m.class_descriptor);
                out.push_str("->");
                out.push_str(&m.name);
                out.push_str(&m.proto_descriptor);
            }
            None => {
                let _ = write!(out, "method@{idx}");
            }
        }
    }

    fn hash_string(&self, hasher: &mut blake3::Hasher, idx: usize) {
        match self.strings.get(idx) {
            Some(s) => {
                hasher.update(&[0x11]);
                hasher.update(s.as_bytes());
                hasher.update(&[0x00]);
            }
            None => {
                hasher.update(&[0x21]);
                hasher.update(&(idx as u64).to_le_bytes());
            }
        }
    }

    fn hash_type(&self, hasher: &mut blake3::Hasher, idx: usize) {
        match self.types.get(idx) {
            Some(t) if !t.is_empty() => {
                hasher.update(&[0x12]);
                hasher.update(t.as_bytes());
                hasher.update(&[0x00]);
            }
            _ => {
                hasher.update(&[0x22]);
                hasher.update(&(idx as u64).to_le_bytes());
            }
        }
    }

    fn hash_proto(&self, hasher: &mut blake3::Hasher, idx: usize) {
        match self.protos.get(idx) {
            Some(p) if !p.is_empty() => {
                hasher.update(&[0x15]);
                hasher.update(p.as_bytes());
                hasher.update(&[0x00]);
            }
            _ => {
                hasher.update(&[0x25]);
                hasher.update(&(idx as u64).to_le_bytes());
            }
        }
    }

    fn hash_field(&self, hasher: &mut blake3::Hasher, idx: usize) {
        match self.fields.get(idx) {
            Some(f) => {
                hasher.update(&[0x13]);
                hasher.update(f.class_descriptor.as_bytes());
                hasher.update(&[0x00]);
                hasher.update(f.name.as_bytes());
                hasher.update(&[0x00]);
                hasher.update(f.type_descriptor.as_bytes());
                hasher.update(&[0x00]);
            }
            None => {
                hasher.update(&[0x23]);
                hasher.update(&(idx as u64).to_le_bytes());
            }
        }
    }

    fn hash_method(&self, hasher: &mut blake3::Hasher, idx: usize) {
        match self.methods.get(idx) {
            Some(m) => {
                hasher.update(&[0x14]);
                hasher.update(m.class_descriptor.as_bytes());
                hasher.update(&[0x00]);
                hasher.update(m.name.as_bytes());
                hasher.update(&[0x00]);
                hasher.update(m.proto_descriptor.as_bytes());
                hasher.update(&[0x00]);
            }
            None => {
                hasher.update(&[0x24]);
                hasher.update(&(idx as u64).to_le_bytes());
            }
        }
    }
}

/// Dalvik instruction encoding format identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InsnFormat {
    F10x,
    F12x,
    F11n,
    F11x,
    F10t,
    F20t,
    F22x,
    F21t,
    F21s,
    F21h,
    F21c,
    F23x,
    F22b,
    F22t,
    F22s,
    F22c,
    F30t,
    F32x,
    F31i,
    F31t,
    F31c,
    F35c,
    F3rc,
    F45cc,
    F4rcc,
    F51l,
    Unused,
}

impl InsnFormat {
    /// Width of the instruction in 16-bit Dalvik code units.
    pub const fn width_units(self) -> usize {
        match self {
            Self::F10x | Self::F12x | Self::F11n | Self::F11x | Self::F10t | Self::Unused => 1,
            Self::F20t
            | Self::F22x
            | Self::F21t
            | Self::F21s
            | Self::F21h
            | Self::F21c
            | Self::F23x
            | Self::F22b
            | Self::F22t
            | Self::F22s
            | Self::F22c => 2,
            Self::F30t
            | Self::F32x
            | Self::F31i
            | Self::F31t
            | Self::F31c
            | Self::F35c
            | Self::F3rc => 3,
            Self::F45cc | Self::F4rcc => 4,
            Self::F51l => 5,
        }
    }
}

/// Constant-pool or payload reference kind carried by a Dalvik opcode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefKind {
    None,
    String,
    Type,
    Field,
    Method,
    Proto,
    CallSite,
    MethodHandle,
    MethodAndProto,
    ArrayData,
    PackedSwitch,
    SparseSwitch,
    WideLiteral,
}

/// Full specification entry for one of the 256 Dalvik opcodes (`0x00..=0xFF`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpcodeSpec {
    pub opcode: u8,
    pub mnemonic: &'static str,
    pub format: InsnFormat,
    pub ref_kind: RefKind,
}

impl OpcodeSpec {
    /// Width of this opcode in 16-bit code units.
    pub const fn width_units(self) -> usize {
        self.format.width_units()
    }
}

/// Return the width in 16-bit code units for any Dalvik opcode `0x00..=0xFF`.
pub const fn instruction_width_units(op: u8) -> usize {
    opcode_spec(op).width_units()
}

/// Look up the complete Dalvik [`OpcodeSpec`] for any opcode byte `0x00..=0xFF`.
pub const fn opcode_spec(op: u8) -> OpcodeSpec {
    use InsnFormat as F;
    use RefKind as R;

    let (mnemonic, format, ref_kind) = match op {
        0x00 => ("nop", F::F10x, R::None),
        0x01 => ("move", F::F12x, R::None),
        0x02 => ("move/from16", F::F22x, R::None),
        0x03 => ("move/16", F::F32x, R::None),
        0x04 => ("move-wide", F::F12x, R::None),
        0x05 => ("move-wide/from16", F::F22x, R::None),
        0x06 => ("move-wide/16", F::F32x, R::None),
        0x07 => ("move-object", F::F12x, R::None),
        0x08 => ("move-object/from16", F::F22x, R::None),
        0x09 => ("move-object/16", F::F32x, R::None),
        0x0a => ("move-result", F::F11x, R::None),
        0x0b => ("move-result-wide", F::F11x, R::None),
        0x0c => ("move-result-object", F::F11x, R::None),
        0x0d => ("move-exception", F::F11x, R::None),
        0x0e => ("return-void", F::F10x, R::None),
        0x0f => ("return", F::F11x, R::None),
        0x10 => ("return-wide", F::F11x, R::None),
        0x11 => ("return-object", F::F11x, R::None),
        0x12 => ("const/4", F::F11n, R::None),
        0x13 => ("const/16", F::F21s, R::None),
        0x14 => ("const", F::F31i, R::None),
        0x15 => ("const/high16", F::F21h, R::None),
        0x16 => ("const-wide/16", F::F21s, R::WideLiteral),
        0x17 => ("const-wide/32", F::F31i, R::WideLiteral),
        0x18 => ("const-wide", F::F51l, R::WideLiteral),
        0x19 => ("const-wide/high16", F::F21h, R::WideLiteral),
        0x1a => ("const-string", F::F21c, R::String),
        0x1b => ("const-string/jumbo", F::F31c, R::String),
        0x1c => ("const-class", F::F21c, R::Type),
        0x1d => ("monitor-enter", F::F11x, R::None),
        0x1e => ("monitor-exit", F::F11x, R::None),
        0x1f => ("check-cast", F::F21c, R::Type),
        0x20 => ("instance-of", F::F22c, R::Type),
        0x21 => ("array-length", F::F12x, R::None),
        0x22 => ("new-instance", F::F21c, R::Type),
        0x23 => ("new-array", F::F22c, R::Type),
        0x24 => ("filled-new-array", F::F35c, R::Type),
        0x25 => ("filled-new-array/range", F::F3rc, R::Type),
        0x26 => ("fill-array-data", F::F31t, R::ArrayData),
        0x27 => ("throw", F::F11x, R::None),
        0x28 => ("goto", F::F10t, R::None),
        0x29 => ("goto/16", F::F20t, R::None),
        0x2a => ("goto/32", F::F30t, R::None),
        0x2b => ("packed-switch", F::F31t, R::PackedSwitch),
        0x2c => ("sparse-switch", F::F31t, R::SparseSwitch),
        0x2d => ("cmpl-float", F::F23x, R::None),
        0x2e => ("cmpg-float", F::F23x, R::None),
        0x2f => ("cmpl-double", F::F23x, R::None),
        0x30 => ("cmpg-double", F::F23x, R::None),
        0x31 => ("cmp-long", F::F23x, R::None),
        0x32 => ("if-eq", F::F22t, R::None),
        0x33 => ("if-ne", F::F22t, R::None),
        0x34 => ("if-lt", F::F22t, R::None),
        0x35 => ("if-ge", F::F22t, R::None),
        0x36 => ("if-gt", F::F22t, R::None),
        0x37 => ("if-le", F::F22t, R::None),
        0x38 => ("if-eqz", F::F21t, R::None),
        0x39 => ("if-nez", F::F21t, R::None),
        0x3a => ("if-ltz", F::F21t, R::None),
        0x3b => ("if-gez", F::F21t, R::None),
        0x3c => ("if-gtz", F::F21t, R::None),
        0x3d => ("if-lez", F::F21t, R::None),
        0x3e..=0x43 => ("unused", F::Unused, R::None),
        0x44 => ("aget", F::F23x, R::None),
        0x45 => ("aget-wide", F::F23x, R::None),
        0x46 => ("aget-object", F::F23x, R::None),
        0x47 => ("aget-boolean", F::F23x, R::None),
        0x48 => ("aget-byte", F::F23x, R::None),
        0x49 => ("aget-char", F::F23x, R::None),
        0x4a => ("aget-short", F::F23x, R::None),
        0x4b => ("aput", F::F23x, R::None),
        0x4c => ("aput-wide", F::F23x, R::None),
        0x4d => ("aput-object", F::F23x, R::None),
        0x4e => ("aput-boolean", F::F23x, R::None),
        0x4f => ("aput-byte", F::F23x, R::None),
        0x50 => ("aput-char", F::F23x, R::None),
        0x51 => ("aput-short", F::F23x, R::None),
        0x52 => ("iget", F::F22c, R::Field),
        0x53 => ("iget-wide", F::F22c, R::Field),
        0x54 => ("iget-object", F::F22c, R::Field),
        0x55 => ("iget-boolean", F::F22c, R::Field),
        0x56 => ("iget-byte", F::F22c, R::Field),
        0x57 => ("iget-char", F::F22c, R::Field),
        0x58 => ("iget-short", F::F22c, R::Field),
        0x59 => ("iput", F::F22c, R::Field),
        0x5a => ("iput-wide", F::F22c, R::Field),
        0x5b => ("iput-object", F::F22c, R::Field),
        0x5c => ("iput-boolean", F::F22c, R::Field),
        0x5d => ("iput-byte", F::F22c, R::Field),
        0x5e => ("iput-char", F::F22c, R::Field),
        0x5f => ("iput-short", F::F22c, R::Field),
        0x60 => ("sget", F::F21c, R::Field),
        0x61 => ("sget-wide", F::F21c, R::Field),
        0x62 => ("sget-object", F::F21c, R::Field),
        0x63 => ("sget-boolean", F::F21c, R::Field),
        0x64 => ("sget-byte", F::F21c, R::Field),
        0x65 => ("sget-char", F::F21c, R::Field),
        0x66 => ("sget-short", F::F21c, R::Field),
        0x67 => ("sput", F::F21c, R::Field),
        0x68 => ("sput-wide", F::F21c, R::Field),
        0x69 => ("sput-object", F::F21c, R::Field),
        0x6a => ("sput-boolean", F::F21c, R::Field),
        0x6b => ("sput-byte", F::F21c, R::Field),
        0x6c => ("sput-char", F::F21c, R::Field),
        0x6d => ("sput-short", F::F21c, R::Field),
        0x6e => ("invoke-virtual", F::F35c, R::Method),
        0x6f => ("invoke-super", F::F35c, R::Method),
        0x70 => ("invoke-direct", F::F35c, R::Method),
        0x71 => ("invoke-static", F::F35c, R::Method),
        0x72 => ("invoke-interface", F::F35c, R::Method),
        0x73 => ("unused", F::Unused, R::None),
        0x74 => ("invoke-virtual/range", F::F3rc, R::Method),
        0x75 => ("invoke-super/range", F::F3rc, R::Method),
        0x76 => ("invoke-direct/range", F::F3rc, R::Method),
        0x77 => ("invoke-static/range", F::F3rc, R::Method),
        0x78 => ("invoke-interface/range", F::F3rc, R::Method),
        0x79 | 0x7a => ("unused", F::Unused, R::None),
        0x7b => ("neg-int", F::F12x, R::None),
        0x7c => ("not-int", F::F12x, R::None),
        0x7d => ("neg-long", F::F12x, R::None),
        0x7e => ("not-long", F::F12x, R::None),
        0x7f => ("neg-float", F::F12x, R::None),
        0x80 => ("neg-double", F::F12x, R::None),
        0x81 => ("int-to-long", F::F12x, R::None),
        0x82 => ("int-to-float", F::F12x, R::None),
        0x83 => ("int-to-double", F::F12x, R::None),
        0x84 => ("long-to-int", F::F12x, R::None),
        0x85 => ("long-to-float", F::F12x, R::None),
        0x86 => ("long-to-double", F::F12x, R::None),
        0x87 => ("float-to-int", F::F12x, R::None),
        0x88 => ("float-to-long", F::F12x, R::None),
        0x89 => ("float-to-double", F::F12x, R::None),
        0x8a => ("double-to-int", F::F12x, R::None),
        0x8b => ("double-to-long", F::F12x, R::None),
        0x8c => ("double-to-float", F::F12x, R::None),
        0x8d => ("int-to-byte", F::F12x, R::None),
        0x8e => ("int-to-char", F::F12x, R::None),
        0x8f => ("int-to-short", F::F12x, R::None),
        0x90 => ("add-int", F::F23x, R::None),
        0x91 => ("sub-int", F::F23x, R::None),
        0x92 => ("mul-int", F::F23x, R::None),
        0x93 => ("div-int", F::F23x, R::None),
        0x94 => ("rem-int", F::F23x, R::None),
        0x95 => ("and-int", F::F23x, R::None),
        0x96 => ("or-int", F::F23x, R::None),
        0x97 => ("xor-int", F::F23x, R::None),
        0x98 => ("shl-int", F::F23x, R::None),
        0x99 => ("shr-int", F::F23x, R::None),
        0x9a => ("ushr-int", F::F23x, R::None),
        0x9b => ("add-long", F::F23x, R::None),
        0x9c => ("sub-long", F::F23x, R::None),
        0x9d => ("mul-long", F::F23x, R::None),
        0x9e => ("div-long", F::F23x, R::None),
        0x9f => ("rem-long", F::F23x, R::None),
        0xa0 => ("and-long", F::F23x, R::None),
        0xa1 => ("or-long", F::F23x, R::None),
        0xa2 => ("xor-long", F::F23x, R::None),
        0xa3 => ("shl-long", F::F23x, R::None),
        0xa4 => ("shr-long", F::F23x, R::None),
        0xa5 => ("ushr-long", F::F23x, R::None),
        0xa6 => ("add-float", F::F23x, R::None),
        0xa7 => ("sub-float", F::F23x, R::None),
        0xa8 => ("mul-float", F::F23x, R::None),
        0xa9 => ("div-float", F::F23x, R::None),
        0xaa => ("rem-float", F::F23x, R::None),
        0xab => ("add-double", F::F23x, R::None),
        0xac => ("sub-double", F::F23x, R::None),
        0xad => ("mul-double", F::F23x, R::None),
        0xae => ("div-double", F::F23x, R::None),
        0xaf => ("rem-double", F::F23x, R::None),
        0xb0 => ("add-int/2addr", F::F12x, R::None),
        0xb1 => ("sub-int/2addr", F::F12x, R::None),
        0xb2 => ("mul-int/2addr", F::F12x, R::None),
        0xb3 => ("div-int/2addr", F::F12x, R::None),
        0xb4 => ("rem-int/2addr", F::F12x, R::None),
        0xb5 => ("and-int/2addr", F::F12x, R::None),
        0xb6 => ("or-int/2addr", F::F12x, R::None),
        0xb7 => ("xor-int/2addr", F::F12x, R::None),
        0xb8 => ("shl-int/2addr", F::F12x, R::None),
        0xb9 => ("shr-int/2addr", F::F12x, R::None),
        0xba => ("ushr-int/2addr", F::F12x, R::None),
        0xbb => ("add-long/2addr", F::F12x, R::None),
        0xbc => ("sub-long/2addr", F::F12x, R::None),
        0xbd => ("mul-long/2addr", F::F12x, R::None),
        0xbe => ("div-long/2addr", F::F12x, R::None),
        0xbf => ("rem-long/2addr", F::F12x, R::None),
        0xc0 => ("and-long/2addr", F::F12x, R::None),
        0xc1 => ("or-long/2addr", F::F12x, R::None),
        0xc2 => ("xor-long/2addr", F::F12x, R::None),
        0xc3 => ("shl-long/2addr", F::F12x, R::None),
        0xc4 => ("shr-long/2addr", F::F12x, R::None),
        0xc5 => ("ushr-long/2addr", F::F12x, R::None),
        0xc6 => ("add-float/2addr", F::F12x, R::None),
        0xc7 => ("sub-float/2addr", F::F12x, R::None),
        0xc8 => ("mul-float/2addr", F::F12x, R::None),
        0xc9 => ("div-float/2addr", F::F12x, R::None),
        0xca => ("rem-float/2addr", F::F12x, R::None),
        0xcb => ("add-double/2addr", F::F12x, R::None),
        0xcc => ("sub-double/2addr", F::F12x, R::None),
        0xcd => ("mul-double/2addr", F::F12x, R::None),
        0xce => ("div-double/2addr", F::F12x, R::None),
        0xcf => ("rem-double/2addr", F::F12x, R::None),
        0xd0 => ("add-int/lit16", F::F22s, R::None),
        0xd1 => ("rsub-int", F::F22s, R::None),
        0xd2 => ("mul-int/lit16", F::F22s, R::None),
        0xd3 => ("div-int/lit16", F::F22s, R::None),
        0xd4 => ("rem-int/lit16", F::F22s, R::None),
        0xd5 => ("and-int/lit16", F::F22s, R::None),
        0xd6 => ("or-int/lit16", F::F22s, R::None),
        0xd7 => ("xor-int/lit16", F::F22s, R::None),
        0xd8 => ("add-int/lit8", F::F22b, R::None),
        0xd9 => ("rsub-int/lit8", F::F22b, R::None),
        0xda => ("mul-int/lit8", F::F22b, R::None),
        0xdb => ("div-int/lit8", F::F22b, R::None),
        0xdc => ("rem-int/lit8", F::F22b, R::None),
        0xdd => ("and-int/lit8", F::F22b, R::None),
        0xde => ("or-int/lit8", F::F22b, R::None),
        0xdf => ("xor-int/lit8", F::F22b, R::None),
        0xe0 => ("shl-int/lit8", F::F22b, R::None),
        0xe1 => ("shr-int/lit8", F::F22b, R::None),
        0xe2 => ("ushr-int/lit8", F::F22b, R::None),
        0xe3..=0xf9 => ("unused", F::Unused, R::None),
        0xfa => ("invoke-polymorphic", F::F45cc, R::MethodAndProto),
        0xfb => ("invoke-polymorphic/range", F::F4rcc, R::MethodAndProto),
        0xfc => ("invoke-custom", F::F35c, R::CallSite),
        0xfd => ("invoke-custom/range", F::F3rc, R::CallSite),
        0xfe => ("const-method-handle", F::F21c, R::MethodHandle),
        0xff => ("const-method-type", F::F21c, R::Proto),
    };

    OpcodeSpec {
        opcode: op,
        mnemonic,
        format,
        ref_kind,
    }
}

/// Method header and `code_item` instruction array fed into [`disassemble_method`].
#[derive(Debug, Clone, Copy)]
pub struct SmaliMethodInput<'a> {
    pub name: &'a str,
    /// Raw Dalvik prototype descriptor, e.g. `(Ljava/lang/String;)V`.
    pub proto_descriptor: &'a str,
    pub access_flags: u32,
    pub registers_size: u16,
    pub ins_size: u16,
    pub outs_size: u16,
    pub insns: &'a [u16],
}

/// Format Dalvik `ACC_*` method access flags into space-separated Smali keywords.
pub fn format_access_flags(access_flags: u32) -> String {
    const FLAGS: &[(u32, &str)] = &[
        (0x0001, "public"),
        (0x0002, "private"),
        (0x0004, "protected"),
        (0x0008, "static"),
        (0x0010, "final"),
        (0x0020, "synchronized"),
        (0x0040, "bridge"),
        (0x0080, "varargs"),
        (0x0100, "native"),
        (0x0400, "abstract"),
        (0x0800, "strictfp"),
        (0x1000, "synthetic"),
        (0x1_0000, "constructor"),
        (0x2_0000, "declared-synchronized"),
    ];

    let mut parts = Vec::new();
    for &(mask, kw) in FLAGS {
        if (access_flags & mask) != 0 {
            parts.push(kw);
        }
    }
    parts.join(" ")
}

/// Escape a UTF-8 string into Smali double-quoted literal contents.
pub fn escape_smali_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    escape_smali_string_into(s, &mut out);
    out
}

/// Append Smali-escaped string contents directly into `out` with zero extra allocation.
pub(crate) fn escape_smali_string_into(s: &str, out: &mut String) {
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 || c as u32 == 0x7F => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum LabelKind {
    Goto,
    Cond,
    PackedSwitchData,
    PackedSwitchCase,
    SparseSwitchData,
    SparseSwitchCase,
    ArrayData,
}

impl LabelKind {
    const fn prefix(self) -> &'static str {
        match self {
            Self::Goto => "goto",
            Self::Cond => "cond",
            Self::PackedSwitchData => "pswitch_data",
            Self::PackedSwitchCase => "pswitch",
            Self::SparseSwitchData => "sswitch_data",
            Self::SparseSwitchCase => "sswitch",
            Self::ArrayData => "array",
        }
    }
}

/// Disassemble a complete Dalvik method (`code_item`) into authentic Smali syntax wrapped in
/// `.method ...` / `.end method`.
pub fn disassemble_method(input: &SmaliMethodInput<'_>, tables: &DexTables) -> String {
    disassemble_method_with(input, tables)
}

/// Internal generic Smali disassembler operating on any [`DexSymbolResolver`] (zero intermediate
/// `DexTables` construction for lazy method disassembly).
pub(crate) fn disassemble_method_with<R: DexSymbolResolver>(
    input: &SmaliMethodInput<'_>,
    tables: &R,
) -> String {
    let mut out = String::with_capacity(input.insns.len().saturating_mul(24).saturating_add(96));
    let flags = format_access_flags(input.access_flags);
    if flags.is_empty() {
        let _ = writeln!(out, ".method {}{}", input.name, input.proto_descriptor);
    } else {
        let _ = writeln!(
            out,
            ".method {flags} {}{}",
            input.name, input.proto_descriptor
        );
    }
    let _ = writeln!(out, "    .registers {}", input.registers_size);
    if !input.insns.is_empty() {
        disassemble_insns_into(
            &mut out,
            input.insns,
            input.registers_size,
            input.ins_size,
            tables,
        );
    }
    out.push_str(".end method");
    out
}

/// Disassemble raw 16-bit Dalvik `insns` code units into indented Smali instructions, resolved
/// branch labels (`:goto_XXXX`, `:cond_XXXX`, switch/array labels), and inline payload directives.
///
/// Strictly bounds-checked: malformed or truncated bytecode emits `.word 0xXXXX # truncated`
/// instead of panicking.
pub fn disassemble_insns(
    insns: &[u16],
    registers_size: u16,
    ins_size: u16,
    _outs_size: u16,
    tables: &DexTables,
) -> String {
    if insns.is_empty() {
        return String::new();
    }
    let mut out = String::with_capacity(insns.len().saturating_mul(20));
    disassemble_insns_into(&mut out, insns, registers_size, ins_size, tables);
    out
}

fn disassemble_insns_into<R: DexSymbolResolver>(
    out: &mut String,
    insns: &[u16],
    registers_size: u16,
    ins_size: u16,
    tables: &R,
) {
    let reg_ctx = RegFormatter::new(registers_size, ins_size);

    // Pass 1: discover valid instruction PCs via O(1) `Vec<bool>`, branch targets, and switch origins.
    let mut valid_pcs = vec![false; insns.len()];
    let mut pending_targets: Vec<(i64, LabelKind)> = Vec::new();
    let mut switch_origins: Vec<(usize, usize)> = Vec::new();

    let mut pc = 0usize;
    while pc < insns.len() {
        valid_pcs[pc] = true;
        let u0 = insns[pc];
        let op = (u0 & 0x00FF) as u8;

        if op == 0x00 {
            if let Some(payload_len) = valid_payload_units(insns, pc) {
                pc = pc.saturating_add(payload_len);
                continue;
            }
            if matches!(u0, 0x0100 | 0x0200 | 0x0300) {
                pc += 1;
                continue;
            }
        }

        let spec = opcode_spec(op);
        let width = spec.width_units();
        if pc.saturating_add(width) > insns.len() {
            pc += 1;
            continue;
        }

        match spec.format {
            InsnFormat::F10t => {
                let off = i64::from(((u0 >> 8) as u8) as i8);
                pending_targets.push((pc as i64 + off, LabelKind::Goto));
            }
            InsnFormat::F20t => {
                let off = i64::from(insns[pc + 1] as i16);
                pending_targets.push((pc as i64 + off, LabelKind::Goto));
            }
            InsnFormat::F30t => {
                let off = i64::from(read_i32_units(insns[pc + 1], insns[pc + 2]));
                pending_targets.push((pc as i64 + off, LabelKind::Goto));
            }
            InsnFormat::F21t | InsnFormat::F22t => {
                let off = i64::from(insns[pc + 1] as i16);
                pending_targets.push((pc as i64 + off, LabelKind::Cond));
            }
            InsnFormat::F31t => {
                let off = i64::from(read_i32_units(insns[pc + 1], insns[pc + 2]));
                let target = pc as i64 + off;
                let kind = match spec.ref_kind {
                    RefKind::ArrayData => LabelKind::ArrayData,
                    RefKind::PackedSwitch => LabelKind::PackedSwitchData,
                    RefKind::SparseSwitch => LabelKind::SparseSwitchData,
                    _ => LabelKind::Goto,
                };
                pending_targets.push((target, kind));
                if matches!(spec.ref_kind, RefKind::PackedSwitch | RefKind::SparseSwitch)
                    && target >= 0
                    && (target as usize) < insns.len()
                {
                    let target_pc = target as usize;
                    if !switch_origins.iter().any(|&(p, _)| p == target_pc) {
                        switch_origins.push((target_pc, pc));
                    }
                }
            }
            _ => {}
        }

        pc += width;
    }

    // Pass 1b: collect branch labels referenced from packed-switch and sparse-switch payloads.
    for &(payload_pc, switch_pc) in &switch_origins {
        if !is_valid_pc(&valid_pcs, payload_pc) {
            continue;
        }
        if valid_payload_units(insns, payload_pc).is_some() {
            let ident = insns[payload_pc];
            match ident {
                0x0100 => {
                    let size = usize::from(insns[payload_pc + 1]);
                    for k in 0..size {
                        let base = payload_pc + 4 + k * 2;
                        let rel = i64::from(read_i32_units(insns[base], insns[base + 1]));
                        pending_targets
                            .push((switch_pc as i64 + rel, LabelKind::PackedSwitchCase));
                    }
                }
                0x0200 => {
                    let size = usize::from(insns[payload_pc + 1]);
                    let targets_base = payload_pc + 2 + size * 2;
                    for k in 0..size {
                        let base = targets_base + k * 2;
                        let rel = i64::from(read_i32_units(insns[base], insns[base + 1]));
                        pending_targets
                            .push((switch_pc as i64 + rel, LabelKind::SparseSwitchCase));
                    }
                }
                _ => {}
            }
        }
    }

    let mut labels: Vec<(usize, LabelKind)> = Vec::with_capacity(pending_targets.len());
    for (target, kind) in pending_targets {
        if target >= 0 {
            let t = target as usize;
            if is_valid_pc(&valid_pcs, t) {
                labels.push((t, kind));
            }
        }
    }
    labels.sort_unstable();
    labels.dedup();
    let mut label_idx = 0usize;

    // Pass 2: emit instructions, labels, and payloads directly via `fmt::Write` (zero per-operand Strings).
    pc = 0;
    while pc < insns.len() {
        while label_idx < labels.len() && labels[label_idx].0 < pc {
            label_idx += 1;
        }
        while label_idx < labels.len() && labels[label_idx].0 == pc {
            let kind = labels[label_idx].1;
            let _ = writeln!(out, "    :{}_{pc:04x}", kind.prefix());
            label_idx += 1;
        }

        let u0 = insns[pc];
        let op = (u0 & 0x00FF) as u8;

        // Pseudo-instruction payloads (`0x0100`, `0x0200`, `0x0300`).
        if op == 0x00 && matches!(u0, 0x0100 | 0x0200 | 0x0300) {
            if let Some(payload_len) = valid_payload_units(insns, pc) {
                let switch_origin = switch_origins
                    .iter()
                    .find(|&&(p, _)| p == pc)
                    .map(|&(_, orig)| orig);
                emit_payload(out, insns, pc, payload_len, switch_origin, &valid_pcs);
                pc = pc.saturating_add(payload_len);
            } else {
                let _ = writeln!(out, "    .word 0x{u0:04x} # truncated");
                pc += 1;
            }
            continue;
        }

        let spec = opcode_spec(op);
        if spec.format == InsnFormat::Unused {
            let _ = writeln!(out, "    .word 0x{u0:04x} # unused opcode 0x{op:02x}");
            pc += 1;
            continue;
        }

        let width = spec.width_units();
        if pc.saturating_add(width) > insns.len() {
            let _ = writeln!(out, "    .word 0x{u0:04x} # truncated");
            pc += 1;
            continue;
        }

        emit_instruction(
            out,
            pc,
            spec,
            &insns[pc..pc + width],
            &reg_ctx,
            tables,
            &valid_pcs,
        );
        pc += width;
    }
}

#[inline]
fn is_valid_pc(valid_pcs: &[bool], pc: usize) -> bool {
    valid_pcs.get(pc).copied().unwrap_or(false)
}

/// Single-pass zero-allocation analyzer over raw `code_item.insns` bytes computing BOTH:
/// 1. `opcode_hash` (BLAKE3 hex digest of canonical Dalvik opcode stream, matching `extract_dalvik_opcodes`),
/// 2. `symbolic_hash` (32-byte BLAKE3 digest over opcodes, registers, literals, payloads, and
///    resolved string/type/field/method/proto bytes from `tables`, completely immune to DEX
///    constant-pool index renumbering across builds with ZERO Smali heap allocations).
pub(crate) fn hash_insns_opcodes_and_symbolic<R: DexSymbolResolver>(
    raw_insns: &[u8],
    little_endian: bool,
    registers_size: u16,
    ins_size: u16,
    tables: &R,
) -> (String, [u8; 32]) {
    let unit_count = raw_insns.len() / 2;
    let mut op_hasher = blake3::Hasher::new();
    let mut op_buf = [0u8; 64];
    let mut op_buf_len = 0usize;
    let mut op_diverged = false;

    let mut sym_hasher = blake3::Hasher::new();
    sym_hasher.update(&registers_size.to_le_bytes());
    sym_hasher.update(&ins_size.to_le_bytes());
    sym_hasher.update(&(unit_count as u32).to_le_bytes());

    let mut pc = 0usize;
    while pc < unit_count {
        let u0 = read_unit_raw(raw_insns, pc, little_endian);
        let op = (u0 & 0x00FF) as u8;

        if op == 0x00 && matches!(u0, 0x0100 | 0x0200 | 0x0300) {
            if let Some(plen) = valid_payload_units_raw(raw_insns, unit_count, pc, little_endian) {
                sym_hasher.update(&[0xF1]);
                if little_endian {
                    sym_hasher.update(&raw_insns[pc * 2..(pc + plen) * 2]);
                } else {
                    for k in 0..plen {
                        let u = read_unit_raw(raw_insns, pc + k, false);
                        sym_hasher.update(&u.to_le_bytes());
                    }
                }
                pc = pc.saturating_add(plen);
                continue;
            } else {
                // Truncated payload header/body — mark opcode stream for exact fallback pass.
                op_diverged = true;
                sym_hasher.update(&[0xF2]);
                sym_hasher.update(&u0.to_le_bytes());
                pc += 1;
                continue;
            }
        }

        let spec = opcode_spec(op);
        if spec.format == InsnFormat::Unused {
            op_buf[op_buf_len] = op;
            op_buf_len += 1;
            if op_buf_len == op_buf.len() {
                op_hasher.update(&op_buf);
                op_buf_len = 0;
            }
            sym_hasher.update(&[0xF3]);
            sym_hasher.update(&u0.to_le_bytes());
            pc += 1;
            continue;
        }

        let width = spec.width_units();
        if pc.saturating_add(width) > unit_count {
            op_diverged = true;
            sym_hasher.update(&[0xF4]);
            sym_hasher.update(&u0.to_le_bytes());
            pc += 1;
            continue;
        }

        op_buf[op_buf_len] = op;
        op_buf_len += 1;
        if op_buf_len == op_buf.len() {
            op_hasher.update(&op_buf);
            op_buf_len = 0;
        }

        sym_hasher.update(&[0x01]);
        match spec.format {
            InsnFormat::F21c | InsnFormat::F22c => {
                sym_hasher.update(&u0.to_le_bytes());
                let idx = usize::from(read_unit_raw(raw_insns, pc + 1, little_endian));
                hash_ref(&mut sym_hasher, spec.ref_kind, idx, tables);
            }
            InsnFormat::F31c => {
                sym_hasher.update(&u0.to_le_bytes());
                let lo = usize::from(read_unit_raw(raw_insns, pc + 1, little_endian));
                let hi = usize::from(read_unit_raw(raw_insns, pc + 2, little_endian));
                hash_ref(&mut sym_hasher, spec.ref_kind, lo | (hi << 16), tables);
            }
            InsnFormat::F35c | InsnFormat::F3rc => {
                let u2 = read_unit_raw(raw_insns, pc + 2, little_endian);
                sym_hasher.update(&u0.to_le_bytes());
                sym_hasher.update(&u2.to_le_bytes());
                let idx = usize::from(read_unit_raw(raw_insns, pc + 1, little_endian));
                hash_ref(&mut sym_hasher, spec.ref_kind, idx, tables);
            }
            InsnFormat::F45cc | InsnFormat::F4rcc => {
                let u2 = read_unit_raw(raw_insns, pc + 2, little_endian);
                sym_hasher.update(&u0.to_le_bytes());
                sym_hasher.update(&u2.to_le_bytes());
                let method_idx = usize::from(read_unit_raw(raw_insns, pc + 1, little_endian));
                let proto_idx = usize::from(read_unit_raw(raw_insns, pc + 3, little_endian));
                tables.hash_method(&mut sym_hasher, method_idx);
                tables.hash_proto(&mut sym_hasher, proto_idx);
            }
            _ => {
                // Non-reference instruction formats carry only opcode, registers, literals, and
                // relative offsets — zero constant-pool indices to resolve.
                if little_endian {
                    sym_hasher.update(&raw_insns[pc * 2..(pc + width) * 2]);
                } else {
                    for k in 0..width {
                        let u = read_unit_raw(raw_insns, pc + k, false);
                        sym_hasher.update(&u.to_le_bytes());
                    }
                }
            }
        }

        pc += width;
    }

    let opcode_hash = if !op_diverged {
        if op_buf_len > 0 {
            op_hasher.update(&op_buf[..op_buf_len]);
        }
        op_hasher.finalize().to_hex().to_string()
    } else {
        hash_dalvik_opcodes_exact(raw_insns, little_endian)
    };

    let symbolic_hash = *sym_hasher.finalize().as_bytes();
    (opcode_hash, symbolic_hash)
}

#[inline]
fn read_unit_raw(raw_insns: &[u8], pc: usize, little_endian: bool) -> u16 {
    let off = pc * 2;
    let b0 = raw_insns[off];
    let b1 = raw_insns[off + 1];
    if little_endian {
        u16::from_le_bytes([b0, b1])
    } else {
        u16::from_be_bytes([b0, b1])
    }
}

fn valid_payload_units_raw(
    raw_insns: &[u8],
    unit_count: usize,
    pc: usize,
    little_endian: bool,
) -> Option<usize> {
    if pc >= unit_count {
        return None;
    }
    let ident = read_unit_raw(raw_insns, pc, little_endian);
    let total = match ident {
        0x0100 => {
            if pc.checked_add(4)? > unit_count {
                return None;
            }
            let size = usize::from(read_unit_raw(raw_insns, pc + 1, little_endian));
            4usize.checked_add(size.checked_mul(2)?)?
        }
        0x0200 => {
            if pc.checked_add(2)? > unit_count {
                return None;
            }
            let size = usize::from(read_unit_raw(raw_insns, pc + 1, little_endian));
            2usize.checked_add(size.checked_mul(4)?)?
        }
        0x0300 => {
            if pc.checked_add(4)? > unit_count {
                return None;
            }
            let elem_width = usize::from(read_unit_raw(raw_insns, pc + 1, little_endian));
            let lo = usize::from(read_unit_raw(raw_insns, pc + 2, little_endian));
            let hi = usize::from(read_unit_raw(raw_insns, pc + 3, little_endian));
            let count = lo | (hi << 16);
            let data_bytes = elem_width.checked_mul(count)?;
            let data_units = data_bytes.checked_add(1)? / 2;
            4usize.checked_add(data_units)?
        }
        _ => return None,
    };

    if pc.checked_add(total)? <= unit_count {
        Some(total)
    } else {
        None
    }
}

fn hash_dalvik_opcodes_exact(raw_insns: &[u8], little_endian: bool) -> String {
    let unit_count = raw_insns.len() / 2;
    let mut hasher = blake3::Hasher::new();
    let mut buf = [0u8; 64];
    let mut buf_len = 0usize;
    let mut idx = 0usize;

    while idx < unit_count {
        let unit = read_unit_raw(raw_insns, idx, little_endian);
        let op = (unit & 0x00FF) as u8;
        if op == 0x00 {
            match unit {
                0x0100 if idx + 1 < unit_count => {
                    let size = usize::from(read_unit_raw(raw_insns, idx + 1, little_endian));
                    idx = idx.saturating_add(4usize.saturating_add(size.saturating_mul(2)).max(1));
                    continue;
                }
                0x0200 if idx + 1 < unit_count => {
                    let size = usize::from(read_unit_raw(raw_insns, idx + 1, little_endian));
                    idx = idx.saturating_add(2usize.saturating_add(size.saturating_mul(4)).max(1));
                    continue;
                }
                0x0300 if idx + 3 < unit_count => {
                    let elem_width = usize::from(read_unit_raw(raw_insns, idx + 1, little_endian));
                    let count = usize::from(read_unit_raw(raw_insns, idx + 2, little_endian))
                        | (usize::from(read_unit_raw(raw_insns, idx + 3, little_endian)) << 16);
                    let payload_units = elem_width.saturating_mul(count).saturating_add(1) / 2;
                    idx = idx.saturating_add(4usize.saturating_add(payload_units).max(1));
                    continue;
                }
                _ => {}
            }
        }
        buf[buf_len] = op;
        buf_len += 1;
        if buf_len == buf.len() {
            hasher.update(&buf);
            buf_len = 0;
        }
        let step = instruction_width_units(op);
        idx = idx.saturating_add(step);
    }
    if buf_len > 0 {
        hasher.update(&buf[..buf_len]);
    }
    hasher.finalize().to_hex().to_string()
}

#[inline]
fn hash_ref<R: DexSymbolResolver>(
    hasher: &mut blake3::Hasher,
    kind: RefKind,
    idx: usize,
    tables: &R,
) {
    match kind {
        RefKind::String => tables.hash_string(hasher, idx),
        RefKind::Type => tables.hash_type(hasher, idx),
        RefKind::Field => tables.hash_field(hasher, idx),
        RefKind::Method => tables.hash_method(hasher, idx),
        RefKind::Proto => tables.hash_proto(hasher, idx),
        RefKind::CallSite => {
            hasher.update(&[0x31]);
            hasher.update(&(idx as u64).to_le_bytes());
        }
        RefKind::MethodHandle => {
            hasher.update(&[0x32]);
            hasher.update(&(idx as u64).to_le_bytes());
        }
        _ => {
            hasher.update(&[0x33]);
            hasher.update(&(idx as u64).to_le_bytes());
        }
    }
}

/// Check if a pseudo-instruction payload at `pc` (`0x0100`, `0x0200`, `0x0300`) fits completely
/// inside `insns`, returning its exact code-unit length if valid or `None` if truncated/malformed.
fn valid_payload_units(insns: &[u16], pc: usize) -> Option<usize> {
    let ident = *insns.get(pc)?;
    let total = match ident {
        0x0100 => {
            // packed-switch-payload: ident(1) + size(1) + first_key(2) + targets(size * 2)
            if pc.checked_add(4)? > insns.len() {
                return None;
            }
            let size = usize::from(insns[pc + 1]);
            4usize.checked_add(size.checked_mul(2)?)?
        }
        0x0200 => {
            // sparse-switch-payload: ident(1) + size(1) + keys(size * 2) + targets(size * 2)
            if pc.checked_add(2)? > insns.len() {
                return None;
            }
            let size = usize::from(insns[pc + 1]);
            2usize.checked_add(size.checked_mul(4)?)?
        }
        0x0300 => {
            // fill-array-data-payload: ident(1) + elem_width(1) + size(2) + ceil(size * elem_width / 2)
            if pc.checked_add(4)? > insns.len() {
                return None;
            }
            let elem_width = usize::from(insns[pc + 1]);
            let count = (usize::from(insns[pc + 2])) | (usize::from(insns[pc + 3]) << 16);
            let data_bytes = elem_width.checked_mul(count)?;
            let data_units = data_bytes.checked_add(1)? / 2;
            4usize.checked_add(data_units)?
        }
        _ => return None,
    };

    if pc.checked_add(total)? <= insns.len() {
        Some(total)
    } else {
        None
    }
}

fn emit_payload(
    out: &mut String,
    insns: &[u16],
    pc: usize,
    payload_len: usize,
    switch_origin: Option<usize>,
    valid_pcs: &[bool],
) {
    match insns[pc] {
        0x0100 => {
            let size = usize::from(insns[pc + 1]);
            let first_key = read_i32_units(insns[pc + 2], insns[pc + 3]);
            let _ = writeln!(out, "    .packed-switch {}", HexI32(first_key));
            for k in 0..size {
                let base = pc + 4 + k * 2;
                let rel = read_i32_units(insns[base], insns[base + 1]);
                out.push_str("        ");
                write_switch_case_target(
                    out,
                    switch_origin,
                    rel,
                    LabelKind::PackedSwitchCase,
                    valid_pcs,
                );
                out.push('\n');
            }
            let _ = writeln!(out, "    .end packed-switch");
        }
        0x0200 => {
            let size = usize::from(insns[pc + 1]);
            let targets_base = pc + 2 + size * 2;
            let _ = writeln!(out, "    .sparse-switch");
            for k in 0..size {
                let k_base = pc + 2 + k * 2;
                let t_base = targets_base + k * 2;
                let key = read_i32_units(insns[k_base], insns[k_base + 1]);
                let rel = read_i32_units(insns[t_base], insns[t_base + 1]);
                let _ = write!(out, "        {} -> ", HexI32(key));
                write_switch_case_target(
                    out,
                    switch_origin,
                    rel,
                    LabelKind::SparseSwitchCase,
                    valid_pcs,
                );
                out.push('\n');
            }
            let _ = writeln!(out, "    .end sparse-switch");
        }
        0x0300 => {
            let elem_width = usize::from(insns[pc + 1]);
            let count = (usize::from(insns[pc + 2])) | (usize::from(insns[pc + 3]) << 16);
            let _ = writeln!(out, "    .array-data {elem_width}");
            if elem_width > 0 && count > 0 {
                let data_units = &insns[pc + 4..pc + payload_len];
                let shown = count.min(MAX_ARRAY_DATA_PREVIEW_ELEMS);
                let mut raw_bytes = Vec::with_capacity(data_units.len() * 2);
                for &u in data_units {
                    raw_bytes.extend_from_slice(&u.to_le_bytes());
                }
                for i in 0..shown {
                    let start = i * elem_width;
                    let end = start + elem_width;
                    let Some(chunk) = raw_bytes.get(start..end) else {
                        break;
                    };
                    match elem_width {
                        1 => {
                            let _ = writeln!(out, "        0x{:02x}t", chunk[0]);
                        }
                        2 => {
                            let v = u16::from_le_bytes([chunk[0], chunk[1]]);
                            let _ = writeln!(out, "        0x{v:04x}s");
                        }
                        4 => {
                            let v = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
                            let _ = writeln!(out, "        0x{v:08x}");
                        }
                        8 => {
                            let v = u64::from_le_bytes([
                                chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5],
                                chunk[6], chunk[7],
                            ]);
                            let _ = writeln!(out, "        0x{v:016x}L");
                        }
                        _ => {
                            out.push_str("        0x");
                            for b in chunk {
                                let _ = write!(out, "{b:02x}");
                            }
                            out.push('\n');
                        }
                    }
                }
                if count > shown {
                    let payload_hash = blake3::hash(&raw_bytes).to_hex();
                    let _ = writeln!(
                        out,
                        "        # ... {} more elements (blake3:{})",
                        count - shown,
                        &payload_hash[..16]
                    );
                }
            }
            let _ = writeln!(out, "    .end array-data");
        }
        other => {
            let _ = writeln!(out, "    .word 0x{other:04x} # unknown payload");
        }
    }
}

fn write_switch_case_target(
    out: &mut String,
    switch_origin: Option<usize>,
    rel: i32,
    kind: LabelKind,
    valid_pcs: &[bool],
) {
    match switch_origin {
        Some(origin) => write_branch_target(out, origin as i64 + i64::from(rel), kind, valid_pcs),
        None => {
            let _ = write!(out, ":{}_rel # {:+}", kind.prefix(), rel);
        }
    }
}

fn write_branch_target(out: &mut String, target: i64, kind: LabelKind, valid_pcs: &[bool]) {
    if target >= 0 && is_valid_pc(valid_pcs, target as usize) {
        let _ = write!(out, ":{}_{:04x}", kind.prefix(), target as usize);
    } else {
        let _ = write!(out, ":{}_invalid # target {target}", kind.prefix());
    }
}

fn emit_instruction<R: DexSymbolResolver>(
    out: &mut String,
    pc: usize,
    spec: OpcodeSpec,
    units: &[u16],
    regs: &RegFormatter,
    tables: &R,
    valid_pcs: &[bool],
) {
    let u0 = units[0];
    let mn = spec.mnemonic;

    match spec.format {
        InsnFormat::F10x => {
            let _ = writeln!(out, "    {mn}");
        }
        InsnFormat::F12x => {
            let a = u32::from((u0 >> 8) & 0x0F);
            let b = u32::from((u0 >> 12) & 0x0F);
            let _ = writeln!(out, "    {mn} {}, {}", regs.disp(a), regs.disp(b));
        }
        InsnFormat::F11n => {
            let a = u32::from((u0 >> 8) & 0x0F);
            let lit = i32::from((u0 as i16) >> 12);
            let _ = writeln!(out, "    {mn} {}, {}", regs.disp(a), HexI32(lit));
        }
        InsnFormat::F11x => {
            let aa = u32::from((u0 >> 8) & 0xFF);
            let _ = writeln!(out, "    {mn} {}", regs.disp(aa));
        }
        InsnFormat::F10t => {
            let off = i64::from(((u0 >> 8) as u8) as i8);
            let _ = write!(out, "    {mn} ");
            write_branch_target(out, pc as i64 + off, LabelKind::Goto, valid_pcs);
            out.push('\n');
        }
        InsnFormat::F20t => {
            let off = i64::from(units[1] as i16);
            let _ = write!(out, "    {mn} ");
            write_branch_target(out, pc as i64 + off, LabelKind::Goto, valid_pcs);
            out.push('\n');
        }
        InsnFormat::F22x => {
            let aa = u32::from((u0 >> 8) & 0xFF);
            let bbbb = u32::from(units[1]);
            let _ = writeln!(out, "    {mn} {}, {}", regs.disp(aa), regs.disp(bbbb));
        }
        InsnFormat::F21t => {
            let aa = u32::from((u0 >> 8) & 0xFF);
            let off = i64::from(units[1] as i16);
            let _ = write!(out, "    {mn} {}, ", regs.disp(aa));
            write_branch_target(out, pc as i64 + off, LabelKind::Cond, valid_pcs);
            out.push('\n');
        }
        InsnFormat::F21s => {
            let aa = u32::from((u0 >> 8) & 0xFF);
            let lit_i16 = units[1] as i16;
            if spec.ref_kind == RefKind::WideLiteral {
                let _ = writeln!(
                    out,
                    "    {mn} {}, {}",
                    regs.disp(aa),
                    HexI64(i64::from(lit_i16))
                );
            } else {
                let _ = writeln!(
                    out,
                    "    {mn} {}, {}",
                    regs.disp(aa),
                    HexI32(i32::from(lit_i16))
                );
            }
        }
        InsnFormat::F21h => {
            let aa = u32::from((u0 >> 8) & 0xFF);
            if spec.ref_kind == RefKind::WideLiteral {
                let val = (u64::from(units[1]) << 48) as i64;
                let _ = writeln!(out, "    {mn} {}, {}", regs.disp(aa), HexI64(val));
            } else {
                let val = (u32::from(units[1]) << 16) as i32;
                let _ = writeln!(out, "    {mn} {}, {}", regs.disp(aa), HexI32(val));
            }
        }
        InsnFormat::F21c => {
            let aa = u32::from((u0 >> 8) & 0xFF);
            let idx = usize::from(units[1]);
            let _ = write!(out, "    {mn} {}, ", regs.disp(aa));
            write_ref(out, spec.ref_kind, idx, tables);
            out.push('\n');
        }
        InsnFormat::F23x => {
            let aa = u32::from((u0 >> 8) & 0xFF);
            let bb = u32::from(units[1] & 0xFF);
            let cc = u32::from((units[1] >> 8) & 0xFF);
            let _ = writeln!(
                out,
                "    {mn} {}, {}, {}",
                regs.disp(aa),
                regs.disp(bb),
                regs.disp(cc)
            );
        }
        InsnFormat::F22b => {
            let aa = u32::from((u0 >> 8) & 0xFF);
            let bb = u32::from(units[1] & 0xFF);
            let lit = i32::from(((units[1] >> 8) as u8) as i8);
            let _ = writeln!(
                out,
                "    {mn} {}, {}, {}",
                regs.disp(aa),
                regs.disp(bb),
                HexI32(lit)
            );
        }
        InsnFormat::F22t => {
            let a = u32::from((u0 >> 8) & 0x0F);
            let b = u32::from((u0 >> 12) & 0x0F);
            let off = i64::from(units[1] as i16);
            let _ = write!(out, "    {mn} {}, {}, ", regs.disp(a), regs.disp(b));
            write_branch_target(out, pc as i64 + off, LabelKind::Cond, valid_pcs);
            out.push('\n');
        }
        InsnFormat::F22s => {
            let a = u32::from((u0 >> 8) & 0x0F);
            let b = u32::from((u0 >> 12) & 0x0F);
            let lit = i32::from(units[1] as i16);
            let _ = writeln!(
                out,
                "    {mn} {}, {}, {}",
                regs.disp(a),
                regs.disp(b),
                HexI32(lit)
            );
        }
        InsnFormat::F22c => {
            let a = u32::from((u0 >> 8) & 0x0F);
            let b = u32::from((u0 >> 12) & 0x0F);
            let idx = usize::from(units[1]);
            let _ = write!(out, "    {mn} {}, {}, ", regs.disp(a), regs.disp(b));
            write_ref(out, spec.ref_kind, idx, tables);
            out.push('\n');
        }
        InsnFormat::F30t => {
            let off = i64::from(read_i32_units(units[1], units[2]));
            let _ = write!(out, "    {mn} ");
            write_branch_target(out, pc as i64 + off, LabelKind::Goto, valid_pcs);
            out.push('\n');
        }
        InsnFormat::F32x => {
            let aaaa = u32::from(units[1]);
            let bbbb = u32::from(units[2]);
            let _ = writeln!(out, "    {mn} {}, {}", regs.disp(aaaa), regs.disp(bbbb));
        }
        InsnFormat::F31i => {
            let aa = u32::from((u0 >> 8) & 0xFF);
            let val = read_i32_units(units[1], units[2]);
            if spec.ref_kind == RefKind::WideLiteral {
                let _ = writeln!(
                    out,
                    "    {mn} {}, {}",
                    regs.disp(aa),
                    HexI64(i64::from(val))
                );
            } else {
                let _ = writeln!(out, "    {mn} {}, {}", regs.disp(aa), HexI32(val));
            }
        }
        InsnFormat::F31t => {
            let aa = u32::from((u0 >> 8) & 0xFF);
            let off = i64::from(read_i32_units(units[1], units[2]));
            let kind = match spec.ref_kind {
                RefKind::ArrayData => LabelKind::ArrayData,
                RefKind::PackedSwitch => LabelKind::PackedSwitchData,
                RefKind::SparseSwitch => LabelKind::SparseSwitchData,
                _ => LabelKind::Goto,
            };
            let _ = write!(out, "    {mn} {}, ", regs.disp(aa));
            write_branch_target(out, pc as i64 + off, kind, valid_pcs);
            out.push('\n');
        }
        InsnFormat::F31c => {
            let aa = u32::from((u0 >> 8) & 0xFF);
            let idx = (usize::from(units[1])) | (usize::from(units[2]) << 16);
            let _ = write!(out, "    {mn} {}, ", regs.disp(aa));
            write_ref(out, spec.ref_kind, idx, tables);
            out.push('\n');
        }
        InsnFormat::F35c => {
            let _ = write!(out, "    {mn} ");
            let invalid_cnt = write_35c_regs(out, u0, units[2], regs);
            out.push_str(", ");
            let idx = usize::from(units[1]);
            write_ref(out, spec.ref_kind, idx, tables);
            if let Some(raw_count) = invalid_cnt {
                let _ = write!(out, " # invalid arg count {raw_count}");
            }
            out.push('\n');
        }
        InsnFormat::F3rc => {
            let count = usize::from((u0 >> 8) & 0xFF);
            let idx = usize::from(units[1]);
            let first = u32::from(units[2]);
            let _ = write!(out, "    {mn} ");
            write_3rc_regs(out, first, count, regs);
            out.push_str(", ");
            write_ref(out, spec.ref_kind, idx, tables);
            out.push('\n');
        }
        InsnFormat::F45cc => {
            let _ = write!(out, "    {mn} ");
            let invalid_cnt = write_35c_regs(out, u0, units[2], regs);
            out.push_str(", ");
            tables.write_method(out, usize::from(units[1]));
            out.push_str(", ");
            tables.write_proto(out, usize::from(units[3]));
            if let Some(raw_count) = invalid_cnt {
                let _ = write!(out, " # invalid arg count {raw_count}");
            }
            out.push('\n');
        }
        InsnFormat::F4rcc => {
            let count = usize::from((u0 >> 8) & 0xFF);
            let method_idx = usize::from(units[1]);
            let first = u32::from(units[2]);
            let proto_idx = usize::from(units[3]);
            let _ = write!(out, "    {mn} ");
            write_3rc_regs(out, first, count, regs);
            out.push_str(", ");
            tables.write_method(out, method_idx);
            out.push_str(", ");
            tables.write_proto(out, proto_idx);
            out.push('\n');
        }
        InsnFormat::F51l => {
            let aa = u32::from((u0 >> 8) & 0xFF);
            let val = (u64::from(units[1])
                | (u64::from(units[2]) << 16)
                | (u64::from(units[3]) << 32)
                | (u64::from(units[4]) << 48)) as i64;
            let _ = writeln!(out, "    {mn} {}, {}", regs.disp(aa), HexI64(val));
        }
        InsnFormat::Unused => {
            let _ = writeln!(out, "    .word 0x{u0:04x} # unused");
        }
    }
}

fn write_ref<R: DexSymbolResolver>(out: &mut String, kind: RefKind, idx: usize, tables: &R) {
    match kind {
        RefKind::String => tables.write_string(out, idx),
        RefKind::Type => tables.write_type(out, idx),
        RefKind::Field => tables.write_field(out, idx),
        RefKind::Method => tables.write_method(out, idx),
        RefKind::Proto => tables.write_proto(out, idx),
        RefKind::CallSite => {
            let _ = write!(out, "call_site@{idx}");
        }
        RefKind::MethodHandle => {
            let _ = write!(out, "method_handle@{idx}");
        }
        _ => {
            let _ = write!(out, "ref@{idx}");
        }
    }
}

fn write_35c_regs(out: &mut String, u0: u16, u2: u16, regs: &RegFormatter) -> Option<usize> {
    let raw_count = usize::from((u0 >> 12) & 0x0F);
    let count = raw_count.min(5);
    let slots = [
        u32::from(u2 & 0x0F),
        u32::from((u2 >> 4) & 0x0F),
        u32::from((u2 >> 8) & 0x0F),
        u32::from((u2 >> 12) & 0x0F),
        u32::from((u0 >> 8) & 0x0F),
    ];
    out.push('{');
    for (i, &r) in slots[..count].iter().enumerate() {
        if i > 0 {
            out.push_str(", ");
        }
        let _ = write!(out, "{}", regs.disp(r));
    }
    out.push('}');
    if raw_count > 5 { Some(raw_count) } else { None }
}

fn write_3rc_regs(out: &mut String, first: u32, count: usize, regs: &RegFormatter) {
    if count == 0 {
        out.push_str("{}");
    } else {
        let last = first.saturating_add((count - 1) as u32);
        let _ = write!(out, "{{{} .. {}}}", regs.disp(first), regs.disp(last));
    }
}

#[derive(Debug, Clone, Copy)]
struct RegFormatter {
    registers_size: u32,
    locals_size: u32,
    has_params: bool,
}

impl RegFormatter {
    fn new(registers_size: u16, ins_size: u16) -> Self {
        let regs = u32::from(registers_size);
        let ins = u32::from(ins_size);
        Self {
            registers_size: regs,
            locals_size: regs.saturating_sub(ins),
            has_params: ins > 0 && regs >= ins,
        }
    }

    #[inline]
    fn disp(self, reg: u32) -> RegDisplay {
        if self.has_params && reg >= self.locals_size && reg < self.registers_size {
            RegDisplay('p', reg - self.locals_size)
        } else {
            RegDisplay('v', reg)
        }
    }
}

struct RegDisplay(char, u32);

impl fmt::Display for RegDisplay {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}{}", self.0, self.1)
    }
}

struct HexI32(i32);

impl fmt::Display for HexI32 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.0 < 0 {
            write!(f, "-0x{:x}", self.0.unsigned_abs())
        } else {
            write!(f, "0x{:x}", self.0)
        }
    }
}

struct HexI64(i64);

impl fmt::Display for HexI64 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.0 < 0 {
            write!(f, "-0x{:x}L", self.0.unsigned_abs())
        } else {
            write!(f, "0x{:x}L", self.0)
        }
    }
}

fn read_i32_units(lo: u16, hi: u16) -> i32 {
    (u32::from(lo) | (u32::from(hi) << 16)) as i32
}

// ============================================================================
// Method-Level Smali Line Diff Helper (LCS-based, deterministic, pure-Rust)
// ============================================================================

/// A single aligned line in a method-level Smali diff between left and right DEX methods.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SmaliDiffLine {
    pub kind: DiffKind,
    pub left_line: Option<usize>,
    pub right_line: Option<usize>,
    pub text: String,
}

/// Compute a deterministic line-level diff between two optional Smali method disassemblies.
pub fn diff_smali_text(left: Option<&str>, right: Option<&str>) -> Vec<SmaliDiffLine> {
    let l_lines: Vec<&str> = left.map(|s| s.lines().collect()).unwrap_or_default();
    let r_lines: Vec<&str> = right.map(|s| s.lines().collect()).unwrap_or_default();

    if l_lines.is_empty() {
        return r_lines
            .iter()
            .enumerate()
            .map(|(idx, &line)| SmaliDiffLine {
                kind: DiffKind::Added,
                left_line: None,
                right_line: Some(idx + 1),
                text: line.to_string(),
            })
            .collect();
    }
    if r_lines.is_empty() {
        return l_lines
            .iter()
            .enumerate()
            .map(|(idx, &line)| SmaliDiffLine {
                kind: DiffKind::Removed,
                left_line: Some(idx + 1),
                right_line: None,
                text: line.to_string(),
            })
            .collect();
    }

    // Strip common prefix/suffix to keep DP table small and fast even on large methods.
    let mut prefix = 0usize;
    while prefix < l_lines.len() && prefix < r_lines.len() && l_lines[prefix] == r_lines[prefix] {
        prefix += 1;
    }
    let mut suffix = 0usize;
    while suffix < (l_lines.len() - prefix)
        && suffix < (r_lines.len() - prefix)
        && l_lines[l_lines.len() - 1 - suffix] == r_lines[r_lines.len() - 1 - suffix]
    {
        suffix += 1;
    }

    let mut out = Vec::with_capacity(l_lines.len().max(r_lines.len()) + 8);
    for (idx, &line) in l_lines[..prefix].iter().enumerate() {
        out.push(SmaliDiffLine {
            kind: DiffKind::Unchanged,
            left_line: Some(idx + 1),
            right_line: Some(idx + 1),
            text: line.to_string(),
        });
    }

    let l_mid = &l_lines[prefix..l_lines.len() - suffix];
    let r_mid = &r_lines[prefix..r_lines.len() - suffix];
    let m = l_mid.len();
    let n = r_mid.len();

    // Guard DP memory for pathological ultra-long methods (> 2048 changed lines).
    if m.saturating_mul(n) > 4_194_304 {
        for (i, &line) in l_mid.iter().enumerate() {
            out.push(SmaliDiffLine {
                kind: DiffKind::Removed,
                left_line: Some(prefix + i + 1),
                right_line: None,
                text: line.to_string(),
            });
        }
        for (j, &line) in r_mid.iter().enumerate() {
            out.push(SmaliDiffLine {
                kind: DiffKind::Added,
                left_line: None,
                right_line: Some(prefix + j + 1),
                text: line.to_string(),
            });
        }
    } else if m > 0 || n > 0 {
        let mut dp = vec![vec![0u32; n + 1]; m + 1];
        for i in (0..m).rev() {
            for j in (0..n).rev() {
                dp[i][j] = if l_mid[i] == r_mid[j] {
                    dp[i + 1][j + 1] + 1
                } else {
                    dp[i + 1][j].max(dp[i][j + 1])
                };
            }
        }
        let mut i = 0usize;
        let mut j = 0usize;
        while i < m && j < n {
            if l_mid[i] == r_mid[j] {
                out.push(SmaliDiffLine {
                    kind: DiffKind::Unchanged,
                    left_line: Some(prefix + i + 1),
                    right_line: Some(prefix + j + 1),
                    text: l_mid[i].to_string(),
                });
                i += 1;
                j += 1;
            } else if dp[i + 1][j] >= dp[i][j + 1] {
                out.push(SmaliDiffLine {
                    kind: DiffKind::Removed,
                    left_line: Some(prefix + i + 1),
                    right_line: None,
                    text: l_mid[i].to_string(),
                });
                i += 1;
            } else {
                out.push(SmaliDiffLine {
                    kind: DiffKind::Added,
                    left_line: None,
                    right_line: Some(prefix + j + 1),
                    text: r_mid[j].to_string(),
                });
                j += 1;
            }
        }
        while i < m {
            out.push(SmaliDiffLine {
                kind: DiffKind::Removed,
                left_line: Some(prefix + i + 1),
                right_line: None,
                text: l_mid[i].to_string(),
            });
            i += 1;
        }
        while j < n {
            out.push(SmaliDiffLine {
                kind: DiffKind::Added,
                left_line: None,
                right_line: Some(prefix + j + 1),
                text: r_mid[j].to_string(),
            });
            j += 1;
        }
    }

    let l_suf_start = l_lines.len() - suffix;
    let r_suf_start = r_lines.len() - suffix;
    for k in 0..suffix {
        out.push(SmaliDiffLine {
            kind: DiffKind::Unchanged,
            left_line: Some(l_suf_start + k + 1),
            right_line: Some(r_suf_start + k + 1),
            text: l_lines[l_suf_start + k].to_string(),
        });
    }

    out
}
