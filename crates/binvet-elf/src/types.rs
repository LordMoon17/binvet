//! Data models for parsed ELF32/ELF64 dynamic linkage surfaces.

use serde::{Deserialize, Serialize};

/// ELF word width (`EI_CLASS`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ElfClass {
    /// 32-bit ELF (`ELFCLASS32 = 1`).
    Elf32,
    /// 64-bit ELF (`ELFCLASS64 = 2`).
    Elf64,
}

/// ELF byte order (`EI_DATA`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ElfEndian {
    /// Two's complement little-endian (`ELFDATA2LSB = 1`).
    Little,
    /// Two's complement big-endian (`ELFDATA2MSB = 2`).
    Big,
}

/// Canonical CPU architecture (`e_machine`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ElfArch {
    /// `EM_X86_64` (`62`).
    X86_64,
    /// `EM_386` (`3`).
    I386,
    /// `EM_AARCH64` (`183`).
    Aarch64,
    /// `EM_ARM` (`40`).
    Arm,
    /// `EM_PPC64` (`21`).
    Ppc64,
    /// `EM_S390` (`22`).
    S390x,
    /// `EM_RISCV` (`243`).
    Riscv,
    /// `EM_LOONGARCH` (`258`).
    LoongArch,
    /// Other `e_machine` value.
    Other(u16),
}

impl ElfArch {
    /// Map raw `e_machine` code to [`ElfArch`].
    pub const fn from_e_machine(code: u16) -> Self {
        match code {
            62 => Self::X86_64,
            3 => Self::I386,
            183 => Self::Aarch64,
            40 => Self::Arm,
            21 => Self::Ppc64,
            22 => Self::S390x,
            243 => Self::Riscv,
            258 => Self::LoongArch,
            other => Self::Other(other),
        }
    }

    /// Return the baseline `auditwheel` / PEP 600 architecture name if supported.
    pub const fn policy_arch_name(
        &self,
        class: ElfClass,
        endian: ElfEndian,
    ) -> Option<&'static str> {
        match (self, class, endian) {
            (Self::X86_64, ElfClass::Elf64, ElfEndian::Little) => Some("x86_64"),
            (Self::I386, ElfClass::Elf32, ElfEndian::Little) => Some("i686"),
            (Self::Aarch64, ElfClass::Elf64, ElfEndian::Little) => Some("aarch64"),
            (Self::Arm, ElfClass::Elf32, ElfEndian::Little) => Some("armv7l"),
            (Self::Ppc64, ElfClass::Elf64, ElfEndian::Little) => Some("ppc64le"),
            (Self::S390x, ElfClass::Elf64, ElfEndian::Big) => Some("s390x"),
            (Self::Riscv, ElfClass::Elf64, ElfEndian::Little) => Some("riscv64"),
            (Self::LoongArch, ElfClass::Elf64, ElfEndian::Little) => Some("loongarch64"),
            _ => None,
        }
    }
}

/// Disambiguated state of the ELF Section Header Table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SectionHeaderMode {
    /// Standard `0 < e_shnum < SHN_LORESERVE` with `e_shoff != 0`.
    Standard {
        /// Number of section headers.
        count: u32,
    },
    /// Genuine section-header-stripped binary (`e_shnum == 0 && e_shoff == 0`).
    Sectionless,
    /// Valid gABI extended section count (`e_shnum == 0 && e_shoff != 0`, `shdr[0].sh_size >= SHN_LORESERVE` or `PN_XNUM`-only `0`).
    Extended {
        /// Resolved section count from `shdr[0].sh_size`.
        count: u32,
    },
}

/// ELF symbol binding (`ELF_ST_BIND`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum SymbolBind {
    /// `STB_LOCAL` (`0`).
    Local,
    /// `STB_GLOBAL` (`1`).
    Global,
    /// `STB_WEAK` (`2`).
    Weak,
    /// `STB_GNU_UNIQUE` (`10`).
    GnuUnique,
    /// Other binding code.
    Other(u8),
}

impl SymbolBind {
    /// Decode `st_info >> 4`.
    pub const fn from_raw(raw: u8) -> Self {
        match raw {
            0 => Self::Local,
            1 => Self::Global,
            2 => Self::Weak,
            10 => Self::GnuUnique,
            other => Self::Other(other),
        }
    }
}

/// ELF symbol type (`ELF_ST_TYPE`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum SymbolType {
    /// `STT_NOTYPE` (`0`).
    NoType,
    /// `STT_OBJECT` (`1`).
    Object,
    /// `STT_FUNC` (`2`).
    Func,
    /// `STT_SECTION` (`3`).
    Section,
    /// `STT_FILE` (`4`).
    File,
    /// `STT_COMMON` (`5`).
    Common,
    /// `STT_TLS` (`6`).
    Tls,
    /// `STT_GNU_IFUNC` (`10`).
    GnuIfunc,
    /// Other symbol type code.
    Other(u8),
}

impl SymbolType {
    /// Decode `st_info & 0xf`.
    pub const fn from_raw(raw: u8) -> Self {
        match raw {
            0 => Self::NoType,
            1 => Self::Object,
            2 => Self::Func,
            3 => Self::Section,
            4 => Self::File,
            5 => Self::Common,
            6 => Self::Tls,
            10 => Self::GnuIfunc,
            other => Self::Other(other),
        }
    }
}

/// ELF symbol visibility (`ELF_ST_VISIBILITY`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum SymbolVisibility {
    /// `STV_DEFAULT` (`0`).
    Default,
    /// `STV_INTERNAL` (`1`).
    Internal,
    /// `STV_HIDDEN` (`2`).
    Hidden,
    /// `STV_PROTECTED` (`3`).
    Protected,
}

impl SymbolVisibility {
    /// Decode `st_other & 0x3`.
    pub const fn from_raw(raw: u8) -> Self {
        match raw & 0x3 {
            0 => Self::Default,
            1 => Self::Internal,
            2 => Self::Hidden,
            _ => Self::Protected,
        }
    }
}

/// Composite key identifying an exported dynamic symbol including `.symver` `@`/`@@` semantics.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct VersionedSymbolKey {
    /// Unadorned symbol name.
    pub name: String,
    /// Optional GNU version tag (e.g., `LIB_1.0`, `LIB_2.0`), `None` for unversioned base exports.
    pub version: Option<String>,
    /// `true` for default (`@@`) or unversioned exports; `false` for non-default (`@`) compat exports.
    pub is_default_version: bool,
}

/// Parsed entry from `.dynsym` (`DT_SYMTAB`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ElfSymbol {
    /// Index in `.dynsym`.
    pub index: u32,
    /// Symbol name from `.dynstr`.
    pub name: String,
    /// Symbol value (`st_value`).
    pub value: u64,
    /// Symbol size in bytes (`st_size`).
    pub size: u64,
    /// Symbol binding.
    pub bind: SymbolBind,
    /// Symbol type.
    pub sym_type: SymbolType,
    /// Symbol visibility.
    pub visibility: SymbolVisibility,
    /// Resolved 32-bit section index (resolving `SHN_XINDEX = 0xffff` via `SHT_SYMTAB_SHNDX`).
    pub resolved_shndx: u32,
    /// Whether `st_shndx == SHN_UNDEF (0)`.
    pub is_undefined: bool,
    /// Whether `st_shndx` was encoded via `SHN_XINDEX (0xffff)`.
    pub used_shn_xindex: bool,
    /// Optional GNU version string from `.gnu.version_d` (defined) or `.gnu.version_r` (undefined).
    pub version: Option<String>,
    /// `true` when unversioned or default (`@@`); `false` when hidden/legacy (`@`, bit `0x8000`).
    pub is_default_version: bool,
    /// For `SHN_UNDEF` versioned symbols, the `vn_file` library SONAME from `.gnu.version_r`.
    pub verneed_library: Option<String>,
    /// Whether the `.gnu.version_r` auxiliary entry carried `VER_FLG_WEAK (0x2)`.
    pub is_verneed_weak: bool,
    /// True if this is a zero-size `SHN_ABS` version-script node anchor (e.g., `0 OBJECT GLOBAL DEFAULT ABS LIB_1.0`).
    pub is_version_anchor: bool,
}

impl ElfSymbol {
    /// Construct the composite [`VersionedSymbolKey`] for defined exports.
    pub fn versioned_key(&self) -> VersionedSymbolKey {
        VersionedSymbolKey {
            name: self.name.clone(),
            version: self.version.clone(),
            is_default_version: self.is_default_version,
        }
    }

    /// True if this symbol is an externally visible defined export (excluding version-node anchors).
    pub fn is_exported(&self) -> bool {
        if self.is_undefined || self.is_version_anchor || self.name.is_empty() {
            return false;
        }
        let visible = matches!(
            self.visibility,
            SymbolVisibility::Default | SymbolVisibility::Protected
        );
        let globalish = matches!(
            self.bind,
            SymbolBind::Global | SymbolBind::Weak | SymbolBind::GnuUnique
        );
        let export_type = matches!(
            self.sym_type,
            SymbolType::Func
                | SymbolType::Object
                | SymbolType::Common
                | SymbolType::Tls
                | SymbolType::GnuIfunc
                | SymbolType::NoType
        );
        visible && globalish && export_type
    }
}

/// Version definition from `.gnu.version_d` (`SHT_GNU_VERDEF`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerdefEntry {
    /// Version index (`vd_ndx`).
    pub index: u16,
    /// Primary version name (`aux[0]`).
    pub name: String,
    /// Parent/predecessor version names (`aux[1..]`).
    pub parents: Vec<String>,
    /// True when `vd_flags & VER_FLG_BASE (0x1) != 0` (file SONAME base entry).
    pub is_base: bool,
}

/// Single auxiliary version requirement inside [`VerneedFile`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VernauxEntry {
    /// Version index (`vna_other & 0x7fff`).
    pub other_index: u16,
    /// Required version tag (e.g., `GLIBC_2.27`, `GLIBCXX_3.4.21`).
    pub version_name: String,
    /// True when `vna_flags & VER_FLG_WEAK (0x2) != 0`.
    pub is_weak: bool,
}

/// Shared library version requirement block from `.gnu.version_r` (`SHT_GNU_VERNEED`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerneedFile {
    /// Required shared library filename (`vn_file`, e.g., `libc.so.6`).
    pub file: String,
    /// Required symbol version tags for this library.
    pub versions: Vec<VernauxEntry>,
}

/// Safety ceilings for untrusted ELF inputs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ElfParseLimits {
    /// Maximum section headers (`131,072` default, supporting valid `SHN_XINDEX` > `65,280`).
    pub max_sections: u32,
    /// Maximum program headers (`131,072` default, supporting valid `PN_XNUM` >= `65,535`).
    pub max_program_headers: u32,
    /// Maximum `.dynsym` entries (`2,000,000` default).
    pub max_dynamic_symbols: u32,
    /// Maximum total version definitions/requirements (`65,536` default).
    pub max_version_entries: u32,
}

impl Default for ElfParseLimits {
    fn default() -> Self {
        Self {
            max_sections: 131_072,
            max_program_headers: 131_072,
            max_dynamic_symbols: 2_000_000,
            max_version_entries: 65_536,
        }
    }
}

/// Complete parsed dynamic linkage representation of an ELF32 or ELF64 file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedElf {
    /// 32-bit or 64-bit class.
    pub class: ElfClass,
    /// Little-endian or big-endian encoding.
    pub endian: ElfEndian,
    /// Raw `e_type` (`ET_DYN = 3`, `ET_EXEC = 2`, etc.).
    pub elf_type: u16,
    /// Decoded CPU architecture (`e_machine`).
    pub arch: ElfArch,
    /// Section header table state (`Standard`, `Sectionless`, or `Extended`).
    pub section_mode: SectionHeaderMode,
    /// Resolved program header count (`e_phnum` or `shdr[0].sh_info` when `PN_XNUM`).
    pub program_header_count: u32,
    /// True if `e_phnum == PN_XNUM (0xffff)` extended numbering was used.
    pub used_pn_xnum: bool,
    /// True if `e_shstrndx == SHN_XINDEX (0xffff)` extended numbering was used.
    pub used_shstrndx_xindex: bool,
    /// Optional `PT_INTERP` dynamic loader path (e.g., `/lib64/ld-linux-x86-64.so.2` or `/lib/ld-musl-x86_64.so.1`).
    pub interpreter: Option<String>,
    /// Optional `DT_SONAME`.
    pub soname: Option<String>,
    /// Ordered `DT_NEEDED` library names.
    pub needed: Vec<String>,
    /// Raw `DT_RPATH` entries (`:`-unsplit raw strings in declaration order).
    pub rpaths: Vec<String>,
    /// Raw `DT_RUNPATH` entries (`:`-unsplit raw strings in declaration order).
    pub runpaths: Vec<String>,
    /// Optional `DT_FILTER` / `DT_AUXILIARY` shared object names.
    pub auxiliary_filters: Vec<String>,
    /// Parsed `.gnu.version_d` entries.
    pub verdefs: Vec<VerdefEntry>,
    /// Parsed `.gnu.version_r` entries.
    pub verneeds: Vec<VerneedFile>,
    /// Full `.dynsym` symbol table (matching `readelf --dyn-syms`).
    pub dynsyms: Vec<ElfSymbol>,
    /// Section names resolved from `.shstrtab` when sections exist.
    pub section_names: Vec<String>,
}

impl ParsedElf {
    /// Iterate over externally visible defined exports (excluding `SHN_ABS` version-node anchors).
    pub fn exported_symbols(&self) -> impl Iterator<Item = &ElfSymbol> {
        self.dynsyms.iter().filter(|sym| sym.is_exported())
    }

    /// Iterate over undefined imported symbols (`SHN_UNDEF`, skipping index 0 null symbol).
    pub fn undefined_symbols(&self) -> impl Iterator<Item = &ElfSymbol> {
        self.dynsyms
            .iter()
            .filter(|sym| sym.index != 0 && sym.is_undefined && !sym.name.is_empty())
    }
}
