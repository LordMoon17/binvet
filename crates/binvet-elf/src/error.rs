//! Strongly-typed errors for `binvet-elf`.

use thiserror::Error;

/// Errors returned when parsing an ELF32 or ELF64 object.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ElfError {
    /// Input does not start with `\x7fELF`.
    #[error("invalid ELF magic bytes")]
    InvalidMagic,

    /// Invalid or unsupported `EI_CLASS` (must be `1` = 32-bit or `2` = 64-bit).
    #[error("unsupported ELF class byte: {0}")]
    UnsupportedClass(u8),

    /// Invalid or unsupported `EI_DATA` (must be `1` = little-endian or `2` = big-endian).
    #[error("unsupported ELF data encoding byte: {0}")]
    UnsupportedEndian(u8),

    /// Unexpected EOF or arithmetic overflow while reading an ELF structure.
    #[error("truncated or out-of-bounds ELF structure: {0}")]
    Truncated(&'static str),

    /// `e_phnum == PN_XNUM` or `e_shstrndx == SHN_XINDEX` while `e_shoff == 0`.
    #[error("extended ELF header sentinel ({0}) requires shdr[0], but e_shoff is 0")]
    ExtendedHeaderWithoutShdrZero(&'static str),

    /// `e_shoff != 0`, `e_shnum == 0`, and `shdr[0]` extends past EOF or has invalid entry size.
    #[error("truncated or invalid shdr[0] while resolving extended ELF header")]
    TruncatedExtendedShdrZero,

    /// `shdr[0].sh_type` is not `SHT_NULL (0)`.
    #[error("shdr[0] must have sh_type == SHT_NULL (0), got {0}")]
    InvalidShdrZeroType(u32),

    /// `e_shnum == 0` with `e_shoff != 0`, yet `shdr[0].sh_size < SHN_LORESERVE` without valid `PN_XNUM`.
    #[error("anomalous ELF header: e_shnum is 0 with non-zero e_shoff ({e_shoff:#x}) and shdr[0].sh_size={shdr0_size}")]
    AnomalousZeroShnumNonZeroShoff {
        /// Raw `e_shoff` value.
        e_shoff: u64,
        /// Value read from `shdr[0].sh_size`.
        shdr0_size: u64,
    },

    /// `e_shnum > 0` while `e_shoff == 0`.
    #[error("inconsistent ELF header: e_shnum is {0} but e_shoff is 0")]
    NonZeroShnumZeroShoff(u16),

    /// Invalid `PN_XNUM` extended program header count in `shdr[0].sh_info`.
    #[error("invalid extended program header count in shdr[0].sh_info: {0}")]
    InvalidExtendedPhnum(u32),

    /// Invalid `SHN_XINDEX` extended `.shstrtab` index in `shdr[0].sh_link` or `e_shstrndx`.
    #[error("invalid section header string table index: {0}")]
    InvalidShstrndx(u32),

    /// Symbol uses `st_shndx == SHN_XINDEX (0xffff)` without a valid `SHT_SYMTAB_SHNDX` entry.
    #[error("symbol #{symbol_index} specifies SHN_XINDEX without valid SHT_SYMTAB_SHNDX entry")]
    MissingOrCorruptSymtabShndx {
        /// Index in `.dynsym`.
        symbol_index: usize,
    },

    /// Two `PT_LOAD` segments map overlapping virtual address ranges `[p_vaddr, p_vaddr + p_filesz)`.
    #[error("ambiguous overlapping PT_LOAD virtual address ranges at {0:#x}")]
    OverlappingLoadSegments(u64),

    /// Virtual address in `PT_DYNAMIC` could not be mapped through any `PT_LOAD` segment.
    #[error("virtual address {vaddr:#x} for {tag} is not covered by any PT_LOAD file range")]
    UnmappedDynamicAddress {
        /// Dynamic tag name.
        tag: &'static str,
        /// Unmapped virtual address.
        vaddr: u64,
    },

    /// Section headers (`SHT_*`) disagree with `PT_DYNAMIC` offsets or sizes.
    #[error("inconsistent ELF section headers vs PT_DYNAMIC on {detail}")]
    InconsistentSectionAndProgramHeaders {
        /// Specific mismatched table.
        detail: &'static str,
    },

    /// Cyclic or backward offset in `.gnu.version_r` or `.gnu.version_d`.
    #[error("non-monotonic or misaligned step offset in {0}")]
    NonMonotonicVersionTable(&'static str),

    /// String in `.dynstr` or `.shstrtab` lacks a terminating NUL byte within table bounds.
    #[error("unterminated or out-of-bounds string in {0}")]
    UnterminatedString(&'static str),

    /// Table count exceeded configured safety ceiling.
    #[error("ELF resource limit exceeded on {kind}: {actual} > {limit}")]
    ResourceLimitExceeded {
        /// Table kind.
        kind: &'static str,
        /// Observed count.
        actual: u64,
        /// Configured ceiling.
        limit: u64,
    },
}
