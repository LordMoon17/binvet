//! Safe ELF32/ELF64 parser supporting extended numbering (`SHN_XINDEX`, `PN_XNUM`,
//! `SHT_SYMTAB_SHNDX`), `e_shnum=0` disambiguation, and `SHT_*` vs. `PT_DYNAMIC` cross-checks.

pub mod builder;
pub mod cursor;
pub mod error;
pub mod parser;
pub mod types;

pub use builder::{SyntheticElfBuilder, SyntheticExport, SyntheticImport};
pub use error::ElfError;
pub use parser::{parse_elf, parse_elf_with_limits, PN_XNUM, SHN_ABS, SHN_LORESERVE, SHN_XINDEX};
pub use types::{
    ElfArch, ElfClass, ElfEndian, ElfParseLimits, ElfSymbol, ParsedElf, SectionHeaderMode,
    SymbolBind, SymbolType, SymbolVisibility, VerdefEntry, VernauxEntry, VerneedFile,
    VersionedSymbolKey,
};

/// ELF magic header bytes (`\x7fELF`).
pub const ELF_MAGIC: [u8; 4] = [0x7f, b'E', b'L', b'F'];
