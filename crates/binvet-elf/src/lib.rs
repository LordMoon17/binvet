//! Safe ELF32/ELF64 parser supporting extended numbering and `PT_DYNAMIC` cross-checks.

/// ELF magic header bytes (`\x7fELF`).
pub const ELF_MAGIC: [u8; 4] = [0x7f, b'E', b'L', b'F'];
