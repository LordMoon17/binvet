//! Endian-aware, bounds-checked byte reader with zero `unsafe` and zero slice indexing.

use crate::error::ElfError;
use crate::types::{ElfClass, ElfEndian};

/// Bounds-checked ELF byte reader.
#[derive(Debug, Clone, Copy)]
pub(crate) struct ElfReader<'a> {
    buf: &'a [u8],
    endian: ElfEndian,
    class: ElfClass,
}

impl<'a> ElfReader<'a> {
    pub(crate) const fn new(buf: &'a [u8], endian: ElfEndian, class: ElfClass) -> Self {
        Self { buf, endian, class }
    }

    pub(crate) const fn len(&self) -> usize {
        self.buf.len()
    }

    pub(crate) const fn endian(&self) -> ElfEndian {
        self.endian
    }

    pub(crate) const fn class(&self) -> ElfClass {
        self.class
    }

    pub(crate) fn slice(
        &self,
        offset: usize,
        len: usize,
        ctx: &'static str,
    ) -> Result<&'a [u8], ElfError> {
        let end = offset.checked_add(len).ok_or(ElfError::Truncated(ctx))?;
        self.buf.get(offset..end).ok_or(ElfError::Truncated(ctx))
    }

    pub(crate) fn u8_at(&self, offset: usize, ctx: &'static str) -> Result<u8, ElfError> {
        self.buf
            .get(offset)
            .copied()
            .ok_or(ElfError::Truncated(ctx))
    }

    pub(crate) fn u16_at(&self, offset: usize, ctx: &'static str) -> Result<u16, ElfError> {
        let bytes: [u8; 2] = self
            .slice(offset, 2, ctx)?
            .try_into()
            .map_err(|_| ElfError::Truncated(ctx))?;
        Ok(match self.endian {
            ElfEndian::Little => u16::from_le_bytes(bytes),
            ElfEndian::Big => u16::from_be_bytes(bytes),
        })
    }

    pub(crate) fn u32_at(&self, offset: usize, ctx: &'static str) -> Result<u32, ElfError> {
        let bytes: [u8; 4] = self
            .slice(offset, 4, ctx)?
            .try_into()
            .map_err(|_| ElfError::Truncated(ctx))?;
        Ok(match self.endian {
            ElfEndian::Little => u32::from_le_bytes(bytes),
            ElfEndian::Big => u32::from_be_bytes(bytes),
        })
    }

    pub(crate) fn i32_at(&self, offset: usize, ctx: &'static str) -> Result<i32, ElfError> {
        let bytes: [u8; 4] = self
            .slice(offset, 4, ctx)?
            .try_into()
            .map_err(|_| ElfError::Truncated(ctx))?;
        Ok(match self.endian {
            ElfEndian::Little => i32::from_le_bytes(bytes),
            ElfEndian::Big => i32::from_be_bytes(bytes),
        })
    }

    pub(crate) fn u64_at(&self, offset: usize, ctx: &'static str) -> Result<u64, ElfError> {
        let bytes: [u8; 8] = self
            .slice(offset, 8, ctx)?
            .try_into()
            .map_err(|_| ElfError::Truncated(ctx))?;
        Ok(match self.endian {
            ElfEndian::Little => u64::from_le_bytes(bytes),
            ElfEndian::Big => u64::from_be_bytes(bytes),
        })
    }

    pub(crate) fn i64_at(&self, offset: usize, ctx: &'static str) -> Result<i64, ElfError> {
        let bytes: [u8; 8] = self
            .slice(offset, 8, ctx)?
            .try_into()
            .map_err(|_| ElfError::Truncated(ctx))?;
        Ok(match self.endian {
            ElfEndian::Little => i64::from_le_bytes(bytes),
            ElfEndian::Big => i64::from_be_bytes(bytes),
        })
    }
}

/// Read a NUL-terminated string starting at `str_off` inside `table`, rejecting missing `\0`.
pub(crate) fn read_strtab_string(
    table: &[u8],
    str_off: usize,
    table_name: &'static str,
) -> Result<String, ElfError> {
    let tail = table
        .get(str_off..)
        .ok_or(ElfError::UnterminatedString(table_name))?;
    let nul_pos = tail
        .iter()
        .position(|&b| b == 0)
        .ok_or(ElfError::UnterminatedString(table_name))?;
    let raw = tail
        .get(..nul_pos)
        .ok_or(ElfError::UnterminatedString(table_name))?;
    Ok(String::from_utf8_lossy(raw).into_owned())
}
