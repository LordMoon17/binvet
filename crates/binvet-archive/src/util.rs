//! Bounds-checked byte helpers, path hygiene validation, `CRC-32`, and `RECORD` base64 codec.

use crate::error::ArchiveError;

/// Bounds-checked immutable byte reader with zero slice indexing (`[]`).
#[derive(Debug, Clone, Copy)]
pub(crate) struct ByteReader<'a> {
    buf: &'a [u8],
}

impl<'a> ByteReader<'a> {
    pub(crate) const fn new(buf: &'a [u8]) -> Self {
        Self { buf }
    }

    pub(crate) const fn len(&self) -> usize {
        self.buf.len()
    }

    pub(crate) fn slice(
        &self,
        offset: usize,
        len: usize,
        ctx: &'static str,
    ) -> Result<&'a [u8], ArchiveError> {
        let end = offset
            .checked_add(len)
            .ok_or(ArchiveError::TruncatedStructure(ctx))?;
        self.buf
            .get(offset..end)
            .ok_or(ArchiveError::TruncatedStructure(ctx))
    }

    pub(crate) fn u16_le(&self, offset: usize, ctx: &'static str) -> Result<u16, ArchiveError> {
        let bytes = self.slice(offset, 2, ctx)?;
        let arr: [u8; 2] = bytes
            .try_into()
            .map_err(|_| ArchiveError::TruncatedStructure(ctx))?;
        Ok(u16::from_le_bytes(arr))
    }

    pub(crate) fn u32_le(&self, offset: usize, ctx: &'static str) -> Result<u32, ArchiveError> {
        let bytes = self.slice(offset, 4, ctx)?;
        let arr: [u8; 4] = bytes
            .try_into()
            .map_err(|_| ArchiveError::TruncatedStructure(ctx))?;
        Ok(u32::from_le_bytes(arr))
    }

    pub(crate) fn u64_le(&self, offset: usize, ctx: &'static str) -> Result<u64, ArchiveError> {
        let bytes = self.slice(offset, 8, ctx)?;
        let arr: [u8; 8] = bytes
            .try_into()
            .map_err(|_| ArchiveError::TruncatedStructure(ctx))?;
        Ok(u64::from_le_bytes(arr))
    }
}

/// Compute standard IEEE 802.3 `CRC-32` (`0xedb88320`) used by PKWARE ZIP.
pub fn crc32_ieee(bytes: &[u8]) -> u32 {
    zlib_rs::crc32::crc32(0, bytes)
}

/// Validate a raw ZIP entry path and return `(validated_utf8_name, canonical_collision_key, is_dir)`.
pub fn validate_archive_path(raw: &[u8]) -> Result<(String, String, bool), ArchiveError> {
    let lossy = || String::from_utf8_lossy(raw).into_owned();
    if raw.is_empty() {
        return Err(ArchiveError::MalformedPath {
            raw_lossy: String::new(),
            reason: "empty entry name",
        });
    }
    if raw.len() > 1024 {
        return Err(ArchiveError::MalformedPath {
            raw_lossy: lossy(),
            reason: "entry path exceeds 1024 bytes",
        });
    }
    let text = std::str::from_utf8(raw).map_err(|_| ArchiveError::MalformedPath {
        raw_lossy: lossy(),
        reason: "non-UTF-8 bytes in entry name",
    })?;

    for b in text.bytes() {
        if b < 0x20 || b == 0x7f {
            return Err(ArchiveError::MalformedPath {
                raw_lossy: text.to_string(),
                reason: "control or NUL character in entry name",
            });
        }
        if b == b'\\' {
            return Err(ArchiveError::MalformedPath {
                raw_lossy: text.to_string(),
                reason: "backslash separator is forbidden in ZIP paths",
            });
        }
    }

    if text.starts_with('/') {
        return Err(ArchiveError::MalformedPath {
            raw_lossy: text.to_string(),
            reason: "absolute leading slash is forbidden",
        });
    }
    if text.contains(':') {
        return Err(ArchiveError::MalformedPath {
            raw_lossy: text.to_string(),
            reason: "drive prefix or colon is forbidden in portable paths",
        });
    }

    let is_dir = text.ends_with('/');
    let trimmed = if is_dir {
        text.strip_suffix('/').unwrap_or(text)
    } else {
        text
    };

    if trimmed.is_empty() {
        return Err(ArchiveError::MalformedPath {
            raw_lossy: text.to_string(),
            reason: "root slash directory entry is invalid",
        });
    }

    for seg in trimmed.split('/') {
        if seg.is_empty() {
            return Err(ArchiveError::MalformedPath {
                raw_lossy: text.to_string(),
                reason: "empty path segment ('//')",
            });
        }
        if seg == "." || seg == ".." {
            return Err(ArchiveError::MalformedPath {
                raw_lossy: text.to_string(),
                reason: "relative traversal segment ('.' or '..')",
            });
        }
    }

    Ok((text.to_string(), trimmed.to_string(), is_dir))
}

/// Encode raw bytes as unpadded URL-safe Base64 (`PEP 427` `RECORD` format).
pub fn urlsafe_b64_nopad_encode(input: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(input.len().saturating_mul(4).div_ceil(3));
    let mut chunks = input.chunks_exact(3);
    for chunk in &mut chunks {
        let [b0, b1, b2] = [
            chunk.first().copied().unwrap_or(0),
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let n = (u32::from(b0) << 16) | (u32::from(b1) << 8) | u32::from(b2);
        for shift in [18_u32, 12, 6, 0] {
            let idx = ((n >> shift) & 0x3f) as usize;
            if let Some(&ch) = ALPHABET.get(idx) {
                out.push(char::from(ch));
            }
        }
    }
    let rem = chunks.remainder();
    if let Some(&b0) = rem.first() {
        if let Some(&b1) = rem.get(1) {
            let n = (u32::from(b0) << 16) | (u32::from(b1) << 8);
            for shift in [18_u32, 12, 6] {
                let idx = ((n >> shift) & 0x3f) as usize;
                if let Some(&ch) = ALPHABET.get(idx) {
                    out.push(char::from(ch));
                }
            }
        } else {
            let n = u32::from(b0) << 16;
            for shift in [18_u32, 12] {
                let idx = ((n >> shift) & 0x3f) as usize;
                if let Some(&ch) = ALPHABET.get(idx) {
                    out.push(char::from(ch));
                }
            }
        }
    }
    out
}

/// Decode unpadded (or `=`-padded) URL-safe Base64 used in `.dist-info/RECORD`.
pub fn urlsafe_b64_nopad_decode(text: &str) -> Option<Vec<u8>> {
    let clean = text.trim_end_matches('=');
    if clean.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity(clean.len().saturating_mul(3) / 4);
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    for ch in clean.bytes() {
        let val: u32 = match ch {
            b'A'..=b'Z' => u32::from(ch - b'A'),
            b'a'..=b'z' => u32::from(ch - b'a') + 26,
            b'0'..=b'9' => u32::from(ch - b'0') + 52,
            b'-' | b'+' => 62,
            b'_' | b'/' => 63,
            _ => return None,
        };
        acc = (acc << 6) | val;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            let byte = ((acc >> bits) & 0xff) as u8;
            out.push(byte);
        }
    }
    Some(out)
}
