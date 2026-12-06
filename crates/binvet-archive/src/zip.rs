//! Hardened ZIP / ZIP64 archive parser with full physical span verification.

use std::collections::HashSet;
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};
use zlib_rs::{Inflate, InflateFlush, Status};

use crate::error::ArchiveError;
use crate::util::{crc32_ieee, validate_archive_path, ByteReader};

/// Local File Header signature (`PK\x03\x04`).
pub const LFH_SIG: u32 = 0x0403_4b50;
/// Optional Data Descriptor signature (`PK\x07\x08`).
pub const DATA_DESC_SIG: u32 = 0x0807_4b50;
/// Central Directory File Header signature (`PK\x01\x02`).
pub const CDFH_SIG: u32 = 0x0201_4b50;
/// ZIP64 End of Central Directory signature (`PK\x06\x06`).
pub const EOCD64_SIG: u32 = 0x0606_4b50;
/// ZIP64 End of Central Directory Locator signature (`PK\x06\x07`).
pub const EOCD64_LOCATOR_SIG: u32 = 0x0706_4b50;
/// Standard End of Central Directory signature (`PK\x05\x06`).
pub const EOCD_SIG: u32 = 0x0605_4b50;

const ZIP64_EXTRA_ID: u16 = 0x0001;
const FLAG_ENCRYPTED: u16 = 0x0001;
const FLAG_DATA_DESCRIPTOR: u16 = 0x0008;
const METHOD_STORED: u16 = 0;
const METHOD_DEFLATE: u16 = 8;
const INFLATE_CHUNK_BYTES: usize = 64 * 1024;

/// Configurable resource ceilings for untrusted ZIP / `.whl` archives.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveLimits {
    /// Maximum compressed archive file size (`256 MiB` default).
    pub max_archive_bytes: u64,
    /// Maximum Central Directory entry count (`16,384` default).
    pub max_entries: u64,
    /// Maximum uncompressed bytes for any single entry (`256 MiB` default).
    pub max_entry_uncompressed_bytes: u64,
    /// Maximum cumulative uncompressed bytes across all entries (`512 MiB` default).
    pub max_total_uncompressed_bytes: u64,
}

impl Default for ArchiveLimits {
    fn default() -> Self {
        Self {
            max_archive_bytes: 256 * 1024 * 1024,
            max_entries: 16_384,
            max_entry_uncompressed_bytes: 256 * 1024 * 1024,
            max_total_uncompressed_bytes: 512 * 1024 * 1024,
        }
    }
}

/// Verified physical byte interval `[start, end)` inside the archive.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PhysicalSpan {
    /// Human-readable structure label (`entry:<path>`, `central_directory`, `zip64_eocd`, etc.).
    pub label: String,
    /// Inclusive starting byte offset.
    pub start: u64,
    /// Exclusive ending byte offset.
    pub end: u64,
}

/// Single verified, decompressed file entry from a ZIP archive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedZipEntry {
    /// Validated UTF-8 archive-relative path (`/`-separated, no leading `/`).
    pub path: String,
    /// Compressed payload size in bytes.
    pub compressed_size: u64,
    /// Uncompressed payload size in bytes.
    pub uncompressed_size: u64,
    /// Verified IEEE `CRC-32` checksum.
    pub crc32: u32,
    /// Compression method (`0` = `STORED`, `8` = `DEFLATE`).
    pub compression_method: u16,
    /// Whether this entry used a ZIP64 `0x0001` extra header.
    pub is_zip64: bool,
    /// Whether this entry carried a trailing Data Descriptor (`bit 3`).
    pub has_data_descriptor: bool,
    /// Decompressed file bytes.
    pub data: Vec<u8>,
}

/// Parsed and fully verified in-memory ZIP archive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedZipArchive {
    /// Total raw archive size in bytes.
    pub total_archive_bytes: u64,
    /// Whether the archive used a `ZIP64 EOCD` + `ZIP64 Locator` trailer.
    pub is_zip64_trailer: bool,
    /// Ordered, non-overlapping physical spans validated across the archive.
    pub spans: Vec<PhysicalSpan>,
    /// Verified non-directory file entries in Central Directory order.
    pub files: Vec<VerifiedZipEntry>,
}

#[derive(Debug, Clone)]
struct TrailerInfo {
    total_entries: u64,
    cd_offset: u64,
    cd_size: u64,
    is_zip64: bool,
    trailer_spans: Vec<PhysicalSpan>,
}

#[derive(Debug, Clone)]
struct CdEntryMeta {
    raw_name: String,
    is_dir: bool,
    gp_flags: u16,
    method: u16,
    crc32: u32,
    comp_size: u64,
    uncomp_size: u64,
    local_header_offset: u64,
    used_zip64: bool,
}

#[derive(Debug, Clone)]
struct ValidatedLocation {
    cd_index: usize,
    payload_offset: usize,
    comp_len: usize,
    entry_span: PhysicalSpan,
    is_zip64: bool,
}

/// Read and verify a ZIP archive from disk under [`ArchiveLimits`].
pub fn read_zip_path(
    path: &Path,
    limits: &ArchiveLimits,
) -> Result<VerifiedZipArchive, ArchiveError> {
    let meta = fs::metadata(path).map_err(|e| ArchiveError::Io(e.to_string()))?;
    if meta.len() > limits.max_archive_bytes {
        return Err(ArchiveError::ArchiveTooLarge {
            actual: meta.len(),
            limit: limits.max_archive_bytes,
        });
    }
    let bytes = fs::read(path).map_err(|e| ArchiveError::Io(e.to_string()))?;
    read_zip_bytes(&bytes, limits)
}

/// Parse, validate physical spans, and decompress all file entries of a ZIP byte slice.
pub fn read_zip_bytes(
    raw: &[u8],
    limits: &ArchiveLimits,
) -> Result<VerifiedZipArchive, ArchiveError> {
    let archive_len_u64 = raw.len() as u64;
    if archive_len_u64 > limits.max_archive_bytes {
        return Err(ArchiveError::ArchiveTooLarge {
            actual: archive_len_u64,
            limit: limits.max_archive_bytes,
        });
    }

    let reader = ByteReader::new(raw);
    let trailer = parse_trailer(&reader, limits)?;
    let cd_entries = parse_central_directory(&reader, &trailer)?;
    let (locations, all_spans) = validate_local_headers_and_spans(&reader, &cd_entries, &trailer)?;

    // Map cd_index -> validated payload location.
    let mut loc_by_cd: Vec<Option<ValidatedLocation>> = vec![None; cd_entries.len()];
    for loc in locations {
        if let Some(slot) = loc_by_cd.get_mut(loc.cd_index) {
            *slot = Some(loc);
        }
    }

    let mut total_uncompressed: u64 = 0;
    let mut files = Vec::new();

    for (idx, meta) in cd_entries.iter().enumerate() {
        let Some(Some(loc)) = loc_by_cd.get(idx) else {
            return Err(ArchiveError::TruncatedStructure(
                "internal missing validated entry location",
            ));
        };
        if meta.is_dir {
            continue;
        }
        if meta.uncomp_size > limits.max_entry_uncompressed_bytes {
            return Err(ArchiveError::EntryUncompressedLimitExceeded {
                entry: meta.raw_name.clone(),
                limit: limits.max_entry_uncompressed_bytes,
            });
        }
        let projected_total = total_uncompressed.checked_add(meta.uncomp_size).ok_or(
            ArchiveError::TotalUncompressedLimitExceeded {
                limit: limits.max_total_uncompressed_bytes,
            },
        )?;
        if projected_total > limits.max_total_uncompressed_bytes {
            return Err(ArchiveError::TotalUncompressedLimitExceeded {
                limit: limits.max_total_uncompressed_bytes,
            });
        }

        let compressed_slice = reader.slice(loc.payload_offset, loc.comp_len, "entry payload")?;
        let data = match meta.method {
            METHOD_STORED => {
                if meta.comp_size != meta.uncomp_size {
                    return Err(ArchiveError::HeaderMismatch {
                        entry: meta.raw_name.clone(),
                        field: "STORED entry compressed_size != uncompressed_size",
                    });
                }
                compressed_slice.to_vec()
            }
            METHOD_DEFLATE => inflate_bounded(
                compressed_slice,
                &meta.raw_name,
                limits.max_entry_uncompressed_bytes,
                limits
                    .max_total_uncompressed_bytes
                    .saturating_sub(total_uncompressed),
            )?,
            other => {
                return Err(ArchiveError::UnsupportedCompressionMethod {
                    entry: meta.raw_name.clone(),
                    method: other,
                });
            }
        };

        if (data.len() as u64) != meta.uncomp_size {
            return Err(ArchiveError::CorruptPayload {
                entry: meta.raw_name.clone(),
                reason:
                    "decompressed byte count does not match Central Directory uncompressed_size",
            });
        }

        let actual_crc = crc32_ieee(&data);
        if actual_crc != meta.crc32 {
            return Err(ArchiveError::CorruptPayload {
                entry: meta.raw_name.clone(),
                reason: "CRC-32 mismatch against Central Directory",
            });
        }

        total_uncompressed = projected_total;
        files.push(VerifiedZipEntry {
            path: meta.raw_name.clone(),
            compressed_size: meta.comp_size,
            uncompressed_size: meta.uncomp_size,
            crc32: actual_crc,
            compression_method: meta.method,
            is_zip64: loc.is_zip64,
            has_data_descriptor: (meta.gp_flags & FLAG_DATA_DESCRIPTOR) != 0,
            data,
        });
    }

    Ok(VerifiedZipArchive {
        total_archive_bytes: archive_len_u64,
        is_zip64_trailer: trailer.is_zip64,
        spans: all_spans,
        files,
    })
}

fn parse_trailer(r: &ByteReader<'_>, limits: &ArchiveLimits) -> Result<TrailerInfo, ArchiveError> {
    if r.len() < 22 {
        return Err(ArchiveError::TruncatedStructure(
            "archive smaller than minimum 22-byte EOCD",
        ));
    }

    let min_pos = r.len().saturating_sub(22 + 65_535);
    let mut exact_eocd: Option<usize> = None;
    let mut trailing_candidate: Option<usize> = None;

    let mut pos = r.len() - 22;
    loop {
        if r.u32_le(pos, "EOCD scan")? == EOCD_SIG {
            let comment_len = usize::from(r.u16_le(pos + 20, "EOCD comment_len")?);
            let candidate_end = pos
                .checked_add(22)
                .and_then(|v| v.checked_add(comment_len))
                .ok_or(ArchiveError::TruncatedStructure("EOCD comment overflow"))?;
            if candidate_end == r.len() {
                exact_eocd = Some(pos);
                break;
            } else if candidate_end < r.len() && trailing_candidate.is_none() {
                trailing_candidate = Some(r.len() - candidate_end);
            }
        }
        if pos == min_pos {
            break;
        }
        pos -= 1;
    }

    let Some(eocd_off) = exact_eocd else {
        if let Some(trailing) = trailing_candidate {
            return Err(ArchiveError::TrailingBytesAfterEocd { trailing });
        }
        return Err(ArchiveError::MissingEocd);
    };

    let disk_num = r.u16_le(eocd_off + 4, "EOCD disk_num")?;
    let cd_disk = r.u16_le(eocd_off + 6, "EOCD cd_disk")?;
    let entries_disk_16 = r.u16_le(eocd_off + 8, "EOCD entries_on_disk")?;
    let total_entries_16 = r.u16_le(eocd_off + 10, "EOCD total_entries")?;
    let cd_size_32 = r.u32_le(eocd_off + 12, "EOCD cd_size")?;
    let cd_offset_32 = r.u32_le(eocd_off + 16, "EOCD cd_offset")?;

    if (disk_num != 0 && disk_num != u16::MAX) || (cd_disk != 0 && cd_disk != u16::MAX) {
        return Err(ArchiveError::UnsupportedMultiDisk);
    }
    if entries_disk_16 != u16::MAX
        && total_entries_16 != u16::MAX
        && entries_disk_16 != total_entries_16
    {
        return Err(ArchiveError::UnsupportedMultiDisk);
    }

    let has_sentinel = disk_num == u16::MAX
        || cd_disk == u16::MAX
        || entries_disk_16 == u16::MAX
        || total_entries_16 == u16::MAX
        || cd_size_32 == u32::MAX
        || cd_offset_32 == u32::MAX;

    let has_locator =
        eocd_off >= 20 && r.u32_le(eocd_off - 20, "ZIP64 Locator signature")? == EOCD64_LOCATOR_SIG;

    if has_sentinel && !has_locator {
        return Err(ArchiveError::MissingZip64Structures);
    }

    let mut trailer_spans = Vec::with_capacity(4);
    let (total_entries, cd_size, cd_offset, trailer_start_u64, is_zip64) = if has_locator {
        let loc_off = eocd_off - 20;
        let z64_eocd_disk = r.u32_le(loc_off + 4, "ZIP64 Locator disk")?;
        let z64_eocd_off = r.u64_le(loc_off + 8, "ZIP64 Locator eocd_offset")?;
        let total_disks = r.u32_le(loc_off + 16, "ZIP64 Locator total_disks")?;

        if z64_eocd_disk != 0 || total_disks != 1 {
            return Err(ArchiveError::UnsupportedMultiDisk);
        }

        let z64_off_usize = usize::try_from(z64_eocd_off)
            .map_err(|_| ArchiveError::TruncatedStructure("ZIP64 EOCD offset exceeds usize"))?;
        if z64_off_usize
            .checked_add(56)
            .is_none_or(|end| end > loc_off)
        {
            return Err(ArchiveError::MissingZip64Structures);
        }

        let z64_sig = r.u32_le(z64_off_usize, "ZIP64 EOCD signature")?;
        if z64_sig != EOCD64_SIG {
            return Err(ArchiveError::InvalidSignature {
                expected: EOCD64_SIG,
                actual: z64_sig,
                offset: z64_eocd_off,
            });
        }

        let record_size = r.u64_le(z64_off_usize + 4, "ZIP64 EOCD record_size")?;
        if record_size < 44 {
            return Err(ArchiveError::TruncatedStructure(
                "ZIP64 EOCD record_size smaller than 44 bytes",
            ));
        }
        let z64_end = z64_eocd_off
            .checked_add(12)
            .and_then(|v| v.checked_add(record_size))
            .ok_or(ArchiveError::TruncatedStructure("ZIP64 EOCD size overflow"))?;

        if z64_end != (loc_off as u64) {
            return Err(ArchiveError::NonContiguousTrailer {
                detail: "ZIP64 EOCD does not end immediately before ZIP64 Locator",
            });
        }

        let z64_disk = r.u32_le(z64_off_usize + 16, "ZIP64 disk_num")?;
        let z64_cd_disk = r.u32_le(z64_off_usize + 20, "ZIP64 cd_disk")?;
        let z64_entries_disk = r.u64_le(z64_off_usize + 24, "ZIP64 entries_on_disk")?;
        let z64_total_entries = r.u64_le(z64_off_usize + 32, "ZIP64 total_entries")?;
        let z64_cd_size = r.u64_le(z64_off_usize + 40, "ZIP64 cd_size")?;
        let z64_cd_offset = r.u64_le(z64_off_usize + 48, "ZIP64 cd_offset")?;

        if z64_disk != 0 || z64_cd_disk != 0 || z64_entries_disk != z64_total_entries {
            return Err(ArchiveError::UnsupportedMultiDisk);
        }

        if disk_num != u16::MAX && u32::from(disk_num) != z64_disk {
            return Err(ArchiveError::InconsistentZip64Eocd("disk_number"));
        }
        if cd_disk != u16::MAX && u32::from(cd_disk) != z64_cd_disk {
            return Err(ArchiveError::InconsistentZip64Eocd("cd_start_disk"));
        }
        if entries_disk_16 != u16::MAX && u64::from(entries_disk_16) != z64_entries_disk {
            return Err(ArchiveError::InconsistentZip64Eocd("entries_on_disk"));
        }
        if total_entries_16 != u16::MAX && u64::from(total_entries_16) != z64_total_entries {
            return Err(ArchiveError::InconsistentZip64Eocd("total_entries"));
        }
        if cd_size_32 != u32::MAX && u64::from(cd_size_32) != z64_cd_size {
            return Err(ArchiveError::InconsistentZip64Eocd("cd_size"));
        }
        if cd_offset_32 != u32::MAX && u64::from(cd_offset_32) != z64_cd_offset {
            return Err(ArchiveError::InconsistentZip64Eocd("cd_offset"));
        }

        trailer_spans.push(PhysicalSpan {
            label: "zip64_eocd".to_string(),
            start: z64_eocd_off,
            end: z64_end,
        });
        trailer_spans.push(PhysicalSpan {
            label: "zip64_locator".to_string(),
            start: loc_off as u64,
            end: eocd_off as u64,
        });

        (
            z64_total_entries,
            z64_cd_size,
            z64_cd_offset,
            z64_eocd_off,
            true,
        )
    } else {
        (
            u64::from(total_entries_16),
            u64::from(cd_size_32),
            u64::from(cd_offset_32),
            eocd_off as u64,
            false,
        )
    };

    if total_entries > limits.max_entries {
        return Err(ArchiveError::TooManyEntries {
            count: total_entries,
            limit: limits.max_entries,
        });
    }

    let cd_end = cd_offset
        .checked_add(cd_size)
        .ok_or(ArchiveError::TruncatedStructure(
            "Central Directory range overflow",
        ))?;
    if cd_end != trailer_start_u64 {
        return Err(ArchiveError::NonContiguousTrailer {
            detail: "Central Directory end does not match start of EOCD trailer",
        });
    }

    trailer_spans.insert(
        0,
        PhysicalSpan {
            label: "central_directory".to_string(),
            start: cd_offset,
            end: cd_end,
        },
    );
    trailer_spans.push(PhysicalSpan {
        label: "eocd".to_string(),
        start: eocd_off as u64,
        end: r.len() as u64,
    });

    Ok(TrailerInfo {
        total_entries,
        cd_offset,
        cd_size,
        is_zip64,
        trailer_spans,
    })
}

fn parse_central_directory(
    r: &ByteReader<'_>,
    trailer: &TrailerInfo,
) -> Result<Vec<CdEntryMeta>, ArchiveError> {
    let cd_start = usize::try_from(trailer.cd_offset)
        .map_err(|_| ArchiveError::TruncatedStructure("cd_offset exceeds usize"))?;
    let count = usize::try_from(trailer.total_entries)
        .map_err(|_| ArchiveError::TruncatedStructure("total_entries exceeds usize"))?;

    let mut entries = Vec::with_capacity(Ord::min(count, 1024));
    let mut seen_paths: HashSet<String> = HashSet::with_capacity(Ord::min(count, 1024));
    let mut pos = cd_start;

    for _ in 0..count {
        let sig = r.u32_le(pos, "CDFH signature")?;
        if sig != CDFH_SIG {
            return Err(ArchiveError::InvalidSignature {
                expected: CDFH_SIG,
                actual: sig,
                offset: pos as u64,
            });
        }
        let gp_flags = r.u16_le(pos + 8, "CDFH gp_flags")?;
        let method = r.u16_le(pos + 10, "CDFH compression_method")?;
        let crc32 = r.u32_le(pos + 16, "CDFH crc32")?;
        let comp_32 = r.u32_le(pos + 20, "CDFH comp_size")?;
        let uncomp_32 = r.u32_le(pos + 24, "CDFH uncomp_size")?;
        let name_len = usize::from(r.u16_le(pos + 28, "CDFH name_len")?);
        let extra_len = usize::from(r.u16_le(pos + 30, "CDFH extra_len")?);
        let comment_len = usize::from(r.u16_le(pos + 32, "CDFH comment_len")?);
        let disk_start_16 = r.u16_le(pos + 34, "CDFH disk_num_start")?;
        let lfh_off_32 = r.u32_le(pos + 42, "CDFH local_header_offset")?;

        let name_off = pos
            .checked_add(46)
            .ok_or(ArchiveError::TruncatedStructure("CDFH name offset"))?;
        let raw_name_bytes = r.slice(name_off, name_len, "CDFH filename")?;
        let (validated_name, canonical_key, is_dir) = validate_archive_path(raw_name_bytes)?;

        if !seen_paths.insert(canonical_key.clone()) {
            return Err(ArchiveError::DuplicateEntry {
                normalized_path: canonical_key,
            });
        }

        if (gp_flags & FLAG_ENCRYPTED) != 0 {
            return Err(ArchiveError::UnsupportedEncryption {
                entry: validated_name,
            });
        }
        if method != METHOD_STORED && method != METHOD_DEFLATE {
            return Err(ArchiveError::UnsupportedCompressionMethod {
                entry: validated_name,
                method,
            });
        }

        let extra_off = name_off
            .checked_add(name_len)
            .ok_or(ArchiveError::TruncatedStructure("CDFH extra offset"))?;
        let extra_bytes = r.slice(extra_off, extra_len, "CDFH extra")?;

        let next_pos = extra_off
            .checked_add(extra_len)
            .and_then(|v| v.checked_add(comment_len))
            .ok_or(ArchiveError::TruncatedStructure("CDFH comment end"))?;

        let need_uncomp = uncomp_32 == u32::MAX;
        let need_comp = comp_32 == u32::MAX;
        let need_off = lfh_off_32 == u32::MAX;
        let need_disk = disk_start_16 == u16::MAX;
        let need_any_z64 = need_uncomp || need_comp || need_off || need_disk;

        let z64_block = extract_zip64_extra_block(extra_bytes, &validated_name)?;
        let mut uncomp_size = u64::from(uncomp_32);
        let mut comp_size = u64::from(comp_32);
        let mut local_header_offset = u64::from(lfh_off_32);
        let mut disk_start = u32::from(disk_start_16);
        let used_zip64 = z64_block.is_some();

        if need_any_z64 {
            let Some(z64) = z64_block else {
                return Err(ArchiveError::MalformedZip64Extra {
                    entry: validated_name,
                    detail: "CDFH contains 0xffffffff/0xffff sentinel without 0x0001 extra field",
                });
            };
            let zr = ByteReader::new(z64);
            let mut cursor = 0usize;
            if need_uncomp {
                uncomp_size = zr.u64_le(cursor, "CDFH ZIP64 uncomp_size").map_err(|_| {
                    ArchiveError::MalformedZip64Extra {
                        entry: validated_name.clone(),
                        detail: "truncated 64-bit uncompressed_size in 0x0001",
                    }
                })?;
                cursor += 8;
            }
            if need_comp {
                comp_size = zr.u64_le(cursor, "CDFH ZIP64 comp_size").map_err(|_| {
                    ArchiveError::MalformedZip64Extra {
                        entry: validated_name.clone(),
                        detail: "truncated 64-bit compressed_size in 0x0001",
                    }
                })?;
                cursor += 8;
            }
            if need_off {
                local_header_offset = zr
                    .u64_le(cursor, "CDFH ZIP64 local_header_offset")
                    .map_err(|_| ArchiveError::MalformedZip64Extra {
                        entry: validated_name.clone(),
                        detail: "truncated 64-bit local_header_offset in 0x0001",
                    })?;
                cursor += 8;
            }
            if need_disk {
                disk_start = zr.u32_le(cursor, "CDFH ZIP64 disk_start").map_err(|_| {
                    ArchiveError::MalformedZip64Extra {
                        entry: validated_name.clone(),
                        detail: "truncated 32-bit disk_start in 0x0001",
                    }
                })?;
                cursor += 4;
            }
            if cursor != z64.len() {
                return Err(ArchiveError::MalformedZip64Extra {
                    entry: validated_name,
                    detail: "unexpected extra bytes in CDFH 0x0001 block",
                });
            }
        } else if z64_block.is_some_and(|b| !b.is_empty()) {
            return Err(ArchiveError::MalformedZip64Extra {
                entry: validated_name,
                detail: "non-empty 0x0001 block present despite no 32-bit sentinels in CDFH",
            });
        }

        if disk_start != 0 {
            return Err(ArchiveError::UnsupportedMultiDisk);
        }
        if is_dir && (comp_size != 0 || uncomp_size != 0) {
            return Err(ArchiveError::HeaderMismatch {
                entry: validated_name,
                field: "directory entry must have zero compressed and uncompressed size",
            });
        }

        entries.push(CdEntryMeta {
            raw_name: validated_name,
            is_dir,
            gp_flags,
            method,
            crc32,
            comp_size,
            uncomp_size,
            local_header_offset,
            used_zip64,
        });
        pos = next_pos;
    }

    let consumed = (pos as u64).saturating_sub(trailer.cd_offset);
    if consumed != trailer.cd_size {
        return Err(ArchiveError::CentralDirectorySizeMismatch {
            expected: trailer.cd_size,
            consumed,
        });
    }

    Ok(entries)
}

fn validate_local_headers_and_spans(
    r: &ByteReader<'_>,
    cd_entries: &[CdEntryMeta],
    trailer: &TrailerInfo,
) -> Result<(Vec<ValidatedLocation>, Vec<PhysicalSpan>), ArchiveError> {
    let mut order: Vec<(usize, u64)> = cd_entries
        .iter()
        .enumerate()
        .map(|(idx, e)| (idx, e.local_header_offset))
        .collect();
    order.sort_by_key(|&(_, off)| off);

    let mut locations = Vec::with_capacity(cd_entries.len());
    let mut all_spans = Vec::with_capacity(cd_entries.len() + trailer.trailer_spans.len());

    for (pos_in_sorted, &(cd_idx, lfh_off_u64)) in order.iter().enumerate() {
        let Some(meta) = cd_entries.get(cd_idx) else {
            return Err(ArchiveError::TruncatedStructure("missing cd entry"));
        };
        let next_boundary_u64 = order
            .get(pos_in_sorted + 1)
            .map_or(trailer.cd_offset, |&(_, next_off)| next_off);

        let lfh_off = usize::try_from(lfh_off_u64)
            .map_err(|_| ArchiveError::TruncatedStructure("local_header_offset exceeds usize"))?;

        let sig = r.u32_le(lfh_off, "LFH signature")?;
        if sig != LFH_SIG {
            return Err(ArchiveError::InvalidSignature {
                expected: LFH_SIG,
                actual: sig,
                offset: lfh_off_u64,
            });
        }

        let lfh_flags = r.u16_le(lfh_off + 6, "LFH gp_flags")?;
        let lfh_method = r.u16_le(lfh_off + 8, "LFH compression_method")?;
        let lfh_crc32 = r.u32_le(lfh_off + 14, "LFH crc32")?;
        let lfh_comp_32 = r.u32_le(lfh_off + 18, "LFH comp_size")?;
        let lfh_uncomp_32 = r.u32_le(lfh_off + 22, "LFH uncomp_size")?;
        let lfh_name_len = usize::from(r.u16_le(lfh_off + 26, "LFH name_len")?);
        let lfh_extra_len = usize::from(r.u16_le(lfh_off + 28, "LFH extra_len")?);

        if (lfh_flags & FLAG_ENCRYPTED) != 0 {
            return Err(ArchiveError::UnsupportedEncryption {
                entry: meta.raw_name.clone(),
            });
        }
        if lfh_method != meta.method {
            return Err(ArchiveError::HeaderMismatch {
                entry: meta.raw_name.clone(),
                field: "compression_method",
            });
        }
        if (lfh_flags & FLAG_DATA_DESCRIPTOR) != (meta.gp_flags & FLAG_DATA_DESCRIPTOR) {
            return Err(ArchiveError::HeaderMismatch {
                entry: meta.raw_name.clone(),
                field: "general purpose bit 3 (Data Descriptor flag)",
            });
        }

        let name_off = lfh_off
            .checked_add(30)
            .ok_or(ArchiveError::TruncatedStructure("LFH name offset"))?;
        let lfh_name_bytes = r.slice(name_off, lfh_name_len, "LFH filename")?;
        if lfh_name_bytes != meta.raw_name.as_bytes() {
            return Err(ArchiveError::HeaderMismatch {
                entry: meta.raw_name.clone(),
                field: "filename",
            });
        }

        let extra_off = name_off
            .checked_add(lfh_name_len)
            .ok_or(ArchiveError::TruncatedStructure("LFH extra offset"))?;
        let lfh_extra = r.slice(extra_off, lfh_extra_len, "LFH extra")?;
        let payload_off = extra_off
            .checked_add(lfh_extra_len)
            .ok_or(ArchiveError::TruncatedStructure("LFH payload offset"))?;

        let lfh_z64 = extract_zip64_extra_block(lfh_extra, &meta.raw_name)?;
        let has_dd = (meta.gp_flags & FLAG_DATA_DESCRIPTOR) != 0;
        let is_zip64 = meta.used_zip64
            || lfh_z64.is_some()
            || meta.comp_size >= u64::from(u32::MAX)
            || meta.uncomp_size >= u64::from(u32::MAX);

        let comp_len = usize::try_from(meta.comp_size)
            .map_err(|_| ArchiveError::TruncatedStructure("entry compressed_size exceeds usize"))?;
        let payload_end =
            payload_off
                .checked_add(comp_len)
                .ok_or(ArchiveError::TruncatedStructure(
                    "entry payload end overflow",
                ))?;
        let _ = r.slice(payload_off, comp_len, "entry compressed payload")?;

        let entry_end_u64 = if !has_dd {
            let (lfh_uncomp, lfh_comp) = if lfh_comp_32 == u32::MAX || lfh_uncomp_32 == u32::MAX {
                if lfh_comp_32 != u32::MAX || lfh_uncomp_32 != u32::MAX {
                    return Err(ArchiveError::MalformedZip64Extra {
                        entry: meta.raw_name.clone(),
                        detail:
                            "LFH ZIP64 requires both comp_size and uncomp_size set to 0xffffffff",
                    });
                }
                let Some(z64) = lfh_z64 else {
                    return Err(ArchiveError::MalformedZip64Extra {
                        entry: meta.raw_name.clone(),
                        detail: "LFH contains 0xffffffff sizes without 0x0001 extra field",
                    });
                };
                if z64.len() != 16 {
                    return Err(ArchiveError::MalformedZip64Extra {
                        entry: meta.raw_name.clone(),
                        detail: "LFH 0x0001 block must be exactly 16 bytes (uncomp + comp)",
                    });
                }
                let zr = ByteReader::new(z64);
                (
                    zr.u64_le(0, "LFH ZIP64 uncomp")?,
                    zr.u64_le(8, "LFH ZIP64 comp")?,
                )
            } else {
                if lfh_z64.is_some_and(|b| !b.is_empty()) {
                    return Err(ArchiveError::MalformedZip64Extra {
                        entry: meta.raw_name.clone(),
                        detail: "non-empty LFH 0x0001 block without 0xffffffff sentinels",
                    });
                }
                (u64::from(lfh_uncomp_32), u64::from(lfh_comp_32))
            };

            if lfh_crc32 != meta.crc32 {
                return Err(ArchiveError::HeaderMismatch {
                    entry: meta.raw_name.clone(),
                    field: "crc32",
                });
            }
            if lfh_comp != meta.comp_size {
                return Err(ArchiveError::HeaderMismatch {
                    entry: meta.raw_name.clone(),
                    field: "compressed_size",
                });
            }
            if lfh_uncomp != meta.uncomp_size {
                return Err(ArchiveError::HeaderMismatch {
                    entry: meta.raw_name.clone(),
                    field: "uncompressed_size",
                });
            }

            payload_end as u64
        } else {
            // Bit 3 is set: LFH fields must be zero (APPNOTE 4.3.9.1) or identical to CDFH.
            if lfh_crc32 != 0 && lfh_crc32 != meta.crc32 {
                return Err(ArchiveError::HeaderMismatch {
                    entry: meta.raw_name.clone(),
                    field: "LFH crc32 with bit 3 set is neither 0 nor equal to CDFH",
                });
            }
            if lfh_comp_32 != 0
                && lfh_comp_32 != u32::MAX
                && u64::from(lfh_comp_32) != meta.comp_size
            {
                return Err(ArchiveError::HeaderMismatch {
                    entry: meta.raw_name.clone(),
                    field: "LFH compressed_size with bit 3 set contradicts CDFH",
                });
            }
            if lfh_uncomp_32 != 0
                && lfh_uncomp_32 != u32::MAX
                && u64::from(lfh_uncomp_32) != meta.uncomp_size
            {
                return Err(ArchiveError::HeaderMismatch {
                    entry: meta.raw_name.clone(),
                    field: "LFH uncompressed_size with bit 3 set contradicts CDFH",
                });
            }
            if let Some(z64) = lfh_z64 {
                if !z64.is_empty() {
                    if z64.len() != 16 {
                        return Err(ArchiveError::MalformedZip64Extra {
                            entry: meta.raw_name.clone(),
                            detail: "LFH 0x0001 with bit 3 set must be empty or 16 bytes",
                        });
                    }
                    let zr = ByteReader::new(z64);
                    let z_uncomp = zr.u64_le(0, "LFH z64 uncomp")?;
                    let z_comp = zr.u64_le(8, "LFH z64 comp")?;
                    if (z_uncomp != 0 && z_uncomp != meta.uncomp_size)
                        || (z_comp != 0 && z_comp != meta.comp_size)
                    {
                        return Err(ArchiveError::HeaderMismatch {
                            entry: meta.raw_name.clone(),
                            field: "LFH 0x0001 sizes with bit 3 set contradict CDFH",
                        });
                    }
                }
            }

            let dd_len = validate_data_descriptor(
                r,
                payload_end,
                next_boundary_u64,
                is_zip64,
                meta.crc32,
                meta.comp_size,
                meta.uncomp_size,
            )
            .ok_or_else(|| ArchiveError::DataDescriptorMismatch {
                entry: meta.raw_name.clone(),
            })?;

            (payload_end as u64).checked_add(dd_len as u64).ok_or(
                ArchiveError::TruncatedStructure("Data Descriptor end overflow"),
            )?
        };

        let span = PhysicalSpan {
            label: format!("entry:{}", meta.raw_name),
            start: lfh_off_u64,
            end: entry_end_u64,
        };
        all_spans.push(span.clone());
        locations.push(ValidatedLocation {
            cd_index: cd_idx,
            payload_offset: payload_off,
            comp_len,
            entry_span: span,
            is_zip64,
        });
    }

    all_spans.extend(trailer.trailer_spans.iter().cloned());
    all_spans.sort_by_key(|a| (a.start, a.end));

    for idx in 1..all_spans.len() {
        let Some(prev) = all_spans.get(idx - 1) else {
            continue;
        };
        let Some(curr) = all_spans.get(idx) else {
            continue;
        };
        if prev.end > curr.start {
            return Err(ArchiveError::OverlappingSpans {
                first_label: prev.label.clone(),
                first_end: prev.end,
                second_label: curr.label.clone(),
                second_start: curr.start,
            });
        }
    }

    // Keep entry_span referenced for debuggability without unused field warning.
    for loc in &locations {
        if loc.entry_span.end > (r.len() as u64) {
            return Err(ArchiveError::TruncatedStructure(
                "entry physical span exceeds archive size",
            ));
        }
    }

    Ok((locations, all_spans))
}

fn validate_data_descriptor(
    r: &ByteReader<'_>,
    dd_off: usize,
    next_boundary_u64: u64,
    is_zip64: bool,
    expected_crc32: u32,
    expected_comp: u64,
    expected_uncomp: u64,
) -> Option<usize> {
    let unsigned_len = if is_zip64 { 20usize } else { 12usize };
    let signed_len = unsigned_len + 4;

    let read_fields = |base: usize| -> Option<(u32, u64, u64)> {
        let crc = r.u32_le(base, "DD crc32").ok()?;
        if is_zip64 {
            let comp = r.u64_le(base + 4, "DD64 comp").ok()?;
            let uncomp = r.u64_le(base + 12, "DD64 uncomp").ok()?;
            Some((crc, comp, uncomp))
        } else {
            let comp = u64::from(r.u32_le(base + 4, "DD32 comp").ok()?);
            let uncomp = u64::from(r.u32_le(base + 8, "DD32 uncomp").ok()?);
            Some((crc, comp, uncomp))
        }
    };

    // 1. Try signed Data Descriptor (`0x08074b50`).
    if let Some(signed_end) = dd_off.checked_add(signed_len) {
        if (signed_end as u64) <= next_boundary_u64
            && r.u32_le(dd_off, "DD signature").ok() == Some(DATA_DESC_SIG)
        {
            if let Some((crc, comp, uncomp)) = read_fields(dd_off + 4) {
                if crc == expected_crc32 && comp == expected_comp && uncomp == expected_uncomp {
                    return Some(signed_len);
                }
            }
        }
    }

    // 2. Fallback to unsigned Data Descriptor (including rare case crc32 == 0x08074b50).
    if let Some(unsigned_end) = dd_off.checked_add(unsigned_len) {
        if (unsigned_end as u64) <= next_boundary_u64 {
            if let Some((crc, comp, uncomp)) = read_fields(dd_off) {
                if crc == expected_crc32 && comp == expected_comp && uncomp == expected_uncomp {
                    return Some(unsigned_len);
                }
            }
        }
    }

    None
}

fn extract_zip64_extra_block<'a>(
    extra: &'a [u8],
    entry_name: &str,
) -> Result<Option<&'a [u8]>, ArchiveError> {
    let er = ByteReader::new(extra);
    let mut pos = 0usize;
    let mut found: Option<&'a [u8]> = None;

    while pos < extra.len() {
        if extra.len().saturating_sub(pos) < 4 {
            return Err(ArchiveError::MalformedZip64Extra {
                entry: entry_name.to_string(),
                detail: "truncated 4-byte extra field header",
            });
        }
        let header_id = er.u16_le(pos, "extra header_id")?;
        let data_size = usize::from(er.u16_le(pos + 2, "extra data_size")?);
        let data_off = pos + 4;
        let block = er
            .slice(data_off, data_size, "extra field payload")
            .map_err(|_| ArchiveError::MalformedZip64Extra {
                entry: entry_name.to_string(),
                detail: "extra field payload exceeds extra_len",
            })?;
        if header_id == ZIP64_EXTRA_ID {
            if found.is_some() {
                return Err(ArchiveError::MalformedZip64Extra {
                    entry: entry_name.to_string(),
                    detail: "duplicate 0x0001 ZIP64 extra field",
                });
            }
            found = Some(block);
        }
        pos = data_off + data_size;
    }

    Ok(found)
}

fn inflate_bounded(
    compressed: &[u8],
    entry_name: &str,
    max_entry_bytes: u64,
    remaining_wheel_budget: u64,
) -> Result<Vec<u8>, ArchiveError> {
    let mut inflater = Inflate::new(false, 15);
    let mut chunk = [0u8; INFLATE_CHUNK_BYTES];
    let mut out: Vec<u8> = Vec::new();
    let mut consumed = 0usize;

    loop {
        let before_in = inflater.total_in();
        let before_out = inflater.total_out();
        let rem_in = compressed.get(consumed..).unwrap_or(&[]);

        let status = inflater
            .decompress(rem_in, &mut chunk, InflateFlush::NoFlush)
            .map_err(|err| ArchiveError::DecompressionFailed {
                entry: entry_name.to_string(),
                detail: err.as_str().to_string(),
            })?;

        let delta_in = usize::try_from(inflater.total_in().saturating_sub(before_in)).unwrap_or(0);
        let delta_out =
            usize::try_from(inflater.total_out().saturating_sub(before_out)).unwrap_or(0);
        consumed = consumed.saturating_add(delta_in);

        let next_len = (out.len() as u64).saturating_add(delta_out as u64);
        if next_len > max_entry_bytes {
            return Err(ArchiveError::EntryUncompressedLimitExceeded {
                entry: entry_name.to_string(),
                limit: max_entry_bytes,
            });
        }
        if next_len > remaining_wheel_budget {
            return Err(ArchiveError::TotalUncompressedLimitExceeded {
                limit: remaining_wheel_budget,
            });
        }

        if delta_out > 0 {
            if let Some(slice) = chunk.get(..delta_out) {
                out.extend_from_slice(slice);
            }
        }

        match status {
            Status::StreamEnd => {
                if consumed != compressed.len() {
                    return Err(ArchiveError::CorruptPayload {
                        entry: entry_name.to_string(),
                        reason: "trailing unconsumed bytes after DEFLATE stream end",
                    });
                }
                return Ok(out);
            }
            Status::Ok => {
                if delta_in == 0 && delta_out == 0 {
                    return Err(ArchiveError::DecompressionFailed {
                        entry: entry_name.to_string(),
                        detail: "DEFLATE stream stalled before StreamEnd".to_string(),
                    });
                }
            }
            Status::BufError => {
                return Err(ArchiveError::DecompressionFailed {
                    entry: entry_name.to_string(),
                    detail: "truncated DEFLATE stream (BufError)".to_string(),
                });
            }
        }
    }
}
