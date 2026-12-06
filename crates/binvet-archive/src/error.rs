//! Strongly-typed errors and PEP 427 wheel diagnostics for `binvet-archive`.

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Errors returned when parsing or decompressing a ZIP / `.whl` archive.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ArchiveError {
    /// Underlying filesystem I/O failure.
    #[error("failed to read archive from disk: {0}")]
    Io(String),

    /// Compressed archive exceeds configured byte cap.
    #[error("archive size {actual} bytes exceeds limit of {limit} bytes")]
    ArchiveTooLarge {
        /// Actual file size in bytes.
        actual: u64,
        /// Configured maximum size in bytes.
        limit: u64,
    },

    /// Entry count exceeds configured maximum.
    #[error("archive declares {count} entries, exceeding limit of {limit}")]
    TooManyEntries {
        /// Declared Central Directory entry count.
        count: u64,
        /// Configured entry limit.
        limit: u64,
    },

    /// Unexpected EOF inside a mandatory ZIP header or table.
    #[error("truncated ZIP structure while reading {0}")]
    TruncatedStructure(&'static str),

    /// Standard End of Central Directory (`0x06054b50`) was not found.
    #[error("End of Central Directory (EOCD) record not found")]
    MissingEocd,

    /// Unauthenticated bytes appear after the EOCD comment.
    #[error("archive contains {trailing} trailing byte(s) after End of Central Directory")]
    TrailingBytesAfterEocd {
        /// Number of trailing bytes after EOCD comment.
        trailing: usize,
    },

    /// Multi-disk / spanned ZIP archives are disallowed.
    #[error("multi-disk ZIP archives are not supported")]
    UnsupportedMultiDisk,

    /// EOCD indicates ZIP64 sentinels or partial ZIP64 trailer, but full chain is missing.
    #[error("incomplete ZIP64 End of Central Directory / Locator chain")]
    MissingZip64Structures,

    /// Non-sentinel fields in standard EOCD disagree with ZIP64 EOCD.
    #[error("inconsistent ZIP64 EOCD field: {0}")]
    InconsistentZip64Eocd(&'static str),

    /// Trailer records (`CD`, `ZIP64 EOCD`, `ZIP64 Locator`, `EOCD`) are not contiguous.
    #[error("non-contiguous ZIP trailer layout: {detail}")]
    NonContiguousTrailer {
        /// Specific structural gap or ordering mismatch.
        detail: &'static str,
    },

    /// Consumed Central Directory bytes did not match `cd_size`.
    #[error("Central Directory size mismatch: header declared {expected} bytes, parsed {consumed} bytes")]
    CentralDirectorySizeMismatch {
        /// Byte length declared in EOCD / ZIP64 EOCD.
        expected: u64,
        /// Exact bytes consumed while parsing entries.
        consumed: u64,
    },

    /// Invalid signature encountered at a structural offset.
    #[error("invalid ZIP record signature at offset {offset}: expected 0x{expected:08x}, got 0x{actual:08x}")]
    InvalidSignature {
        /// Expected PKWARE signature.
        expected: u32,
        /// Actual signature read.
        actual: u32,
        /// Byte offset in archive.
        offset: u64,
    },

    /// Malformed or non-conformant `0x0001` ZIP64 extra field.
    #[error("malformed ZIP64 extra field (0x0001) on entry '{entry}': {detail}")]
    MalformedZip64Extra {
        /// Entry path.
        entry: String,
        /// Reason for rejection.
        detail: &'static str,
    },

    /// Entry path violates archive path safety rules.
    #[error("malformed or unsafe archive entry path '{raw_lossy}': {reason}")]
    MalformedPath {
        /// Lossy UTF-8 representation of raw entry name.
        raw_lossy: String,
        /// Violated safety invariant.
        reason: &'static str,
    },

    /// Duplicate raw or canonicalized entry path in Central Directory.
    #[error("duplicate archive entry path '{normalized_path}'")]
    DuplicateEntry {
        /// Canonical collision path.
        normalized_path: String,
    },

    /// Encrypted ZIP entry (`gp_flags & 0x0001 != 0`).
    #[error("encrypted ZIP entry '{entry}' is not supported")]
    UnsupportedEncryption {
        /// Entry path.
        entry: String,
    },

    /// Compression method other than `0` (`STORED`) or `8` (`DEFLATE`).
    #[error("unsupported ZIP compression method {method} on entry '{entry}'")]
    UnsupportedCompressionMethod {
        /// Entry path.
        entry: String,
        /// Raw method code.
        method: u16,
    },

    /// Discrepancy between Local File Header and Central Directory File Header.
    #[error("Local File Header / Central Directory mismatch on '{entry}': {field}")]
    HeaderMismatch {
        /// Entry path.
        entry: String,
        /// Mismatched field description.
        field: &'static str,
    },

    /// Data Descriptor (signed or unsigned) missing or inconsistent with Central Directory.
    #[error("Data Descriptor missing or inconsistent with Central Directory on '{entry}'")]
    DataDescriptorMismatch {
        /// Entry path.
        entry: String,
    },

    /// Two physical archive spans overlap in byte offsets.
    #[error("overlapping physical ZIP spans: '{first_label}' ends at {first_end}, '{second_label}' starts at {second_start}")]
    OverlappingSpans {
        /// First span identifier.
        first_label: String,
        /// Exclusive end offset of first span.
        first_end: u64,
        /// Second span identifier.
        second_label: String,
        /// Inclusive start offset of second span.
        second_start: u64,
    },

    /// Single entry exceeded configured uncompressed byte ceiling.
    #[error("entry '{entry}' exceeded uncompressed size limit of {limit} bytes")]
    EntryUncompressedLimitExceeded {
        /// Entry path.
        entry: String,
        /// Maximum allowed uncompressed bytes per entry.
        limit: u64,
    },

    /// Cumulative uncompressed bytes across the archive exceeded ceiling.
    #[error("archive exceeded total uncompressed size limit of {limit} bytes")]
    TotalUncompressedLimitExceeded {
        /// Maximum allowed cumulative uncompressed bytes.
        limit: u64,
    },

    /// `DEFLATE` stream error.
    #[error("DEFLATE decompression failed on '{entry}': {detail}")]
    DecompressionFailed {
        /// Entry path.
        entry: String,
        /// Decoder error detail.
        detail: String,
    },

    /// Decompressed size, trailing stream bytes, or `CRC-32` did not match header.
    #[error("corrupt payload on '{entry}': {reason}")]
    CorruptPayload {
        /// Entry path.
        entry: String,
        /// Integrity check that failed.
        reason: &'static str,
    },

    /// Invalid `.whl` filename according to PEP 427.
    #[error("invalid PEP 427 wheel filename '{filename}': {reason}")]
    InvalidWheelFilename {
        /// Wheel filename.
        filename: String,
        /// Validation failure reason.
        reason: &'static str,
    },
}

/// Diagnostic severity for PEP 427 metadata / `RECORD` findings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ArchiveSeverity {
    /// Informational finding.
    Info,
    /// Non-fatal warning.
    Warn,
    /// Policy / integrity violation.
    Error,
}

/// Machine-readable diagnostic codes emitted by `.whl` structure validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum WheelDiagnosticCode {
    /// `.dist-info/RECORD` file is missing from the wheel.
    MissingRecordFile,
    /// `.dist-info/WHEEL` metadata file is missing from the wheel.
    MissingWheelMetadata,
    /// `.dist-info/METADATA` file is missing from the wheel.
    MissingDistMetadata,
    /// `Tag:` set in `.dist-info/WHEEL` disagrees with the wheel filename tags.
    WheelTagMetadataMismatch,
    /// An ELF binary exists in the ZIP Central Directory but is omitted from `RECORD`.
    UnlistedBinaryNotInRecord,
    /// A non-binary file exists in the ZIP but is omitted from `RECORD`.
    UnlistedFileNotInRecord,
    /// `RECORD` lists a file that does not exist in the ZIP archive.
    MissingFileListedInRecord,
    /// File's `SHA-256` digest does not match its `RECORD` entry.
    RecordHashMismatch,
    /// File's uncompressed byte length does not match its `RECORD` entry.
    RecordSizeMismatch,
    /// Malformed line or unsupported hash algorithm in `RECORD`.
    MalformedRecordEntry,
}

/// Structured `.whl` archive / `RECORD` diagnostic finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WheelDiagnostic {
    /// Diagnostic code.
    pub code: WheelDiagnosticCode,
    /// Diagnostic severity.
    pub severity: ArchiveSeverity,
    /// Optional archive entry path associated with the finding.
    pub entry_path: Option<String>,
    /// Human-readable explanation.
    pub message: String,
}
