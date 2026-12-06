//! Hardened ZIP/ZIP64 wheel archive reader and PEP 427 `RECORD` verifier.

pub mod builder;
pub mod error;
pub mod util;
pub mod wheel;
pub mod zip;

pub use builder::{deflate_raw, DeterministicZipBuilder, EntryEncoding};
pub use error::{ArchiveError, ArchiveSeverity, WheelDiagnostic, WheelDiagnosticCode};
pub use util::{
    crc32_ieee, urlsafe_b64_nopad_decode, urlsafe_b64_nopad_encode, validate_archive_path,
};
pub use wheel::{
    inspect_wheel_bytes, inspect_wheel_path, normalize_pep503_name, parse_wheel_filename,
    DistMetadata, InspectedWheel, WheelFilename, WheelTag,
};
pub use zip::{
    read_zip_bytes, read_zip_path, ArchiveLimits, PhysicalSpan, VerifiedZipArchive,
    VerifiedZipEntry, CDFH_SIG, DATA_DESC_SIG, EOCD64_LOCATOR_SIG, EOCD64_SIG, EOCD_SIG, LFH_SIG,
};

/// Default maximum compressed `.whl` size (`256 MiB`).
pub const DEFAULT_MAX_ARCHIVE_BYTES: u64 = 256 * 1024 * 1024;
