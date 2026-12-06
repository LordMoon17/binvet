//! Hardened ZIP/ZIP64 wheel archive reader and PEP 427 `RECORD` verifier.

/// Default maximum compressed `.whl` size (`256 MiB`).
pub const DEFAULT_MAX_ARCHIVE_BYTES: u64 = 256 * 1024 * 1024;
