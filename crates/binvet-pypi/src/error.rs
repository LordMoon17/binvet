//! Strongly-typed operational, network, and cryptographic integrity errors for `binvet-pypi`.

use thiserror::Error;

/// Errors returned by `binvet-pypi` (mapped to CLI exit code `2`).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PypiError {
    /// Invalid `--against` target string.
    #[error("invalid PyPI target specification '{0}'")]
    InvalidTargetSpec(String),

    /// Plain `http://` URL targeting a non-loopback host (including redirect downgrades).
    #[error("refusing insecure non-HTTPS URL '{0}' (only https:// or local loopback http://127.0.0.1 is permitted)")]
    InsecureHttpUrl(String),

    /// Redirect chain exceeded maximum hop count (`5`).
    #[error("HTTP redirect limit exceeded while fetching '{0}'")]
    TooManyRedirects(String),

    /// Transport / TLS / DNS failure.
    #[error("network request failed: {0}")]
    Network(String),

    /// Unexpected HTTP status code.
    #[error("unexpected HTTP status {status} from '{url}'")]
    HttpStatus {
        /// HTTP status code.
        status: u16,
        /// Target URL.
        url: String,
    },

    /// Malformed `PEP 691` JSON response.
    #[error("invalid PEP 691 JSON payload: {0}")]
    InvalidPep691Json(String),

    /// Explicitly pinned version (`pypi:pkg@ver`) does not exist or has only yanked wheels.
    #[error(
        "requested version '{requested}' for package '{package}' not found (or all wheels yanked)"
    )]
    VersionNotFound {
        /// Normalized package name.
        package: String,
        /// Requested version string.
        requested: String,
    },

    /// `PEP 691` file entry lacks a valid 64-character hex `hashes.sha256`.
    #[error("missing or malformed hashes.sha256 for remote wheel '{filename}'")]
    MissingOrMalformedSha256 {
        /// Wheel filename.
        filename: String,
    },

    /// Wheel size exceeds `--max-download-bytes`.
    #[error("remote wheel '{filename}' exceeds --max-download-bytes limit of {limit} bytes")]
    DownloadExceedsMaxBytes {
        /// Wheel filename.
        filename: String,
        /// Configured ceiling in bytes.
        limit: u64,
    },

    /// Downloaded byte count differed from `PEP 700` `size` field.
    #[error("truncated or mismatched download size for '{filename}': expected {expected} bytes, got {actual} bytes")]
    TruncatedDownload {
        /// Wheel filename.
        filename: String,
        /// Expected byte length from `PEP 691`.
        expected: u64,
        /// Actual bytes received.
        actual: u64,
    },

    /// Whole-file `SHA-256` digest disagreed with `PEP 691` `hashes.sha256` (`CRYPTO_INTEGRITY_ERROR`).
    #[error("CRYPTO_INTEGRITY_ERROR on '{filename}': expected sha256={expected}, actual sha256={actual}")]
    CryptoIntegrityMismatch {
        /// Wheel filename.
        filename: String,
        /// Expected hex digest.
        expected: String,
        /// Computed hex digest.
        actual: String,
    },

    /// Resource not present in local cache while `--offline` is enabled.
    #[error("offline cache miss for '{resource}'")]
    OfflineCacheMiss {
        /// Missing cache key or package name.
        resource: String,
    },

    /// Local cache filesystem I/O error.
    #[error("local cache I/O error: {0}")]
    CacheIo(String),
}
