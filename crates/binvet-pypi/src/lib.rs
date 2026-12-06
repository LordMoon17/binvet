//! `PEP 691` JSON client, `SHA-256` cryptographic barrier, and content-addressed wheel cache.

pub mod client;
pub mod error;
pub mod pep691;

pub use client::{
    sha256_lower_hex, validate_safe_http_url, PypiClient, PypiClientConfig,
    DEFAULT_MAX_DOWNLOAD_BYTES, DEFAULT_PYPI_INDEX_URL,
};
pub use error::PypiError;
pub use pep691::{
    select_baseline_release, BaselineChannel, Pep691FileEntry, Pep691ProjectResponse,
    PypiTargetSpec, SelectedBaselineRelease, YankedField,
};

/// Official PyPI `PEP 691` JSON content-type header value.
pub const PEP691_JSON_ACCEPT: &str = "application/vnd.pypi.simple.v1+json";
