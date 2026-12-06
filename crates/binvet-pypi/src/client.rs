//! HTTPS `PEP 691` client with redirect validation, `SHA-256` cryptographic barrier, and local cache.

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Duration;

use binvet_archive::normalize_pep503_name;
use sha2::{Digest, Sha256};
use ureq::Agent;

use crate::error::PypiError;
use crate::pep691::{Pep691FileEntry, Pep691ProjectResponse};
use crate::PEP691_JSON_ACCEPT;

const MAX_REDIRECT_HOPS: usize = 5;
const STREAM_CHUNK_BYTES: usize = 32 * 1024;

/// Default `--index-url` pointing to official PyPI Simple API.
pub const DEFAULT_PYPI_INDEX_URL: &str = "https://pypi.org/simple/";

/// Default `--max-download-bytes` ceiling (`256 MiB`).
pub const DEFAULT_MAX_DOWNLOAD_BYTES: u64 = 256 * 1024 * 1024;

/// Configuration for [`PypiClient`].
#[derive(Debug, Clone)]
pub struct PypiClientConfig {
    /// Base `PEP 691` Simple API URL.
    pub index_url: String,
    /// Optional content-addressed cache directory (`<cache_dir>/sha256/<digest>.whl`).
    pub cache_dir: Option<PathBuf>,
    /// Disable all network sockets and serve strictly from `cache_dir`.
    pub offline: bool,
    /// Hard byte limit per downloaded wheel (`256 MiB` default).
    pub max_download_bytes: u64,
    /// Per-request timeout (`30s` default).
    pub timeout: Duration,
}

impl Default for PypiClientConfig {
    fn default() -> Self {
        Self {
            index_url: DEFAULT_PYPI_INDEX_URL.to_string(),
            cache_dir: default_user_cache_dir(),
            offline: false,
            max_download_bytes: DEFAULT_MAX_DOWNLOAD_BYTES,
            timeout: Duration::from_secs(30),
        }
    }
}

/// Synchronous `PEP 691` client enforcing TLS + full-file `SHA-256` verification before parsing.
pub struct PypiClient {
    config: PypiClientConfig,
    agent: Agent,
}

impl PypiClient {
    /// Construct a new [`PypiClient`] with `rustls` (`ring` + `webpki-roots`) and manual redirect auditing.
    pub fn new(config: PypiClientConfig) -> Result<Self, PypiError> {
        validate_safe_http_url(&config.index_url)?;
        install_ring_crypto_provider();

        let agent_cfg = Agent::config_builder()
            .timeout_global(Some(config.timeout))
            .http_status_as_error(false)
            .max_redirects(0)
            .max_redirects_will_error(false)
            .user_agent("binvet/0.1.0 (+https://github.com/LordMoon17/binvet)")
            .build();

        Ok(Self {
            config,
            agent: Agent::new_with_config(agent_cfg),
        })
    }

    /// Return the active client configuration.
    pub const fn config(&self) -> &PypiClientConfig {
        &self.config
    }

    /// Fetch `PEP 691` Simple API metadata for `package` (`Ok(None)` when `404 Not Found`).
    pub fn fetch_project_metadata(
        &self,
        package: &str,
    ) -> Result<Option<Pep691ProjectResponse>, PypiError> {
        let norm = normalize_pep503_name(package);
        let cache_json_path = self
            .config
            .cache_dir
            .as_ref()
            .map(|d| d.join("pep691").join(format!("{norm}.json")));

        if self.config.offline {
            let Some(ref p) = cache_json_path else {
                return Err(PypiError::OfflineCacheMiss { resource: norm });
            };
            if !p.exists() {
                return Err(PypiError::OfflineCacheMiss { resource: norm });
            }
            let raw = fs::read_to_string(p).map_err(|e| PypiError::CacheIo(e.to_string()))?;
            let mut parsed: Pep691ProjectResponse = serde_json::from_str(&raw)
                .map_err(|e| PypiError::InvalidPep691Json(e.to_string()))?;
            let project_url = join_project_url(&self.config.index_url, &norm);
            absolutize_entry_urls(&mut parsed, &project_url);
            return Ok(Some(parsed));
        }

        let project_url = join_project_url(&self.config.index_url, &norm);
        let Some((final_url, body)) = self.get_bytes_with_safe_redirects(
            &project_url,
            Some(PEP691_JSON_ACCEPT),
            32 * 1024 * 1024,
            &norm,
        )?
        else {
            return Ok(None);
        };

        let mut parsed: Pep691ProjectResponse = serde_json::from_slice(&body)
            .map_err(|e| PypiError::InvalidPep691Json(e.to_string()))?;
        absolutize_entry_urls(&mut parsed, &final_url);

        if let Some(ref p) = cache_json_path {
            let _ = write_cache_atomic(p, &body);
        }

        Ok(Some(parsed))
    }

    /// Fetch a single wheel and enforce the mandatory whole-file `SHA-256` barrier before returning bytes.
    pub fn fetch_verified_wheel(&self, entry: &Pep691FileEntry) -> Result<Vec<u8>, PypiError> {
        let expected_sha256 = entry.validated_sha256()?;

        if let Some(sz) = entry.size {
            if sz > self.config.max_download_bytes {
                return Err(PypiError::DownloadExceedsMaxBytes {
                    filename: entry.filename.clone(),
                    limit: self.config.max_download_bytes,
                });
            }
        }

        let cache_whl_path = self
            .config
            .cache_dir
            .as_ref()
            .map(|d| d.join("sha256").join(format!("{expected_sha256}.whl")));

        // 1. Check content-addressed cache and ALWAYS re-verify SHA-256 on read!
        if let Some(ref cpath) = cache_whl_path {
            if let Ok(meta) = fs::metadata(cpath) {
                if meta.len() <= self.config.max_download_bytes {
                    if let Ok(cached_bytes) = fs::read(cpath) {
                        if sha256_lower_hex(&cached_bytes) == expected_sha256 {
                            return Ok(cached_bytes);
                        }
                        // Evict corrupted cache file.
                        let _ = fs::remove_file(cpath);
                    }
                }
            }
        }

        if self.config.offline {
            return Err(PypiError::OfflineCacheMiss {
                resource: format!("{} (sha256={})", entry.filename, expected_sha256),
            });
        }

        validate_safe_http_url(&entry.url)?;
        let Some((_, body)) = self.get_bytes_with_safe_redirects(
            &entry.url,
            None,
            self.config.max_download_bytes,
            &entry.filename,
        )?
        else {
            return Err(PypiError::HttpStatus {
                status: 404,
                url: entry.url.clone(),
            });
        };

        if let Some(expected_sz) = entry.size {
            let actual_sz = body.len() as u64;
            if actual_sz != expected_sz {
                return Err(PypiError::TruncatedDownload {
                    filename: entry.filename.clone(),
                    expected: expected_sz,
                    actual: actual_sz,
                });
            }
        }

        // Mandatory whole-artifact cryptographic barrier BEFORE returning to caller!
        let actual_sha256 = sha256_lower_hex(&body);
        if actual_sha256 != expected_sha256 {
            return Err(PypiError::CryptoIntegrityMismatch {
                filename: entry.filename.clone(),
                expected: expected_sha256,
                actual: actual_sha256,
            });
        }

        if let Some(ref cpath) = cache_whl_path {
            write_cache_atomic(cpath, &body)?;
        }

        Ok(body)
    }

    /// Populate local cache directly in tests or pre-warming workflows (verifying `SHA-256` first).
    pub fn store_verified_in_cache(
        &self,
        expected_sha256: &str,
        filename: &str,
        raw: &[u8],
    ) -> Result<PathBuf, PypiError> {
        let lower = expected_sha256.trim().to_ascii_lowercase();
        if lower.len() != 64 || !lower.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(PypiError::MissingOrMalformedSha256 {
                filename: filename.to_string(),
            });
        }
        let actual = sha256_lower_hex(raw);
        if actual != lower {
            return Err(PypiError::CryptoIntegrityMismatch {
                filename: filename.to_string(),
                expected: lower,
                actual,
            });
        }
        let Some(ref dir) = self.config.cache_dir else {
            return Err(PypiError::CacheIo("no cache_dir configured".to_string()));
        };
        let target = dir.join("sha256").join(format!("{lower}.whl"));
        write_cache_atomic(&target, raw)?;
        Ok(target)
    }

    fn get_bytes_with_safe_redirects(
        &self,
        initial_url: &str,
        accept: Option<&str>,
        max_bytes: u64,
        resource_label: &str,
    ) -> Result<Option<(String, Vec<u8>)>, PypiError> {
        let mut current_url = initial_url.to_string();

        for _hop in 0..=MAX_REDIRECT_HOPS {
            validate_safe_http_url(&current_url)?;
            let mut req = self.agent.get(&current_url);
            if let Some(acc) = accept {
                req = req.header("Accept", acc);
            }
            let mut resp = req
                .call()
                .map_err(|e| PypiError::Network(format!("{current_url}: {e}")))?;

            let status = resp.status().as_u16();
            if matches!(status, 301 | 302 | 303 | 307 | 308) {
                let Some(loc_hdr) = resp.headers().get("location").and_then(|v| v.to_str().ok())
                else {
                    return Err(PypiError::HttpStatus {
                        status,
                        url: current_url,
                    });
                };
                let next_url = resolve_relative_url(&current_url, loc_hdr);
                validate_safe_http_url(&next_url)?;
                current_url = next_url;
                continue;
            }

            if status == 404 {
                return Ok(None);
            }
            if !(200..300).contains(&status) {
                return Err(PypiError::HttpStatus {
                    status,
                    url: current_url,
                });
            }

            // Check Content-Length header upfront before allocating/reading.
            if let Some(cl_val) = resp
                .headers()
                .get("content-length")
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.parse::<u64>().ok())
            {
                if cl_val > max_bytes {
                    return Err(PypiError::DownloadExceedsMaxBytes {
                        filename: resource_label.to_string(),
                        limit: max_bytes,
                    });
                }
            }

            let mut reader = resp.body_mut().as_reader();
            let mut out = Vec::new();
            let mut chunk = [0u8; STREAM_CHUNK_BYTES];
            loop {
                let n = reader
                    .read(&mut chunk)
                    .map_err(|e| PypiError::Network(format!("reading {current_url}: {e}")))?;
                if n == 0 {
                    break;
                }
                let next_total = (out.len() as u64).saturating_add(n as u64);
                if next_total > max_bytes {
                    return Err(PypiError::DownloadExceedsMaxBytes {
                        filename: resource_label.to_string(),
                        limit: max_bytes,
                    });
                }
                if let Some(s) = chunk.get(..n) {
                    out.extend_from_slice(s);
                }
            }

            return Ok(Some((current_url, out)));
        }

        Err(PypiError::TooManyRedirects(initial_url.to_string()))
    }
}

/// Enforce `https://` everywhere except explicit local loopback (`127.0.0.1`, `[::1]`, `localhost`).
pub fn validate_safe_http_url(url: &str) -> Result<(), PypiError> {
    let trimmed = url.trim();
    if let Some(rest) = trimmed.strip_prefix("https://") {
        let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
        if authority.is_empty() {
            return Err(PypiError::InsecureHttpUrl(url.to_string()));
        }
        return Ok(());
    }
    if let Some(rest) = trimmed.strip_prefix("http://") {
        let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
        let host = if let Some(bracketed) = authority.strip_prefix('[') {
            bracketed.split(']').next().unwrap_or("")
        } else {
            authority.split(':').next().unwrap_or("")
        };
        if host == "127.0.0.1" || host == "::1" || host.eq_ignore_ascii_case("localhost") {
            return Ok(());
        }
    }
    Err(PypiError::InsecureHttpUrl(url.to_string()))
}

fn join_project_url(index_url: &str, normalized_pkg: &str) -> String {
    let base = index_url.trim_end_matches('/');
    format!("{base}/{normalized_pkg}/")
}

fn absolutize_entry_urls(doc: &mut Pep691ProjectResponse, base_url: &str) {
    for f in &mut doc.files {
        f.url = resolve_relative_url(base_url, &f.url);
    }
}

fn resolve_relative_url(base_url: &str, target: &str) -> String {
    if target.starts_with("https://") || target.starts_with("http://") {
        return target.to_string();
    }
    if let Some(scheme_sep) = base_url.find("://") {
        let after_scheme = base_url.get(scheme_sep + 3..).unwrap_or("");
        let origin_len = scheme_sep + 3 + after_scheme.find('/').unwrap_or(after_scheme.len());
        let origin = base_url.get(..origin_len).unwrap_or(base_url);
        if target.starts_with('/') {
            return format!("{origin}{target}");
        }
    }
    let dir = match base_url.rfind('/') {
        Some(idx) if idx > 8 => base_url.get(..=idx).unwrap_or(base_url),
        _ => base_url,
    };
    format!("{dir}{target}")
}

fn write_cache_atomic(target: &Path, bytes: &[u8]) -> Result<(), PypiError> {
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent).map_err(|e| PypiError::CacheIo(e.to_string()))?;
    }
    let tmp = target.with_extension(format!("tmp.{}", std::process::id()));
    fs::write(&tmp, bytes).map_err(|e| PypiError::CacheIo(e.to_string()))?;
    fs::rename(&tmp, target).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        PypiError::CacheIo(e.to_string())
    })
}

/// Compute lowercase 64-character hex `SHA-256` digest of `bytes`.
pub fn sha256_lower_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Install `ring` as the process-wide `rustls` `CryptoProvider` (chosen over `aws-lc-sys` for portable builds without CMake/NASM).
#[allow(deprecated)]
fn install_ring_crypto_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

fn default_user_cache_dir() -> Option<PathBuf> {
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        if !local.is_empty() {
            return Some(PathBuf::from(local).join("binvet").join("cache"));
        }
    }
    if let Ok(xdg) = std::env::var("XDG_CACHE_HOME") {
        if !xdg.is_empty() {
            return Some(PathBuf::from(xdg).join("binvet"));
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        if !home.is_empty() {
            return Some(PathBuf::from(home).join(".cache").join("binvet"));
        }
    }
    None
}
