//! PEP 427 `.whl` metadata, tag expansion, and `.dist-info/RECORD` verification.

use std::collections::{BTreeSet, HashMap};
use std::path::Path;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::{ArchiveError, ArchiveSeverity, WheelDiagnostic, WheelDiagnosticCode};
use crate::util::urlsafe_b64_nopad_decode;
use crate::zip::{
    read_zip_bytes, read_zip_path, ArchiveLimits, VerifiedZipArchive, VerifiedZipEntry,
};

/// Single expanded `(python_tag, abi_tag, platform_tag)` triple (`PEP 425` / `PEP 427`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct WheelTag {
    /// Python implementation/version tag (e.g., `cp312`, `py3`).
    pub python_tag: String,
    /// ABI tag (e.g., `cp312`, `abi3`, `none`).
    pub abi_tag: String,
    /// Platform tag (e.g., `manylinux_2_17_x86_64`, `win_amd64`, `any`).
    pub platform_tag: String,
}

impl WheelTag {
    /// Format as canonical `python-abi-platform` string.
    pub fn as_tag_string(&self) -> String {
        format!("{}-{}-{}", self.python_tag, self.abi_tag, self.platform_tag)
    }
}

/// Parsed components of a `PEP 427` `.whl` filename.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WheelFilename {
    /// Original filename (`*.whl`).
    pub filename: String,
    /// Normalized distribution name (`PEP 503` lowercase `-` normalized).
    pub normalized_distribution: String,
    /// Raw distribution segment in filename.
    pub distribution: String,
    /// Version segment in filename.
    pub version: String,
    /// Optional build tag segment.
    pub build_tag: Option<String>,
    /// Expanded Cartesian product of `(python, abi, platform)` tags.
    pub tags: Vec<WheelTag>,
}

/// Parsed RFC-822 subset from `.dist-info/METADATA`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DistMetadata {
    /// `Name:` field.
    pub name: Option<String>,
    /// `Version:` field.
    pub version: Option<String>,
    /// `Requires-Python:` specifier string.
    pub requires_python: Option<String>,
}

/// Fully inspected `.whl` archive combining verified ZIP entries, tags, metadata, and `RECORD` checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InspectedWheel {
    /// Parsed filename components and declared tags.
    pub wheel_filename: WheelFilename,
    /// Tags declared in `.dist-info/WHEEL`.
    pub wheel_file_tags: Vec<WheelTag>,
    /// Core distribution metadata from `.dist-info/METADATA`.
    pub metadata: DistMetadata,
    /// Underlying verified ZIP archive.
    pub archive: VerifiedZipArchive,
    /// Structural / `RECORD` diagnostics collected during inspection.
    pub diagnostics: Vec<WheelDiagnostic>,
}

impl InspectedWheel {
    /// Iterate over all verified file entries that begin with the `\x7fELF` magic bytes.
    pub fn elf_entries(&self) -> impl Iterator<Item = &VerifiedZipEntry> {
        self.archive
            .files
            .iter()
            .filter(|entry| entry.data.starts_with(b"\x7fELF"))
    }
}

/// Parse a `PEP 427` wheel filename (`{dist}-{ver}(-{build})?-{py}-{abi}-{plat}.whl`).
pub fn parse_wheel_filename(filename: &str) -> Result<WheelFilename, ArchiveError> {
    let stem = filename
        .strip_suffix(".whl")
        .ok_or_else(|| ArchiveError::InvalidWheelFilename {
            filename: filename.to_string(),
            reason: "missing '.whl' extension",
        })?;

    let parts: Vec<&str> = stem.split('-').collect();
    if parts.len() != 5 && parts.len() != 6 {
        return Err(ArchiveError::InvalidWheelFilename {
            filename: filename.to_string(),
            reason: "expected 5 or 6 '-' separated components per PEP 427",
        });
    }
    if parts.iter().any(|p| p.is_empty()) {
        return Err(ArchiveError::InvalidWheelFilename {
            filename: filename.to_string(),
            reason: "empty '-' component in wheel filename",
        });
    }

    let distribution = parts.first().copied().unwrap_or_default().to_string();
    let version = parts.get(1).copied().unwrap_or_default().to_string();
    let (build_tag, py_seg, abi_seg, plat_seg) = if parts.len() == 6 {
        let build = parts.get(2).copied().unwrap_or_default();
        if !build.bytes().next().is_some_and(|b| b.is_ascii_digit()) {
            return Err(ArchiveError::InvalidWheelFilename {
                filename: filename.to_string(),
                reason: "PEP 427 build tag must start with an ASCII digit",
            });
        }
        (
            Some(build.to_string()),
            parts.get(3).copied().unwrap_or_default(),
            parts.get(4).copied().unwrap_or_default(),
            parts.get(5).copied().unwrap_or_default(),
        )
    } else {
        (
            None,
            parts.get(2).copied().unwrap_or_default(),
            parts.get(3).copied().unwrap_or_default(),
            parts.get(4).copied().unwrap_or_default(),
        )
    };

    let mut tag_set = BTreeSet::new();
    for py in py_seg.split('.') {
        for abi in abi_seg.split('.') {
            for plat in plat_seg.split('.') {
                if py.is_empty() || abi.is_empty() || plat.is_empty() {
                    return Err(ArchiveError::InvalidWheelFilename {
                        filename: filename.to_string(),
                        reason: "empty compressed tag sub-segment",
                    });
                }
                tag_set.insert(WheelTag {
                    python_tag: py.to_string(),
                    abi_tag: abi.to_string(),
                    platform_tag: plat.to_string(),
                });
            }
        }
    }

    Ok(WheelFilename {
        filename: filename.to_string(),
        normalized_distribution: normalize_pep503_name(&distribution),
        distribution,
        version,
        build_tag,
        tags: tag_set.into_iter().collect(),
    })
}

/// Normalize a Python package name per `PEP 503` (runs of `[-_.]` -> `-`, ASCII lowercase).
pub fn normalize_pep503_name(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    let mut prev_sep = false;
    for ch in name.chars() {
        if ch == '-' || ch == '_' || ch == '.' {
            if !prev_sep && !out.is_empty() {
                out.push('-');
            }
            prev_sep = true;
        } else {
            out.push(ch.to_ascii_lowercase());
            prev_sep = false;
        }
    }
    if out.ends_with('-') {
        out.pop();
    }
    out
}

/// Read, decompress, and validate a `.whl` file on disk.
pub fn inspect_wheel_path(
    path: &Path,
    limits: &ArchiveLimits,
) -> Result<InspectedWheel, ArchiveError> {
    let file_name = path.file_name().and_then(|s| s.to_str()).ok_or_else(|| {
        ArchiveError::InvalidWheelFilename {
            filename: path.display().to_string(),
            reason: "non-UTF-8 wheel filename",
        }
    })?;
    let wf = parse_wheel_filename(file_name)?;
    let archive = read_zip_path(path, limits)?;
    Ok(inspect_verified_wheel(wf, archive))
}

/// Parse and validate an in-memory `.whl` archive with an explicit filename.
pub fn inspect_wheel_bytes(
    filename: &str,
    raw: &[u8],
    limits: &ArchiveLimits,
) -> Result<InspectedWheel, ArchiveError> {
    let wf = parse_wheel_filename(filename)?;
    let archive = read_zip_bytes(raw, limits)?;
    Ok(inspect_verified_wheel(wf, archive))
}

fn inspect_verified_wheel(wf: WheelFilename, archive: VerifiedZipArchive) -> InspectedWheel {
    let mut diagnostics = Vec::new();

    let wheel_entry = archive
        .files
        .iter()
        .find(|e| is_dist_info_file(&e.path, "WHEEL"));
    let metadata_entry = archive
        .files
        .iter()
        .find(|e| is_dist_info_file(&e.path, "METADATA"));
    let record_entry = archive
        .files
        .iter()
        .find(|e| is_dist_info_file(&e.path, "RECORD"));

    let wheel_file_tags = if let Some(we) = wheel_entry {
        let tags = parse_wheel_metadata_tags(&we.data);
        let fn_set: BTreeSet<&WheelTag> = wf.tags.iter().collect();
        let meta_set: BTreeSet<&WheelTag> = tags.iter().collect();
        if fn_set != meta_set {
            diagnostics.push(WheelDiagnostic {
                code: WheelDiagnosticCode::WheelTagMetadataMismatch,
                severity: ArchiveSeverity::Error,
                entry_path: Some(we.path.clone()),
                message: format!(
                    "filename tags ({}) do not match .dist-info/WHEEL Tag headers ({})",
                    wf.tags
                        .iter()
                        .map(WheelTag::as_tag_string)
                        .collect::<Vec<_>>()
                        .join(", "),
                    tags.iter()
                        .map(WheelTag::as_tag_string)
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
            });
        }
        tags
    } else {
        diagnostics.push(WheelDiagnostic {
            code: WheelDiagnosticCode::MissingWheelMetadata,
            severity: ArchiveSeverity::Error,
            entry_path: None,
            message: "wheel archive is missing .dist-info/WHEEL".to_string(),
        });
        Vec::new()
    };

    let metadata = if let Some(me) = metadata_entry {
        parse_dist_metadata(&me.data)
    } else {
        diagnostics.push(WheelDiagnostic {
            code: WheelDiagnosticCode::MissingDistMetadata,
            severity: ArchiveSeverity::Warn,
            entry_path: None,
            message: "wheel archive is missing .dist-info/METADATA".to_string(),
        });
        DistMetadata::default()
    };

    if let Some(rec) = record_entry {
        verify_record(&archive, rec, &mut diagnostics);
    } else {
        diagnostics.push(WheelDiagnostic {
            code: WheelDiagnosticCode::MissingRecordFile,
            severity: ArchiveSeverity::Error,
            entry_path: None,
            message: "wheel archive is missing .dist-info/RECORD".to_string(),
        });
        for file in &archive.files {
            if is_binary_candidate(file) {
                diagnostics.push(WheelDiagnostic {
                    code: WheelDiagnosticCode::UnlistedBinaryNotInRecord,
                    severity: ArchiveSeverity::Error,
                    entry_path: Some(file.path.clone()),
                    message: format!(
                        "binary '{}' present in ZIP without a .dist-info/RECORD manifest",
                        file.path
                    ),
                });
            }
        }
    }

    InspectedWheel {
        wheel_filename: wf,
        wheel_file_tags,
        metadata,
        archive,
        diagnostics,
    }
}

fn is_dist_info_file(path: &str, leaf: &str) -> bool {
    let mut parts = path.split('/');
    let Some(first) = parts.next() else {
        return false;
    };
    let Some(second) = parts.next() else {
        return false;
    };
    parts.next().is_none() && first.ends_with(".dist-info") && second == leaf
}

fn parse_wheel_metadata_tags(raw: &[u8]) -> Vec<WheelTag> {
    let text = String::from_utf8_lossy(raw);
    let mut out = BTreeSet::new();
    for line in text.lines() {
        if line.trim().is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("Tag") {
                let parts: Vec<&str> = v.trim().split('-').collect();
                if let [py, abi, plat] = parts.as_slice() {
                    out.insert(WheelTag {
                        python_tag: (*py).to_string(),
                        abi_tag: (*abi).to_string(),
                        platform_tag: (*plat).to_string(),
                    });
                }
            }
        }
    }
    out.into_iter().collect()
}

fn parse_dist_metadata(raw: &[u8]) -> DistMetadata {
    let text = String::from_utf8_lossy(raw);
    let mut meta = DistMetadata::default();
    for line in text.lines() {
        if line.trim().is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim();
            let val = v.trim().to_string();
            if key.eq_ignore_ascii_case("Name") && meta.name.is_none() {
                meta.name = Some(val);
            } else if key.eq_ignore_ascii_case("Version") && meta.version.is_none() {
                meta.version = Some(val);
            } else if key.eq_ignore_ascii_case("Requires-Python") && meta.requires_python.is_none()
            {
                meta.requires_python = Some(val);
            }
        }
    }
    meta
}

fn is_binary_candidate(entry: &VerifiedZipEntry) -> bool {
    entry.data.starts_with(b"\x7fELF")
        || entry.path.ends_with(".so")
        || entry.path.contains(".so.")
        || entry.path.ends_with(".pyd")
        || entry.path.ends_with(".dll")
        || entry.path.ends_with(".dylib")
}

fn verify_record(
    archive: &VerifiedZipArchive,
    record_entry: &VerifiedZipEntry,
    diagnostics: &mut Vec<WheelDiagnostic>,
) {
    let Ok(text) = std::str::from_utf8(&record_entry.data) else {
        diagnostics.push(WheelDiagnostic {
            code: WheelDiagnosticCode::MalformedRecordEntry,
            severity: ArchiveSeverity::Error,
            entry_path: Some(record_entry.path.clone()),
            message: ".dist-info/RECORD is not valid UTF-8".to_string(),
        });
        return;
    };

    let mut by_path: HashMap<&str, &VerifiedZipEntry> = HashMap::with_capacity(archive.files.len());
    for f in &archive.files {
        by_path.insert(f.path.as_str(), f);
    }

    let mut listed_paths: HashMap<String, (String, String)> = HashMap::new();
    for raw_line in text.lines() {
        let line = raw_line.trim_end_matches('\r');
        if line.is_empty() {
            continue;
        }
        let Some((rec_path, hash_spec, size_spec)) = parse_record_csv_line(line) else {
            diagnostics.push(WheelDiagnostic {
                code: WheelDiagnosticCode::MalformedRecordEntry,
                severity: ArchiveSeverity::Error,
                entry_path: Some(record_entry.path.clone()),
                message: format!("malformed CSV row in RECORD: '{line}'"),
            });
            continue;
        };
        let norm_rec_path = rec_path.strip_prefix("./").unwrap_or(&rec_path).to_string();
        listed_paths.insert(norm_rec_path, (hash_spec, size_spec));
    }

    // 1. Check every file actually inside the ZIP against RECORD.
    for file in &archive.files {
        if file.path == record_entry.path
            || file.path.ends_with(".dist-info/RECORD.jws")
            || file.path.ends_with(".dist-info/RECORD.p7s")
        {
            continue;
        }
        let Some((hash_spec, size_spec)) = listed_paths.get(&file.path) else {
            if is_binary_candidate(file) {
                diagnostics.push(WheelDiagnostic {
                    code: WheelDiagnosticCode::UnlistedBinaryNotInRecord,
                    severity: ArchiveSeverity::Error,
                    entry_path: Some(file.path.clone()),
                    message: format!(
                        "binary '{}' exists in ZIP Central Directory but is absent from RECORD",
                        file.path
                    ),
                });
            } else {
                diagnostics.push(WheelDiagnostic {
                    code: WheelDiagnosticCode::UnlistedFileNotInRecord,
                    severity: ArchiveSeverity::Warn,
                    entry_path: Some(file.path.clone()),
                    message: format!("file '{}' is absent from RECORD", file.path),
                });
            }
            continue;
        };

        if !size_spec.is_empty() {
            match size_spec.parse::<u64>() {
                Ok(expected_len) if expected_len == file.uncompressed_size => {}
                Ok(expected_len) => {
                    diagnostics.push(WheelDiagnostic {
                        code: WheelDiagnosticCode::RecordSizeMismatch,
                        severity: ArchiveSeverity::Error,
                        entry_path: Some(file.path.clone()),
                        message: format!(
                            "RECORD size mismatch for '{}': RECORD={}, actual={}",
                            file.path, expected_len, file.uncompressed_size
                        ),
                    });
                }
                Err(_) => {
                    diagnostics.push(WheelDiagnostic {
                        code: WheelDiagnosticCode::MalformedRecordEntry,
                        severity: ArchiveSeverity::Error,
                        entry_path: Some(file.path.clone()),
                        message: format!("invalid integer size '{size_spec}' in RECORD"),
                    });
                }
            }
        }

        if let Some(b64_digest) = hash_spec.strip_prefix("sha256=") {
            match urlsafe_b64_nopad_decode(b64_digest) {
                Some(expected_hash) if expected_hash.len() == 32 => {
                    let actual_hash = Sha256::digest(&file.data);
                    if actual_hash.as_slice() != expected_hash.as_slice() {
                        diagnostics.push(WheelDiagnostic {
                            code: WheelDiagnosticCode::RecordHashMismatch,
                            severity: ArchiveSeverity::Error,
                            entry_path: Some(file.path.clone()),
                            message: format!("SHA-256 mismatch against RECORD for '{}'", file.path),
                        });
                    }
                }
                _ => {
                    diagnostics.push(WheelDiagnostic {
                        code: WheelDiagnosticCode::MalformedRecordEntry,
                        severity: ArchiveSeverity::Error,
                        entry_path: Some(file.path.clone()),
                        message: format!("malformed sha256 digest in RECORD for '{}'", file.path),
                    });
                }
            }
        } else if hash_spec.is_empty() {
            diagnostics.push(WheelDiagnostic {
                code: WheelDiagnosticCode::MalformedRecordEntry,
                severity: ArchiveSeverity::Error,
                entry_path: Some(file.path.clone()),
                message: format!(
                    "missing hash in RECORD for non-RECORD entry '{}'",
                    file.path
                ),
            });
        } else {
            diagnostics.push(WheelDiagnostic {
                code: WheelDiagnosticCode::MalformedRecordEntry,
                severity: ArchiveSeverity::Error,
                entry_path: Some(file.path.clone()),
                message: format!(
                    "unsupported or weak hash algorithm in RECORD for '{}': '{}'",
                    file.path, hash_spec
                ),
            });
        }
    }

    // 2. Check that every path listed in RECORD exists in the ZIP.
    for rec_path in listed_paths.keys() {
        if rec_path == &record_entry.path {
            continue;
        }
        if !by_path.contains_key(rec_path.as_str()) {
            diagnostics.push(WheelDiagnostic {
                code: WheelDiagnosticCode::MissingFileListedInRecord,
                severity: ArchiveSeverity::Error,
                entry_path: Some(rec_path.clone()),
                message: format!("RECORD lists '{}' which is absent from the ZIP", rec_path),
            });
        }
    }
}

fn parse_record_csv_line(line: &str) -> Option<(String, String, String)> {
    let mut fields = Vec::with_capacity(3);
    let mut current = String::new();
    let mut chars = line.chars().peekable();
    let mut in_quotes = false;

    while let Some(ch) = chars.next() {
        if in_quotes {
            if ch == '"' {
                if chars.peek() == Some(&'"') {
                    let _ = chars.next();
                    current.push('"');
                } else {
                    in_quotes = false;
                }
            } else {
                current.push(ch);
            }
        } else if ch == '"' && current.is_empty() {
            in_quotes = true;
        } else if ch == ',' {
            fields.push(std::mem::take(&mut current));
        } else {
            current.push(ch);
        }
    }
    if in_quotes {
        return None;
    }
    fields.push(current);
    if fields.len() != 3 {
        return None;
    }
    Some((
        fields.first().cloned().unwrap_or_default(),
        fields.get(1).cloned().unwrap_or_default(),
        fields.get(2).cloned().unwrap_or_default(),
    ))
}
