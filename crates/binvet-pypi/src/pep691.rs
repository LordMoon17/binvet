//! `PEP 691` Simple Repository API v1 JSON models and release-channel selection.

use std::collections::BTreeMap;

use binvet_archive::{normalize_pep503_name, parse_wheel_filename};
use binvet_diff::{Pep440Version, ReleaseWheelDescriptor};
use serde::{Deserialize, Serialize};

use crate::error::PypiError;

/// Release channel used when selecting an unpinned baseline version (`--baseline-channel`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BaselineChannel {
    /// Latest non-prerelease, non-yanked release (`default`).
    Stable,
    /// Latest non-yanked release including alpha/beta/rc/dev prereleases.
    Pre,
}

/// Parsed `--against pypi[:pkg[@ver]]` specification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PypiTargetSpec {
    /// Optional explicit package name (`None` when bare `pypi`, inferred from `dist/`).
    pub package: Option<String>,
    /// Optional pinned version (`Some("1.17.1")` for `pypi:cffi@1.17.1`).
    pub version: Option<String>,
}

impl PypiTargetSpec {
    /// Parse `"pypi"`, `"pypi:<pkg>"`, or `"pypi:<pkg>@<ver>"`.
    pub fn parse(raw: &str) -> Result<Self, PypiError> {
        let s = raw.trim();
        if s == "pypi" {
            return Ok(Self {
                package: None,
                version: None,
            });
        }
        let Some(rest) = s.strip_prefix("pypi:") else {
            return Err(PypiError::InvalidTargetSpec(raw.to_string()));
        };
        if rest.is_empty() {
            return Err(PypiError::InvalidTargetSpec(raw.to_string()));
        }
        if let Some((pkg, ver)) = rest.split_once('@') {
            if pkg.trim().is_empty() || ver.trim().is_empty() {
                return Err(PypiError::InvalidTargetSpec(raw.to_string()));
            }
            Ok(Self {
                package: Some(normalize_pep503_name(pkg.trim())),
                version: Some(ver.trim().to_string()),
            })
        } else {
            Ok(Self {
                package: Some(normalize_pep503_name(rest.trim())),
                version: None,
            })
        }
    }
}

/// Polymorphic `PEP 592` `yanked` value inside `PEP 691` JSON (`false`, `true`, or non-empty reason string).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum YankedField {
    /// Boolean yanked flag.
    Bool(bool),
    /// Non-empty yanked reason string (`""` = not yanked per PEP 691).
    Reason(String),
}

impl YankedField {
    /// Return true if this artifact was yanked from the index.
    pub fn is_yanked(&self) -> bool {
        match self {
            Self::Bool(b) => *b,
            Self::Reason(s) => !s.is_empty(),
        }
    }
}

/// Single artifact entry in a `PEP 691` Simple API JSON document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pep691FileEntry {
    /// Artifact filename (`*.whl`, `*.tar.gz`, etc.).
    pub filename: String,
    /// Download URL (absolute or relative to the project endpoint).
    pub url: String,
    /// Map of `{hash_name: hex_digest}` (`sha256` required for `binvet`).
    #[serde(default)]
    pub hashes: BTreeMap<String, String>,
    /// Optional `Requires-Python` specifier.
    #[serde(rename = "requires-python")]
    pub requires_python: Option<String>,
    /// Optional `PEP 700` exact file size in bytes.
    pub size: Option<u64>,
    /// Optional `PEP 592` yanked status.
    pub yanked: Option<YankedField>,
}

impl Pep691FileEntry {
    /// True if yanked (`PEP 592`).
    pub fn is_yanked(&self) -> bool {
        self.yanked.as_ref().is_some_and(YankedField::is_yanked)
    }

    /// Return validated lowercase 64-hex `sha256` digest if present.
    pub fn validated_sha256(&self) -> Result<String, PypiError> {
        let Some(raw) = self.hashes.get("sha256") else {
            return Err(PypiError::MissingOrMalformedSha256 {
                filename: self.filename.clone(),
            });
        };
        let lower = raw.trim().to_ascii_lowercase();
        if lower.len() != 64 || !lower.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(PypiError::MissingOrMalformedSha256 {
                filename: self.filename.clone(),
            });
        }
        Ok(lower)
    }
}

/// Top-level `PEP 691` project response (`application/vnd.pypi.simple.v1+json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pep691ProjectResponse {
    /// Project name.
    #[serde(default)]
    pub name: String,
    /// Published files across all versions.
    #[serde(default)]
    pub files: Vec<Pep691FileEntry>,
}

/// Selected baseline release extracted from [`Pep691ProjectResponse`].
#[derive(Debug, Clone)]
pub struct SelectedBaselineRelease {
    /// Selected release version string.
    pub version: String,
    /// Full wheel matrix descriptors (`0` wheel bytes downloaded!).
    pub wheel_descriptors: Vec<ReleaseWheelDescriptor>,
    /// Lookup of `Pep691FileEntry` by wheel filename for selective Linux downloads.
    pub files_by_name: BTreeMap<String, Pep691FileEntry>,
}

/// Select the target baseline release from a `PEP 691` response, excluding all `yanked` wheels.
pub fn select_baseline_release(
    project: &Pep691ProjectResponse,
    package_name: &str,
    explicit_version: Option<&str>,
    channel: BaselineChannel,
) -> Result<Option<SelectedBaselineRelease>, PypiError> {
    type VersionGroup = (
        Pep440Version,
        String,
        Vec<ReleaseWheelDescriptor>,
        BTreeMap<String, Pep691FileEntry>,
    );
    let mut by_version: BTreeMap<Pep440Version, VersionGroup> = BTreeMap::new();

    for entry in &project.files {
        if entry.is_yanked() || !entry.filename.ends_with(".whl") {
            continue;
        }
        let Ok(wf) = parse_wheel_filename(&entry.filename) else {
            continue;
        };
        let Some(parsed_ver) = Pep440Version::parse(&wf.version) else {
            continue;
        };

        let group = by_version
            .entry(parsed_ver.clone())
            .or_insert_with(|| (parsed_ver, wf.version.clone(), Vec::new(), BTreeMap::new()));
        group.2.push(ReleaseWheelDescriptor {
            wheel: wf,
            requires_python: entry.requires_python.clone(),
        });
        group.3.insert(entry.filename.clone(), entry.clone());
    }

    if let Some(req_ver_str) = explicit_version {
        let Some(req_ver) = Pep440Version::parse(req_ver_str) else {
            return Err(PypiError::VersionNotFound {
                package: package_name.to_string(),
                requested: req_ver_str.to_string(),
            });
        };
        let Some((_, raw_ver, wheel_descriptors, files_by_name)) = by_version.remove(&req_ver)
        else {
            return Err(PypiError::VersionNotFound {
                package: package_name.to_string(),
                requested: req_ver_str.to_string(),
            });
        };
        return Ok(Some(SelectedBaselineRelease {
            version: raw_ver,
            wheel_descriptors,
            files_by_name,
        }));
    }

    let chosen_key = by_version
        .keys()
        .filter(|v| match channel {
            BaselineChannel::Stable => !v.is_prerelease(),
            BaselineChannel::Pre => true,
        })
        .max()
        .cloned();

    let Some(key) = chosen_key else {
        return Ok(None);
    };
    let Some((_, raw_ver, wheel_descriptors, files_by_name)) = by_version.remove(&key) else {
        return Ok(None);
    };

    Ok(Some(SelectedBaselineRelease {
        version: raw_ver,
        wheel_descriptors,
        files_by_name,
    }))
}
