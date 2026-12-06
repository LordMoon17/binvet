//! Embedded `manylinux` (`PEP 600`), `musllinux` (`PEP 656`), and platform tag models.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{MANYLINUX_POLICY_JSON, MUSLLINUX_POLICY_JSON};

/// Errors returned by `binvet-policy`.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PolicyError {
    /// Failed to parse embedded policy JSON.
    #[error("invalid embedded policy JSON: {0}")]
    InvalidPolicyJson(String),

    /// Underlying archive error.
    #[error("archive error: {0}")]
    Archive(#[from] binvet_archive::ArchiveError),

    /// Underlying ELF parse error on a specific wheel entry.
    #[error("ELF parse error in '{path}': {source}")]
    Elf {
        /// Archive-relative path or filesystem path.
        path: String,
        /// Underlying ELF error.
        source: binvet_elf::ElfError,
    },
}

/// Raw policy entry inside `manylinux-policy.json` or `musllinux-policy.json`.
#[derive(Debug, Clone, Deserialize)]
pub struct RawPolicyProfile {
    /// Base policy name (`linux`, `manylinux_2_17`, `musllinux_1_2`, etc.).
    pub name: String,
    /// Legacy PEP aliases (`manylinux1`, `manylinux2010`, `manylinux2014`).
    pub aliases: Vec<String>,
    /// Compatibility priority (higher value = older/broader baseline; `linux` = `0`).
    pub priority: i32,
    /// Per-arch map of `{version_prefix: [allowed_versions...]}` (e.g., `GLIBC` -> `["2.2.5", ...]`).
    pub symbol_versions: BTreeMap<String, BTreeMap<String, BTreeSet<String>>>,
    /// Allowed system `DT_NEEDED` SONAMEs.
    pub lib_whitelist: BTreeSet<String>,
    /// Blacklisted symbols per whitelisted SONAME (`{soname: [sym, ...]}`).
    pub blacklist: BTreeMap<String, BTreeSet<String>>,
}

/// Loaded `manylinux` and `musllinux` policy catalog.
#[derive(Debug, Clone)]
pub struct PolicyCatalog {
    /// `manylinux` policies sorted from broadest compatibility (highest `priority`) down to `linux` (`0`).
    pub manylinux: Vec<RawPolicyProfile>,
    /// `musllinux` policies sorted from broadest compatibility down to `linux` (`0`).
    pub musllinux: Vec<RawPolicyProfile>,
}

impl PolicyCatalog {
    /// Load the embedded, provenance-pinned PyPA `manylinux` and `musllinux` catalogs.
    pub fn embedded() -> Result<Self, PolicyError> {
        let mut manylinux: Vec<RawPolicyProfile> = serde_json::from_str(MANYLINUX_POLICY_JSON)
            .map_err(|e| PolicyError::InvalidPolicyJson(e.to_string()))?;
        let mut musllinux: Vec<RawPolicyProfile> = serde_json::from_str(MUSLLINUX_POLICY_JSON)
            .map_err(|e| PolicyError::InvalidPolicyJson(e.to_string()))?;

        // Sort descending by priority so index 0 is broadest compatibility (`manylinux_2_5` = 100, ..., `linux` = 0).
        manylinux.sort_by_key(|p| std::cmp::Reverse(p.priority));
        musllinux.sort_by_key(|p| std::cmp::Reverse(p.priority));

        Ok(Self {
            manylinux,
            musllinux,
        })
    }

    /// Look up a `manylinux` base profile by canonical name or alias (`manylinux2014` -> `manylinux_2_17`).
    pub fn find_manylinux(&self, base_or_alias: &str) -> Option<&RawPolicyProfile> {
        self.manylinux
            .iter()
            .find(|p| p.name == base_or_alias || p.aliases.iter().any(|a| a == base_or_alias))
    }

    /// Look up a `musllinux` base profile by name (`musllinux_1_1`, `musllinux_1_2`, `linux`).
    pub fn find_musllinux(&self, base_name: &str) -> Option<&RawPolicyProfile> {
        self.musllinux.iter().find(|p| p.name == base_name)
    }

    /// Expand effective `lib_whitelist` for `(libc_kind, arch)`, applying `auditwheel`'s musl SONAME mapping.
    pub fn effective_whitelist(
        profile: &RawPolicyProfile,
        is_musl: bool,
        arch: &str,
    ) -> BTreeSet<String> {
        let mut set = BTreeSet::new();
        for soname in &profile.lib_whitelist {
            if is_musl && soname == "libc.so" {
                set.insert("libc.so".to_string());
                if let Some((musl_libc, musl_ld)) = musl_arch_sonames(arch) {
                    set.insert(musl_libc.to_string());
                    set.insert(musl_ld.to_string());
                }
            } else {
                set.insert(soname.clone());
            }
        }
        set
    }
}

/// Return `(libc.musl-<arch>.so.1, ld-musl-<arch>.so.1)` matching `auditwheel` + Alpine loader names.
pub fn musl_arch_sonames(arch: &str) -> Option<(&'static str, &'static str)> {
    match arch {
        "x86_64" => Some(("libc.musl-x86_64.so.1", "ld-musl-x86_64.so.1")),
        "i686" => Some(("libc.musl-x86.so.1", "ld-musl-i386.so.1")),
        "aarch64" => Some(("libc.musl-aarch64.so.1", "ld-musl-aarch64.so.1")),
        "s390x" => Some(("libc.musl-s390x.so.1", "ld-musl-s390x.so.1")),
        "ppc64le" => Some(("libc.musl-ppc64le.so.1", "ld-musl-powerpc64le.so.1")),
        "armv7l" => Some(("libc.musl-armv7.so.1", "ld-musl-armhf.so.1")),
        "riscv64" => Some(("libc.musl-riscv64.so.1", "ld-musl-riscv64.so.1")),
        "loongarch64" => Some(("libc.musl-loongarch64.so.1", "ld-musl-loongarch64.so.1")),
        _ => None,
    }
}

/// Return true if `soname` is a canonical ELF dynamic linker/loader excluded by `auditwheel`.
pub fn is_canonical_dynamic_loader(soname: &str) -> bool {
    soname.contains("ld-linux")
        || soname == "ld64.so.1"
        || soname == "ld64.so.2"
        || soname.starts_with("ld-musl-")
}

/// Decoded PEP 425 / PEP 600 / PEP 656 wheel platform tag.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ParsedPlatformTag {
    /// `manylinux_<major>_<minor>_<arch>` (including normalized `manylinux1`/`2010`/`2014`).
    Manylinux {
        /// Canonical base policy name (e.g., `manylinux_2_17`).
        base_policy: String,
        /// GLIBC major version (`2`).
        glibc_major: u32,
        /// GLIBC minor version (`5`, `12`, `17`, `27`, `28`, ...).
        glibc_minor: u32,
        /// Target CPU architecture (`x86_64`, `aarch64`, ...).
        arch: String,
    },
    /// `musllinux_<major>_<minor>_<arch>`.
    Musllinux {
        /// Canonical base policy name (e.g., `musllinux_1_2`).
        base_policy: String,
        /// musl major version (`1`).
        musl_major: u32,
        /// musl minor version (`1`, `2`, ...).
        musl_minor: u32,
        /// Target CPU architecture.
        arch: String,
    },
    /// Non-portable generic `linux_<arch>`.
    GenericLinux {
        /// Target CPU architecture.
        arch: String,
    },
    /// Windows platform tag (`win_amd64`, `win32`, `win_arm64`).
    Windows {
        /// Architecture suffix.
        arch: String,
        /// Raw tag string.
        raw: String,
    },
    /// macOS platform tag (`macosx_<major>_<minor>_<arch>`).
    MacOs {
        /// Minimum macOS major version.
        major: u32,
        /// Minimum macOS minor version.
        minor: u32,
        /// CPU architecture (`x86_64`, `arm64`, `universal2`).
        arch: String,
        /// Raw tag string.
        raw: String,
    },
    /// Pure-Python platform-independent `any`.
    Any,
    /// Unrecognized platform tag.
    Other {
        /// Raw tag string.
        raw: String,
    },
}

const KNOWN_LINUX_ARCHES: &[&str] = &[
    "x86_64",
    "i686",
    "aarch64",
    "armv7l",
    "ppc64le",
    "s390x",
    "riscv64",
    "loongarch64",
];

impl ParsedPlatformTag {
    /// Parse a single PEP 425 platform tag string.
    pub fn parse(raw: &str) -> Self {
        if raw == "any" {
            return Self::Any;
        }
        for &arch in KNOWN_LINUX_ARCHES {
            let suffix = format!("_{arch}");
            if let Some(prefix) = raw.strip_suffix(&suffix) {
                match prefix {
                    "linux" => {
                        return Self::GenericLinux {
                            arch: arch.to_string(),
                        };
                    }
                    "manylinux1" => {
                        return Self::Manylinux {
                            base_policy: "manylinux_2_5".to_string(),
                            glibc_major: 2,
                            glibc_minor: 5,
                            arch: arch.to_string(),
                        };
                    }
                    "manylinux2010" => {
                        return Self::Manylinux {
                            base_policy: "manylinux_2_12".to_string(),
                            glibc_major: 2,
                            glibc_minor: 12,
                            arch: arch.to_string(),
                        };
                    }
                    "manylinux2014" => {
                        return Self::Manylinux {
                            base_policy: "manylinux_2_17".to_string(),
                            glibc_major: 2,
                            glibc_minor: 17,
                            arch: arch.to_string(),
                        };
                    }
                    _ => {
                        if let Some(rest) = prefix.strip_prefix("manylinux_") {
                            if let Some((maj_s, min_s)) = rest.split_once('_') {
                                if let (Ok(maj), Ok(min)) = (maj_s.parse(), min_s.parse()) {
                                    return Self::Manylinux {
                                        base_policy: format!("manylinux_{maj}_{min}"),
                                        glibc_major: maj,
                                        glibc_minor: min,
                                        arch: arch.to_string(),
                                    };
                                }
                            }
                        }
                        if let Some(rest) = prefix.strip_prefix("musllinux_") {
                            if let Some((maj_s, min_s)) = rest.split_once('_') {
                                if let (Ok(maj), Ok(min)) = (maj_s.parse(), min_s.parse()) {
                                    return Self::Musllinux {
                                        base_policy: format!("musllinux_{maj}_{min}"),
                                        musl_major: maj,
                                        musl_minor: min,
                                        arch: arch.to_string(),
                                    };
                                }
                            }
                        }
                    }
                }
            }
        }

        if raw == "win32" {
            return Self::Windows {
                arch: "x86".to_string(),
                raw: raw.to_string(),
            };
        }
        if let Some(arch) = raw.strip_prefix("win_") {
            return Self::Windows {
                arch: arch.to_string(),
                raw: raw.to_string(),
            };
        }
        if let Some(rest) = raw.strip_prefix("macosx_") {
            let parts: Vec<&str> = rest.splitn(3, '_').collect();
            if let [maj_s, min_s, arch] = parts.as_slice() {
                if let (Ok(maj), Ok(min)) = (maj_s.parse(), min_s.parse()) {
                    return Self::MacOs {
                        major: maj,
                        minor: min,
                        arch: (*arch).to_string(),
                        raw: raw.to_string(),
                    };
                }
            }
        }

        Self::Other {
            raw: raw.to_string(),
        }
    }

    /// Format canonical `<policy>_<arch>` string for Linux tags.
    pub fn canonical_linux_tag(&self) -> Option<String> {
        match self {
            Self::Manylinux {
                base_policy, arch, ..
            }
            | Self::Musllinux {
                base_policy, arch, ..
            } => Some(format!("{base_policy}_{arch}")),
            Self::GenericLinux { arch } => Some(format!("linux_{arch}")),
            _ => None,
        }
    }
}
