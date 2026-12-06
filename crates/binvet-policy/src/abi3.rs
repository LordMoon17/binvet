//! CPython `PEP 384` / `PEP 652` Stable ABI (`abi3`) symbol validator.

use std::collections::BTreeMap;

use binvet_elf::ParsedElf;
use serde::{Deserialize, Serialize};

use crate::policy_tables::PolicyError;
use crate::CPYTHON_STABLE_ABI_JSON;

/// Single symbol entry inside `data/cpython-stable-abi.json`.
#[derive(Debug, Clone, Deserialize)]
pub struct StableAbiSymbol {
    /// Symbol name (`Py*` or `_Py*`).
    pub name: String,
    /// `"function"` or `"data"`.
    pub kind: String,
    /// CPython version string when added (e.g., `"3.2"`, `"3.10"`, `"3.12"`).
    pub added: String,
    /// Whether this is an `abi_only` helper invoked via public Limited API macros.
    pub abi_only: bool,
    /// Optional platform `#ifdef` guard (`"MS_WINDOWS"`, `"HAVE_FORK"`, etc.).
    pub ifdef: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct StableAbiDocument {
    symbols: Vec<StableAbiSymbol>,
}

/// Loaded CPython Stable ABI lookup table (`cp32` .. `cp315`).
#[derive(Debug, Clone)]
pub struct StableAbiCatalog {
    by_name: BTreeMap<String, (u32, u32, Option<String>)>,
}

/// Violation detected on an `abi3` extension binary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Abi3Violation {
    /// Undefined CPython symbol imported by the `.abi3.so` module.
    pub symbol: String,
    /// Violation kind.
    pub kind: Abi3ViolationKind,
}

/// Reason why a `Py*` / `_Py*` symbol violates the declared `abi3` contract.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "reason", rename_all = "snake_case")]
pub enum Abi3ViolationKind {
    /// Symbol is not part of PEP 384 Stable ABI in any CPython version.
    NotInStableAbi,
    /// Symbol was added to Stable ABI in a newer CPython minor version than declared by `cp3X-abi3`.
    AddedAfterTargetFloor {
        /// Version `(major, minor)` in which the symbol entered Stable ABI.
        symbol_added: (u32, u32),
        /// Minimum CPython floor `(major, minor)` claimed by the wheel tag.
        declared_floor: (u32, u32),
    },
    /// Symbol is guarded by `MS_WINDOWS` only and unavailable in Linux ELF Stable ABI.
    WindowsOnlySymbol,
}

impl StableAbiCatalog {
    /// Load the embedded CPython `v3.15.2` Stable ABI table.
    pub fn embedded() -> Result<Self, PolicyError> {
        let doc: StableAbiDocument = serde_json::from_str(CPYTHON_STABLE_ABI_JSON)
            .map_err(|e| PolicyError::InvalidPolicyJson(e.to_string()))?;
        let mut by_name = BTreeMap::new();
        for item in doc.symbols {
            let ver = parse_py_pair(&item.added).unwrap_or((3, 2));
            by_name.insert(item.name, (ver.0, ver.1, item.ifdef));
        }
        Ok(Self { by_name })
    }

    /// Audit all undefined `Py*` / `_Py*` symbols in `elf` against `declared_floor` (e.g. `(3, 12)` for `cp312-abi3`).
    pub fn check_elf(&self, elf: &ParsedElf, declared_floor: (u32, u32)) -> Vec<Abi3Violation> {
        let mut violations = Vec::new();
        for sym in elf.undefined_symbols() {
            if !(sym.name.starts_with("Py") || sym.name.starts_with("_Py")) {
                continue;
            }
            // Weak optional lookups (`if (PyFoo) ...`) do not force hard link-time failure,
            // EXCEPT CPython symbols are resolved lazily from the host interpreter process (`SHN_UNDEF` without `DT_NEEDED`),
            // so any `STB_GLOBAL` undefined `Py*`/`_Py*` symbol must belong to the Stable ABI!
            if sym.bind == binvet_elf::SymbolBind::Weak {
                continue;
            }
            match self.by_name.get(&sym.name) {
                None => violations.push(Abi3Violation {
                    symbol: sym.name.clone(),
                    kind: Abi3ViolationKind::NotInStableAbi,
                }),
                Some(&(maj, min, ref ifdef)) => {
                    if ifdef.as_deref() == Some("MS_WINDOWS") {
                        violations.push(Abi3Violation {
                            symbol: sym.name.clone(),
                            kind: Abi3ViolationKind::WindowsOnlySymbol,
                        });
                    } else if (maj, min) > declared_floor {
                        violations.push(Abi3Violation {
                            symbol: sym.name.clone(),
                            kind: Abi3ViolationKind::AddedAfterTargetFloor {
                                symbol_added: (maj, min),
                                declared_floor,
                            },
                        });
                    }
                }
            }
        }
        violations
    }
}

/// Parse `"3.12"` or `"cp312"` into `(3, 12)`.
pub fn parse_cpython_tag_floor(py_tag: &str) -> Option<(u32, u32)> {
    if let Some(rest) = py_tag.strip_prefix("cp") {
        let first = rest.as_bytes().first().copied()?;
        if !first.is_ascii_digit() {
            return None;
        }
        let major = u32::from(first - b'0');
        let minor_str = rest.get(1..)?;
        if minor_str.is_empty() {
            return Some((major, 0));
        }
        let digits: String = minor_str
            .chars()
            .take_while(|c| c.is_ascii_digit())
            .collect();
        let minor = digits.parse::<u32>().ok()?;
        return Some((major, minor));
    }
    if py_tag == "py3" {
        return Some((3, 2));
    }
    None
}

fn parse_py_pair(s: &str) -> Option<(u32, u32)> {
    let (a, b) = s.split_once('.')?;
    Some((a.parse().ok()?, b.parse().ok()?))
}
