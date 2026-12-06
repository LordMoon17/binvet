//! Full wheel and standalone ELF policy evaluation (`calculated_abi_floor` vs `declared_tag`).

use std::collections::{BTreeMap, BTreeSet};

use binvet_archive::InspectedWheel;
use binvet_elf::{parse_elf, ParsedElf, SymbolBind};
use serde::{Deserialize, Serialize};

use crate::abi3::{parse_cpython_tag_floor, Abi3ViolationKind, StableAbiCatalog};
use crate::dl_load::{
    classify_binary_role, resolve_wheel_dependencies, BinaryRole, ClassifiedDependency,
    DependencyStatusCode, PolicyFinding, PolicyFindingCode, PolicySeverity,
};
use crate::policy_tables::{
    is_canonical_dynamic_loader, ParsedPlatformTag, PolicyCatalog, PolicyError, RawPolicyProfile,
};

/// Specific symbol requirement constraining a binary's minimum ABI floor.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ConstrainingSymbol {
    /// Archive-relative ELF path.
    pub binary_path: String,
    /// Required library SONAME (e.g., `libc.so.6`, `libstdc++.so.6`).
    pub library: String,
    /// Required version tag (e.g., `GLIBC_2.27`, `GLIBCXX_3.4.21`).
    pub version_tag: String,
    /// Representative strong undefined symbol name if present in `.dynsym` (e.g., `memfd_create`).
    pub symbol: Option<String>,
}

/// Minimum Linux compatibility floor promised by the published `.whl` filename / `WHEEL` tags.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeclaredLinuxFloor {
    /// Canonical tag `<base_policy>_<arch>` (e.g., `manylinux_2_17_x86_64`).
    pub canonical_tag: String,
    /// Canonical base policy name (`manylinux_2_17`, `musllinux_1_2`, `linux`).
    pub base_policy: String,
    /// Policy compatibility priority (`100` = `2_5`, `80` = `2_17`, ..., `0` = `linux`).
    pub priority: i32,
    /// Target architecture (`x86_64`, `aarch64`, ...).
    pub arch: String,
    /// Whether the tag belongs to `musllinux`.
    pub is_musl: bool,
}

/// Actual minimum Linux ABI floor computed from the ELF binaries inside the wheel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CalculatedAbiFloor {
    /// Canonical calculated tag `<base_policy>_<arch>` (e.g., `manylinux_2_26_x86_64`).
    pub canonical_tag: String,
    /// Base policy name (`manylinux_2_26`, `manylinux_2_17`, `linux`, etc.).
    pub base_policy: String,
    /// Policy compatibility priority (`higher` = broader compatibility).
    pub priority: i32,
    /// Architecture evaluated (`x86_64`, `aarch64`, ...).
    pub arch: String,
    /// Exact symbol version requirements that prevented achieving the next broader policy.
    pub constraining_symbols: Vec<ConstrainingSymbol>,
}

/// Evaluated summary for a single ELF binary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvaluatedBinary {
    /// Path inside wheel (or filesystem path for standalone `.so`).
    pub path: String,
    /// Assigned binary profile (`PythonExtension`, `VendoredWheelLib`, `SharedLibrary`).
    pub role: BinaryRole,
    /// Parsed ELF representation.
    pub elf: ParsedElf,
    /// Classified `DT_NEEDED` / `DT_FILTER` dependencies.
    pub dependencies: Vec<ClassifiedDependency>,
    /// Maximum required version per prefix (`GLIBC`, `GLIBCXX`, `CXXABI`, `GCC`) from strong imports.
    pub max_symbol_versions: BTreeMap<String, String>,
}

/// Complete policy evaluation of a `.whl` archive.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WheelPolicyEvaluation {
    /// Wheel filename.
    pub filename: String,
    /// Normalized PEP 503 package name.
    pub distribution: String,
    /// Package version.
    pub version: String,
    /// Optional `Requires-Python` from `METADATA`.
    pub requires_python: Option<String>,
    /// Parsed platform tags from filename.
    pub parsed_platform_tags: Vec<ParsedPlatformTag>,
    /// Minimum Linux floor promised by the wheel's published tags (`None` for pure-Python / Win / macOS).
    pub declared_linux_floor: Option<DeclaredLinuxFloor>,
    /// Actual Linux ABI floor calculated from ELF headers (`None` when wheel contains 0 ELF files).
    pub calculated_abi_floor: Option<CalculatedAbiFloor>,
    /// True when the wheel targets Windows or macOS (`PE`/`Mach-O` internal parsing skipped in `v0.1.0`).
    pub non_elf_binary_inspection_skipped: bool,
    /// Python module `.py` paths present in the wheel (for shim coverage checks in `binvet-diff`).
    pub python_module_paths: BTreeSet<String>,
    /// Evaluated ELF objects keyed by archive-relative path.
    pub binaries: BTreeMap<String, EvaluatedBinary>,
    /// Policy findings collected across all binaries and wheel tags.
    pub findings: Vec<PolicyFinding>,
    /// Archive / `RECORD` diagnostics forwarded from `binvet-archive`.
    pub archive_diagnostics: Vec<binvet_archive::WheelDiagnostic>,
    /// Runtime dimensions explicitly declared outside static ELF verification.
    pub unverified_runtime_dimensions: Vec<String>,
}

/// Evaluate an [`InspectedWheel`] against embedded `manylinux`, `musllinux`, `dl-load.c`, and `abi3` policies.
pub fn evaluate_wheel(
    wheel: &InspectedWheel,
    catalog: &PolicyCatalog,
    stable_abi: &StableAbiCatalog,
    allow_external: &BTreeSet<String>,
) -> Result<WheelPolicyEvaluation, PolicyError> {
    let mut elf_by_path: BTreeMap<String, ParsedElf> = BTreeMap::new();
    let mut roles: BTreeMap<String, BinaryRole> = BTreeMap::new();
    let mut python_module_paths: BTreeSet<String> = BTreeSet::new();

    for entry in &wheel.archive.files {
        if entry.path.ends_with(".py") {
            python_module_paths.insert(entry.path.clone());
        }
        if entry.data.starts_with(b"\x7fELF") {
            let parsed = parse_elf(&entry.data).map_err(|source| PolicyError::Elf {
                path: entry.path.clone(),
                source,
            })?;
            let role = classify_binary_role(&entry.path, &parsed, true);
            roles.insert(entry.path.clone(), role);
            elf_by_path.insert(entry.path.clone(), parsed);
        }
    }

    let parsed_platform_tags: Vec<ParsedPlatformTag> = wheel
        .wheel_filename
        .tags
        .iter()
        .map(|t| ParsedPlatformTag::parse(&t.platform_tag))
        .collect();

    let non_elf_binary_inspection_skipped = elf_by_path.is_empty()
        && parsed_platform_tags.iter().any(|t| {
            matches!(
                t,
                ParsedPlatformTag::Windows { .. } | ParsedPlatformTag::MacOs { .. }
            )
        });

    let declared_linux_floor = compute_declared_linux_floor(&parsed_platform_tags, catalog);

    let inferred_arch = declared_linux_floor
        .as_ref()
        .map(|d| d.arch.clone())
        .or_else(|| {
            elf_by_path.values().find_map(|e| {
                e.arch
                    .policy_arch_name(e.class, e.endian)
                    .map(str::to_string)
            })
        })
        .unwrap_or_else(|| "x86_64".to_string());

    let is_musl = declared_linux_floor.as_ref().is_some_and(|d| d.is_musl)
        || elf_by_path.values().any(|e| {
            e.interpreter
                .as_deref()
                .is_some_and(|i| i.contains("ld-musl"))
                || e.needed.iter().any(|n| n.contains("musl"))
        });

    let is_generic_linux = declared_linux_floor
        .as_ref()
        .is_some_and(|d| d.base_policy == "linux");

    let active_policy: Option<&RawPolicyProfile> = if let Some(ref decl) = declared_linux_floor {
        if decl.is_musl {
            catalog.find_musllinux(&decl.base_policy)
        } else {
            catalog.find_manylinux(&decl.base_policy)
        }
    } else if is_musl {
        catalog.musllinux.first()
    } else {
        // Default fallback when inspecting an untagged Linux wheel: check against broadest applicable policy.
        catalog
            .manylinux
            .iter()
            .find(|p| p.symbol_versions.contains_key(&inferred_arch))
    };

    let mut findings: Vec<PolicyFinding> = Vec::new();
    let deps_by_path = resolve_wheel_dependencies(
        &elf_by_path,
        &roles,
        active_policy,
        is_musl,
        is_generic_linux,
        &inferred_arch,
        allow_external,
        &mut findings,
    );

    let calculated_abi_floor = if elf_by_path.is_empty() {
        None
    } else if is_musl {
        Some(calculate_musllinux_floor(
            &elf_by_path,
            &deps_by_path,
            declared_linux_floor.as_ref(),
            catalog,
            &inferred_arch,
            allow_external,
        ))
    } else {
        Some(calculate_manylinux_floor(
            &elf_by_path,
            &deps_by_path,
            catalog,
            &inferred_arch,
            allow_external,
        ))
    };

    // Compare calculated_abi_floor vs declared_linux_floor!
    if let (Some(decl), Some(calc)) = (&declared_linux_floor, &calculated_abi_floor) {
        if !decl.is_musl {
            if calc.priority < decl.priority {
                let culprits: Vec<String> = calc
                    .constraining_symbols
                    .iter()
                    .take(4)
                    .map(|c| match &c.symbol {
                        Some(sym) => format!("{}@{} ({})", sym, c.version_tag, c.binary_path),
                        None => format!("{} in {} ({})", c.version_tag, c.library, c.binary_path),
                    })
                    .collect();
                let suffix = if culprits.is_empty() {
                    String::new()
                } else {
                    format!("; constraining symbols: {}", culprits.join(", "))
                };
                findings.push(PolicyFinding {
                    code: PolicyFindingCode::TagExceedsCalculatedFloor,
                    severity: PolicySeverity::Error,
                    binary_path: calc.constraining_symbols.first().map(|c| c.binary_path.clone()),
                    subject: Some(format!("declared={}, calculated={}", decl.canonical_tag, calc.canonical_tag)),
                    message: format!(
                        "wheel declares platform floor '{}', but ELF binaries require at least '{}'{}",
                        decl.canonical_tag, calc.canonical_tag, suffix
                    ),
                });
            } else if calc.priority > decl.priority && decl.base_policy != "linux" {
                findings.push(PolicyFinding {
                    code: PolicyFindingCode::ConservativeDeclaredTag,
                    severity: PolicySeverity::Info,
                    binary_path: None,
                    subject: Some(format!("declared={}, calculated={}", decl.canonical_tag, calc.canonical_tag)),
                    message: format!(
                        "wheel binaries satisfy broader floor '{}', while published tag is conservatively '{}'",
                        calc.canonical_tag, decl.canonical_tag
                    ),
                });
            }
        }
    }

    // Check PEP 384 `abi3` compliance and visibility leaks on PythonExtension binaries.
    let wheel_declares_abi3 = wheel
        .wheel_filename
        .tags
        .iter()
        .any(|t| t.abi_tag == "abi3");
    let min_abi3_py_floor = wheel
        .wheel_filename
        .tags
        .iter()
        .filter(|t| t.abi_tag == "abi3")
        .filter_map(|t| parse_cpython_tag_floor(&t.python_tag))
        .min()
        .unwrap_or((3, 2));

    let mut binaries = BTreeMap::new();
    for (path, elf) in elf_by_path {
        let role = roles
            .get(&path)
            .copied()
            .unwrap_or(BinaryRole::VendoredWheelLib);

        if role == BinaryRole::PythonExtension
            && (wheel_declares_abi3 || path.ends_with(".abi3.so"))
        {
            for v in stable_abi.check_elf(&elf, min_abi3_py_floor) {
                let msg = match v.kind {
                    Abi3ViolationKind::NotInStableAbi => format!(
                        "abi3 extension '{}' imports non-Stable-ABI CPython symbol '{}'",
                        path, v.symbol
                    ),
                    Abi3ViolationKind::AddedAfterTargetFloor {
                        symbol_added,
                        declared_floor,
                    } => format!(
                        "abi3 extension '{}' imports '{}' (added in Python {}.{}), exceeding declared cp{}{}",
                        path, v.symbol, symbol_added.0, symbol_added.1, declared_floor.0, declared_floor.1
                    ),
                    Abi3ViolationKind::WindowsOnlySymbol => format!(
                        "abi3 extension '{}' imports Windows-only Stable ABI symbol '{}'",
                        path, v.symbol
                    ),
                };
                findings.push(PolicyFinding {
                    code: PolicyFindingCode::Abi3Violation,
                    severity: PolicySeverity::Error,
                    binary_path: Some(path.clone()),
                    subject: Some(v.symbol),
                    message: msg,
                });
            }
        }

        if role == BinaryRole::PythonExtension {
            let leaked_count = elf
                .exported_symbols()
                .filter(|s| {
                    !s.name.starts_with("PyInit_")
                        && !s.name.starts_with("pypyinit_")
                        && !is_legacy_crt_bookkeeping_symbol(&s.name)
                })
                .count();
            if leaked_count > 0 {
                findings.push(PolicyFinding {
                    code: PolicyFindingCode::ExtensionVisibilityLeak,
                    severity: PolicySeverity::Info,
                    binary_path: Some(path.clone()),
                    subject: Some(format!("{leaked_count} non-PyInit exports")),
                    message: format!(
                        "Python extension '{}' exports {} non-PyInit symbol(s); consider -fvisibility=hidden",
                        path, leaked_count
                    ),
                });
            }
        }

        let max_symbol_versions = compute_max_symbol_versions(&elf);
        let dependencies = deps_by_path.get(&path).cloned().unwrap_or_default();

        binaries.insert(
            path.clone(),
            EvaluatedBinary {
                path,
                role,
                elf,
                dependencies,
                max_symbol_versions,
            },
        );
    }

    let mut unverified_runtime_dimensions = vec![
        "RUNTIME_UNVERIFIABLE: dynamic dlopen()/dlsym()/ctypes/cffi.dlopen() calls".to_string(),
        "RUNTIME_UNVERIFIABLE: host environment overrides (LD_PRELOAD, LD_LIBRARY_PATH, LD_AUDIT)".to_string(),
        "RUNTIME_UNVERIFIABLE: CPU microarchitecture instructions in .text (e.g. AVX2/AVX-512 without IFUNC)".to_string(),
        "RUNTIME_UNVERIFIABLE: C/C++ struct layout mutations without DWARF debug info".to_string(),
    ];
    if is_musl {
        unverified_runtime_dimensions.push(
            "UNKNOWN_MUSL_SYMBOL_VERSION_FLOOR: musl libc omits SHT_GNU_VERNEED per-symbol version tags".to_string(),
        );
    }
    if non_elf_binary_inspection_skipped {
        unverified_runtime_dimensions.push(
            "SKIPPED_NON_ELF_V01: internal PE/Mach-O binary inspection deferred; audited at release-matrix tag level".to_string(),
        );
    }

    Ok(WheelPolicyEvaluation {
        filename: wheel.wheel_filename.filename.clone(),
        distribution: wheel.wheel_filename.normalized_distribution.clone(),
        version: wheel.wheel_filename.version.clone(),
        requires_python: wheel.metadata.requires_python.clone(),
        parsed_platform_tags,
        declared_linux_floor,
        calculated_abi_floor,
        non_elf_binary_inspection_skipped,
        python_module_paths,
        binaries,
        findings,
        archive_diagnostics: wheel.diagnostics.clone(),
        unverified_runtime_dimensions,
    })
}

/// Evaluate a standalone shared library `.so` (`SharedLibrary` profile).
pub fn evaluate_standalone_elf(
    path: &str,
    raw: &[u8],
    catalog: &PolicyCatalog,
    allow_external: &BTreeSet<String>,
) -> Result<
    (
        EvaluatedBinary,
        Option<CalculatedAbiFloor>,
        Vec<PolicyFinding>,
    ),
    PolicyError,
> {
    let elf = parse_elf(raw).map_err(|source| PolicyError::Elf {
        path: path.to_string(),
        source,
    })?;
    let arch = elf
        .arch
        .policy_arch_name(elf.class, elf.endian)
        .unwrap_or("x86_64");

    let mut elf_map = BTreeMap::new();
    elf_map.insert(path.to_string(), elf.clone());
    let mut role_map = BTreeMap::new();
    role_map.insert(path.to_string(), BinaryRole::SharedLibrary);

    let mut findings = Vec::new();
    let deps_map = resolve_wheel_dependencies(
        &elf_map,
        &role_map,
        None,
        false,
        true,
        arch,
        allow_external,
        &mut findings,
    );
    let calc_floor = calculate_manylinux_floor(&elf_map, &deps_map, catalog, arch, allow_external);
    let max_symbol_versions = compute_max_symbol_versions(&elf);
    let eval_bin = EvaluatedBinary {
        path: path.to_string(),
        role: BinaryRole::SharedLibrary,
        elf,
        dependencies: deps_map.get(path).cloned().unwrap_or_default(),
        max_symbol_versions,
    };
    Ok((eval_bin, Some(calc_floor), findings))
}

/// Return true for SysV / GNU ld CRT linker bookkeeping symbols (`_init`, `_fini`, `_edata`, `__bss_start`, `_end`).
pub fn is_legacy_crt_bookkeeping_symbol(name: &str) -> bool {
    matches!(name, "_init" | "_fini" | "_edata" | "__bss_start" | "_end")
}

fn compute_declared_linux_floor(
    tags: &[ParsedPlatformTag],
    catalog: &PolicyCatalog,
) -> Option<DeclaredLinuxFloor> {
    let mut best: Option<DeclaredLinuxFloor> = None;
    for tag in tags {
        let candidate = match tag {
            ParsedPlatformTag::Manylinux {
                base_policy,
                glibc_major,
                glibc_minor,
                arch,
            } => {
                let prio = catalog.find_manylinux(base_policy).map_or_else(
                    || synthetic_manylinux_priority(*glibc_major, *glibc_minor),
                    |p| p.priority,
                );
                Some(DeclaredLinuxFloor {
                    canonical_tag: format!("{base_policy}_{arch}"),
                    base_policy: base_policy.clone(),
                    priority: prio,
                    arch: arch.clone(),
                    is_musl: false,
                })
            }
            ParsedPlatformTag::Musllinux {
                base_policy,
                musl_major,
                musl_minor,
                arch,
            } => {
                let prio = catalog
                    .find_musllinux(base_policy)
                    .map_or(100 - ((*musl_major * 10 + *musl_minor) as i32), |p| {
                        p.priority
                    });
                Some(DeclaredLinuxFloor {
                    canonical_tag: format!("{base_policy}_{arch}"),
                    base_policy: base_policy.clone(),
                    priority: prio,
                    arch: arch.clone(),
                    is_musl: true,
                })
            }
            ParsedPlatformTag::GenericLinux { arch } => Some(DeclaredLinuxFloor {
                canonical_tag: format!("linux_{arch}"),
                base_policy: "linux".to_string(),
                priority: 0,
                arch: arch.clone(),
                is_musl: false,
            }),
            _ => None,
        };

        if let Some(cand) = candidate {
            // Broadest compatibility promised by compressed tags = highest `priority` (e.g. `2_17` over `2_28`).
            let replace = match &best {
                None => true,
                Some(curr) => cand.priority > curr.priority,
            };
            if replace {
                best = Some(cand);
            }
        }
    }
    best
}

fn synthetic_manylinux_priority(maj: u32, min: u32) -> i32 {
    // Fallback monotonic priority for future `manylinux_2_XX` tags beyond embedded JSON.
    105_i32
        .saturating_sub(((maj.saturating_sub(2)) * 100 + min) as i32)
        .max(1)
}

fn calculate_manylinux_floor(
    elf_by_path: &BTreeMap<String, ParsedElf>,
    deps_by_path: &BTreeMap<String, Vec<ClassifiedDependency>>,
    catalog: &PolicyCatalog,
    arch: &str,
    allow_external: &BTreeSet<String>,
) -> CalculatedAbiFloor {
    let mut external_needed: BTreeSet<String> = BTreeSet::new();
    let mut req_versions: Vec<(String, String, ConstrainingSymbol)> = Vec::new();
    let mut strong_undef_by_lib: Vec<(String, String)> = Vec::new();

    for (path, elf) in elf_by_path {
        let vendored_sonames: BTreeSet<&str> = deps_by_path
            .get(path)
            .map(|list| {
                list.iter()
                    .filter(|d| d.status == DependencyStatusCode::StaticallyResolvedVendored)
                    .map(|d| d.needed_name.as_str())
                    .collect()
            })
            .unwrap_or_default();

        for needed in &elf.needed {
            if !vendored_sonames.contains(needed.as_str())
                && !is_canonical_dynamic_loader(needed)
                && !allow_external.contains(needed)
            {
                external_needed.insert(needed.clone());
            }
        }

        // Map `(lib, ver_tag)` -> representative strong undefined symbol name if available,
        // and track which `(lib, ver_tag)` pairs are referenced ONLY by weak `.dynsym` entries!
        let mut strong_sym_for_ver: BTreeMap<(String, String), String> = BTreeMap::new();
        let mut weak_only_vers: BTreeSet<(String, String)> = BTreeSet::new();

        for sym in elf.undefined_symbols() {
            if sym.bind != SymbolBind::Weak {
                for needed in &elf.needed {
                    strong_undef_by_lib.push((needed.clone(), sym.name.clone()));
                }
            }
            if let (Some(ref lib), Some(ref vtag)) = (&sym.verneed_library, &sym.version) {
                let key = (lib.clone(), vtag.clone());
                if sym.bind == SymbolBind::Weak || sym.is_verneed_weak {
                    if !strong_sym_for_ver.contains_key(&key) {
                        let _ = weak_only_vers.insert(key);
                    }
                } else {
                    let _ = weak_only_vers.remove(&key);
                    strong_sym_for_ver
                        .entry(key)
                        .or_insert_with(|| sym.name.clone());
                }
            }
        }

        for vf in &elf.verneeds {
            if vendored_sonames.contains(vf.file.as_str()) || allow_external.contains(&vf.file) {
                continue;
            }
            for vna in &vf.versions {
                if vna.is_weak {
                    continue;
                }
                let key = (vf.file.clone(), vna.version_name.clone());
                if !elf.dynsyms.is_empty() && weak_only_vers.contains(&key) {
                    continue;
                }
                if let Some((prefix, ver_num)) = vna.version_name.split_once('_') {
                    req_versions.push((
                        prefix.to_string(),
                        ver_num.to_string(),
                        ConstrainingSymbol {
                            binary_path: path.clone(),
                            library: vf.file.clone(),
                            version_tag: vna.version_name.clone(),
                            symbol: strong_sym_for_ver.get(&key).cloned(),
                        },
                    ));
                }
            }
        }
    }

    let satisfies_profile = |profile: &RawPolicyProfile| -> (bool, Vec<ConstrainingSymbol>) {
        if profile.name == "linux" {
            return (true, Vec::new());
        }
        let Some(arch_vers) = profile.symbol_versions.get(arch) else {
            return (false, Vec::new());
        };
        if !external_needed.is_subset(&profile.lib_whitelist) {
            return (false, Vec::new());
        }
        for (needed_lib, sym_name) in &strong_undef_by_lib {
            if profile
                .blacklist
                .get(needed_lib)
                .is_some_and(|bl| bl.contains(sym_name))
            {
                return (false, Vec::new());
            }
        }
        let mut blockers = Vec::new();
        for (prefix, ver_num, cs) in &req_versions {
            if let Some(allowed_set) = arch_vers.get(prefix) {
                if !allowed_set.contains(ver_num) {
                    blockers.push(cs.clone());
                }
            }
        }
        (blockers.is_empty(), blockers)
    };

    let mut prev_arch_blockers: Vec<ConstrainingSymbol> = Vec::new();
    for profile in &catalog.manylinux {
        let has_arch = profile.name == "linux" || profile.symbol_versions.contains_key(arch);
        if !has_arch {
            continue;
        }
        let (ok, blockers) = satisfies_profile(profile);
        if ok {
            prev_arch_blockers.sort();
            prev_arch_blockers.dedup();
            return CalculatedAbiFloor {
                canonical_tag: format!("{}_{}", profile.name, arch),
                base_policy: profile.name.clone(),
                priority: profile.priority,
                arch: arch.to_string(),
                constraining_symbols: prev_arch_blockers,
            };
        }
        if !blockers.is_empty() {
            prev_arch_blockers = blockers;
        }
    }

    CalculatedAbiFloor {
        canonical_tag: format!("linux_{arch}"),
        base_policy: "linux".to_string(),
        priority: 0,
        arch: arch.to_string(),
        constraining_symbols: prev_arch_blockers,
    }
}

fn calculate_musllinux_floor(
    elf_by_path: &BTreeMap<String, ParsedElf>,
    deps_by_path: &BTreeMap<String, Vec<ClassifiedDependency>>,
    declared: Option<&DeclaredLinuxFloor>,
    catalog: &PolicyCatalog,
    arch: &str,
    allow_external: &BTreeSet<String>,
) -> CalculatedAbiFloor {
    let target_name = declared
        .filter(|d| d.is_musl)
        .map_or("musllinux_1_1", |d| d.base_policy.as_str());
    let Some(profile) = catalog.find_musllinux(target_name) else {
        return CalculatedAbiFloor {
            canonical_tag: format!("linux_{arch}"),
            base_policy: "linux".to_string(),
            priority: 0,
            arch: arch.to_string(),
            constraining_symbols: Vec::new(),
        };
    };
    if profile.name == "linux" || !profile.symbol_versions.contains_key(arch) {
        return CalculatedAbiFloor {
            canonical_tag: format!("linux_{arch}"),
            base_policy: "linux".to_string(),
            priority: 0,
            arch: arch.to_string(),
            constraining_symbols: Vec::new(),
        };
    }

    let wl = PolicyCatalog::effective_whitelist(profile, true, arch);
    for (path, elf) in elf_by_path {
        let vendored_sonames: BTreeSet<&str> = deps_by_path
            .get(path)
            .map(|list| {
                list.iter()
                    .filter(|d| d.status == DependencyStatusCode::StaticallyResolvedVendored)
                    .map(|d| d.needed_name.as_str())
                    .collect()
            })
            .unwrap_or_default();

        for needed in &elf.needed {
            if vendored_sonames.contains(needed.as_str())
                || is_canonical_dynamic_loader(needed)
                || allow_external.contains(needed)
            {
                continue;
            }
            if !wl.contains(needed) {
                return CalculatedAbiFloor {
                    canonical_tag: format!("linux_{arch}"),
                    base_policy: "linux".to_string(),
                    priority: 0,
                    arch: arch.to_string(),
                    constraining_symbols: Vec::new(),
                };
            }
            if let Some(bl) = profile.blacklist.get(needed) {
                if elf
                    .undefined_symbols()
                    .any(|s| s.bind != SymbolBind::Weak && bl.contains(&s.name))
                {
                    return CalculatedAbiFloor {
                        canonical_tag: format!("linux_{arch}"),
                        base_policy: "linux".to_string(),
                        priority: 0,
                        arch: arch.to_string(),
                        constraining_symbols: Vec::new(),
                    };
                }
            }
        }
    }

    CalculatedAbiFloor {
        canonical_tag: format!("{}_{}", profile.name, arch),
        base_policy: profile.name.clone(),
        priority: profile.priority,
        arch: arch.to_string(),
        constraining_symbols: Vec::new(),
    }
}

/// Compute highest required symbol version per prefix (`GLIBC`, `GLIBCXX`, `CXXABI`, `GCC`).
pub fn compute_max_symbol_versions(elf: &ParsedElf) -> BTreeMap<String, String> {
    let mut weak_only: BTreeSet<(String, String)> = BTreeSet::new();
    let mut strong_seen: BTreeSet<(String, String)> = BTreeSet::new();
    for sym in elf.undefined_symbols() {
        if let (Some(ref lib), Some(ref ver)) = (&sym.verneed_library, &sym.version) {
            let key = (lib.clone(), ver.clone());
            if sym.bind == SymbolBind::Weak || sym.is_verneed_weak {
                if !strong_seen.contains(&key) {
                    let _ = weak_only.insert(key);
                }
            } else {
                let _ = weak_only.remove(&key);
                let _ = strong_seen.insert(key);
            }
        }
    }

    let mut max_by_prefix: BTreeMap<String, (Vec<u32>, String)> = BTreeMap::new();
    for vf in &elf.verneeds {
        for vna in &vf.versions {
            if vna.is_weak {
                continue;
            }
            if !elf.dynsyms.is_empty()
                && weak_only.contains(&(vf.file.clone(), vna.version_name.clone()))
            {
                continue;
            }
            if let Some((prefix, nums)) = vna.version_name.split_once('_') {
                let parsed_vec: Vec<u32> = nums
                    .split('.')
                    .map(|p| p.parse::<u32>().unwrap_or(0))
                    .collect();
                let replace = match max_by_prefix.get(prefix) {
                    None => true,
                    Some((curr_vec, _)) => compare_dotted_ints(&parsed_vec, curr_vec).is_gt(),
                };
                if replace {
                    max_by_prefix
                        .insert(prefix.to_string(), (parsed_vec, vna.version_name.clone()));
                }
            }
        }
    }

    max_by_prefix
        .into_iter()
        .map(|(k, (_, tag))| (k, tag))
        .collect()
}

/// Compare two dotted version vectors (`[2, 27]` > `[2, 14]`).
pub fn compare_dotted_ints(a: &[u32], b: &[u32]) -> std::cmp::Ordering {
    let max_len = Ord::max(a.len(), b.len());
    for i in 0..max_len {
        let av = a.get(i).copied().unwrap_or(0);
        let bv = b.get(i).copied().unwrap_or(0);
        match av.cmp(&bv) {
            std::cmp::Ordering::Equal => continue,
            non_eq => return non_eq,
        }
    }
    std::cmp::Ordering::Equal
}
