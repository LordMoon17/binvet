//! Static `glibc/elf/dl-load.c` intra-wheel dependency resolver and honest 4-category taxonomy.

use std::collections::{BTreeMap, BTreeSet, HashSet};

use binvet_elf::{ParsedElf, SymbolBind};
use serde::{Deserialize, Serialize};

use crate::policy_tables::{is_canonical_dynamic_loader, PolicyCatalog, RawPolicyProfile};

/// Role of an ELF binary for rule selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BinaryRole {
    /// CPython / PyPy native extension module (`*.cpython-*.so`, `*.abi3.so`, or exports `PyInit_*`).
    PythonExtension,
    /// Shared library bundled inside a wheel (`<pkg>.libs/*` or resolved via `$ORIGIN`).
    VendoredWheelLib,
    /// Public standalone shared library (`--mode shared-lib` or bare `.so`).
    SharedLibrary,
}

/// Four-category static vs. policy vs. external vs. runtime taxonomy (no `GUARANTEED_*` claims).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DependencyCategory {
    /// Proven static intra-artifact link-graph resolution within the wheel archive.
    StaticallyResolved,
    /// Evaluated against `manylinux` / `musllinux` policy tables.
    PolicyEvaluation,
    /// Unbundled external shared library dependency.
    ExternalDependency,
    /// Behavior dependent on runtime environment, kernel expansion, or dynamic loading.
    RuntimeUnknown,
}

/// Specific machine-readable dependency classification code.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum DependencyStatusCode {
    /// Resolved via static `RPATH`/`RUNPATH`/`$ORIGIN` rules to an exact same-arch ELF in the wheel.
    StaticallyResolvedVendored,
    /// Allowed system library in `manylinux`/`musllinux` `lib_whitelist` (or canonical loader).
    PolicyCompliantSystem,
    /// System library in `lib_whitelist`, but imports symbol versions exceeding target policy.
    PolicyViolationFloor,
    /// System library in `lib_whitelist`, but imports blacklisted private symbols.
    PolicyViolationBlacklist,
    /// External library explicitly authorized via `--allow-external`.
    DeclaredAllowedExternal,
    /// Unbundled external library violating `manylinux`/`musllinux` self-containment.
    UndeclaredExternalDependency,
    /// Unbundled external library on a generic `linux_<arch>` wheel opting out of PEP 600/656.
    HostAssumedExternal,
    /// Unresolved due to runtime-only `$LIB` or `$PLATFORM` token in `RPATH`/`RUNPATH`.
    UnknownDynamicRpathToken,
    /// `DT_FILTER` or `DT_AUXILIARY` runtime filter object.
    UnknownDynamicFilter,
}

/// Classified `DT_NEEDED` (or `DT_FILTER`) edge for a single ELF binary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClassifiedDependency {
    /// Raw SONAME string from `DT_NEEDED` or `DT_FILTER`.
    pub needed_name: String,
    /// High-level honest taxonomy category.
    pub category: DependencyCategory,
    /// Specific status code.
    pub status: DependencyStatusCode,
    /// Archive-relative path when `status == StaticallyResolvedVendored`.
    pub resolved_wheel_path: Option<String>,
    /// Additional diagnostic context when degraded or failing.
    pub detail: Option<String>,
}

/// Severity level for policy findings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PolicySeverity {
    /// Informational observation.
    Info,
    /// Non-blocking warning.
    Warn,
    /// Policy error / compatibility violation.
    Error,
}

/// Machine-readable finding codes produced by `binvet-policy`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PolicyFindingCode {
    /// Empty `:` segment in `DT_RPATH` / `DT_RUNPATH` resolves to current working directory (`.`).
    InsecureCwdRpathSegment,
    /// `..` in `$ORIGIN` `RPATH`/`RUNPATH` escapes above the wheel root directory.
    EscapingOriginRpath,
    /// Build-machine absolute path (`/usr/local/...`, `/build/...`) leaked into `RPATH`/`RUNPATH`.
    AbsoluteBuildRpathLeak,
    /// Runtime-dependent `$LIB` or `$PLATFORM` token used in `RPATH`/`RUNPATH`.
    UnknownDynamicRpathToken,
    /// `DT_FILTER` or `DT_AUXILIARY` entry present.
    UnknownDynamicFilter,
    /// Slash `/` character inside `DT_NEEDED`.
    PathInDtNeeded,
    /// Child library relies on caller's non-transitive `DT_RUNPATH` to locate a grandchild in wheel.
    BrokenTransitiveRunpath,
    /// Wheel contains a library with matching `DT_SONAME` (e.g. `libfoo.so.1.2.3`) but lacks exact `DT_NEEDED` filename (`libfoo.so.1`).
    MissingExactNeededFilename,
    /// Vendored target file exists in wheel, but its ELF class/endianness/architecture mismatches importer.
    ArchMismatchInNeeded,
    /// Importer requires a strong versioned/unversioned symbol not exported by the resolved vendored library.
    MissingSymbolInVendoredLib,
    /// Undeclared external `DT_NEEDED` in a `manylinux`/`musllinux` wheel.
    UndeclaredExternalDependency,
    /// Imported symbol hits `manylinux`/`musllinux` `blacklist` (e.g., private `libz.so.1` internals).
    BlacklistedPolicySymbol,
    /// Calculated binary ABI floor requires a newer policy than the wheel's declared tag promises!
    TagExceedsCalculatedFloor,
    /// Declared wheel tag is stricter/newer than the binary ABI floor actually requires (`INFO`).
    ConservativeDeclaredTag,
    /// `abi3` extension imports non-Stable-ABI or too-new CPython `Py*`/`_Py*` symbol.
    Abi3Violation,
    /// Python extension exports non-`PyInit_*` global symbols (`INFO` encapsulation hint).
    ExtensionVisibilityLeak,
}

/// Single structured policy finding on a wheel or ELF object.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyFinding {
    /// Finding code.
    pub code: PolicyFindingCode,
    /// Finding severity.
    pub severity: PolicySeverity,
    /// Archive-relative ELF path if scoped to a binary.
    pub binary_path: Option<String>,
    /// Optional symbol or SONAME culprit.
    pub subject: Option<String>,
    /// Human-readable message.
    pub message: String,
}

/// Classify the role of an ELF inside a wheel (`is_wheel == true`) or standalone (`false`).
pub fn classify_binary_role(entry_path: &str, elf: &ParsedElf, is_wheel: bool) -> BinaryRole {
    if !is_wheel {
        return BinaryRole::SharedLibrary;
    }
    let file_name = entry_path.rsplit('/').next().unwrap_or(entry_path);
    let has_pyinit = elf
        .exported_symbols()
        .any(|s| s.name.starts_with("PyInit_") || s.name.starts_with("pypyinit_"));
    if has_pyinit
        || file_name.contains(".cpython-")
        || file_name.ends_with(".abi3.so")
        || file_name.contains(".pypy")
    {
        return BinaryRole::PythonExtension;
    }
    BinaryRole::VendoredWheelLib
}

/// Resolve intra-wheel `DT_NEEDED` edges across all parsed ELFs in a wheel following `glibc/elf/dl-load.c`.
#[allow(clippy::too_many_arguments)]
pub fn resolve_wheel_dependencies(
    elf_by_path: &BTreeMap<String, ParsedElf>,
    roles: &BTreeMap<String, BinaryRole>,
    active_policy: Option<&RawPolicyProfile>,
    is_musl: bool,
    is_generic_linux: bool,
    arch_str: &str,
    allow_external: &BTreeSet<String>,
    findings: &mut Vec<PolicyFinding>,
) -> BTreeMap<String, Vec<ClassifiedDependency>> {
    // 1. Audit RPATH / RUNPATH attributes and compute expanded local search directories per ELF.
    let mut local_search_dirs: BTreeMap<String, (Vec<String>, bool, bool)> = BTreeMap::new();
    for (path, elf) in elf_by_path {
        let uses_runpath = !elf.runpaths.is_empty();
        // Per dl-load.c: if DT_RUNPATH is present, DT_RPATH is completely ignored.
        let active_raw = if uses_runpath {
            &elf.runpaths
        } else {
            &elf.rpaths
        };
        let (dirs, saw_dyn_token) = audit_and_expand_search_paths(path, active_raw, findings);
        for filter in &elf.auxiliary_filters {
            findings.push(PolicyFinding {
                code: PolicyFindingCode::UnknownDynamicFilter,
                severity: PolicySeverity::Warn,
                binary_path: Some(path.clone()),
                subject: Some(filter.clone()),
                message: format!(
                    "'{}' declares DT_FILTER/DT_AUXILIARY '{}' whose runtime behavior cannot be statically verified",
                    path, filter
                ),
            });
        }
        local_search_dirs.insert(path.clone(), (dirs, uses_runpath, saw_dyn_token));
    }

    // 2. Propagate transitive `DT_RPATH` directories along static `DT_NEEDED` edges from root objects,
    //    and record non-transitive `DT_RUNPATH` parent dirs solely to diagnose `BROKEN_TRANSITIVE_RUNPATH`.
    let mut inherited_rpath_dirs: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut caller_runpath_dirs: BTreeMap<String, Vec<String>> = BTreeMap::new();

    let roots: Vec<String> = elf_by_path
        .keys()
        .filter(|p| roles.get(*p) == Some(&BinaryRole::PythonExtension))
        .cloned()
        .collect();
    let seed_roots = if roots.is_empty() {
        elf_by_path.keys().cloned().collect::<Vec<_>>()
    } else {
        roots
    };

    let mut visited_states: HashSet<(String, Vec<String>)> = HashSet::new();
    let mut stack: Vec<(String, Vec<String>, Vec<String>)> = seed_roots
        .into_iter()
        .map(|r| (r, Vec::new(), Vec::new()))
        .collect();

    while let Some((curr_path, inh_rpaths, parent_runpaths)) = stack.pop() {
        if !visited_states.insert((curr_path.clone(), inh_rpaths.clone())) {
            continue;
        }
        if !inh_rpaths.is_empty() {
            let entry = inherited_rpath_dirs.entry(curr_path.clone()).or_default();
            for d in &inh_rpaths {
                if !entry.contains(d) {
                    entry.push(d.clone());
                }
            }
        }
        if !parent_runpaths.is_empty() {
            let entry = caller_runpath_dirs.entry(curr_path.clone()).or_default();
            for d in &parent_runpaths {
                if !entry.contains(d) {
                    entry.push(d.clone());
                }
            }
        }

        let Some(elf) = elf_by_path.get(&curr_path) else {
            continue;
        };
        let (own_dirs, uses_runpath, _) = local_search_dirs
            .get(&curr_path)
            .cloned()
            .unwrap_or_else(|| (Vec::new(), false, false));

        // Effective search directories for `curr_path` per `dl-load.c`:
        // - If `curr_path` defines `DT_RUNPATH`: ONLY `own_dirs` (caller `DT_RPATH` is NOT used when `l_runpath_dirs` is set!).
        // - Otherwise: `own_dirs` (from `DT_RPATH`) followed by `inh_rpaths`.
        let effective_dirs: Vec<String> = if uses_runpath {
            own_dirs.clone()
        } else {
            let mut v = own_dirs.clone();
            for d in &inh_rpaths {
                if !v.contains(d) {
                    v.push(d.clone());
                }
            }
            v
        };

        let next_inh_rpaths = if uses_runpath {
            // `curr` had RUNPATH, so it adds no transitive RPATH; existing root RPATH may still sit on root,
            // while `own_dirs` are strictly non-transitive RUNPATH dirs!
            inh_rpaths.clone()
        } else {
            effective_dirs.clone()
        };
        let next_parent_runpaths = if uses_runpath { own_dirs } else { Vec::new() };

        for needed in &elf.needed {
            if needed.contains('/') {
                continue;
            }
            for dir in &effective_dirs {
                let candidate = join_wheel_dir(dir, needed);
                if elf_by_path.contains_key(&candidate) {
                    stack.push((
                        candidate,
                        next_inh_rpaths.clone(),
                        next_parent_runpaths.clone(),
                    ));
                    break;
                }
            }
        }
    }

    let whitelist = active_policy
        .map(|p| PolicyCatalog::effective_whitelist(p, is_musl, arch_str))
        .unwrap_or_default();

    let mut results: BTreeMap<String, Vec<ClassifiedDependency>> = BTreeMap::new();

    for (path, elf) in elf_by_path {
        let (own_dirs, uses_runpath, saw_dyn_token) = local_search_dirs
            .get(path)
            .cloned()
            .unwrap_or_else(|| (Vec::new(), false, false));
        let inh = inherited_rpath_dirs.get(path).cloned().unwrap_or_default();
        let search_dirs: Vec<String> = if uses_runpath {
            own_dirs
        } else {
            let mut v = own_dirs;
            for d in inh {
                if !v.contains(&d) {
                    v.push(d);
                }
            }
            v
        };

        let mut deps = Vec::with_capacity(elf.needed.len() + elf.auxiliary_filters.len());

        for filter in &elf.auxiliary_filters {
            deps.push(ClassifiedDependency {
                needed_name: filter.clone(),
                category: DependencyCategory::RuntimeUnknown,
                status: DependencyStatusCode::UnknownDynamicFilter,
                resolved_wheel_path: None,
                detail: Some(
                    "DT_FILTER / DT_AUXILIARY resolved dynamically at runtime".to_string(),
                ),
            });
        }

        for needed in &elf.needed {
            if allow_external.contains(needed) {
                deps.push(ClassifiedDependency {
                    needed_name: needed.clone(),
                    category: DependencyCategory::ExternalDependency,
                    status: DependencyStatusCode::DeclaredAllowedExternal,
                    resolved_wheel_path: None,
                    detail: Some("authorized via --allow-external".to_string()),
                });
                continue;
            }

            if needed.contains('/') {
                findings.push(PolicyFinding {
                    code: PolicyFindingCode::PathInDtNeeded,
                    severity: PolicySeverity::Error,
                    binary_path: Some(path.clone()),
                    subject: Some(needed.clone()),
                    message: format!(
                        "'{}' contains path separator in DT_NEEDED '{}'",
                        path, needed
                    ),
                });
                deps.push(ClassifiedDependency {
                    needed_name: needed.clone(),
                    category: DependencyCategory::ExternalDependency,
                    status: DependencyStatusCode::UndeclaredExternalDependency,
                    resolved_wheel_path: None,
                    detail: Some("hardcoded path in DT_NEEDED".to_string()),
                });
                continue;
            }

            // Attempt static intra-wheel resolution across `search_dirs`.
            let mut matched_path: Option<String> = None;
            for dir in &search_dirs {
                let candidate = join_wheel_dir(dir, needed);
                if elf_by_path.contains_key(&candidate) {
                    matched_path = Some(candidate);
                    break;
                }
            }

            if let Some(target_path) = matched_path {
                if let Some(target_elf) = elf_by_path.get(&target_path) {
                    if (target_elf.class, target_elf.endian, target_elf.arch)
                        != (elf.class, elf.endian, elf.arch)
                    {
                        findings.push(PolicyFinding {
                            code: PolicyFindingCode::ArchMismatchInNeeded,
                            severity: PolicySeverity::Error,
                            binary_path: Some(path.clone()),
                            subject: Some(needed.clone()),
                            message: format!(
                                "'{}' ({:?}) links against '{}' at '{}' with mismatched architecture ({:?})",
                                path, elf.arch, needed, target_path, target_elf.arch
                            ),
                        });
                        deps.push(ClassifiedDependency {
                            needed_name: needed.clone(),
                            category: DependencyCategory::ExternalDependency,
                            status: DependencyStatusCode::UndeclaredExternalDependency,
                            resolved_wheel_path: Some(target_path),
                            detail: Some("architecture mismatch in vendored library".to_string()),
                        });
                        continue;
                    }

                    // Verify strong SHN_UNDEF symbols explicitly bound to `needed` exist in `target_elf`.
                    let target_exports: HashSet<&str> = target_elf
                        .exported_symbols()
                        .map(|s| s.name.as_str())
                        .collect();
                    let mut missing_sym: Option<String> = None;
                    for sym in elf.undefined_symbols() {
                        if sym.bind == SymbolBind::Global
                            && !sym.is_verneed_weak
                            && sym.verneed_library.as_deref() == Some(needed.as_str())
                            && !target_exports.contains(sym.name.as_str())
                        {
                            missing_sym = Some(sym.name.clone());
                            break;
                        }
                    }
                    if let Some(ms) = missing_sym {
                        findings.push(PolicyFinding {
                            code: PolicyFindingCode::MissingSymbolInVendoredLib,
                            severity: PolicySeverity::Error,
                            binary_path: Some(path.clone()),
                            subject: Some(ms.clone()),
                            message: format!(
                                "'{}' imports strong symbol '{}' from vendored '{}', which does not export it",
                                path, ms, target_path
                            ),
                        });
                    }

                    deps.push(ClassifiedDependency {
                        needed_name: needed.clone(),
                        category: DependencyCategory::StaticallyResolved,
                        status: DependencyStatusCode::StaticallyResolvedVendored,
                        resolved_wheel_path: Some(target_path),
                        detail: Some(
                            "statically resolved via intra-wheel RPATH/RUNPATH; subject to runtime LD_PRELOAD/LD_LIBRARY_PATH"
                                .to_string(),
                        ),
                    });
                    continue;
                }
            }

            // Not resolved via active search_dirs: check if it failed specifically due to non-transitive DT_RUNPATH!
            if let Some(caller_rp) = caller_runpath_dirs.get(path) {
                let via_caller = caller_rp
                    .iter()
                    .map(|d| join_wheel_dir(d, needed))
                    .find(|cand| elf_by_path.contains_key(cand));
                if let Some(unreachable_cand) = via_caller {
                    findings.push(PolicyFinding {
                        code: PolicyFindingCode::BrokenTransitiveRunpath,
                        severity: PolicySeverity::Error,
                        binary_path: Some(path.clone()),
                        subject: Some(needed.clone()),
                        message: format!(
                            "'{}' cannot resolve '{}' at '{}': caller used non-transitive DT_RUNPATH and '{}' lacks its own $ORIGIN RPATH/RUNPATH",
                            path, needed, unreachable_cand, path
                        ),
                    });
                    deps.push(ClassifiedDependency {
                        needed_name: needed.clone(),
                        category: DependencyCategory::ExternalDependency,
                        status: DependencyStatusCode::UndeclaredExternalDependency,
                        resolved_wheel_path: None,
                        detail: Some("broken transitive DT_RUNPATH".to_string()),
                    });
                    continue;
                }
            }

            // Check if wheel contains an ELF with matching DT_SONAME under a different filename (e.g., `libfoo.so.1.2.3` without `libfoo.so.1`).
            if let Some((soname_match_path, _)) = elf_by_path
                .iter()
                .find(|(_, cand_elf)| cand_elf.soname.as_deref() == Some(needed.as_str()))
            {
                let in_reachable_dir = search_dirs.iter().any(|d| {
                    let cand_dir = soname_match_path
                        .rsplit_once('/')
                        .map_or("", |(dir_part, _)| dir_part);
                    cand_dir == d
                });
                let detail_msg = if in_reachable_dir {
                    format!(
                        "'{}' requests DT_NEEDED '{}', but directory only contains '{}' (wheels lack ldconfig symlinks)",
                        path, needed, soname_match_path
                    )
                } else {
                    format!(
                        "'{}' requests DT_NEEDED '{}'; '{}' exists in wheel with matching SONAME but outside RPATH/RUNPATH ({:?})",
                        path, needed, soname_match_path, search_dirs
                    )
                };
                findings.push(PolicyFinding {
                    code: PolicyFindingCode::MissingExactNeededFilename,
                    severity: PolicySeverity::Error,
                    binary_path: Some(path.clone()),
                    subject: Some(needed.clone()),
                    message: detail_msg,
                });
                deps.push(ClassifiedDependency {
                    needed_name: needed.clone(),
                    category: DependencyCategory::ExternalDependency,
                    status: DependencyStatusCode::UndeclaredExternalDependency,
                    resolved_wheel_path: None,
                    detail: Some("missing exact DT_NEEDED filename or RPATH in wheel".to_string()),
                });
                continue;
            }

            // Check policy system whitelist / canonical dynamic loader.
            if is_canonical_dynamic_loader(needed) || whitelist.contains(needed) {
                let blacklisted_hit = active_policy
                    .and_then(|p| p.blacklist.get(needed))
                    .and_then(|bl_set| {
                        elf.undefined_symbols()
                            .find(|s| s.bind != SymbolBind::Weak && bl_set.contains(&s.name))
                            .map(|s| s.name.clone())
                    });

                if let Some(bad_sym) = blacklisted_hit {
                    findings.push(PolicyFinding {
                        code: PolicyFindingCode::BlacklistedPolicySymbol,
                        severity: PolicySeverity::Error,
                        binary_path: Some(path.clone()),
                        subject: Some(format!("{bad_sym} ({needed})")),
                        message: format!(
                            "'{}' imports blacklisted private symbol '{}' from '{}'",
                            path, bad_sym, needed
                        ),
                    });
                    deps.push(ClassifiedDependency {
                        needed_name: needed.clone(),
                        category: DependencyCategory::PolicyEvaluation,
                        status: DependencyStatusCode::PolicyViolationBlacklist,
                        resolved_wheel_path: None,
                        detail: Some(format!("imports blacklisted symbol '{bad_sym}'")),
                    });
                } else {
                    deps.push(ClassifiedDependency {
                        needed_name: needed.clone(),
                        category: DependencyCategory::PolicyEvaluation,
                        status: DependencyStatusCode::PolicyCompliantSystem,
                        resolved_wheel_path: None,
                        detail: active_policy.map(|p| format!("permitted by {} whitelist", p.name)),
                    });
                }
                continue;
            }

            if saw_dyn_token {
                deps.push(ClassifiedDependency {
                    needed_name: needed.clone(),
                    category: DependencyCategory::RuntimeUnknown,
                    status: DependencyStatusCode::UnknownDynamicRpathToken,
                    resolved_wheel_path: None,
                    detail: Some(
                        "RPATH/RUNPATH contains $LIB or $PLATFORM token expanded at runtime"
                            .to_string(),
                    ),
                });
                continue;
            }

            if is_generic_linux {
                deps.push(ClassifiedDependency {
                    needed_name: needed.clone(),
                    category: DependencyCategory::ExternalDependency,
                    status: DependencyStatusCode::HostAssumedExternal,
                    resolved_wheel_path: None,
                    detail: Some("generic linux_<arch> wheel assumes host library".to_string()),
                });
            } else {
                findings.push(PolicyFinding {
                    code: PolicyFindingCode::UndeclaredExternalDependency,
                    severity: PolicySeverity::Error,
                    binary_path: Some(path.clone()),
                    subject: Some(needed.clone()),
                    message: format!(
                        "'{}' links against unvendored external library '{}' outside policy whitelist",
                        path, needed
                    ),
                });
                deps.push(ClassifiedDependency {
                    needed_name: needed.clone(),
                    category: DependencyCategory::ExternalDependency,
                    status: DependencyStatusCode::UndeclaredExternalDependency,
                    resolved_wheel_path: None,
                    detail: Some("not bundled in wheel and not in policy whitelist".to_string()),
                });
            }
        }

        results.insert(path.clone(), deps);
    }

    results
}

fn audit_and_expand_search_paths(
    elf_path: &str,
    raw_entries: &[String],
    findings: &mut Vec<PolicyFinding>,
) -> (Vec<String>, bool) {
    let origin_dir = elf_path
        .rsplit_once('/')
        .map_or("", |(dir_part, _)| dir_part);
    let mut out = Vec::new();
    let mut saw_dyn_token = false;

    for raw in raw_entries {
        for seg in raw.split(':') {
            if seg.is_empty() {
                findings.push(PolicyFinding {
                    code: PolicyFindingCode::InsecureCwdRpathSegment,
                    severity: PolicySeverity::Error,
                    binary_path: Some(elf_path.to_string()),
                    subject: Some(raw.clone()),
                    message: format!(
                        "'{}' has an empty ':' segment in RPATH/RUNPATH ('{}'), resolving to CWD ('.')",
                        elf_path, raw
                    ),
                });
                continue;
            }
            if seg.contains("$LIB")
                || seg.contains("${LIB}")
                || seg.contains("$PLATFORM")
                || seg.contains("${PLATFORM}")
            {
                saw_dyn_token = true;
                findings.push(PolicyFinding {
                    code: PolicyFindingCode::UnknownDynamicRpathToken,
                    severity: PolicySeverity::Warn,
                    binary_path: Some(elf_path.to_string()),
                    subject: Some(seg.to_string()),
                    message: format!(
                        "'{}' uses dynamic runtime token in RPATH/RUNPATH segment '{}'",
                        elf_path, seg
                    ),
                });
                continue;
            }

            let uses_origin = seg == "$ORIGIN"
                || seg.starts_with("$ORIGIN/")
                || seg == "${ORIGIN}"
                || seg.starts_with("${ORIGIN}/");
            if seg.starts_with('/') && !uses_origin {
                findings.push(PolicyFinding {
                    code: PolicyFindingCode::AbsoluteBuildRpathLeak,
                    severity: PolicySeverity::Warn,
                    binary_path: Some(elf_path.to_string()),
                    subject: Some(seg.to_string()),
                    message: format!(
                        "'{}' contains absolute host RPATH/RUNPATH segment '{}'",
                        elf_path, seg
                    ),
                });
                continue;
            }

            if uses_origin {
                let suffix = seg
                    .strip_prefix("$ORIGIN")
                    .or_else(|| seg.strip_prefix("${ORIGIN}"))
                    .unwrap_or("");
                let combined = if origin_dir.is_empty() {
                    suffix.trim_start_matches('/').to_string()
                } else if suffix.is_empty() {
                    origin_dir.to_string()
                } else {
                    format!("{origin_dir}{suffix}")
                };
                match normalize_wheel_rel_dir(&combined) {
                    Some(norm) => {
                        if !out.contains(&norm) {
                            out.push(norm);
                        }
                    }
                    None => {
                        findings.push(PolicyFinding {
                            code: PolicyFindingCode::EscapingOriginRpath,
                            severity: PolicySeverity::Warn,
                            binary_path: Some(elf_path.to_string()),
                            subject: Some(seg.to_string()),
                            message: format!(
                                "'{}' RPATH/RUNPATH segment '{}' traverses above wheel root",
                                elf_path, seg
                            ),
                        });
                    }
                }
            } else if seg == "." {
                findings.push(PolicyFinding {
                    code: PolicyFindingCode::InsecureCwdRpathSegment,
                    severity: PolicySeverity::Error,
                    binary_path: Some(elf_path.to_string()),
                    subject: Some(seg.to_string()),
                    message: format!("'{}' uses relative CWD '.' in RPATH/RUNPATH", elf_path),
                });
            }
        }
    }

    (out, saw_dyn_token)
}

fn normalize_wheel_rel_dir(raw: &str) -> Option<String> {
    let mut stack: Vec<&str> = Vec::new();
    for part in raw.split('/') {
        if part.is_empty() || part == "." {
            continue;
        }
        if part == ".." {
            let _ = stack.pop()?;
        } else {
            stack.push(part);
        }
    }
    Some(stack.join("/"))
}

fn join_wheel_dir(dir: &str, filename: &str) -> String {
    if dir.is_empty() {
        filename.to_string()
    } else {
        format!("{dir}/{filename}")
    }
}
