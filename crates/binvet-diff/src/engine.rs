//! Profile-aware wheel & shared-library ABI diff engine (`PythonExtension`, `VendoredWheelLib`, `SharedLibrary`).

use std::collections::{BTreeMap, BTreeSet};

use binvet_archive::WheelDiagnosticCode;
use binvet_elf::SymbolBind;
use binvet_policy::{
    compare_dotted_ints, is_legacy_crt_bookkeeping_symbol, BinaryRole, CalculatedAbiFloor,
    EvaluatedBinary, PolicyCatalog, PolicyFinding, PolicyFindingCode, PolicySeverity,
    WheelPolicyEvaluation,
};

use crate::matrix::{compare_release_matrices, pair_linux_wheels};
use crate::model::{
    DiffFinding, DiffFindingCode, DiffSeverity, FailPolicy, GateReport, GateVerdict,
    ReleaseWheelDescriptor, WheelPairSummary,
};
use crate::REPORT_SCHEMA_VERSION;

/// Evaluate a complete release candidate (`candidate_evals` + `candidate_matrix`) against an optional baseline.
#[allow(clippy::too_many_arguments)]
pub fn evaluate_release_gate(
    baseline_version: Option<String>,
    baseline_matrix: &[ReleaseWheelDescriptor],
    baseline_evals_by_filename: &BTreeMap<String, WheelPolicyEvaluation>,
    candidate_matrix: &[ReleaseWheelDescriptor],
    candidate_evals: &[WheelPolicyEvaluation],
    fail_policies: &BTreeSet<FailPolicy>,
    require_baseline: bool,
    catalog: &PolicyCatalog,
) -> GateReport {
    let mut findings: Vec<DiffFinding> = Vec::new();
    let mut comparisons: Vec<WheelPairSummary> = Vec::new();
    let mut unverified_dims: BTreeSet<String> = BTreeSet::new();

    let package = candidate_evals
        .first()
        .map(|e| e.distribution.clone())
        .or_else(|| {
            candidate_matrix
                .first()
                .map(|m| m.wheel.normalized_distribution.clone())
        });
    let candidate_version = candidate_evals
        .first()
        .map(|e| e.version.clone())
        .or_else(|| candidate_matrix.first().map(|m| m.wheel.version.clone()));
    let candidate_req_py = candidate_evals
        .iter()
        .find_map(|e| e.requires_python.as_deref())
        .or_else(|| {
            candidate_matrix
                .iter()
                .find_map(|m| m.requires_python.as_deref())
        });

    let has_baseline = !baseline_matrix.is_empty() || !baseline_evals_by_filename.is_empty();
    if !has_baseline && require_baseline {
        findings.push(DiffFinding {
            code: DiffFindingCode::DroppedPlatformWheel,
            severity: DiffSeverity::Error,
            fail_policy: Some(FailPolicy::MatrixDrop),
            triggered_failure: false,
            artifact: None,
            binary_path: None,
            subject: package.clone(),
            message: "no baseline release found while --require-baseline was specified".to_string(),
        });
    }

    // 1. Matrix-level comparison across ALL platforms (`linux`, `win`, `macos`).
    if !baseline_matrix.is_empty() {
        findings.extend(compare_release_matrices(
            baseline_matrix,
            candidate_matrix,
            candidate_req_py,
            catalog,
        ));
    }

    let already_flagged_decl_floor: BTreeSet<String> = findings
        .iter()
        .filter(|f| f.code == DiffFindingCode::DeclaredTagFloorRaised)
        .filter_map(|f| f.artifact.clone())
        .collect();

    // 2. Forward standalone policy + RECORD diagnostics for every candidate wheel.
    let mut eval_by_name: BTreeMap<&str, &WheelPolicyEvaluation> = BTreeMap::new();
    for ev in candidate_evals {
        eval_by_name.insert(ev.filename.as_str(), ev);
        for dim in &ev.unverified_runtime_dimensions {
            let _ = unverified_dims.insert(dim.clone());
        }
        forward_wheel_policy_findings(ev, &mut findings);
    }

    // 3. Pair Linux wheels and run profile-aware binary comparison.
    let pairs = pair_linux_wheels(baseline_matrix, candidate_matrix, catalog);
    for (cand_idx, base_idx_opt) in pairs {
        let Some(cand_desc) = candidate_matrix.get(cand_idx) else {
            continue;
        };
        let Some(&cand_ev) = eval_by_name.get(cand_desc.wheel.filename.as_str()) else {
            continue;
        };
        let base_ev_opt = base_idx_opt
            .and_then(|bi| baseline_matrix.get(bi))
            .and_then(|bd| baseline_evals_by_filename.get(&bd.wheel.filename));

        if let Some(base_ev) = base_ev_opt {
            let summary = diff_wheel_pair(
                base_ev,
                cand_ev,
                !already_flagged_decl_floor.contains(&cand_ev.filename),
                &mut findings,
            );
            comparisons.push(summary);
        } else {
            comparisons.push(WheelPairSummary {
                baseline_filename: None,
                candidate_filename: cand_ev.filename.clone(),
                baseline_declared_floor: None,
                candidate_declared_floor: cand_ev
                    .declared_linux_floor
                    .as_ref()
                    .map(|d| d.canonical_tag.clone()),
                baseline_calculated_floor: None,
                candidate_calculated_floor: cand_ev
                    .calculated_abi_floor
                    .as_ref()
                    .map(|c| c.canonical_tag.clone()),
                symbol_floor_deltas: BTreeMap::new(),
            });
        }
    }

    finalize_report(
        has_baseline,
        package,
        baseline_version,
        candidate_version,
        baseline_matrix.len(),
        candidate_matrix.len(),
        comparisons,
        findings,
        unverified_dims.into_iter().collect(),
        fail_policies,
    )
}

/// Compare two evaluated `.whl` archives directly (`binvet diff old.whl new.whl`).
pub fn diff_two_wheels(
    old: &WheelPolicyEvaluation,
    new: &WheelPolicyEvaluation,
    force_shared_lib_mode: bool,
    fail_policies: &BTreeSet<FailPolicy>,
) -> GateReport {
    let mut findings = Vec::new();
    forward_wheel_policy_findings(new, &mut findings);

    let summary = if force_shared_lib_mode {
        diff_wheel_pair_as_shared_libs(old, new, &mut findings)
    } else {
        diff_wheel_pair(old, new, true, &mut findings)
    };

    finalize_report(
        true,
        Some(new.distribution.clone()),
        Some(old.version.clone()),
        Some(new.version.clone()),
        1,
        1,
        vec![summary],
        findings,
        new.unverified_runtime_dimensions.clone(),
        fail_policies,
    )
}

/// Compare two standalone shared libraries (`binvet diff libfoo_v1.so libfoo_v2.so`).
pub fn diff_two_shared_libraries(
    old_bin: &EvaluatedBinary,
    old_floor: Option<&CalculatedAbiFloor>,
    new_bin: &EvaluatedBinary,
    new_floor: Option<&CalculatedAbiFloor>,
    new_policy_findings: &[PolicyFinding],
    fail_policies: &BTreeSet<FailPolicy>,
) -> GateReport {
    let mut findings = Vec::new();
    for pf in new_policy_findings {
        findings.push(map_policy_finding(&new_bin.path, pf));
    }

    if let (Some(bf), Some(cf)) = (old_floor, new_floor) {
        if cf.priority < bf.priority {
            let culprits = format_culprits(&cf.constraining_symbols);
            findings.push(DiffFinding {
                code: DiffFindingCode::CalculatedAbiFloorRaised,
                severity: DiffSeverity::Error,
                fail_policy: Some(FailPolicy::FloorBump),
                triggered_failure: false,
                artifact: Some(new_bin.path.clone()),
                binary_path: Some(new_bin.path.clone()),
                subject: Some(format!("{} -> {}", bf.canonical_tag, cf.canonical_tag)),
                message: format!(
                    "shared library ABI floor rose from '{}' to '{}'{}",
                    bf.canonical_tag, cf.canonical_tag, culprits
                ),
            });
        }
    }

    let mut deltas = BTreeMap::new();
    let bin_delta = compute_symbol_version_delta(old_bin, new_bin);
    if !bin_delta.is_empty() {
        deltas.insert(new_bin.path.clone(), bin_delta);
    }

    diff_shared_library_surface(&new_bin.path, old_bin, new_bin, &mut findings);

    let summary = WheelPairSummary {
        baseline_filename: Some(old_bin.path.clone()),
        candidate_filename: new_bin.path.clone(),
        baseline_declared_floor: None,
        candidate_declared_floor: None,
        baseline_calculated_floor: old_floor.map(|f| f.canonical_tag.clone()),
        candidate_calculated_floor: new_floor.map(|f| f.canonical_tag.clone()),
        symbol_floor_deltas: deltas,
    };

    let unverified = vec![
        "RUNTIME_UNVERIFIABLE: C/C++ struct layout mutations without DWARF debug info".to_string(),
        "RUNTIME_UNVERIFIABLE: CPU microarchitecture instructions in .text".to_string(),
        "RUNTIME_UNVERIFIABLE: dynamic dlopen()/dlsym() calls".to_string(),
    ];

    finalize_report(
        true,
        None,
        None,
        None,
        1,
        1,
        vec![summary],
        findings,
        unverified,
        fail_policies,
    )
}

fn diff_wheel_pair(
    old: &WheelPolicyEvaluation,
    new: &WheelPolicyEvaluation,
    emit_declared_floor_bump: bool,
    findings: &mut Vec<DiffFinding>,
) -> WheelPairSummary {
    if emit_declared_floor_bump {
        if let (Some(bd), Some(cd)) = (&old.declared_linux_floor, &new.declared_linux_floor) {
            if cd.priority < bd.priority {
                findings.push(DiffFinding {
                    code: DiffFindingCode::DeclaredTagFloorRaised,
                    severity: DiffSeverity::Error,
                    fail_policy: Some(FailPolicy::FloorBump),
                    triggered_failure: false,
                    artifact: Some(new.filename.clone()),
                    binary_path: None,
                    subject: Some(format!("{} -> {}", bd.canonical_tag, cd.canonical_tag)),
                    message: format!(
                        "published wheel tag floor rose from '{}' to '{}'",
                        bd.canonical_tag, cd.canonical_tag
                    ),
                });
            }
        }
    }

    if let (Some(bc), Some(cc)) = (&old.calculated_abi_floor, &new.calculated_abi_floor) {
        if cc.priority < bc.priority {
            let culprits = format_culprits(&cc.constraining_symbols);
            findings.push(DiffFinding {
                code: DiffFindingCode::CalculatedAbiFloorRaised,
                severity: DiffSeverity::Error,
                fail_policy: Some(FailPolicy::FloorBump),
                triggered_failure: false,
                artifact: Some(new.filename.clone()),
                binary_path: cc
                    .constraining_symbols
                    .first()
                    .map(|c| c.binary_path.clone()),
                subject: Some(format!("{} -> {}", bc.canonical_tag, cc.canonical_tag)),
                message: format!(
                    "calculated binary ABI floor rose from '{}' to '{}'{}",
                    bc.canonical_tag, cc.canonical_tag, culprits
                ),
            });
        }
    }

    // Group binaries by profile: PythonExtension (keyed by module stem) and VendoredWheelLib (keyed by unhashed stem).
    let old_exts: BTreeMap<String, &EvaluatedBinary> = old
        .binaries
        .values()
        .filter(|b| b.role == BinaryRole::PythonExtension)
        .map(|b| (normalize_extension_module_stem(&b.path), b))
        .collect();
    let new_exts: BTreeMap<String, &EvaluatedBinary> = new
        .binaries
        .values()
        .filter(|b| b.role == BinaryRole::PythonExtension)
        .map(|b| (normalize_extension_module_stem(&b.path), b))
        .collect();

    let mut symbol_floor_deltas: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();

    for (mod_stem, old_bin) in &old_exts {
        if let Some(new_bin) = new_exts.get(mod_stem) {
            // Check PyInit_<leaf> preservation!
            let leaf = mod_stem.rsplit('/').next().unwrap_or(mod_stem);
            let expected_pyinit = format!("PyInit_{leaf}");
            let old_had_pyinit = old_bin
                .elf
                .exported_symbols()
                .any(|s| s.name == expected_pyinit);
            let new_has_pyinit = new_bin
                .elf
                .exported_symbols()
                .any(|s| s.name == expected_pyinit);
            if old_had_pyinit && !new_has_pyinit {
                findings.push(DiffFinding {
                    code: DiffFindingCode::MissingPyInitSymbol,
                    severity: DiffSeverity::Error,
                    fail_policy: Some(FailPolicy::MissingPyInit),
                    triggered_failure: false,
                    artifact: Some(new.filename.clone()),
                    binary_path: Some(new_bin.path.clone()),
                    subject: Some(expected_pyinit.clone()),
                    message: format!(
                        "Python extension '{}' no longer exports required entrypoint '{}'",
                        new_bin.path, expected_pyinit
                    ),
                });
            }

            let d = compute_symbol_version_delta(old_bin, new_bin);
            if !d.is_empty() {
                symbol_floor_deltas.insert(new_bin.path.clone(), d);
            }
        } else {
            // Extension module `mod_stem` is no longer a `.so` in `new`: check replacement shims vs consolidation vs accidental drop!
            let direct_py = format!("{mod_stem}.py");
            let pkg_init_py = format!("{mod_stem}/__init__.py");
            let parent_dir = mod_stem.rsplit_once('/').map(|(p, _)| p);

            if new.python_module_paths.contains(&direct_py)
                || new.python_module_paths.contains(&pkg_init_py)
            {
                findings.push(DiffFinding {
                    code: DiffFindingCode::ReplacedExtensionWithPythonModule,
                    severity: DiffSeverity::Info,
                    fail_policy: None,
                    triggered_failure: false,
                    artifact: Some(new.filename.clone()),
                    binary_path: Some(old_bin.path.clone()),
                    subject: Some(mod_stem.clone()),
                    message: format!(
                        "native extension '{}' replaced by Python module in new wheel",
                        old_bin.path
                    ),
                });
            } else if !new_exts.is_empty()
                && parent_dir.is_some_and(|p| {
                    new.python_module_paths
                        .contains(&format!("{p}/__init__.py"))
                        && new_exts.keys().any(|k| k.starts_with(&format!("{p}/")))
                })
            {
                findings.push(DiffFinding {
                    code: DiffFindingCode::ConsolidatedSubpackageExtensions,
                    severity: DiffSeverity::Info,
                    fail_policy: None,
                    triggered_failure: false,
                    artifact: Some(new.filename.clone()),
                    binary_path: Some(old_bin.path.clone()),
                    subject: Some(mod_stem.clone()),
                    message: format!(
                        "subpackage extension '{}' consolidated alongside sibling native module and __init__.py",
                        old_bin.path
                    ),
                });
            } else {
                findings.push(DiffFinding {
                    code: DiffFindingCode::RemovedNativeExtension,
                    severity: DiffSeverity::Error,
                    fail_policy: Some(FailPolicy::MissingPyInit),
                    triggered_failure: false,
                    artifact: Some(new.filename.clone()),
                    binary_path: Some(old_bin.path.clone()),
                    subject: Some(mod_stem.clone()),
                    message: format!(
                        "native Python extension '{}' was removed without a covering Python module",
                        old_bin.path
                    ),
                });
            }
        }
    }

    // Pair VendoredWheelLib binaries by normalized auditwheel stem (`libzmq`, `libsodium`, etc.) to track floor deltas.
    let old_vend: BTreeMap<String, &EvaluatedBinary> = old
        .binaries
        .values()
        .filter(|b| b.role == BinaryRole::VendoredWheelLib)
        .map(|b| (normalize_vendored_lib_stem(&b.path), b))
        .collect();
    for new_bin in new
        .binaries
        .values()
        .filter(|b| b.role == BinaryRole::VendoredWheelLib)
    {
        let stem = normalize_vendored_lib_stem(&new_bin.path);
        if let Some(old_bin) = old_vend.get(&stem) {
            let d = compute_symbol_version_delta(old_bin, new_bin);
            if !d.is_empty() {
                symbol_floor_deltas.insert(new_bin.path.clone(), d);
            }
        }
    }

    WheelPairSummary {
        baseline_filename: Some(old.filename.clone()),
        candidate_filename: new.filename.clone(),
        baseline_declared_floor: old
            .declared_linux_floor
            .as_ref()
            .map(|d| d.canonical_tag.clone()),
        candidate_declared_floor: new
            .declared_linux_floor
            .as_ref()
            .map(|d| d.canonical_tag.clone()),
        baseline_calculated_floor: old
            .calculated_abi_floor
            .as_ref()
            .map(|c| c.canonical_tag.clone()),
        candidate_calculated_floor: new
            .calculated_abi_floor
            .as_ref()
            .map(|c| c.canonical_tag.clone()),
        symbol_floor_deltas,
    }
}

fn diff_wheel_pair_as_shared_libs(
    old: &WheelPolicyEvaluation,
    new: &WheelPolicyEvaluation,
    findings: &mut Vec<DiffFinding>,
) -> WheelPairSummary {
    let mut deltas = BTreeMap::new();
    for (path, old_bin) in &old.binaries {
        if let Some(new_bin) = new.binaries.get(path) {
            diff_shared_library_surface(&new.filename, old_bin, new_bin, findings);
            let d = compute_symbol_version_delta(old_bin, new_bin);
            if !d.is_empty() {
                deltas.insert(path.clone(), d);
            }
        } else {
            findings.push(DiffFinding {
                code: DiffFindingCode::RemovedExportedSymbol,
                severity: DiffSeverity::Error,
                fail_policy: Some(FailPolicy::RemovedExport),
                triggered_failure: false,
                artifact: Some(new.filename.clone()),
                binary_path: Some(path.clone()),
                subject: Some(path.clone()),
                message: format!("shared library '{}' removed from archive", path),
            });
        }
    }
    WheelPairSummary {
        baseline_filename: Some(old.filename.clone()),
        candidate_filename: new.filename.clone(),
        baseline_declared_floor: old
            .declared_linux_floor
            .as_ref()
            .map(|d| d.canonical_tag.clone()),
        candidate_declared_floor: new
            .declared_linux_floor
            .as_ref()
            .map(|d| d.canonical_tag.clone()),
        baseline_calculated_floor: old
            .calculated_abi_floor
            .as_ref()
            .map(|c| c.canonical_tag.clone()),
        candidate_calculated_floor: new
            .calculated_abi_floor
            .as_ref()
            .map(|c| c.canonical_tag.clone()),
        symbol_floor_deltas: deltas,
    }
}

fn diff_shared_library_surface(
    artifact_label: &str,
    old_bin: &EvaluatedBinary,
    new_bin: &EvaluatedBinary,
    findings: &mut Vec<DiffFinding>,
) {
    // 1. SONAME check.
    if old_bin.elf.soname != new_bin.elf.soname {
        findings.push(DiffFinding {
            code: DiffFindingCode::SonameChanged,
            severity: DiffSeverity::Error,
            fail_policy: Some(FailPolicy::SonameBreak),
            triggered_failure: false,
            artifact: Some(artifact_label.to_string()),
            binary_path: Some(new_bin.path.clone()),
            subject: Some(format!(
                "{:?} -> {:?}",
                old_bin.elf.soname, new_bin.elf.soname
            )),
            message: format!(
                "DT_SONAME changed from {:?} to {:?}",
                old_bin.elf.soname, new_bin.elf.soname
            ),
        });
    }

    // 2. Exported symbol `(name, version)` surface check (preserving `.symver` `@` vs `@@` semantics!).
    let collect_exports = |b: &EvaluatedBinary| {
        let mut map: BTreeMap<(String, Option<String>), (SymbolBind, bool)> = BTreeMap::new();
        for sym in b.elf.exported_symbols() {
            if is_legacy_crt_bookkeeping_symbol(&sym.name) {
                continue;
            }
            map.insert(
                (sym.name.clone(), sym.version.clone()),
                (sym.bind, sym.is_default_version),
            );
        }
        map
    };

    let old_exports = collect_exports(old_bin);
    let new_exports = collect_exports(new_bin);

    let mut weak_removed = 0usize;
    for ((name, ver), &(old_bind, old_default)) in &old_exports {
        let formatted = format_sym_ver(name, ver.as_deref(), old_default);
        if let Some(&(_, new_default)) = new_exports.get(&(name.clone(), ver.clone())) {
            // Check if `@@` default version was demoted to `@` WITHOUT any default `@@` remaining for `name`!
            if old_default && !new_default {
                let any_default_left = new_exports
                    .iter()
                    .any(|((n, _), &(_, is_def))| n == name && is_def);
                if !any_default_left {
                    findings.push(DiffFinding {
                        code: DiffFindingCode::DefaultSymbolVersionRemoved,
                        severity: DiffSeverity::Error,
                        fail_policy: Some(FailPolicy::RemovedExport),
                        triggered_failure: false,
                        artifact: Some(artifact_label.to_string()),
                        binary_path: Some(new_bin.path.clone()),
                        subject: Some(formatted.clone()),
                        message: format!(
                            "default symbol version '{}' was demoted to non-default '@' with no replacement '@@' for '{}'",
                            formatted, name
                        ),
                    });
                }
            }
        } else if old_bind == SymbolBind::Global {
            findings.push(DiffFinding {
                code: DiffFindingCode::RemovedExportedSymbol,
                severity: DiffSeverity::Error,
                fail_policy: Some(FailPolicy::RemovedExport),
                triggered_failure: false,
                artifact: Some(artifact_label.to_string()),
                binary_path: Some(new_bin.path.clone()),
                subject: Some(formatted.clone()),
                message: format!("removed global exported symbol '{}'", formatted),
            });
        } else {
            weak_removed += 1;
        }
    }

    if weak_removed > 0 {
        findings.push(DiffFinding {
            code: DiffFindingCode::RemovedWeakOrUniqueSymbol,
            severity: DiffSeverity::Info,
            fail_policy: None,
            triggered_failure: false,
            artifact: Some(artifact_label.to_string()),
            binary_path: Some(new_bin.path.clone()),
            subject: Some(format!("{weak_removed} weak/unique symbol(s)")),
            message: format!(
                "{weak_removed} weak or STB_GNU_UNIQUE symbol(s) no longer materialized in .dynsym"
            ),
        });
    }

    let added_count = new_exports
        .keys()
        .filter(|k| !old_exports.contains_key(*k))
        .count();
    if added_count > 0 {
        findings.push(DiffFinding {
            code: DiffFindingCode::AddedExportedSymbols,
            severity: DiffSeverity::Info,
            fail_policy: None,
            triggered_failure: false,
            artifact: Some(artifact_label.to_string()),
            binary_path: Some(new_bin.path.clone()),
            subject: Some(format!("{added_count} added symbol(s)")),
            message: format!("added {added_count} exported symbol(s)"),
        });
    }

    if old_bin.elf.needed != new_bin.elf.needed {
        findings.push(DiffFinding {
            code: DiffFindingCode::NeededDependenciesChanged,
            severity: DiffSeverity::Info,
            fail_policy: None,
            triggered_failure: false,
            artifact: Some(artifact_label.to_string()),
            binary_path: Some(new_bin.path.clone()),
            subject: None,
            message: format!(
                "DT_NEEDED changed from {:?} to {:?}",
                old_bin.elf.needed, new_bin.elf.needed
            ),
        });
    }
}

fn forward_wheel_policy_findings(ev: &WheelPolicyEvaluation, out: &mut Vec<DiffFinding>) {
    for ad in &ev.archive_diagnostics {
        let (sev, fp) = match ad.code {
            WheelDiagnosticCode::MissingRecordFile
            | WheelDiagnosticCode::MissingWheelMetadata
            | WheelDiagnosticCode::WheelTagMetadataMismatch
            | WheelDiagnosticCode::UnlistedBinaryNotInRecord
            | WheelDiagnosticCode::MissingFileListedInRecord
            | WheelDiagnosticCode::RecordHashMismatch
            | WheelDiagnosticCode::RecordSizeMismatch
            | WheelDiagnosticCode::MalformedRecordEntry => {
                (DiffSeverity::Error, Some(FailPolicy::BrokenWheel))
            }
            WheelDiagnosticCode::MissingDistMetadata
            | WheelDiagnosticCode::UnlistedFileNotInRecord => (DiffSeverity::Warn, None),
        };
        out.push(DiffFinding {
            code: DiffFindingCode::PolicyOrArchiveViolation,
            severity: sev,
            fail_policy: fp,
            triggered_failure: false,
            artifact: Some(ev.filename.clone()),
            binary_path: ad.entry_path.clone(),
            subject: Some(format!("{:?}", ad.code)),
            message: ad.message.clone(),
        });
    }

    for pf in &ev.findings {
        out.push(map_policy_finding(&ev.filename, pf));
    }
}

fn map_policy_finding(artifact_name: &str, pf: &PolicyFinding) -> DiffFinding {
    let sev = match pf.severity {
        PolicySeverity::Info => DiffSeverity::Info,
        PolicySeverity::Warn => DiffSeverity::Warn,
        PolicySeverity::Error => DiffSeverity::Error,
    };
    let fp = match pf.code {
        PolicyFindingCode::TagExceedsCalculatedFloor
        | PolicyFindingCode::InsecureCwdRpathSegment
        | PolicyFindingCode::ArchMismatchInNeeded
        | PolicyFindingCode::MissingSymbolInVendoredLib => Some(FailPolicy::BrokenWheel),
        PolicyFindingCode::UndeclaredExternalDependency
        | PolicyFindingCode::BrokenTransitiveRunpath
        | PolicyFindingCode::MissingExactNeededFilename
        | PolicyFindingCode::PathInDtNeeded
        | PolicyFindingCode::BlacklistedPolicySymbol => Some(FailPolicy::UnvendoredDep),
        PolicyFindingCode::Abi3Violation => Some(FailPolicy::Abi3Violation),
        PolicyFindingCode::ConservativeDeclaredTag
        | PolicyFindingCode::ExtensionVisibilityLeak
        | PolicyFindingCode::EscapingOriginRpath
        | PolicyFindingCode::AbsoluteBuildRpathLeak
        | PolicyFindingCode::UnknownDynamicRpathToken
        | PolicyFindingCode::UnknownDynamicFilter => None,
    };

    DiffFinding {
        code: DiffFindingCode::PolicyOrArchiveViolation,
        severity: sev,
        fail_policy: fp,
        triggered_failure: false,
        artifact: Some(artifact_name.to_string()),
        binary_path: pf.binary_path.clone(),
        subject: pf.subject.clone(),
        message: pf.message.clone(),
    }
}

#[allow(clippy::too_many_arguments)]
fn finalize_report(
    has_baseline: bool,
    package: Option<String>,
    baseline_version: Option<String>,
    candidate_version: Option<String>,
    baseline_wheel_count: usize,
    candidate_wheel_count: usize,
    comparisons: Vec<WheelPairSummary>,
    mut findings: Vec<DiffFinding>,
    unverified_runtime_dimensions: Vec<String>,
    fail_policies: &BTreeSet<FailPolicy>,
) -> GateReport {
    let mut any_failed = false;
    for f in &mut findings {
        if f.severity == DiffSeverity::Error {
            if let Some(fp) = f.fail_policy {
                if fail_policies.contains(&fp) {
                    f.triggered_failure = true;
                    any_failed = true;
                }
            }
        }
    }

    let verdict = if any_failed {
        GateVerdict::RegressionDetected
    } else if has_baseline {
        GateVerdict::Compatible
    } else {
        GateVerdict::StandaloneOk
    };

    GateReport {
        schema_version: REPORT_SCHEMA_VERSION,
        tool_version: env!("CARGO_PKG_VERSION").to_string(),
        verdict,
        package,
        baseline_version,
        candidate_version,
        baseline_wheel_count,
        candidate_wheel_count,
        comparisons,
        findings,
        unverified_runtime_dimensions,
    }
}

fn normalize_extension_module_stem(path: &str) -> String {
    let no_so = path.strip_suffix(".so").unwrap_or(path);
    let no_abi3 = no_so.strip_suffix(".abi3").unwrap_or(no_so);
    for marker in [".cpython-", ".pypy"] {
        if let Some((stem, _)) = no_abi3.split_once(marker) {
            return stem.to_string();
        }
    }
    no_abi3.to_string()
}

/// Strip `auditwheel` `-<8hex>` hash suffix and trailing `.so*` version numbers (`pyzmq.libs/libzmq-7b073b3d.so.5.2.5` -> `pyzmq.libs/libzmq`).
pub fn normalize_vendored_lib_stem(path: &str) -> String {
    let base = if let Some((before_so, _)) = path.split_once(".so") {
        before_so
    } else {
        path
    };
    if let Some((prefix, tail)) = base.rsplit_once('-') {
        if tail.len() >= 8 && tail.bytes().all(|b| b.is_ascii_hexdigit()) {
            return prefix.to_string();
        }
    }
    base.to_string()
}

fn compute_symbol_version_delta(
    old_bin: &EvaluatedBinary,
    new_bin: &EvaluatedBinary,
) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let all_keys: BTreeSet<&String> = old_bin
        .max_symbol_versions
        .keys()
        .chain(new_bin.max_symbol_versions.keys())
        .collect();

    for key in all_keys {
        let ov = old_bin.max_symbol_versions.get(key);
        let nv = new_bin.max_symbol_versions.get(key);
        if ov != nv {
            let parse_nums = |s: &str| -> Vec<u32> {
                s.split_once('_')
                    .map_or("", |(_, r)| r)
                    .split('.')
                    .map(|p| p.parse::<u32>().unwrap_or(0))
                    .collect()
            };
            let changed_dir = match (ov, nv) {
                (Some(o), Some(n)) => {
                    let cmp = compare_dotted_ints(&parse_nums(n), &parse_nums(o));
                    if cmp.is_gt() {
                        format!("{o} -> {n} (raised)")
                    } else {
                        format!("{o} -> {n} (lowered)")
                    }
                }
                (None, Some(n)) => format!("none -> {n} (added)"),
                (Some(o), None) => format!("{o} -> none (removed)"),
                (None, None) => continue,
            };
            out.insert(key.clone(), changed_dir);
        }
    }
    out
}

fn format_sym_ver(name: &str, ver: Option<&str>, is_default: bool) -> String {
    match ver {
        Some(v) if is_default => format!("{name}@@{v}"),
        Some(v) => format!("{name}@{v}"),
        None => name.to_string(),
    }
}

fn format_culprits(cs: &[binvet_policy::ConstrainingSymbol]) -> String {
    if cs.is_empty() {
        return String::new();
    }
    let items: Vec<String> = cs
        .iter()
        .take(4)
        .map(|c| match &c.symbol {
            Some(sym) => format!("{}@{} ({})", sym, c.version_tag, c.binary_path),
            None => format!("{} in {} ({})", c.version_tag, c.library, c.binary_path),
        })
        .collect();
    format!(" [culprits: {}]", items.join(", "))
}
