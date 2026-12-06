//! Release-matrix comparison (`PEP 427` / `PEP 600` / `abi3` subsumption / multi-variant pairing).

use std::collections::{BTreeMap, BTreeSet};

use binvet_policy::{parse_cpython_tag_floor, ParsedPlatformTag, PolicyCatalog};

use crate::model::{
    DiffFinding, DiffFindingCode, DiffSeverity, FailPolicy, ReleaseWheelDescriptor,
};
use crate::pep440::requires_python_allows_py3;

/// Normalized OS / libc / CPU platform bucket for release matrix coverage.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PlatformBucket {
    /// `manylinux*_<arch>`.
    LinuxGlibc(String),
    /// `musllinux*_<arch>`.
    LinuxMusl(String),
    /// Non-portable `linux_<arch>`.
    LinuxGeneric(String),
    /// `win32` / `win_amd64` / `win_arm64`.
    Windows(String),
    /// `macosx_*_<arch>` (`universal2` expands to both `x86_64` and `arm64`).
    MacOs(String),
    /// Pure-Python `any`.
    PureAny,
}

impl PlatformBucket {
    /// Human-readable label for matrix reports.
    pub fn display_name(&self) -> String {
        match self {
            Self::LinuxGlibc(a) => format!("linux-glibc/{a}"),
            Self::LinuxMusl(a) => format!("linux-musl/{a}"),
            Self::LinuxGeneric(a) => format!("linux-generic/{a}"),
            Self::Windows(a) => format!("windows/{a}"),
            Self::MacOs(a) => format!("macos/{a}"),
            Self::PureAny => "pure-python/any".to_string(),
        }
    }
}

#[derive(Debug, Clone)]
struct MatrixSlotEntry {
    wheel_idx: usize,
    filename: String,
    py_minor: Option<u32>,
    is_abi3: bool,
    is_py3_generic: bool,
    linux_prio: Option<i32>,
    linux_canonical: Option<String>,
    macos_ver: Option<(u32, u32)>,
}

/// Compare full release wheel matrices (`baseline` vs `candidate`), including non-ELF platforms.
pub fn compare_release_matrices(
    baseline: &[ReleaseWheelDescriptor],
    candidate: &[ReleaseWheelDescriptor],
    candidate_requires_python: Option<&str>,
    catalog: &PolicyCatalog,
) -> Vec<DiffFinding> {
    if baseline.is_empty() {
        return Vec::new();
    }

    let base_map = index_by_bucket(baseline, catalog);
    let cand_map = index_by_bucket(candidate, catalog);
    let mut findings = Vec::new();
    let mut emitted_floor_wheels: BTreeSet<String> = BTreeSet::new();

    for (bucket, base_entries) in &base_map {
        if *bucket == PlatformBucket::PureAny {
            continue;
        }
        let Some(cand_entries) = cand_map.get(bucket) else {
            findings.push(DiffFinding {
                code: DiffFindingCode::DroppedPlatformWheel,
                severity: DiffSeverity::Error,
                fail_policy: Some(FailPolicy::MatrixDrop),
                triggered_failure: false,
                artifact: base_entries.first().map(|e| e.filename.clone()),
                binary_path: None,
                subject: Some(bucket.display_name()),
                message: format!(
                    "release dropped all wheels for platform '{}' (previously provided by '{}')",
                    bucket.display_name(),
                    base_entries
                        .first()
                        .map_or("<unknown>", |e| e.filename.as_str())
                ),
            });
            continue;
        };

        // 1. Check CPython minor version coverage with `abi3` subsumption (`cp38`..=`cp315`).
        let explicit_base_minors: BTreeSet<u32> = base_entries
            .iter()
            .filter(|e| !e.is_abi3 && !e.is_py3_generic)
            .filter_map(|e| e.py_minor)
            .collect();
        let base_abi3_min: Option<u32> = base_entries
            .iter()
            .filter(|e| e.is_abi3)
            .filter_map(|e| e.py_minor)
            .min();

        let mut check_minors = explicit_base_minors;
        if let Some(m0) = base_abi3_min {
            for m in m0..=15 {
                let _ = check_minors.insert(m);
            }
        }

        for minor in check_minors {
            let covered_in_cand = cand_entries.iter().any(|e| covers_cpython_minor(e, minor));
            if !covered_in_cand {
                if requires_python_allows_py3(candidate_requires_python, minor) {
                    findings.push(DiffFinding {
                        code: DiffFindingCode::MissingWheelForSupportedPython,
                        severity: DiffSeverity::Error,
                        fail_policy: Some(FailPolicy::MatrixDrop),
                        triggered_failure: false,
                        artifact: None,
                        binary_path: None,
                        subject: Some(format!("cp3{minor} on {}", bucket.display_name())),
                        message: format!(
                            "missing wheel for Python 3.{minor} on '{}' while Requires-Python ({}) still permits 3.{minor}",
                            bucket.display_name(),
                            candidate_requires_python.unwrap_or("unspecified")
                        ),
                    });
                } else {
                    findings.push(DiffFinding {
                        code: DiffFindingCode::IntentionalPythonFloorBump,
                        severity: DiffSeverity::Info,
                        fail_policy: None,
                        triggered_failure: false,
                        artifact: None,
                        binary_path: None,
                        subject: Some(format!("cp3{minor} on {}", bucket.display_name())),
                        message: format!(
                            "dropped Python 3.{minor} wheel on '{}' matching updated Requires-Python ({})",
                            bucket.display_name(),
                            candidate_requires_python.unwrap_or(">=3.x")
                        ),
                    });
                }
            }
        }

        // 2. Check minimum declared floor across variants in this bucket (Linux `manylinux` & macOS `macosx_*`).
        match bucket {
            PlatformBucket::LinuxGlibc(_) | PlatformBucket::LinuxMusl(_) => {
                // Compare broadest compatibility (highest `priority`) available in baseline vs candidate.
                let best_base = base_entries
                    .iter()
                    .filter_map(|e| e.linux_prio.map(|p| (p, e)))
                    .max_by_key(|(p, _)| *p);
                let best_cand = cand_entries
                    .iter()
                    .filter_map(|e| e.linux_prio.map(|p| (p, e)))
                    .max_by_key(|(p, _)| *p);

                if let (Some((bp, be)), Some((cp, ce))) = (best_base, best_cand) {
                    if cp < bp && emitted_floor_wheels.insert(ce.filename.clone()) {
                        let b_tag = be.linux_canonical.as_deref().unwrap_or("manylinux");
                        let c_tag = ce.linux_canonical.as_deref().unwrap_or("manylinux");
                        findings.push(DiffFinding {
                            code: DiffFindingCode::DeclaredTagFloorRaised,
                            severity: DiffSeverity::Error,
                            fail_policy: Some(FailPolicy::FloorBump),
                            triggered_failure: false,
                            artifact: Some(ce.filename.clone()),
                            binary_path: None,
                            subject: Some(format!("{b_tag} -> {c_tag}")),
                            message: format!(
                                "published Linux tag floor on '{}' rose from '{}' to '{}'",
                                bucket.display_name(),
                                b_tag,
                                c_tag
                            ),
                        });
                    }
                }
            }
            PlatformBucket::MacOs(_) => {
                let min_base = base_entries.iter().filter_map(|e| e.macos_ver).min();
                let min_cand = cand_entries
                    .iter()
                    .filter_map(|e| e.macos_ver.map(|v| (v, &e.filename)))
                    .min_by_key(|(v, _)| *v);
                if let (Some(bv), Some((cv, cfile))) = (min_base, min_cand) {
                    if cv > bv {
                        findings.push(DiffFinding {
                            code: DiffFindingCode::MacOsDeploymentTargetRaised,
                            severity: DiffSeverity::Error,
                            fail_policy: Some(FailPolicy::FloorBump),
                            triggered_failure: false,
                            artifact: Some(cfile.clone()),
                            binary_path: None,
                            subject: Some(format!(
                                "macosx_{}_{} -> macosx_{}_{}",
                                bv.0, bv.1, cv.0, cv.1
                            )),
                            message: format!(
                                "macOS minimum deployment target on '{}' rose from {}.{} to {}.{}",
                                bucket.display_name(),
                                bv.0,
                                bv.1,
                                cv.0,
                                cv.1
                            ),
                        });
                    }
                }
            }
            _ => {}
        }
    }

    findings
}

/// Select the best matching baseline wheel index for each candidate Linux wheel (`(cand_idx, Option<base_idx>)`).
pub fn pair_linux_wheels(
    baseline: &[ReleaseWheelDescriptor],
    candidate: &[ReleaseWheelDescriptor],
    catalog: &PolicyCatalog,
) -> Vec<(usize, Option<usize>)> {
    let base_map = index_by_bucket(baseline, catalog);
    let cand_map = index_by_bucket(candidate, catalog);

    let mut pairs: BTreeMap<usize, Option<usize>> = BTreeMap::new();
    for (bucket, cand_entries) in &cand_map {
        if !matches!(
            bucket,
            PlatformBucket::LinuxGlibc(_)
                | PlatformBucket::LinuxMusl(_)
                | PlatformBucket::LinuxGeneric(_)
        ) {
            continue;
        }
        let base_list = base_map.get(bucket);
        for ce in cand_entries {
            if pairs.contains_key(&ce.wheel_idx) {
                continue;
            }
            let matched = base_list.and_then(|bl| {
                // Prefer baseline entry covering the same Python minor AND having highest compatibility priority (`2_17` over `2_28`).
                bl.iter()
                    .filter(|be| python_slots_overlap(be, ce))
                    .max_by_key(|be| be.linux_prio.unwrap_or(0))
                    .or_else(|| bl.iter().max_by_key(|be| be.linux_prio.unwrap_or(0)))
                    .map(|be| be.wheel_idx)
            });
            pairs.insert(ce.wheel_idx, matched);
        }
    }

    pairs.into_iter().collect()
}

fn covers_cpython_minor(entry: &MatrixSlotEntry, minor: u32) -> bool {
    if entry.is_py3_generic {
        return true;
    }
    match (entry.is_abi3, entry.py_minor) {
        (true, Some(m0)) => minor >= m0,
        (false, Some(m)) => minor == m,
        _ => false,
    }
}

fn python_slots_overlap(a: &MatrixSlotEntry, b: &MatrixSlotEntry) -> bool {
    if a.is_py3_generic || b.is_py3_generic {
        return true;
    }
    match ((a.is_abi3, a.py_minor), (b.is_abi3, b.py_minor)) {
        ((false, Some(ma)), (false, Some(mb))) => ma == mb,
        ((true, Some(ma)), (false, Some(mb))) => mb >= ma,
        ((false, Some(ma)), (true, Some(mb))) => ma >= mb,
        ((true, Some(_)), (true, Some(_))) => true,
        _ => true,
    }
}

fn index_by_bucket(
    wheels: &[ReleaseWheelDescriptor],
    catalog: &PolicyCatalog,
) -> BTreeMap<PlatformBucket, Vec<MatrixSlotEntry>> {
    let mut map: BTreeMap<PlatformBucket, Vec<MatrixSlotEntry>> = BTreeMap::new();

    for (w_idx, desc) in wheels.iter().enumerate() {
        for tag in &desc.wheel.tags {
            let py_minor = parse_cpython_tag_floor(&tag.python_tag).map(|(_, min)| min);
            let is_abi3 = tag.abi_tag == "abi3";
            let is_py3_generic = tag.python_tag == "py3" && tag.abi_tag == "none";
            let parsed_plat = ParsedPlatformTag::parse(&tag.platform_tag);

            match parsed_plat {
                ParsedPlatformTag::Manylinux {
                    base_policy, arch, ..
                } => {
                    let prio = catalog
                        .find_manylinux(&base_policy)
                        .map_or(50, |p| p.priority);
                    push_slot(
                        &mut map,
                        PlatformBucket::LinuxGlibc(arch.clone()),
                        MatrixSlotEntry {
                            wheel_idx: w_idx,
                            filename: desc.wheel.filename.clone(),
                            py_minor,
                            is_abi3,
                            is_py3_generic,
                            linux_prio: Some(prio),
                            linux_canonical: Some(format!("{base_policy}_{arch}")),
                            macos_ver: None,
                        },
                    );
                }
                ParsedPlatformTag::Musllinux {
                    base_policy, arch, ..
                } => {
                    let prio = catalog
                        .find_musllinux(&base_policy)
                        .map_or(50, |p| p.priority);
                    push_slot(
                        &mut map,
                        PlatformBucket::LinuxMusl(arch.clone()),
                        MatrixSlotEntry {
                            wheel_idx: w_idx,
                            filename: desc.wheel.filename.clone(),
                            py_minor,
                            is_abi3,
                            is_py3_generic,
                            linux_prio: Some(prio),
                            linux_canonical: Some(format!("{base_policy}_{arch}")),
                            macos_ver: None,
                        },
                    );
                }
                ParsedPlatformTag::GenericLinux { arch } => {
                    push_slot(
                        &mut map,
                        PlatformBucket::LinuxGeneric(arch.clone()),
                        MatrixSlotEntry {
                            wheel_idx: w_idx,
                            filename: desc.wheel.filename.clone(),
                            py_minor,
                            is_abi3,
                            is_py3_generic,
                            linux_prio: Some(0),
                            linux_canonical: Some(format!("linux_{arch}")),
                            macos_ver: None,
                        },
                    );
                }
                ParsedPlatformTag::Windows { arch, .. } => {
                    push_slot(
                        &mut map,
                        PlatformBucket::Windows(arch),
                        MatrixSlotEntry {
                            wheel_idx: w_idx,
                            filename: desc.wheel.filename.clone(),
                            py_minor,
                            is_abi3,
                            is_py3_generic,
                            linux_prio: None,
                            linux_canonical: None,
                            macos_ver: None,
                        },
                    );
                }
                ParsedPlatformTag::MacOs {
                    major, minor, arch, ..
                } => {
                    let arch_ref = arch.as_str();
                    let arches: &[&str] = if arch == "universal2" {
                        &["x86_64", "arm64"]
                    } else {
                        std::slice::from_ref(&arch_ref)
                    };
                    for &a in arches {
                        push_slot(
                            &mut map,
                            PlatformBucket::MacOs(a.to_string()),
                            MatrixSlotEntry {
                                wheel_idx: w_idx,
                                filename: desc.wheel.filename.clone(),
                                py_minor,
                                is_abi3,
                                is_py3_generic,
                                linux_prio: None,
                                linux_canonical: None,
                                macos_ver: Some((major, minor)),
                            },
                        );
                    }
                }
                ParsedPlatformTag::Any => {
                    push_slot(
                        &mut map,
                        PlatformBucket::PureAny,
                        MatrixSlotEntry {
                            wheel_idx: w_idx,
                            filename: desc.wheel.filename.clone(),
                            py_minor,
                            is_abi3,
                            is_py3_generic: true,
                            linux_prio: None,
                            linux_canonical: None,
                            macos_ver: None,
                        },
                    );
                }
                ParsedPlatformTag::Other { .. } => {}
            }
        }
    }

    // Deduplicate multi-tag entries within the same wheel keeping highest Linux priority / lowest macOS target!
    for list in map.values_mut() {
        let mut dedup: BTreeMap<(usize, Option<u32>, bool), MatrixSlotEntry> = BTreeMap::new();
        for item in list.drain(..) {
            let key = (item.wheel_idx, item.py_minor, item.is_abi3);
            let replace = match dedup.get(&key) {
                None => true,
                Some(curr) => {
                    let better_linux = item.linux_prio > curr.linux_prio;
                    let better_mac = match (item.macos_ver, curr.macos_ver) {
                        (Some(iv), Some(cv)) => iv < cv,
                        _ => false,
                    };
                    better_linux || better_mac
                }
            };
            if replace {
                dedup.insert(key, item);
            }
        }
        *list = dedup.into_values().collect();
    }

    map
}

fn push_slot(
    map: &mut BTreeMap<PlatformBucket, Vec<MatrixSlotEntry>>,
    bucket: PlatformBucket,
    entry: MatrixSlotEntry,
) {
    map.entry(bucket).or_default().push(entry);
}
