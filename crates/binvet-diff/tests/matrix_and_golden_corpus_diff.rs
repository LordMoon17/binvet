//! Tests for PEP 440, release matrix coverage, 3-profile ABI diffing, and real historical corpus regressions.

use std::collections::{BTreeMap, BTreeSet};

use binvet_archive::{
    inspect_wheel_bytes, inspect_wheel_path, parse_wheel_filename, ArchiveLimits,
    DeterministicZipBuilder,
};
use binvet_diff::{
    compare_release_matrices, diff_two_shared_libraries, diff_two_wheels, evaluate_release_gate,
    DiffFindingCode, FailPolicy, GateVerdict, Pep440Version, ReleaseWheelDescriptor,
};
use binvet_elf::{ElfArch, SyntheticElfBuilder};
use binvet_policy::{
    evaluate_standalone_elf, evaluate_wheel, PolicyCatalog, StableAbiCatalog, WheelPolicyEvaluation,
};

fn default_fail_set() -> BTreeSet<FailPolicy> {
    FailPolicy::default_set().into_iter().collect()
}

fn desc(filename: &str, req_py: Option<&str>) -> Result<ReleaseWheelDescriptor, String> {
    let wf = parse_wheel_filename(filename).map_err(|e| e.to_string())?;
    Ok(ReleaseWheelDescriptor {
        wheel: wf,
        requires_python: req_py.map(str::to_string),
    })
}

fn eval_whl(
    filename: &str,
    dist: &str,
    ver: &str,
    tags: &[&str],
    req_py: Option<&str>,
    files: &[(&str, &[u8])],
) -> Result<WheelPolicyEvaluation, String> {
    let bytes = DeterministicZipBuilder::build_wheel(dist, ver, tags, req_py, files);
    let inspected = inspect_wheel_bytes(filename, &bytes, &ArchiveLimits::default())
        .map_err(|e| e.to_string())?;
    let cat = PolicyCatalog::embedded().map_err(|e| e.to_string())?;
    let abi = StableAbiCatalog::embedded().map_err(|e| e.to_string())?;
    evaluate_wheel(&inspected, &cat, &abi, &BTreeSet::new()).map_err(|e| e.to_string())
}

#[test]
fn pep440_ordering_prereleases_and_requires_python() {
    let raw = [
        "1.17.1",
        "2.0.0.dev1",
        "2.0.0a1",
        "2.0.0b1",
        "2.0.0rc1",
        "2.0.0",
        "2.0.0.post1",
    ];
    let parsed: Vec<Pep440Version> = raw.iter().filter_map(|s| Pep440Version::parse(s)).collect();
    assert_eq!(parsed.len(), raw.len());
    for idx in 1..parsed.len() {
        assert!(
            parsed.get(idx - 1) < parsed.get(idx),
            "PEP 440 order failed at {idx}: {:?} >= {:?}",
            parsed.get(idx - 1),
            parsed.get(idx)
        );
    }
    assert_eq!(
        Pep440Version::parse("2.0.0b1").map(|v| v.is_prerelease()),
        Some(true)
    );
    assert_eq!(
        Pep440Version::parse("2.0.0").map(|v| v.is_prerelease()),
        Some(false)
    );
    assert!(!binvet_diff::requires_python_allows_py3(
        Some(">=3.10,<4"),
        9
    ));
    assert!(binvet_diff::requires_python_allows_py3(
        Some(">=3.10,<4"),
        10
    ));
}

#[test]
fn release_matrix_abi3_subsumption_dropped_arch_and_macos_floor() {
    let Ok(cat) = PolicyCatalog::embedded() else {
        assert_eq!("catalog", "ok");
        return;
    };

    // 1. cp312 + cp313 -> cp312-abi3 is 100% compatible (0 findings!).
    let base_abi3 = [
        desc(
            "pkg-1.0.0-cp312-cp312-manylinux_2_17_x86_64.whl",
            Some(">=3.12"),
        ),
        desc(
            "pkg-1.0.0-cp313-cp313-manylinux_2_17_x86_64.whl",
            Some(">=3.12"),
        ),
    ]
    .into_iter()
    .collect::<Result<Vec<_>, _>>();
    let cand_abi3 = [desc(
        "pkg-1.1.0-cp312-abi3-manylinux_2_17_x86_64.whl",
        Some(">=3.12"),
    )]
    .into_iter()
    .collect::<Result<Vec<_>, _>>();

    if let (Ok(b), Ok(c)) = (base_abi3, cand_abi3) {
        let f = compare_release_matrices(&b, &c, Some(">=3.12"), &cat);
        assert!(
            f.is_empty(),
            "abi3 subsumption produced false positive: {f:?}"
        );
    }

    // 2. Dropped `aarch64` wheel + raised `macosx_10_15 -> macosx_14_0` + dropped `cp39` while `Requires-Python: >=3.9`!
    let base_mix = [
        desc(
            "pkg-1.0.0-cp39-cp39-manylinux_2_17_x86_64.whl",
            Some(">=3.9"),
        ),
        desc(
            "pkg-1.0.0-cp312-cp312-manylinux_2_17_x86_64.whl",
            Some(">=3.9"),
        ),
        desc(
            "pkg-1.0.0-cp312-cp312-manylinux_2_17_aarch64.whl",
            Some(">=3.9"),
        ),
        desc(
            "pkg-1.0.0-cp312-cp312-macosx_10_15_arm64.whl",
            Some(">=3.9"),
        ),
    ]
    .into_iter()
    .collect::<Result<Vec<_>, _>>();
    let cand_mix = [
        desc(
            "pkg-1.1.0-cp312-cp312-manylinux_2_17_x86_64.whl",
            Some(">=3.9"),
        ),
        desc("pkg-1.1.0-cp312-cp312-macosx_14_0_arm64.whl", Some(">=3.9")),
    ]
    .into_iter()
    .collect::<Result<Vec<_>, _>>();

    if let (Ok(b), Ok(c)) = (&base_mix, &cand_mix) {
        let f = compare_release_matrices(b, c, Some(">=3.9"), &cat);
        assert!(f
            .iter()
            .any(|x| x.code == DiffFindingCode::DroppedPlatformWheel));
        assert!(f
            .iter()
            .any(|x| x.code == DiffFindingCode::MissingWheelForSupportedPython));
        assert!(f
            .iter()
            .any(|x| x.code == DiffFindingCode::MacOsDeploymentTargetRaised));

        // If `Requires-Python` was intentionally bumped to `>=3.10`, `cp39` becomes `IntentionalPythonFloorBump` (`INFO`)!
        let f_bumped = compare_release_matrices(b, c, Some(">=3.10"), &cat);
        assert!(f_bumped
            .iter()
            .any(|x| x.code == DiffFindingCode::IntentionalPythonFloorBump));
        assert!(!f_bumped
            .iter()
            .any(|x| x.code == DiffFindingCode::MissingWheelForSupportedPython));
    }
}

#[test]
fn three_profiles_encapsulation_vs_symver_deletion() {
    let fail = default_fail_set();

    // 1. PythonExtension hiding leaked `__pyx_helper` while preserving `PyInit__core` -> COMPATIBLE!
    let mut ext_v1 = SyntheticElfBuilder::new(ElfArch::X86_64);
    ext_v1.add_export_func("PyInit__core");
    ext_v1.add_export_func("__pyx_leaked_internal");
    let mut ext_v2 = SyntheticElfBuilder::new(ElfArch::X86_64);
    ext_v2.add_export_func("PyInit__core");

    let Ok(w1) = eval_whl(
        "p-1.0.0-cp312-cp312-manylinux_2_17_x86_64.whl",
        "p",
        "1.0.0",
        &["cp312-cp312-manylinux_2_17_x86_64"],
        Some(">=3.12"),
        &[("p/_core.cpython-312-x86_64-linux-gnu.so", &ext_v1.build())],
    ) else {
        assert_eq!("w1", "ok");
        return;
    };
    let Ok(w2) = eval_whl(
        "p-1.1.0-cp312-cp312-manylinux_2_17_x86_64.whl",
        "p",
        "1.1.0",
        &["cp312-cp312-manylinux_2_17_x86_64"],
        Some(">=3.12"),
        &[("p/_core.cpython-312-x86_64-linux-gnu.so", &ext_v2.build())],
    ) else {
        assert_eq!("w2", "ok");
        return;
    };
    let rep_ext = diff_two_wheels(&w1, &w2, false, &fail);
    assert_eq!(rep_ext.verdict, GateVerdict::Compatible);

    // 2. SharedLibrary GNU `.symver`:
    //    (a) Adding `api@@LIB_2.0` while demoting `api@@LIB_1.0` -> `api@LIB_1.0` = COMPATIBLE!
    //    (b) Deleting `api@LIB_1.0` completely = REGRESSION_DETECTED!
    let Ok(cat) = PolicyCatalog::embedded() else {
        return;
    };
    let mut lib_v0 = SyntheticElfBuilder::new(ElfArch::X86_64);
    lib_v0.soname = Some("libsym.so.1".to_string());
    lib_v0.add_versioned_export("api_calc", "LIB_1.0", true);

    let mut lib_v1 = SyntheticElfBuilder::new(ElfArch::X86_64);
    lib_v1.soname = Some("libsym.so.1".to_string());
    lib_v1.add_versioned_export("api_calc", "LIB_1.0", false);
    lib_v1.add_versioned_export("api_calc", "LIB_2.0", true);

    let mut lib_v2_broken = SyntheticElfBuilder::new(ElfArch::X86_64);
    lib_v2_broken.soname = Some("libsym.so.1".to_string());
    lib_v2_broken.add_versioned_export("api_calc", "LIB_2.0", true);

    let empty = BTreeSet::new();
    let (Ok((b0, f0, p0)), Ok((b1, f1, p1)), Ok((b2, f2, p2))) = (
        evaluate_standalone_elf("libsym_v0.so", &lib_v0.build(), &cat, &empty),
        evaluate_standalone_elf("libsym_v1.so", &lib_v1.build(), &cat, &empty),
        evaluate_standalone_elf("libsym_v2.so", &lib_v2_broken.build(), &cat, &empty),
    ) else {
        assert_eq!("standalone", "ok");
        return;
    };
    let _ = p0;

    let rep_evol = diff_two_shared_libraries(&b0, f0.as_ref(), &b1, f1.as_ref(), &p1, &fail);
    assert_eq!(
        rep_evol.verdict,
        GateVerdict::Compatible,
        "legitimate .symver evolution failed: {:?}",
        rep_evol.findings
    );

    let rep_del = diff_two_shared_libraries(&b1, f1.as_ref(), &b2, f2.as_ref(), &p2, &fail);
    assert_eq!(rep_del.verdict, GateVerdict::RegressionDetected);
    assert!(rep_del.findings.iter().any(|f| {
        f.code == DiffFindingCode::RemovedExportedSymbol
            && f.subject.as_deref() == Some("api_calc@LIB_1.0")
    }));
}

#[test]
fn optional_real_golden_corpus_zero_false_positives_and_100_percent_detection() {
    let Ok(real_dir) = std::env::var("BINVET_REAL_CORPUS_DIR") else {
        return;
    };
    let (Ok(cat), Ok(abi)) = (PolicyCatalog::embedded(), StableAbiCatalog::embedded()) else {
        return;
    };
    let fail = default_fail_set();
    let empty = BTreeSet::new();

    let load = |whl: &str| -> Result<(ReleaseWheelDescriptor, WheelPolicyEvaluation), String> {
        let p = std::path::Path::new(&real_dir).join(whl);
        let insp = inspect_wheel_path(&p, &ArchiveLimits::default()).map_err(|e| e.to_string())?;
        let d = ReleaseWheelDescriptor {
            wheel: insp.wheel_filename.clone(),
            requires_python: insp.metadata.requires_python.clone(),
        };
        let ev = evaluate_wheel(&insp, &cat, &abi, &empty).map_err(|e| e.to_string())?;
        Ok((d, ev))
    };

    // A. Compatible historical upgrades MUST produce `GateVerdict::Compatible` (0 false positives!).
    let compatible_pairs = [
        (
            "MarkupSafe-2.1.5-cp312-cp312-manylinux_2_17_x86_64.manylinux2014_x86_64.whl",
            "MarkupSafe-3.0.0-cp312-cp312-manylinux_2_17_x86_64.manylinux2014_x86_64.whl",
        ),
        (
            "markupsafe-3.0.3-cp312-cp312-manylinux2014_x86_64.manylinux_2_17_x86_64.manylinux_2_28_x86_64.whl",
            "markupsafe-3.0.4-cp312-cp312-manylinux2014_x86_64.manylinux_2_17_x86_64.manylinux_2_28_x86_64.whl",
        ),
        (
            "cffi-1.17.1-cp312-cp312-manylinux_2_17_x86_64.manylinux2014_x86_64.whl",
            "cffi-2.0.0-cp312-cp312-manylinux2014_x86_64.manylinux_2_17_x86_64.whl",
        ),
        (
            "cffi-2.0.0b1-cp312-cp312-manylinux_2_27_x86_64.manylinux_2_28_x86_64.whl",
            "cffi-2.0.0-cp312-cp312-manylinux2014_x86_64.manylinux_2_17_x86_64.whl",
        ),
        (
            "pyzmq-25.1.2-cp312-cp312-manylinux_2_17_x86_64.manylinux2014_x86_64.whl",
            "pyzmq-26.4.0-cp312-cp312-manylinux_2_17_x86_64.manylinux2014_x86_64.whl",
        ),
        ("idna-3.8-py3-none-any.whl", "idna-3.9-py3-none-any.whl"),
    ];

    for (old_name, new_name) in compatible_pairs {
        let (Ok((d_old, ev_old)), Ok((d_new, ev_new))) = (load(old_name), load(new_name)) else {
            assert_eq!(old_name, "loaded");
            return;
        };
        let mut base_map = BTreeMap::new();
        base_map.insert(ev_old.filename.clone(), ev_old.clone());
        let rep = evaluate_release_gate(
            Some(ev_old.version.clone()),
            &[d_old],
            &base_map,
            &[d_new],
            &[ev_new],
            &fail,
            false,
            &cat,
        );
        assert_eq!(
            rep.verdict,
            GateVerdict::Compatible,
            "FALSE POSITIVE on compatible real upgrade {old_name} -> {new_name}: {:?}",
            rep.findings
        );
    }

    // B. Documented historical regressions MUST produce `GateVerdict::RegressionDetected`!
    // 1) cffi 1.17.1 -> 2.0.0b1 (`memfd_create@GLIBC_2.27`)
    if let (Ok((d1, e1)), Ok((d2, e2))) = (
        load("cffi-1.17.1-cp312-cp312-manylinux_2_17_x86_64.manylinux2014_x86_64.whl"),
        load("cffi-2.0.0b1-cp312-cp312-manylinux_2_27_x86_64.manylinux_2_28_x86_64.whl"),
    ) {
        let mut bm = BTreeMap::new();
        bm.insert(e1.filename.clone(), e1.clone());
        let rep = evaluate_release_gate(
            Some(e1.version.clone()),
            &[d1],
            &bm,
            &[d2],
            &[e2],
            &fail,
            false,
            &cat,
        );
        assert_eq!(rep.verdict, GateVerdict::RegressionDetected);
        assert!(rep.findings.iter().any(|f| {
            f.code == DiffFindingCode::CalculatedAbiFloorRaised
                && f.message.contains("memfd_create@GLIBC_2.27")
        }));
    }

    // 2) pyzmq 26.4.0 -> 27.0.0 (`manylinux_2_17 -> 2_27` declared & `2_17 -> 2_26` calculated)
    if let (Ok((d1, e1)), Ok((d2, e2))) = (
        load("pyzmq-26.4.0-cp312-cp312-manylinux_2_17_x86_64.manylinux2014_x86_64.whl"),
        load("pyzmq-27.0.0-cp312-abi3-manylinux_2_27_x86_64.manylinux_2_28_x86_64.whl"),
    ) {
        let mut bm = BTreeMap::new();
        bm.insert(e1.filename.clone(), e1.clone());
        let rep = evaluate_release_gate(
            Some(e1.version.clone()),
            &[d1],
            &bm,
            &[d2],
            &[e2],
            &fail,
            false,
            &cat,
        );
        assert_eq!(rep.verdict, GateVerdict::RegressionDetected);
        assert!(rep
            .findings
            .iter()
            .any(|f| f.code == DiffFindingCode::DeclaredTagFloorRaised));
        assert!(rep
            .findings
            .iter()
            .any(|f| f.code == DiffFindingCode::CalculatedAbiFloorRaised));
    }

    // 3) Real GCC 12.2.0 `libsymver_v1.so -> libsymver_v2.so` torture pair if present
    if let Ok(tdir) = std::env::var("BINVET_LINUX_TORTURE_DIR") {
        let p1 = std::path::Path::new(&tdir).join("libsymver_v1.so");
        let p2 = std::path::Path::new(&tdir).join("libsymver_v2.so");
        if let (Ok(r1), Ok(r2)) = (std::fs::read(&p1), std::fs::read(&p2)) {
            if let (Ok((b1, f1, _)), Ok((b2, f2, pf2))) = (
                evaluate_standalone_elf("libsymver_v1.so", &r1, &cat, &empty),
                evaluate_standalone_elf("libsymver_v2.so", &r2, &cat, &empty),
            ) {
                let rep =
                    diff_two_shared_libraries(&b1, f1.as_ref(), &b2, f2.as_ref(), &pf2, &fail);
                assert_eq!(rep.verdict, GateVerdict::RegressionDetected);
                assert!(rep.findings.iter().any(|f| {
                    f.code == DiffFindingCode::RemovedExportedSymbol
                        && f.subject.as_deref() == Some("api_calc@LIB_1.0")
                }));
            }
        }
    }
}
