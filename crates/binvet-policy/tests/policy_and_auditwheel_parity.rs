//! Tests for `dl-load.c` dependency resolution, `manylinux`/`musllinux`, `abi3`, and `auditwheel 6.8.2` parity.

use std::collections::BTreeSet;

use binvet_archive::{
    inspect_wheel_bytes, inspect_wheel_path, ArchiveLimits, DeterministicZipBuilder,
};
use binvet_elf::{ElfArch, SymbolBind, SyntheticElfBuilder};
use binvet_policy::{
    evaluate_wheel, DependencyCategory, DependencyStatusCode, PolicyCatalog, PolicyFindingCode,
    StableAbiCatalog,
};

fn eval_synthetic_wheel(
    filename: &str,
    dist: &str,
    ver: &str,
    tags: &[&str],
    files: &[(&str, &[u8])],
    allow_ext: &[&str],
) -> Result<binvet_policy::WheelPolicyEvaluation, String> {
    let whl_bytes = DeterministicZipBuilder::build_wheel(dist, ver, tags, Some(">=3.8"), files);
    let inspected = inspect_wheel_bytes(filename, &whl_bytes, &ArchiveLimits::default())
        .map_err(|e| e.to_string())?;
    let catalog = PolicyCatalog::embedded().map_err(|e| e.to_string())?;
    let stable_abi = StableAbiCatalog::embedded().map_err(|e| e.to_string())?;
    let ext_set: BTreeSet<String> = allow_ext.iter().map(|s| (*s).to_string()).collect();
    evaluate_wheel(&inspected, &catalog, &stable_abi, &ext_set).map_err(|e| e.to_string())
}

#[test]
fn dl_load_transitive_rpath_vs_nontransitive_runpath_and_precedence() {
    // 1. Transitive DT_RPATH: ext.so -> libB.so -> libC.so (libB has NO RPATH/RUNPATH; inherits ext's DT_RPATH).
    let mut ext_rpath = SyntheticElfBuilder::new(ElfArch::X86_64);
    ext_rpath.rpaths.push("$ORIGIN/../pkg.libs".to_string());
    ext_rpath.needed.push("libB.so.1".to_string());
    ext_rpath.add_export_func("PyInit__ext");

    let mut lib_b = SyntheticElfBuilder::new(ElfArch::X86_64);
    lib_b.soname = Some("libB.so.1".to_string());
    lib_b.needed.push("libC.so.1".to_string());
    lib_b.add_export_func("b_fn");

    let mut lib_c = SyntheticElfBuilder::new(ElfArch::X86_64);
    lib_c.soname = Some("libC.so.1".to_string());
    lib_c.add_export_func("c_fn");

    let b_bytes = lib_b.build();
    let c_bytes = lib_c.build();
    let Ok(ev_ok) = eval_synthetic_wheel(
        "pkg-1.0.0-cp312-cp312-manylinux_2_17_x86_64.whl",
        "pkg",
        "1.0.0",
        &["cp312-cp312-manylinux_2_17_x86_64"],
        &[
            (
                "pkg/_ext.cpython-312-x86_64-linux-gnu.so",
                &ext_rpath.build(),
            ),
            ("pkg.libs/libB.so.1", &b_bytes),
            ("pkg.libs/libC.so.1", &c_bytes),
        ],
        &[],
    ) else {
        assert_eq!("eval_synthetic_wheel", "ok");
        return;
    };
    assert!(
        !ev_ok
            .findings
            .iter()
            .any(|f| f.severity == binvet_policy::PolicySeverity::Error),
        "expected clean transitive DT_RPATH resolution, got {:?}",
        ev_ok.findings
    );
    let b_deps = ev_ok.binaries.get("pkg.libs/libB.so.1");
    assert_eq!(
        b_deps
            .and_then(|b| b.dependencies.first())
            .map(|d| (d.category, d.status)),
        Some((
            DependencyCategory::StaticallyResolved,
            DependencyStatusCode::StaticallyResolvedVendored
        ))
    );

    // 2. Non-transitive DT_RUNPATH: ext.so uses DT_RUNPATH instead of DT_RPATH -> libB fails to find libC!
    let mut ext_runpath = SyntheticElfBuilder::new(ElfArch::X86_64);
    ext_runpath
        .rpaths
        .push("$ORIGIN/../ignored.libs".to_string()); // Ignored because DT_RUNPATH is set!
    ext_runpath.runpaths.push("$ORIGIN/../pkg.libs".to_string());
    ext_runpath.needed.push("libB.so.1".to_string());
    ext_runpath.add_export_func("PyInit__ext");

    let Ok(ev_broken) = eval_synthetic_wheel(
        "pkg-1.0.0-cp312-cp312-manylinux_2_17_x86_64.whl",
        "pkg",
        "1.0.0",
        &["cp312-cp312-manylinux_2_17_x86_64"],
        &[
            (
                "pkg/_ext.cpython-312-x86_64-linux-gnu.so",
                &ext_runpath.build(),
            ),
            ("pkg.libs/libB.so.1", &b_bytes),
            ("pkg.libs/libC.so.1", &c_bytes),
        ],
        &[],
    ) else {
        assert_eq!("eval_synthetic_wheel", "ok");
        return;
    };
    assert!(
        ev_broken
            .findings
            .iter()
            .any(|f| f.code == PolicyFindingCode::BrokenTransitiveRunpath),
        "expected BrokenTransitiveRunpath, got {:?}",
        ev_broken.findings
    );
}

#[test]
fn cwd_rpath_missing_exact_filename_arch_mismatch_and_dynamic_tokens() {
    let mut ext = SyntheticElfBuilder::new(ElfArch::X86_64);
    ext.runpaths.push("$ORIGIN/:$ORIGIN/$LIB".to_string()); // Empty trailing/middle segment? Wait: "$ORIGIN/:$ORIGIN/$LIB" has no empty segment; "$ORIGIN::" DOES!
    ext.runpaths.clear();
    ext.runpaths.push("$ORIGIN::$ORIGIN/$LIB".to_string());
    ext.filters.push("libaux.so.1".to_string());
    ext.needed.push("libver.so.1".to_string());
    ext.needed.push("libarm.so.1".to_string());
    ext.needed.push("libcuda.so.1".to_string());
    ext.add_export_func("PyInit__ext");

    // `libver.so.1.2.3` has SONAME `libver.so.1`, stored under wrong filename without symlink.
    let mut lib_ver = SyntheticElfBuilder::new(ElfArch::X86_64);
    lib_ver.soname = Some("libver.so.1".to_string());
    lib_ver.add_export_func("ver_fn");

    // `libarm.so.1` exists at exact path `pkg/libarm.so.1` (`$ORIGIN`), but is AArch64!
    let mut lib_arm = SyntheticElfBuilder::new(ElfArch::Aarch64);
    lib_arm.soname = Some("libarm.so.1".to_string());
    lib_arm.add_export_func("arm_fn");

    let Ok(ev) = eval_synthetic_wheel(
        "pkg-1.0.0-cp312-cp312-manylinux_2_17_x86_64.whl",
        "pkg",
        "1.0.0",
        &["cp312-cp312-manylinux_2_17_x86_64"],
        &[
            ("pkg/_ext.cpython-312-x86_64-linux-gnu.so", &ext.build()),
            ("pkg/libver.so.1.2.3", &lib_ver.build()),
            ("pkg/libarm.so.1", &lib_arm.build()),
        ],
        &["libcuda.so.1"],
    ) else {
        assert_eq!("eval_synthetic_wheel", "ok");
        return;
    };

    let codes: BTreeSet<PolicyFindingCode> = ev.findings.iter().map(|f| f.code).collect();
    assert!(codes.contains(&PolicyFindingCode::InsecureCwdRpathSegment));
    assert!(codes.contains(&PolicyFindingCode::UnknownDynamicRpathToken));
    assert!(codes.contains(&PolicyFindingCode::UnknownDynamicFilter));
    assert!(codes.contains(&PolicyFindingCode::MissingExactNeededFilename));
    assert!(codes.contains(&PolicyFindingCode::ArchMismatchInNeeded));

    let ext_bin = ev.binaries.get("pkg/_ext.cpython-312-x86_64-linux-gnu.so");
    assert!(ext_bin.is_some_and(|b| {
        b.dependencies.iter().any(|d| {
            d.needed_name == "libcuda.so.1"
                && d.status == DependencyStatusCode::DeclaredAllowedExternal
        })
    }));
}

#[test]
fn calculated_floor_vs_declared_tag_and_weak_symbol_exemption() {
    // 1. Broken wheel: declares `manylinux_2_17_x86_64`, imports strong `memfd_create@GLIBC_2.27`.
    let mut broken = SyntheticElfBuilder::new(ElfArch::X86_64);
    broken.needed.push("libc.so.6".to_string());
    broken.add_export_func("PyInit__cffi");
    broken.add_import(
        "memfd_create",
        SymbolBind::Global,
        Some(("libc.so.6", "GLIBC_2.27", false)),
    );

    let Ok(ev_bad) = eval_synthetic_wheel(
        "cffi_demo-2.0.0-cp312-cp312-manylinux_2_17_x86_64.whl",
        "cffi_demo",
        "2.0.0",
        &["cp312-cp312-manylinux_2_17_x86_64"],
        &[(
            "cffi_demo/_cffi.cpython-312-x86_64-linux-gnu.so",
            &broken.build(),
        )],
        &[],
    ) else {
        assert_eq!("eval_synthetic_wheel", "ok");
        return;
    };
    assert_eq!(
        ev_bad
            .declared_linux_floor
            .as_ref()
            .map(|d| d.canonical_tag.as_str()),
        Some("manylinux_2_17_x86_64")
    );
    assert_eq!(
        ev_bad
            .calculated_abi_floor
            .as_ref()
            .map(|c| c.canonical_tag.as_str()),
        Some("manylinux_2_27_x86_64")
    );
    assert!(ev_bad
        .findings
        .iter()
        .any(|f| f.code == PolicyFindingCode::TagExceedsCalculatedFloor
            && f.message.contains("memfd_create@GLIBC_2.27")));

    // 2. Weak `getrandom@GLIBC_2.25` does NOT raise calculated floor above `manylinux_2_17_x86_64`!
    let mut weak_ok = SyntheticElfBuilder::new(ElfArch::X86_64);
    weak_ok.needed.push("libc.so.6".to_string());
    weak_ok.add_export_func("PyInit__rng");
    weak_ok.add_import(
        "memcpy",
        SymbolBind::Global,
        Some(("libc.so.6", "GLIBC_2.14", false)),
    );
    weak_ok.add_import(
        "getrandom",
        SymbolBind::Weak,
        Some(("libc.so.6", "GLIBC_2.25", true)),
    );
    let Ok(ev_weak) = eval_synthetic_wheel(
        "rng-1.0.0-cp312-cp312-manylinux_2_28_x86_64.whl",
        "rng",
        "1.0.0",
        &["cp312-cp312-manylinux_2_28_x86_64"],
        &[("rng/_rng.cpython-312-x86_64-linux-gnu.so", &weak_ok.build())],
        &[],
    ) else {
        assert_eq!("eval_synthetic_wheel", "ok");
        return;
    };
    assert_eq!(
        ev_weak
            .calculated_abi_floor
            .as_ref()
            .map(|c| c.canonical_tag.as_str()),
        Some("manylinux_2_17_x86_64")
    );
    assert!(ev_weak
        .findings
        .iter()
        .any(|f| f.code == PolicyFindingCode::ConservativeDeclaredTag));
}

#[test]
fn musllinux_soname_mapping_blacklist_and_abi3_checks() {
    // 1. Valid musllinux_1_2_aarch64 + abi3 (using `_Py_BuildValue_SizeT` abi_only symbol!).
    let mut musl_ok = SyntheticElfBuilder::new(ElfArch::Aarch64);
    musl_ok.needed.push("libc.musl-aarch64.so.1".to_string());
    musl_ok.needed.push("libz.so.1".to_string());
    musl_ok.add_export_func("PyInit__musl");
    musl_ok.add_import("_Py_BuildValue_SizeT", SymbolBind::Global, None);
    musl_ok.add_import("PyObject_GetAttrString", SymbolBind::Global, None);

    let Ok(ev_musl) = eval_synthetic_wheel(
        "mpkg-1.0.0-cp310-abi3-musllinux_1_2_aarch64.whl",
        "mpkg",
        "1.0.0",
        &["cp310-abi3-musllinux_1_2_aarch64"],
        &[("mpkg/_musl.abi3.so", &musl_ok.build())],
        &[],
    ) else {
        assert_eq!("eval_synthetic_wheel", "ok");
        return;
    };
    assert!(
        !ev_musl
            .findings
            .iter()
            .any(|f| f.severity == binvet_policy::PolicySeverity::Error),
        "unexpected musllinux/abi3 error: {:?}",
        ev_musl.findings
    );
    assert!(ev_musl
        .unverified_runtime_dimensions
        .iter()
        .any(|s| s.contains("UNKNOWN_MUSL_SYMBOL_VERSION_FLOOR")));

    // 2. Blacklisted `libz.so.1` private symbol `_tr_init` + `abi3` violations (`_PyLong_New` and `PyAIter_Check` on `cp38-abi3`).
    let mut musl_bad = SyntheticElfBuilder::new(ElfArch::X86_64);
    musl_bad.needed.push("libc.musl-x86_64.so.1".to_string());
    musl_bad.needed.push("libz.so.1".to_string());
    musl_bad.add_export_func("PyInit__bad");
    musl_bad.add_import("_tr_init", SymbolBind::Global, None);
    musl_bad.add_import("_PyLong_New", SymbolBind::Global, None);
    musl_bad.add_import("PyAIter_Check", SymbolBind::Global, None); // Added in 3.10 > cp38!

    let Ok(ev_bad) = eval_synthetic_wheel(
        "mpkg-1.0.0-cp38-abi3-musllinux_1_2_x86_64.whl",
        "mpkg",
        "1.0.0",
        &["cp38-abi3-musllinux_1_2_x86_64"],
        &[("mpkg/_bad.abi3.so", &musl_bad.build())],
        &[],
    ) else {
        assert_eq!("eval_synthetic_wheel", "ok");
        return;
    };
    assert!(ev_bad
        .findings
        .iter()
        .any(|f| f.code == PolicyFindingCode::BlacklistedPolicySymbol));
    let abi3_errs: Vec<_> = ev_bad
        .findings
        .iter()
        .filter(|f| f.code == PolicyFindingCode::Abi3Violation)
        .collect();
    assert_eq!(abi3_errs.len(), 2);
    assert_eq!(
        ev_bad
            .calculated_abi_floor
            .as_ref()
            .map(|c| c.canonical_tag.as_str()),
        Some("linux_x86_64")
    );
}

#[test]
fn optional_real_corpus_100_percent_auditwheel_6_8_2_parity() {
    const CORPUS_MANIFEST: &str = include_str!("../../../tests/corpus_manifest.json");
    let manifest_val: Result<serde_json::Value, _> = serde_json::from_str(CORPUS_MANIFEST);
    assert!(
        manifest_val.is_ok(),
        "tests/corpus_manifest.json must be valid JSON"
    );

    let Ok(real_dir) = std::env::var("BINVET_REAL_CORPUS_DIR") else {
        return;
    };
    if let Ok(doc) = manifest_val {
        if let Some(items) = doc.get("artifacts").and_then(serde_json::Value::as_array) {
            assert_eq!(items.len(), 12);
            for item in items {
                let fname = item
                    .get("filename")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("");
                let exp_sha = item
                    .get("sha256")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("");
                let raw = std::fs::read(std::path::Path::new(&real_dir).join(fname));
                assert!(raw.is_ok(), "missing corpus wheel {fname}");
                if let Ok(bytes) = raw {
                    use sha2::{Digest, Sha256};
                    let d = Sha256::digest(&bytes);
                    let mut hex = String::with_capacity(64);
                    for b in d {
                        use std::fmt::Write;
                        let _ = write!(&mut hex, "{b:02x}");
                    }
                    assert_eq!(
                        hex, exp_sha,
                        "SHA-256 mismatch in corpus_manifest.json for {fname}"
                    );
                }
            }
        }
    }
    let catalog = PolicyCatalog::embedded();
    let stable_abi = StableAbiCatalog::embedded();
    assert!(catalog.is_ok() && stable_abi.is_ok());
    let (Ok(catalog), Ok(stable_abi)) = (catalog, stable_abi) else {
        return;
    };

    // Exact ground-truth tags emitted by `auditwheel 6.8.2` (`auditwheel show`) in Debian 12!
    let expected: &[(&str, Option<&str>)] = &[
        (
            "MarkupSafe-2.1.5-cp312-cp312-manylinux_2_17_x86_64.manylinux2014_x86_64.whl",
            Some("manylinux_2_17_x86_64"),
        ),
        (
            "MarkupSafe-3.0.0-cp312-cp312-manylinux_2_17_x86_64.manylinux2014_x86_64.whl",
            Some("manylinux_2_17_x86_64"),
        ),
        (
            "markupsafe-3.0.3-cp312-cp312-manylinux2014_x86_64.manylinux_2_17_x86_64.manylinux_2_28_x86_64.whl",
            Some("manylinux_2_17_x86_64"),
        ),
        (
            "markupsafe-3.0.4-cp312-cp312-manylinux2014_x86_64.manylinux_2_17_x86_64.manylinux_2_28_x86_64.whl",
            Some("manylinux_2_17_x86_64"),
        ),
        (
            "cffi-1.17.1-cp312-cp312-manylinux_2_17_x86_64.manylinux2014_x86_64.whl",
            Some("manylinux_2_17_x86_64"),
        ),
        (
            "cffi-2.0.0b1-cp312-cp312-manylinux_2_27_x86_64.manylinux_2_28_x86_64.whl",
            Some("manylinux_2_27_x86_64"),
        ),
        (
            "cffi-2.0.0-cp312-cp312-manylinux2014_x86_64.manylinux_2_17_x86_64.whl",
            Some("manylinux_2_17_x86_64"),
        ),
        (
            "pyzmq-25.1.2-cp312-cp312-manylinux_2_17_x86_64.manylinux2014_x86_64.whl",
            Some("manylinux_2_17_x86_64"),
        ),
        (
            "pyzmq-26.4.0-cp312-cp312-manylinux_2_17_x86_64.manylinux2014_x86_64.whl",
            Some("manylinux_2_17_x86_64"),
        ),
        (
            "pyzmq-27.0.0-cp312-abi3-manylinux_2_27_x86_64.manylinux_2_28_x86_64.whl",
            Some("manylinux_2_26_x86_64"),
        ),
        ("idna-3.8-py3-none-any.whl", None),
        ("idna-3.9-py3-none-any.whl", None),
    ];

    let empty_ext = BTreeSet::new();
    for &(whl_name, exp_floor) in expected {
        let path = std::path::Path::new(&real_dir).join(whl_name);
        let inspected = inspect_wheel_path(&path, &ArchiveLimits::default());
        assert!(
            inspected.is_ok(),
            "inspect failed on {whl_name}: {inspected:?}"
        );
        let Ok(w) = inspected else {
            continue;
        };
        let eval_res = evaluate_wheel(&w, &catalog, &stable_abi, &empty_ext);
        assert!(eval_res.is_ok(), "eval failed on {whl_name}: {eval_res:?}");
        let Ok(ev) = eval_res else {
            continue;
        };

        assert_eq!(
            ev.calculated_abi_floor
                .as_ref()
                .map(|c| c.canonical_tag.as_str()),
            exp_floor,
            "auditwheel parity mismatch on {whl_name}"
        );

        // None of the 12 official PyPI wheels should produce any ERROR-severity policy finding!
        let errs: Vec<_> = ev
            .findings
            .iter()
            .filter(|f| f.severity == binvet_policy::PolicySeverity::Error)
            .collect();
        assert!(
            errs.is_empty(),
            "official PyPI wheel {whl_name} produced unexpected policy errors: {errs:?}"
        );
    }
}
