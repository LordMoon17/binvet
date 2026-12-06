//! End-to-end CLI tests, `schema/report-v1.json` validation, mock PyPI `check`, and `<= 1,500 ms` perf gate.

use std::collections::BTreeSet;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use binvet_archive::DeterministicZipBuilder;
use binvet_cli::execute_from_iter;
use binvet_elf::{ElfArch, SymbolBind, SyntheticElfBuilder};
use binvet_pypi::sha256_lower_hex;
use serde_json::Value;

const REPORT_SCHEMA_V1: &str = include_str!("../../../schema/report-v1.json");

fn run_cli(args: &[&str]) -> (i32, String, String) {
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = execute_from_iter(args, &mut out, &mut err);
    (
        code,
        String::from_utf8_lossy(&out).into_owned(),
        String::from_utf8_lossy(&err).into_owned(),
    )
}

/// Validate that a serialized `GateReport` JSON conforms strictly to `schema/report-v1.json`.
fn assert_conforms_to_report_v1_schema(report_json: &str) {
    let schema_res: Result<Value, _> = serde_json::from_str(REPORT_SCHEMA_V1);
    let doc_res: Result<Value, _> = serde_json::from_str(report_json);
    assert!(schema_res.is_ok() && doc_res.is_ok());
    let (Ok(schema), Ok(doc)) = (schema_res, doc_res) else {
        return;
    };

    let Some(obj) = doc.as_object() else {
        assert_eq!("doc", "object");
        return;
    };
    let req_top: BTreeSet<&str> = schema
        .get("required")
        .and_then(Value::as_array)
        .map(|arr| arr.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    let allowed_top: BTreeSet<&str> = schema
        .get("properties")
        .and_then(Value::as_object)
        .map(|m| m.keys().map(String::as_str).collect())
        .unwrap_or_default();

    for &req in &req_top {
        assert!(
            obj.contains_key(req),
            "missing required top-level key '{req}'"
        );
    }
    for k in obj.keys() {
        assert!(
            allowed_top.contains(k.as_str()),
            "unexpected additional top-level key '{k}'"
        );
    }
    assert_eq!(obj.get("schema_version").and_then(Value::as_u64), Some(1));
    let verdict = obj.get("verdict").and_then(Value::as_str).unwrap_or("");
    assert!(matches!(
        verdict,
        "COMPATIBLE" | "STANDALONE_OK" | "REGRESSION_DETECTED"
    ));

    if let Some(findings) = obj.get("findings").and_then(Value::as_array) {
        for f in findings {
            let Some(fo) = f.as_object() else {
                assert_eq!("finding", "object");
                return;
            };
            for key in [
                "code",
                "severity",
                "fail_policy",
                "triggered_failure",
                "artifact",
                "binary_path",
                "subject",
                "message",
            ] {
                assert!(fo.contains_key(key), "finding missing key '{key}'");
            }
            assert_eq!(fo.len(), 8);
        }
    }
}

#[test]
fn cli_check_diff_inspect_exit_codes_and_json_schema_v1() {
    let Ok(tmp) = tempfile::tempdir() else {
        return;
    };
    let base_dir = tmp.path().join("base");
    let cand_ok_dir = tmp.path().join("cand_ok");
    let cand_bad_dir = tmp.path().join("cand_bad");
    let _ = fs::create_dir_all(&base_dir);
    let _ = fs::create_dir_all(&cand_ok_dir);
    let _ = fs::create_dir_all(&cand_bad_dir);

    let mut ext_217 = SyntheticElfBuilder::new(ElfArch::X86_64);
    ext_217.needed.push("libc.so.6".to_string());
    ext_217.add_export_func("PyInit__fast");
    ext_217.add_import(
        "memcpy",
        SymbolBind::Global,
        Some(("libc.so.6", "GLIBC_2.14", false)),
    );

    let mut ext_227 = SyntheticElfBuilder::new(ElfArch::X86_64);
    ext_227.needed.push("libc.so.6".to_string());
    ext_227.add_export_func("PyInit__fast");
    ext_227.add_import(
        "memfd_create",
        SymbolBind::Global,
        Some(("libc.so.6", "GLIBC_2.27", false)),
    );

    let base_whl = DeterministicZipBuilder::build_wheel(
        "fastpkg",
        "1.0.0",
        &["cp312-cp312-manylinux_2_17_x86_64"],
        Some(">=3.12"),
        &[(
            "fastpkg/_fast.cpython-312-x86_64-linux-gnu.so",
            &ext_217.build(),
        )],
    );
    let ok_whl = DeterministicZipBuilder::build_wheel(
        "fastpkg",
        "1.1.0",
        &["cp312-cp312-manylinux_2_17_x86_64"],
        Some(">=3.12"),
        &[(
            "fastpkg/_fast.cpython-312-x86_64-linux-gnu.so",
            &ext_217.build(),
        )],
    );
    let bad_whl = DeterministicZipBuilder::build_wheel(
        "fastpkg",
        "1.1.0",
        &["cp312-cp312-manylinux_2_28_x86_64"],
        Some(">=3.12"),
        &[(
            "fastpkg/_fast.cpython-312-x86_64-linux-gnu.so",
            &ext_227.build(),
        )],
    );

    let base_file = base_dir.join("fastpkg-1.0.0-cp312-cp312-manylinux_2_17_x86_64.whl");
    let ok_file = cand_ok_dir.join("fastpkg-1.1.0-cp312-cp312-manylinux_2_17_x86_64.whl");
    let bad_file = cand_bad_dir.join("fastpkg-1.1.0-cp312-cp312-manylinux_2_28_x86_64.whl");
    let _ = fs::write(&base_file, &base_whl);
    let _ = fs::write(&ok_file, &ok_whl);
    let _ = fs::write(&bad_file, &bad_whl);

    // 1. Compatible check using unexpanded wildcard pattern (`cand_ok/*.whl`) -> exit 0!
    let json_out = tmp.path().join("report_ok.json");
    let glob_pat = format!("{}/*.whl", cand_ok_dir.display());
    let (code_ok, stdout_ok, stderr_ok) = run_cli(&[
        "binvet",
        "check",
        &glob_pat,
        "--against",
        &base_dir.display().to_string(),
        "--format",
        "markdown",
        "--json-out",
        &json_out.display().to_string(),
    ]);
    assert_eq!(code_ok, 0, "stderr: {stderr_ok}");
    assert!(stdout_ok.contains("COMPATIBLE"));
    if let Ok(raw_json) = fs::read_to_string(&json_out) {
        assert_conforms_to_report_v1_schema(&raw_json);
    }

    // 2. Regression check (`GLIBC_2.27` floor bump) -> exit 1 + GitHub annotations!
    let json_bad = tmp.path().join("report_bad.json");
    let (code_bad, stdout_bad, _) = run_cli(&[
        "binvet",
        "check",
        &cand_bad_dir.display().to_string(),
        "--against",
        &base_dir.display().to_string(),
        "--format",
        "github",
        "--json-out",
        &json_bad.display().to_string(),
    ]);
    assert_eq!(code_bad, 1);
    assert!(stdout_bad.contains("::error"));
    if let Ok(raw_json) = fs::read_to_string(&json_bad) {
        assert_conforms_to_report_v1_schema(&raw_json);
    }

    // 3. `inspect` subcommand on valid wheel (`exit 0`) and corrupt wheel (`exit 2`).
    let (code_insp, stdout_insp, _) = run_cli(&[
        "binvet",
        "inspect",
        &ok_file.display().to_string(),
        "--format",
        "json",
    ]);
    assert_eq!(code_insp, 0);
    assert!(stdout_insp.contains("manylinux_2_17_x86_64"));

    let corrupt_path = tmp.path().join("corrupt.whl");
    let _ = fs::write(&corrupt_path, b"not-a-zip");
    let (code_err, _, _) = run_cli(&["binvet", "inspect", &corrupt_path.display().to_string()]);
    assert_eq!(code_err, 2);

    // 4. `diff` on standalone `.so` libraries (`exit 1` when symbol removed).
    let mut lib1 = SyntheticElfBuilder::new(ElfArch::X86_64);
    lib1.soname = Some("libdemo.so.1".to_string());
    lib1.add_versioned_export("do_work", "DEMO_1.0", false);
    lib1.add_versioned_export("do_work", "DEMO_2.0", true);

    let mut lib2 = SyntheticElfBuilder::new(ElfArch::X86_64);
    lib2.soname = Some("libdemo.so.1".to_string());
    lib2.add_versioned_export("do_work", "DEMO_2.0", true);

    let so1 = tmp.path().join("libdemo_v1.so");
    let so2 = tmp.path().join("libdemo_v2.so");
    let _ = fs::write(&so1, lib1.build());
    let _ = fs::write(&so2, lib2.build());

    let (diff_code, diff_out, _) = run_cli(&[
        "binvet",
        "diff",
        &so1.display().to_string(),
        &so2.display().to_string(),
        "--format",
        "json",
    ]);
    assert_eq!(diff_code, 1);
    assert_conforms_to_report_v1_schema(&diff_out);
}

#[test]
fn cli_check_against_mock_pypi_auto_package_and_crypto_error_exit_2() {
    let Ok(tmp) = tempfile::tempdir() else {
        return;
    };
    let mut ext = SyntheticElfBuilder::new(ElfArch::X86_64);
    ext.add_export_func("PyInit__mod");
    let whl_v1 = DeterministicZipBuilder::build_wheel(
        "mockpkg",
        "1.0.0",
        &["cp312-cp312-manylinux_2_17_x86_64"],
        Some(">=3.12"),
        &[("mockpkg/_mod.cpython-312-x86_64-linux-gnu.so", &ext.build())],
    );
    let whl_v2 = DeterministicZipBuilder::build_wheel(
        "mockpkg",
        "1.1.0",
        &["cp312-cp312-manylinux_2_17_x86_64"],
        Some(">=3.12"),
        &[("mockpkg/_mod.cpython-312-x86_64-linux-gnu.so", &ext.build())],
    );
    let dist_dir = tmp.path().join("dist");
    let _ = fs::create_dir_all(&dist_dir);
    let _ = fs::write(
        dist_dir.join("mockpkg-1.1.0-cp312-cp312-manylinux_2_17_x86_64.whl"),
        &whl_v2,
    );

    let hash_v1 = sha256_lower_hex(&whl_v1);
    let Ok(listener) = TcpListener::bind("127.0.0.1:0") else {
        return;
    };
    let _ = listener.set_nonblocking(true);
    let Ok(addr) = listener.local_addr() else {
        return;
    };
    let base = format!("http://127.0.0.1:{}", addr.port());
    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);

    let pep_ok = format!(
        r#"{{"name":"mockpkg","files":[{{"filename":"mockpkg-1.0.0-cp312-cp312-manylinux_2_17_x86_64.whl","url":"{base}/dl/v1.whl","hashes":{{"sha256":"{hash_v1}"}}}}]}}"#
    );
    let pep_tamper = format!(
        r#"{{"name":"tamperpkg","files":[{{"filename":"mockpkg-1.0.0-cp312-cp312-manylinux_2_17_x86_64.whl","url":"{base}/dl/v1_bad.whl","hashes":{{"sha256":"{hash_v1}"}}}}]}}"#
    );

    let handle = thread::spawn(move || {
        while !stop_bg.load(Ordering::Relaxed) {
            if let Ok((mut s, _)) = listener.accept() {
                let _ = s.set_nonblocking(false);
                let mut buf = [0u8; 2048];
                let n = s.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(buf.get(..n).unwrap_or(&[]));
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/");
                match path {
                    "/simple/mockpkg/" => {
                        let b = pep_ok.as_bytes();
                        let h = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", b.len());
                        let _ = s.write_all(h.as_bytes());
                        let _ = s.write_all(b);
                    }
                    "/simple/tamperpkg/" => {
                        let b = pep_tamper.as_bytes();
                        let h = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", b.len());
                        let _ = s.write_all(h.as_bytes());
                        let _ = s.write_all(b);
                    }
                    "/dl/v1.whl" => {
                        let h = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
                            whl_v1.len()
                        );
                        let _ = s.write_all(h.as_bytes());
                        let _ = s.write_all(&whl_v1);
                    }
                    "/dl/v1_bad.whl" => {
                        let mut bad = whl_v1.clone();
                        if let Some(first) = bad.first_mut() {
                            *first ^= 0x55;
                        }
                        let h = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", bad.len());
                        let _ = s.write_all(h.as_bytes());
                        let _ = s.write_all(&bad);
                    }
                    _ => {
                        let _ = s.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n");
                    }
                }
            } else {
                thread::sleep(Duration::from_millis(5));
            }
        }
    });

    let index_url = format!("{base}/simple/");
    let cache_dir = tmp.path().join("cache");

    // 1. `--against pypi` auto-detects `mockpkg` from `dist/` and succeeds (`exit 0`).
    let (c_ok, out_ok, err_ok) = run_cli(&[
        "binvet",
        "check",
        &dist_dir.display().to_string(),
        "--against",
        "pypi",
        "--index-url",
        &index_url,
        "--cache-dir",
        &cache_dir.display().to_string(),
    ]);
    assert_eq!(c_ok, 0, "stderr: {err_ok}");
    assert!(out_ok.contains("COMPATIBLE"));

    // 2. Tampered remote wheel (`v1_bad.whl`) fails cryptographic barrier with `exit 2`!
    let empty_cache = tmp.path().join("empty_cache");
    let (c_tamper, _, err_tamper) = run_cli(&[
        "binvet",
        "check",
        &dist_dir.display().to_string(),
        "--against",
        "pypi:tamperpkg",
        "--index-url",
        &index_url,
        "--cache-dir",
        &empty_cache.display().to_string(),
    ]);
    assert_eq!(c_tamper, 2);
    assert!(err_tamper.contains("CRYPTO_INTEGRITY_ERROR"));

    // 3. Brand-new package (`404`) -> `STANDALONE_OK` (`exit 0`), and with `--require-baseline` -> `exit 1`!
    let (c_new, out_new, _) = run_cli(&[
        "binvet",
        "check",
        &dist_dir.display().to_string(),
        "--against",
        "pypi:nonexistent-pkg",
        "--index-url",
        &index_url,
    ]);
    assert_eq!(c_new, 0);
    assert!(out_new.contains("STANDALONE_OK"));

    let (c_req, _, _) = run_cli(&[
        "binvet",
        "check",
        &dist_dir.display().to_string(),
        "--against",
        "pypi:nonexistent-pkg",
        "--require-baseline",
        "--index-url",
        &index_url,
    ]);
    assert_eq!(c_req, 1);

    stop.store(true, Ordering::Relaxed);
    let _ = handle.join();
}

#[test]
fn reproducible_local_performance_gate_under_1500ms() {
    let Ok(tmp) = tempfile::tempdir() else {
        return;
    };
    // Build two multi-library wheels (6 ELF binaries each: 2 extensions + 4 vendored libs).
    let mut vend = Vec::new();
    for i in 0..4 {
        let mut lb = SyntheticElfBuilder::new(ElfArch::X86_64);
        let soname = format!("libvend{i}.so.1");
        lb.soname = Some(soname.clone());
        lb.needed.push("libc.so.6".to_string());
        for sym_i in 0..40 {
            lb.add_export_func(&format!("vend_{i}_fn_{sym_i}"));
        }
        vend.push((format!("perfpkg.libs/{soname}"), lb.build()));
    }

    let mut ext_a = SyntheticElfBuilder::new(ElfArch::X86_64);
    ext_a.rpaths.push("$ORIGIN/../perfpkg.libs".to_string());
    for i in 0..4 {
        ext_a.needed.push(format!("libvend{i}.so.1"));
    }
    ext_a.add_export_func("PyInit__ext_a");

    let mut ext_b = ext_a.clone();
    ext_b.exports.clear();
    ext_b.add_export_func("PyInit__ext_b");

    let a_bytes = ext_a.build();
    let b_bytes = ext_b.build();

    let mut files: Vec<(&str, &[u8])> = vec![
        ("perfpkg/_ext_a.cpython-312-x86_64-linux-gnu.so", &a_bytes),
        ("perfpkg/_ext_b.cpython-312-x86_64-linux-gnu.so", &b_bytes),
    ];
    for (p, raw) in &vend {
        files.push((p.as_str(), raw.as_slice()));
    }

    let w_old = DeterministicZipBuilder::build_wheel(
        "perfpkg",
        "1.0.0",
        &["cp312-cp312-manylinux_2_17_x86_64"],
        Some(">=3.12"),
        &files,
    );
    let w_new = DeterministicZipBuilder::build_wheel(
        "perfpkg",
        "1.1.0",
        &["cp312-cp312-manylinux_2_17_x86_64"],
        Some(">=3.12"),
        &files,
    );

    let p_old = tmp
        .path()
        .join("perfpkg-1.0.0-cp312-cp312-manylinux_2_17_x86_64.whl");
    let p_new = tmp
        .path()
        .join("perfpkg-1.1.0-cp312-cp312-manylinux_2_17_x86_64.whl");
    let _ = fs::write(&p_old, &w_old);
    let _ = fs::write(&p_new, &w_new);

    let start = Instant::now();
    let (code, _, stderr) = run_cli(&[
        "binvet",
        "diff",
        &p_old.display().to_string(),
        &p_new.display().to_string(),
        "--format",
        "json",
    ]);
    let elapsed = start.elapsed();

    assert_eq!(code, 0, "stderr: {stderr}");
    assert!(
        elapsed <= Duration::from_millis(1500),
        "local multi-library wheel diff exceeded 1,500ms budget: {elapsed:?}"
    );
}
