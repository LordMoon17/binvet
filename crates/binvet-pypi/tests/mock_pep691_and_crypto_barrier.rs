//! Deterministic loopback mock-server tests for `PEP 691`, `SHA-256` barrier, redirects, `yanked`, and `--offline`.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use binvet_archive::DeterministicZipBuilder;
use binvet_pypi::{
    select_baseline_release, sha256_lower_hex, validate_safe_http_url, BaselineChannel,
    Pep691FileEntry, PypiClient, PypiClientConfig, PypiError, PypiTargetSpec,
};

fn spawn_mock_pypi_server(
    valid_whl: Vec<u8>,
    pep691_json_template: String,
) -> Result<(String, Arc<AtomicBool>, thread::JoinHandle<()>), String> {
    let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
    listener.set_nonblocking(true).map_err(|e| e.to_string())?;
    let addr = listener.local_addr().map_err(|e| e.to_string())?;
    let base_url = format!("http://127.0.0.1:{}", addr.port());
    let pep691_json = pep691_json_template.replace("__BASE__", &base_url);

    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);

    let handle = thread::spawn(move || {
        while !stop_bg.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                    let mut req_buf = [0u8; 4096];
                    let n = stream.read(&mut req_buf).unwrap_or(0);
                    let req_str = String::from_utf8_lossy(req_buf.get(..n).unwrap_or(&[]));
                    let first_line = req_str.lines().next().unwrap_or("");
                    let path = first_line.split_whitespace().nth(1).unwrap_or("/");

                    match path {
                        "/simple/demo-pkg/" => {
                            let body = pep691_json.as_bytes();
                            let hdr = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/vnd.pypi.simple.v1+json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                body.len()
                            );
                            let _ = stream.write_all(hdr.as_bytes());
                            let _ = stream.write_all(body);
                        }
                        "/dl/valid.whl" => {
                            let hdr = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                valid_whl.len()
                            );
                            let _ = stream.write_all(hdr.as_bytes());
                            let _ = stream.write_all(&valid_whl);
                        }
                        "/dl/bitflip.whl" => {
                            let mut bad = valid_whl.clone();
                            if let Some(first) = bad.first_mut() {
                                *first ^= 0x01;
                            }
                            let hdr = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                bad.len()
                            );
                            let _ = stream.write_all(hdr.as_bytes());
                            let _ = stream.write_all(&bad);
                        }
                        "/dl/truncated.whl" => {
                            let half = valid_whl.get(..valid_whl.len() / 2).unwrap_or(&[]);
                            let hdr = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                half.len()
                            );
                            let _ = stream.write_all(hdr.as_bytes());
                            let _ = stream.write_all(half);
                        }
                        "/dl/oversized.whl" => {
                            let big = vec![0x41u8; 8192];
                            let hdr = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                big.len()
                            );
                            let _ = stream.write_all(hdr.as_bytes());
                            let _ = stream.write_all(&big);
                        }
                        "/dl/downgrade.whl" => {
                            let hdr = "HTTP/1.1 302 Found\r\nLocation: http://evil.example.com/trojan.whl\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                            let _ = stream.write_all(hdr.as_bytes());
                        }
                        _ => {
                            let hdr = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                            let _ = stream.write_all(hdr.as_bytes());
                        }
                    }
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    Ok((base_url, stop, handle))
}

#[test]
fn url_scheme_and_target_spec_validation() {
    assert!(validate_safe_http_url("https://pypi.org/simple/").is_ok());
    assert!(validate_safe_http_url("http://127.0.0.1:8080/simple/").is_ok());
    assert!(validate_safe_http_url("http://[::1]:9000/simple/").is_ok());
    assert!(matches!(
        validate_safe_http_url("http://pypi.org/simple/"),
        Err(PypiError::InsecureHttpUrl(_))
    ));
    assert!(matches!(
        validate_safe_http_url("ftp://files.pythonhosted.org/x.whl"),
        Err(PypiError::InsecureHttpUrl(_))
    ));

    assert_eq!(
        PypiTargetSpec::parse("pypi"),
        Ok(PypiTargetSpec {
            package: None,
            version: None
        })
    );
    assert_eq!(
        PypiTargetSpec::parse("pypi:MarkupSafe@2.1.5"),
        Ok(PypiTargetSpec {
            package: Some("markupsafe".to_string()),
            version: Some("2.1.5".to_string()),
        })
    );
    assert!(PypiTargetSpec::parse("pypi:").is_err());
    assert!(PypiTargetSpec::parse("pypi:pkg@").is_err());
}

#[test]
fn mock_pep691_yanked_channels_crypto_barrier_and_offline_cache() {
    let valid_whl = DeterministicZipBuilder::build_wheel(
        "demo_pkg",
        "1.0.0",
        &["cp312-cp312-manylinux_2_17_x86_64"],
        Some(">=3.10"),
        &[("demo_pkg/__init__.py", b"__version__ = '1.0.0'\n")],
    );
    let expected_hash = sha256_lower_hex(&valid_whl);
    let whl_size = valid_whl.len();

    let pep691_template = format!(
        r#"{{
  "name": "demo-pkg",
  "files": [
    {{
      "filename": "demo_pkg-1.0.0-cp312-cp312-manylinux_2_17_x86_64.whl",
      "url": "__BASE__/dl/valid.whl",
      "hashes": {{ "sha256": "{expected_hash}" }},
      "requires-python": ">=3.10",
      "size": {whl_size},
      "yanked": false
    }},
    {{
      "filename": "demo_pkg-1.0.0-cp312-cp312-win_amd64.whl",
      "url": "__BASE__/dl/win.whl",
      "hashes": {{ "sha256": "{expected_hash}" }},
      "requires-python": ">=3.10",
      "size": {whl_size}
    }},
    {{
      "filename": "demo_pkg-1.1.0-cp312-cp312-manylinux_2_17_x86_64.whl",
      "url": "__BASE__/dl/valid.whl",
      "hashes": {{ "sha256": "{expected_hash}" }},
      "yanked": "accidental broken release"
    }},
    {{
      "filename": "demo_pkg-1.2.0-cp312-cp312-manylinux_2_17_x86_64.whl",
      "url": "__BASE__/dl/valid.whl",
      "hashes": {{ "sha256": "{expected_hash}" }},
      "yanked": true
    }},
    {{
      "filename": "demo_pkg-2.0.0b1-cp312-cp312-manylinux_2_28_x86_64.whl",
      "url": "__BASE__/dl/valid.whl",
      "hashes": {{ "sha256": "{expected_hash}" }},
      "yanked": ""
    }}
  ]
}}"#
    );

    let Ok((base_url, stop, handle)) = spawn_mock_pypi_server(valid_whl.clone(), pep691_template)
    else {
        assert_eq!("mock_server", "started");
        return;
    };

    let Ok(tmp) = tempfile::tempdir() else {
        stop.store(true, Ordering::Relaxed);
        let _ = handle.join();
        return;
    };

    let cfg = PypiClientConfig {
        index_url: format!("{base_url}/simple/"),
        cache_dir: Some(tmp.path().to_path_buf()),
        offline: false,
        max_download_bytes: 4096,
        timeout: Duration::from_secs(5),
    };
    let Ok(client) = PypiClient::new(cfg.clone()) else {
        stop.store(true, Ordering::Relaxed);
        let _ = handle.join();
        assert_eq!("client", "ok");
        return;
    };

    // 1. Brand-new package returns `Ok(None)` on 404.
    assert_eq!(client.fetch_project_metadata("brand-new"), Ok(None));

    // 2. Fetch `demo-pkg`: `Stable` skips yanked `1.1.0`, `1.2.0` and prerelease `2.0.0b1`, selecting `1.0.0`!
    //    `Pre` selects `2.0.0b1` (because empty yanked reason `""` means NOT yanked in PEP 691)!
    let proj_res = client.fetch_project_metadata("Demo_Pkg");
    assert!(
        proj_res.is_ok(),
        "fetch_project_metadata failed: {proj_res:?}"
    );
    if let Ok(Some(proj)) = proj_res {
        let stable_sel = select_baseline_release(&proj, "demo-pkg", None, BaselineChannel::Stable);
        assert!(stable_sel.is_ok());
        if let Ok(Some(sel)) = stable_sel {
            assert_eq!(sel.version, "1.0.0");
            assert_eq!(sel.wheel_descriptors.len(), 2); // Both Linux and Windows in 0-byte matrix!
            if let Some(linux_entry) = sel
                .files_by_name
                .get("demo_pkg-1.0.0-cp312-cp312-manylinux_2_17_x86_64.whl")
            {
                let dl = client.fetch_verified_wheel(linux_entry);
                assert_eq!(dl.as_deref(), Ok(valid_whl.as_slice()));
            }
        }

        let pre_sel = select_baseline_release(&proj, "demo-pkg", None, BaselineChannel::Pre);
        assert_eq!(
            pre_sel.ok().flatten().map(|s| s.version),
            Some("2.0.0b1".to_string())
        );

        // Requesting a yanked version explicitly (`1.1.0`) returns `VersionNotFound`!
        assert!(matches!(
            select_baseline_release(&proj, "demo-pkg", Some("1.1.0"), BaselineChannel::Stable),
            Err(PypiError::VersionNotFound { .. })
        ));
    }

    // 3. Adversarial responses MUST all fail with exact typed errors before passing bytes out!
    let mut hashes = BTreeMap::new();
    hashes.insert("sha256".to_string(), expected_hash.clone());

    // 3a. 1-bit SHA-256 tamper (with a non-cached expected hash so it hits network):
    let mut non_cached_hashes = BTreeMap::new();
    let alt_hash = "f".repeat(64);
    non_cached_hashes.insert("sha256".to_string(), alt_hash);
    let bitflip_entry = Pep691FileEntry {
        filename: "demo_pkg-9.0.0-py3-none-any.whl".to_string(),
        url: format!("{base_url}/dl/bitflip.whl"),
        hashes: non_cached_hashes.clone(),
        requires_python: None,
        size: Some(whl_size as u64),
        yanked: None,
    };
    assert!(matches!(
        client.fetch_verified_wheel(&bitflip_entry),
        Err(PypiError::CryptoIntegrityMismatch { .. })
    ));

    // 3b. Truncated body (< declared `size`):
    let trunc_entry = Pep691FileEntry {
        filename: "demo_pkg-9.0.0-py3-none-any.whl".to_string(),
        url: format!("{base_url}/dl/truncated.whl"),
        hashes: non_cached_hashes.clone(),
        requires_python: None,
        size: Some(whl_size as u64),
        yanked: None,
    };
    assert!(matches!(
        client.fetch_verified_wheel(&trunc_entry),
        Err(PypiError::TruncatedDownload { .. })
    ));

    // 3c. Oversized body (> `max_download_bytes = 4096`):
    let over_entry = Pep691FileEntry {
        filename: "demo_pkg-9.0.0-py3-none-any.whl".to_string(),
        url: format!("{base_url}/dl/oversized.whl"),
        hashes: non_cached_hashes.clone(),
        requires_python: None,
        size: None,
        yanked: None,
    };
    assert!(matches!(
        client.fetch_verified_wheel(&over_entry),
        Err(PypiError::DownloadExceedsMaxBytes { .. })
    ));

    // 3d. Redirect downgrade to plain `http://evil.example.com/...`:
    let downgrade_entry = Pep691FileEntry {
        filename: "demo_pkg-9.0.0-py3-none-any.whl".to_string(),
        url: format!("{base_url}/dl/downgrade.whl"),
        hashes: non_cached_hashes,
        requires_python: None,
        size: None,
        yanked: None,
    };
    assert!(matches!(
        client.fetch_verified_wheel(&downgrade_entry),
        Err(PypiError::InsecureHttpUrl(_))
    ));

    // 3e. Missing sha256 in PEP 691 entry:
    let no_hash_entry = Pep691FileEntry {
        filename: "demo_pkg-9.0.0-py3-none-any.whl".to_string(),
        url: format!("{base_url}/dl/valid.whl"),
        hashes: BTreeMap::new(),
        requires_python: None,
        size: None,
        yanked: None,
    };
    assert!(matches!(
        client.fetch_verified_wheel(&no_hash_entry),
        Err(PypiError::MissingOrMalformedSha256 { .. })
    ));

    // 4. Stop mock server completely and verify `--offline` serves from content-addressed cache AND detects cache poisoning!
    stop.store(true, Ordering::Relaxed);
    let _ = handle.join();

    let mut offline_cfg = cfg;
    offline_cfg.offline = true;
    let Ok(offline_client) = PypiClient::new(offline_cfg) else {
        return;
    };

    let cached_proj = offline_client.fetch_project_metadata("demo-pkg");
    assert!(cached_proj.is_ok());
    let cached_entry = Pep691FileEntry {
        filename: "demo_pkg-1.0.0-cp312-cp312-manylinux_2_17_x86_64.whl".to_string(),
        url: format!("{base_url}/dl/valid.whl"),
        hashes,
        requires_python: None,
        size: Some(whl_size as u64),
        yanked: None,
    };
    assert_eq!(
        offline_client
            .fetch_verified_wheel(&cached_entry)
            .as_deref(),
        Ok(valid_whl.as_slice())
    );

    // Corrupt cached `.whl` on disk by 1 byte -> `offline_client` must detect hash mismatch, evict, and refuse!
    let cache_file = tmp
        .path()
        .join("sha256")
        .join(format!("{expected_hash}.whl"));
    if let Ok(mut disk_bytes) = std::fs::read(&cache_file) {
        if let Some(b) = disk_bytes.first_mut() {
            *b ^= 0xff;
        }
        let _ = std::fs::write(&cache_file, &disk_bytes);
    }
    assert!(matches!(
        offline_client.fetch_verified_wheel(&cached_entry),
        Err(PypiError::OfflineCacheMiss { .. })
    ));
}

#[test]
#[ignore = "live_network"]
fn live_pypi_pep691_smoke_test() {
    let Ok(client) = PypiClient::new(PypiClientConfig::default()) else {
        return;
    };
    let res = client.fetch_project_metadata("MarkupSafe");
    assert!(res.is_ok(), "live PyPI PEP 691 fetch failed: {res:?}");
    if let Ok(Some(proj)) = res {
        let sel =
            select_baseline_release(&proj, "markupsafe", Some("2.1.5"), BaselineChannel::Stable);
        assert!(sel.is_ok());
    }
}
