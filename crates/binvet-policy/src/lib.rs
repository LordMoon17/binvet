//! Static dependency classification, `manylinux`/`musllinux` floors, and `abi3` checks.

pub mod abi3;
pub mod dl_load;
pub mod policy_tables;
pub mod wheel_eval;

pub use abi3::{parse_cpython_tag_floor, Abi3Violation, Abi3ViolationKind, StableAbiCatalog};
pub use dl_load::{
    classify_binary_role, resolve_wheel_dependencies, BinaryRole, ClassifiedDependency,
    DependencyCategory, DependencyStatusCode, PolicyFinding, PolicyFindingCode, PolicySeverity,
};
pub use policy_tables::{
    is_canonical_dynamic_loader, musl_arch_sonames, ParsedPlatformTag, PolicyCatalog, PolicyError,
    RawPolicyProfile,
};
pub use wheel_eval::{
    compare_dotted_ints, compute_max_symbol_versions, evaluate_standalone_elf, evaluate_wheel,
    is_legacy_crt_bookkeeping_symbol, CalculatedAbiFloor, ConstrainingSymbol, DeclaredLinuxFloor,
    EvaluatedBinary, WheelPolicyEvaluation,
};

use serde::Deserialize;

/// Embedded `PEP 600` `manylinux-policy.json` (`pypa/auditwheel` 6.8.2, MIT).
pub const MANYLINUX_POLICY_JSON: &str = include_str!("../../../data/manylinux-policy.json");

/// Embedded `PEP 656` `musllinux-policy.json` (`pypa/auditwheel` 6.8.2, MIT).
pub const MUSLLINUX_POLICY_JSON: &str = include_str!("../../../data/musllinux-policy.json");

/// Embedded `PEP 384` CPython Stable ABI manifest (`python/cpython` v3.15.2, PSF-2.0).
pub const CPYTHON_STABLE_ABI_JSON: &str = include_str!("../../../data/cpython-stable-abi.json");

/// Embedded cryptographic provenance record for `data/*.json`.
pub const DATA_PROVENANCE_JSON: &str = include_str!("../../../data/PROVENANCE.json");

/// Machine-readable provenance manifest (`data/PROVENANCE.json`).
#[derive(Debug, Clone, Deserialize)]
pub struct DataProvenance {
    /// Manifest schema version.
    pub schema_version: u32,
    /// Tracked data files and their upstream cryptographic digests.
    pub files: Vec<ProvenanceEntry>,
}

/// Single embedded file entry inside [`DataProvenance`].
#[derive(Debug, Clone, Deserialize)]
pub struct ProvenanceEntry {
    /// Relative filename inside `data/`.
    pub file: String,
    /// SPDX license identifier for the upstream data.
    pub license: String,
    /// Upstream git repository URL.
    pub upstream_repo: String,
    /// Upstream git tag.
    pub upstream_tag: String,
    /// Upstream full 40-char git commit SHA.
    pub upstream_commit: String,
    /// Upstream file path inside the repository.
    pub upstream_path: String,
    /// `SHA-256` hex digest of the raw upstream source file.
    pub input_sha256: String,
    /// `SHA-256` hex digest of the normalized JSON file committed in `data/`.
    pub output_sha256: String,
}

/// Parse and validate a `PROVENANCE.json` manifest against raw `(filename, bytes)` pairs.
pub fn verify_provenance_blobs(
    manifest_json: &str,
    blobs: &[(&str, &[u8])],
) -> Result<DataProvenance, String> {
    let prov: DataProvenance =
        serde_json::from_str(manifest_json).map_err(|e| format!("invalid provenance JSON: {e}"))?;
    if prov.schema_version != 1 {
        return Err(format!(
            "unsupported provenance schema_version: {}",
            prov.schema_version
        ));
    }
    for entry in &prov.files {
        if entry.upstream_commit.len() != 40
            || !entry.upstream_commit.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(format!(
                "invalid upstream_commit for {}: {}",
                entry.file, entry.upstream_commit
            ));
        }
        let Some((_, raw)) = blobs.iter().find(|(name, _)| *name == entry.file) else {
            return Err(format!("missing embedded data blob for {}", entry.file));
        };
        let actual = sha256_hex_bytes(raw);
        if actual != entry.output_sha256 {
            return Err(format!(
                "SHA-256 mismatch for {}: expected {}, got {}",
                entry.file, entry.output_sha256, actual
            ));
        }
    }
    Ok(prov)
}

fn sha256_hex_bytes(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Parse the embedded `data/PROVENANCE.json` record and verify all embedded policy files.
pub fn embedded_provenance() -> Result<DataProvenance, String> {
    verify_provenance_blobs(
        DATA_PROVENANCE_JSON,
        &[
            ("manylinux-policy.json", MANYLINUX_POLICY_JSON.as_bytes()),
            ("musllinux-policy.json", MUSLLINUX_POLICY_JSON.as_bytes()),
            (
                "cpython-stable-abi.json",
                CPYTHON_STABLE_ABI_JSON.as_bytes(),
            ),
        ],
    )
}

#[cfg(test)]
mod tests {
    use super::{
        embedded_provenance, verify_provenance_blobs, CPYTHON_STABLE_ABI_JSON,
        DATA_PROVENANCE_JSON, MANYLINUX_POLICY_JSON, MUSLLINUX_POLICY_JSON,
    };

    #[test]
    fn embedded_policy_data_matches_provenance_sha256() {
        let res = embedded_provenance();
        assert!(res.is_ok(), "provenance verification failed: {res:?}");
        if let Ok(prov) = res {
            assert_eq!(prov.schema_version, 1);
            assert_eq!(prov.files.len(), 3);
        }
    }

    #[test]
    fn adversarial_tampered_policy_blob_is_rejected() {
        let mut corrupted = MANYLINUX_POLICY_JSON.as_bytes().to_vec();
        if let Some(first) = corrupted.first_mut() {
            *first ^= 0x01;
        }
        let err = verify_provenance_blobs(
            DATA_PROVENANCE_JSON,
            &[
                ("manylinux-policy.json", &corrupted),
                ("musllinux-policy.json", MUSLLINUX_POLICY_JSON.as_bytes()),
                (
                    "cpython-stable-abi.json",
                    CPYTHON_STABLE_ABI_JSON.as_bytes(),
                ),
            ],
        );
        assert!(err.is_err());
    }

    #[test]
    fn adversarial_unpinned_commit_or_schema_is_rejected() {
        let bad_schema = r#"{"schema_version":99,"files":[]}"#;
        assert!(verify_provenance_blobs(bad_schema, &[]).is_err());

        let bad_commit = r#"{"schema_version":1,"files":[{"file":"x.json","license":"MIT","upstream_repo":"https://example.com","upstream_tag":"1.0","upstream_commit":"main","upstream_path":"x.json","input_sha256":"00","output_sha256":"00"}]}"#;
        assert!(verify_provenance_blobs(bad_commit, &[("x.json", b"{}")]).is_err());
    }
}
