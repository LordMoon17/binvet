//! Structured report and finding models for `binvet-diff` (`schema/report-v1.json`).

use std::collections::BTreeMap;

use binvet_archive::WheelFilename;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Errors returned by `binvet-diff`.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum DiffError {
    /// Policy / ELF / archive error while evaluating an artifact.
    #[error("{0}")]
    Policy(#[from] binvet_policy::PolicyError),

    /// Invalid `--fail-on` policy token.
    #[error("unknown --fail-on policy name '{0}'")]
    UnknownFailPolicy(String),
}

/// Rule profile selection mode (`--mode`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ComparisonMode {
    /// Infer `.whl` vs standalone `.so` from input artifacts.
    Auto,
    /// Force `.whl` package rules.
    Wheel,
    /// Force standalone shared library (`cdylib` / C SDK) rules.
    SharedLib,
}

/// Configurable failure gate policies (`--fail-on`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum FailPolicy {
    /// Dropped OS / arch / supported-Python wheel in release matrix.
    MatrixDrop,
    /// Raised minimum `manylinux` / `GLIBC` / `GLIBCXX` / `macOS` floor.
    FloorBump,
    /// Undeclared external `DT_NEEDED`, broken transitive `RUNPATH`, or missing exact filename.
    UnvendoredDep,
    /// Removed native extension or missing `PyInit_<mod>` entrypoint.
    MissingPyInit,
    /// PEP 384 `abi3` Stable ABI violation.
    Abi3Violation,
    /// Changed or removed `DT_SONAME` in `shared-lib` mode.
    SonameBreak,
    /// Removed `STB_GLOBAL` exported symbol `(name, version)` in `shared-lib` mode.
    RemovedExport,
    /// Self-inconsistent / broken wheel (`TAG_EXCEEDS_CALCULATED_FLOOR`, `RECORD` mismatch, CWD `RPATH`, arch mismatch).
    BrokenWheel,
}

impl FailPolicy {
    /// Default failure gate set for `binvet check`.
    pub fn default_set() -> Vec<Self> {
        vec![
            Self::MatrixDrop,
            Self::FloorBump,
            Self::UnvendoredDep,
            Self::MissingPyInit,
            Self::Abi3Violation,
            Self::SonameBreak,
            Self::RemovedExport,
            Self::BrokenWheel,
        ]
    }

    /// Parse a single kebab-case policy identifier.
    pub fn parse_token(s: &str) -> Result<Self, DiffError> {
        match s.trim() {
            "matrix-drop" => Ok(Self::MatrixDrop),
            "floor-bump" => Ok(Self::FloorBump),
            "unvendored-dep" => Ok(Self::UnvendoredDep),
            "missing-pyinit" => Ok(Self::MissingPyInit),
            "abi3-violation" => Ok(Self::Abi3Violation),
            "soname-break" => Ok(Self::SonameBreak),
            "removed-export" => Ok(Self::RemovedExport),
            "broken-wheel" => Ok(Self::BrokenWheel),
            other => Err(DiffError::UnknownFailPolicy(other.to_string())),
        }
    }
}

/// Overall gate verdict (`schema/report-v1.json`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum GateVerdict {
    /// Compatible against baseline with zero active `--fail-on` violations.
    Compatible,
    /// Standalone audit passed (no baseline existed and `--require-baseline` was not set).
    StandaloneOk,
    /// One or more active `--fail-on` policies triggered (`exit 1`).
    RegressionDetected,
}

/// Severity of a diff / gate finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum DiffSeverity {
    /// Informational note.
    Info,
    /// Non-blocking warning.
    Warn,
    /// Breaking change or policy violation.
    Error,
}

/// Machine-readable finding codes across matrix, wheel policy, and binary ABI diffing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum DiffFindingCode {
    /// Entire OS/libc/arch platform bucket present in baseline is missing in candidate.
    DroppedPlatformWheel,
    /// CPython minor version still allowed by `Requires-Python` lost wheel coverage.
    MissingWheelForSupportedPython,
    /// Oldest CPython wheel dropped consistently with a `Requires-Python` bump (`INFO`).
    IntentionalPythonFloorBump,
    /// Published wheel tag floor rose (`manylinux_2_17 -> manylinux_2_27`).
    DeclaredTagFloorRaised,
    /// Minimum macOS deployment version in wheel tag rose (`macosx_10_15 -> macosx_14_0`).
    MacOsDeploymentTargetRaised,
    /// Calculated binary ABI floor rose (`GLIBC` / `GLIBCXX` / `CXXABI` symbol bump).
    CalculatedAbiFloorRaised,
    /// Native extension module removed without a Python replacement shim.
    RemovedNativeExtension,
    /// Native extension replaced by an explicit `.py` module (`INFO`).
    ReplacedExtensionWithPythonModule,
    /// Subpackage native extension shards consolidated behind `<subpkg>/__init__.py` (`INFO`).
    ConsolidatedSubpackageExtensions,
    /// `PyInit_<mod>` export disappeared from a Python extension module.
    MissingPyInitSymbol,
    /// `DT_SONAME` changed or disappeared in `shared-lib` mode.
    SonameChanged,
    /// `STB_GLOBAL` exported symbol `(name, version)` removed in `shared-lib` mode.
    RemovedExportedSymbol,
    /// Default `@@` symbol version demoted to `@` without any replacement default `@@`.
    DefaultSymbolVersionRemoved,
    /// Weak or `STB_GNU_UNIQUE` symbol removed (`INFO`).
    RemovedWeakOrUniqueSymbol,
    /// Exported symbol added (`INFO`).
    AddedExportedSymbols,
    /// `DT_NEEDED` dependency added or removed (`INFO`).
    NeededDependenciesChanged,
    /// Forwarded policy / archive integrity violation (`TagExceedsCalculatedFloor`, `Abi3Violation`, etc.).
    PolicyOrArchiveViolation,
}

/// Structured diff or gate finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffFinding {
    /// Finding code.
    pub code: DiffFindingCode,
    /// Finding severity.
    pub severity: DiffSeverity,
    /// Associated `--fail-on` policy gate if this finding can fail CI.
    pub fail_policy: Option<FailPolicy>,
    /// Whether this finding actively triggered a gate failure under the configured `--fail-on` set.
    pub triggered_failure: bool,
    /// Optional artifact / wheel filename.
    pub artifact: Option<String>,
    /// Optional binary path inside wheel.
    pub binary_path: Option<String>,
    /// Optional culprit symbol, SONAME, or platform tag.
    pub subject: Option<String>,
    /// Human-readable diagnostic explanation.
    pub message: String,
}

/// Lightweight wheel descriptor used for release-matrix comparison (supports 0-byte PEP 691 metadata).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseWheelDescriptor {
    /// Parsed PEP 427 wheel filename.
    pub wheel: WheelFilename,
    /// Optional `Requires-Python` associated with this wheel.
    pub requires_python: Option<String>,
}

/// Summary of a paired `(baseline_wheel, candidate_wheel)` binary comparison.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WheelPairSummary {
    /// Baseline wheel filename (`None` when newly added platform/Python slot).
    pub baseline_filename: Option<String>,
    /// Candidate wheel filename.
    pub candidate_filename: String,
    /// Baseline declared Linux floor (`manylinux_2_17_x86_64`, etc.).
    pub baseline_declared_floor: Option<String>,
    /// Candidate declared Linux floor.
    pub candidate_declared_floor: Option<String>,
    /// Baseline calculated binary ABI floor.
    pub baseline_calculated_floor: Option<String>,
    /// Candidate calculated binary ABI floor.
    pub candidate_calculated_floor: Option<String>,
    /// Per-binary maximum symbol version changes (`path -> {prefix -> "old -> new"}`).
    pub symbol_floor_deltas: BTreeMap<String, BTreeMap<String, String>>,
}

/// Top-level JSON report (`schema/report-v1.json`) emitted by `binvet check` and `binvet diff`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GateReport {
    /// Schema version (`1`).
    pub schema_version: u32,
    /// Tool version (`0.1.0`).
    pub tool_version: String,
    /// Overall verdict (`COMPATIBLE`, `STANDALONE_OK`, `REGRESSION_DETECTED`).
    pub verdict: GateVerdict,
    /// Distribution name if checking wheels.
    pub package: Option<String>,
    /// Baseline version string if a baseline was used.
    pub baseline_version: Option<String>,
    /// Candidate version string.
    pub candidate_version: Option<String>,
    /// Baseline wheel count in release matrix.
    pub baseline_wheel_count: usize,
    /// Candidate wheel count in release matrix.
    pub candidate_wheel_count: usize,
    /// Paired wheel / library comparison summaries.
    pub comparisons: Vec<WheelPairSummary>,
    /// All collected findings (errors, warnings, and informational notes).
    pub findings: Vec<DiffFinding>,
    /// Explicitly declared static-analysis / runtime limitations.
    pub unverified_runtime_dimensions: Vec<String>,
}
