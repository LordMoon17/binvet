//! Release matrix diffing (`PEP 427`/`PEP 440`) and profile-aware ELF ABI diffing.

pub mod engine;
pub mod matrix;
pub mod model;
pub mod pep440;

pub use engine::{
    diff_two_shared_libraries, diff_two_wheels, evaluate_release_gate, normalize_vendored_lib_stem,
};
pub use matrix::{compare_release_matrices, pair_linux_wheels, PlatformBucket};
pub use model::{
    ComparisonMode, DiffError, DiffFinding, DiffFindingCode, DiffSeverity, FailPolicy, GateReport,
    GateVerdict, ReleaseWheelDescriptor, WheelPairSummary,
};
pub use pep440::{requires_python_allows_py3, Pep440Version, PreKind};

/// Supported report schema version.
pub const REPORT_SCHEMA_VERSION: u32 = 1;
