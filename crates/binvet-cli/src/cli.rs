//! Declarative `clap` command-line definition matching the frozen `v0.1.0` specification.

use std::path::PathBuf;

use binvet_pypi::{DEFAULT_MAX_DOWNLOAD_BYTES, DEFAULT_PYPI_INDEX_URL};
use clap::{Parser, Subcommand, ValueEnum};

use crate::format::OutputFormat;

const DEFAULT_FAIL_ON: &str = "matrix-drop,floor-bump,unvendored-dep,missing-pyinit,abi3-violation,soname-break,removed-export,broken-wheel";

/// CLI rule mode (`--mode`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum CliMode {
    /// Automatically infer `.whl` vs standalone `.so` rules.
    Auto,
    /// Force `.whl` package rules.
    Wheel,
    /// Force standalone shared-library (`cdylib` / C SDK) rules.
    SharedLib,
}

/// CLI baseline release channel (`--baseline-channel`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum CliBaselineChannel {
    /// Latest stable non-yanked release.
    Stable,
    /// Latest non-yanked release including alpha/beta/rc/dev prereleases.
    Pre,
}

/// Top-level `binvet` command-line parser.
#[derive(Debug, Parser)]
#[command(
    name = "binvet",
    version,
    about = "Zero-execution pre-publish compatibility gate for Python wheels and ELF shared libraries"
)]
pub struct Cli {
    /// Subcommand (`check`, `diff`, `inspect`).
    #[command(subcommand)]
    pub command: Commands,
}

/// Supported `binvet` subcommands.
#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Audit candidate artifacts (`dist/*.whl` or `.so`) optionally against PyPI or a local baseline.
    Check(CheckArgs),
    /// Directly compare two `.whl` archives or two `.so` shared libraries.
    Diff(DiffArgs),
    /// Inspect the ELF linkage surface, dependency taxonomy, and ABI floor of one `.whl` or `.so`.
    Inspect(InspectArgs),
}

/// Arguments for `binvet check`.
#[derive(Debug, clap::Args)]
pub struct CheckArgs {
    /// Candidate wheel / library paths, directories, or `dir/*.whl` patterns.
    #[arg(required = true)]
    pub paths: Vec<String>,

    /// Baseline source (`pypi`, `pypi:<pkg>`, `pypi:<pkg>@<ver>`, or local file/directory).
    #[arg(long)]
    pub against: Option<String>,

    /// Rule profile (`auto`, `wheel`, `shared-lib`).
    #[arg(long, value_enum, default_value_t = CliMode::Auto)]
    pub mode: CliMode,

    /// Comma-separated active failure policies.
    #[arg(long, default_value = DEFAULT_FAIL_ON)]
    pub fail_on: String,

    /// Allowed external `DT_NEEDED` SONAMEs (repeatable or comma-separated).
    #[arg(long, value_delimiter = ',')]
    pub allow_external: Vec<String>,

    /// Release channel when selecting unpinned baseline on PyPI (`stable` or `pre`).
    #[arg(long, value_enum, default_value_t = CliBaselineChannel::Stable)]
    pub baseline_channel: CliBaselineChannel,

    /// Fail if no prior baseline release exists on PyPI or local target.
    #[arg(long, default_value_t = false)]
    pub require_baseline: bool,

    /// PEP 691 Simple API index URL.
    #[arg(long, default_value = DEFAULT_PYPI_INDEX_URL)]
    pub index_url: String,

    /// Local content-addressed wheel cache directory.
    #[arg(long)]
    pub cache_dir: Option<PathBuf>,

    /// Use local cache exclusively without opening network sockets.
    #[arg(long, default_value_t = false)]
    pub offline: bool,

    /// Maximum bytes allowed per downloaded remote wheel (`256 MiB` default).
    #[arg(long, default_value_t = DEFAULT_MAX_DOWNLOAD_BYTES)]
    pub max_download_bytes: u64,

    /// Primary stdout output format.
    #[arg(long, value_enum, default_value_t = OutputFormat::Text)]
    pub format: OutputFormat,

    /// Additionally write the structured JSON report to this file path.
    #[arg(long)]
    pub json_out: Option<PathBuf>,
}

/// Arguments for `binvet diff`.
#[derive(Debug, clap::Args)]
pub struct DiffArgs {
    /// Baseline `.whl` or `.so` file path.
    pub old: PathBuf,

    /// Candidate `.whl` or `.so` file path.
    pub new: PathBuf,

    /// Rule profile (`auto`, `wheel`, `shared-lib`).
    #[arg(long, value_enum, default_value_t = CliMode::Auto)]
    pub mode: CliMode,

    /// Allowed external `DT_NEEDED` SONAMEs.
    #[arg(long, value_delimiter = ',')]
    pub allow_external: Vec<String>,

    /// Primary stdout output format.
    #[arg(long, value_enum, default_value_t = OutputFormat::Text)]
    pub format: OutputFormat,

    /// Additionally write the structured JSON report to this file path.
    #[arg(long)]
    pub json_out: Option<PathBuf>,
}

/// Arguments for `binvet inspect`.
#[derive(Debug, clap::Args)]
pub struct InspectArgs {
    /// Path to `.whl` archive or `.so` ELF binary.
    pub artifact: PathBuf,

    /// Allowed external `DT_NEEDED` SONAMEs.
    #[arg(long, value_delimiter = ',')]
    pub allow_external: Vec<String>,

    /// Primary stdout output format (`text`, `json`, `markdown`).
    #[arg(long, value_enum, default_value_t = OutputFormat::Text)]
    pub format: OutputFormat,

    /// Additionally write the structured JSON inspection report to this file path.
    #[arg(long)]
    pub json_out: Option<PathBuf>,
}
