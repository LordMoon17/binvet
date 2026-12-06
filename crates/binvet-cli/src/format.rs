//! Output renderers (`text`, `json`, `markdown`, `github`) for `GateReport` and `InspectReport`.

use std::fmt::Write as _;

use binvet_diff::{DiffSeverity, GateReport, GateVerdict};
use binvet_policy::{CalculatedAbiFloor, EvaluatedBinary, PolicyFinding, WheelPolicyEvaluation};
use serde::Serialize;

/// Supported CLI output formats (`--format`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum OutputFormat {
    /// Human-readable terminal summary.
    Text,
    /// Structured JSON document.
    Json,
    /// GitHub-Flavored Markdown table summary.
    Markdown,
    /// GitHub Actions workflow annotations (`::error`, `::warning`, `::notice`).
    Github,
}

/// Structured output model for `binvet inspect`.
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "artifact_kind", rename_all = "snake_case")]
pub enum InspectReport {
    /// Wheel inspection report.
    Wheel {
        /// Full wheel policy evaluation.
        evaluation: Box<WheelPolicyEvaluation>,
    },
    /// Standalone ELF shared library inspection report.
    SharedLibrary {
        /// Evaluated ELF summary.
        binary: Box<EvaluatedBinary>,
        /// Calculated `manylinux` floor if applicable.
        calculated_abi_floor: Option<CalculatedAbiFloor>,
        /// Policy findings.
        findings: Vec<PolicyFinding>,
        /// Declared static-analysis limits.
        unverified_runtime_dimensions: Vec<String>,
    },
}

/// Render a [`GateReport`] (`check` / `diff`) in the requested [`OutputFormat`].
pub fn render_gate_report(
    report: &GateReport,
    format: OutputFormat,
) -> Result<String, serde_json::Error> {
    match format {
        OutputFormat::Json => {
            let mut s = serde_json::to_string_pretty(report)?;
            s.push('\n');
            Ok(s)
        }
        OutputFormat::Text => Ok(render_gate_text(report)),
        OutputFormat::Markdown => Ok(render_gate_markdown(report)),
        OutputFormat::Github => Ok(render_gate_github(report)),
    }
}

/// Render an [`InspectReport`] (`inspect`) in `text`, `json`, or `markdown` (or `github`).
pub fn render_inspect_report(
    report: &InspectReport,
    format: OutputFormat,
) -> Result<String, serde_json::Error> {
    match format {
        OutputFormat::Json => {
            let mut s = serde_json::to_string_pretty(report)?;
            s.push('\n');
            Ok(s)
        }
        OutputFormat::Text | OutputFormat::Github => Ok(render_inspect_text(report)),
        OutputFormat::Markdown => Ok(render_inspect_markdown(report)),
    }
}

fn render_gate_text(r: &GateReport) -> String {
    let mut out = String::new();
    let verdict_str = match r.verdict {
        GateVerdict::Compatible => "COMPATIBLE",
        GateVerdict::StandaloneOk => "STANDALONE_OK",
        GateVerdict::RegressionDetected => "REGRESSION_DETECTED",
    };
    let _ = writeln!(out, "binvet v{} — Verdict: {verdict_str}", r.tool_version);
    if let Some(ref pkg) = r.package {
        let base_v = r.baseline_version.as_deref().unwrap_or("none");
        let cand_v = r.candidate_version.as_deref().unwrap_or("unknown");
        let _ = writeln!(
            out,
            "Package: {pkg} ({base_v} -> {cand_v}) | Wheels: baseline={}, candidate={}",
            r.baseline_wheel_count, r.candidate_wheel_count
        );
    }

    if !r.comparisons.is_empty() {
        let _ = writeln!(out, "\nComparisons:");
        for c in &r.comparisons {
            let base = c.baseline_filename.as_deref().unwrap_or("<new>");
            let _ = writeln!(out, "  - {base} -> {}", c.candidate_filename);
            if c.baseline_declared_floor.is_some() || c.candidate_declared_floor.is_some() {
                let _ = writeln!(
                    out,
                    "      declared tag floor : {} -> {}",
                    c.baseline_declared_floor.as_deref().unwrap_or("-"),
                    c.candidate_declared_floor.as_deref().unwrap_or("-")
                );
            }
            if c.baseline_calculated_floor.is_some() || c.candidate_calculated_floor.is_some() {
                let _ = writeln!(
                    out,
                    "      calculated ABI floor: {} -> {}",
                    c.baseline_calculated_floor.as_deref().unwrap_or("-"),
                    c.candidate_calculated_floor.as_deref().unwrap_or("-")
                );
            }
            for (bin_path, map) in &c.symbol_floor_deltas {
                for (prefix, delta) in map {
                    let _ = writeln!(out, "      [{bin_path}] {prefix}: {delta}");
                }
            }
        }
    }

    if r.findings.is_empty() {
        let _ = writeln!(out, "\nFindings: none");
    } else {
        let _ = writeln!(out, "\nFindings ({}):", r.findings.len());
        for f in &r.findings {
            let sev = match f.severity {
                DiffSeverity::Error => "ERROR",
                DiffSeverity::Warn => "WARN",
                DiffSeverity::Info => "INFO",
            };
            let gate_mark = if f.triggered_failure { " [FAIL]" } else { "" };
            let loc = match (&f.artifact, &f.binary_path) {
                (Some(a), Some(b)) => format!(" ({a} :: {b})"),
                (Some(a), None) => format!(" ({a})"),
                _ => String::new(),
            };
            let _ = writeln!(out, "  [{sev}]{gate_mark} {:?}{loc}: {}", f.code, f.message);
        }
    }

    if !r.unverified_runtime_dimensions.is_empty() {
        let _ = writeln!(out, "\nStatic-Analysis Scope Notes:");
        for note in &r.unverified_runtime_dimensions {
            let _ = writeln!(out, "  * {note}");
        }
    }

    out
}

/// Public Markdown renderer also used to populate `$GITHUB_STEP_SUMMARY`.
pub fn render_gate_markdown(r: &GateReport) -> String {
    let mut out = String::new();
    let badge = match r.verdict {
        GateVerdict::Compatible => "PASS (`COMPATIBLE`)",
        GateVerdict::StandaloneOk => "PASS (`STANDALONE_OK`)",
        GateVerdict::RegressionDetected => "FAIL (`REGRESSION_DETECTED`)",
    };
    let _ = writeln!(out, "## `binvet` Compatibility Gate — {badge}\n");
    if let Some(ref pkg) = r.package {
        let _ = writeln!(
            out,
            "- **Package:** `{pkg}` (`{}` -> `{}`)\n- **Release Matrix:** `{}` baseline wheel(s) vs `{}` candidate wheel(s)\n",
            r.baseline_version.as_deref().unwrap_or("none"),
            r.candidate_version.as_deref().unwrap_or("unknown"),
            r.baseline_wheel_count,
            r.candidate_wheel_count
        );
    }

    if !r.comparisons.is_empty() {
        let _ = writeln!(
            out,
            "| Candidate Artifact | Declared Floor (`old -> new`) | Calculated Binary Floor (`old -> new`) |\n| :--- | :--- | :--- |"
        );
        for c in &r.comparisons {
            let decl = format!(
                "`{}` -> `{}`",
                c.baseline_declared_floor.as_deref().unwrap_or("-"),
                c.candidate_declared_floor.as_deref().unwrap_or("-")
            );
            let calc = format!(
                "`{}` -> `{}`",
                c.baseline_calculated_floor.as_deref().unwrap_or("-"),
                c.candidate_calculated_floor.as_deref().unwrap_or("-")
            );
            let _ = writeln!(out, "| `{}` | {decl} | {calc} |", c.candidate_filename);
        }
        out.push('\n');
    }

    if !r.findings.is_empty() {
        let _ = writeln!(out, "### Findings\n");
        for f in &r.findings {
            let sev = match f.severity {
                DiffSeverity::Error => "ERROR",
                DiffSeverity::Warn => "WARN",
                DiffSeverity::Info => "INFO",
            };
            let _ = writeln!(out, "- **[{sev}] `{:?}`**: {}", f.code, f.message);
        }
        out.push('\n');
    }

    if !r.unverified_runtime_dimensions.is_empty() {
        let _ = writeln!(
            out,
            "<details><summary>Unverified Runtime Dimensions (Static ELF Scope)</summary>\n"
        );
        for dim in &r.unverified_runtime_dimensions {
            let _ = writeln!(out, "- `{dim}`");
        }
        let _ = writeln!(out, "\n</details>");
    }

    out
}

fn render_gate_github(r: &GateReport) -> String {
    let mut out = String::new();
    for f in &r.findings {
        let level = match f.severity {
            DiffSeverity::Error => "error",
            DiffSeverity::Warn => "warning",
            DiffSeverity::Info => "notice",
        };
        let title = format!("binvet {:?}", f.code);
        let msg = escape_gha_message(&f.message);
        if let Some(ref art) = f.artifact {
            let _ = writeln!(
                out,
                "::{level} file={},title={title}::{msg}",
                escape_gha_prop(art)
            );
        } else {
            let _ = writeln!(out, "::{level} title={title}::{msg}");
        }
    }
    if out.is_empty() {
        let _ = writeln!(
            out,
            "::notice title=binvet::Compatibility check passed ({:?})",
            r.verdict
        );
    }
    out
}

fn escape_gha_message(s: &str) -> String {
    s.replace('%', "%25")
        .replace('\r', "%0D")
        .replace('\n', "%0A")
}

fn escape_gha_prop(s: &str) -> String {
    escape_gha_message(s)
        .replace(':', "%3A")
        .replace(',', "%2C")
}

fn render_inspect_text(report: &InspectReport) -> String {
    let mut out = String::new();
    match report {
        InspectReport::Wheel { evaluation } => {
            let _ = writeln!(
                out,
                "Wheel: {} ({} v{})",
                evaluation.filename, evaluation.distribution, evaluation.version
            );
            let _ = writeln!(
                out,
                "Declared Linux floor  : {}",
                evaluation
                    .declared_linux_floor
                    .as_ref()
                    .map_or("-", |d| d.canonical_tag.as_str())
            );
            let _ = writeln!(
                out,
                "Calculated ABI floor  : {}",
                evaluation
                    .calculated_abi_floor
                    .as_ref()
                    .map_or("-", |c| c.canonical_tag.as_str())
            );
            let _ = writeln!(out, "ELF binaries          : {}", evaluation.binaries.len());
            for (path, b) in &evaluation.binaries {
                let _ = writeln!(
                    out,
                    "  * {} ({:?}, {:?}, exports={}, deps={})",
                    path,
                    b.role,
                    b.elf.arch,
                    b.elf.exported_symbols().count(),
                    b.dependencies.len()
                );
                for d in &b.dependencies {
                    let _ = writeln!(
                        out,
                        "      DT_NEEDED {} -> {:?} ({:?})",
                        d.needed_name, d.status, d.category
                    );
                }
            }
            if !evaluation.findings.is_empty() {
                let _ = writeln!(out, "Policy findings:");
                for f in &evaluation.findings {
                    let _ = writeln!(out, "  [{:?}] {:?}: {}", f.severity, f.code, f.message);
                }
            }
        }
        InspectReport::SharedLibrary {
            binary,
            calculated_abi_floor,
            findings,
            ..
        } => {
            let _ = writeln!(
                out,
                "SharedLibrary: {} ({:?}, SONAME={:?})",
                binary.path, binary.elf.arch, binary.elf.soname
            );
            let _ = writeln!(
                out,
                "Calculated ABI floor: {}",
                calculated_abi_floor
                    .as_ref()
                    .map_or("-", |c| c.canonical_tag.as_str())
            );
            let _ = writeln!(
                out,
                "Exported symbols    : {}",
                binary.elf.exported_symbols().count()
            );
            for d in &binary.dependencies {
                let _ = writeln!(
                    out,
                    "  DT_NEEDED {} -> {:?} ({:?})",
                    d.needed_name, d.status, d.category
                );
            }
            for f in findings {
                let _ = writeln!(out, "  [{:?}] {:?}: {}", f.severity, f.code, f.message);
            }
        }
    }
    out
}

fn render_inspect_markdown(report: &InspectReport) -> String {
    let mut out = String::new();
    match report {
        InspectReport::Wheel { evaluation } => {
            let _ = writeln!(out, "## Wheel Inspection: `{}`\n", evaluation.filename);
            let _ = writeln!(
                out,
                "- **Declared floor:** `{}`\n- **Calculated ABI floor:** `{}`\n- **ELF count:** `{}`\n",
                evaluation
                    .declared_linux_floor
                    .as_ref()
                    .map_or("-", |d| d.canonical_tag.as_str()),
                evaluation
                    .calculated_abi_floor
                    .as_ref()
                    .map_or("-", |c| c.canonical_tag.as_str()),
                evaluation.binaries.len()
            );
        }
        InspectReport::SharedLibrary {
            binary,
            calculated_abi_floor,
            ..
        } => {
            let _ = writeln!(out, "## Shared Library Inspection: `{}`\n", binary.path);
            let _ = writeln!(
                out,
                "- **SONAME:** `{:?}`\n- **Calculated ABI floor:** `{}`\n- **Exported symbols:** `{}`\n",
                binary.elf.soname,
                calculated_abi_floor
                    .as_ref()
                    .map_or("-", |c| c.canonical_tag.as_str()),
                binary.elf.exported_symbols().count()
            );
        }
    }
    out
}
