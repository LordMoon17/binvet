//! Execution orchestration for `check`, `diff`, and `inspect` subcommands.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{bail, Context, Result};
use binvet_archive::{inspect_wheel_bytes, inspect_wheel_path, ArchiveLimits, ArchiveSeverity};
use binvet_diff::{
    diff_two_shared_libraries, diff_two_wheels, evaluate_release_gate, pair_linux_wheels,
    FailPolicy, GateReport, GateVerdict, ReleaseWheelDescriptor,
};
use binvet_policy::{
    embedded_provenance, evaluate_standalone_elf, evaluate_wheel, PolicyCatalog, PolicySeverity,
    StableAbiCatalog, WheelPolicyEvaluation,
};
use binvet_pypi::{
    select_baseline_release, BaselineChannel, PypiClient, PypiClientConfig, PypiTargetSpec,
};
use clap::Parser;

use crate::cli::{CheckArgs, Cli, CliBaselineChannel, CliMode, Commands, DiffArgs, InspectArgs};
use crate::format::{
    render_gate_markdown, render_gate_report, render_inspect_report, InspectReport, OutputFormat,
};

/// Execute CLI from raw arguments and return exit code (`0` = pass, `1` = gate violation, `2` = error).
pub fn execute_from_iter<I, T>(args: I, stdout: &mut dyn Write, stderr: &mut dyn Write) -> i32
where
    I: IntoIterator<Item = T>,
    T: Into<std::ffi::OsString> + Clone,
{
    let cli = match Cli::try_parse_from(args) {
        Ok(c) => c,
        Err(clap_err) => {
            if clap_err.use_stderr() {
                let _ = write!(stderr, "{clap_err}");
                return 2;
            }
            let _ = write!(stdout, "{clap_err}");
            return 0;
        }
    };

    match dispatch_command(cli, stdout) {
        Ok(code) => code,
        Err(err) => {
            let _ = writeln!(stderr, "binvet error: {err:#}");
            2
        }
    }
}

fn dispatch_command(cli: Cli, stdout: &mut dyn Write) -> Result<i32> {
    // Self-verify embedded policy provenance integrity on startup.
    if let Err(msg) = embedded_provenance() {
        bail!("embedded policy provenance check failed: {msg}");
    }
    let catalog = PolicyCatalog::embedded().context("failed to load embedded policy catalog")?;
    let stable_abi =
        StableAbiCatalog::embedded().context("failed to load embedded CPython stable ABI table")?;

    match cli.command {
        Commands::Check(args) => run_check(&args, &catalog, &stable_abi, stdout),
        Commands::Diff(args) => run_diff(&args, &catalog, &stable_abi, stdout),
        Commands::Inspect(args) => run_inspect(&args, &catalog, &stable_abi, stdout),
    }
}

fn run_check(
    args: &CheckArgs,
    catalog: &PolicyCatalog,
    stable_abi: &StableAbiCatalog,
    stdout: &mut dyn Write,
) -> Result<i32> {
    let fail_policies = parse_fail_policies(&args.fail_on)?;
    let allow_ext = normalize_allow_external(&args.allow_external);
    let candidate_files = expand_input_paths(&args.paths)?;
    if candidate_files.is_empty() {
        bail!("no candidate artifacts matched {:?}", args.paths);
    }

    let is_shared_lib_check = match args.mode {
        CliMode::SharedLib => candidate_files.iter().all(|p| !has_whl_ext(p)),
        CliMode::Wheel => false,
        CliMode::Auto => {
            candidate_files.len() == 1
                && !has_whl_ext(
                    candidate_files
                        .first()
                        .map_or(Path::new(""), PathBuf::as_path),
                )
        }
    };

    if is_shared_lib_check {
        let Some(cand_so) = candidate_files.first() else {
            bail!("missing candidate shared library path");
        };
        if let Some(ref base_str) = args.against {
            let base_path = PathBuf::from(base_str);
            return run_shared_lib_pair_diff(
                &base_path,
                cand_so,
                &allow_ext,
                &fail_policies,
                args.format,
                args.json_out.as_deref(),
                catalog,
                stdout,
            );
        }
        let raw =
            fs::read(cand_so).with_context(|| format!("failed to read {}", cand_so.display()))?;
        let (_, _, findings) =
            evaluate_standalone_elf(&cand_so.display().to_string(), &raw, catalog, &allow_ext)?;
        let has_err = findings.iter().any(|f| f.severity == PolicySeverity::Error);
        let report = evaluate_release_gate(
            None,
            &[],
            &BTreeMap::new(),
            &[],
            &[],
            &fail_policies,
            args.require_baseline,
            catalog,
        );
        emit_gate_outputs(&report, args.format, args.json_out.as_deref(), stdout)?;
        return Ok(
            if has_err || report.verdict == GateVerdict::RegressionDetected {
                1
            } else {
                0
            },
        );
    }

    // Load and evaluate all candidate `.whl` files.
    let limits = ArchiveLimits {
        max_archive_bytes: Ord::max(args.max_download_bytes, 256 * 1024 * 1024),
        ..ArchiveLimits::default()
    };
    let mut cand_matrix = Vec::with_capacity(candidate_files.len());
    let mut cand_evals = Vec::with_capacity(candidate_files.len());

    for whl_path in &candidate_files {
        if !has_whl_ext(whl_path) {
            continue;
        }
        let insp = inspect_wheel_path(whl_path, &limits)
            .with_context(|| format!("failed to inspect candidate wheel {}", whl_path.display()))?;
        cand_matrix.push(ReleaseWheelDescriptor {
            wheel: insp.wheel_filename.clone(),
            requires_python: insp.metadata.requires_python.clone(),
        });
        let ev = evaluate_wheel(&insp, catalog, stable_abi, &allow_ext)
            .with_context(|| format!("policy evaluation failed on {}", whl_path.display()))?;
        cand_evals.push(ev);
    }

    if cand_evals.is_empty() {
        bail!("no .whl files found in candidate inputs {:?}", args.paths);
    }

    let (baseline_ver, baseline_matrix, baseline_evals) = match args.against.as_deref() {
        None => (None, Vec::new(), BTreeMap::new()),
        Some(target) if target == "pypi" || target.starts_with("pypi:") => resolve_pypi_baseline(
            target,
            args,
            &cand_matrix,
            &cand_evals,
            &allow_ext,
            &limits,
            catalog,
            stable_abi,
        )?,
        Some(local_target) => {
            resolve_local_baseline(local_target, &allow_ext, &limits, catalog, stable_abi)?
        }
    };

    let report = evaluate_release_gate(
        baseline_ver,
        &baseline_matrix,
        &baseline_evals,
        &cand_matrix,
        &cand_evals,
        &fail_policies,
        args.require_baseline,
        catalog,
    );

    emit_gate_outputs(&report, args.format, args.json_out.as_deref(), stdout)?;
    Ok(if report.verdict == GateVerdict::RegressionDetected {
        1
    } else {
        0
    })
}

type ResolvedBaseline = (
    Option<String>,
    Vec<ReleaseWheelDescriptor>,
    BTreeMap<String, WheelPolicyEvaluation>,
);

#[allow(clippy::too_many_arguments)]
fn resolve_pypi_baseline(
    target: &str,
    args: &CheckArgs,
    cand_matrix: &[ReleaseWheelDescriptor],
    cand_evals: &[WheelPolicyEvaluation],
    allow_ext: &BTreeSet<String>,
    limits: &ArchiveLimits,
    catalog: &PolicyCatalog,
    stable_abi: &StableAbiCatalog,
) -> Result<ResolvedBaseline> {
    let spec = PypiTargetSpec::parse(target)?;
    let pkg_name = match spec.package {
        Some(p) => p,
        None => cand_evals
            .first()
            .map(|e| e.distribution.clone())
            .context("unable to infer package name from candidate wheels for --against pypi")?,
    };

    let mut cfg = PypiClientConfig {
        index_url: args.index_url.clone(),
        offline: args.offline,
        max_download_bytes: args.max_download_bytes,
        timeout: Duration::from_secs(30),
        ..PypiClientConfig::default()
    };
    if let Some(ref cdir) = args.cache_dir {
        cfg.cache_dir = Some(cdir.clone());
    }
    let client = PypiClient::new(cfg)?;

    let Some(project) = client.fetch_project_metadata(&pkg_name)? else {
        return Ok((None, Vec::new(), BTreeMap::new()));
    };

    let channel = match args.baseline_channel {
        CliBaselineChannel::Stable => BaselineChannel::Stable,
        CliBaselineChannel::Pre => BaselineChannel::Pre,
    };

    let Some(selected) =
        select_baseline_release(&project, &pkg_name, spec.version.as_deref(), channel)?
    else {
        return Ok((None, Vec::new(), BTreeMap::new()));
    };

    // Selective download: ONLY fetch baseline Linux wheels paired with `cand_matrix`!
    let pairs = pair_linux_wheels(&selected.wheel_descriptors, cand_matrix, catalog);
    let mut needed_base_indices: BTreeSet<usize> = BTreeSet::new();
    for (_, base_idx_opt) in pairs {
        if let Some(bi) = base_idx_opt {
            let _ = needed_base_indices.insert(bi);
        }
    }

    let mut base_evals = BTreeMap::new();
    for bi in needed_base_indices {
        let Some(desc) = selected.wheel_descriptors.get(bi) else {
            continue;
        };
        let fname = &desc.wheel.filename;
        let Some(file_entry) = selected.files_by_name.get(fname) else {
            continue;
        };
        // Full-artifact SHA-256 verified BEFORE any byte enters `inspect_wheel_bytes`!
        let verified_bytes = client.fetch_verified_wheel(file_entry)?;
        let insp = inspect_wheel_bytes(fname, &verified_bytes, limits)
            .with_context(|| format!("failed to parse verified remote wheel {fname}"))?;
        let ev = evaluate_wheel(&insp, catalog, stable_abi, allow_ext)
            .with_context(|| format!("failed to evaluate remote wheel {fname}"))?;
        base_evals.insert(fname.clone(), ev);
    }

    Ok((
        Some(selected.version),
        selected.wheel_descriptors,
        base_evals,
    ))
}

fn resolve_local_baseline(
    local_target: &str,
    allow_ext: &BTreeSet<String>,
    limits: &ArchiveLimits,
    catalog: &PolicyCatalog,
    stable_abi: &StableAbiCatalog,
) -> Result<ResolvedBaseline> {
    let files = expand_input_paths(&[local_target.to_string()])?;
    let mut matrix = Vec::new();
    let mut evals = BTreeMap::new();
    let mut ver = None;

    for f in files {
        if !has_whl_ext(&f) {
            continue;
        }
        let insp = inspect_wheel_path(&f, limits)
            .with_context(|| format!("failed to inspect baseline wheel {}", f.display()))?;
        if ver.is_none() {
            ver = Some(insp.wheel_filename.version.clone());
        }
        matrix.push(ReleaseWheelDescriptor {
            wheel: insp.wheel_filename.clone(),
            requires_python: insp.metadata.requires_python.clone(),
        });
        let ev = evaluate_wheel(&insp, catalog, stable_abi, allow_ext)?;
        evals.insert(ev.filename.clone(), ev);
    }

    Ok((ver, matrix, evals))
}

fn run_diff(
    args: &DiffArgs,
    catalog: &PolicyCatalog,
    stable_abi: &StableAbiCatalog,
    stdout: &mut dyn Write,
) -> Result<i32> {
    let allow_ext = normalize_allow_external(&args.allow_external);
    let fail_policies: BTreeSet<FailPolicy> = FailPolicy::default_set().into_iter().collect();

    let both_wheels = has_whl_ext(&args.old) && has_whl_ext(&args.new);
    if both_wheels && args.mode != CliMode::SharedLib {
        let limits = ArchiveLimits::default();
        let old_insp = inspect_wheel_path(&args.old, &limits)
            .with_context(|| format!("failed to read {}", args.old.display()))?;
        let new_insp = inspect_wheel_path(&args.new, &limits)
            .with_context(|| format!("failed to read {}", args.new.display()))?;
        let old_ev = evaluate_wheel(&old_insp, catalog, stable_abi, &allow_ext)?;
        let new_ev = evaluate_wheel(&new_insp, catalog, stable_abi, &allow_ext)?;
        let report = diff_two_wheels(&old_ev, &new_ev, false, &fail_policies);
        emit_gate_outputs(&report, args.format, args.json_out.as_deref(), stdout)?;
        return Ok(if report.verdict == GateVerdict::RegressionDetected {
            1
        } else {
            0
        });
    }

    if both_wheels && args.mode == CliMode::SharedLib {
        let limits = ArchiveLimits::default();
        let old_insp = inspect_wheel_path(&args.old, &limits)?;
        let new_insp = inspect_wheel_path(&args.new, &limits)?;
        let old_ev = evaluate_wheel(&old_insp, catalog, stable_abi, &allow_ext)?;
        let new_ev = evaluate_wheel(&new_insp, catalog, stable_abi, &allow_ext)?;
        let report = diff_two_wheels(&old_ev, &new_ev, true, &fail_policies);
        emit_gate_outputs(&report, args.format, args.json_out.as_deref(), stdout)?;
        return Ok(if report.verdict == GateVerdict::RegressionDetected {
            1
        } else {
            0
        });
    }

    run_shared_lib_pair_diff(
        &args.old,
        &args.new,
        &allow_ext,
        &fail_policies,
        args.format,
        args.json_out.as_deref(),
        catalog,
        stdout,
    )
}

#[allow(clippy::too_many_arguments)]
fn run_shared_lib_pair_diff(
    old_path: &Path,
    new_path: &Path,
    allow_ext: &BTreeSet<String>,
    fail_policies: &BTreeSet<FailPolicy>,
    format: OutputFormat,
    json_out: Option<&Path>,
    catalog: &PolicyCatalog,
    stdout: &mut dyn Write,
) -> Result<i32> {
    let old_raw =
        fs::read(old_path).with_context(|| format!("failed to read {}", old_path.display()))?;
    let new_raw =
        fs::read(new_path).with_context(|| format!("failed to read {}", new_path.display()))?;

    let (old_bin, old_floor, _) = evaluate_standalone_elf(
        &old_path.display().to_string(),
        &old_raw,
        catalog,
        allow_ext,
    )?;
    let (new_bin, new_floor, new_pf) = evaluate_standalone_elf(
        &new_path.display().to_string(),
        &new_raw,
        catalog,
        allow_ext,
    )?;

    let report = diff_two_shared_libraries(
        &old_bin,
        old_floor.as_ref(),
        &new_bin,
        new_floor.as_ref(),
        &new_pf,
        fail_policies,
    );
    emit_gate_outputs(&report, format, json_out, stdout)?;
    Ok(if report.verdict == GateVerdict::RegressionDetected {
        1
    } else {
        0
    })
}

fn run_inspect(
    args: &InspectArgs,
    catalog: &PolicyCatalog,
    stable_abi: &StableAbiCatalog,
    stdout: &mut dyn Write,
) -> Result<i32> {
    let allow_ext = normalize_allow_external(&args.allow_external);
    let (report, has_error) = if has_whl_ext(&args.artifact) {
        let insp = inspect_wheel_path(&args.artifact, &ArchiveLimits::default())
            .with_context(|| format!("failed to inspect {}", args.artifact.display()))?;
        let ev = evaluate_wheel(&insp, catalog, stable_abi, &allow_ext)?;
        let err = ev
            .findings
            .iter()
            .any(|f| f.severity == PolicySeverity::Error)
            || ev
                .archive_diagnostics
                .iter()
                .any(|d| d.severity == ArchiveSeverity::Error);
        (
            InspectReport::Wheel {
                evaluation: Box::new(ev),
            },
            err,
        )
    } else {
        let raw = fs::read(&args.artifact)
            .with_context(|| format!("failed to read {}", args.artifact.display()))?;
        let (bin, floor, findings) = evaluate_standalone_elf(
            &args.artifact.display().to_string(),
            &raw,
            catalog,
            &allow_ext,
        )?;
        let err = findings.iter().any(|f| f.severity == PolicySeverity::Error);
        (
            InspectReport::SharedLibrary {
                binary: Box::new(bin),
                calculated_abi_floor: floor,
                findings,
                unverified_runtime_dimensions: vec![
                    "RUNTIME_UNVERIFIABLE: C/C++ struct layout mutations without DWARF".to_string(),
                    "RUNTIME_UNVERIFIABLE: CPU microarchitecture instructions in .text".to_string(),
                ],
            },
            err,
        )
    };

    let rendered = render_inspect_report(&report, args.format)?;
    write!(stdout, "{rendered}")?;

    if let Some(ref jpath) = args.json_out {
        let json_str = render_inspect_report(&report, OutputFormat::Json)?;
        if let Some(parent) = jpath.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        fs::write(jpath, json_str)?;
    }

    Ok(if has_error { 1 } else { 0 })
}

fn emit_gate_outputs(
    report: &GateReport,
    format: OutputFormat,
    json_out: Option<&Path>,
    stdout: &mut dyn Write,
) -> Result<()> {
    let rendered = render_gate_report(report, format)?;
    write!(stdout, "{rendered}")?;

    if let Some(jpath) = json_out {
        let json_str = render_gate_report(report, OutputFormat::Json)?;
        if let Some(parent) = jpath.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        fs::write(jpath, json_str)
            .with_context(|| format!("failed to write --json-out {}", jpath.display()))?;
    }

    // When running in `--format github`, automatically append Markdown summary to `$GITHUB_STEP_SUMMARY` if set!
    if format == OutputFormat::Github {
        if let Ok(summary_path) = std::env::var("GITHUB_STEP_SUMMARY") {
            if !summary_path.trim().is_empty() {
                let md = render_gate_markdown(report);
                if let Ok(mut file) = fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(&summary_path)
                {
                    let _ = writeln!(file, "{md}");
                }
            }
        }
    }

    Ok(())
}

fn parse_fail_policies(raw: &str) -> Result<BTreeSet<FailPolicy>> {
    let mut set = BTreeSet::new();
    for tok in raw.split(',') {
        let t = tok.trim();
        if t.is_empty() || t == "none" {
            continue;
        }
        set.insert(FailPolicy::parse_token(t)?);
    }
    Ok(set)
}

fn normalize_allow_external(items: &[String]) -> BTreeSet<String> {
    items
        .iter()
        .flat_map(|s| s.split([' ', ',']))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

/// Expand literal file paths, directory paths (`*.whl` inside dir), and simple `<dir>/*.<ext>` globs cross-platform.
pub fn expand_input_paths(inputs: &[String]) -> Result<Vec<PathBuf>> {
    let mut out = Vec::new();
    for raw in inputs {
        let p = Path::new(raw);
        if p.is_file() {
            out.push(p.to_path_buf());
            continue;
        }
        if p.is_dir() {
            let mut dir_whls: Vec<PathBuf> = fs::read_dir(p)
                .with_context(|| format!("failed to read directory {}", p.display()))?
                .filter_map(std::result::Result::ok)
                .map(|e| e.path())
                .filter(|ep| ep.is_file() && has_whl_ext(ep))
                .collect();
            dir_whls.sort();
            out.extend(dir_whls);
            continue;
        }
        // Support unexpanded shell globs such as `dist/*.whl` or `dist/*` (common on Windows PowerShell/GitHub Actions).
        if raw.contains('*') {
            let parent = p.parent().unwrap_or_else(|| Path::new("."));
            let dir = if parent.as_os_str().is_empty() {
                Path::new(".")
            } else {
                parent
            };
            let pattern = p.file_name().and_then(|s| s.to_str()).unwrap_or("*");
            if dir.is_dir() {
                let mut matched: Vec<PathBuf> = fs::read_dir(dir)
                    .with_context(|| format!("failed to read directory {}", dir.display()))?
                    .filter_map(std::result::Result::ok)
                    .map(|e| e.path())
                    .filter(|ep| {
                        ep.is_file()
                            && ep
                                .file_name()
                                .and_then(|n| n.to_str())
                                .is_some_and(|name| simple_wildcard_match(pattern, name))
                    })
                    .collect();
                matched.sort();
                out.extend(matched);
                continue;
            }
        }
        bail!("input path '{}' does not exist", raw);
    }
    Ok(out)
}

fn simple_wildcard_match(pattern: &str, text: &str) -> bool {
    if pattern == "*" {
        return true;
    }
    let parts: Vec<&str> = pattern.split('*').collect();
    if parts.len() == 1 {
        return pattern == text;
    }
    let mut rem = text;
    for (i, part) in parts.iter().enumerate() {
        if part.is_empty() {
            continue;
        }
        if i == 0 {
            let Some(rest) = rem.strip_prefix(part) else {
                return false;
            };
            rem = rest;
        } else if i + 1 == parts.len() {
            return rem.ends_with(part);
        } else {
            let Some(pos) = rem.find(part) else {
                return false;
            };
            rem = rem.get(pos + part.len()..).unwrap_or("");
        }
    }
    true
}

fn has_whl_ext(p: &Path) -> bool {
    p.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("whl"))
}
