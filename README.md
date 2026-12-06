# binvet

Zero-code-execution pre-publish compatibility gate for Python native wheels (`.whl`) and ELF shared libraries (`.so`), written in safe Rust (`#![forbid(unsafe_code)]`).

`binvet` catches silent `GLIBC`/`GLIBCXX`/`manylinux` floor bumps, dropped architecture/Python wheels in multi-job CI matrices, broken `$ORIGIN` `DT_RPATH`/`DT_RUNPATH` vendoring, `PEP 384` `abi3` leaks, and `.symver` ABI removals **before** publishing a release to PyPI.

## Why `binvet` exists

Existing tools solve adjacent pieces in isolation, leaving a gap between `cibuildwheel` / `maturin` and `pypi-publish`:

- **`auditwheel show`** checks whether a single wheel matches its *own* declared tag. If a CI runner upgrade silently moves your build from `manylinux_2_17` to `manylinux_2_28` (for example, pulling `memfd_create@GLIBC_2.27`), `auditwheel` exits `0` because the new wheel is consistent with `manylinux_2_28` — even though users on older enterprise Linux distributions can no longer install or import your package.
- **`abidiff` / `abipkgdiff`** do not open `.whl` archives, ignore imported `SHT_GNU_VERNEED` symbol floors (`GLIBC_2.27`), and emit false positives on `_init`/`_fini` or `auditwheel` hash suffixes.
- **`binvet check dist/*.whl --against pypi`** compares your newly built release candidate against the previous release on PyPI (or a local baseline directory) without executing untrusted code, pinpointing exact culprit symbols and matrix regressions.

## Quick start

### Build from source

```bash
cargo install --path crates/binvet-cli --locked
```

### CLI usage

```bash
# 1. Pre-publish gate against the latest stable non-yanked release on PyPI:
binvet check "dist/*.whl" --against pypi

# 2. Compare against a pinned baseline version or local directory:
binvet check dist/ --against pypi:cffi@1.17.1 --json-out report.json
binvet check dist/ --against ./previous-release/

# 3. Direct diff between two wheels or two standalone C/Rust cdylib .so binaries:
binvet diff old.whl new.whl
binvet diff libfoo_v1.so libfoo_v2.so --mode shared-lib

# 4. Inspect ELF linkage surface, static dl-load.c resolution, and ABI floor:
binvet inspect dist/mypkg-1.2.0-cp312-abi3-manylinux_2_17_x86_64.whl
```

**Exit codes:**
- `0` — `COMPATIBLE` or `STANDALONE_OK`
- `1` — Regression or policy violation triggered under `--fail-on`
- `2` — Operational, network, corrupt archive/ELF, or `SHA-256` integrity error

### GitHub Action

Run right after collecting wheel artifacts and before publishing to PyPI:

```yaml
- uses: LordMoon17/binvet@main
  with:
    path: "dist/*.whl"
    against: "pypi"
    # Optional: allow intentional external runtime drivers (e.g. CUDA)
    # allow-external: "libcuda.so.1,libnvidia-ml.so.1"
```

## Technical guarantees vs. static-analysis boundaries (`v0.1.0`)

`binvet` separates proven static facts from runtime behavior and never presents static ELF checks as absolute execution guarantees:

1. **Calculated ABI floor vs. published wheel tag:** Evaluates non-weak `.gnu.version_r` requirements and `DT_NEEDED` libraries against embedded `PEP 600` (`manylinux_2_5` .. `manylinux_2_41`) and `PEP 656` (`musllinux_1_1`, `musllinux_1_2`) tables, flagging `TAG_EXCEEDS_CALCULATED_FLOOR` when a wheel promises broader compatibility than its binaries support, and distinguishing `CONSERVATIVE_DECLARED_TAG` when tags are stricter than binary requirements.
2. **Four-category dependency classification (`dl-load.c` rules):**
   - `STATICALLY_RESOLVED_VENDORED` — Resolved within the `.whl` via transitive `DT_RPATH` (when `DT_RUNPATH` is absent) or direct `DT_RUNPATH` + `$ORIGIN` to an exact filename of matching ELF architecture exporting all required strong symbols.
   - `POLICY_COMPLIANT_SYSTEM` / `POLICY_VIOLATION_*` — Evaluated against `manylinux`/`musllinux` `lib_whitelist` and symbol `blacklist`.
   - `DECLARED_ALLOWED_EXTERNAL` / `UNDECLARED_EXTERNAL_DEPENDENCY` / `HOST_ASSUMED_EXTERNAL` — Unbundled external shared libraries.
   - `UNKNOWN_*` / `RUNTIME_UNVERIFIABLE` — `$LIB`/`$PLATFORM` tokens, `DT_FILTER`/`DT_AUXILIARY`, `dlopen()`/`ctypes`, `LD_PRELOAD`/`LD_LIBRARY_PATH`, `musl` per-symbol version floors (as `musl` omits `SHT_GNU_VERNEED`), `.text` CPU ISA instructions (`AVX2`/`AVX-512`), and stripped C/C++ `struct` layout changes without DWARF.
3. **Platform scope in `v0.1.0`:** Deep binary inspection covers ELF32 and ELF64 (`x86_64`, `aarch64`, `i686`, `armv7l`, `ppc64le`, `s390x`, `riscv64`, `loongarch64`), including extended gABI numbering (`SHN_XINDEX`, `PN_XNUM`, `SHT_SYMTAB_SHNDX`) and sectionless `PT_DYNAMIC` binaries. Windows (`.pyd`/`.dll`) and macOS (`.dylib`) wheels are audited at the release-matrix and deployment-target tag level in `v0.1.0` (`SKIPPED_NON_ELF_V01`).
4. **Whole-artifact `SHA-256` barrier:** Remote wheels resolved via `PEP 691` are verified over their complete file bytes against `hashes.sha256` before any ZIP/ZIP64 or ELF parser runs.

## Architecture & documentation

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — Frozen `v0.1.0` engineering specification.
- [schema/report-v1.json](schema/report-v1.json) — JSON Schema for structured gate output.
- [CONTRIBUTING.md](CONTRIBUTING.md) — Development workflow, strict lint rules, and reproducible policy table synchronization (`scripts/sync-policies.py`).
- [SECURITY.md](SECURITY.md) — Parser threat model and vulnerability reporting.
- [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) — MIT (`pypa/auditwheel`) and PSF-2.0 (`python/cpython`) attributions for `data/`.

## License

Dual-licensed under `MIT OR Apache-2.0` ([LICENSE-MIT](LICENSE-MIT), [LICENSE-APACHE](LICENSE-APACHE)).
