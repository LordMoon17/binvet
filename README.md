# binvet

Zero-code-execution pre-publish compatibility gate for Python native wheels (`.whl`) and ELF shared libraries (`.so`).

> **Development status:** `v0.1.0` in active incremental implementation. No stable release has been tagged yet.

## What `binvet` checks (`v0.1.0` scope)

- **Release matrix regressions:** Dropped OS/architecture/Python wheels across a `dist/` release candidate compared against an existing release or `PyPI` (`PEP 691`), including `abi3` subsumption and `Requires-Python` floor alignment.
- **Calculated ABI floor vs. published wheel tag:** Evaluates non-weak `SHT_GNU_VERNEED` symbol requirements (`GLIBC`, `GLIBCXX`, `CXXABI`, `GCC`) and `DT_NEEDED` libraries against embedded `manylinux` (`PEP 600`) and `musllinux` (`PEP 656`) policies, separating the binary ABI floor from the declared wheel tag.
- **Static `dl-load.c` intra-wheel link resolution:** Models `DT_RUNPATH` precedence over `DT_RPATH`, transitive `DT_RPATH` vs. direct-only `DT_RUNPATH`, `$ORIGIN` expansion, insecure empty `:` CWD segments, exact filename presence inside `.whl` archives, and strong `SHN_UNDEF` satisfaction across vendored libraries.
- **Profile-aware linkage comparison:** Applies distinct rules to Python extension modules (`PyInit_*` + `PEP 384` `abi3` verification), vendored wheel shared objects, and standalone `cdylib`/C shared libraries (`SONAME` and versioned `.symver` `@`/`@@` exports).
- **Hardened zero-execution parsing:** Compiled with `#![forbid(unsafe_code)]`, denying `unwrap`, `expect`, `panic`, and unchecked slice indexing across all workspace crates. Remote baselines are verified by full-artifact `SHA-256` before any ZIP or ELF bytes are parsed.

## Explicit `v0.1.0` boundaries

- **Binary formats parsed in depth:** ELF32 and ELF64 (`x86_64`, `aarch64`, `i686`, `armv7l`, `ppc64le`, `s390x`, `riscv64`, `loongarch64`). Windows `PE` (`.pyd`/`.dll`) and macOS `Mach-O` (`.dylib`) wheels are audited at the release-matrix tag level in `v0.1.0` (`SKIPPED_NON_ELF_V01` for internal binary inspection).
- **Static analysis limits:** Static ELF inspection cannot verify `dlopen()`/`ctypes` loads, runtime environment overrides (`LD_PRELOAD`, `LD_LIBRARY_PATH`), `musl` per-symbol minor version floors (as `musl` omits `SHT_GNU_VERNEED`), CPU microarchitecture instructions (`.text`), or stripped C/C++ struct layout mutations without DWARF. These dimensions are reported explicitly as unknown/unverifiable at runtime.

## Workspace layout

- `crates/binvet-archive` — Hardened ZIP/ZIP64 reader, signed/unsigned Data Descriptor verification, full physical span partitioning, and `.dist-info/RECORD` checking.
- `crates/binvet-elf` — Safe ELF32/ELF64 parser supporting extended numbering (`SHN_XINDEX`, `PN_XNUM`, `SHT_SYMTAB_SHNDX`), `e_shnum=0` disambiguation, and `SHT_*` vs. `PT_DYNAMIC` cross-verification.
- `crates/binvet-policy` — Static `dl-load.c` dependency classification, `manylinux`/`musllinux` policy evaluation, and CPython `abi3` symbol validation.
- `crates/binvet-diff` — Release matrix coverage diffing and profile-specific binary compatibility comparison.
- `crates/binvet-pypi` — `PEP 691` JSON client with mandatory whole-wheel `SHA-256` verification, content-addressed cache, and `--offline` mode.
- `crates/binvet-cli` — Command-line interface (`check`, `diff`, `inspect`) and `text`/`json`/`markdown`/`github` formatters.

## License

Dual-licensed under `MIT OR Apache-2.0` ([LICENSE-MIT](LICENSE-MIT), [LICENSE-APACHE](LICENSE-APACHE)). Embedded upstream policy data notices are documented in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
