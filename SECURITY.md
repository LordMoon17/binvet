# Security Policy

## Threat model

`binvet` is designed to inspect untrusted or potentially corrupted build artifacts (`.whl` archives and ELF shared objects) in CI pipelines without executing code:

1. **Zero code execution:** `binvet` never invokes `python`, `pip`, `ldd`, `dlopen()`, or target binaries.
2. **Whole-artifact cryptographic authentication:** Remote wheels fetched via `PEP 691` must match the expected `hashes.sha256` digest over the entire file before any archive or ELF parser runs. Partial HTTP range reads without whole-file authentication are intentionally excluded.
3. **Bounded resource consumption:** Archive entry counts, physical span non-overlap, streaming `64 KiB` `DEFLATE` decompression caps (`256 MiB` per entry, `512 MiB` per wheel), and monotonic ELF table bounds prevent memory exhaustion and parser loops.

## Reporting a vulnerability

Please report parser panics, out-of-memory bypasses, hash-verification flaws, or path-traversal issues privately through GitHub Security Advisories on `https://github.com/LordMoon17/binvet/security/advisories` before opening a public issue.
