#!/usr/bin/env python3
"""Deterministic updater and verifier for embedded policy and ABI tables.

Uses only the Python 3.11+ standard library (tomllib, json, hashlib, urllib).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import sys
import tomllib
import urllib.request

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
DATA_DIR = REPO_ROOT / "data"

DEFAULT_AUDITWHEEL_TAG = "6.8.2"
DEFAULT_AUDITWHEEL_COMMIT = "26d25b5fa7fff2fe976a7c7c00423dcdc1334349"
DEFAULT_CPYTHON_TAG = "v3.15.2"
DEFAULT_CPYTHON_COMMIT = "5e58eaad7c58df58dfa8ea549c87996e01dd1077"


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical_json_bytes(obj: object) -> bytes:
    return (json.dumps(obj, indent=2, sort_keys=True) + "\n").encode("utf-8")


def fetch_bytes(url: str) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "binvet-policy-sync/0.1"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        return resp.read()


def build_stable_abi_payload(raw_toml: bytes, tag: str, commit: str) -> dict[str, object]:
    parsed = tomllib.loads(raw_toml.decode("utf-8"))
    symbols: list[dict[str, object]] = []
    for kind in ("function", "data"):
        group = parsed.get(kind, {})
        if not isinstance(group, dict):
            continue
        for name, meta in group.items():
            if not isinstance(meta, dict):
                continue
            symbols.append(
                {
                    "abi_only": bool(meta.get("abi_only", False)),
                    "added": str(meta.get("added", "3.2")),
                    "ifdef": meta.get("ifdef"),
                    "kind": kind,
                    "name": name,
                }
            )
    symbols.sort(key=lambda item: (str(item["name"]), str(item["kind"])))
    return {
        "schema_version": 1,
        "source_commit": commit,
        "source_tag": tag,
        "symbols": symbols,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--auditwheel-tag", default=DEFAULT_AUDITWHEEL_TAG)
    parser.add_argument("--auditwheel-commit", default=DEFAULT_AUDITWHEEL_COMMIT)
    parser.add_argument("--cpython-tag", default=DEFAULT_CPYTHON_TAG)
    parser.add_argument("--cpython-commit", default=DEFAULT_CPYTHON_COMMIT)
    parser.add_argument(
        "--check",
        action="store_true",
        help="Verify committed data/ files against data/PROVENANCE.json offline.",
    )
    args = parser.parse_args()

    prov_path = DATA_DIR / "PROVENANCE.json"
    if args.check:
        prov = json.loads(prov_path.read_text(encoding="utf-8"))
        for entry in prov["files"]:
            target = DATA_DIR / entry["file"]
            actual = sha256_hex(target.read_bytes())
            if actual != entry["output_sha256"]:
                print(
                    f"MISMATCH {entry['file']}: expected {entry['output_sha256']}, got {actual}",
                    file=sys.stderr,
                )
                return 1
        print("OK: all data/ files match data/PROVENANCE.json")
        return 0

    aw_ref = args.auditwheel_commit or args.auditwheel_tag
    cp_ref = args.cpython_commit or args.cpython_tag

    ml_url = f"https://raw.githubusercontent.com/pypa/auditwheel/{aw_ref}/src/auditwheel/policy/manylinux-policy.json"
    musl_url = f"https://raw.githubusercontent.com/pypa/auditwheel/{aw_ref}/src/auditwheel/policy/musllinux-policy.json"
    abi_url = f"https://raw.githubusercontent.com/python/cpython/{cp_ref}/Misc/stable_abi.toml"

    ml_raw = fetch_bytes(ml_url)
    musl_raw = fetch_bytes(musl_url)
    abi_raw = fetch_bytes(abi_url)

    ml_out = canonical_json_bytes(json.loads(ml_raw.decode("utf-8")))
    musl_out = canonical_json_bytes(json.loads(musl_raw.decode("utf-8")))
    abi_out = canonical_json_bytes(
        build_stable_abi_payload(abi_raw, args.cpython_tag, args.cpython_commit)
    )

    DATA_DIR.mkdir(parents=True, exist_ok=True)
    (DATA_DIR / "manylinux-policy.json").write_bytes(ml_out)
    (DATA_DIR / "musllinux-policy.json").write_bytes(musl_out)
    (DATA_DIR / "cpython-stable-abi.json").write_bytes(abi_out)

    provenance = {
        "schema_version": 1,
        "files": [
            {
                "file": "manylinux-policy.json",
                "input_sha256": sha256_hex(ml_raw),
                "license": "MIT",
                "output_sha256": sha256_hex(ml_out),
                "upstream_commit": args.auditwheel_commit,
                "upstream_path": "src/auditwheel/policy/manylinux-policy.json",
                "upstream_repo": "https://github.com/pypa/auditwheel",
                "upstream_tag": args.auditwheel_tag,
            },
            {
                "file": "musllinux-policy.json",
                "input_sha256": sha256_hex(musl_raw),
                "license": "MIT",
                "output_sha256": sha256_hex(musl_out),
                "upstream_commit": args.auditwheel_commit,
                "upstream_path": "src/auditwheel/policy/musllinux-policy.json",
                "upstream_repo": "https://github.com/pypa/auditwheel",
                "upstream_tag": args.auditwheel_tag,
            },
            {
                "file": "cpython-stable-abi.json",
                "input_sha256": sha256_hex(abi_raw),
                "license": "PSF-2.0",
                "output_sha256": sha256_hex(abi_out),
                "upstream_commit": args.cpython_commit,
                "upstream_path": "Misc/stable_abi.toml",
                "upstream_repo": "https://github.com/python/cpython",
                "upstream_tag": args.cpython_tag,
            },
        ],
    }
    prov_path.write_bytes(canonical_json_bytes(provenance))
    print("Synchronized data/ policy files and updated data/PROVENANCE.json")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
