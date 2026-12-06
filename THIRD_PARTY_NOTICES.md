# Third-Party Data Notices

The `binvet` source code is dual-licensed under `MIT OR Apache-2.0`. The repository also embeds machine-readable compatibility tables derived from the following open-source upstream projects (exact commit hashes and `SHA-256` checksums are recorded in `data/PROVENANCE.json`):

## 1. PyPA `auditwheel` Policy Definitions (`MIT`)

- **Files:** `data/manylinux-policy.json`, `data/musllinux-policy.json`
- **Upstream repository:** `https://github.com/pypa/auditwheel` (`src/auditwheel/policy/`)
- **Pinned release / commit:** `6.8.2` (`26d25b5fa7fff2fe976a7c7c00423dcdc1334349`)
- **Copyright & License:** Copyright (c) 2016 Robert T. McGibbon and PyPA contributors. Distributed under the MIT License (`https://github.com/pypa/auditwheel/blob/6.8.2/LICENSE`).

## 2. CPython Stable ABI Manifest (`PSF-2.0`)

- **File:** `data/cpython-stable-abi.json` (normalized symbol list extracted from `Misc/stable_abi.toml`)
- **Upstream repository:** `https://github.com/python/cpython` (`Misc/stable_abi.toml`)
- **Pinned release / commit:** `v3.15.2` (`5e58eaad7c58df58dfa8ea549c87996e01dd1077`)
- **Copyright & License:** Copyright (c) 2001-2026 Python Software Foundation; All Rights Reserved. Distributed under the Python Software Foundation License Version 2 (`PSF-2.0`, `https://github.com/python/cpython/blob/v3.15.2/LICENSE`).
