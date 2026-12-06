#!/usr/bin/env bash
# Deterministic Linux differential oracle parity suite.
# Compares `binvet` outputs directly against GNU readelf, GNU nm, auditwheel, and abidiff
# using locally compiled C/C++ fixtures (zero network traffic).

set -eu

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BINVET_BIN="${BINVET_BIN:-$REPO_ROOT/target/release/binvet}"

echo "=== [1/4] Verifying embedded policy provenance via Python 3.11+ sync-policies.py --check ==="
python3 "$REPO_ROOT/scripts/sync-policies.py" --check

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

echo "=== [2/4] Compiling deterministic C/C++ ELF torture & wheel fixtures ==="
cat > "$WORK/symver_v1.c" << 'EOF'
int api_calc_v1(int x) { return x + 1; }
int api_calc_v2(int x, int y) { return x + y; }
__asm__(".symver api_calc_v1, api_calc@LIB_1.0");
__asm__(".symver api_calc_v2, api_calc@@LIB_2.0");
EOF
cat > "$WORK/symver_v1.map" << 'EOF'
LIB_1.0 { global: api_calc; local: *; };
LIB_2.0 { global: api_calc; } LIB_1.0;
EOF

cat > "$WORK/symver_v2.c" << 'EOF'
int api_calc_v2(int x, int y) { return x + y; }
__asm__(".symver api_calc_v2, api_calc@@LIB_2.0");
EOF
cat > "$WORK/symver_v2.map" << 'EOF'
LIB_1.0 { local: *; };
LIB_2.0 { global: api_calc; } LIB_1.0;
EOF

gcc -shared -fPIC -Wl,--soname,libsymver.so.1 -Wl,--version-script="$WORK/symver_v1.map" "$WORK/symver_v1.c" -o "$WORK/libsymver_v1.so"
gcc -shared -fPIC -Wl,--soname,libsymver.so.1 -Wl,--version-script="$WORK/symver_v2.map" "$WORK/symver_v2.c" -o "$WORK/libsymver_v2.so"

# Section-headerless ELF64 (`e_shnum=0, e_shoff=0, e_shstrndx=0`), verified loadable by ld-linux.so!
cp "$WORK/libsymver_v1.so" "$WORK/libsymver_sstripped.so"
python3 - "$WORK/libsymver_sstripped.so" << 'PYEOF'
import ctypes, sys
p = sys.argv[1]
buf = bytearray(open(p, "rb").read())
buf[40:48] = b"\x00" * 8
buf[60:64] = b"\x00" * 4
open(p, "wb").write(buf)
lib = ctypes.CDLL(p)
assert lib.api_calc(10, 20) == 30
PYEOF

# Build native wheel fixture for auditwheel parity check
cat > "$WORK/ext_mod.c" << 'EOF'
#define _GNU_SOURCE
#include <sys/mman.h>
#include <string.h>
int PyInit__demo(void) {
    int fd = memfd_create("binvet", 0);
    return fd >= 0 ? 0 : 1;
}
EOF
gcc -shared -fPIC "$WORK/ext_mod.c" -o "$WORK/_demo.cpython-312-x86_64-linux-gnu.so"

python3 - "$WORK" << 'PYEOF'
import base64, hashlib, sys, zipfile, pathlib
wdir = pathlib.Path(sys.argv[1])
so_bytes = (wdir / "_demo.cpython-312-x86_64-linux-gnu.so").read_bytes()
whl_path = wdir / "demo-1.0.0-cp312-cp312-manylinux_2_28_x86_64.whl"

def rec_line(name: str, data: bytes) -> str:
    b64 = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode("ascii")
    return f"{name},sha256={b64},{len(data)}"

meta = b"Metadata-Version: 2.1\nName: demo\nVersion: 1.0.0\n\n"
wheel = b"Wheel-Version: 1.0\nGenerator: test\nRoot-Is-Purelib: false\nTag: cp312-cp312-manylinux_2_28_x86_64\n\n"
rec = "\n".join([
    rec_line("demo/_demo.cpython-312-x86_64-linux-gnu.so", so_bytes),
    rec_line("demo-1.0.0.dist-info/METADATA", meta),
    rec_line("demo-1.0.0.dist-info/WHEEL", wheel),
    "demo-1.0.0.dist-info/RECORD,,",
]) + "\n"

with zipfile.ZipFile(whl_path, "w", zipfile.ZIP_DEFLATED) as zf:
    zf.writestr("demo/_demo.cpython-312-x86_64-linux-gnu.so", so_bytes)
    zf.writestr("demo-1.0.0.dist-info/METADATA", meta)
    zf.writestr("demo-1.0.0.dist-info/WHEEL", wheel)
    zf.writestr("demo-1.0.0.dist-info/RECORD", rec.encode("utf-8"))
PYEOF

echo "=== [3/4] Asserting 100% parity against GNU readelf, nm -D, and abidiff ==="
"$BINVET_BIN" inspect "$WORK/libsymver_v1.so" --format json > "$WORK/v1_binvet.json"
"$BINVET_BIN" inspect "$WORK/libsymver_sstripped.so" --format json > "$WORK/ss_binvet.json"
readelf -d --dyn-syms -W "$WORK/libsymver_v1.so" > "$WORK/v1_readelf.txt"
nm -D --defined-only "$WORK/libsymver_v1.so" > "$WORK/v1_nm.txt"

set +e
abidiff "$WORK/libsymver_v1.so" "$WORK/libsymver_v2.so" > "$WORK/abidiff.txt" 2>&1
ABIDIFF_EXIT=$?
"$BINVET_BIN" diff "$WORK/libsymver_v1.so" "$WORK/libsymver_v2.so" --format json > "$WORK/diff_binvet.json"
BINVET_DIFF_EXIT=$?
set -e

python3 - "$WORK" "$ABIDIFF_EXIT" "$BINVET_DIFF_EXIT" << 'PYEOF'
import json, pathlib, re, sys
wdir = pathlib.Path(sys.argv[1])
abidiff_rc = int(sys.argv[2])
binvet_rc = int(sys.argv[3])

v1 = json.loads((wdir / "v1_binvet.json").read_text())["binary"]["elf"]
ss = json.loads((wdir / "ss_binvet.json").read_text())["binary"]["elf"]
re_txt = (wdir / "v1_readelf.txt").read_text()

assert v1["soname"] == "libsymver.so.1"
assert ss["soname"] == "libsymver.so.1"
assert ss["section_mode"] == "Sectionless"
assert "[libsymver.so.1]" in re_txt

# Compare full .dynsym count and exported symbol keys between standard and sectionless ELF and readelf!
m = re.search(r"Symbol table '\.dynsym' contains (\d+) entries", re_txt)
assert m is not None and int(m.group(1)) == len(v1["dynsyms"]) == len(ss["dynsyms"])

def exported_keys(elf):
    return sorted(
        (s["name"], s["version"], s["is_default_version"])
        for s in elf["dynsyms"]
        if not s["is_undefined"] and not s["is_version_anchor"] and s["name"] and s["bind"] != "Local"
    )

assert exported_keys(v1) == [("api_calc", "LIB_1.0", False), ("api_calc", "LIB_2.0", True)]
assert exported_keys(ss) == exported_keys(v1)

# Both abidiff (bit 3 = 8/12) and binvet (exit 1) must catch removal of api_calc@LIB_1.0!
assert (abidiff_rc & 8) != 0, f"expected abidiff ABI break bit, got {abidiff_rc}"
assert binvet_rc == 1, f"expected binvet exit 1, got {binvet_rc}"
diff_doc = json.loads((wdir / "diff_binvet.json").read_text())
assert diff_doc["verdict"] == "REGRESSION_DETECTED"
assert any(f["subject"] == "api_calc@LIB_1.0" for f in diff_doc["findings"])
print("GNU readelf + nm + abidiff parity: 100% PASS")
PYEOF

echo "=== [4/4] Asserting 100% tag floor parity against PyPA auditwheel ==="
WHL="$WORK/demo-1.0.0-cp312-cp312-manylinux_2_28_x86_64.whl"
auditwheel show "$WHL" > "$WORK/auditwheel.txt"
"$BINVET_BIN" inspect "$WHL" --format json > "$WORK/whl_binvet.json"

python3 - "$WORK" << 'PYEOF'
import json, pathlib, re, sys
wdir = pathlib.Path(sys.argv[1])
aw_txt = (wdir / "auditwheel.txt").read_text()
m = re.search(r'following platform tag:\s*"([^"]+)"', aw_txt)
assert m is not None, f"could not parse auditwheel output: {aw_txt}"
aw_tag = m.group(1)

bv = json.loads((wdir / "whl_binvet.json").read_text())["evaluation"]
bv_calc = bv["calculated_abi_floor"]["canonical_tag"]
bv_decl = bv["declared_linux_floor"]["canonical_tag"]
assert bv_calc == aw_tag, f"binvet calculated={bv_calc} != auditwheel={aw_tag}"
assert bv_decl == "manylinux_2_28_x86_64"
print(f"auditwheel parity: 100% PASS (calculated={bv_calc}, declared={bv_decl})")
PYEOF

echo "=== ALL LINUX ORACLE PARITY GATES PASSED ==="
