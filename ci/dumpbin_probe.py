#!/usr/bin/env python3
"""Shows how dumpbin disassembles hand-written byte sequences.

    python ci/dumpbin_probe.py x64 "48 8B 05 10 00 00 00" "66 E8 00 00 00 00" ...
    python ci/dumpbin_probe.py x86 "C4 00" ...

Each argument becomes its own code section in a COFF object file, followed by
INT3 padding, so dumpbin starts decoding every case at offset 0 and one case
cannot shift the next. The object is written to a temporary directory and
disassembled with `dumpbin /disasm:bytes`. This is how the special cases in
ci/README.md were checked against Microsoft's disassembler.
"""

import os
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

PAD = 16  # INT3 bytes after each case

def dumpbin() -> str:
    exe = os.environ.get("DUMPBIN")
    if exe:
        return exe
    root = Path(r"C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Tools\MSVC")
    found = sorted(root.glob("*/bin/Hostx64/x64/dumpbin.exe"))
    if not found:
        sys.exit("dumpbin.exe not found; set DUMPBIN")
    return str(found[-1])


def coff_object(machine: int, cases: list[bytes]) -> bytes:
    """A minimal COFF object: one executable section per case, no symbols."""
    n = len(cases)
    header_size = 20 + 40 * n
    raw = [c + b"\xcc" * PAD for c in cases]
    offsets, pos = [], header_size
    for r in raw:
        offsets.append(pos)
        pos += len(r)
    symtab = pos
    out = struct.pack("<HHIIIHH", machine, n, 0, symtab, 0, 0, 0)
    for r, off in zip(raw, offsets):
        out += struct.pack("<8sIIIIIIHHI", b".text", 0, 0, len(r), off, 0, 0, 0, 0, 0x60500020)
    out += b"".join(raw)
    out += struct.pack("<I", 4)  # empty string table
    return out


def main() -> None:
    if len(sys.argv) < 3 or sys.argv[1] not in ("x64", "x86"):
        sys.exit(__doc__)
    machine = 0x8664 if sys.argv[1] == "x64" else 0x14C
    cases = [bytes.fromhex(arg) for arg in sys.argv[2:]]
    with tempfile.TemporaryDirectory() as tmp:
        obj = Path(tmp) / "probe.obj"
        obj.write_bytes(coff_object(machine, cases))
        text = subprocess.run([dumpbin(), "/disasm:bytes", "/nologo", str(obj)],
                              capture_output=True, text=True).stdout
    case = -1
    for line in text.splitlines():
        if line.startswith("SECTION HEADER") or line.strip().startswith("RAW DATA"):
            continue
        s = line.rstrip()
        if s.strip() == "Summary":
            break
        if not s or s.startswith("Dump of file") or s.startswith("File Type"):
            continue
        if s.strip().startswith("0000000000000000:") or (s.startswith("  00000000:")):
            case += 1
            print(f"--- case {case}: {sys.argv[2 + case] if case + 2 < len(sys.argv) else '?'}")
        if s.split(":")[-1].strip().startswith("CC") and "int         3" in s:
            continue
        print(s)


if __name__ == "__main__":
    main()
