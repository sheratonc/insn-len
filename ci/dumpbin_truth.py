#!/usr/bin/env python3
"""Checks insn::decode against Microsoft's disassembler on real binaries.

    python ci/dumpbin_truth.py --checker build/check_lengths.exe [options]

For every PE file it runs `dumpbin /disasm:bytes`, parses the listing, and
hands each instruction to check_lengths (ci/check_lengths.cpp) together
with the bytes that follow it in the file. check_lengths decodes them with
insn::decode and compares the length with the number of bytes dumpbin
printed. Instructions dumpbin fails to decode (it prints the byte and no
mnemonic) are skipped and counted separately. Mismatches that are one of
dumpbin's known mistakes (KNOWN below, explained in ci/README.md) are
reported by kind; any other mismatch makes the script exit with status 1.

Options:
    --x64-dir DIR      64-bit binaries   [C:\\Windows\\System32]
    --x86-dir DIR      32-bit binaries   [C:\\Windows\\SysWOW64]
    --sample N         N files per mode, spread evenly over the sorted list
    --max-mb N         skip files larger than N MB [64]
    --files F...       check these files only (mode from the PE header)
    --jobs N           parallel workers [CPU count]
    --report FILE      write the per-file results and mismatches as JSON
    --corpus DIR       write one test vector per encoding shape to DIR/system32.txt

dumpbin's listing looks like this; bytes past the sixth go on continuation
lines, and a failed decode is a byte with no mnemonic:

      0000000180001010: 48 FF 25 69 43 00  jmp         qword ptr [0000000180005380h]
                        00
      0000000180001017: 06
"""

import argparse
import json
import os
import re
import struct
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ProcessPoolExecutor, as_completed
from pathlib import Path

LINE = re.compile(r"^  ([0-9A-F]{8}|[0-9A-F]{16}): (.*)$")
CONT = re.compile(r"^ +((?:[0-9A-F]{2} ?)+)$")
HEX2 = re.compile(r"^[0-9A-F]{2}$")
CONTEXT = 16  # bytes handed to the decoder for each instruction (it may read up to 15)


LEGACY_PREFIXES = {0x66, 0x67, 0xF0, 0xF2, 0xF3, 0x2E, 0x36, 0x3E, 0x26, 0x64, 0x65}

# Encodings dumpbin decodes that the CPU does not, so insn::decode disagrees on
# purpose. Each one is explained, with the SDM reference, in ci/README.md.
KNOWN = {
    "rex-before-vex": "REX before a VEX, EVEX or XOP prefix (#UD; dumpbin merges the REX bits)",
    "prefix-before-evex": "66, F2, F3 or F0 before an EVEX prefix (#UD; dumpbin rejects the same prefixes before VEX)",
    "xbegin-66-x64": "66 C7 /7 (XBEGIN) in 64-bit mode: dumpbin reads rel32 but computes the target from rel16",
}


def classify(mismatch: str) -> str | None:
    """Names the known dumpbin mistake a mismatch line from check_lengths is, or None."""
    parts = mismatch.split()
    mode, ref, ours = parts[0], int(parts[2][4:]), int(parts[3][5:])
    code = bytes.fromhex(parts[-1].split("=", 1)[1])
    i, rex = 0, False
    while i < len(code) and (code[i] in LEGACY_PREFIXES or (mode == "x64" and code[i] & 0xF0 == 0x40)):
        rex = mode == "x64" and code[i] & 0xF0 == 0x40
        i += 1
    legacy = [b for b in code[:i] if b in (0x66, 0xF0, 0xF2, 0xF3)]
    if i + 2 > len(code):
        return None
    op, b1 = code[i], code[i + 1]
    vexlike = (op in (0xC4, 0xC5, 0x62) and (mode == "x64" or b1 >= 0xC0)) or (op == 0x8F and b1 & 0x1F >= 8)
    if ours == 0 and vexlike and rex:
        return "rex-before-vex"
    if ours == 0 and op == 0x62 and vexlike and legacy:
        return "prefix-before-evex"
    if mode == "x64" and op == 0xC7 and (b1 >> 3) & 7 == 7 and 0x66 in code[:i] and ours + 2 == ref:
        return "xbegin-66-x64"
    return None


def find_dumpbin() -> str:
    exe = os.environ.get("DUMPBIN")
    if exe:
        return exe
    root = Path(r"C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Tools\MSVC")
    found = sorted(root.glob("*/bin/Hostx64/x64/dumpbin.exe"))
    if not found:
        sys.exit("dumpbin.exe not found; set DUMPBIN")
    return str(found[-1])


def pe_layout(data: bytes):
    """(mode, image_base, [(rva, image bytes)]) for every section, or None."""
    if len(data) < 0x40 or data[:2] != b"MZ":
        return None
    nt = struct.unpack_from("<I", data, 0x3C)[0]
    if nt + 24 > len(data) or data[nt:nt + 4] != b"PE\0\0":
        return None
    machine, nsec = struct.unpack_from("<HH", data, nt + 4)
    opt_size = struct.unpack_from("<H", data, nt + 20)[0]
    opt = nt + 24
    if machine == 0x8664:
        mode, base = 1, struct.unpack_from("<Q", data, opt + 24)[0]
    elif machine == 0x14C:
        mode, base = 0, struct.unpack_from("<I", data, opt + 28)[0]
    else:
        return None
    sections = []
    sh = opt + opt_size
    for k in range(nsec):
        off = sh + 40 * k
        if off + 40 > len(data):
            break
        vsize, rva, rawsize, rawptr = struct.unpack_from("<IIII", data, off + 8)
        size = max(vsize, rawsize) if vsize == 0 else vsize
        raw = data[rawptr:rawptr + min(rawsize, size)]
        sections.append((rva, raw + bytes(size - len(raw))))  # memory is zero-filled past the raw data
    return mode, base, sections


def parse_listing(stream):
    """Yields (address, [bytes], mnemonic text) for each instruction in dumpbin's output."""
    addr, raw, text = None, None, None
    for line in stream:
        line = line.rstrip("\r\n")
        m = LINE.match(line)
        if m:
            if addr is not None:
                yield addr, raw, text
            rest = m.group(2)
            tokens = rest[:19].split()
            if not all(HEX2.match(t) for t in tokens):
                addr = None
                continue
            addr, raw, text = int(m.group(1), 16), [int(t, 16) for t in tokens], rest[19:].strip()
            continue
        if addr is not None:
            c = CONT.match(line)
            if c and line.startswith(" " * 12):
                raw.extend(int(t, 16) for t in c.group(1).split())
                continue
            yield addr, raw, text
            addr = None
    if addr is not None:
        yield addr, raw, text


def check_file(path: str, checker: str, dumpbin: str, tmpdir: str) -> dict:
    data = Path(path).read_bytes()
    layout = pe_layout(data)
    out = {"file": path, "mode": None, "compared": 0, "mismatched": 0, "skipped": 0}
    if not layout:
        out["error"] = "not an x86/x64 PE file"
        return out
    mode, base, sections = layout
    out["mode"] = "x64" if mode else "x86"
    records = bytearray()
    zmm = ymm = byte_errors = unmapped = 0
    sec_index = 0
    proc = subprocess.Popen([dumpbin, "/disasm:bytes", "/nologo", path], stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, text=True, encoding="latin-1", bufsize=1 << 20)
    for addr, raw, text in parse_listing(proc.stdout):
        rva = addr - base
        # Sections come in address order, so keep the current one cached.
        sec = sections[sec_index] if sec_index < len(sections) else None
        if not sec or not (sec[0] <= rva < sec[0] + len(sec[1])):
            sec = None
            for k, s in enumerate(sections):
                if s[0] <= rva < s[0] + len(s[1]):
                    sec, sec_index = s, k
                    break
        if sec is None:
            unmapped += 1
            continue
        off = rva - sec[0]
        ctx = sec[1][off:off + CONTEXT]
        if ctx[:len(raw)] != bytes(raw):
            byte_errors += 1
            continue
        decoded = 1 if text and not text.startswith("???") else 0
        if decoded and "mm" in text:
            if "zmm" in text:
                zmm += 1
            elif "ymm" in text:
                ymm += 1
        records += struct.pack("<BBBB", mode, decoded, len(raw), len(ctx)) + ctx + struct.pack("<Q", addr)
    proc.wait()
    report_path = os.path.join(tmpdir, f"{os.getpid()}-{abs(hash(path))}.txt")
    subprocess.run([checker, report_path], input=bytes(records), check=True)
    mismatches, corpus = [], []
    with open(report_path, encoding="ascii") as f:
        for line in f:
            key, _, value = line.rstrip("\n").partition(" ")
            if key == "mismatch":
                mismatches.append(value)
            elif key == "corpus":
                corpus.append(value)
            else:
                out[key] = int(value)
    os.remove(report_path)
    out.update(zmm_text=zmm, ymm_text=ymm, byte_errors=byte_errors, unmapped=unmapped,
               mismatches=mismatches, corpus=corpus)
    return out


def pick(files: list[Path], n: int | None) -> list[Path]:
    if n is None or n >= len(files):
        return files
    step = len(files) / n
    return [files[int(k * step)] for k in range(n)]


def binaries(directory: str, max_mb: int) -> list[Path]:
    root = Path(directory)
    found = [p for p in root.iterdir() if p.suffix.lower() in (".dll", ".exe", ".sys", ".cpl", ".ocx", ".drv")
             and p.is_file()]
    return sorted((p for p in found if p.stat().st_size <= max_mb << 20), key=lambda p: p.name.lower())


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--checker", required=True)
    ap.add_argument("--x64-dir", default=r"C:\Windows\System32")
    ap.add_argument("--x86-dir", default=r"C:\Windows\SysWOW64")
    ap.add_argument("--sample", type=int)
    ap.add_argument("--max-mb", type=int, default=64)
    ap.add_argument("--files", nargs="*")
    ap.add_argument("--jobs", type=int, default=os.cpu_count())
    ap.add_argument("--report")
    ap.add_argument("--corpus")
    args = ap.parse_args()

    if args.files:
        files = [Path(f) for f in args.files]
    else:
        files = pick(binaries(args.x64_dir, args.max_mb), args.sample) + \
                pick(binaries(args.x86_dir, args.max_mb), args.sample)
    dumpbin = find_dumpbin()
    checker = str(Path(args.checker).resolve())
    started = time.time()
    results = []
    with tempfile.TemporaryDirectory() as tmp, ProcessPoolExecutor(args.jobs) as pool:
        futures = {pool.submit(check_file, str(f), checker, dumpbin, tmp): f for f in files}
        for done, fut in enumerate(as_completed(futures), 1):
            try:
                results.append(fut.result())
            except Exception as e:  # keep going; report the file
                results.append({"file": str(futures[fut]), "mode": None, "error": repr(e)})
            if done % 50 == 0:
                print(f"  {done}/{len(files)} files, {time.time() - started:.0f}s", file=sys.stderr)
    results.sort(key=lambda r: (r.get("mode") or "", r["file"].lower()))

    print(f"{'mode':5} {'files':>6} {'compared':>12} {'mismatched':>10} {'skipped':>9} "
          f"{'vex':>9} {'evex':>8} {'xop':>5} {'3dnow':>5} {'zmm':>8} {'ymm':>8}")
    totals = {}
    for mode in ("x64", "x86"):
        rs = [r for r in results if r.get("mode") == mode and "compared" in r and "error" not in r]
        if not rs:
            continue
        t = {k: sum(r.get(k, 0) for r in rs) for k in
             ("compared", "matched", "mismatched", "skipped", "skipped_ours", "enc_legacy", "enc_vex2",
              "enc_vex3", "enc_evex", "enc_xop", "enc_amd3dnow", "evex_zmm", "evex_ymm", "vex_ymm",
              "zmm_text", "ymm_text", "byte_errors", "unmapped")}
        t["files"] = len(rs)
        t["files_with_code"] = sum(1 for r in rs if r.get("compared"))
        totals[mode] = t
        print(f"{mode:5} {t['files']:>6} {t['compared']:>12,} {t['mismatched']:>10,} {t['skipped']:>9,} "
              f"{t['enc_vex2'] + t['enc_vex3']:>9,} {t['enc_evex']:>8,} {t['enc_xop']:>5,} "
              f"{t['enc_amd3dnow']:>5,} {t['zmm_text']:>8,} {t['ymm_text']:>8,}")
    errors = [r for r in results if "error" in r]
    for mode, t in totals.items():
        if t["byte_errors"] or t["unmapped"]:
            print(f"{mode}: {t['byte_errors']} listing/file byte differences, {t['unmapped']} unmapped addresses")
    if errors:
        print(f"{len(errors)} files not checked (not x86/x64 PE, or failed): "
              + ", ".join(Path(r['file']).name for r in errors[:10]) + (" ..." if len(errors) > 10 else ""))
    known, unexplained = {}, []
    for r in results:
        for m in r.get("mismatches", []):
            kind = classify(m)
            if kind:
                known.setdefault((r["mode"], kind), []).append((Path(r["file"]).name, m))
            else:
                unexplained.append((Path(r["file"]).name, m))
    for (mode, kind), items in sorted(known.items()):
        print(f"{mode}: {len(items)} known dumpbin mistakes: {KNOWN[kind]}")
        for name, m in items[:3]:
            print(f"    {name}: {m}")
    print(f"unexplained mismatches: {len(unexplained)}")
    for name, m in unexplained[:40]:
        print(f"  {name}: {m}")
    print(f"{time.time() - started:.0f}s")

    if args.report:
        slim = [{k: v for k, v in r.items() if k != "corpus"} for r in results]
        Path(args.report).write_text(json.dumps({"totals": totals, "files": slim}, indent=1))
    if args.corpus:
        write_corpus(results, Path(args.corpus))
    if unexplained:
        sys.exit(1)


CORPUS_HEADER = """# insn-len test corpus: one instruction per encoding shape (see shape() in
# ci/check_lengths.cpp), from `dumpbin /disasm` over {source}.
# Each line is the mode, the instruction's bytes and the length dumpbin decoded.
# Regenerate with {script}.
"""


def write_corpus(results, outdir: Path) -> None:
    """One vector per encoding shape across all files; the first file (by name) wins."""
    outdir.mkdir(parents=True, exist_ok=True)
    seen, lines = set(), []
    for mode in ("x64", "x86"):
        for r in results:
            if r.get("mode") != mode:
                continue
            for entry in r.get("corpus", []):
                shape, hexbytes, length = entry.split()
                if shape not in seen:
                    seen.add(shape)
                    lines.append(f"{mode} {hexbytes} {length}")
    lines.sort()
    source = r"the x64 binaries in C:\Windows\System32 and the" + "\n# " + r"x86 ones in C:\Windows\SysWOW64"
    header = CORPUS_HEADER.format(source=source, script="python ci/dumpbin_truth.py --corpus tests/corpus")
    body = header + "".join(line + "\n" for line in lines)
    (outdir / "system32.txt").write_text(body, encoding="ascii", newline="\n")
    for mode in ("x64", "x86"):
        print(f"corpus {mode}: {sum(1 for line in lines if line.startswith(mode))} vectors")
    print(f"corpus: {len(body):,} bytes")


if __name__ == "__main__":
    main()
