#!/usr/bin/env python3
"""Checks insn::decode against dumpbin over the whole opcode space.

    python ci/dumpbin_opcodes.py --checker build/check_lengths.exe [--corpus DIR]

Real binaries (ci/dumpbin_truth.py) only contain what compilers emit. This
script also covers the rest: every opcode of the one-byte, 0F, 0F 38, 0F 3A
and 3DNow! maps, VEX maps 1, 2, 3, 5 and 7, EVEX maps 0-7 and XOP maps 8-31
(plus a sample of the undefined VEX maps), with register and memory ModRM
forms and every ModRM.reg value, behind the 66, 67, F0, F2, F3 and REX
prefixes, in both modes.

Each case is the instruction's leading bytes followed by 15 distinct filler
bytes, placed in its own section of a COFF object so dumpbin starts every
case at offset 0. The length dumpbin gives the first instruction of each
section is compared with insn::decode on the same bytes.
"""

import argparse
import os
import struct
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from dumpbin_truth import CORPUS_HEADER, KNOWN, classify, find_dumpbin, parse_listing  # noqa: E402

FILL = bytes(range(0x11, 0x20))  # 15 filler bytes, none of them a prefix
PER_OBJECT = 20000

# ModRM forms: register, [reg], disp32 / RIP-relative, SIB without base (disp32),
# SIB + disp8, disp32, and 16-bit addressing's [disp16] (rm=110 with 67 in 32-bit mode).
FORMS = [[0xC0], [0x00], [0x05], [0x04, 0x25], [0x44, 0x24], [0x80], [0x06]]


def modrm_variants():
    for reg in range(8):
        for form in ([0xC0], [0x00], [0x05]):
            yield [form[0] | reg << 3] + form[1:]
    yield from (f for f in FORMS[3:])


def cases(x64: bool):
    prefixes = [[], [0x66], [0x67], [0xF2], [0xF3], [0xF0]] + ([[0x48], [0x66, 0x48], [0x41]] if x64 else [[0x66, 0x67]])
    # one-byte map
    for op in range(256):
        for pf in prefixes:
            for mr in modrm_variants():
                yield pf + [op] + mr
    # 0F map
    for op in range(256):
        if op in (0x38, 0x3A):
            continue
        for pf in prefixes:
            for mr in modrm_variants():
                yield pf + [0x0F, op] + mr
    # 0F 38 / 0F 3A
    for esc in (0x38, 0x3A):
        for op in range(256):
            for pf in prefixes[:5]:
                for mr in FORMS[:4]:
                    yield pf + [0x0F, esc, op] + mr
    # 3DNow!: every suffix, register and memory forms
    for suffix in range(256):
        yield [0x0F, 0x0F, 0xC1, suffix]
        yield [0x0F, 0x0F, 0x05, 0, 0, 0, 0, suffix]
    # VEX: C5 (map 1) and C4 with every map; pp and L vary; R/X/B = 1 (inverted, as in 32-bit mode)
    for op in range(256):
        for pp in range(4):
            for L in (0, 1):
                for mr in FORMS[:4]:
                    yield [0xC5, 0xF8 | L << 2 | pp, op] + mr
                    for mmmmm in (1, 2, 3, 5, 7):
                        yield [0xC4, 0xE0 | mmmmm, 0x78 | L << 2 | pp, op] + mr
    for mmmmm in (0, 4, 6) + tuple(range(8, 32)):
        for op in (0x10, 0x58, 0xC2):
            yield [0xC4, 0xE0 | mmmmm, 0x78, op, 0xC0]
    for pf in ([0x66], [0xF2], [0xF3], [0xF0], [0x67]) + (([0x48],) if x64 else ()):
        yield pf + [0xC5, 0xF8, 0x10, 0xC0]
        yield pf + [0xC4, 0xE1, 0x78, 0x10, 0xC0]
        yield pf + [0x62, 0xF1, 0x7C, 0x48, 0x10, 0xC0]
        yield pf + [0x8F, 0xE8, 0x78, 0xC2, 0xC0]
    # EVEX: maps 0-7, every opcode, pp, register and memory forms
    for mmm in range(8):
        for op in range(256):
            for pp in range(4):
                for mr in FORMS[:4]:
                    yield [0x62, 0xF0 | mmm, 0x7C | pp, 0x48, op] + mr
    # EVEX reserved bits: P0 bit 3, P1 bit 2
    for op in (0x10, 0x58, 0xC2):
        yield [0x62, 0xF9, 0x7C, 0x48, op, 0xC0]
        yield [0x62, 0xF1, 0x78, 0x48, op, 0xC0]
    # XOP: maps 8-31
    for mmmmm in range(8, 32):
        for op in range(256):
            for mr in FORMS[:4]:
                yield [0x8F, 0xE0 | mmmmm, 0x78, op] + mr
    # 32-bit LES/LDS/BOUND/POP against VEX/EVEX/XOP: second byte with every mod
    for op in (0xC4, 0xC5, 0x62, 0x8F):
        for b1 in range(256):
            yield [op, b1, 0x78, 0x10, 0xC0]
    # long prefix runs
    for n in range(1, 16):
        yield [0x66] * n + [0x90]
        yield [0x2E] * n + [0x0F, 0x1F, 0x84, 0x00]


def coff(machine: int, blobs: list[bytes]) -> bytes:
    n = len(blobs)
    pos = 20 + 40 * n
    head = struct.pack("<HHIIIHH", machine, n, 0, 0, 0, 0, 0)
    sh, raw = bytearray(), bytearray()
    for b in blobs:
        sh += struct.pack("<8sIIIIIIHHI", b".text", 0, 0, len(b), pos + len(raw), 0, 0, 0, 0, 0x60500020)
        raw += b
    out = bytearray(head) + sh + raw
    struct.pack_into("<I", out, 8, len(out))  # symbol table pointer: empty, then the string table size
    return bytes(out) + struct.pack("<I", 4)


def first_lengths(dumpbin: str, obj: Path, count: int) -> list:
    """(length, decoded) of the first instruction in each section."""
    out = [None] * count
    proc = subprocess.Popen([dumpbin, "/disasm:bytes", "/nologo", str(obj)], stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, text=True, encoding="latin-1")
    k = -1
    for addr, raw, text in parse_listing(proc.stdout):
        if addr == 0:
            k += 1
            if k < count:
                out[k] = (len(raw), 1 if text and not text.startswith("???") else 0)
    proc.wait()
    return out


def shapes_of(checker: str, corpus: Path) -> set:
    """The encoding shapes of the vectors already in a corpus file."""
    records = bytearray()
    for line in corpus.read_text().splitlines():
        if line and not line.startswith("#"):
            mode, hexbytes, _ = line.split()
            b = bytes.fromhex(hexbytes)
            records += struct.pack("<BBBB", mode == "x64", 1, len(b), len(b)) + b + struct.pack("<Q", 0)
    with tempfile.TemporaryDirectory() as tmp:
        report = Path(tmp) / "shapes.txt"
        subprocess.run([checker, str(report)], input=bytes(records), check=True)
        return {line.split()[1] for line in report.read_text().splitlines() if line.startswith("corpus ")}


def write_corpus(checker: str, outdir: Path, vectors: list) -> None:
    """Adds the shapes that the System32 corpus does not have to DIR/opcodes.txt."""
    have = shapes_of(str(Path(checker).resolve()), outdir / "system32.txt")
    lines = sorted({f"{mode} {hexbytes} {length}" for mode, e in vectors
                    for shape, hexbytes, length in [e.split()] if shape not in have})
    header = CORPUS_HEADER.format(source="every map, opcode, ModRM form and prefix that\n"
                                         "# ci/dumpbin_opcodes.py generates, keeping only shapes system32.txt lacks",
                                  script="python ci/dumpbin_opcodes.py --corpus tests/corpus")
    body = header + "".join(line + "\n" for line in lines)
    (outdir / "opcodes.txt").write_text(body, encoding="ascii", newline="\n")
    print(f"corpus: {len(lines)} new vectors, {len(body):,} bytes")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--checker", required=True)
    ap.add_argument("--corpus", help="add the shapes missing from DIR/system32.txt to DIR/opcodes.txt")
    ap.add_argument("--modes", default="x64,x86")
    ap.add_argument("--lenient", help="write the cases only insn::decode decodes to DIR/lenient-<mode>.txt")
    args = ap.parse_args()
    dumpbin = find_dumpbin()
    totals, new_vectors = [], []
    with tempfile.TemporaryDirectory() as tmp:
        for mode in args.modes.split(","):
            x64 = mode == "x64"
            uniq = list(dict.fromkeys(bytes(c) for c in cases(x64)))
            blobs = [c + FILL for c in uniq]
            chunks = [blobs[k:k + PER_OBJECT] for k in range(0, len(blobs), PER_OBJECT)]
            paths = []
            for k, chunk in enumerate(chunks):
                p = Path(tmp) / f"{mode}-{k}.obj"
                p.write_bytes(coff(0x8664 if x64 else 0x14C, chunk))
                paths.append(p)
            with ThreadPoolExecutor(os.cpu_count()) as pool:
                lens = [x for part in pool.map(lambda a: first_lengths(dumpbin, a[0], len(a[1])),
                                               zip(paths, chunks)) for x in part]
            records = bytearray()
            missing = 0
            for idx, (blob, got) in enumerate(zip(blobs, lens)):
                if got is None:
                    missing += 1
                    continue
                n = min(len(blob), 16)
                records += struct.pack("<BBBB", 1 if x64 else 0, got[1], got[0], n) + blob[:n] + struct.pack("<Q", idx)
            report = Path(tmp) / f"{mode}.txt"
            subprocess.run([str(Path(args.checker).resolve()), str(report), "--lenient"], input=bytes(records),
                           check=True)
            stats, mismatches, corpus, lenient = {}, [], [], []
            for line in report.read_text().splitlines():
                key, _, value = line.partition(" ")
                if key == "mismatch":
                    mismatches.append(value)
                elif key == "corpus":
                    corpus.append(value)
                elif key == "lenient":
                    lenient.append(value.split()[1])
                else:
                    stats[key] = int(value)
            print(f"{mode}: {len(blobs):,} cases, {stats['compared']:,} decoded by dumpbin, "
                  f"{stats['mismatched']:,} mismatched, {stats['skipped']:,} dumpbin could not decode "
                  f"({stats['skipped_ours']:,} of those decoded here), {missing} sections not listed")
            kinds = {}
            for m in mismatches:
                kinds.setdefault(classify(m), []).append(m)
            for kind, items in sorted(kinds.items(), key=lambda kv: kv[0] or ""):
                if kind:
                    print(f"  {len(items)} known dumpbin mistakes: {KNOWN[kind]}")
            unexplained = kinds.get(None, [])
            print(f"  unexplained mismatches: {len(unexplained)}")
            for m in unexplained[:100]:
                print("    " + m)
            print("  encodings dumpbin decoded: " + ", ".join(
                f"{k[4:]} {v:,}" for k, v in stats.items() if k.startswith("enc_")))
            if args.lenient:
                Path(args.lenient).mkdir(parents=True, exist_ok=True)
                (Path(args.lenient) / f"lenient-{mode}.txt").write_text("\n".join(lenient) + "\n")
            totals.append(len(unexplained))
            new_vectors += [(mode, e) for e in corpus]
    if args.corpus:
        write_corpus(args.checker, Path(args.corpus), new_vectors)
    sys.exit(1 if any(totals) else 0)


if __name__ == "__main__":
    main()
