# Checking insn-len against dumpbin

The ground truth is Microsoft's own disassembler, `dumpbin /disasm` from the
MSVC Build Tools (14.44, dumpbin 14.44.35230.0). Two scripts compare it with
`insn::decode`, and both need Windows, the Build Tools and Python 3.10 or later:

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release && cmake --build build --config Release
python ci/dumpbin_truth.py   --checker build/check_lengths.exe --max-mb 200   # System32 and SysWOW64
python ci/dumpbin_opcodes.py --checker build/check_lengths.exe                # the whole opcode space
python ci/dumpbin_probe.py x64 "66 C7 F8 11 22 33 44"                         # one-off cases, as below
```

[`dumpbin_truth.py`](dumpbin_truth.py) runs `dumpbin /disasm:bytes` on each PE
file and parses the listing, including the continuation lines that long
instructions wrap onto. It checks that the bytes dumpbin printed are the bytes
in the file, then passes every instruction, with the 16 bytes of the file that
start there, to [`check_lengths`](check_lengths.cpp), which decodes them and
compares the length. When dumpbin cannot decode something it prints one byte
and no mnemonic; those are skipped and counted, never compared.

[`dumpbin_opcodes.py`](dumpbin_opcodes.py) covers what compilers never emit. It
generates every opcode of every map behind every ModRM form and prefix
combination, puts each case in its own section of a COFF object so dumpbin
decodes it from offset 0, and compares the first instruction of each section.

## Results

`dumpbin_truth.py --max-mb 200` on Windows 11 (build 26300) took 191 seconds
on 32 threads. It reads every `.dll`, `.exe`, `.sys`, `.cpl`, `.ocx` and
`.drv` file up to 200 MB; the only larger one is `MRT.exe` (238 MB).

| | x64 (System32) | x86 (SysWOW64) |
|---|--:|--:|
| PE files | 4,180 (4,007 with code) | 2,793 (2,664 with code) |
| Instructions compared | **442,536,113** | **368,117,751** |
| Same length | 442,535,833 | 368,117,751 |
| Different length: dumpbin's mistakes, below | 280 | 0 |
| Different length: unexplained | **0** | **0** |
| Skipped: dumpbin could not decode | 3,264,693 | 3,852,066 |
| VEX instructions (C5 / C4) | 79,901 / 67,979 | 41,648 / 13,245 |
| EVEX instructions (512-bit) | 22,540 (20,544) | 5,301 (733) |
| XOP / 3DNow! instructions | 20 / 164 | 6 / 84,367 |

Every byte dumpbin printed matched the file (no listing or mapping errors).
Six SysWOW64 files are 16-bit NE images and are not checked. Most of the
AVX-512 code is in `onnxruntime.dll` (16,989 EVEX instructions), then
`amd_comgr_2.dll` and `amd_comgr_3.dll` (about 1,700 each), with smaller
amounts in `ttdrecordcpu.dll`, `WindowsCodecs.dll`, `rdpcorets.dll` and others.

`dumpbin_opcodes.py`:

| | x64 | x86 |
|---|--:|--:|
| Generated cases | 246,860 | 218,300 |
| Decoded by dumpbin and compared | 113,241 | 95,883 |
| Different length: dumpbin's mistakes | 63 | 4 |
| Different length: unexplained | **0** | **0** |
| VEX / EVEX / XOP / 3DNow! among them | 4,438 / 2,063 / 196 / 48 | 4,396 / 2,063 / 190 / 48 |

The corpus in [`tests/corpus`](../tests/corpus) is drawn from both runs: one
instruction per encoding shape, 26,424 from the binaries and 16,105 more from
the opcode sweep. `ctest` decodes all of them on every platform.

## dumpbin's mistakes

These are the only differences. In each, dumpbin decodes bytes that the CPU
rejects, or gives a length that contradicts its own output.

**A REX prefix before VEX, EVEX or XOP** (261 in the x64 binaries, 56 in the
opcode sweep). The Intel SDM (Vol. 2A, section 2.3) says that any
VEX-encoded instruction with a REX prefix before the VEX prefix raises #UD,
and Intel's EVEX and AMD's XOP documentation say the same for those
prefixes. dumpbin decodes them, and merges the REX bits into an instruction
that has no room for them:

```text
41 C5 F8 10 C0     vmovups     xmm0,xmm8
```

The two-byte VEX form has no B bit, and ModRM.rm is 000, so no CPU can read
`xmm8` there. insn-len returns `status::invalid`. Most of the 261 are in
`amd_comgr_2.dll` and `amd_comgr_3.dll`, in runs like
`4F C4 01 25 47 C4 01 DB 62 C4 01 6A ...` that look like tables, not code.

**66 C7 /7 (XBEGIN) in 64-bit mode** (17 in the x64 binaries, 3 in the sweep).
With a 66 prefix the XBEGIN displacement is 16 bits; the SDM's pseudo-code
uses `rel16` when the operand size is 16. dumpbin counts four displacement
bytes, but computes the target from two:

```text
x64:  66 C7 F8 11 22 33 44   xbegin  0000000000002218     7 bytes, target 7 + 0x2211
x86:  66 C7 F8 11 22         xbegin  00002216             5 bytes, target 5 + 0x2211
```

0x2218 is the length dumpbin reports plus the 16-bit displacement 0x2211, so
its length and its target disagree; in 32-bit mode it decodes the same bytes
as 5 bytes. insn-len returns 5 in both modes. None of the 17 hits is a real
XBEGIN (`C7 F8`): every one has some other ModRM byte (`66 C7 BA ...` in
`d3dcsx_42.dll`, `66 3E C7 39 ...` in `ClipUp.exe`, ...), so they are bytes
that are not code, decoded with dumpbin's /7 rule.

**66, F2, F3 or F0 before EVEX** (2 in the x64 binaries, 8 in the sweep). The
SDM's EVEX exception tables list #UD when these prefixes come before EVEX,
as they do before VEX. dumpbin rejects them before VEX but accepts them
before EVEX:

```text
66                                  (not decoded)
C5 F8 10 C0        vmovups     xmm0,xmm0
66 62 F1 7C 48 10 C0  vmovups  zmm0,zmm0
```

Both hits are in `Windows.Media.Protection.PlayReady.dll`, in bytes that do
not look like code (`F3 62 32 6D 04 9F ...`).

## Encodings decoded the way dumpbin decodes them

These are undefined in the SDM, existed only on old or other CPUs, or are
newer extensions. For each, insn-len gives the length dumpbin gives:

| Bytes | dumpbin | insn-len |
|---|---|---|
| `C6 /7`, `C7 /7` with any ModRM | `xabort` imm8, `xbegin` rel16/32 | same length; `/1`-`/6` are invalid |
| `0F B8` without F3 | `jmpe` rel16/32 (IA-64) | same; with 66 or F2 invalid, as dumpbin |
| `0F A6`, `0F A7` | `xbts`, `ibts` (early 386) | ModRM |
| `0F 24`, `0F 26` | `mov` to or from a test register | ModRM, register only |
| `0F C7 C8 xx yy` | 17 Virtual PC guest instructions (`vmcpuid`, ...) | 5 bytes for those 17, otherwise invalid |
| VEX map 5, map 7 | AMX tile loads; `urdmsr`, `uwrmsr`, `rdmsr`, `wrmsrns` imm32 | ModRM; ModRM + imm32 |

`0F C7 C8 01 00` is not hypothetical: the 32-bit `dbgeng.dll` contains it.

## Where dumpbin gives up and insn-len does not

Skipped instructions are not compared, but for the record, insn-len decodes
284,428 of the 3,264,693 x64 and 589,115 of the 3,852,066 x86 skipped ones.
Some are architectural and dumpbin does not handle them:

```text
0F 20 00    dumpbin: not decoded    MOV CR ignores ModRM.mod (SDM), so 3 bytes
48 66 90    dumpbin: not decoded    a REX followed by a prefix is ignored (SDM 2.2.1), so 3 bytes
F6 C8 01    dumpbin: not decoded    F6 /1 is an alias of TEST r/m8, imm8, so 3 bytes
```

The rest are encodings that insn-len does not validate: an opcode a map does
not define, a prefix an instruction does not use, LOCK on a register operand.
They decode with their map's layout. The opcode sweep has 88,835 such cases
in x64 and 84,708 in x86, most of them undefined opcodes in the 0F 38,
0F 3A, VEX, EVEX and XOP maps.
