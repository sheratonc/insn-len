<p align="center">
  <img src="docs/banner.svg" width="100%" alt="insn-len: x86 and x64 instruction lengths, checked against 810 million instructions that dumpbin decoded">
</p>

<p align="center">
  <a href="https://github.com/sheratonc/insn-len/actions/workflows/ci.yml"><img src="https://github.com/sheratonc/insn-len/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/sheratonc/insn-len/releases/latest"><img src="https://img.shields.io/github/v/release/sheratonc/insn-len?color=79c0ff" alt="Latest release"></a>
  <img src="https://img.shields.io/badge/C%2B%2B-17-00599C?logo=cplusplus&logoColor=white" alt="C++17">
  <img src="https://img.shields.io/badge/header--only-single%20file-30363d" alt="Header-only">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue" alt="MIT license"></a>
</p>

<p align="center">
  <sub><b>Toolkit:</b> <a href="https://github.com/sheratonc/pe-walker">pe-walker</a> · <a href="https://github.com/sheratonc/pe-diff">pe-diff</a> · <a href="https://github.com/sheratonc/rtti-dump">rtti-dump</a> · <a href="https://github.com/sheratonc/vtable-dump">vtable-dump</a> · <a href="https://github.com/sheratonc/pattern-scan">pattern-scan</a> · <a href="https://github.com/sheratonc/unwind-map">unwind-map</a> · <a href="https://github.com/sheratonc/rich-header">rich-header</a> · <b>insn-len</b> · <a href="https://github.com/sheratonc/clr-meta">clr-meta</a></sub>
</p>

`insn-len` is a single-header C++17 library that tells you how long an x86 or x64 instruction is and where its parts are: prefixes, REX or VEX/EVEX/XOP, opcode, ModRM, SIB, displacement and immediate. It flags RIP-relative operands and relative branches and computes their targets, and `insn::cover` finds the whole instructions that a hook's jump would overwrite, which is the first thing Microsoft Detours or a binary instrumentation tool needs to know before it moves code. Its lengths were checked against Microsoft's own disassembler on 6,973 DLLs, EXEs and drivers from System32 and SysWOW64: 810 million instructions, with no unexplained difference.

<p align="center">
  <img src="docs/demo.svg" width="728" alt="Animated terminal demo: insnlen decodes hex bytes, finds the instructions a 14-byte hook covers in the test fixture, and splits AVX-512 instructions into their fields">
</p>

## Highlights

- **Checked against dumpbin:** 442,536,113 x64 instructions from 4,180 files in System32 and 368,117,751 x86 instructions from 2,793 files in SysWOW64, including 27,841 EVEX (AVX-512) and 202,773 VEX instructions. No length differs without an explanation; the 280 that differ are dumpbin decoding bytes the CPU rejects, shown in [`ci/README.md`](ci/README.md). A sweep over the whole opcode space agrees too.
- **The whole instruction set compilers emit, and more:** legacy prefixes in any order, REX, the one-byte, 0F, 0F 38 and 0F 3A maps, 3DNow!, VEX, EVEX (including AVX512-FP16), XOP, x87, the system instructions, and the 64-bit mode rules for REX, moffs, near branches and the opcodes it drops.
- **Never reads past the end:** at most `avail` bytes and never more than 15. The tests decode every truncated prefix of 42,529 encodings that dumpbin decoded, and 20 million random buffers, under AddressSanitizer.
- **Made for moving code:** the offset and size of every field, RIP-relative and branch targets with the CPU's wrap-around, and `cover()` for the bytes a hook overwrites.
- **Fast:** 84 to 109 million instructions per second sweeping real `.text` sections ([numbers below](#benchmark)).
- **`insnlen` command-line tool:** decode hex, an exported function, an RVA or the entry point of a PE file, with the bytes split into colored fields.
- **Drop-in:** one header, no dependencies, constexpr, no allocation, no exceptions.

## Example

```cpp
#include "insn_len.hpp"

const std::uint8_t code[] = {0x48, 0x8B, 0x05, 0x10, 0x00, 0x00, 0x00};  // mov rax, [rip+0x10]
const insn::result r = insn::decode(code, sizeof code, insn::mode::x64);

r.length;              // 7
r.disp.offset;         // 3, and r.disp.size is 4: where the displacement is
r.rip_relative();      // true
r.rip_target(0x1000);  // 0x1017, if the instruction is at 0x1000
insn::decode(code, 6, insn::mode::x64).error;  // insn::status::truncated

// The whole instructions that a 14-byte jump at the start of fn overwrites.
const insn::cover_result c = insn::cover(fn, avail, 14, insn::mode::x64,
    [&](std::size_t offset, const insn::result& i) {
        // copy i.length bytes from fn + offset; re-target i.disp if i.rip_relative(),
        // or i.imm if i.relative_branch()
    });
// c.length >= 14 bytes in c.count instructions, or c.error says why not
```

[`examples/demo.cpp`](examples/demo.cpp) does the whole relocation: it copies the covered instructions to a trampoline, rewrites the RIP-relative displacement and the call, and decodes the copy to check the targets are unchanged.

## insnlen

`insnlen` puts the library on the command line. Real output for the test fixture in [`tests/fixtures`](tests/fixtures), an x64 DLL built from `sample.cpp`. A 14-byte jump at `sample_hook_me` would cover three instructions, two of which need fixing up:

```console
$ insnlen --cover 14 sample64.dll sample_hook_me
sample64.dll  x64  sample_hook_me  rva 0x1060  .text
0000000180001060  48  83  EC  28        4
0000000180001064  01  0D  9A 1F 00 00   6  rip -> 0000000180003004
000000018000106A  E8  91 FF FF FF       5  call -> 0000000180001000
cover 14: 3 instructions, 15 bytes; fix up 1 RIP-relative and 1 branch when relocating
```

The bytes are split into fields (prefixes, REX or VEX/EVEX, opcode, ModRM, SIB, displacement, immediate), two spaces apart; on a terminal each field has its own color. Hex input works the same way:

```console
$ insnlen --hex "66 2E 0F 1F 84 00 00 00 00 00 C4 E2 79 18 05 00 01 00 00 62 F1 7C 48 10 44 24 01 E8 00 00 00 00 C3"
0000000000000000  66 2E  0F 1F  84  00  00 00 00 00  10
000000000000000A  C4 E2 79  18  05  00 01 00 00       9  rip -> 0000000000000113
0000000000000013  62 F1 7C 48  10  44  24  01         8
000000000000001B  E8  00 00 00 00                     5  call -> 0000000000000020
0000000000000020  C3                                  1
```

And on a system DLL, where `kernel32.dll` forwards `CreateFileW` with an indirect jump through the import table:

```console
$ insnlen -n 1 C:\Windows\System32\kernel32.dll CreateFileW
C:\Windows\System32\kernel32.dll  x64  CreateFileW  rva 0x572C0  .text
00000001800572C0  FF  25  E2 3C 03 00   6  rip -> 000000018008AFA8
```

## Install

It is one header. Copy [`include/insn_len.hpp`](include/insn_len.hpp) into your project, download it, or a prebuilt `insnlen`, from the [latest release](https://github.com/sheratonc/insn-len/releases/latest), or use CMake:

```cmake
include(FetchContent)
FetchContent_Declare(insn_len
    GIT_REPOSITORY https://github.com/sheratonc/insn-len.git
    GIT_TAG        v1.0.0)
FetchContent_MakeAvailable(insn_len)

target_link_libraries(my_target PRIVATE insn_len)
```

`add_subdirectory(insn-len)` works too. The tool, demo, tests and benchmark are only built when this is the top-level project:

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --config Release
ctest --test-dir build -C Release      # optional: run the test suite
```

## Usage

```text
insnlen [options] <file> [<export>|<rva>]
insnlen [options] --hex "<bytes>"
```

| Flag | Effect |
|---|---|
| `<export>`, `<rva>` | Where to start in the file: an exported function's name, or an RVA such as `0x1a30`. The default is the entry point. x86 or x64 comes from the PE header. |
| `--hex BYTES` | Decode these bytes instead of a file. `48 8B 05`, `488b05` and `\x48\x8b\x05` all work. |
| `-m`, `--mode MODE` | `x64` (default) or `x86`, for `--hex`. |
| `-n`, `--count N` | Decode N instructions (default 16 for a file; `--hex` decodes all of them). |
| `--cover N` | Decode the shortest run of whole instructions that covers N bytes, and say what relocating them would need. |
| `--address ADDR` | The address of the first byte, for targets. The default is the image base plus the RVA, or 0 for `--hex`. |
| `--color WHEN` | `auto` (default) colors output only on a terminal; `always` and `never` force it. Setting `NO_COLOR` turns colors off. |

Exit status is `0` on success, `1` if decoding stopped at an invalid or truncated instruction (or `--cover` could not reach N bytes), and `2` for a usage error, an unreadable file or an unknown export, so `insnlen --cover 14 app.dll Fn || echo "cannot hook Fn"` works in scripts.

## API

```cpp
namespace insn {
    enum class mode { x86, x64 };
    enum class status { ok, truncated, too_long, invalid, invalid_in_mode };
    enum class encoding { legacy, vex2, vex3, evex, xop, amd3dnow };

    struct field { std::uint8_t offset, size; };  // size 0: absent

    struct result {
        std::uint8_t length;  // 0 unless ok()
        status error;
        encoding enc;
        field prefixes, rex, vex, opcode, modrm, sib, disp, imm;  // contiguous, in this order
        std::uint8_t map, opcode_byte, modrm_byte, sib_byte, rex_byte, address_size;
        std::int64_t disp_value;
        std::uint64_t imm_value, imm2_value;  // imm2: ENTER's level, a far pointer's selector

        bool ok() const;
        bool rip_relative() const;     // [rip + disp32] (or [eip + disp32] with 67)
        bool relative_branch() const;  // jmp, jcc, call, loop, jcxz, xbegin with rel8/16/32
        std::uint64_t rip_target(std::uint64_t address) const;
        std::uint64_t branch_target(std::uint64_t address) const;
    };

    // Reads at most min(avail, 15) bytes. constexpr, noexcept, no allocation.
    constexpr result decode(const std::uint8_t* p, std::size_t avail, mode m) noexcept;
    constexpr std::size_t length(const std::uint8_t* p, std::size_t avail, mode m) noexcept;

    // The shortest run of whole instructions covering min_bytes; visit(offset, const result&) sees each one.
    struct cover_result { std::size_t length, count, rip_relative, branches; status error; };
    constexpr cover_result cover(const std::uint8_t* code, std::size_t avail, std::size_t min_bytes, mode m) noexcept;
    template <typename Visit>
    constexpr cover_result cover(const std::uint8_t* code, std::size_t avail, std::size_t min_bytes, mode m,
                                 Visit&& visit) noexcept;

    constexpr const char* to_string(status s) noexcept;
}
```

## How it works

<p align="center">
  <img src="docs/how-it-works.svg" width="100%" alt="The anatomy of an x86 instruction: legacy prefixes, REX, opcode, ModRM, SIB, displacement and immediate for lock cmpxchg, and EVEX, opcode, ModRM and disp32 for an AVX-512 vaddps, with the fields decode returns">
</p>

`decode` reads left to right and every decision is a table lookup. Prefix bytes are collected until a byte that is not one; in 64-bit mode a REX counts only if it is the last of them. The opcode's map (one-byte, 0F, 0F 38, 0F 3A, or the map inside a VEX, EVEX or XOP prefix) says whether a ModRM byte follows and which kind of immediate. ModRM's `mod` and `rm` decide whether a SIB byte and which displacement come next, and the prefixes decide how big the immediate is. The total is then checked against `avail` and against 15, before any displacement or immediate byte is read.

## What it covers

| Area | Details |
|---|---|
| Legacy prefixes | 66, 67, F0, F2, F3 and the segment overrides, any number in any order up to the 15-byte limit; the last of F2/F3 selects the instruction |
| REX | Only right before the opcode; a legacy prefix after it cancels it; REX.W wins over 66 |
| Opcode maps | One-byte, 0F, 0F 38, 0F 3A, and 3DNow!'s `0F 0F` with the opcode in the last byte |
| VEX, EVEX, XOP | C5 and C4 (maps 1-3, 5 and 7), 62 (maps 1-3, 5 and 6, so AVX512-FP16 too), 8F (maps 8-10); in 32-bit mode C4/C5/62 are LES/LDS/BOUND unless ModRM.mod is 11, and 8F is POP unless the map field is 8 or more |
| ModRM, SIB, displacement | 16-, 32- and 64-bit addressing, `[rip+disp32]` and `[eip+disp32]`, SIB without a base, REX.B not changing `rm=101` |
| Immediates | imm8/16/32/64 by operand size, imm16 in RET and ENTER, far pointers, A0-A3 moffs (8 bytes in 64-bit mode, 4 with 67), B8+r with REX.W, F6/F7 TEST, C6/C7 (MOV, XABORT, XBEGIN), EXTRQ/INSERTQ's two imm8, XOP and VEX map 7's imm32 |
| Branches | rel8/16/32; 66 does not shrink near branches in 64-bit mode; targets wrap to 16 or 32 bits like the CPU |
| 64-bit mode | 06 07 0E 16 17 1E 1F 27 2F 37 3F 60 61 82 9A CE D4 D5 D6 EA report `invalid_in_mode` |
| x87 and system | D8-DF, 0F 00/01, MOV to and from CR/DR/TR (ModRM.mod ignored), SYSCALL, SYSENTER, VMX, SVM, RDRAND and the rest of 0F C7 |

Not covered yet:

- **Mnemonics and operands.** It decodes lengths and fields; it is not a disassembler.
- **Intel APX.** The REX2 prefix (D5 in 64-bit mode) and EVEX map 4 are reported invalid. dumpbin 14.44 does not decode them either.
- **16-bit code.** `mode::x86` is 32-bit protected mode; real mode and 16-bit protected mode are not modes of their own.
- **Full validity checking.** An opcode that its map does not define, a prefix the instruction does not use, or LOCK on a register operand decodes with the map's layout rather than as `invalid`. Undefined one-byte and 0F opcodes, group members and malformed VEX/EVEX/XOP prefixes are reported.
- **Rewriting.** `cover()` says what needs fixing and where; re-encoding is the caller's job. A rel8 branch cannot be re-targeted in place. In 32-bit code, absolute addresses are fixed by base relocations, which insn-len does not read.

Three kinds of bytes get a different length from dumpbin on purpose, because dumpbin decodes bytes the CPU rejects: a REX before VEX/EVEX/XOP, `66 C7 F8` (XBEGIN) in 64-bit mode, and 66/F2/F3/F0 before EVEX. [`ci/README.md`](ci/README.md) shows the evidence for each.

## Testing

- **Ground truth:** [`ci/dumpbin_truth.py`](ci/dumpbin_truth.py) runs `dumpbin /disasm:bytes` over every `.dll`, `.exe`, `.sys`, `.cpl`, `.ocx` and `.drv` file in System32 and SysWOW64 up to 200 MB (only `MRT.exe`, at 238 MB, is larger), parses the listing and compares every instruction's length with `insn::decode`:

  | | x64 (System32) | x86 (SysWOW64) |
  |---|--:|--:|
  | Files | 4,180 | 2,793 |
  | Instructions compared | 442,536,113 | 368,117,751 |
  | VEX / EVEX instructions | 147,880 / 22,540 | 54,893 / 5,301 |
  | Different lengths, explained | 280 | 0 |
  | Different lengths, unexplained | 0 | 0 |
  | Not compared (dumpbin could not decode them) | 3,264,693 | 3,852,066 |

  [`ci/dumpbin_opcodes.py`](ci/dumpbin_opcodes.py) does the same over generated cases for every opcode of every map, ModRM form and prefix: 113,241 cases in x64 and 95,883 in x86 that dumpbin decodes, again with none unexplained. Details, and the evidence for the 280, are in [`ci/README.md`](ci/README.md).
- **Unit tests:** `ctest` runs [`tests/test_insn_len.cpp`](tests/test_insn_len.cpp): 192 hand-written cases for the special rules, then the 42,529 vectors in [`tests/corpus`](tests/corpus) (one per encoding shape from both runs above, with dumpbin's lengths). Each vector is decoded on its own, followed by other bytes, and cut short at every length, which must report `truncated`. 400,000 random buffers check that the result is self-consistent and never depends on bytes past the instruction. Every buffer is allocated at its exact size, so the AddressSanitizer job catches any over-read; locally the suite passes under MSVC's `/fsanitize=address`, with 20 million random buffers.
- **Golden tests:** 15 tests of `insnlen` on the fixture DLLs compare its output and exit status with [`tests/expected`](tests/expected), including colors and every error path.
- **CI:** builds and tests on Windows (MSVC), Linux (GCC) and macOS (Clang), runs the tests under Clang's AddressSanitizer and UndefinedBehaviorSanitizer, and cross-builds with MinGW-w64. The dumpbin runs need Windows and the Build Tools, so they are run by hand, not in CI.

## Benchmark

[`bench/bench.cpp`](bench/bench.cpp) sweeps every executable section of a PE file linearly, stepping over one byte where the bytes are not an instruction, and reports the best of five runs. MSVC 19.44 `/O2`, AMD Ryzen 9 9950X3D2:

| File | Code | Instructions | Speed |
|---|--:|--:|--:|
| System32\ntdll.dll (x64) | 1.51 MB | 428,157 | 83.6 M/s, 296 MB/s |
| System32\kernelbase.dll (x64) | 1.75 MB | 490,820 | 90.6 M/s, 323 MB/s |
| System32\onnxruntime.dll (x64, AVX-512) | 8.10 MB | 2,220,534 | 109.0 M/s, 398 MB/s |
| SysWOW64\ntdll.dll (x86) | 1.28 MB | 473,096 | 91.8 M/s, 248 MB/s |
| SysWOW64\kernelbase.dll (x86) | 2.64 MB | 1,064,352 | 100.8 M/s, 250 MB/s |

Each decode depends on the one before it (the next instruction starts where this one ends), so this is the speed of a real sweep, not of decoding independent instructions in parallel. Run it yourself:

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --config Release --target bench
./build/bench path/to/file.dll   # build\Release\bench.exe with MSVC; no argument: ntdll.dll from System32 and SysWOW64
```

## See also

- [pattern-scan](https://github.com/sheratonc/pattern-scan) finds byte signatures. The displacement and immediate fields that insn-len reports are the bytes a signature should wildcard.
- [pe-walker](https://github.com/sheratonc/pe-walker) prints the headers, sections and exports that `insnlen` reads to find a function.

## License

MIT, see [LICENSE](LICENSE).
