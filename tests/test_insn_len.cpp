// test_insn_len.cpp — unit tests for insn_len.hpp.
//
//   test_insn_len <corpus-dir> [random-rounds]
//
// 1. Hand-written cases for every special rule, with their fields.
// 2. The corpus in tests/corpus: instructions that Microsoft's dumpbin
//    decoded in System32 / SysWOW64 binaries, plus its decoding of the
//    whole opcode space. Each one is decoded exactly, with trailing bytes,
//    and cut short at every length (which must report "truncated").
// 3. Random bytes: the result must be self-consistent and must not depend
//    on anything past the instruction.
// Every buffer is heap-allocated at its exact size, so a build with
// AddressSanitizer catches any read past `avail`.

#include "insn_len.hpp"

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <memory>
#include <random>
#include <string>
#include <vector>

namespace {

int failures = 0;

#define CHECK(cond)                                                                       \
    do {                                                                                  \
        if (!(cond)) {                                                                    \
            std::fprintf(stderr, "%s:%d: CHECK failed: %s\n", __FILE__, __LINE__, #cond); \
            ++failures;                                                                   \
        }                                                                                 \
    } while (0)

using insn::mode;
using insn::status;
constexpr mode x64 = mode::x64, x86 = mode::x86;

std::vector<std::uint8_t> hex(const char* s) {
    std::vector<std::uint8_t> out;
    int hi = -1;
    for (; *s; ++s) {
        int v = -1;
        if (*s >= '0' && *s <= '9') v = *s - '0';
        else if (*s >= 'a' && *s <= 'f') v = *s - 'a' + 10;
        else if (*s >= 'A' && *s <= 'F') v = *s - 'A' + 10;
        if (v < 0) continue;
        if (hi < 0) {
            hi = v;
        } else {
            out.push_back(static_cast<std::uint8_t>(hi << 4 | v));
            hi = -1;
        }
    }
    return out;
}

// Decodes from a heap buffer of exactly `n` bytes.
insn::result decode_exact(const std::uint8_t* p, std::size_t n, mode m) {
    std::unique_ptr<std::uint8_t[]> buf(new std::uint8_t[n ? n : 1]);
    if (n) std::memcpy(buf.get(), p, n);
    return insn::decode(buf.get(), n, m);
}

insn::result dec(mode m, const char* h) {
    const auto b = hex(h);
    return decode_exact(b.data(), b.size(), m);
}

// The parts must start at 0, follow each other without gaps, and end at the length.
bool contiguous(const insn::result& r) {
    const insn::field parts[] = {r.prefixes, r.rex, r.vex, r.opcode, r.modrm, r.sib, r.disp, r.imm};
    unsigned at = 0;
    for (const auto& f : parts) {
        if (!f.present()) continue;
        if (f.offset != at) return false;
        at = f.end();
    }
    return at == r.length;
}

// ---- 1. special cases ------------------------------------------------------

struct expect {
    mode m;
    const char* bytes;
    unsigned length;  // 0: not ok
    status error;
};

// Every row was checked against dumpbin with ci/dumpbin_probe.py, except
// where a comment says the row follows the SDM and dumpbin disagrees or
// does not decode it.
const expect table[] = {
    // legacy prefixes: any order, repeated, and the 15-byte limit
    {x64, "66 2E 0F 1F 84 00 00 00 00 00", 10, status::ok},
    {x64, "66 66 2E 0F 1F 84 00 00 00 00 00", 11, status::ok},
    {x64, "F0 48 0F B1 0A", 5, status::ok},
    {x64, "F3 48 A5", 3, status::ok},
    {x64, "64 48 8B 04 25 28 00 00 00", 9, status::ok},
    {x64, "2E 3E 26 36 64 65 90", 7, status::ok},
    {x64, "66 66 66 66 66 66 66 66 66 66 66 66 66 66 90", 15, status::ok},
    {x64, "66 66 66 66 66 66 66 66 66 66 66 66 66 66 66 90", 0, status::too_long},
    {x64, "66 66 66 66 66 66 66 66 66 66 66 66 05 01 02", 15, status::ok},
    {x64, "66 66 66 66 66 66 66 66 66 66 66 66 66 05 01 02", 0, status::too_long},
    {x64, "F2 F3 0F B8 C0", 5, status::ok},  // the last of F2/F3 selects: POPCNT
    // REX: only right before the opcode; a legacy prefix after it cancels it (SDM 2.2.1)
    {x64, "48 89 E5", 3, status::ok},
    {x64, "48 66 90", 3, status::ok},  // SDM; dumpbin prints the 48 on its own
    {x64, "48 41 FF C0", 4, status::ok},
    {x64, "48 66 B8 01 02", 5, status::ok},           // REX.W cancelled, so 66 gives imm16
    {x64, "66 48 B8 01 02 03 04 05 06 07 08", 11, status::ok},  // REX.W beats 66
    {x64, "48 B8 01 02 03 04 05 06 07 08", 10, status::ok},
    {x64, "41 B8 01 02 03 04", 6, status::ok},
    {x64, "66 B8 01 02", 4, status::ok},
    {x86, "48", 1, status::ok},  // DEC EAX
    // ModRM, SIB and displacement forms
    {x64, "4C 8B 2D 00 10 00 00", 7, status::ok},       // [rip+disp32]
    {x64, "41 8B 05 00 10 00 00", 7, status::ok},       // REX.B does not turn rm=101 into r13
    {x64, "41 8B 45 00", 4, status::ok},                // [r13+disp8]
    {x64, "41 8B 04 24", 4, status::ok},                // [r12] needs a SIB
    {x64, "41 8B 04 25 00 00 00 00", 8, status::ok},    // SIB base=101, mod=00: disp32, no base
    {x64, "43 8B 44 25 00", 5, status::ok},             // [r13+r12+disp8]
    {x64, "67 8B 00", 3, status::ok},
    {x64, "67 48 8B 05 10 00 00 00", 8, status::ok},    // [eip+disp32]
    {x86, "8B 05 10 00 00 00", 6, status::ok},          // absolute disp32 in 32-bit mode
    {x86, "67 8B 06 34 12", 5, status::ok},             // 16-bit addressing: [disp16]
    {x86, "67 8B 46 01", 4, status::ok},                // [bp+disp8]
    {x86, "67 8B 86 34 12", 5, status::ok},             // [bp+disp16]
    {x86, "67 8B 04", 3, status::ok},                   // [si]: no SIB in 16-bit addressing
    // immediates
    {x64, "48 C7 C0 01 02 03 04", 7, status::ok},
    {x64, "66 C7 C0 01 02", 5, status::ok},
    {x64, "48 81 C4 00 01 00 00", 7, status::ok},
    {x64, "48 83 EC 28", 4, status::ok},
    {x64, "69 C0 01 02 03 04", 6, status::ok},
    {x64, "6B C0 05", 3, status::ok},
    {x64, "68 01 02 03 04", 5, status::ok},
    {x64, "66 68 00 01", 4, status::ok},
    {x64, "C2 08 00", 3, status::ok},
    {x64, "66 C2 08 00", 4, status::ok},  // imm16 whatever the operand size
    {x64, "C8 10 00 01", 4, status::ok},  // ENTER imm16, imm8
    {x64, "F6 C1 01", 3, status::ok},     // TEST r/m8, imm8
    {x64, "F6 D8", 2, status::ok},        // NEG: no immediate
    {x64, "F7 C1 01 02 03 04", 6, status::ok},
    {x64, "66 F7 C1 01 02", 5, status::ok},
    {x64, "48 F7 05 00 01 00 00 01 02 03 04", 11, status::ok},
    {x64, "F7 10", 2, status::ok},
    {x64, "F6 C8 01", 3, status::ok},     // F6 /1, an alias of TEST; dumpbin does not decode it
    // moffs: address-sized
    {x64, "A1 01 02 03 04 05 06 07 08", 9, status::ok},
    {x64, "67 A1 01 02 03 04", 6, status::ok},
    {x64, "48 A3 01 02 03 04 05 06 07 08", 10, status::ok},
    {x64, "66 A1 01 02 03 04 05 06 07 08", 10, status::ok},
    {x86, "A1 01 02 03 04", 5, status::ok},
    {x86, "67 A1 01 02", 4, status::ok},
    // relative branches: 66 is ignored by near branches in 64-bit mode
    {x64, "E8 00 00 00 00", 5, status::ok},
    {x64, "66 E8 00 00 00 00", 6, status::ok},
    {x64, "66 E9 00 00 00 00", 6, status::ok},
    {x64, "66 0F 84 00 00 00 00", 7, status::ok},
    {x64, "48 E8 00 00 00 00", 6, status::ok},
    {x64, "EB FE", 2, status::ok},
    {x64, "66 EB 00", 3, status::ok},
    {x64, "E3 00", 2, status::ok},
    {x64, "67 E3 00", 3, status::ok},
    {x86, "66 E8 00 00", 4, status::ok},
    {x86, "66 E9 00 00", 4, status::ok},
    {x86, "66 0F 84 00 00", 5, status::ok},
    {x86, "E9 00 00 00 00", 5, status::ok},
    {x64, "0F B8 11 12 13 14", 6, status::ok},  // JMPE rel32 (IA-64)
    // XBEGIN / XABORT
    {x64, "C7 F8 00 00 00 00", 6, status::ok},
    {x64, "66 C7 F8 00 00", 5, status::ok},  // SDM: rel16; dumpbin reads 4 bytes (ci/README.md)
    {x86, "66 C7 F8 00 00", 5, status::ok},
    {x64, "C6 F8 05", 3, status::ok},
    {x64, "C6 38 01", 3, status::ok},  // dumpbin decodes /7 with any ModRM
    {x64, "C6 C8 05", 0, status::invalid},
    {x64, "C7 C8 01 00 00 00", 0, status::invalid},
    // invalid in 64-bit mode, fine in 32-bit mode
    {x64, "06", 0, status::invalid_in_mode},
    {x64, "07", 0, status::invalid_in_mode},
    {x64, "0E", 0, status::invalid_in_mode},
    {x64, "1F", 0, status::invalid_in_mode},
    {x64, "27", 0, status::invalid_in_mode},
    {x64, "37", 0, status::invalid_in_mode},
    {x64, "60", 0, status::invalid_in_mode},
    {x64, "61", 0, status::invalid_in_mode},
    {x64, "82 C0 01", 0, status::invalid_in_mode},
    {x64, "9A 01 02 03 04 05 06", 0, status::invalid_in_mode},
    {x64, "CE", 0, status::invalid_in_mode},
    {x64, "D4 0A", 0, status::invalid_in_mode},
    {x64, "EA 01 02 03 04 05 06", 0, status::invalid_in_mode},
    {x86, "06", 1, status::ok},
    {x86, "60", 1, status::ok},
    {x86, "82 C0 01", 3, status::ok},
    {x86, "D4 0A", 2, status::ok},
    {x86, "9A 01 02 03 04 05 06", 7, status::ok},
    {x86, "66 9A 01 02 03 04", 6, status::ok},
    {x86, "EA 01 02 03 04 05 06", 7, status::ok},
    // 32-bit mode: C4 / C5 / 62 are LES / LDS / BOUND unless ModRM.mod is 11
    {x86, "C4 00", 2, status::ok},
    {x86, "C5 00", 2, status::ok},
    {x86, "62 00", 2, status::ok},
    {x86, "C5 F8 77", 3, status::ok},
    {x86, "C4 E2 79 18 05 00 00 00 00", 9, status::ok},
    {x86, "62 F1 7C 48 10 00", 6, status::ok},
    {x86, "C4 C0", 0, status::invalid},  // VEX with map 0
    {x86, "8F 00", 2, status::ok},       // POP, not XOP
    // x87 and system instructions
    {x64, "D9 EE", 2, status::ok},
    {x64, "DD 05 00 01 00 00", 6, status::ok},
    {x64, "DF E0", 2, status::ok},
    {x64, "D8 44 24 08", 4, status::ok},
    {x64, "0F 05", 2, status::ok},
    {x64, "48 0F 07", 3, status::ok},
    {x64, "0F 01 D0", 3, status::ok},
    {x64, "0F 01 F9", 3, status::ok},
    {x64, "0F 01 15 00 01 00 00", 7, status::ok},
    {x64, "0F 00 D0", 3, status::ok},
    {x64, "0F A2", 2, status::ok},
    {x64, "0F 20 C0", 3, status::ok},
    {x64, "0F 22 D8", 3, status::ok},
    {x64, "0F 20 00", 3, status::ok},  // MOV CR ignores ModRM.mod (SDM); dumpbin does not decode it
    {x64, "0F 21 F8", 3, status::ok},
    {x64, "0F AE F0", 3, status::ok},
    {x64, "F3 48 0F AE C0", 5, status::ok},
    {x64, "0F C7 F0", 3, status::ok},
    {x64, "F3 0F 1E FA", 4, status::ok},
    {x64, "0F 1F 44 00 00", 5, status::ok},
    {x64, "CD 2E", 2, status::ok},
    {x86, "0F 34", 2, status::ok},
    {x64, "0F C7 C8 01 00", 5, status::ok},  // Virtual PC's VMCPUID, as dumpbin decodes it
    {x64, "0F C7 C8 05 00", 0, status::invalid},
    {x64, "0F C7 C9", 0, status::invalid},
    // 0F map immediates, SSE4a, POPCNT
    {x64, "0F 70 C1 1B", 4, status::ok},
    {x64, "66 0F 73 F8 04", 5, status::ok},
    {x64, "0F BA E0 05", 4, status::ok},
    {x64, "0F A4 C2 05", 4, status::ok},
    {x64, "0F C2 C1 01", 4, status::ok},
    {x64, "66 0F C4 C0 01", 5, status::ok},
    {x64, "66 0F 78 C0 01 02", 6, status::ok},  // EXTRQ imm8, imm8
    {x64, "F2 0F 78 C1 01 02", 6, status::ok},  // INSERTQ imm8, imm8
    {x64, "0F 78 C0", 3, status::ok},           // VMREAD
    {x64, "66 0F 79 C1", 4, status::ok},
    {x64, "F3 0F B8 C0", 4, status::ok},
    {x64, "66 0F B8 C0", 0, status::invalid},
    {x64, "0F 0B", 2, status::ok},
    {x64, "0F 04", 0, status::invalid},
    // 0F 38 and 0F 3A
    {x64, "66 0F 38 00 C1", 5, status::ok},
    {x64, "F2 0F 38 F1 C1", 5, status::ok},
    {x64, "0F 38 F0 07", 4, status::ok},
    {x64, "66 0F 3A 0F C1 08", 6, status::ok},
    {x64, "66 0F 3A 0F 05 00 01 00 00 08", 10, status::ok},
    // 3DNow!: 0F 0F ModRM ... opcode
    {x64, "0F 0F C1 9E", 4, status::ok},
    {x64, "0F 0F 05 00 01 00 00 B4", 8, status::ok},
    // VEX
    {x64, "C5 F8 77", 3, status::ok},
    {x64, "C5 FC 10 00", 4, status::ok},
    {x64, "C4 E2 79 18 05 00 00 00 00", 9, status::ok},
    {x64, "C4 E3 7D 18 C1 01", 6, status::ok},
    {x64, "C5 F9 70 C0 1B", 5, status::ok},
    {x64, "C5 F8 C2 C1 00", 5, status::ok},
    {x64, "C4 E7 7B F8 C0 11 12 13 14", 9, status::ok},  // URDMSR imm32 (VEX map 7)
    {x64, "C4 E5 78 F8 05 00 01 00 00", 9, status::ok},  // AMX tile load (VEX map 5)
    {x64, "C4 E0 78 10 C0", 0, status::invalid},          // map 0
    {x64, "C4 E4 78 10 C0", 0, status::invalid},          // map 4
    {x64, "66 C5 F8 10 C0", 0, status::invalid},          // 66 before VEX
    {x64, "48 C5 F8 10 C0", 0, status::invalid},          // REX before VEX (SDM); dumpbin decodes it
    // EVEX
    {x64, "62 F1 7C 48 10 00", 6, status::ok},
    {x64, "62 F1 7C 48 10 40 01", 7, status::ok},  // disp8*N is still one byte
    {x64, "62 F1 7C 48 10 05 00 01 00 00", 10, status::ok},
    {x64, "62 F3 7D 48 1B C1 01", 7, status::ok},
    {x64, "62 F1 7D 48 72 E0 05", 7, status::ok},
    {x64, "62 F5 7C 48 58 C1", 6, status::ok},     // AVX512-FP16 (map 5)
    {x64, "62 F0 7C 48 10 C0", 0, status::invalid},  // map 0
    {x64, "62 F4 7C 48 10 C0", 0, status::invalid},  // map 4 (APX)
    {x64, "62 F9 7C 48 10 C0", 0, status::invalid},  // P0 bit 3 set
    {x64, "62 F1 78 48 10 C0", 0, status::invalid},  // P1 bit 2 clear
    {x64, "66 62 F1 7C 48 10 C0", 0, status::invalid},
    // XOP
    {x64, "8F E8 78 C2 C0 05", 6, status::ok},
    {x64, "8F E9 78 C1 C0", 5, status::ok},
    {x64, "8F EA 78 10 C0 01 02 03 04", 9, status::ok},
    {x64, "8F EB 78 10 C0", 0, status::invalid},
    {x64, "8F C0", 2, status::ok},
    {x64, "8F 60 00", 0, status::invalid},  // POP with reg 4
    // group members that do not exist
    {x64, "FE D0", 0, status::invalid},
    {x64, "FF F8", 0, status::invalid},
    // truncation
    {x64, "48 8B 05 10 00 00", 0, status::truncated},
    {x64, "", 0, status::truncated},
    {x64, "66", 0, status::truncated},
    {x64, "0F", 0, status::truncated},
    {x64, "0F 38", 0, status::truncated},
    {x64, "C4 E2", 0, status::truncated},
    {x64, "62 F1 7C", 0, status::truncated},
    {x86, "C4", 0, status::truncated},
    {x64, "0F C7 C8 01", 0, status::truncated},
};

void test_table() {
    for (const auto& t : table) {
        const insn::result r = dec(t.m, t.bytes);
        const bool ok = r.length == t.length && r.error == t.error && (t.length == 0 || contiguous(r));
        if (!ok) {
            std::fprintf(stderr, "%s [%s]: got length %u (%s), expected %u (%s)\n", t.m == x64 ? "x64" : "x86",
                         t.bytes, r.length, insn::to_string(r.error), t.length, insn::to_string(t.error));
            ++failures;
        }
    }
}

void test_fields() {
    // lock cmpxchg [rsp+0x110], rcx
    auto r = dec(x64, "F0 48 0F B1 8C 24 10 01 00 00");
    CHECK(r.length == 10 && r.prefixes.offset == 0 && r.prefixes.size == 1);
    CHECK(r.rex.offset == 1 && r.rex.size == 1 && r.rex_byte == 0x48);
    CHECK(r.opcode.offset == 2 && r.opcode.size == 2 && r.map == 1 && r.opcode_byte == 0xB1);
    CHECK(r.modrm.offset == 4 && r.sib.offset == 5 && r.disp.offset == 6 && r.disp.size == 4);
    CHECK(r.disp_value == 0x110 && !r.imm.present() && !r.rip_relative());

    // vinsertf128 ymm0, ymm0, [rsp+16], 1
    r = dec(x64, "C4 E3 7D 18 44 24 10 01");
    CHECK(r.length == 8 && r.enc == insn::encoding::vex3 && r.vex.offset == 0 && r.vex.size == 3);
    CHECK(r.map == 3 && r.opcode.offset == 3 && r.opcode.size == 1 && r.opcode_byte == 0x18);
    CHECK(r.modrm.offset == 4 && r.sib.offset == 5 && r.disp.size == 1 && r.disp_value == 16);
    CHECK(r.imm.offset == 7 && r.imm.size == 1 && r.imm_value == 1);

    // vmovups zmm0, [rip+0x100]
    r = dec(x64, "62 F1 7C 48 10 05 00 01 00 00");
    CHECK(r.enc == insn::encoding::evex && r.vex.size == 4 && r.opcode.offset == 4 && r.modrm.offset == 5);
    CHECK(r.rip_relative() && r.disp.offset == 6 && r.rip_target(0x1000) == 0x1000 + 10 + 0x100);

    // mov rax, [rip-0x20] with a negative displacement
    r = dec(x64, "48 8B 05 E0 FF FF FF");
    CHECK(r.disp_value == -0x20 && r.rip_target(0x140001000) == 0x140001000 + 7 - 0x20);

    // [eip+disp32] wraps at 32 bits
    r = dec(x64, "67 8B 05 F0 FF FF FF");
    CHECK(r.rip_relative() && r.address_size == 4 && r.rip_target(0x5) == 0xFFFFFFFC);

    // ENTER and far pointers carry two immediates
    r = dec(x64, "C8 10 00 01");
    CHECK(r.imm.offset == 1 && r.imm.size == 3 && r.imm_value == 0x10 && r.imm2_value == 1);
    r = dec(x86, "9A 01 02 03 04 05 06");
    CHECK(r.imm.size == 6 && r.imm_value == 0x04030201 && r.imm2_value == 0x0605);
    r = dec(x64, "66 0F 78 C0 01 02");
    CHECK(r.imm.size == 2 && r.imm_value == 1 && r.imm2_value == 2);

    // moffs is a 64-bit address in the displacement field
    r = dec(x64, "48 A1 88 77 66 55 44 33 22 11");
    CHECK(r.disp.offset == 2 && r.disp.size == 8 && static_cast<std::uint64_t>(r.disp_value) == 0x1122334455667788);

    // a REX followed by a legacy prefix is part of the prefixes, not the REX field
    r = dec(x64, "48 66 90");
    CHECK(r.prefixes.size == 2 && !r.rex.present() && r.opcode.offset == 2);

    // 3DNow!: the opcode is the last byte
    r = dec(x64, "0F 0F C1 9E");
    CHECK(r.enc == insn::encoding::amd3dnow && r.opcode.size == 2 && r.imm.offset == 3 && r.opcode_byte == 0x9E);

    // XOP map 10 takes an imm32
    r = dec(x64, "8F EA 78 10 C0 01 02 03 04");
    CHECK(r.enc == insn::encoding::xop && r.map == 10 && r.imm.size == 4 && r.imm_value == 0x04030201);
}

void test_branches() {
    auto r = dec(x64, "E8 FB FF FF FF");  // call $
    CHECK(r.relative_branch() && r.branch_target(0x7FF600001000) == 0x7FF600001000);
    r = dec(x64, "EB FE");
    CHECK(r.branch_target(0x1000) == 0x1000);
    r = dec(x64, "0F 85 00 01 00 00");
    CHECK(r.branch_target(0x1000) == 0x1106);
    r = dec(x64, "66 E9 00 01 00 00");  // rel32 even with 66
    CHECK(r.imm.size == 4 && r.branch_target(0x1000) == 0x1106);
    r = dec(x86, "66 E9 FD FF");  // rel16, and EIP wraps to 16 bits
    CHECK(r.imm.size == 2 && r.branch_target(0x12345678) == 0x5679);
    r = dec(x86, "E8 00 00 00 80");
    CHECK(r.branch_target(0x80000000) == 0x5);
    r = dec(x64, "C7 F8 10 00 00 00");  // xbegin
    CHECK(r.relative_branch() && r.branch_target(0) == 0x16);
    r = dec(x64, "48 8B 05 10 00 00 00");
    CHECK(!r.relative_branch() && r.rip_relative());
    r = dec(x64, "FF 15 10 00 00 00");  // call [rip+0x10]: RIP-relative, not a relative branch
    CHECK(!r.relative_branch() && r.rip_relative() && r.rip_target(0) == 0x16);
}

void test_cover() {
    // A typical x64 prologue.
    const auto f = hex("48 89 5C 24 08 48 8B 05 F4 1F 00 00 E8 EF 0F 00 00 85 C0 74 05 C3");
    auto c = insn::cover(f.data(), f.size(), 5, x64);
    CHECK(c.ok() && c.length == 5 && c.count == 1 && !c.needs_fixup());
    c = insn::cover(f.data(), f.size(), 6, x64);
    CHECK(c.ok() && c.length == 12 && c.count == 2 && c.rip_relative == 1 && c.branches == 0);
    c = insn::cover(f.data(), f.size(), 14, x64);
    CHECK(c.ok() && c.length == 17 && c.count == 3 && c.rip_relative == 1 && c.branches == 1);
    c = insn::cover(f.data(), f.size(), 0, x64);
    CHECK(c.ok() && c.length == 0 && c.count == 0);

    std::size_t seen = 0, last = 0;
    c = insn::cover(f.data(), f.size(), 20, x64, [&](std::size_t off, const insn::result& r) {
        CHECK(off == last);
        last = off + r.length;
        ++seen;
    });
    CHECK(c.ok() && seen == c.count && c.length == 21 && c.branches == 2);

    // Running out of bytes, or an invalid instruction, stops the run.
    c = insn::cover(f.data(), 10, 14, x64);
    CHECK(!c.ok() && c.error == status::truncated && c.length == 5 && c.count == 1);
    const auto bad = hex("90 90 06 90 90 90");
    c = insn::cover(bad.data(), bad.size(), 5, x64);
    CHECK(!c.ok() && c.error == status::invalid_in_mode && c.length == 2);
}

// Everything is constexpr.
constexpr std::uint8_t k_mov_rip[] = {0x48, 0x8B, 0x05, 0x10, 0x00, 0x00, 0x00};
static_assert(insn::decode(k_mov_rip, sizeof k_mov_rip, x64).length == 7, "length");
static_assert(insn::decode(k_mov_rip, sizeof k_mov_rip, x64).rip_target(0x1000) == 0x1017, "rip target");
static_assert(insn::decode(k_mov_rip, 6, x64).error == status::truncated, "truncated");
static_assert(insn::decode(k_mov_rip, sizeof k_mov_rip, x86).length == 1, "dec eax");
static_assert(insn::cover(k_mov_rip, sizeof k_mov_rip, 2, x64).length == 7, "cover");

// ---- 2. corpus --------------------------------------------------------------

std::size_t corpus_vectors = 0, corpus_files = 0;

void test_corpus_file(const std::string& path) {
    std::ifstream in(path);
    if (!in) return;
    ++corpus_files;
    std::string line;
    std::vector<std::uint8_t> buf;
    int reported = 0;
    while (std::getline(in, line)) {
        if (line.empty() || line[0] == '#') continue;
        const auto sp1 = line.find(' '), sp2 = line.rfind(' ');
        if (sp1 == std::string::npos || sp2 <= sp1) {
            std::fprintf(stderr, "%s: bad line '%s'\n", path.c_str(), line.c_str());
            ++failures;
            continue;
        }
        const mode m = line.compare(0, sp1, "x86") == 0 ? x86 : x64;
        const auto bytes = hex(line.substr(sp1 + 1, sp2 - sp1 - 1).c_str());
        const unsigned expected = static_cast<unsigned>(std::stoul(line.substr(sp2 + 1)));
        ++corpus_vectors;

        bool ok = bytes.size() == expected;
        // exactly the instruction's bytes
        insn::result r = decode_exact(bytes.data(), bytes.size(), m);
        ok &= r.ok() && r.length == expected && contiguous(r);
        // followed by other bytes, which must not matter
        const std::uint8_t fillers[] = {0x00, 0x66, 0xCC, 0xFF};
        for (const std::uint8_t filler : fillers) {
            buf.assign(bytes.begin(), bytes.end());
            buf.resize(bytes.size() + 16, filler);
            const insn::result t = decode_exact(buf.data(), buf.size(), m);
            ok &= t.ok() && t.length == expected;
        }
        // cut short anywhere: truncated, never a shorter instruction
        for (std::size_t k = 0; k < bytes.size(); ++k) {
            const insn::result t = decode_exact(bytes.data(), k, m);
            ok &= t.error == status::truncated && t.length == 0;
        }
        if (!ok) {
            ++failures;
            if (reported++ < 20) {
                std::fprintf(stderr, "%s: %s decodes to %u (%s)\n", path.c_str(), line.c_str(), r.length,
                             insn::to_string(r.error));
            }
        }
    }
}

// ---- 3. random bytes --------------------------------------------------------

void test_random(long rounds) {
    std::mt19937 rng(20261201);
    // Bias towards the bytes that make decoding interesting.
    const std::uint8_t special[] = {0x66, 0x67, 0xF0, 0xF2, 0xF3, 0x2E, 0x64, 0x40, 0x48, 0x4F, 0x0F, 0x38,
                                    0x3A, 0xC4, 0xC5, 0x62, 0x8F, 0xF6, 0xF7, 0xC6, 0xC7, 0xA1, 0xB8, 0xE8,
                                    0x05, 0x04, 0x25, 0x44, 0x84, 0xC0, 0xF8, 0xFF};
    std::uint8_t buf[24];
    for (long round = 0; round < rounds; ++round) {
        for (auto& b : buf) {
            b = rng() % 3 == 0 ? special[rng() % sizeof special] : static_cast<std::uint8_t>(rng());
        }
        const mode m = round & 1 ? x64 : x86;
        const std::size_t avail = rng() % 20;
        const insn::result r = decode_exact(buf, avail, m);
        if (!r.ok()) {
            CHECK(r.length == 0);
            continue;
        }
        CHECK(r.length > 0 && r.length <= avail && r.length <= insn::max_length);
        CHECK(contiguous(r));
        // The same instruction with exactly its own bytes, and with different bytes after it.
        const insn::result e = decode_exact(buf, r.length, m);
        CHECK(e.ok() && e.length == r.length && e.disp.offset == r.disp.offset && e.imm.size == r.imm.size);
        std::uint8_t other[24];
        std::memcpy(other, buf, sizeof other);
        for (std::size_t k = r.length; k < sizeof other; ++k) other[k] = static_cast<std::uint8_t>(~other[k]);
        CHECK(insn::decode(other, sizeof other, m).length == r.length);
        // Any shorter buffer is truncated.
        for (std::size_t k = 0; k < r.length; ++k) CHECK(decode_exact(buf, k, m).error == status::truncated);
        if (failures > 20) return;
    }
}

}  // namespace

int main(int argc, char** argv) {
    test_table();
    test_fields();
    test_branches();
    test_cover();
    CHECK(insn::decode(nullptr, 10, x64).error == status::truncated);
    if (argc > 1) {
        const std::string dir = argv[1];
        test_corpus_file(dir + "/system32.txt");
        test_corpus_file(dir + "/opcodes.txt");
        if (corpus_files == 0) {
            std::fprintf(stderr, "no corpus files in %s\n", dir.c_str());
            ++failures;
        }
    }
    test_random(argc > 2 ? std::atol(argv[2]) : 400000);
    if (failures) {
        std::fprintf(stderr, "%d check(s) failed\n", failures);
        return 1;
    }
    std::printf("all insn_len tests passed: %zu table rows, %zu corpus vectors\n", sizeof table / sizeof table[0],
                corpus_vectors);
    return 0;
}
