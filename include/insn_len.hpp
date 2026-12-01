// insn_len.hpp — x86 and x86-64 instruction length decoder for C++17.
//
// decode() looks at the bytes at an instruction boundary and returns the
// instruction's length and where its parts are: legacy prefixes, REX, the
// VEX / EVEX / XOP prefix, opcode, ModRM, SIB, displacement and immediate.
// It flags RIP-relative operands and relative branches and computes their
// targets, so a caller can move the instruction and fix it up.
//
// cover() finds the shortest run of whole instructions that covers at least
// N bytes: what a hooking library such as Detours needs before it overwrites
// the start of a function with a jump.
//
// It never reads past `avail`, nor past the architectural limit of 15
// bytes. Everything is constexpr, allocates nothing and throws nothing.
// It decodes lengths and fields, not mnemonics.
//
// Example:
//   #include "insn_len.hpp"
//   const insn::result r = insn::decode(code, size, insn::mode::x64);
//   if (r.ok() && r.rip_relative()) {
//       const std::uint64_t target = r.rip_target(address);  // [rip + disp32]
//   }
//
// License: MIT.

#pragma once

#include <cstddef>
#include <cstdint>

namespace insn {

enum class mode : std::uint8_t {
    x86,  // 32-bit protected mode (and 32-bit code under WoW64)
    x64,  // 64-bit long mode
};

enum class status : std::uint8_t {
    ok,
    truncated,        // the instruction continues past `avail`
    too_long,         // longer than 15 bytes, usually a run of prefixes
    invalid,          // no such encoding: undefined opcode or group member,
                      // bad VEX/EVEX/XOP map or reserved bits, prefix before VEX
    invalid_in_mode,  // exists only in the other mode (9A, EA, 06, 27, 60, D4, ... in x64)
};

enum class encoding : std::uint8_t {
    legacy,    // optional prefixes and REX, then a one-byte, 0F, 0F 38 or 0F 3A opcode
    vex2,      // C5 xx
    vex3,      // C4 xx xx
    evex,      // 62 xx xx xx
    xop,       // 8F xx xx (AMD)
    amd3dnow,  // 0F 0F ModRM ... with the opcode in the trailing byte
};

inline constexpr std::size_t max_length = 15;

// Flag bits in result::flags.
inline constexpr std::uint8_t f_rip_relative = 0x01;     // memory operand is [rip + disp32]
inline constexpr std::uint8_t f_relative_branch = 0x02;  // immediate is a rel8/16/32 branch displacement

// One part of an instruction, as an offset from its first byte. size 0 = absent.
struct field {
    std::uint8_t offset = 0;
    std::uint8_t size = 0;

    constexpr bool present() const noexcept { return size != 0; }
    constexpr std::uint8_t end() const noexcept { return static_cast<std::uint8_t>(offset + size); }
};

struct result {
    std::uint8_t length = 0;  // bytes in the instruction; 0 unless ok()
    status error = status::ok;
    encoding enc = encoding::legacy;
    std::uint8_t flags = 0;  // f_* bits

    // Layout. The parts are contiguous and in this order.
    field prefixes;  // legacy prefixes (66 67 F0 F2 F3 2E 36 3E 26 64 65) and ignored REX bytes
    field rex;       // the REX prefix in effect (x64 only; it must come right before the opcode)
    field vex;       // VEX, EVEX or XOP prefix: 2, 3 or 4 bytes
    field opcode;    // escape bytes and opcode: 8B, 0F 1F, 0F 38 00, 0F 0F (3DNow!)
    field modrm;
    field sib;
    field disp;      // displacement, or the moffs address of A0-A3
    field imm;       // all immediate bytes: ENTER's 3, a far pointer's 4 or 6, 3DNow!'s suffix

    // Decoded values.
    std::uint8_t map = 0;          // 0 one-byte, 1 0F, 2 0F 38, 3 0F 3A, 5-7 VEX/EVEX, 8-10 XOP
    std::uint8_t opcode_byte = 0;  // the opcode within its map (3DNow!: the suffix byte)
    std::uint8_t modrm_byte = 0;
    std::uint8_t sib_byte = 0;
    std::uint8_t rex_byte = 0;
    std::uint8_t address_size = 0;  // 2, 4 or 8 bytes
    std::uint8_t target_size = 0;   // width of a branch target: 2, 4 or 8 bytes
    std::int64_t disp_value = 0;    // sign-extended (moffs: zero-extended)
    std::uint64_t imm_value = 0;    // first immediate, zero-extended
    std::uint64_t imm2_value = 0;   // second one: ENTER's nesting level, EXTRQ/INSERTQ's index,
                                    // a far pointer's selector

    constexpr bool ok() const noexcept { return error == status::ok; }
    constexpr bool rip_relative() const noexcept { return (flags & f_rip_relative) != 0; }
    constexpr bool relative_branch() const noexcept { return (flags & f_relative_branch) != 0; }

    // The address a relative branch goes to, given the address of this
    // instruction's first byte. Wraps to 16 or 32 bits like the CPU does.
    constexpr std::uint64_t branch_target(std::uint64_t address) const noexcept {
        return wrap(address + length + sign_extend(imm_value, imm.size), target_size);
    }

    // The address a RIP-relative operand refers to (32-bit with a 67 prefix).
    constexpr std::uint64_t rip_target(std::uint64_t address) const noexcept {
        return wrap(address + length + static_cast<std::uint64_t>(disp_value), address_size);
    }

private:
    static constexpr std::uint64_t sign_extend(std::uint64_t v, unsigned bytes) noexcept {
        if (bytes == 0 || bytes >= 8) return v;
        const std::uint64_t sign = std::uint64_t{1} << (bytes * 8 - 1);
        const std::uint64_t mask = (sign << 1) - 1;
        v &= mask;
        return (v ^ sign) - sign;
    }
    static constexpr std::uint64_t wrap(std::uint64_t v, unsigned bytes) noexcept {
        return bytes >= 8 || bytes == 0 ? v : v & ((std::uint64_t{1} << (bytes * 8)) - 1);
    }
};

constexpr const char* to_string(status s) noexcept {
    switch (s) {
    case status::ok: return "ok";
    case status::truncated: return "truncated";
    case status::too_long: return "longer than 15 bytes";
    case status::invalid: return "invalid encoding";
    case status::invalid_in_mode: return "invalid in this mode";
    }
    return "?";
}

namespace detail {

// Opcode descriptors. The low nibble is the immediate that follows
// ModRM / SIB / displacement.
enum : std::uint16_t {
    i_none = 0,
    i_b = 1,      // imm8
    i_w = 2,      // imm16
    i_z = 3,      // imm16 or imm32 by operand size (imm32 with REX.W)
    i_v = 4,      // imm16, imm32 or imm64 (B8+r)
    i_wb = 5,     // imm16 + imm8 (ENTER)
    i_ap = 6,     // far pointer, 16:16 or 16:32 (9A, EA)
    i_moffs = 7,  // address-sized offset (A0-A3)
    i_jb = 8,     // rel8
    i_jz = 9,     // rel16 or rel32 (rel32 in 64-bit mode, whatever the 66 prefix says)
    i_d = 10,     // imm32 (XOP map 10, VEX map 7)
    i_bb = 11,    // imm8 + imm8 (EXTRQ, INSERTQ)
    k_imm = 0x000F,
    k_modrm = 0x0010,
    k_inv64 = 0x0020,    // one-byte map: invalid in 64-bit mode
    k_invalid = 0x0020,  // 0F map: undefined
    k_special = 0x0040,  // handled in code: escapes and VEX/EVEX/XOP in the one-byte map; 0F 0F, 0F 78, 0F B8
    k_prefix = 0x0080,   // legacy prefix
    k_group = 0x0100,    // ModRM.reg decides the immediate or validity: F6 F7 C6 C7 FE FF 8F, 0F C7
    k_regonly = 0x0200,  // ModRM.mod is ignored and treated as 11: MOV to/from CR, DR, TR
    k_p66 = 0x0400,      // which legacy prefix this is (segment overrides have none of these)
    k_p67 = 0x0800,
    k_lock = 0x1000,
    k_f2 = 0x2000,
    k_f3 = 0x4000,
};

constexpr std::uint16_t N = i_none, M = k_modrm, S = k_special, P = k_prefix, X = k_inv64, U = k_invalid;
constexpr std::uint16_t P66 = P | k_p66, P67 = P | k_p67, PLK = P | k_lock, PF2 = P | k_f2, PF3 = P | k_f3;
constexpr std::uint16_t IB = i_b, IW = i_w, IZ = i_z, IV = i_v, JB = i_jb, JZ = i_jz, MO = i_moffs;
constexpr std::uint16_t MB = M | i_b, MZ = M | i_z, MG = M | k_group, MS = M | k_special;
constexpr std::uint16_t MR = M | k_regonly, AP = i_ap | X;

// One-byte opcode map.
inline constexpr std::uint16_t one_byte[256] = {
    // 0     1     2       3     4       5       6        7        8     9   A     B     C    D    E   F
    M,    M,    M,      M,    IB,     IZ,     X,       X,       M,    M,  M,    M,    IB,  IZ,  X,  S,         // 0
    M,    M,    M,      M,    IB,     IZ,     X,       X,       M,    M,  M,    M,    IB,  IZ,  X,  X,         // 1
    M,    M,    M,      M,    IB,     IZ,     P,       X,       M,    M,  M,    M,    IB,  IZ,  P,  X,         // 2
    M,    M,    M,      M,    IB,     IZ,     P,       X,       M,    M,  M,    M,    IB,  IZ,  P,  X,         // 3
    N,    N,    N,      N,    N,      N,      N,       N,       N,    N,  N,    N,    N,   N,   N,  N,         // 4 (REX in x64)
    N,    N,    N,      N,    N,      N,      N,       N,       N,    N,  N,    N,    N,   N,   N,  N,         // 5
    X,    X,    S,      M,    P,      P,      P66,     P67,     IZ,   MZ, IB,   MB,   N,   N,   N,  N,         // 6
    JB,   JB,   JB,     JB,   JB,     JB,     JB,      JB,      JB,   JB, JB,   JB,   JB,  JB,  JB, JB,        // 7
    MB,   MZ,   MB | X, MB,   M,      M,      M,       M,       M,    M,  M,    M,    M,   M,   M,  S | MG,    // 8
    N,    N,    N,      N,    N,      N,      N,       N,       N,    N,  AP,   N,    N,   N,   N,  N,         // 9
    MO,   MO,   MO,     MO,   N,      N,      N,       N,       IB,   IZ, N,    N,    N,   N,   N,  N,         // A
    IB,   IB,   IB,     IB,   IB,     IB,     IB,      IB,      IV,   IV, IV,   IV,   IV,  IV,  IV, IV,        // B
    MB,   MB,   IW,     N,    S,      S,      MB | MG, MZ | MG, i_wb, N,  IW,   N,    N,   IB,  X,  N,         // C
    M,    M,    M,      M,    IB | X, IB | X, X,       N,       M,    M,  M,    M,    M,   M,   M,  M,         // D
    JB,   JB,   JB,     JB,   IB,     IB,     IB,      IB,      JZ,   JZ, AP,   JB,   N,   N,   N,  N,         // E
    PLK,  N,    PF2,    PF3,  N,      N,      MG,      MG,      N,    N,  N,    N,    N,   N,   MG, MG,        // F
};

// Two-byte opcode map (0F xx). 0F 38 and 0F 3A are handled before it.
inline constexpr std::uint16_t two_byte[256] = {
    // 0  1   2   3   4   5   6   7   8   9   A   B   C   D   E   F
    M,  M,  M,  M,  U,  N,  N,  N,  N,  N,  U,  N,  U,  M,  N,  S,   // 0
    M,  M,  M,  M,  M,  M,  M,  M,  M,  M,  M,  M,  M,  M,  M,  M,   // 1
    MR, MR, MR, MR, MR, U,  MR, U,  M,  M,  M,  M,  M,  M,  M,  M,   // 2
    N,  N,  N,  N,  N,  N,  U,  N,  U,  U,  U,  U,  U,  U,  U,  U,   // 3
    M,  M,  M,  M,  M,  M,  M,  M,  M,  M,  M,  M,  M,  M,  M,  M,   // 4
    M,  M,  M,  M,  M,  M,  M,  M,  M,  M,  M,  M,  M,  M,  M,  M,   // 5
    M,  M,  M,  M,  M,  M,  M,  M,  M,  M,  M,  M,  M,  M,  M,  M,   // 6
    MB, MB, MB, MB, M,  M,  M,  N,  MS, M,  U,  U,  M,  M,  M,  M,   // 7
    JZ, JZ, JZ, JZ, JZ, JZ, JZ, JZ, JZ, JZ, JZ, JZ, JZ, JZ, JZ, JZ,  // 8
    M,  M,  M,  M,  M,  M,  M,  M,  M,  M,  M,  M,  M,  M,  M,  M,   // 9
    N,  N,  N,  M,  MB, M,  M,  M,  N,  N,  N,  M,  MB, M,  M,  M,   // A
    M,  M,  M,  M,  M,  M,  M,  M,  S,  M,  MB, M,  M,  M,  M,  M,   // B
    M,  M,  MB, M,  MB, MB, MB, MG, N,  N,  N,  N,  N,  N,  N,  N,   // C
    M,  M,  M,  M,  M,  M,  M,  M,  M,  M,  M,  M,  M,  M,  M,  M,   // D
    M,  M,  M,  M,  M,  M,  M,  M,  M,  M,  M,  M,  M,  M,  M,  M,   // E
    M,  M,  M,  M,  M,  M,  M,  M,  M,  M,  M,  M,  M,  M,  M,  M,   // F
};

// What a ModRM byte implies: bits 0-2 the displacement size, bit 3 a SIB
// byte follows, bit 4 [rip+disp32] (mod 00, rm 101). One table for 32/64-bit
// addressing and one for 16-bit addressing (67 in 32-bit mode).
struct modrm_table {
    std::uint8_t v[256] = {};
    constexpr explicit modrm_table(bool a16) {
        for (unsigned b = 0; b < 256; ++b) {
            const unsigned mod = b >> 6, rm = b & 7;
            unsigned e = 0;
            if (a16) {
                e = mod == 1 ? 1 : (mod == 2 || (mod == 0 && rm == 6)) ? 2 : 0;
            } else if (mod != 3) {
                e = mod == 1 ? 1 : mod == 2 ? 4 : rm == 5 ? 4 | 16 : 0;
                if (rm == 4) e = (e & 7) | 8;  // mod 00 rm 100 is SIB, not [rip]
            }
            v[b] = static_cast<std::uint8_t>(e);
        }
    }
};
inline constexpr modrm_table modrm32{false}, modrm16{true};

// Fixed immediate sizes by kind; i_z, i_v, i_ap and i_jz depend on the prefixes.
inline constexpr std::uint8_t imm_size[16] = {0, 1, 2, 0, 0, 3, 0, 0, 1, 0, 4, 2, 0, 0, 0, 0};

// VEX/EVEX map 1 (0F) opcodes that take an imm8.
constexpr bool map1_imm8(std::uint8_t op) noexcept {
    return (op >= 0x70 && op <= 0x73) || op == 0xC2 || (op >= 0xC4 && op <= 0xC6);
}

// Clears what was decoded so far and records why decoding stopped.
constexpr status fail(result& r, status s) noexcept {
    r = result{};
    r.error = s;
    return s;
}

// Byte `i` (0-based) is needed but not available.
constexpr status short_of(result& r, std::size_t i) noexcept {
    return fail(r, i >= max_length ? status::too_long : status::truncated);
}

constexpr std::uint64_t read_le(const std::uint8_t* p, unsigned n) noexcept {
    std::uint64_t v = 0;
    for (unsigned k = n; k-- > 0;) v = (v << 8) | p[k];
    return v;
}

constexpr field part(std::size_t offset, std::size_t size) noexcept {
    return {static_cast<std::uint8_t>(offset), static_cast<std::uint8_t>(size)};
}

// The decoder, filling in a default-constructed result. With Values = false
// it skips reading the displacement and immediate values, which is all
// length() needs. (Writing into the caller's object, rather than returning
// one from many places, lets compilers build it in place.)
template <bool Values>
constexpr status decode_into(result& r, const std::uint8_t* p, std::size_t avail, mode m) noexcept {
    const bool long_mode = m == mode::x64;
    const std::size_t lim = avail < max_length ? avail : max_length;
    if (!p) return fail(r, status::truncated);

    // Legacy prefixes and REX. A REX only counts if it comes right before
    // the opcode; a legacy prefix after it makes the CPU ignore it.
    std::size_t i = 0;
    unsigned pf = 0;  // k_p66 k_p67 k_lock k_f2 k_f3, collected from the descriptors
    std::uint8_t rex = 0;
    std::uint16_t d = 0;
    for (;;) {
        if (i >= lim) return short_of(r, i);
        const std::uint8_t b = p[i];
        if (long_mode && (b & 0xF0) == 0x40) {
            rex = b;
            ++i;
            continue;
        }
        d = one_byte[b];
        if (!(d & k_prefix)) break;
        if (d & (k_f2 | k_f3)) pf &= ~static_cast<unsigned>(k_f2 | k_f3);  // the last of F2/F3 counts
        pf |= d;
        rex = 0;
        ++i;
    }
    const bool op16 = (pf & k_p66) != 0, ad = (pf & k_p67) != 0, lock = (pf & k_lock) != 0;
    const std::uint8_t rep = (pf & k_f3) ? 0xF3 : (pf & k_f2) ? 0xF2 : 0;

    r.prefixes = part(0, rex ? i - 1 : i);
    if (rex) {
        r.rex = part(i - 1, 1);
        r.rex_byte = rex;
    }
    const bool rexw = (rex & 0x08) != 0;
    r.address_size = static_cast<std::uint8_t>(long_mode ? (ad ? 4 : 8) : (ad ? 2 : 4));
    r.target_size = static_cast<std::uint8_t>(long_mode ? 8 : (op16 ? 2 : 4));

    const std::size_t start = i;  // first byte after the prefixes
    std::uint8_t op = p[i++];      // d is already one_byte[op]
    std::uint8_t map = 0;

    if (d & k_special) {
        if (op == 0x0F) {
            if (i >= lim) return short_of(r, i);
            op = p[i++];
            map = 1;
            if (op == 0x38 || op == 0x3A) {
                if (i >= lim) return short_of(r, i);
                map = static_cast<std::uint8_t>(op == 0x38 ? 2 : 3);
                op = p[i++];
                d = map == 2 ? M : MB;
            } else {
                d = two_byte[op];
                if (d & k_invalid) return fail(r, status::invalid);
                if (d & k_special) {
                    if (op == 0x0F) {
                        r.enc = encoding::amd3dnow;
                        d = MB;  // the opcode itself follows as an imm8
                    } else if (op == 0x78) {
                        // 66 0F 78 EXTRQ and F2 0F 78 INSERTQ take two imm8; plain 0F 78 is VMREAD.
                        const std::uint8_t mp = rep ? rep : (op16 ? 0x66 : 0);
                        d = (mp == 0x66 || mp == 0xF2) ? (M | i_bb) : M;
                    } else {
                        // 0F B8: F3 is POPCNT; without F3 it is JMPE (IA-64's jump to Itanium code).
                        if (rep == 0xF3) d = M;
                        else if (rep || op16) return fail(r, status::invalid);
                        else d = JZ;
                    }
                }
            }
        } else {
            // C4 C5 62 8F
            if (i >= lim) return short_of(r, i);
            const std::uint8_t b1 = p[i];
            // In 32-bit mode C4/C5/62 are LES/LDS/BOUND unless ModRM.mod is 11,
            // and 8F is POP unless the map field is 8 or more.
            if (op == 0x8F ? (b1 & 0x1F) < 8 : (!long_mode && (b1 & 0xC0) != 0xC0)) {
                d = op == 0x8F ? MG : M;
            } else {
                if (op16 || rep || lock || rex) return fail(r, status::invalid);
                std::size_t vex_len = 3;
                if (op == 0xC5) {
                    r.enc = encoding::vex2;
                    map = 1;
                    vex_len = 2;
                } else if (op == 0xC4) {
                    r.enc = encoding::vex3;
                    map = static_cast<std::uint8_t>(b1 & 0x1F);
                    // 1-3: 0F, 0F 38, 0F 3A. 5: AMX tile loads. 7: the MSR instructions with an imm32.
                    if (map == 0 || map == 4 || map == 6 || map > 7) return fail(r, status::invalid);
                } else if (op == 0x62) {
                    r.enc = encoding::evex;
                    map = static_cast<std::uint8_t>(b1 & 0x07);
                    // Maps 1-3 and 5-6 (AVX512-FP16). P0 bit 3 and P1 bit 2 are fixed (no APX).
                    if ((b1 & 0x08) || map == 0 || map == 4 || map == 7) return fail(r, status::invalid);
                    if (i + 1 >= lim) return short_of(r, i + 1);
                    if (!(p[i + 1] & 0x04)) return fail(r, status::invalid);
                    vex_len = 4;
                } else {
                    r.enc = encoding::xop;
                    map = static_cast<std::uint8_t>(b1 & 0x1F);
                    if (map > 10) return fail(r, status::invalid);
                }
                if (start + vex_len - 1 >= lim) return short_of(r, start + vex_len - 1);
                r.vex = part(start, vex_len);
                i = start + vex_len;
                if (i >= lim) return short_of(r, i);
                op = p[i++];
                if (r.enc == encoding::xop) {
                    d = map == 8 ? MB : map == 10 ? (M | i_d) : M;
                } else if (map == 7) {
                    d = M | i_d;  // URDMSR, UWRMSR, RDMSR, WRMSRNS imm32
                } else if (map == 3 || (map == 1 && map1_imm8(op))) {
                    d = MB;
                } else if (map == 1 && op == 0x77 && r.enc != encoding::evex) {
                    d = N;  // VZEROUPPER / VZEROALL
                } else {
                    d = M;
                }
            }
        }
    } else if ((d & k_inv64) && long_mode) {
        return fail(r, status::invalid_in_mode);
    }

    r.map = map;
    r.opcode_byte = op;
    const std::size_t op_start = r.vex.present() ? r.vex.end() : start;
    r.opcode = part(op_start, i - op_start);

    unsigned disp = 0;
    if (d & k_modrm) {
        if (i >= lim) return short_of(r, i);
        const std::uint8_t mb = p[i];
        r.modrm = part(i, 1);
        r.modrm_byte = mb;
        ++i;
        const std::uint8_t mf = (d & k_regonly) ? 0 : (!long_mode && ad) ? 0 : modrm32.v[mb];
        disp = (d & k_regonly) ? 0 : (!long_mode && ad) ? modrm16.v[mb] : mf & 7u;
        if (mf & 8) {
            if (i >= lim) return short_of(r, i);
            const std::uint8_t sib = p[i];
            r.sib = part(i, 1);
            r.sib_byte = sib;
            ++i;
            if ((sib & 7) == 5 && (mb >> 6) == 0) disp = 4;  // no base: disp32
        }
        if ((mf & 16) && long_mode) r.flags |= f_rip_relative;

        // Groups whose members differ in length or validity.
        if (d & k_group) {
            const unsigned reg = (mb >> 3) & 7;
            if (map == 1) {
                // 0F C7 /1 with mod 11 is undefined, except for Virtual PC's guest instructions
                // 0F C7 C8 xx yy (VMCPUID, VMHLT, ...), which dumpbin decodes as 5 bytes.
                if (reg == 1 && (mb >> 6) == 3) {
                    if (mb != 0xC8) return fail(r, status::invalid);
                    if (i >= lim) return short_of(r, i);
                    if (i + 1 >= lim) return short_of(r, i + 1);
                    const std::uint8_t a = p[i], b = p[i + 1];
                    const std::uint8_t last[5] = {3, 2, 4, 3, 0};  // highest yy for each xx
                    if (a > 4 || b > last[a]) return fail(r, status::invalid);
                    d = M | i_w;
                }
            } else {
                switch (op) {
                case 0xF6:
                case 0xF7:  // TEST (/0, and its alias /1) has an immediate; NOT NEG MUL IMUL DIV IDIV do not
                    d = reg < 2 ? (op == 0xF6 ? MB : MZ) : M;
                    break;
                case 0xC6:
                case 0xC7:  // MOV r/m, imm (/0); /7 XABORT imm8 and XBEGIN rel16/32 (C6 F8, C7 F8;
                            // like dumpbin, any ModRM is accepted for /7)
                    if (reg != 0) {
                        if (reg != 7) return fail(r, status::invalid);
                        if (op == 0xC7) {
                            r.flags |= f_relative_branch;
                            r.target_size = static_cast<std::uint8_t>(op16 ? 2 : long_mode ? 8 : 4);
                        }
                    }
                    break;
                case 0xFE:
                    if (reg >= 2) return fail(r, status::invalid);
                    break;
                case 0xFF:
                    if (reg == 7) return fail(r, status::invalid);
                    break;
                default:  // 8F, POP
                    if (reg != 0) return fail(r, status::invalid);
                    break;
                }
            }
        }
    }

    // Immediate size, without branching on its kind.
    const unsigned kind = d & k_imm;
    const unsigned z = op16 && !rexw ? 2 : 4;
    const unsigned imm = imm_size[kind] + (kind == i_z ? z : 0) + (kind == i_v ? (rexw ? 8 : z) : 0) +
                         (kind == i_ap ? (op16 ? 4 : 6) : 0) + (kind == i_jz ? (long_mode ? 4 : z) : 0);
    if (kind == i_moffs) disp = r.address_size;
    if (kind == i_jb || kind == i_jz) r.flags |= f_relative_branch;

    const std::size_t total = i + disp + imm;
    if (total > max_length) return fail(r, status::too_long);
    if (total > avail) return fail(r, status::truncated);

    if (disp) {
        r.disp = part(i, disp);
        if constexpr (Values) {
            const std::uint64_t v = read_le(p + i, disp);
            if (kind == i_moffs || disp == 8) {
                r.disp_value = static_cast<std::int64_t>(v);
            } else {
                const std::uint64_t sign = std::uint64_t{1} << (disp * 8 - 1);
                r.disp_value = static_cast<std::int64_t>((v ^ sign) - sign);
            }
        }
        i += disp;
    }
    if (imm) {
        r.imm = part(i, imm);
        if constexpr (Values) {
            // The first of two immediates: ENTER's imm16, a far pointer's offset, EXTRQ's length.
            const unsigned imm1 = kind == i_wb ? 2 : kind == i_bb ? 1 : kind == i_ap ? (op16 ? 2 : 4) : imm;
            r.imm_value = read_le(p + i, imm1);
            if (imm1 < imm) r.imm2_value = read_le(p + i + imm1, imm - imm1);
            if (r.enc == encoding::amd3dnow) r.opcode_byte = static_cast<std::uint8_t>(r.imm_value);
        }
        i += imm;
    }
    r.length = static_cast<std::uint8_t>(i);
    return status::ok;
}

}  // namespace detail

// Decode the instruction that starts at p. Reads at most min(avail, 15) bytes.
constexpr result decode(const std::uint8_t* p, std::size_t avail, mode m) noexcept {
    result r;
    detail::decode_into<true>(r, p, avail, m);
    return r;
}

// Just the length: 0 for an invalid or truncated instruction.
constexpr std::size_t length(const std::uint8_t* p, std::size_t avail, mode m) noexcept {
    result r;
    detail::decode_into<false>(r, p, avail, m);
    return r.length;
}

struct cover_result {
    std::size_t length = 0;        // bytes in the run: >= min_bytes when ok()
    std::size_t count = 0;         // whole instructions in the run
    std::size_t rip_relative = 0;  // of those, how many use [rip + disp32]
    std::size_t branches = 0;      // and how many are relative jumps, calls or jcc
    status error = status::ok;     // why the run stopped short: the instruction at `length`

    constexpr bool ok() const noexcept { return error == status::ok; }
    // Copying the run elsewhere breaks RIP-relative operands and relative
    // branches unless they are re-targeted.
    constexpr bool needs_fixup() const noexcept { return rip_relative + branches != 0; }
};

// The shortest run of whole instructions at `code` that covers at least
// `min_bytes` bytes. Calls visit(offset, const result&) for each one; the
// visitor must not throw.
template <typename Visit>
constexpr cover_result cover(const std::uint8_t* code, std::size_t avail, std::size_t min_bytes, mode m,
                             Visit&& visit) noexcept {
    cover_result c;
    while (c.length < min_bytes) {
        const result r = decode(code + c.length, avail - c.length, m);
        if (!r.ok()) {
            c.error = r.error;
            return c;
        }
        visit(c.length, r);
        c.length += r.length;
        ++c.count;
        if (r.rip_relative()) ++c.rip_relative;
        if (r.relative_branch()) ++c.branches;
    }
    return c;
}

constexpr cover_result cover(const std::uint8_t* code, std::size_t avail, std::size_t min_bytes, mode m) noexcept {
    return cover(code, avail, min_bytes, m, [](std::size_t, const result&) {});
}

}  // namespace insn
