// check_lengths.cpp — compares insn::decode with instruction lengths from a
// reference disassembler. ci/dumpbin_truth.py runs it once per binary.
//
//   check_lengths <report-file>   < records
//
// Each record on stdin is
//   u8 mode (0 x86, 1 x64), u8 decoded (1 if the reference decoded it),
//   u8 reference length, u8 n, n bytes of code starting at the instruction,
//   u64 address (little-endian)
// The report lists the counts, every mismatch, and one corpus vector per
// encoding shape (see shape() below) as "corpus <shape> <hex> <length>".

#include "insn_len.hpp"

#include <cstdint>
#include <cstdio>
#include <string>
#include <unordered_set>
#include <vector>

#if defined(_WIN32)
#include <fcntl.h>
#include <io.h>
#endif

namespace {

// Opcodes whose ModRM.reg field changes the length or the validity.
bool reg_matters(const insn::result& r) {
    if (r.enc != insn::encoding::legacy) return false;
    const std::uint8_t op = r.opcode_byte;
    if (r.map == 0) return op == 0xF6 || op == 0xF7 || op == 0xC6 || op == 0xC7 || op == 0xFE || op == 0xFF || op == 0x8F;
    return r.map == 1 && op == 0xC7;
}

// What makes two encodings different as far as a length decoder is
// concerned: whether there is a 66, a 67 or another legacy prefix, a REX
// (with REX.B where it could turn rm=101 or base=101 into r13), the
// encoding, map and opcode, the ModRM addressing form (and reg where it
// changes the length), a SIB without base, and the displacement and
// immediate sizes, which capture what the prefixes did to them. Register
// numbers, VEX/EVEX payload bits and the values of displacements and
// immediates are left out.
std::string shape(insn::mode m, const std::uint8_t* p, const insn::result& r) {
    unsigned pfx = 0;
    for (unsigned k = 0; k < r.prefixes.size; ++k) {
        const std::uint8_t b = p[r.prefixes.offset + k];
        pfx |= b == 0x66 ? 1u : b == 0x67 ? 2u : 4u;
    }
    const std::uint8_t mb = r.modrm_byte, sb = r.sib_byte;
    const unsigned mod = mb >> 6, rm = mb & 7;
    const bool base5 = r.sib.present() && (sb & 7) == 5;
    const bool b_matters = r.modrm.present() && mod != 3 && (rm == 5 || base5);
    std::string k;
    k += static_cast<char>(m);
    k += static_cast<char>(pfx);
    k += static_cast<char>(r.rex.present() ? 0x80 | (b_matters ? r.rex_byte & 1 : 0) : 0);
    k += static_cast<char>(r.enc);
    k += static_cast<char>(r.map);
    k += static_cast<char>(r.opcode_byte);
    if (r.modrm.present()) {
        k += static_cast<char>(mod << 6 | (reg_matters(r) ? mb & 0x38 : 0) |
                               (mod != 3 && (rm == 4 || rm == 5) ? rm : 0));
    }
    if (r.sib.present()) k += static_cast<char>(base5 ? 1 : 0);
    k += static_cast<char>(r.disp.size);
    k += static_cast<char>(r.imm.size);
    return k;
}

bool read_exact(void* out, std::size_t n) { return std::fread(out, 1, n, stdin) == n; }

}  // namespace

int main(int argc, char** argv) {
    if (argc < 2 || argc > 3) {
        std::fprintf(stderr, "usage: check_lengths <report-file> [--lenient] < records\n");
        return 2;
    }
    // --lenient also lists what the reference could not decode but insn::decode could.
    const bool list_lenient = argc == 3 && std::string(argv[2]) == "--lenient";
#if defined(_WIN32)
    _setmode(_fileno(stdin), _O_BINARY);
#endif
    std::setvbuf(stdin, nullptr, _IOFBF, 1 << 20);
    std::FILE* out = nullptr;
#if defined(_MSC_VER)
    if (fopen_s(&out, argv[1], "wb") != 0) out = nullptr;
#else
    out = std::fopen(argv[1], "wb");
#endif
    if (!out) return 2;

    unsigned long long compared = 0, matched = 0, mismatched = 0, skipped = 0, skipped_ours = 0;
    unsigned long long enc_count[6] = {}, evex_zmm = 0, evex_ymm = 0, vex_ymm = 0;
    std::unordered_set<std::string> seen;
    std::vector<std::string> corpus;

    std::uint8_t head[4];
    std::uint8_t code[256];
    std::uint64_t address = 0;
    while (read_exact(head, 4)) {
        const auto m = head[0] ? insn::mode::x64 : insn::mode::x86;
        const bool decoded = head[1] != 0;
        const unsigned ref = head[2], n = head[3];
        if (!read_exact(code, n) || !read_exact(&address, 8)) return 2;
        const insn::result r = insn::decode(code, n, m);
        if (!decoded) {
            ++skipped;
            if (r.ok()) {
                ++skipped_ours;
                if (list_lenient) {
                    std::fprintf(out, "lenient %s ", m == insn::mode::x64 ? "x64" : "x86");
                    for (unsigned k = 0; k < r.length; ++k) std::fprintf(out, "%02X", code[k]);
                    std::fprintf(out, "\n");
                }
            }
            continue;
        }
        ++compared;
        if (r.ok() && r.length == ref) {
            ++matched;
            ++enc_count[static_cast<int>(r.enc)];
            if (r.enc == insn::encoding::evex) {
                const unsigned ll = (code[r.vex.offset + 3] >> 5) & 3;
                if (ll == 2) ++evex_zmm;
                if (ll == 1) ++evex_ymm;
            } else if (r.enc == insn::encoding::vex2 || r.enc == insn::encoding::vex3) {
                const std::uint8_t lb = code[r.vex.offset + (r.enc == insn::encoding::vex2 ? 1 : 2)];
                if (lb & 0x04) ++vex_ymm;
            }
            std::string key = shape(m, code, r);
            if (seen.insert(key).second) {
                std::string line;
                char hex[4];
                for (const char c : key) {
                    std::snprintf(hex, sizeof hex, "%02x", static_cast<unsigned char>(c));
                    line += hex;
                }
                line += ' ';
                for (unsigned k = 0; k < ref; ++k) {
                    std::snprintf(hex, sizeof hex, "%02X", code[k]);
                    line += hex;
                }
                corpus.push_back(line + " " + std::to_string(ref));  // "<shape> <hex> <length>"
            }
            continue;
        }
        ++mismatched;
        std::fprintf(out, "mismatch %s %llx ref=%u ours=%u (%s) bytes=", m == insn::mode::x64 ? "x64" : "x86",
                     static_cast<unsigned long long>(address), ref, r.length, insn::to_string(r.error));
        for (unsigned k = 0; k < n; ++k) std::fprintf(out, "%02X", code[k]);
        std::fprintf(out, "\n");
    }
    std::fprintf(out, "compared %llu\nmatched %llu\nmismatched %llu\nskipped %llu\nskipped_ours %llu\n", compared,
                 matched, mismatched, skipped, skipped_ours);
    const char* names[6] = {"legacy", "vex2", "vex3", "evex", "xop", "amd3dnow"};
    for (int e = 0; e < 6; ++e) std::fprintf(out, "enc_%s %llu\n", names[e], enc_count[e]);
    std::fprintf(out, "evex_zmm %llu\nevex_ymm %llu\nvex_ymm %llu\n", evex_zmm, evex_ymm, vex_ymm);
    for (const auto& line : corpus) std::fprintf(out, "corpus %s\n", line.c_str());
    std::fclose(out);
    return 0;
}
