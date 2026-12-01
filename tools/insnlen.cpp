// insnlen — x86 / x64 instruction lengths and layouts from the command line.
//
//   insnlen [options] <file> [<export>|<rva>]
//   insnlen [options] --hex "<bytes>"
//
// Decodes instructions one after another (a linear sweep) and prints each
// one's address, its bytes split into fields, its length, and what would
// need fixing up if it were moved: the target of a RIP-relative operand or
// of a relative branch. With colors, prefixes are magenta, REX/VEX/EVEX/XOP
// blue, the opcode bold, ModRM/SIB cyan, the displacement yellow and the
// immediate green.
//
// Exit status: 0 on success, 1 if decoding stopped at an invalid or
// truncated instruction (or --cover could not reach N bytes), 2 on error.

#include "insn_len.hpp"
#include "pe_image.hpp"
#include "term.hpp"

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

namespace {

void usage(const char* argv0) {
    std::fprintf(stderr,
                 "usage: %s [options] <file> [<export>|<rva>]\n"
                 "       %s [options] --hex \"<bytes>\"\n"
                 "  <file>              a PE image (.exe, .dll, .sys), x86 or x64\n"
                 "  <export>, <rva>     where to start: an exported function, or an RVA such as\n"
                 "                      0x1a30 (default: the entry point)\n"
                 "  --hex BYTES         decode these bytes instead, e.g. \"48 8B 05 10 00 00 00\"\n"
                 "  -m, --mode MODE     x64 (default) or x86, for --hex\n"
                 "  -n, --count N       instructions to decode (default: 16 for a file, all for --hex)\n"
                 "  --cover N           the shortest run of whole instructions covering N bytes\n"
                 "  --address ADDR      address of the first byte (default: image base + RVA, or 0)\n"
                 "  --color WHEN        auto (default), always or never; NO_COLOR turns colors off\n",
                 argv0, argv0);
}

bool parse_number(const char* s, std::uint64_t& out) {
    if (!s || !*s) return false;
    char* end = nullptr;
    const bool hex = s[0] == '0' && (s[1] == 'x' || s[1] == 'X');
    out = std::strtoull(s, &end, hex ? 16 : 10);
    return end && *end == 0;
}

// "48 8B 05", "488b05", "48,8b,05" and "\x48\x8b\x05" all work.
bool parse_hex(const std::string& text, std::vector<std::uint8_t>& out) {
    int hi = -1;
    for (std::size_t i = 0; i < text.size(); ++i) {
        const char c = text[i];
        if (c == ' ' || c == ',' || c == '\t' || c == '\n' || c == '\r') continue;
        if ((c == '\\' || c == '0') && i + 1 < text.size() && (text[i + 1] == 'x' || text[i + 1] == 'X') &&
            hi < 0) {
            ++i;
            continue;
        }
        int v = -1;
        if (c >= '0' && c <= '9') v = c - '0';
        else if (c >= 'a' && c <= 'f') v = c - 'a' + 10;
        else if (c >= 'A' && c <= 'F') v = c - 'A' + 10;
        if (v < 0) return false;
        if (hi < 0) {
            hi = v;
        } else {
            out.push_back(static_cast<std::uint8_t>(hi << 4 | v));
            hi = -1;
        }
    }
    return hi < 0 && !out.empty();
}

// What kind of relative branch, from the opcode.
const char* branch_kind(const insn::result& r) {
    const std::uint8_t op = r.opcode_byte;
    if (r.map == 0) {
        if (op == 0xE8) return "call";
        if (op == 0xE9 || op == 0xEB) return "jmp";
        if (op >= 0x70 && op <= 0x7F) return "jcc";
        if (op >= 0xE0 && op <= 0xE2) return "loop";
        if (op == 0xE3) return "jcxz";
        if (op == 0xC7) return "xbegin";
    }
    if (r.map == 1 && op >= 0x80 && op <= 0x8F) return "jcc";
    if (r.map == 1 && op == 0xB8) return "jmpe";
    return "branch";
}

struct printer {
    int addr_digits = 16;
    std::size_t width = 0;  // of the bytes column

    // The bytes column as plain text (for widths) or with colors.
    std::string fields(const std::uint8_t* p, const insn::result& r, bool color) const {
        const struct {
            insn::field f;
            const char* c;
        } parts[] = {
            {r.prefixes, term::magenta()}, {r.rex, term::blue()},  {r.vex, term::blue()},
            {r.opcode, term::bold()},      {r.modrm, term::cyan()}, {r.sib, term::cyan()},
            {r.disp, term::yellow()},      {r.imm, term::green()},
        };
        std::string s;
        char hex[4];
        for (const auto& part : parts) {
            if (!part.f.present()) continue;
            if (!s.empty()) s += "  ";
            if (color) s += part.c;
            for (unsigned k = 0; k < part.f.size; ++k) {
                std::snprintf(hex, sizeof hex, k ? " %02X" : "%02X", p[part.f.offset + k]);
                s += hex;
            }
            if (color) s += term::reset();
        }
        return s;
    }

    void line(std::uint64_t address, const std::uint8_t* p, std::size_t avail, const insn::result& r) const {
        std::printf("%s%0*llX%s  ", term::dim(), addr_digits, static_cast<unsigned long long>(address),
                    term::reset());
        if (!r.ok()) {
            char first[4] = "";
            if (avail) std::snprintf(first, sizeof first, "%02X", p[0]);
            std::printf("%-*s  --  %s%s%s\n", static_cast<int>(width), first, term::red(), insn::to_string(r.error),
                        term::reset());
            return;
        }
        const std::string plain = fields(p, r, false);
        std::printf("%s%*s  %2u", fields(p, r, true).c_str(), static_cast<int>(width - plain.size()), "", r.length);
        if (r.rip_relative()) {
            std::printf("  %srip ->%s %0*llX", term::dim(), term::reset(), addr_digits,
                        static_cast<unsigned long long>(r.rip_target(address)));
        }
        if (r.relative_branch()) {
            std::printf("  %s%s ->%s %0*llX", term::dim(), branch_kind(r), term::reset(), addr_digits,
                        static_cast<unsigned long long>(r.branch_target(address)));
        }
        std::printf("\n");
    }
};

struct decoded {
    std::size_t offset;
    insn::result r;
};

}  // namespace

int main(int argc, char** argv) {
    term::Mode color = term::Mode::Auto;
    const char* hex = nullptr;
    const char* mode_name = nullptr;
    std::uint64_t count = 0, cover_bytes = 0, address = 0;
    bool have_count = false, have_cover = false, have_address = false;
    std::vector<const char*> positional;

    for (int i = 1; i < argc; ++i) {
        const int cf = term::parse_flag(argc, argv, i, color);
        if (cf < 0) {
            usage(argv[0]);
            return 2;
        }
        if (cf > 0) continue;
        const char* a = argv[i];
        const bool has_value = i + 1 < argc;
        if (std::strcmp(a, "--help") == 0 || std::strcmp(a, "-h") == 0) {
            usage(argv[0]);
            return 0;
        } else if (std::strcmp(a, "--hex") == 0 && has_value) {
            hex = argv[++i];
        } else if ((std::strcmp(a, "--mode") == 0 || std::strcmp(a, "-m") == 0) && has_value) {
            mode_name = argv[++i];
        } else if ((std::strcmp(a, "--count") == 0 || std::strcmp(a, "-n") == 0) && has_value) {
            have_count = parse_number(argv[++i], count);
            if (!have_count) return usage(argv[0]), 2;
        } else if (std::strcmp(a, "--cover") == 0 && has_value) {
            have_cover = parse_number(argv[++i], cover_bytes);
            if (!have_cover) return usage(argv[0]), 2;
        } else if (std::strcmp(a, "--address") == 0 && has_value) {
            have_address = parse_number(argv[++i], address);
            if (!have_address) return usage(argv[0]), 2;
        } else if (a[0] == '-' && a[1] != 0) {
            usage(argv[0]);
            return 2;
        } else {
            positional.push_back(a);
        }
    }
    if (hex ? !positional.empty() : (positional.empty() || positional.size() > 2)) {
        usage(argv[0]);
        return 2;
    }
    if (mode_name && std::strcmp(mode_name, "x64") != 0 && std::strcmp(mode_name, "x86") != 0) {
        std::fprintf(stderr, "insnlen: unknown mode '%s' (use x64 or x86)\n", mode_name);
        return 2;
    }
    term::init(color);

    std::vector<std::uint8_t> bytes;
    pe::image img;
    const std::uint8_t* code = nullptr;
    std::size_t avail = 0;
    insn::mode mode = mode_name && std::strcmp(mode_name, "x86") == 0 ? insn::mode::x86 : insn::mode::x64;

    if (hex) {
        if (!parse_hex(hex, bytes)) {
            std::fprintf(stderr, "insnlen: invalid hex bytes '%s'\n", hex);
            return 2;
        }
        code = bytes.data();
        avail = bytes.size();
    } else {
        std::string error;
        if (!pe::load(positional[0], img, error)) {
            std::fprintf(stderr, "insnlen: %s\n", error.c_str());
            return 2;
        }
        mode = img.mode;
        std::uint32_t rva = img.entry_rva;
        std::string what = "entry point";
        if (positional.size() == 2) {
            std::uint64_t n = 0;
            what = positional[1];
            if (what.size() > 2 && what[0] == '0' && (what[1] == 'x' || what[1] == 'X') &&
                parse_number(positional[1], n)) {
                rva = static_cast<std::uint32_t>(n);
                what.clear();
            } else {
                std::string forward;
                if (!img.find_export(what, rva, forward)) {
                    std::fprintf(stderr, "insnlen: '%s' has no export named '%s'\n", positional[0], what.c_str());
                    return 2;
                }
                if (!forward.empty()) {
                    std::fprintf(stderr, "insnlen: '%s' is forwarded to %s\n", what.c_str(), forward.c_str());
                    return 2;
                }
            }
        }
        if (!img.bytes_at(rva, code, avail)) {
            std::fprintf(stderr, "insnlen: rva 0x%x is not in a section of '%s'\n", rva, positional[0]);
            return 2;
        }
        if (!have_address) address = img.image_base + rva;
        const pe::section* s = img.section_of(rva);
        std::printf("%s%s%s  %s  ", term::bold(), positional[0], term::reset(),
                    mode == insn::mode::x64 ? "x64" : "x86");
        if (!what.empty()) std::printf("%s%s%s  ", term::magenta(), what.c_str(), term::reset());
        std::printf("rva 0x%X  %s\n", rva, s ? s->name.c_str() : "");
    }

    printer out;
    out.addr_digits = mode == insn::mode::x64 ? 16 : 8;

    // Decode first, so the bytes column can be as wide as the widest row.
    std::vector<decoded> rows;
    insn::cover_result cov;
    bool stopped = false;
    if (have_cover) {
        cov = insn::cover(code, avail, cover_bytes, mode,
                          [&](std::size_t off, const insn::result& r) { rows.push_back({off, r}); });
        if (!cov.ok()) rows.push_back({cov.length, insn::decode(code + cov.length, avail - cov.length, mode)});
        stopped = !cov.ok();
    } else {
        const std::uint64_t limit = have_count ? count : hex ? ~std::uint64_t{0} : 16;
        std::size_t off = 0;
        while (rows.size() < limit && off < avail) {
            const insn::result r = insn::decode(code + off, avail - off, mode);
            rows.push_back({off, r});
            if (!r.ok()) {
                stopped = true;
                break;
            }
            off += r.length;
        }
    }
    for (const auto& row : rows) {
        if (row.r.ok()) out.width = std::max(out.width, out.fields(code + row.offset, row.r, false).size());
    }
    if (out.width < 2) out.width = 2;
    for (const auto& row : rows) {
        out.line(address + row.offset, code + row.offset, avail - row.offset, row.r);
    }

    if (have_cover) {
        if (cov.ok()) {
            std::printf("cover %llu: %zu instruction%s, %zu bytes", static_cast<unsigned long long>(cover_bytes),
                        cov.count, cov.count == 1 ? "" : "s", cov.length);
            if (cov.needs_fixup()) {
                std::printf("; fix up %zu RIP-relative and %zu branch%s when relocating\n", cov.rip_relative,
                            cov.branches, cov.branches == 1 ? "" : "es");
            } else {
                std::printf("; position-independent, copy as is\n");
            }
        } else {
            std::printf("cover %llu: %sstopped after %zu bytes: %s%s\n", static_cast<unsigned long long>(cover_bytes),
                        term::red(), cov.length, insn::to_string(cov.error), term::reset());
        }
    }
    return stopped ? 1 : 0;
}
