// pe_image.hpp — the little of a PE file that insnlen and the benchmark need:
// the machine, image base, entry point, sections and named exports.
//
// Every read is bounds-checked against the file, nothing depends on
// <windows.h>, and a malformed file gives an error message instead of a
// crash, so it works on Linux and macOS too.

#pragma once

#include "insn_len.hpp"

#include <cstdint>
#include <cstdio>
#include <fstream>
#include <iterator>
#include <string>
#include <vector>

namespace pe {

struct section {
    std::string name;
    std::uint32_t rva = 0, virtual_size = 0, raw_offset = 0, raw_size = 0, characteristics = 0;

    bool executable() const { return (characteristics & 0x20000020) != 0; }  // CNT_CODE or MEM_EXECUTE
};

struct image {
    std::vector<std::uint8_t> data;
    insn::mode mode = insn::mode::x64;
    std::uint64_t image_base = 0;
    std::uint32_t entry_rva = 0;
    std::uint32_t export_rva = 0, export_size = 0;
    std::vector<section> sections;

    const section* section_of(std::uint32_t rva) const {
        for (const auto& s : sections) {
            const std::uint32_t size = s.virtual_size ? s.virtual_size : s.raw_size;
            if (rva >= s.rva && rva - s.rva < size) return &s;
        }
        return nullptr;
    }

    // File bytes from rva to the end of its section's raw data.
    bool bytes_at(std::uint32_t rva, const std::uint8_t*& p, std::size_t& avail) const {
        const section* s = section_of(rva);
        if (!s) return false;
        const std::uint32_t off = rva - s->rva;
        const std::uint32_t raw = s->raw_size < data.size() - s->raw_offset ? s->raw_size
                                  : static_cast<std::uint32_t>(data.size() - s->raw_offset);
        if (off >= raw) return false;
        p = data.data() + s->raw_offset + off;
        avail = raw - off;
        return true;
    }

    std::uint32_t u32(std::size_t off) const {
        return off + 4 <= data.size() ? static_cast<std::uint32_t>(data[off] | data[off + 1] << 8 |
                                                                   data[off + 2] << 16 |
                                                                   static_cast<std::uint32_t>(data[off + 3]) << 24)
                                      : 0;
    }
    std::uint16_t u16(std::size_t off) const {
        return off + 2 <= data.size() ? static_cast<std::uint16_t>(data[off] | data[off + 1] << 8) : 0;
    }

    // File offset of an RVA, or 0 when it is not backed by the file.
    std::size_t offset_of(std::uint32_t rva) const {
        const std::uint8_t* p = nullptr;
        std::size_t avail = 0;
        return bytes_at(rva, p, avail) ? static_cast<std::size_t>(p - data.data()) : 0;
    }

    std::string string_at(std::uint32_t rva) const {
        std::string out;
        std::size_t off = offset_of(rva);
        if (!off) return out;
        while (off < data.size() && data[off] && out.size() < 512) out += static_cast<char>(data[off++]);
        return out;
    }

    // RVA of a named export. A forwarded export ("NTDLL.RtlAllocateHeap")
    // has no code here; its target is returned in `forward`.
    bool find_export(const std::string& name, std::uint32_t& rva, std::string& forward) const {
        const std::size_t dir = offset_of(export_rva);
        if (!dir || export_size < 40) return false;
        const std::uint32_t count = u32(dir + 24);
        const std::size_t funcs = offset_of(u32(dir + 28)), names = offset_of(u32(dir + 32)),
                          ordinals = offset_of(u32(dir + 36));
        if (!funcs || !names || !ordinals) return false;
        for (std::uint32_t k = 0; k < count && k < 0x100000; ++k) {
            if (string_at(u32(names + 4 * std::size_t{k})) != name) continue;
            const std::uint16_t index = u16(ordinals + 2 * std::size_t{k});
            rva = u32(funcs + 4 * std::size_t{index});
            if (rva >= export_rva && rva - export_rva < export_size) forward = string_at(rva);
            return rva != 0;
        }
        return false;
    }
};

inline bool load(const std::string& path, image& img, std::string& error) {
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        error = "cannot read '" + path + "'";
        return false;
    }
    img.data.assign(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
    const auto& d = img.data;
    if (d.size() < 0x40 || d[0] != 'M' || d[1] != 'Z') {
        error = "'" + path + "' is not a PE file (no MZ header)";
        return false;
    }
    const std::uint32_t nt = img.u32(0x3C);
    if (nt > d.size() || d.size() - nt < 24 || img.u32(nt) != 0x00004550) {
        error = "'" + path + "' is not a PE file (no PE signature)";
        return false;
    }
    const std::uint16_t machine = img.u16(nt + 4), nsec = img.u16(nt + 6), opt_size = img.u16(nt + 20);
    const std::size_t opt = nt + 24;
    std::size_t dirs = 0;
    if (machine == 0x8664) {
        img.mode = insn::mode::x64;
        img.image_base = static_cast<std::uint64_t>(img.u32(opt + 24)) | static_cast<std::uint64_t>(img.u32(opt + 28)) << 32;
        dirs = opt + 112;
    } else if (machine == 0x014C) {
        img.mode = insn::mode::x86;
        img.image_base = img.u32(opt + 28);
        dirs = opt + 96;
    } else {
        char hex[8];
        std::snprintf(hex, sizeof hex, "%04x", machine);
        error = "'" + path + "' is not an x86 or x64 image (machine 0x" + hex + ")";
        return false;
    }
    img.entry_rva = img.u32(opt + 16);
    if (dirs + 8 <= opt + opt_size) {
        img.export_rva = img.u32(dirs);
        img.export_size = img.u32(dirs + 4);
    }
    const std::size_t table = opt + opt_size;
    for (std::uint16_t k = 0; k < nsec; ++k) {
        const std::size_t sh = table + 40 * std::size_t{k};
        if (sh + 40 > d.size()) break;
        section s;
        for (int c = 0; c < 8 && d[sh + c]; ++c) s.name += static_cast<char>(d[sh + c]);
        s.virtual_size = img.u32(sh + 8);
        s.rva = img.u32(sh + 12);
        s.raw_size = img.u32(sh + 16);
        s.raw_offset = img.u32(sh + 20);
        s.characteristics = img.u32(sh + 36);
        if (s.raw_offset > d.size()) s.raw_size = 0, s.raw_offset = 0;
        img.sections.push_back(s);
    }
    return true;
}

}  // namespace pe
