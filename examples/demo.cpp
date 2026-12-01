// demo.cpp — what a hooking library does with insn::cover before it patches
// a function: find the whole instructions that a 14-byte jump would
// overwrite, copy them to a trampoline somewhere else, and re-target the
// RIP-relative operand and the call so they still reach the same addresses.
//
// Build with CMakeLists.txt in the repository root:
//   cmake -S . -B build
//   cmake --build build --config Release

#include "insn_len.hpp"

#include <cstdint>
#include <cstdio>
#include <cstring>

namespace {

bool put_rel32(std::uint8_t* p, std::int64_t v) {
    if (v < INT32_MIN || v > INT32_MAX) return false;  // out of reach: needs a longer sequence
    const auto u = static_cast<std::uint32_t>(v);
    for (int k = 0; k < 4; ++k) p[k] = static_cast<std::uint8_t>(u >> (8 * k));
    return true;
}

}  // namespace

int main() {
    // The first bytes of a function at 0x140001000:
    //   48 89 5C 24 08         mov  [rsp+8], rbx
    //   48 8B 05 F4 1F 00 00   mov  rax, [rip+0x1FF4]   ; [0x140003000]
    //   E8 EF 0F 00 00         call 0x140002000
    //   85 C0                  test eax, eax
    const std::uint8_t code[] = {0x48, 0x89, 0x5C, 0x24, 0x08, 0x48, 0x8B, 0x05, 0xF4, 0x1F,
                                 0x00, 0x00, 0xE8, 0xEF, 0x0F, 0x00, 0x00, 0x85, 0xC0};
    const std::uint64_t from = 0x140001000, to = 0x140100000;  // the trampoline
    std::uint8_t trampoline[32] = {};
    bool reachable = true;

    const insn::cover_result run =
        insn::cover(code, sizeof code, 14, insn::mode::x64, [&](std::size_t off, const insn::result& r) {
            std::memcpy(trampoline + off, code + off, r.length);
            const std::uint64_t old_ip = from + off, new_ip = to + off;
            std::printf("  +%-2zu %2u bytes", off, r.length);
            if (r.rip_relative()) {
                const std::uint64_t target = r.rip_target(old_ip);
                reachable &= put_rel32(trampoline + off + r.disp.offset,
                                       static_cast<std::int64_t>(target - (new_ip + r.length)));
                std::printf("  [rip] -> 0x%llx", static_cast<unsigned long long>(target));
            } else if (r.relative_branch()) {
                const std::uint64_t target = r.branch_target(old_ip);
                reachable &= r.imm.size == 4 && put_rel32(trampoline + off + r.imm.offset,
                                                          static_cast<std::int64_t>(target - (new_ip + r.length)));
                std::printf("  branch -> 0x%llx", static_cast<unsigned long long>(target));
            }
            std::printf("\n");
        });
    if (!run.ok() || !reachable) {
        std::printf("cannot relocate: %s\n", run.ok() ? "target out of rel32 range" : insn::to_string(run.error));
        return 1;
    }

    // Decode the copy: every target must be what it was before the move.
    bool same = true;
    for (std::size_t off = 0; off < run.length;) {
        const insn::result a = insn::decode(code + off, sizeof code - off, insn::mode::x64);
        const insn::result b = insn::decode(trampoline + off, run.length - off, insn::mode::x64);
        if (a.rip_relative()) same &= a.rip_target(from + off) == b.rip_target(to + off);
        if (a.relative_branch()) same &= a.branch_target(from + off) == b.branch_target(to + off);
        off += a.length;
    }
    std::printf("relocated %zu instructions (%zu bytes) to 0x%llx, %zu fix-ups, targets %s\n", run.count,
                run.length, static_cast<unsigned long long>(to), run.rip_relative + run.branches,
                same ? "unchanged" : "CHANGED");
    return same ? 0 : 1;
}
