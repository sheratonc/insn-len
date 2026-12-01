// bench.cpp — decoding speed on the code of real binaries.
//
//   bench [<pe-file>...]
//
// Sweeps every executable section linearly: decode, step over the
// instruction, or over one byte where the bytes are not an instruction
// (data in .text). Reports the best of 5 runs, each repeated for at least
// 0.25 s. Without arguments it measures ntdll.dll from System32 (x64) and
// SysWOW64 (x86).
//
//   cmake --build build --config Release --target bench && ./build/bench

#include "insn_len.hpp"
#include "pe_image.hpp"

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <string>
#include <vector>

namespace {

struct sweep_stats {
    std::size_t instructions = 0, bytes = 0, skipped = 0;
};

sweep_stats sweep(const std::vector<std::pair<const std::uint8_t*, std::size_t>>& code, insn::mode m) {
    sweep_stats s;
    for (const auto& [p, n] : code) {
        std::size_t off = 0;
        while (off < n) {
            const std::size_t len = insn::length(p + off, n - off, m);
            if (len) {
                off += len;
                ++s.instructions;
            } else {
                ++off;
                ++s.skipped;
            }
        }
        s.bytes += n;
    }
    return s;
}

}  // namespace

int main(int argc, char** argv) {
    std::vector<std::string> files(argv + 1, argv + argc);
    if (files.empty()) files = {R"(C:\Windows\System32\ntdll.dll)", R"(C:\Windows\SysWOW64\ntdll.dll)"};

    for (const auto& path : files) {
        pe::image img;
        std::string error;
        if (!pe::load(path, img, error)) {
            std::fprintf(stderr, "bench: %s\n", error.c_str());
            return 2;
        }
        std::vector<std::pair<const std::uint8_t*, std::size_t>> code;
        for (const auto& s : img.sections) {
            const std::uint8_t* p = nullptr;
            std::size_t n = 0;
            if (s.executable() && img.bytes_at(s.rva, p, n)) {
                const std::size_t size = s.virtual_size && s.virtual_size < n ? s.virtual_size : n;
                code.emplace_back(p, size);
            }
        }
        sweep_stats stats;
        double best = 1e30;
        for (int run = 0; run < 5; ++run) {
            int reps = 0;
            const auto t0 = std::chrono::steady_clock::now();
            std::chrono::duration<double> dt{};
            do {
                stats = sweep(code, img.mode);
                ++reps;
                dt = std::chrono::steady_clock::now() - t0;
            } while (dt.count() < 0.25);
            best = std::min(best, dt.count() / reps);
        }
        const auto name = path.substr(path.find_last_of("/\\") + 1);
        std::printf("%-15s %s  %5.2f MB of code  %9zu instructions  %6.1f M instructions/s  %5.0f MB/s\n",
                    name.c_str(), img.mode == insn::mode::x64 ? "x64" : "x86", stats.bytes / 1e6, stats.instructions,
                    stats.instructions / best / 1e6, stats.bytes / best / 1e6);
    }
    return 0;
}
