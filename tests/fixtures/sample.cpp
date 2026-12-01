// sample.cpp — test fixture for insnlen's golden tests.
//
// A DLL built without the C runtime, so it holds only these functions: a
// global reached RIP-relative in x64, a call, a loop, a table lookup, AVX
// and AVX-512 code. build.cmd turns it into sample64.dll and sample32.dll.

#include <immintrin.h>

extern "C" int _fltused = 0;  // the compiler references it from floating-point code

namespace {
int counter = 0;
const char* const names[] = {"zero", "one", "two", "three"};

__declspec(noinline) int twice(int x) { return 2 * x + counter; }
}  // namespace

extern "C" {

__declspec(dllexport) int sample_next() { return ++counter; }

__declspec(dllexport) const char* sample_name(unsigned i) { return i < 4 ? names[i] : "many"; }

__declspec(dllexport) int sample_sum(const int* p, int n) {
    int s = 0;
    for (int i = 0; i < n; ++i) s += p[i] * (i + 1);
    return s;
}

// The first bytes touch a global and make a call: what a hook has to relocate.
__declspec(dllexport) int sample_hook_me(int x) {
    counter += x;
    return twice(x) + 1;
}

__declspec(dllexport) float sample_dot8(const float* a, const float* b) {
    const __m256 m = _mm256_mul_ps(_mm256_loadu_ps(a), _mm256_loadu_ps(b));
    __m128 s = _mm_add_ps(_mm256_castps256_ps128(m), _mm256_extractf128_ps(m, 1));
    s = _mm_hadd_ps(s, s);
    s = _mm_hadd_ps(s, s);
    return _mm_cvtss_f32(s);
}

__declspec(dllexport) void sample_add16(float* dst, const float* a, const float* b) {
    _mm512_storeu_ps(dst, _mm512_add_ps(_mm512_loadu_ps(a), _mm512_loadu_ps(b)));
}

int __stdcall DllEntry(void*, unsigned long, void*) { return 1; }

}  // extern "C"
