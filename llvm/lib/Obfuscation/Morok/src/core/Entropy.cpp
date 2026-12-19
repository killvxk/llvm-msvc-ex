// SPDX-License-Identifier: MIT
//
// Morok — modular LLVM IR obfuscator.
//
// morok/core/Entropy.cpp — host-specific entropy collection.
//
// Only the collection of raw sources is platform-dependent; the diffusion of
// each source and the combination into seed words live in the header so they
// stay testable.  Each raw address/counter is passed through a multiplicative
// hash before being handed back, so low-entropy low bits are spread out.

#if defined(_WIN32) && !defined(_CRT_RAND_S)
#define _CRT_RAND_S
#endif

#include "morok/core/Entropy.hpp"

#include <chrono>
#include <cstdint>
#include <cstdlib>

#if defined(_WIN32)
#include <process.h>
#include <stdlib.h>
#define MOROK_GETPID() (static_cast<std::uint64_t>(_getpid()))
#elif defined(__APPLE__)
#include <unistd.h>
#define MOROK_GETPID() (static_cast<std::uint64_t>(::getpid()))
#elif defined(__unix__)
#include <fcntl.h>
#include <unistd.h>
#define MOROK_GETPID() (static_cast<std::uint64_t>(::getpid()))
#else
#define MOROK_GETPID() (std::uint64_t{0xDEADBEEFCAFEBABEULL})
#endif

#if defined(_MSC_VER)
#include <intrin.h>
#define MOROK_HAS_RDTSC 1
#elif defined(__x86_64__) || defined(__i386__)
#include <x86intrin.h>
#define MOROK_HAS_RDTSC 1
#else
#define MOROK_HAS_RDTSC 0
#endif

namespace morok::core {

namespace {

// Read cryptographic randomness from the host OS CSPRNG when available.
void readOsCsprng(std::uint64_t &out0, std::uint64_t &out1,
                  std::uint64_t &out2) noexcept {
    std::uint64_t words[3] = {0, 0, 0};
#if defined(__APPLE__)
    arc4random_buf(words, sizeof(words));
#elif defined(_WIN32)
    unsigned int *p = reinterpret_cast<unsigned int *>(words);
    for (std::size_t i = 0; i < 6; ++i) {
        unsigned int v = 0;
        if (rand_s(&v) == 0)
            p[i] = v;
    }
#elif defined(__unix__)
    int fd = ::open("/dev/urandom", O_RDONLY);
    if (fd >= 0) {
        auto *buf = reinterpret_cast<std::uint8_t *>(words);
        std::size_t got = 0;
        while (got < sizeof(words)) {
            ssize_t n = ::read(fd, buf + got, sizeof(words) - got);
            if (n <= 0)
                break;
            got += static_cast<std::size_t>(n);
        }
        ::close(fd);
    }
#endif
    out0 = words[0];
    out1 = words[1];
    out2 = words[2];
}

// Knuth multiplicative hash — spreads the entropy of address low bits.
constexpr std::uint64_t diffuse(std::uint64_t x) noexcept {
    x = x * 6364136223846793005ULL + 1442695040888963407ULL;
    x ^= x >> 32;
    return x;
}

#if defined(__aarch64__) || defined(_M_ARM64)
std::uint64_t readVirtualTimer() noexcept {
#if defined(_WIN32)
    return 0;
#else
    std::uint64_t v1 = 0, v2 = 0;
    __asm__ volatile("mrs %0, cntvct_el0" : "=r"(v1));
    __asm__ volatile("mrs %0, cntvct_el0" : "=r"(v2));
    return v1 ^ (v2 * 6364136223846793005ULL + v1);
#endif
}
#endif

} // namespace

EntropySources collectEntropy() noexcept {
    EntropySources s;

    std::uint64_t csprng0 = 0, csprng1 = 0, csprng2 = 0;
    readOsCsprng(csprng0, csprng1, csprng2);

    using clock = std::chrono::high_resolution_clock;
    s.wallClockNs =
        static_cast<std::uint64_t>(clock::now().time_since_epoch().count()) ^
        csprng0;

    volatile std::uint64_t stackProbe = 0xABADCAFEABADCAFEULL ^ csprng1;
    s.stackHash =
        diffuse(reinterpret_cast<std::uintptr_t>(&stackProbe)) ^ csprng1;

    void *heap = std::malloc(1);
    s.heapHash = diffuse(reinterpret_cast<std::uintptr_t>(heap)) ^ csprng2;
    std::free(heap);

#if MOROK_HAS_RDTSC
    s.cycleCounter = static_cast<std::uint64_t>(__rdtsc()) ^ csprng0;
#else
    s.cycleCounter = csprng0;
#endif

    s.pid = diffuse(MOROK_GETPID()) ^ csprng2;
    s.hwB = csprng1;

#if defined(__aarch64__) || defined(_M_ARM64)
    s.hwA = readVirtualTimer() ^ csprng0;
    s.hwC = readVirtualTimer() ^ csprng2;
#else
    s.hwA = csprng0;
    s.hwC = csprng2;
#endif

    return s;
}

Xoshiro256pp makeSeededEngine() noexcept {
    return makeEngine(collectEntropy());
}

} // namespace morok::core
