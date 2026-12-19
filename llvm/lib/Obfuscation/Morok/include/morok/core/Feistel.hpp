// SPDX-License-Identifier: MIT
//
// Morok — modular LLVM IR obfuscator.
//
// morok/core/Feistel.hpp — a balanced Feistel network over integer halves.
//
// The constant-encryption pass optionally runs each constant through a 4-round
// balanced Feistel permutation before the XOR-share layer, giving the
// reconstruction a non-linear component (the round function multiplies by an
// odd key, defeating purely affine/XOR recovery).  Four rounds clear the
// Luby–Rackoff pseudo-random-permutation threshold.
//
// The round function is  F_r(x) = ((x * mult_r) ^ xor_r) & halfmask,
// with `mult_r` forced odd so the network is invertible for every key.
// Encryption and decryption use identical keys; only the round order reverses.

#ifndef MOROK_CORE_FEISTEL_HPP
#define MOROK_CORE_FEISTEL_HPP

#include "morok/core/Random.hpp"

#include <array>
#include <cstdint>

namespace morok::core {

/// Per-round Feistel key material: odd multiplier, XOR constant, and intra-half
/// left-rotation count (mixing high bits back down into low bits).
struct FeistelRoundKey {
    std::uint64_t mult = 1; ///< forced odd → invertible modulo 2^half
    std::uint64_t xork = 0;
    unsigned rot = 0; ///< left rotation within `half` bits (0..half-1)
};

/// Keys for a balanced Feistel network (4..8 rounds; defaults to 4).
struct FeistelKeys {
    static constexpr int kRounds = 4;
    static constexpr int kMaxRounds = 8;
    int num_rounds = kRounds;
    std::array<FeistelRoundKey, kMaxRounds> rounds{};
};

namespace detail {
constexpr std::uint64_t lowMask(unsigned bits) noexcept {
    return bits >= 64 ? ~std::uint64_t{0} : ((std::uint64_t{1} << bits) - 1u);
}
constexpr std::uint64_t rotlHalf(std::uint64_t v, unsigned half,
                                 unsigned r) noexcept {
    const std::uint64_t mask = lowMask(half);
    v &= mask;
    if (half <= 1 || r == 0)
        return v;
    const unsigned shift = r % half;
    if (shift == 0)
        return v;
    return ((v << shift) | (v >> (half - shift))) & mask;
}
constexpr std::uint64_t feistelRoundFn(std::uint64_t x, unsigned half,
                                       const FeistelRoundKey &rk) noexcept {
    const std::uint64_t mask = lowMask(half);
    const std::uint64_t prod = ((x * rk.mult) ^ rk.xork) & mask;
    return rotlHalf(prod, half, rk.rot);
}
} // namespace detail

/// Generate Feistel keys for a value of `bits` width using `gen`.
/// `bits` must be even and >= 16; `numRounds` is clamped to [4, kMaxRounds].
template <BitGenerator G>
FeistelKeys makeFeistelKeys(G &gen, unsigned bits,
                            int numRounds = FeistelKeys::kRounds) {
    const unsigned half = bits / 2;
    const std::uint64_t mask = detail::lowMask(half);
    if (numRounds < FeistelKeys::kRounds)
        numRounds = FeistelKeys::kRounds;
    if (numRounds > FeistelKeys::kMaxRounds)
        numRounds = FeistelKeys::kMaxRounds;
    FeistelKeys keys;
    keys.num_rounds = numRounds;
    for (int i = 0; i < numRounds; ++i) {
        auto &rk = keys.rounds[static_cast<std::size_t>(i)];
        rk.mult = (gen() | 1u) & mask;
        rk.xork = gen() & mask;
        rk.rot = half > 2 ? static_cast<unsigned>(1u + (gen() % (half - 1u)))
                          : 0u;
    }
    return keys;
}

/// Encrypt `value` (interpreted as a `bits`-wide integer) with the network.
constexpr std::uint64_t feistelEncrypt(std::uint64_t value, unsigned bits,
                                       const FeistelKeys &keys) noexcept {
    const unsigned half = bits / 2;
    const std::uint64_t mask = detail::lowMask(half);
    std::uint64_t l = (value >> half) & mask;
    std::uint64_t r = value & mask;
    const int n = keys.num_rounds > 0 && keys.num_rounds <= FeistelKeys::kMaxRounds
                      ? keys.num_rounds
                      : FeistelKeys::kRounds;
    for (int i = 0; i < n; ++i) {
        const auto &rk = keys.rounds[static_cast<std::size_t>(i)];
        const std::uint64_t f = detail::feistelRoundFn(r, half, rk);
        const std::uint64_t newR = (l ^ f) & mask;
        l = r;
        r = newR;
    }
    return ((l << half) | r) & detail::lowMask(bits);
}

/// Invert `feistelEncrypt`: recovers the original value for the same keys.
constexpr std::uint64_t feistelDecrypt(std::uint64_t value, unsigned bits,
                                       const FeistelKeys &keys) noexcept {
    const unsigned half = bits / 2;
    const std::uint64_t mask = detail::lowMask(half);
    std::uint64_t l = (value >> half) & mask;
    std::uint64_t r = value & mask;
    const int n = keys.num_rounds > 0 && keys.num_rounds <= FeistelKeys::kMaxRounds
                      ? keys.num_rounds
                      : FeistelKeys::kRounds;
    for (int i = n - 1; i >= 0; --i) {
        const auto &rk = keys.rounds[static_cast<std::size_t>(i)];
        const std::uint64_t f = detail::feistelRoundFn(l, half, rk);
        const std::uint64_t newL = (r ^ f) & mask;
        r = l;
        l = newL;
    }
    return ((l << half) | r) & detail::lowMask(bits);
}

} // namespace morok::core

#endif // MOROK_CORE_FEISTEL_HPP
