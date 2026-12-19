// SPDX-License-Identifier: MIT
//
// Morok — modular LLVM IR obfuscator.
//
// morok/core/RnsCrt.hpp — Residue Number System (RNS) / Chinese Remainder
// Theorem (CRT) arithmetic with exact division-free Barrett reduction and
// Garner's mixed-radix reconstruction.
//
// Every 4-tuple of odd pairwise-coprime moduli (m0, m1, m2, m3) forms a ring
// isomorphism Z/MZ ~= Z/m0Z x Z/m1Z x Z/m2Z x Z/m3Z with M = m0*m1*m2*m3.
// Because gcd(m_i, 2) == 1, every output bit depends non-linearly on all input
// bits, defeating truth-table MBA simplifiers and bit-blasting SMT solvers.
//
// Exactness & zero-overflow bounds (pure 64-bit arithmetic, zero i128):
//   - Small primes in [257..509]:      M > 2^32 (exact add/sub/mul for i8/i16)
//   - Medium primes in [65537..66047]: M > 2^64 (exact add/sub/mul for i32)
//   - Barrett shift S = 35: for all u < 2^35 and m in [257..66047]:
//       mu = floor(2^35 / m), q = (u * mu) >> 35, r = u - q * m satisfies
//       0 <= r < 2*m, so a single conditional subtract yields exact (u mod m)
//       with zero udiv/urem instructions and zero 64-bit multiplication overflow.

#ifndef MOROK_CORE_RNS_CRT_HPP
#define MOROK_CORE_RNS_CRT_HPP

#include "morok/core/Random.hpp"

#include <array>
#include <cstdint>

namespace morok::core::rns {

inline constexpr unsigned kLanes = 4;
inline constexpr unsigned kBarrettShift = 35;

/// 40 odd primes in [257..509]; every 4-tuple has M > 2^32 (91,390 bases).
inline constexpr std::array<std::uint32_t, 40> kSmallPrimes = {
    257, 263, 269, 271, 277, 281, 283, 293, 307, 311,
    313, 317, 331, 337, 347, 349, 353, 359, 367, 373,
    379, 383, 389, 397, 401, 409, 419, 421, 431, 433,
    439, 443, 449, 457, 461, 463, 467, 479, 487, 491,
};

/// 32 odd primes in [65537..66047]; every 4-tuple has M > 2^64 (35,960 bases).
inline constexpr std::array<std::uint32_t, 32> kMediumPrimes = {
    65537, 65539, 65543, 65551, 65557, 65563, 65579, 65581,
    65587, 65599, 65609, 65617, 65629, 65633, 65647, 65651,
    65657, 65677, 65687, 65699, 65701, 65707, 65713, 65717,
    65719, 65729, 65731, 65761, 65777, 65789, 65809, 65827,
};

/// Modular inverse of a modulo prime/coprime m (extended Euclidean algorithm).
constexpr std::uint64_t modInverse(std::uint64_t a, std::uint64_t m) noexcept {
    std::int64_t t = 0;
    std::int64_t newT = 1;
    std::int64_t r = static_cast<std::int64_t>(m);
    std::int64_t newR = static_cast<std::int64_t>(a % m);
    while (newR != 0) {
        const std::int64_t q = r / newR;
        const std::int64_t tmpT = t - q * newT;
        t = newT;
        newT = tmpT;
        const std::int64_t tmpR = r - q * newR;
        r = newR;
        newR = tmpR;
    }
    if (t < 0)
        t += static_cast<std::int64_t>(m);
    return static_cast<std::uint64_t>(t);
}

/// Precomputed Barrett reciprocal mu = floor(2^kBarrettShift / m).
constexpr std::uint64_t barrettMu(std::uint64_t m) noexcept {
    return (std::uint64_t{1} << kBarrettShift) / m;
}

/// Division-free Barrett reduction: exact (u mod m) for all u < 2^35,
/// m in [257..66047].
constexpr std::uint64_t barrettMod(std::uint64_t u, std::uint64_t m,
                                   std::uint64_t mu) noexcept {
    const std::uint64_t q = (u * mu) >> kBarrettShift;
    const std::uint64_t r = u - q * m;
    return r >= m ? (r - m) : r;
}

struct Basis {
    std::array<std::uint64_t, kLanes> m{};     ///< pairwise coprime primes
    std::array<std::uint64_t, kLanes> mu{};    ///< Barrett reciprocals
    /// Garner precomputed inverses: inv[i][j] = m[i]^{-1} mod m[j] for i < j.
    std::array<std::array<std::uint64_t, kLanes>, kLanes> inv{};
    /// Per-lane optional affine blind: r' = (a*r + b) mod m, unblind = a^{-1}.
    std::array<std::uint64_t, kLanes> blindA{};
    std::array<std::uint64_t, kLanes> blindAInv{};
    std::array<std::uint64_t, kLanes> blindB{};
};

constexpr Basis makeBasis(std::array<std::uint64_t, kLanes> primes,
                          std::array<std::uint64_t, kLanes> a = {1, 1, 1, 1},
                          std::array<std::uint64_t, kLanes> b = {0, 0, 0,
                                                                 0}) noexcept {
    Basis B{};
    B.m = primes;
    for (unsigned i = 0; i < kLanes; ++i) {
        B.mu[i] = barrettMu(B.m[i]);
        B.blindA[i] = (a[i] % B.m[i]) ? (a[i] % B.m[i]) : 1u;
        B.blindAInv[i] = modInverse(B.blindA[i], B.m[i]);
        B.blindB[i] = b[i] % B.m[i];
    }
    for (unsigned i = 0; i < kLanes; ++i)
        for (unsigned j = i + 1; j < kLanes; ++j)
            B.inv[i][j] = modInverse(B.m[i], B.m[j]);
    return B;
}

template <BitGenerator G>
Basis randomBasis(G &gen, bool mediumPrimes, bool withBlinding = true) {
    std::array<std::uint64_t, kLanes> chosen{};
    if (mediumPrimes) {
        std::array<std::uint32_t, kMediumPrimes.size()> pool = kMediumPrimes;
        for (unsigned i = 0; i < kLanes; ++i) {
            const std::size_t rem = pool.size() - i;
            const std::size_t pick = i + static_cast<std::size_t>(gen() % rem);
            const std::uint32_t tmp = pool[i];
            pool[i] = pool[pick];
            pool[pick] = tmp;
            chosen[i] = pool[i];
        }
    } else {
        std::array<std::uint32_t, kSmallPrimes.size()> pool = kSmallPrimes;
        for (unsigned i = 0; i < kLanes; ++i) {
            const std::size_t rem = pool.size() - i;
            const std::size_t pick = i + static_cast<std::size_t>(gen() % rem);
            const std::uint32_t tmp = pool[i];
            pool[i] = pool[pick];
            pool[pick] = tmp;
            chosen[i] = pool[i];
        }
    }
    std::array<std::uint64_t, kLanes> a{1, 1, 1, 1};
    std::array<std::uint64_t, kLanes> b{0, 0, 0, 0};
    if (withBlinding) {
        for (unsigned i = 0; i < kLanes; ++i) {
            a[i] = 1u + (gen() % (chosen[i] - 1u));
            b[i] = gen() % chosen[i];
        }
    }
    return makeBasis(chosen, a, b);
}

using Residues = std::array<std::uint64_t, kLanes>;

/// Lift an unsigned value x < 2^32 into RNS residues.
constexpr Residues lift(std::uint64_t x, const Basis &B) noexcept {
    Residues r{};
    for (unsigned i = 0; i < kLanes; ++i)
        r[i] = barrettMod(x, B.m[i], B.mu[i]);
    return r;
}

/// Apply per-lane affine blind: r' = (a*r + b) mod m.
constexpr Residues blind(const Residues &r, const Basis &B) noexcept {
    Residues out{};
    for (unsigned i = 0; i < kLanes; ++i)
        out[i] = barrettMod(r[i] * B.blindA[i] + B.blindB[i], B.m[i], B.mu[i]);
    return out;
}

/// Undo per-lane affine blind: r = ((r' + m - b) * a^{-1}) mod m.
constexpr Residues unblind(const Residues &r, const Basis &B) noexcept {
    Residues out{};
    for (unsigned i = 0; i < kLanes; ++i)
        out[i] = barrettMod((r[i] + B.m[i] - B.blindB[i]) * B.blindAInv[i],
                            B.m[i], B.mu[i]);
    return out;
}

constexpr Residues add(const Residues &a, const Residues &b,
                       const Basis &B) noexcept {
    Residues out{};
    for (unsigned i = 0; i < kLanes; ++i) {
        const std::uint64_t s = a[i] + b[i];
        out[i] = s >= B.m[i] ? (s - B.m[i]) : s;
    }
    return out;
}

/// Non-negative shifted subtraction: computes (a + 2^width - b) mod m_i so
/// Garner reconstructs the exact unsigned integer in [1, 2^{width+1}-1] whose
/// low `width` bits equal wrapping (a - b) mod 2^width.
constexpr Residues subWrapping(const Residues &a, const Residues &b,
                               unsigned width, const Basis &B) noexcept {
    const std::uint64_t bias = std::uint64_t{1} << width;
    Residues out{};
    for (unsigned i = 0; i < kLanes; ++i) {
        const std::uint64_t biasMod = barrettMod(bias, B.m[i], B.mu[i]);
        out[i] = barrettMod(a[i] + biasMod + B.m[i] - b[i], B.m[i], B.mu[i]);
    }
    return out;
}

constexpr Residues mul(const Residues &a, const Residues &b,
                       const Basis &B) noexcept {
    Residues out{};
    for (unsigned i = 0; i < kLanes; ++i)
        out[i] = barrettMod(a[i] * b[i], B.m[i], B.mu[i]);
    return out;
}

/// Branchless Garner mixed-radix CRT reconstruction.
/// For any exact unsigned integer X < min(M, 2^64) represented by `r`, returns
/// X exactly in 64-bit unsigned arithmetic with zero divisions.
constexpr std::uint64_t reconstruct(const Residues &r,
                                    const Basis &B) noexcept {
    const std::uint64_t v0 = r[0];

    const std::uint64_t t1 = r[1] + B.m[1] - barrettMod(v0, B.m[1], B.mu[1]);
    const std::uint64_t v1 = barrettMod(t1 * B.inv[0][1], B.m[1], B.mu[1]);

    const std::uint64_t t2a =
        barrettMod((r[2] + B.m[2] - barrettMod(v0, B.m[2], B.mu[2])) *
                       B.inv[0][2],
                   B.m[2], B.mu[2]);
    const std::uint64_t t2b = t2a + B.m[2] - barrettMod(v1, B.m[2], B.mu[2]);
    const std::uint64_t v2 = barrettMod(t2b * B.inv[1][2], B.m[2], B.mu[2]);

    const std::uint64_t t3a =
        barrettMod((r[3] + B.m[3] - barrettMod(v0, B.m[3], B.mu[3])) *
                       B.inv[0][3],
                   B.m[3], B.mu[3]);
    const std::uint64_t t3b =
        barrettMod((t3a + B.m[3] - barrettMod(v1, B.m[3], B.mu[3])) *
                       B.inv[1][3],
                   B.m[3], B.mu[3]);
    const std::uint64_t t3c = t3b + B.m[3] - barrettMod(v2, B.m[3], B.mu[3]);
    const std::uint64_t v3 = barrettMod(t3c * B.inv[2][3], B.m[3], B.mu[3]);

    return v0 + B.m[0] * (v1 + B.m[1] * (v2 + B.m[2] * v3));
}

} // namespace morok::core::rns

#endif // MOROK_CORE_RNS_CRT_HPP
