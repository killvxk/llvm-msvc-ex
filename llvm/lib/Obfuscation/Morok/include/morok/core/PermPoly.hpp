// SPDX-License-Identifier: MIT
//
// Morok — modular LLVM IR obfuscator.
//
// morok/core/PermPoly.hpp — Rivest permutation polynomials modulo 2^w with
// exact closed-form Hensel-lifted inverse polynomials and conjugated step
// transitions.
//
// Construction (nilpotent perturbation, satisfying Rivest's Theorem 2001):
//   Let k = ceil(w / 4) so (2^k)^4 == 0 (mod 2^w).
//   P(x) = a0 + a1*x + (2^k * a2)*x^2 + (2^(2k) * a3)*x^3   (mod 2^w)
// with odd a1.  Because eps = 2^k is nilpotent of index <= 4:
//   1. P is a bijection on Z/2^wZ for EVERY a0, a2, a3.
//   2. Its exact inverse P^{-1}(y) is a closed-form degree-4 polynomial:
//        u = a1^{-1} * (y - a0)
//        P^{-1}(y) = u - eps*c2*u^2 + eps^2*(2*c2^2 - c3)*u^3
//                      - eps^3*(5*c2^3 - 5*c2*c3)*u^4        (mod 2^w)
//      expanded into Horner form Q(y) = b0 + b1*y + b2*y^2 + b3*y^3 + b4*y^4.
//   3. For any additive step s (e.g. a loop induction variable i -> i + s),
//      the conjugated transition T(y) = P(P^{-1}(y) + s) is ALSO an exact
//      degree-4 polynomial mod 2^w!

#ifndef MOROK_CORE_PERM_POLY_HPP
#define MOROK_CORE_PERM_POLY_HPP

#include "morok/core/Random.hpp"

#include <array>
#include <cstdint>

namespace morok::core::permpoly {

constexpr std::uint64_t widthMask(unsigned bits) noexcept {
    return bits >= 64 ? ~std::uint64_t{0} : ((std::uint64_t{1} << bits) - 1u);
}

/// Modular inverse of odd `a` modulo 2^bits via Newton-Raphson lifting.
constexpr std::uint64_t modInv2Pow(std::uint64_t a, unsigned bits) noexcept {
    const std::uint64_t mask = widthMask(bits);
    std::uint64_t x = 1;
    for (int i = 0; i < 6; ++i)
        x = (x * (2u - a * x)) & mask;
    return x & mask;
}

/// Degree-<=4 polynomial over Z/2^wZ: c[0] + c[1]*x + c[2]*x^2 + c[3]*x^3 + c[4]*x^4.
struct Poly4 {
    std::array<std::uint64_t, 5> c{};
    unsigned bits = 64;

    constexpr std::uint64_t eval(std::uint64_t x) const noexcept {
        const std::uint64_t m = widthMask(bits);
        x &= m;
        std::uint64_t acc = c[4] & m;
        acc = (acc * x + c[3]) & m;
        acc = (acc * x + c[2]) & m;
        acc = (acc * x + c[1]) & m;
        acc = (acc * x + c[0]) & m;
        return acc;
    }
};

namespace detail {

constexpr Poly4 polyAdd(const Poly4 &p, const Poly4 &q) noexcept {
    const std::uint64_t m = widthMask(p.bits);
    Poly4 r{{}, p.bits};
    for (unsigned i = 0; i < 5; ++i)
        r.c[i] = (p.c[i] + q.c[i]) & m;
    return r;
}

constexpr Poly4 polyScale(const Poly4 &p, std::uint64_t s) noexcept {
    const std::uint64_t m = widthMask(p.bits);
    Poly4 r{{}, p.bits};
    for (unsigned i = 0; i < 5; ++i)
        r.c[i] = (p.c[i] * s) & m;
    return r;
}

/// Multiply two polynomials truncating to degree <= 4 (exact whenever terms
/// of degree > 4 vanish mod 2^bits by nilpotency).
constexpr Poly4 polyMulTrunc4(const Poly4 &p, const Poly4 &q) noexcept {
    const std::uint64_t m = widthMask(p.bits);
    Poly4 r{{}, p.bits};
    for (unsigned i = 0; i < 5; ++i) {
        if ((p.c[i] & m) == 0)
            continue;
        for (unsigned j = 0; j + i < 5; ++j)
            r.c[i + j] = (r.c[i + j] + p.c[i] * q.c[j]) & m;
    }
    return r;
}

/// Compose outer(inner(y)) where terms above degree 4 vanish mod 2^bits.
constexpr Poly4 composeTrunc4(const Poly4 &outer, const Poly4 &inner) noexcept {
    const std::uint64_t m = widthMask(outer.bits);
    Poly4 acc{{outer.c[4] & m, 0, 0, 0, 0}, outer.bits};
    for (int i = 3; i >= 0; --i) {
        acc = polyMulTrunc4(acc, inner);
        acc.c[0] = (acc.c[0] + outer.c[static_cast<unsigned>(i)]) & m;
    }
    return acc;
}

} // namespace detail

struct PermPolyPair {
    Poly4 fwd; ///< P(x)
    Poly4 inv; ///< Q(y) = P^{-1}(y)
};

/// Build a nilpotent-perturbation permutation polynomial and its exact
/// closed-form inverse modulo 2^bits (bits in {8, 16, 32, 64}).
constexpr PermPolyPair makePair(unsigned bits, std::uint64_t a0,
                                std::uint64_t a1Odd, std::uint64_t a2,
                                std::uint64_t a3) noexcept {
    const std::uint64_t m = widthMask(bits);
    const unsigned k = (bits + 3u) / 4u;
    const std::uint64_t eps1 = (std::uint64_t{1} << k) & m;
    const std::uint64_t eps2 = (k * 2u < 64u) ? ((std::uint64_t{1} << (2u * k)) & m) : 0u;
    const std::uint64_t eps3 = (k * 3u < 64u) ? ((std::uint64_t{1} << (3u * k)) & m) : 0u;

    const std::uint64_t A0 = a0 & m;
    const std::uint64_t A1 = (a1Odd | 1u) & m;
    const std::uint64_t A2 = a2 & m;
    const std::uint64_t A3 = a3 & m;

    Poly4 fwd{{A0, A1, (eps1 * A2) & m, (eps2 * A3) & m, 0}, bits};

    const std::uint64_t invA1 = modInv2Pow(A1, bits);
    const std::uint64_t c2 = (invA1 * A2) & m;
    const std::uint64_t c3 = (invA1 * A3) & m;
    const std::uint64_t c2Sq = (c2 * c2) & m;
    const std::uint64_t c2Cu = (c2Sq * c2) & m;
    const std::uint64_t c2c3 = (c2 * c3) & m;

    // G(u) = u - eps*c2*u^2 + eps^2*(2*c2^2 - c3)*u^3 - eps^3*(5*c2^3 - 5*c2*c3)*u^4
    const std::uint64_t g1 = 1u;
    const std::uint64_t g2 = (0u - (eps1 * c2)) & m;
    const std::uint64_t g3 = (eps2 * ((2u * c2Sq - c3) & m)) & m;
    const std::uint64_t g4 =
        (0u - (eps3 * ((5u * c2Cu - 5u * c2c3) & m))) & m;
    Poly4 G{{0, g1, g2, g3, g4}, bits};

    // u(y) = invA1 * (y - A0) = (-invA1 * A0) + invA1 * y
    Poly4 U{{(0u - (invA1 * A0)) & m, invA1, 0, 0, 0}, bits};
    Poly4 inv = detail::composeTrunc4(G, U);
    return {fwd, inv};
}

template <BitGenerator G>
PermPolyPair randomPair(G &gen, unsigned bits) {
    const std::uint64_t a0 = gen();
    const std::uint64_t a1 = gen() | 1u;
    std::uint64_t a2 = gen();
    std::uint64_t a3 = gen();
    if ((a2 & widthMask(bits)) == 0)
        a2 = 1u;
    if ((a3 & widthMask(bits)) == 0)
        a3 = 1u;
    return makePair(bits, a0, a1, a2, a3);
}

/// Exact conjugated step polynomial T(y) = P(P^{-1}(y) + step) mod 2^bits.
/// Because nilpotent terms of order >= 4 vanish, T(y) is an exact degree-4
/// polynomial in y: advancing an encoded loop counter never decrypts it!
constexpr Poly4 conjugatedAddStep(const PermPolyPair &pair,
                                  std::uint64_t step) noexcept {
    const std::uint64_t m = widthMask(pair.fwd.bits);
    Poly4 shifted = pair.inv;
    shifted.c[0] = (shifted.c[0] + step) & m;
    return detail::composeTrunc4(pair.fwd, shifted);
}

/// Polynomial-Affine-Polynomial (PAP) composition:
///   E(x)    = P2(P1(x) ^ xorMask)
///   E^-1(y) = P1^-1(P2^-1(y) ^ xorMask)
/// Non-linear over BOTH Z/2^wZ and GF(2)^w.
struct PapCodec {
    PermPolyPair p1;
    PermPolyPair p2;
    std::uint64_t xorMask = 0;

    constexpr std::uint64_t encode(std::uint64_t x) const noexcept {
        const std::uint64_t m = widthMask(p1.fwd.bits);
        return p2.fwd.eval((p1.fwd.eval(x) ^ xorMask) & m);
    }

    constexpr std::uint64_t decode(std::uint64_t y) const noexcept {
        const std::uint64_t m = widthMask(p1.fwd.bits);
        return p1.inv.eval((p2.inv.eval(y) ^ xorMask) & m);
    }
};

template <BitGenerator G>
PapCodec randomPap(G &gen, unsigned bits) {
    PapCodec codec{randomPair(gen, bits), randomPair(gen, bits),
                   gen() & widthMask(bits)};
    if (codec.xorMask == 0)
        codec.xorMask = 1u;
    return codec;
}

} // namespace morok::core::permpoly

#endif // MOROK_CORE_PERM_POLY_HPP
