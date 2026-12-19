// SPDX-License-Identifier: MIT
//
// Morok — modular LLVM IR obfuscator.
//
// morok/core/CayleyGroup.hpp — Finite non-Abelian group arithmetic in
// GL_2(Z/2^16Z) packed into a single 64-bit word for dispatcherless
// Cayley-graph control-flow routing.
//
// Each basic block B_i is assigned a distinct group element g_i in
// GL_2(Z/2^16Z).  Edges update state purely via relative right-multiplication:
//   g_{next} = g_{cur} * delta_{i->j},    where delta_{i->j} = g_i^{-1} * g_j.
// Because GL_2(Z/2^16Z) is non-Abelian (g * delta != delta * g), forged or
// out-of-order jumps produce the wrong group word and automatically route to a
// wrong-coset decoy without explicit integrity checks.

#ifndef MOROK_CORE_CAYLEY_GROUP_HPP
#define MOROK_CORE_CAYLEY_GROUP_HPP

#include "morok/core/PermPoly.hpp"
#include "morok/core/Random.hpp"

#include <cstdint>
#include <unordered_set>
#include <vector>

namespace morok::core::cayley {

struct Elem {
    std::uint16_t a = 1;
    std::uint16_t b = 0;
    std::uint16_t c = 0;
    std::uint16_t d = 1;

    constexpr bool operator==(const Elem &) const noexcept = default;
};

constexpr std::uint64_t pack(Elem e) noexcept {
    return static_cast<std::uint64_t>(e.a) |
           (static_cast<std::uint64_t>(e.b) << 16) |
           (static_cast<std::uint64_t>(e.c) << 32) |
           (static_cast<std::uint64_t>(e.d) << 48);
}

constexpr Elem unpack(std::uint64_t w) noexcept {
    return {static_cast<std::uint16_t>(w & 0xFFFFu),
            static_cast<std::uint16_t>((w >> 16) & 0xFFFFu),
            static_cast<std::uint16_t>((w >> 32) & 0xFFFFu),
            static_cast<std::uint16_t>((w >> 48) & 0xFFFFu)};
}

constexpr Elem identity() noexcept { return {1, 0, 0, 1}; }

constexpr std::uint16_t det(Elem e) noexcept {
    return static_cast<std::uint16_t>(
        static_cast<std::uint32_t>(e.a) * e.d -
        static_cast<std::uint32_t>(e.b) * e.c);
}

constexpr Elem mul(Elem x, Elem y) noexcept {
    return {
        static_cast<std::uint16_t>(static_cast<std::uint32_t>(x.a) * y.a +
                                   static_cast<std::uint32_t>(x.b) * y.c),
        static_cast<std::uint16_t>(static_cast<std::uint32_t>(x.a) * y.b +
                                   static_cast<std::uint32_t>(x.b) * y.d),
        static_cast<std::uint16_t>(static_cast<std::uint32_t>(x.c) * y.a +
                                   static_cast<std::uint32_t>(x.d) * y.c),
        static_cast<std::uint16_t>(static_cast<std::uint32_t>(x.c) * y.b +
                                   static_cast<std::uint32_t>(x.d) * y.d),
    };
}

constexpr std::uint64_t mulPacked(std::uint64_t x, std::uint64_t y) noexcept {
    return pack(mul(unpack(x), unpack(y)));
}

constexpr Elem inv(Elem e) noexcept {
    const std::uint16_t dInv =
        static_cast<std::uint16_t>(permpoly::modInv2Pow(det(e), 16));
    const std::uint16_t negB = static_cast<std::uint16_t>(0u - e.b);
    const std::uint16_t negC = static_cast<std::uint16_t>(0u - e.c);
    return {
        static_cast<std::uint16_t>(static_cast<std::uint32_t>(e.d) * dInv),
        static_cast<std::uint16_t>(static_cast<std::uint32_t>(negB) * dInv),
        static_cast<std::uint16_t>(static_cast<std::uint32_t>(negC) * dInv),
        static_cast<std::uint16_t>(static_cast<std::uint32_t>(e.a) * dInv),
    };
}

/// Group transition delta_{from->to} = from^{-1} * to, satisfying
///   mul(from, quotient(from, to)) == to.
constexpr Elem quotient(Elem from, Elem to) noexcept {
    return mul(inv(from), to);
}

constexpr std::uint64_t quotientPacked(std::uint64_t from,
                                       std::uint64_t to) noexcept {
    return pack(quotient(unpack(from), unpack(to)));
}

template <BitGenerator G>
Elem randomElement(G &gen) {
    // Draw random elements in GL_2(Z/2^16Z) with odd determinant and nonzero
    // off-diagonals so elements are strongly non-commuting.
    while (true) {
        const std::uint64_t r = gen();
        Elem e{
            static_cast<std::uint16_t>(r & 0xFFFFu),
            static_cast<std::uint16_t>((r >> 16) & 0xFFFFu),
            static_cast<std::uint16_t>((r >> 32) & 0xFFFFu),
            static_cast<std::uint16_t>((r >> 48) & 0xFFFFu),
        };
        if ((det(e) & 1u) == 1u && e.b != 0 && e.c != 0)
            return e;
    }
}

template <BitGenerator G>
std::vector<std::uint64_t> sampleDistinctPacked(G &gen, std::size_t count) {
    std::vector<std::uint64_t> out;
    out.reserve(count);
    std::unordered_set<std::uint64_t> seen;
    seen.insert(pack(identity()));
    while (out.size() < count) {
        const std::uint64_t p = pack(randomElement(gen));
        if (seen.insert(p).second)
            out.push_back(p);
    }
    return out;
}

} // namespace morok::core::cayley

#endif // MOROK_CORE_CAYLEY_GROUP_HPP
