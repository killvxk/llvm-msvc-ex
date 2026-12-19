// SPDX-License-Identifier: MIT
//
// Morok — modular LLVM IR obfuscator.
//
// morok/core/MatrixRing.hpp — Non-Abelian GL_2(Z/2^wZ) matrix-ring conjugation.
//
// Conjugation by an invertible 2x2 matrix A in GL_2(Z/2^wZ) is a ring
// automorphism of M_2(Z/2^wZ):
//   A (M1 + M2) A^{-1} = (A M1 A^{-1}) + (A M2 A^{-1})
//   A (M1 - M2) A^{-1} = (A M1 A^{-1}) - (A M2 A^{-1})
//   A (M1 * M2) A^{-1} = (A M1 A^{-1}) * (A M2 A^{-1})
//
// Embedding an upper-triangular pair M(x, y, r) = [[x, r], [0, y]] and
// conjugating to U = A * M * A^{-1} entangles x, y, and blinding stream r
// across all 4 matrix entries, allowing homomorphic add/sub/mul without ever
// decrypting between operations.

#ifndef MOROK_CORE_MATRIX_RING_HPP
#define MOROK_CORE_MATRIX_RING_HPP

#include "morok/core/PermPoly.hpp"
#include "morok/core/Random.hpp"

#include <cstdint>

namespace morok::core::matring {

struct Mat2 {
    std::uint64_t m00 = 0;
    std::uint64_t m01 = 0;
    std::uint64_t m10 = 0;
    std::uint64_t m11 = 0;

    constexpr bool operator==(const Mat2 &) const noexcept = default;
};

constexpr Mat2 maskMat(const Mat2 &M, unsigned bits) noexcept {
    const std::uint64_t mask = permpoly::widthMask(bits);
    return {M.m00 & mask, M.m01 & mask, M.m10 & mask, M.m11 & mask};
}

constexpr Mat2 add(const Mat2 &A, const Mat2 &B, unsigned bits) noexcept {
    return maskMat(
        {A.m00 + B.m00, A.m01 + B.m01, A.m10 + B.m10, A.m11 + B.m11}, bits);
}

constexpr Mat2 sub(const Mat2 &A, const Mat2 &B, unsigned bits) noexcept {
    return maskMat(
        {A.m00 - B.m00, A.m01 - B.m01, A.m10 - B.m10, A.m11 - B.m11}, bits);
}

constexpr Mat2 mul(const Mat2 &A, const Mat2 &B, unsigned bits) noexcept {
    return maskMat({A.m00 * B.m00 + A.m01 * B.m10,
                    A.m00 * B.m01 + A.m01 * B.m11,
                    A.m10 * B.m00 + A.m11 * B.m10,
                    A.m10 * B.m01 + A.m11 * B.m11},
                   bits);
}

constexpr std::uint64_t det(const Mat2 &A, unsigned bits) noexcept {
    return (A.m00 * A.m11 - A.m01 * A.m10) & permpoly::widthMask(bits);
}

constexpr Mat2 inv(const Mat2 &A, unsigned bits) noexcept {
    const std::uint64_t dInv = permpoly::modInv2Pow(det(A, bits), bits);
    return maskMat({A.m11 * dInv, (0u - A.m01) * dInv, (0u - A.m10) * dInv,
                    A.m00 * dInv},
                   bits);
}

struct Conjugator {
    Mat2 A{};
    Mat2 AInv{};
    unsigned bits = 64;

    constexpr Mat2 encode(const Mat2 &M) const noexcept {
        return mul(mul(A, M, bits), AInv, bits);
    }

    constexpr Mat2 decode(const Mat2 &U) const noexcept {
        return mul(mul(AInv, U, bits), A, bits);
    }
};

template <BitGenerator G>
Conjugator randomConjugator(G &gen, unsigned bits) {
    const std::uint64_t mask = permpoly::widthMask(bits);
    // Guarantee non-trivial, non-diagonal invertible matrix (all 4 entries
    // nonzero and odd determinant) so all 4 conjugated lanes entangle fully.
    Mat2 A{};
    for (unsigned attempt = 0; attempt < 64; ++attempt) {
        A.m00 = (gen() | 1u) & mask;
        A.m01 = (gen() | 1u) & mask;
        A.m10 = (gen() | 1u) & mask;
        A.m11 = (gen() & ~std::uint64_t{1}) & mask; // odd*even - odd*odd == odd
        if (A.m11 == 0)
            A.m11 = 2u & mask;
        if ((det(A, bits) & 1u) == 1u)
            break;
    }
    return {A, inv(A, bits), bits};
}

} // namespace morok::core::matring

#endif // MOROK_CORE_MATRIX_RING_HPP
