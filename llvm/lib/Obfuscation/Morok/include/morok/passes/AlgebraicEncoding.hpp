// SPDX-License-Identifier: MIT
//
// Morok — modular LLVM IR obfuscator.
//
// morok/passes/AlgebraicEncoding.hpp — Rivest nilpotent-perturbation
// permutation polynomials mod 2^w (with exact Hensel-lifted degree-4 inverses
// and conjugated loop-IV step polynomials) + non-Abelian GL_2(Z/2^wZ)
// matrix-ring conjugation.
//
// Pure-SSA algebraic obfuscation (zero globals, zero memory accesses, preserves
// readnone/readonly):
//   1. Loop IV Conjugation: replaces canonical integer induction variables
//      (i <- i + step) with encoded counters i_hat = P(i) stepped directly via
//      the compile-time conjugated degree-4 polynomial T(y) = P(P^{-1}(y)+step),
//      rewriting eq/ne constant loop bounds directly to P(bound).
//   2. Non-Abelian GL_2(Z/2^wZ) Matrix-Ring Conjugation: embeds scalar add/sub/
//      mul into upper-triangular 2x2 matrices M(x, y, r), conjugates by a
//      random invertible A in GL_2(Z/2^wZ) (U = A*M*A^{-1}), executes the ring
//      operation in conjugated space, and de-conjugates to extract (M_out)_00.
//   3. Polynomial-Affine-Polynomial (PAP) & conjugated constant-step encoding
//      combining non-linearity over both Z/2^wZ and GF(2)^w.

#ifndef MOROK_PASSES_ALGEBRAIC_ENCODING_HPP
#define MOROK_PASSES_ALGEBRAIC_ENCODING_HPP

#include "morok/core/Xoshiro256.hpp"
#include "morok/ir/IRRandom.hpp"

#include "llvm/IR/PassManager.h"

#include <cstdint>

namespace llvm {
class Function;
class Module;
} // namespace llvm

namespace morok::passes {

struct AlgebraicEncodingParams {
    std::uint32_t probability = 40; ///< per-eligible-op/loop chance, 0..100
    std::uint32_t max_ops = 16;     ///< cap on encoded ops per function
    bool encode_loops = true;       ///< conjugate canonical loop IVs via Poly4
    bool matrix_conjugation = true; ///< GL_2(Z/2^wZ) ring conjugation
    bool pap_encoding = true;       ///< PAP / conjugated-step SSA encoding
};

/// Apply algebraic polynomial and matrix-ring encodings to `F`.
/// Returns true if `F` changed.
bool algebraicEncodingFunction(llvm::Function &F,
                               const AlgebraicEncodingParams &params,
                               morok::ir::IRRandom &rng);

/// Module driver across all eligible user functions.
bool algebraicEncodingModule(llvm::Module &M,
                             const AlgebraicEncodingParams &params,
                             morok::ir::IRRandom &rng);

/// New-PM function pass wrapper (`-passes=morok-alg-encode`).
class AlgebraicEncodingPass
    : public llvm::RequiredPassInfoMixin<AlgebraicEncodingPass> {
public:
    explicit AlgebraicEncodingPass(AlgebraicEncodingParams params = {},
                                   std::uint64_t seed = 0xA16E84A1ULL)
        : params_(params), engine_(core::Xoshiro256pp::fromSeed(seed)) {}

    llvm::PreservedAnalyses run(llvm::Function &F,
                                llvm::FunctionAnalysisManager &AM);

private:
    AlgebraicEncodingParams params_;
    core::Xoshiro256pp engine_;
};

} // namespace morok::passes

#endif // MOROK_PASSES_ALGEBRAIC_ENCODING_HPP
