// SPDX-License-Identifier: MIT
//
// Morok — modular LLVM IR obfuscator.
//
// morok/passes/RnsArithmetic.hpp — 4-channel SIMD Residue Number System (RNS)
// / Chinese Remainder Theorem (CRT) arithmetic lifting.
//
// Lifts scalar integer `add`, `sub`, and `mul` operations (i8, i16, i32, and
// limb-split i64) into the product ring Z/m0Z x Z/m1Z x Z/m2Z x Z/m3Z over
// four randomly selected odd primes (m_i in [257..491] for i8/i16, [65537..65827]
// for i32/i64), with homomorphic per-lane blinding, division-free Barrett
// reduction (zero udiv/urem, zero i128), and branchless Garner mixed-radix CRT
// reconstruction.
//
// Pure-SSA transform: emits zero globals, zero memory accesses, and preserves
// `readnone`/`readonly` function attributes.

#ifndef MOROK_PASSES_RNS_ARITHMETIC_HPP
#define MOROK_PASSES_RNS_ARITHMETIC_HPP

#include "morok/core/Xoshiro256.hpp"
#include "morok/ir/IRRandom.hpp"

#include "llvm/IR/PassManager.h"

#include <cstdint>

namespace llvm {
class Function;
class Module;
} // namespace llvm

namespace morok::passes {

struct RnsArithmeticParams {
    std::uint32_t probability = 35;  ///< per-eligible-op chance, 0..100
    std::uint32_t max_ops = 16;      ///< cap on lifted ops per function
    bool use_simd = true;            ///< pack 4 channels into <4 x i64> SIMD
    bool affine_blinding = true;     ///< homomorphic per-lane residue blinding
};

/// Lift eligible integer add/sub/mul instructions in `F` into RNS/CRT space.
/// Returns true if `F` changed.
bool rnsArithmeticFunction(llvm::Function &F, const RnsArithmeticParams &params,
                           morok::ir::IRRandom &rng);

/// Module driver across all eligible user functions.
bool rnsArithmeticModule(llvm::Module &M, const RnsArithmeticParams &params,
                         morok::ir::IRRandom &rng);

/// New-PM function pass wrapper (`-passes=morok-rns-arith`).
class RnsArithmeticPass
    : public llvm::RequiredPassInfoMixin<RnsArithmeticPass> {
public:
    explicit RnsArithmeticPass(RnsArithmeticParams params = {},
                               std::uint64_t seed = 0x845C8701ULL)
        : params_(params), engine_(core::Xoshiro256pp::fromSeed(seed)) {}

    llvm::PreservedAnalyses run(llvm::Function &F,
                                llvm::FunctionAnalysisManager &AM);

private:
    RnsArithmeticParams params_;
    core::Xoshiro256pp engine_;
};

} // namespace morok::passes

#endif // MOROK_PASSES_RNS_ARITHMETIC_HPP
