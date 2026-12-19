// SPDX-License-Identifier: MIT
//
// Morok — modular LLVM IR obfuscator.
//
// morok/passes/ChameleonAbi.hpp — non-ABI calling-convention scrambling,
// parameter slot-stuffing & permutation, GPR<->SIMD lane smuggling,
// cross-bank 2-share shadow returns, and intra-function Register-Bank Carousel.
//
// Defeats decompiler calling-convention & prototype recovery by abandoning the
// platform C ABI inside private/internal call boundaries:
//   * Randomly assigns per-callee non-C calling conventions (preserve_nonecc,
//     x86_regcallcc, cross-OS win64cc/sysv64cc, swiftcc, preserve_mostcc,
//     preserve_allcc, tailcc, ghccc for void leaf helpers) so arguments land
//     in callee-saved / non-ABI registers (r12-r15, rax, rcx, x20-x27, ...).
//   * Stuffs live decoy/key registers into the parameter list, permutes every
//     slot with Fisher-Yates, blinds scalar parameters with live key slots,
//     and smuggles scalar integers across <2 x i64> SIMD vector lanes (xmm/v).
//   * Rewrites scalar integer returns into 2-share cross-bank shadow returns
//     { i64, <2 x i64> }: rax/x0 carries pure blinding noise while xmm0/v0
//     carries the blinded share, recombined in the caller.
//   * Optionally wraps eligible public/exported functions behind a thin C-ABI
//     trampoline calling a private scrambled-ABI clone (wrap_public = true).
//   * Optionally bounces selected intra-function scalar results through SIMD
//     lanes via opaque-zero-guarded shuffles (Register-Bank Carousel).

#ifndef MOROK_PASSES_CHAMELEON_ABI_HPP
#define MOROK_PASSES_CHAMELEON_ABI_HPP

#include "morok/core/Xoshiro256.hpp"
#include "morok/ir/IRRandom.hpp"

#include "llvm/IR/PassManager.h"

#include <cstdint>

namespace llvm {
class Module;
} // namespace llvm

namespace morok::passes {

struct ChameleonAbiParams {
    std::uint32_t probability = 100;   ///< per-eligible-function chance, 0..100
    std::uint32_t max_functions = 32;  ///< cap on scrambled functions per module
    std::uint32_t max_decoy_args = 3;  ///< upper bound on decoy/key slots (1..N)
    bool wrap_public = true;           ///< clone public bodies behind C-ABI thunks
    bool shadow_return = true;         ///< 2-share { i64, <2 x i64> } returns
    bool vector_smuggle = true;        ///< smuggle scalar args in <2 x i64> lanes
    bool register_carousel = true;     ///< intra-function GPR<->SIMD bounces
};

/// Apply Chameleon ABI scrambling across eligible functions in `M`.
/// Returns true if the module changed.
bool chameleonAbiModule(llvm::Module &M, const ChameleonAbiParams &params,
                        morok::ir::IRRandom &rng);

/// New-PM module pass wrapper (`-passes=morok-chameleon-abi`).
class ChameleonAbiPass
    : public llvm::RequiredPassInfoMixin<ChameleonAbiPass> {
public:
    explicit ChameleonAbiPass(ChameleonAbiParams params = {},
                              std::uint64_t seed = 0xAB1C4A31ULL)
        : params_(params), engine_(core::Xoshiro256pp::fromSeed(seed)) {}

    llvm::PreservedAnalyses run(llvm::Module &M,
                                llvm::ModuleAnalysisManager &AM);

private:
    ChameleonAbiParams params_;
    core::Xoshiro256pp engine_;
};

} // namespace morok::passes

#endif // MOROK_PASSES_CHAMELEON_ABI_HPP
