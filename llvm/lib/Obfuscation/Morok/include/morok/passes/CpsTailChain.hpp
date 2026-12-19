// SPDX-License-Identifier: MIT
//
// Morok — modular LLVM IR obfuscator.
//
// morok/passes/CpsTailChain.hpp — Register-Shuffled Continuation-Passing Style
// (CPS) tail-call CFG shattering.
//
// Shatters every basic block of an eligible function into an independent
// `private preserve_nonecc` continuation function with identical congruent
// signature:
//     RetTy (i64 %r0, i64 %r1, i64 %r2, i64 %r3, <2 x i64> %v0, ptr %frame)
//
// All original stack allocas and cross-block state live in a single coalesced
// byte-aligned `%frame` allocated once in the thin public entry wrapper, while
// four GPRs (r12-r15 on x86_64, x20-x23 on AArch64) and one SIMD vector lane
// (xmm0/v0) carry live dynamic keys and block-authentication cookies permuted
// independently per block (\pi_B \in S_4).
//
// Every CFG edge lowers to a zero-prologue, zero-epilogue indirect
// `musttail call preserve_nonecc` (`jmpq *%reg` on x86_64, `br xReg` on
// AArch64) through a shuffled continuation table optionally interleaved across
// multiple functions sharing the same return type.

#ifndef MOROK_PASSES_CPS_TAIL_CHAIN_HPP
#define MOROK_PASSES_CPS_TAIL_CHAIN_HPP

#include "morok/core/Xoshiro256.hpp"
#include "morok/ir/IRRandom.hpp"

#include "llvm/ADT/ArrayRef.h"
#include "llvm/IR/PassManager.h"

#include <cstdint>

namespace llvm {
class Function;
class Module;
} // namespace llvm

namespace morok::passes {

struct CpsTailChainParams {
    std::uint32_t probability = 100;   ///< per-eligible-function chance, 0..100
    std::uint32_t max_functions = 16;  ///< cap on shattered functions per module
    std::uint32_t max_blocks = 64;     ///< skip functions with more BBs
    bool interleave_tables = true;     ///< merge tables across same-RetTy fns
};

/// Predicate checking whether `F` satisfies CPS tail-chain invariants.
bool isCpsTailChainEligible(const llvm::Function &F,
                            const CpsTailChainParams &params);

/// Shatter a single eligible function `F` into CPS `musttail` continuations.
/// Returns true if `F` was transformed.
bool cpsTailChainFunction(llvm::Function &F, const CpsTailChainParams &params,
                          morok::ir::IRRandom &rng);

/// Shatter a specific caller-chosen list of functions in `M`, interleaving
/// same-ReturnType continuation tables when `params.interleave_tables` is true.
bool cpsTailChainFunctions(llvm::Module &M,
                           llvm::ArrayRef<llvm::Function *> Targets,
                           const CpsTailChainParams &params,
                           morok::ir::IRRandom &rng);

/// Module driver: selects eligible functions, shatters them into CPS
/// continuations, and interleaves same-ReturnType continuation tables when
/// `params.interleave_tables` is true.
bool cpsTailChainModule(llvm::Module &M, const CpsTailChainParams &params,
                        morok::ir::IRRandom &rng);

/// New-PM module pass wrapper (`-passes=morok-cps-tail`).
class CpsTailChainPass
    : public llvm::RequiredPassInfoMixin<CpsTailChainPass> {
public:
    explicit CpsTailChainPass(CpsTailChainParams params = {},
                              std::uint64_t seed = 0xC957A11ULL)
        : params_(params), engine_(core::Xoshiro256pp::fromSeed(seed)) {}

    llvm::PreservedAnalyses run(llvm::Module &M,
                                llvm::ModuleAnalysisManager &AM);

private:
    CpsTailChainParams params_;
    core::Xoshiro256pp engine_;
};

} // namespace morok::passes

#endif // MOROK_PASSES_CPS_TAIL_CHAIN_HPP
