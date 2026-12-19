// SPDX-License-Identifier: MIT
//
// Morok — modular LLVM IR obfuscator.
//
// morok/passes/CayleyMesh.hpp — Dispatcherless Non-Abelian Cayley-Graph CFG
// over GL_2(Z/2^16Z).
//
// Replaces a function's control-flow graph with a distributed low-degree
// routing mesh (zero `switch` instructions, max out-degree 2, no central
// dispatcher hub) driven by a packed 64-bit group element g in GL_2(Z/2^16Z):
//   * Every non-entry block B_i is assigned a distinct group element g_i.
//   * Every outgoing edge applies ONLY a relative non-Abelian right-product:
//         g_next = g_cur * delta_{i->j},    delta_{i->j} = g_i^{-1} * g_j
//     so absolute successor identities never appear inside predecessors.
//   * Transitions enter the binary coset router mesh at the lowest common
//     ancestor (LCA) of their outgoing targets (eliminating any single root
//     hub), while mismatched group states fall through to coherent decoys.

#ifndef MOROK_PASSES_CAYLEY_MESH_HPP
#define MOROK_PASSES_CAYLEY_MESH_HPP

#include "morok/core/Xoshiro256.hpp"
#include "morok/ir/IRRandom.hpp"

#include "llvm/IR/PassManager.h"

#include <cstdint>

namespace llvm {
class Function;
class Module;
} // namespace llvm

namespace morok::passes {

struct CayleyMeshParams {
    std::uint32_t probability = 100;  ///< per-eligible-function chance, 0..100
    std::uint32_t router_fanout = 2;  ///< blocks checked per leaf router (1..4)
    std::uint32_t decoy_blocks = 2;   ///< coherent decoy sink blocks (>= 1)
};

/// Rewrite `F`'s CFG into a dispatcherless Cayley-graph routing mesh.
/// Returns true if `F` changed.
bool cayleyMeshFunction(llvm::Function &F, const CayleyMeshParams &params,
                        morok::ir::IRRandom &rng);

/// Module driver across all eligible user functions.
bool cayleyMeshModule(llvm::Module &M, const CayleyMeshParams &params,
                      morok::ir::IRRandom &rng);

/// New-PM function pass wrapper (`-passes=morok-cayley-mesh`).
class CayleyMeshPass : public llvm::RequiredPassInfoMixin<CayleyMeshPass> {
public:
    explicit CayleyMeshPass(CayleyMeshParams params = {},
                            std::uint64_t seed = 0xCA71E701ULL)
        : params_(params), engine_(core::Xoshiro256pp::fromSeed(seed)) {}

    llvm::PreservedAnalyses run(llvm::Function &F,
                                llvm::FunctionAnalysisManager &AM);

private:
    CayleyMeshParams params_;
    core::Xoshiro256pp engine_;
};

} // namespace morok::passes

#endif // MOROK_PASSES_CAYLEY_MESH_HPP
