// SPDX-License-Identifier: MIT
//
// Morok — modular LLVM IR obfuscator.
//
// morok/ir/PolyPrimitives.hpp — seed-polymorphic IR building blocks:
//   * MixRecipe64 / MixRecipe32   : randomized bijective avalanche mixers
//                                   (host eval + bit-exact IR emission)
//   * HashStepRecipe64            : compact, serializable randomized byte-hash
//                                   step replacing hardcoded Murmur3/FNV loops
//   * emitOpaquePredicate         : 6 structurally distinct opaque-predicate
//                                   families with randomized branch polarity
//   * emitOpaqueZero              : 5 structurally distinct thread-safe,
//                                   poison-safe opaque-zero families

#ifndef MOROK_IR_POLY_PRIMITIVES_HPP
#define MOROK_IR_POLY_PRIMITIVES_HPP

#include "morok/ir/IRRandom.hpp"

#include "llvm/ADT/SmallVector.h"
#include "llvm/ADT/Twine.h"
#include "llvm/IR/IRBuilder.h"

#include <array>
#include <cstdint>

namespace llvm {
class IntegerType;
class Module;
class Value;
} // namespace llvm

namespace morok::ir {

// ---------------------------------------------------------------------------
// Randomized bijective avalanche mixers (64-bit & 32-bit)
// ---------------------------------------------------------------------------

enum class MixOpKind : std::uint8_t {
    XorShr,
    XorShl,
    RotL,
    MulOdd,
    AddConst,
    XorConst,
};

struct MixStep64 {
    MixOpKind kind = MixOpKind::XorShr;
    std::uint64_t imm = 0; // odd multiplier, add/xor constant, or shift/rot
};

struct MixRecipe64 {
    static constexpr unsigned kMaxSteps = 8;
    std::array<MixStep64, kMaxSteps> steps{};
    unsigned count = 0;

    std::uint64_t eval(std::uint64_t x) const noexcept;
    llvm::Value *emit(llvm::IRBuilderBase &B, llvm::Value *x,
                      const llvm::Twine &name = "morok.mix") const;

    static MixRecipe64 generate(IRRandom &rng);
    static MixRecipe64 fromSeed(std::uint64_t seed) noexcept;
};

struct MixStep32 {
    MixOpKind kind = MixOpKind::XorShr;
    std::uint32_t imm = 0;
};

struct MixRecipe32 {
    static constexpr unsigned kMaxSteps = 8;
    std::array<MixStep32, kMaxSteps> steps{};
    unsigned count = 0;

    std::uint32_t eval(std::uint32_t x) const noexcept;
    llvm::Value *emit(llvm::IRBuilderBase &B, llvm::Value *x,
                      const llvm::Twine &name = "morok.mix32") const;

    static MixRecipe32 generate(IRRandom &rng);
    static MixRecipe32 fromSeed(std::uint64_t seed) noexcept;
};

// ---------------------------------------------------------------------------
// Compact, serializable randomized byte-hash step (host + IR + post-link)
// ---------------------------------------------------------------------------

struct HashStepRecipe64 {
    std::uint64_t mul0 = 1; // forced odd
    std::uint64_t mul1 = 1; // forced odd
    std::uint8_t s0 = 32;   // XorShr shift 0 (25..37)
    std::uint8_t s1 = 29;   // XorShr shift 1 (23..35)
    std::uint8_t rot = 17;  // RotL amount (5..59)
    std::uint8_t mode = 0;  // bit 0: add vs xor byte; bit 1: rot before/after

    std::uint64_t step(std::uint64_t h, std::uint8_t byte) const noexcept;
    std::uint64_t hashBytes(llvm::ArrayRef<std::uint8_t> bytes,
                            std::uint64_t seed) const noexcept;
    llvm::Value *emitStep(llvm::IRBuilderBase &B, llvm::Value *h,
                          llvm::Value *byte,
                          const llvm::Twine &name = "morok.hstep") const;

    // Pack {s0, s1, rot, mode} into a 32-bit word for compact serialization.
    std::uint32_t packParams() const noexcept {
        return static_cast<std::uint32_t>(s0) |
               (static_cast<std::uint32_t>(s1) << 8) |
               (static_cast<std::uint32_t>(rot) << 16) |
               (static_cast<std::uint32_t>(mode) << 24);
    }

    static HashStepRecipe64 generate(IRRandom &rng);
    static HashStepRecipe64 fromSeed(std::uint64_t seed) noexcept;
};

// ---------------------------------------------------------------------------
// Multi-family opaque predicates (with randomized branch polarity)
// ---------------------------------------------------------------------------

struct OpaquePredicate {
    llvm::Value *cond = nullptr; // i1 condition
    bool realOnTrue = true;      // if false, emit CondBr(cond, decoy, real)
};

/// Emit a compound opaque predicate composed of `depth` (clamped 1..4)
/// randomly selected structurally distinct families.  If `allowFlipPolarity`
/// is true, ~50% of predicates evaluate to always-false with `realOnTrue=false`
/// so callers swap their `CondBr` arms accordingly.
OpaquePredicate emitOpaquePredicate(llvm::IRBuilderBase &B, llvm::Module &M,
                                    IRRandom &rng,
                                    llvm::Value *liveVal = nullptr,
                                    const llvm::Twine &namePrefix = "morok.op",
                                    unsigned depth = 1,
                                    bool allowFlipPolarity = true);

// ---------------------------------------------------------------------------
// Multi-family thread-safe, poison-safe opaque zero
// ---------------------------------------------------------------------------

/// Emit an integer value of type `ty` that always evaluates to 0 at runtime
/// using one of 5 distinct volatile/algebraic/mixed families (never bare
/// `x ^ x` or single-slot `load ^ load`).  Thread-safe (reads only immutable
/// private globals or function-local stack slots) and freezes `liveVal`.
llvm::Value *emitOpaqueZero(llvm::IRBuilderBase &B, llvm::Module &M,
                            IRRandom &rng, llvm::IntegerType *ty,
                            llvm::Value *liveVal = nullptr,
                            const llvm::Twine &namePrefix = "morok.oz");

} // namespace morok::ir

#endif // MOROK_IR_POLY_PRIMITIVES_HPP
