// SPDX-License-Identifier: MIT
//
// Morok — modular LLVM IR obfuscator.
//
// morok/passes/DecoyStrings.hpp — honeypot logging calls distributed across the
// module with configurable deobfuscation difficulty tiers.
//
// Sprinkle decoy logging calls throughout the program.  Each call looks like a
// legitimate diagnostics/instrumentation function writing a log line — general
// infrastructure telemetry or fictional stockpile-assessment, surveillance,
// surety, archival, and controlled-document review output.  Nuclear-themed
// decoys use public terminology and generated identifiers without operational
// designs, routes, credentials, or facility-specific data.
//
// Encoding modes control how hard decoy strings are to recover:
//   * Mixed (default): banner + ~25-35% lines stay readable plaintext in
//     .rodata while the remaining detail lines use lightweight, textbook,
//     seal-free codecs (single-byte XOR, Caesar shift, rolling linear XOR,
//     4-byte repeating XOR, nibble-swap+XOR) trivially cracked by FLOSS,
//     IDA/Ghidra scripts, or quick debugging — giving analysts a realistic
//     "false breakthrough" while real strings stay locked behind full
//     seal-bound StringEncryption.
//   * Light: every decoy line uses a lightweight crackable-bait codec.
//   * Plain: every decoy line stays readable plaintext in .rodata.
//   * Full:  legacy mode — all decoy lines route through full StringEncryption.

#ifndef MOROK_PASSES_DECOY_STRINGS_HPP
#define MOROK_PASSES_DECOY_STRINGS_HPP

#include "morok/core/Xoshiro256.hpp"
#include "morok/ir/IRRandom.hpp"

#include "llvm/IR/PassManager.h"

#include <cstdint>

namespace llvm {
class Module;
} // namespace llvm

namespace morok::passes {

enum class DecoyStringsMode : std::uint8_t {
    Mixed,
    Light,
    Plain,
    Full,
};

struct DecoyStringsParams {
    DecoyStringsMode mode = DecoyStringsMode::Mixed;
};

/// Insert decoy logging calls throughout the module using `params`.
/// Returns true if any calls were inserted.
bool decoyStringsModule(llvm::Module &M, const DecoyStringsParams &params,
                        morok::ir::IRRandom &rng);

/// Convenience overload using default parameters (`DecoyStringsMode::Mixed`).
inline bool decoyStringsModule(llvm::Module &M, morok::ir::IRRandom &rng) {
    return decoyStringsModule(M, DecoyStringsParams{}, rng);
}

/// New-PM module-pass wrapper for standalone use (`-passes=morok-decoystr`).
class DecoyStringsPass : public llvm::RequiredPassInfoMixin<DecoyStringsPass> {
public:
    explicit DecoyStringsPass(DecoyStringsParams params = {},
                              std::uint64_t seed = 0xDE001337u)
        : params_(params), engine_(core::Xoshiro256pp::fromSeed(seed)) {}

    explicit DecoyStringsPass(std::uint64_t seed)
        : engine_(core::Xoshiro256pp::fromSeed(seed)) {}

    llvm::PreservedAnalyses run(llvm::Module &M,
                                llvm::ModuleAnalysisManager &);

private:
    DecoyStringsParams params_;
    core::Xoshiro256pp engine_;
};

} // namespace morok::passes

#endif // MOROK_PASSES_DECOY_STRINGS_HPP
