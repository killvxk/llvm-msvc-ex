// SPDX-License-Identifier: MIT
//
// Morok — modular LLVM IR obfuscator.
//
// morok/passes/ChaosStateMachine.cpp
//
// The emitted `step` IR reproduces the selected pure core generator bit-for-bit,
// so the compile-time correction constants telescope exactly:
//   next = step(current) XOR (step(current_id) XOR successor_id) ==
//   successor_id.

#include "morok/passes/ChaosStateMachine.hpp"

#include "morok/core/LogisticMap.hpp"
#include "morok/core/TFunction.hpp"
#include "morok/ir/ControlFlowFlattener.hpp"

#include "llvm/IR/Constants.h"
#include "llvm/IR/Function.h"

using namespace llvm;

namespace morok::passes {

namespace {

// Emit `steps` (1..2) iterations of the parameterized Q16 logistic map —
// identical arithmetic to morok::core::chaos::warmup(x, steps, LP).
Value *emitStepLogistic(IRBuilder<> &B, Value *x,
                        const core::chaos::LogisticParams &LP,
                        unsigned steps) {
    auto *i32 = B.getInt32Ty();
    auto *i64 = B.getInt64Ty();
    namespace chaos = core::chaos;

    Value *cur = x;
    for (unsigned s = 0; s < steps; ++s) {
        Value *xc = B.CreateAnd(cur, ConstantInt::get(i32, 0xFFFF));
        Value *isZero = B.CreateICmpEQ(xc, ConstantInt::get(i32, 0));
        xc = B.CreateSelect(isZero, ConstantInt::get(i32, LP.inputGuard), xc);
        Value *xc64 = B.CreateZExt(xc, i64);
        Value *inv = B.CreateSub(ConstantInt::get(i64, chaos::kOne), xc64);
        Value *prod = B.CreateMul(xc64, inv);
        Value *scaled = B.CreateMul(prod, ConstantInt::get(i64, LP.rScaled));
        Value *shifted = B.CreateLShr(scaled, ConstantInt::get(i64, 30));
        Value *next = B.CreateTrunc(shifted, i32);
        Value *isZero2 = B.CreateICmpEQ(next, ConstantInt::get(i32, 0));
        cur = B.CreateSelect(isZero2, ConstantInt::get(i32, LP.outputGuard),
                             next);
    }
    return cur;
}

Value *emitStepTFunction(IRBuilder<> &B, Value *x,
                         const core::tfunc::TFuncParams &TP) {
    auto *i32 = B.getInt32Ty();
    Value *x2 = B.CreateMul(x, x, "csm.tf.mul");
    Value *quad =
        B.CreateMul(x2, ConstantInt::get(i32, static_cast<std::uint32_t>(TP.a)),
                    "csm.tf.quad");
    Value *lin =
        B.CreateMul(x, ConstantInt::get(i32, static_cast<std::uint32_t>(TP.b)),
                    "csm.tf.lin");
    Value *poly = B.CreateAdd(quad, lin, "csm.tf.poly");
    Value *orC = B.CreateOr(
        poly, ConstantInt::get(i32, static_cast<std::uint32_t>(TP.c)),
        "csm.tf.or");
    return B.CreateAdd(x, orC, "csm.tf.next");
}

std::uint64_t validTFunctionConstant(const CsmParams &Params,
                                     ir::IRRandom &Rng) {
    if (Params.tf_const != 0 &&
        core::tfunc::isSingleCycleConstant(Params.tf_const))
        return Params.tf_const;
    return (Rng.next() & ~std::uint64_t{7}) | (Rng.chance(50) ? 5u : 7u);
}

} // namespace

bool chaosStateMachineFunction(Function &F, const CsmParams &Params,
                               ir::IRRandom &rng) {
    (void)Params.warmup;
    (void)Params.nested_dispatch;
    core::chaos::LogisticParams LP;
    LP.rScaled = 65000ULL + rng.range(536u);
    LP.inputGuard = 1u + rng.range(65535u);
    LP.outputGuard = 1u + rng.range(65535u);
    const unsigned LogisticSteps = 1u + rng.range(2u);

    core::tfunc::TFuncParams TP;
    TP.c = validTFunctionConstant(Params, rng);
    TP.a = (rng.next() | 1ULL) & 0xFFFFFFFFULL;
    TP.b = (rng.next() & ~std::uint64_t{3}) & 0xFFFFFFFFULL;

    return ir::flattenControlFlow(
        F, rng,
        [Params, LP, LogisticSteps, TP](IRBuilder<> &B, AllocaInst *stateVar,
                                        std::uint32_t currentId,
                                        const ir::SuccessorIds &s) -> Value * {
            auto *i32 = B.getInt32Ty();
            Value *cur = B.CreateLoad(i32, stateVar, "csm.cur");
            const bool UseTFunction =
                Params.generator == CsmGenerator::TFunction;
            Value *stepped = UseTFunction
                                 ? emitStepTFunction(B, cur, TP)
                                 : emitStepLogistic(B, cur, LP, LogisticSteps);
            // Pick the correction for the taken edge, then telescope:
            //   next = step(cur) XOR (step(currentId) XOR targetId) ==
            //   targetId.
            auto Correction = [&](std::uint32_t TargetId) -> std::uint32_t {
                if (UseTFunction)
                    return static_cast<std::uint32_t>(
                        core::tfunc::correctionPoly(currentId, TargetId, 32,
                                                    TP));
                return core::chaos::warmup(currentId, LogisticSteps, LP) ^
                       TargetId;
            };
            Value *corr = ConstantInt::get(i32, Correction(s.defaultId));
            for (auto it = s.arms.rbegin(); it != s.arms.rend(); ++it)
                corr = B.CreateSelect(
                    it->condition, ConstantInt::get(i32, Correction(it->targetId)),
                    corr);
            return B.CreateXor(stepped, corr);
        });
}

bool chaosStateMachineFunction(Function &F, ir::IRRandom &rng) {
    return chaosStateMachineFunction(F, {}, rng);
}

PreservedAnalyses ChaosStateMachinePass::run(Function &F,
                                             FunctionAnalysisManager &) {
    if (F.isDeclaration())
        return PreservedAnalyses::all();
    ir::IRRandom rng(engine_);
    return chaosStateMachineFunction(F, params_, rng) ? PreservedAnalyses::none()
                                                      : PreservedAnalyses::all();
}

} // namespace morok::passes
