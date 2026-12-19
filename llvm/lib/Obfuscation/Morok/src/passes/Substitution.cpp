// SPDX-License-Identifier: MIT
//
// Morok — modular LLVM IR obfuscator.
//
// morok/passes/Substitution.cpp
//
// Each emitted expression mirrors a verified identity from
// morok/core/SubstitutionIdentities.hpp.  IRBuilder is used with NoFolder so
// the constant-bearing sub-expressions survive into the output instead of being
// folded back to the original operation.

#include "morok/passes/Substitution.hpp"

#include "llvm/IR/Constants.h"
#include "llvm/IR/Function.h"
#include "llvm/IR/IRBuilder.h"
#include "llvm/IR/Instructions.h"
#include "llvm/IR/NoFolder.h"

#include <algorithm>
#include <vector>

using namespace llvm;

namespace morok::passes {

namespace {

constexpr std::size_t kMaxSubstitutionTargetsPerIteration = 256;

// Each iteration re-collects and re-substitutes the function's binary
// operators (including those produced by prior iterations), so IR size grows
// with the iteration count.  The "max" preset asks for 3; clamp to a generous
// ceiling so a malformed config — or a stale/partial build that hands this
// pass an uninitialized SubstitutionParams — can never turn a sub-second
// compile into a multi-minute MachineCombiner reassociation blowup.
constexpr std::uint32_t kMaxSubstitutionIterations = 8;

using Builder = IRBuilder<NoFolder>;

// Emit an equivalent expression for `bo`, or nullptr if this opcode/operand
// shape is not handled (e.g. a variable shift amount).
Value *emitSubstitution(BinaryOperator *bo, ir::IRRandom &rng) {
    Builder B(bo);
    Value *a = bo->getOperand(0);
    Value *b = bo->getOperand(1);
    if (isa<UndefValue>(a) || isa<UndefValue>(b))
        return nullptr;
    auto *ty = cast<IntegerType>(bo->getType());
    const unsigned width = ty->getBitWidth();

    auto two = [&](Value *v) {
        if (width == 1)
            return static_cast<Value *>(ConstantInt::get(ty, 0));
        return B.CreateShl(v, ConstantInt::get(ty, 1));
    };

    switch (bo->getOpcode()) {
    case Instruction::Add:
        switch (rng.range(7)) {
        case 0: // (a & b) + (a | b)
            return B.CreateAdd(B.CreateAnd(a, b), B.CreateOr(a, b));
        case 1: // (a ^ b) + 2*(a & b)
            return B.CreateAdd(B.CreateXor(a, b), two(B.CreateAnd(a, b)));
        case 2: // a - (-b)
            return B.CreateSub(a, B.CreateNeg(b));
        case 3: // -((-a) + (-b))
            return B.CreateNeg(B.CreateAdd(B.CreateNeg(a), B.CreateNeg(b)));
        case 4: // ~((~a) - b)
            return B.CreateNot(B.CreateSub(B.CreateNot(a), b));
        case 5: { // ((a + r) + b) - r
            Value *r = rng.constInt(ty);
            return B.CreateSub(B.CreateAdd(B.CreateAdd(a, r), b), r);
        }
        default: // 2*(a | b) - (a ^ b)
            return B.CreateSub(two(B.CreateOr(a, b)), B.CreateXor(a, b));
        }
    case Instruction::Sub:
        switch (rng.range(6)) {
        case 0: // (a & ~b) - (~a & b)
            return B.CreateSub(B.CreateAnd(a, B.CreateNot(b)),
                               B.CreateAnd(B.CreateNot(a), b));
        case 1: // a + (-b)
            return B.CreateAdd(a, B.CreateNeg(b));
        case 2: // (a + ~b) + 1
            return B.CreateAdd(B.CreateAdd(a, B.CreateNot(b)),
                               ConstantInt::get(ty, 1));
        case 3: // ~((~a) + b)
            return B.CreateNot(B.CreateAdd(B.CreateNot(a), b));
        case 4: // 2*(a & ~b) - (a ^ b)
            return B.CreateSub(two(B.CreateAnd(a, B.CreateNot(b))),
                               B.CreateXor(a, b));
        default: { // (a + r) - (b + r)
            Value *r = rng.constInt(ty);
            return B.CreateSub(B.CreateAdd(a, r), B.CreateAdd(b, r));
        }
        }
    case Instruction::And:
        switch (rng.range(6)) {
        case 0: // (a ^ ~b) & a
            return B.CreateAnd(B.CreateXor(a, B.CreateNot(b)), a);
        case 1: // (a ^ b) ^ (a | b)
            return B.CreateXor(B.CreateXor(a, b), B.CreateOr(a, b));
        case 2: // ~((~a) | (~b))
            return B.CreateNot(B.CreateOr(B.CreateNot(a), B.CreateNot(b)));
        case 3: // (a + b) - (a | b)
            return B.CreateSub(B.CreateAdd(a, b), B.CreateOr(a, b));
        case 4: // (a | b) & ~(a ^ b)
            return B.CreateAnd(B.CreateOr(a, b),
                               B.CreateNot(B.CreateXor(a, b)));
        default: { // ((a & r) & (b & r)) | ((a & ~r) & (b & ~r))
            Value *r = rng.constInt(ty);
            Value *nr = B.CreateNot(r);
            return B.CreateOr(B.CreateAnd(B.CreateAnd(a, r), B.CreateAnd(b, r)),
                              B.CreateAnd(B.CreateAnd(a, nr),
                                          B.CreateAnd(b, nr)));
        }
        }
    case Instruction::Or:
        switch (rng.range(6)) {
        case 0: // (a & b) | (a ^ b)
            return B.CreateOr(B.CreateAnd(a, b), B.CreateXor(a, b));
        case 1: // ~((~a) & (~b))
            return B.CreateNot(B.CreateAnd(B.CreateNot(a), B.CreateNot(b)));
        case 2: // (a + b) - (a & b)
            return B.CreateSub(B.CreateAdd(a, b), B.CreateAnd(a, b));
        case 3: // (a & ~b) + b
            return B.CreateAdd(B.CreateAnd(a, B.CreateNot(b)), b);
        case 4: // (a ^ b) + (a & b)
            return B.CreateAdd(B.CreateXor(a, b), B.CreateAnd(a, b));
        default: { // ((a + b) + r) - (a & b) - r
            Value *r = rng.constInt(ty);
            return B.CreateSub(
                B.CreateSub(B.CreateAdd(B.CreateAdd(a, b), r),
                            B.CreateAnd(a, b)),
                r);
        }
        }
    case Instruction::Xor:
        switch (rng.range(6)) {
        case 0: // (~a & b) | (a & ~b)
            return B.CreateOr(B.CreateAnd(B.CreateNot(a), b),
                              B.CreateAnd(a, B.CreateNot(b)));
        case 1: // (a + b) - 2*(a & b)
            return B.CreateSub(B.CreateAdd(a, b), two(B.CreateAnd(a, b)));
        case 2: // (a | b) - (a & b)
            return B.CreateSub(B.CreateOr(a, b), B.CreateAnd(a, b));
        case 3: // (~a) ^ (~b)
            return B.CreateXor(B.CreateNot(a), B.CreateNot(b));
        case 4: { // (a ^ r) ^ (b ^ r)
            Value *r = rng.constInt(ty);
            return B.CreateXor(B.CreateXor(a, r), B.CreateXor(b, r));
        }
        default: // 2*(a | b) - (a + b)
            return B.CreateSub(two(B.CreateOr(a, b)), B.CreateAdd(a, b));
        }
    case Instruction::Mul:
        switch (rng.range(5)) {
        case 0: // a*(b + 1) - a
            return B.CreateSub(
                B.CreateMul(a, B.CreateAdd(b, ConstantInt::get(ty, 1))), a);
        case 1: // -(a * (-b))
            return B.CreateNeg(B.CreateMul(a, B.CreateNeg(b)));
        case 2: // -(a * ~b) - a
            return B.CreateSub(B.CreateNeg(B.CreateMul(a, B.CreateNot(b))), a);
        case 3: // (a | b)*(a & b) + (a & ~b)*(b & ~a)
            return B.CreateAdd(
                B.CreateMul(B.CreateOr(a, b), B.CreateAnd(a, b)),
                B.CreateMul(B.CreateAnd(a, B.CreateNot(b)),
                            B.CreateAnd(b, B.CreateNot(a))));
        default: { // ((a + r) * (b + r) - (a + r) * r) - b * r
            Value *r = rng.constInt(ty);
            Value *ar = B.CreateAdd(a, r);
            Value *br = B.CreateAdd(b, r);
            return B.CreateSub(
                B.CreateSub(B.CreateMul(ar, br), B.CreateMul(ar, r)),
                B.CreateMul(b, r));
        }
        }
    case Instruction::Shl: {
        auto *k = dyn_cast<ConstantInt>(b);
        if (!k || k->uge(width))
            return nullptr;
        const unsigned kk = static_cast<unsigned>(k->getZExtValue());
        APInt factor(width, 0);
        factor.setBit(kk);
        Value *factorV = ConstantInt::get(ty, factor);
        switch (rng.range(3)) {
        case 0:
            return B.CreateMul(a, factorV); // a * 2^k
        case 1: {
            // (a * 2^k + r) - r
            Value *r = rng.constInt(ty);
            return B.CreateSub(B.CreateAdd(B.CreateMul(a, factorV), r), r);
        }
        default: {
            // ((a + r) * 2^k) - (r * 2^k)
            Value *r = rng.constInt(ty);
            APInt rScaled = cast<ConstantInt>(r)->getValue() * factor;
            return B.CreateSub(B.CreateMul(B.CreateAdd(a, r), factorV),
                               ConstantInt::get(ty, rScaled));
        }
        }
    }
    case Instruction::LShr: {
        auto *k = dyn_cast<ConstantInt>(b);
        if (!k || k->isZero() || k->uge(width))
            return nullptr;
        const unsigned kk = static_cast<unsigned>(k->getZExtValue());
        if (rng.range(2) == 0) {
            APInt mask = APInt::getHighBitsSet(width, width - kk);
            return B.CreateLShr(B.CreateAnd(a, ConstantInt::get(ty, mask)), kk);
        }
        Value *r = rng.constInt(ty);
        return B.CreateXor(B.CreateLShr(B.CreateXor(a, r), b),
                           B.CreateLShr(r, b));
    }
    case Instruction::AShr: {
        auto *k = dyn_cast<ConstantInt>(b);
        if (!k || k->isZero() || k->uge(width))
            return nullptr;
        if (rng.range(2) == 0) {
            Value *r = rng.constInt(ty);
            Value *lhs = B.CreateAShr(B.CreateXor(a, r), b);
            Value *rhs = B.CreateAShr(r, b);
            return B.CreateXor(lhs, rhs);
        }
        Value *r1 = rng.constInt(ty);
        Value *r2 = rng.constInt(ty);
        return B.CreateXor(
            B.CreateXor(B.CreateAShr(B.CreateXor(B.CreateXor(a, r1), r2), b),
                        B.CreateAShr(r1, b)),
            B.CreateAShr(r2, b));
    }
    default:
        return nullptr;
    }
}

} // namespace

bool substituteFunction(Function &F, const SubstitutionParams &params,
                        ir::IRRandom &rng) {
    const std::uint32_t iterations = std::clamp<std::uint32_t>(
        params.iterations ? params.iterations : 1, 1, kMaxSubstitutionIterations);
    bool changed = false;

    for (std::uint32_t it = 0; it < iterations; ++it) {
        std::vector<BinaryOperator *> targets;
        for (BasicBlock &bb : F) {
            for (Instruction &inst : bb) {
                if (targets.size() >= kMaxSubstitutionTargetsPerIteration)
                    break;
                if (auto *bo = dyn_cast<BinaryOperator>(&inst))
                    if (bo->getType()->isIntegerTy())
                        targets.push_back(bo);
            }
            if (targets.size() >= kMaxSubstitutionTargetsPerIteration)
                break;
        }

        for (BinaryOperator *bo : targets) {
            if (!rng.chance(params.probability))
                continue;
            if (Value *repl = emitSubstitution(bo, rng)) {
                bo->replaceAllUsesWith(repl);
                bo->eraseFromParent();
                changed = true;
            }
        }
    }
    return changed;
}

PreservedAnalyses SubstitutionPass::run(Function &F,
                                        FunctionAnalysisManager &) {
    if (F.isDeclaration())
        return PreservedAnalyses::all();
    ir::IRRandom rng(engine_);
    return substituteFunction(F, params_, rng) ? PreservedAnalyses::none()
                                               : PreservedAnalyses::all();
}

} // namespace morok::passes
