// SPDX-License-Identifier: MIT
//
// Morok — modular LLVM IR obfuscator.
//
// morok/passes/Mba.cpp
//
// Emits the default identity from each MBA family (proven in core), then —
// when heuristics are on — folds in a provably-zero noise term.  IRBuilder uses
// NoFolder so the structure is not collapsed back to the original op.

#include "morok/passes/Mba.hpp"

#include "morok/ir/PolyPrimitives.hpp"

#include "llvm/IR/Constants.h"
#include "llvm/IR/Function.h"
#include "llvm/IR/IRBuilder.h"
#include "llvm/IR/Instructions.h"
#include "llvm/IR/Module.h"
#include "llvm/IR/NoFolder.h"
#include "llvm/Support/ModRef.h"

#include <algorithm>
#include <vector>

using namespace llvm;

namespace morok::passes {

namespace {

constexpr std::size_t kMaxMbaTargetsPerLayer = 256;
constexpr unsigned kMaxVolatileZerosPerFn = 6;

using Builder = IRBuilder<NoFolder>;

// A provably-zero noise term with diverse algebraic and volatile-barrier forms.
// Emit a pure-SSA, poison-free, non-trivial algebraic zero expression across 6
// distinct identities so `Mba` preserves function memory effects (`readnone`/
// `readonly`) and constant-fold equivalence across all integer bitwidths.
Value *zeroTerm(Builder &B, Function &, Value *a, Value *b, IntegerType *ty,
                ir::IRRandom &rng, unsigned &) {
    const unsigned width = ty->getBitWidth();
    Value *v = rng.range(2) == 0 ? a : b;
    switch (rng.range(6)) {
    case 0: // (a & b) & ~(a | b) == 0
        return B.CreateAnd(B.CreateAnd(a, b), B.CreateNot(B.CreateOr(a, b)));
    case 1: // (a ^ b) & (a & b) == 0
        return B.CreateAnd(B.CreateXor(a, b), B.CreateAnd(a, b));
    case 2: // (a & ~b) & b == 0
        return B.CreateAnd(B.CreateAnd(a, B.CreateNot(b)), b);
    case 3: // ((v * (v + 1)) & 1) == 0 for width >= 2
        if (width >= 2) {
            return B.CreateAnd(
                B.CreateMul(v, B.CreateAdd(v, ConstantInt::get(ty, 1))),
                ConstantInt::get(ty, 1));
        }
        return B.CreateAnd(a, B.CreateNot(a));
    case 4: { // (((v | 1) * (v | 1)) & 6) == 0 for width >= 3
        if (width >= 3) {
            Value *odd = B.CreateOr(v, ConstantInt::get(ty, 1));
            return B.CreateAnd(B.CreateMul(odd, odd), ConstantInt::get(ty, 6));
        }
        Value *r = rng.constInt(ty);
        return B.CreateSub(B.CreateSub(B.CreateAdd(v, r), v), r);
    }
    default: { // ((v ^ r) & ~(v ^ r)) == 0
        Value *r = rng.constInt(ty);
        Value *vr = B.CreateXor(v, r);
        return B.CreateAnd(vr, B.CreateNot(vr));
    }
    }
}

Value *emitMba(BinaryOperator *bo, Function &F, const MbaParams &params,
               ir::IRRandom &rng, unsigned &volatileBudget) {
    Builder B(bo);
    Value *a = bo->getOperand(0);
    Value *b = bo->getOperand(1);
    if (isa<UndefValue>(a) || isa<UndefValue>(b))
        return nullptr;
    auto *ty = cast<IntegerType>(bo->getType());
    const unsigned width = ty->getBitWidth();

    auto two = [&](Value *v) {
        // 2*v is zero modulo 2; shifting i1 by one would produce poison.
        if (width == 1)
            return static_cast<Value *>(ConstantInt::get(ty, 0));
        return B.CreateShl(v, ConstantInt::get(ty, 1));
    };

    Value *result = nullptr;
    switch (bo->getOpcode()) {
    case Instruction::Add:
        switch (rng.range(7)) {
        case 0: // (a ^ b) + 2*(a & b)
            result = B.CreateAdd(B.CreateXor(a, b), two(B.CreateAnd(a, b)));
            break;
        case 1: // (a | b) + (a & b)
            result = B.CreateAdd(B.CreateOr(a, b), B.CreateAnd(a, b));
            break;
        case 2: // 2*(a | b) - (a ^ b)
            result = B.CreateSub(two(B.CreateOr(a, b)), B.CreateXor(a, b));
            break;
        case 3: // a - (~b + 1)
            result = B.CreateSub(
                a, B.CreateAdd(B.CreateNot(b), ConstantInt::get(ty, 1)));
            break;
        case 4: // ~((~a) - b)
            result = B.CreateNot(B.CreateSub(B.CreateNot(a), b));
            break;
        case 5: { // ((a + r) + (b - r))
            Value *r = rng.constInt(ty);
            result = B.CreateAdd(B.CreateAdd(a, r), B.CreateSub(b, r));
            break;
        }
        default: { // ((a | b) + r) + ((a & b) - r)
            Value *r = rng.constInt(ty);
            result = B.CreateAdd(B.CreateAdd(B.CreateOr(a, b), r),
                                 B.CreateSub(B.CreateAnd(a, b), r));
            break;
        }
        }
        break;
    case Instruction::Sub:
        switch (rng.range(6)) {
        case 0: // (a ^ b) - 2*((~a) & b)
            result = B.CreateSub(B.CreateXor(a, b),
                                 two(B.CreateAnd(B.CreateNot(a), b)));
            break;
        case 1: // 2*(a & ~b) - (a ^ b)
            result = B.CreateSub(two(B.CreateAnd(a, B.CreateNot(b))),
                                 B.CreateXor(a, b));
            break;
        case 2: // (a & ~b) - (~a & b)
            result = B.CreateSub(B.CreateAnd(a, B.CreateNot(b)),
                                 B.CreateAnd(B.CreateNot(a), b));
            break;
        case 3: // (a + ~b) + 1
            result = B.CreateAdd(B.CreateAdd(a, B.CreateNot(b)),
                                 ConstantInt::get(ty, 1));
            break;
        case 4: // ~((~a) + b)
            result = B.CreateNot(B.CreateAdd(B.CreateNot(a), b));
            break;
        default: { // (a + r) - (b + r)
            Value *r = rng.constInt(ty);
            result = B.CreateSub(B.CreateAdd(a, r), B.CreateAdd(b, r));
            break;
        }
        }
        break;
    case Instruction::Xor:
        switch (rng.range(7)) {
        case 0: // (a | b) - (a & b)
            result = B.CreateSub(B.CreateOr(a, b), B.CreateAnd(a, b));
            break;
        case 1: // (a + b) - 2*(a & b)
            result = B.CreateSub(B.CreateAdd(a, b), two(B.CreateAnd(a, b)));
            break;
        case 2: // 2*(a | b) - (a + b)
            result = B.CreateSub(two(B.CreateOr(a, b)), B.CreateAdd(a, b));
            break;
        case 3: // (a & ~b) | (~a & b)
            result = B.CreateOr(B.CreateAnd(a, B.CreateNot(b)),
                                B.CreateAnd(B.CreateNot(a), b));
            break;
        case 4: // (a & ~b) + (~a & b)
            result = B.CreateAdd(B.CreateAnd(a, B.CreateNot(b)),
                                 B.CreateAnd(B.CreateNot(a), b));
            break;
        case 5: // (a - b) + 2*((~a) & b)
            result = B.CreateAdd(B.CreateSub(a, b),
                                 two(B.CreateAnd(B.CreateNot(a), b)));
            break;
        default: { // (a ^ r) ^ (b ^ r)
            Value *r = rng.constInt(ty);
            result = B.CreateXor(B.CreateXor(a, r), B.CreateXor(b, r));
            break;
        }
        }
        break;
    case Instruction::And:
        switch (rng.range(6)) {
        case 0: // ~((~a) | (~b))
            result = B.CreateNot(B.CreateOr(B.CreateNot(a), B.CreateNot(b)));
            break;
        case 1: // (a + b) - (a | b)
            result = B.CreateSub(B.CreateAdd(a, b), B.CreateOr(a, b));
            break;
        case 2: // (a | b) & ~(a ^ b)
            result = B.CreateAnd(B.CreateOr(a, b),
                                 B.CreateNot(B.CreateXor(a, b)));
            break;
        case 3: // (a ^ ~b) & a
            result = B.CreateAnd(B.CreateXor(a, B.CreateNot(b)), a);
            break;
        case 4: // (a ^ b) ^ (a | b)
            result = B.CreateXor(B.CreateXor(a, b), B.CreateOr(a, b));
            break;
        default: // (~a | b) - (~a)
            result = B.CreateSub(B.CreateOr(B.CreateNot(a), b),
                                 B.CreateNot(a));
            break;
        }
        break;
    case Instruction::Or:
        switch (rng.range(6)) {
        case 0: // (a + b) - (a & b)
            result = B.CreateSub(B.CreateAdd(a, b), B.CreateAnd(a, b));
            break;
        case 1: // ~((~a) & (~b))
            result = B.CreateNot(B.CreateAnd(B.CreateNot(a), B.CreateNot(b)));
            break;
        case 2: // (a ^ b) + (a & b)
            result = B.CreateAdd(B.CreateXor(a, b), B.CreateAnd(a, b));
            break;
        case 3: // (a & ~b) + b
            result = B.CreateAdd(B.CreateAnd(a, B.CreateNot(b)), b);
            break;
        case 4: // (b & ~a) + a
            result = B.CreateAdd(B.CreateAnd(b, B.CreateNot(a)), a);
            break;
        default: // (a & b) | (a ^ b)
            result = B.CreateOr(B.CreateAnd(a, b), B.CreateXor(a, b));
            break;
        }
        break;
    case Instruction::Mul:
        switch (rng.range(5)) {
        case 0: // a*(b + 1) - a
            result = B.CreateSub(
                B.CreateMul(a, B.CreateAdd(b, ConstantInt::get(ty, 1))), a);
            break;
        case 1: // -(a * (-b))
            result = B.CreateNeg(B.CreateMul(a, B.CreateNeg(b)));
            break;
        case 2: // (a | b)*(a & b) + (a & ~b)*(b & ~a)
            result = B.CreateAdd(
                B.CreateMul(B.CreateOr(a, b), B.CreateAnd(a, b)),
                B.CreateMul(B.CreateAnd(a, B.CreateNot(b)),
                            B.CreateAnd(b, B.CreateNot(a))));
            break;
        case 3: { // ((a + r) * (b + r) - (a + r) * r) - b * r
            Value *r = rng.constInt(ty);
            Value *ar = B.CreateAdd(a, r);
            Value *br = B.CreateAdd(b, r);
            result = B.CreateSub(
                B.CreateSub(B.CreateMul(ar, br), B.CreateMul(ar, r)),
                B.CreateMul(b, r));
            break;
        }
        default: // -(a * ~b) - a
            result = B.CreateSub(B.CreateNeg(B.CreateMul(a, B.CreateNot(b))),
                                 a);
            break;
        }
        break;
    case Instruction::Shl: { // a << k (constant k < width)
        auto *k = dyn_cast<ConstantInt>(b);
        if (!k || k->uge(width))
            return nullptr;
        const unsigned kk = static_cast<unsigned>(k->getZExtValue());
        APInt factor(width, 0);
        factor.setBit(kk);
        Value *factorV = ConstantInt::get(ty, factor);
        switch (rng.range(3)) {
        case 0: // a * 2^k
            result = B.CreateMul(a, factorV);
            break;
        case 1: { // (a * 2^k + r) - r
            Value *r = rng.constInt(ty);
            result = B.CreateSub(B.CreateAdd(B.CreateMul(a, factorV), r), r);
            break;
        }
        default: { // ((a + r) * 2^k) - (r * 2^k)
            Value *r = rng.constInt(ty);
            APInt rScaled = cast<ConstantInt>(r)->getValue() * factor;
            result = B.CreateSub(B.CreateMul(B.CreateAdd(a, r), factorV),
                                 ConstantInt::get(ty, rScaled));
            break;
        }
        }
        break;
    }
    case Instruction::LShr: { // a >>u k (0 < k < width)
        auto *k = dyn_cast<ConstantInt>(b);
        if (!k || k->isZero() || k->uge(width))
            return nullptr;
        const unsigned kk = static_cast<unsigned>(k->getZExtValue());
        if (rng.range(2) == 0) {
            APInt mask = APInt::getHighBitsSet(width, width - kk);
            result = B.CreateLShr(B.CreateAnd(a, ConstantInt::get(ty, mask)), kk);
        } else {
            Value *r = rng.constInt(ty);
            result = B.CreateXor(B.CreateLShr(B.CreateXor(a, r), b),
                                 B.CreateLShr(r, b));
        }
        break;
    }
    case Instruction::AShr: { // ((a^r) >>s k) ^ (r >>s k) — XOR distributes
        auto *k = dyn_cast<ConstantInt>(b);
        if (!k || k->isZero() || k->uge(width))
            return nullptr;
        if (rng.range(2) == 0) {
            Value *r = rng.constInt(ty);
            result = B.CreateXor(B.CreateAShr(B.CreateXor(a, r), b),
                                 B.CreateAShr(r, b));
        } else {
            Value *r1 = rng.constInt(ty);
            Value *r2 = rng.constInt(ty);
            result = B.CreateXor(
                B.CreateXor(B.CreateAShr(B.CreateXor(B.CreateXor(a, r1), r2), b),
                            B.CreateAShr(r1, b)),
                B.CreateAShr(r2, b));
        }
        break;
    }
    default:
        return nullptr;
    }

    if (params.heuristic) {
        Value *z = zeroTerm(B, F, a, b, ty, rng, volatileBudget);
        switch (rng.range(3)) {
        case 0:
            result = B.CreateAdd(result, z);
            break;
        case 1:
            result = B.CreateSub(result, z);
            break;
        default:
            result = B.CreateXor(result, z);
            break;
        }
    }
    return result;
}

} // namespace

bool mbaFunction(Function &F, const MbaParams &params, ir::IRRandom &rng) {
    const std::uint32_t layers = std::clamp<std::uint32_t>(params.layers, 1, 3);
    bool changed = false;
    unsigned volatileBudget = kMaxVolatileZerosPerFn;

    for (std::uint32_t layer = 0; layer < layers; ++layer) {
        std::vector<BinaryOperator *> targets;
        for (BasicBlock &bb : F) {
            for (Instruction &inst : bb) {
                if (targets.size() >= kMaxMbaTargetsPerLayer)
                    break;
                if (auto *bo = dyn_cast<BinaryOperator>(&inst))
                    if (bo->getType()->isIntegerTy())
                        targets.push_back(bo);
            }
            if (targets.size() >= kMaxMbaTargetsPerLayer)
                break;
        }

        for (BinaryOperator *bo : targets) {
            if (!rng.chance(params.probability))
                continue;
            if (Value *repl = emitMba(bo, F, params, rng, volatileBudget)) {
                bo->replaceAllUsesWith(repl);
                bo->eraseFromParent();
                changed = true;
            }
        }
    }
    return changed;
}

PreservedAnalyses MbaPass::run(Function &F, FunctionAnalysisManager &) {
    if (F.isDeclaration())
        return PreservedAnalyses::all();
    ir::IRRandom rng(engine_);
    return mbaFunction(F, params_, rng) ? PreservedAnalyses::none()
                                        : PreservedAnalyses::all();
}

} // namespace morok::passes
