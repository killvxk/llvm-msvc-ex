// SPDX-License-Identifier: MIT
//
// Morok — modular LLVM IR obfuscator.
//
// morok/passes/RnsArithmetic.cpp

#include "morok/passes/RnsArithmetic.hpp"

#include "morok/core/RnsCrt.hpp"

#include "llvm/ADT/SmallVector.h"
#include "llvm/IR/Constants.h"
#include "llvm/IR/DerivedTypes.h"
#include "llvm/IR/Function.h"
#include "llvm/IR/IRBuilder.h"
#include "llvm/IR/Instructions.h"
#include "llvm/IR/Module.h"
#include "llvm/IR/NoFolder.h"

#include <array>
#include <cstdint>

using namespace llvm;

namespace morok::passes {

namespace {

using core::rns::Basis;
using core::rns::kBarrettShift;
using core::rns::kLanes;

Constant *makeVec4Const(LLVMContext &Ctx,
                        const std::array<std::uint64_t, kLanes> &vals) {
    Type *I64 = Type::getInt64Ty(Ctx);
    return ConstantVector::get({
        ConstantInt::get(I64, vals[0]),
        ConstantInt::get(I64, vals[1]),
        ConstantInt::get(I64, vals[2]),
        ConstantInt::get(I64, vals[3]),
    });
}

Constant *makeVec4Splat(LLVMContext &Ctx, std::uint64_t val) {
    return makeVec4Const(Ctx, {val, val, val, val});
}

Value *splatScalarToV4(IRBuilder<NoFolder> &B, Value *V64) {
    auto *V4I64 = FixedVectorType::get(Type::getInt64Ty(B.getContext()), 4);
    Type *I32 = Type::getInt32Ty(B.getContext());
    Value *Ins = B.CreateInsertElement(PoisonValue::get(V4I64), V64,
                                       ConstantInt::get(I32, 0), "rns.splat0");
    return B.CreateShuffleVector(Ins, PoisonValue::get(V4I64),
                                 ArrayRef<int>{0, 0, 0, 0}, "rns.splat");
}

// Vectorized 4-lane exact Barrett reduction: (u mod m) for u < 2^35.
Value *emitBarrettModV4(IRBuilder<NoFolder> &B, Value *U, Value *MVec,
                        Value *MuVec) {
    LLVMContext &Ctx = B.getContext();
    Constant *ShiftVec = makeVec4Splat(Ctx, kBarrettShift);
    Value *Prod = B.CreateMul(U, MuVec, "rns.bmul");
    Value *Q = B.CreateLShr(Prod, ShiftVec, "rns.bq");
    Value *QM = B.CreateMul(Q, MVec, "rns.bqm");
    Value *R = B.CreateSub(U, QM, "rns.br");
    Value *Ge = B.CreateICmpUGE(R, MVec, "rns.bge");
    Value *Sub = B.CreateSub(R, MVec, "rns.bsub");
    return B.CreateSelect(Ge, Sub, R, "rns.bmod");
}

// Scalar exact Barrett reduction: (u mod m) for u < 2^35.
Value *emitBarrettModScalar(IRBuilder<NoFolder> &B, Value *U, std::uint64_t m,
                            std::uint64_t mu) {
    Type *I64 = Type::getInt64Ty(B.getContext());
    Value *MC = ConstantInt::get(I64, m);
    Value *MuC = ConstantInt::get(I64, mu);
    Value *Q = B.CreateLShr(B.CreateMul(U, MuC, "rns.sbmul"),
                            ConstantInt::get(I64, kBarrettShift), "rns.sbq");
    Value *R = B.CreateSub(U, B.CreateMul(Q, MC, "rns.sbqm"), "rns.sbr");
    Value *Ge = B.CreateICmpUGE(R, MC, "rns.sbge");
    return B.CreateSelect(Ge, B.CreateSub(R, MC, "rns.sbsub"), R, "rns.sbmod");
}

// Emit branchless Garner mixed-radix CRT reconstruction from 4 unblinded
// residues (r0, r1, r2, r3) into a 64-bit unsigned integer X < min(M, 2^64).
Value *emitGarnerReconstruct(IRBuilder<NoFolder> &B,
                             const std::array<Value *, kLanes> &r,
                             const Basis &basis) {
    Type *I64 = Type::getInt64Ty(B.getContext());

    Value *v0 = r[0];

    // v1 = ((r1 + m1 - (v0 mod m1)) * inv[0][1]) mod m1
    Value *v0_m1 = emitBarrettModScalar(B, v0, basis.m[1], basis.mu[1]);
    Value *t1 = B.CreateSub(
        B.CreateAdd(r[1], ConstantInt::get(I64, basis.m[1])), v0_m1);
    Value *v1 = emitBarrettModScalar(
        B, B.CreateMul(t1, ConstantInt::get(I64, basis.inv[0][1])), basis.m[1],
        basis.mu[1]);

    // v2 = ((((r2 + m2 - (v0 mod m2)) * inv[0][2]) mod m2 + m2 - (v1 mod m2)) * inv[1][2]) mod m2
    Value *v0_m2 = emitBarrettModScalar(B, v0, basis.m[2], basis.mu[2]);
    Value *t2a = emitBarrettModScalar(
        B,
        B.CreateMul(B.CreateSub(
                        B.CreateAdd(r[2], ConstantInt::get(I64, basis.m[2])),
                        v0_m2),
                    ConstantInt::get(I64, basis.inv[0][2])),
        basis.m[2], basis.mu[2]);
    Value *v1_m2 = emitBarrettModScalar(B, v1, basis.m[2], basis.mu[2]);
    Value *t2b =
        B.CreateSub(B.CreateAdd(t2a, ConstantInt::get(I64, basis.m[2])), v1_m2);
    Value *v2 = emitBarrettModScalar(
        B, B.CreateMul(t2b, ConstantInt::get(I64, basis.inv[1][2])), basis.m[2],
        basis.mu[2]);

    // v3 = (((((r3 + m3 - (v0 mod m3)) * inv[0][3]) mod m3 + m3 - (v1 mod m3)) * inv[1][3]) mod m3
    //        + m3 - (v2 mod m3)) * inv[2][3] mod m3
    Value *v0_m3 = emitBarrettModScalar(B, v0, basis.m[3], basis.mu[3]);
    Value *t3a = emitBarrettModScalar(
        B,
        B.CreateMul(B.CreateSub(
                        B.CreateAdd(r[3], ConstantInt::get(I64, basis.m[3])),
                        v0_m3),
                    ConstantInt::get(I64, basis.inv[0][3])),
        basis.m[3], basis.mu[3]);
    Value *v1_m3 = emitBarrettModScalar(B, v1, basis.m[3], basis.mu[3]);
    Value *t3b = emitBarrettModScalar(
        B,
        B.CreateMul(B.CreateSub(
                        B.CreateAdd(t3a, ConstantInt::get(I64, basis.m[3])),
                        v1_m3),
                    ConstantInt::get(I64, basis.inv[1][3])),
        basis.m[3], basis.mu[3]);
    Value *v2_m3 = emitBarrettModScalar(B, v2, basis.m[3], basis.mu[3]);
    Value *t3c =
        B.CreateSub(B.CreateAdd(t3b, ConstantInt::get(I64, basis.m[3])), v2_m3);
    Value *v3 = emitBarrettModScalar(
        B, B.CreateMul(t3c, ConstantInt::get(I64, basis.inv[2][3])), basis.m[3],
        basis.mu[3]);

    // X = v0 + m0 * (v1 + m1 * (v2 + m2 * v3))
    Value *acc = B.CreateAdd(
        v2, B.CreateMul(ConstantInt::get(I64, basis.m[2]), v3), "rns.g2");
    acc = B.CreateAdd(
        v1, B.CreateMul(ConstantInt::get(I64, basis.m[1]), acc), "rns.g1");
    return B.CreateAdd(
        v0, B.CreateMul(ConstantInt::get(I64, basis.m[0]), acc), "rns.crt");
}

// Compute exact 64-bit RNS result for unsigned inputs `a64`, `b64` < 2^width
// (width <= 32):
//   Add -> exact (a64 + b64)
//   Sub -> exact (a64 + 2^width - b64)
//   Mul -> exact (a64 * b64)
Value *emitRnsExact64(IRBuilder<NoFolder> &B, Instruction::BinaryOps opc,
                      Value *a64, Value *b64, unsigned width,
                      const RnsArithmeticParams &params, ir::IRRandom &rng) {
    LLVMContext &Ctx = B.getContext();
    Type *I32 = Type::getInt32Ty(Ctx);
    Type *I64 = Type::getInt64Ty(Ctx);

    const bool useMedium = (width > 16);
    const Basis basis =
        core::rns::randomBasis(rng.engine(), useMedium, params.affine_blinding);

    // Prepare homomorphic blinding parameters per lane so plaintext residues
    // never appear between lifting and Garner reconstruction.
    std::array<std::uint64_t, kLanes> blindA1{1, 1, 1, 1};
    std::array<std::uint64_t, kLanes> blindA2{1, 1, 1, 1};
    std::array<std::uint64_t, kLanes> blindB1{0, 0, 0, 0};
    std::array<std::uint64_t, kLanes> blindB2{0, 0, 0, 0};
    std::array<std::uint64_t, kLanes> unblindAInv{1, 1, 1, 1};
    std::array<std::uint64_t, kLanes> unblindB{0, 0, 0, 0};
    std::array<std::uint64_t, kLanes> subBiasTerm{0, 0, 0, 0};

    const std::uint64_t bias = std::uint64_t{1} << width;
    for (unsigned i = 0; i < kLanes; ++i) {
        const std::uint64_t m = basis.m[i];
        const std::uint64_t biasMod = bias % m;
        if (params.affine_blinding) {
            if (opc == Instruction::Mul) {
                // Multiplicative per-lane blind: r1' = a1*r1, r2' = a2*r2,
                // product = (a1*a2)*(r1*r2) mod m.
                blindA1[i] = basis.blindA[i];
                blindA2[i] = 1u + (rng.next() % (m - 1u));
                const std::uint64_t a2Inv =
                    core::rns::modInverse(blindA2[i], m);
                unblindAInv[i] = (basis.blindAInv[i] * a2Inv) % m;
                unblindB[i] = 0;
            } else if (opc == Instruction::Add) {
                // Affine per-lane blind: r1' = a*r1 + b1, r2' = a*r2 + b2,
                // sum = a*(r1 + r2) + (b1 + b2) mod m.
                blindA1[i] = basis.blindA[i];
                blindA2[i] = basis.blindA[i];
                blindB1[i] = basis.blindB[i];
                blindB2[i] = rng.next() % m;
                unblindAInv[i] = basis.blindAInv[i];
                unblindB[i] = (blindB1[i] + blindB2[i]) % m;
            } else {
                // Shifted subtraction:
                // r1' + ((a*bias + b2) mod m) + m - r2'
                //   == a*(r1 + bias - r2) + b1 (mod m).
                blindA1[i] = basis.blindA[i];
                blindA2[i] = basis.blindA[i];
                blindB1[i] = basis.blindB[i];
                blindB2[i] = rng.next() % m;
                subBiasTerm[i] = ((blindA1[i] * biasMod) + blindB2[i]) % m;
                unblindAInv[i] = basis.blindAInv[i];
                unblindB[i] = blindB1[i];
            }
        } else {
            subBiasTerm[i] = biasMod;
        }
    }

    std::array<Value *, kLanes> unblinded{};

    if (params.use_simd) {
        Constant *MVec = makeVec4Const(Ctx, basis.m);
        Constant *MuVec = makeVec4Const(Ctx, basis.mu);

        Value *RA = emitBarrettModV4(B, splatScalarToV4(B, a64), MVec, MuVec);
        Value *RB = emitBarrettModV4(B, splatScalarToV4(B, b64), MVec, MuVec);

        if (params.affine_blinding) {
            RA = emitBarrettModV4(
                B,
                B.CreateAdd(B.CreateMul(RA, makeVec4Const(Ctx, blindA1)),
                            makeVec4Const(Ctx, blindB1)),
                MVec, MuVec);
            RB = emitBarrettModV4(
                B,
                B.CreateAdd(B.CreateMul(RB, makeVec4Const(Ctx, blindA2)),
                            makeVec4Const(Ctx, blindB2)),
                MVec, MuVec);
        }

        Value *RC = nullptr;
        if (opc == Instruction::Add) {
            Value *Sum = B.CreateAdd(RA, RB, "rns.vadd");
            Value *Ge = B.CreateICmpUGE(Sum, MVec);
            RC = B.CreateSelect(Ge, B.CreateSub(Sum, MVec), Sum, "rns.vaddm");
        } else if (opc == Instruction::Sub) {
            Value *Shifted = B.CreateAdd(RA, makeVec4Const(Ctx, subBiasTerm));
            Value *Pos = B.CreateSub(B.CreateAdd(Shifted, MVec), RB);
            RC = emitBarrettModV4(B, Pos, MVec, MuVec);
        } else {
            RC = emitBarrettModV4(B, B.CreateMul(RA, RB, "rns.vmul"), MVec,
                                  MuVec);
        }

        if (params.affine_blinding) {
            Value *SubB =
                B.CreateSub(B.CreateAdd(RC, MVec), makeVec4Const(Ctx, unblindB));
            RC = emitBarrettModV4(
                B, B.CreateMul(SubB, makeVec4Const(Ctx, unblindAInv)), MVec,
                MuVec);
        }

        for (unsigned i = 0; i < kLanes; ++i) {
            unblinded[i] = B.CreateExtractElement(
                RC, ConstantInt::get(I32, i), "rns.lane");
        }
    } else {
        for (unsigned i = 0; i < kLanes; ++i) {
            const std::uint64_t m = basis.m[i];
            const std::uint64_t mu = basis.mu[i];
            Value *RA = emitBarrettModScalar(B, a64, m, mu);
            Value *RB = emitBarrettModScalar(B, b64, m, mu);

            if (params.affine_blinding) {
                RA = emitBarrettModScalar(
                    B,
                    B.CreateAdd(B.CreateMul(RA, ConstantInt::get(I64, blindA1[i])),
                                ConstantInt::get(I64, blindB1[i])),
                    m, mu);
                RB = emitBarrettModScalar(
                    B,
                    B.CreateAdd(B.CreateMul(RB, ConstantInt::get(I64, blindA2[i])),
                                ConstantInt::get(I64, blindB2[i])),
                    m, mu);
            }

            Value *RC = nullptr;
            if (opc == Instruction::Add) {
                Value *S = B.CreateAdd(RA, RB);
                Value *MC = ConstantInt::get(I64, m);
                RC = B.CreateSelect(B.CreateICmpUGE(S, MC), B.CreateSub(S, MC),
                                    S);
            } else if (opc == Instruction::Sub) {
                Value *Pos = B.CreateSub(
                    B.CreateAdd(
                        B.CreateAdd(RA, ConstantInt::get(I64, subBiasTerm[i])),
                        ConstantInt::get(I64, m)),
                    RB);
                RC = emitBarrettModScalar(B, Pos, m, mu);
            } else {
                RC = emitBarrettModScalar(B, B.CreateMul(RA, RB), m, mu);
            }

            if (params.affine_blinding) {
                Value *SubB = B.CreateSub(
                    B.CreateAdd(RC, ConstantInt::get(I64, m)),
                    ConstantInt::get(I64, unblindB[i]));
                RC = emitBarrettModScalar(
                    B, B.CreateMul(SubB, ConstantInt::get(I64, unblindAInv[i])),
                    m, mu);
            }
            unblinded[i] = RC;
        }
    }

    return emitGarnerReconstruct(B, unblinded, basis);
}

Value *emitRnsBinaryOp(IRBuilder<NoFolder> &B, BinaryOperator *BO,
                       const RnsArithmeticParams &params, ir::IRRandom &rng) {
    Type *I64 = Type::getInt64Ty(B.getContext());
    auto *IT = cast<IntegerType>(BO->getType());
    const unsigned width = IT->getBitWidth();
    Value *LHS = BO->getOperand(0);
    Value *RHS = BO->getOperand(1);
    const Instruction::BinaryOps opc = BO->getOpcode();

    if (width <= 32) {
        Value *A64 = B.CreateZExt(LHS, I64, "rns.a64");
        Value *B64 = B.CreateZExt(RHS, I64, "rns.b64");
        Value *Res64 = emitRnsExact64(B, opc, A64, B64, width, params, rng);
        return B.CreateTrunc(Res64, IT, "rns.out");
    }

    // Exact 64-bit wrapping add/sub/mul via 32-bit limbs in 64-bit RNS space
    // (zero i128, zero divisions).
    Value *Mask32 = ConstantInt::get(I64, 0xFFFFFFFFULL);
    Value *Sh32 = ConstantInt::get(I64, 32);
    Value *ALo = B.CreateAnd(LHS, Mask32, "rns.alo");
    Value *AHi = B.CreateLShr(LHS, Sh32, "rns.ahi");
    Value *BLo = B.CreateAnd(RHS, Mask32, "rns.blo");
    Value *BHi = B.CreateLShr(RHS, Sh32, "rns.bhi");

    if (opc == Instruction::Add) {
        Value *LoSum =
            emitRnsExact64(B, Instruction::Add, ALo, BLo, 32, params, rng);
        Value *Carry = B.CreateLShr(LoSum, Sh32, "rns.carry");
        Value *HiSum = B.CreateAdd(
            emitRnsExact64(B, Instruction::Add, AHi, BHi, 32, params, rng),
            Carry, "rns.hisum");
        return B.CreateOr(B.CreateAnd(LoSum, Mask32),
                          B.CreateShl(HiSum, Sh32), "rns.add64");
    }

    if (opc == Instruction::Sub) {
        // LoDiff = ALo + 2^32 - BLo: bit 32 is 1 iff no borrow, 0 iff borrow.
        Value *LoDiff =
            emitRnsExact64(B, Instruction::Sub, ALo, BLo, 32, params, rng);
        Value *NoBorrow = B.CreateLShr(LoDiff, Sh32, "rns.nb");
        Value *Borrow =
            B.CreateSub(ConstantInt::get(I64, 1), NoBorrow, "rns.borrow");
        Value *HiDiff = B.CreateSub(
            emitRnsExact64(B, Instruction::Sub, AHi, BHi, 32, params, rng),
            Borrow, "rns.hidiff");
        return B.CreateOr(B.CreateAnd(LoDiff, Mask32),
                          B.CreateShl(HiDiff, Sh32), "rns.sub64");
    }

    // Mul: (ALo*BLo) + ((ALo*BHi + AHi*BLo) << 32) mod 2^64.
    Value *Pll = emitRnsExact64(B, Instruction::Mul, ALo, BLo, 32, params, rng);
    Value *Plh = emitRnsExact64(B, Instruction::Mul, ALo, BHi, 32, params, rng);
    Value *Phl = emitRnsExact64(B, Instruction::Mul, AHi, BLo, 32, params, rng);
    Value *Cross = B.CreateShl(B.CreateAdd(Plh, Phl), Sh32, "rns.cross");
    return B.CreateAdd(Pll, Cross, "rns.mul64");
}

bool isEligibleRnsOp(const BinaryOperator &BO) {
    const Instruction::BinaryOps opc = BO.getOpcode();
    if (opc != Instruction::Add && opc != Instruction::Sub &&
        opc != Instruction::Mul)
        return false;
    auto *IT = dyn_cast<IntegerType>(BO.getType());
    if (!IT)
        return false;
    const unsigned w = IT->getBitWidth();
    if (w != 8 && w != 16 && w != 32 && w != 64)
        return false;
    if (isa<UndefValue>(BO.getOperand(0)) || isa<UndefValue>(BO.getOperand(1)))
        return false;
    return true;
}

} // namespace

bool rnsArithmeticFunction(Function &F, const RnsArithmeticParams &params,
                           ir::IRRandom &rng) {
    if (params.probability == 0 || params.max_ops == 0)
        return false;
    if (F.isDeclaration() || F.isIntrinsic())
        return false;
    if (F.getName().starts_with("morok.") || F.getName().starts_with("llvm."))
        return false;
    if (F.hasFnAttribute(Attribute::Naked) ||
        F.hasFnAttribute(Attribute::OptimizeNone))
        return false;

    SmallVector<BinaryOperator *, 32> Worklist;
    for (BasicBlock &BB : F) {
        if (BB.isEHPad())
            continue;
        for (Instruction &I : BB) {
            if (auto *BO = dyn_cast<BinaryOperator>(&I)) {
                if (isEligibleRnsOp(*BO) && rng.chance(params.probability)) {
                    Worklist.push_back(BO);
                    if (Worklist.size() >= params.max_ops)
                        break;
                }
            }
        }
        if (Worklist.size() >= params.max_ops)
            break;
    }

    if (Worklist.empty())
        return false;

    for (BinaryOperator *BO : Worklist) {
        IRBuilder<NoFolder> B(BO);
        B.SetCurrentDebugLocation(BO->getDebugLoc());
        Value *Replacement = emitRnsBinaryOp(B, BO, params, rng);
        BO->replaceAllUsesWith(Replacement);
        BO->eraseFromParent();
    }

    return true;
}

bool rnsArithmeticModule(Module &M, const RnsArithmeticParams &params,
                         ir::IRRandom &rng) {
    bool changed = false;
    for (Function &F : M)
        changed |= rnsArithmeticFunction(F, params, rng);
    return changed;
}

PreservedAnalyses RnsArithmeticPass::run(Function &F,
                                         FunctionAnalysisManager &) {
    ir::IRRandom rng(engine_);
    return rnsArithmeticFunction(F, params_, rng) ? PreservedAnalyses::none()
                                                  : PreservedAnalyses::all();
}

} // namespace morok::passes
