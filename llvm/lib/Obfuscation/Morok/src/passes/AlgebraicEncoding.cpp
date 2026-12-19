// SPDX-License-Identifier: MIT
//
// Morok — modular LLVM IR obfuscator.
//
// morok/passes/AlgebraicEncoding.cpp

#include "morok/passes/AlgebraicEncoding.hpp"

#include "morok/core/MatrixRing.hpp"
#include "morok/core/PermPoly.hpp"

#include "llvm/ADT/SmallPtrSet.h"
#include "llvm/ADT/SmallVector.h"
#include "llvm/IR/Constants.h"
#include "llvm/IR/DerivedTypes.h"
#include "llvm/IR/Function.h"
#include "llvm/IR/IRBuilder.h"
#include "llvm/IR/Instructions.h"
#include "llvm/IR/Module.h"
#include "llvm/IR/NoFolder.h"

#include <cstdint>

using namespace llvm;

namespace morok::passes {

namespace {

using core::matring::Conjugator;
using core::matring::Mat2;
using core::permpoly::PapCodec;
using core::permpoly::PermPolyPair;
using core::permpoly::Poly4;

bool isSupportedWidth(unsigned bits) {
    return bits == 8 || bits == 16 || bits == 32 || bits == 64;
}

// Emit Horner evaluation of a degree-<=4 polynomial over Z/2^bitsZ:
//   (((c4*x + c3)*x + c2)*x + c1)*x + c0.
Value *emitPoly4(IRBuilder<NoFolder> &B, const Poly4 &P, Value *X,
                 const Twine &Prefix = "alg.p") {
    auto *IT = cast<IntegerType>(X->getType());
    const std::uint64_t mask = core::permpoly::widthMask(IT->getBitWidth());

    int topDeg = 4;
    while (topDeg > 0 && (P.c[static_cast<unsigned>(topDeg)] & mask) == 0)
        --topDeg;

    Value *Acc = ConstantInt::get(IT, P.c[static_cast<unsigned>(topDeg)] & mask);
    for (int d = topDeg - 1; d >= 0; --d) {
        Acc = B.CreateMul(Acc, X, Prefix + ".m");
        const std::uint64_t coeff = P.c[static_cast<unsigned>(d)] & mask;
        if (coeff != 0)
            Acc = B.CreateAdd(Acc, ConstantInt::get(IT, coeff), Prefix + ".a");
    }
    return Acc;
}

Value *emitPapEncode(IRBuilder<NoFolder> &B, const PapCodec &pap, Value *X) {
    auto *IT = cast<IntegerType>(X->getType());
    const std::uint64_t mask = core::permpoly::widthMask(IT->getBitWidth());
    Value *Y1 = emitPoly4(B, pap.p1.fwd, X, "alg.pap.e1");
    Value *Xm = B.CreateXor(Y1, ConstantInt::get(IT, pap.xorMask & mask),
                            "alg.pap.ex");
    return emitPoly4(B, pap.p2.fwd, Xm, "alg.pap.e2");
}

Value *emitPapDecode(IRBuilder<NoFolder> &B, const PapCodec &pap, Value *Y) {
    auto *IT = cast<IntegerType>(Y->getType());
    const std::uint64_t mask = core::permpoly::widthMask(IT->getBitWidth());
    Value *Y1 = emitPoly4(B, pap.p2.inv, Y, "alg.pap.d2");
    Value *Xm = B.CreateXor(Y1, ConstantInt::get(IT, pap.xorMask & mask),
                            "alg.pap.dx");
    return emitPoly4(B, pap.p1.inv, Xm, "alg.pap.d1");
}

// ---------------------------------------------------------------------------
// 1. Rivest Permutation-Polynomial Loop IV Conjugation
// ---------------------------------------------------------------------------

struct CanonicalLoopIV {
    PHINode *phi = nullptr;
    unsigned initIdx = 0;
    unsigned latchIdx = 1;
    BinaryOperator *stepBO = nullptr;
    std::uint64_t addStep = 0; // normalized additive step mod 2^w
};

bool matchCanonicalLoopIV(PHINode &PN, CanonicalLoopIV &Out) {
    if (PN.getNumIncomingValues() != 2)
        return false;
    auto *IT = dyn_cast<IntegerType>(PN.getType());
    if (!IT || !isSupportedWidth(IT->getBitWidth()))
        return false;
    BasicBlock *HeaderBB = PN.getParent();
    if (!HeaderBB || HeaderBB->isEHPad() || HeaderBB->isLandingPad())
        return false;

    for (unsigned latchIdx = 0; latchIdx < 2; ++latchIdx) {
        const unsigned initIdx = 1u - latchIdx;
        Value *StepV = PN.getIncomingValue(latchIdx);
        Value *InitV = PN.getIncomingValue(initIdx);
        BasicBlock *InitBB = PN.getIncomingBlock(initIdx);
        BasicBlock *LatchBB = PN.getIncomingBlock(latchIdx);

        if (InitBB == HeaderBB)
            continue;
        if (isa<UndefValue>(InitV))
            continue;

        // Ensure InitBB has a safe insertion point if InitV isn't constant.
        if (!isa<ConstantInt>(InitV)) {
            Instruction *InitTerm = InitBB->getTerminator();
            if (!InitTerm ||
                (!isa<UncondBrInst>(InitTerm) && !isa<CondBrInst>(InitTerm) &&
                 !isa<SwitchInst>(InitTerm)))
                continue;
        }

        auto *StepBO = dyn_cast<BinaryOperator>(StepV);
        if (!StepBO)
            continue;
        if (StepBO->getOpcode() != Instruction::Add &&
            StepBO->getOpcode() != Instruction::Sub)
            continue;
        // Require StepBO to live in LatchBB or HeaderBB (guarantees EncPN
        // dominates StepBO and avoids cross-CFG surprises).
        if (StepBO->getParent() != LatchBB && StepBO->getParent() != HeaderBB)
            continue;

        ConstantInt *StepCI = nullptr;
        bool isSub = (StepBO->getOpcode() == Instruction::Sub);
        if (StepBO->getOperand(0) == &PN) {
            StepCI = dyn_cast<ConstantInt>(StepBO->getOperand(1));
        } else if (!isSub && StepBO->getOperand(1) == &PN) {
            StepCI = dyn_cast<ConstantInt>(StepBO->getOperand(0));
        }
        if (!StepCI)
            continue;

        const std::uint64_t rawStep = StepCI->getZExtValue();
        const std::uint64_t mask = core::permpoly::widthMask(IT->getBitWidth());
        const std::uint64_t normStep =
            isSub ? ((0ULL - rawStep) & mask) : (rawStep & mask);
        if (normStep == 0)
            continue;

        Out.phi = &PN;
        Out.initIdx = initIdx;
        Out.latchIdx = latchIdx;
        Out.stepBO = StepBO;
        Out.addStep = normStep;
        return true;
    }
    return false;
}

// Rewrite equality comparisons (`icmp eq/ne Val, Const`) directly in encoded
// polynomial space (`icmp eq/ne EncVal, P(Const)`), returning true if any
// non-rewritten uses remain.
bool rewriteEqComparisonsInEncodedSpace(Value *OrigVal, Value *EncVal,
                                        const PermPolyPair &pair,
                                        const Instruction *SkipUser) {
    auto *IT = cast<IntegerType>(OrigVal->getType());
    SmallVector<ICmpInst *, 4> EqCmps;
    bool hasOtherUses = false;

    for (User *U : OrigVal->users()) {
        if (U == SkipUser)
            continue;
        if (auto *IC = dyn_cast<ICmpInst>(U)) {
            if (IC->isEquality()) {
                Value *Op0 = IC->getOperand(0);
                Value *Op1 = IC->getOperand(1);
                if ((Op0 == OrigVal && isa<ConstantInt>(Op1)) ||
                    (Op1 == OrigVal && isa<ConstantInt>(Op0))) {
                    EqCmps.push_back(IC);
                    continue;
                }
            }
        }
        hasOtherUses = true;
    }

    for (ICmpInst *IC : EqCmps) {
        const unsigned valOpIdx = (IC->getOperand(0) == OrigVal) ? 0u : 1u;
        const unsigned constOpIdx = 1u - valOpIdx;
        auto *CI = cast<ConstantInt>(IC->getOperand(constOpIdx));
        const std::uint64_t encBound = pair.fwd.eval(CI->getZExtValue());
        IC->setOperand(valOpIdx, EncVal);
        IC->setOperand(constOpIdx, ConstantInt::get(IT, encBound));
    }

    return hasOtherUses;
}

bool encodeLoopIV(const CanonicalLoopIV &IV, ir::IRRandom &rng,
                  SmallPtrSetImpl<Instruction *> &Touched) {
    PHINode *OrigPN = IV.phi;
    BinaryOperator *OrigStep = IV.stepBO;
    auto *IT = cast<IntegerType>(OrigPN->getType());
    const unsigned bits = IT->getBitWidth();

    const PermPolyPair pair = core::permpoly::randomPair(rng.engine(), bits);
    const Poly4 stepPoly =
        core::permpoly::conjugatedAddStep(pair, IV.addStep);

    BasicBlock *HeaderBB = OrigPN->getParent();
    BasicBlock *InitBB = OrigPN->getIncomingBlock(IV.initIdx);
    BasicBlock *LatchBB = OrigPN->getIncomingBlock(IV.latchIdx);
    Value *OrigInit = OrigPN->getIncomingValue(IV.initIdx);

    // Compute encoded initial value in InitBB (or compile-time constant).
    Value *EncInit = nullptr;
    if (auto *InitCI = dyn_cast<ConstantInt>(OrigInit)) {
        EncInit = ConstantInt::get(IT, pair.fwd.eval(InitCI->getZExtValue()));
    } else {
        IRBuilder<NoFolder> IB(InitBB->getTerminator());
        EncInit = emitPoly4(IB, pair.fwd, OrigInit, "alg.iv.init");
    }

    // Create encoded induction PHI at the top of HeaderBB.
    PHINode *EncPN =
        PHINode::Create(IT, 2, "alg.iv.enc", &HeaderBB->front());
    EncPN->setDebugLoc(OrigPN->getDebugLoc());

    // Emit conjugated degree-4 polynomial step directly in encoded space.
    IRBuilder<NoFolder> SB(OrigStep);
    SB.SetCurrentDebugLocation(OrigStep->getDebugLoc());
    Value *EncStep = emitPoly4(SB, stepPoly, EncPN, "alg.iv.step");

    EncPN->addIncoming(EncInit, InitBB);
    EncPN->addIncoming(EncStep, LatchBB);

    // Rewrite constant eq/ne comparisons on OrigPN and OrigStep directly in
    // encoded space; decode only if non-equality uses remain.
    const bool needDecodePN =
        rewriteEqComparisonsInEncodedSpace(OrigPN, EncPN, pair, OrigStep);
    if (needDecodePN) {
        IRBuilder<NoFolder> DB(HeaderBB, HeaderBB->getFirstNonPHIIt());
        DB.SetCurrentDebugLocation(OrigPN->getDebugLoc());
        Value *DecPN = emitPoly4(DB, pair.inv, EncPN, "alg.iv.dec");
        OrigPN->replaceUsesWithIf(DecPN, [&](Use &U) {
            return U.getUser() != OrigStep;
        });
    }

    const bool needDecodeStep =
        rewriteEqComparisonsInEncodedSpace(OrigStep, EncStep, pair, OrigPN);
    if (needDecodeStep) {
        IRBuilder<NoFolder> DB(OrigStep);
        DB.SetCurrentDebugLocation(OrigStep->getDebugLoc());
        Value *DecStep = emitPoly4(DB, pair.inv, EncStep, "alg.iv.sdec");
        OrigStep->replaceUsesWithIf(DecStep, [&](Use &U) {
            return U.getUser() != OrigPN;
        });
    }

    Touched.insert(OrigStep);
    OrigPN->replaceAllUsesWith(PoisonValue::get(IT));
    OrigPN->eraseFromParent();
    OrigStep->eraseFromParent();
    return true;
}

// ---------------------------------------------------------------------------
// 2. Non-Abelian GL_2(Z/2^wZ) Matrix-Ring Conjugation
// ---------------------------------------------------------------------------

struct IRMat2 {
    Value *m00 = nullptr;
    Value *m01 = nullptr;
    Value *m10 = nullptr;
    Value *m11 = nullptr;
};

IRMat2 constToIRMat(IntegerType *IT, const Mat2 &M) {
    const std::uint64_t mask = core::permpoly::widthMask(IT->getBitWidth());
    return {
        ConstantInt::get(IT, M.m00 & mask),
        ConstantInt::get(IT, M.m01 & mask),
        ConstantInt::get(IT, M.m10 & mask),
        ConstantInt::get(IT, M.m11 & mask),
    };
}

IRMat2 emitMatAdd(IRBuilder<NoFolder> &B, const IRMat2 &A, const IRMat2 &C) {
    return {
        B.CreateAdd(A.m00, C.m00, "mr.a00"),
        B.CreateAdd(A.m01, C.m01, "mr.a01"),
        B.CreateAdd(A.m10, C.m10, "mr.a10"),
        B.CreateAdd(A.m11, C.m11, "mr.a11"),
    };
}

IRMat2 emitMatSub(IRBuilder<NoFolder> &B, const IRMat2 &A, const IRMat2 &C) {
    return {
        B.CreateSub(A.m00, C.m00, "mr.s00"),
        B.CreateSub(A.m01, C.m01, "mr.s01"),
        B.CreateSub(A.m10, C.m10, "mr.s10"),
        B.CreateSub(A.m11, C.m11, "mr.s11"),
    };
}

IRMat2 emitMatMul(IRBuilder<NoFolder> &B, const IRMat2 &A, const IRMat2 &C) {
    return {
        B.CreateAdd(B.CreateMul(A.m00, C.m00), B.CreateMul(A.m01, C.m10),
                    "mr.m00"),
        B.CreateAdd(B.CreateMul(A.m00, C.m01), B.CreateMul(A.m01, C.m11),
                    "mr.m01"),
        B.CreateAdd(B.CreateMul(A.m10, C.m00), B.CreateMul(A.m11, C.m10),
                    "mr.m10"),
        B.CreateAdd(B.CreateMul(A.m10, C.m01), B.CreateMul(A.m11, C.m11),
                    "mr.m11"),
    };
}

// Compute U = A * [[x, r], [0, y]] * AInv directly in M_2(Z/2^wZ).
IRMat2 emitConjugateUpperTri(IRBuilder<NoFolder> &B, const IRMat2 &A,
                             const IRMat2 &AInv, Value *X, Value *Y, Value *R) {
    // T = A * [[x, r], [0, y]] = [[a00*x, a00*r + a01*y], [a10*x, a10*r + a11*y]]
    IRMat2 T{
        B.CreateMul(A.m00, X, "mr.t00"),
        B.CreateAdd(B.CreateMul(A.m00, R), B.CreateMul(A.m01, Y), "mr.t01"),
        B.CreateMul(A.m10, X, "mr.t10"),
        B.CreateAdd(B.CreateMul(A.m10, R), B.CreateMul(A.m11, Y), "mr.t11"),
    };
    return emitMatMul(B, T, AInv);
}

// Extract (AInv * U * A)_00 directly:
//   (AInv * U)_00 = i00*u00 + i01*u10
//   (AInv * U)_01 = i00*u01 + i01*u11
//   out_00 = (AInv * U)_00 * a00 + (AInv * U)_01 * a10.
Value *emitDeconjugate00(IRBuilder<NoFolder> &B, const IRMat2 &A,
                         const IRMat2 &AInv, const IRMat2 &U) {
    Value *Row0_0 =
        B.CreateAdd(B.CreateMul(AInv.m00, U.m00), B.CreateMul(AInv.m01, U.m10),
                    "mr.d00");
    Value *Row0_1 =
        B.CreateAdd(B.CreateMul(AInv.m00, U.m01), B.CreateMul(AInv.m01, U.m11),
                    "mr.d01");
    return B.CreateAdd(B.CreateMul(Row0_0, A.m00), B.CreateMul(Row0_1, A.m10),
                       "mr.out");
}

Value *emitMatrixRingOp(IRBuilder<NoFolder> &B, BinaryOperator *BO,
                        Value *Companion, ir::IRRandom &rng) {
    auto *IT = cast<IntegerType>(BO->getType());
    const unsigned bits = IT->getBitWidth();
    const std::uint64_t mask = core::permpoly::widthMask(bits);

    const Conjugator conj = core::matring::randomConjugator(rng.engine(), bits);
    const IRMat2 A = constToIRMat(IT, conj.A);
    const IRMat2 AInv = constToIRMat(IT, conj.AInv);

    Value *X1 = BO->getOperand(0);
    Value *X2 = BO->getOperand(1);
    Value *Y1 = Companion ? Companion
                          : ConstantInt::get(IT, (rng.next() | 1ULL) & mask);
    Value *Y2 = ConstantInt::get(IT, (rng.next() | 1ULL) & mask);
    Value *R1 = B.CreateXor(X1, ConstantInt::get(IT, rng.next() & mask),
                            "mr.r1");
    Value *R2 = B.CreateXor(X2, ConstantInt::get(IT, rng.next() & mask),
                            "mr.r2");

    const IRMat2 U1 = emitConjugateUpperTri(B, A, AInv, X1, Y1, R1);
    const IRMat2 U2 = emitConjugateUpperTri(B, A, AInv, X2, Y2, R2);

    IRMat2 UOut;
    if (BO->getOpcode() == Instruction::Add)
        UOut = emitMatAdd(B, U1, U2);
    else if (BO->getOpcode() == Instruction::Sub)
        UOut = emitMatSub(B, U1, U2);
    else
        UOut = emitMatMul(B, U1, U2);

    return emitDeconjugate00(B, A, AInv, UOut);
}

// ---------------------------------------------------------------------------
// 3. PAP / Conjugated-Step SSA Encoding
// ---------------------------------------------------------------------------

Value *emitPapOrConjugatedStepOp(IRBuilder<NoFolder> &B, BinaryOperator *BO,
                                 ir::IRRandom &rng) {
    auto *IT = cast<IntegerType>(BO->getType());
    const unsigned bits = IT->getBitWidth();
    const std::uint64_t mask = core::permpoly::widthMask(bits);
    Value *LHS = BO->getOperand(0);
    Value *RHS = BO->getOperand(1);
    const Instruction::BinaryOps opc = BO->getOpcode();

    // If Add/Sub with a constant RHS (or Add with constant LHS), evaluate the
    // constant step homomorphically inside Rivest permutation-polynomial space:
    //   y = P(x), y' = T_step(y), out = P^{-1}(y') == x +/- step.
    if (opc == Instruction::Add || opc == Instruction::Sub) {
        Value *Var = nullptr;
        ConstantInt *CI = nullptr;
        if (auto *C1 = dyn_cast<ConstantInt>(RHS)) {
            Var = LHS;
            CI = C1;
        } else if (opc == Instruction::Add) {
            if (auto *C0 = dyn_cast<ConstantInt>(LHS)) {
                Var = RHS;
                CI = C0;
            }
        }
        if (Var && CI) {
            const std::uint64_t raw = CI->getZExtValue() & mask;
            const std::uint64_t step =
                (opc == Instruction::Sub) ? ((0ULL - raw) & mask) : raw;
            const PermPolyPair pair =
                core::permpoly::randomPair(rng.engine(), bits);
            const Poly4 T = core::permpoly::conjugatedAddStep(pair, step);
            Value *Enc = emitPoly4(B, pair.fwd, Var, "alg.cs.e");
            Value *Stepped = emitPoly4(B, T, Enc, "alg.cs.t");
            return emitPoly4(B, pair.inv, Stepped, "alg.cs.d");
        }
    }

    // General PAP codec barrier around the operation:
    // compute raw = op(LHS, RHS) then round-trip through E^{-1}(E(raw)).
    const PapCodec pap = core::permpoly::randomPap(rng.engine(), bits);
    Value *Raw = B.CreateBinOp(opc, LHS, RHS, "alg.pap.raw");
    Value *Enc = emitPapEncode(B, pap, Raw);
    return emitPapDecode(B, pap, Enc);
}

Value *findCompanionValue(BinaryOperator *BO) {
    Type *Ty = BO->getType();
    for (Instruction *Prev = BO->getPrevNode(); Prev;
         Prev = Prev->getPrevNode()) {
        if (Prev->getType() == Ty && Prev != BO->getOperand(0) &&
            Prev != BO->getOperand(1) && !isa<PHINode>(Prev)) {
            return Prev;
        }
    }
    for (Argument &A : BO->getFunction()->args()) {
        if (A.getType() == Ty && &A != BO->getOperand(0) &&
            &A != BO->getOperand(1))
            return &A;
    }
    return nullptr;
}

} // namespace

bool algebraicEncodingFunction(Function &F,
                               const AlgebraicEncodingParams &params,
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

    bool changed = false;
    std::uint32_t budgetUsed = 0;
    SmallPtrSet<Instruction *, 32> Touched;

    // Phase 1: Conjugate canonical integer loop induction variables.
    if (params.encode_loops) {
        SmallVector<CanonicalLoopIV, 8> LoopIVs;
        for (BasicBlock &BB : F) {
            for (PHINode &PN : BB.phis()) {
                CanonicalLoopIV IV;
                if (matchCanonicalLoopIV(PN, IV))
                    LoopIVs.push_back(IV);
            }
        }
        for (const CanonicalLoopIV &IV : LoopIVs) {
            if (budgetUsed >= params.max_ops)
                break;
            if (Touched.contains(IV.stepBO))
                continue;
            if (!rng.chance(params.probability))
                continue;
            if (encodeLoopIV(IV, rng, Touched)) {
                ++budgetUsed;
                changed = true;
            }
        }
    }

    // Phase 2: GL_2(Z/2^wZ) matrix-ring conjugation & PAP/conjugated-step ops.
    if ((params.matrix_conjugation || params.pap_encoding) &&
        budgetUsed < params.max_ops) {
        SmallVector<BinaryOperator *, 32> Candidates;
        for (BasicBlock &BB : F) {
            if (BB.isEHPad())
                continue;
            for (Instruction &I : BB) {
                auto *BO = dyn_cast<BinaryOperator>(&I);
                if (!BO || Touched.contains(BO))
                    continue;
                auto *IT = dyn_cast<IntegerType>(BO->getType());
                if (!IT || !isSupportedWidth(IT->getBitWidth()))
                    continue;
                if (isa<UndefValue>(BO->getOperand(0)) ||
                    isa<UndefValue>(BO->getOperand(1)))
                    continue;

                const Instruction::BinaryOps opc = BO->getOpcode();
                const bool isRingOp =
                    (opc == Instruction::Add || opc == Instruction::Sub ||
                     opc == Instruction::Mul);
                const bool isBitOp =
                    (opc == Instruction::Xor || opc == Instruction::And ||
                     opc == Instruction::Or);
                if (!isRingOp && !isBitOp)
                    continue;
                if (isBitOp && !params.pap_encoding)
                    continue;

                if (rng.chance(params.probability)) {
                    Candidates.push_back(BO);
                    if (budgetUsed + Candidates.size() >= params.max_ops)
                        break;
                }
            }
            if (budgetUsed + Candidates.size() >= params.max_ops)
                break;
        }

        for (BinaryOperator *BO : Candidates) {
            const Instruction::BinaryOps opc = BO->getOpcode();
            const unsigned bits =
                cast<IntegerType>(BO->getType())->getBitWidth();
            const bool canMatRing =
                params.matrix_conjugation && bits >= 16 &&
                (opc == Instruction::Add || opc == Instruction::Sub ||
                 opc == Instruction::Mul);

            IRBuilder<NoFolder> B(BO);
            B.SetCurrentDebugLocation(BO->getDebugLoc());
            Value *Replacement = nullptr;

            if (canMatRing && (!params.pap_encoding || rng.chance(60))) {
                Value *Comp = findCompanionValue(BO);
                Replacement = emitMatrixRingOp(B, BO, Comp, rng);
            } else if (params.pap_encoding) {
                Replacement = emitPapOrConjugatedStepOp(B, BO, rng);
            } else {
                continue;
            }

            BO->replaceAllUsesWith(Replacement);
            BO->eraseFromParent();
            ++budgetUsed;
            changed = true;
        }
    }

    return changed;
}

bool algebraicEncodingModule(Module &M, const AlgebraicEncodingParams &params,
                             ir::IRRandom &rng) {
    bool changed = false;
    for (Function &F : M)
        changed |= algebraicEncodingFunction(F, params, rng);
    return changed;
}

PreservedAnalyses AlgebraicEncodingPass::run(Function &F,
                                             FunctionAnalysisManager &) {
    ir::IRRandom rng(engine_);
    return algebraicEncodingFunction(F, params_, rng)
               ? PreservedAnalyses::none()
               : PreservedAnalyses::all();
}

} // namespace morok::passes
