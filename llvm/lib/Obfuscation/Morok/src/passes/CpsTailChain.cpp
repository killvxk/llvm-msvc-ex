// SPDX-License-Identifier: MIT
//
// Morok — modular LLVM IR obfuscator.
//
// morok/passes/CpsTailChain.cpp

#include "morok/passes/CpsTailChain.hpp"

#include "morok/ir/InstUtil.hpp"
#include "morok/ir/PolyPrimitives.hpp"
#include "morok/ir/Reg2Mem.hpp"

#include "llvm/ADT/DenseMap.h"
#include "llvm/ADT/SmallPtrSet.h"
#include "llvm/ADT/SmallVector.h"
#include "llvm/IR/Attributes.h"
#include "llvm/IR/CallingConv.h"
#include "llvm/IR/Constants.h"
#include "llvm/IR/DataLayout.h"
#include "llvm/IR/DebugInfo.h"
#include "llvm/IR/DerivedTypes.h"
#include "llvm/IR/Function.h"
#include "llvm/IR/IRBuilder.h"
#include "llvm/IR/InstIterator.h"
#include "llvm/IR/Instructions.h"
#include "llvm/IR/Intrinsics.h"
#include "llvm/IR/Module.h"
#include "llvm/Support/Alignment.h"
#include "llvm/Transforms/Utils/ValueMapper.h"

#include <algorithm>
#include <array>
#include <cstdint>
#include <string>
#include <utility>
#include <vector>

using namespace llvm;

namespace morok::passes {

namespace {

bool isSimpleReturnType(Type *Ty) {
    if (!Ty)
        return false;
    if (Ty->isVoidTy() || Ty->isPointerTy() || Ty->isFloatTy() ||
        Ty->isDoubleTy())
        return true;
    if (auto *IT = dyn_cast<IntegerType>(Ty))
        return IT->getBitWidth() >= 1 && IT->getBitWidth() <= 64;
    return false;
}

bool hasUnsupportedParamAttr(const AttributeSet &AS) {
    static constexpr Attribute::AttrKind kUnsafe[] = {
        Attribute::ByVal,       Attribute::StructRet, Attribute::InAlloca,
        Attribute::Preallocated, Attribute::SwiftError, Attribute::SwiftAsync,
        Attribute::SwiftSelf,   Attribute::Nest,      Attribute::ByRef,
    };
    for (Attribute::AttrKind K : kUnsafe) {
        if (AS.hasAttribute(K))
            return true;
    }
    return false;
}

bool isUnsupportedType(Type *Ty) {
    if (!Ty)
        return true;
    return Ty->isTokenTy() || Ty->isScalableTy() || Ty->isTargetExtTy() ||
           Ty->isMetadataTy() || Ty->isLabelTy();
}

bool isEligibleForCps(const Function &F, const CpsTailChainParams &params) {
    if (F.isDeclaration() || F.isIntrinsic() || F.isVarArg())
        return false;
    if (F.getName().starts_with("morok.") || F.getName().starts_with("llvm."))
        return false;
    if (F.size() < 2 || F.size() > params.max_blocks)
        return false;
    if (!isSimpleReturnType(F.getReturnType()))
        return false;
    if (F.hasAvailableExternallyLinkage())
        return false;
    if (F.hasPersonalityFn() || ir::usesFuncletEH(F))
        return false;
    if (F.hasFnAttribute(Attribute::Naked) ||
        F.hasFnAttribute(Attribute::OptimizeNone) ||
        F.hasFnAttribute(Attribute::AlwaysInline) ||
        F.hasFnAttribute(Attribute::ReturnsTwice) ||
        F.hasFnAttribute("coroutine.presplit"))
        return false;

    const AttributeList AL = F.getAttributes();
    for (unsigned i = 0; i < F.arg_size(); ++i) {
        if (hasUnsupportedParamAttr(AL.getParamAttrs(i)))
            return false;
        Type *ArgTy = F.getArg(i)->getType();
        if (isUnsupportedType(ArgTy) || !ArgTy->isSized())
            return false;
    }

    const BasicBlock &Entry = F.getEntryBlock();
    for (const BasicBlock &BB : F) {
        if (BB.hasAddressTaken() || BB.isEHPad() || BB.isLandingPad())
            return false;
        const Instruction *Term = BB.getTerminator();
        if (!Term)
            return false;
        if (!isa<UncondBrInst>(Term) && !isa<CondBrInst>(Term) &&
            !isa<SwitchInst>(Term) && !isa<ReturnInst>(Term) &&
            !isa<UnreachableInst>(Term))
            return false;

        for (const Instruction &I : BB) {
            if (isUnsupportedType(I.getType()))
                return false;
            if (const auto *AI = dyn_cast<AllocaInst>(&I)) {
                // Only static, address-space-0, non-swifterror entry allocas
                // can be lifted into the coalesced frame struct.
                if (AI->getParent() != &Entry || AI->getAddressSpace() != 0 ||
                    AI->isSwiftError() || AI->isUsedWithInAlloca())
                    return false;
                if (!isa<ConstantInt>(AI->getArraySize()))
                    return false;
                if (!AI->getAllocatedType()->isSized())
                    return false;
            }
            if (const auto *CB = dyn_cast<CallBase>(&I)) {
                if (const auto *CI = dyn_cast<CallInst>(CB)) {
                    if (CI->isMustTailCall())
                        return false;
                }
                if (const Function *Callee = CB->getCalledFunction()) {
                    const Intrinsic::ID IID = Callee->getIntrinsicID();
                    if (IID == Intrinsic::vastart || IID == Intrinsic::vaend ||
                        IID == Intrinsic::vacopy ||
                        IID == Intrinsic::stacksave ||
                        IID == Intrinsic::stackrestore ||
                        IID == Intrinsic::localaddress ||
                        Callee->getName().starts_with("llvm.coro."))
                        return false;
                }
            }
        }
    }
    return true;
}

void copySafeFnAttributes(const Function &Src, Function &Dst) {
    static constexpr Attribute::AttrKind kSafeEnumAttrs[] = {
        Attribute::NoUnwind,
        Attribute::UWTable,
        Attribute::StackProtect,
        Attribute::StackProtectReq,
        Attribute::StackProtectStrong,
        Attribute::SafeStack,
        Attribute::ShadowCallStack,
    };
    for (Attribute::AttrKind K : kSafeEnumAttrs) {
        if (Src.hasFnAttribute(K))
            Dst.addFnAttr(Src.getFnAttribute(K));
    }
    static constexpr StringLiteral kSafeStrAttrs[] = {
        "target-cpu", "target-features", "tune-cpu", "frame-pointer",
        "stack-protector-buffer-size",
    };
    for (StringLiteral S : kSafeStrAttrs) {
        if (Src.hasFnAttribute(S))
            Dst.addFnAttr(Src.getFnAttribute(S));
    }
    Dst.addFnAttr(Attribute::NoInline);
}

void relaxMemoryAttrs(Function &F) {
    F.setMemoryEffects(MemoryEffects::unknown());
    F.removeFnAttr(Attribute::NoSync);
    F.removeFnAttr(Attribute::WillReturn);
}

void invalidateCallerEffects(Function &F) {
    SmallVector<Function *, 8> Worklist;
    SmallPtrSet<Function *, 16> Seen;
    Worklist.push_back(&F);
    Seen.insert(&F);

    while (!Worklist.empty()) {
        Function *Current = Worklist.pop_back_val();
        for (User *U : Current->users()) {
            auto *CB = dyn_cast<CallBase>(U);
            if (!CB)
                continue;
            CB->setMemoryEffects(MemoryEffects::unknown());
            CB->removeFnAttr(Attribute::NoSync);
            CB->removeFnAttr(Attribute::WillReturn);

            Function *Caller = CB->getFunction();
            if (!Caller || !Seen.insert(Caller).second)
                continue;
            relaxMemoryAttrs(*Caller);
            Worklist.push_back(Caller);
        }
    }
}

FunctionType *getContFnType(LLVMContext &Ctx, Type *RetTy) {
    Type *I64 = Type::getInt64Ty(Ctx);
    auto *V2I64 = FixedVectorType::get(I64, 2);
    Type *PtrTy = PointerType::getUnqual(Ctx);
    return FunctionType::get(RetTy, {I64, I64, I64, I64, V2I64, PtrTy},
                             /*isVarArg=*/false);
}

// Logical register lanes carried across every continuation hop:
//   0: KeyA    (dynamic XOR key, evolves at each hop)
//   1: KeyB    (dynamic additive key, evolves at each hop)
//   2: Cookie  (expected per-block authentication cookie)
//   3: Noise   (mixed arithmetic entropy carrier)
struct BlockPlan {
    BasicBlock *origBB = nullptr;
    Function *contFn = nullptr;
    std::array<unsigned, 4> perm{}; // logicalLane -> physical param index (0..3)
    unsigned vecLane = 0;           // 0 or 1 in <2 x i64> %v0
    std::uint64_t expectedCookie = 0;
    std::uint64_t vecMask = 0;
    std::uint32_t tableSlot = 0;    // filled once table is assembled
};

struct FrameLayout {
    std::uint64_t totalBytes = 0;
    Align maxAlign = Align(8);
    DenseMap<const AllocaInst *, std::uint64_t> allocaOffset;
    SmallVector<std::uint64_t, 8> argOffset;
};

FrameLayout buildFrameLayout(const Function &F, const DataLayout &DL,
                             ArrayRef<AllocaInst *> Allocas) {
    FrameLayout FL;
    std::uint64_t off = 0;

    for (AllocaInst *AI : Allocas) {
        const auto *CountCI = cast<ConstantInt>(AI->getArraySize());
        const std::uint64_t count = CountCI->getZExtValue();
        const Align a =
            std::max(AI->getAlign(), DL.getABITypeAlign(AI->getAllocatedType()));
        FL.maxAlign = std::max(FL.maxAlign, a);
        off = alignTo(off, a);
        FL.allocaOffset[AI] = off;
        const std::uint64_t elemBytes =
            DL.getTypeAllocSize(AI->getAllocatedType()).getFixedValue();
        off += std::max<std::uint64_t>(1, elemBytes * std::max<std::uint64_t>(1, count));
    }

    FL.argOffset.reserve(F.arg_size());
    for (const Argument &Arg : F.args()) {
        const Align a = DL.getABITypeAlign(Arg.getType());
        FL.maxAlign = std::max(FL.maxAlign, a);
        off = alignTo(off, a);
        FL.argOffset.push_back(off);
        const std::uint64_t bytes =
            DL.getTypeAllocSize(Arg.getType()).getFixedValue();
        off += std::max<std::uint64_t>(1, bytes);
    }

    FL.totalBytes = std::max<std::uint64_t>(8, alignTo(off, FL.maxAlign));
    return FL;
}

// Per-function CPS staging data so multiple functions with the same RetTy can
// share a single interleaved global continuation table before their edge
// dispatchers are finalized.
struct StagedFunction {
    Function *origFn = nullptr;
    FunctionType *contFnTy = nullptr;
    FrameLayout frame;
    SmallVector<BlockPlan, 32> blocks;
    DenseMap<BasicBlock *, unsigned> bbIndex;
    SmallVector<AllocaInst *, 16> allocas;
};

bool verifyPostDemoteClean(const Function &F,
                           const SmallPtrSetImpl<const AllocaInst *> &EntryAllocas) {
    for (const BasicBlock &BB : F) {
        for (const Instruction &I : BB) {
            if (isa<PHINode>(&I))
                return false;
            if (const auto *AI = dyn_cast<AllocaInst>(&I)) {
                if (!EntryAllocas.contains(AI))
                    return false;
                continue;
            }
            for (const Value *Op : I.operands()) {
                if (const auto *OpInst = dyn_cast<Instruction>(Op)) {
                    if (OpInst->getParent() != &BB) {
                        const auto *AI = dyn_cast<AllocaInst>(OpInst);
                        if (!AI || !EntryAllocas.contains(AI))
                            return false;
                    }
                }
            }
        }
    }
    return true;
}

std::array<unsigned, 4> randomPerm4(ir::IRRandom &rng) {
    std::array<unsigned, 4> p{0, 1, 2, 3};
    for (unsigned i = 4; i > 1; --i) {
        const unsigned j = rng.range(i);
        std::swap(p[i - 1], p[j]);
    }
    return p;
}

// Compute the 4 permuted outgoing GPRs + <2 x i64> vector for jumping from
// `Src` to `Dst` given `Src`'s decoded logical state `(keyA, keyB, cookie, noise)`.
struct OutgoingState {
    std::array<Value *, 4> regs{};
    Value *vec = nullptr;
};

OutgoingState buildTransitionState(IRBuilderBase &B, const BlockPlan &Src,
                                   const BlockPlan &Dst, Value *KeyA,
                                   Value *KeyB, Value *Cookie, Value *Noise,
                                   ir::IRRandom &rng) {
    LLVMContext &Ctx = B.getContext();
    Type *I64 = Type::getInt64Ty(Ctx);
    Type *I32 = Type::getInt32Ty(Ctx);
    auto *V2I64 = FixedVectorType::get(I64, 2);

    const std::uint64_t saltA = rng.next() | 1ULL;
    const std::uint64_t saltB = rng.next() | 1ULL;
    const std::uint64_t cookieDelta = Src.expectedCookie ^ Dst.expectedCookie;

    Value *NextKeyA = B.CreateXor(KeyA, ConstantInt::get(I64, saltA), "cps.ka");
    Value *NextKeyB = B.CreateAdd(KeyB, ConstantInt::get(I64, saltB), "cps.kb");
    Value *NextCookie =
        B.CreateXor(Cookie, ConstantInt::get(I64, cookieDelta), "cps.ck");
    Value *NextNoise =
        B.CreateAdd(B.CreateXor(Noise, NextKeyA), NextKeyB, "cps.ns");

    const std::array<Value *, 4> logical{NextKeyA, NextKeyB, NextCookie,
                                         NextNoise};

    OutgoingState out;
    for (unsigned lane = 0; lane < 4; ++lane)
        out.regs[Dst.perm[lane]] = logical[lane];

    // Pack NextCookie into Dst.vecLane masked by Dst.vecMask ^ NextKeyA.
    Value *DynamicMask =
        B.CreateXor(NextKeyA, ConstantInt::get(I64, Dst.vecMask), "cps.vm");
    Value *MaskedCookie = B.CreateXor(NextCookie, DynamicMask, "cps.vc");
    const unsigned otherLane = 1u - Dst.vecLane;
    Value *V = PoisonValue::get(V2I64);
    V = B.CreateInsertElement(V, MaskedCookie, ConstantInt::get(I32, Dst.vecLane),
                              "cps.vi0");
    V = B.CreateInsertElement(V, DynamicMask, ConstantInt::get(I32, otherLane),
                              "cps.vi1");
    out.vec = V;
    return out;
}

// Stage `F`: demote cross-block state, lay out `%frame`, create continuation
// function shells and per-block permutations. Returns false if `F` cannot be
// cleanly demoted.
bool stageFunction(Module &M, Function &F, ir::IRRandom &rng,
                   StagedFunction &Out) {
    // Demote all PHIs and cross-block values to static entry allocas.
    ir::demoteToStack(F);

    SmallVector<AllocaInst *, 16> Allocas;
    SmallPtrSet<const AllocaInst *, 16> AllocaSet;
    for (Instruction &I : F.getEntryBlock()) {
        if (auto *AI = dyn_cast<AllocaInst>(&I)) {
            if (AI->getAddressSpace() != 0 || !isa<ConstantInt>(AI->getArraySize()) ||
                !AI->getAllocatedType()->isSized())
                return false;
            Allocas.push_back(AI);
            AllocaSet.insert(AI);
        }
    }

    if (!verifyPostDemoteClean(F, AllocaSet))
        return false;

    Out.origFn = &F;
    Out.contFnTy = getContFnType(M.getContext(), F.getReturnType());
    Out.allocas = Allocas;
    Out.frame = buildFrameLayout(F, M.getDataLayout(), Allocas);

    unsigned idx = 0;
    for (BasicBlock &BB : F) {
        BlockPlan bp;
        bp.origBB = &BB;
        bp.perm = randomPerm4(rng);
        bp.vecLane = rng.range(2);
        bp.expectedCookie = rng.next() | 1ULL;
        bp.vecMask = rng.next() | 1ULL;

        std::string ContName =
            ("morok.cps." + F.getName() + "." + Twine(idx)).str();
        Function *ContFn = Function::Create(
            Out.contFnTy, GlobalValue::PrivateLinkage, ContName, &M);
        ContFn->setDSOLocal(true);
        ContFn->setCallingConv(CallingConv::PreserveNone);
        copySafeFnAttributes(F, *ContFn);
        relaxMemoryAttrs(*ContFn);
        bp.contFn = ContFn;

        Out.bbIndex[&BB] = idx;
        Out.blocks.push_back(bp);
        ++idx;
    }

    return true;
}

// Finalize a staged function once its continuation slots in `TableGV` are known.
void emitStagedFunction(Module &M, StagedFunction &SF, GlobalVariable *TableGV,
                        std::uint64_t TableLen, ir::IRRandom &rng) {
    LLVMContext &Ctx = M.getContext();
    Type *I8 = Type::getInt8Ty(Ctx);
    Type *I32 = Type::getInt32Ty(Ctx);
    Type *I64 = Type::getInt64Ty(Ctx);
    Type *PtrTy = PointerType::getUnqual(Ctx);
    auto *V2I64 = FixedVectorType::get(I64, 2);
    auto *TableArrTy = ArrayType::get(PtrTy, TableLen);
    Function &OrigF = *SF.origFn;

    // Emit each continuation body from its original BasicBlock.
    for (unsigned bIdx = 0; bIdx < SF.blocks.size(); ++bIdx) {
        const BlockPlan &BP = SF.blocks[bIdx];
        BasicBlock *OrigBB = BP.origBB;
        Function *ContFn = BP.contFn;

        BasicBlock *ContBB = BasicBlock::Create(Ctx, "cps.bb", ContFn);
        IRBuilder<> B(ContBB);

        Value *FramePtr = ContFn->getArg(5);
        Value *KeyA = ContFn->getArg(BP.perm[0]);
        Value *KeyB = ContFn->getArg(BP.perm[1]);
        Value *Cookie = ContFn->getArg(BP.perm[2]);
        Value *Noise = ContFn->getArg(BP.perm[3]);
        Value *VecIn = ContFn->getArg(4);

        // Build ValueMap for this single block: allocas -> GEP into %frame,
        // arguments -> load from %frame, intra-block instructions -> cloned.
        ValueToValueMapTy VMap;

        for (AllocaInst *AI : SF.allocas) {
            const std::uint64_t off = SF.frame.allocaOffset.lookup(AI);
            Value *SlotPtr =
                B.CreateInBoundsGEP(I8, FramePtr, ConstantInt::get(I64, off),
                                    "cps.slot");
            VMap[AI] = SlotPtr;
        }

        // Only load original arguments that are actually referenced in OrigBB.
        SmallVector<bool, 8> ArgUsed(OrigF.arg_size(), false);
        for (Instruction &I : *OrigBB) {
            for (Value *Op : I.operands()) {
                if (auto *A = dyn_cast<Argument>(Op))
                    ArgUsed[A->getArgNo()] = true;
            }
        }
        for (unsigned aIdx = 0; aIdx < OrigF.arg_size(); ++aIdx) {
            if (!ArgUsed[aIdx])
                continue;
            Argument *OrigArg = OrigF.getArg(aIdx);
            const std::uint64_t off = SF.frame.argOffset[aIdx];
            Value *ArgPtr = B.CreateInBoundsGEP(
                I8, FramePtr, ConstantInt::get(I64, off), "cps.argp");
            Value *Loaded = B.CreateLoad(OrigArg->getType(), ArgPtr, "cps.arg");
            VMap[OrigArg] = Loaded;
        }

        // Clone all non-terminator, non-alloca instructions in order.
        Instruction *OrigTerm = OrigBB->getTerminator();
        for (Instruction &I : *OrigBB) {
            if (&I == OrigTerm)
                break;
            if (isa<AllocaInst>(&I))
                continue;
            Instruction *Clone = I.clone();
            Clone->setDebugLoc(DebugLoc());
            if (auto *CI = dyn_cast<CallInst>(Clone))
                CI->setTailCallKind(CallInst::TCK_None);
            B.Insert(Clone);
            VMap[&I] = Clone;
            RemapInstruction(Clone, VMap,
                             RF_NoModuleLevelChanges | RF_IgnoreMissingLocals);
        }

        // Emit continuation terminator.
        if (auto *RI = dyn_cast<ReturnInst>(OrigTerm)) {
            if (RI->getReturnValue()) {
                Value *RV = MapValue(
                    RI->getReturnValue(), VMap,
                    RF_NoModuleLevelChanges | RF_IgnoreMissingLocals);
                B.CreateRet(RV);
            } else {
                B.CreateRetVoid();
            }
            continue;
        }

        if (isa<UnreachableInst>(OrigTerm)) {
            B.CreateUnreachable();
            continue;
        }

        // Decode companion vector cookie and compute authentication delta
        // (guaranteed 0 on valid control-flow paths) + opaque zero so -O2
        // cannot fold the indirect table lookup into a direct branch.
        const unsigned otherVecLane = 1u - BP.vecLane;
        Value *VReal = B.CreateExtractElement(
            VecIn, ConstantInt::get(I32, BP.vecLane), "cps.vr");
        Value *VMask = B.CreateExtractElement(
            VecIn, ConstantInt::get(I32, otherVecLane), "cps.vmask");
        Value *VecCookie = B.CreateXor(VReal, VMask, "cps.vck");
        Value *AuthDiff = B.CreateXor(Cookie, VecCookie, "cps.auth");
        Value *Oz = ir::emitOpaqueZero(B, M, rng, cast<IntegerType>(I64),
                                       Cookie, "morok.cps.oz");
        Value *ZeroMask = B.CreateXor(AuthDiff, Oz, "cps.zmask");

        Value *TargetSlot = nullptr;
        OutgoingState ChosenOut;

        if (auto *UB = dyn_cast<UncondBrInst>(OrigTerm)) {
            const unsigned dstIdx = SF.bbIndex.lookup(UB->getSuccessor());
            const BlockPlan &DstBP = SF.blocks[dstIdx];
            TargetSlot = ConstantInt::get(I64, DstBP.tableSlot);
            ChosenOut = buildTransitionState(B, BP, DstBP, KeyA, KeyB, Cookie,
                                             Noise, rng);
        } else if (auto *CB = dyn_cast<CondBrInst>(OrigTerm)) {
            Value *Cond = MapValue(
                CB->getCondition(), VMap,
                RF_NoModuleLevelChanges | RF_IgnoreMissingLocals);
            const BlockPlan &TrueBP =
                SF.blocks[SF.bbIndex.lookup(CB->getSuccessor(0))];
            const BlockPlan &FalseBP =
                SF.blocks[SF.bbIndex.lookup(CB->getSuccessor(1))];

            OutgoingState TrueOut = buildTransitionState(
                B, BP, TrueBP, KeyA, KeyB, Cookie, Noise, rng);
            OutgoingState FalseOut = buildTransitionState(
                B, BP, FalseBP, KeyA, KeyB, Cookie, Noise, rng);

            TargetSlot = B.CreateSelect(
                Cond, ConstantInt::get(I64, TrueBP.tableSlot),
                ConstantInt::get(I64, FalseBP.tableSlot), "cps.tslot");
            for (unsigned r = 0; r < 4; ++r)
                ChosenOut.regs[r] =
                    B.CreateSelect(Cond, TrueOut.regs[r], FalseOut.regs[r]);
            ChosenOut.vec = B.CreateSelect(Cond, TrueOut.vec, FalseOut.vec);
        } else if (auto *SI = dyn_cast<SwitchInst>(OrigTerm)) {
            Value *SwitchVal = MapValue(
                SI->getCondition(), VMap,
                RF_NoModuleLevelChanges | RF_IgnoreMissingLocals);
            const BlockPlan &DefBP =
                SF.blocks[SF.bbIndex.lookup(SI->getDefaultDest())];

            TargetSlot = ConstantInt::get(I64, DefBP.tableSlot);
            ChosenOut = buildTransitionState(B, BP, DefBP, KeyA, KeyB, Cookie,
                                             Noise, rng);

            for (const auto &Case : SI->cases()) {
                const BlockPlan &CaseBP =
                    SF.blocks[SF.bbIndex.lookup(Case.getCaseSuccessor())];
                Value *Match = B.CreateICmpEQ(SwitchVal, Case.getCaseValue(),
                                              "cps.sw.eq");
                OutgoingState CaseOut = buildTransitionState(
                    B, BP, CaseBP, KeyA, KeyB, Cookie, Noise, rng);
                TargetSlot = B.CreateSelect(
                    Match, ConstantInt::get(I64, CaseBP.tableSlot), TargetSlot);
                for (unsigned r = 0; r < 4; ++r)
                    ChosenOut.regs[r] =
                        B.CreateSelect(Match, CaseOut.regs[r], ChosenOut.regs[r]);
                ChosenOut.vec = B.CreateSelect(Match, CaseOut.vec, ChosenOut.vec);
            }
        }

        // Entangle table index with ZeroMask (= 0 on valid path), load next
        // continuation pointer from shuffled table, and execute indirect
        // `musttail call preserve_nonecc`!
        Value *LiveIdx = B.CreateXor(TargetSlot, ZeroMask, "cps.idx");
        Value *EntryPtr = B.CreateInBoundsGEP(
            TableArrTy, TableGV, {ConstantInt::get(I64, 0), LiveIdx},
            "cps.tptr");
        Value *NextFnPtr = B.CreateLoad(PtrTy, EntryPtr, "cps.next");

        CallInst *TailCall = B.CreateCall(
            SF.contFnTy, NextFnPtr,
            {ChosenOut.regs[0], ChosenOut.regs[1], ChosenOut.regs[2],
             ChosenOut.regs[3], ChosenOut.vec, FramePtr});
        TailCall->setCallingConv(CallingConv::PreserveNone);
        TailCall->setTailCallKind(CallInst::TCK_MustTail);

        if (OrigF.getReturnType()->isVoidTy())
            B.CreateRetVoid();
        else
            B.CreateRet(TailCall);

        stripDebugInfo(*ContFn);
    }

    // Rewrite OrigF into a thin public-ABI entry wrapper that allocates %frame
    // on its stack, initializes the entry block's permuted register state, and
    // invokes the entry continuation via normal (non-musttail) preserve_nonecc.
    DISubprogram *SP = OrigF.getSubprogram();
    OrigF.deleteBody();
    if (SP)
        OrigF.setSubprogram(SP);
    relaxMemoryAttrs(OrigF);
    invalidateCallerEffects(OrigF);

    BasicBlock *WrapBB = BasicBlock::Create(Ctx, "cps.entry", &OrigF);
    IRBuilder<> WB(WrapBB);

    auto *FrameArrTy = ArrayType::get(I8, SF.frame.totalBytes);
    AllocaInst *FrameAlloca =
        WB.CreateAlloca(FrameArrTy, nullptr, "morok.cps.frame");
    FrameAlloca->setAlignment(SF.frame.maxAlign);

    // Store original arguments into %frame and derive a live 64-bit seed.
    Value *LiveSeed = ConstantInt::get(I64, rng.next() | 1ULL);
    for (unsigned aIdx = 0; aIdx < OrigF.arg_size(); ++aIdx) {
        Argument *Arg = OrigF.getArg(aIdx);
        const std::uint64_t off = SF.frame.argOffset[aIdx];
        Value *ArgSlot = WB.CreateInBoundsGEP(
            I8, FrameAlloca, ConstantInt::get(I64, off), "cps.init.arg");
        WB.CreateStore(Arg, ArgSlot);

        if (auto *IT = dyn_cast<IntegerType>(Arg->getType())) {
            if (IT->getBitWidth() <= 64) {
                Value *Z = (IT->getBitWidth() == 64)
                               ? static_cast<Value *>(Arg)
                               : WB.CreateZExt(Arg, I64);
                LiveSeed = WB.CreateXor(LiveSeed, Z);
            }
        }
    }

    const BlockPlan &EntryBP = SF.blocks[0];
    Value *InitKeyA = WB.CreateXor(LiveSeed, ConstantInt::get(I64, rng.next()));
    Value *InitKeyB = WB.CreateAdd(LiveSeed, ConstantInt::get(I64, rng.next()));
    Value *InitCookie = ConstantInt::get(I64, EntryBP.expectedCookie);
    Value *InitNoise = WB.CreateXor(InitKeyA, InitKeyB);

    const std::array<Value *, 4> initLogical{InitKeyA, InitKeyB, InitCookie,
                                             InitNoise};
    std::array<Value *, 4> initRegs{};
    for (unsigned lane = 0; lane < 4; ++lane)
        initRegs[EntryBP.perm[lane]] = initLogical[lane];

    Value *InitMask =
        WB.CreateXor(InitKeyA, ConstantInt::get(I64, EntryBP.vecMask));
    Value *InitMaskedCookie = WB.CreateXor(InitCookie, InitMask);
    const unsigned otherLane = 1u - EntryBP.vecLane;
    Value *InitVec = PoisonValue::get(V2I64);
    InitVec = WB.CreateInsertElement(
        InitVec, InitMaskedCookie, ConstantInt::get(I32, EntryBP.vecLane));
    InitVec =
        WB.CreateInsertElement(InitVec, InitMask, ConstantInt::get(I32, otherLane));

    // Load entry continuation through the table as well so even the entry hop
    // goes through the shuffled dispatch array.
    Value *Oz = ir::emitOpaqueZero(WB, M, rng, cast<IntegerType>(I64), LiveSeed,
                                   "morok.cps.eoz");
    Value *EntryIdx =
        WB.CreateXor(ConstantInt::get(I64, EntryBP.tableSlot), Oz);
    Value *EntrySlotPtr = WB.CreateInBoundsGEP(
        TableArrTy, TableGV, {ConstantInt::get(I64, 0), EntryIdx});
    Value *EntryFnPtr = WB.CreateLoad(PtrTy, EntrySlotPtr, "cps.entry.fn");

    CallInst *EntryCall = WB.CreateCall(
        SF.contFnTy, EntryFnPtr,
        {initRegs[0], initRegs[1], initRegs[2], initRegs[3], InitVec,
         FrameAlloca});
    EntryCall->setCallingConv(CallingConv::PreserveNone);
    if (OrigF.doesNotThrow())
        EntryCall->setDoesNotThrow();

    if (OrigF.getReturnType()->isVoidTy())
        WB.CreateRetVoid();
    else
        WB.CreateRet(EntryCall);
}

void finalizeGroup(Module &M, MutableArrayRef<StagedFunction> Group,
                   unsigned groupIdx, ir::IRRandom &rng) {
    if (Group.empty())
        return;

    LLVMContext &Ctx = M.getContext();
    Type *PtrTy = PointerType::getUnqual(Ctx);

    // Collect every continuation pointer across the group and shuffle them
    // together so static analysis cannot partition functions from table order.
    struct TableEntry {
        std::size_t fnIdx = 0;
        std::size_t blkIdx = 0;
    };
    SmallVector<TableEntry, 64> Entries;
    for (std::size_t f = 0; f < Group.size(); ++f) {
        for (std::size_t b = 0; b < Group[f].blocks.size(); ++b)
            Entries.push_back({f, b});
    }
    for (std::size_t i = Entries.size(); i > 1; --i) {
        const std::size_t j = rng.range(static_cast<std::uint32_t>(i));
        std::swap(Entries[i - 1], Entries[j]);
    }

    SmallVector<Constant *, 64> TableConsts;
    TableConsts.reserve(Entries.size());
    for (std::uint32_t slot = 0; slot < Entries.size(); ++slot) {
        const TableEntry &E = Entries[slot];
        BlockPlan &BP = Group[E.fnIdx].blocks[E.blkIdx];
        BP.tableSlot = slot;
        TableConsts.push_back(BP.contFn);
    }

    auto *ArrTy = ArrayType::get(PtrTy, TableConsts.size());
    auto *Init = ConstantArray::get(ArrTy, TableConsts);
    auto *TableGV = new GlobalVariable(
        M, ArrTy, /*isConstant=*/true, GlobalValue::PrivateLinkage, Init,
        "morok.cps.table." + Twine(groupIdx));
    TableGV->setDSOLocal(true);
    TableGV->setUnnamedAddr(GlobalValue::UnnamedAddr::Global);

    for (StagedFunction &SF : Group)
        emitStagedFunction(M, SF, TableGV, TableConsts.size(), rng);
}

} // namespace

bool isCpsTailChainEligible(const Function &F,
                            const CpsTailChainParams &params) {
    return isEligibleForCps(F, params);
}

bool cpsTailChainFunction(Function &F, const CpsTailChainParams &params,
                          ir::IRRandom &rng) {
    if (params.probability == 0)
        return false;
    if (!isEligibleForCps(F, params))
        return false;
    if (!rng.chance(params.probability))
        return false;

    Module *M = F.getParent();
    if (!M)
        return false;

    StagedFunction SF;
    if (!stageFunction(*M, F, rng, SF))
        return false;

    StagedFunction *Ptr = &SF;
    finalizeGroup(*M, MutableArrayRef<StagedFunction>(Ptr, 1), 0, rng);
    return true;
}

bool cpsTailChainFunctions(Module &M, ArrayRef<Function *> Targets,
                           const CpsTailChainParams &params,
                           ir::IRRandom &rng) {
    if (params.max_functions == 0 || Targets.empty())
        return false;

    SmallVector<StagedFunction, 16> Staged;
    for (Function *F : Targets) {
        if (Staged.size() >= params.max_functions)
            break;
        if (!F || !isEligibleForCps(*F, params))
            continue;
        StagedFunction SF;
        if (stageFunction(M, *F, rng, SF))
            Staged.push_back(std::move(SF));
    }

    if (Staged.empty())
        return false;

    if (!params.interleave_tables) {
        for (unsigned i = 0; i < Staged.size(); ++i)
            finalizeGroup(M, MutableArrayRef<StagedFunction>(&Staged[i], 1), i,
                          rng);
        return true;
    }

    SmallVector<Type *, 8> GroupTypes;
    SmallVector<SmallVector<StagedFunction, 8>, 8> Groups;
    for (StagedFunction &SF : Staged) {
        Type *RT = SF.origFn->getReturnType();
        std::size_t gIdx = GroupTypes.size();
        for (std::size_t i = 0; i < GroupTypes.size(); ++i) {
            if (GroupTypes[i] == RT) {
                gIdx = i;
                break;
            }
        }
        if (gIdx == GroupTypes.size()) {
            GroupTypes.push_back(RT);
            Groups.emplace_back();
        }
        Groups[gIdx].push_back(std::move(SF));
    }

    for (unsigned g = 0; g < Groups.size(); ++g)
        finalizeGroup(M, Groups[g], g, rng);

    return true;
}

bool cpsTailChainModule(Module &M, const CpsTailChainParams &params,
                        ir::IRRandom &rng) {
    if (params.probability == 0 || params.max_functions == 0)
        return false;

    SmallVector<Function *, 32> Selected;
    for (Function &F : M) {
        if (Selected.size() >= params.max_functions)
            break;
        if (isEligibleForCps(F, params) && rng.chance(params.probability))
            Selected.push_back(&F);
    }
    return cpsTailChainFunctions(M, Selected, params, rng);
}

PreservedAnalyses CpsTailChainPass::run(Module &M, ModuleAnalysisManager &) {
    ir::IRRandom rng(engine_);
    return cpsTailChainModule(M, params_, rng) ? PreservedAnalyses::none()
                                               : PreservedAnalyses::all();
}

} // namespace morok::passes
