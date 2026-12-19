// SPDX-License-Identifier: MIT
//
// Morok — modular LLVM IR obfuscator.
//
// morok/passes/ChameleonAbi.cpp

#include "morok/passes/ChameleonAbi.hpp"

#include "morok/ir/InstUtil.hpp"
#include "morok/ir/PolyPrimitives.hpp"

#include "llvm/ADT/SmallPtrSet.h"
#include "llvm/ADT/SmallVector.h"
#include "llvm/IR/Attributes.h"
#include "llvm/IR/CallingConv.h"
#include "llvm/IR/Constants.h"
#include "llvm/IR/DebugInfo.h"
#include "llvm/IR/DerivedTypes.h"
#include "llvm/IR/Function.h"
#include "llvm/IR/IRBuilder.h"
#include "llvm/IR/InstIterator.h"
#include "llvm/IR/Instructions.h"
#include "llvm/IR/Intrinsics.h"
#include "llvm/IR/Module.h"
#include "llvm/TargetParser/Triple.h"
#include "llvm/Transforms/Utils/Cloning.h"

#include <algorithm>
#include <cstdint>
#include <string>
#include <vector>

using namespace llvm;

namespace morok::passes {

namespace {

constexpr std::uint32_t kMaxTotalParams = 12;
constexpr std::uint32_t kMaxCarouselOpsPerFunc = 4;

bool hasUnsafeAbiParamAttr(const AttributeSet &AS) {
    static constexpr Attribute::AttrKind kUnsafe[] = {
        Attribute::ByVal,       Attribute::StructRet, Attribute::InAlloca,
        Attribute::Preallocated, Attribute::SwiftError, Attribute::SwiftAsync,
        Attribute::SwiftSelf,   Attribute::Nest,      Attribute::InReg,
        Attribute::ByRef,       Attribute::Returned,  Attribute::ImmArg,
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

bool isScalarIntUpTo64(Type *Ty) {
    auto *IT = dyn_cast<IntegerType>(Ty);
    return IT && IT->getBitWidth() >= 1 && IT->getBitWidth() <= 64;
}

bool isSmugglableInt(Type *Ty) {
    auto *IT = dyn_cast<IntegerType>(Ty);
    return IT && IT->getBitWidth() >= 8 && IT->getBitWidth() <= 64;
}

bool isAllowedCallingConv(CallingConv::ID CC) {
    return CC == CallingConv::C || CC == CallingConv::Fast ||
           CC == CallingConv::Cold;
}

bool isEligibleTargetName(StringRef Name) {
    if (Name.starts_with("llvm."))
        return false;
    if (Name.starts_with("morok.abi."))
        return false;
    if (Name.starts_with("morok.")) {
        // Scramble outlined/wrapped helpers, but never touch runtime,
        // CPS continuations, VM dispatchers, or sealing stubs.
        return Name.starts_with("morok.fission.") ||
               Name.starts_with("morok.wrap");
    }
    return true;
}

bool hasForbiddenBodyConstructs(const Function &F, bool &IsLeafOut) {
    IsLeafOut = true;
    std::size_t InstCount = 0;
    for (const BasicBlock &BB : F) {
        if (BB.hasAddressTaken())
            return true;
        for (const Instruction &I : BB) {
            ++InstCount;
            if (isUnsupportedType(I.getType()))
                return true;
            if (const auto *CB = dyn_cast<CallBase>(&I)) {
                IsLeafOut = false;
                if (const auto *CI = dyn_cast<CallInst>(CB)) {
                    if (CI->isMustTailCall())
                        return true;
                }
                if (const Function *Callee = CB->getCalledFunction()) {
                    const Intrinsic::ID IID = Callee->getIntrinsicID();
                    if (IID == Intrinsic::vastart || IID == Intrinsic::vaend ||
                        IID == Intrinsic::vacopy ||
                        Callee->getName().starts_with("llvm.coro."))
                        return true;
                }
            }
        }
    }
    return InstCount < 2;
}

bool isBaseEligible(const Function &F, bool &IsLeafOut) {
    if (F.isDeclaration() || F.isIntrinsic() || F.isVarArg())
        return false;
    if (!isEligibleTargetName(F.getName()))
        return false;
    if (!isAllowedCallingConv(F.getCallingConv()))
        return false;
    if (F.hasAvailableExternallyLinkage() || F.isInterposable())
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
    if (hasUnsafeAbiParamAttr(AL.getRetAttrs()))
        return false;
    if (isUnsupportedType(F.getReturnType()))
        return false;
    for (unsigned i = 0; i < F.arg_size(); ++i) {
        if (hasUnsafeAbiParamAttr(AL.getParamAttrs(i)))
            return false;
        if (isUnsupportedType(F.getArg(i)->getType()))
            return false;
    }

    if (hasForbiddenBodyConstructs(F, IsLeafOut))
        return false;

    return true;
}

// Check if an internal/private function can be scrambled completely in-place
// (every user is a direct CallBase with matching signature and no musttail/bundles).
bool canScrambleInPlace(Function &F, SmallVectorImpl<CallBase *> &CallSites,
                        bool &HasInvokeOut) {
    HasInvokeOut = false;
    if (!F.hasLocalLinkage())
        return false;
    if (F.hasAddressTaken())
        return false;

    CallSites.clear();
    for (User *U : F.users()) {
        auto *CB = dyn_cast<CallBase>(U);
        if (!CB || CB->getCalledOperand() != &F)
            return false;
        if (!isa<CallInst>(CB) && !isa<InvokeInst>(CB))
            return false;
        if (CB->isInlineAsm() || CB->hasOperandBundles())
            return false;
        if (CB->getFunctionType() != F.getFunctionType())
            return false;
        if (CB->getCallingConv() != F.getCallingConv())
            return false;
        if (auto *CI = dyn_cast<CallInst>(CB)) {
            if (CI->isMustTailCall())
                return false;
        } else {
            HasInvokeOut = true;
        }
        // Check callsite-specific ABI attrs.
        const AttributeList CAL = CB->getAttributes();
        if (hasUnsafeAbiParamAttr(CAL.getRetAttrs()))
            return false;
        for (unsigned i = 0; i < CB->arg_size(); ++i) {
            if (hasUnsafeAbiParamAttr(CAL.getParamAttrs(i)))
                return false;
        }
        CallSites.push_back(CB);
    }
    return !CallSites.empty();
}

CallingConv::ID pickCallingConv(const Module &M, ir::IRRandom &rng,
                                bool isLeaf, bool isVoidRet,
                                std::size_t totalParams,
                                bool allScalarGprArgs) {
    const Triple TT(M.getTargetTriple());
    SmallVector<CallingConv::ID, 8> Pool;

    if (TT.getArch() == Triple::x86_64) {
        Pool.push_back(CallingConv::PreserveNone);
        Pool.push_back(CallingConv::X86_RegCall);
        Pool.push_back(CallingConv::Swift);
        Pool.push_back(CallingConv::PreserveMost);
        Pool.push_back(CallingConv::PreserveAll);
        if (TT.isOSWindows())
            Pool.push_back(CallingConv::X86_64_SysV);
        else
            Pool.push_back(CallingConv::Win64);
        if (isLeaf && isVoidRet && allScalarGprArgs && totalParams <= 4)
            Pool.push_back(CallingConv::GHC);
    } else if (TT.isAArch64()) {
        Pool.push_back(CallingConv::PreserveNone);
        Pool.push_back(CallingConv::Swift);
        Pool.push_back(CallingConv::PreserveMost);
        Pool.push_back(CallingConv::PreserveAll);
        Pool.push_back(CallingConv::Tail);
        if (isLeaf && isVoidRet && allScalarGprArgs && totalParams <= 4)
            Pool.push_back(CallingConv::GHC);
    } else {
        Pool.push_back(CallingConv::PreserveNone);
        Pool.push_back(CallingConv::PreserveMost);
        Pool.push_back(CallingConv::PreserveAll);
        Pool.push_back(CallingConv::Swift);
        Pool.push_back(CallingConv::Tail);
    }

    return Pool[rng.range(static_cast<std::uint32_t>(Pool.size()))];
}

struct ParamSpec {
    bool isDecoy = false;
    unsigned origIdx = 0;
    Type *origTy = nullptr;
    Type *newTy = nullptr;
    bool vectorSmuggled = false;
    unsigned smuggleLane = 0;
    bool smuggleUseSub = false;
    std::uint64_t smuggleSalt = 0;
    bool blindedByKey = false;
    int keySlotPos = -1; // index into `specs` (pre-permutation)
    bool keyUseSub = false;
};

struct ShadowRetSpec {
    bool enabled = false;
    Type *origRetTy = nullptr;
    StructType *newRetTy = nullptr;
    unsigned vecLane = 0;
    bool useSub = false;
    std::uint64_t shareSalt = 0;
    std::uint64_t noiseSalt = 0;
    int keyNewIdx = -1; // final permuted arg index of live key (or -1)
};

struct AbiPlan {
    CallingConv::ID cc = CallingConv::PreserveNone;
    SmallVector<ParamSpec, 12> newOrder;     // length = new arg count
    SmallVector<unsigned, 12> origToNewIdx;  // origIdx -> index in newOrder
    ShadowRetSpec shadowRet;
    FunctionType *newFnTy = nullptr;
};

AbiPlan buildAbiPlan(const Module &M, const Function &F,
                     const ChameleonAbiParams &params, ir::IRRandom &rng,
                     bool isLeaf, bool allowShadowRet) {
    LLVMContext &Ctx = M.getContext();
    Type *I64 = Type::getInt64Ty(Ctx);
    auto *V2I64 = FixedVectorType::get(I64, 2);

    const unsigned origCount = static_cast<unsigned>(F.arg_size());
    SmallVector<ParamSpec, 12> specs;
    specs.reserve(kMaxTotalParams);

    unsigned smuggledCount = 0;
    bool anyVectorArg = false;

    for (unsigned i = 0; i < origCount; ++i) {
        ParamSpec ps;
        ps.isDecoy = false;
        ps.origIdx = i;
        ps.origTy = F.getArg(i)->getType();
        ps.newTy = ps.origTy;

        if (params.vector_smuggle && smuggledCount < 2 &&
            isSmugglableInt(ps.origTy) && rng.chance(50)) {
            ps.vectorSmuggled = true;
            ps.newTy = V2I64;
            ps.smuggleLane = rng.range(2);
            ps.smuggleUseSub = rng.chance(50);
            ps.smuggleSalt = rng.next() | 1ULL;
            ++smuggledCount;
            anyVectorArg = true;
        }
        specs.push_back(ps);
    }

    // Add 1..max_decoy_args i64 decoy/key slots (capped by kMaxTotalParams).
    const unsigned maxAllowedDecoys =
        origCount < kMaxTotalParams ? (kMaxTotalParams - origCount) : 0;
    const unsigned capDecoys =
        std::min<unsigned>(params.max_decoy_args, maxAllowedDecoys);
    unsigned decoyCount = 0;
    if (capDecoys > 0)
        decoyCount = 1u + rng.range(capDecoys);

    const int firstDecoyPreIdx =
        decoyCount > 0 ? static_cast<int>(specs.size()) : -1;
    for (unsigned d = 0; d < decoyCount; ++d) {
        ParamSpec ps;
        ps.isDecoy = true;
        ps.origTy = I64;
        ps.newTy = I64;
        ps.smuggleSalt = rng.next() | 1ULL;
        specs.push_back(ps);
    }

    // Bind non-smuggled scalar integer parameters to a decoy key slot so the
    // decoy registers are semantically live and survive -O2 DeadArgElim.
    if (firstDecoyPreIdx >= 0) {
        for (unsigned i = 0; i < origCount; ++i) {
            if (!specs[i].vectorSmuggled && isSmugglableInt(specs[i].origTy)) {
                specs[i].blindedByKey = true;
                specs[i].keySlotPos =
                    firstDecoyPreIdx + static_cast<int>(rng.range(decoyCount));
                specs[i].keyUseSub = rng.chance(50);
            }
        }
    }

    // Fisher-Yates permutation of all parameter slots.
    SmallVector<unsigned, 12> perm(specs.size());
    for (unsigned i = 0; i < specs.size(); ++i)
        perm[i] = i;
    for (unsigned i = static_cast<unsigned>(specs.size()); i > 1; --i) {
        const unsigned j = rng.range(i);
        std::swap(perm[i - 1], perm[j]);
    }

    SmallVector<unsigned, 12> preToPost(specs.size(), 0);
    AbiPlan plan;
    plan.origToNewIdx.assign(origCount, 0);
    plan.newOrder.reserve(specs.size());
    for (unsigned postIdx = 0; postIdx < perm.size(); ++postIdx) {
        preToPost[perm[postIdx]] = postIdx;
        plan.newOrder.push_back(specs[perm[postIdx]]);
        if (!specs[perm[postIdx]].isDecoy)
            plan.origToNewIdx[specs[perm[postIdx]].origIdx] = postIdx;
    }
    // Remap keySlotPos from pre-permutation to post-permutation indices.
    for (ParamSpec &ps : plan.newOrder) {
        if (ps.blindedByKey && ps.keySlotPos >= 0)
            ps.keySlotPos =
                static_cast<int>(preToPost[static_cast<std::size_t>(ps.keySlotPos)]);
    }

    // Determine whether all args are simple GPR-sized scalars (for GHC check).
    bool allScalarGpr = !anyVectorArg;
    if (allScalarGpr) {
        for (const ParamSpec &ps : plan.newOrder) {
            if (!ps.newTy->isIntegerTy(64) && !ps.newTy->isPointerTy()) {
                allScalarGpr = false;
                break;
            }
        }
    }

    Type *OrigRetTy = F.getReturnType();
    plan.cc = pickCallingConv(M, rng, isLeaf, OrigRetTy->isVoidTy(),
                              plan.newOrder.size(), allScalarGpr);

    // Configure 2-share cross-bank shadow return for scalar integers.
    Type *NewRetTy = OrigRetTy;
    if (allowShadowRet && params.shadow_return &&
        plan.cc != CallingConv::GHC && isScalarIntUpTo64(OrigRetTy)) {
        plan.shadowRet.enabled = true;
        plan.shadowRet.origRetTy = OrigRetTy;
        plan.shadowRet.newRetTy = StructType::get(Ctx, {I64, V2I64});
        plan.shadowRet.vecLane = rng.range(2);
        plan.shadowRet.useSub = rng.chance(50);
        plan.shadowRet.shareSalt = rng.next() | 1ULL;
        plan.shadowRet.noiseSalt = rng.next() | 1ULL;
        if (firstDecoyPreIdx >= 0) {
            const unsigned pickedDecoy =
                static_cast<unsigned>(firstDecoyPreIdx) +
                rng.range(decoyCount);
            plan.shadowRet.keyNewIdx = static_cast<int>(preToPost[pickedDecoy]);
        }
        NewRetTy = plan.shadowRet.newRetTy;
    }

    SmallVector<Type *, 12> ParamTys;
    ParamTys.reserve(plan.newOrder.size());
    for (const ParamSpec &ps : plan.newOrder)
        ParamTys.push_back(ps.newTy);

    plan.newFnTy = FunctionType::get(NewRetTy, ParamTys, /*isVarArg=*/false);
    return plan;
}

void copySafeFnAttributes(const Function &Src, Function &Dst) {
    static constexpr Attribute::AttrKind kSafeEnumAttrs[] = {
        Attribute::NoUnwind,
        Attribute::WillReturn,
        Attribute::NoRecurse,
        Attribute::UWTable,
        Attribute::StackProtect,
        Attribute::StackProtectReq,
        Attribute::StackProtectStrong,
        Attribute::SafeStack,
        Attribute::ShadowCallStack,
        Attribute::NoFree,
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

// Intra-function Register-Bank Carousel: bounce up to 4 scalar i32/i64
// BinaryOperator results through <2 x i64> SIMD lanes with an opaque-zero
// companion lane so -O2 preserves the GPR -> XMM/NEON -> shuffle -> GPR hop.
bool applyRegisterCarousel(Function &F, Module &M, ir::IRRandom &rng) {
    if (F.hasPersonalityFn() || ir::usesFuncletEH(F))
        return false;

    SmallVector<BinaryOperator *, 32> Candidates;
    for (BasicBlock &BB : F) {
        if (BB.isEHPad())
            continue;
        for (Instruction &I : BB) {
            auto *BO = dyn_cast<BinaryOperator>(&I);
            if (!BO)
                continue;
            auto *IT = dyn_cast<IntegerType>(BO->getType());
            if (!IT || (IT->getBitWidth() != 32 && IT->getBitWidth() != 64))
                continue;
            // Skip if directly returned by a musttail return (defensive).
            bool skip = false;
            for (User *U : BO->users()) {
                if (auto *RI = dyn_cast<ReturnInst>(U)) {
                    if (ir::isMustTailReturn(*RI)) {
                        skip = true;
                        break;
                    }
                }
            }
            if (!skip)
                Candidates.push_back(BO);
        }
    }

    if (Candidates.empty())
        return false;

    // Deterministically pick up to kMaxCarouselOpsPerFunc candidates.
    for (std::size_t i = Candidates.size(); i > 1; --i) {
        const std::size_t j = rng.range(static_cast<std::uint32_t>(i));
        std::swap(Candidates[i - 1], Candidates[j]);
    }
    const std::size_t Limit =
        std::min<std::size_t>(Candidates.size(), kMaxCarouselOpsPerFunc);

    LLVMContext &Ctx = M.getContext();
    Type *I64 = Type::getInt64Ty(Ctx);
    Type *I32 = Type::getInt32Ty(Ctx);
    auto *V2I64 = FixedVectorType::get(I64, 2);

    bool changed = false;
    for (std::size_t idx = 0; idx < Limit; ++idx) {
        BinaryOperator *BO = Candidates[idx];
        Instruction *NextIt = BO->getNextNode();
        if (!NextIt)
            continue;

        IRBuilder<> B(NextIt);
        const bool is32 = BO->getType()->isIntegerTy(32);
        Value *V64 = is32 ? B.CreateZExt(BO, I64, "morok.abi.car.zext")
                          : static_cast<Value *>(BO);
        Value *Oz =
            ir::emitOpaqueZero(B, M, rng, cast<IntegerType>(I64), V64,
                               "morok.abi.car.oz");

        const std::uint64_t K1 = rng.next() | 1ULL;
        const std::uint64_t K2 = rng.next() | 1ULL;
        const unsigned lane = rng.range(2);
        const unsigned otherLane = 1u - lane;

        Value *MaskedVal =
            B.CreateXor(V64, ConstantInt::get(I64, K1), "morok.abi.car.mval");
        Value *MaskedOz =
            B.CreateXor(Oz, ConstantInt::get(I64, K2), "morok.abi.car.moz");

        Value *Vec = PoisonValue::get(V2I64);
        Vec = B.CreateInsertElement(Vec, MaskedVal,
                                    ConstantInt::get(I32, lane),
                                    "morok.abi.car.ins0");
        Vec = B.CreateInsertElement(Vec, MaskedOz,
                                    ConstantInt::get(I32, otherLane),
                                    "morok.abi.car.ins1");
        // Swap the two SIMD lanes so the value physically moves across lanes.
        Value *Shuf = B.CreateShuffleVector(Vec, PoisonValue::get(V2I64),
                                            ArrayRef<int>{1, 0},
                                            "morok.abi.car.shuf");
        // After <1, 0> swap, MaskedVal is at `otherLane` and MaskedOz is at `lane`.
        Value *ExtVal = B.CreateExtractElement(
            Shuf, ConstantInt::get(I32, otherLane), "morok.abi.car.extv");
        Value *ExtOz = B.CreateExtractElement(
            Shuf, ConstantInt::get(I32, lane), "morok.abi.car.extz");
        Value *UnmVal =
            B.CreateXor(ExtVal, ConstantInt::get(I64, K1), "morok.abi.car.uv");
        Value *UnmOz =
            B.CreateXor(ExtOz, ConstantInt::get(I64, K2), "morok.abi.car.uz");
        Value *Recomb = B.CreateXor(UnmVal, UnmOz, "morok.abi.car.out");
        Value *FinalVal =
            is32 ? B.CreateTrunc(Recomb, BO->getType(), "morok.abi.car.tr")
                 : Recomb;

        // Replace uses of BO outside our newly emitted sequence.
        SmallPtrSet<Instruction *, 16> OwnInsts;
        for (Instruction *Cur = NextIt->getPrevNode(); Cur && Cur != BO;
             Cur = Cur->getPrevNode()) {
            OwnInsts.insert(Cur);
        }
        // Note: `B` inserts right before `NextIt`, so everything inserted lies
        // strictly between `BO` and `NextIt`!
        BO->replaceUsesWithIf(FinalVal, [&](Use &U) {
            if (auto *UI = dyn_cast<Instruction>(U.getUser()))
                return !OwnInsts.contains(UI);
            return true;
        });
        changed = true;
    }

    if (changed) {
        relaxMemoryAttrs(F);
        invalidateCallerEffects(F);
    }
    return changed;
}

// Build the scrambled private implementation function by cloning `OrigF`'s body
// into `Impl` according to `plan`.
Function *createScrambledImpl(Module &M, Function &OrigF, const AbiPlan &plan,
                              const ChameleonAbiParams &params,
                              ir::IRRandom &rng, bool &carouselApplied) {
    carouselApplied = false;
    LLVMContext &Ctx = M.getContext();
    Type *I64 = Type::getInt64Ty(Ctx);
    Type *I32 = Type::getInt32Ty(Ctx);
    auto *V2I64 = FixedVectorType::get(I64, 2);

    std::string ImplName = ("morok.abi.impl." + OrigF.getName()).str();
    Function *Impl = Function::Create(plan.newFnTy, GlobalValue::PrivateLinkage,
                                      ImplName, &M);
    Impl->setCallingConv(plan.cc);
    copySafeFnAttributes(OrigF, *Impl);

    BasicBlock *EntryBB = BasicBlock::Create(Ctx, "morok.abi.entry", Impl);
    IRBuilder<> EB(EntryBB);

    // Decode each original parameter from its scrambled/permuted slot.
    ValueToValueMapTy VMap;
    for (unsigned origIdx = 0; origIdx < OrigF.arg_size(); ++origIdx) {
        const unsigned newIdx = plan.origToNewIdx[origIdx];
        const ParamSpec &ps = plan.newOrder[newIdx];
        Value *RawArg = Impl->getArg(newIdx);
        Value *Decoded = RawArg;

        if (ps.vectorSmuggled) {
            const unsigned otherLane = 1u - ps.smuggleLane;
            Value *VReal = EB.CreateExtractElement(
                RawArg, ConstantInt::get(I32, ps.smuggleLane),
                "morok.abi.unsmug.r");
            Value *VMask = EB.CreateExtractElement(
                RawArg, ConstantInt::get(I32, otherLane),
                "morok.abi.unsmug.m");
            Value *Raw64 = ps.smuggleUseSub
                               ? EB.CreateAdd(VReal, VMask, "morok.abi.unsmug")
                               : EB.CreateXor(VReal, VMask, "morok.abi.unsmug");
            Decoded = (ps.origTy == I64)
                          ? Raw64
                          : EB.CreateTrunc(Raw64, ps.origTy, "morok.abi.tr");
        } else if (ps.blindedByKey && ps.keySlotPos >= 0) {
            Value *Key64 = Impl->getArg(static_cast<unsigned>(ps.keySlotPos));
            Value *Key =
                (ps.origTy == I64)
                    ? Key64
                    : EB.CreateTrunc(Key64, ps.origTy, "morok.abi.k");
            Decoded = ps.keyUseSub
                          ? EB.CreateAdd(RawArg, Key, "morok.abi.unblind")
                          : EB.CreateXor(RawArg, Key, "morok.abi.unblind");
        }

        VMap[OrigF.getArg(origIdx)] = Decoded;
    }

    SmallVector<ReturnInst *, 8> Returns;
    CloneFunctionInto(Impl, &OrigF, VMap,
                      CloneFunctionChangeType::LocalChangesOnly, Returns);
    // CloneFunctionInto copies OldFunc's calling convention, dso_local, and
    // full AttributeList onto Impl — re-apply our scrambled calling convention,
    // local linkage metadata, and sanitized attributes AFTER cloning!
    Impl->setLinkage(GlobalValue::PrivateLinkage);
    Impl->setDSOLocal(true);
    Impl->setVisibility(GlobalValue::DefaultVisibility);
    Impl->setComdat(nullptr);
    Impl->setCallingConv(plan.cc);
    Impl->setAttributes(AttributeList{});
    copySafeFnAttributes(OrigF, *Impl);
    // Strip debug info from the private scrambled clone so callers with debug
    // info can call it cleanly without !dbg scope conflicts.
    stripDebugInfo(*Impl);

    // Merge the cloned entry block directly into `EntryBB` so all static
    // `AllocaInst`s stay inside `Impl->getEntryBlock()`.
    auto *ClonedEntry = cast<BasicBlock>(VMap[&OrigF.getEntryBlock()]);
    // Move constant-sized static allocas from ClonedEntry to the very start of
    // EntryBB, then splice the rest after the parameter-decoding instructions.
    SmallVector<AllocaInst *, 8> StaticAllocas;
    for (Instruction &I : *ClonedEntry) {
        if (auto *AI = dyn_cast<AllocaInst>(&I)) {
            if (isa<ConstantInt>(AI->getArraySize()))
                StaticAllocas.push_back(AI);
        }
    }
    Instruction *EntryTop = EntryBB->empty() ? nullptr : &EntryBB->front();
    for (AllocaInst *AI : StaticAllocas) {
        if (EntryTop)
            AI->moveBefore(*EntryBB, EntryTop->getIterator());
        else
            AI->moveBefore(*EntryBB, EntryBB->end());
    }
    // Redirect every successor PHINode referencing ClonedEntry to EntryBB
    // BEFORE splicing ClonedEntry's terminator out (replaceSuccessorsPhiUsesWith
    // inspects ClonedEntry's terminator to locate successors).
    ClonedEntry->replaceSuccessorsPhiUsesWith(EntryBB);
    EntryBB->splice(EntryBB->end(), ClonedEntry);
    ClonedEntry->eraseFromParent();

    // Rewrite every ReturnInst in Impl if shadow return is enabled.
    if (plan.shadowRet.enabled) {
        for (ReturnInst *RI : Returns) {
            IRBuilder<> RB(RI);
            Value *OrigRet = RI->getReturnValue();
            Value *Val64 =
                (OrigRet->getType() == I64)
                    ? OrigRet
                    : RB.CreateZExt(OrigRet, I64, "morok.abi.sret.z");

            Value *Share0 = nullptr;
            if (plan.shadowRet.keyNewIdx >= 0) {
                Value *Key = Impl->getArg(
                    static_cast<unsigned>(plan.shadowRet.keyNewIdx));
                Share0 = RB.CreateXor(
                    Key, ConstantInt::get(I64, plan.shadowRet.shareSalt),
                    "morok.abi.sret.s0");
            } else {
                Share0 = ConstantInt::get(I64, plan.shadowRet.shareSalt);
            }

            Value *Share1 =
                plan.shadowRet.useSub
                    ? RB.CreateSub(Val64, Share0, "morok.abi.sret.s1")
                    : RB.CreateXor(Val64, Share0, "morok.abi.sret.s1");
            Value *Noise = RB.CreateXor(
                Share0, ConstantInt::get(I64, plan.shadowRet.noiseSalt),
                "morok.abi.sret.noise");

            const unsigned otherLane = 1u - plan.shadowRet.vecLane;
            Value *Vec = PoisonValue::get(V2I64);
            Vec = RB.CreateInsertElement(
                Vec, Share1, ConstantInt::get(I32, plan.shadowRet.vecLane),
                "morok.abi.sret.v0");
            Vec = RB.CreateInsertElement(Vec, Noise,
                                         ConstantInt::get(I32, otherLane),
                                         "morok.abi.sret.v1");

            Value *RetAgg = ConstantAggregateZero::get(plan.shadowRet.newRetTy);
            RetAgg = RB.CreateInsertValue(RetAgg, Share0, {0},
                                          "morok.abi.sret.a0");
            RetAgg =
                RB.CreateInsertValue(RetAgg, Vec, {1}, "morok.abi.sret.a1");
            RB.CreateRet(RetAgg);
            RI->eraseFromParent();
        }
    }

    if (params.register_carousel)
        carouselApplied = applyRegisterCarousel(*Impl, M, rng);

    return Impl;
}

// Build the scrambled argument list at a call site given the original args.
SmallVector<Value *, 12>
buildScrambledCallArgs(IRBuilderBase &B, const AbiPlan &plan,
                       ArrayRef<Value *> OrigArgs, ir::IRRandom &rng) {
    LLVMContext &Ctx = B.getContext();
    Type *I64 = Type::getInt64Ty(Ctx);
    Type *I32 = Type::getInt32Ty(Ctx);
    auto *V2I64 = FixedVectorType::get(I64, 2);

    // Derive a cheap live 64-bit seed from any integer argument at the call site.
    Value *LiveSeed = nullptr;
    for (Value *A : OrigArgs) {
        if (auto *IT = dyn_cast<IntegerType>(A->getType())) {
            if (IT->getBitWidth() <= 64) {
                Value *Z = (IT->getBitWidth() == 64)
                               ? A
                               : B.CreateZExt(A, I64, "morok.abi.seed.z");
                LiveSeed = LiveSeed ? B.CreateXor(LiveSeed, Z) : Z;
            }
        }
    }

    SmallVector<Value *, 12> NewArgs(plan.newOrder.size(), nullptr);

    // First populate all decoy/key slots so blinded parameters can reference them.
    for (unsigned i = 0; i < plan.newOrder.size(); ++i) {
        const ParamSpec &ps = plan.newOrder[i];
        if (!ps.isDecoy)
            continue;
        Value *Salt = ConstantInt::get(I64, ps.smuggleSalt ^ rng.next());
        if (LiveSeed)
            NewArgs[i] = B.CreateXor(LiveSeed, Salt, "morok.abi.decoy");
        else
            NewArgs[i] = Salt;
    }

    // Now populate original arguments (with optional vector smuggling / blinding).
    for (unsigned i = 0; i < plan.newOrder.size(); ++i) {
        const ParamSpec &ps = plan.newOrder[i];
        if (ps.isDecoy)
            continue;
        Value *OrigVal = OrigArgs[ps.origIdx];
        if (ps.vectorSmuggled) {
            Value *V64 = (ps.origTy == I64)
                             ? OrigVal
                             : B.CreateZExt(OrigVal, I64, "morok.abi.smug.z");
            Value *Mask = ConstantInt::get(I64, ps.smuggleSalt ^ rng.next());
            if (LiveSeed)
                Mask = B.CreateXor(LiveSeed, Mask, "morok.abi.smug.m");
            Value *Encoded =
                ps.smuggleUseSub
                    ? B.CreateSub(V64, Mask, "morok.abi.smug.e")
                    : B.CreateXor(V64, Mask, "morok.abi.smug.e");
            const unsigned otherLane = 1u - ps.smuggleLane;
            Value *Vec = PoisonValue::get(V2I64);
            Vec = B.CreateInsertElement(
                Vec, Encoded, ConstantInt::get(I32, ps.smuggleLane),
                "morok.abi.smug.v0");
            Vec = B.CreateInsertElement(Vec, Mask,
                                        ConstantInt::get(I32, otherLane),
                                        "morok.abi.smug.v1");
            NewArgs[i] = Vec;
        } else if (ps.blindedByKey && ps.keySlotPos >= 0) {
            Value *Key64 = NewArgs[static_cast<unsigned>(ps.keySlotPos)];
            Value *Key =
                (ps.origTy == I64)
                    ? Key64
                    : B.CreateTrunc(Key64, ps.origTy, "morok.abi.bk");
            NewArgs[i] =
                ps.keyUseSub
                    ? B.CreateSub(OrigVal, Key, "morok.abi.blind")
                    : B.CreateXor(OrigVal, Key, "morok.abi.blind");
        } else {
            NewArgs[i] = OrigVal;
        }
    }

    return NewArgs;
}

Value *decodeShadowReturn(IRBuilderBase &B, Value *CallRes,
                          const ShadowRetSpec &sr) {
    Type *I32 = Type::getInt32Ty(B.getContext());
    Type *I64 = Type::getInt64Ty(B.getContext());
    Value *Share0 = B.CreateExtractValue(CallRes, {0}, "morok.abi.r.s0");
    Value *Vec = B.CreateExtractValue(CallRes, {1}, "morok.abi.r.vec");
    Value *Share1 = B.CreateExtractElement(
        Vec, ConstantInt::get(I32, sr.vecLane), "morok.abi.r.s1");
    Value *Raw64 = sr.useSub ? B.CreateAdd(Share1, Share0, "morok.abi.r.raw")
                             : B.CreateXor(Share1, Share0, "morok.abi.r.raw");
    return (sr.origRetTy == I64)
               ? Raw64
               : B.CreateTrunc(Raw64, sr.origRetTy, "morok.abi.r.tr");
}

void rewriteCallSite(CallBase *OldCB, Function *Impl, const AbiPlan &plan,
                     ir::IRRandom &rng) {
    IRBuilder<> B(OldCB);
    B.SetCurrentDebugLocation(OldCB->getDebugLoc());

    SmallVector<Value *, 12> OrigArgs;
    OrigArgs.reserve(OldCB->arg_size());
    for (Value *A : OldCB->args())
        OrigArgs.push_back(A);

    SmallVector<Value *, 12> NewArgs =
        buildScrambledCallArgs(B, plan, OrigArgs, rng);

    if (auto *OldCI = dyn_cast<CallInst>(OldCB)) {
        CallInst *NewCI = B.CreateCall(plan.newFnTy, Impl, NewArgs);
        NewCI->setCallingConv(plan.cc);
        if (OldCI->doesNotThrow())
            NewCI->setDoesNotThrow();
        NewCI->setDebugLoc(OldCI->getDebugLoc());

        Value *Replacement = NewCI;
        if (plan.shadowRet.enabled)
            Replacement = decodeShadowReturn(B, NewCI, plan.shadowRet);

        if (!OldCI->getType()->isVoidTy())
            OldCI->replaceAllUsesWith(Replacement);
        OldCI->eraseFromParent();
    } else if (auto *OldII = dyn_cast<InvokeInst>(OldCB)) {
        // Note: shadowRet is disabled whenever any callsite is an InvokeInst.
        InvokeInst *NewII =
            B.CreateInvoke(plan.newFnTy, Impl, OldII->getNormalDest(),
                           OldII->getUnwindDest(), NewArgs);
        NewII->setCallingConv(plan.cc);
        NewII->setDebugLoc(OldII->getDebugLoc());
        if (!OldII->getType()->isVoidTy())
            OldII->replaceAllUsesWith(NewII);
        OldII->eraseFromParent();
    }
}

void turnIntoTrampoline(Function &PubF, Function *Impl, const AbiPlan &plan,
                        bool carouselApplied, ir::IRRandom &rng) {
    // Keep PubF's exact C-ABI signature, linkage, visibility, comdat, and
    // DISubprogram intact; replace its body with a thin C-ABI forwarder.
    DISubprogram *SP = PubF.getSubprogram();
    PubF.deleteBody();
    if (SP)
        PubF.setSubprogram(SP);

    // Relax memory effects if the scrambled Impl emitted volatile carousel ops.
    if (carouselApplied) {
        relaxMemoryAttrs(PubF);
        invalidateCallerEffects(PubF);
    }

    BasicBlock *EntryBB =
        BasicBlock::Create(PubF.getContext(), "entry", &PubF);
    IRBuilder<> B(EntryBB);

    SmallVector<Value *, 12> OrigArgs;
    OrigArgs.reserve(PubF.arg_size());
    for (Argument &A : PubF.args())
        OrigArgs.push_back(&A);

    SmallVector<Value *, 12> NewArgs =
        buildScrambledCallArgs(B, plan, OrigArgs, rng);
    CallInst *CI = B.CreateCall(plan.newFnTy, Impl, NewArgs);
    CI->setCallingConv(plan.cc);
    if (PubF.doesNotThrow())
        CI->setDoesNotThrow();

    if (PubF.getReturnType()->isVoidTy()) {
        B.CreateRetVoid();
    } else {
        Value *RetVal = plan.shadowRet.enabled
                            ? decodeShadowReturn(B, CI, plan.shadowRet)
                            : static_cast<Value *>(CI);
        B.CreateRet(RetVal);
    }
}

} // namespace

bool chameleonAbiModule(Module &M, const ChameleonAbiParams &params,
                        ir::IRRandom &rng) {
    if (params.probability == 0 || params.max_functions == 0)
        return false;

    // Deterministic snapshot of candidate functions before mutating the module.
    struct Candidate {
        Function *F = nullptr;
        bool isLeaf = false;
        bool inPlace = false;
        bool hasInvoke = false;
    };
    SmallVector<Candidate, 32> Candidates;

    for (Function &F : M) {
        bool isLeaf = false;
        if (!isBaseEligible(F, isLeaf))
            continue;

        SmallVector<CallBase *, 8> DummySites;
        bool hasInvoke = false;
        const bool inPlace = canScrambleInPlace(F, DummySites, hasInvoke);
        if (!inPlace && !params.wrap_public)
            continue;

        Candidates.push_back({&F, isLeaf, inPlace, hasInvoke});
    }

    if (Candidates.empty())
        return false;

    bool changed = false;
    std::uint32_t transformed = 0;

    for (const Candidate &C : Candidates) {
        if (transformed >= params.max_functions)
            break;
        if (!rng.chance(params.probability))
            continue;

        Function *F = C.F;
        SmallVector<CallBase *, 8> CallSites;
        bool hasInvoke = false;
        // Re-check in-place eligibility in case an earlier transform altered users.
        const bool inPlace = canScrambleInPlace(*F, CallSites, hasInvoke);
        if (!inPlace && !params.wrap_public)
            continue;

        const bool allowShadowRet = !inPlace || !hasInvoke;
        const AbiPlan plan =
            buildAbiPlan(M, *F, params, rng, C.isLeaf, allowShadowRet);

        bool carouselApplied = false;
        Function *Impl =
            createScrambledImpl(M, *F, plan, params, rng, carouselApplied);

        if (inPlace) {
            // Clear F's old body first so any self-recursive calls inside the
            // old body disappear and only live callers (including cloned
            // self-recursive calls inside Impl) remain in F->users().
            F->deleteBody();
            SmallVector<CallBase *, 8> LiveSites;
            for (User *U : F->users()) {
                if (auto *CB = dyn_cast<CallBase>(U))
                    LiveSites.push_back(CB);
            }
            for (CallBase *CB : LiveSites)
                rewriteCallSite(CB, Impl, plan, rng);
            if (carouselApplied)
                invalidateCallerEffects(*Impl);
            if (F->use_empty())
                F->eraseFromParent();
            else
                turnIntoTrampoline(*F, Impl, plan, carouselApplied, rng);
        } else {
            turnIntoTrampoline(*F, Impl, plan, carouselApplied, rng);
        }

        ++transformed;
        changed = true;
    }

    return changed;
}

PreservedAnalyses ChameleonAbiPass::run(Module &M, ModuleAnalysisManager &) {
    ir::IRRandom rng(engine_);
    return chameleonAbiModule(M, params_, rng) ? PreservedAnalyses::none()
                                               : PreservedAnalyses::all();
}

} // namespace morok::passes
