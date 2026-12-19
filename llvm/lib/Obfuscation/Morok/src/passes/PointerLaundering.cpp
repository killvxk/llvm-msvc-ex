// SPDX-License-Identifier: MIT
//
// Morok — modular LLVM IR obfuscator.
//
// morok/passes/PointerLaundering.cpp
//
// Pointer/scalar laundering targets the decompiler value layer: pointer
// operands cross an integer boundary and return through a computed byte GEP,
// while integer and scalar FP SSA values round-trip through a vector byte view
// or a covering byte-width view.  Both rewrites preserve the value but poison
// simple alias/type propagation.

#include "morok/passes/PointerLaundering.hpp"

#include "morok/ir/PolyPrimitives.hpp"

#include "llvm/ADT/SmallPtrSet.h"
#include "llvm/ADT/SmallVector.h"
#include "llvm/IR/Constants.h"
#include "llvm/IR/DataLayout.h"
#include "llvm/IR/DerivedTypes.h"
#include "llvm/IR/Function.h"
#include "llvm/IR/GlobalVariable.h"
#include "llvm/IR/IRBuilder.h"
#include "llvm/IR/Instructions.h"
#include "llvm/IR/IntrinsicInst.h"
#include "llvm/IR/Module.h"
#include "llvm/IR/NoFolder.h"

#include <cstdint>
#include <vector>

using namespace llvm;

namespace morok::passes {

namespace {

constexpr std::size_t kMaxPointerLaunderTargets = 128;
constexpr std::size_t kMaxScalarLaunderTargets = 128;

struct PointerTarget {
    Instruction *user = nullptr;
    unsigned operandIndex = 0;
    Value *pointer = nullptr;
};

struct ScalarLaunderResult {
    Value *replacement = nullptr;
    SmallVector<Instruction *, 5> generated;
};

bool canRoundTripPointer(const DataLayout &DL, Type *ptrTy) {
    auto *PT = dyn_cast<PointerType>(ptrTy);
    if (!PT)
        return false;
    const unsigned as = PT->getAddressSpace();
    return !DL.isNonIntegralAddressSpace(as);
}

bool isPassGenerated(const Value *V) {
    if (const auto *I = dyn_cast<Instruction>(V))
        return I->getName().starts_with("morok.ptr") ||
               I->getName().starts_with("morok.int");
    return false;
}

bool isSupportedScalarFp(Type *Ty) {
    return Ty->isHalfTy() || Ty->isBFloatTy() || Ty->isFloatTy() ||
           Ty->isDoubleTy();
}

IntegerType *integerCarrierForFp(Type *Ty) {
    if (Ty->isHalfTy() || Ty->isBFloatTy())
        return IntegerType::get(Ty->getContext(), 16);
    if (Ty->isFloatTy())
        return IntegerType::get(Ty->getContext(), 32);
    if (Ty->isDoubleTy())
        return IntegerType::get(Ty->getContext(), 64);
    return nullptr;
}

bool isLaunderableScalar(Type *Ty) {
    if (auto *IT = dyn_cast<IntegerType>(Ty)) {
        const unsigned bits = IT->getBitWidth();
        return bits >= 1 && bits <= 1024;
    }
    return isSupportedScalarFp(Ty);
}

bool safeCallPointerArgs(const CallBase &CB) {
    if (CB.isInlineAsm() || CB.hasOperandBundles() || CB.isMustTailCall())
        return false;
    if (Function *Callee = CB.getCalledFunction())
        if (Callee->isIntrinsic())
            return false;
    return true;
}

bool safeReturnPointer(ReturnInst &RI) {
    if (!RI.getReturnValue())
        return false;
    Instruction *Prev = RI.getPrevNode();
    if (auto *CI = dyn_cast_or_null<CallInst>(Prev))
        if (CI->isMustTailCall())
            return false;
    return true;
}

// A swifterror pointer (a swifterror alloca or a swifterror argument) may only
// be loaded/stored or passed directly as a swifterror call argument.  Running
// ptrtoint on it, or replacing a swifterror call operand with a laundered GEP
// while the swifterror call-site attribute remains, produces IR the verifier
// rejects (and miscompiles the Swift error ABI if verification is skipped).
// Mirrors the guards in PathExplosion / StackCoalescing / Virtualization /
// AdversarialFunctionMerging.  Always false on non-Swift IR.
bool isSwiftErrorValue(const Value *ptr) {
    if (const auto *Arg = dyn_cast<Argument>(ptr))
        return Arg->hasSwiftErrorAttr();
    if (const auto *AI = dyn_cast<AllocaInst>(ptr))
        return AI->isSwiftError();
    return false;
}

void addPointerOperand(const DataLayout &DL, Instruction &I, unsigned index,
                       std::vector<PointerTarget> &targets) {
    if (targets.size() >= kMaxPointerLaunderTargets)
        return;
    Value *ptr = I.getOperand(index);
    if (isPassGenerated(ptr))
        return;
    if (isSwiftErrorValue(ptr))
        return;
    if (canRoundTripPointer(DL, ptr->getType()))
        targets.push_back(PointerTarget{&I, index, ptr});
}

void collectPointerTargets(Function &F, const DataLayout &DL,
                           std::vector<PointerTarget> &targets) {
    for (BasicBlock &BB : F) {
        for (Instruction &I : BB) {
            if (targets.size() >= kMaxPointerLaunderTargets)
                break;
            if (auto *LI = dyn_cast<LoadInst>(&I)) {
                addPointerOperand(DL, I, LI->getPointerOperandIndex(), targets);
                continue;
            }
            if (auto *SI = dyn_cast<StoreInst>(&I)) {
                addPointerOperand(DL, I, SI->getPointerOperandIndex(), targets);
                continue;
            }
            if (auto *GEP = dyn_cast<GetElementPtrInst>(&I)) {
                addPointerOperand(DL, I, GEP->getPointerOperandIndex(),
                                  targets);
                continue;
            }
            if (auto *ARMW = dyn_cast<AtomicRMWInst>(&I)) {
                addPointerOperand(DL, I, ARMW->getPointerOperandIndex(),
                                  targets);
                continue;
            }
            if (auto *ACX = dyn_cast<AtomicCmpXchgInst>(&I)) {
                addPointerOperand(DL, I, ACX->getPointerOperandIndex(),
                                  targets);
                continue;
            }
            if (auto *MI = dyn_cast<MemIntrinsic>(&I)) {
                addPointerOperand(DL, I, MI->getRawDestUse().getOperandNo(),
                                  targets);
                if (auto *MT = dyn_cast<MemTransferInst>(MI))
                    addPointerOperand(
                        DL, I, MT->getRawSourceUse().getOperandNo(), targets);
                continue;
            }
            if (auto *CB = dyn_cast<CallBase>(&I)) {
                if (!safeCallPointerArgs(*CB))
                    continue;
                for (unsigned Arg = 0; Arg < CB->arg_size(); ++Arg) {
                    // A swifterror call argument must remain a direct reference
                    // to a swifterror alloca/parameter; never launder it.
                    if (CB->paramHasAttr(Arg, Attribute::SwiftError) ||
                        CB->paramHasAttr(Arg, Attribute::InAlloca) ||
                        CB->paramHasAttr(Arg, Attribute::Preallocated))
                        continue;
                    if (CB->getArgOperand(Arg)->getType()->isPointerTy())
                        addPointerOperand(
                            DL, I, CB->getArgOperandUse(Arg).getOperandNo(),
                            targets);
                }
                continue;
            }
            if (auto *RI = dyn_cast<ReturnInst>(&I)) {
                if (safeReturnPointer(*RI) &&
                    RI->getReturnValue()->getType()->isPointerTy())
                    addPointerOperand(DL, I, 0, targets);
                continue;
            }
        }
        if (targets.size() >= kMaxPointerLaunderTargets)
            break;
    }
}

bool canLaunderScalar(const Instruction &I) {
    if (I.isTerminator() || isa<PHINode>(I) || isa<AllocaInst>(I) ||
        isa<LandingPadInst>(I) || isa<IntrinsicInst>(I))
        return false;
    // A `musttail` call must be immediately followed by the `ret`; inserting
    // launder instructions after it would break that adjacency.
    if (const auto *CI = dyn_cast<CallInst>(&I))
        if (CI->isMustTailCall())
            return false;
    if (isa<BitCastInst>(&I)) {
        if (const auto *Prev = dyn_cast_or_null<CallInst>(I.getPrevNode()))
            if (Prev->isMustTailCall())
                return false;
    }
    if (isPassGenerated(&I))
        return false;

    return isLaunderableScalar(I.getType()) && I.getNextNode();
}

void collectScalarTargets(Function &F, std::vector<Instruction *> &targets) {
    for (BasicBlock &BB : F) {
        for (Instruction &I : BB) {
            if (targets.size() >= kMaxScalarLaunderTargets)
                break;
            if (canLaunderScalar(I))
                targets.push_back(&I);
        }
        if (targets.size() >= kMaxScalarLaunderTargets)
            break;
    }
}

ConstantInt *randomConstant(IntegerType *Ty, ir::IRRandom &rng) {
    return rng.constInt(Ty);
}

Value *volatileKeyWithInit(Module &M, IRBuilder<NoFolder> &B, IntegerType *Ty,
                           ConstantInt *Init, const Twine &name) {
    auto *GV = new GlobalVariable(M, Ty, /*isConstant=*/false,
                                  GlobalValue::PrivateLinkage, Init,
                                  "morok.ptr.key");
    GV->setUnnamedAddr(GlobalValue::UnnamedAddr::Global);
    GV->setAlignment(Align(8));
    return B.CreateLoad(Ty, GV, /*isVolatile=*/true, name);
}

Value *launderPointer(Module &M, const DataLayout &DL, Instruction &user,
                      Value *ptr, ir::IRRandom &rng) {
    auto *PtrTy = cast<PointerType>(ptr->getType());
    const unsigned as = PtrTy->getAddressSpace();
    auto *IntPtrTy = DL.getIntPtrType(M.getContext(), as);
    IRBuilder<NoFolder> B(&user);

    Value *bits = B.CreatePtrToInt(ptr, IntPtrTy, "morok.ptr.bits");
    // Pair two distinct private globals (keeping exact 2 morok.ptr.key globals
    // per pointer launder) so encode/decode never cancel in pure SSA.
    const unsigned codec = rng.range(3);
    ConstantInt *k1 = randomConstant(IntPtrTy, rng);
    ConstantInt *delta = randomConstant(IntPtrTy, rng);
    APInt k2Val = (codec == 0) ? (k1->getValue() ^ delta->getValue())
                               : (k1->getValue() + delta->getValue());
    ConstantInt *k2 = cast<ConstantInt>(ConstantInt::get(IntPtrTy, k2Val));
    Value *keyA =
        volatileKeyWithInit(M, B, IntPtrTy, k1, "morok.ptr.key.load.a");
    Value *keyB =
        volatileKeyWithInit(M, B, IntPtrTy, k2, "morok.ptr.key.load.b");
    Value *raw = nullptr;
    if (codec == 0) {
        Value *mixed = B.CreateXor(bits, keyA, "morok.ptr.mix");
        Value *kRec = B.CreateXor(keyB, delta, "morok.ptr.key.rec");
        raw = B.CreateXor(mixed, kRec, "morok.ptr.raw");
    } else if (codec == 1) {
        Value *mixed = B.CreateAdd(bits, keyA, "morok.ptr.mix");
        Value *kRec = B.CreateSub(keyB, delta, "morok.ptr.key.rec");
        raw = B.CreateSub(mixed, kRec, "morok.ptr.raw");
    } else {
        Value *mixed = B.CreateSub(bits, keyA, "morok.ptr.mix");
        Value *kRec = B.CreateSub(keyB, delta, "morok.ptr.key.rec");
        raw = B.CreateAdd(mixed, kRec, "morok.ptr.raw");
    }
    Value *round = B.CreateIntToPtr(raw, PtrTy, "morok.ptr.round");

    Value *zero = ir::emitOpaqueZero(B, M, rng, IntPtrTy, bits,
                                     "morok.ptr.oz");
    return B.CreateGEP(B.getInt8Ty(), round, zero, "morok.ptr.gep");
}

ScalarLaunderResult launderIntegerBits(IRBuilder<NoFolder> &B, Value *input,
                                       IntegerType *Ty, ir::IRRandom &rng,
                                       const Twine &outputName) {
    const unsigned bits = Ty->getBitWidth();
    const unsigned lanes = (bits + 7u) / 8u;
    auto *WorkTy =
        bits % 8u == 0 ? Ty : IntegerType::get(Ty->getContext(), lanes * 8u);
    auto *VecTy =
        FixedVectorType::get(Type::getInt8Ty(Ty->getContext()), lanes);

    Value *Work = input;
    if (WorkTy != Ty)
        Work = B.CreateZExt(input, WorkTy, "morok.int.wide");
    Value *bytes = B.CreateBitCast(Work, VecTy, "morok.int.bytes");

    SmallVector<int, 16> perm;
    perm.reserve(lanes);
    for (unsigned i = 0; i < lanes; ++i)
        perm.push_back(static_cast<int>(i));
    if (lanes >= 2) {
        for (unsigned i = lanes; i > 1; --i) {
            const unsigned j = rng.range(i);
            std::swap(perm[i - 1], perm[j]);
        }
        bool isIdentity = true;
        for (unsigned i = 0; i < lanes; ++i)
            if (perm[i] != static_cast<int>(i))
                isIdentity = false;
        if (isIdentity)
            std::swap(perm[0], perm[1]);
    }
    SmallVector<int, 16> invPerm(lanes, 0);
    for (unsigned i = 0; i < lanes; ++i)
        invPerm[static_cast<unsigned>(perm[i])] = static_cast<int>(i);

    Value *shuffled = B.CreateShuffleVector(bytes, PoisonValue::get(VecTy),
                                            perm, "morok.int.shuffle");
    Value *permInt = B.CreateBitCast(shuffled, WorkTy, "morok.int.perm.bits");
    Value *salt = rng.constInt(WorkTy);
    const bool useAdd = rng.range(2) == 0;
    Value *masked = useAdd ? B.CreateAdd(permInt, salt, "morok.int.perm.mask")
                           : B.CreateXor(permInt, salt, "morok.int.perm.mask");
    Value *unmasked =
        useAdd ? B.CreateSub(masked, salt, "morok.int.perm.unmask")
               : B.CreateXor(masked, salt, "morok.int.perm.unmask");
    Value *permVec = B.CreateBitCast(unmasked, VecTy, "morok.int.perm.vec");
    Value *restored =
        lanes >= 2
            ? B.CreateShuffleVector(permVec, PoisonValue::get(VecTy), invPerm,
                                    "morok.int.unshuffle")
            : permVec;
    Value *wideBack = B.CreateBitCast(restored, WorkTy, "morok.int.wide.value");
    Value *back =
        WorkTy == Ty ? wideBack : B.CreateTrunc(wideBack, Ty, outputName);

    ScalarLaunderResult result;
    result.replacement = back;
    auto track = [&](Value *V) {
        if (auto *Inst = dyn_cast<Instruction>(V))
            result.generated.push_back(Inst);
    };
    if (Work != input)
        track(Work);
    track(bytes);
    track(shuffled);
    track(permInt);
    track(masked);
    track(unmasked);
    track(permVec);
    if (restored != permVec)
        track(restored);
    track(wideBack);
    if (back != wideBack)
        track(back);
    return result;
}

ScalarLaunderResult launderScalar(Instruction &I, ir::IRRandom &rng) {
    IRBuilder<NoFolder> B(I.getNextNode());
    if (auto *Ty = dyn_cast<IntegerType>(I.getType()))
        return launderIntegerBits(B, &I, Ty, rng, "morok.int.value");

    auto *CarrierTy = integerCarrierForFp(I.getType());
    Value *bits = B.CreateBitCast(&I, CarrierTy, "morok.int.fpbits");
    ScalarLaunderResult result =
        launderIntegerBits(B, bits, CarrierTy, rng, "morok.int.fpbits.value");
    Value *fp =
        B.CreateBitCast(result.replacement, I.getType(), "morok.int.fpvalue");
    result.replacement = fp;
    result.generated.insert(result.generated.begin(), cast<Instruction>(bits));
    result.generated.push_back(cast<Instruction>(fp));
    return result;
}

void replaceScalarUses(Instruction &I, const ScalarLaunderResult &result) {
    SmallPtrSet<const User *, 4> generated;
    for (Instruction *generatedInst : result.generated)
        generated.insert(generatedInst);

    I.replaceUsesWithIf(result.replacement, [&](Use &U) {
        return !generated.contains(U.getUser());
    });
}

} // namespace

bool pointerLaunderFunction(Function &F, const PointerLaunderParams &params,
                            ir::IRRandom &rng) {
    if (F.isDeclaration())
        return false;

    Module *M = F.getParent();
    if (!M)
        return false;
    const DataLayout &DL = M->getDataLayout();

    std::vector<PointerTarget> pointerTargets;
    std::vector<Instruction *> scalarTargets;
    if (params.pointer_probability > 0)
        collectPointerTargets(F, DL, pointerTargets);
    if (params.integer_probability > 0)
        collectScalarTargets(F, scalarTargets);

    bool changed = false;

    for (const PointerTarget &target : pointerTargets) {
        if (!rng.chance(params.pointer_probability))
            continue;
        Value *replacement =
            launderPointer(*M, DL, *target.user, target.pointer, rng);
        target.user->setOperand(target.operandIndex, replacement);
        changed = true;
    }

    for (Instruction *I : scalarTargets) {
        if (!rng.chance(params.integer_probability))
            continue;
        ScalarLaunderResult replacement = launderScalar(*I, rng);
        replaceScalarUses(*I, replacement);
        changed = true;
    }

    return changed;
}

PreservedAnalyses PointerLaunderingPass::run(Function &F,
                                             FunctionAnalysisManager &) {
    if (F.isDeclaration())
        return PreservedAnalyses::all();
    ir::IRRandom rng(engine_);
    return pointerLaunderFunction(F, params_, rng) ? PreservedAnalyses::none()
                                                   : PreservedAnalyses::all();
}

} // namespace morok::passes
