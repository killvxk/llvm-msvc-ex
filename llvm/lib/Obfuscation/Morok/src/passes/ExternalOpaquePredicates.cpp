// SPDX-License-Identifier: MIT
//
// Morok — modular LLVM IR obfuscator.
//
// morok/passes/ExternalOpaquePredicates.cpp
//
// External/volatile-derived opaque predicates.  Each selected block is guarded
// by two calls to a noinline/optnone helper that volatile-loads a private
// per-module seed and mixes a call-site tag.  Calling the helper twice with the
// same arguments yields equal values at runtime, while the side-effecting
// helper prevents local algebraic simplification and IPO constant folding.

#include "morok/passes/ExternalOpaquePredicates.hpp"

#include "morok/ir/PolyPrimitives.hpp"

#include "llvm/IR/Attributes.h"
#include "llvm/IR/BasicBlock.h"
#include "llvm/IR/Constants.h"
#include "llvm/IR/Function.h"
#include "llvm/IR/GlobalVariable.h"
#include "llvm/IR/IRBuilder.h"
#include "llvm/IR/Instructions.h"
#include "llvm/IR/Module.h"
#include "llvm/IR/NoFolder.h"
#include "llvm/Support/ModRef.h"
#include "llvm/Transforms/Utils/BasicBlockUtils.h"

#include <algorithm>
#include <cstdint>
#include <vector>

using namespace llvm;

namespace morok::passes {

namespace {

using Builder = IRBuilder<NoFolder>;

constexpr char kContextName[] = "morok.extop.context";
constexpr char kSeedName[] = "morok.extop.seed";
constexpr char kScratchName[] = "morok.extop.scratch";
constexpr char kDecoyPrefix[] = "morok.extop.decoy";

bool isGeneratedFunction(const Function &F) {
    return F.getName().starts_with("morok.");
}

bool isGeneratedBlock(const BasicBlock &BB) {
    return BB.getName().starts_with("morok.extop");
}

Instruction *guardSplitPoint(BasicBlock &BB) {
    for (Instruction &I : BB) {
        if (isa<PHINode>(&I) || isa<AllocaInst>(&I))
            continue;
        if (I.isTerminator())
            return nullptr;
        return &I;
    }
    return nullptr;
}

GlobalVariable *ensureI64Global(Module &M, StringRef Name, std::uint64_t Init) {
    if (auto *GV = M.getGlobalVariable(Name, /*AllowInternal=*/true))
        return GV;
    auto *I64 = Type::getInt64Ty(M.getContext());
    auto *GV = new GlobalVariable(M, I64, /*isConstant=*/false,
                                  GlobalValue::PrivateLinkage,
                                  ConstantInt::get(I64, Init), Name);
    GV->setAlignment(Align(8));
    GV->setDSOLocal(true);
    return GV;
}

LoadInst *volatileLoad(Builder &B, Type *Ty, Value *Ptr, const Twine &Name) {
    auto *LI = B.CreateLoad(Ty, Ptr, Name);
    LI->setVolatile(true);
    LI->setAlignment(Align(8));
    return LI;
}

StoreInst *volatileStore(Builder &B, Value *V, Value *Ptr) {
    auto *SI = B.CreateStore(V, Ptr);
    SI->setVolatile(true);
    SI->setAlignment(Align(8));
    return SI;
}

std::uint64_t contextPairMask(Module &M, ir::IRRandom &rng) {
    if (NamedMDNode *NMD = M.getNamedMetadata("morok.extop.pmask")) {
        if (NMD->getNumOperands() > 0) {
            if (auto *MD = NMD->getOperand(0); MD && MD->getNumOperands() > 0) {
                if (auto *CMD = dyn_cast<ConstantAsMetadata>(MD->getOperand(0))) {
                    if (auto *CI = dyn_cast<ConstantInt>(CMD->getValue()))
                        return CI->getZExtValue() | 1ULL;
                }
            }
        }
    }
    const std::uint64_t Mask = rng.next() | 1ULL;
    LLVMContext &Ctx = M.getContext();
    NamedMDNode *NMD = M.getOrInsertNamedMetadata("morok.extop.pmask");
    NMD->addOperand(MDNode::get(
        Ctx, ConstantAsMetadata::get(
                 ConstantInt::get(Type::getInt64Ty(Ctx), Mask))));
    return Mask;
}

Function *ensureContextHelper(Module &M, std::uint64_t PairMask,
                              ir::IRRandom &rng) {
    if (Function *F = M.getFunction(kContextName))
        return F;

    LLVMContext &Ctx = M.getContext();
    auto *I64 = Type::getInt64Ty(Ctx);
    auto *Ptr = PointerType::get(Ctx, 0);
    auto *FTy = FunctionType::get(I64, {Ptr, I64}, false);
    auto *F =
        Function::Create(FTy, GlobalValue::InternalLinkage, kContextName, M);
    F->setDSOLocal(true);
    F->addFnAttr(Attribute::NoInline);
    F->addFnAttr(Attribute::OptimizeNone);
    F->setMemoryEffects(MemoryEffects::unknown());

    GlobalVariable *Seed = ensureI64Global(M, kSeedName, rng.next());

    auto *Entry = BasicBlock::Create(Ctx, "entry", F);
    Builder B(Entry);
    auto ArgIt = F->arg_begin();
    Value *Site = &*ArgIt++;
    Site->setName("site");
    Value *Tag = &*ArgIt;
    Tag->setName("tag");

    // Canonicalize paired tag inputs: even Tag and odd (Tag ^ PairMask) map
    // to the same canonical tag, so two calls with distinct tag arguments
    // yield matching outputs through a randomized MixRecipe64.
    Value *IsOdd = B.CreateICmpNE(
        B.CreateAnd(Tag, ConstantInt::get(I64, 1), "morok.extop.tag.lsb"),
        ConstantInt::get(I64, 0), "morok.extop.tag.odd");
    Value *CanonTag = B.CreateSelect(
        IsOdd,
        B.CreateXor(Tag, ConstantInt::get(I64, PairMask),
                    "morok.extop.tag.unpair"),
        Tag, "morok.extop.tag.canon");

    Value *SeedV = volatileLoad(B, I64, Seed, "morok.extop.seed.load");
    Value *SiteBits = B.CreatePtrToInt(Site, I64, "morok.extop.site");
    Value *Mix = B.CreateXor(SeedV, SiteBits, "morok.extop.mix.site");
    Mix = B.CreateXor(Mix, CanonTag, "morok.extop.mix.tag");
    const ir::MixRecipe64 Mixer = ir::MixRecipe64::generate(rng);
    Mix = Mixer.emit(B, Mix, "morok.extop.mix");
    B.CreateRet(Mix);
    return F;
}

Function *sitePointer(Function &F) { return &F; }

ir::OpaquePredicate buildPredicate(Builder &B, Function &F, Function *Context,
                                   std::uint64_t PairMask, ir::IRRandom &rng) {
    auto *I64 = B.getInt64Ty();
    Value *Site = sitePointer(F);
    const std::uint64_t TagEven = rng.next() & ~1ULL;
    const std::uint64_t TagOdd = TagEven ^ PairMask;
    const bool SwapOrder = rng.chance(50);
    Value *TagA = ConstantInt::get(I64, SwapOrder ? TagOdd : TagEven);
    Value *TagB = ConstantInt::get(I64, SwapOrder ? TagEven : TagOdd);
    auto *A = B.CreateCall(Context->getFunctionType(), Context, {Site, TagA},
                           "morok.extop.a");
    auto *Bv = B.CreateCall(Context->getFunctionType(), Context, {Site, TagB},
                            "morok.extop.b");
    Value *Diff = B.CreateXor(A, Bv, "morok.extop.diff");
    const bool Flip = rng.chance(50);
    Value *Pred =
        Flip ? B.CreateICmpNE(Diff, ConstantInt::get(I64, 0), "morok.extop.pred")
             : B.CreateICmpEQ(Diff, ConstantInt::get(I64, 0),
                              "morok.extop.pred");
    return ir::OpaquePredicate{Pred, !Flip};
}

void buildDecoyBlock(BasicBlock *Decoy, BasicBlock *Body,
                     GlobalVariable *Scratch,
                     const ExternalOpaqueParams &Params, ir::IRRandom &rng) {
    Builder B(Decoy);
    auto *I64 = B.getInt64Ty();
    Value *Acc = ConstantInt::get(I64, rng.next());
    const std::uint32_t Stores =
        std::clamp(Params.decoy_stores, 1u,
                   kExternalOpaqueMaxDecoyStores);
    for (std::uint32_t I = 0; I != Stores; ++I) {
        Value *Prev = volatileLoad(B, I64, Scratch, "morok.extop.decoy.prev");
        Acc = B.CreateAdd(Acc, Prev, "morok.extop.decoy.add");
        Acc = B.CreateXor(Acc, ConstantInt::get(I64, rng.next()),
                          "morok.extop.decoy.mix");
        volatileStore(B, Acc, Scratch);
    }
    B.CreateBr(Body);
}

void shuffleBlocks(std::vector<BasicBlock *> &Blocks, ir::IRRandom &rng) {
    for (std::size_t I = Blocks.size(); I > 1; --I) {
        const std::size_t J = rng.range(static_cast<std::uint32_t>(I));
        std::swap(Blocks[I - 1], Blocks[J]);
    }
}

} // namespace

bool externalOpaquePredicatesFunction(Function &F,
                                      const ExternalOpaqueParams &params,
                                      ir::IRRandom &rng) {
    if (F.isDeclaration() ||
        (!params.include_generated && isGeneratedFunction(F)) ||
        params.probability == 0 || params.max_blocks == 0)
        return false;
    const std::uint32_t MaxBlocks =
        std::min(params.max_blocks, kExternalOpaqueMaxBlocks);

    std::vector<BasicBlock *> Blocks;
    for (BasicBlock &BB : F)
        Blocks.push_back(&BB);
    shuffleBlocks(Blocks, rng);

    Function *Context = nullptr;
    GlobalVariable *Scratch = nullptr;
    bool Changed = false;
    std::uint32_t Count = 0;
    for (BasicBlock *Head : Blocks) {
        if (Count >= MaxBlocks)
            break;
        if (Head->isEHPad() || Head->isLandingPad() || isGeneratedBlock(*Head))
            continue;
        if (!rng.chance(params.probability))
            continue;

        Instruction *SplitPt = guardSplitPoint(*Head);
        if (!SplitPt)
            continue;

        Module &M = *F.getParent();
        const std::uint64_t PairMask = contextPairMask(M, rng);
        if (!Context)
            Context = ensureContextHelper(M, PairMask, rng);
        if (!Scratch)
            Scratch = ensureI64Global(M, kScratchName, rng.next());

        BasicBlock *Body = SplitBlock(Head, SplitPt);
        Instruction *HeadTerm = Head->getTerminator();
        Builder B(HeadTerm);
        ir::OpaquePredicate Pred =
            buildPredicate(B, F, Context, PairMask, rng);

        BasicBlock *Decoy =
            BasicBlock::Create(F.getContext(), kDecoyPrefix, &F, Body);
        buildDecoyBlock(Decoy, Body, Scratch, params, rng);

        if (Pred.realOnTrue)
            B.CreateCondBr(Pred.cond, Body, Decoy);
        else
            B.CreateCondBr(Pred.cond, Decoy, Body);
        HeadTerm->eraseFromParent();
        Changed = true;
        ++Count;
    }

    return Changed;
}

PreservedAnalyses ExternalOpaquePredicatesPass::run(Function &F,
                                                    FunctionAnalysisManager &) {
    if (F.isDeclaration())
        return PreservedAnalyses::all();
    ir::IRRandom rng(engine_);
    return externalOpaquePredicatesFunction(F, params_, rng)
               ? PreservedAnalyses::none()
               : PreservedAnalyses::all();
}

} // namespace morok::passes
