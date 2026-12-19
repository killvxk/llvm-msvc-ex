// SPDX-License-Identifier: MIT
//
// Morok — modular LLVM IR obfuscator.
//
// morok/passes/CayleyMesh.cpp

#include "morok/passes/CayleyMesh.hpp"

#include "morok/core/CayleyGroup.hpp"
#include "morok/ir/InstUtil.hpp"
#include "morok/ir/PolyPrimitives.hpp"
#include "morok/ir/Reg2Mem.hpp"

#include "llvm/ADT/DenseMap.h"
#include "llvm/ADT/SmallPtrSet.h"
#include "llvm/ADT/SmallVector.h"
#include "llvm/IR/Attributes.h"
#include "llvm/IR/BasicBlock.h"
#include "llvm/IR/Constants.h"
#include "llvm/IR/Function.h"
#include "llvm/IR/IRBuilder.h"
#include "llvm/IR/Instructions.h"
#include "llvm/IR/Module.h"

#include <algorithm>
#include <cstdint>
#include <vector>

using namespace llvm;

namespace morok::passes {

namespace {

bool isEligibleForCayleyMesh(const Function &F) {
    if (F.isDeclaration() || F.isIntrinsic())
        return false;
    if (F.getName().starts_with("morok.") || F.getName().starts_with("llvm."))
        return false;
    if (F.size() < 2)
        return false;
    if (F.hasPersonalityFn() || ir::usesFuncletEH(F))
        return false;
    if (F.hasFnAttribute(Attribute::Naked) ||
        F.hasFnAttribute(Attribute::OptimizeNone))
        return false;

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
            if (I.getType()->isTokenTy())
                return false;
            if (const auto *CI = dyn_cast<CallInst>(&I)) {
                if (CI->isMustTailCall())
                    return false;
            }
            if (const auto *RI = dyn_cast<ReturnInst>(&I)) {
                if (ir::isMustTailReturn(*RI))
                    return false;
            }
        }
    }
    return true;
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

// Emit packed GL_2(Z/2^16Z) matrix multiplication in LLVM IR:
//   pack(unpack(x) * unpack(y)), bit-exact with core::cayley::mulPacked(x, y).
Value *emitCayleyMul(IRBuilder<> &B, Value *X, Value *Y) {
    LLVMContext &Ctx = B.getContext();
    Type *I16 = Type::getInt16Ty(Ctx);
    Type *I64 = Type::getInt64Ty(Ctx);

    auto lane = [&](Value *W, unsigned shift, const char *name) -> Value * {
        Value *S = shift == 0 ? W : B.CreateLShr(W, ConstantInt::get(I64, shift));
        return B.CreateTrunc(S, I16, name);
    };

    Value *XA = lane(X, 0, "cy.xa");
    Value *XB = lane(X, 16, "cy.xb");
    Value *XC = lane(X, 32, "cy.xc");
    Value *XD = lane(X, 48, "cy.xd");

    Value *YA = lane(Y, 0, "cy.ya");
    Value *YB = lane(Y, 16, "cy.yb");
    Value *YC = lane(Y, 32, "cy.yc");
    Value *YD = lane(Y, 48, "cy.yd");

    Value *RA = B.CreateAdd(B.CreateMul(XA, YA), B.CreateMul(XB, YC), "cy.ra");
    Value *RB = B.CreateAdd(B.CreateMul(XA, YB), B.CreateMul(XB, YD), "cy.rb");
    Value *RC = B.CreateAdd(B.CreateMul(XC, YA), B.CreateMul(XD, YC), "cy.rc");
    Value *RD = B.CreateAdd(B.CreateMul(XC, YB), B.CreateMul(XD, YD), "cy.rd");

    Value *P0 = B.CreateZExt(RA, I64);
    Value *P1 = B.CreateShl(B.CreateZExt(RB, I64), ConstantInt::get(I64, 16));
    Value *P2 = B.CreateShl(B.CreateZExt(RC, I64), ConstantInt::get(I64, 32));
    Value *P3 = B.CreateShl(B.CreateZExt(RD, I64), ConstantInt::get(I64, 48));

    return B.CreateOr(B.CreateOr(P0, P1), B.CreateOr(P2, P3), "cy.mul");
}

struct SortedTarget {
    std::uint64_t elem = 0;
    BasicBlock *bb = nullptr;
};

struct RouterNode {
    BasicBlock *bb = nullptr;
    int parent = -1;
    int left = -1;
    int right = -1;
    unsigned depth = 0;
};

// Build a balanced low-degree binary router tree over `Targets[lo..hi)` where
// every internal node splits on `icmp ult g, pivot` (out-degree 2) and every
// leaf chains at most `fanout` exact `icmp eq` checks falling through to a
// decoy block.
int buildRouterSubtree(Function &F, AllocaInst *StateVar,
                       ArrayRef<SortedTarget> Targets, std::size_t lo,
                       std::size_t hi, unsigned fanout, int parentIdx,
                       unsigned depth, std::vector<RouterNode> &Nodes,
                       std::vector<int> &TargetToLeafNode,
                       ArrayRef<BasicBlock *> Decoys, ir::IRRandom &rng) {
    LLVMContext &Ctx = F.getContext();
    Type *I64 = Type::getInt64Ty(Ctx);
    const int myIdx = static_cast<int>(Nodes.size());
    Nodes.push_back({nullptr, parentIdx, -1, -1, depth});

    const std::size_t count = hi - lo;
    if (count <= fanout) {
        // Leaf coset router: chain `icmp eq` checks (each BB has out-degree 2).
        BasicBlock *NextFail = Decoys[rng.range(static_cast<std::uint32_t>(Decoys.size()))];
        BasicBlock *EntryCheckBB = nullptr;
        for (std::size_t k = hi; k > lo; --k) {
            const std::size_t tIdx = k - 1;
            BasicBlock *ChkBB = BasicBlock::Create(
                Ctx, "cayley.leaf." + Twine(myIdx) + "." + Twine(tIdx), &F);
            IRBuilder<> B(ChkBB);
            Value *G = B.CreateLoad(I64, StateVar, "cy.g");
            Value *Eq = B.CreateICmpEQ(
                G, ConstantInt::get(I64, Targets[tIdx].elem), "cy.eq");
            B.CreateCondBr(Eq, Targets[tIdx].bb, NextFail);
            NextFail = ChkBB;
            EntryCheckBB = ChkBB;
        }
        Nodes[static_cast<std::size_t>(myIdx)].bb = EntryCheckBB;
        for (std::size_t tIdx = lo; tIdx < hi; ++tIdx)
            TargetToLeafNode[tIdx] = myIdx;
        return myIdx;
    }

    const std::size_t mid = lo + count / 2;
    const std::uint64_t pivot = Targets[mid].elem;

    BasicBlock *SplitBB =
        BasicBlock::Create(Ctx, "cayley.route." + Twine(myIdx), &F);
    Nodes[static_cast<std::size_t>(myIdx)].bb = SplitBB;

    const int leftIdx = buildRouterSubtree(F, StateVar, Targets, lo, mid,
                                           fanout, myIdx, depth + 1, Nodes,
                                           TargetToLeafNode, Decoys, rng);
    const int rightIdx = buildRouterSubtree(F, StateVar, Targets, mid, hi,
                                            fanout, myIdx, depth + 1, Nodes,
                                            TargetToLeafNode, Decoys, rng);
    Nodes[static_cast<std::size_t>(myIdx)].left = leftIdx;
    Nodes[static_cast<std::size_t>(myIdx)].right = rightIdx;

    IRBuilder<> B(SplitBB);
    Value *G = B.CreateLoad(I64, StateVar, "cy.rg");
    Value *Lt = B.CreateICmpULT(G, ConstantInt::get(I64, pivot), "cy.lt");
    B.CreateCondBr(Lt, Nodes[static_cast<std::size_t>(leftIdx)].bb,
                   Nodes[static_cast<std::size_t>(rightIdx)].bb);
    return myIdx;
}

int computeLCA(const std::vector<RouterNode> &Nodes, ArrayRef<int> LeafNodes) {
    int cur = LeafNodes[0];
    for (std::size_t i = 1; i < LeafNodes.size(); ++i) {
        int a = cur;
        int b = LeafNodes[i];
        while (Nodes[static_cast<std::size_t>(a)].depth >
               Nodes[static_cast<std::size_t>(b)].depth)
            a = Nodes[static_cast<std::size_t>(a)].parent;
        while (Nodes[static_cast<std::size_t>(b)].depth >
               Nodes[static_cast<std::size_t>(a)].depth)
            b = Nodes[static_cast<std::size_t>(b)].parent;
        while (a != b) {
            a = Nodes[static_cast<std::size_t>(a)].parent;
            b = Nodes[static_cast<std::size_t>(b)].parent;
        }
        cur = a;
    }
    return cur;
}

} // namespace

bool cayleyMeshFunction(Function &F, const CayleyMeshParams &params,
                        ir::IRRandom &rng) {
    if (params.probability == 0)
        return false;
    if (!isEligibleForCayleyMesh(F))
        return false;
    if (!rng.chance(params.probability))
        return false;

    Module *M = F.getParent();
    if (!M)
        return false;

    // Split entry block if its terminator isn't a simple unconditional branch
    // so `Entry` can cleanly initialize `cayley.state` and enter the mesh.
    BasicBlock &EntryBB = F.getEntryBlock();
    if (!isa<UncondBrInst>(EntryBB.getTerminator()))
        EntryBB.splitBasicBlock(EntryBB.getTerminator(), "cayley.entry.body");

    // Demote all PHIs and cross-block SSA values to static entry allocas
    // before rewiring the CFG.
    ir::demoteToStack(F);

    // Snapshot all non-entry original blocks in deterministic order.
    SmallVector<BasicBlock *, 32> WorkBlocks;
    for (BasicBlock &BB : F) {
        if (&BB == &EntryBB)
            continue;
        if (isa<PHINode>(BB.front()))
            return false; // defensive: undemotable PHI
        WorkBlocks.push_back(&BB);
    }
    if (WorkBlocks.empty())
        return false;

    auto *EntryBr = cast<UncondBrInst>(EntryBB.getTerminator());
    BasicBlock *FirstBB = EntryBr->getSuccessor();

    LLVMContext &Ctx = F.getContext();
    Type *I64 = Type::getInt64Ty(Ctx);

    // Create state slot in EntryBB before all other instructions.
    AllocaInst *StateVar =
        new AllocaInst(I64, 0, "morok.cayley.state", &EntryBB.front());
    StateVar->setAlignment(Align(8));

    // Sample N distinct GL_2(Z/2^16Z) group elements, assign to WorkBlocks,
    // and sort a copy for the balanced binary router mesh.
    const std::vector<std::uint64_t> Elems =
        core::cayley::sampleDistinctPacked(rng.engine(), WorkBlocks.size());

    DenseMap<BasicBlock *, std::uint64_t> BBToElem;
    std::vector<SortedTarget> SortedTargets;
    SortedTargets.reserve(WorkBlocks.size());
    for (std::size_t i = 0; i < WorkBlocks.size(); ++i) {
        BBToElem[WorkBlocks[i]] = Elems[i];
        SortedTargets.push_back({Elems[i], WorkBlocks[i]});
    }
    std::sort(SortedTargets.begin(), SortedTargets.end(),
              [](const SortedTarget &A, const SortedTarget &B) {
                  return A.elem < B.elem;
              });

    DenseMap<BasicBlock *, std::size_t> BBToSortedIdx;
    for (std::size_t i = 0; i < SortedTargets.size(); ++i)
        BBToSortedIdx[SortedTargets[i].bb] = i;

    // Create coherent decoy blocks (minimum 1) that apply a random group
    // element right-product and route back into the mesh (never reached on
    // valid execution paths).
    const unsigned decoyCount = std::max<unsigned>(1u, params.decoy_blocks);
    SmallVector<BasicBlock *, 8> DecoyBBs;
    for (unsigned d = 0; d < decoyCount; ++d) {
        DecoyBBs.push_back(
            BasicBlock::Create(Ctx, "cayley.decoy." + Twine(d), &F));
    }

    const unsigned fanout =
        std::clamp<unsigned>(params.router_fanout, 1u, 4u);
    std::vector<RouterNode> Nodes;
    std::vector<int> TargetToLeafNode(SortedTargets.size(), 0);
    const int RootIdx = buildRouterSubtree(
        F, StateVar, SortedTargets, 0, SortedTargets.size(), fanout, -1, 0,
        Nodes, TargetToLeafNode, DecoyBBs, rng);

    // Populate decoy blocks now that router nodes exist.
    for (BasicBlock *DBB : DecoyBBs) {
        IRBuilder<> DB(DBB);
        Value *G = DB.CreateLoad(I64, StateVar, "cy.dg");
        const std::uint64_t randElem =
            core::cayley::pack(core::cayley::randomElement(rng.engine()));
        Value *Next = emitCayleyMul(DB, G, ConstantInt::get(I64, randElem));
        DB.CreateStore(Next, StateVar);
        const std::size_t pickNode =
            rng.range(static_cast<std::uint32_t>(Nodes.size()));
        DB.CreateBr(Nodes[pickNode].bb);
    }

    // Rewrite EntryBB to initialize cayley.state = g[FirstBB] and jump into
    // the router mesh (at an ancestor of FirstBB's leaf router).
    {
        IRBuilder<> EB(EntryBr);
        EB.CreateStore(ConstantInt::get(I64, BBToElem.lookup(FirstBB)),
                       StateVar);
        int entryRouter = TargetToLeafNode[BBToSortedIdx.lookup(FirstBB)];
        if (Nodes[static_cast<std::size_t>(entryRouter)].parent >= 0)
            entryRouter = Nodes[static_cast<std::size_t>(entryRouter)].parent;
        EB.CreateBr(Nodes[static_cast<std::size_t>(entryRouter)].bb);
        EntryBr->eraseFromParent();
    }

    // Rewrite every WorkBlock's branch/switch terminator to apply relative
    // GL_2(Z/2^16Z) right-multiplication and route into its LCA mesh node.
    for (BasicBlock *BB : WorkBlocks) {
        Instruction *Term = BB->getTerminator();
        if (isa<ReturnInst>(Term) || isa<UnreachableInst>(Term))
            continue;

        const std::uint64_t gCurConst = BBToElem.lookup(BB);
        IRBuilder<> B(Term);
        B.SetCurrentDebugLocation(Term->getDebugLoc());

        Value *GCur = B.CreateLoad(I64, StateVar, "cy.cur");
        Value *Oz = ir::emitOpaqueZero(B, *M, rng, cast<IntegerType>(I64), GCur,
                                       "morok.cayley.oz");
        Value *GLive = B.CreateXor(GCur, Oz, "cy.live");

        Value *DeltaVal = nullptr;
        SmallVector<int, 8> OutLeaves;

        if (auto *UB = dyn_cast<UncondBrInst>(Term)) {
            BasicBlock *Dst = UB->getSuccessor();
            const std::uint64_t delta =
                core::cayley::quotientPacked(gCurConst, BBToElem.lookup(Dst));
            DeltaVal = ConstantInt::get(I64, delta);
            OutLeaves.push_back(TargetToLeafNode[BBToSortedIdx.lookup(Dst)]);
        } else if (auto *CB = dyn_cast<CondBrInst>(Term)) {
            BasicBlock *TBB = CB->getSuccessor(0);
            BasicBlock *FBB = CB->getSuccessor(1);
            const std::uint64_t dT =
                core::cayley::quotientPacked(gCurConst, BBToElem.lookup(TBB));
            const std::uint64_t dF =
                core::cayley::quotientPacked(gCurConst, BBToElem.lookup(FBB));
            DeltaVal = B.CreateSelect(CB->getCondition(),
                                      ConstantInt::get(I64, dT),
                                      ConstantInt::get(I64, dF), "cy.delta");
            OutLeaves.push_back(TargetToLeafNode[BBToSortedIdx.lookup(TBB)]);
            OutLeaves.push_back(TargetToLeafNode[BBToSortedIdx.lookup(FBB)]);
        } else if (auto *SI = dyn_cast<SwitchInst>(Term)) {
            BasicBlock *DefBB = SI->getDefaultDest();
            const std::uint64_t dDef =
                core::cayley::quotientPacked(gCurConst, BBToElem.lookup(DefBB));
            DeltaVal = ConstantInt::get(I64, dDef);
            OutLeaves.push_back(TargetToLeafNode[BBToSortedIdx.lookup(DefBB)]);

            for (const auto &Case : SI->cases()) {
                BasicBlock *CBB = Case.getCaseSuccessor();
                const std::uint64_t dC = core::cayley::quotientPacked(
                    gCurConst, BBToElem.lookup(CBB));
                Value *Eq = B.CreateICmpEQ(SI->getCondition(),
                                           Case.getCaseValue(), "cy.sweq");
                DeltaVal = B.CreateSelect(Eq, ConstantInt::get(I64, dC),
                                          DeltaVal, "cy.swd");
                OutLeaves.push_back(
                    TargetToLeafNode[BBToSortedIdx.lookup(CBB)]);
            }
        } else {
            continue;
        }

        Value *GNext = emitCayleyMul(B, GLive, DeltaVal);
        B.CreateStore(GNext, StateVar);

        int lcaNode = computeLCA(Nodes, OutLeaves);
        // Step up 1 parent level on single-target edges when possible so even
        // unconditional transitions pass through a non-trivial coset split
        // instead of jumping straight into a single-block leaf.
        if (OutLeaves.size() == 1 &&
            Nodes[static_cast<std::size_t>(lcaNode)].parent >= 0) {
            lcaNode = Nodes[static_cast<std::size_t>(lcaNode)].parent;
        } else if (lcaNode < 0) {
            lcaNode = RootIdx;
        }

        B.CreateBr(Nodes[static_cast<std::size_t>(lcaNode)].bb);
        Term->eraseFromParent();
    }

    relaxMemoryAttrs(F);
    invalidateCallerEffects(F);
    return true;
}

bool cayleyMeshModule(Module &M, const CayleyMeshParams &params,
                      ir::IRRandom &rng) {
    bool changed = false;
    for (Function &F : M)
        changed |= cayleyMeshFunction(F, params, rng);
    return changed;
}

PreservedAnalyses CayleyMeshPass::run(Function &F, FunctionAnalysisManager &) {
    ir::IRRandom rng(engine_);
    return cayleyMeshFunction(F, params_, rng) ? PreservedAnalyses::none()
                                               : PreservedAnalyses::all();
}

} // namespace morok::passes
