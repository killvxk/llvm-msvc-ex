// SPDX-License-Identifier: MIT
//
// Morok — modular LLVM IR obfuscator.
//
// morok/ir/ControlFlowFlattener.cpp

#include "morok/ir/ControlFlowFlattener.hpp"

#include "morok/ir/Reg2Mem.hpp"

#include "llvm/IR/BasicBlock.h"
#include "llvm/IR/Constants.h"
#include "llvm/IR/Function.h"
#include "llvm/IR/Instructions.h"

#include <algorithm>
#include <unordered_map>
#include <unordered_set>
#include <vector>

using namespace llvm;

namespace morok::ir {

namespace {

bool isFlattenable(Function &F) {
    if (F.size() < 2 || F.hasFnAttribute(Attribute::Naked))
        return false;
    if (F.getEntryBlock().getTerminator()->getNumSuccessors() == 0)
        return false;
    for (BasicBlock &bb : F) {
        if (bb.hasAddressTaken())
            return false;
        Instruction *term = bb.getTerminator();
        if (isa<InvokeInst>(term) || isa<IndirectBrInst>(term) ||
            isa<CallBrInst>(term) || isa<CatchSwitchInst>(term) ||
            isa<CatchReturnInst>(term) || isa<CleanupReturnInst>(term) ||
            isa<ResumeInst>(term))
            return false;
        if (bb.isEHPad() || bb.isLandingPad())
            return false;
        // Token-typed values (convergence/coroutine/GC tokens) cannot be
        // demoted to stack by Reg2Mem, which flattening relies on.
        for (Instruction &I : bb)
            if (I.getType()->isTokenTy())
                return false;
    }
    return true;
}

struct FreshStateId {
    std::uint32_t logical = 0;
    std::uint32_t encoded = 0;
};

FreshStateId freshId(IRRandom &rng, std::unordered_set<std::uint32_t> &used,
                     std::unordered_set<std::uint32_t> &usedEncoded,
                     const StateEncodeFn &encodeState) {
    FreshStateId id;
    do {
        id.logical = static_cast<std::uint32_t>(rng.next());
        id.encoded = encodeState(id.logical);
    } while (id.logical == 0 || id.encoded == 0 || used.count(id.logical) ||
             used.count(id.encoded) || usedEncoded.count(id.logical) ||
             usedEncoded.count(id.encoded));
    used.insert(id.logical);
    usedEncoded.insert(id.encoded);
    return id;
}

} // namespace

bool flattenControlFlow(Function &F, IRRandom &rng,
                        const NextStateFn &nextState,
                        const StateEncodeFn &encodeState) {
    if (!isFlattenable(F))
        return false;

    LLVMContext &ctx = F.getContext();
    auto *i32 = Type::getInt32Ty(ctx);

    std::vector<BasicBlock *> blocks;
    for (BasicBlock &bb : F)
        blocks.push_back(&bb);
    BasicBlock *entry = blocks.front();
    blocks.erase(blocks.begin());

    // The first dispatched block is the entry's actual successor (after a split
    // for multi-way entries), NOT merely the textually-next block.
    BasicBlock *firstReal = nullptr;
    if (entry->getTerminator()->getNumSuccessors() > 1) {
        firstReal = entry->splitBasicBlock(
            entry->getTerminator()->getIterator(), "fla.entry");
        blocks.insert(blocks.begin(), firstReal);
    } else {
        firstReal = entry->getTerminator()->getSuccessor(0);
    }
    if (blocks.empty())
        return false;

    std::unordered_map<BasicBlock *, std::uint32_t> idOf;
    std::unordered_map<BasicBlock *, std::uint32_t> encodedIdOf;
    std::unordered_set<std::uint32_t> used;
    std::unordered_set<std::uint32_t> usedEncoded;
    for (BasicBlock *bb : blocks) {
        const FreshStateId id = freshId(rng, used, usedEncoded, encodeState);
        idOf[bb] = id.logical;
        encodedIdOf[bb] = id.encoded;
    }

    IRBuilder<> entryB(entry, entry->getFirstInsertionPt());
    auto *stateVar = entryB.CreateAlloca(i32, nullptr, "fla.state");

    BasicBlock *dispatch = BasicBlock::Create(ctx, "fla.dispatch", &F);
    BasicBlock *backEdge = BasicBlock::Create(ctx, "fla.backedge", &F);
    BasicBlock *defaultBB = BasicBlock::Create(ctx, "fla.default", &F);

    Instruction *entryTerm = entry->getTerminator();
    IRBuilder<> initB(entryTerm);
    initB.CreateStore(ConstantInt::get(i32, encodedIdOf[firstReal]), stateVar);
    initB.CreateBr(dispatch);
    entryTerm->eraseFromParent();

    IRBuilder<> dispB(dispatch);
    LoadInst *stateLoad = dispB.CreateLoad(i32, stateVar, "fla.cur");

    UncondBrInst::Create(dispatch, backEdge);
    UncondBrInst::Create(backEdge, defaultBB);

    // Shuffle physical block layout order so textual BB order never leaks CFG.
    std::vector<BasicBlock *> shuffled = blocks;
    for (std::size_t i = shuffled.size(); i > 1; --i) {
        const std::size_t j = rng.range(static_cast<std::uint32_t>(i));
        std::swap(shuffled[i - 1], shuffled[j]);
    }
    for (BasicBlock *bb : shuffled)
        bb->moveBefore(backEdge);

    // Seed-selected dispatcher topology: either a 2-level split dispatcher
    // (binary partition on encoded state ID feeding two sub-switches) or a
    // classic single switch with shuffled case order.
    if (shuffled.size() >= 4 && rng.chance(50)) {
        std::vector<BasicBlock *> byId = shuffled;
        std::sort(byId.begin(), byId.end(), [&](BasicBlock *a, BasicBlock *b) {
            return encodedIdOf[a] < encodedIdOf[b];
        });
        const std::size_t mid = byId.size() / 2;
        const std::uint32_t pivot = encodedIdOf[byId[mid]];

        BasicBlock *dispLo =
            BasicBlock::Create(ctx, "fla.dispatch.lo", &F, backEdge);
        BasicBlock *dispHi =
            BasicBlock::Create(ctx, "fla.dispatch.hi", &F, backEdge);
        if (rng.chance(50)) {
            Value *isLo = dispB.CreateICmpULT(
                stateLoad, ConstantInt::get(i32, pivot), "fla.split.lt");
            dispB.CreateCondBr(isLo, dispLo, dispHi);
        } else {
            Value *isHi = dispB.CreateICmpUGE(
                stateLoad, ConstantInt::get(i32, pivot), "fla.split.ge");
            dispB.CreateCondBr(isHi, dispHi, dispLo);
        }

        IRBuilder<> loB(dispLo);
        SwitchInst *swLo =
            loB.CreateSwitch(stateLoad, defaultBB, static_cast<unsigned>(mid));
        for (std::size_t i = 0; i < mid; ++i)
            swLo->addCase(ConstantInt::get(i32, encodedIdOf[byId[i]]), byId[i]);

        IRBuilder<> hiB(dispHi);
        SwitchInst *swHi = hiB.CreateSwitch(
            stateLoad, defaultBB, static_cast<unsigned>(byId.size() - mid));
        for (std::size_t i = mid; i < byId.size(); ++i)
            swHi->addCase(ConstantInt::get(i32, encodedIdOf[byId[i]]), byId[i]);
    } else {
        SwitchInst *sw = dispB.CreateSwitch(
            stateLoad, defaultBB, static_cast<unsigned>(shuffled.size()));
        for (BasicBlock *bb : shuffled)
            sw->addCase(ConstantInt::get(i32, encodedIdOf[bb]), bb);
    }

    for (BasicBlock *bb : blocks) {
        Instruction *term = bb->getTerminator();
        IRBuilder<> b(term);
        SuccessorIds succ;

        if (auto *uncondBr = dyn_cast<UncondBrInst>(term)) {
            succ.defaultId = idOf[uncondBr->getSuccessor(0)];
        } else if (auto *condBr = dyn_cast<CondBrInst>(term)) {
            succ.arms.push_back(
                {condBr->getCondition(), idOf[condBr->getSuccessor(0)]});
            succ.defaultId = idOf[condBr->getSuccessor(1)];
        } else if (auto *swTerm = dyn_cast<SwitchInst>(term)) {
            // Route every case through the dispatcher (no direct edges), so the
            // state stays consistent — essential for state-dependent
            // transitions.
            Value *switchCond = swTerm->getCondition();
            for (const auto &c : swTerm->cases())
                succ.arms.push_back(
                    {b.CreateICmpEQ(switchCond, c.getCaseValue()),
                     idOf[c.getCaseSuccessor()]});
            succ.defaultId = idOf[swTerm->getDefaultDest()];
        } else {
            continue; // returns / unreachable exit the dispatch loop directly
        }

        Value *next = nextState(b, stateVar, idOf[bb], succ);
        b.CreateStore(next, stateVar);
        b.CreateBr(backEdge);
        term->eraseFromParent();
    }

    demoteToStack(F);
    return true;
}

bool flattenControlFlow(Function &F, IRRandom &rng,
                        const NextStateFn &nextState) {
    return flattenControlFlow(
        F, rng, nextState,
        [](std::uint32_t logicalId) -> std::uint32_t { return logicalId; });
}

} // namespace morok::ir
