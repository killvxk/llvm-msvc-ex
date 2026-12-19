// SPDX-License-Identifier: MIT
//
// Morok — modular LLVM IR obfuscator.
//
// morok/ir/Reg2Mem.cpp

#include "morok/ir/Reg2Mem.hpp"

#include "llvm/IR/BasicBlock.h"
#include "llvm/IR/Function.h"
#include "llvm/IR/Instructions.h"
#include "llvm/Transforms/Utils/Local.h"

#include <vector>

using namespace llvm;

namespace morok::ir {

namespace {

bool isDemotablePhi(const PHINode &phi) {
    if (phi.getType()->isTokenTy())
        return false;
    const BasicBlock *bb = phi.getParent();
    if (bb->isEHPad() || bb->isLandingPad())
        return false;
    for (unsigned i = 0, e = phi.getNumIncomingValues(); i < e; ++i) {
        const BasicBlock *pred = phi.getIncomingBlock(i);
        const Instruction *term = pred->getTerminator();
        if (isa<InvokeInst>(term) || isa<CallBrInst>(term) ||
            isa<CatchSwitchInst>(term) || isa<IndirectBrInst>(term))
            return false;
    }
    return true;
}

// A value "escapes" its block if it is used in another block (other than by an
// undemotable PHI, which would otherwise reload in the predecessor block and
// re-trigger demotion indefinitely) or by a demotable PHI.
bool valueEscapes(const Instruction &inst) {
    const BasicBlock *bb = inst.getParent();
    for (const User *u : inst.users()) {
        const auto *user = cast<Instruction>(u);
        if (const auto *phi = dyn_cast<PHINode>(user)) {
            if (isDemotablePhi(*phi))
                return true;
            continue;
        }
        if (user->getParent() != bb)
            return true;
    }
    return false;
}

bool isDemotableReg(const Instruction &inst, const BasicBlock &entry) {
    if (inst.getType()->isVoidTy() || inst.getType()->isTokenTy())
        return false;
    if (inst.isTerminator() || inst.isEHPad() || isa<LandingPadInst>(&inst))
        return false;
    if (const auto *ci = dyn_cast<CallInst>(&inst))
        if (ci->isMustTailCall())
            return false;
    if (const auto *ai = dyn_cast<AllocaInst>(&inst)) {
        if (ai->getParent() == &entry || ai->isSwiftError() ||
            ai->isUsedWithInAlloca())
            return false;
    }
    return true;
}

} // namespace

void demoteToStack(Function &F) {
    if (F.isDeclaration() || F.empty())
        return;

    BasicBlock &entry = F.getEntryBlock();
    BasicBlock::iterator allocaPt = entry.begin();
    while (allocaPt != entry.end() && isa<AllocaInst>(*allocaPt))
        ++allocaPt;
    if (allocaPt == entry.end())
        return; // pathological; nothing to anchor allocas before
    Instruction *allocaPoint = &*allocaPt;

    // Repeat until a fixed point: demoting can expose new escaping values.
    for (unsigned iter = 0; iter < 16; ++iter) {
        std::vector<PHINode *> phis;
        std::vector<Instruction *> regs;
        for (BasicBlock &bb : F)
            for (Instruction &inst : bb) {
                if (auto *phi = dyn_cast<PHINode>(&inst)) {
                    if (isDemotablePhi(*phi))
                        phis.push_back(phi);
                    continue;
                }
                if (isDemotableReg(inst, entry) && valueEscapes(inst))
                    regs.push_back(&inst);
            }

        if (regs.empty() && phis.empty())
            break;

        bool progressed = false;
        for (Instruction *inst : regs)
            if (DemoteRegToStack(*inst, false, allocaPoint))
                progressed = true;
        for (PHINode *phi : phis)
            if (DemotePHIToStack(phi, allocaPoint))
                progressed = true;
        if (!progressed)
            break;
    }
}

} // namespace morok::ir
