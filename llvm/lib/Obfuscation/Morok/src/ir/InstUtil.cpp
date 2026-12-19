// SPDX-License-Identifier: MIT
//
// Morok — modular LLVM IR obfuscator.
//
// morok/ir/InstUtil.cpp

#include "morok/ir/InstUtil.hpp"

#include "llvm/ADT/DenseMap.h"
#include "llvm/IR/CFG.h"
#include "llvm/IR/DataLayout.h"
#include "llvm/IR/EHPersonalities.h"
#include "llvm/IR/Function.h"
#include "llvm/IR/Instructions.h"

using namespace llvm;

namespace morok::ir {

bool isMustTailReturn(const ReturnInst &RI) {
    // `ret %c` / `ret bitcast(%c)` where %c is a musttail call.
    if (const Value *RV = RI.getReturnValue()) {
        if (const auto *BC = dyn_cast<BitCastInst>(RV))
            RV = BC->getOperand(0);
        if (const auto *CI = dyn_cast<CallInst>(RV))
            if (CI->isMustTailCall())
                return true;
    }

    // `ret void` (or any ret) immediately preceded by a musttail call,
    // peeling a trailing bitcast of the returned value.
    const Instruction *Prev = RI.getPrevNode();
    if (Prev && isa<BitCastInst>(Prev))
        Prev = Prev->getPrevNode();
    if (const auto *CI = dyn_cast_or_null<CallInst>(Prev))
        if (CI->isMustTailCall())
            return true;

    return false;
}

bool usesFuncletEH(const Function &F) {
    if (!F.hasPersonalityFn())
        return false;
    return isFuncletEHPersonality(classifyEHPersonality(F.getPersonalityFn()));
}

void deduplicateSuccessorPhis(Instruction &oldTerm) {
    BasicBlock *pred = oldTerm.getParent();
    if (!pred)
        return;
    DenseMap<BasicBlock *, unsigned> counts;
    for (BasicBlock *succ : llvm::successors(&oldTerm))
        ++counts[succ];
    for (auto &[succ, count] : counts) {
        if (count <= 1)
            continue;
        for (PHINode &pn : succ->phis()) {
            for (unsigned k = 1; k < count; ++k) {
                int idx = pn.getBasicBlockIndex(pred);
                if (idx >= 0)
                    pn.removeIncomingValue(static_cast<unsigned>(idx),
                                           /*DeletePHIIfEmpty=*/false);
            }
        }
    }
}

bool isSafePtrToInt(const Value *V, const DataLayout &DL) {
    if (!V)
        return false;
    auto *PT = dyn_cast<PointerType>(V->getType());
    if (!PT)
        return false;
    if (V->isSwiftError())
        return false;
    if (DL.isNonIntegralAddressSpace(PT->getAddressSpace()))
        return false;
    return true;
}

} // namespace morok::ir
