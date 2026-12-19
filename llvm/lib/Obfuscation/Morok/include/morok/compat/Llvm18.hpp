// SPDX-License-Identifier: MIT
//
// Compatibility shim for llvm-msvc-ex (LLVM 18-based) which exposes only
// PassInfoMixin while Morok's pass headers use RequiredPassInfoMixin.
#pragma once

#if defined(_WIN32) && !defined(_CRT_RAND_S)
#define _CRT_RAND_S
#endif

#include "llvm/IR/Instructions.h"
#include "llvm/IR/PassManager.h"

namespace llvm {

template <class DerivedT>
using RequiredPassInfoMixin = PassInfoMixin<DerivedT>;

namespace CallingConv {
/// LLVM 19+ exposes preserve_none; map it to the default C convention here.
inline constexpr ID PreserveNone = C;
} // namespace CallingConv

/// LLVM 19+ split BranchInst into CondBrInst / UncondBrInst.  LLVM 18 only has
/// BranchInst, so provide thin compatibility views with the same classof and
/// factory semantics used by Morok.
class CondBrInst : public BranchInst {
public:
  static bool classof(const Instruction *I) {
    auto *BI = I ? dyn_cast<BranchInst>(I) : nullptr;
    return BI && BI->isConditional();
  }
  static bool classof(const Value *V) {
    auto *I = V ? dyn_cast<Instruction>(V) : nullptr;
    return I && classof(I);
  }
  static CondBrInst *Create(Value *Cond, BasicBlock *IfTrue,
                            BasicBlock *IfFalse,
                            Instruction *InsertBefore = nullptr) {
    return cast<CondBrInst>(
        BranchInst::Create(IfTrue, IfFalse, Cond, InsertBefore));
  }
};

class UncondBrInst : public BranchInst {
public:
  using BranchInst::getSuccessor;
  static bool classof(const Instruction *I) {
    auto *BI = I ? dyn_cast<BranchInst>(I) : nullptr;
    return BI && BI->isUnconditional();
  }
  static bool classof(const Value *V) {
    auto *I = V ? dyn_cast<Instruction>(V) : nullptr;
    return I && classof(I);
  }
  static UncondBrInst *Create(BasicBlock *IfTrue,
                              Instruction *InsertBefore = nullptr) {
    return cast<UncondBrInst>(BranchInst::Create(IfTrue, InsertBefore));
  }
  static UncondBrInst *Create(BasicBlock *IfTrue, BasicBlock *InsertAtEnd) {
    return cast<UncondBrInst>(BranchInst::Create(IfTrue, InsertAtEnd));
  }
  BasicBlock *getSuccessor() const { return BranchInst::getSuccessor(0); }
};

} // namespace llvm
