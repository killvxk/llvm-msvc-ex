// SPDX-License-Identifier: MIT
//
// Morok — modular LLVM IR obfuscator.
//
// Shared post-link code-region hash provider for dataflow-bound consumers.

#include "morok/passes/CodeRegionKdf.hpp"

#include "llvm/IR/BasicBlock.h"
#include "llvm/IR/Constants.h"
#include "llvm/IR/DerivedTypes.h"
#include "llvm/IR/Function.h"
#include "llvm/IR/GlobalVariable.h"
#include "llvm/IR/Instructions.h"
#include "llvm/IR/Module.h"

using namespace llvm;

namespace morok::passes::code_region_kdf {
namespace {

Value *codePtr(IRBuilderBase &B, Function *Target, Value *Idx,
               const Twine &Name) {
    auto *I64 = B.getInt64Ty();
    Value *Base = B.CreatePtrToInt(Target, I64, Name + ".base");
    Value *Offset = B.CreateZExt(Idx, I64, Name + ".offset");
    Value *Addr = B.CreateAdd(Base, Offset, Name + ".addr");
    return B.CreateIntToPtr(Addr, PointerType::getUnqual(B.getContext()),
                            Name + ".ptr");
}

} // namespace

std::uint64_t hashStep(std::uint64_t H, std::uint8_t Byte) {
    return ir::HashStepRecipe64::fromSeed(0x6D6F726F6B6B6466ULL).step(H, Byte);
}

std::uint64_t hashBytes(ArrayRef<std::uint8_t> Bytes, std::uint64_t Seed) {
    return ir::HashStepRecipe64::fromSeed(0x6D6F726F6B6B6466ULL)
        .hashBytes(Bytes, Seed);
}

std::uint64_t hashStep(std::uint64_t H, std::uint8_t Byte,
                       const ir::HashStepRecipe64 &Recipe) {
    return Recipe.step(H, Byte);
}

std::uint64_t hashBytes(ArrayRef<std::uint8_t> Bytes, std::uint64_t Seed,
                        const ir::HashStepRecipe64 &Recipe) {
    return Recipe.hashBytes(Bytes, Seed);
}

Value *emitHashStep(IRBuilderBase &B, Value *H, Value *Byte,
                    const Twine &Name) {
    return ir::HashStepRecipe64::fromSeed(0x6D6F726F6B6B6466ULL)
        .emitStep(B, H, Byte, Name);
}

Value *emitHashStep(IRBuilderBase &B, Value *H, Value *Byte,
                    const ir::HashStepRecipe64 &Recipe, const Twine &Name) {
    return Recipe.emitStep(B, H, Byte, Name);
}

SealedCodeHash emitSealedCodeHash(IRBuilderBase &CheckB,
                                  BasicBlock *CodeCheck,
                                  BasicBlock *CodeLoop,
                                  BasicBlock *Exit,
                                  Function *Target,
                                  GlobalVariable *CodeSize,
                                  Value *Seed,
                                  Value *UnsealedValue,
                                  StringRef Prefix,
                                  StringRef FinalName,
                                  const ir::HashStepRecipe64 &Recipe,
                                  bool FailClosedOnUnsealed,
                                  std::uint64_t FailClosedSalt) {
    auto *I32 = CheckB.getInt32Ty();
    auto *I64 = CheckB.getInt64Ty();
    auto *I8 = CheckB.getInt8Ty();

    auto *CodeSizeLoad =
        CheckB.CreateLoad(I32, CodeSize, Prefix + ".code.size.load");
    CodeSizeLoad->setVolatile(true);
    CodeSizeLoad->setAlignment(Align(4));
    Value *NonZero = CheckB.CreateICmpNE(CodeSizeLoad, ConstantInt::get(I32, 0),
                                         Prefix + ".code.nz");
    Value *Sealed = CheckB.CreateICmpNE(
        CodeSizeLoad, ConstantInt::get(I32, kUnsealedCodeSize),
        Prefix + ".code.sealed");
    Value *HasCode = CheckB.CreateAnd(NonZero, Sealed, Prefix + ".code.has");
    CheckB.CreateCondBr(HasCode, CodeLoop, Exit);

    IRBuilderBase::InsertPointGuard Guard(CheckB);
    CheckB.SetInsertPoint(CodeLoop);
    auto *CI = CheckB.CreatePHI(I32, 2, Prefix + ".code.i");
    auto *CH = CheckB.CreatePHI(I64, 2, Prefix + ".code.hash");
    CI->addIncoming(ConstantInt::get(I32, 0), CodeCheck);
    CH->addIncoming(Seed, CodeCheck);
    auto *CodeByte = CheckB.CreateLoad(
        I8, codePtr(CheckB, Target, CI, Prefix + ".code"),
        Prefix + ".code.byte");
    CodeByte->setVolatile(true);
    CodeByte->setAlignment(Align(1));
    Value *NextCH = emitHashStep(CheckB, CH, CodeByte, Recipe, Prefix + ".hash");
    Value *NextCI =
        CheckB.CreateAdd(CI, ConstantInt::get(I32, 1), Prefix + ".code.next");
    CI->addIncoming(NextCI, CodeLoop);
    CH->addIncoming(NextCH, CodeLoop);
    Value *CodeDone =
        CheckB.CreateICmpEQ(NextCI, CodeSizeLoad, Prefix + ".code.done");
    CheckB.CreateCondBr(CodeDone, Exit, CodeLoop);

    CheckB.SetInsertPoint(Exit);
    Value *UnsealedIncoming = UnsealedValue;
    if (FailClosedOnUnsealed) {
        // Fail closed (#106): avalanche the live (sentinel) code_size load
        // through a per-site randomized mixer so the unsealed path diverges
        // from the sealed expected value.
        IRBuilderBase::InsertPointGuard CorruptGuard(CheckB);
        CheckB.SetInsertPoint(CodeCheck->getTerminator());
        const std::uint64_t MixSeed =
            FailClosedSalt ^ Recipe.mul0 ^
            (static_cast<std::uint64_t>(Recipe.packParams()) << 32);
        const auto Mixer = ir::MixRecipe64::fromSeed(MixSeed);
        Value *Wide =
            CheckB.CreateZExt(CodeSizeLoad, I64, Prefix + ".unsealed.wide");
        Value *Salted = CheckB.CreateOr(
            CheckB.CreateXor(Wide, ConstantInt::get(I64, MixSeed | 1ULL),
                             Prefix + ".unsealed.salt"),
            ConstantInt::get(I64, 1), Prefix + ".unsealed.nz");
        UnsealedIncoming = Mixer.emit(CheckB, Salted, Prefix + ".unsealed.mix");
    }
    auto *FinalH = CheckB.CreatePHI(I64, 2, FinalName);
    FinalH->addIncoming(UnsealedIncoming, CodeCheck);
    FinalH->addIncoming(NextCH, CodeLoop);
    return {HasCode, FinalH};
}

SealedCodeHash emitSealedCodeHash(IRBuilderBase &CheckB,
                                  BasicBlock *CodeCheck,
                                  BasicBlock *CodeLoop,
                                  BasicBlock *Exit,
                                  Function *Target,
                                  GlobalVariable *CodeSize,
                                  Value *Seed,
                                  Value *UnsealedValue,
                                  StringRef Prefix,
                                  StringRef FinalName,
                                  bool FailClosedOnUnsealed) {
    return emitSealedCodeHash(
        CheckB, CodeCheck, CodeLoop, Exit, Target, CodeSize, Seed,
        UnsealedValue, Prefix, FinalName,
        ir::HashStepRecipe64::fromSeed(0x6D6F726F6B6B6466ULL),
        FailClosedOnUnsealed, 0x6D6F726F6B6B6466ULL);
}

} // namespace morok::passes::code_region_kdf
