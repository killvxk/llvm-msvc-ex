// SPDX-License-Identifier: MIT
//
// Morok — modular LLVM IR obfuscator.

#include "morok/passes/ExternalSecretBinding.hpp"

#include "morok/ir/PolyPrimitives.hpp"

#include "morok/passes/RuntimeSeal.hpp"
#include "morok/runtime/PlatformRuntime.hpp"

#include "llvm/ADT/StringRef.h"
#include "llvm/IR/Attributes.h"
#include "llvm/IR/Constants.h"
#include "llvm/IR/Function.h"
#include "llvm/IR/GlobalVariable.h"
#include "llvm/IR/IRBuilder.h"
#include "llvm/IR/Module.h"
#include "llvm/IR/Type.h"
#include "llvm/TargetParser/Triple.h"

#include <optional>

using namespace llvm;

namespace morok::passes {

namespace {

constexpr StringLiteral kFeedName = "morok.proof.feed";
constexpr StringLiteral kFinishName = "morok.proof.finish";
constexpr StringLiteral kWindowName = "morok.proof.window";
constexpr StringLiteral kAccumName = "morok.proof.accum";
constexpr StringLiteral kMaskName = "morok.proof.mask";
constexpr StringLiteral kSeenName = "morok.proof.seen";
constexpr std::uint64_t kEntitlementDefaultMask = 0x3ULL;
constexpr std::uint64_t kEntitlementWindowMask = 1ULL << 2;

void addHelperAttrs(Function &F, bool VirtualizeHelpers) {
    F.addFnAttr(Attribute::NoUnwind);
    F.addFnAttr(Attribute::NoInline);
    if (!VirtualizeHelpers)
        F.addFnAttr("morok.proof.no_vm");
}

GlobalVariable *getAccum(Module &M, ir::IRRandom &Rng) {
    if (auto *Existing = M.getGlobalVariable(kAccumName, true))
        return Existing;
    auto *I64 = Type::getInt64Ty(M.getContext());
    auto *GV = new GlobalVariable(M, I64, /*isConstant=*/false,
                                  GlobalValue::PrivateLinkage,
                                  ConstantInt::get(I64, Rng.next()),
                                  kAccumName);
    GV->setUnnamedAddr(GlobalValue::UnnamedAddr::Global);
    GV->setAlignment(Align(8));
    return GV;
}

GlobalVariable *getMask(Module &M) {
    if (auto *Existing = M.getGlobalVariable(kMaskName, true))
        return Existing;
    auto *I64 = Type::getInt64Ty(M.getContext());
    auto *GV = new GlobalVariable(M, I64, /*isConstant=*/false,
                                  GlobalValue::PrivateLinkage,
                                  ConstantInt::get(I64, 0), kMaskName);
    GV->setUnnamedAddr(GlobalValue::UnnamedAddr::Global);
    GV->setAlignment(Align(8));
    return GV;
}

GlobalVariable *getSeen(Module &M) {
    if (auto *Existing = M.getGlobalVariable(kSeenName, true))
        return Existing;
    auto *I1 = Type::getInt1Ty(M.getContext());
    auto *GV = new GlobalVariable(M, I1, /*isConstant=*/false,
                                  GlobalValue::PrivateLinkage,
                                  ConstantInt::getFalse(M.getContext()),
                                  kSeenName);
    GV->setUnnamedAddr(GlobalValue::UnnamedAddr::Global);
    GV->setAlignment(Align(1));
    return GV;
}

Value *mix64(IRBuilderBase &B, Value *X, std::uint64_t Salt,
             const Twine &Name) {
    auto *I64 = B.getInt64Ty();
    X = B.CreateXor(X, ConstantInt::get(I64, Salt), Name + ".salt");
    return ir::MixRecipe64::fromSeed(Salt).emit(B, X, Name);
}

std::optional<std::uint64_t> parseExpectedDigest(StringRef Text) {
    Text = Text.trim();
    if (Text.empty())
        return std::nullopt;
    std::uint64_t Value = 0;
    if (Text.getAsInteger(0, Value))
        return std::nullopt;
    return Value;
}

Function *getApiFunction(Module &M, StringRef Name, FunctionType *Ty) {
    if (Function *F = M.getFunction(Name)) {
        if (F->getFunctionType() == Ty)
            return F;
        return nullptr;
    }
    return Function::Create(Ty, GlobalValue::ExternalLinkage, Name, M);
}

Value *emitRuntimeEpoch(IRBuilder<> &B, Module &M, const Twine &Name) {
    LLVMContext &Ctx = M.getContext();
    auto *I64 = Type::getInt64Ty(Ctx);
    auto *Ptr = PointerType::getUnqual(Ctx);
    const Triple TT(M.getTargetTriple());
    if (TT.isOSLinux() && TT.getArch() == Triple::x86_64) {
        Value *Raw = runtime::emitLinuxSyscall(
            B, M, TT, 201, {ConstantPointerNull::get(Ptr)}, Name + ".linux");
        return B.CreateZExtOrTrunc(Raw, I64, Name);
    }

    Type *TimeTy = TT.isArch32Bit() ? static_cast<Type *>(Type::getInt32Ty(Ctx))
                                    : static_cast<Type *>(I64);
    FunctionCallee Time = M.getOrInsertFunction(
        "time", FunctionType::get(TimeTy, {Ptr}, /*isVarArg=*/false));
    Value *Raw = B.CreateCall(Time, {ConstantPointerNull::get(Ptr)},
                              Name + ".libc");
    return B.CreateZExtOrTrunc(Raw, I64, Name);
}

bool defineFeed(Module &M, GlobalVariable *Accum, GlobalVariable *Mask,
                GlobalVariable *Seen,
                bool VirtualizeHelpers, ir::IRRandom &Rng) {
    LLVMContext &Ctx = M.getContext();
    auto *I8 = Type::getInt8Ty(Ctx);
    auto *I64 = Type::getInt64Ty(Ctx);
    auto *Ptr = PointerType::getUnqual(Ctx);
    auto *Ty = FunctionType::get(Type::getVoidTy(Ctx), {I64, Ptr, I64},
                                 /*isVarArg=*/false);
    Function *Fn = getApiFunction(M, kFeedName, Ty);
    if (!Fn || !Fn->empty())
        return false;
    Fn->setLinkage(GlobalValue::ExternalLinkage);
    addHelperAttrs(*Fn, VirtualizeHelpers);

    auto It = Fn->arg_begin();
    Value *Domain = &*It++;
    Domain->setName("domain");
    Value *Data = &*It++;
    Data->setName("data");
    Value *Len = &*It++;
    Len->setName("len");

    BasicBlock *Entry = BasicBlock::Create(Ctx, "entry", Fn);
    BasicBlock *Loop = BasicBlock::Create(Ctx, "hash", Fn);
    BasicBlock *Commit = BasicBlock::Create(Ctx, "commit", Fn);
    BasicBlock *Done = BasicBlock::Create(Ctx, "done", Fn);

    IRBuilder<> EB(Entry);
    auto *Initial = EB.CreateLoad(I64, Accum, "morok.proof.accum.load");
    Initial->setVolatile(true);
    Initial->setAlignment(Align(8));
    Value *HasLen = EB.CreateICmpNE(Len, ConstantInt::get(I64, 0),
                                    "morok.proof.has_len");
    Value *HasData =
        EB.CreateICmpNE(Data, ConstantPointerNull::get(Ptr),
                        "morok.proof.has_data");
    EB.CreateCondBr(EB.CreateAnd(HasLen, HasData, "morok.proof.feed.active"),
                    Loop, Done);

    IRBuilder<> LB(Loop);
    PHINode *I = LB.CreatePHI(I64, 2, "morok.proof.feed.i");
    PHINode *Acc = LB.CreatePHI(I64, 2, "morok.proof.feed.acc");
    I->addIncoming(ConstantInt::get(I64, 0), Entry);
    Acc->addIncoming(Initial, Entry);
    Value *BytePtr = LB.CreateGEP(I8, Data, I, "morok.proof.feed.ptr");
    auto *Byte = LB.CreateLoad(I8, BytePtr, "morok.proof.feed.byte");
    Byte->setVolatile(true);
    Byte->setAlignment(Align(1));
    Value *Byte64 = LB.CreateZExt(Byte, I64, "morok.proof.feed.byte64");
    Value *Input = LB.CreateXor(Acc, Domain, "morok.proof.feed.domain");
    Input = LB.CreateXor(Input, I, "morok.proof.feed.index");
    Input = LB.CreateXor(Input, Byte64, "morok.proof.feed.input");
    const std::uint64_t FeedSalt = Rng.next();
    Value *NextAcc = mix64(LB, Input, FeedSalt, "morok.proof.feed.mix");
    Value *NextI = LB.CreateAdd(I, ConstantInt::get(I64, 1),
                                "morok.proof.feed.next");
    I->addIncoming(NextI, Loop);
    Acc->addIncoming(NextAcc, Loop);
    LB.CreateCondBr(LB.CreateICmpULT(NextI, Len, "morok.proof.feed.more"),
                    Loop, Commit);

    IRBuilder<> CB(Commit);
    auto *StoreAcc = CB.CreateStore(NextAcc, Accum);
    StoreAcc->setVolatile(true);
    StoreAcc->setAlignment(Align(8));
    auto *OldMask = CB.CreateLoad(I64, Mask, "morok.proof.mask.old");
    OldMask->setVolatile(true);
    OldMask->setAlignment(Align(8));
    Value *BitIndex =
        CB.CreateAnd(Domain, ConstantInt::get(I64, 63), "morok.proof.bit");
    Value *Bit = CB.CreateShl(ConstantInt::get(I64, 1), BitIndex,
                              "morok.proof.factor.bit");
    auto *StoreMask = CB.CreateStore(
        CB.CreateOr(OldMask, Bit, "morok.proof.mask.next"), Mask);
    StoreMask->setVolatile(true);
    StoreMask->setAlignment(Align(8));
    auto *StoreSeen = CB.CreateStore(ConstantInt::getTrue(Ctx), Seen);
    StoreSeen->setVolatile(true);
    StoreSeen->setAlignment(Align(1));
    CB.CreateBr(Done);

    IRBuilder<> DB(Done);
    DB.CreateRetVoid();
    return true;
}

bool defineWindow(Module &M, GlobalVariable *Accum, GlobalVariable *Mask,
                  GlobalVariable *Seen, std::uint64_t NotBefore,
                  std::uint64_t NotAfter, bool VirtualizeHelpers,
                  ir::IRRandom &Rng) {
    LLVMContext &Ctx = M.getContext();
    auto *I64 = Type::getInt64Ty(Ctx);
    auto *Ty = FunctionType::get(Type::getVoidTy(Ctx),
                                 /*isVarArg=*/false);
    Function *Fn = getApiFunction(M, kWindowName, Ty);
    if (!Fn || !Fn->empty())
        return false;
    Fn->setLinkage(GlobalValue::ExternalLinkage);
    addHelperAttrs(*Fn, VirtualizeHelpers);

    BasicBlock *Entry = BasicBlock::Create(Ctx, "entry", Fn);
    IRBuilder<> B(Entry);
    Value *Now = emitRuntimeEpoch(B, M, "morok.proof.window.epoch");
    Value *AfterStart =
        NotBefore == 0
            ? ConstantInt::getTrue(Ctx)
            : B.CreateICmpUGE(Now, ConstantInt::get(I64, NotBefore),
                              "morok.proof.window.after_start");
    Value *BeforeEnd =
        NotAfter == 0
            ? ConstantInt::getTrue(Ctx)
            : B.CreateICmpULE(Now, ConstantInt::get(I64, NotAfter),
                              "morok.proof.window.before_end");
    Value *InWindow =
        B.CreateAnd(AfterStart, BeforeEnd, "morok.proof.window.in_range");
    const std::uint64_t OkWord = Rng.next();
    std::uint64_t BadWord = Rng.next();
    if (BadWord == OkWord)
        BadWord ^= 1ULL;
    const std::uint64_t WinSalt = Rng.next();
    Value *WindowWord = B.CreateSelect(
        InWindow, ConstantInt::get(I64, OkWord), ConstantInt::get(I64, BadWord),
        "morok.proof.window.contribution");
    auto *Acc = B.CreateLoad(I64, Accum, "morok.proof.window.accum");
    Acc->setVolatile(true);
    Acc->setAlignment(Align(8));
    Value *NextAcc = mix64(
        B, B.CreateXor(Acc, WindowWord, "morok.proof.window.input"), WinSalt,
        "morok.proof.window.mix");
    auto *StoreAcc = B.CreateStore(NextAcc, Accum);
    StoreAcc->setVolatile(true);
    StoreAcc->setAlignment(Align(8));
    auto *OldMask = B.CreateLoad(I64, Mask, "morok.proof.window.mask.old");
    OldMask->setVolatile(true);
    OldMask->setAlignment(Align(8));
    auto *StoreMask = B.CreateStore(
        B.CreateOr(OldMask, ConstantInt::get(I64, kEntitlementWindowMask),
                   "morok.proof.window.mask.next"),
        Mask);
    StoreMask->setVolatile(true);
    StoreMask->setAlignment(Align(8));
    auto *StoreSeen = B.CreateStore(ConstantInt::getTrue(Ctx), Seen);
    StoreSeen->setVolatile(true);
    StoreSeen->setAlignment(Align(1));
    B.CreateRetVoid();
    return true;
}

bool defineFinish(Module &M, GlobalVariable *Accum, GlobalVariable *Mask,
                  GlobalVariable *Seen, std::uint64_t ExpectedDigest,
                  std::uint64_t RequiredMask, bool BindToRuntimeSeal,
                  bool VirtualizeHelpers, ir::IRRandom &Rng) {
    LLVMContext &Ctx = M.getContext();
    auto *I64 = Type::getInt64Ty(Ctx);
    auto *Ty = FunctionType::get(Type::getVoidTy(Ctx), {I64},
                                 /*isVarArg=*/false);
    Function *Fn = getApiFunction(M, kFinishName, Ty);
    if (!Fn || !Fn->empty())
        return false;
    Fn->setLinkage(GlobalValue::ExternalLinkage);
    addHelperAttrs(*Fn, VirtualizeHelpers);

    Value *Domain = Fn->getArg(0);
    Domain->setName("domain");
    BasicBlock *Entry = BasicBlock::Create(Ctx, "entry", Fn);
    IRBuilder<> B(Entry);
    auto *SeenLoad = B.CreateLoad(B.getInt1Ty(), Seen, "morok.proof.seen.load");
    SeenLoad->setVolatile(true);
    SeenLoad->setAlignment(Align(1));
    auto *Acc = B.CreateLoad(I64, Accum, "morok.proof.finish.accum");
    Acc->setVolatile(true);
    Acc->setAlignment(Align(8));
    auto *MaskLoad = B.CreateLoad(I64, Mask, "morok.proof.finish.mask");
    MaskLoad->setVolatile(true);
    MaskLoad->setAlignment(Align(8));
    Value *RequiredOk =
        RequiredMask == 0
            ? static_cast<Value *>(ConstantInt::getTrue(Ctx))
            : B.CreateICmpEQ(
                  B.CreateAnd(MaskLoad, ConstantInt::get(I64, RequiredMask),
                              "morok.proof.finish.required.have"),
                  ConstantInt::get(I64, RequiredMask),
                  "morok.proof.finish.required.ok");
    Value *GateOk =
        B.CreateAnd(SeenLoad, RequiredOk, "morok.proof.finish.gate.ok");
    // Zero-on-valid (#95): seal consumers are encoded against the clean S0
    // baseline, so a correct proof must contribute exactly zero.  The seen path
    // is therefore the accumulated proof digest XOR the build-time expected
    // digest.  Entitlement mode also requires every configured proof factor
    // bit, so machine identity, external secret, and optional window material
    // AND-combine without exposing a branchable verdict.  Only the expected
    // proof reaches zero; forged, incomplete, and missing proofs dirty the
    // external_proof channel and fail closed through seal consumers.
    Value *SeenDiff =
        B.CreateXor(Acc, ConstantInt::get(I64, ExpectedDigest),
                    "morok.proof.finish.expected.diff");
    Value *Missing = B.CreateXor(Acc, Domain,
                                 "morok.proof.finish.missing.domain");
    Missing = B.CreateXor(Missing, MaskLoad,
                          "morok.proof.finish.missing.mask");
    Missing = B.CreateXor(Missing, ConstantInt::get(I64, RequiredMask),
                          "morok.proof.finish.missing.required");
    const std::uint64_t MissingTag = Rng.next();
    const std::uint64_t MissingSalt = Rng.next();
    const std::uint64_t SealSalt = Rng.next();
    Missing = B.CreateXor(Missing, ConstantInt::get(I64, MissingTag),
                          "morok.proof.finish.missing.tag");
    Missing = mix64(B, Missing, MissingSalt, "morok.proof.finish.missing");
    Missing = B.CreateOr(Missing, ConstantInt::get(I64, 1),
                         "morok.proof.finish.missing.nonzero");
    Value *Contribution = B.CreateSelect(GateOk, SeenDiff, Missing,
                                         "morok.proof.finish.contribution");
    if (BindToRuntimeSeal)
        runtime_seal::foldWord(B, runtime_seal::kExternalProofChannel,
                               Contribution, SealSalt,
                               "morok.proof.finish.seal");
    B.CreateRetVoid();
    return true;
}

} // namespace

bool externalSecretBindingModule(Module &M,
                                 const ExternalSecretBindingParams &Params,
                                 ir::IRRandom &Rng) {
    if (!Params.enabled)
        return false;

    if (Params.bind_to_runtime_seal)
        runtime_seal::getChannel(M, runtime_seal::kExternalProofChannel, Rng);
    const std::uint64_t ExpectedDigest =
        parseExpectedDigest(Params.expected_digest).value_or(Rng.next() | 1ULL);
    GlobalVariable *Accum = getAccum(M, Rng);
    GlobalVariable *Mask = getMask(M);
    GlobalVariable *Seen = getSeen(M);
    const bool EntitlementMode =
        Params.entitlement_gate || Params.mode == "entitlement" ||
        Params.mode == "entitlement_gate";
    const bool HasWindow = Params.entitlement_not_before_epoch != 0 ||
                           Params.entitlement_not_after_epoch != 0;
    std::uint64_t RequiredMask = Params.entitlement_required_mask;
    if (EntitlementMode && RequiredMask == 0)
        RequiredMask = kEntitlementDefaultMask;
    if (HasWindow)
        RequiredMask |= kEntitlementWindowMask;

    bool Changed = false;
    Changed |=
        defineFeed(M, Accum, Mask, Seen, Params.virtualize_helpers, Rng);
    if (HasWindow)
        Changed |= defineWindow(M, Accum, Mask, Seen,
                                Params.entitlement_not_before_epoch,
                                Params.entitlement_not_after_epoch,
                                Params.virtualize_helpers, Rng);
    Changed |= defineFinish(M, Accum, Mask, Seen, ExpectedDigest, RequiredMask,
                            Params.bind_to_runtime_seal,
                            Params.virtualize_helpers, Rng);
    return Changed;
}

PreservedAnalyses ExternalSecretBindingPass::run(Module &M,
                                                 ModuleAnalysisManager &) {
    ir::IRRandom Rng(engine_);
    return externalSecretBindingModule(M, params_, Rng)
               ? PreservedAnalyses::none()
               : PreservedAnalyses::all();
}

} // namespace morok::passes
