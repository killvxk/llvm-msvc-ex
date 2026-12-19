// SPDX-License-Identifier: MIT
//
// Morok — modular LLVM IR obfuscator.
//
// morok/ir/SymbolCloak.cpp

#include "morok/ir/SymbolCloak.hpp"

#include "morok/ir/PolyPrimitives.hpp"

#include "morok/ir/IRRandom.hpp"

#include "llvm/IR/Attributes.h"
#include "llvm/IR/Constants.h"
#include "llvm/IR/Function.h"
#include "llvm/IR/GlobalVariable.h"
#include "llvm/IR/IRBuilder.h"
#include "llvm/IR/InlineAsm.h"
#include "llvm/IR/Module.h"
#include "llvm/TargetParser/Triple.h"

#include "llvm/ADT/SmallVector.h"

#include <cstdint>
#include <string>

using namespace llvm;

namespace morok::ir {

namespace {

// Finalizer constants for the three keystream generators.  The SAME arithmetic
// runs at pass time (producing ciphertext) and in the emitted IR (recovering
// plaintext), so these must stay byte-for-byte identical.
constexpr std::uint64_t kMurmur1 = 0xFF51AFD7ED558CCDULL;
constexpr std::uint64_t kMurmur2 = 0xC4CEB9FE1A85EC53ULL;
constexpr std::uint64_t kSplit1 = 0xBF58476D1CE4E5B9ULL;
constexpr std::uint64_t kSplit2 = 0x94D049BB133111EBULL;
constexpr std::uint64_t kXorMul = 0x2545F4914F6CDD1DULL;

void emitStaticAnalysisBarrier(IRBuilderBase &B, const Module &M) {
    const Triple TT(M.getTargetTriple());
    StringRef Asm;
    StringRef Constraints;
    switch (TT.getArch()) {
    case Triple::aarch64:
    case Triple::aarch64_be:
        Asm = "ccmn wzr, #0, #4, eq";
        Constraints = "~{cc},~{memory}";
        break;
    case Triple::x86:
    case Triple::x86_64:
        Asm = "pause";
        Constraints = "~{dirflag},~{fpsr},~{flags},~{memory}";
        break;
    default:
        return;
    }

    auto *AsmTy = FunctionType::get(Type::getVoidTy(B.getContext()), false);
    InlineAsm *IA =
        InlineAsm::get(AsmTy, Asm, Constraints, /*hasSideEffects=*/true);
    B.CreateCall(AsmTy, IA);
}

// Shared finalizer: T already holds `K0 + (j+1)*mul`; spread it per variant.
Value *emitFinalizer(IRBuilderBase &B, unsigned variant, Value *T) {
    auto *I64 = B.getInt64Ty();
    auto R = [&](Value *v, unsigned s) {
        return B.CreateLShr(v, ConstantInt::get(I64, s));
    };
    auto L = [&](Value *v, unsigned s) {
        return B.CreateShl(v, ConstantInt::get(I64, s));
    };
    switch (variant) {
    case 1:
        T = B.CreateMul(B.CreateXor(T, R(T, 30)),
                        ConstantInt::get(I64, kSplit1));
        T = B.CreateMul(B.CreateXor(T, R(T, 27)),
                        ConstantInt::get(I64, kSplit2));
        return B.CreateXor(T, R(T, 31));
    case 2:
        T = B.CreateXor(T, L(T, 13));
        T = B.CreateXor(T, R(T, 7));
        T = B.CreateXor(T, L(T, 17));
        return B.CreateMul(T, ConstantInt::get(I64, kXorMul));
    default:
        T = B.CreateXor(T, R(T, 33));
        T = B.CreateMul(T, ConstantInt::get(I64, kMurmur1));
        T = B.CreateXor(T, R(T, 33));
        T = B.CreateMul(T, ConstantInt::get(I64, kMurmur2));
        return B.CreateXor(T, R(T, 33));
    }
}

// Pass-time application of a randomized recipe (mirror of emitRecipeFinalizer).
std::uint64_t applyRecipe(const KeystreamRecipe &R, std::uint64_t T) {
    for (unsigned I = 0; I < R.count; ++I) {
        const KeystreamOp &Op = R.ops[I];
        switch (Op.kind) {
        case KeystreamOp::XorShr:
            T ^= T >> Op.shift;
            break;
        case KeystreamOp::XorShl:
            T ^= T << Op.shift;
            break;
        case KeystreamOp::MulOdd:
            T *= Op.c;
            break;
        case KeystreamOp::Add:
            T += Op.c;
            break;
        case KeystreamOp::Xor:
            T ^= Op.c;
            break;
        case KeystreamOp::RotL:
            T = (T << Op.shift) | (T >> (64u - Op.shift));
            break;
        }
    }
    return T;
}

// Emit the IR for a randomized recipe — byte-for-byte identical to applyRecipe.
Value *emitRecipeFinalizer(IRBuilderBase &B, const KeystreamRecipe &R,
                           Value *T) {
    auto *I64 = B.getInt64Ty();
    for (unsigned I = 0; I < R.count; ++I) {
        const KeystreamOp &Op = R.ops[I];
        switch (Op.kind) {
        case KeystreamOp::XorShr:
            T = B.CreateXor(T, B.CreateLShr(T, ConstantInt::get(I64, Op.shift)));
            break;
        case KeystreamOp::XorShl:
            T = B.CreateXor(T, B.CreateShl(T, ConstantInt::get(I64, Op.shift)));
            break;
        case KeystreamOp::MulOdd:
            T = B.CreateMul(T, ConstantInt::get(I64, Op.c));
            break;
        case KeystreamOp::Add:
            T = B.CreateAdd(T, ConstantInt::get(I64, Op.c));
            break;
        case KeystreamOp::Xor:
            T = B.CreateXor(T, ConstantInt::get(I64, Op.c));
            break;
        case KeystreamOp::RotL: {
            Value *L = B.CreateShl(T, ConstantInt::get(I64, Op.shift));
            Value *Rt = B.CreateLShr(T, ConstantInt::get(I64, 64u - Op.shift));
            T = B.CreateOr(L, Rt);
            break;
        }
        }
    }
    return T;
}

Value *emitOpaqueMix(IRBuilderBase &B, Value *V, Value *Salt,
                     const MixRecipe64 &Recipe, const Twine &name) {
    auto *I64 = B.getInt64Ty();
    Value *X = B.CreateXor(V, Salt, name + ".x");
    Value *Odd = B.CreateOr(Salt, ConstantInt::get(I64, 1), name + ".odd");
    X = B.CreateMul(X, Odd, name + ".m");
    return Recipe.emit(B, X, name + ".y");
}

Function *opaqueZeroHelper(Module &M, std::uint64_t SeedHint = 0) {
    if (Function *Existing = M.getFunction("morok.opaque.zero"))
        return Existing;

    std::uint64_t MixSeed = SeedHint;
    if (auto *SeedGV = M.getGlobalVariable("morok.cloak.seed", true))
        if (auto *CI = dyn_cast_or_null<ConstantInt>(SeedGV->getInitializer()))
            MixSeed ^= CI->getZExtValue();
    const MixRecipe64 Recipe = MixRecipe64::fromSeed(MixSeed);

    LLVMContext &Ctx = M.getContext();
    auto *I64 = Type::getInt64Ty(Ctx);
    auto *FTy = FunctionType::get(I64, {I64, I64}, false);
    auto *Fn = Function::Create(FTy, GlobalValue::PrivateLinkage,
                                "morok.opaque.zero", &M);
    Fn->setDSOLocal(true);
    Fn->addFnAttr(Attribute::NoInline);
    Fn->addFnAttr(Attribute::OptimizeNone);
    Argument *Arg = Fn->getArg(0);
    Arg->setName("x");
    Argument *Salt = Fn->getArg(1);
    Salt->setName("salt");

    IRBuilder<> B(BasicBlock::Create(Ctx, "entry", Fn));
    AllocaInst *Slot = B.CreateAlloca(I64, nullptr, "morok.opaque.slot");
    B.CreateStore(Arg, Slot, /*isVolatile=*/true);
    LoadInst *A =
        B.CreateLoad(I64, Slot, /*isVolatile=*/true, "morok.opaque.a");
    emitStaticAnalysisBarrier(B, M);
    LoadInst *Bv =
        B.CreateLoad(I64, Slot, /*isVolatile=*/true, "morok.opaque.b");
    Value *MA = emitOpaqueMix(B, A, Salt, Recipe, "morok.opaque.ma");
    Value *MB = emitOpaqueMix(B, Bv, Salt, Recipe, "morok.opaque.mb");
    B.CreateRet(B.CreateXor(MA, MB, "morok.opaque.zero"));
    return Fn;
}

AllocaInst *entryAlloca(IRBuilderBase &B, Type *Ty, const Twine &Name) {
    if (BasicBlock *BB = B.GetInsertBlock())
        if (Function *F = BB->getParent()) {
            BasicBlock &Entry = F->getEntryBlock();
            IRBuilder<> EntryB(&Entry, Entry.getFirstInsertionPt());
            return EntryB.CreateAlloca(Ty, nullptr, Name);
        }
    return B.CreateAlloca(Ty, nullptr, Name);
}

bool isUsableCloakSeed(const GlobalVariable &GV) {
    return GV.getValueType()->isIntegerTy(64) && GV.hasInitializer() &&
           isa<ConstantInt>(GV.getInitializer());
}

} // namespace

std::uint64_t keystreamValue(unsigned variant, std::uint64_t k0,
                             std::uint32_t j, std::uint64_t mul) {
    std::uint64_t t = k0 + static_cast<std::uint64_t>(j + 1) * mul;
    switch (variant) {
    case 1: // splitmix64 finalizer
        t = (t ^ (t >> 30)) * kSplit1;
        t = (t ^ (t >> 27)) * kSplit2;
        t = t ^ (t >> 31);
        return t;
    case 2: // xorshift*
        t ^= t << 13;
        t ^= t >> 7;
        t ^= t << 17;
        t *= kXorMul;
        return t;
    default: // MurmurHash3 finalizer
        t ^= t >> 33;
        t *= kMurmur1;
        t ^= t >> 33;
        t *= kMurmur2;
        t ^= t >> 33;
        return t;
    }
}

Value *emitKeystream(IRBuilderBase &B, unsigned variant, Value *K0,
                     std::uint32_t j, std::uint64_t mul) {
    auto *I64 = B.getInt64Ty();
    Value *T = B.CreateAdd(
        K0, ConstantInt::get(I64, static_cast<std::uint64_t>(j + 1) * mul));
    return emitFinalizer(B, variant, T);
}

Value *emitKeystreamDynamic(IRBuilderBase &B, unsigned variant, Value *K0,
                            Value *JVal, std::uint64_t mul) {
    auto *I64 = B.getInt64Ty();
    Value *Jp1 = B.CreateAdd(JVal, ConstantInt::get(I64, 1));
    Value *T = B.CreateAdd(K0, B.CreateMul(Jp1, ConstantInt::get(I64, mul)));
    return emitFinalizer(B, variant, T);
}

KeystreamRecipe randomKeystreamRecipe(IRRandom &rng) {
    KeystreamRecipe R;
    // 6..10 base ops, leaving headroom for the two guaranteed-diffusion ops.
    const unsigned N = 6 + rng.range(5);
    bool HasMul = false;
    bool HasShift = false;
    for (unsigned I = 0; I < N; ++I) {
        KeystreamOp Op;
        switch (rng.range(6)) {
        case 0:
            Op.kind = KeystreamOp::XorShr;
            Op.shift = static_cast<std::uint8_t>(1 + rng.range(63));
            HasShift = true;
            break;
        case 1:
            Op.kind = KeystreamOp::XorShl;
            Op.shift = static_cast<std::uint8_t>(1 + rng.range(63));
            HasShift = true;
            break;
        case 2:
            Op.kind = KeystreamOp::MulOdd;
            Op.c = rng.next() | 1ull;
            HasMul = true;
            break;
        case 3:
            Op.kind = KeystreamOp::Add;
            Op.c = rng.next();
            break;
        case 4:
            Op.kind = KeystreamOp::Xor;
            Op.c = rng.next();
            break;
        default:
            Op.kind = KeystreamOp::RotL;
            Op.shift = static_cast<std::uint8_t>(1 + rng.range(63));
            break;
        }
        R.ops[R.count++] = Op;
    }
    // A keystream that is purely additive/linear folds back trivially; force at
    // least one multiply and one xor-shift so every recipe is non-affine.
    if (!HasMul && R.count < KeystreamRecipe::kMaxOps) {
        KeystreamOp Op;
        Op.kind = KeystreamOp::MulOdd;
        Op.c = rng.next() | 1ull;
        R.ops[R.count++] = Op;
    }
    if (!HasShift && R.count < KeystreamRecipe::kMaxOps) {
        KeystreamOp Op;
        Op.kind = KeystreamOp::XorShr;
        Op.shift = static_cast<std::uint8_t>(1 + rng.range(63));
        R.ops[R.count++] = Op;
    }
    return R;
}

std::uint64_t keystreamValue(const KeystreamRecipe &recipe, std::uint64_t k0,
                             std::uint32_t j, std::uint64_t mul) {
    const std::uint64_t T = k0 + static_cast<std::uint64_t>(j + 1) * mul;
    return applyRecipe(recipe, T);
}

Value *emitKeystream(IRBuilderBase &B, const KeystreamRecipe &recipe, Value *K0,
                     std::uint32_t j, std::uint64_t mul) {
    auto *I64 = B.getInt64Ty();
    Value *T = B.CreateAdd(
        K0, ConstantInt::get(I64, static_cast<std::uint64_t>(j + 1) * mul));
    return emitRecipeFinalizer(B, recipe, T);
}

Value *emitKeystreamDynamic(IRBuilderBase &B, const KeystreamRecipe &recipe,
                            Value *K0, Value *JVal, std::uint64_t mul) {
    auto *I64 = B.getInt64Ty();
    Value *Jp1 = B.CreateAdd(JVal, ConstantInt::get(I64, 1));
    Value *T = B.CreateAdd(K0, B.CreateMul(Jp1, ConstantInt::get(I64, mul)));
    return emitRecipeFinalizer(B, recipe, T);
}

Value *emitRuntimeOpaqueZero(IRBuilderBase &B, Module &M, std::uint64_t salt,
                             StringRef prefix) {
    auto *I8 = Type::getInt8Ty(M.getContext());
    auto *I64 = Type::getInt64Ty(M.getContext());

    AllocaInst *Anchor = entryAlloca(B, I8, Twine(prefix) + ".anchor");
    Value *Addr = B.CreatePtrToInt(Anchor, I64, Twine(prefix) + ".addr");
    Function *Helper = opaqueZeroHelper(M, salt);
    return B.CreateCall(Helper->getFunctionType(), Helper,
                        {Addr, ConstantInt::get(I64, salt)},
                        Twine(prefix) + ".zero");
}

// The per-module runtime key: a private *mutable* global holding a random
// value, always read with a volatile load.  Mutable + volatile is the
// established anti-fold pattern — the optimizer must treat the loaded value as
// unknown, so the keystream never folds back to readable text.
GlobalVariable *cloakSeed(Module &M, IRRandom &rng) {
    if (GlobalVariable *Existing =
            M.getGlobalVariable("morok.cloak.seed", /*AllowInternal=*/true)) {
        // Only reuse a global shaped like the seed we emit: an i64 with a
        // ConstantInt initializer.  A foreign @morok.cloak.seed squatting the
        // name (an external decl with no initializer, a wrong-typed global, or a
        // non-ConstantInt initializer) must not be reused: emitCloakedSymbol
        // reads its initializer and the runtime loads it as i64, so reusing it
        // would crash/UB the compiler on untrusted IR or a future name clash.
        if (isUsableCloakSeed(*Existing))
            return Existing;
        // A malformed canonical squatter must remain untouched: it may be an
        // external/user symbol.  Reuse the first generated fallback from an
        // earlier call so every cloak site still shares one module seed.
        for (GlobalVariable &GV : M.globals())
            if (GV.getName().starts_with("morok.cloak.seed.") &&
                isUsableCloakSeed(GV))
                return &GV;
    }
    auto *I64 = Type::getInt64Ty(M.getContext());
    auto *GV = new GlobalVariable(
        M, I64, /*isConstant=*/false, GlobalValue::PrivateLinkage,
        ConstantInt::get(I64, rng.next()), "morok.cloak.seed");
    GV->setUnnamedAddr(GlobalValue::UnnamedAddr::Global);
    return GV;
}

Value *emitCloakedSymbol(IRBuilderBase &B, Module &M, StringRef symbol,
                         IRRandom &rng) {
    auto *I8 = Type::getInt8Ty(M.getContext());
    auto *I64 = Type::getInt64Ty(M.getContext());

    GlobalVariable *Seed = cloakSeed(M, rng);
    const std::uint64_t SeedVal =
        cast<ConstantInt>(Seed->getInitializer())->getZExtValue();

    // Per-site polymorphic keystream recipe, combine op, and key material.
    const KeystreamRecipe Recipe = randomKeystreamRecipe(rng);
    const bool AddCombine = rng.range(2) == 0;
    const std::uint64_t SiteKey = rng.next();
    const std::uint64_t Mul = rng.next() | 1ull;
    const std::uint64_t K0 = SeedVal ^ SiteKey;

    std::string Bytes(symbol.begin(), symbol.end());
    Bytes.push_back('\0');
    const std::size_t Len = Bytes.size();

    // Ciphertext — just opaque bytes; combined with the per-site keystream.
    SmallVector<Constant *, 32> CipherBytes;
    CipherBytes.reserve(Len);
    for (std::uint32_t j = 0; j < Len; ++j) {
        const auto Ks = static_cast<std::uint8_t>(
            keystreamValue(Recipe, K0, j, Mul) & 0xFFu);
        const auto Plain = static_cast<std::uint8_t>(Bytes[j]);
        const auto C = AddCombine ? static_cast<std::uint8_t>(Plain + Ks)
                                  : static_cast<std::uint8_t>(Plain ^ Ks);
        CipherBytes.push_back(ConstantInt::get(I8, C));
    }
    auto *ArrTy = ArrayType::get(I8, Len);
    auto *CipherGV = new GlobalVariable(
        M, ArrTy, /*isConstant=*/true, GlobalValue::PrivateLinkage,
        ConstantArray::get(ArrTy, CipherBytes), "morok.cloak.c");
    CipherGV->setUnnamedAddr(GlobalValue::UnnamedAddr::Global);

    AllocaInst *Buf = entryAlloca(B, ArrTy, "morok.cloak.buf");
    LoadInst *SeedLoad =
        B.CreateLoad(I64, Seed, /*isVolatile=*/true, "morok.cloak.k");
    emitStaticAnalysisBarrier(B, M);
    Value *SeedMix = B.CreateAdd(
        SeedLoad, emitRuntimeOpaqueZero(B, M, rng.next(), "morok.cloak.mix"),
        "morok.cloak.k.mix");
    Value *RtKey =
        B.CreateXor(SeedMix, ConstantInt::get(I64, SiteKey), "morok.cloak.k0");
    Value *StoreMask = B.CreateTrunc(
        emitRuntimeOpaqueZero(B, M, rng.next(), "morok.cloak.store"), I8,
        "morok.cloak.store.byte");

    for (std::uint32_t j = 0; j < Len; ++j) {
        Value *Ks = emitKeystream(B, Recipe, RtKey, j, Mul);
        Value *KsByte = B.CreateTrunc(Ks, I8);
        Value *CipherPtr = B.CreateInBoundsGEP(
            ArrTy, CipherGV,
            {ConstantInt::get(I64, 0), ConstantInt::get(I64, j)});
        Value *CipherByte = B.CreateLoad(I8, CipherPtr);
        Value *Plain = AddCombine ? B.CreateSub(CipherByte, KsByte)
                                  : B.CreateXor(CipherByte, KsByte);
        Value *MaskedPlain =
            B.CreateXor(Plain, StoreMask, "morok.cloak.masked");
        Value *BufPtr = B.CreateInBoundsGEP(
            ArrTy, Buf, {ConstantInt::get(I64, 0), ConstantInt::get(I64, j)});
        B.CreateStore(MaskedPlain, BufPtr);
    }
    emitStaticAnalysisBarrier(B, M);
    return B.CreateInBoundsGEP(
        ArrTy, Buf, {ConstantInt::get(I64, 0), ConstantInt::get(I64, 0)},
        "morok.cloak.sym");
}

} // namespace morok::ir
