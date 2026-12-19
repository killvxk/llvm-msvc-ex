// SPDX-License-Identifier: MIT
//
// Morok — modular LLVM IR obfuscator.
//
// morok/ir/PolyPrimitives.cpp

#include "morok/ir/PolyPrimitives.hpp"

#include "morok/core/Xoshiro256.hpp"

#include "llvm/IR/Constants.h"
#include "llvm/IR/GlobalVariable.h"
#include "llvm/IR/Instructions.h"
#include "llvm/IR/Module.h"

#include <algorithm>

using namespace llvm;

namespace morok::ir {

namespace {

constexpr std::uint64_t rotl64(std::uint64_t x, unsigned r) noexcept {
    r &= 63u;
    return r == 0 ? x : ((x << r) | (x >> (64u - r)));
}

constexpr std::uint32_t rotl32(std::uint32_t x, unsigned r) noexcept {
    r &= 31u;
    return r == 0 ? x : ((x << r) | (x >> (32u - r)));
}

Value *emitRotl(IRBuilderBase &B, Value *x, unsigned r, unsigned width,
                const Twine &name) {
    r %= width;
    if (r == 0)
        return x;
    auto *ty = IntegerType::get(B.getContext(), width);
    Value *lo = B.CreateShl(x, ConstantInt::get(ty, r), name + ".shl");
    Value *hi = B.CreateLShr(x, ConstantInt::get(ty, width - r), name + ".shr");
    return B.CreateOr(lo, hi, name);
}

// Produce an odd 64-bit multiplier with reasonable bit density so every
// generated mixer achieves full avalanche without relying on Murmur3 constants.
std::uint64_t goodOddMul64(std::uint64_t raw) noexcept {
    std::uint64_t m = raw | 1ULL;
    // Ensure high byte is non-zero and bit density isn't degenerate.
    if ((m >> 56) == 0)
        m |= 0x8100000000000000ULL;
    if ((m & 0xFF00ULL) == 0)
        m |= 0x5A00ULL;
    return m;
}

std::uint32_t goodOddMul32(std::uint32_t raw) noexcept {
    std::uint32_t m = raw | 1u;
    if ((m >> 24) == 0)
        m |= 0x81000000u;
    if ((m & 0xFF00u) == 0)
        m |= 0x5A00u;
    return m;
}

GlobalVariable *makePrivateI64Global(Module &M, std::uint64_t init,
                                     const Twine &name) {
    auto *i64 = Type::getInt64Ty(M.getContext());
    auto *gv = new GlobalVariable(M, i64, /*isConstant=*/false,
                                  GlobalValue::PrivateLinkage,
                                  ConstantInt::get(i64, init), name);
    gv->setAlignment(Align(8));
    return gv;
}

LoadInst *loadVolI64(IRBuilderBase &B, Value *ptr, const Twine &name) {
    auto *ld = B.CreateLoad(B.getInt64Ty(), ptr, name);
    ld->setVolatile(true);
    ld->setAlignment(Align(8));
    return ld;
}

Value *coerceLiveToI64(IRBuilderBase &B, Value *liveVal, const Twine &name) {
    if (!liveVal)
        return nullptr;
    Type *ty = liveVal->getType();
    auto *i64 = B.getInt64Ty();
    if (auto *it = dyn_cast<IntegerType>(ty)) {
        Value *fr = B.CreateFreeze(liveVal, name + ".fr");
        if (it->getBitWidth() == 64)
            return fr;
        if (it->getBitWidth() < 64)
            return B.CreateZExt(fr, i64, name + ".zext");
        return B.CreateTrunc(fr, i64, name + ".trunc");
    }
    return nullptr;
}

// Emit one always-true i1 predicate from one of 6 distinct families.
Value *emitSingleAlwaysTrue(IRBuilderBase &B, Module &M, IRRandom &rng,
                            Value *liveI64, unsigned family,
                            const Twine &name) {
    auto *i64 = B.getInt64Ty();
    switch (family % 6u) {
    case 0: {
        // Dual-global affine relation: load(gA) * odd + add == load(gB).
        const std::uint64_t init = rng.next();
        const std::uint64_t mul = goodOddMul64(rng.next());
        const std::uint64_t add = rng.next();
        const std::uint64_t expected = init * mul + add;
        auto *gA = makePrivateI64Global(M, init, name + ".ga");
        auto *gB = makePrivateI64Global(M, expected, name + ".gb");
        Value *a = loadVolI64(B, gA, name + ".la");
        Value *b = loadVolI64(B, gB, name + ".lb");
        Value *lhs = B.CreateAdd(B.CreateMul(a, ConstantInt::get(i64, mul),
                                             name + ".mul"),
                                 ConstantInt::get(i64, add), name + ".aff");
        return B.CreateICmpEQ(lhs, b, name + ".aff.eq");
    }
    case 1: {
        // Quadratic parity invariant: (v * (v - 1)) & 1 == 0  OR
        // ((v | 1) * (v | 1)) & 7 == 1.
        auto *g = makePrivateI64Global(M, rng.next(), name + ".gq");
        Value *v = loadVolI64(B, g, name + ".lq");
        if (liveI64)
            v = B.CreateXor(v, liveI64, name + ".qmix");
        if (rng.chance(50)) {
            Value *vm1 =
                B.CreateSub(v, ConstantInt::get(i64, 1), name + ".vm1");
            Value *prod = B.CreateMul(v, vm1, name + ".qprod");
            Value *bit =
                B.CreateAnd(prod, ConstantInt::get(i64, 1), name + ".qbit");
            return B.CreateICmpEQ(bit, ConstantInt::get(i64, 0),
                                  name + ".qeven");
        }
        Value *odd = B.CreateOr(v, ConstantInt::get(i64, 1), name + ".odd");
        Value *sq = B.CreateMul(odd, odd, name + ".osq");
        Value *rem = B.CreateAnd(sq, ConstantInt::get(i64, 7), name + ".mod8");
        return B.CreateICmpEQ(rem, ConstantInt::get(i64, 1), name + ".osq1");
    }
    case 2: {
        // Bijective nonlinear consistency: mix(load(g1)) == load(g2).
        const MixRecipe64 recipe = MixRecipe64::generate(rng);
        const std::uint64_t seed = rng.next();
        const std::uint64_t image = recipe.eval(seed);
        auto *g1 = makePrivateI64Global(M, seed, name + ".gm1");
        auto *g2 = makePrivateI64Global(M, image, name + ".gm2");
        Value *v1 = loadVolI64(B, g1, name + ".lm1");
        Value *v2 = loadVolI64(B, g2, name + ".lm2");
        Value *m1 = recipe.emit(B, v1, name + ".mix");
        return B.CreateICmpEQ(m1, v2, name + ".mix.eq");
    }
    case 3: {
        // Bit-partition identity over volatile mask: ((x & m) ^ (x & ~m)) == x.
        auto *gM = makePrivateI64Global(M, rng.next(), name + ".gmask");
        Value *m = loadVolI64(B, gM, name + ".lmask");
        Value *x = liveI64;
        if (!x) {
            auto *gX = makePrivateI64Global(M, rng.next(), name + ".gx");
            x = loadVolI64(B, gX, name + ".lx");
        }
        Value *nm = B.CreateNot(m, name + ".nmask");
        Value *p0 = B.CreateAnd(x, m, name + ".part0");
        Value *p1 = B.CreateAnd(x, nm, name + ".part1");
        Value *re = B.CreateXor(p0, p1, name + ".recon");
        return B.CreateICmpEQ(re, x, name + ".part.eq");
    }
    case 4: {
        // Quadratic residue impossibility: (x*x) & 3 != 2 (or != 3).
        auto *g = makePrivateI64Global(M, rng.next(), name + ".gqr");
        Value *v = loadVolI64(B, g, name + ".lqr");
        if (liveI64)
            v = B.CreateAdd(v, liveI64, name + ".qrmix");
        Value *sq = B.CreateMul(v, v, name + ".sq");
        Value *mod4 = B.CreateAnd(sq, ConstantInt::get(i64, 3), name + ".mod4");
        const std::uint64_t impossible = rng.chance(50) ? 2ULL : 3ULL;
        return B.CreateICmpNE(mod4, ConstantInt::get(i64, impossible),
                              name + ".qres");
    }
    default: {
        // Quadratic non-residue mod 7: 7*y^2 - 1 != x^2 (mod 2^32 / in i64
        // masked to 30 bits to avoid overflow wrap anomalies).
        auto *gX = makePrivateI64Global(M, rng.next(), name + ".gnrx");
        auto *gY = makePrivateI64Global(M, rng.next(), name + ".gnry");
        Value *x = B.CreateAnd(loadVolI64(B, gX, name + ".lnrx"),
                               ConstantInt::get(i64, 0x3FFFFFFFULL),
                               name + ".x30");
        Value *y = B.CreateAnd(loadVolI64(B, gY, name + ".lnry"),
                               ConstantInt::get(i64, 0x1FFFFFFFULL),
                               name + ".y29");
        Value *x2 = B.CreateMul(x, x, name + ".x2");
        Value *y2 = B.CreateMul(y, y, name + ".y2");
        Value *lhs = B.CreateSub(
            B.CreateMul(y2, ConstantInt::get(i64, 7), name + ".7y2"),
            ConstantInt::get(i64, 1), name + ".7y2m1");
        return B.CreateICmpNE(lhs, x2, name + ".nr.ne");
    }
    }
}

} // namespace

// ---------------------------------------------------------------------------
// MixRecipe64
// ---------------------------------------------------------------------------

std::uint64_t MixRecipe64::eval(std::uint64_t x) const noexcept {
    for (unsigned i = 0; i < count && i < kMaxSteps; ++i) {
        const MixStep64 &s = steps[i];
        switch (s.kind) {
        case MixOpKind::XorShr:
            x ^= x >> (s.imm & 63u);
            break;
        case MixOpKind::XorShl:
            x ^= x << (s.imm & 63u);
            break;
        case MixOpKind::RotL:
            x = rotl64(x, static_cast<unsigned>(s.imm & 63u));
            break;
        case MixOpKind::MulOdd:
            x *= (s.imm | 1ULL);
            break;
        case MixOpKind::AddConst:
            x += s.imm;
            break;
        case MixOpKind::XorConst:
            x ^= s.imm;
            break;
        }
    }
    return x;
}

Value *MixRecipe64::emit(IRBuilderBase &B, Value *x, const Twine &name) const {
    auto *i64 = B.getInt64Ty();
    for (unsigned i = 0; i < count && i < kMaxSteps; ++i) {
        const MixStep64 &s = steps[i];
        switch (s.kind) {
        case MixOpKind::XorShr:
            x = B.CreateXor(
                x, B.CreateLShr(x, ConstantInt::get(i64, s.imm & 63u)),
                name + ".xsr");
            break;
        case MixOpKind::XorShl:
            x = B.CreateXor(
                x, B.CreateShl(x, ConstantInt::get(i64, s.imm & 63u)),
                name + ".xsl");
            break;
        case MixOpKind::RotL:
            x = emitRotl(B, x, static_cast<unsigned>(s.imm & 63u), 64,
                         name + ".rot");
            break;
        case MixOpKind::MulOdd:
            x = B.CreateMul(x, ConstantInt::get(i64, s.imm | 1ULL),
                            name + ".mul");
            break;
        case MixOpKind::AddConst:
            x = B.CreateAdd(x, ConstantInt::get(i64, s.imm), name + ".add");
            break;
        case MixOpKind::XorConst:
            x = B.CreateXor(x, ConstantInt::get(i64, s.imm), name + ".xor");
            break;
        }
    }
    return x;
}

MixRecipe64 MixRecipe64::generate(IRRandom &rng) {
    MixRecipe64 r;
    // Guaranteed bijective high-avalanche structure with randomized step
    // sequence: [diffusion0, mul0, optional pre-mix, diffusion1, mul1,
    // diffusion2, optional final add/xor].
    auto push = [&](MixOpKind k, std::uint64_t imm) {
        if (r.count < kMaxSteps)
            r.steps[r.count++] = {k, imm};
    };

    if (rng.chance(50))
        push(MixOpKind::XorShr, 27u + rng.range(11)); // 27..37
    else
        push(MixOpKind::RotL, 13u + rng.range(39));   // 13..51

    push(MixOpKind::MulOdd, goodOddMul64(rng.next()));

    if (rng.chance(50))
        push(rng.chance(50) ? MixOpKind::XorConst : MixOpKind::AddConst,
             rng.next());

    if (rng.chance(70))
        push(MixOpKind::XorShr, 23u + rng.range(13)); // 23..35
    else
        push(MixOpKind::RotL, 7u + rng.range(50));

    push(MixOpKind::MulOdd, goodOddMul64(rng.next()));

    if (rng.chance(40))
        push(MixOpKind::XorShl, 5u + rng.range(17));  // 5..21

    push(MixOpKind::XorShr, 25u + rng.range(13));     // 25..37

    if (r.count < kMaxSteps && rng.chance(40))
        push(MixOpKind::XorConst, rng.next());

    return r;
}

MixRecipe64 MixRecipe64::fromSeed(std::uint64_t seed) noexcept {
    auto eng = core::Xoshiro256pp::fromSeed(seed ^ 0x4D32A719C6E5B083ULL);
    IRRandom rng(eng);
    return generate(rng);
}

// ---------------------------------------------------------------------------
// MixRecipe32
// ---------------------------------------------------------------------------

std::uint32_t MixRecipe32::eval(std::uint32_t x) const noexcept {
    for (unsigned i = 0; i < count && i < kMaxSteps; ++i) {
        const MixStep32 &s = steps[i];
        switch (s.kind) {
        case MixOpKind::XorShr:
            x ^= x >> (s.imm & 31u);
            break;
        case MixOpKind::XorShl:
            x ^= x << (s.imm & 31u);
            break;
        case MixOpKind::RotL:
            x = rotl32(x, s.imm & 31u);
            break;
        case MixOpKind::MulOdd:
            x *= (s.imm | 1u);
            break;
        case MixOpKind::AddConst:
            x += s.imm;
            break;
        case MixOpKind::XorConst:
            x ^= s.imm;
            break;
        }
    }
    return x;
}

Value *MixRecipe32::emit(IRBuilderBase &B, Value *x, const Twine &name) const {
    auto *i32 = B.getInt32Ty();
    for (unsigned i = 0; i < count && i < kMaxSteps; ++i) {
        const MixStep32 &s = steps[i];
        switch (s.kind) {
        case MixOpKind::XorShr:
            x = B.CreateXor(
                x, B.CreateLShr(x, ConstantInt::get(i32, s.imm & 31u)),
                name + ".xsr");
            break;
        case MixOpKind::XorShl:
            x = B.CreateXor(
                x, B.CreateShl(x, ConstantInt::get(i32, s.imm & 31u)),
                name + ".xsl");
            break;
        case MixOpKind::RotL:
            x = emitRotl(B, x, s.imm & 31u, 32, name + ".rot");
            break;
        case MixOpKind::MulOdd:
            x = B.CreateMul(x, ConstantInt::get(i32, s.imm | 1u),
                            name + ".mul");
            break;
        case MixOpKind::AddConst:
            x = B.CreateAdd(x, ConstantInt::get(i32, s.imm), name + ".add");
            break;
        case MixOpKind::XorConst:
            x = B.CreateXor(x, ConstantInt::get(i32, s.imm), name + ".xor");
            break;
        }
    }
    return x;
}

MixRecipe32 MixRecipe32::generate(IRRandom &rng) {
    MixRecipe32 r;
    auto push = [&](MixOpKind k, std::uint32_t imm) {
        if (r.count < kMaxSteps)
            r.steps[r.count++] = {k, imm};
    };

    if (rng.chance(50))
        push(MixOpKind::XorShr, 11u + rng.range(7)); // 11..17
    else
        push(MixOpKind::RotL, 5u + rng.range(21));   // 5..25

    push(MixOpKind::MulOdd, goodOddMul32(static_cast<std::uint32_t>(rng.next())));

    if (rng.chance(50))
        push(rng.chance(50) ? MixOpKind::XorConst : MixOpKind::AddConst,
             static_cast<std::uint32_t>(rng.next()));

    if (rng.chance(70))
        push(MixOpKind::XorShr, 11u + rng.range(7));
    else
        push(MixOpKind::RotL, 3u + rng.range(25));

    push(MixOpKind::MulOdd, goodOddMul32(static_cast<std::uint32_t>(rng.next())));

    if (rng.chance(40))
        push(MixOpKind::XorShl, 3u + rng.range(11));

    push(MixOpKind::XorShr, 12u + rng.range(7));

    return r;
}

MixRecipe32 MixRecipe32::fromSeed(std::uint64_t seed) noexcept {
    auto eng = core::Xoshiro256pp::fromSeed(seed ^ 0x71B49E2D8C305F11ULL);
    IRRandom rng(eng);
    return generate(rng);
}

// ---------------------------------------------------------------------------
// HashStepRecipe64
// ---------------------------------------------------------------------------

std::uint64_t HashStepRecipe64::step(std::uint64_t h,
                                     std::uint8_t byte) const noexcept {
    std::uint64_t x =
        (mode & 1u) ? (h + static_cast<std::uint64_t>(byte))
                    : (h ^ static_cast<std::uint64_t>(byte));
    if (mode & 2u)
        x = rotl64(x, rot);
    x *= (mul0 | 1ULL);
    x ^= x >> (s0 & 63u);
    if (!(mode & 2u))
        x = rotl64(x, rot);
    x *= (mul1 | 1ULL);
    x ^= x >> (s1 & 63u);
    return x;
}

std::uint64_t HashStepRecipe64::hashBytes(ArrayRef<std::uint8_t> bytes,
                                          std::uint64_t seed) const noexcept {
    std::uint64_t h = seed;
    for (std::uint8_t b : bytes)
        h = step(h, b);
    return h;
}

Value *HashStepRecipe64::emitStep(IRBuilderBase &B, Value *h, Value *byte,
                                  const Twine &name) const {
    auto *i64 = B.getInt64Ty();
    Value *wide = byte->getType() == i64
                      ? byte
                      : B.CreateZExt(byte, i64, name + ".byte");
    Value *x = (mode & 1u) ? B.CreateAdd(h, wide, name + ".inj")
                           : B.CreateXor(h, wide, name + ".inj");
    if (mode & 2u)
        x = emitRotl(B, x, rot, 64, name + ".rot");
    x = B.CreateMul(x, ConstantInt::get(i64, mul0 | 1ULL), name + ".mul0");
    x = B.CreateXor(x, B.CreateLShr(x, ConstantInt::get(i64, s0 & 63u)),
                    name + ".xsr0");
    if (!(mode & 2u))
        x = emitRotl(B, x, rot, 64, name + ".rot");
    x = B.CreateMul(x, ConstantInt::get(i64, mul1 | 1ULL), name + ".mul1");
    return B.CreateXor(x, B.CreateLShr(x, ConstantInt::get(i64, s1 & 63u)),
                       name + ".xsr1");
}

HashStepRecipe64 HashStepRecipe64::generate(IRRandom &rng) {
    HashStepRecipe64 r;
    r.mul0 = goodOddMul64(rng.next());
    r.mul1 = goodOddMul64(rng.next());
    r.s0 = static_cast<std::uint8_t>(25u + rng.range(13));  // 25..37
    r.s1 = static_cast<std::uint8_t>(23u + rng.range(13));  // 23..35
    r.rot = static_cast<std::uint8_t>(5u + rng.range(55));  // 5..59
    r.mode = static_cast<std::uint8_t>(rng.range(4));       // 0..3
    return r;
}

HashStepRecipe64 HashStepRecipe64::fromSeed(std::uint64_t seed) noexcept {
    auto eng = core::Xoshiro256pp::fromSeed(seed ^ 0xA35D8E1249F06B27ULL);
    IRRandom rng(eng);
    return generate(rng);
}

// ---------------------------------------------------------------------------
// Multi-family opaque predicates
// ---------------------------------------------------------------------------

OpaquePredicate emitOpaquePredicate(IRBuilderBase &B, Module &M, IRRandom &rng,
                                    Value *liveVal, const Twine &namePrefix,
                                    unsigned depth, bool allowFlipPolarity) {
    depth = std::clamp(depth, 1u, 4u);
    Value *liveI64 = coerceLiveToI64(B, liveVal, namePrefix + ".live");
    const bool flip = allowFlipPolarity && rng.chance(50);

    // Pick `depth` distinct families from 0..5.
    std::array<unsigned, 6> fams = {0, 1, 2, 3, 4, 5};
    for (unsigned i = 6; i > 1; --i)
        std::swap(fams[i - 1], fams[rng.range(i)]);

    Value *acc = nullptr;
    for (unsigned d = 0; d < depth; ++d) {
        Value *p = emitSingleAlwaysTrue(B, M, rng, liveI64, fams[d],
                                        namePrefix + ".f" + Twine(d));
        if (flip) {
            if (auto *cmp = dyn_cast<ICmpInst>(p))
                cmp->setPredicate(cmp->getInversePredicate());
            else
                p = B.CreateNot(p, namePrefix + ".inv");
        }
        if (!acc)
            acc = p;
        else
            acc = flip ? B.CreateOr(acc, p, namePrefix + ".or")
                       : B.CreateAnd(acc, p, namePrefix + ".and");
    }

    return OpaquePredicate{acc, !flip};
}

// ---------------------------------------------------------------------------
// Multi-family thread-safe, poison-safe opaque zero
// ---------------------------------------------------------------------------

Value *emitOpaqueZero(IRBuilderBase &B, Module &M, IRRandom &rng,
                      IntegerType *ty, Value *liveVal,
                      const Twine &namePrefix) {
    auto *i64 = B.getInt64Ty();
    Value *liveI64 = coerceLiveToI64(B, liveVal, namePrefix + ".live");
    Value *z64 = nullptr;

    switch (rng.range(5)) {
    case 0: {
        // Dual-global affine zero: (load(gA) * mul + add) - load(gB).
        const std::uint64_t init = rng.next();
        const std::uint64_t mul = goodOddMul64(rng.next());
        const std::uint64_t add = rng.next();
        const std::uint64_t expected = init * mul + add;
        auto *gA = makePrivateI64Global(M, init, namePrefix + ".za");
        auto *gB = makePrivateI64Global(M, expected, namePrefix + ".zb");
        Value *a = loadVolI64(B, gA, namePrefix + ".la");
        Value *b = loadVolI64(B, gB, namePrefix + ".lb");
        Value *aff = B.CreateAdd(
            B.CreateMul(a, ConstantInt::get(i64, mul), namePrefix + ".mul"),
            ConstantInt::get(i64, add), namePrefix + ".aff");
        z64 = B.CreateSub(aff, b, namePrefix + ".z");
        break;
    }
    case 1: {
        // Quadratic parity zero: ((v * (v + 1)) & 1) * odd == 0.
        auto *g = makePrivateI64Global(M, rng.next(), namePrefix + ".zq");
        Value *v = loadVolI64(B, g, namePrefix + ".lq");
        if (liveI64)
            v = B.CreateXor(v, liveI64, namePrefix + ".lmix");
        Value *vp1 =
            B.CreateAdd(v, ConstantInt::get(i64, 1), namePrefix + ".vp1");
        Value *bit = B.CreateAnd(B.CreateMul(v, vp1, namePrefix + ".qprod"),
                                 ConstantInt::get(i64, 1), namePrefix + ".bit");
        z64 = B.CreateMul(bit, ConstantInt::get(i64, goodOddMul64(rng.next())),
                          namePrefix + ".z");
        break;
    }
    case 2: {
        // Odd-square residue zero: (((v | 1)^2 & 7) ^ 1) * odd == 0.
        auto *g = makePrivateI64Global(M, rng.next(), namePrefix + ".zo");
        Value *v = loadVolI64(B, g, namePrefix + ".lo");
        if (liveI64)
            v = B.CreateAdd(v, liveI64, namePrefix + ".lmix");
        Value *odd = B.CreateOr(v, ConstantInt::get(i64, 1), namePrefix + ".o");
        Value *sq = B.CreateMul(odd, odd, namePrefix + ".osq");
        Value *r = B.CreateXor(
            B.CreateAnd(sq, ConstantInt::get(i64, 7), namePrefix + ".m8"),
            ConstantInt::get(i64, 1), namePrefix + ".r");
        z64 = B.CreateMul(r, ConstantInt::get(i64, goodOddMul64(rng.next())),
                          namePrefix + ".z");
        break;
    }
    case 3: {
        // Bijective nonlinear mixer zero: mix(load(g1)) ^ load(g2).
        const MixRecipe64 recipe = MixRecipe64::generate(rng);
        const std::uint64_t seed = rng.next();
        const std::uint64_t image = recipe.eval(seed);
        auto *g1 = makePrivateI64Global(M, seed, namePrefix + ".zm1");
        auto *g2 = makePrivateI64Global(M, image, namePrefix + ".zm2");
        Value *v1 = loadVolI64(B, g1, namePrefix + ".lm1");
        Value *v2 = loadVolI64(B, g2, namePrefix + ".lm2");
        Value *m1 = recipe.emit(B, v1, namePrefix + ".mix");
        z64 = B.CreateXor(m1, v2, namePrefix + ".z");
        break;
    }
    default: {
        // Bit-complement intersection zero: (x & m) & ~(x & m) across two
        // independently initialized volatile globals.
        const std::uint64_t seed = rng.next();
        const std::uint64_t mask = rng.next();
        auto *g1 = makePrivateI64Global(M, seed, namePrefix + ".zc1");
        auto *g2 = makePrivateI64Global(M, seed ^ mask, namePrefix + ".zc2");
        Value *a = loadVolI64(B, g1, namePrefix + ".lc1");
        Value *b = B.CreateXor(loadVolI64(B, g2, namePrefix + ".lc2"),
                               ConstantInt::get(i64, mask), namePrefix + ".u2");
        if (liveI64) {
            a = B.CreateXor(a, liveI64, namePrefix + ".xa");
            b = B.CreateXor(b, liveI64, namePrefix + ".xb");
        }
        z64 = B.CreateAnd(a, B.CreateNot(b, namePrefix + ".nb"),
                          namePrefix + ".z");
        break;
    }
    }

    const unsigned bits = ty->getBitWidth();
    if (bits == 64)
        return z64;
    if (bits < 64)
        return B.CreateTrunc(z64, ty, namePrefix + ".trunc");
    return B.CreateZExt(z64, ty, namePrefix + ".zext");
}

} // namespace morok::ir
