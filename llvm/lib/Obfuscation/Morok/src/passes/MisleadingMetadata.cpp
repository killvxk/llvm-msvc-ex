// SPDX-License-Identifier: MIT
//
// Morok — modular LLVM IR obfuscator.
//
// MisleadingMetadata.cpp

#include "morok/passes/MisleadingMetadata.hpp"

#include "morok/ir/PolyPrimitives.hpp"

#include "llvm/BinaryFormat/Dwarf.h"
#include "llvm/IR/Attributes.h"
#include "llvm/IR/DIBuilder.h"
#include "llvm/IR/DebugInfoMetadata.h"
#include "llvm/IR/GlobalAlias.h"
#include "llvm/IR/IRBuilder.h"
#include "llvm/IR/Instructions.h"
#include "llvm/IR/Metadata.h"
#include "llvm/IR/Module.h"
#include "llvm/TargetParser/Triple.h"
#include "llvm/Transforms/Utils/ModuleUtils.h"

#include <array>
#include <cstdint>
#include <string>

using namespace llvm;

namespace morok::passes {
namespace {

constexpr unsigned kMinDecoyFunctions = 3;
constexpr unsigned kMaxDecoyFunctions = 9;

constexpr std::array<const char *, 12> kFunctionStems = {
    "license_cache_rebuild",
    "validate_entitlement_chain",
    "decrypt_manifest_payload",
    "sync_activation_receipt",
    "crash_unwind_symbolicate",
    "update_rollout_guard",
    "keybag_shadow_refresh",
    "policy_snapshot_verify",
    "session_ticket_rotate",
    "metrics_ring_compact",
    "shader_cache_reindex",
    "wal_segment_checkpoint",
};

constexpr std::array<const char *, 12> kAliasStems = {
    "parse_receipt_v2",
    "verify_nonce_window",
    "load_keybag_shadow",
    "decode_config_segment",
    "flush_diagnostic_ring",
    "rotate_session_ticket",
    "normalize_feature_flags",
    "seal_manifest_epoch",
    "drain_telemetry_batch",
    "probe_cluster_quorum",
    "commit_index_delta",
    "hydrate_policy_table",
};

constexpr std::array<const char *, 12> kDebugNames = {
    "LicenseManager::validateTrialWindow",
    "ReceiptVerifier::decodeSignedBlob",
    "CrashReporter::symbolicateFrame",
    "KeybagCache::reloadGeneration",
    "UpdateManifest::verifyRolloutSeed",
    "TelemetrySpooler::flushBackgroundBatch",
    "PolicySnapshot::hydrateFallback",
    "ActivationState::sealOfflineLease",
    "SessionPool::rotateTicketKey",
    "StorageEngine::compactSegment",
    "ShaderCache::compilePipeline",
    "MeshRouter::refreshClusterEndpoints",
};

constexpr std::array<const char *, 12> kFiles = {
    "LicenseManager.mm",
    "ReceiptVerifier.cpp",
    "CrashSymbolication.cpp",
    "KeybagCache.cpp",
    "UpdateManifest.cc",
    "TelemetrySpooler.c",
    "PolicySnapshot.cpp",
    "ActivationState.mm",
    "SessionPool.cpp",
    "StorageEngine.cc",
    "ShaderCache.cpp",
    "MeshRouter.cc",
};

constexpr std::array<const char *, 6> kProducers = {
    "Apple clang version 16.0.0 (clang-1600.0.26.3)",
    "Ubuntu clang version 18.1.8 (1ubuntu2)",
    "GNU C++17 13.3.0 -mtune=generic -march=x86-64 -g -O2",
    "Homebrew clang version 19.1.4",
    "Debian clang version 17.0.6",
    "FreeBSD clang version 18.1.6",
};

constexpr std::array<const char *, 5> kUnitFiles = {
    "DerivedSources-Cache.mm",
    "GeneratedBindings.cpp",
    "ServiceBootstrap.cc",
    "CoreRuntimeUnit.cpp",
    "PlatformGlue.c",
};

constexpr std::array<const char *, 5> kUnitDirs = {
    "/private/var/folders/zz/Build/Intermediates.noindex/../../Source",
    "/build/workspace/release/src/core",
    "/srv/ci/runner/work/service/out/../src",
    "/opt/src/engine/build/obj/../lib",
    "/Users/build/agent/_work/product/DerivedData/../Sources",
};

constexpr std::array<const char *, 4> kCompileFlags = {
    "-O2 -gline-tables-only",
    "-O2 -g -fno-omit-frame-pointer",
    "-Os -gdwarf-4",
    "-O3 -g1 -fPIC",
};

std::string hex64(std::uint64_t value) {
    static constexpr char kDigits[] = "0123456789abcdef";
    std::string out(16, '0');
    for (int i = 15; i >= 0; --i) {
        out[static_cast<std::size_t>(i)] = kDigits[value & 0xFu];
        value >>= 4;
    }
    return out;
}

std::string uniqueName(Module &M, const char *stem, std::uint64_t salt) {
    std::string base(stem);
    base.push_back('_');
    base.append(hex64(salt).substr(0, 8));
    std::string name = base;
    unsigned suffix = 0;
    while (M.getNamedValue(name)) {
        name = base;
        name.push_back('_');
        name.append(std::to_string(++suffix));
    }
    return name;
}

DICompileUnit *createCompileUnit(DIBuilder &dib, DIFile *file,
                                 const char *producer, const char *flags,
                                 morok::ir::IRRandom &rng) {
    const std::uint64_t dwo = rng.next();
    return dib.createCompileUnit(
        dwarf::DW_LANG_C_plus_plus_14, file, producer,
        /*isOptimized=*/true, flags, 0, "",
        DICompileUnit::DebugEmissionKind::FullDebug, dwo,
        /*SplitDebugInlining=*/true,
        /*DebugInfoForProfiling=*/false,
        DICompileUnit::DebugNameTableKind::Default,
        /*RangesBaseAddress=*/false);
}

Function *createDecoyFunction(Module &M, StringRef name,
                              morok::ir::IRRandom &rng) {
    LLVMContext &ctx = M.getContext();
    auto *i64 = Type::getInt64Ty(ctx);
    auto *fnTy = FunctionType::get(i64, {i64}, false);
    auto *fn = Function::Create(fnTy, GlobalValue::InternalLinkage, name, M);
    fn->setDSOLocal(true);
    fn->setAlignment(Align(16u << rng.range(2)));
    fn->addFnAttr(Attribute::NoInline);
    fn->addFnAttr(Attribute::OptimizeNone);
    fn->addFnAttr(Attribute::Cold);

    Argument *arg = fn->getArg(0);
    arg->setName("ctx");

    const ir::MixRecipe64 mix = ir::MixRecipe64::generate(rng);
    const unsigned archetype = rng.range(4u);

    BasicBlock *entry = BasicBlock::Create(ctx, "entry", fn);
    IRBuilder<> b(entry);

    if (archetype == 0u) {
        // Archetype 0: straight-line volatile slot + polymorphic mix.
        AllocaInst *slot = b.CreateAlloca(i64, nullptr, "state");
        Value *salt = ConstantInt::get(i64, rng.next());
        Value *mixed = mix.emit(b, b.CreateXor(arg, salt, "mix.x"), "mix");
        StoreInst *store = b.CreateStore(mixed, slot);
        store->setVolatile(true);
        LoadInst *load = b.CreateLoad(i64, slot, "state.v");
        load->setVolatile(true);
        b.CreateRet(
            b.CreateXor(load, ConstantInt::get(i64, rng.next()), "state.out"));
    } else if (archetype == 1u) {
        // Archetype 1: bounded accumulation loop over a local buffer.
        AllocaInst *accSlot = b.CreateAlloca(i64, nullptr, "acc");
        AllocaInst *idxSlot = b.CreateAlloca(i64, nullptr, "idx");
        const std::uint64_t rounds = 4u + rng.range(6u);
        b.CreateStore(b.CreateXor(arg, ConstantInt::get(i64, rng.next())),
                      accSlot)
            ->setVolatile(true);
        b.CreateStore(ConstantInt::get(i64, 0), idxSlot);

        BasicBlock *condBB = BasicBlock::Create(ctx, "loop.cond", fn);
        BasicBlock *bodyBB = BasicBlock::Create(ctx, "loop.body", fn);
        BasicBlock *exitBB = BasicBlock::Create(ctx, "loop.exit", fn);
        b.CreateBr(condBB);

        b.SetInsertPoint(condBB);
        Value *curI = b.CreateLoad(i64, idxSlot, "i");
        b.CreateCondBr(b.CreateICmpULT(curI, ConstantInt::get(i64, rounds)),
                       bodyBB, exitBB);

        b.SetInsertPoint(bodyBB);
        LoadInst *curAcc = b.CreateLoad(i64, accSlot, "a");
        curAcc->setVolatile(true);
        Value *step = mix.emit(b, b.CreateAdd(curAcc, curI), "step");
        b.CreateStore(step, accSlot)->setVolatile(true);
        b.CreateStore(b.CreateAdd(curI, ConstantInt::get(i64, 1)), idxSlot);
        b.CreateBr(condBB);

        b.SetInsertPoint(exitBB);
        LoadInst *res = b.CreateLoad(i64, accSlot, "res");
        res->setVolatile(true);
        b.CreateRet(res);
    } else if (archetype == 2u) {
        // Archetype 2: two-arm conditional branch with distinct mixes.
        AllocaInst *slot = b.CreateAlloca(i64, nullptr, "res");
        const ir::MixRecipe64 mixAlt = ir::MixRecipe64::generate(rng);
        BasicBlock *loBB = BasicBlock::Create(ctx, "arm.lo", fn);
        BasicBlock *hiBB = BasicBlock::Create(ctx, "arm.hi", fn);
        BasicBlock *doneBB = BasicBlock::Create(ctx, "done", fn);
        Value *mask = ConstantInt::get(i64, 1ULL << rng.range(8u));
        Value *cmp = b.CreateICmpEQ(b.CreateAnd(arg, mask),
                                    ConstantInt::get(i64, 0));
        b.CreateCondBr(cmp, loBB, hiBB);

        b.SetInsertPoint(loBB);
        b.CreateStore(mix.emit(b, arg, "lo"), slot)->setVolatile(true);
        b.CreateBr(doneBB);

        b.SetInsertPoint(hiBB);
        b.CreateStore(mixAlt.emit(b, arg, "hi"), slot)->setVolatile(true);
        b.CreateBr(doneBB);

        b.SetInsertPoint(doneBB);
        LoadInst *out = b.CreateLoad(i64, slot, "out");
        out->setVolatile(true);
        b.CreateRet(out);
    } else {
        // Archetype 3: 3-case switch dispatcher over low bits of arg.
        AllocaInst *slot = b.CreateAlloca(i64, nullptr, "sw.out");
        BasicBlock *c0 = BasicBlock::Create(ctx, "case.0", fn);
        BasicBlock *c1 = BasicBlock::Create(ctx, "case.1", fn);
        BasicBlock *c2 = BasicBlock::Create(ctx, "case.2", fn);
        BasicBlock *exitBB = BasicBlock::Create(ctx, "sw.exit", fn);
        Value *tag = b.CreateAnd(arg, ConstantInt::get(i64, 3));
        SwitchInst *sw = b.CreateSwitch(tag, c2, 2);
        sw->addCase(ConstantInt::get(i64, 0), c0);
        sw->addCase(ConstantInt::get(i64, 1), c1);

        BasicBlock *cases[3] = {c0, c1, c2};
        for (unsigned k = 0; k < 3; ++k) {
            b.SetInsertPoint(cases[k]);
            Value *v = mix.emit(
                b, b.CreateXor(arg, ConstantInt::get(i64, rng.next())), "sw");
            b.CreateStore(v, slot)->setVolatile(true);
            b.CreateBr(exitBB);
        }

        b.SetInsertPoint(exitBB);
        LoadInst *out = b.CreateLoad(i64, slot, "out");
        out->setVolatile(true);
        b.CreateRet(out);
    }
    return fn;
}

GlobalVariable *createDebugStringBait(Module &M, const char *unitFile,
                                      const char *srcDir, const char *producer,
                                      morok::ir::IRRandom &rng) {
    Triple tt(M.getTargetTriple());
    if (!tt.isOSBinFormatMachO())
        return nullptr;

    LLVMContext &ctx = M.getContext();
    std::string payload;
    const unsigned start =
        static_cast<unsigned>(rng.range(kDebugNames.size()));
    for (unsigned i = 0; i < 6; ++i) {
        payload.append(kDebugNames[(start + i) % kDebugNames.size()]);
        payload.push_back('\0');
    }
    payload.append(unitFile);
    payload.push_back('\0');
    payload.append(srcDir);
    payload.push_back('\0');
    payload.append(producer);
    payload.push_back('\0');

    auto *init = ConstantDataArray::getString(ctx, payload, false);
    auto *gv = new GlobalVariable(M, init->getType(), /*isConstant=*/true,
                                  GlobalValue::PrivateLinkage, init,
                                  "morok.md.debug.str");
    gv->setUnnamedAddr(GlobalValue::UnnamedAddr::Global);
    gv->setAlignment(Align(1));
    gv->setSection("__TEXT,__debug_str");
    return gv;
}

void attachMisleadingDebug(Module &M, ArrayRef<Function *> functions,
                           const char *unitFileName, const char *unitDir,
                           const char *srcDir, const char *producer,
                           const char *flags, morok::ir::IRRandom &rng) {
    if (!M.getModuleFlag("Debug Info Version"))
        M.addModuleFlag(Module::Warning, "Debug Info Version",
                        DEBUG_METADATA_VERSION);
    if (!M.getModuleFlag("Dwarf Version"))
        M.addModuleFlag(Module::Warning, "Dwarf Version",
                        rng.chance(50) ? 4 : 5);

    DIBuilder dib(M);
    DIFile *unitFile = dib.createFile(unitFileName, unitDir);
    DICompileUnit *cu = createCompileUnit(dib, unitFile, producer, flags, rng);
    DIType *u64 =
        dib.createBasicType("uintptr_t", 64, dwarf::DW_ATE_unsigned);
    DISubroutineType *subTy =
        dib.createSubroutineType(dib.getOrCreateTypeArray({u64, u64}));

    for (unsigned i = 0; i != functions.size(); ++i) {
        Function *fn = functions[i];
        const unsigned pick =
            static_cast<unsigned>(rng.range(kDebugNames.size()));
        DIFile *file =
            dib.createFile(kFiles[(pick + i) % kFiles.size()], srcDir);
        const unsigned line =
            0x200000u + static_cast<unsigned>(rng.range(0x3fff0));
        const unsigned scopeLine =
            3u + static_cast<unsigned>(rng.range(97));
        auto diFlags = DINode::FlagPrototyped | DINode::FlagArtificial;
        auto spFlags = DISubprogram::SPFlagDefinition |
                       DISubprogram::SPFlagLocalToUnit |
                       DISubprogram::SPFlagOptimized;
        DISubprogram *sp = dib.createFunction(
            cu, kDebugNames[pick], fn->getName(), file, line, subTy, scopeLine,
            diFlags, spFlags);
        fn->setSubprogram(sp);

        unsigned instLine = line + 17u + static_cast<unsigned>(rng.range(64));
        for (BasicBlock &bb : *fn) {
            for (Instruction &inst : bb) {
                inst.setDebugLoc(DILocation::get(
                    M.getContext(), instLine++,
                    1u + static_cast<unsigned>(rng.range(200)), sp));
            }
        }
    }

    dib.finalize();
}

} // namespace

bool misleadingMetadataModule(Module &M, morok::ir::IRRandom &rng) {
    // Windows uses the COFF object format; MSVC/lld-link rejects the ADDR32
    // relocations against DWARF .debug_line_str emitted for fabricated DI
    // metadata (LNK2017) unless /LARGEADDRESSAWARE:NO is set, so skip the
    // debug-metadata bait on Windows targets.
    if (Triple(M.getTargetTriple()).isOSWindows())
        return false;
    if (M.getNamedMetadata("morok.misleading.metadata"))
        return false;

    LLVMContext &ctx = M.getContext();
    M.getOrInsertNamedMetadata("morok.misleading.metadata")
        ->addOperand(MDNode::get(ctx, {}));

    const unsigned decoyCount =
        kMinDecoyFunctions +
        rng.range(kMaxDecoyFunctions - kMinDecoyFunctions + 1u);
    const char *producer = kProducers[rng.range(kProducers.size())];
    const char *unitFile = kUnitFiles[rng.range(kUnitFiles.size())];
    const char *unitDir = kUnitDirs[rng.range(kUnitDirs.size())];
    const char *srcDir = kUnitDirs[rng.range(kUnitDirs.size())];
    const char *flags = kCompileFlags[rng.range(kCompileFlags.size())];

    SmallVector<Function *, kMaxDecoyFunctions> functions;
    SmallVector<GlobalValue *, kMaxDecoyFunctions * 2> retained;
    functions.reserve(decoyCount);
    retained.reserve(decoyCount * 2);

    for (unsigned i = 0; i != decoyCount; ++i) {
        const char *stem =
            kFunctionStems[(i + rng.range(kFunctionStems.size())) %
                           kFunctionStems.size()];
        Function *fn = createDecoyFunction(M, uniqueName(M, stem, rng.next()),
                                           rng);
        functions.push_back(fn);
        retained.push_back(fn);

        const char *aliasStem =
            kAliasStems[(i + rng.range(kAliasStems.size())) %
                        kAliasStems.size()];
        std::string aliasName = uniqueName(M, aliasStem, rng.next());
        auto *alias =
            GlobalAlias::create(GlobalValue::InternalLinkage, aliasName, fn);
        alias->setDSOLocal(true);
        retained.push_back(alias);
    }

    if (GlobalVariable *DebugStr =
            createDebugStringBait(M, unitFile, srcDir, producer, rng)) {
        retained.push_back(DebugStr);
        appendToUsed(M, {DebugStr});
    }
    appendToCompilerUsed(M, retained);
    attachMisleadingDebug(M, functions, unitFile, unitDir, srcDir, producer,
                          flags, rng);
    return true;
}

PreservedAnalyses MisleadingMetadataPass::run(Module &M,
                                              ModuleAnalysisManager &) {
    ir::IRRandom rng(engine_);
    return misleadingMetadataModule(M, rng) ? PreservedAnalyses::none()
                                           : PreservedAnalyses::all();
}

} // namespace morok::passes
