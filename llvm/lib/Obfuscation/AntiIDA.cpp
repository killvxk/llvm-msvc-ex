#include "AntiIDA.h"
#include "BogusControlFlow.h"
#include "CryptoUtils.h"
#include "llvm/IR/BasicBlock.h"
#include "llvm/IR/Constants.h"
#include "llvm/IR/DerivedTypes.h"
#include "llvm/IR/Function.h"
#include "llvm/IR/IRBuilder.h"
#include "llvm/IR/InlineAsm.h"
#include "llvm/IR/Instructions.h"
#include "llvm/IR/Type.h"
#include "llvm/TargetParser/Triple.h"
#include "llvm/Transforms/Utils/Cloning.h"
#include "llvm/Transforms/Utils/Local.h"
#include "llvm/Transforms/Utils/ValueMapper.h"

#include <Utils.h>
#include <iomanip>
#include <regex>
#include <sstream>


using namespace llvm;
static cl::opt<bool> RunIDAPass("ida-obfus", cl::init(false),
                                cl::desc("OLLVM - AntiIDA Pass"));

namespace llvm {

PreservedAnalyses AntiIDAPass::run(Module &M, ModuleAnalysisManager &) {
  if (!RunIDAPass) {
    return PreservedAnalyses::all();
  }
  // PORT-OBF: the injected byte sequence is x86-64 machine code (REX.W
  // movabs).  On any other target it would be decoded as garbage and
  // corrupt the program, so bail out instead of emitting it.
  Triple TT(M.getTargetTriple());
  if (!TT.isX86() || !TT.isArch64Bit())
    return PreservedAnalyses::all();

  for (Function &F : M) {
    if(F.getName().starts_with("??") || F.getName().contains("std@")) {
      continue;
    }
    if (F.hasCXXEH() || F.hasCXXSEH()) {
      continue;
    }
    // A naked function's body is only asm; inserting a call into it is not
    // supported.
    if (F.hasFnAttribute(Attribute::Naked)) {
      continue;
    }
    if (!toObfuscate(RunIDAPass, &F, "ida-obfus"))
      continue;

    injectBytes(F);
  }
  return PreservedAnalyses::none();
}
void AntiIDAPass::injectBytes(Function &F) {
  LLVMContext &Ctx = F.getContext();
  static std::mt19937_64 rng(std::random_device{}());
  std::uniform_int_distribution<unsigned int> dist(0, 0xFF);

  // Create inline assembly with specially crafted bytes to confuse
  // disassemblers
  auto makeIA = [&]() -> InlineAsm * {
    uint8_t r2 = dist(rng), r3 = dist(rng), r4 = dist(rng);

    std::ostringstream oss;
    oss << ".byte 0x48, 0xB8, "
        << "0x" << std::hex << std::setw(2) << std::setfill('0') << int(r2)
        << ", "
        << "0x" << std::hex << std::setw(2) << std::setfill('0') << int(r3)
        << ", "
        << "0x" << std::hex << std::setw(2) << std::setfill('0') << int(r4)
        << ", "
        << "0xEB, 0x08, 0xFF, 0xFF, 0x48, 0x31, 0xC0, 0xEB, 0xF7, 0xE8\n";
    std::string bytes1 = oss.str();

    // PORT-OBF: the bytes execute `movabs rax, imm64; xor eax,eax; jmp`, so
    // they clobber RAX and EFLAGS.  Clang normally appends the x86 machine
    // clobbers (~{dirflag},~{fpsr},~{flags}) to every inline asm (see
    // X86TargetInfo::getClobbers), but this pass builds the InlineAsm
    // directly and must spell them out itself.  Without ~{flags} LLVM may
    // schedule the asm between a flag producer (cmp/test/add) and consumer
    // (jcc/cmovcc/setcc/adc), corrupting control flow and register values.
    FunctionType *FTy = FunctionType::get(Type::getVoidTy(Ctx), false);
    return InlineAsm::get(FTy, bytes1,
                          "~{eax},~{dirflag},~{fpsr},~{flags}", true, false,
                          InlineAsm::AD_Intel, false);
  };

  // Insert confusing byte sequences at strategic points in the function
  for (BasicBlock &BB : F) {
    // Blocks that have no legal insertion point (e.g. a lone catchswitch)
    // cannot take the entry asm.
    auto IP = BB.getFirstInsertionPt();
    if (IP == BB.end())
      continue;

    // Add bytes at the beginning of each basic block
    IRBuilder<> B(&BB);
    B.SetInsertPoint(&*IP);

    InlineAsm *IA1 = makeIA();
    B.CreateCall(IA1);

    // Randomly add bytes before some instructions
    for (auto It = BB.begin(); It != BB.end(); ++It) {
      if (isa<PHINode>(*It) || isa<LandingPadInst>(*It) ||
          isa<CatchPadInst>(*It) || isa<CleanupPadInst>(*It) ||
          isa<CatchSwitchInst>(*It))
        continue;

      // A musttail call must be immediately followed by the ret; inserting
      // an asm call between the two would produce invalid IR.
      if (isa<ReturnInst>(*It)) {
        Instruction *Prev = It->getPrevNode();
        if (Prev && isa<CallBase>(Prev) &&
            cast<CallBase>(Prev)->isMustTailCall())
          continue;
      }

      if ((rng() & 1) == 0) {
        IRBuilder<> IB(&*It);
        InlineAsm *IA2 = makeIA();
        IB.CreateCall(IA2);
      }
    }
  }
}
} // namespace llvm