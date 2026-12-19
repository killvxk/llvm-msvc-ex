# `llvm-msvc`



### add Something for ollvm
```
Original obfuscation passes including bogus control flow (-bcf), split basic block (-split), control flow flattening (-fla) and substitution (-sub) and MBA-substitution(-mba-subs) and Indirect-Call(-ind-call) and StringXor(-string-obfus) and ConstVarXor(-const-obfus) and VM-Flattening (-vm-fla).
``` 

### 感谢
```
https://github.com/gmh5225, 日天同学的llvm-msvc让人心情激动

```
### 参考
```
https://github.com/gmh5225/awesome-llvm-security#ollvm
```

### 更新
放弃TAG自动Build了，自己build吧

### 计划
- [x] 在vm-fla-sym添加反符号执行和反内存追踪
- [x] vm-fla-enc 对vm-fla的部分数据加密
- ~~[ ] MBA-subs的bug~~
- ~~[ ] 移植xVMP~~
- [x] 在vm-fla-enc中使用间接全局变量访问
- [x] vm-fla-level 0~7 8个处理等级 7最强，0最弱，默认7
- [x] 弱鸡vmp加入 
- [x] 添加combine功能
- [x] 添加fla強化 x-fla-enh
- [x] x-full 功能，在function上使用vm-fla-level=7
- [x] 字符串加密等相似加了combine
- [x] 自定義分割合併 combine_func[tag_number] 模式
- ~~[ ] x-var-rot 待处理~~
- [x] 新功能
- [x] custom-cc 参数传递和返回值的方法
- [x] anti-ida, copy from some other ollvm codes
- [x] self build
- [x] -rich for lld-link option to build pe with rich-header
- [x] -x-pic for -fPIC in windows (-mllvm -x-pic -mllvm -xpic-global -mllvm -xpic-memset -mllvm -xpic-memcpy)
- [x] -x-vmobf (next vm,vm_runtime is not public)
- [x] -x-mba (mba easy mode)
- [ ] new functions

[``llvm-msvc``](https://llvm-msvc.com) is a compiler based on ``LLVM`` that isn't limited by ``MSVC``. The aim is to provide the same experience as ``MSVC`` on Windows. You can use naked functions anywhere and also add custom support like obfuscation.

<img width="732" height="697" alt="image" src="https://github.com/user-attachments/assets/743ba706-24c4-48f3-92af-cc2f9e9f055f" />


## Features:
- Compatible with ``MSVC`` syntax as much as possible.
- Almost fully compatible with ``SEH``.
- Added some special Intrinsic functions(``__vmx_vmread``/``__vmx_write``).
- Supports ``x64``/``ARM64`` windows drivers.
- Supports ``AArch64`` android GKI drivers.
- Allows naked ``X64`` inline asm.
- Enables multiple cores compilation.
- Supports ``/MP`` when precompiled headers are present.
- Supports ``/GL`` (LTO optimization).


## FAQ
### Why do we make this project?
- ``Clang`` follows the ``GCC`` standard, while ``MSVC`` has its own unique syntax.
- Some of the code is pretty hacky. Can't submit it officially.
- Waiting for the official fix takes too long.

### How to use llvm-msvc?
- Install Visual Studio 2015-2022 (I recommend using 2022) along with WDK11.
- Download and install llvm-msvc from the following repository [llvm-msvc_X86_64_installer-PDB.exe](https://github.com/backengineering/llvm-msvc/releases).
- Create your Windows driver project and choose "LLVM-MSVC_v143_KernelMode" as your platform toolset.
- Compile your project.

  
### How to compile?

```batch

X86：clang+lld+RelWithDebInfo

mkdir build-RelWithDebInfo-64
pushd build-RelWithDebInfo-64
cmake .. -G "Visual Studio 17 2022" -A X64 -DCMAKE_CXX_FLAGS="/utf-8" -DCMAKE_C_FLAGS="/utf-8" -DLLVM_ENABLE_RPMALLOC=ON -DLLDB_ENABLE_PYTHON=OFF -DLLVM_INCLUDE_TESTS=OFF -DLLVM_INCLUDE_EXAMPLES=OFF -DLLVM_ENABLE_PROJECTS="clang;lld;lldb" -DCMAKE_INSTALL_PREFIX=E:\llvm\install-RelWithDebInfo-64 -DLLVM_ENABLE_LIBXML2=OFF -DLLVM_ENABLE_ZLIB=OFF -DLLVM_TARGETS_TO_BUILD=X86 -DLLVM_OBFUSCATION_LINK_INTO_TOOLS=ON -DCMAKE_BUILD_TYPE=RelWithDebInfo -DLLVM_USE_CRT_RELEASE=MT ../llvm

msbuild /m -p:Configuration=RelWithDebInfo INSTALL.vcxproj 

popd

mkdir build-release-64-clang
pushd build-release-64-clang

cmake .. -G "Visual Studio 17 2022" -T "LLVM-MSVC_v143" -A X64 -DCMAKE_CXX_FLAGS="/utf-8" -DCMAKE_C_FLAGS="/utf-8" -DLLVM_ENABLE_RPMALLOC=ON -DLLDB_ENABLE_PYTHON=OFF -DLLVM_INCLUDE_TESTS=OFF -DLLVM_INCLUDE_EXAMPLES=OFF -DLLVM_ENABLE_PROJECTS="clang;lld;lldb;compiler-rt" -DCMAKE_INSTALL_PREFIX=E:\llvm\install-RelWithDebInfo-64 -DLLVM_ENABLE_LIBXML2=OFF -DLLVM_ENABLE_ZLIB=OFF -DLLVM_TARGETS_TO_BUILD=X86 -DLLVM_OBFUSCATION_LINK_INTO_TOOLS=ON -DCMAKE_BUILD_TYPE=RelWithDebInfo -DLLVM_USE_CRT_RELEASE=MT ../llvm

msbuild /m -p:Configuration=RelWithDebInfo INSTALL.vcxproj 


X86：clang+lld+release

mkdir build-release-64
pushd build-release-64
cmake .. -G "Visual Studio 17 2022" -A X64 -DCMAKE_CXX_FLAGS="/utf-8" -DCMAKE_C_FLAGS="/utf-8" -DLLVM_ENABLE_RPMALLOC=ON -DLLDB_ENABLE_PYTHON=OFF -DLLVM_INCLUDE_TESTS=OFF -DLLVM_INCLUDE_EXAMPLES=OFF -DLLVM_ENABLE_PROJECTS="clang;lld;lldb" -DCMAKE_INSTALL_PREFIX=E:\llvm\install-release-64 -DLLVM_ENABLE_LIBXML2=OFF -DLLVM_ENABLE_ZLIB=OFF -DLLVM_TARGETS_TO_BUILD=X86 -DLLVM_OBFUSCATION_LINK_INTO_TOOLS=ON -DCMAKE_BUILD_TYPE=release -DLLVM_USE_CRT_RELEASE=MT ../llvm

msbuild /m -p:Configuration=release INSTALL.vcxproj 
popd

mkdir build-release-64-clang
pushd build-release-64-clang
cmake .. -G "Visual Studio 17 2022" -T "LLVM-MSVC_v143" -A X64 -DCMAKE_CXX_FLAGS="/utf-8" -DCMAKE_C_FLAGS="/utf-8" -DLLVM_ENABLE_RPMALLOC=ON -DLLDB_ENABLE_PYTHON=OFF -DLLVM_INCLUDE_TESTS=OFF -DLLVM_INCLUDE_EXAMPLES=OFF -DLLVM_ENABLE_PROJECTS="clang;lld;lldb;compiler-rt" -DCMAKE_INSTALL_PREFIX=E:\llvm\install-release-64 -DLLVM_ENABLE_LIBXML2=OFF -DLLVM_ENABLE_ZLIB=OFF -DLLVM_TARGETS_TO_BUILD=X86 -DLLVM_OBFUSCATION_LINK_INTO_TOOLS=ON -DCMAKE_BUILD_TYPE=release -DLLVM_USE_CRT_RELEASE=MT ../llvm

msbuild /m -p:Configuration=release INSTALL.vcxproj 
```

### 混淆例子
Add To VS Project Compiler Cmdline

set /GL off

set /O2 on
#### 最大保护（文件将超过100MB）
```
-mllvm -data-obfus -mllvm -const-obfus -mllvm -string-obfus -mllvm -ind-call -mllvm -vm-fla -mllvm -fla -mllvm -sub -mllvm -sub_loop=1 -mllvm -split -mllvm -split_num=3 -mllvm -bcf -mllvm -bcf_loop=1 -mllvm -bcf_prob=40 -mllvm -vm-fla-level=7 -mllvm -x-fla-enh -mllvm -x-var-rot -mllvm -x-combine
```
#### 单纯使用特色部分（轻量模式 不加Light会导致文件飞升到10MB）
```
-mllvm -data-obfus -mllvm -const-obfus -mllvm -string-obfus -mllvm -ind-call -mllvm -vm-fla -mllvm -vm-fla-level=0 -mllvm -x-fla-enh -mllvm -x-combine -mllvm -x-linear -mllvm -ida-obfus
```
#### 需要修改载研究的部分
```

```

#### vm sample and x-full sample
```c++
[[clang::annotate("x-vm,x-full,x-cfg,custom-cc")]]
void crypt_func1(uint8_t *var,uint8_t*key,size_t var_size,size_t key_size){
    for(auto i=0;i<var_size;i++){
        var[i]^=key[i%key_size];
    }
}
[[clang::annotate("x-cfg,ind-br,alias-access,custom-cc")]]
void crypt_func2(uint8_t *var,uint8_t*key,size_t var_size,size_t key_size){
    for(auto i=0;i<var_size;i++){
        var[i]^=key[i%key_size];
    }
}
[[clang::annotate("x-cfg,x-vm,ind-br,alias-access,custom-cc")]]
void crypt_func3(uint8_t *var,uint8_t*key,size_t var_size,size_t key_size){
    for(auto i=0;i<var_size;i++){
        var[i]^=key[i%key_size];
    }
}
```



#### combine sample
```c++
[[clang::annotate("combine_func[tag1]")]]
int a1(int a, int b)
{
    printf("%d , %d\r\n", a, b);
    printf("%x\r\n", a ^ b);
    return a + b;
}

[[clang::annotate("combine_func[tag1]")]]
int a2(int a, int b)
{
    std::cout << "hello1" << std::endl;
    for (auto i = std::min(a, b);i < std::max(a, b);i++)
    {
        printf("%x,", i);
    }
    printf("\n");
   
    return a * b+ a1(a, b);
}

[[clang::annotate("combine_func[tag2]")]]
int a3(int a,int b)
{
    printf("%d , %d\r\n", a+1, b+2);
    printf("%x\r\n", a ^ b);
    return a + b+a^b+ a2(a, b);
}


```
### How to contribute?
- https://github.com/HyunCafe/contribute-practice
- https://docs.github.com/en/get-started/quickstart/contributing-to-projects

### How can I learn LLVM?
If you don't know how to learn ``LLVM``, you can check out this [repository](https://github.com/gmh5225/awesome-llvm-security) of mine.

### Can it run on linux?
Yes.

### Can it run on macos?
Yes.

## Morok 混淆器集成

Morok 是一个模块化的 C++23 LLVM New-PM IR 混淆器，现已并入现有 `Obfuscation` 插件目标，与原有混淆 pass 共用同一个静态扩展入口和 `-DLLVM_OBFUSCATION_LINK_INTO_TOOLS=ON` 开关。

- 上游仓库：https://github.com/19h/morok
- Vendored 提交：`924b2616d3d1ed6abcfc3ae8a3a06e50ce941b90`
- 源码位置：`llvm/lib/Obfuscation/Morok/`
- 许可证：MIT，见 `llvm/lib/Obfuscation/Morok/LICENSE`
- Vendoring 范围：保留 `include/morok/**`、构建所需 `src/core`、`src/config`、`src/ir`、`src/runtime`、`src/passes`、`src/pipeline` 源码、`third_party/tomlplusplus/toml.hpp` 与 `LICENSE`；未包含上游 `tests/`、`crackmes/`、`docs/`、`programs/`、`tools/`、`cross_build.sh`、`src/packer/` 与 ELF native-pack finalizer。

本节只保留核心功能文档；完整的 Build、Authoritative Test Gate、Cross Builds、FAQ、Troubleshooting 等章节见上游 README：https://github.com/19h/morok/blob/924b2616d3d1ed6abcfc3ae8a3a06e50ce941b90/README.md

### 构建集成

Morok 源文件直接编入现有 `add_llvm_pass_plugin(Obfuscation ...)`，不新增独立插件目标和 `LLVM_MOROK_LINK_INTO_TOOLS` 选项。现有 `-DLLVM_OBFUSCATION_LINK_INTO_TOOLS=ON` 即可在静态链接构建中把 Morok 一起链入 `clang` 和 `opt`，原有 Obfuscation 的构建命令与 flag 保持不变。

Windows 静态链接时 Morok 的 `cl::opt` 与宿主共享同一注册表，`-mllvm -morok*` 可直接使用，不需要 `-fpass-plugin`。动态加载场景仍可能受上游 `cl::opt` 注册限制。

Morok 侧兼容改动包括：`llvm/lib/Obfuscation/Morok/include/morok/compat/Llvm18.hpp` 提供本 fork 缺失的 `llvm::RequiredPassInfoMixin` 别名；`TomlLoader.cpp` 使用 `TOML_EXCEPTIONS=0` 的 `parse_result`；`Resolver.cpp` 的 `regexSearch` 在无异常构建下直接构造 `std::regex`。

### Quick Use

Windows 下使用 `clang`：

```sh
clang -O2 -mllvm -morok -mllvm -morok-preset=mid program.c -o program.exe
clang -O2 -mllvm -morok -mllvm -morok-config=morok.toml program.c -o program.exe
clang -O2 -mllvm -morok -mllvm -morok-preset=high -mllvm -morok-seed=1234 program.c -o program.exe
```

使用 `opt`：

```sh
opt -passes=morok-substitution program.ll -o out.ll
opt -passes=morok program.ll -o out.ll
```

Morok 命令行参数：

| 参数 | 说明 |
|---|---|
| `-morok` | 启用 Morok IR 混淆，同时控制 PipelineEarlySimplification 的 VM 候选保留回调是否执行 |
| `-morok-config PATH` | 指定 Morok TOML 配置文件 |
| `-morok-preset NAME` | 指定预设 `low`、`mid`、`high`、`max` |
| `-morok-seed N` | 指定确定性 PRNG 种子，`0` 表示使用熵 |
| `-morok-ckd-seal-required` | 强制 caller-keyed dispatch 进入 sealed-release 模式，去掉启动自封回退 |
| `-morok-fail-closed-on-unsealed` | 未封存时污染依赖封存密钥的材料，使构建失败关闭 |
| `-morok-native-pack` | 启用 Linux ELF64 native-pack IR 边界 |
| `-morok-distribution-signed` | 将 macOS `get-task-allow` 探测视为 release 签名检查 |

环境变量：

| 变量 | 说明 |
|---|---|
| `MOROK_ENABLE` | 仅凭存在即启用主机回调，建议写 `MOROK_ENABLE=1`；只启用 OptimizerLast 主调度器和 VectorizerStart 回调，不触发仅在 `EnableMorok` 为真时注册的 PipelineEarlySimplification VM 候选保留回调 |
| `MOROK_CONFIG PATH` | 未提供 `-morok-config` 时的配置文件回退 |
| `MOROK_PRESET NAME` | 未加载配置文件时的预设回退 |
| `MOROK_SEED N` | `-morok-seed` 缺失或为 `0` 时的种子回退 |
| `MOROK_CKD_SEAL_REQUIRED` | 仅凭存在即强制 `seal_required` |
| `MOROK_FAIL_CLOSED_ON_UNSEALED` | 仅凭存在即启用 `fail_closed_on_unsealed` |
| `MOROK_NATIVE_PACK` | 仅凭存在即启用 `native_code_pack` |
| `MOROK_DISTRIBUTION_SIGNED` | 仅凭存在即启用 `anti_debugging.distribution_signed` |

注意：布尔开关按环境变量存在即启用判断，`MOROK_ENABLE=0` 同样会启用；README 统一建议写 `MOROK_ENABLE=1`，测试脚本会显式清空全部 `MOROK_*` 变量。`-morok-config` 或 `MOROK_CONFIG` 成功加载后，预设基线与 seed 来自配置文件；`-morok-preset` 只在未加载配置文件时使用；`-morok-seed` 与 `MOROK_SEED` 会覆盖配置中的 seed。

### Configuration Model

Config layering is intentionally simple:

1. `[global].preset` loads `low`, `mid`, `high`, `max`, or `none`.
2. `[passes.*]` sections override only fields they mention.
3. Ordered `[[policy]]` rules can apply another preset and/or pass overrides to
   matching module/function regexes.
4. `-mllvm -morok-seed=N` or `MOROK_SEED=N` overrides the config seed for
   deterministic builds.

Top-level global keys:

```toml
[global]
preset = "high"
seed = 0xDEADBEEF1337
verbose = false
trace = false
demangle_names = true
```

Example:

```toml
[global]
preset = "high"
seed = 0xDEADBEEF1337
demangle_names = true

[passes.string_encryption]
enabled = true
probability = 100
skip_content = ["Usage:"]

[passes.function_call_obfuscate]
enabled = true

[passes.windows_process_mitigations]
enabled = true

[[policy]]
function = "^main$"
passes.bcf.enabled = false
passes.substitution.enabled = false

[[policy]]
function = "license|verify|decrypt"
passes.mba.enabled = true
passes.external_opaque_predicates.enabled = true
passes.virtualization.enabled = true
```

Policies are evaluated in file order by
[llvm/lib/Obfuscation/Morok/src/config/Resolver.cpp](llvm/lib/Obfuscation/Morok/src/config/Resolver.cpp). Regexes match the module
source filename and/or function name. If `demangle_names = true`, policy
function matching uses demangled names where possible.

### Presets

| Preset | Intent |
|---|---|
| `none` | No preset base. Only explicitly enabled pass sections or policies apply. |
| `low` | Light scalar/control rewriting, string encryption, constant sharing, split blocks, and retained decoy strings. |
| `mid` | Broader scalar/control obfuscation with more density and vector/table features than `low`. |
| `high` | Bounded aggressive mode: capped VM/self-decrypt/integrity/table/MQ/microstress/function-wrapper slices while keeping expensive graph-wide searches controlled. Fault-paged payload knobs are preset but opt-in while the portable backend is `lazy_accessor`. |
| `max` | Full preset-managed stack: high probabilities, maximal tested budgets, anti-debug/anti-hook/timing/trap bundle, FCO, VM, self-decrypt, integrity, routing, wrappers, Windows pass toggles, and decoys. Fault-paged payload delivery remains opt-in until an OS-backed backend meets the max runtime gate. |

The scheduler enforces instruction, block, function, module, byte, table,
route, callsite, clone, payload, and visit caps. If a function or module grows
beyond the relevant budget, later growth passes are skipped rather than
allowing unbounded IR expansion.

### Annotations

Source annotations are copied from Clang's `llvm.global.annotations` into Morok
metadata before scheduling:

```c
__attribute__((annotate("sub")))       static int force_sub(int x) { return x + 1; }
__attribute__((annotate("nosub")))     static int skip_sub(int x)  { return x + 1; }
__attribute__((annotate("sensitive"))) static int hot_secret(int x) { return x * 7; }
```

Per-function annotation keys are the scheduler tags:

```text
aliasop, bcf, csm, constenc, decoy, dfi, dispatchless, entfla, extop,
fla, ifsm, indibran, mba, microstress, mq, mutualguard, nistate, optamp,
nativepack, pathexplode, phitangle, ptrlaunder, selfcheck, shamir, split,
stackcoalesce, stackdelta, stackrebase, stateop, sub, tablearith, threshold,
tracekey, typepun, uniform, vobf
```

Prefix any key with `no` to force that pass off for a function, for example
`nomba`, `nobcf`, or `noconstenc`.

`nativepack` forces a function into the Linux ELF64 protected group even below
the configured instruction threshold; `nonativepack` excludes it. Constructors,
destructors, unsupported ABI shapes, and block-address functions remain
excluded even when ordinary probability selection would choose them.

`sensitive` is special: when BCF, MBA, or external opaque predicates are unset
or enabled, the scheduler raises their density on that function. Explicit
negative annotations still win.

### Scheduler Order

The whole-pipeline `morok` pass is ordered to preserve semantics and maximize
composition:

```text
platform runtime / direct-syscall policy setup
-> Mirage clone/hub planning
-> external proof, environment, tracer, and sealed-blob key material
-> VM priority marking
-> VM(user code)
-> fault-paged VM payload delivery
-> hash-gated VM self-decrypt for remaining eager payloads
-> anti-hook / anti-class-dump / Windows substrate and Windows probes
-> anti-debug / timing / scheduler-step / trap / page-fault / cache / microarchitectural probes
-> decoy strings
-> string encryption
-> vtable integrity
-> function fission
-> per-function structural, scalar, CFG, data-flow, integrity, and literal passes
-> guaranteed integrity catch-up
-> leaf-helper and string-seed seal binding
-> VM/hardening for generated protection helpers
-> late VM payload delivery / self-decrypt for generated helper payloads
-> nanomites
-> adversarial self-tuning / function merging
-> function-call obfuscation
-> caller-keyed dispatch
-> returnless dispatch
-> function wrappers
-> per-build polymorphism
-> misleading metadata
-> native-code pack ABI boundary
-> generated-symbol privacy cleanup
```

Within the per-function loop, Morok runs structural and value-level transforms
before routing/integrity/literal hiding:

```text
de-switch wide gate constants
-> split
-> BCF
-> optimizer amplification
-> substitution
-> MBA
-> sub-threshold persistence
-> alias/external opaque predicates
-> coherent decoys
-> exactly one flattening family member: NiState / EntFla / CSM / Flatten
-> state opaque predicates
-> interprocedural FSM
-> PHI tangling
-> type punning
-> stack coalescing
-> stack delta games
-> stack rebasing
-> pointer laundering
-> DFI
-> table arithmetic
-> uniform primitive lowering
-> vector obfuscation
-> path explosion
-> MQ gates
-> trace keying
-> dispatcherless routing
-> microcode stress
-> self-checksum constants
-> mutual guard graph
-> Shamir sharing
-> constant encryption
-> condition-only constant encryption rescue
-> indirect branch
```

The code in [llvm/lib/Obfuscation/Morok/src/pipeline/Scheduler.cpp](llvm/lib/Obfuscation/Morok/src/pipeline/Scheduler.cpp) is the
source of truth for the maintained order; [docs/algorithms.md](https://github.com/19h/morok/blob/924b2616d3d1ed6abcfc3ae8a3a06e50ce941b90/docs/algorithms.md)
expands the rationale for the major ordering constraints.

### Pass Inventory

Each pass can be run standalone with `-passes=morok-*` where the plugin registers
that name, or through the scheduler with a TOML section. Rows marked
`scheduler-only` have config support but no current plugin parsing callback.
Some final hygiene transforms, such as misleading metadata, leaf-helper seal
binding, protection-helper hardening, and private-linkage cleanup for generated
`morok.*` helpers, are scheduler-only.

#### Structural, Control-Flow, and Decompiler Stress

| Capability | `-passes` name | TOML section | Summary |
|---|---|---|---|
| Split basic blocks | `morok-split` | `split_blocks` | Splits blocks into more dispatch targets. |
| Function fission | scheduler-only | `function_fission` | Outlines single-entry/single-exit regions of a function into fresh internal `morok.fission.*` callees (via `CodeExtractor`), so the source function boundaries no longer match the binary and the call graph fans out. Shrinking the originals also brings oversized functions back under the per-function obfuscation/integrity budgets so the seal-binding passes can reach them. Parts are marked `noinline`; EH/`setjmp`/varargs/computed-goto functions are skipped. |
| Bogus control flow | `morok-bcf` | `bcf` | Adds opaque-true guarded junk/decoy edges with optional entropy and inline-asm pressure. |
| Flattening | `morok-flatten` | `flattening` | Classic switch-dispatcher control-flow flattening. |
| Data-entangled flattening | `morok-entfla` | `data_entangled_flattening` | Stores successor state through live-data and previous-state tokens. |
| Non-invertible state | `morok-nistate` | `non_invertible_state` | Uses keyed lossy hashes for encoded dispatcher states. |
| Stateful opaque predicates | `morok-stateop` | `state_opaque_predicates` | Places opaque guards over flattened state plus scalar live terms. |
| Interprocedural FSM | `morok-ifsm` | `interprocedural_fsm` | Routes flattened state transitions through mutually-recursive helper calls. |
| Chaos state machine | `morok-csm` | `chaos_state_machine` | Flattens through logistic-map or T-function state evolution. |
| T-function flattening | `morok-tfa` | `chaos_state_machine` | Convenience standalone CSM variant using a single-cycle T-function generator. |
| Dispatcherless routing | `morok-dispatchless` | `dispatcherless_routing` | Replaces direct branch/switch edges with state-entangled `indirectbr` DAGs. |
| Indirect branch | `morok-indbr` | `indirect_branch` | Lowers surviving conditional/switch edges through randomized `indirectbr` tables. |
| Microcode stress | `morok-microstress` | `microcode_stress` | Emits oversized blockaddress tables and aliased decoy destinations. |
| Path explosion | `morok-pathexplode` | `path_explosion` | Adds opaque-guarded input-derived decoy loops and volatile symbolic stores. |
| Coherent decoys | `morok-decoy` | `coherent_decoys` | Adds plausible dead alternate return computations and hidden decoy-tamper state. |
| Mirage | `morok-mirage` | `mirage` | Counterfeit-computation substrate. Replaces a selected verdict-like function's body with a branchless dispatch hub over a private candidate table of `2` equivalent real clones plus `2` plausible-but-wrong counterfeit algorithms (built-in `license_check`/`signature_verify`/`token_validate`/`feature_flag` templates). On a clean runtime seal state the hub routes to a real clone chosen from a per-invocation epoch — so one dynamic trace never observes the whole population; on a dirty seal state (anti-debug/env-binding/tracer evidence) it routes to a counterfeit, so tampering yields a plausible denial rather than a trap. Real clones are equivalence-by-construction (clone + normal Morok transforms); real clone 1 is VM-prioritized with a divergent native-heavy fallback. Candidates are private-linkage (names never reach the symbol table). Off by default; opt-in via `[passes.mirage]`. Cross-candidate mutual guarding is a phase-2 extension. |
| Alias opaque predicates | `morok-aliasop` | `alias_opaque_predicates` | Maintains pointer/alias invariants that guard decoy edges. |
| External opaque predicates | `morok-extop` | `external_opaque_predicates` | Uses IPO-blocked volatile helper guards and scratch decoy arms. |
| MQ gate | `morok-mq` | `mq_gate` | Plants GF(2) quadratic opaque gates over argument-derived bits. |
| Nanomites | `morok-nanomites` | `nanomites` | Replaces selected branches with trap-mediated encrypted target lookup on supported POSIX triples. |
| Adversarial merge/outline | `morok-afm` | `adversarial_function_merging` | Merges same-signature functions behind selector dispatchers and outlines scalar fragments. |
| Adversarial self-tuning | `morok-selftune` | `adversarial_self_tuning` | Scores cloned candidate bundles and replays the strongest verifier-clean bundle. |
| Per-build polymorphism | `morok-polymorph` | `per_build_polymorphism` | Reorders functions/blocks and adds neutral volatile return anchors from the seed. |

#### Scalar, Data-Flow, Stack, and Literal Obfuscation

| Capability | `-passes` name | TOML section | Summary |
|---|---|---|---|
| Instruction substitution | `morok-substitution` | `substitution` | Rewrites integer ops into equivalent expression trees. |
| Mixed Boolean-Arithmetic | `morok-mba` | `mba` | Layers MBA identities and zero-noise terms. |
| Optimizer amplification | `morok-optamp` | `optimizer_amplification` | Emits input-selected equivalent forms before optimizer lowering. |
| Sub-threshold persistence | `morok-threshold` | `sub_threshold_persistence` | Adds volatile local-seed opaque-zero terms below fold thresholds. |
| Constant encryption | `morok-constenc` | `constant_encryption` | Reconstructs literals from volatile XOR shares and optional Feistel/sharing layers. |
| Shamir threshold sharing | `morok-shamir` | `shamir_share` | Reconstructs selected scalar literals from volatile GF(2^8) threshold shares. |
| Table arithmetic | `morok-tablearith` | `table_arithmetic` | Lowers narrow/const-indexed ops to encrypted lazy lookup tables. |
| Uniform primitive lowering | `morok-uniform` | `uniform_primitive_lowering` | Table-lowers byte ops and selected branches into memory-loaded dispatch. |
| Vector obfuscation | `morok-vec` | `vector_obfuscation` | Lifts scalar ops/casts/comparisons/selects into SIMD lanes. |
| Stack coalescing | `morok-stackcoalesce` | `stack_coalescing` | Collapses static allocas into one opaque byte buffer. |
| Stack delta games | `morok-stackdelta` | `stack_delta_games` | Adds dynamic stack-pointer deltas and overlapping volatile stack touches. |
| Stack rebase | `morok-stackrebase` | `stack_rebase` | Pressures the backend into realigned/dynamic stack frames, escapes selected frame addresses through volatile sinks, and optionally inserts bounded non-entry VLA churn before pointer laundering. Skips generated code, Windows targets, varargs, EH/personality, sanitizer/hardening-sensitive functions, risky coroutine/SJLJ/localescape/statepoint intrinsics, musttail/inline-asm/operand-bundle calls, and setjmp-like callees. |
| Pointer laundering | `morok-ptrlaunder` | `pointer_laundering` | Sends pointers/scalars through pointer-int and byte-vector boundaries. |
| Type punning | `morok-typepun` | `type_punning` | Round-trips scalars through volatile union-buffer reinterpretation chains. |
| PHI tangling | `morok-phitangle` | `phi_tangling` | Builds redundant scalar PHI webs and cross-edge value copies. |

#### Strings, Imports, Calls, and C++ Dispatch

| Capability | `-passes` name | TOML section | Summary |
|---|---|---|---|
| String encryption | `morok-strenc` | `string_encryption` | Encrypts eligible private byte-array globals with a unique per-string cipher. Safe C-string callsites are materialized into per-use stack buffers; unsupported uses get per-string constructor decryptors. |
| Sealed blobs | `morok-sealedblob` | `sealed_blob` | Encrypts explicit `.morok.sealed` byte-array globals and rewrites supported reads through per-blob lazy accessors keyed by RuntimeSeal/external-proof material, with optional runtime-keyed magic-prefix diagnostics. |
| Function-call obfuscation | `morok-fco` | `function_call_obfuscate` | Hides external calls behind per-site import indirection. Linux/macOS 64-bit paths use manual export-by-hash resolvers where supported; unsupported targets use per-site cloaked dynamic lookup. |
| Caller-keyed dispatch | `morok-ckd` | `caller_keyed_dispatch` | Collapses surviving direct user calls through native dispatch hubs keyed by caller context and post-link sealed integrity bytes. With `carriers > 1` the indirect jump rotates across distinct callee-saved carrier registers (per-register dispatchers `br x20`/`br x22`/…), so the control transfer at each site looks bespoke. AArch64's frame-base register `x19` is excluded. |
| Returnless dispatch | scheduler-only | `returnless_dispatch` | Rewrites tail-position returns (`return f(...)`) into indirect tail branches: the function leaves through a computed `br x16` / `jmp *rax` read from a hidden slot instead of a `ret`, and the callee target is no longer a direct edge. Perfect-forwarding sites use `musttail` (guaranteed no `ret`); others use a `tail` hint. Only genuine tail-position returns qualify — returns of computed values keep a normal ABI return, and escaping/EH/`setjmp`/varargs/`sret`/`byval` sites are skipped. Off by default; opt-in while validated per platform. |
| Function wrapper | `morok-funcwrap` | `function_wrapper` | Wraps calls after per-function transforms so callers see proxy edges. |
| VTable integrity | `morok-vtable` | `vtable_integrity` | Guards Itanium C++ virtual dispatches by expected vptr, slot, target, and cookie hash. |
| Decoy strings | `morok-decoystr` | `decoy_strings` | Distributes retained honeypot diagnostics and fake logging infrastructure. When string encryption also runs, decoy globals are routed through the same encryption path as real strings so static triage cannot bucket them as obvious bait. |

Generated `morok.decoy.str.*` globals are intentionally eligible for string
encryption. If only `decoy_strings` runs they remain plaintext bait; in normal
pipelines where `string_encryption` also runs, they are encrypted, length-padded
where safe, and materialized like real user strings so cheap triage cannot
separate decoys by plaintext visibility alone.

Sealed blobs are opt-in: mark a private byte-array global with section
`.morok.sealed` or a `morok.sealed.` prefix. Supported load/no-capture call
uses materialize into per-use stack buffers via a per-blob `morok.sealed.open.*`
helper, then volatile-zero the temporary buffer when configured.
With `runtime_keyed_magic=true`, each generated accessor derives a per-blob
prefix tag from the anti-debug RuntimeSeal channel and the blob id, compares it
against the materialized plaintext prefix without early exit, and stores only an
opaque volatile diagnostic word. The compare is not the primary access gate and
does not require a plaintext sentinel to survive in `.rodata`.

#### Virtualization and Integrity Entanglement

| Capability | `-passes` name | TOML section | Summary |
|---|---|---|---|
| Virtualization | `morok-vm` | `virtualization` | Lifts eligible integer/pointer computation kernels to encrypted threaded bytecode VMs, including multi-block, memory, cast, compare, division, selected intrinsics, and direct internal helper calls when safe. |
| Fault-paged payload delivery | `morok-fpp` | `fault_paged_payload` | Encrypts VM bytecode per page and replaces direct bytecode loads with a lazy accessor that decrypts one page-local cache at a time, re-clears page state on switches, and binds anomalous access to the `fault_paged_payload` runtime seal channel. |
| Hash-gated self-decrypt | `morok-selfdecrypt` | `hash_gated_self_decrypt` | Lazily decrypts VM bytecode from runtime hashes/context and re-encrypts on helper exit. |
| Native-code packing | `morok-nativepack` | `native_code_pack` | Terminal Linux ELF64 boundary pass. Moves selected final IR implementations behind lazy plaintext entry stubs; `cross_build.sh --native-pack` supplies the freestanding loader, isolated linker region, post-link ChaCha20-Poly1305 finalizer, and build-ID/audit verification. Off in every preset. |
| External proof binding | `morok-proofbind` | `external_secret_binding` | Materializes a proof feed/finish API and folds the proof digest difference into the `external_proof` runtime seal channel, so only the expected proof keeps the clean key state. |
| Environment binding KDF | `morok-envbind` | `env_binding_kdf` | Collects enrolled host identity material, folds mismatches into the `env_binding` runtime seal channel, and feeds string, sealed-blob, and VM key schedules. |
| Tracer attestation | `morok-tracer` | `tracer_attestation` | Uses a Linux/x86_64 buddy tracer to inject runtime-only share words into the parent and folds only delivery mismatch deltas into the `tracer` and anti-debug runtime seal channels. |
| Self-checksum constants | `morok-selfcheck` | `self_checksum_constants` | Fuses constants with runtime checksum diffs so tamper corrupts data instead of branching. |
| Mutual guard graph | `morok-mutualguard` | `mutual_guard_graph` | Emits overlapping checksum nodes whose aggregate diff poisons scalar returns. |
| Data-flow integrity | `morok-dfi` | `data_flow_integrity` | Decodes narrow op tables from runtime integrity hashes and decoy hidden state. |
| Execution-trace keying | `morok-tracekey` | `execution_trace_keying` | Carries a rolling trace accumulator and delayed tamper samples through data/control state. |

Functions selected explicitly with `annotate("vm")`,
`annotate("virtualization")`, or a function-specific virtualization policy are
hard coverage requirements. They receive priority over ordinary candidates,
may bypass the default called-hot-loop performance heuristic, and emit a
compilation error if their optimized IR is not liftable; Morok does not silently
leave an explicitly selected target native. Global probabilistic VM selection
remains best-effort and continues to avoid unselected hot loops.

For `external_secret_binding`, `expected_digest` is the expected 64-bit final
proof accumulator accepted by `morok.proof.finish`. If it is omitted or invalid,
the pass uses a per-build random expected value so arbitrary proof presence fails
closed instead of keeping the clean seal state.

VM dispatch is total over all 256 decoded handler IDs. Invalid decoded opcodes,
registers, pointer-table indexes, branch targets, and unsafe div/rem operands
are folded into a local poison accumulator and canonicalized to in-bounds state
instead of trapping or indexing out of range. Each encrypted instruction embeds
a 32-bit tag binding its twelve inner-ciphertext bytes to the decoded handler;
the runtime recomputes the tag before dispatch and poisons any tampered or
valid-but-wrong record. There
is deliberately no separate per-PC opcode table: such a table is a statically
decodable shadow copy of the handler sequence. Opcode/register fields and the
eight immediate bytes are independently permuted per function; instruction
stride varies from 16 to 32 bytes with encrypted padding and rescaled branch
targets; byte decoding selects one of four arithmetic mixer families per
function; real handlers are scattered across the 256-entry target space; and
each VM emits only its used ISA subset plus a bounded seed-varying decoy subset.
Fault-paged payload delivery is
preferred for configured VM payloads and leaves already protected bytecode
mutable, so hash-gated self-decrypt only wraps remaining eager payloads. It does
not allocate a full-payload plaintext scratch buffer; the accessor decrypts the
requested page into a fixed-size cache and clears it before another page is
materialized. Hash-gated self-decrypt follows the same release-mode policy: a
failed payload hash poisons the bytecode and publishes it as ready so tamper
surfaces as wrong VM output, not a fixed `llvm.trap` oracle.

The scheduler runs a second, restricted VM/hardening stage over allowlisted
generated protection helpers so anti-debug, anti-hook, decryptor, and integrity
logic is not left as a simple native plaintext island.

#### Anti-Analysis and Platform Runtime Passes

| Capability | `-passes` name | TOML section | Summary |
|---|---|---|---|
| Anti-debugging | `morok-antidbg` | `anti_debugging` | Layered POSIX debugger probes, watchdog cadence, direct syscalls where supported, Linux Landlock/seccomp/memfd re-exec/DR helper paths, macOS ptrace/sysctl/csops/Mach debug-state paths, and hidden-state folding. |
| Anti-hooking | `morok-antihook` | `anti_hooking` | Clean-copy executable byte diff, prologue hook scan, function-window MACs, GOT/PLT or Mach-O fixup validation, W^X enforcement, address-space census, guarded pages, anti-dump, call-stack origin checks, method divergence, anti-VM/DBI heuristics, negative-space verification, and corroboration scoring. |
| Anti-class-dump | `morok-antiacd` | `anti_class_dump` | Scrambles Objective-C metadata when present. |
| Platform runtime | internal API | `platform_runtime` | Centralizes POSIX direct-syscall/libc fallback, Darwin direct anti-debug syscall, page-protection, file, and Windows runtime policy decisions for the anti-analysis producers. |
| Timing oracle | `morok-timing` | `timing_oracles` | Samples short spans with independent clocks and folds slow/divergent distributions into private state. |
| Scheduler-step oracle | `morok-step` | `scheduler_step_oracles` | Samples context-switch counters or thread-time/wall-clock skew over short spans and folds high-confidence anomalies into the anti-debug seal. |
| Trap oracle | `morok-trap` | `trap_oracles` | Installs temporary trap handlers and checks trap delivery. |
| Page-fault/TLB oracle | `morok-pftlb` | `page_fault_oracles` | Maps protected code islands, validates fault provenance, and folds missing/extra/slow faults into state. |
| Cache-timing oracle | `morok-cachetime` | `cache_timing_oracles` | Pseudo-random pointer chase over code bytes with clock distribution checks. |
| Microarchitectural canary | `morok-microcanary` | `microarchitectural_canaries` | Samples branch-prediction/speculation side effects as low-confidence timing evidence. |
| Misleading metadata | scheduler-only | automatic | Plants retained fake local symbols, aliases, and contradictory-but-valid debug metadata, then hides generated helper symbols with private linkage. |

#### Windows x86_64 Passes

The Windows passes are opt-in module passes. They share the Windows PE
foundation helpers instead of hardcoding duplicate offsets or import paths.

| Capability | `-passes` name | TOML section | Summary |
|---|---|---|---|
| PE foundation | `morok-winpe` | `windows_pe_foundation` | Emits GS-relative TEB/PEB readers, PE header/export-by-hash resolver, syscall-stub scanner, direct/indirect syscall thunks, and VEH registration substrate. |
| PEB/heap debug checks | `morok-winpeb` | `windows_peb_heap_debug` | Reads `BeingDebugged`, `NtGlobalFlag`, `ProcessHeap`, `Flags`, and `ForceFlags` directly. |
| Debug-object battery | `morok-windbgobj` | `windows_debug_object` | Resolves NT APIs by hashed export and probes debug port/object/flags plus debug-object type count. |
| Thread hide | `morok-winthide` | `windows_thread_hide` | Walks threads, applies `ThreadHideFromDebugger`, queries it back, and folds failures. |
| Anti-attach | `morok-winattach` | `windows_anti_attach` | Patches debugger attach helpers, probes invalid-handle behavior, and avoids plaintext API names. |
| Kernel-debugger census | `morok-winkdbg` | `windows_kernel_debugger` | Reads `SharedUserData`, queries kernel-debugger state, samples module/parent/window-class signals. |
| Direct/indirect syscalls | `morok-winsys` | `windows_syscalls` | Resolves syscall numbers from runtime stubs and compares direct vs recycled-gadget syscall paths. |
| Process/module census | `morok-winprocmod` | `windows_process_modules` | Scans bounded process and module snapshots for debugger-tool and injected-module telemetry. |
| KnownDlls unhook | `morok-winunhook` | `windows_unhook` | Maps pristine `ntdll.dll`/`kernel32.dll` text from KnownDlls and locally refreshes hooked `.text`. |
| VEH audit | `morok-winveh` | `windows_veh_audit` | Locates/decode-candidates the internal VEH list and folds suspicious handler findings without mutating process-wide VEH state. |
| Process mitigations | `morok-winmitigate` | `windows_process_mitigations` | Hash-resolves `SetProcessMitigationPolicy` and opts into ACG/CIG after Morok's startup text repair. |

### TOML Option Reference

Every per-pass field is optional. Unset fields fall through to the preset,
policy, or pass default. Percentages use `0..100` unless noted.

Use the section names exactly as listed below. Internal short names such as
`sub`, `const_enc`, `stack_delta`, `vec`, `csm`, and `anti_dbg` are not TOML
aliases; `environment_binding_kdf` is the accepted compatibility alias for
`env_binding_kdf`.

#### Global and Policy

| Scope | Keys |
|---|---|
| `[global]` | `preset`, `seed`, `verbose`, `trace`, `demangle_names` |
| `[passes]` | `fail_closed_on_unsealed` plus nested pass sections |
| `[[policy]]` | `module`, `function`, `preset`, nested `passes.<section>.<key>` overrides |

`fail_closed_on_unsealed` is a cross-pass release switch. When enabled, runtime
paths that depend on post-link manifests fail closed if a binary still contains
unsealed manifest sentinels instead of sealed code-window metadata.

#### Structural and Control-Flow Sections

| Section | Keys |
|---|---|
| `bcf` | `enabled`, `probability`, `iterations`, `complexity`, `entropy_chain`, `junk_asm`, `junk_asm_min`, `junk_asm_max` |
| `split_blocks` | `enabled`, `splits`, `stack_confusion` |
| `flattening` | `enabled` |
| `data_entangled_flattening` | `enabled`, `max_terms` |
| `non_invertible_state` | `enabled`, `max_terms`, `rounds` |
| `state_opaque_predicates` | `enabled`, `probability`, `max_blocks`, `max_terms` |
| `interprocedural_fsm` | `enabled`, `probability`, `max_sites`, `max_terms` |
| `chaos_state_machine` | `enabled`, `generator`, `tf_const`, `nested_dispatch`, `warmup` |
| `dispatcherless_routing` | `enabled`, `probability`, `max_routes`, `max_terms` |
| `indirect_branch` | `enabled` |
| `microcode_stress` | `enabled`, `probability`, `max_sites`, `table_entries`, `decoy_blocks`, `alias_stores` |
| `path_explosion` | `enabled`, `probability`, `max_blocks`, `max_iterations` |
| `coherent_decoys` | `enabled`, `probability`, `max_blocks`, `depth` |
| `alias_opaque_predicates` | `enabled`, `probability`, `iterations`, `max_blocks` |
| `external_opaque_predicates` | `enabled`, `probability`, `max_blocks`, `decoy_stores` |
| `mq_gate` | `enabled`, `probability`, `vars`, `eqs`, `density`, `max_gates`, `fold_diff` |
| `nanomites` | `enabled`, `probability`, `max_sites` |
| `mirage` | `enabled`, `sensitive_only`, `clone_count`, `counterfeit_count`, `max_functions`, `max_instructions`, `counterfeit_domains`, `seal_gated_reality`, `per_invocation_epoch`, `cross_guard`, `force_route` |

`chaos_state_machine.generator` accepts `logistic` or `tfunction`.
`nested_dispatch` and `warmup` are parsed as reserved knobs but are currently
ignored by the pass.

`mirage` is off in every preset — opt-in via `[passes.mirage] enabled = true`. It
transforms only `sensitive`/`mirage`-annotated verdict-like functions (integer/
`i1` return, scalar integer/pointer args, no vararg/EH/recursion/side effects
unless explicitly `mirage`-marked). `counterfeit_domains` selects from the
built-in `license_check`, `signature_verify`, `token_validate`, and
`feature_flag` templates (empty = all four, chosen per build). `force_route`
(`auto` | `real` | `fake`) is a build-time diagnostic that pins the hub's route
at emission — it changes only the generated IR, never the shipped binary, so a
`fake` build deterministically exercises the counterfeit path for tests without a
live seal producer. Cross-candidate mutual guarding (`cross_guard`) is a
documented phase-2 extension and is currently a no-op.

#### Scalar, Data, Stack, and Literal Sections

| Section | Keys |
|---|---|
| `substitution` | `enabled`, `probability`, `iterations` |
| `mba` | `enabled`, `probability`, `layers`, `heuristic` |
| `optimizer_amplification` | `enabled`, `probability`, `max_forms` |
| `sub_threshold_persistence` | `enabled`, `probability`, `max_terms` |
| `constant_encryption` | `enabled`, `iterations`, `share_count`, `feistel`, `substitute_xor`, `substitute_xor_prob`, `globalize`, `globalize_prob`, `skip_value`, `force_value` |
| `shamir_share` | `enabled`, `probability`, `threshold`, `shares`, `max_secrets` |
| `table_arithmetic` | `enabled`, `probability`, `max_tables` |
| `uniform_primitive_lowering` | `enabled`, `op_probability`, `branch_probability`, `max_tables`, `max_branches` |
| `vector_obfuscation` | `enabled`, `probability`, `width`, `shuffle`, `lift_comparisons` |
| `stack_coalescing` | `enabled`, `probability`, `opaque_offsets` |
| `stack_delta_games` | `enabled`, `probability`, `max_blocks`, `min_bytes`, `max_extra_bytes`, `touches` |
| `stack_rebase` | `enabled`, `realign_align`, `dynamic_size`, `relocate_probability`, `alias_amplify`, `nonentry_shuffle` |
| `pointer_laundering` | `enabled`, `pointer_probability`, `integer_probability` |
| `type_punning` | `enabled`, `probability`, `include_floating`, `max_targets` |
| `phi_tangling` | `enabled`, `probability`, `layers`, `max_phis` |

`constant_encryption.globalize` and `globalize_prob` are parsed for
forward-compatibility. The current pass already emits XOR shares as private
globals read with volatile loads, so these knobs do not change output.

`vector_obfuscation.width` accepts the pass-supported SIMD width values
`128`, `256`, and `512`.

#### Strings, Calls, VM, Integrity, and Runtime Sections

| Section | Keys |
|---|---|
| `string_encryption` | `enabled`, `probability`, `skip_content`, `force_content` |
| `function_call_obfuscate` | `enabled` |
| `caller_keyed_dispatch` | `enabled`, `probability`, `max_calls`, `region_bytes`, `seal_required`, `carriers` |
| `returnless_dispatch` | `enabled`, `probability`, `max_sites` |
| `function_fission` | `enabled`, `probability`, `max_splits`, `min_region_blocks`, `max_region_blocks` |
| `function_wrapper` | `enabled`, `probability`, `times` |
| `vtable_integrity` | `enabled` |
| `decoy_strings` | `enabled` |
| `virtualization` | `enabled`, `probability`, `max_functions`, `max_instructions`, `max_registers` |
| `fault_paged_payload` | `enabled`, `probability`, `max_payloads`, `max_payload_bytes`, `page_size`, `delivery`, `backend`, `per_page_keys`, `reseal_after_use`, `decoy_pages`, `fallback`, `bind_to_runtime_seal`, `virtualize_helpers` |
| `hash_gated_self_decrypt` | `enabled`, `probability`, `max_payloads`, `max_payload_bytes`, `context_keying` |
| `native_code_pack` | `enabled`, `probability`, `max_functions`, `min_instructions`, `protect_generated` |
| `external_secret_binding` | `enabled`, `mode`, `public_key`, `expected_digest`, `identity_policy`, `entitlement_gate`, `entitlement_required_mask`, `entitlement_not_before_epoch`, `entitlement_not_after_epoch`, `bind_to_runtime_seal`, `virtualize_helpers` |
| `env_binding_kdf` | `enabled`, `mode`, `expected_digest`, `identity_policy`, `min_factors`, `bind_to_runtime_seal`, `virtualize_helpers` |
| `tracer_attestation` | `enabled`, `mode`, `shares`, `renewal`, `bind_to_runtime_seal`, `virtualize_helpers` |
| `sealed_blob` | `enabled`, `max_blobs`, `max_blob_bytes`, `key_sources`, `delivery`, `zeroize_after_use`, `runtime_keyed_magic`, `magic_bytes` |
| `self_checksum_constants` | `enabled`, `probability`, `max_constants`, `region_bytes` |
| `data_flow_integrity` | `enabled`, `probability`, `max_tables`, `region_bytes` |
| `mutual_guard_graph` | `enabled`, `probability`, `nodes`, `region_bytes`, `max_returns` |
| `execution_trace_keying` | `enabled`, `probability`, `max_blocks` |
| `adversarial_function_merging` | `enabled`, `probability`, `max_groups`, `max_functions`, `outline_probability`, `max_outlines` |
| `adversarial_self_tuning` | `enabled`, `max_candidates`, `max_candidate_passes`, `score_floor`, `emit_marker` |
| `per_build_polymorphism` | `enabled`, `function_order`, `block_order`, `anchor_probability`, `max_anchors` |

`environment_binding_kdf` is accepted as an alias for `env_binding_kdf`.
`skip_content`, `force_content`, `skip_value`, and `force_value` are string
arrays.

#### Anti-Analysis and Platform Toggle Sections

These sections currently accept only `enabled`:

```text
anti_hooking
anti_class_dump
windows_pe_foundation
windows_peb_heap_debug
windows_debug_object
windows_thread_hide
windows_anti_attach
windows_kernel_debugger
windows_syscalls
windows_process_modules
windows_unhook
windows_veh_audit
windows_process_mitigations
timing_oracles
scheduler_step_oracles
trap_oracles
page_fault_oracles
cache_timing_oracles
microarchitectural_canaries
```

`anti_debugging` accepts `enabled`, `allow_self_trace`, and
`distribution_signed`. `allow_self_trace` defaults on; set it false for
configurations that prefer seal-enforced Linux `TracerPid` checks over
`PTRACE_TRACEME` self-tracing. The `distribution_signed` key is also forced by
`-mllvm -morok-distribution-signed` or `MOROK_DISTRIBUTION_SIGNED=1`.

`platform_runtime` accepts `enabled`, `direct_syscalls` (`auto`, `always`,
`never`), `windows_mode` (`documented_api`, `hashed_import`, `direct_syscall`),
`per_build_stubs`, `minimize_imports`, `import_table_audit`, and
`static_link_expected`. The runtime is an internal emitter layer; these fields
document and preset the platform policy used by anti-analysis producers rather
than adding a standalone `-passes` entry.

### Platform Notes

- macOS arm64/x86_64: primary full-pipeline e2e target. The Apple test path
  exercises the full `high`/`max` presets, VM-specific tests, and adversarial
  post-link patch tests when Python is available.
- Linux x86_64: supported for core/config/IR and portable e2e gates. Static
  cross-builds disable FCO automatically unless an explicit config chooses
  otherwise. Native packing supports ELF64 static, PIE, and shared-object
  outputs.
- Linux arm64: native packing supports ELF64 static, PIE, and shared-object
  outputs. Other high-intensity runtime paths use the portable e2e
  configuration until their runtime backends are fully ported.
- Windows x86_64: Windows-specific passes emit PE/PEB/TEB/export/syscall/VEH
  helpers into Windows-targeted IR. Behavioral e2e plugin loading is skipped on
  Windows hosts; coverage comes from core/config/IR tests and targeted object
  smokes.
- Unsupported triples keep conservative fallbacks or no-op for passes that need
  platform-specific context layouts.

### Static-Recovery Resistance Notes

The current string/import strategy is designed against simple static decoders:

- Real private byte-array strings do not share a global decryptor. Safe C-string
  uses get per-use stack materialization; unsupported uses get one private
  constructor per string.
- Each string has independent key material, keystream variant, ADD/XOR combine,
  and odd multiplier, all perturbed through volatile runtime state.
- Linux/macOS FCO avoids plaintext symbol strings for supported 64-bit manual
  resolver paths and otherwise falls back conservatively.
- Per-callsite cached function pointers are encoded with volatile seed/key
  material and exist as raw pointers only immediately before the indirect call.
- Caller-keyed dispatch, function wrappers, adversarial merge/outline, and
  per-build polymorphism reduce stable caller/callee shape across builds.
- Decoy strings are retained and plaintext by design, so `strings` should find
  bait while real user strings remain hidden.
- Generated `morok.*` helpers are demoted to private linkage at the end of the
  scheduler so descriptive helper names do not reach the object symbol table.


### 限制与说明

- 无异常构建下，无效的 `[[policy]]` 正则会在策略求值阶段终止进程，而不是跳过该规则。
- 同时开启旧 Obfuscation 与 Morok 时，Morok 调度器在旧插件注册的全部回调之后运行。
- Windows 静态链接不需要 `-fpass-plugin`，直接使用 `-mllvm -morok*`。
- Vendored 范围不包含上游 ELF native-pack finalizer 与 `src/packer/`，`-morok-native-pack` 仅保留 IR 边界；完整后链接流程见上游 `cross_build.sh`。
- Windows/COFF 目标下 `misleadingMetadataModule` 直接返回 false，避免伪造的 DWARF 调试元数据生成 `.debug_line_str` 并触发 MSVC 链接器 LNK2017 的 `ADDR32` 重定位错误。

## Credits
- ``LLVM``
- Some anonymous people
- Morok: https://github.com/19h/morok ，MIT License，vendored 提交 `924b2616d3d1ed6abcfc3ae8a3a06e50ce941b90`，许可证文件 `llvm/lib/Obfuscation/Morok/LICENSE`


