@echo off
setlocal EnableExtensions
cd /d "%~dp0"

set "MOROK_ENABLE="
set "MOROK_CONFIG="
set "MOROK_PRESET="
set "MOROK_SEED="
set "MOROK_CKD_SEAL_REQUIRED="
set "MOROK_FAIL_CLOSED_ON_UNSEALED="
set "MOROK_NATIVE_PACK="
set "MOROK_DISTRIBUTION_SIGNED="

if not defined CLANG set "CLANG=C:\llvm-msvc_X86_64\bin\clang.exe"
if not defined OPT set "OPT=C:\llvm-msvc_X86_64\bin\opt.exe"

set "TESTDIR=%TEMP%\morok_test"
if exist "%TESTDIR%" rmdir /s /q "%TESTDIR%"
mkdir "%TESTDIR%"
if errorlevel 1 (
    echo FAIL: cannot create %TESTDIR%
    exit /b 1
)

echo [1/7] Baseline compile and run
"%CLANG%" -O2 test_morok.c -o "%TESTDIR%\base.exe" >"%TESTDIR%\base.log" 2>&1
if errorlevel 1 (
    type "%TESTDIR%\base.log"
    echo FAIL: baseline compilation
    goto :fail
)
"%TESTDIR%\base.exe"
if errorlevel 1 (
    echo FAIL: baseline execution
    goto :fail
)

echo [2/7] Static registration and mid preset
"%CLANG%" -O2 -mllvm -morok -mllvm -morok-preset=mid test_morok.c -o "%TESTDIR%\mid.exe" >"%TESTDIR%\mid.log" 2>&1
if errorlevel 1 (
    type "%TESTDIR%\mid.log"
    echo FAIL: mid preset compilation
    goto :fail
)
findstr /C:"Unknown command line argument" "%TESTDIR%\mid.log" >nul
if not errorlevel 1 (
    type "%TESTDIR%\mid.log"
    echo FAIL: unknown command line argument
    goto :fail
)
"%TESTDIR%\mid.exe"
if errorlevel 1 (
    echo FAIL: mid preset execution
    goto :fail
)

echo [3/7] BCF marker and IR difference
"%CLANG%" -O2 -S -emit-llvm morok_smoke.c -o "%TESTDIR%\morok_base.ll" >"%TESTDIR%\bcf_base.log" 2>&1
if errorlevel 1 (
    type "%TESTDIR%\bcf_base.log"
    echo FAIL: baseline IR generation
    goto :fail
)
"%CLANG%" -O2 -mllvm -morok -mllvm -morok-config=%CD%\morok_bcf.toml -S -emit-llvm morok_smoke.c -o "%TESTDIR%\morok_bcf.ll" >"%TESTDIR%\bcf_ir.log" 2>&1
if errorlevel 1 (
    type "%TESTDIR%\bcf_ir.log"
    echo FAIL: BCF IR generation
    goto :fail
)
findstr /C:"morok.bcf.opaque" "%TESTDIR%\morok_bcf.ll" >nul
if errorlevel 1 (
    echo FAIL: morok.bcf.opaque marker missing
    goto :fail
)
fc /b "%TESTDIR%\morok_base.ll" "%TESTDIR%\morok_bcf.ll" >nul
if not errorlevel 1 (
    echo FAIL: BCF IR identical to baseline
    goto :fail
)
"%CLANG%" -O2 -mllvm -morok -mllvm -morok-config=%CD%\morok_bcf.toml morok_smoke.c -o "%TESTDIR%\morok_bcf.exe" >"%TESTDIR%\bcf_exe.log" 2>&1
if errorlevel 1 (
    type "%TESTDIR%\bcf_exe.log"
    echo FAIL: BCF executable compilation
    goto :fail
)
"%TESTDIR%\morok_bcf.exe"
if errorlevel 1 (
    echo FAIL: BCF executable execution
    goto :fail
)

echo [4/7] Seed determinism
"%CLANG%" -O2 -mllvm -morok -mllvm -morok-preset=mid -mllvm -morok-seed=1234 -S -emit-llvm test_morok.c -o "%TESTDIR%\seed_1234_a.ll" >"%TESTDIR%\seed_a.log" 2>&1
if errorlevel 1 (
    type "%TESTDIR%\seed_a.log"
    echo FAIL: seed 1234 IR generation A
    goto :fail
)
"%CLANG%" -O2 -mllvm -morok -mllvm -morok-preset=mid -mllvm -morok-seed=1234 -S -emit-llvm test_morok.c -o "%TESTDIR%\seed_1234_b.ll" >"%TESTDIR%\seed_b.log" 2>&1
if errorlevel 1 (
    type "%TESTDIR%\seed_b.log"
    echo FAIL: seed 1234 IR generation B
    goto :fail
)
fc /b "%TESTDIR%\seed_1234_a.ll" "%TESTDIR%\seed_1234_b.ll" >nul
if errorlevel 1 (
    echo FAIL: same seed produced different IR
    goto :fail
)
"%CLANG%" -O2 -mllvm -morok -mllvm -morok-preset=mid -mllvm -morok-seed=5678 -S -emit-llvm test_morok.c -o "%TESTDIR%\seed_5678.ll" >"%TESTDIR%\seed_c.log" 2>&1
if errorlevel 1 (
    type "%TESTDIR%\seed_c.log"
    echo FAIL: seed 5678 IR generation
    goto :fail
)
fc /b "%TESTDIR%\seed_1234_a.ll" "%TESTDIR%\seed_5678.ll" >nul
if not errorlevel 1 (
    echo FAIL: different seeds produced identical IR
    goto :fail
)

echo [5/7] Opt static registration
"%CLANG%" -O1 -S -emit-llvm morok_smoke.c -o "%TESTDIR%\morok_input.ll" >"%TESTDIR%\opt_input.log" 2>&1
if errorlevel 1 (
    type "%TESTDIR%\opt_input.log"
    echo FAIL: opt input IR generation
    goto :fail
)
"%OPT%" -passes=morok-substitution "%TESTDIR%\morok_input.ll" -o "%TESTDIR%\morok_opt.ll" >"%TESTDIR%\opt.log" 2>&1
if errorlevel 1 (
    type "%TESTDIR%\opt.log"
    echo FAIL: opt morok-substitution
    goto :fail
)
if not exist "%TESTDIR%\morok_opt.ll" (
    echo FAIL: opt output missing
    goto :fail
)

echo [6/7] Old Obfuscation coexistence
"%CLANG%" -O1 -mllvm -fla test_morok.c -o "%TESTDIR%\fla.exe" >"%TESTDIR%\fla.log" 2>&1
if errorlevel 1 (
    type "%TESTDIR%\fla.log"
    echo FAIL: old Obfuscation compilation
    goto :fail
)
"%TESTDIR%\fla.exe"
if errorlevel 1 (
    echo FAIL: old Obfuscation execution
    goto :fail
)

echo [7/7] Full Morok pass pipeline coverage
call "%~dp0test_morok_passes.bat"
if errorlevel 1 (
    echo FAIL: Morok pass pipeline coverage
    goto :fail
)

echo All Morok tests PASSED!
call :cleanup
exit /b 0

:fail
echo Morok tests FAILED
call :cleanup
exit /b 1

:cleanup
if exist "%TESTDIR%" rmdir /s /q "%TESTDIR%" >nul 2>&1
exit /b 0
