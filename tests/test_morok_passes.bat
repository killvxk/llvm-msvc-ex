@echo off
setlocal EnableExtensions EnableDelayedExpansion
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

set "TESTDIR=%TEMP%\morok_passes"
if exist "%TESTDIR%" rmdir /s /q "%TESTDIR%"
mkdir "%TESTDIR%"
if not "!ERRORLEVEL!"=="0" (
    echo FAIL: cannot create %TESTDIR%
    exit /b 1
)

echo   Building pass-coverage fixtures
"%CLANG%" -O1 -c -emit-llvm morok_pass_fixture.cpp -o "%TESTDIR%\win.bc" > "%TESTDIR%\fixture_win.log" 2>&1
if not "!ERRORLEVEL!"=="0" (
    type "%TESTDIR%\fixture_win.log"
    echo FAIL: Windows fixture bitcode generation
    goto :fail
)
"%CLANG%" -O0 -Xclang -disable-O0-optnone -fno-exceptions -fno-rtti -c -emit-llvm --target=x86_64-unknown-linux-gnu morok_linux_fixture.cpp -o "%TESTDIR%\linux.bc" > "%TESTDIR%\fixture_linux.log" 2>&1
if not "!ERRORLEVEL!"=="0" (
    type "%TESTDIR%\fixture_linux.log"
    echo FAIL: Linux fixture bitcode generation
    goto :fail
)

"%OPT%" -S "%TESTDIR%\win.bc" -o "%TESTDIR%\win_base.ll" > "%TESTDIR%\opt_base.log" 2>&1
if not "!ERRORLEVEL!"=="0" (
    type "%TESTDIR%\opt_base.log"
    echo FAIL: baseline IR generation
    goto :fail
)
"%OPT%" -S "-passes=function(verify)" "%TESTDIR%\win.bc" -o "%TESTDIR%\win_verify.ll" >> "%TESTDIR%\opt_base.log" 2>&1
if not "!ERRORLEVEL!"=="0" (
    type "%TESTDIR%\opt_base.log"
    echo FAIL: no-op verify pipeline
    goto :fail
)
fc /b "%TESTDIR%\win_base.ll" "%TESTDIR%\win_verify.ll" >nul
if not "!ERRORLEVEL!"=="0" (
    echo FAIL: no-op verify pipeline changed textual IR
    goto :fail
)
"%OPT%" -S "%TESTDIR%\linux.bc" -o "%TESTDIR%\linux_base.ll" > "%TESTDIR%\opt_linux_base.log" 2>&1
if not "!ERRORLEVEL!"=="0" (
    type "%TESTDIR%\opt_linux_base.log"
    echo FAIL: Linux baseline IR generation
    goto :fail
)

"%CLANG%" -O0 "%TESTDIR%\win_base.ll" -o "%TESTDIR%\base.exe" > "%TESTDIR%\link_base.log" 2>&1
if not "!ERRORLEVEL!"=="0" (
    type "%TESTDIR%\link_base.log"
    echo FAIL: baseline executable link
    goto :fail
)
"%TESTDIR%\base.exe" > "%TESTDIR%\base.out" 2> "%TESTDIR%\base.err"
if not "!ERRORLEVEL!"=="0" (
    type "%TESTDIR%\base.err"
    echo FAIL: baseline executable run
    goto :fail
)

set "TOTAL=0"
set "FAILED=0"
for /f "usebackq delims=" %%P in ("morok_module_passes.txt") do (
    set "MODE=win"
    if /I "%%P"=="morok-nativepack" set "MODE=linux"
    if /I "%%P"=="morok-tracer" set "MODE=linux"
    if /I "%%P"=="morok-nanomites" set "MODE=linux"
    if /I "%%P"=="morok-vtable" set "MODE=linux"
    call :check_pass module "%%P" "!MODE!"
    if not "!ERRORLEVEL!"=="0" (set /a FAILED+=1) else (set /a PASSED+=1)
    set /a TOTAL+=1
)
for /f "usebackq delims=" %%P in ("morok_function_passes.txt") do (
    set "MODE=win"
    if /I "%%P"=="morok-stackrebase" set "MODE=linux"
    call :check_pass function "%%P" "!MODE!"
    if not "!ERRORLEVEL!"=="0" (set /a FAILED+=1) else (set /a PASSED+=1)
    set /a TOTAL+=1
)

echo.
if !FAILED! gtr 0 (
    echo FAIL: !FAILED! of !TOTAL! Morok pass checks failed
    goto :fail
)
echo All !TOTAL! Morok pass pipeline checks PASSED!
call :cleanup
exit /b 0

:check_pass
set "KIND=%~1"
set "NAME=%~2"
set "MODE=%~3"
set "IN=%TESTDIR%\win.bc"
set "BASE=%TESTDIR%\win_base.ll"
if /I "%MODE%"=="linux" (
    set "IN=%TESTDIR%\linux.bc"
    set "BASE=%TESTDIR%\linux_base.ll"
)
set "OUT=%TESTDIR%\out_%NAME%.ll"
set "OPTLOG=%TESTDIR%\opt_%NAME%.log"
set "SPEC=%NAME%"
if /I "%KIND%"=="function" set "SPEC=function(%NAME%)"
if /I "%NAME%"=="morok-ifsm" set "SPEC=function(morok-flatten),morok-ifsm"
if /I "%NAME%"=="morok-stateop" set "SPEC=function(morok-flatten,morok-stateop)"
if /I "%NAME%"=="morok-selfdecrypt" set "SPEC=morok-vm,morok-selfdecrypt"
if /I "%NAME%"=="morok-fpp" set "SPEC=morok-vm,morok-fpp"
"%OPT%" -S -verify-each "-passes=%SPEC%" "%IN%" -o "%OUT%" > "%OPTLOG%" 2>&1
if not "!ERRORLEVEL!"=="0" (
    echo   FAIL opt %KIND% %NAME%
    type "%OPTLOG%"
    exit /b 1
)
fc /b "%BASE%" "%OUT%" >nul
set "FC=!ERRORLEVEL!"
if "!FC!"=="0" (
    echo   FAIL unchanged %KIND% %NAME%
    exit /b 1
)
if not "!FC!"=="1" (
    echo   FAIL IR compare %KIND% %NAME%
    exit /b 1
)
if /I "%MODE%"=="linux" (
    del /q "%OUT%" "%OPTLOG%" >nul 2>&1
    echo   PASS %KIND% %NAME% ^(IR change^)
    exit /b 0
)
set "EXE=%TESTDIR%\pass_%NAME%.exe"
set "OUTLOG=%TESTDIR%\run_%NAME%.log"
set "OUTTXT=%TESTDIR%\pass_%NAME%.out"
"%CLANG%" -O0 "%OUT%" -o "%EXE%" > "%OUTLOG%" 2>&1
if not "!ERRORLEVEL!"=="0" (
    echo   FAIL link %KIND% %NAME%
    type "%OUTLOG%"
    exit /b 1
)
"%EXE%" > "%OUTTXT%" 2>> "%OUTLOG%"
if not "!ERRORLEVEL!"=="0" (
    echo   FAIL run %KIND% %NAME%
    type "%OUTLOG%"
    exit /b 1
)
fc /b "%TESTDIR%\base.out" "%OUTTXT%" >nul
if not "!ERRORLEVEL!"=="0" (
    echo   FAIL output mismatch %KIND% %NAME%
    exit /b 1
)
del /q "%OUT%" "%EXE%" "%OUTTXT%" "%OUTLOG%" "%OPTLOG%" >nul 2>&1
echo   PASS %KIND% %NAME%
exit /b 0

:fail
echo Morok pass coverage FAILED
call :cleanup
exit /b 1

:cleanup
if exist "%TESTDIR%" rmdir /s /q "%TESTDIR%" >nul 2>&1
exit /b 0
