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
"%CLANG%" -O1 -c -emit-llvm morok_scheduler_fixture.cpp -o "%TESTDIR%\sched.bc" > "%TESTDIR%\fixture_sched.log" 2>&1
if not "!ERRORLEVEL!"=="0" (
    type "%TESTDIR%\fixture_sched.log"
    echo FAIL: scheduler fixture bitcode generation
    goto :fail
)
"%OPT%" -S "%TESTDIR%\sched.bc" -o "%TESTDIR%\sched_base.ll" > "%TESTDIR%\opt_sched_base.log" 2>&1
if not "!ERRORLEVEL!"=="0" (
    type "%TESTDIR%\opt_sched_base.log"
    echo FAIL: scheduler baseline IR generation
    goto :fail
)
"%CLANG%" -O0 "%TESTDIR%\sched_base.ll" -o "%TESTDIR%\sched_base.exe" > "%TESTDIR%\link_sched_base.log" 2>&1
if not "!ERRORLEVEL!"=="0" (
    type "%TESTDIR%\link_sched_base.log"
    echo FAIL: scheduler baseline executable link
    goto :fail
)
"%TESTDIR%\sched_base.exe" > "%TESTDIR%\sched_base.out" 2> "%TESTDIR%\sched_base.err"
if not "!ERRORLEVEL!"=="0" (
    type "%TESTDIR%\sched_base.err"
    echo FAIL: scheduler baseline executable run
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
    if /I "%%P"=="morok-misleading" set "MODE=linux"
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

call :check_scheduler_pass fission morok_scheduler_fission.toml "%TESTDIR%\sched.bc" runtime "morok.fission"
if not "!ERRORLEVEL!"=="0" (set /a FAILED+=1) else (set /a PASSED+=1)
set /a TOTAL+=1
call :check_scheduler_pass returnless morok_scheduler_returnless.toml "%TESTDIR%\sched.bc" runtime "morok.retless.slot"
if not "!ERRORLEVEL!"=="0" (set /a FAILED+=1) else (set /a PASSED+=1)
set /a TOTAL+=1
call :check_scheduler_pass misleading morok_scheduler_none.toml "%TESTDIR%\linux.bc" ir "morok.misleading.metadata" "internal alias"
if not "!ERRORLEVEL!"=="0" (set /a FAILED+=1) else (set /a PASSED+=1)
set /a TOTAL+=1
for /f "usebackq tokens=1-4 delims=|" %%A in ("morok_scheduler_passes.txt") do (
    call :check_scheduler_matrix "%%A" "%%B" "%%C" "%%D"
    if not "!ERRORLEVEL!"=="0" (set /a FAILED+=1) else (set /a PASSED+=1)
    set /a TOTAL+=1
)
call :check_scheduler_hygiene
if not "!ERRORLEVEL!"=="0" (set /a FAILED+=1) else (set /a PASSED+=1)
set /a TOTAL+=1
call :check_scheduler_policy
if not "!ERRORLEVEL!"=="0" (set /a FAILED+=1) else (set /a PASSED+=1)
set /a TOTAL+=1

echo.
if !FAILED! gtr 0 (
    echo FAIL: !FAILED! of !TOTAL! Morok pass checks failed
    goto :fail
)
echo All !TOTAL! Morok pass checks PASSED!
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

:check_scheduler_pass
set "SNAME=%~1"
set "SCONFIG=%~2"
set "SIN=%~3"
set "SMODE=%~4"
set "SMARKER=%~5"
set "SSECOND=%~6"
set "SOUT=%TESTDIR%\sched_%SNAME%.ll"
set "SOPTLOG=%TESTDIR%\opt_sched_%SNAME%.log"
set "MOROK_CONFIG=%CD%\%SCONFIG%"
"%OPT%" -S -verify-each -passes=morok "%SIN%" -o "%SOUT%" > "%SOPTLOG%" 2>&1
set "SOPT_RC=!ERRORLEVEL!"
set "MOROK_CONFIG="
if not "!SOPT_RC!"=="0" (
    echo   FAIL opt scheduler %SNAME%
    type "%SOPTLOG%"
    exit /b 1
)
findstr /C:"%SMARKER%" "%SOUT%" >nul
if errorlevel 1 (
    echo   FAIL marker scheduler %SNAME%
    exit /b 1
)
if "%SSECOND%"=="" goto :sched_second_ok
findstr /C:"%SSECOND%" "%SOUT%" >nul
if errorlevel 1 (
    echo   FAIL secondary marker scheduler %SNAME%
    exit /b 1
)
:sched_second_ok
if /I not "%SMODE%"=="runtime" goto :sched_ir_only
set "SEXE=%TESTDIR%\sched_%SNAME%.exe"
set "SOUTLOG=%TESTDIR%\sched_%SNAME%.run.log"
set "SOUTTXT=%TESTDIR%\sched_%SNAME%.out"
"%CLANG%" -O0 "%SOUT%" -o "%SEXE%" > "%SOUTLOG%" 2>&1
if not "!ERRORLEVEL!"=="0" (
    echo   FAIL link scheduler %SNAME%
    type "%SOUTLOG%"
    exit /b 1
)
"%SEXE%" > "%SOUTTXT%" 2>> "%SOUTLOG%"
if not "!ERRORLEVEL!"=="0" (
    echo   FAIL run scheduler %SNAME%
    type "%SOUTLOG%"
    exit /b 1
)
fc /b "%TESTDIR%\sched_base.out" "%SOUTTXT%" >nul
if not "!ERRORLEVEL!"=="0" (
    echo   FAIL output mismatch scheduler %SNAME%
    exit /b 1
)
del /q "%SOUT%" "%SEXE%" "%SOUTTXT%" "%SOUTLOG%" "%SOPTLOG%" >nul 2>&1
echo   PASS scheduler %SNAME%
exit /b 0
:sched_ir_only
del /q "%SOUT%" "%SOPTLOG%" >nul 2>&1
echo   PASS scheduler %SNAME%
exit /b 0

:check_scheduler_matrix
set "SNAME=%~1"
set "SSECTION=%~2"
set "SMODE=%~3"
set "SEXTRA=%~4"
set "SCFG=%TESTDIR%\sched_cfg_%SNAME%.toml"
> "%SCFG%" echo [global]
>>"%SCFG%" echo preset = "none"
>>"%SCFG%" echo seed = 1234
>>"%SCFG%" echo.
>>"%SCFG%" echo [passes]
if /I "%SEXTRA%"=="tfunction" (
    call :append_scheduler_section "%SCFG%" "%SSECTION%"
    >>"%SCFG%" echo generator = "tfunction"
    >>"%SCFG%" echo tf_const = 2654435769
    >>"%SCFG%" echo nested_dispatch = true
    >>"%SCFG%" echo warmup = 4
) else (
    if not "%SEXTRA%"=="" call :append_scheduler_section "%SCFG%" "%SEXTRA%"
    call :append_scheduler_section "%SCFG%" "%SSECTION%"
)
set "SIN=%TESTDIR%\win.bc"
set "SBASE=%TESTDIR%\win_base.ll"
if /I "%SMODE%"=="linux" set "SIN=%TESTDIR%\linux.bc"
if /I "%SMODE%"=="linux" set "SBASE=%TESTDIR%\linux_base.ll"
set "SOPTLOG=%TESTDIR%\opt_schedm_%SNAME%.log"
set "SOUT=%TESTDIR%\schedm_%SNAME%.ll"
set "MOROK_CONFIG=%SCFG%"
"%OPT%" -S -verify-each -passes=morok "%SIN%" -o "%SOUT%" > "%SOPTLOG%" 2>&1
set "SOPT_RC=!ERRORLEVEL!"
set "MOROK_CONFIG="
if not "!SOPT_RC!"=="0" (
    echo   FAIL opt scheduler %SNAME%
    type "%SOPTLOG%"
    exit /b 1
)
fc /b "%SBASE%" "%SOUT%" >nul
set "SFC=!ERRORLEVEL!"
if "!SFC!"=="0" (
    echo   FAIL unchanged scheduler %SNAME%
    exit /b 1
)
if not "!SFC!"=="1" (
    echo   FAIL IR compare scheduler %SNAME%
    exit /b 1
)
if /I "%SMODE%"=="linux" (
    del /q "%SOUT%" "%SOPTLOG%" >nul 2>&1
    echo   PASS scheduler matrix %SNAME% ^(IR change^)
    exit /b 0
)
set "SEXE=%TESTDIR%\schedm_%SNAME%.exe"
set "SOUTLOG=%TESTDIR%\schedm_%SNAME%.run.log"
set "SOUTTXT=%TESTDIR%\schedm_%SNAME%.out"
"%CLANG%" -O0 "%SOUT%" -o "%SEXE%" > "%SOUTLOG%" 2>&1
if not "!ERRORLEVEL!"=="0" (
    echo   FAIL link scheduler %SNAME%
    type "%SOUTLOG%"
    exit /b 1
)
"%SEXE%" > "%SOUTTXT%" 2>> "%SOUTLOG%"
if not "!ERRORLEVEL!"=="0" (
    echo   FAIL run scheduler %SNAME%
    type "%SOUTLOG%"
    exit /b 1
)
fc /b "%TESTDIR%\base.out" "%SOUTTXT%" >nul
if not "!ERRORLEVEL!"=="0" (
    echo   FAIL output mismatch scheduler %SNAME%
    exit /b 1
)
del /q "%SOUT%" "%SEXE%" "%SOUTTXT%" "%SOUTLOG%" "%SOPTLOG%" >nul 2>&1
echo   PASS scheduler matrix %SNAME%
exit /b 0

:append_scheduler_section
>>"%~1" echo [passes.%~2]
>>"%~1" echo enabled = true
>>"%~1" echo probability = 100
if /I "%~2"=="virtualization" (
    >>"%~1" echo max_functions = 8
    >>"%~1" echo max_instructions = 1200
    >>"%~1" echo max_registers = 255
)
exit /b 0

:check_scheduler_hygiene
set "SOUT=%TESTDIR%\sched_hygiene.ll"
set "SOPTLOG=%TESTDIR%\opt_sched_hygiene.log"
set "MOROK_CONFIG=%CD%\morok_scheduler_hygiene.toml"
"%OPT%" -S -verify-each -passes=morok "%TESTDIR%\win.bc" -o "%SOUT%" > "%SOPTLOG%" 2>&1
set "SOPT_RC=!ERRORLEVEL!"
set "MOROK_CONFIG="
if not "!SOPT_RC!"=="0" (
    echo   FAIL opt scheduler hygiene
    type "%SOPTLOG%"
    exit /b 1
)
for %%M in (morok.sc.diff morok.str.seed.sealed morok.vm.bytecode morok.helper.bound) do (
    findstr /C:"%%M" "%SOUT%" >nul
    if errorlevel 1 (
        echo   FAIL hygiene marker %%M
        type "%SOPTLOG%"
        exit /b 1
    )
)
findstr /R /C:"^define .*@morok\." "%SOUT%" > "%TESTDIR%\hygiene_funcs.txt"
if errorlevel 1 (
    echo   FAIL hygiene missing generated morok functions
    exit /b 1
)
findstr /V /C:" private " "%TESTDIR%\hygiene_funcs.txt" >nul
if not errorlevel 1 (
    echo   FAIL hygiene non-private morok function
    exit /b 1
)
findstr /R /C:"^@morok\..* = " "%SOUT%" > "%TESTDIR%\hygiene_globs.txt"
if errorlevel 1 (
    echo   FAIL hygiene missing generated morok globals
    exit /b 1
)
findstr /V /C:" private " "%TESTDIR%\hygiene_globs.txt" >nul
if not errorlevel 1 (
    echo   FAIL hygiene non-private morok global
    exit /b 1
)
set "SEXE=%TESTDIR%\sched_hygiene.exe"
set "SOUTLOG=%TESTDIR%\sched_hygiene.run.log"
set "SOUTTXT=%TESTDIR%\sched_hygiene.out"
"%CLANG%" -O0 "%SOUT%" -o "%SEXE%" > "%SOUTLOG%" 2>&1
if not "!ERRORLEVEL!"=="0" (
    echo   FAIL link scheduler hygiene
    type "%SOUTLOG%"
    exit /b 1
)
"%SEXE%" > "%SOUTTXT%" 2>> "%SOUTLOG%"
if not "!ERRORLEVEL!"=="0" (
    echo   FAIL run scheduler hygiene
    type "%SOUTLOG%"
    exit /b 1
)
fc /b "%TESTDIR%\base.out" "%SOUTTXT%" >nul
if not "!ERRORLEVEL!"=="0" (
    echo   FAIL output mismatch scheduler hygiene
    exit /b 1
)
del /q "%SOUT%" "%SEXE%" "%SOUTTXT%" "%SOUTLOG%" "%SOPTLOG%" "%TESTDIR%\hygiene_funcs.txt" "%TESTDIR%\hygiene_globs.txt" >nul 2>&1
echo   PASS scheduler hygiene
exit /b 0

:check_scheduler_policy
set "PBASE=%TESTDIR%\policy_base.ll"
set "PMISS=%TESTDIR%\policy_miss.ll"
set "PHIT=%TESTDIR%\policy_hit.ll"
set "PLOG=%TESTDIR%\opt_scheduler_policy.log"
set "MOROK_CONFIG=%CD%\morok_scheduler_none.toml"
"%OPT%" -S -verify-each -passes=morok "%TESTDIR%\win.bc" -o "%PBASE%" > "%PLOG%" 2>&1
set "PRC=!ERRORLEVEL!"
set "MOROK_CONFIG="
if not "!PRC!"=="0" (
    echo   FAIL opt scheduler policy baseline
    type "%PLOG%"
    exit /b 1
)
set "MOROK_CONFIG=%CD%\morok_scheduler_policy_miss.toml"
"%OPT%" -S -verify-each -passes=morok "%TESTDIR%\win.bc" -o "%PMISS%" >> "%PLOG%" 2>&1
set "PRC=!ERRORLEVEL!"
set "MOROK_CONFIG="
if not "!PRC!"=="0" (
    echo   FAIL opt scheduler policy miss
    type "%PLOG%"
    exit /b 1
)
fc /b "%PBASE%" "%PMISS%" >nul
if not "!ERRORLEVEL!"=="0" (
    echo   FAIL policy miss changed IR
    exit /b 1
)
set "MOROK_CONFIG=%CD%\morok_scheduler_policy.toml"
"%OPT%" -S -verify-each -passes=morok "%TESTDIR%\win.bc" -o "%PHIT%" >> "%PLOG%" 2>&1
set "PRC=!ERRORLEVEL!"
set "MOROK_CONFIG="
if not "!PRC!"=="0" (
    echo   FAIL opt scheduler policy hit
    type "%PLOG%"
    exit /b 1
)
fc /b "%PBASE%" "%PHIT%" >nul
set "PFC=!ERRORLEVEL!"
if "!PFC!"=="0" (
    echo   FAIL policy hit did not change IR
    exit /b 1
)
if not "!PFC!"=="1" (
    echo   FAIL policy hit IR compare
    exit /b 1
)
findstr /C:"morok.bcf.opaque" "%PHIT%" >nul
if errorlevel 1 (
    echo   FAIL policy hit missing BCF marker
    exit /b 1
)
del /q "%PBASE%" "%PMISS%" "%PHIT%" "%PLOG%" >nul 2>&1
echo   PASS scheduler policy
exit /b 0

:fail
echo Morok pass coverage FAILED
call :cleanup
exit /b 1

:cleanup
if exist "%TESTDIR%" rmdir /s /q "%TESTDIR%" >nul 2>&1
exit /b 0
