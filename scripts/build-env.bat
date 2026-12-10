@echo off
rem ============================================================
rem USBAV-Log build environment bootstrap (Windows, ASCII only)
rem
rem Goals:
rem   * never hardcode machine paths (VS / SDK / cargo / rustup)
rem   * work on any machine with VS2017+ Build Tools (C++ workload)
rem   * avoid writing machine specific files into the repo
rem
rem Usage:
rem   scripts\build-env.bat pnpm tauri dev
rem   scripts\build-env.bat cargo test --manifest-path src-tauri\Cargo.toml
rem   scripts\build-env.bat pnpm tauri build
rem ============================================================

setlocal enabledelayedexpansion

rem ---- 1. locate vswhere.exe (shipped with every VS2017+ installer) ----
set "VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
if not exist "%VSWHERE%" set "VSWHERE=%ProgramFiles%\Microsoft Visual Studio\Installer\vswhere.exe"
if not exist "%VSWHERE%" goto :no_vs

rem NOTE: no parenthesized blocks around quoted paths here (cmd.exe mis-parses ")" in
rem "Program Files (x86)" inside blocks). Use labels + single commands instead.
set "VSROOT="
set "VSOUT=%TEMP%\usbav-vsroot-%RANDOM%%RANDOM%.txt"
"%VSWHERE%" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath > "%VSOUT%" 2>nul
if exist "%VSOUT%" for /f "usebackq delims=" %%i in ("%VSOUT%") do if not defined VSROOT if not "%%i"=="" set "VSROOT=%%i"
if exist "%VSOUT%" del "%VSOUT%" >nul 2>&1
if not defined VSROOT goto :no_vs

rem ---- 2. initialize MSVC x64 environment (INCLUDE / LIB / PATH) ----
set "VCVARS=%VSROOT%\VC\Auxiliary\Build\vcvars64.bat"
if not exist "%VCVARS%" goto :no_vs
call "%VCVARS%" >nul 2>&1
if errorlevel 1 goto :no_vs

rem ---- 3. pick the newest MSVC toolset of THAT instance ----
set "MSVCVER="
for /f "delims=" %%d in ('dir /b /ad /o-n "%VSROOT%\VC\Tools\MSVC" 2^>nul') do if not defined MSVCVER set "MSVCVER=%%d"
if not defined MSVCVER goto :no_vs

set "CLDIR=%VSROOT%\VC\Tools\MSVC\%MSVCVER%\bin\Hostx64\x64"
if not exist "%CLDIR%\cl.exe" goto :no_vs

rem ---- 4. pin compiler + linker through environment only (no repo files) ----
set "CC=%CLDIR%\cl.exe"
set "CXX=%CLDIR%\cl.exe"
set "CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_LINKER=%CLDIR%\link.exe"

rem ---- 5. make cargo/rustup reachable even if PATH was not updated ----
set "CARGOBIN=%USERPROFILE%\.cargo\bin"
if defined CARGO_HOME set "CARGOBIN=%CARGO_HOME%\bin"
if exist "%CARGOBIN%\cargo.exe" set "PATH=%CARGOBIN%;%PATH%"

echo [env] VS       = %VSROOT%
echo [env] MSVC     = %MSVCVER%
echo [env] CC       = %CC%
echo [env] RUSTBIN  = %CARGOBIN%

%*
exit /b %errorlevel%

:no_vs
echo [error] Visual Studio C++ build tools not found.
echo         Install "Visual Studio Build Tools" with the "Desktop development with C++" workload.
echo         Download: https://visualstudio.microsoft.com/visual-cpp-build-tools/
exit /b 1
