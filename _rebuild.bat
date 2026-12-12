@echo off
setlocal enabledelayedexpansion

REM Build preload.so for the OPPO Find X8 Ultra (PKJ110) target.
REM
REM NDK path is NOT hardcoded: set ANDROID_NDK_HOME (or NDK / NDK_ROOT) to your
REM NDK r27d+ install. If none is set, the default below is used.
REM
REM Usage:
REM   _rebuild.bat
REM   set ANDROID_NDK_HOME=D:\android-ndk-r27d && _rebuild.bat

if defined ANDROID_NDK_HOME set "NDK=%ANDROID_NDK_HOME%"
if not defined NDK if defined NDK_ROOT set "NDK=%NDK_ROOT%"
if not defined NDK set "NDK=F:\Develop\android-ndk-r27d"

set "CC=%NDK%\toolchains\llvm\prebuilt\windows-x86_64\bin\aarch64-linux-android35-clang.cmd"
set "SYSROOT=%NDK%\toolchains\llvm\prebuilt\windows-x86_64\sysroot"
set "RESDIR=%NDK%\toolchains\llvm\prebuilt\windows-x86_64\lib\clang\18"
set "OUT=build\oppo-findx8ultra\bin\preload.so"

REM Build from this script's own directory, not a hardcoded absolute path.
cd /d "%~dp0"

if not exist "%CC%" (
    echo [ERROR] clang not found: "%CC%"
    echo         Set ANDROID_NDK_HOME to your NDK install ^(r27d or newer^).
    exit /b 1
)
if not exist "build\oppo-findx8ultra\bin" mkdir "build\oppo-findx8ultra\bin"

echo BUILDING...
echo   NDK=%NDK%
call "%CC%" --target=aarch64-linux-android35 --sysroot="%SYSROOT%" -resource-dir "%RESDIR%" --rtlib=compiler-rt --unwindlib=none -fPIC -O2 -g0 -Wall -Wextra -Isrc -DTARGET_CONFIG_H=\"targets/oppo-findx8ultra/target.h\" -Wno-unused-parameter -Wno-sign-compare -Wno-unused-function src\main.c src\util.c src\slide.c src\fops.c src\pipe.c src\root.c src\magica.c src\umh_root.c src\secureguard.c src\perf_leak.c src\preload.c src\su_blob.S src\wallpaper_blob.S -fuse-ld=lld -Wl,-rpath-link,"%SYSROOT%\usr\lib\aarch64-linux-android\35" -L"%SYSROOT%\usr\lib\aarch64-linux-android\35" -L"%SYSROOT%\usr\lib\aarch64-linux-android" -shared -o %OUT% -pthread
if errorlevel 1 (
    echo BUILD FAILED
    exit /b 1
)
echo BUILD SUCCESS
certutil -hashfile %OUT% SHA256
dir %OUT%
exit /b 0
