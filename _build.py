#!/usr/bin/env python3
"""Build preload.so for the OPPO Find X8 Ultra (PKJ110) target.

The NDK location is taken from the environment, not hardcoded:
    ANDROID_NDK_HOME  (or NDK_ROOT / NDK as fallbacks)

Usage:
    python _build.py
    ANDROID_NDK_HOME=/opt/android-ndk-r27d python _build.py
"""
import hashlib
import os
import subprocess
import sys

# Resolve the NDK from the environment so a clone on another machine builds.
NDK = (
    os.environ.get("ANDROID_NDK_HOME")
    or os.environ.get("NDK_ROOT")
    or os.environ.get("NDK")
    or r"F:\Develop\android-ndk-r27d"
)

# Build relative to this script, never from a hardcoded absolute path.
SRCDIR = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(SRCDIR, "build", "oppo-findx8ultra", "bin", "preload.so")

CLANG = os.path.join(
    NDK, "toolchains", "llvm", "prebuilt", "windows-x86_64", "bin", "clang.exe"
)
if not os.path.exists(CLANG):
    # Non-Windows hosts use the same layout without the .exe suffix.
    CLANG = os.path.join(
        NDK, "toolchains", "llvm", "prebuilt", "windows-x86_64", "bin", "clang"
    )

SYSROOT = os.path.join(NDK, "toolchains", "llvm", "prebuilt", "windows-x86_64", "sysroot")
RESDIR = os.path.join(
    NDK, "toolchains", "llvm", "prebuilt", "windows-x86_64", "lib", "clang", "18"
)

if not os.path.exists(CLANG):
    sys.exit(
        f"[ERROR] clang not found: {CLANG}\n"
        "        Set ANDROID_NDK_HOME to your NDK r27d (or newer) install."
    )

os.makedirs(os.path.dirname(OUT), exist_ok=True)

srcs = [
    os.path.join(SRCDIR, "src", name)
    for name in (
        "main.c",
        "util.c",
        "slide.c",
        "fops.c",
        "pipe.c",
        "root.c",
        "magica.c",
        "umh_root.c",
        "secureguard.c",
        "perf_leak.c",
        "preload.c",
        "su_blob.S",
        "wallpaper_blob.S",
    )
]

lib_aarch = os.path.join(SYSROOT, "usr", "lib", "aarch64-linux-android", "35")
lib_android = os.path.join(SYSROOT, "usr", "lib", "aarch64-linux-android")

cmd = [
    CLANG,
    "-target", "aarch64-linux-android35",
    "--sysroot", SYSROOT,
    "-resource-dir", RESDIR,
    "--rtlib=compiler-rt",
    "--unwindlib=none",
    "-fPIC", "-O2", "-g0",
    "-Wall", "-Wextra",
    "-I" + os.path.join(SRCDIR, "src"),
    "-DTARGET_CONFIG_H=targets/oppo-findx8ultra/target.h",
    "-Wno-unused-parameter", "-Wno-sign-compare", "-Wno-unused-function",
    "-fuse-ld=lld",
    "-Wl,-rpath-link," + lib_aarch,
    "-L" + lib_aarch,
    "-L" + lib_android,
    "-shared", "-o", OUT, "-pthread",
] + srcs

print("NDK  :", NDK)
print("CLANG:", CLANG)
print("OUT  :", OUT)
print()

result = subprocess.run(cmd, capture_output=True, text=True)
if result.stdout:
    print("STDOUT:", result.stdout[:2000])
if result.stderr:
    print("STDERR:", result.stderr[:4000])
print("RC:", result.returncode)

if result.returncode == 0 and os.path.exists(OUT):
    with open(OUT, "rb") as fh:
        blob = fh.read()
    print(f"BUILD SUCCESS: {OUT}")
    print(f"Size: {len(blob)} bytes")
    print(f"SHA256: {hashlib.sha256(blob).hexdigest()}")
else:
    print("BUILD FAILED")
    sys.exit(1)
