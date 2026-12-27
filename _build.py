#!/usr/bin/env python3
"""Build preload.so for the OPPO Find X8 Ultra (PKJ110) target.

NDK resolution order: ANDROID_NDK_HOME -> NDK_ROOT -> NDK -> default path.
After a successful link this script automatically runs _verify_build.py
(round 42: post-build hard assertions cannot be forgotten).
"""
import glob
import hashlib
import os
import subprocess
import sys

NDK = (
    os.environ.get("ANDROID_NDK_HOME")
    or os.environ.get("NDK_ROOT")
    or os.environ.get("NDK")
    or r"F:\Develop\android-ndk-r27d"
)

SRCDIR = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(SRCDIR, "build", "oppo-findx8ultra", "bin", "preload.so")


def host_tag_candidates():
    if sys.platform.startswith("win"):
        return ["windows-x86_64"]
    if sys.platform.startswith("linux"):
        return ["linux-x86_64"]
    if sys.platform == "darwin":
        return ["darwin-x86_64", "darwin-arm64"]
    return ["linux-x86_64"]


def find_llvm_toolchain(ndk):
    base = os.path.join(ndk, "toolchains", "llvm", "prebuilt")
    exe = ".exe" if os.name == "nt" else ""
    for tag in host_tag_candidates():
        root = os.path.join(base, tag)
        clang = os.path.join(root, "bin", "clang" + exe)
        sysroot = os.path.join(root, "sysroot")
        if os.path.exists(clang):
            return root, clang, sysroot
    return None, None, None


def find_resource_dir(root):
    cands = sorted(
        glob.glob(os.path.join(root, "lib", "clang", "*")),
        key=lambda p: [int(x) if x.isdigit() else 0 for x in os.path.basename(p).split(".")],
        reverse=True,
    )
    for d in cands:
        if os.path.isdir(d):
            return d
    return ""


PREBUILT, CLANG, SYSROOT = find_llvm_toolchain(NDK)
if not CLANG or not os.path.exists(CLANG):
    sys.exit(
        f"[ERROR] clang not found under {NDK} for host {host_tag_candidates()}.\n"
        "        Set ANDROID_NDK_HOME to your NDK r27d (or newer) install."
    )
RESDIR = find_resource_dir(PREBUILT)

os.makedirs(os.path.dirname(OUT), exist_ok=True)

srcs = [
    os.path.join(SRCDIR, "src", name)
    for name in (
        "main.c", "util.c", "slide.c", "fops.c", "pipe.c", "root.c",
        "magica.c", "umh_root.c", "secureguard.c", "perf_leak.c", "preload.c",
        "su_blob.S", "wallpaper_blob.S",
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

result = subprocess.run(cmd, cwd=SRCDIR, capture_output=True, text=True)
if result.stdout:
    print("STDOUT:", result.stdout[:4000])
if result.stderr:
    print("STDERR:", result.stderr[-8000:])
print("RC:", result.returncode)

if result.returncode != 0 or not os.path.exists(OUT):
    print("BUILD FAILED")
    sys.exit(1)

with open(OUT, "rb") as fh:
    blob = fh.read()
print(f"BUILD SUCCESS: {OUT}")
print(f"Size: {len(blob)} bytes")
print(f"SHA256: {hashlib.sha256(blob).hexdigest()}")

if os.environ.get("GHOSTLOCK_SKIP_VERIFY") != "1":
    print()
    print("=== running _verify_build.py ===")
    v = subprocess.run([sys.executable, os.path.join(SRCDIR, "_verify_build.py")], cwd=SRCDIR)
    if v.returncode != 0:
        print("POST-BUILD VERIFICATION FAILED")
        sys.exit(v.returncode)
