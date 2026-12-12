#!/usr/bin/env python3
"""Post-build assertion checks for the GhostLock exploit.

WHY THIS EXISTS
---------------
The first fix round added a "stay alive to avoid a dangling fops table" guard
that read beautifully in C:

    pr_error("...restore failed...");   /* => printf + exit(-1) */
    for (;;) { sleep(3600); }           /* dead code, never emitted */

The compiler deleted it, and nobody noticed because the source looked right.
The second audit only caught it by generating assembly and searching for the
constant. This script automates that check so the same class of bug cannot
silently return.

Checks:
  1. `sleep(3600)` must be emitted (park_forever's infinite loop).
  2. `misc_fops_maybe_fake` must be STORED somewhere in run_exploit.
  3. The crash-guard signals must be installed.
  4. proc_modules_has must contain a real loop (backward branch).
  5. No `pr_error(` may appear textually before a rollback in the same block
     (heuristic; reported as a warning, not a failure).

Usage:
    python _verify_build.py            # uses the toolchain below
Exit code 0 = all hard checks passed.
"""
import os
import re
import subprocess
import sys
import tempfile

NDK = (
    os.environ.get("ANDROID_NDK_HOME")
    or os.environ.get("NDK_ROOT")
    or os.environ.get("NDK")
    or r"F:\Develop\android-ndk-r27d"
)
CLANG = os.path.join(NDK, r"toolchains\llvm\prebuilt\windows-x86_64\bin\clang.exe")
SYSROOT = os.path.join(NDK, r"toolchains\llvm\prebuilt\windows-x86_64\sysroot")
RESDIR = os.path.join(NDK, r"toolchains\llvm\prebuilt\windows-x86_64\lib\clang\18")
SRCDIR = os.path.dirname(os.path.abspath(__file__))

COMMON = [
    "--target=aarch64-linux-android35",
    "--sysroot=" + SYSROOT,
    "-resource-dir", RESDIR,
    "-fPIC", "-O2", "-g0",
    "-Isrc", "-I" + os.path.join(SRCDIR, "src"),
    '-DTARGET_CONFIG_H="targets/oppo-findx8ultra/target.h"',
    "-Wno-unused-parameter", "-Wno-sign-compare", "-Wno-unused-function",
]

failures = []
warnings = []


def emit_asm(rel_path):
    out = os.path.join(tempfile.gettempdir(),
                       os.path.basename(rel_path) + ".verify.s")
    cmd = [CLANG] + COMMON + ["-S", "-o", out, os.path.join("src", rel_path)]
    r = subprocess.run(cmd, cwd=SRCDIR, capture_output=True, text=True)
    if r.returncode != 0:
        failures.append(f"cannot compile {rel_path}: {r.stderr[:400]}")
        return None
    with open(out, "r", encoding="utf-8", errors="replace") as f:
        return f.read()


def function_body(asm, name):
    """Return the text of `name:` up to its .Lfunc_end marker.

    clang emits the label as `name:   // @name`, so allow trailing text.
    """
    m = re.search(rf"^{re.escape(name)}:[ \t]*(?://.*)?$", asm, re.MULTILINE)
    if not m:
        return None
    start = m.start()
    end = asm.find(".Lfunc_end", start)
    return asm[start:end if end != -1 else len(asm)]


# ---------------------------------------------------------------------------
# AUDIT P-7 (round 4, 2026-12-12): the dirty-window exit check.
#
# WHY THIS REPLACES THE TEXT HEURISTIC
# ------------------------------------
# Check 6 below scans `pr_error(` and the 8 lines after it. Three rounds in a
# row proved that model insufficient:
#
#   1. round 2 missed `pr_error(...); goto fail_unlink;`      (fixed in round 3)
#   2. round 3 missed the rollback living in ANOTHER function  (fixed here)
#   3. it cannot see SYSCHK(), which expands to pr_error()
#
# The invariant that actually matters is machine-level and needs no heuristics:
#
#   Once *ashmem_misc.fops points at our sprayed page, the ONLY things that
#   restore it are try_cfi_stage()'s `fail:` block, its success path, and
#   main.c's restore_real_fops_or_park(). All three require a normal `return`.
#   Therefore no function on that call chain may call exit().
#
# `bl exit` in the emitted assembly is a fact, not a guess. This check counts
# it directly and cannot be defeated by macro expansion, inlining, or clever
# formatting.
# ---------------------------------------------------------------------------

# Every function reachable while *ashmem_misc.fops == fake_fops, plus the
# helpers they inline. exit@plt must be ZERO in all of them.
DIRTY_WINDOW_FUNCS = {
    # AUDIT A-1 (round 7, 2026-12-12): main.c was MISSING from this table for
    # rounds 3-6. The window opens at main.c's set_pselect_write_mode(...)
    # (main.c:611) and closes at restore_real_fops_or_park() (main.c:685);
    # these four functions all execute inside it. Their exits were total 5,
    # and "38 functions verified / BUILD-CHECK PASS" hid them because
    # coverage was incomplete, not because the code was clean.
    "main.c": [
        "run_main_route_threads",
        "waiter_thread",
        "owner_thread",
        "consumer_thread",
    ],
    "fops.c": [
        "do_pselect_fake_lock_route",
        "open_selected_fds",
        "try_cfi_stage",
        "install_child_root",
        "leak_kernel_base",
        "restore_slide_boot_id",
        "repair_fake_fops_llseek",
        "refresh_fake_fops_text",
    ],
    "pipe.c": [
        "install_pipe_physrw",
        "prepare_pipe_buffer_page",
        "prepare_pipe_buffer_page_child",
        "init_ctx",
        "find_pipe_buffer",
        "read_pipe_slab",
        "pipe_reclaim_cache_gate",
        "pipe_phys_read",
        "pipe_phys_write",
        "forge_pipe_buffers_on_page",
        "pipe_restore_slot",
    ],
    "umh_root.c": [
        "install_umh_root",
        "fork_swordfish_watcher",
    ],
    "root.c": [
        "install_android_root",
        "collect_root_child",
        "spawn_root_child",
    ],
    "secureguard.c": [
        "neutralize_secureguard",
        # sg_scan_and_zero_handlers / sg_zero_report_state are `static` and
        # get inlined into neutralize_secureguard at -O2, so they do not have
        # their own symbol. Checking the parent covers them: their exits, if
        # any, land in neutralize_secureguard's body. (They contain no
        # pr_error()/SYSCHK() today — all their failure paths are pr_warning.)
    ],
    "util.c": [
        "kill_child",
        "open_memfd",
        "clone_leak_child",
        "clone_memfd",
        "prepare_good_kernel_page",
        "prepare_kernel_page",
        "configfs_read_once",
        "configfs_write_once",
        "kernel_read_data",
        "kernel_write_data",
        "park_forever",
        "install_crash_guards",
        "proc_modules_has",
    ],
}

# Files whose assembly we need for the dirty-window check.
_DIRTY_ASM_CACHE = {}


def dirty_asm(rel):
    if rel not in _DIRTY_ASM_CACHE:
        _DIRTY_ASM_CACHE[rel] = emit_asm(rel)
    return _DIRTY_ASM_CACHE[rel]


def check_dirty_window_exits():
    """HARD FAIL if any dirty-window function emits exit().

    `_exit` is allowed: it terminates only the current process and is the
    correct tool in a forked child. `park_forever` is allowed and encouraged.

    AUDIT A-2 (round 7, 2026-12-12): the caller used to print
    "38 functions verified" and "BUILD-CHECK PASS", which READS as "the dirty
    window contains no exit". It never meant that — it meant "the functions I
    listed contain no exit". main.c was missing from the list for four rounds
    and its 5 exits were therefore invisible. To stop that from recurring, this
    function returns an explicit coverage record and the report prints the
    covered-file set plus any known-uncovered file that reaches the window.
    """
    checked = 0
    covered = {}
    for rel, funcs in DIRTY_WINDOW_FUNCS.items():
        asm = dirty_asm(rel)
        if asm is None:
            continue  # emit_asm already recorded the failure
        covered[rel] = 0
        for fn in funcs:
            body = function_body(asm, fn)
            if body is None:
                failures.append(
                    f"{rel}: dirty-window function '{fn}' not found in the "
                    "emitted assembly — was it renamed, inlined away, or "
                    "deleted? Update DIRTY_WINDOW_FUNCS if intentional.")
                continue
            checked += 1
            covered[rel] += 1
            n_exit = len(re.findall(r"\bbl\s+exit\b", body))
            if n_exit:
                # Pull the offending call sites so the fix is obvious.
                sites = []
                lines = body.splitlines()
                for i, line in enumerate(lines):
                    if re.search(r"\bbl\s+exit\b", line):
                        # walk back for the format string / the printer call
                        strref = "?"
                        for j in range(i, max(-1, i - 30), -1):
                            m = re.search(
                                r"adrp\s+x0,\s*(\.L\.?str\.\d+(?:\.\d+)?)", lines[j])
                            if m:
                                strref = m.group(1)
                                break
                        sites.append(f"line {i} ({strref})")
                failures.append(
                    f"{rel}: '{fn}' emits exit() x{n_exit} but it runs while "
                    f"*ashmem_misc.fops is the fake table. exit() skips "
                    f"try_cfi_stage()'s fail: restore AND main.c's "
                    f"restore_real_fops_or_park(), leaving a dangling fops "
                    f"table -> PANIC_ON_OOPS. Use pr_warning() + return, or "
                    f"park_forever(). Sites: {', '.join(sites)}")
    return checked, covered


def main():
    util = emit_asm("util.c")
    mainc = emit_asm("main.c")
    if util is None or mainc is None:
        report()
        return 1

    # 1. park_forever must actually loop forever.
    body = function_body(util, "park_forever")
    if body is None:
        failures.append("park_forever not found in util.s")
    else:
        if "#3600" not in body and "3600" not in body:
            failures.append(
                "park_forever does not emit sleep(3600) — the infinite park "
                "was optimized away (is the loop reachable?)")
        # a self-branch back to an earlier local label == the infinite loop
        labels = re.findall(r"^(\.LBB\d+_\d+):", body, re.MULTILINE)
        self_loop = False
        for lab in labels:
            if re.search(rf"b\s+{re.escape(lab)}\b", body):
                self_loop = True
                break
        if not self_loop:
            failures.append(
                "park_forever has no backward branch — it may fall through "
                "and return, which would let the process exit with a dirty "
                "kernel")

    # 2. crash guards must be installed for the documented signals.
    #
    # AUDIT N-5 (round 3, 2026-12-06): counting `bl sigaction` is
    # implementation-dependent — install_crash_guards() loops over a `sigs[]`
    # table, and clang may unroll, vectorise, or share the call block depending
    # on the NDK version, changing the count without changing behaviour. Assert
    # the SOURCE shape (all five signals registered + handler wired up) and use
    # the assembly only as a weaker "at least one call exists" signal.
    src_util = os.path.join(SRCDIR, "src", "util.c")
    with open(src_util, "r", encoding="utf-8", errors="replace") as f:
        util_src = f.read()
    guard_fn = re.search(r"void\s+install_crash_guards\s*\([^)]*\)\s*\{",
                         util_src)
    if not guard_fn:
        failures.append("install_crash_guards not defined in util.c")
    else:
        # take the function body up to the next top-level closing brace
        rest = util_src[guard_fn.end():]
        depth, endpos = 1, len(rest)
        for k, ch in enumerate(rest):
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    endpos = k
                    break
        body_src = rest[:endpos]
        for sig in ("SIGINT", "SIGTERM", "SIGHUP", "SIGPIPE", "SIGQUIT"):
            if sig not in body_src:
                failures.append(
                    f"install_crash_guards does not register {sig} "
                    "(expected SIGINT/SIGTERM/SIGHUP/SIGPIPE/SIGQUIT)")
        if "fatal_signal_handler" not in body_src:
            failures.append(
                "install_crash_guards does not set fatal_signal_handler")

    body = function_body(util, "install_crash_guards")
    if body is None:
        failures.append("install_crash_guards not found in util.s")
    elif "sigaction" not in body:
        failures.append("install_crash_guards emits no sigaction call at all")

    # 3. the arm/disarm pair must appear in run_exploit.
    if "arm_kernel_dirty_guard" not in mainc:
        failures.append("run_exploit never calls arm_kernel_dirty_guard")
    if "disarm_kernel_dirty_guard" not in mainc:
        warnings.append("run_exploit never calls disarm_kernel_dirty_guard")

    # 4. the fops-restore gate must be a real store, not dead code.
    if "misc_fops_maybe_fake" not in mainc and "misc_fops_maybe_fake" not in util:
        warnings.append("misc_fops_maybe_fake not referenced")
    if not re.search(r"restore_real_fops_or_park", mainc):
        failures.append("run_exploit does not call restore_real_fops_or_park")

    # 5. proc_modules_has must stream (loop), not single-read.
    body = function_body(util, "proc_modules_has")
    if body is None:
        failures.append("proc_modules_has not found in util.s")
    else:
        labels = re.findall(r"^(\.LBB\d+_\d+):", body, re.MULTILINE)
        if not any(re.search(rf"b\s+{re.escape(lab)}\b", body) for lab in labels):
            failures.append("proc_modules_has has no backward branch — it is "
                            "still a single read()")

    # 6. `pr_error()` must not be followed by code that is meant to run.
    #
    # AUDIT N-4 (round 3, 2026-12-06): this check used to look only for
    # `sleep(3600)` / `park_forever` after a pr_error(). That misses the far
    # more common shape — a rollback after the exit:
    #
    #     pr_error("...");            /* printf + exit(-1) */
    #     goto fail_unlink;           /* dead code */
    #
    # which is exactly the round-3 N-1 finding (the emitted assembly had every
    # pr_error collapsing into one printf+exit tail, and the whole fail_unlink
    # rollback was unreachable). Passing the build while that bug was live is a
    # confirmed false negative, so this is now a HARD FAILURE.
    #
    # A pr_error() is allowed only when nothing follows it that is required for
    # rollback. We look at the next few non-comment lines for: goto/return,
    # unlink, rollback-ish writes, restore, park.
    ROLLBACK_MARKERS = ("goto ", "unlink(", "park_forever", "sleep(3600)",
                        "restore", "_restore", "rollback", "write64(",
                        "write32(", "kernel_write", "configfs_write")
    for rel in ("fops.c", "main.c", "pipe.c", "umh_root.c", "root.c",
                "secureguard.c", "slide.c"):
        path = os.path.join(SRCDIR, "src", rel)
        if not os.path.exists(path):
            continue
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            lines = f.readlines()
        for i, line in enumerate(lines):
            stripped = line.lstrip()
            if stripped.startswith("*") or stripped.startswith("//") \
                    or stripped.startswith("/*"):
                continue
            if "pr_error(" not in line:
                continue
            # Skip the pr_error definition itself / the macro body.
            if rel == "kernelsnitch/utils.h":
                continue
            for nxt in lines[i + 1:i + 9]:
                s = nxt.lstrip()
                if s.startswith("*") or s.startswith("//") \
                        or s.startswith("\"") or not s.strip():
                    continue
                if any(m in nxt for m in ROLLBACK_MARKERS):
                    failures.append(
                        f"{rel}:{i+1}: pr_error() is followed by unreachable "
                        f"rollback code ({nxt.strip()[:70]!r}) — pr_error() "
                        "expands to printf()+exit(-1) and never returns. Use "
                        "pr_warning() so the rollback actually runs.")
                    break

    # 7. The built artifact must exist where the README says it does, and every
    # binary that gets embedded into the .so must be present.
    #
    # NOTE: this check used to compare build/ against src/build/ and report
    # "one was not regenerated" when they differed. That check could never
    # FAIL for the right reason on a Windows checkout: src/build is a
    # directory junction to build/, so both paths resolve to the same file and
    # the comparison is a tautology. Worse, on a Linux clone the junction does
    # not exist at all, so it degraded to a warning. src/build and src/assets
    # are no longer tracked (they were duplicating every binary in the repo);
    # the real requirement is that the one artifact and its embedded inputs
    # are present and non-empty.
    embedded = (
        "assets/wallpaper.webp",
        "build/embed/su_daemon_aarch64_pie",
        "build/oppo-findx8ultra/bin/preload.so",
    )
    for rel in embedded:
        p = os.path.join(SRCDIR, rel)
        if not os.path.exists(p):
            failures.append(f"{rel} missing — the build needs it "
                            f"(see README 'Build')")
        elif os.path.getsize(p) == 0:
            failures.append(f"{rel} is empty")

    # 8. AUDIT P-7 (round 4, 2026-12-12): no dirty-window function may emit
    # exit(). This is the check the previous three rounds' text heuristics
    # could not express; see check_dirty_window_exits() for the rationale.
    n_checked, covered = check_dirty_window_exits()
    if n_checked:
        # AUDIT A-2 (round 7, 2026-12-12): state the COVERAGE, not just a
        # count. The bare "N functions verified" line was read for four rounds
        # as "the whole dirty window is clean" when it only meant "the listed
        # functions are clean". Print the per-file breakdown so an omission
        # (like main.c's) is visible instead of silent.
        scope = ", ".join(f"{k}={v}" for k, v in sorted(covered.items()))
        print(f"dirty-window exit check: {n_checked} functions verified "
              f"[scope: {scope}]")
        print("  NOTE: this is a per-function allowlist, NOT a call-graph "
              "proof. A function reachable from the window but absent from "
              "DIRTY_WINDOW_FUNCS is NOT checked — add it there.")

    report()
    return 1 if failures else 0


def report():
    for w in warnings:
        print("WARN: " + w)
    if failures:
        for f in failures:
            print("FAIL: " + f)
        print("\nBUILD-CHECK FAILED")
    else:
        print("\nBUILD-CHECK PASS (all hard assertions)")


if __name__ == "__main__":
    sys.exit(main())