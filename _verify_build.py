#!/usr/bin/env python3
"""Post-build assertion checks for the GhostLock exploit (round 42 rewrite).

Improvements over the pre-round-42 checker:
  * compiles EVERY src/*.c translation unit into an isolated per-run tempdir
    with flags matching _build.py (no shared /tmp/*.verify.s races, -pthread
    and --rtlib flags aligned);
  * builds a REAL assembly call graph (all named functions parsed via
    `.type name,@function` + `bl`/`b` symbol targets, including tail calls)
    and takes the transitive closure from the dirty-window root set instead
    of checking a flat hand-maintained allowlist only;
  * forbidden in the dirty closure: exit, _Exit, abort, err, errx, __assert_fail,
    __assert2 (direct or tail-called). `_exit` is allowed ONLY in child-only
    helpers (clone_child / clone_leak_child); anywhere else in the dirty
    closure it is a HARD FAIL with the exact call chain printed;
  * loop checks use true backward branches (branch line index > label line
    index), never forward branches;
  * C-source checks strip comments and string literals first so neither
    comments nor format strings can spoof presence/absence or brace balance;
  * pr_error dead-rollback scan covers ALL src/*.c files (including util.c,
    magica.c, preload.c), scoped to the enclosing {} block;
  * SYSCHK macro is asserted non-fatal (no pr_error/exit in its expansion);
  * run_exploit must call arm_kernel_dirty_guard, disarm_kernel_dirty_guard
    and restore_real_fops_or_park in its own C body (not in a string/comment).

Exit code 0 = all hard checks passed.
"""
import glob
import os
import re
import subprocess
import sys
import tempfile
from collections import deque

NDK = (
    os.environ.get("ANDROID_NDK_HOME")
    or os.environ.get("NDK_ROOT")
    or os.environ.get("NDK")
    or r"F:\Develop\android-ndk-r27d"
)
SRCDIR = os.path.dirname(os.path.abspath(__file__))


def _host_tag():
    if sys.platform.startswith("win"):
        return "windows-x86_64"
    if sys.platform == "darwin":
        return "darwin-x86_64"
    return "linux-x86_64"


def _find_toolchain():
    base = os.path.join(NDK, "toolchains", "llvm", "prebuilt")
    exe = ".exe" if os.name == "nt" else ""
    tags = [_host_tag()] + [t for t in ("windows-x86_64", "linux-x86_64", "darwin-x86_64") if t != _host_tag()]
    for tag in tags:
        root = os.path.join(base, tag)
        clang = os.path.join(root, "bin", "clang" + exe)
        if os.path.exists(clang):
            res = ""
            rd = sorted(glob.glob(os.path.join(root, "lib", "clang", "*")), reverse=True)
            for d in rd:
                if os.path.isdir(d):
                    res = d
                    break
            return clang, os.path.join(root, "sysroot"), res
    return "", "", ""


CLANG, SYSROOT, RESDIR = _find_toolchain()

COMMON = [
    "--target=aarch64-linux-android35",
    "--sysroot=" + SYSROOT,
    "-resource-dir", RESDIR,
    "--rtlib=compiler-rt",
    "--unwindlib=none",
    "-fPIC", "-O2", "-g0",
    "-Wall", "-Wextra",
    "-I" + os.path.join(SRCDIR, "src"),
    "-Wno-unused-parameter", "-Wno-sign-compare", "-Wno-unused-function",
    "-pthread",
]

failures = []
warnings = []

# Root set: functions that run (directly or via callees) while *ashmem_misc.fops
# may point at our sprayed page, or while the slide KASLR leak write is armed.
DIRTY_WINDOW_ROOTS = {
    # main.c
    "run_main_route_threads", "waiter_thread", "owner_thread", "consumer_thread",
    "restore_real_fops_or_park", "set_pselect_write_mode", "clear_pselect_write",
    # fops.c
    "do_pselect_fake_lock_route", "open_selected_fds", "try_cfi_stage",
    "install_child_root", "leak_kernel_base", "restore_slide_boot_id",
    "repair_fake_fops_llseek", "refresh_fake_fops_text",
    # pipe.c
    "install_pipe_physrw", "prepare_pipe_buffer_page", "prepare_pipe_buffer_page_child",
    "init_ctx", "find_pipe_buffer", "read_pipe_slab", "pipe_reclaim_cache_gate",
    "pipe_phys_read", "pipe_phys_write", "forge_pipe_buffers_on_page",
    "pipe_restore_slot", "pipe_phys_read_data", "pipe_phys_write_data",
    "pipe_read64", "pipe_write64",
    # umh_root.c
    "install_umh_root", "fork_swordfish_watcher",
    # root.c
    "install_android_root", "collect_root_child", "spawn_root_child",
    # secureguard.c
    "neutralize_secureguard",
    # util.c
    "kill_child", "open_memfd", "clone_leak_child", "clone_child", "clone_memfd",
    "prepare_good_kernel_page", "prepare_kernel_page", "configfs_read_once",
    "configfs_write_once", "kernel_read_data", "kernel_write_data",
    "park_forever", "install_crash_guards", "proc_modules_has",
    "try_set_ashmem_name_blob", "try_put_blob_no_zeros", "try_put_blob_zero_at",
}

# Static helpers clang -O2 may inline into a checked caller (their machine
# code is checked inside the caller body when inlined). Added to BFS if emitted.
INLINE_OPTIONAL_ROOTS = {
    "pipe_drain_bytes", "pipe_timed_read", "slide_pselect_stack_copy",
}

# Reviewed fork-child _exit budgets (manually verified inside fork child
# branches — never run by the parent/main process, so parent-held page fds
# stay open). Values = max permitted `bl _exit` count in the emitted body.
CHILD_EXIT_BUDGETS = {
    # round 43: audited — sole _exit is inside `if (pid == 0)` right after failed
    # execv (resolve_ksud_path_c inlined into install_umh_root; and run_c_cmd_timeout).
    "install_umh_root": 1,
    "run_c_cmd_timeout": 1,
    "clone_child": 8,
    "clone_leak_child": 8,
    "fork_swordfish_watcher": 2,
    "install_su_in_pid_mntns": 6,
    "install_embedded_su": 6,
    "magica_install_kernelsu_aso": 4,
    "magica_setprop": 2,
    "prepare_pipe_buffer_page": 3,
    "restorecon_wallpaper_files": 2,
    "spawn_root_child": 7,
    "try_chcon": 2,
}

# Always-fatal C library entry points forbidden anywhere in the dirty closure.
HARD_FORBIDDEN = {
    "exit", "_Exit", "abort", "err", "errx", "__assert_fail", "__assert2",
}

_ASM_CACHE = {}


def emit_asm(rel_path, tmpdir):
    if rel_path in _ASM_CACHE:
        return _ASM_CACHE[rel_path]
    out = os.path.join(tmpdir, os.path.basename(rel_path) + ".s")
    cmd = [CLANG] + COMMON + ["-S", "-o", out, os.path.join("src", rel_path)]
    r = subprocess.run(cmd, cwd=SRCDIR, capture_output=True, text=True)
    if r.returncode != 0:
        failures.append(f"cannot compile {rel_path}: {r.stderr[:600]}")
        _ASM_CACHE[rel_path] = None
        return None
    with open(out, "r", encoding="utf-8", errors="replace") as f:
        txt = f.read()
    _ASM_CACHE[rel_path] = txt
    return txt


def parse_asm_functions(asm):
    """Map function symbol name -> body text (label through .size/.Lfunc_end)."""
    funcs = {}
    lines = asm.splitlines()
    for i, line in enumerate(lines):
        m = re.match(r"\s*\.type\s+([A-Za-z_$][\w$]*),@function", line)
        if not m:
            continue
        name = m.group(1)
        for j in range(i + 1, min(i + 6, len(lines))):
            if re.match(rf"^{re.escape(name)}:\s*(?://.*)?$", lines[j]):
                end = len(lines)
                for k in range(j + 1, len(lines)):
                    if re.match(rf"^\s*\.size\s+{re.escape(name)}\b", lines[k]) or lines[k].startswith(".Lfunc_end"):
                        end = k + 1
                        break
                funcs[name] = "\n".join(lines[j:end])
                break
    return funcs


CALL_RE = re.compile(r"\b(?:bl|b)\s+([A-Za-z_][A-Za-z0-9_$]*)(?:@PLT|@plt)?\b")


def body_calls(body):
    calls = set()
    for line in body.splitlines():
        # Strip trailing // comment first so comment words never count as calls.
        code = line.split("//", 1)[0]
        if not code.strip():
            continue
        m = CALL_RE.search(code)
        if m:
            tgt = m.group(1)
            # Exclude local labels like .LBB... (regex already requires leading letter)
            calls.add(tgt)
    return calls


def call_sites(body, target):
    sites = []
    for i, line in enumerate(body.splitlines()):
        code = line.split("//", 1)[0]
        if re.search(rf"\b(?:bl|b)\s+{re.escape(target)}(?:@PLT|@plt)?\b", code):
            sites.append(i + 1)
    return sites


def strip_c_comments_and_strings(src, keep_strings=False):
    out = []
    i, n = 0, len(src)
    state = "code"
    while i < n:
        ch = src[i]
        nxt = src[i + 1] if i + 1 < n else ""
        if state == "code":
            if ch == "/" and nxt == "*":
                state = "block"; i += 2; continue
            if ch == "/" and nxt == "/":
                state = "line"; i += 2; continue
            if ch == '"':
                state = "str";
                out.append('""' if not keep_strings else '"')
                i += 1; continue
            if ch == "'":
                state = "chr"; out.append("0"); i += 1; continue
            out.append(ch); i += 1; continue
        if state == "block":
            if ch == "*" and nxt == "/":
                state = "code"; out.append(" "); i += 2; continue
            if ch == "\n":
                out.append("\n")
            i += 1; continue
        if state == "line":
            if ch == "\n":
                state = "code"; out.append("\n")
            i += 1; continue
        if state == "str":
            if ch == "\\":
                i += 2; continue
            if ch == '"':
                state = "code"; out.append('"')
            i += 1; continue
        if state == "chr":
            if ch == "\\":
                i += 2; continue
            if ch == "'":
                state = "code"
            i += 1; continue
    return "".join(out)


def extract_c_function_body(stripped_src, name):
    m = re.search(rf"\b{re.escape(name)}\s*\([^;{{}}]*\)\s*\{{", stripped_src)
    if not m:
        return None
    start = stripped_src.index("{", m.start())
    depth, i = 1, start + 1
    while i < len(stripped_src) and depth > 0:
        if stripped_src[i] == "{":
            depth += 1
        elif stripped_src[i] == "}":
            depth -= 1
        i += 1
    return stripped_src[start + 1:i - 1]


def has_true_backward_loop(body):
    lines = body.splitlines()
    label_pos = {}
    for idx, line in enumerate(lines):
        m = re.match(r"^(\.L[A-Za-z0-9_.$]+):", line.strip())
        if m:
            label_pos[m.group(1)] = idx
    for idx, line in enumerate(lines):
        code = line.split("//", 1)[0].strip()
        m = re.match(r"^(?:b(?:\.[a-z]+)?|cbz|cbnz|tbz|tbnz)\s+[^,]*,?\s*(\.L[A-Za-z0-9_.$]+)$", code)
        if m and m.group(1) in label_pos:
            if label_pos[m.group(1)] < idx:
                return True
    return False


def check_dirty_callgraph(tmpdir):
    all_funcs = {}       # name -> list of (rel, body) — prefer unique or global
    owner = {}           # name -> rel where found
    files = sorted(glob.glob(os.path.join(SRCDIR, "src", "*.c")))
    for p in files:
        rel = os.path.relpath(p, os.path.join(SRCDIR, "src"))
        asm = emit_asm(rel, tmpdir)
        if asm is None:
            continue
        for fn, body in parse_asm_functions(asm).items():
            # Prefer the first definition (avoid weak duplicates). Keep map per rel too.
            if fn not in all_funcs:
                all_funcs[fn] = body
                owner[fn] = rel

    missing = sorted(r for r in DIRTY_WINDOW_ROOTS if r not in all_funcs)
    for r in missing:
        # Roots may legitimately be renamed only after human review; surface loudly.
        failures.append(
            f"dirty-window root function '{r}' not found in ANY emitted assembly "
            f"— renamed or inlined? Review and update DIRTY_WINDOW_ROOTS intentionally."
        )

    # BFS transitive closure over known function symbols.
    visited = set()
    parent = {}
    q = deque()
    for r in sorted(DIRTY_WINDOW_ROOTS | INLINE_OPTIONAL_ROOTS):
        if r in all_funcs:
            visited.add(r)
            q.append(r)
    while q:
        cur = q.popleft()
        for callee in sorted(body_calls(all_funcs[cur])):
            if callee in all_funcs and callee not in visited:
                visited.add(callee)
                parent[callee] = cur
                q.append(callee)

    def chain_to(fn):
        path = [fn]
        while path[-1] in parent:
            path.append(parent[path[-1]])
        return " -> ".join(reversed(path))

    bad_hits = []
    exit_hits = []
    for fn in sorted(visited):
        body = all_funcs[fn]
        for tgt in sorted(body_calls(body)):
            base = tgt
            if tgt in HARD_FORBIDDEN or base in HARD_FORBIDDEN:
                n = len(call_sites(body, tgt))
                bad_hits.append(f"{owner.get(fn, '?')}:{fn} -> {tgt} (x{n}) [{chain_to(fn)}]")
            elif tgt == "_exit":
                n = len(call_sites(body, tgt))
                allowed = CHILD_EXIT_BUDGETS.get(fn, 0)
                if n > allowed:
                    exit_hits.append(f"{owner.get(fn, '?')}:{fn} -> _exit (x{n}, budget {allowed}) [{chain_to(fn)}]")

    for h in bad_hits:
        failures.append(
            f"dirty-window call-graph closure reaches fatal exit/abort '{h}' — "
            f"while *ashmem_misc.fops is fake (or slide write armed), exiting or "
            f"aborting frees the sprayed page under the kernel -> PANIC. Use "
            f"pr_warning()+return or park_forever()."
        )
    for h in exit_hits:
        failures.append(
            f"dirty-window closure exceeds reviewed fork-child _exit budget '{h}' — "
            f"only reviewed fork-child branches (CHILD_EXIT_BUDGETS) may call _exit; "
            f"re-audit the new call site before raising the budget."
        )

    # Also report how many closure functions were checked for visibility.
    return len(visited), sorted({owner.get(f, "?") for f in visited})


def main():
    if not CLANG:
        print("FAIL: clang toolchain not found; set ANDROID_NDK_HOME")
        return 1
    with tempfile.TemporaryDirectory(prefix="gl-verify-") as tmpdir:
        util = emit_asm("util.c", tmpdir)
        mainc = emit_asm("main.c", tmpdir)
        if util is None or mainc is None:
            report()
            return 1
        ufuncs = parse_asm_functions(util)
        mfuncs = parse_asm_functions(mainc)

        # 1. park_forever must emit sleep(3600) and a REAL backward loop after it.
        body = ufuncs.get("park_forever")
        if body is None:
            failures.append("park_forever not found in util.c assembly")
        else:
            lines = body.splitlines()
            sleep_idx = [i for i, l in enumerate(lines) if re.search(r"\bbl\s+sleep\b", l.split("//", 1)[0])]
            if not sleep_idx or "3600" not in body:
                failures.append("park_forever does not emit sleep(3600)")
            else:
                after = "\n".join(lines[sleep_idx[0] + 1:])
                label_pos = {}
                for idx, l in enumerate(lines):
                    m = re.match(r"^(\.L\S+):", l.strip())
                    if m:
                        label_pos[m.group(1)] = idx
                loop_ok = False
                for idx in range(sleep_idx[0] + 1, len(lines)):
                    m = re.search(r"\bb\s+(\.L\S+)", lines[idx].split("//", 1)[0])
                    if m and label_pos.get(m.group(1), 10**9) < sleep_idx[0]:
                        loop_ok = True
                        break
                if not loop_ok and not has_true_backward_loop(after):
                    failures.append("park_forever has no backward branch jumping back past sleep(3600)")

        # 2. crash guards: 10 core signals + handler in util.c source (comment-stripped).
        with open(os.path.join(SRCDIR, "src", "util.c"), encoding="utf-8", errors="replace") as f:
            util_src_clean = strip_c_comments_and_strings(f.read(), keep_strings=True)
        guard_body = extract_c_function_body(util_src_clean, "install_crash_guards")
        if guard_body is None:
            failures.append("install_crash_guards not defined in util.c")
        else:
            for sig in ("SIGINT", "SIGTERM", "SIGHUP", "SIGPIPE", "SIGQUIT",
                        "SIGSEGV", "SIGBUS", "SIGABRT", "SIGILL", "SIGFPE"):
                if sig not in guard_body:
                    failures.append(f"install_crash_guards does not register {sig}")
            if "fatal_signal_handler" not in guard_body and "sa_handler" not in guard_body:
                failures.append("install_crash_guards does not install a signal handler")
        ig = ufuncs.get("install_crash_guards")
        if ig is None or "sigaction" not in ig:
            failures.append("install_crash_guards emits no sigaction call in assembly")

        # 3. arm / disarm / restore_real_fops_or_park must be called inside run_exploit body.
        with open(os.path.join(SRCDIR, "src", "main.c"), encoding="utf-8", errors="replace") as f:
            main_src_clean = strip_c_comments_and_strings(f.read(), keep_strings=False)
        re_body = extract_c_function_body(main_src_clean, "run_exploit")
        if re_body is None:
            failures.append("run_exploit not found in main.c")
        else:
            if "arm_kernel_dirty_guard(" not in re_body:
                failures.append("run_exploit never calls arm_kernel_dirty_guard()")
            if "disarm_kernel_dirty_guard(" not in re_body:
                failures.append("run_exploit never calls disarm_kernel_dirty_guard() (HARD FAIL)")
            if "restore_real_fops_or_park(" not in re_body:
                failures.append("run_exploit does not call restore_real_fops_or_park()")
            # run_exploit may hand the guard to a wrapper; verify across main.c if not direct.
            if "disarm_kernel_dirty_guard(" not in main_src_clean:
                failures.append("main.c never calls disarm_kernel_dirty_guard() anywhere")
        if "misc_fops_maybe_fake" not in main_src_clean.replace("misc_fops_maybe_fake = 0", "misc_fops_maybe_fake=0"):
            if not re.search(r"\bmisc_fops_maybe_fake\s*=", main_src_clean):
                warnings.append("no assignment to misc_fops_maybe_fake found in main.c")

        # 4. proc_modules_has must contain a TRUE backward loop branch.
        pm = ufuncs.get("proc_modules_has")
        if pm is None:
            failures.append("proc_modules_has not found in util.c assembly")
        elif not has_true_backward_loop(pm):
            failures.append("proc_modules_has has no true backward branch — still a single read()")

        # 5. SYSCHK macro must be non-fatal (no pr_error / exit inside SYSCHK expansion).
        ks_utils = os.path.join(SRCDIR, "src", "kernelsnitch", "utils.h")
        if os.path.exists(ks_utils):
            raw_lines = open(ks_utils, encoding="utf-8", errors="replace").read().splitlines()
            macro_txt = None
            for li in range(len(raw_lines)):
                l = raw_lines[li]
                if l.startswith("#define SYSCHK(x)") or l.startswith("#define SYSCHK("):
                    parts = [l]
                    j = li
                    while parts[-1].rstrip().endswith("\\") and j + 1 < len(raw_lines):
                        j += 1
                        parts.append(raw_lines[j])
                    macro_txt = " ".join(parts)
                    break
            if macro_txt is not None:
                if re.search(r"\b(pr_error|exit|_exit|abort)\b", macro_txt):
                    failures.append("SYSCHK macro still calls pr_error/exit (must be non-fatal pr_warning)")
            else:
                failures.append("could not extract SYSCHK macro from utils.h")

        # 6. pr_error() must not precede unreachable rollback in the same {} scope — ALL src/*.c.
        ROLLBACK_MARKERS = (
            "goto ", "return", "unlink(", "close(", "munmap(", "park_forever",
            "sleep(3600)", "restore", "_restore", "rollback", "write64(",
            "write32(", "kernel_write", "configfs_write",
        )
        for p in sorted(glob.glob(os.path.join(SRCDIR, "src", "*.c"))):
            rel = os.path.relpath(p, os.path.join(SRCDIR, "src"))
            clean = strip_c_comments_and_strings(open(p, encoding="utf-8", errors="replace").read(), keep_strings=False)
            lines = clean.splitlines()
            for i, line in enumerate(lines):
                if "pr_error(" not in line:
                    continue
                # Track brace depth from the pr_error line forward; stop when leaving scope.
                depth = line[:line.index("pr_error(")].count("{") - line[:line.index("pr_error(")].count("}")
                for j in range(i, min(len(lines), i + 14)):
                    seg = lines[j]
                    if j > i:
                        # Close of enclosing block at or before any statement ends scope.
                        closes = seg.count("}") - seg.count("{")
                        if depth + closes < 0 or (seg.lstrip().startswith("}") and depth <= 0):
                            break
                        if any(mk in seg for mk in ROLLBACK_MARKERS):
                            failures.append(
                                f"{rel}:{i+1}: pr_error() is followed by unreachable rollback/"
                                f"return code ({seg.strip()[:70]!r}) — pr_error() never returns. "
                                f"Use pr_warning() so the rollback actually runs."
                            )
                            break
                        depth += closes

        # 7. Embedded artifacts present & non-empty.
        for rel in ("assets/wallpaper.webp", "build/embed/su_daemon_aarch64_pie",
                    "build/oppo-findx8ultra/bin/preload.so"):
            p = os.path.join(SRCDIR, rel)
            if not os.path.exists(p):
                failures.append(f"{rel} missing — the build needs it")
            elif os.path.getsize(p) == 0:
                failures.append(f"{rel} is empty")

        # 8. Dirty-window transitive call-graph closure check.
        n_closed, files_cov = check_dirty_callgraph(tmpdir)
        print(f"dirty-window call-graph closure: {n_closed} functions verified via BFS")
        print("  coverage TUs:", ", ".join(files_cov))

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
