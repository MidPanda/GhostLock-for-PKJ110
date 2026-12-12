# GhostLock for PKJ110

English | [中文](README_CN.md)

CVE-2026-43499 exploit for the OPPO Find X8 Ultra — a `pselect` + rtmutex
use-after-free turned into a full kernel read/write primitive and then into
temporary root.

| | |
|---|---|
| Device | OPPO Find X8 Ultra (PKJ110) |
| SoC | Snapdragon 8 Elite (SM8750) |
| Kernel | `6.6.89-android15-8-gf4dc45704e54-abogki446052083-4k` |
| Firmware | `PKJ110_16.0.3.500(CN01)` |
| Android | 16 (API 36) |
| KernelSU | v3.3.2 (versionCode `32767`) |

Verified on the kernel and firmware above. The offsets in `src/targets/` are all
kernel-image-relative (`KIMAGE_TEXT_BASE + offset`), so in principle any device
running the **same kernel build** can use them unchanged — the device model is
not a parameter in the chain. What *is* vendor-coupled is the environment
around the kernel: the secureguard/`oplus` hook neutralization (5/7) and the
Swordfish mitigation props are ColorOS-specific, and the UMH root stage assumes
this init/userspace layout. On a different vendor's build those stages would
need work even with an identical kernel; on the same vendor's build with a
different kernel sublevel, the offsets would need recomputing. Porting to a
different device is therefore a `src/targets/` redo only if the kernel differs.

> **Status:** the success path is hardware-verified (chain returns 0, kernel
> reports `32767`, `su` yields `u:r:ksu:s0`). The injected-failure paths are
> verified statically only — see [Known limitations](#known-limitations).

## Exploit chain

```
1/7 KASLR leak      pselect + boot_id (nfnetlink logger pointer)
2/7 kernel page     skb spray, fake waiter/task/fops page
3/7 FOPS hijack     PI-walk stack left-write: *ashmem_misc.fops = fake_fops
4/7 CFI verify      open ashmem through fake fops; restore misc.fops;
                    repair boot_id / loggers[1] render slot
 ├ 5/7 pipe phys-RW splice/page_cache read-write of physmap/slab
 ├ 6/7 secureguard  zero oplus_secure_guard_new kprobe handlers
 └ 7/7 UMH root     fake work_struct → system_unbound_wq; kernel forks
                    the root script (no setuid/setenforce syscall)
                    fallback: cred patch
                    then: Swordfish watcher clears mitigation props
```

UMH has been reliable on this device, so the cred-patch fallback is mostly
untested.

## Requirements

- **The same kernel build** as above (the offsets are kernel-image-relative).
  Other devices running the same kernel build should work in principle; the
  vendor-specific stages (secureguard hooks, Swordfish props) need a ColorOS
  userspace. A different kernel needs the `src/targets/` offsets recomputed —
  see item 6 under [Known limitations](#known-limitations).
- ADB access to the device.
- For building: NDK r27d or newer (clang 18, `aarch64-linux-android35`).
- For root: the KernelSU v3.3.2 LKM + `ksud` (see [KernelSU](#kernelsu)).
  They are **not** in this repo.
- A locked bootloader is assumed and supported. Nothing here writes to a
  persistent partition, and root does not survive a reboot by design.

## Build

The NDK location is read from the environment, so the scripts are not tied to
one machine:

```bash
export ANDROID_NDK_HOME=/path/to/android-ndk-r27d   # or NDK_ROOT / NDK

_rebuild.bat          # Windows
python _build.py      # cross-platform
```

`_build_once.bat` is a thin alias for `_rebuild.bat`.

Output: `build/oppo-findx8ultra/bin/preload.so`

Verify the build before trusting it:

```bash
python _verify_build.py     # exit 0 = BUILD-CHECK PASS
```

This checks, among other things, that no `exit()` survives inside the kernel
dirty window — the bug class that turned a failed run into a damaged
`boot_id`. Current output:

```
dirty-window exit check: 42 functions verified
  [scope: fops.c=8, main.c=4, pipe.c=11, root.c=3, secureguard.c=1,
          umh_root.c=2, util.c=13]
BUILD-CHECK PASS (all hard assertions)
```

The shipped binary is reproducible from this commit:

| | |
|---|---|
| Size | 256064 bytes |
| SHA256 | `36d7b2e555f4c9512d26f5a06fb6042c7b1b310b2329fbe804db92705f9c5b92` |
| Compiler | clang 18.0.4 (NDK r27d), `-O2 -g0 -Wall -Wextra`, zero warnings |

Host-side unit tests for the kallsyms line-stream parser:

```bash
pwsh -File tests/magica-line-stream/run-harness.ps1
```

It extracts the parser slice verbatim from `src/magica.c` (and asserts it
really is a substring of production source), then builds a negative control
with the known defects reverted and fails if that control ever passes.

## Usage

### 1. Push the payload

```bash
adb push build/oppo-findx8ultra/bin/preload.so /data/local/tmp/gl-aso.so
adb push tools/start.sh                          /data/local/tmp/start.sh
```

### 2. Wait after boot

The exploit is significantly more reliable when the system has settled. Wait
**at least 3 minutes** after a reboot before running it. Running immediately
after boot raises the failure rate.

### 3. Run

```bash
adb shell
cd /data/local/tmp && sh start.sh 1
```

`start.sh 1` is the no-reboot PRELOAD chain. `sh start.sh` with no argument
shows an interactive menu.

### 4. Read the verdict before touching anything

`start.sh` snapshots `/proc/sys/kernel/random/boot_id` before the run and
re-checks it afterwards:

```
[*] boot_id snapshot BEFORE: [a0afc14a-8334-4da8-b561-2ef9efad363f]
...
[*] boot_id OK [a0afc14a-8334-4da8-b561-2ef9efad363f]
```

If instead you see `boot_id POLLUTED or MALFORMED`, **do not delete `su` or
`ksud` yet** — repair needs a live root session. See
[Cleanup](#5-cleanup-mandatory-order).

### 5. Cleanup (mandatory order)

Root is temporary. To leave the device clean, do these **in this order** — the
order is not optional:

```bash
# (a) restore the mitigation props while root is still live
su -c 'setprop persist.sys.swordfish.launchapp.enable 1; \
       setprop persist.sys.swordfish.installapp.enable 1'

# (b) verify boot_id is healthy
adb shell cat /proc/sys/kernel/random/boot_id

# (c) only now remove the KernelSU userspace
su -c 'rm -f /data/adb/ksud /system/bin/su /data/adb/ksu/bin/{bootctl,busybox,resetprop}'
```

Then **reboot**. The reboot drops `kernelsu.ko` from memory and the zeroed
secureguard hooks together, and regenerates `boot_id`.

Deleting `su`/`ksud` *before* step (b) is how a device gets stranded: once
they are gone, there is no arb-write left and a reboot is the only recovery.

Do **not** `rmmod kernelsu` — that panics.

### Manual invocation

`start.sh` is a convenience wrapper; the payload can be run directly:

```bash
cd /data/local/tmp
GHOSTLOCK_MAGICA=1 LD_PRELOAD=./gl-aso.so timeout 115 /system/bin/true
```

Without `DEBUG=1` it prints only the per-step markers and the final verdict.
With `DEBUG=1` it prints the full diagnostic log.

Success looks like:

```
【7/7 获取ROOT】成功
```

after which:

```bash
su -c id     # uid=0(root) context=u:r:ksu:s0
```

### Exit codes

`0` means the selected mode succeeded, non-zero means it did not. The concrete
non-zero values differ per debug mode (for example `KERNELSNITCH_ONLY`
returns `4` for a failed leak and `2` for an unexpected address class), so
treat any non-zero as "did not work" rather than decoding specific numbers.
**Never infer kernel state from the exit code alone** — check
`/proc/modules` and `su -c true`. A bare `EXIT=0` from `ksud late-load` is
known to happen while the module is *not* loaded.

### Environment variables

The common ones:

| Variable | Effect |
|---|---|
| `GHOSTLOCK_MAGICA=1` | Enable the KernelSU load stages in the root child (required for root). |
| `DEBUG=1` | Verbose per-step diagnostics instead of markers only. |
| `GHOSTLOCK_MAGICA_MODULE` | Path to the `.ko` for the direct `init_module` path. |
| `KSU_KMI` | Override the KMI for vermagic repair (default `android15-6.6`). |
| `GHOSTLOCK_KEEP_MODULE=1` | Keep the `.ko` file instead of unlinking it. |
| `GHOSTLOCK_MAGICA_ADB=1` | Set adb-root props (default off). |
| `GHOSTLOCK_EMBED_SU=1` | Install the embedded `su` (default off). |
| `GHOSTLOCK_WALLPAPER=1` | Set the wallpaper (default off). |
| `GHOSTLOCK_NO_UMH=1` | Skip UMH root, force the cred-patch path. |
| `GHOSTLOCK_NO_SECUREGUARD=1` | Skip the secureguard neutralization. |
| `GHOSTLOCK_NO_SWORDFISH=1` | Skip the Swordfish watcher. |
| `GHOSTLOCK_KEEP_ENFORCING=1` | Leave SELinux enforcing. |
| `GHOSTLOCK_KEEP_ADB_ROOT=1` | Do not undo the adb-root props afterwards. |
| `GHOSTLOCK_KILL_ADBD=1` | Kill `adbd` during the load. |
| `GHOSTLOCK_FOPS_MAX_ATTEMPTS` | Override the PI-route attempt count (default 24). |
| `GHOSTLOCK_FOPS_SKIP_CFI=1` | Skip the CFI verification stage. |

Leak/diagnostic modes that never touch root:

| Variable | Effect |
|---|---|
| `GHOSTLOCK_SLIDE_ONLY=1` | Run only the KASLR leak / boot_id writeback. |
| `GHOSTLOCK_BOOT_ID_LEAK_ONLY=1` | Print the leaked kernel pointer from `boot_id` only. |
| `GHOSTLOCK_KERNELSNITCH_ONLY=1` | Side-channel mm/pipe page leak only. |
| `GHOSTLOCK_FOPS_PI_ONLY=1` | Stop after the PI stack left-write. |
| `GHOSTLOCK_FOPS_DRYRUN=1` | Prepare the page but do not perform the store. |
| `GHOSTLOCK_SG_DRYRUN=1` | Show what secureguard neutralization would zero. |
| `GHOSTLOCK_FORCE_KASLR_BASE=0x…` | Force `_stext` (same-boot oracle only). |
| `GHOSTLOCK_ASSUME_SLIDE0=1` | Assume slide 0 for the FOPS route. |
| `GHOSTLOCK_SLIDE_PARENT` | Select the parent node for the GhostLock write. |
| `GHOSTLOCK_FOPS_PI_TARGET` | Select the PI write target (`bootid` / `fops` / `misc`). |
| `PSELECT_ROUTE_DELAY_USEC`, `GHOSTLOCK_CUSTOM_DELAY`, `SLIDE_CONSUME_USLEEP` | Timing overrides for the route/consumer threads. |

> `GHOSTLOCK_FORCE_KASLR_BASE` is a same-boot oracle: a base leaked before a
> reboot is worthless afterwards. Do not reuse one across a reboot.

## KernelSU

The Magica load path in `src/magica.c` is aligned with upstream
[KernelSU](https://github.com/tiann/KernelSU) v3.3.2 (`ksud late-load`,
`init_module` + vermagic repair). The v3.3.2 module is built for
`android15-6.6` but a different sublevel than this device, so the loader
repairs the vermagic on the fly.

`kernelsu.ko` / `ksud` are not part of this repo — grab them from the
KernelSU v3.3.2 release:

| Asset | Size | SHA256 |
|---|---|---|
| `lkm-aarch64-android15-6.6_kernelsu.ko` | 387560 | `37f33047c4574ecf376757897a1abc043bc1525344c259b5b865d37c7e2accb3` |
| `ksud-aarch64-linux-android` | 6976520 | `6f8bea8ebd31517fa78b0f49855d2eec1505d4bc9891fc1e565d760a3d12833c` |

The **manager APK must also be v3.3.2 (`versionCode=32767`)**. `ksud late-load`
loads the module embedded in the manager's own `libksud.so`, so the APK
version governs what lands in the kernel; downgrading the standalone artifacts
without downgrading the APK has no effect.

Two ways to load it:

1. **ksud late-load** (what the UMH root script does): put `ksud` somewhere on
   the device and let the script exec
   `ksud late-load --package-name me.weishu.kernelsu --allow-shell`.
2. **direct in-memory load** (fallback): push the `.ko` to
   `/data/local/tmp/kernelsu.ko` and let `magica.c` call `init_module` itself
   (`GHOSTLOCK_MAGICA_MODULE` overrides the path, `KSU_KMI` overrides the KMI).

Verify the loaded version three independent ways, because the reported number
is easy to fake:

```bash
ksud debug version            # Kernel Version: 32767
ls -l /system/bin/su          # 5427408 B == v3.3.2 libksud.so
dumpsys package me.weishu.kernelsu | grep versionCode   # 32767
```

See [docs/ksu-artifacts.md](docs/ksu-artifacts.md) and
[docs/ksu-sync-v3.3.2.md](docs/ksu-sync-v3.3.2.md) for provenance, the UAPI
5 → 7 analysis, and rollback steps.

## Layout

```
src/main.c            exploit entry, step chain, verdicts
src/slide.c           KASLR leak (pselect / boot_id)
src/fops.c            FOPS hijack, CFI stage, child-root install
src/pipe.c            pipe-based physical read/write
src/secureguard.c     oplus_secure_guard_new neutralization
src/umh_root.c        UMH root injection + Swordfish watcher
src/root.c            fallback cred-patch + magica stages
src/magica.c          KernelSU load / props / soft reboot
src/preload.c         LD_PRELOAD constructor
src/targets/          device-specific offsets (PKJ110)
src/kernelsnitch/     leak primitives (from upstream)
build/                prebuilt artifacts
docs/                 KernelSU provenance + sync notes
tools/start.sh        on-device launcher + boot_id health gate
tests/                host-side unit harnesses (parser/stream logic)
```

## Known limitations

These are real, current, and not fixed. They are listed so nobody assumes
more robustness than exists.

1. **Slide-stage success rate is unmeasured.** Observed runs include both
   successes and failures; no N≥10 statistic exists. Every other claim about
   reliability is therefore provisional. Waiting ≥3 minutes after boot helps,
   but how much is also unmeasured.

2. **A slide failure can still pollute `boot_id` with no in-process repair.**
   This is a capability boundary, not an oversight. Repair needs
   `configfs_write_once()`, which only works once `*ashmem_misc.fops` has been
   hijacked — and that happens downstream of slide. A failed slide therefore
   cannot call it. What *was* fixed is that the failure is now **reported**
   (with a REBOOT instruction) instead of the process dying silently while
   apps crash. The causal chain `slide fails → boot_id dirty` still exists;
   `tools/start.sh` detects it and preserves the pre-run snapshot.

   *Measured on 2026-12-12:* on a boot where slide fails
   (`requeue rc=-1 errno=35`), the pre-fix binary corrupted `boot_id` and
   crashed 9 apps, while the fixed binary left it intact with 0 crashes on the
   same path. So the hardening removes the *downstream* damage but not the
   slide-stage capability boundary itself.

3. **`SLIDE_MAX_ATTEMPTS = 20` still does not fit the 115 s timeout.** Measured:
   only ~3 attempts complete before the run is killed, so the remaining 17 are
   dead budget. This is a wall-clock problem, not a constant-tuning problem —
   each attempt can consume a 60 s parent timeout while the whole run has 115 s
   that must also fit a 90 s route wait. Fixing it needs a deadline shared
   between the attempt ladder and the launcher, plus a success-rate
   measurement to know what to spend the budget on. Left alone deliberately.

4. **Failure paths of the hardening work still have little runtime evidence.**
   The `pr_error → pr_warning` conversions and the route-thread handshake fixes
   are verified statically (42 functions, zero `exit()` in the dirty window, the
   `bl pthread_join` count confirmed in the disassembly). They cannot be forced
   to execute on hardware — `pthread_create`/`fork` `EAGAIN` cannot be induced
   on demand. Static verification is not runtime verification.

   *Update 2026-12-12:* two of these paths did get exercised for real, and both
   were informative. The new "consumer-active" dirty marking never fired (slide
   never reaches that stage on the current boot), but the new UMH verdict check
   fired on a **successful** root run and correctly reported that the script had
   written no `RESULT` line — proving the old success message was a weak signal.
   The new `SLIDE_GO_TICKS` bound also proved itself by first exposing a
   regression of mine before being corrected.

5. **Cred-patch fallback is essentially untested.** UMH has worked every time
   on this device, so the fallback has barely run.

6. **Only one build has actually been run.** The chain has been executed on the
   kernel/firmware listed above and nowhere else. This is a statement about
   *evidence*, not about a hard limit: the offsets are kernel-image-relative, so
   another device on the same kernel build should in principle work unchanged,
   and one on a different kernel should work after recomputing `src/targets/`.
   That is an expectation from the code structure, **not a verified claim** —
   nobody has run it on a second device. Two things would need attention first
   on a non-ColorOS build: the `oplus` secureguard hook scan (5/7) looks for
   vendor symbols and degrades gracefully but does nothing useful, and the
   Swordfish prop clearing is OPPO-specific.

7. **Slide-stage boot_id self-repair remains future work.** The only
   plausible route is making the GhostLock constrained write able to write an
   attacker-chosen arbitrary pointer into `render_slot`; whether it can has
   not been established.

8. **On the 2026-12-12 validation boot, slide never succeeded.** Every attempt
   logged `slide child requeue rc=-1 errno=35` with `calls=0` and
   `last_sched_ret=-1`, i.e. the consumer never issued its `sched_setattr` and
   the PI walk never happened. This is **not** a regression from the audit fixes
   — the pre-fix baseline binary fails identically on the same boot, and root
   was still obtained on the run where the FOPS route engaged, so the route
   ladder is what currently carries the exploit. Whether this is boot-dependent
   (the kernel's rtmutex state after a long uptime) or a permanent change on
   this firmware is not established, and there is no N≥10 measurement.
   **Consequence: do not read "root obtained" as "slide works"** — on that boot
   they were independent.

## Changelog

### Unreleased (2026-12-12 security re-audit, fixes verified on device)

A full pre-push audit of every source file found two critical defects in the
"kernel left pointing at freed memory" class, plus several high/medium issues.
All were fixed and re-verified on hardware. The decisive test was a
differential one: the old binary and the new one were run back-to-back on the
same freshly-rebooted device on the *same* failing slide path. The old binary
corrupted `boot_id` (`00000000-0000-0000-e894-222a80ffffff`, no self-heal) and
crashed 9 apps; the new binary left `boot_id` intact with 0 crashes, and on a
run where the FOPS route engaged it still obtained root (`uid=0`,
`context=u:r:ksu:s0`) with `boot_id` healthy. Details and line references:
`verification/26-fixes-and-device-verification.md`.

- **Critical: proven hijack was not recorded as dirty.** The `dirty` /
  `cfi_dirty_seen` / `misc_fops_maybe_fake` markers were only set after the
  *next* configfs write succeeded. A short write (the 2 s SIGALRM `EINTR` path)
  therefore reached `fail:` with all markers clear: the restore block was
  skipped, the caller's `restore_real_fops_or_park()` early-returned, and the
  process exited with `*ashmem_misc.fops` still pointing at the sprayed page.
  Markers are now set on *observation* of the hijack.
- **Critical: consumer-active abort skipped the counter read.** The 2 s
  "consumer still active" branch `break`s out before the counters are loaded,
  so the attempt was routed as a miss with every dirty flag clear even though
  the store most plausibly had landed. It now marks dirty before breaking, and
  uses a dedicated `cfi_last_step`.
- **Colour-bit compare.** The hijack test compared the slot against
  `fake_fops` exactly, but the documented store is `fake_fops|color`; the low
  two bits are now masked off so a colour-tagged install is still recognised as
  a hijack.
- **`pipe.c` no longer exits in the window.** `make_pipe_object()` used
  `SYSCHK(pipe())` — an exit — while the fake table was installed. It returns
  `int` now, `prepare_pipe_buffer_page()` releases what it opened and returns
  failure, and a `-1`-guarded close helper prevents stdin/double-close.
- **Half-forged `pipe_buffer` blocked.** A short forge write used to return
  failure without putting the slot back, which could leave a buffer with the
  new `page`/`len` and the old `ops` — released later as a `put_page()` on an
  unreferenced page. Both forge sites now restore the slot first (and park if
  the restore cannot be confirmed).
- **`prepare_ctxs()` returns failure instead of exiting on OOM**, together with
  `try_put_blob_no_zeros`/`try_put_blob_zero_at` and `clone_child()` — all
  reachable from the retry path inside the window.
- **Root-safety fixes.** `ksyms.txt` is created `O_EXCL|O_NOFOLLOW` at 0600 and
  `fstat`-verified (previously a symlink in the 0771 temp directory could turn
  this uid-0 write into an arbitrary-file overwrite). A `libksud.so` discovered
  under `/data/app` must now be owned by root or shell and not be
  group/world-writable before it is executed as root.
- **SELinux restore now also runs from a `TERM INT HUP` trap**, so an
  interrupted run cannot leave the device permissive. Restoring it *earlier*
  was explicitly rejected: it would run the Swordfish mitigation under
  enforcing and break the app-crash fix.
- **Success is no longer declared from `execve` alone.** After a UMH pulse the
  code reads the root script's on-disk status file and reports
  RESULT-seen / started / wrote-nothing. Live evidence that this matters: a
  successful root run had `script enter` and `watcher RESULT=OK` but **zero**
  `script RESULT` lines, i.e. the old `【7/7 获取ROOT】成功` message was printed on
  a weak signal.
- **Launcher no longer SIGKILLs a parked payload.** `start.sh` dropped its
  `sleep 1` + SIGKILL escalation; it sends SIGTERM, waits a real grace period
  (`GHOSTLOCK_KILL_AFTER_TERM`, default 30 s), and if the payload is still alive
  it refuses to kill it (that would panic a device with a dirty fops table) and
  tells the operator to reboot.
- **Crash guard covers the signals a C bug raises** (`SIGSEGV`, `SIGBUS`,
  `SIGABRT`, `SIGILL`, `SIGFPE`), not just externally delivered ones. The park
  message is a compile-time literal, because a SIGSEGV handler must not call
  `strlen` on a possibly-untrusted stack.
- **Parent/child timeout mismatch fixed.** `root.c` waited 20 s for a child
  whose own stages need ~36 s, then declared failure and orphaned a
  root-credentialled process. The wait is 45 s and the child is killed and
  reaped on timeout.
- **`boot_id` repair verdict is no longer shape-only.** Success requires a
  pre-leak snapshot and a 36-byte match; otherwise the result is reported as
  unconfirmed instead of being accepted because it "parses as a UUID". The
  repair also stopped preferring the KASLR-derived address (the P0 alias is
  correct regardless of KASLR).
- **`slide.c` handshakes are bounded and child exits reduced.**
  `slide_pselect_stack_copy()` returns failure instead of exiting; the
  inter-thread waits have deadlines so a dead peer fails the attempt fast.
  Note: the first version of this bound the `consume_go` wait too tightly and
  aborted healthy attempts — caught in the first device run and corrected, since
  `consume_go` legitimately waits for the full 30 s requeue window.

### Unreleased (2026-12-12 hardening + repo cleanup)

KernelSU **v3.3.1 → v3.3.2 (32767)** sync, hardware-verified. `userspace/` is
unchanged between those tags and `KERNEL_SU_UAPI_VERSION` moved 5 → 7 without
affecting this loader (it never reads it; `struct ksu_get_info_cmd` is still 16
bytes). vermagic is byte-identical, so no new mismatch.

Correctness and safety, driven by on-device incidents where a failed run
damaged `boot_id` and made apps crash until reboot:

- **Eliminated every `exit()` in the main flow** (`main.c` exit-call sites:
  zero). Seven `pr_error()` calls that could fire after the slide stage became
  `pr_warning()` + return, and the restore is centralised in
  `restore_real_fops_or_park()` so no failure path can skip it.
- **Fixed the route-thread handshake.** A thread that returned early without
  publishing its flag hung its peers forever, so failures now publish the
  flags their peers depend on — which is why the fix was not a blind
  `pr_error → pr_warning` substitution.
- **Route wait cap 150 s → 90 s**, under `start.sh`'s 115 s timeout, so there
  is time to restore instead of being SIGKILLed mid-window.
  `pthread_join(consumer)` unconditional, `pthread_join(waiter)` skipped when
  the waiter was abandoned, `owner` never joined (it parks by design).
- **`restore_slide_boot_id()` no longer gated on `kaslr_done`.** It falls back
  to the P0 physmap alias, which is a compile-time constant depending only on
  the offset from `KIMAGE_TEXT_BASE` — so repair does not need a successful
  KASLR leak. Verified byte-exact against the incident log.
- **`slide.c` parent-side failures are recoverable**: `SYSCHK(pipe/fcntl/fork/
  close/waitpid)` now retry instead of exiting (`fork EAGAIN` used to abort the
  whole run); child-branch `SYSCHK` kept deliberately.
- **Primitives fail instead of exiting**: `init_ctx()` returns on OOM,
  `open_selected_fds()` reports bind failure, `pin_to_core()`/`reset_cpu_pin()`/
  `set_unbuffer()` warn and continue, `proc_modules_has()` streams all of
  `/proc/modules` (a single 8 KiB read truncates and yields a false
  "KSU not loaded").
- **KernelSU load confirmation**: verify the module is really live via
  `/proc/modules` + driver probe before reporting success, and keep the `.ko`
  for a retry when confirmation fails instead of deleting the only copy.
- **`tools/start.sh`** added to the repo (it was previously untracked). It
  snapshots `boot_id` before the run, validates it *structurally* (the
  polluted value is exactly 36 chars, so a length check reports OK on a broken
  device), tags the snapshot with `btime` to reject stale copies, keeps the
  snapshot on the failure path, checks health **before** any root-destroying
  cleanup, and kills the whole process group at the deadline (a bare
  `timeout` does not stop the forked slide children).

Tooling:

- `.gitattributes` pins `*.sh/*.c/*.h/*.md/*.py/*.ps1` to LF (a CRLF checkout
  broke the shebang on-device) and `*.bat` to CRLF.
- **Fixed a silent build failure**: `_rebuild.bat` invoked the clang `.cmd`
  wrapper without `call`, so `cmd.exe` transferred control and the script
  never reached its result check — a broken build looked like a silent
  success. Now it fails loudly and prints the SHA256.
- NDK path is read from `ANDROID_NDK_HOME` / `NDK_ROOT` / `NDK` instead of
  being hardcoded (`_rebuild.bat`, `_build_once.bat`, `_build.py`,
  `_verify_build.py`).
- `_verify_build.py`'s "both artifact copies match" check was a tautology on
  Windows (`src/build` is a junction) and vanished on Linux; replaced with a
  check that actually fails.
- Stopped tracking `src/build` / `src/assets` junctions, which stored every
  binary twice (336 KB of duplication).
- Added the `tests/magica-line-stream` harness.

### v3.3.0 era (2026-09-25)

KernelSU v3.3.0 (`32601`) sync and loader alignment.

### Earlier (2026-08-19)

`boot_id` / `loggers` root-cause bisection and fix; chain stabilised.

## Safety notes

- **`su` is not persistent, by design.** On a device with a locked bootloader,
  persistence turns a recoverable state into an irreversible one. Root exists
  only for the lifetime of the run; after a reboot it is gone. This is
  intended behaviour, not a bug.
- **Check `boot_id` before deleting `su`/`ksud`.** A failed slide stage can
  leave `/proc/sys/kernel/random/boot_id` holding kernel-pointer bytes, which
  makes apps crash until reboot. Repair goes through the live root session, so
  cleanup must come *after* the health check.
- **Do not `rmmod kernelsu`** — it panics.
- The device may remain in a modified state until reboot (secureguard hooks
  zeroed, `persist.sys.swordfish.*` at 0). Reboot to get back to a clean
  state.

## Thanks

- [JoinChang/ghostlock-oneplus](https://github.com/joinchang/ghostlock-oneplus) —
  the GhostLock exploit this is based on. The fops hijack, pipe physrw,
  UMH root path and kernelsnitch utils all come from this tree.
- [NebuSec/CyberMeowfia](https://github.com/NebuSec/CyberMeowfia) —
  the original GhostLock research (IonStack writeups).

## Note

Most of the work is done with the help of AI.

For authorized security research only, on devices you own. The author takes no
responsibility for misuse.
