# CVE-2026-43499 "GhostLock" — OPPO Find X8 Ultra (PKJ110)

A working LPE for the `pselect` + rtmutex use-after-free, taking a shell on a
locked-bootloader device to `uid=0` without flashing, patching or unlocking
anything.

| | |
|---|---|
| Device | OPPO Find X8 Ultra `PKJ110` (Snapdragon 8 Elite, SM8750) |
| Firmware | `PKJ110_16.0.3.500(CN01)` |
| Android | 16 (API 36) |
| Kernel | `6.6.89-android15-8-gf4dc45704e54-abogki446052083-4k` |
| KernelSU | v3.3.2 (versionCode `32767`) |

Verified on the kernel and firmware above. The offsets in `src/targets/` are all
kernel-image-relative (`KIMAGE_TEXT_BASE + offset`), so in principle any device
running the **same kernel build** works unchanged — the device model is not a
parameter in the chain. What *is* vendor-coupled is the environment around the
kernel: the secureguard/`oplus` hook neutralization (5/7) and the Swordfish
mitigation props are ColorOS-specific, and the UMH stage assumes this
init/userspace layout. Same vendor with a different kernel sublevel → recompute
the offsets. Different vendor → those stages need work even with an identical
kernel. So "port to another device" only means redoing `src/targets/` if the
kernel differs.

> **Status:** the success path is hardware-verified (chain returns 0, kernel
> reports `32767`, `su` yields `u:r:ksu:s0`). Injected-failure paths are verified
> statically only — see [Known limitations](#known-limitations).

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

## Requirements

- The same kernel build as above (offsets are kernel-image-relative). A ColorOS
  userspace for the vendor-specific stages; a different kernel needs recomputed
  offsets.
- ADB access. Building needs NDK r27d+ (clang 18, `aarch64-linux-android35`).
- The KernelSU v3.3.2 LKM + `ksud` for root — **not** in this repo.
- A locked bootloader is assumed and supported. `su` does not survive a reboot:
  it is surfaced by the loaded module, not written to disk (`/` is a read-only
  erofs mount), and it is gone again after every reboot.
- The run is **not** storage-neutral, but the writes are KSU's, not this
  exploit's. The UMH script does `mkdir -p /data/adb/ksu` (umh_root.c:350) and
  then execs `ksud late-load`; KernelSU itself extracts its helpers
  (`/data/adb/ksud`, `ksu/bin/{bootctl,busybox}`) on each load, which is where
  the ~5 MB comes from. On a device that already has KernelSU installed — with
  modules under `/data/adb/modules` — that data pre-exists and should be left
  alone. See [Cleanup](#cleanup).

## Build

The NDK path comes from the environment, so the scripts are not tied to one
machine:

```bash
export ANDROID_NDK_HOME=/path/to/android-ndk-r27d   # or NDK_ROOT / NDK

_rebuild.bat          # Windows
python _build.py      # cross-platform
python _verify_build.py   # exit 0 = BUILD-CHECK PASS
```

`_verify_build.py` asserts, among other things, that no `exit()` survives inside
the kernel dirty window — the bug class that turned a failed run into a damaged
`boot_id`. It checks 42 functions across `fops.c`, `main.c`, `pipe.c`, `root.c`,
`secureguard.c`, `umh_root.c`, `util.c`.

Output and the reproducible artifact:

| | |
|---|---|
| Path | `build/oppo-findx8ultra/bin/preload.so` |
| Size | 260840 bytes |
| SHA256 | `28797eb1b9e05c6c054800b546e0bfa573a3fc5a4b3086cf01b73364dc5070ea` |
| Compiler | clang 18.0.4 (NDK r27d), `-O2 -g0 -Wall -Wextra`, zero warnings |

A clean clone builds to a byte-identical binary. Host-side unit tests for the
kallsyms line-stream parser (extracted verbatim from `src/magica.c`, with a
negative control that must fail):

```bash
pwsh -File tests/magica-line-stream/run-harness.ps1
```

## Usage

```bash
# 1. push
adb push build/oppo-findx8ultra/bin/preload.so /data/local/tmp/gl-aso.so
adb push tools/start.sh                          /data/local/tmp/start.sh

# 2. wait at least 3 minutes after a reboot (reliability depends on it)

# 3. run
adb shell
cd /data/local/tmp && sh start.sh 1
```

`start.sh 1` runs the exploit; `sh start.sh` alone shows a menu.
It is a convenience wrapper, not a required part of the exploit — the payload can
be run directly (see below). The wrapper always sets `DEBUG=1`, so its log is
complete; to control verbosity yourself, invoke the payload directly.

Verbosity is gated on `DEBUG` in the payload: with it unset, `pr_info`
diagnostics are suppressed and only step markers (`[+]`/`[-]`) and the final
verdict are printed; with `DEBUG=1` you get the full per-step log.

**Read the verdict before touching anything.** `start.sh` snapshots
`/proc/sys/kernel/random/boot_id` before the run and re-checks it afterwards:

```
[*] boot_id snapshot BEFORE: [a0afc14a-8334-4da8-b561-2ef9efad363f]
[*] boot_id OK [a0afc14a-8334-4da8-b561-2ef9efad363f]
```

If you see `boot_id POLLUTED or MALFORMED`, **do not delete `su`/`ksud` yet**.
Repair needs the exploit's configfs arb-write, which is only reachable through a
live KSU session — so the still-running `su` is the one window in which the
polluted `boot_id` can be fixed without a reboot (the exploit retries the repair
on its CFI path). If that window is gone, a **reboot** regenerates `boot_id`.
Either way, confirm `boot_id` is healthy before removing the KSU userspace (see
[Cleanup](#cleanup)).

### Direct invocation

The wrapper is optional. Run the payload yourself to control the environment,
including whether `DEBUG` is set:

```bash
cd /data/local/tmp

# quiet: step markers and verdict only
GHOSTLOCK_MAGICA=1 LD_PRELOAD=./gl-aso.so timeout 115 /system/bin/true

# verbose: full per-step diagnostics
GHOSTLOCK_MAGICA=1 DEBUG=1 LD_PRELOAD=./gl-aso.so timeout 115 /system/bin/true
```

Running it directly skips the wrapper's `boot_id` snapshot and health check, so
capture `/proc/sys/kernel/random/boot_id` yourself before and after if you want
the same safety net.

### Exit codes

`0` means the selected mode succeeded; treat any non-zero as "did not work"
rather than decoding specific values (they differ per mode, e.g.
`KERNELSNITCH_ONLY` returns `4` for a failed leak). **Never infer kernel state
from the exit code alone** — check `/proc/modules` and `su -c true`. A bare
`EXIT=0` from `ksud late-load` is known to happen while the module is *not*
loaded.

### Cleanup

Root is temporary and goes away by itself. The short version: **reboot**, and
check two things around it.

```bash
# (a) verify boot_id is healthy BEFORE rebooting
adb shell cat /proc/sys/kernel/random/boot_id

# (b) reboot
adb reboot

# (c) after it comes back, confirm the device is clean
adb shell 'cat /proc/sys/kernel/random/boot_id; ls /system/bin/su; grep -c kernelsu /proc/modules'
#   -> a valid UUID, "No such file", and "0"
```

The reboot drops `kernelsu.ko`, restores the original secureguard hooks,
regenerates `boot_id`, and clears `/system/bin/su` (which the module provides at
runtime, so it is not a disk file to delete). Do **not** `rmmod kernelsu`;
that panics.

Step (a) comes first because a polluted `boot_id` is the one thing a reboot
cannot silently fix for you: it needs a live root session (the exploit's CFI
path retries `restore_slide_boot_id()`) or the reboot itself. Deleting anything
before you have checked it just removes the options.

`persist.sys.swordfish.*` is set to `0` during a successful run so ART skips the
AOT `--oat-fd` path that the zeroed hooks break. Nothing restores them
automatically: `start.sh` puts both back to `1` only under
`GHOSTLOCK_CLEAN=1`, and even then only while root is live (at shell uid the
`setprop` fails). They have also been observed back at `1/1` after a reboot. If
you find them stuck at `0`, fix them at root before root is gone — or reboot,
which restored them in every observation so far.

Note the pairing: restoring the props while the hooks are still zeroed
re-enables the AOT path that those hooks break, so apps launched between the
restore and the reboot can crash. Restore and reboot right away, or leave them
at 0 and let the reboot handle both.

Nothing under `/data/adb` needs manual removal. On a device that already runs
KernelSU, `/data/adb/ksud`, `ksu/bin/*` and `ksu/.allowlist` are KernelSU's own
state (it re-extracts the helpers on every late-load) plus whatever modules you
have installed; they are not this exploit's residue and deleting them
accomplishes nothing.

### Environment variables

The payload itself needs only `GHOSTLOCK_MAGICA=1`; add `DEBUG=1` for full
per-step diagnostics. Note that `start.sh` already sets `DEBUG=1` for you, so this
only matters when invoking the payload directly.

| Variable | Effect |
|---|---|
| `GHOSTLOCK_MAGICA=1` | Enable the KernelSU load stages in the root child (**required for root**). |
| `DEBUG=1` | Verbose per-step diagnostics instead of markers only. |
| `GHOSTLOCK_MAGICA_MODULE` / `KSU_KMI` | `.ko` path for direct `init_module` / KMI override (default `android15-6.6`). |
| `GHOSTLOCK_KEEP_MODULE=1` | Keep the `.ko` instead of unlinking it. |
| `GHOSTLOCK_MAGICA_ADB=1` | Set adb-root props (default off). |
| `GHOSTLOCK_EMBED_SU=1` / `GHOSTLOCK_WALLPAPER=1` | Install the embedded `su` / set the wallpaper (both default off). |
| `GHOSTLOCK_NO_UMH=1` | Skip UMH root, force the cred-patch path. |
| `GHOSTLOCK_NO_SECUREGUARD=1` / `GHOSTLOCK_NO_SWORDFISH=1` | Skip the secureguard neutralization (6/7) / skip the Swordfish watcher. |
| `GHOSTLOCK_KEEP_ENFORCING=1` / `GHOSTLOCK_KEEP_ADB_ROOT=1` | Leave SELinux enforcing / keep adb-root props. |
| `GHOSTLOCK_KILL_ADBD=1` | Kill `adbd` during the load. |
| `GHOSTLOCK_FOPS_MAX_ATTEMPTS` / `GHOSTLOCK_FOPS_SKIP_CFI=1` | Route attempt count (default 24) / skip CFI. |

Diagnostic modes that never touch root — `GHOSTLOCK_SLIDE_ONLY=1`,
`GHOSTLOCK_BOOT_ID_LEAK_ONLY=1`, `GHOSTLOCK_KERNELSNITCH_ONLY=1`,
`GHOSTLOCK_FOPS_PI_ONLY=1`, `GHOSTLOCK_FOPS_DRYRUN=1`, `GHOSTLOCK_SG_DRYRUN=1`,
`GHOSTLOCK_ASSUME_SLIDE0=1`; plus the selectors `GHOSTLOCK_FORCE_KASLR_BASE=0x…`,
`GHOSTLOCK_SLIDE_PARENT`, `GHOSTLOCK_FOPS_PI_TARGET` (`bootid`/`fops`/`misc`)
and timing overrides `PSELECT_ROUTE_DELAY_USEC`, `GHOSTLOCK_CUSTOM_DELAY`,
`SLIDE_CONSUME_USLEEP`.

> `GHOSTLOCK_FORCE_KASLR_BASE` is a same-boot oracle: a base leaked before a
> reboot is worthless afterwards.

## KernelSU

The Magica load path in `src/magica.c` is aligned with upstream
[KernelSU](https://github.com/tiann/KernelSU) v3.3.2 (`ksud late-load`,
`init_module` + vermagic repair). The v3.3.2 module targets `android15-6.6` at a
different sublevel than this device, so the loader repairs vermagic on the fly.

`kernelsu.ko` / `ksud` are not in this repo. From the v3.3.2 release:

| Asset | Size | SHA256 |
|---|---|---|
| `lkm-aarch64-android15-6.6_kernelsu.ko` | 387560 | `37f33047c4574ecf376757897a1abc043bc1525344c259b5b865d37c7e2accb3` |
| `ksud-aarch64-linux-android` | 6976520 | `6f8bea8ebd31517fa78b0f49855d2eec1505d4bc9891fc1e565d760a3d12833c` |

The **manager APK must also be v3.3.2 (`versionCode=32767`)** — `ksud late-load`
loads the module embedded in the manager's own `libksud.so`, so the APK version
governs what lands in the kernel. Downgrading the standalone artifacts without
downgrading the APK has no effect.

Two load paths: **ksud late-load** (what the UMH root script does —
`ksud late-load --package-name me.weishu.kernelsu --allow-shell`) or the **direct
in-memory load** fallback (`init_module` from `magica.c`, with
`GHOSTLOCK_MAGICA_MODULE` / `KSU_KMI` overrides).

Verify the loaded version three independent ways, because the reported number is
easy to fake:

```bash
ksud debug version                                      # Kernel Version: 32767
su -c 'grep -c kernelsu /proc/modules'                  # 1 = module really live
dumpsys package me.weishu.kernelsu | grep versionCode   # 32767
```

Do not identify the version by the size of `/system/bin/su` — that binary comes
from the manager APK, so its byte count changes with the APK build. Use
`versionCode`.

See [docs/ksu-artifacts.md](docs/ksu-artifacts.md) and
[docs/ksu-sync-v3.3.2.md](docs/ksu-sync-v3.3.2.md) for provenance, the UAPI 5 → 7
analysis and rollback steps.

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

Real, current, unfixed. Listed so nobody assumes more robustness than exists.

1. **Slide success rate is unmeasured.** No N≥10 statistic exists, so every
   reliability claim is provisional. Waiting ≥3 min after boot helps; by how
   much is also unmeasured.

2. **A slide failure can still pollute `boot_id` with no in-process repair.**
   A capability boundary, not an oversight: repair needs
   `configfs_write_once()`, which only works after `*ashmem_misc.fops` is
   hijacked — downstream of slide. What *was* fixed is that the failure is now
   **reported** (with a REBOOT instruction) instead of the process dying
   silently while apps crash. A live KSU session opened by the same run is the
   only no-reboot repair window (see [Usage](#usage)); otherwise reboot.
   Measured 2026-12-12: on the boot where slide failed
   (signature: `calls=0`, `last_sched_ret=-1`), the pre-fix binary corrupted
   `boot_id` and crashed 9 apps; the fixed binary left it intact with 0 crashes.

3. **`SLIDE_MAX_ATTEMPTS = 20` does not fit the 115 s timeout.** Only ~3
   attempts complete before the kill, so 17 are dead budget. This is a
   wall-clock problem, not constant tuning: an attempt can consume a 60 s parent
   timeout while the whole run has 115 s that must also fit a 90 s route wait.
   Fixing it needs a deadline shared with the launcher plus a success-rate
   measurement. Left alone deliberately.

4. **Failure paths have little runtime evidence.** The `pr_error → pr_warning`
   conversions and handshake fixes are verified statically (42 functions, zero
   `exit()` in the dirty window); `pthread_create`/`fork` `EAGAIN` can't be
   forced on demand. Static verification is not runtime verification. Two paths
   did get exercised: the new UMH verdict check fired on a **successful** run and
   correctly reported that the script wrote no `RESULT` line, and the new
   `SLIDE_GO_TICKS` bound exposed a regression of mine before being corrected.

5. **Cred-patch fallback is essentially untested** — UMH works every time here.

6. **Only one build has actually been run.** This is about *evidence*, not a hard
   limit: offsets are kernel-image-relative, so another device on the same kernel
   build should in principle work, and one on a different kernel should work
   after recomputing `src/targets/`. That is an expectation from the code
   structure, **not a verified claim** — nobody has run it on a second device. On
   a non-ColorOS build, the `oplus` hook scan (5/7) degrades gracefully but does
   nothing useful, and the Swordfish prop clearing is OPPO-specific.

7. **Slide-stage `boot_id` self-repair is future work.** The plausible route is
   making the GhostLock constrained write able to write an attacker-chosen
   pointer into `render_slot`; whether it can is not established.

8. **On the 2026-12-12 validation boot, slide never succeeded.** The failure
   signature was `calls=0` and `last_sched_ret=-1`: the consumer never issued its
   `sched_setattr`, so the PI walk never ran and `boot_id` was never overwritten
   (`slide bad leaked pointer`). Note `requeue rc=-1 errno=35` also appears on
   such runs, but that is *not* itself the failure — `errno=35` is `EDEADLK`,
   which `slide.c` documents as the expected result on this kernel. **Not** a
   regression (the pre-fix baseline fails identically), and root was still
   obtained via the FOPS route, so the route ladder is what currently carries
   the exploit. Whether this is boot-dependent or permanent on this firmware is
   unestablished. **Do not read "root obtained" as "slide works".**

## Changelog

No version tags. Entries are by date, oldest last. Each entry lists the changes
that landed on that date.

### 2026-12-12

Kernel memory safety:

1. `dirty`, `cfi_dirty_seen` and `misc_fops_maybe_fake` were assigned only after
   the subsequent `configfs_write_once()` succeeded. On a short write (the 2 s
   SIGALRM `EINTR` path) control reached `fail:` with all three markers clear:
   the restore block in `try_cfi_stage()` was skipped, `restore_real_fops_or_park()`
   early-returned on its zero flag, and the process exited with
   `*ashmem_misc.fops` still referencing the sprayed page. The markers are now
   assigned when the hijack is observed.
2. The consumer-active abort in `do_pselect_fake_lock_route()` broke before
   loading `consumer_calls`/`consumer_success`, routing a store that had landed
   as a miss with every dirty marker clear. The abort now sets the dirty markers
   before breaking.
3. The hijack test compared the slot against `fake_fops` exactly, but the store
   is `fake_fops|color` (rb-tree colour in the low bits). The comparison now
   masks the low two bits.
4. `make_pipe_object()` used `SYSCHK(pipe())` (implicit `exit(-1)`) and is
   reached from `prepare_pipe_buffer_page()` with the fake table installed. It
   returns `int`; on failure it releases the descriptors opened so far and
   returns `(uintptr_t)-1`, which its call sites already handle. A `-1`-guarded
   close helper prevents closing stdin or double-closing on a later reset.
5. A short forge write returned failure without restoring the `pipe_buffer`
   slot. A partially forged buffer (new `page`/`len`, previous `ops`) could then
   be released by `reset_pipe_attempt()`, calling `put_page()` on a page the pipe
   never referenced. Both forge sites now call `pipe_restore_slot()` first.
6. Four allocation-failure paths called `exit()` from inside the window:
   `prepare_ctxs()`, `try_put_blob_no_zeros()`, `try_put_blob_zero_at()` and
   `clone_child()`. They return failure; the groom loops in
   `prepare_kernel_page()` check the return value.

Root stage:

7. `/data/local/tmp/ksyms.txt` was opened `O_CREAT|O_TRUNC` without
   `O_NOFOLLOW` in a 0771 directory by a process holding uid 0 with SELinux
   permissive. A shell-uid symlink at that path turned the dump into an
   arbitrary-file overwrite. It is now created `O_EXCL|O_NOFOLLOW` at 0600 and
   validated with `fstat()` on the held descriptor.
8. `magica_find_libksud_recursive()` accepted any regular file named
   `libksud.so` whose path contained the package string, then exec'd it as root.
   Candidates must now be owned by root or shell and must not be group- or
   world-writable, matching the check `magica_read_file()` already applied to
   the module.
9. `install_umh_root()` returned success on `kernel_execve()` alone, which
   proves only that the kernel forked `/system/bin/sh`. The root script's status
   file is now read back and the verdict reported from it.

SELinux and boot_id:

10. `/sys/fs/selinux/enforce` restore now also runs from a `TERM INT HUP` trap,
    so an interrupted run cannot leave the device permissive. Restoring earlier
    in the script was rejected because the Swordfish mitigation would then run
    under enforcing.
11. `restore_slide_boot_id()` accepted a value on shape alone (version-4 UUID
    syntax). It now requires a pre-leak snapshot and a 36-byte match, and reports
    the result as unconfirmed otherwise. It also no longer prefers the
    KASLR-derived address; the P0 physmap alias denotes the same physical bytes
    regardless of KASLR.

Process lifecycle:

12. `collect_root_child()` waited 20 s for a child whose own stages require
    approximately 36 s, then reported failure and left a root-credentialled
    process running. The wait is 45 s and the child is killed and reaped on
    timeout.
13. `slide_pselect_stack_copy()` returns `-1` instead of exiting. The
    inter-thread handshakes are bounded so that a dead peer fails the attempt
    instead of blocking until the parent's 60 s `select` timeout.

Power:

14. Two poll loops in `main.c` and `slide.c` used
    `__asm__ volatile("yield")`. On arm64 YIELD is a scheduling hint that does
    not deschedule, so a thread pinned to a core held that core at 100% for the
    idle interval between attempts, and indefinitely once the process parked.
    Both use `sleep` now.
15. Threads whose last observer has already returned changed from `sleep(1)` to
    `sleep(30)`, reducing timer wakeups by 30x for the remaining uptime.
16. `consumer_thread` is retired after the route instead of leaked.
    `punch_consume_stop` was only ever assigned 0, so its loop could not
    terminate.
17. The pipe stage's helper child is bounded to approximately 20 minutes. A
    failure path that missed the cleanup point previously left it asleep until
    reboot, holding mm_struct slab and memfds and waking every 60 s.

Build and tooling:

18. `.gitattributes` pins line endings; `*.bat` remains CRLF for `cmd.exe`.
19. `_rebuild.bat` invoked the clang `.cmd` wrapper without `call`, so
    `cmd.exe` did not return and a failed build reported success.
20. The NDK path is read from `ANDROID_NDK_HOME`, `NDK_ROOT` or `NDK`.
21. `_verify_build.py` compared two artifact paths that resolved to the same
    file on Windows (junction) and degraded to a warning on Linux. Replaced with
    existence and non-empty checks that fail.
22. `src/build` and `src/assets` junctions are no longer tracked (each binary
    was stored twice, 336 KB).
23. `tools/start.sh` added with a structural `boot_id` check; its timeout path
    no longer sends SIGKILL to a parked payload.
24. `tests/magica-line-stream` harness added.

KernelSU v3.3.1 → v3.3.2 (32767), verified on device. `KERNEL_SU_UAPI_VERSION`
5 → 7 is not read by this loader. vermagic is unchanged.

### 2026-12-06

1. The UMH root script appends phase markers to the status file before and after
   each blocking step. The kernel UMH stdout is not capturable, so the status
   file is the only diagnostic channel.
2. Rollback now precedes the exit path in the UMH failure handler.
   `pr_error()` never returns, so rollback of the fake `work_struct` was
   previously unreachable; the path now rolls back and parks.

### 2026-12-05

1. `secureguard` hook scan advanced by `SG_CHUNK` while testing
   `off + 0x90 <= n`, so structures starting in the final 0x88 bytes of a chunk
   were never examined (~5% of the scan range).
2. The unregistered-hook test required only 8-byte alignment with module-text
   pointer shape, so a `{fn,fn}` pair in a module's `.data` could be zeroed as a
   kretprobe. It now requires the complete unregistered structure.
3. `proc_modules_has()` reads all of `/proc/modules`; a single 8 KiB read
   truncated on devices with many modules and reported KernelSU as not loaded.
4. `do_pselect_fake_lock_route()` re-arm ordering (audit C-1, C-3): the payload
   is re-armed only after `prepare_good_kernel_page()` produces the replacement
   page, and the consumer's `sched_setattr()` is awaited before the counters are
   read.

### 2026-09-25

1. KernelSU v3.3.0 (32601) loader alignment.
2. Artifact provenance documented under `docs/`.

### 2026-08-20

1. PRFM timing scan and perf IP-sampling leak removed. PRFM is an asynchronous
   hint, and the PKJ110 shell lacks `CAP_PERFMON`, so `perf_event_open()` returns
   `EACCES` unconditionally.
2. Fork-safety invariant established: the process must not exit while
   `*ashmem_misc.fops` references the fake table.
3. `boot_id` / `loggers` root cause identified from the hybrid UUID (low half
   near fake KIMAGE, high half the P0 alias of `bootid_data`); `loggers[1]` is
   the render slot requiring repair.

### 2026-07-23

1. Crash triage of the hybrid-UUID corruption.
2. Baseline device facts established: KIMAGE class bits and P0 physmap aliasing.

## Safety notes

- **`su` is not persistent, by design.** On a locked bootloader, persistence
  turns a recoverable state into an irreversible one. This is intended
  behaviour, not a bug.
- **Check `boot_id` before rebooting** — a polluted value is the one thing only a
  live root session or the reboot itself can fix, and doing things in the wrong
  order removes the options (see [Cleanup](#cleanup)).
- **Do not `rmmod kernelsu`** — it panics.
- The device stays modified until reboot (secureguard hooks zeroed, and
  `persist.sys.swordfish.*` at 0 if this run set them). Reboot to get back to a
  clean state.

## Thanks

- [JoinChang/ghostlock-oneplus](https://github.com/joinchang/ghostlock-oneplus) —
  the GhostLock exploit this is based on. The fops hijack, pipe physrw, UMH root
  path and kernelsnitch utils all come from this tree.
- [NebuSec/CyberMeowfia](https://github.com/NebuSec/CyberMeowfia) — the original
  GhostLock research (IonStack writeups).

## Note

Most of the work is done with the help of AI.

For authorized security research only, on devices you own. The author takes no
responsibility for misuse.
