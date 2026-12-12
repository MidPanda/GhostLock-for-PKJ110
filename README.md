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
- A locked bootloader is assumed and supported. `su` does not survive a reboot
  unless you opt in to the KSU userspace install (see [Cleanup](#cleanup-mandatory-order)).
  Note that the run is **not** storage-neutral: the KSU path creates the
  directory `/data/adb/ksu`, and `GHOSTLOCK_KSU_INSTALL=1` deliberately writes
  ~5 MB under `/data/adb`. The cleanup below removes the files it installs; the
  empty directory can be left behind (`rmdir /data/adb/ksu` if you care).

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

`start.sh 1` is the no-reboot PRELOAD chain; `sh start.sh` alone shows a menu.
Without `DEBUG=1` it prints step markers and the verdict; `DEBUG=1` prints the
full diagnostic log.

**Read the verdict before touching anything.** `start.sh` snapshots
`/proc/sys/kernel/random/boot_id` before the run and re-checks it afterwards:

```
[*] boot_id snapshot BEFORE: [a0afc14a-8334-4da8-b561-2ef9efad363f]
[*] boot_id OK [a0afc14a-8334-4da8-b561-2ef9efad363f]
```

If you see `boot_id POLLUTED or MALFORMED`, **do not delete `su`/`ksud` yet** —
repair needs a live root session (see cleanup below).

Direct invocation, if you don't want the wrapper:

```bash
cd /data/local/tmp
GHOSTLOCK_MAGICA=1 LD_PRELOAD=./gl-aso.so timeout 115 /system/bin/true
```

### Exit codes

`0` means the selected mode succeeded; treat any non-zero as "did not work"
rather than decoding specific values (they differ per mode, e.g.
`KERNELSNITCH_ONLY` returns `4` for a failed leak). **Never infer kernel state
from the exit code alone** — check `/proc/modules` and `su -c true`. A bare
`EXIT=0` from `ksud late-load` is known to happen while the module is *not*
loaded.

### Cleanup (mandatory order)

Root is temporary. Do these **in this order**:

```bash
# (a) restore the mitigation props while root is still live
su -c 'setprop persist.sys.swordfish.launchapp.enable 1; \
       setprop persist.sys.swordfish.installapp.enable 1'

# (b) verify boot_id is healthy
adb shell cat /proc/sys/kernel/random/boot_id

# (c) only now remove the KernelSU userspace
su -c 'rm -f /data/adb/ksud /system/bin/su /data/adb/ksu/bin/{bootctl,busybox,resetprop}'
```

Then **reboot**: it drops `kernelsu.ko` and the zeroed secureguard hooks and
regenerates `boot_id`. Deleting `su`/`ksud` *before* step (b) is how a device
gets stranded — once they're gone there is no arb-write left and a reboot is the
only recovery. Do **not** `rmmod kernelsu`; that panics.

### Environment variables

Most runs need only `GHOSTLOCK_MAGICA=1` (and `DEBUG=1` to diagnose).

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
   silently while apps crash. Measured 2026-12-12: on the boot where slide failed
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
   `exit()` in the dirty window, `bl pthread_join` count checked in
   disassembly); `pthread_create`/`fork` `EAGAIN` can't be forced on demand.
   Static verification is not runtime verification. Two paths did get exercised:
   the new UMH verdict check fired on a **successful** run and correctly reported
   that the script wrote no `RESULT` line, and the new `SLIDE_GO_TICKS` bound
   exposed a regression of mine before being corrected.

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

No version tags. Entries are by date, oldest last.

### 2026-12-12

Audited every source file before pushing. Found two bugs that could leave the
kernel holding a pointer to freed memory, plus a set of smaller ones. Fixed all
of them and re-tested on the device.

The dirty-window bugs first. `dirty`, `cfi_dirty_seen` and `misc_fops_maybe_fake`
were only set after the next `configfs_write_once` succeeded. If that write came
back short — the 2 s SIGALRM `EINTR` path does this — execution reached `fail:`
with every marker still clear. The restore block was skipped, the caller's
`restore_real_fops_or_park()` returned early because its flag was 0, and the
process exited with `*ashmem_misc.fops` still pointing at the sprayed page. The
markers are now set the moment the hijack is observed. The consumer-active abort
had the same problem: it broke out before loading the counters, so a write that
had probably landed was routed as a miss with all flags clear. It marks dirty
before breaking now.

The hijack comparison was an exact match against `fake_fops`, but the store is
documented as `fake_fops|color`. The low two bits are masked off now.

`make_pipe_object()` called `SYSCHK(pipe())`, which is `exit(-1)`, and it runs
with the fake table installed. It returns `int`. On failure it releases what it
opened and returns `(uintptr_t)-1`, which its callers already handle. A
`-1`-guarded close helper keeps the next reset from closing stdin or closing a
descriptor twice.

A short forge write returned failure without putting the `pipe_buffer` back. A
buffer with the new `page` and `len` but the old `ops` would then be released
later as a `put_page()` on a page the pipe never referenced. Both forge sites
restore the slot before returning.

Four OOM paths called `exit()` from inside the window: `prepare_ctxs()`,
`try_put_blob_no_zeros()`, `try_put_blob_zero_at()` and `clone_child()`. They
return failure now, and the groom loops in `prepare_kernel_page()` check it.

Two root-stage holes. `ksyms.txt` was created with `O_CREAT|O_TRUNC` and no
`O_NOFOLLOW` in a 0771 directory, by a process that already had uid 0 and a
permissive SELinux. A symlink planted by any shell-uid process turned that into
an arbitrary-file overwrite. It is `O_EXCL|O_NOFOLLOW` at 0600 now, then
`fstat`-checked on the held fd. Separately, a `libksud.so` found under
`/data/app` was exec'd as root on the strength of its filename alone; it now has
to be root- or shell-owned and not group/world-writable, the same bar the `.ko`
path already used.

SELinux is restored from a `TERM INT HUP` trap as well as on the normal path, so
an interrupted run cannot leave the device permissive. Restoring it earlier was
rejected: the Swordfish mitigation that follows would then run under enforcing
and the app-crash fix would break.

Success was being declared from `execve` alone. `install_umh_root()` returning 1
proves the kernel forked `/system/bin/sh` and nothing more. The root script
writes its own verdict to a status file; that file is read back now. It turned
out a run that did obtain root wrote no `RESULT` line at all, so the old
`【7/7 获取ROOT】成功` message was printing on a weak signal.

`boot_id` repair accepted a value on shape alone — "parses as a version-4 UUID".
It requires a pre-leak snapshot and a 36-byte match now, and reports unconfirmed
otherwise. It also stopped preferring the KASLR-derived address, since the P0
alias names the same bytes regardless of KASLR and depending on `kaslr_base`
only added a way to get it wrong.

`root.c` waited 20 s for a child whose own stages need about 36 s, then declared
failure and left a root-credentialled process running. 45 s now, and the child
is killed and reaped on timeout.

`slide_pselect_stack_copy()` returns `-1` instead of exiting, and the
inter-thread waits have deadlines so a dead peer fails the attempt quickly.

Power. The exploit parks instead of exiting on several paths, so anything that
spins keeps burning until reboot. Two poll loops used
`__asm__ volatile("yield")`; on arm64 YIELD is a hint and does not deschedule,
so a thread pinned to a core held that core at 100% for the idle part of every
run and indefinitely once the process parked. They sleep now. Threads whose only
observer had already returned went from `sleep(1)` to `sleep(30)`, cutting timer
wakeups by 30x for the rest of uptime. The consumer thread is retired after the
route instead of leaked. The pipe stage's helper child is capped at ~20 minutes;
before, a failure path that missed the cleanup point left it asleep forever,
holding tens of MB of `mm_struct` slab plus memfds and waking every 60 s.

Build and repo. `.gitattributes` pins line endings, `*.bat` stays CRLF for
`cmd.exe`. `_rebuild.bat` invoked the clang `.cmd` wrapper without `call`, so
`cmd.exe` never returned and a broken build looked like a success; fixed. The
NDK path comes from `ANDROID_NDK_HOME` / `NDK_ROOT` / `NDK` instead of being
hardcoded. `_verify_build.py`'s "both artifact copies match" check was a
tautology on Windows, because the second path was a junction to the first, and
it silently disappeared on Linux; replaced with checks that fail. Stopped
tracking the `src/build` and `src/assets` junctions, which stored every binary
twice. `tools/start.sh` added with a structural `boot_id` check; its timeout
path no longer SIGKILLs a parked payload. Added the
`tests/magica-line-stream` harness.

KernelSU v3.3.1 → v3.3.2 (32767), verified on the device.
`KERNEL_SU_UAPI_VERSION` went 5 → 7, which this loader never reads. vermagic is
unchanged.

### 2026-12-06

UMH phase markers. A device run wrote "script enter" and then nothing, while KSU
did load — the kernel UMH stdout goes nowhere, so the status file was the only
place to look. The script now appends a line before and after each blocking
step.

Rollback ordering. `pr_error()` never returns, so failure paths exited before
the dangling fake `work_struct` could be unlinked. Rollback runs first now and
the process parks instead of exiting.

### 2026-12-05

Secureguard hook scan. The loop advanced by the full chunk but only examined
`off + 0x90 <= n`, so structs starting in the last 0x88 bytes of a chunk were
never looked at — a deterministic ~5% blind spot, and one reason different runs
reported different kretprobe counts.

The "unregistered hook" test only required the pointers to look like module
text, so a plain `{fn,fn}` pair in a module's `.data` could be read as a
kretprobe and zeroed. It requires the complete unregistered shape now.

`proc_modules_has()` reads all of `/proc/modules`. A single 8 KiB read truncated
on a device with many modules and produced a false "KSU not loaded".

Route/consumer handshake ordering (C-1..C-6). The pselect payload is re-armed
only after the replacement page exists, and the consumer's `sched_setattr` is
waited on before the counters are read. Without that, a landed write is routed
as a miss and the retry frees a page the consumer is still walking.

### 2026-09-25

KernelSU v3.3.0 (32601) sync and loader alignment. Artifact provenance added
under `docs/`.

### 2026-08-20

First public tree.

Dropped the PRFM timing scan and the perf IP-sampling leak. PRFM is an async
hint, and the PKJ110 shell has no `CAP_PERFMON`, so `perf_event_open` always
returns `EACCES`. Neither worked once.

Wrote down the fork-safety rule that everything later depends on: the process
must not exit while `*ashmem_misc.fops` is fake. Plenty of later work is just
applying it.

Bisected `boot_id` / `loggers`. The hybrid UUID — low half near fake KIMAGE, high
half the p0 of `bootid_data` — identified the GhostLock write and pointed at
`loggers[1]` as the slot that needs repairing.

### 2026-07-23

Crash triage of the hybrid-UUID corruption, and the baseline device facts the
leak and repair code builds on (KIMAGE class bits, p0 physmap aliasing).

## Safety notes

- **`su` is not persistent, by design.** On a locked bootloader, persistence
  turns a recoverable state into an irreversible one. This is intended
  behaviour, not a bug.
- **Check `boot_id` before deleting `su`/`ksud`** — cleanup must come *after*
  the health check (see [Cleanup](#cleanup-mandatory-order)).
- **Do not `rmmod kernelsu`** — it panics.
- The device stays modified until reboot (secureguard hooks zeroed,
  `persist.sys.swordfish.*` at 0). Reboot to get back to a clean state.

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
