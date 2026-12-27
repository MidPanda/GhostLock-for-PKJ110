# CVE-2026-43499 "GhostLock" — OPPO Find X8 Ultra (PKJ110)

[中文](README_CN.md)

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
kernel: the secureguard/`oplus` hook neutralization (6/7) and the Swordfish
mitigation props are ColorOS-specific, and the UMH stage assumes this
init/userspace layout. Same vendor with a different kernel sublevel → recompute
the offsets. Different vendor → those stages need work even with an identical
kernel. So "port to another device" only means redoing `src/targets/` if the
kernel differs.

> **Status (hardware-verified on PKJ110):** the current `main` tree (`preload.so`
> 296584 bytes, sha256 `df96feb4…7682`) supports verified root with
> `GHOSTLOCK_MAGICA=1 GHOSTLOCK_SWORDFISH=1` from clean boots (waiting ≥197 s
> after `sys.boot_completed=1`, uptime ≥210 s): it produces
> `ROOT_VERDICT=UMH_VERIFIED` and `start.sh` exit code `0`, with
> `getenforce=Enforcing`, Swordfish props `0/0`, unchanged `boot_id`, `su -c id`
> in `u:r:ksu:s0`, self-deleted root script and resident page pinning that
> avoids delayed post-exit kernel panics. Default `GHOSTLOCK_MAGICA=0` pure
> in-memory mode and the cred-patch fallback are outside that device-verified
> scope — see [Known limitations](#known-limitations).

## Exploit chain

```
1/7 KASLR leak      pselect + boot_id (nfnetlink logger pointer)
2/7 kernel page     skb spray, fake waiter/task/fops page
3/7 FOPS hijack     PI-walk stack left-write: *ashmem_misc.fops = fake_fops
4/7 CFI verify      open ashmem through fake fops; restore misc.fops;
                    repair boot_id render slot and loggers[1]
 ├ 5/7 pipe phys-RW splice/page_cache read-write of physmap/slab
 ├ 6/7 secureguard  zero oplus_secure_guard_new kprobe handlers
 └ 7/7 UMH root     fake work_struct → system_unbound_wq; kernel forks the
                    root script (no setuid/setenforce syscall).
                    With GHOSTLOCK_MAGICA=1: script spawns ksud via setsid in its
                    own session, self-deletes & exits; C (shell context) checks
                    su, restores SELinux, clears props (GHOSTLOCK_SWORDFISH=1)
                    and writes RESULT/end. With MAGICA=0: script restores
                    SELinux and writes RESULT ksu=0 directly.
                    Payload stays resident-pinned until reboot on UMH verdicts.
                    Fallback (non-UMH path): cred patch.
```

## Requirements

- The same kernel build as above (offsets are kernel-image-relative). A ColorOS
  userspace for the vendor-specific stages; a different kernel needs recomputed
  offsets.
- ADB access. Building needs NDK r27d+ (clang 18, `aarch64-linux-android35`).
- **Optional:** the KernelSU v3.3.2 LKM + `ksud`, for the KernelSU load path.
  Root does not require it: the default run is pure in-memory root
  (`GHOSTLOCK_MAGICA=0`, no `su`, no module). `GHOSTLOCK_MAGICA=1` enables the
  KernelSU load stages.
- A locked bootloader is assumed and supported. `su` (when KernelSU is loaded)
  does not survive a reboot: it is surfaced by the loaded module, not written
  to disk (`/` is a read-only erofs mount), and it is gone again after every
  reboot.
- The default run is storage-neutral apart from `/data/local/tmp` (the pushed
  `gl-aso.so` and `start.sh`, `ghostlock-run.log`, `ghostlock_swordfish.txt`,
  the `.ghostlock.lockdir` mutex, the `.ghostlock_bid_before` snapshot, and
  temporary self-deleting `.ghostlock_root.sh` / watcher scripts). Only with
  `GHOSTLOCK_MAGICA=1` does the run write elsewhere: the
  UMH script spawns `ksud late-load` (path resolved by C from the
  manager APK `lib/arm64/libksud.so`) via `setsid` in its own session, then
  self-deletes immediately; KernelSU itself extracts its helpers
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

`_verify_build.py` compiles every `src/*.c` unit and checks an assembly-level
call-graph BFS closure from the kernel dirty-window roots (151 functions across
11 TUs), not a flat list. It forbids `exit`/`_Exit`/`abort` etc. in that
closure; `_exit` is allowed only in reviewed fork-child branches with explicit
per-function budgets (`CHILD_EXIT_BUDGETS` — budget 1 each for the child
`_exit(127)` paths in `install_umh_root` and `run_c_cmd_timeout`). It also
checks scoped `pr_error` rollback blocks, non-fatality of `SYSCHK`, and clean
comment/string-stripped brace syntax.

Output and the reproducible artifact:

| | |
|---|---|
| Path | `build/oppo-findx8ultra/bin/preload.so` |
| Size | 296584 bytes |
| SHA256 | `df96feb4749a52ec98f3c410b4728e80e410570b3b6d4cb64ce48a3dc0977682` |
| Compiler | clang 18.0.4 (NDK r27d), `-O2 -g0 -Wall -Wextra`, zero warnings |

The build is reproducible for a given source tree: rebuilding the same tree
produces the same sha256. Host-side unit tests for the kallsyms line-stream
parser (extracted verbatim from `src/magica.c`, with a negative control that
must fail):

```bash
pwsh -File tests/magica-line-stream/run-harness.ps1
```

## Usage

```bash
# 1. push
adb push build/oppo-findx8ultra/bin/preload.so /data/local/tmp/gl-aso.so
adb push tools/start.sh                          /data/local/tmp/start.sh

# 2. wait at least 3 minutes after a reboot (recommended >=197 s after sys.boot_completed=1)

# 3. run
adb shell
cd /data/local/tmp && sh start.sh 1
```

`start.sh 1` runs the exploit; `sh start.sh` alone shows a menu (0 exits, 1 runs
the exploit). It is a convenience wrapper, not a required part of the exploit —
the payload can be run directly (see below). The wrapper always sets `DEBUG=1`, so
its log is complete; to control verbosity yourself, invoke the payload directly.

**A run leaves the device modified — reboot when done.** The payload has a
300 s timeout by default (`GHOSTLOCK_TIMEOUT`, 5..3600) and is started in its
own process group; a timeout sends SIGTERM and never SIGKILL, because a parked
payload holds a kernel page. `start.sh` writes the run to
`/data/local/tmp/ghostlock-run.log`, removes stale status/script files at the
start of the next run, and reports a **VERDICT** exit status (see
[Exit codes](#exit-codes)). A run that ends `rc=0` or `rc=10` still requires
a reboot; a UMH dirty/parked state requires one immediately.

### Resident pinning process (`GHOSTLOCK_PINNED_RESIDENT`) — never kill it

On `UMH_VERIFIED` and `UMH_UNCONFIRMED` the payload **does not exit after
printing the verdict**. After restoring and verifying `misc.fops` and repairing
`boot_id`, it prints `GHOSTLOCK_PINNED_RESIDENT pid=...` and sleeps in
`pin_pages_resident_forever()` until reboot.

- **Why it must stay alive:** exiting after UMH closes `reclaim_sv` and releases
  the sprayed page back to the kernel allocator while workqueue, PI, file or
  module structures can still reference it, causing delayed UAF kernel panics
  (typically `__arm64_sys_close` faults minutes after exit). Keeping this
  process resident keeps the sprayed page and socket/page pins owned by a
  live process.
- **What `start.sh` does:** it detects `GHOSTLOCK_PINNED_RESIDENT` and stops
  polling immediately — it never kills the process and never blocks waiting
  for it to exit. It maps `_rc` from `ROOT_VERDICT` (`UMH_VERIFIED` → 0,
  `UMH_UNCONFIRMED` → 2) and still runs all normal post-checks (`boot_id`,
  SELinux, Swordfish props, `su`, and `GHOSTLOCK_CLEAN=1` if requested).
- **Cost and `su`:** cost is ~0 CPU (`sigsuspend` sleep) and ~4.3 MB RSS plus
  the pinned kernel pages; an un-reaped `[sh]` zombie child entry (0 CPU, no
  user pages) can remain. When KernelSU is loaded (`GHOSTLOCK_MAGICA=1`), `su`
  comes from the loaded module, so `su -c ...` from any shell works
  independently of this process (in pure in-memory `MAGICA=0` mode there is
  no `su`).
- **Cleanup:** use a normal `adb reboot`. **Do not `kill` it** — killing it
  frees the sprayed page and reintroduces the delayed-UAF panic risk.

Verbosity is gated on `DEBUG` in the payload: with it unset, `pr_info`
diagnostics are suppressed and only step markers (`[+]`/`[-]`) and the final
verdict are printed; with `DEBUG=1` you get the full per-step log.

**Read the verdict before touching anything.** `start.sh` snapshots
`/proc/sys/kernel/random/boot_id` before the run and re-checks it afterwards:

```
[*] boot_id snapshot BEFORE: [a0afc14a-8334-4da8-b561-2ef9efad363f]
[*] boot_id OK [a0afc14a-8334-4da8-b561-2ef9efad363f]
```

If you see `boot_id POLLUTED or MALFORMED`, the slide stage polluted `boot_id`
**in this boot** (checked against this boot's UUID snapshot, matched by `btime`).
In-process repair uses the exploit's own configfs arb-write (retried on its CFI
path once fake fops is active); while the kernel stays up, avoid launching new
apps because nfnetlink `loggers[1]` is also wrong-type corrupted. A **normal
kernel reboot** (`adb reboot`) reloads kernel `.data` and regenerates a fresh,
valid `boot_id` (a new UUID different from the snapshot is normal after reboot).
There is no need to delete `/data/adb` files or `su` — `su` is module-supplied
and disappears with the reboot (see [Cleanup](#cleanup)).

### Direct invocation

The wrapper is optional. Run the payload yourself to control the environment,
including whether `DEBUG` is set:

```bash
cd /data/local/tmp

# Do NOT write `LD_PRELOAD=... timeout 300 ...`: that preloads into `timeout`
# itself, and preload.c's constructor runs the exploit inside `timeout` and
# `_exit()`s before `timeout` ever starts its timer. Set LD_PRELOAD in a
# subshell right before exec (exactly what start.sh does):

# quiet: step markers and verdict only (pure in-memory root, no su)
( LD_PRELOAD=./gl-aso.so exec /system/bin/true )

# verbose: full per-step diagnostics
( DEBUG=1 LD_PRELOAD=./gl-aso.so exec /system/bin/true )

# opt in: load KernelSU + Swordfish props (needs the v3.3.2 manager + ksud)
( GHOSTLOCK_MAGICA=1 GHOSTLOCK_SWORDFISH=1 LD_PRELOAD=./gl-aso.so exec /system/bin/true )
```

Running it directly skips the wrapper's `setsid` process-group isolation,
wall-clock timeout, `boot_id` snapshot and verdict/hazard mapping. In
particular: bare `timeout` only signals the main process while slide's forked
attempt children can outlive it, and after a UMH verdict (`UMH_VERIFIED`,
`UMH_UNCONFIRMED` or `UMH_PAGE_DIRTY`) the payload parks resident and its
re-armed crash guard turns SIGTERM into parking instead of exit — so a timeout
SIGTERM will not make it exit (never follow up with SIGKILL). Capture
`/proc/sys/kernel/random/boot_id` yourself before and after, or prefer
`start.sh 1`, and reboot afterwards.

### Exit codes

The payload prints a `ROOT_VERDICT=` token. All three UMH terminal verdicts
(`UMH_VERIFIED`, `UMH_UNCONFIRMED`, `UMH_PAGE_DIRTY`) **park resident instead
of exiting** — `UMH_VERIFIED` and `UMH_UNCONFIRMED` via
`pin_pages_resident_forever()` (printing `GHOSTLOCK_PINNED_RESIDENT`), and
`UMH_PAGE_DIRTY` via `park_forever()`. The non-UMH terminal paths exit with
`FALLBACK_SU_VERIFIED` → 0 or `FAILED` → 1; early-stage failures before UMH
can return `3` (KASLR slide) or `4` (KERNELSNITCH leak). For a pinned payload,
`start.sh` derives the verdict number from `ROOT_VERDICT` (`UMH_VERIFIED` → 0,
`UMH_UNCONFIRMED` → 2).

`start.sh` turns that into a **verdict** exit code — precedence top to bottom:

| rc | meaning |
|---|---|
| 124 | payload was parked by the timeout (SIGTERM grace expired, still alive). In practice also how `UMH_PAGE_DIRTY` reports on this tree (it parks before the timeout without `GHOSTLOCK_PINNED_RESIDENT`, so timeout+grace fires). NOTHING was cleaned: **reboot now**. |
| 130 | interrupted (INT/TERM trap); SIGTERM sent only to the payload group. |
| 11 | `UMH_PAGE_DIRTY` reported on an exited payload (`_rc=11` or `UMH_PAGE_DIRTY` token seen on an exited payload): a fake work_struct may remain on the sprayed page. **REBOOT REQUIRED now**; no su/boot_id/CLEAN step runs. |
| 2 | `UMH_UNCONFIRMED` (or pinned `ROOT_VERDICT=UMH_UNCONFIRMED`): execve succeeded but no verified `script RESULT`+`script end` was seen. Also a payload rc 0 without a success token, or payload rc 1/3/4 in a run that saw an UMH attempt but no fresh RESULT+end verdict. NOT success, no fallback. (A `start.sh` usage error also exits 2.) |
| 6 | `boot_id` was POLLUTED or MALFORMED after the run (compared against the pre-run UUID snapshot within the same boot, before any reboot) — never success for this run, even if root worked. A subsequent kernel reboot regenerates `boot_id`. |
| 5 | `GHOSTLOCK_CLEAN=1` requested but restoring the swordfish props failed. |
| 10 | verified root success, but a **REBOOT IS REQUIRED** hazard (H-1: secureguard was neutralized while the swordfish mitigation is off / props are still 1; or SELinux was not restored to its pre-run value; or CLEAN restored props while the hooks are still zeroed). |
| 0 | verified root success and no hazard above. |
| 1/3/4 | the payload's own failure code (generic / KASLR-slide / KERNELSNITCH leak miss), passed through unchanged except when an UMH attempt was seen without a fresh RESULT+end verdict (then mapped to 2). |
| 143 | payload died from the timeout SIGTERM during the grace period — never success. Never promoted to 2; higher-precedence codes (11, 6, 5) still win. |

**Never infer kernel state from the exit code alone** — check
`/proc/modules` and `su -c true`. A bare `EXIT=0` from `ksud late-load` is
known to happen while the module is *not* loaded. And only `rc=0` with a
verified `ROOT_VERDICT` token counts as root success; `setenforce` returning 0
means only "SELinux is permissive".

### Cleanup

Root is temporary and lasts until reboot (with UMH pinning, both the payload
and its pinned pages stay alive until reboot too). The short version:
**reboot**, and check two things around it.

```bash
# (a) verify boot_id is healthy BEFORE rebooting
adb shell cat /proc/sys/kernel/random/boot_id

# (b) reboot
adb reboot

# (c) after it comes back, confirm the device is clean
adb shell 'cat /proc/sys/kernel/random/boot_id; ls /system/bin/su; grep -c kernelsu /proc/modules'
#   -> a valid (fresh, different from pre-reboot) UUID, "No such file", and "0"
```

The reboot terminates the resident-pinned / parked payload and frees all sprayed
pages, drops `kernelsu.ko`, restores the original secureguard hooks,
regenerates `boot_id`, and clears `/system/bin/su` (which the module provides at
runtime, so it is not a disk file to delete). Do **not** kill the resident
process manually before rebooting, and do **not** `rmmod kernelsu` — both can
panic.

Step (a) comes first to assess the **live, still-polluted kernel before you
reboot it**: while this kernel is running, slide overwrites the `boot_id`
sysctl table's `data` pointer (`random_table + 0x108`) away from
`sysctl_bootid` and leaves `loggers[1]` pointing into the sysctl table, which
is what crashes newly launched apps touching nfnetlink. A **real kernel reboot**
(`adb reboot` or panic auto-reboot) reloads kernel `.data`/`.bss` from the
kernel image, restoring `random_table`'s pointer and nfnetlink `loggers` and
generating a fresh `boot_id` — so `boot_id` itself **does recover after a
normal reboot**. (Only a userspace/zygote soft reboot without a kernel restart
would not reset it.) After reboot the new UUID is expected to differ from the
pre-run snapshot; checking before reboot mainly tells you how damaged the live
session was while root is still up.

`persist.sys.swordfish.*` is cleared to `0` only if the **opt-in** Swordfish
mitigation is enabled (`GHOSTLOCK_SWORDFISH=1`, which needs
`GHOSTLOCK_MAGICA=1` for `su`), so ART skips the AOT `--oat-fd` path that the
zeroed secureguard hooks break. **By default (`GHOSTLOCK_SWORDFISH=0` and
`GHOSTLOCK_MAGICA=0`) secureguard is still neutralized (6/7) and the props
stay at `1/1`; the run prints an `[!!] H-1: … REBOOT REQUIRED` warning** and
apps launched before the reboot can crash. Reboot afterwards. Nothing restores
the props automatically: `start.sh` puts both back to `1` only under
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

The payload needs **no** variable to run: the default is pure in-memory root
(no KernelSU load, no `su`, no swordfish prop changes). Add `DEBUG=1` for full
per-step diagnostics (note `start.sh` already sets `DEBUG=1` for you). The
launcher passes only `GHOSTLOCK_MAGICA`, `GHOSTLOCK_SWORDFISH` and
`GHOSTLOCK_UMH_WAIT` to the payload; the other payload variables below must be
exported before invoking it directly.

| Variable | Effect |
|---|---|
| `GHOSTLOCK_MAGICA=1` | Enable the KernelSU load stages (opt-in; starts with `1`). The default 0 is pure in-memory root. Required if you want `su`/`ksud`; with it on, a verified RESULT must report `ksu=1`. |
| `DEBUG=1` | Verbose per-step diagnostics instead of markers only. |
| `GHOSTLOCK_ALLOW_KERNEL_MISMATCH=1` | Override the constructor's uname kernel-release gate (default refuses to run on a non-matching kernel build and exits 78). |
| `GHOSTLOCK_MAGICA_MODULE` / `KSU_KMI` | `.ko` path for direct `init_module` / KMI override (default `android15-6.6`). |
| `GHOSTLOCK_KEEP_MODULE=1` | Keep the `.ko` instead of unlinking it. |
| `GHOSTLOCK_MAGICA_ADB=1` | Set adb-root props (default off). |
| `GHOSTLOCK_EMBED_SU=1` / `GHOSTLOCK_WALLPAPER=1` | Install the embedded `su` / set the wallpaper (both default off). |
| `GHOSTLOCK_NO_UMH=1` | Skip UMH root, force the cred-patch path. |
| `GHOSTLOCK_NO_SECUREGUARD=1` / `GHOSTLOCK_NO_SWORDFISH=1` | Skip the secureguard neutralization (6/7) / disable the Swordfish watcher. |
| `GHOSTLOCK_SWORDFISH=1` | Opt-in Swordfish mitigation: the C post-ksud orchestrator / Swordfish watcher set both `persist.sys.swordfish.*` props to 0 (exactly `1`; needs `GHOSTLOCK_MAGICA=1` for `su`). |
| `GHOSTLOCK_KEEP_ENFORCING=1` / `GHOSTLOCK_KEEP_ADB_ROOT=1` | Leave SELinux enforcing / keep adb-root props. |
| `GHOSTLOCK_KILL_ADBD=1` | Kill `adbd` during the load. |
| `GHOSTLOCK_FOPS_MAX_ATTEMPTS` / `GHOSTLOCK_FOPS_SKIP_CFI=1` | Route attempt count (default 24, max 24; fixed at 1 on custom-write path or `GHOSTLOCK_FORCE_KASLR_BASE`) / skip CFI. |

`start.sh`-only launcher variables (not read by the payload):
`GHOSTLOCK_TIMEOUT` (payload timeout, default **300**, 5..3600),
`GHOSTLOCK_UMH_WAIT` (passed through; default 90, 1..180),
`GHOSTLOCK_SETTLE` (post-exit or pinned-resident status-file poll, default
20, 0..120), `GHOSTLOCK_KILL_AFTER_TERM` (grace after the timeout SIGTERM, default
30, 0..120; no SIGKILL is ever sent), `GHOSTLOCK_CLEAN=1` (restore the swordfish
props to 1 via a live `su`). At the start of the next run `start.sh` removes
stale `ghostlock_swordfish.txt` / status and script files; `ghostlock-run.log`
is kept as the run record.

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

Two load paths: **ksud late-load** (what the UMH script spawns via
`/system/bin/setsid` in its own session —
`$KSUD late-load --package-name me.weishu.kernelsu --allow-shell`, with `KSUD`
resolved from the manager APK `lib/arm64/libksud.so`; the post-load verification
runs in C in `u:r:shell:s0`) or the **direct `init_module`** fallback from
`magica.c` (with `GHOSTLOCK_MAGICA_MODULE` / `KSU_KMI` overrides).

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
src/umh_root.c        UMH injection + minimal UMH script + C post-ksud orchestration + Swordfish watcher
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

1. **Stage-1 slide pselect PI race is probabilistic.** A miss in the PI race
   window can fault in `rt_mutex_adjust_pi` / `try_to_wake_up` on `fake_task`
   and panic the kernel before stage 2. Once stage 1 succeeds, FOPS and UMH
   stages run deterministically relative to that race. Waiting ≥3 minutes
   after `boot_completed` (recommended ≥197 s) is the supported baseline;
   reliability is not a guaranteed fixed percentage.

2. **A slide failure can pollute `boot_id` with no repair from slide itself.**
   In-process repair needs `configfs_write_once()`, which only works after
   `*ashmem_misc.fops` is hijacked — downstream of slide. A slide failure is
   reported with a reboot instruction rather than exiting silently. While
   that kernel stays up, `loggers[1]` may remain wrong-type corrupted and
   newly launched apps touching nfnetlink can crash. A normal kernel reboot
   reloads `.data` and regenerates a fresh `boot_id` (see [Cleanup](#cleanup));
   live in-process repair is only needed to keep the current boot running.

3. **Slide attempt budget is not tied to a wall-clock deadline.**
   `SLIDE_MAX_POLLUTED_ATTEMPTS = 3` stops the loop after three attempts that
   reached pselect instead of spending the full `SLIDE_MAX_ATTEMPTS = 20`
   budget re-dirtying `boot_id`. The slide loop does not share a wall-clock
   deadline with the launcher's default 300 s timeout.

4. **Device-verified root scope is `GHOSTLOCK_MAGICA=1 GHOSTLOCK_SWORDFISH=1`.**
   Not covered by that device verification: default pure in-memory
   `GHOSTLOCK_MAGICA=0` (its script writes `RESULT ksu=0` and
   `umh_root_verified` can still become 1, while `start.sh` flags H-1 as
   `rc=10` if props stay `1/1`), cred-patch fallback, and failure-injection /
   `EAGAIN` / `UMH_PAGE_DIRTY` runtime paths (covered only by static
   `_verify_build.py` checks on the dirty-window BFS closure). Static checks
   are not runtime verification.

5. **Cred-patch fallback is not verified.** The device-verified root path is
   UMH. `UMH_UNCONFIRMED` parks resident (`GHOSTLOCK_PINNED_RESIDENT`) and is
   never a fallback success, and fallback is never tried after UMH execve
   (`umh_root_done=1`).

6. **Only PKJ110 on this exact kernel build is verified.** Offsets are
   kernel-image-relative: another device on the same kernel build should in
   principle work unchanged, and one on a different kernel may work after
   recomputing `src/targets/`, but those are unverified expectations. On a
   non-ColorOS build, the `oplus` hook scan (6/7) degrades to a no-op and
   Swordfish prop clearing is OPPO-specific.

7. **Repairing `boot_id` inside slide itself (before FOPS hijack) is not
   available.** Once fake fops is active, `restore_slide_boot_id()` repairs
   `boot_id` in-process via configfs; repairing `render_slot` directly from
   the slide failure path without FOPS hijack would require the constrained
   write to write an attacker-chosen pointer value, which is not established.

8. **Slide failure signatures have one non-failure lookalike.** The genuine
   no-progress signature is `calls=0` with `last_sched_ret=-1` (consumer
   never issued `sched_setattr`, so PI walk did not run). By contrast,
   `requeue rc=-1 errno=35` (`EDEADLK`) alone is expected on this kernel and
   is **not** itself a failure signal. Root obtained via FOPS does not imply
   slide succeeded.

9. **Resident pinning holds kernel pages until reboot.** The pinned process
   and pages stay in memory until reboot. Note also that `UMH_PAGE_DIRTY`
   parks via `park_forever()` without `GHOSTLOCK_PINNED_RESIDENT`, so
   `start.sh` normally surfaces it as `rc=124` after `GHOSTLOCK_TIMEOUT` +
   `GHOSTLOCK_KILL_AFTER_TERM` rather than `rc=11` (in both cases it refuses
   to run `su`/CLEAN and requires an immediate reboot).

## Changelog

No version tags. Entries are by date, oldest last. Each entry lists the changes
that landed on that date.

### 2026-12-27

1. Verdict protocol: the payload prints a machine-readable `ROOT_VERDICT=` token
   and `start.sh` maps it to a verdict exit code: verified root with no hazard
   is `0`, `UMH_UNCONFIRMED` is `2`, `FAILED` is `1`, `UMH_PAGE_DIRTY` is `11` (or
   `124` when the payload parks before timeout); REBOOT-REQUIRED hazards are
   `10`, polluted `boot_id` `6`, failed `GHOSTLOCK_CLEAN` `5`, a timeout-parked
   payload `124` and trapped INT/TERM `130`.
2. Minimal UMH root script and C post-ksud orchestration: C resolves `KSUD`
   (`lib/arm64/libksud.so` next to the manager APK via `pm path` in shell
   context). With `GHOSTLOCK_MAGICA=1` the UMH script (`write_root_script`)
   spawns `/system/bin/setsid "$KSUD" late-load --package-name me.weishu.kernelsu
   --allow-shell` in its own session (never sharing a process group with
   module scripts, never running `pm`/`su`/`setprop` in `u:r:kernel:s0`), then
   self-deletes and exits within 0 s. The C orchestrator
   (`umh_magica_post_ksud_c`, running in `u:r:shell:s0`) waits for `kernelsu`
   in `/proc/modules` and executable `su`, settles 5 s for `load_policy`,
   runs bounded `su -c` checks (`run_c_cmd_timeout`), sets and reads back
   Swordfish props via `__system_property_get`, double-verifies kernel SELinux
   and `/sys/fs/selinux/enforce` against `sel_orig` (also restored from
   TERM/INT/HUP traps) and appends a timestamped `script RESULT` / `script end`
   pair to the verified baseline status inode so `umh_sf_poll` closes the
   loop. With `GHOSTLOCK_MAGICA=0` the script restores SELinux and writes
   `RESULT ksu=0` directly.
3. Strict UMH verification and dirty-page protocol: `UMH_VERIFIED` requires a
   fresh `script RESULT` followed by `script end` on the baseline inode
   (`O_EXCL|O_NOFOLLOW` creation, `dev/ino` check), `enforce=` equal to the
   pre-drop SELinux value, consistent `ksu`/`sf` across RESULT and end, and
   `ksu=1` when `GHOSTLOCK_MAGICA=1`. Missing that within the bounded wait
   yields `UMH_UNCONFIRMED` (`rc=2`), never cred-patch fallback after UMH
   execve. Any failure after a worklist link attempt marks the page dirty
   (no reuse, no fallback, no pwq counter rollback);
   `SLIDE_MAX_POLLUTED_ATTEMPTS = 3` bounds `boot_id` re-dirtying.
4. Resident page pinning: on `UMH_VERIFIED` and `UMH_UNCONFIRMED` `main.c` calls
   `pin_pages_resident_forever()` (prints `GHOSTLOCK_PINNED_RESIDENT` and pauses
   with the crash guard re-armed) instead of `_exit()` freeing the sprayed page
   (which caused 11–45 s delayed `__arm64_sys_close` panics); `UMH_PAGE_DIRTY`
   parks via `park_forever()`. `start.sh` detects `GHOSTLOCK_PINNED_RESIDENT`,
   never kills or waits on it, maps `_rc` from the verdict and runs full
   post-checks.
5. Hazard and launcher rules: secureguard neutralization stays on by default;
   Swordfish mitigation is opt-in (`GHOSTLOCK_SWORDFISH=1`, needs
   `GHOSTLOCK_MAGICA=1` for `su`). Verified root with mitigation off / props
   still `1`, SELinux not restored, or CLEAN re-enabling AOT while hooks are
   zeroed returns `10` with `REBOOT REQUIRED`. `start.sh` uses a single-pass
   `awk` status parser and pure LF line endings, cleans stale status/script
   files at the start of the next run, runs with a default 300 s timeout
   (5..3600) in its own process group, sends SIGTERM only (never SIGKILL), and
   supports `GHOSTLOCK_SETTLE`, `GHOSTLOCK_KILL_AFTER_TERM` and
   `GHOSTLOCK_CLEAN=1` readback rules.
6. Audit hardening and build tooling: pipe short-write slot restoration and
   rollback hygiene, non-fatal `SYSCHK`, scoped `pr_error` rollback fixes,
   configfs/`boot_id` repair verification and audited child `_exit` budgets
   (`CHILD_EXIT_BUDGETS`). `_verify_build.py` compiles every `src/*.c` and
   checks an assembly call-graph BFS closure from dirty-window roots (151
   functions across 11 TUs); `python _build.py` reports `BUILD-CHECK PASS`.
   Artifact `preload.so`: 296584 bytes, sha256
   `df96feb4749a52ec98f3c410b4728e80e410570b3b6d4cb64ce48a3dc0977682`.
7. Verified result (`GHOSTLOCK_MAGICA=1 GHOSTLOCK_SWORDFISH=1`, clean boots with
   >=197 s settle): `ROOT_VERDICT=UMH_VERIFIED`, `start.sh rc=0`, `Enforcing`,
   Swordfish props `0/0`, unchanged `boot_id`, `su -c id` in `u:r:ksu:s0` and
   self-deleted root script, with no delayed post-exit kernel panic and ~0 CPU /
   ~4.3 MB RSS overhead from the resident payload. Stage-1 slide pselect PI
   race remains probabilistic.
8. READMEs updated to match the final behavior: artifact sha256, timeout and
   exit-code table, environment variable defaults, resident pinning,
   `boot_id` reboot recovery semantics, limitations and this changelog.

### 2026-12-13

Kernel memory safety:

1. `dirty`, `cfi_dirty_seen` and `misc_fops_maybe_fake` are assigned when the
   hijack is observed rather than only after a subsequent
   `configfs_write_once()` succeeds, so a short write (`SIGALRM` `EINTR`) can
   no longer reach `fail:` with the flags clear and exit while
   `*ashmem_misc.fops` still references the sprayed page.
2. The consumer-active abort in `do_pselect_fake_lock_route()` reads
   `consumer_calls`/`consumer_success` and sets dirty markers before
   breaking, so a landed store is never routed as a clean miss.
3. The hijack test masks off the low two bits (rb-tree color) and compares
   against `fake_fops|color` rather than bare `fake_fops`.
4. `make_pipe_object()` returns `int` instead of calling `SYSCHK(pipe())`
   (implicit `exit(-1)`); on failure it closes opened descriptors and returns
   `(uintptr_t)-1`. A `-1`-guarded close helper prevents closing stdin or
   double-closing on reset.
5. Short forge writes call `pipe_restore_slot()` to restore `pipe_buffer`
   fields so cleanup never calls `put_page()` on a page the pipe never owned.
6. Allocation-failure paths (`prepare_ctxs()`, `try_put_blob_no_zeros()`,
   `try_put_blob_zero_at()`, `clone_child()`) return failure instead of
   calling `exit()` inside the dirty window, and `prepare_kernel_page()`
   checks the return values.

Root stage:

7. `/data/local/tmp/ksyms.txt` is created with `O_EXCL|O_NOFOLLOW` at mode 0600
   and validated with `fstat()` on the open descriptor, preventing shell-uid
   symlink redirection of a root write.
8. `magica_find_libksud_recursive()` only accepts `libksud.so` regular files
   owned by root or shell and not group- or world-writable, matching the
   check applied to the module before executing as root.
9. `install_umh_root()` reports success from reading back the root script's
   status file rather than `kernel_execve()` alone.

SELinux and boot_id:

10. `/sys/fs/selinux/enforce` restoration runs both on the normal path and in
    a `TERM INT HUP` trap, so an interrupted run cannot stay permissive.
11. `restore_slide_boot_id()` requires a pre-leak snapshot and a 36-byte UUID
    match to confirm success (never UUID shape alone) and uses the
    KASLR-independent P0 physmap alias.

Process lifecycle:

12. `collect_root_child()` waits 45 s (enough for the child's ~36 s of stages)
    and kills and reaps the child on timeout instead of leaving it running.
13. `slide_pselect_stack_copy()` returns `-1` instead of exiting; inter-thread
    handshakes are bounded so a dead peer fails the attempt instead of
    blocking on the 60 s `select` timeout.

Power:

14. Busy-wait poll loops in `main.c` and `slide.c` replace `yield` (which does
    not deschedule on arm64) with `sleep`.
15. Threads whose last observer has returned sleep for 30 s between wakeups
    instead of 1 s, cutting timer wakeups by 30x.
16. `consumer_thread` is retired after the route and `punch_consume_stop`
    allows its loop to terminate cleanly.
17. The pipe stage helper child is bounded to about 20 minutes so failure
    paths cannot leave it sleeping until reboot holding mm_struct slabs.

Build and tooling:

18. `.gitattributes` pins line endings (`*.bat` stays CRLF for `cmd.exe`).
19. `_rebuild.bat` invokes the clang `.cmd` wrapper with `call` so `cmd.exe`
    propagates build failures instead of returning success.
20. The NDK path is read from `ANDROID_NDK_HOME`, `NDK_ROOT` or `NDK`.
21. `_verify_build.py` replaces the junction-same-path comparison with failing
    existence and non-empty checks.
22. `src/build` and `src/assets` junctions are no longer tracked.
23. `tools/start.sh` provides a structural `boot_id` check and never sends
    SIGKILL to a parked payload.
24. `tests/magica-line-stream` host parser harness added.
25. `start.sh` accepts only `[0|1]` (no external `a.so` mode; menu `0` exits),
    cleans stale `ghostlock_swordfish.txt` and temporary script files at the
    start of each run while keeping `ghostlock-run.log` and the
    boot-time-tagged `.ghostlock_bid_before` snapshot, and drops the unused
    `GHOSTLOCK_KSU_INSTALL` notice.
26. Cleanup documentation reflects observed device behavior: `/system/bin/su`
    is supplied by the module at runtime, `/data/adb/ksud` and `ksu/bin/*`
    are KernelSU's own state (~5 MB of extracted helpers on the
    `GHOSTLOCK_MAGICA=1` path), and `start.sh` restores swordfish props only
    under `GHOSTLOCK_CLEAN=1` while root is live.
27. Documentation clarifies that the wrapper is optional and `DEBUG` is a
    payload-level choice (hardcoded to 1 by `start.sh`), removes an unperformed
    pthread/join checker claim and corrects the v3.3.1/v3.3.2 offset notes.

KernelSU v3.3.2 (32767) is supported and verified on device.
`KERNEL_SU_UAPI_VERSION` 5 to 7 is not read by this loader; vermagic is
unchanged.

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
- **A normal kernel reboot recovers a polluted `boot_id` — but the pre-reboot
  kernel is still damaged.** Until the kernel actually restarts, `loggers[1]`
  remains a dangling pointer and new processes touching nfnetlink can crash.
  Reboot with `adb reboot` (do not rely on zygote/userspace soft reboot, which
  keeps the same kernel and does not reset kernel `.data`). After a real
  reboot, `boot_id` will be a new valid UUID (different from before) — that is
  normal (see [Cleanup](#cleanup)).
- **Do not `rmmod kernelsu`** — it panics.
- **Do not kill the resident-pinned payload (`GHOSTLOCK_PINNED_RESIDENT`).**
  It sleeps in `pause()` holding the sprayed page and kernel references; killing
  it frees the pinned page and can trigger a delayed UAF kernel panic. Reboot instead.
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
