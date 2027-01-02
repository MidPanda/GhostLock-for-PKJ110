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
kernel: the secureguard/`oplus` hook neutralization (6/7) and the optional
Swordfish prop mitigation are ColorOS-specific, and the UMH stage assumes this
init/userspace layout. Same vendor with a different kernel sublevel → recompute
the offsets. Different vendor → those stages need work even with an identical
kernel. So "port to another device" only means redoing `src/targets/` if the
kernel differs.

> **Status (hardware-verified on PKJ110):** the current source tree (`preload.so`
> 298488 bytes, sha256 `0216322e…9247`) supports verified root with
> `GHOSTLOCK_MAGICA=1 sh start.sh 1` from clean boots (waiting ≥197 s after
> `sys.boot_completed=1`, uptime ≥210 s, **at most one run per boot**): it
> produces `ROOT_VERDICT=UMH_VERIFIED` and `start.sh` exit code `0`, with
> `getenforce=Enforcing`, Swordfish props at their default `1/1`, `/proc`
> `boot_id` byte-identical to the pre-run snapshot (`random_table[4].data`
> pointing back to `sysctl_bootid` and `loggers[1][0]` cleared to 0),
> `su -c id` as `uid=0(root)` in `u:r:ksu:s0`, cold-started apps launching
> normally, self-deleted root script and resident page pinning. The
> `GHOSTLOCK_MAGICA=0` pure in-memory mode (especially combined with
> `GHOSTLOCK_EMBED_SU=1`) and the cred-patch fallback are outside that
> device-verified scope — see [Known limitations](#known-limitations).

## Exploit chain

```
1/7 KASLR leak      pselect + boot_id (nfnetlink logger pointer)
2/7 kernel page     skb spray, fake waiter/task/fops page
3/7 FOPS hijack     PI-walk stack left-write: *ashmem_misc.fops = fake_fops
4/7 CFI verify      open ashmem through fake fops; repair boot_id render slot,
                    loggers[1][0] and sysctl_bootid; restore misc.fops
 ├ 5/7 pipe phys-RW splice/page_cache read-write of physmap/slab
 ├ 6/7 secureguard  zero oplus_secure_guard_new kprobe handlers
 └ 7/7 UMH root     fake work_struct → system_unbound_wq; kernel forks the
                    root script (no setuid/setenforce syscall).
                    With GHOSTLOCK_MAGICA=1: script spawns ksud via setsid in its
                    own session, self-deletes & exits; C (shell context) checks
                    su, restores SELinux, clears props only if
                    GHOSTLOCK_SWORDFISH=1, and writes RESULT/end. With MAGICA=0: script restores
                    SELinux and writes RESULT ksu=0 directly.
                    Payload stays resident-pinned until reboot on UMH verdicts.
                    Fallback (non-UMH path): cred patch.
```

## Requirements

- The same kernel build as above (offsets are kernel-image-relative). A ColorOS
  userspace for the vendor-specific stages; a different kernel needs recomputed
  offsets.
- ADB access. Building needs NDK r27d+ (clang 18, `aarch64-linux-android35`).
- **Recommended:** the KernelSU v3.3.2 LKM + `ksud` (via the manager APK), for
  the hardware-verified load path. The device-verified daily route is
  `GHOSTLOCK_MAGICA=1 sh start.sh 1`; bare `sh start.sh 1` defaults
  `GHOSTLOCK_MAGICA` to `0` (pure in-memory mode, no `su`), which is outside
  the device-verified scope.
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
| Size | 298488 bytes |
| SHA256 | `0216322eb6d100a417ee7f347c89fd40c1b08798ccb0f9d871177274f7b59247` |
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

# 3. run (verified KernelSU load path; once per boot)
adb shell
cd /data/local/tmp && GHOSTLOCK_MAGICA=1 sh start.sh 1
```

`start.sh 1` runs the exploit; `sh start.sh` alone shows a menu (0 exits, 1 runs
the exploit). Pass `GHOSTLOCK_MAGICA=1` explicitly: `start.sh` defaults
`GHOSTLOCK_MAGICA` to `0` when unset, whereas the hardware-verified route loads
KernelSU. It is a convenience wrapper, not a required part of the exploit — the
payload can be run directly (see below). By default the wrapper runs the payload
**without verbose diagnostics** (`DEBUG=0`); to turn on full per-step logging,
pass `DEBUG=1` yourself: `DEBUG=1 GHOSTLOCK_MAGICA=1 sh start.sh 1`.

**A run leaves the device modified — reboot when done.** The payload has a
300 s timeout by default (`GHOSTLOCK_TIMEOUT`, 5..3600) and is started in its
own process group; a timeout sends SIGTERM and never SIGKILL, because a parked
payload holds a kernel page. `start.sh` writes the run to
`/data/local/tmp/ghostlock-run.log`, removes stale status/script files at the
start of the next run, and reports a **VERDICT** exit status (see
[Exit codes](#exit-codes)). It enforces a single-instance mkdir lock (returns
`9` on concurrent runs; a stale lock left by a hard reboot is reclaimed once its
recorded pid is dead, non-`start.sh` or recycled to another command;
`GHOSTLOCK_NO_LOCK=1` disables the lock and is not recommended). A run that
ends `rc=0` still leaves the kernel modified and requires a reboot when you are
done; `rc=6`, `rc=10`, `rc=11` and `rc=124` require a reboot immediately.

### Resident pinning process (`GHOSTLOCK_PINNED_RESIDENT`) — never kill it

On `UMH_VERIFIED` and `UMH_UNCONFIRMED` the payload **does not exit after
printing the verdict**. After restoring and verifying `misc.fops` and repairing
`boot_id`, it prints `GHOSTLOCK_PINNED_RESIDENT pid=...` and sleeps in
  `pin_pages_resident_forever()` (which arms the crash guard on entry) until
  reboot. If the final gate cannot verify `boot_id`/loggers repair after
  `misc.fops` is restored, it prints `ROOT_VERDICT=BOOTID_UNREPAIRED` and still
  parks resident rather than releasing the dirty kernel page.

- **Why it must stay alive:** exiting after UMH closes `reclaim_sv` and releases
  the sprayed page back to the kernel allocator while workqueue, PI, file or
  module structures can still reference it, causing delayed UAF kernel panics
  (typically `__arm64_sys_close` faults minutes after exit). Keeping this
  process resident keeps the sprayed page and socket/page pins owned by a
  live process.
- **What `start.sh` does:** it detects `GHOSTLOCK_PINNED_RESIDENT` and stops
  polling immediately — it never kills the process and never blocks waiting
  for it to exit. It maps `_rc` from `ROOT_VERDICT` (`UMH_VERIFIED` → 0,
  `UMH_UNCONFIRMED` → 2, `BOOTID_UNREPAIRED` → 6). Swordfish props `1/1` are
  informational only. `GHOSTLOCK_CLEAN=1` runs `su`/`setprop` only on a clean
  `_rc=0` run with no boot_id/SELinux hazard; on any risky state it is skipped
  with zero `su` calls.
- **Cost and `su`:** cost is ~0 CPU (`pause()` sleep loop) and ~4.3 MB RSS plus
  the pinned kernel pages; an un-reaped `[sh]` zombie child entry (0 CPU, no
  user pages) can remain. When KernelSU is loaded (`GHOSTLOCK_MAGICA=1`), `su`
  comes from the loaded module, so `su -c ...` from any shell works
  independently of this process (in pure in-memory `MAGICA=0` mode there is
  no `su`).
- **Cleanup:** use a normal `adb reboot`. **Do not `kill` it** — killing it
  frees the sprayed page and reintroduces the delayed-UAF panic risk.

Verbosity is gated on `DEBUG` in the payload (`gl_debug()` is true only when
`DEBUG` starts with `1`): `start.sh` passes `DEBUG=0` by default (or `1` when
you set `DEBUG=1` in its environment). In quiet mode `pr_info` diagnostics (such
as `cfg rd:` lines and per-step chatter) are suppressed, while `pr_success` /
`pr_warning` / `pr_error` output — step markers (`[+]`/`[-]`), the
`【boot_id修复】` summary, `ROOT_VERDICT=` and `GHOSTLOCK_PINNED_RESIDENT` — is
still printed and written to `ghostlock-run.log`. All tokens `start.sh` checks
for belong to those always-printed macros, so quiet mode never affects verdict
or exit-code mapping.

**Read the verdict before touching anything.** `start.sh` snapshots
`/proc/sys/kernel/random/boot_id` before the run and re-checks it afterwards:

```
[*] boot_id snapshot BEFORE: [a0afc14a-8334-4da8-b561-2ef9efad363f]
[*] boot_id OK [a0afc14a-8334-4da8-b561-2ef9efad363f]
```

On normal success `boot_id` is **repaired in place** to match the pre-run
snapshot: `restore_slide_boot_id()` restores the 16-byte `sysctl_bootid` UUID
buffer from the snapshot when needed, writes `0` to **`loggers[1][0]`**
(`P + 8`, the slot `rb_erase` store ② actually overwrote), and restores the
`random_table[4].data` render slot to `sysctl_bootid` — it **never writes `P`**
(`loggers[0][1]`, which still holds `&nfulnl_logger`). When all slots and
`/proc` `boot_id` already verify clean it takes a **read-only fast path (0
kernel writes)**; otherwise it uses bounded write+readback retries (at most 8 per
mismatched slot, 20 ms apart) and aborts immediately on `EINTR` (2 s SIGALRM).

If you see `boot_id POLLUTED or MALFORMED` or `ROOT_VERDICT=BOOTID_UNREPAIRED`
(**`rc=6`**), repair was not confirmed **in this boot**. Do **not** kill any
resident payload pid, do **not** re-run GhostLock in the same boot, and do **not**
delete the retained `.ghostlock_bid_before` snapshot. Perform a **normal kernel
reboot** (`adb reboot`): reloading kernel `.data` restores `random_table` and
nfnetlink `loggers` and regenerates a fresh, valid `boot_id` (a new UUID
different from the snapshot is normal after reboot). There is no need to delete
`/data/adb` files or `su` — `su` is module-supplied and disappears with the
reboot (see [Cleanup](#cleanup)).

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

# verified route: load KernelSU (needs the v3.3.2 manager + ksud)
( GHOSTLOCK_MAGICA=1 LD_PRELOAD=./gl-aso.so exec /system/bin/true )

# optional: also zero the Swordfish props to 0/0 (not required for app safety)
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
`GHOSTLOCK_MAGICA=1 sh start.sh 1`, and reboot afterwards.

### Exit codes

The payload prints a `ROOT_VERDICT=` token. All three UMH terminal verdicts
(`UMH_VERIFIED`, `UMH_UNCONFIRMED`, `UMH_PAGE_DIRTY`) **park resident instead
of exiting** — `UMH_VERIFIED` and `UMH_UNCONFIRMED` via
`pin_pages_resident_forever()` (printing `GHOSTLOCK_PINNED_RESIDENT`), and
`UMH_PAGE_DIRTY` via `park_forever()`. The non-UMH terminal paths exit with
`FALLBACK_SU_VERIFIED` → 0 or `FAILED` → 1; early-stage failures before UMH
can return `3` (KASLR slide) or `4` (KERNELSNITCH leak); post-slide early exits
whose repair is unconfirmed also print `ROOT_VERDICT=BOOTID_UNREPAIRED` before
exiting. For a pinned payload, `start.sh` derives the initial verdict number
from `ROOT_VERDICT` (`UMH_VERIFIED` → 0, `UMH_UNCONFIRMED` → 2,
`UMH_PAGE_DIRTY` → 11, `BOOTID_UNREPAIRED` → 6).

`start.sh` maps those to a **VERDICT** exit code. Early returns run first
(`124` for timeout-parked or INT/TERM-parked, `11` for dirty UMH page, `130`
for clean INT/TERM exit, `9` for concurrent-run lock refusal — none of
`124`/`11`/`130` run `su` or CLEAN). `78` is returned directly by the
`start.sh` kernel-release pre-check (or passed through from the payload
constructor when unverified and no higher code wins). After post-checks, final precedence depends on whether root was
verified: `_verified=1` → `6 > 5 > 10 > 0`; `_verified=0` →
`6 > 10 > 5 > 2 > payload rc`.

| rc | meaning |
|---|---|
| 124 | payload was still alive after the timeout SIGTERM + `GHOSTLOCK_KILL_AFTER_TERM` grace (or after the INT/TERM trap's 8 s grace), or SIGINT/SIGTERM arrived while it was already parked. `UMH_PAGE_DIRTY` surfaces here when it parks via `park_forever()` without `GHOSTLOCK_PINNED_RESIDENT`. Only a read-only settle poll runs; no `su`/CLEAN. **Reboot now**. |
| 130 | INT/TERM trap fired, SIGTERM was sent to the payload group and it exited within the 8 s grace (if it is still alive after 8 s, the trap exits `124` instead). No `su`/CLEAN. |
| 11 | payload exited with `_rc=11` or `UMH_PAGE_DIRTY` token on a non-timeout-parked run (dirty UMH page). **REBOOT REQUIRED now**; returned before boot_id/CLEAN checks, no `su` runs. |
| 9 | another `start.sh` instance holds the live lock (or a `ghostlock-run` orphan group is still alive), or lock acquisition failed. |
| 6 | `boot_id` was POLLUTED/MALFORMED vs the pre-run UUID snapshot, or `ROOT_VERDICT=BOOTID_UNREPAIRED` appears **anywhere** in this run's new log segment (full-segment grep, never masked by an earlier verdict token). Masks a root success. **Do not kill resident pid, do not re-run in this boot — reboot normally**; `.ghostlock_bid_before` snapshot is retained. |
| 5 | `GHOSTLOCK_CLEAN=1` was eligible (clean `_rc=0` run) and executed, but restoring the Swordfish props failed. |
| 10 | SELinux was **not** restored to `Enforcing` / pre-run enforce state (`_selinux_bad=1`); this is now the only trigger for `_h1_hazard`. Swordfish props staying `1/1` **never** cause `rc=10`. |
| 0 | verified root success and no hazard above (Swordfish props may be `1/1` or `0/0`). |
| 1/3/4 | the payload's own failure code (generic / KASLR-slide / KERNELSNITCH leak miss), passed through when unverified and not remapped to 2/5/6/10. |
| 2 | `UMH_UNCONFIRMED` / payload `_rc=2` (`_unconfirmed=1`) / unconfirmed UMH attempt without fresh RESULT+end, or payload `rc=0` without a verified token (when unverified and no higher code wins). (`start.sh` usage error also exits 2.) |
| 78 | kernel release mismatch: refused by the `start.sh` pre-check before running payload, or payload constructor rejected it (passed through on an unverified run without 6/10/5/2). |
| 143 | payload died from the timeout SIGTERM during grace period — never success; passed through only when unverified and no higher-precedence code (6, 10, 5, 2) wins. |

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
reboot it**: while this kernel is running, an unrepaired slide write leaves the
`random_table[4].data` render slot (`0x22294e8` image offset) pointing at
`loggers[0][1]` (`0x2102698` image offset) instead of `sysctl_bootid` and leaves
`loggers[1][0]` (`0x21026a0`) holding the render-slot pointer `L` instead of
NULL. On a completed run both slots are verified repaired; if repair was not
confirmed (`rc=6`), apps launched before reboot could touch inconsistent
kernel state. A **real kernel reboot** (`adb reboot`) reloads kernel `.data`/
`.bss` from the kernel image, restoring `random_table`'s pointer and nfnetlink
`loggers` and generating a fresh `boot_id`. (A userspace/zygote soft reboot
without a kernel restart would not reset them.) After reboot the new UUID is
expected to differ from the pre-run snapshot.

`persist.sys.swordfish.*` props staying at `1/1` do **not** make `start.sh`
return a hazard and do **not** block `rc=0`: once `boot_id`/`loggers` are
repaired and SELinux is `Enforcing`, apps cold-start normally with `1/1`
props. Swordfish mitigation (`GHOSTLOCK_SWORDFISH=1`) is purely optional; if
you requested it and props are not `0/0`, the script prints an informational
note only (no reboot required for props alone). `GHOSTLOCK_CLEAN=1` restores
props to `1` via live `su` only on a clean `rc=0` run (it skips `su` entirely
on risky runs). These are `persist.*` properties: `0/0` props alone do not need
a reboot and are harmless for app launches, but do **not** rely on reboot alone
to restore `1/1` — use root `setprop ... 1` or `GHOSTLOCK_CLEAN=1` on a clean
run. ("Back to a clean state" after reboot refers to kernel `.data`, hooks,
`boot_id` and runtime `su`.)

Nothing under `/data/adb` needs manual removal. On a device that already runs
KernelSU, `/data/adb/ksud`, `ksu/bin/*` and `ksu/.allowlist` are KernelSU's own
state (it re-extracts the helpers on every late-load) plus whatever modules you
have installed; they are not this exploit's residue and deleting them
accomplishes nothing.

### Environment variables

The device-verified invocation is `GHOSTLOCK_MAGICA=1 sh start.sh 1` (KernelSU
load, default slide topology, Swordfish props left at `1/1`). Without
`GHOSTLOCK_MAGICA=1` the payload defaults to pure in-memory root (`MAGICA=0`,
no KernelSU load, no `su`), which is outside that verified scope. `start.sh` launches the payload inside `setsid sh -c`, which inherits the
launcher's whole environment. The script explicitly overwrites and exports four
payload settings: `GHOSTLOCK_MAGICA`, `GHOSTLOCK_SWORDFISH`,
`GHOSTLOCK_UMH_WAIT` (default `90`, range `1..180` seconds) and `DEBUG`
(default `0`). Any **other** payload variable below can be passed straight
through `start.sh` by exporting it beforehand or prefixing the command (e.g.
`GHOSTLOCK_NO_UMH=1 GHOSTLOCK_MAGICA=1 sh start.sh 1`) — or set directly when
invoking the payload without `start.sh`.

| Variable | Effect |
|---|---|
| `GHOSTLOCK_MAGICA=1` | Enable the KernelSU load stages (the device-verified route). The default 0 is pure in-memory root (unverified; do not combine with `GHOSTLOCK_EMBED_SU=1`). With `1`, a verified RESULT must report `ksu=1` and `su` is available. |
| `DEBUG=1` | Enable verbose `pr_info` per-step diagnostics. **Off by default** — `start.sh` passes `DEBUG=0` unless you set `DEBUG=1` on its command line (`DEBUG=1 GHOSTLOCK_MAGICA=1 sh start.sh 1`); for direct invocation use `( DEBUG=1 LD_PRELOAD=./gl-aso.so exec /system/bin/true )`. |
| `GHOSTLOCK_ALLOW_KERNEL_MISMATCH=1` | Bypass the uname kernel-release gate in both `start.sh` pre-check and payload constructor (both default to refusing a non-matching kernel with exit `78`; exact `1` only). |
| `GHOSTLOCK_MAGICA_MODULE` / `KSU_KMI` | `.ko` path for direct `init_module` / KMI override (default `android15-6.6`). |
| `GHOSTLOCK_KEEP_MODULE=1` | Keep the `.ko` instead of unlinking it. |
| `GHOSTLOCK_MAGICA_ADB=1` | Set adb-root props (default off). |
| `GHOSTLOCK_EMBED_SU=1` / `GHOSTLOCK_WALLPAPER=1` | Install the embedded `su` / set the wallpaper (both default off). |
| `GHOSTLOCK_NO_UMH=1` | Skip UMH root, force the cred-patch path. |
| `GHOSTLOCK_NO_SECUREGUARD=1` / `GHOSTLOCK_NO_SWORDFISH=1` | Skip the secureguard neutralization (6/7) / disable the entire Swordfish mitigation (watcher, C post-ksud prop zeroing and script `SF_ENABLE` all skipped). |
| `GHOSTLOCK_SWORDFISH=1` | Opt-in Swordfish mitigation: the C post-ksud orchestrator / Swordfish watcher set both `persist.sys.swordfish.*` props to 0 (exactly `1`; needs `GHOSTLOCK_MAGICA=1` for `su`). |
| `GHOSTLOCK_KEEP_ENFORCING=1` / `GHOSTLOCK_KEEP_ADB_ROOT=1` | Leave SELinux enforcing / keep adb-root props. |
| `GHOSTLOCK_KILL_ADBD` | **Leave unset.** Only inside the adb-root stage (`GHOSTLOCK_MAGICA=1` **and** `GHOSTLOCK_MAGICA_ADB=1`) when `setprop ctl.restart adbd` is rejected: there `magica.c` checks only variable existence, so even `GHOSTLOCK_KILL_ADBD=0` kills `adbd` and can trigger a load CPU storm / reset. |
| `GHOSTLOCK_FOPS_MAX_ATTEMPTS` / `GHOSTLOCK_FOPS_SKIP_CFI=1` | Route attempt count / skip CFI. Default is `1` on the normal main path (and under `FORCE_KASLR_BASE`) unless you set it explicitly; the custom-write path hardcodes `1` regardless of env. Only the non-custom path reads an explicit value, clamped to `1..24` (code fallback constant 24). |

Variables read **only by `start.sh`** (not read by the payload itself):
`GHOSTLOCK_TIMEOUT` (payload timeout, default **300**, 5..3600),
`GHOSTLOCK_SETTLE` (read-only post-run / parked status-file poll budget, default
20, 0..120 — also runs before returning `124`), `GHOSTLOCK_KILL_AFTER_TERM` (grace after
the timeout SIGTERM, default 30, 0..120; no SIGKILL is ever sent),
`GHOSTLOCK_NO_LOCK=1` (skip the single-instance mkdir lock — not recommended),
`GHOSTLOCK_ALLOW_OLD_SO=1` (allow falling back to legacy `/data/local/tmp/preload.so`
if `gl-aso.so` is missing), and `GHOSTLOCK_CLEAN=1` (restore the swordfish
props to 1 via a live `su`, **only** when `_rc=0` with no boot_id/SELinux
hazard; skipped with zero `su` calls on risky states). By contrast,
`GHOSTLOCK_UMH_WAIT` is read by the payload (see above). Do not override the
topology selectors `GHOSTLOCK_SLIDE_PARENT` / `GHOSTLOCK_SLIDE_BOOTID` on normal
runs (they also pass through `start.sh` if set in the environment) —
for a non-default `P` (`GHOSTLOCK_SLIDE_PARENT=nfulnl`), `restore_slide_boot_id()`
intentionally refuses to blind-write `P + 8` and fails closed with
`BOOTID_UNREPAIRED`/`rc=6`. At the start of the next run `start.sh` removes
stale `ghostlock_swordfish.txt` / status and script files; `ghostlock-run.log`
is kept as the run record.

Early-return diagnostic modes that exit in `main.c` **before** the FOPS/UMH
root stage (they still execute kernel slide/leak primitives and can dirty
`boot_id` or kernel pages **without repairing them** — never treat them as
read-only safe runs): `GHOSTLOCK_SLIDE_ONLY=1`, `GHOSTLOCK_BOOT_ID_LEAK_ONLY=1`,
`GHOSTLOCK_KERNELSNITCH_ONLY=1`, `GHOSTLOCK_FOPS_PI_ONLY=1` and
`GHOSTLOCK_FOPS_DRYRUN=1`. By contrast, `GHOSTLOCK_SG_DRYRUN=1` and
`GHOSTLOCK_ASSUME_SLIDE0=1` are **internal sub-step knobs that do NOT stop or
skip root**: `GHOSTLOCK_SG_DRYRUN=1` makes secureguard skip zeroing its hook
handlers (`sg_ok=0`) while the exploit **still proceeds into FOPS/UMH root**
with hooks active; `GHOSTLOCK_ASSUME_SLIDE0=1` only lets an unslid static
`KIMAGE_TEXT_BASE` leak pass KASLR acceptance and the full chain continues.
Other selectors/overrides: `GHOSTLOCK_FORCE_KASLR_BASE=0x…`,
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

1. **Stage-1 slide and stage-3 FOPS pselect races are probabilistic.** A miss
   in the slide PI race window can fault in `rt_mutex_adjust_pi` /
   `try_to_wake_up` on `fake_task` and panic the kernel before stage 2. Even
   after slide KASLR succeeds, the stage-3 custom pselect FOPS hijack has a
   residual race that can occasionally hang and hard-reset the device right
   after `pselect ENTER` (observed as a fast watchdog-style reset without a
   new oops written to ramoops). In that case the device reboots itself back to
   a clean kernel: do **not** re-run in the same boot, wait for
   `sys.boot_completed=1` and uptime ≥210 s, and run once on the clean boot.
   Waiting ≥3 minutes after `boot_completed` (recommended ≥197 s) is the
   supported baseline; reliability is not a guaranteed fixed percentage.

2. **A slide failure can pollute `boot_id` with no repair from slide itself.**
   In-process repair needs `configfs_write_once()`, which only works after
   `*ashmem_misc.fops` is hijacked — downstream of slide. A slide failure is
   reported with `BOOTID_UNREPAIRED`/`rc=6` and a reboot instruction rather
   than exiting silently. While that kernel stays up, `loggers[1][0]` may hold
   a non-logger pointer (`L`) and `random_table[4].data` may still point at
   `loggers[0][1]`. A normal kernel reboot reloads `.data` and regenerates a
   fresh `boot_id` (see [Cleanup](#cleanup));
   live in-process repair is only needed to keep the current boot running.

3. **Slide attempt budget is not tied to a wall-clock deadline.** Slide stops
   immediately (all retries) on an abnormal dirty `boot_id` (`bootid_state=2`);
   clean non-polluted misses (`reached_pselect == 0` or `bootid_state == 0`)
   retry up to the total `SLIDE_MAX_ATTEMPTS = 12` attempt budget without
   consuming pollution quota; failed expected-pollution leak attempts count
   toward `SLIDE_MAX_POLLUTED_ATTEMPTS = 3`. The slide loop does not share a
   wall-clock deadline with the launcher's default 300 s timeout.

4. **Device-verified root scope is `GHOSTLOCK_MAGICA=1 sh start.sh 1` with
   default slide topology.** The current verified baseline uses Swordfish props
   `1/1` (`rc=0`); `GHOSTLOCK_SWORDFISH=1` (`0/0`) is an optional setting
   outside that baseline. Outside the verified scope: default pure in-memory
   `GHOSTLOCK_MAGICA=0` (in particular `MAGICA=0` combined with
   `GHOSTLOCK_EMBED_SU=1`, a high-risk unsupported combination),
   non-default slide topology selectors, cred-patch fallback, and
   failure-injection / `EAGAIN` / `UMH_PAGE_DIRTY` runtime paths (covered only
   by static `_verify_build.py` checks on the dirty-window BFS closure).
   Static checks are not runtime verification.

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
   available.** `restore_slide_boot_id()` needs configfs arb-write through
   fake fops, so Pass 1 runs after FOPS hijack inside the CFI stage (Pass 2
   post-root, Pass 3 in the main gate). Before FOPS pselect returns cleanly,
   the render-slot/`loggers[1][0]` state is still slide-dirtied; repairing it
   from slide without FOPS hijack is not established.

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
   `GHOSTLOCK_KILL_AFTER_TERM` (plus a read-only settle poll of up to
   `GHOSTLOCK_SETTLE` seconds) rather than `rc=11` (in both cases it refuses
   to run `su`/CLEAN and requires an immediate reboot).

## Changelog

No version tags. Entries are by date, newest first (oldest last). Each entry
lists the changes that landed on that date.

### 2027-01-02

1. `boot_id` / `loggers` repair accuracy (root cause of app instability):
   slide `rb_erase` performs two 8-byte stores — store ① writes `P`
   (`loggers[0][1]` address, `0x2102698` image offset) into the render slot
   `random_table[4].data` (`L`, `0x22294e8`), and store ② writes `L` into
   `P + 8` = **`loggers[1][0]`** (`0x21026a0`); `loggers[0][1]` itself still
   holds `&nfulnl_logger` and is never written by slide. Earlier repair cleared
   `P` and left `loggers[1][0]` dirty. `restore_slide_boot_id()` now clears
   `second_slot = parent_p + 8` (`loggers[1][0]`), restores the 16-byte
   `sysctl_bootid` buffer from the pre-run snapshot when needed, and points
   `render_slot` back to `sysctl_bootid`, never writing `P`.
2. Repair efficiency and safety gates: added a read-only fast path (0 kernel
   writes when all slots and `/proc` `boot_id` already verify clean), bounded
   per-slot retries (≤8 tries, 20 ms apart) with immediate abort on `EINTR`
   (2 s SIGALRM timeout, with `errno` preserved across configfs
   read/write restore), upfront UUID snapshot at the start of `run_exploit`
   (also covers `FORCE_KASLR_BASE`), topology tracking via
   `slide_topo_parent`/`slide_topo_left` with fail-closed refusal to
   blind-write `P + 8` for non-default `P`, crash guard kept armed across the
   final gate and armed on entry to `pin_pages_resident_forever()`, and
   `ROOT_VERDICT=BOOTID_UNREPAIRED` on post-slide early exits where repair is
   unconfirmed.
3. Launcher (`tools/start.sh`) verdict rules: removed the H-1
   Swordfish-props `1/1` → `rc=10` gate (props are informational only;
   `_h1_hazard`/`rc=10` now only signals SELinux enforce not restored);
   `ROOT_VERDICT=BOOTID_UNREPAIRED` is detected across the entire new log
   segment (never masked by an earlier token) and forced to `rc=6` with the
   pre-run `.ghostlock_bid_before` snapshot retained; `GHOSTLOCK_CLEAN=1` only
   runs `su`/`setprop` on clean `_rc=0` runs and skips with zero `su` calls on
   risky states; post-slide early exits with unrepaired state map to `6`;
   single-instance lock validates the holder's `cmdline` contains `start.sh`
   so PID reuse after a hard reboot cannot cause a false `rc=9` refusal;
   `set -u`-safe parameter defaults. Verbose payload logging is now **off by
   default** in `start.sh` (`DEBUG` defaults to `0` instead of hardcoded `1`,
   superseding the 2026-12-27 default; opt in with `DEBUG=1 sh start.sh 1`),
   while all verdict, pinning and `boot_id` repair summary lines still print.
4. Artifact and hardware-verified result: `preload.so` is 298488 bytes, sha256
   `0216322eb6d100a417ee7f347c89fd40c1b08798ccb0f9d871177274f7b59247` (passes
   `_verify_build.py`, 151-function dirty-window BFS closure). Running
   `GHOSTLOCK_MAGICA=1 sh start.sh 1` on a clean boot (uptime ≥210 s) returned
   `rc=0` with `ROOT_VERDICT=UMH_VERIFIED`, `boot_id` restored identically to
   the pre-run snapshot (`render` → `sysctl_bootid`, `loggers[1][0]` → `0`),
   `getenforce=Enforcing`, Swordfish props `1/1`, KernelSU module live and
   `su -c id` reporting `uid=0(root)` in `u:r:ksu:s0`. Cold-started Settings,
   Calendar, Calculator, WeChat and File Manager all launched and remained
   running.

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
- **Run discipline:** use `GHOSTLOCK_MAGICA=1 sh start.sh 1` at most **once per
  boot**, after `sys.boot_completed=1` and uptime ≥210 s. Never re-run in a
  dirty or `rc=6` boot, never use `GHOSTLOCK_MAGICA=0` together with
  `GHOSTLOCK_EMBED_SU=1`, never set `GHOSTLOCK_KILL_ADBD` (even `=0`), and
  never override `GHOSTLOCK_SLIDE_PARENT`/`GHOSTLOCK_SLIDE_BOOTID` on a normal
  run.
- **A normal kernel reboot recovers an unrepaired `boot_id` — but the pre-reboot
  kernel is still dirty.** Until the kernel actually restarts on a `rc=6`
  (`BOOTID_UNREPAIRED`) run, the render slot / `loggers[1][0]` are not verified
  clean; do not launch apps, kill resident pids or retry the exploit. Reboot with
  `adb reboot` (do not rely on zygote/userspace soft reboot, which keeps the same
  kernel and does not reset kernel `.data`). After a real reboot, `boot_id` will
  be a new valid UUID (different from before) — that is normal (see
  [Cleanup](#cleanup)).
- **Do not `rmmod kernelsu`** — it panics.
- **Do not kill the resident-pinned payload (`GHOSTLOCK_PINNED_RESIDENT`).**
  It sleeps in `pause()` holding the sprayed page and kernel references; killing
  it frees the pinned page and can trigger a delayed UAF kernel panic. Reboot instead.
- The device stays modified until reboot (secureguard hooks zeroed; Swordfish
  props may remain `1/1` by default or `0/0` if `GHOSTLOCK_SWORDFISH=1` set
  them). Reboot restores kernel state (`.data`, hooks, `boot_id`, runtime `su`)
  back to clean; opt-in persistent `0/0` Swordfish props are not guaranteed to
  reset on reboot (use root `setprop ... 1` or `GHOSTLOCK_CLEAN=1`).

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
