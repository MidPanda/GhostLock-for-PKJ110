# KernelSU v3.3.2 sync (2026-12-12)

What changed and how to roll back. Supersedes the v3.3.1 notes
(`ksu-sync-v3.3.1.md`, kept for history).

## Why

The target device (OPPO Find X8 Ultra PKJ110) manager is the source of truth
for which module gets loaded: `ksud late-load` loads the module **embedded in
the manager's own `libksud.so`**, not the `.ko` sitting on `/data/local/tmp`.
Upstream released **v3.3.2** (`32767`) on 2026-12-12, so the device manager is
moving to `versionCode=32767` and this repo's pinned artifacts must match.

## Scope

| | |
|---|---|
| Loader | `src/magica.c` — **no change needed** (see "Why the loader is unchanged") |
| Artifacts | LKM + `ksud` bumped to v3.3.2 (see `ksu-artifacts.md`) |
| Docs | version references updated from v3.3.1 to v3.3.2 |
| Source | one comment in `src/common.h` ("synced to v3.3.1" → "v3.3.2") |

## Verified facts (真机 + 二进制核对)

| Check | Result |
|---|---|
| LKM `KERNEL_SU_VERSION` | **32767** — decoded two `mov w9, #0x7fff` sites (`.text+0xf384`, `.text+0xf494`), same sites that held `#0x7fa8`/32680 in v3.3.1 |
| LKM size / sha256 | 387560 B / `37f33047c4574ecf376757897a1abc043bc1525344c259b5b865d37c7e2accb3` |
| ksud size / sha256 | 6976520 B / `6f8bea8ebd31517fa78b0f49855d2eec1505d4bc9891fc1e565d760a3d12833c` (matches GitHub-published digest) |
| `ksud --version` on device | `ksud 3.3.2 (uapi: 7)` ✅ |
| LKM vermagic | `6.6.127-4k-g46a034eca005-dirty` — **byte-identical to v3.3.1** |
| UAPI version | `5` → **`7`** (see below) |

## Why the loader is unchanged

Checked against the upstream compare `v3.3.1...v3.3.2` (300 files changed):

```
userspace/ (entire tree)       : 0 files changed
userspace/ksud/src/late_load.rs: unchanged
userspace/ksud/src/lkm_image.rs: unchanged
userspace/ksuinit/*            : unchanged
```

This is the same situation as v3.3.0 → v3.3.1: upstream did not touch the
userspace load path at all in this release.

The only kernel-side loader-adjacent file is `kernel/runtime/ksud_integration.c`
(+35/-10), which adds three things:

1. `ksu_preinit_release()` on the `second_stage` and `-Xzygote` paths;
2. a `/metadata/vold/ksu/modules.rc` search path (tried before
   `/metadata/watchdog/ksu/modules.rc`);
3. a **volume-up fastbootd rescue**: 3 × VOLUMEUP stops the input hook.

None of these are reachable from this exploit:

- We insert the LKM directly via `init_module()` (magica path) and then
  `ksud late-load` — we never go through `/system/bin/init second_stage`, so
  the new `ksu_preinit_release()` calls are not on our path.
- The module-RC probe only matters when modules are installed in the module
  store; this device has none.
- The input hook is stopped before the rescue counter can accumulate.

## The UAPI bump (5 → 7) is inert

`ksud --version` reports `uapi: 7`. This is `KERNEL_SU_UAPI_VERSION`, which
upstream bumped `5 → 7`. It does **not** affect this exploit:

- `magica_ksu_probe_loaded_v2` treats the probe as "loaded iff
  `version != 0`" — it never compares the UAPI number;
- `struct ksu_get_info_cmd` is still 4 × `__u32` = 16 B, so
  `KSU_IOCTL_GET_INFO` still encodes to `0x80104b02` (legacy `0x80004b02`);
- `late-load` still accepts `--package-name`, `--allow-shell`,
  `--post-magica`, so both call sites remain valid:
  - `src/umh_root.c` shell script:
    `ksud late-load --package-name me.weishu.kernelsu --allow-shell`
  - `src/magica.c`:
    `execl(path, "ksud", "late-load", "--kmi", kmi, "--package-name", pkg, ...)`

## Deployment (2026-12-12)

```sh
# host
adb push android15-6.6_kernelsu-v3.3.2.ko /data/local/tmp/kernelsu.ko
adb push ksud-v3.3.2                      /data/local/tmp/ksud
adb shell 'chmod 755 /data/local/tmp/ksud; chmod 666 /data/local/tmp/kernelsu.ko'
```

## Rollback

The v3.3.1 device-side backups and host artifacts have been removed from this
workspace. Whether a rollback is still possible depends on what is available
elsewhere:

- **The `.ko` / `ksud` pair alone is never sufficient.** `ksud late-load` loads
  the module embedded in the **manager APK's** `libksud.so`, not the `.ko` on
  `/data/local/tmp`. With the v3.3.2 manager installed, a v3.3.1 `ksud`/`.ko`
  pair would be overridden on the next `late-load`.
- **A v3.3.1 manager APK is the actual prerequisite.** With that APK installed
  (its `libksud.so` carries the v3.3.1 module), a rollback is a normal
  `late-load` and does not need the standalone artifacts at all. Such an APK is
  not present in this workspace or on the development device, which is why the
  files were removed — but nothing here implies it cannot be obtained from the
  KernelSU v3.3.1 release.
- **Untested either way.** No v3.3.1 rollback has been executed on hardware, so
  the procedure below is reconstructed from the upgrade steps rather than
  verified.

Both LKMs report the same vermagic
(`6.6.127-4k-g46a034eca005-dirty SMP preempt mod_unload modversions aarch64`),
so device compatibility does not depend on which of the two is loaded.

### Procedure, if you have a v3.3.1 manager APK

1. Install the v3.3.1 manager APK. Confirm
   `dumpsys package me.weishu.kernelsu | grep versionCode` reports `32680`.
2. Push that release's `ksud` and `.ko` if you also want the standalone
   artifacts present (optional — the APK is what governs the load):

   ```sh
   adb push ksud-v3.3.1                      /data/local/tmp/ksud
   adb push android15-6.6_kernelsu-v3.3.1.ko /data/local/tmp/kernelsu.ko
   adb shell 'chmod 755 /data/local/tmp/ksud; chmod 666 /data/local/tmp/kernelsu.ko'
   ```

3. Reboot to drop the v3.3.2 module from memory, then let the exploit run its
   normal `late-load`. Verify with `ksud debug version` (expect `32680`).

Without the v3.3.1 APK, restoring only the `.ko`/`ksud` pair will not downgrade
the loaded module.

## Hardware status

The artifacts were deployed and verified on the device during this sync: with
the module loaded, `ksud debug version` reported `Kernel Version: 32767`, and the
installed manager APK reports `versionCode=32767`. Both sides match what this
repo ships.

A note on the later A/B run (2026-12-12, after the dirty-window hardening, see
the README changelog):

- Root was obtained on that run — `su` gave `uid=0` with
  `context=u:r:ksu:s0`, and `/proc/modules` showed `kernelsu` live — which also
  exercises the v3.3.2 load path end to end.
- The **slide stage failed** on that boot (`calls=0`, `last_sched_ret=-1`). This
  is not a v3.3.2 regression: the pre-fix baseline fails identically on the same
  boot, and root was still reached through the FOPS route.
- An earlier run in this same sync (2026-12-12 19:32) failed in the slide stage
  and polluted `boot_id`, requiring a reboot. That incident motivated the A-10 /
  dirty-window hardening; `slide.c` no longer has executable `exit()` calls in
  the parent path.
