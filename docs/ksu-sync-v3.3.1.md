# KernelSU v3.3.1 sync (2026-12-05)

What changed and how to roll back. Supersedes the v3.3.0 notes
(`ksu-sync-v3.3.0.md`, kept for history).

## Why

The target device (OPPO Find X8 Ultra PKJ110) now runs the **v3.3.1** KernelSU
manager (`versionCode=32680`, `versionName=v3.3.1`). The exploit previously
pinned v3.3.0 (`32601`). Because `ksud late-load` loads the module *embedded in
the manager's own `libksud.so`*, a v3.3.0 pin means the exploit's artifact no
longer matches what the device manager installs — the manager would report the
version of whatever `libksud.so` it finds, not the version this repo ships.

## Scope

| | |
|---|---|
| Loader | `src/magica.c` — **no change needed** (see "Why the loader is unchanged") |
| Artifacts | LKM + `ksud` bumped to v3.3.1 (see `ksu-artifacts.md`) |
| Docs | version references updated from v3.3.0 to v3.3.1 |

## Why the loader is unchanged

The upstream userspace load path did **not** change between v3.3.0 and v3.3.1:

- `userspace/ksud/src/late_load.rs`, `lkm_image.rs`, `lkm_image_bootstrap.S`
  and `userspace/ksuinit/*` all show `+0 -0` in the upstream compare
  `v3.3.0...v3.3.1`. The only loader-adjacent diff is a CI job that adds a
  RISC-V `ksuinit` build.
- `struct ksu_get_info_cmd` is byte-identical (4 × `__u32` = 16 B), so the
  `KSU_IOCTL_GET_INFO` encoding still resolves to `0x80104b02`
  (legacy `0x80004b02`).
- The loader's probe ignores `uapi_version` (`version != 0` only), so the
  upstream bump `KERNEL_SU_UAPI_VERSION` 2 → 5 at v3.3.1 has no behavioural
  effect here.
- `late-load` still accepts `--package-name`, `--allow-shell` (and adds
  `--post-magica`), so both call sites remain valid:
  - `src/umh_root.c` shell script: `ksud late-load --package-name me.weishu.kernelsu --allow-shell`
  - `src/magica.c`: `execl(path, "ksud", "late-load", "--kmi", kmi, "--package-name", pkg, ...)`
- The vermagic repair path is still required and still applicable: the v3.3.1
  LKM's `.modinfo` carries `vermagic=6.6.127-…` while the device runs
  `6.6.89-…`. `magica_replace_vermagic` locates `.modinfo` by **section name**
  and patches `sh_offset@+0x18` / `sh_size@+0x20` / `sh_addralign@+0x30`, so it
  does not depend on the v3.3.0 byte layout.

Version constants were confirmed by strict AArch64 `MOVZ`/`MOVK` decode:

| Artifact | Constant |
|---|---|
| `android15-6.6_kernelsu-v3.3.0.ko` | `32601` (2 sites) |
| `android15-6.6_kernelsu-v3.3.1.ko` | `32680` (2 sites) |
| `android15-6.6_kernelsu-v3.2.0.ko.bak` | `32457` (1 site) |

## Verification

Host side:

- `_rebuild.bat` exit 0, zero warnings; `preload.so` unchanged in content
  (`src/` untouched, so the rebuilt hash equals the committed one).
- Out-of-tree `preflight-swordfish.ps1` check: PASS (not shipped in this repo).
- `tests/magica-line-stream/run-harness.ps1` — positive 25/25 PASS,
  negative control 5 FAIL (still sensitive).

Device side: see `verification/08-ksu-v3.3.1-sync.md`.

## Rollback

> **The versioned artifacts referenced below are no longer in this workspace.**
> They were removed once the v3.3.2 sync landed, because the standalone
> `.ko`/`ksud` pair cannot downgrade a device whose manager APK is newer — only
> the APK's embedded `libksud.so` determines what `late-load` installs. The
> commands below are therefore a record of the procedure, not runnable as-is.
> To roll a device back to v3.3.1 you need the **v3.3.1 manager APK**
> (`versionCode=32680`); see
> [ksu-sync-v3.3.2.md](ksu-sync-v3.3.2.md#rollback) for the full procedure.

```bash
# repo
git revert <this-commit>
_rebuild.bat

# workspace artifacts
del android15-6.6_kernelsu-v3.3.1.ko
del ksud-v3.3.1
# then point the push/load step back at the v3.3.0 release artifacts, which must
# be re-downloaded:
#   android15-6.6_kernelsu-v3.3.0.ko
#   ksud-v3.3.0
```

The device manager is already v3.3.1; rolling the *exploit* back to v3.3.0 does
not downgrade the manager. To fully roll back the device you must reinstall the
v3.3.0 manager APK and hard-reboot (the module cannot be unloaded).

Baseline for this branch: `c5ee664` (published head) + the 4 local commits.
