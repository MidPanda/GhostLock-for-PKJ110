# KernelSU v3.3.0 sync (2026-09-25)

What changed and how to roll back.

## Scope

| | |
|---|---|
| Loader | `src/magica.c` aligned to upstream v3.3.0 `ksuinit`/`magica` |
| Artifacts | LKM + `ksud` bumped to v3.3.0 (see `ksu-artifacts.md`) |
| Docs | version references updated from v3.2.0 to v3.3.0 |

The UMH production path (`src/umh_root.c`, `ksud late-load --allow-shell`)
was already upstream-compatible and is unchanged.

## Loader changes

1. **kallsyms** — streaming read of `/proc/kallsyms`, stop at the module
   symbol boundary, strip `$`/`.llvm.` suffixes; replaces the 2 MB cached
   read + sorted bsearch.
2. **kmsg** — open at end (`O_NONBLOCK` + seek), read only new records,
   scan newest-first; replaces the whole-device read + 64 KB forward window.
3. **vermagic repair** — replace-or-append the `vermagic=` entry in
   `.modinfo`, `align_up` the append offset, patch `sh_offset`/`sh_size`
   (`+0x18`/`+0x20`), retry `init_module` once. Required on this device:
   the v3.3.0 LKM targets `6.6.127-...` while the phone runs `6.6.89-...`.
4. **KSU probe** — legacy `prctl` version query, then the v2 reboot-syscall
   fd + ioctl (`0x80104b02`, fallback `0x80004b02`).
5. **`--kmi`** — passed to `late-load` (env `KSU_KMI`, default
   `android15-6.6`).

## Verification

- `_rebuild.bat` exit 0, rebuilt `preload.so` (hash in the commit).
- `src/magica.c` diff limited to the five areas above; UMH/scripts untouched.
- The out-of-tree `preflight-swordfish.ps1` check still passed on the rebuilt
  `preload.so` (the script is kept outside this repo, so it is not runnable by
  following this document alone).
- On-device run was NOT possible during this sync (device offline). The
  previous known-good build is preserved for A/B if needed.

## Rollback

> **The versioned artifacts referenced below are no longer in this workspace.**
> Kept as a record of the upgrade procedure. Downgrading a device whose manager
> APK is newer additionally requires that release's manager APK
> (`versionCode=32601` for v3.3.0) — the standalone `.ko`/`ksud` pair alone is
> overridden on the next `late-load`. See
> [ksu-sync-v3.3.2.md](ksu-sync-v3.3.2.md#rollback).

```bash
# repo
git revert <this-commit>            # or: git checkout <baseline> -- src/magica.c
_rebuild.bat

# workspace artifacts
del android15-6.6_kernelsu-v3.3.0.ko
ren android15-6.6_kernelsu-v3.2.0.ko.bak android15-6.6_kernelsu.ko
del ksud-v3.3.0
```

Baseline for this branch: `c5ee664`, `preload.so`
`1ABC2856F4823DA563655A410C605382A4D47A12F046763D0F769B368CFF3F48`.
