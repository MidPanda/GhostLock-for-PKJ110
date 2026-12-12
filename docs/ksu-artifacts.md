# KernelSU provenance

`src/magica.c` is a C port of KernelSU's userspace load path
(`magica` + `ksuinit::load_module`), kept in sync with the upstream
release below.

| | |
|---|---|
| Upstream | [tiann/KernelSU](https://github.com/tiann/KernelSU) |
| Version | v3.3.2 (`32767`, released 2026-12-12) |
| LKM | `lkm-aarch64-android15-6.6_kernelsu.ko` — 387560 B — `37f33047c4574ecf376757897a1abc043bc1525344c259b5b865d37c7e2accb3` |
| ksud | `ksud-aarch64-linux-android` — 6976520 B — `6f8bea8ebd31517fa78b0f49855d2eec1505d4bc9891fc1e565d760a3d12833c` |

Release page: <https://github.com/tiann/KernelSU/releases/tag/v3.3.2>

The LKM embeds `KERNEL_SU_VERSION = 32767` (verified by decoding the AArch64
`MOVZ` immediate in the module: two `mov w9, #0x7fff` sites at `.text+0xf384`
and `.text+0xf494`). The corresponding sites in v3.3.1 were `.text+0xdf38` and
`.text+0xe024` (`mov w12, #0x7fa8` = 32680), i.e. the code shifted between
releases — the offsets are not stable and must be re-derived per artifact. The
manager APK on the target device must be updated to v3.3.2
(`versionCode=32767`) for the reported version to match what this repo ships.

> Note: upstream defines `KERNEL_SU_UAPI_VERSION = 7` at v3.3.2 (it was `5` at
> v3.3.1 and `2` at v3.3.0). `ksud --version` on-device confirms this:
> `ksud 3.3.2 (uapi: 7)`. The loader does not branch on the UAPI value —
> `magica_ksu_probe_loaded_v2` only checks `version != 0` — and
> `struct ksu_get_info_cmd` is unchanged at 16 bytes, so the
> `KSU_IOCTL_GET_INFO` encoding (`0x80104b02`, legacy `0x80004b02`) is
> unaffected. **The UAPI bump is therefore inert for this exploit.**

The LKM is built for `6.6.127-4k-g46a034eca005-dirty` while the target
device runs `6.6.89-android15-8-gf4dc45704e54-abogki446052083-4k`, so the
loader repairs the module vermagic at load time (this sublevel mismatch is
expected, not an error). The v3.3.2 vermagic is byte-identical to v3.3.1's,
so no new mismatch was introduced by the update.

The `.ko` and `ksud` binaries are not committed to this repo; download them
from the release above. `ksud` runs as `ksud late-load` (the same command the
UMH root script uses); the `late-load` subcommand at v3.3.2 still accepts
`--package-name`, `--allow-shell` and `--post-magica`.

## Why the loader still needs no change at v3.3.2

Checked against the upstream compare `v3.3.1...v3.3.2` (300 files changed):

| Path | Changed? |
|---|---|
| `userspace/` (entire tree) | **0 files** |
| `userspace/ksud/src/late_load.rs` | no |
| `userspace/ksud/src/lkm_image.rs` | no |
| `userspace/ksuinit/*` | no |

The only kernel-side loader-adjacent change is
`kernel/runtime/ksud_integration.c` (+35/-10), which adds:
`ksu_preinit_release()` calls on the `second_stage` / `-Xzygote` paths, a
`/metadata/vold/ksu/modules.rc` search path, and a **volume-up fastbootd
rescue** (3 × VOLUMEUP → `ksu_stop_input_hook_runtime()`).

None of these are on this exploit's path: we enter through `magica` +
`ksud late-load` (LKM inserted directly via `init_module`, never through
`/system/bin/init second_stage`), and the input hook is stopped before the
rescue counter can matter. The preinit feature is opt-in via a module store
this device does not have.

## Prior versions (kept for rollback)

| Version | LKM | ksud |
|---|---|---|
| **v3.3.1 (`32680`)** | 330664 B — `e57ce23de951be6b0dee5030f6724322fed126aa4af71828994437bfb0bb61ad` | 6402736 B — `049491e2b4cc0a6c913d3920cb90b8c94c9e8ca96c0ee92818293304973bfb1b` |
| v3.3.0 (`32601`) | 315176 B — `c31d994aaf285e7bf4cf1ec38c2bbf2d7f303d1a4a7d616405bcd9f850d684e5` | 6286568 B — `8614de6cdc2233c71fd0d1c64381ea10fbe6658651bae9b5a8dab4fe08e6344b` |
| v3.2.4 (`32457`; filename says 3.2.0) | 285752 B — `78a463e559cfa7a8445931343a9323378f3424ec0bda60445b92b998e8a02073` | — |
