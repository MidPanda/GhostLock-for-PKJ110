# KernelSU provenance

`src/magica.c` is a C port of KernelSU's userspace load path
(`magica` + `ksuinit::load_module`), kept in sync with the upstream
release below.

| | |
|---|---|
| Upstream | [tiann/KernelSU](https://github.com/tiann/KernelSU) |
| Version | v3.3.0 (`932014ab5b2c9b74a3d11e2ec4d17dd10fc9442e`, 2026-08-28) |
| LKM | `lkm-aarch64-android15-6.6_kernelsu.ko` — 315176 B — `c31d994aaf285e7bf4cf1ec38c2bbf2d7f303d1a4a7d616405bcd9f850d684e5` |
| ksud | `ksud-aarch64-linux-android` — 6286568 B — `8614de6cdc2233c71fd0d1c64381ea10fbe6658651bae9b5a8dab4fe08e6344b` |

Release page: <https://github.com/tiann/KernelSU/releases/tag/v3.3.0>

The LKM is built for `6.6.127-4k-g46a034eca005-dirty` while the target
device runs `6.6.89-android15-8-gf4dc45704e54-abogki446052083-4k`, so the
loader repairs the module vermagic at load time (this sublevel mismatch is
expected, not an error).

The `.ko` and `ksud` binaries are not committed to this repo; download them
from the release above. `ksud` runs as `ksud late-load` (the same command the
UMH root script uses).
