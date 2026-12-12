# GhostLock — OPPO Find X8 Ultra (PKJ110)

[English](README.md) | 中文

CVE-2026-43499 内核提权 PoC。

| | |
|---|---|
| 机型 | OPPO Find X8 Ultra (PKJ110) |
| SoC | Snapdragon 8 Elite (SM8750) |
| 内核 | `6.6.89-android15-8-gf4dc45704e54-abogki446052083-4k` |
| 固件 | `PKJ110_16.0.3.500(CN01)` |

仅在上述完全一致的内核与固件上验证通过。偏移量和 secureguard / Swordfish 中和逻辑都硬绑定在这个构建上——换任何东西直接崩溃。如果想移植到其他设备，`src/targets/` 基本要从头重写。

## 攻击链（7 步）

```
1/7 KASLR 泄漏      pselect + boot_id（nfnetlink logger 指针）
2/7 内核页喷射      skb 喷射，伪造 waiter/task/fops 页
3/7 FOPS 劫持       PI-walk 栈左写：*ashmem_misc.fops = fake_fops
4/7 CFI 验证        通过 fake fops 打开 ashmem；恢复 misc.fops；
                    修复 boot_id / loggers[1] 渲染槽
 ├ 5/7 pipe 物理读写 splice/page_cache 读写 physmap/slab
 ├ 6/7 secureguard  清零 oplus_secure_guard_new kprobe handlers
 └ 7/7 UMH root     伪造 work_struct → system_unbound_wq；内核 fork
                     出 root 脚本（不触发 setuid/setenforce 调用）
                     回退路径：cred patch
                     之后：Swordfish 看守器清除缓解属性
```

UMH 失败会回退到 cred patching，但在此设备上 UMH 一直稳定，回退路径基本没测过。

## 构建

NDK r27d（或更新），clang，aarch64-linux-android35。NDK 路径从环境变量读取，不绑定某台机器：

```bash
export ANDROID_NDK_HOME=/path/to/android-ndk-r27d   # 或 NDK_ROOT / NDK

_rebuild.bat          # Windows
python _build.py      # 跨平台
```

`_build_once.bat` 是 `_rebuild.bat` 的别名。

产物：`build/oppo-findx8ultra/bin/preload.so`

构建校验（检查内核脏窗口内不残留退出路径 —— boot_id 损坏那一类 bug 的来源）：

```bash
python _verify_build.py     # 退出码 0 = BUILD-CHECK PASS
```

## 运行

启动脚本是 `tools/start.sh`，**在设备上**运行（主机侧只需 `adb push`）：

```bash
adb push build/oppo-findx8ultra/bin/preload.so /data/local/tmp/gl-aso.so
adb push tools/start.sh /data/local/tmp/start.sh
adb shell
# 建议重启后等 uptime >= 3 分钟，成功概率高
cd /data/local/tmp && sh start.sh 1
```

`start.sh` 会在运行前保存 `/proc/sys/kernel/random/boot_id` 快照、运行后再检查一次：slide 阶段失败时 boot_id 缓冲区可能残留内核指针字节，会导致应用崩溃直到下次重启。脚本会告诉你该值是否完好、是否存在可恢复的原始值、下一步该做什么 —— **先读这个结论再删 `su`/`ksud`**，因为修复必须借助仍然存活的 root 会话。

也可以手动跑 payload：

```bash
cd /data/local/tmp
GHOSTLOCK_MAGICA=1 LD_PRELOAD=./gl-aso.so timeout 115 /system/bin/true
```

不带 `DEBUG=1` 时只打印每步状态标记和最终结果（`ROOT 成功` / `ROOT 失败`），带了会输出完整诊断日志。

成功的样子：

```
【7/7 获取ROOT】成功
```
之后 `su -c id` 输出 `uid=0(root) context=u:r:ksu:s0`。

调试用的环境变量（仅泄漏实验，不拿 root）：`GHOSTLOCK_SLIDE_ONLY`、`GHOSTLOCK_BOOT_ID_LEAK_ONLY`、`GHOSTLOCK_FOPS_PI_ONLY`、`GHOSTLOCK_KERNELSNITCH_ONLY`、`GHOSTLOCK_FOPS_DRYRUN`、`GHOSTLOCK_FORCE_KASLR_BASE`。

## KernelSU

`src/magica.c` 的 Magica 加载路径已对齐上游 [KernelSU](https://github.com/tiann/KernelSU) v3.3.2（`ksud late-load`、`init_module` + vermagic 修复）。v3.3.2 的模块是 `android15-6.6` KMI、子版本与本机不同，加载时会自动修 vermagic。

`kernelsu.ko` / `ksud` 不在本仓库里，请从 KernelSU v3.3.2 release 获取：

| 工件 | 大小 | SHA256 |
|---|---|---|
| `lkm-aarch64-android15-6.6_kernelsu.ko` | 387560 | `37f33047c4574ecf376757897a1abc043bc1525344c259b5b865d37c7e2accb3` |
| `ksud-aarch64-linux-android` | 6976520 | `6f8bea8ebd31517fa78b0f49855d2eec1505d4bc9891fc1e565d760a3d12833c` |

两种加载方式：

1. **ksud late-load**（UMH root 脚本走的就是这条）：把 `ksud` 放到设备上，由脚本执行
   `ksud late-load --package-name me.weishu.kernelsu --allow-shell`。
2. **直接内存加载**（回退路径）：把 `.ko` 推到 `/data/local/tmp/kernelsu.ko`，
   由 `magica.c` 自己调 `init_module`（环境变量 `GHOSTLOCK_MAGICA_MODULE` 可改路径，
   `KSU_KMI` 可改 KMI，默认 `android15-6.6`）。

详见 `docs/ksu-artifacts.md` 和 `docs/ksu-sync-v3.3.2.md`。

## 目录结构

```
src/main.c            入口，步骤链，结果判定
src/slide.c           KASLR 泄漏（pselect / boot_id）
src/fops.c            FOPS 劫持，CFI 阶段，子进程 root 安装
src/pipe.c            基于 pipe 的物理内存读写
src/secureguard.c     oplus_secure_guard_new 中和
src/umh_root.c        UMH root 注入 + Swordfish 看守器
src/root.c            回退 cred patch + magica 阶段
src/magica.c          KernelSU 加载 / 属性设置 / 软重启
src/preload.c         LD_PRELOAD 构造函数
src/targets/          设备专属偏移（PKJ110）
src/kernelsnitch/     泄漏原语（来自上游）
build/                预构建产物
docs/                 KernelSU 溯源与同步说明
tools/start.sh        设备端启动器 + boot_id 健康检查
tests/                主机侧单元测试（parser / stream 逻辑）
```

## 安全须知

这个利用会改写内核状态，动手前值得知道两件事：

- **`su` 按设计就是不持久的。** 在 BL 未解锁的设备上，持久化会把「可恢复」变成「不可逆」。root 只在本次运行期间存在，重启即消失 —— 这是有意为之，不是 bug。
- **删 `su`/`ksud` 之前先检查 `boot_id`。** slide 阶段失败可能让 `/proc/sys/kernel/random/boot_id` 残留内核指针字节，导致应用崩溃直到重启。修复必须通过仍然存活的 root 会话，所以清理必须放在健康检查**之后**。`tools/start.sh` 强制这个顺序并打印结论。

## 鸣谢

- [JoinChang/ghostlock-oneplus](https://github.com/joinchang/ghostlock-oneplus) —— 本项目基于的 GhostLock 原版利用。FOPS 劫持、pipe 物理读写、UMH root 路径和 kernelsnitch 工具均来自这个仓库。
- [NebuSec/CyberMeowfia](https://github.com/NebuSec/CyberMeowfia) —— GhostLock 原始研究（IonStack 系列文章）。

## 说明

本项目大部分工作由 AI 辅助完成。

仅供授权安全研究使用，仅限自有设备。滥用造成的后果由使用者自行承担。
