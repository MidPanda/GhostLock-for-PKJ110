# GhostLock — OPPO Find X8 Ultra (PKJ110)

[English](README.md) | 中文

CVE-2026-43499 内核提权 PoC：`pselect` + rtmutex 的 UAF，先变成内核任意读写，
再变成临时 root。

| | |
|---|---|
| 机型 | OPPO Find X8 Ultra (PKJ110) |
| SoC | Snapdragon 8 Elite (SM8750) |
| 内核 | `6.6.89-android15-8-gf4dc45704e54-abogki446052083-4k` |
| 固件 | `PKJ110_16.0.3.500(CN01)` |
| Android | 16 (API 36) |
| KernelSU | v3.3.2（versionCode `32767`） |

在上述内核与固件上验证通过。`src/targets/` 里的偏移全部是**相对内核镜像**的
（`KIMAGE_TEXT_BASE + offset`），所以理论上**同内核构建**的任何设备都可以原样使用——
设备型号本身不是这条链的参数。真正与厂商耦合的是内核之外的环境：secureguard /
`oplus` hook 中和（5/7）和 Swordfish 缓解属性是 ColorOS 特有的，UMH 提权阶段也假定
了这套 init / userspace 布局。换别家厂商的构建，即便内核相同，这几步也要改；同一厂商
但内核子版本不同，偏移需要重算。因此「移植到其他设备」只在**内核不同**时才等于重做
`src/targets/`。

> **状态：**成功路径已真机验证（链路返回 0、内核报 `32767`、`su` 得到
> `u:r:ksu:s0`）。失败注入路径只做了静态验证——见[已知缺陷](#已知缺陷)。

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

UMH 在此设备上一直稳定，所以 cred patch 回退路径基本没测过。

## 环境要求

- **同一内核构建**（偏移是相对内核镜像的）。理论上前述同内核的其他设备可原样运行；
  厂商特有阶段（secureguard hook、Swordfish 属性）需要 ColorOS 的用户空间。内核不同
  则需重算 `src/targets/` 偏移——见[已知缺陷](#已知缺陷)第 6 条。
- 设备可 adb 连接。
- 构建需要 NDK r27d 或更新版本（clang 18，`aarch64-linux-android35`）。
- 拿 root 需要 KernelSU v3.3.2 的 LKM 与 `ksud`（见 [KernelSU](#kernelsu)），
  **不在本仓库内**。
- 假定 BL 已锁定且支持锁定状态。本项目不写任何持久分区，root 按设计重启即失效。

## 构建

NDK 路径从环境变量读取，不绑定某台机器：

```bash
export ANDROID_NDK_HOME=/path/to/android-ndk-r27d   # 或 NDK_ROOT / NDK

_rebuild.bat          # Windows
python _build.py      # 跨平台
```

`_build_once.bat` 是 `_rebuild.bat` 的别名。

产物：`build/oppo-findx8ultra/bin/preload.so`

构建后先校验再相信它：

```bash
python _verify_build.py     # 退出码 0 = BUILD-CHECK PASS
```

其中一项检查是「内核脏窗口内不存在可达的 `exit()`」——正是这一类 bug 把一次失败的
运行变成了损坏的 `boot_id`。当前输出：

```
dirty-window exit check: 42 functions verified
  [scope: fops.c=8, main.c=4, pipe.c=11, root.c=3, secureguard.c=1,
          umh_root.c=2, util.c=13]
BUILD-CHECK PASS (all hard assertions)
```

仓库内的二进制可由本提交复现：

| | |
|---|---|
| 大小 | 256064 字节 |
| SHA256 | `36d7b2e555f4c9512d26f5a06fb6042c7b1b310b2329fbe804db92705f9c5b92` |
| 编译器 | clang 18.0.4 (NDK r27d)，`-O2 -g0 -Wall -Wextra`，零 warning |

kallsyms 行流解析器的主机侧单元测试：

```bash
pwsh -File tests/magica-line-stream/run-harness.ps1
```

它会从 `src/magica.c` 中**逐字提取**解析器片段（并断言该片段确实是生产源码的
子串），然后构造一个「把已知缺陷改回去」的负向对照；如果该对照竟然通过，测试失败。

## 使用方法

### 1. 推送 payload

```bash
adb push build/oppo-findx8ultra/bin/preload.so /data/local/tmp/gl-aso.so
adb push tools/start.sh                          /data/local/tmp/start.sh
```

### 2. 开机后先等一等

系统稳定后成功率明显更高。重启后**至少等 3 分钟**再跑。开机后立刻跑会提高失败率。

### 3. 运行

```bash
adb shell
cd /data/local/tmp && sh start.sh 1
```

`start.sh 1` 是不需要重启的 PRELOAD 链路。不带参数执行 `sh start.sh` 是交互菜单。

### 4. 先看结论，再动任何东西

`start.sh` 会在运行前保存 `/proc/sys/kernel/random/boot_id` 快照、运行后再检查一次：

```
[*] boot_id snapshot BEFORE: [a0afc14a-8334-4da8-b561-2ef9efad363f]
...
[*] boot_id OK [a0afc14a-8334-4da8-b561-2ef9efad363f]
```

如果看到 `boot_id POLLUTED or MALFORMED`，**先不要删 `su` / `ksud`**——修复需要
仍然存活的 root 会话。见[清理](#5-清理顺序不可颠倒)。

### 5. 清理（顺序不可颠倒）

root 是临时的。要还原设备，**必须按这个顺序**：

```bash
# (a) 趁 root 还在，先恢复缓解属性
su -c 'setprop persist.sys.swordfish.launchapp.enable 1; \
       setprop persist.sys.swordfish.installapp.enable 1'

# (b) 确认 boot_id 健康
adb shell cat /proc/sys/kernel/random/boot_id

# (c) 这一步之后才能删除 KernelSU 用户态
su -c 'rm -f /data/adb/ksud /system/bin/su /data/adb/ksu/bin/{bootctl,busybox,resetprop}'
```

然后**重启**。重启会把 `kernelsu.ko` 从内存中清除、连同被清零的 secureguard hooks
一起恢复，并重新生成 `boot_id`。

如果在 (b) 之前就删掉 `su`/`ksud`，设备会被卡住：没有 arb-write 了，
重启是唯一出路。

**不要 `rmmod kernelsu`**——会 panic。

### 手动运行

`start.sh` 只是便利封装，payload 可以直接跑：

```bash
cd /data/local/tmp
GHOSTLOCK_MAGICA=1 LD_PRELOAD=./gl-aso.so timeout 115 /system/bin/true
```

不带 `DEBUG=1` 时只打印每步标记和最终结果；加了会打印完整诊断日志。

成功的样子：

```
【7/7 获取ROOT】成功
```

之后：

```bash
su -c id     # uid=0(root) context=u:r:ksu:s0
```

### 退出码

`0` 表示所选模式成功，非 0 表示没成。具体非 0 数值在不同调试模式下含义不同
（例如 `KERNELSNITCH_ONLY` 泄漏失败返回 `4`，地址类型意外返回 `2`），所以把任何
非 0 都当成「没成功」即可，不要去解具体数字。**永远不要只凭退出码推断内核状态**
——要查 `/proc/modules` 和 `su -c true`。已知 `ksud late-load` 会在模块**没有**
加载的情况下返回 `EXIT=0`。

### 环境变量

常用项：

| 变量 | 作用 |
|---|---|
| `GHOSTLOCK_MAGICA=1` | 在 root 子进程中启用 KernelSU 加载阶段（拿 root 必需）。 |
| `DEBUG=1` | 输出每步详细诊断，而非只有标记。 |
| `GHOSTLOCK_MAGICA_MODULE` | 直接 `init_module` 路径使用的 `.ko` 路径。 |
| `KSU_KMI` | 覆盖 vermagic 修复用的 KMI（默认 `android15-6.6`）。 |
| `GHOSTLOCK_KEEP_MODULE=1` | 保留 `.ko` 文件不删除。 |
| `GHOSTLOCK_MAGICA_ADB=1` | 设置 adb-root 属性（默认关）。 |
| `GHOSTLOCK_EMBED_SU=1` | 安装内置 `su`（默认关）。 |
| `GHOSTLOCK_WALLPAPER=1` | 设置壁纸（默认关）。 |
| `GHOSTLOCK_NO_UMH=1` | 跳过 UMH root，强制走 cred patch。 |
| `GHOSTLOCK_NO_SECUREGUARD=1` | 跳过 secureguard 中和。 |
| `GHOSTLOCK_NO_SWORDFISH=1` | 跳过 Swordfish 看守器。 |
| `GHOSTLOCK_KEEP_ENFORCING=1` | 保持 SELinux enforcing。 |
| `GHOSTLOCK_KEEP_ADB_ROOT=1` | 事后不撤销 adb-root 属性。 |
| `GHOSTLOCK_KILL_ADBD=1` | 加载过程中杀掉 `adbd`。 |
| `GHOSTLOCK_FOPS_MAX_ATTEMPTS` | 覆盖 PI 路由尝试次数（默认 24）。 |
| `GHOSTLOCK_FOPS_SKIP_CFI=1` | 跳过 CFI 验证阶段。 |

不碰 root 的泄漏 / 诊断模式：

| 变量 | 作用 |
|---|---|
| `GHOSTLOCK_SLIDE_ONLY=1` | 只跑 KASLR 泄漏 / boot_id 回写。 |
| `GHOSTLOCK_BOOT_ID_LEAK_ONLY=1` | 只打印从 `boot_id` 泄漏出的内核指针。 |
| `GHOSTLOCK_KERNELSNITCH_ONLY=1` | 只做 mm/pipe 侧信道页泄漏。 |
| `GHOSTLOCK_FOPS_PI_ONLY=1` | 在 PI 栈左写之后停止。 |
| `GHOSTLOCK_FOPS_DRYRUN=1` | 准备好页但不执行写入。 |
| `GHOSTLOCK_SG_DRYRUN=1` | 只显示 secureguard 中和会清零哪些槽位。 |
| `GHOSTLOCK_FORCE_KASLR_BASE=0x…` | 强制 `_stext`（仅同一次开机内的 oracle）。 |
| `GHOSTLOCK_ASSUME_SLIDE0=1` | FOPS 路由假定 slide 为 0。 |
| `GHOSTLOCK_SLIDE_PARENT` | 选择 GhostLock 写入的父节点。 |
| `GHOSTLOCK_FOPS_PI_TARGET` | 选择 PI 写目标（`bootid` / `fops` / `misc`）。 |
| `PSELECT_ROUTE_DELAY_USEC`、`GHOSTLOCK_CUSTOM_DELAY`、`SLIDE_CONSUME_USLEEP` | 路由 / 消费者线程的时序覆盖。 |

> `GHOSTLOCK_FORCE_KASLR_BASE` 是**同一次开机内**的 oracle：重启前泄漏的基址在重启后
> 无效，不要跨重启复用。

## KernelSU

`src/magica.c` 的 Magica 加载路径已对齐上游 [KernelSU](https://github.com/tiann/KernelSU)
v3.3.2（`ksud late-load`、`init_module` + vermagic 修复）。v3.3.2 的模块是
`android15-6.6` KMI、子版本与本机不同，加载时会自动修 vermagic。

`kernelsu.ko` / `ksud` 不在本仓库里，请从 KernelSU v3.3.2 release 获取：

| 工件 | 大小 | SHA256 |
|---|---|---|
| `lkm-aarch64-android15-6.6_kernelsu.ko` | 387560 | `37f33047c4574ecf376757897a1abc043bc1525344c259b5b865d37c7e2accb3` |
| `ksud-aarch64-linux-android` | 6976520 | `6f8bea8ebd31517fa78b0f49855d2eec1505d4bc9891fc1e565d760a3d12833c` |

**管理器 APK 也必须是 v3.3.2（`versionCode=32767`）**。`ksud late-load` 加载的是
管理器自己 `libksud.so` 内嵌的模块，所以**APK 版本决定进内核的是什么**；只降级
独立工件而不降级 APK 是无效的。

两种加载方式：

1. **ksud late-load**（UMH root 脚本走的就是这条）：把 `ksud` 放到设备上，由脚本执行
   `ksud late-load --package-name me.weishu.kernelsu --allow-shell`。
2. **直接内存加载**（回退路径）：把 `.ko` 推到 `/data/local/tmp/kernelsu.ko`，
   由 `magica.c` 自己调 `init_module`（`GHOSTLOCK_MAGICA_MODULE` 可改路径，
   `KSU_KMI` 可改 KMI）。

用三条独立证据确认实际加载的版本（上报的数字很容易造假）：

```bash
ksud debug version            # Kernel Version: 32767
ls -l /system/bin/su          # 5427408 B == v3.3.2 的 libksud.so
dumpsys package me.weishu.kernelsu | grep versionCode   # 32767
```

详见 [docs/ksu-artifacts.md](docs/ksu-artifacts.md) 与
[docs/ksu-sync-v3.3.2.md](docs/ksu-sync-v3.3.2.md)（含溯源、UAPI 5 → 7 的影响分析、
回滚步骤）。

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

## 已知缺陷

以下问题真实存在、尚未修复，列出来是为了避免有人高估它的健壮性。

1. **slide 阶段成功率没有测过。** 观测中既有成功也有失败，但没有 N≥10 的统计。
   因此所有关于可靠性的说法都只是暂定的。「开机后等 3 分钟」有帮助，但帮助有多大
   同样没有测过。

2. **slide 失败仍可能污染 `boot_id`，且进程内无法修复。** 这是**能力边界**，不是
   疏忽。修复需要 `configfs_write_once()`，而它只在 `*ashmem_misc.fops` 被劫持后
   才有效——那一步在 slide 之后。所以失败的 slide 根本调不到它。已经修好的是：
   失败现在会被**明确报告**（附带重启指引），而不是进程静默死亡、用户只看到应用
   闪退。`slide 失败 → boot_id 变脏`这条因果链依然存在；`start.sh` 会检测它并保留
   运行前的快照。

   *2026-12-12 实测：* 在 slide 失败（`requeue rc=-1 errno=35`）的那次开机上，修复前
   的二进制把 `boot_id` 写坏并导致 9 个应用崩溃；修复后的二进制在**同一条路径**上
   `boot_id` 完好、0 崩溃。也就是说加固消除了**下游损害**，但 slide 阶段本身的能力
   边界没有变。

3. **`SLIDE_MAX_ATTEMPTS = 20` 仍然与 115 秒超时不匹配。** 实测只有约 3 次能跑完就
   被杀掉，剩下 17 次是死额度。这是**墙钟预算**问题，不是调常数的问。每次尝试可能
   吃掉 60 秒父进程超时，而整轮只有 115 秒、还要塞进 90 秒的路由等待。要修需要让
   尝试阶梯与 launcher 超时共享一个截止时间，并且先测出成功率才知道预算该怎么花。
   故意没动。

4. **加固逻辑的失败路径仍然缺少运行时证据。** `pr_error → pr_warning` 的改造和路由
   线程握手修复只做了静态验证（42 个函数、脏窗口内 `exit()` 为 0、反汇编里
   `bl pthread_join` 的数量已确认）。它们在真机上无法被强制触发——
   `pthread_create`/`fork` 的 `EAGAIN` 没法按需制造。**静态验证不等于运行时验证。**

   *2026-12-12 更新：* 其中两条路径真的被跑到了，而且都有信息量。新的
   「consumer 活跃即标脏」没有触发（当前这次开机 slide 根本走不到那一步）；但新的
   UMH 判定检查在**一次成功拿到 root** 的运行里触发了，并如实报告脚本没有写
   `RESULT` 行——这证明旧的「成功」提示确实是弱信号判定。新的 `SLIDE_GO_TICKS` 上限
   也证明了价值：它先暴露了我自己引入的一个回归，然后才被修正。

5. **cred patch 回退路径基本没测过。** 此设备上 UMH 每次都成功，回退路径几乎没跑过。

6. **实际只跑过一个构建。** 这条链只在上述内核/固件上执行过，别处没有。这是关于
   **证据**的陈述，不是硬性限制：偏移是相对内核镜像的，所以同内核构建的另一台设备
   理论上可原样运行，内核不同则在重算 `src/targets/` 后应当可用。这是从代码结构得出
   **的预期，不是已验证的结论**——没有人在第二台设备上跑过。在非 ColorOS 构建上，
   有两处需要先处理：`oplus` secureguard hook 扫描（5/7）会去找厂商符号，找不到时
   会优雅降级但不起作用；Swordfish 属性清理则是 OPPO 专有的。

7. **slide 阶段自愈 boot_id 仍属未来工作。** 唯一可能的方向是让 GhostLock 的受限写
   能够把**攻击者选择的任意指针值**写进 `render_slot`；能否做到尚未确认。

8. **在 2026-12-12 的验证开机上，slide 一次都没成功。** 每次尝试都记录
   `slide child requeue rc=-1 errno=35`，`calls=0`、`last_sched_ret=-1`，即 consumer
   从未发出 `sched_setattr`，PI walk 从未发生。这**不是**本次审计修复引入的回归——
   修复前的基线二进制在同一次开机上失败方式完全相同；而且 FOPS 路由接上的那次运行
   依然拿到了 root，说明当前撑起这条利用链的是路由阶梯。这究竟是「与开机相关」
   （长时间运行后内核 rtmutex 状态不同）还是「这版固件上的永久变化」，尚未确认，也
   没有 N≥10 的统计。**因此不要把「拿到 root」读成「slide 正常」**——那次开机上这两
   件事是独立的。

## 更新日志

### 未发布（2026-12-12 推送前安全复审，修复已真机验证）

对即将推送的全部源码做了一轮完整审计，发现**两个严重缺陷**（都属于「内核仍指向已
释放内存」这一类），另有若干高危/中危问题。全部已修复并在真机上复验。决定性证据来
自一组对照实验：**旧二进制**与**新二进制**在同一台刚重启的设备上、走**同一条失败的
slide 路径**背靠背运行。旧版本把 `boot_id` 写坏
（`00000000-0000-0000-e894-222a80ffffff`，且不自愈）并导致 **9 个应用崩溃**；新版本
`boot_id` 完好、**0 崩溃**，且在 FOPS 路由接上的那次运行中**依然拿到了 root**
（`uid=0`、`context=u:r:ksu:s0`）。完整记录见
`verification/26-fixes-and-device-verification.md`。

- **严重：已证实的劫持没有被记为 dirty。** `dirty` / `cfi_dirty_seen` /
  `misc_fops_maybe_fake` 原本要等**下一次** configfs 写成功才置位。于是短写（2 秒
  SIGALRM `EINTR` 路径）会带着全部标记为 0 走到 `fail:`：恢复块被跳过、调用方的
  `restore_real_fops_or_park()` 直接 return，进程退出时 `*ashmem_misc.fops` 仍指向
  被喷射的内存页。现在改为**观察到劫持即置位**。
- **严重：consumer 活跃时中止跳过了计数器读取。** 等待 2 秒后 consumer 仍然活跃，
  这条分支在读取计数器**之前**就 `break`，于是「store 最可能已落地」的情况被当成
  未命中，且所有 dirty 标记都是 0。现在在 break 前标记 dirty，并使用独立的
  `cfi_last_step`。
- **颜色位比较。** 劫持判断原本用 `pre_fops != fake_fops` 精确比较，但代码文档写明写
  入值是 `fake_fops|color`；现在屏蔽低两位，带颜色位的安装仍会被识别为劫持。
- **`pipe.c` 不再在窗口内退出。** `make_pipe_object()` 原本用 `SYSCHK(pipe())`
  （即 exit），而此时假 fops 表已安装。现在返回 `int`，失败时释放已开对象并返回失败；
  新增 `-1` 守卫的关闭函数，避免误关 stdin 或 double-close。
- **阻断半伪造的 `pipe_buffer`。** 伪造写短写时原本直接返回失败而不还原槽位，可能留下
  「新 `page`/`len` + 旧 `ops`」的缓冲区，之后被 `put_page()` 到一个从未引用的页。
  两个伪造点现在都先还原槽位（无法确认则驻留 park）。
- **`prepare_ctxs()` 改为返回失败而不是 OOM 时退出**，同时处理
  `try_put_blob_no_zeros` / `try_put_blob_zero_at` 与 `clone_child()` —— 它们都可从
  窗口内的重试路径到达。
- **提权安全修复。** `ksyms.txt` 改为 `O_EXCL|O_NOFOLLOW` + 0600 创建并用 `fstat`
  校验（此前 0771 临时目录里的符号链接可把这次 uid 0 写入变成任意文件覆盖）。在
  `/data/app` 下找到的 `libksud.so` 现在必须属于 root 或 shell、且不可被组/其他用户
  写入，才会被以 root 执行。
- **SELinux 恢复增加 `TERM INT HUP` trap**，中断的运行不会再把设备留在 permissive。
  明确**拒绝**了「更早恢复」的方案：那会让后续 Swordfish 缓解措施在 enforcing 下运行，
  破坏应用防崩溃修复。
- **成功不再仅凭 `execve` 判定。** UMH 之后读取 root 脚本写在磁盘上的状态文件，如实
  报告 RESULT 已见 / 已启动 / 什么都没写。真机证据说明这很必要：一次**成功拿到 root**
  的运行里只有 `script enter` 和 `watcher RESULT=OK`，**零** `script RESULT` 行——也
  就是说旧的 `【7/7 获取ROOT】成功` 确实是弱信号判定。
- **launcher 不再 SIGKILL 驻留的载荷。** `start.sh` 去掉了 `sleep 1` + SIGKILL；改为
  发 SIGTERM 后给足宽限期（`GHOSTLOCK_KILL_AFTER_TERM`，默认 30 秒），若载荷仍存活
  （说明它正驻留保护脏内核页）则**拒绝**杀死（强杀会 panic），并提示操作者重启。
- **崩溃守护补齐 C 级 bug 会触发的信号**（`SIGSEGV`、`SIGBUS`、`SIGABRT`、`SIGILL`、
  `SIGFPE`），不再只覆盖外部信号。驻留提示改为编译期字面量——SIGSEGV handler 不能对
  可能已损坏的栈调用 `strlen`。
- **父子超时不匹配修复。** `root.c` 原本只等子进程 20 秒，而子进程自身阶段约需 36 秒，
  于是判定失败并遗留一个持 root 的子进程。现在等待 45 秒，超时则 SIGKILL 并回收。
- **`boot_id` 修复判定不再只看形状。** 必须有运行前快照且 36 字节完全匹配；否则如实
  报告为「未确认」，而不是因为「看起来像 UUID」就当作修好了。同时不再优先使用
  KASLR 派生地址（P0 别名与 KASLR 无关，本来就是对的）。
- **`slide.c` 握手加上限、减少子进程退出。** `slide_pselect_stack_copy()` 返回失败而
  非退出；线程间等待加了截止时间，同伴已死时能快速失败。**注意**：这一改动的第一版把
  `consume_go` 的等待上限设得太短，误杀了正常流程中的尝试——第一次真机运行就发现并
  修正了，因为 `consume_go` 本来就要等满 30 秒的 requeue 窗口。

### 未发布（2026-12-12 加固 + 仓库整理）

KernelSU **v3.3.1 → v3.3.2（32767）** 同步，已真机验证。两个 tag 之间 `userspace/`
没有变化，`KERNEL_SU_UAPI_VERSION` 从 5 变成 7 但与本加载器无关（它从不读该值；
`struct ksu_get_info_cmd` 仍是 16 字节）。vermagic 逐字节相同，没有引入新的不匹配。

正确性与安全性（起因是真机事故：失败的运行损坏了 `boot_id`，导致应用崩溃直到重启）：

- **主流程 `exit()` 全部消除**（`main.c` 可执行 exit 调用点：**0**）。slide 阶段之后
  可能触发的 7 个 `pr_error()` 改成 `pr_warning()` + return，恢复逻辑集中到
  `restore_real_fops_or_park()`，任何失败路径都无法跳过恢复。
- **修复路由线程握手。** 线程提前返回却没有发布自己的标志，会让同伴永远等待；现在
  失败路径会发布同伴依赖的标志——这也是为什么本次修复**不是**盲目把
  `pr_error` 换成 `pr_warning`。
- **路由等待上限 150s → 90s**，低于 `start.sh` 的 115s 超时，留出恢复时间而不是在
  窗口中被 SIGKILL。`pthread_join(consumer)` 无条件；waiter 被放弃时跳过
  `pthread_join(waiter)`；`owner` 永不 join（按设计会驻留）。
- **`restore_slide_boot_id()` 不再受 `kaslr_done` 门控。** 改用 P0 physmap 别名，
  那是**编译期常量**（只依赖相对 `KIMAGE_TEXT_BASE` 的偏移），所以修复不需要 KASLR
  泄漏成功。已对照事故日志逐字节核对。
- **`slide.c` 父进程侧失败可恢复**：`SYSCHK(pipe/fcntl/fork/close/waitpid)` 改为重试
  而非退出（`fork EAGAIN` 以前会中止整轮运行）；子进程分支的 `SYSCHK` **故意保留**。
- **底层原语不再直接退出**：`init_ctx()` OOM 时返回、`open_selected_fds()` 报告绑定
  失败、`pin_to_core()`/`reset_cpu_pin()`/`set_unbuffer()` 警告后继续、
  `proc_modules_has()` 完整流式读取 `/proc/modules`（单次 8 KiB 读取会截断，导致
  误判「KSU 未加载」）。
- **KernelSU 加载确认**：通过 `/proc/modules` + 驱动探测确认模块真的活着之后才报成功；
  确认失败时保留 `.ko` 以便重试，而不是删掉唯一的副本。
- **`tools/start.sh` 纳入仓库**（此前未被任何仓库跟踪）。它在运行前快照 `boot_id`、
  用**结构化匹配**校验（污染值是恰好 36 字符，长度检查会在坏设备上报 OK）、用
  `btime` 标记快照以拒绝跨重启的陈旧副本、失败时**保留**快照、在**任何会破坏 root
  的清理之前**做健康检查、并在截止时刻杀掉整个进程组（裸 `timeout` 拦不住 fork 出来
  的 slide 子进程）。

工具链：

- `.gitattributes` 把 `*.sh/*.c/*.h/*.md/*.py/*.ps1` 固定为 LF（CRLF checkout 会让
  设备上的 shebang 直接失效），`*.bat` 固定为 CRLF。
- **修复了一个静默的构建失败**：`_rebuild.bat` 调用 clang 的 `.cmd` 包装器时没加
  `call`，`cmd.exe` 直接移交控制权，脚本永远走不到结果检查——**构建失败会伪装成
  静默成功**。现在会大声失败并打印 SHA256。
- NDK 路径改为从 `ANDROID_NDK_HOME` / `NDK_ROOT` / `NDK` 读取，不再硬编码
  （`_rebuild.bat`、`_build_once.bat`、`_build.py`、`_verify_build.py`）。
- `_verify_build.py` 里「两份产物必须一致」的检查在 Windows 上是恒真的
  （`src/build` 是 junction），在 Linux 上则直接消失；已替换为真正会失败的检查。
- 停止跟踪 `src/build` / `src/assets` 两个 junction（它们把每个二进制都存了两份，
  重复 336 KB）。
- 新增 `tests/magica-line-stream` 测试。

### v3.3.0 时期（2026-09-25）

KernelSU v3.3.0（`32601`）同步与加载器对齐。

### 更早（2026-08-19）

`boot_id` / `loggers` 根因二分定位与修复；链路稳定下来。

## 安全须知

- **`su` 按设计就是不持久的。** 在 BL 未解锁的设备上，持久化会把「可恢复」变成
  「不可逆」。root 只在本次运行期间存在，重启即消失——这是有意为之，不是 bug。
- **删 `su`/`ksud` 之前先检查 `boot_id`。** slide 阶段失败可能让
  `/proc/sys/kernel/random/boot_id` 残留内核指针字节，导致应用崩溃直到重启。修复
  必须通过仍然存活的 root 会话，所以清理必须放在健康检查**之后**。
- **不要 `rmmod kernelsu`**——会 panic。
- 重启前设备会保持被修改的状态（secureguard hooks 被清零、
  `persist.sys.swordfish.*` 为 0）。重启即可回到干净状态。

## 鸣谢

- [JoinChang/ghostlock-oneplus](https://github.com/joinchang/ghostlock-oneplus) ——
  本项目基于的 GhostLock 原版利用。FOPS 劫持、pipe 物理读写、UMH root 路径和
  kernelsnitch 工具均来自这个仓库。
- [NebuSec/CyberMeowfia](https://github.com/NebuSec/CyberMeowfia) ——
  GhostLock 原始研究（IonStack 系列文章）。

## 说明

本项目大部分工作由 AI 辅助完成。

仅供授权安全研究使用，仅限自有设备。滥用造成的后果由使用者自行承担。
