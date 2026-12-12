# CVE-2026-43499 "GhostLock" — OPPO Find X8 Ultra (PKJ110)

针对 `pselect` + rtmutex UAF 的可用 LPE：在 BL 已锁定的设备上拿到 `uid=0`，
全程不刷机、不打补丁、不解除 BL 锁定。

| | |
|---|---|
| 设备 | OPPO Find X8 Ultra `PKJ110`（骁龙 8 Elite / SM8750） |
| 固件 | `PKJ110_16.0.3.500(CN01)` |
| Android | 16（API 36） |
| 内核 | `6.6.89-android15-8-gf4dc45704e54-abogki446052083-4k` |
| KernelSU | v3.3.2（versionCode `32767`） |

在上述内核与固件上验证通过。`src/targets/` 里的偏移全部是**相对内核镜像**的
（`KIMAGE_TEXT_BASE + offset`），所以理论上**同内核构建**的任何设备都可以原样使用——
设备型号本身不是这条链的参数。真正与厂商耦合的是内核之外的环境：secureguard /
`oplus` hook 中和（5/7）和 Swordfish 缓解属性是 ColorOS 特有的，UMH 提权阶段也假定
了这套 init / userspace 布局。同厂商但内核子版本不同 → 偏移需要重算；换别家厂商 →
即便内核相同，这几步也要改。因此「移植到其他设备」只在**内核不同**时才等于重做
`src/targets/`。

> **状态：**成功路径已真机验证（链路返回 0、内核报 `32767`、`su` 得到
> `u:r:ksu:s0`）。失败注入路径只做了静态验证——见[已知缺陷](#已知缺陷)。

## 攻击链

```
1/7 KASLR 泄漏      pselect + boot_id（nfnetlink logger 指针）
2/7 内核页喷射      skb 喷射，伪造 waiter/task/fops 页
3/7 FOPS 劫持       PI-walk 栈左写：*ashmem_misc.fops = fake_fops
4/7 CFI 校验        用假 fops 打开 ashmem；恢复 misc.fops；
                    修复 boot_id / loggers[1] render slot
 ├ 5/7 pipe 物理读写 splice/page_cache 读写 physmap/slab
 ├ 6/7 secureguard   清零 oplus_secure_guard_new 的 kprobe handler
 └ 7/7 UMH 提权      伪造 work_struct → system_unbound_wq，由内核 fork
                     执行 root 脚本（不调用 setuid/setenforce）
                     回退：cred patch
                     之后：Swordfish watcher 清除缓解属性
```

## 环境要求

- **同一内核构建**（偏移是相对内核镜像的）。厂商特有阶段需要 ColorOS 用户空间；
  内核不同则需重算偏移。
- 设备可 adb 连接。构建需要 NDK r27d+（clang 18，`aarch64-linux-android35`）。
- 拿 root 需要 KernelSU v3.3.2 的 LKM 与 `ksud` —— **不在本仓库内**。
- 假定 BL 已锁定且支持锁定状态。`su` 在重启后失效：它由加载的模块在运行时提供，并不写
  入磁盘（`/` 是只读 erofs），每次重启后都会消失。
- 运行过程**并非**完全不写存储，但写入的是 KernelSU、不是本 exploit。UMH 脚本会执行
  `mkdir -p /data/adb/ksu`（`umh_root.c:350`），随后 exec `ksud late-load`；
  KernelSU 自己会在每次加载时解压出 helper（`/data/adb/ksud`、
  `ksu/bin/{bootctl,busybox}`），那约 5 MB 来自这里。在本来就装了 KernelSU 的设备上
  （`/data/adb/modules` 下有模块），这些数据是既有的，应当保留。见[清理](#清理)。

## 构建

NDK 路径从环境变量读取，脚本不绑定到某一台机器：

```bash
export ANDROID_NDK_HOME=/path/to/android-ndk-r27d   # 或 NDK_ROOT / NDK

_rebuild.bat          # Windows
python _build.py      # 跨平台
python _verify_build.py   # 退出码 0 = BUILD-CHECK PASS
```

`_verify_build.py` 会断言（其中包括）内核脏窗口内不存在任何 `exit()`——正是「一次失败
的运行把 `boot_id` 搞坏」那类 bug。它检查 `fops.c`、`main.c`、`pipe.c`、`root.c`、
`secureguard.c`、`umh_root.c`、`util.c` 共 42 个函数。

产物与可复现性：

| | |
|---|---|
| 路径 | `build/oppo-findx8ultra/bin/preload.so` |
| 大小 | 260840 字节 |
| SHA256 | `28797eb1b9e05c6c054800b546e0bfa573a3fc5a4b3086cf01b73364dc5070ea` |
| 编译器 | clang 18.0.4（NDK r27d），`-O2 -g0 -Wall -Wextra`，零警告 |

干净克隆可构建出逐字节相同的二进制。kallsyms 行流解析器的主机侧测试（从
`src/magica.c` 原样抽取，并带一个必须失败的反向对照）：

```bash
pwsh -File tests/magica-line-stream/run-harness.ps1
```

## 使用方法

```bash
# 1. 推送
adb push build/oppo-findx8ultra/bin/preload.so /data/local/tmp/gl-aso.so
adb push tools/start.sh                          /data/local/tmp/start.sh

# 2. 开机后至少等 3 分钟（成功率与等待时间相关）

# 3. 运行
adb shell
cd /data/local/tmp && sh start.sh 1
```

`start.sh 1` 执行利用；`sh start.sh` 不带参数会显示菜单。它只是便利
封装，不是利用的必需环节——也可以直接调用载荷（见下）。封装的日志始终完整，因为它在
内部固定设置了 `DEBUG=1`；想自己控制输出粒度就直接调用载荷。

载荷的详细输出由 `DEBUG` 控制：不设它时 `pr_info` 的诊断信息被抑制，只打印步骤标记
（`[+]`/`[-]`）和最终判定；设 `DEBUG=1` 则输出完整的逐步日志。

**动任何东西之前先看判定。** `start.sh` 会在运行前快照
`/proc/sys/kernel/random/boot_id`，结束后再检查一次：

```
[*] boot_id snapshot BEFORE: [a0afc14a-8334-4da8-b561-2ef9efad363f]
[*] boot_id OK [a0afc14a-8334-4da8-b561-2ef9efad363f]
```

如果看到 `boot_id POLLUTED or MALFORMED`，**先不要删 `su`/`ksud`**。修复需要载荷自己的
configfs arb-write，而它只能通过活着的 KSU 会话触达——所以仍在运行的 `su` 是**无需重启**
就能修好被污染 `boot_id` 的唯一窗口（载荷会在 CFI 路径上重试修复）。如果这个窗口已经
错过，**重启**会重新生成 `boot_id`。无论哪种情况，都要在确认 `boot_id` 健康之后再移除
KSU 用户态（见[清理](#清理)）。

### 直接调用

封装是可选的。自己调用载荷即可控制环境，包括是否设置 `DEBUG`：

```bash
cd /data/local/tmp

# 简洁：只输出步骤标记与判定
GHOSTLOCK_MAGICA=1 LD_PRELOAD=./gl-aso.so timeout 115 /system/bin/true

# 详细：完整的逐步诊断
GHOSTLOCK_MAGICA=1 DEBUG=1 LD_PRELOAD=./gl-aso.so timeout 115 /system/bin/true
```

直接调用会跳过封装的 `boot_id` 快照与健康检查，所以在意这层保护的话请自行在运行前后
抓取 `/proc/sys/kernel/random/boot_id`。

### 退出码

`0` 表示所选模式成功；非 0 一律当作「没成功」，不要去解具体数值（各模式不同，例如
`KERNELSNITCH_ONLY` 泄漏失败返回 `4`）。**不要仅凭退出码推断内核状态**——请检查
`/proc/modules` 与 `su -c true`。已知 `ksud late-load` 会在模块**并未加载**的情况下
返回 `EXIT=0`。

### 清理

root 是临时的，会自行消失。简版：**重启一次**，前后各确认一件事。

```bash
# (a) 重启之前先确认 boot_id 健康
adb shell cat /proc/sys/kernel/random/boot_id

# (b) 重启
adb reboot

# (c) 回来后确认设备已干净
adb shell 'cat /proc/sys/kernel/random/boot_id; ls /system/bin/su; grep -c kernelsu /proc/modules'
#   -> 一个合法 UUID、"No such file"、"0"
```

重启会丢掉 `kernelsu.ko`、恢复原始 secureguard hook、重新生成 `boot_id`，并清掉
`/system/bin/su`（它由模块在运行时提供，不是磁盘文件，无需手动删除）。**切勿
`rmmod kernelsu`**，会 panic。

(a) 放在最前面，是因为被污染的 `boot_id` 是重启唯一不会替你悄悄修好的东西：它需要一个
活着的 root 会话（载荷的 CFI 路径会重试 `restore_slide_boot_id()`），或者靠重启本身。
在确认之前就删东西，只会把选项删掉。

成功运行会把 `persist.sys.swordfish.*` 置为 `0`，让 ART 跳过被清零 hook 弄坏的 AOT
`--oat-fd` 路径。没有任何东西会自动恢复它们：`start.sh` 只在 `GHOSTLOCK_CLEAN=1` 时把两者
改回 `1`，且必须趁 root 还活着（shell uid 下 `setprop` 会失败）。实测重启后它们也会回到
`1/1`。若你发现它们卡在 `0`，请在 root 消失之前改回来——或者直接重启，至今为止每次重启
都恢复了。

注意这是个配对操作：在 hook 仍被清零时恢复属性，会重新启用那些 hook 弄坏的 AOT 路径，
所以从恢复到重启之间启动的应用可能崩溃。要恢复就立刻重启，否则就让它们保持 0，交给重启
一并处理。

`/data/adb` 下不需要手动删任何东西。在本来就装了 KernelSU 的设备上，`/data/adb/ksud`、
`ksu/bin/*`、`ksu/.allowlist` 属于 KernelSU 自己的状态（每次 late-load 都会重新解压出
helper），再加上你自己装的模块；它们不是本 exploit 的残留，删掉也没有意义。

### 环境变量

载荷本身只需要 `GHOSTLOCK_MAGICA=1`；要完整的逐步诊断再加 `DEBUG=1`。注意 `start.sh`
已经替你设好了 `DEBUG=1`，所以这只在直接调用载荷时才有意义。

| 变量 | 作用 |
|---|---|
| `GHOSTLOCK_MAGICA=1` | 在 root 子进程里启用 KernelSU 加载阶段（**拿 root 必需**）。 |
| `DEBUG=1` | 输出逐步详细诊断，而不只是标记。 |
| `GHOSTLOCK_MAGICA_MODULE` / `KSU_KMI` | 直接 `init_module` 的 `.ko` 路径 / KMI 覆盖（默认 `android15-6.6`）。 |
| `GHOSTLOCK_KEEP_MODULE=1` | 保留 `.ko` 而不是删掉。 |
| `GHOSTLOCK_MAGICA_ADB=1` | 设置 adb-root 属性（默认关闭）。 |
| `GHOSTLOCK_EMBED_SU=1` / `GHOSTLOCK_WALLPAPER=1` | 安装内置 `su` / 设置壁纸（均默认关闭）。 |
| `GHOSTLOCK_NO_UMH=1` | 跳过 UMH，强制走 cred patch。 |
| `GHOSTLOCK_NO_SECUREGUARD=1` / `GHOSTLOCK_NO_SWORDFISH=1` | 跳过 secureguard 中和（第 6 步）/ 跳过 Swordfish watcher。 |
| `GHOSTLOCK_KEEP_ENFORCING=1` / `GHOSTLOCK_KEEP_ADB_ROOT=1` | 保持 SELinux enforcing / 保留 adb-root 属性。 |
| `GHOSTLOCK_KILL_ADBD=1` | 加载过程中杀掉 `adbd`。 |
| `GHOSTLOCK_FOPS_MAX_ATTEMPTS` / `GHOSTLOCK_FOPS_SKIP_CFI=1` | 路由尝试次数（默认 24）/ 跳过 CFI。 |

不碰 root 的诊断模式：`GHOSTLOCK_SLIDE_ONLY=1`、`GHOSTLOCK_BOOT_ID_LEAK_ONLY=1`、
`GHOSTLOCK_KERNELSNITCH_ONLY=1`、`GHOSTLOCK_FOPS_PI_ONLY=1`、`GHOSTLOCK_FOPS_DRYRUN=1`、
`GHOSTLOCK_SG_DRYRUN=1`、`GHOSTLOCK_ASSUME_SLIDE0=1`；选择器
`GHOSTLOCK_FORCE_KASLR_BASE=0x…`、`GHOSTLOCK_SLIDE_PARENT`、
`GHOSTLOCK_FOPS_PI_TARGET`（`bootid`/`fops`/`misc`）；以及计时覆盖
`PSELECT_ROUTE_DELAY_USEC`、`GHOSTLOCK_CUSTOM_DELAY`、`SLIDE_CONSUME_USLEEP`。

> `GHOSTLOCK_FORCE_KASLR_BASE` 只在同一次开机内有效：重启前泄漏到的基址重启后作废。

## KernelSU

`src/magica.c` 的 Magica 加载路径与上游 [KernelSU](https://github.com/tiann/KernelSU)
v3.3.2 对齐（`ksud late-load`、`init_module` + vermagic 修复）。v3.3.2 的模块是给
`android15-6.6` 编的、子版本与本机不同，所以加载器会在线修 vermagic。

`kernelsu.ko` / `ksud` 不在本仓库内，从 v3.3.2 的 release 取：

| 资产 | 大小 | SHA256 |
|---|---|---|
| `lkm-aarch64-android15-6.6_kernelsu.ko` | 387560 | `37f33047c4574ecf376757897a1abc043bc1525344c259b5b865d37c7e2accb3` |
| `ksud-aarch64-linux-android` | 6976520 | `6f8bea8ebd31517fa78b0f49855d2eec1505d4bc9891fc1e565d760a3d12833c` |

**管理器 APK 也必须是 v3.3.2（`versionCode=32767`）**——`ksud late-load` 加载的是
管理器自带 `libksud.so` 里嵌的模块，所以进入内核的是由 APK 版本决定的；只降级独立
产物而不降级 APK 没有效果。

两条加载路径：**ksud late-load**（UMH root 脚本走的就是它——
`ksud late-load --package-name me.weishu.kernelsu --allow-shell`），或**内存内直接
加载**回退路径（由 `magica.c` 调 `init_module`，可用 `GHOSTLOCK_MAGICA_MODULE` /
`KSU_KMI` 覆盖）。

已加载版本要用三种独立方式核验，因为上报的数字很容易作假：

```bash
ksud debug version                                      # Kernel Version: 32767
su -c 'grep -c kernelsu /proc/modules'                  # 1 = 模块确实活着
dumpsys package me.weishu.kernelsu | grep versionCode   # 32767
```

不要用 `/system/bin/su` 的大小来判断版本——那个二进制来自管理器 APK，字节数会随 APK
构建变化。请用 `versionCode`。

溯源、UAPI 5 → 7 分析与回滚步骤见 [docs/ksu-artifacts.md](docs/ksu-artifacts.md) 与
[docs/ksu-sync-v3.3.2.md](docs/ksu-sync-v3.3.2.md)。

## 目录结构

```
src/main.c            利用入口、步骤链、判定
src/slide.c           KASLR 泄漏（pselect / boot_id）
src/fops.c            FOPS 劫持、CFI 阶段、子进程提权
src/pipe.c            pipe 物理读写
src/secureguard.c     oplus_secure_guard_new 中和
src/umh_root.c        UMH 提权注入 + Swordfish watcher
src/root.c            cred patch 回退 + magica 阶段
src/magica.c          KernelSU 加载 / 属性 / 软重启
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

1. **slide 成功率没有测过。** 没有 N≥10 的统计，因此所有关于可靠性的说法都只是暂定的。
   开机后等 3 分钟以上有帮助，但帮助有多大同样没测过。

2. **slide 失败仍可能污染 `boot_id`，且进程内无法修复。** 这是**能力边界**，不是
   疏忽：修复需要 `configfs_write_once()`，而它只在 `*ashmem_misc.fops` 被劫持后
   才有效——那一步在 slide 之后。已经修好的是：失败现在会被**明确报告**（附带重启
   指引），而不是进程静默死亡、用户只看到应用闪退。同一次运行打开的 live KSU 会话是
   唯一的免重启修复窗口（见[使用方法](#使用方法)）；否则就重启。2026-12-12 实测：在那次
   slide 失败的开机上（失败特征是 `calls=0`、`last_sched_ret=-1`），修复前的二进制把
   `boot_id` 写坏并导致 9 个应用崩溃；修复后的二进制在同一条路径上 `boot_id` 完好、
   0 崩溃。

3. **`SLIDE_MAX_ATTEMPTS = 20` 与 115 秒超时不匹配。** 实测只有约 3 次能跑完就被杀掉，
   剩下 17 次是死额度。这是**墙钟预算**问题而不是调常数：一次尝试可能吃掉 60 秒父进程
   超时，而整轮只有 115 秒、还要塞进 90 秒的路由等待。要修需要让尝试阶梯与 launcher
   超时共享一个截止时间，并且先测出成功率。故意没动。

4. **加固逻辑的失败路径仍然缺少运行时证据。** `pr_error → pr_warning` 的改造和握手修复
   只做了静态验证（42 个函数、脏窗口内 `exit()` 为 0）；`pthread_create`/`fork` 的
   `EAGAIN` 没法按需制造。**静态验证不等于运行时验证。** 有两条路径确实被跑到了：新的
   UMH 判定检查在**一次成功**的运行里触发，并如实报告脚本没写 `RESULT` 行；新的
   `SLIDE_GO_TICKS` 上限则先暴露了我自己引入的一个回归，然后才被修正。

5. **cred patch 回退路径基本没测过**——此设备上 UMH 每次都成功。

6. **实际只跑过一个构建。** 这是关于**证据**的陈述，不是硬性限制：偏移是相对内核镜像
   的，所以同内核构建的另一台设备理论上可原样运行，内核不同则在重算 `src/targets/`
   后应当可用。这是从代码结构得出的**预期，不是已验证的结论**——没有人在第二台设备上
   跑过。在非 ColorOS 构建上，`oplus` hook 扫描（5/7）会优雅降级但不起作用，Swordfish
   属性清理则是 OPPO 专有的。

7. **slide 阶段自愈 `boot_id` 仍属未来工作。** 唯一可能的方向是让 GhostLock 的受限写
   能把**攻击者选择的指针值**写进 `render_slot`；能否做到尚未确认。

8. **在 2026-12-12 的验证开机上，slide 一次都没成功。** 失败特征是 `calls=0` 与
   `last_sched_ret=-1`：consumer 从未发出 `sched_setattr`，因此 PI walk 没跑、
   `boot_id` 也没被覆盖（`slide bad leaked pointer`）。注意这类运行里也会出现
   `requeue rc=-1 errno=35`，但它**本身不是**失败标志——`errno=35` 是 `EDEADLK`，
   `slide.c` 的注释说明这正是该内核上的**预期**结果。这**不是**回归（修复前的基线在
   同一次开机上失败方式完全相同），而 root 仍通过 FOPS 路由拿到了，说明当前撑起利用链
   的是路由阶梯。这究竟与开机相关还是这版固件上的永久变化尚未确认。
   **不要把「拿到 root」读成「slide 正常」。**

## 更新日志

不打版本标签，按日期分组，越旧越靠后。每条列出当日落地的改动。

### 2026-12-12

内核内存安全：

1. `dirty`、`cfi_dirty_seen`、`misc_fops_maybe_fake` 原本要等随后的
   `configfs_write_once()` 成功后才赋值。短写时（2 秒 SIGALRM `EINTR` 路径）
   控制流到达 `fail:` 而三个标记均为 0：`try_cfi_stage()` 的恢复块被跳过，
   `restore_real_fops_or_park()` 因标志为 0 提前返回，进程退出时
   `*ashmem_misc.fops` 仍引用喷射页。现改为在观察到劫持时即赋值。
2. `do_pselect_fake_lock_route()` 中 consumer 活跃的中止分支在读取
   `consumer_calls`／`consumer_success` 之前就 break，导致已落地的写入被判为
   未命中且所有 dirty 标记为 0。现于 break 前赋值 dirty 标记。
3. 劫持判定原本将槽位与 `fake_fops` 精确比较，但写入值为 `fake_fops|color`
   （低两位为 rb-tree 颜色）。现屏蔽低两位后比较。
4. `make_pipe_object()` 使用 `SYSCHK(pipe())`（隐式 `exit(-1)`），且由
   `prepare_pipe_buffer_page()` 在假 fops 表已装载时调用。改为返回 `int`；
   失败时释放已打开的描述符并返回 `(uintptr_t)-1`，其调用点已处理该返回值。
   新增 `-1` 守卫的关闭辅助函数，避免后续 reset 关闭 stdin 或重复关闭。
5. 伪造写短写时返回失败而未还原 `pipe_buffer` 槽位。半伪造的缓冲区
   （新的 `page`／`len`，旧 `ops`）随后会被 `reset_pipe_attempt()` 释放，
   对 pipe 从未引用的页调用 `put_page()`。两个伪造点现均先调用
   `pipe_restore_slot()`。
6. 四条分配失败路径在窗口内调用 `exit()`：`prepare_ctxs()`、
   `try_put_blob_no_zeros()`、`try_put_blob_zero_at()`、`clone_child()`。
   现返回失败；`prepare_kernel_page()` 中的 groom 循环检查返回值。

提权阶段：

7. `/data/local/tmp/ksyms.txt` 原以 `O_CREAT|O_TRUNC` 打开，未使用
   `O_NOFOLLOW`，目录权限 0771，而执行写入的进程已持有 uid 0 且 SELinux 处于
   permissive。shell uid 在该路径放置符号链接即可将其转为任意文件覆盖。现以
   `O_EXCL|O_NOFOLLOW`、0600 创建，并在已持有的描述符上以 `fstat()` 校验。
8. `magica_find_libksud_recursive()` 原本接受任意名为 `libksud.so` 且路径包含
   包名的普通文件，随后以 root 执行。现要求属主为 root 或 shell，且不可被组或
   其他用户写入，与 `magica_read_file()` 对模块已有的检查一致。
9. `install_umh_root()` 仅凭 `kernel_execve()` 即返回成功，而这只能证明内核
   fork 了 `/system/bin/sh`。现读回 root 脚本的状态文件并据此判定。

SELinux 与 boot_id：

10. `/sys/fs/selinux/enforce` 的恢复除正常路径外也由 `TERM INT HUP` 的 trap
    执行，中断的运行不会使设备停留在 permissive。未采用更早恢复的方案：随后的
    Swordfish 缓解措施将在 enforcing 下运行。
11. `restore_slide_boot_id()` 原本仅凭形状（version-4 UUID 语法）接受结果。现要求
    存在运行前快照且 36 字节完全匹配，否则报告为未确认。同时不再优先使用 KASLR
    派生地址；P0 physmap 别名与 KASLR 无关，指向相同的物理字节。

进程生命周期：

12. `collect_root_child()` 原本等待子进程 20 秒，而该子进程自身阶段约需 36 秒，
    随后报告失败并遗留一个持 root 的进程。现为 45 秒，超时则终止并回收。
13. `slide_pselect_stack_copy()` 返回 `-1` 而非退出。线程间握手加入边界，同伴
    已终止时使本次尝试失败，而不是阻塞至父进程 60 秒 `select` 超时。

功耗：

14. `main.c` 与 `slide.c` 中的两个轮询循环使用
    `__asm__ volatile("yield")`。arm64 上 YIELD 是调度提示，不会让出 CPU，
    绑定到某核的线程在两次尝试之间的空闲区间会将该核占用至 100%，进程驻留后
    则无限期持续。现改为 `sleep`。
15. 最后一个观察者已返回的线程由 `sleep(1)` 改为 `sleep(30)`，剩余开机时间内的
    定时唤醒次数降至 1/30。
16. `consumer_thread` 在路由结束后回收而非泄漏。`punch_consume_stop` 此前仅被
    赋值为 0，其循环无法终止。
17. pipe 阶段的辅助子进程上限设为约 20 分钟。此前错过清理点的失败路径会使其
    持续休眠至重启，占用 mm_struct slab 与 memfd，并每 60 秒唤醒一次。

构建与工具：

18. `.gitattributes` 固定换行符；`*.bat` 保持 CRLF 以适配 `cmd.exe`。
19. `_rebuild.bat` 调用 clang 的 `.cmd` 包装器时缺少 `call`，`cmd.exe` 未返回，
    导致失败的构建报告成功。
20. NDK 路径从 `ANDROID_NDK_HOME`、`NDK_ROOT` 或 `NDK` 读取。
21. `_verify_build.py` 比较的两个产物路径在 Windows 上解析为同一文件
    （junction），在 Linux 上降级为警告。已替换为会失败的存在性与非空检查。
22. 不再跟踪 `src/build` 与 `src/assets` 两个 junction（每个二进制存储两份，
    共 336 KB）。
23. 新增 `tools/start.sh`，含结构化 `boot_id` 检查；其超时路径不再向驻留的载荷
    发送 SIGKILL。
24. 新增 `tests/magica-line-stream` 测试。

KernelSU v3.3.1 → v3.3.2（32767），已真机验证。`KERNEL_SU_UAPI_VERSION`
5 → 7 不被本加载器读取。vermagic 未变。

### 2026-12-06

1. UMH root 脚本在每个阻塞步骤前后向状态文件追加阶段标记。内核 UMH 的 stdout
   无法捕获，状态文件是唯一的诊断通道。
2. UMH 失败处理程序中回滚先于退出路径执行。`pr_error()` 永不返回，此前针对伪造
   `work_struct` 的回滚不可达；现先回滚再驻留。

### 2026-12-05

1. `secureguard` hook 扫描按 `SG_CHUNK` 前进，却以 `off + 0x90 <= n` 判定，导致
   每个块最后 0x88 字节内起始的结构体从未被检查（约占扫描范围 5%）。
2. 未注册 hook 的判定仅要求 8 字节对齐且指针形状符合模块代码，模块 `.data` 中的
   `{fn,fn}` 对子可能被当作 kretprobe 清零。现要求完整的未注册结构形状。
3. `proc_modules_has()` 读取完整的 `/proc/modules`；单次 8 KiB 读取在模块较多的
   设备上会被截断，并将 KernelSU 报告为未加载。
4. `do_pselect_fake_lock_route()` 装填顺序（审计 C-1、C-3）：仅在
   `prepare_good_kernel_page()` 产出替换页之后装填载荷，并在读取计数器前等待
   consumer 的 `sched_setattr()` 完成。

### 2026-09-25

1. KernelSU v3.3.0（32601）加载器对齐。
2. 产物溯源记录于 `docs/`。

### 2026-08-20

1. 移除 PRFM 时序扫描与 perf IP 采样泄漏。PRFM 是异步提示，且 PKJ110 的 shell
   缺少 `CAP_PERFMON`，`perf_event_open()` 无条件返回 `EACCES`。
2. 确立 fork 安全不变量：`*ashmem_misc.fops` 引用伪造表时进程不得退出。
3. 由混合 UUID（低半部接近 fake KIMAGE，高半部为 `bootid_data` 的 P0 别名）确定
   `boot_id` / `loggers` 的根因；`loggers[1]` 为需要修复的 render 槽位。

### 2026-07-23

1. 混合 UUID 损坏的崩溃归因。
2. 确立基础设备事实：KIMAGE 类位与 P0 physmap 别名关系。

## 安全说明

- **`su` 按设计不持久。** BL 已锁定的设备上，持久化会把可恢复状态变成不可逆状态。
  这是有意行为，不是 bug。
- **重启之前先检查 `boot_id`**——被污染的值只有一个活着的 root 会话或重启本身能修复，
  顺序反了会把可选项删掉（见[清理](#清理)）。
- **切勿 `rmmod kernelsu`**，会 panic。
- 重启前设备都处于被修改状态（secureguard hook 已清零、`persist.sys.swordfish.*` 若为 0
  则是这次运行所致）。重启即可回到干净状态。

## 致谢

- [JoinChang/ghostlock-oneplus](https://github.com/joinchang/ghostlock-oneplus) ——
  本项目基于的 GhostLock 利用。fops 劫持、pipe 物理读写、UMH 提权路径与 kernelsnitch
  工具均来自该仓库。
- [NebuSec/CyberMeowfia](https://github.com/NebuSec/CyberMeowfia) —— 最初的 GhostLock
  研究（IonStack 系列文章）。

## 说明

本项目的多数工作由 AI 协助完成。

仅供授权安全研究使用，且仅限自有设备。作者不对误用承担责任。
