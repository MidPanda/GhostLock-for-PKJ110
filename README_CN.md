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

## 攻击链（7 步）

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
- 假定 BL 已锁定且支持锁定状态。`su` 在重启后失效，除非你主动启用 KSU 用户态
  （见[清理](#清理顺序不可颠倒)）。注意运行过程**并非**完全不写存储：KSU 路径会创建
  目录 `/data/adb/ksu`，`GHOSTLOCK_KSU_INSTALL=1` 更会刻意往 `/data/adb` 写入约 5 MB。
  下方清理会删掉它安装的文件；空目录可能残留（在意的话可 `rmdir /data/adb/ksu`）。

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

`start.sh 1` 是不重启的 PRELOAD 链；`sh start.sh` 不带参数会显示菜单。不加 `DEBUG=1`
只输出步骤标记和最终判定，加了则输出完整诊断日志。

**动任何东西之前先看判定。** `start.sh` 会在运行前快照
`/proc/sys/kernel/random/boot_id`，结束后再检查一次：

```
[*] boot_id snapshot BEFORE: [a0afc14a-8334-4da8-b561-2ef9efad363f]
[*] boot_id OK [a0afc14a-8334-4da8-b561-2ef9efad363f]
```

如果看到 `boot_id POLLUTED or MALFORMED`，**先不要删 `su`/`ksud`**——修复需要活着的
root 会话（见下方清理）。

不想用封装脚本时可直接调用：

```bash
cd /data/local/tmp
GHOSTLOCK_MAGICA=1 LD_PRELOAD=./gl-aso.so timeout 115 /system/bin/true
```

### 退出码

`0` 表示所选模式成功；非 0 一律当作「没成功」，不要去解具体数值（各模式不同，例如
`KERNELSNITCH_ONLY` 泄漏失败返回 `4`）。**不要仅凭退出码推断内核状态**——请检查
`/proc/modules` 与 `su -c true`。已知 `ksud late-load` 会在模块**并未加载**的情况下
返回 `EXIT=0`。

### 清理（顺序不可颠倒）

root 是临时的，要干净退出请**按此顺序**：

```bash
# (a) 趁 root 还活着，恢复缓解属性
su -c 'setprop persist.sys.swordfish.launchapp.enable 1; \
       setprop persist.sys.swordfish.installapp.enable 1'

# (b) 确认 boot_id 健康
adb shell cat /proc/sys/kernel/random/boot_id

# (c) 现在才删 KernelSU 用户态
su -c 'rm -f /data/adb/ksud /system/bin/su /data/adb/ksu/bin/{bootctl,busybox,resetprop}'
```

然后**重启**：重启会把 `kernelsu.ko` 和已清零的 secureguard hook 一起丢掉，并重新生成
`boot_id`。在 (b) 之前就删 `su`/`ksud` 正是把设备搞成「砖」的方式——删掉之后就再没有
arb-write 可用，只能靠重启恢复。**切勿 `rmmod kernelsu`**，会 panic。

### 环境变量

多数情况只需要 `GHOSTLOCK_MAGICA=1`（排错再加 `DEBUG=1`）。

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
   指引），而不是进程静默死亡、用户只看到应用闪退。2026-12-12 实测：在那次 slide
   失败的开机上（失败特征是 `calls=0`、`last_sched_ret=-1`），修复前的二进制把
   `boot_id` 写坏并导致 9 个应用崩溃；修复后的二进制在同一条路径上 `boot_id` 完好、
   0 崩溃。

3. **`SLIDE_MAX_ATTEMPTS = 20` 与 115 秒超时不匹配。** 实测只有约 3 次能跑完就被杀掉，
   剩下 17 次是死额度。这是**墙钟预算**问题而不是调常数：一次尝试可能吃掉 60 秒父进程
   超时，而整轮只有 115 秒、还要塞进 90 秒的路由等待。要修需要让尝试阶梯与 launcher
   超时共享一个截止时间，并且先测出成功率。故意没动。

4. **加固逻辑的失败路径仍然缺少运行时证据。** `pr_error → pr_warning` 的改造和握手修复
   只做了静态验证（42 个函数、脏窗口内 `exit()` 为 0、反汇编里 `bl pthread_join` 的
   数量已确认）；`pthread_create`/`fork` 的 `EAGAIN` 没法按需制造。**静态验证不等于
   运行时验证。** 有两条路径确实被跑到了：新的 UMH 判定检查在**一次成功**的运行里
   触发，并如实报告脚本没写 `RESULT` 行；新的 `SLIDE_GO_TICKS` 上限则先暴露了我自己
   引入的一个回归，然后才被修正。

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

本项目不打版本标签，条目按提交所落的日期分组，越旧越靠后。以下内容**全部已提交并推送
到 `main`**，本仓库没有未发布的工作。

### 2026-12-12 — 推送前安全复审

对全部源码做了一轮完整审计，发现**两个严重缺陷**（都属于「内核仍指向已释放内存」这
一类），另有若干高危/中危问题；全部已修复并在真机上复验。决定性证据是一组对照实验：
同一台刚重启的设备、同一条失败的 slide 路径，旧二进制把 `boot_id` 写坏并导致 9 个
应用崩溃，新二进制 `boot_id` 完好、0 崩溃，且在 FOPS 路由接上的那次运行中依然拿到了
root。

要点（完整记录保存在本仓库之外的审计档案中）：

- **脏标记改为「观察到即置位」**，而不是等下一次写成功。原本要等随后的
  `configfs_write_once` 成功才置位，于是短写（2 秒 SIGALRM `EINTR`）会带着全部标记为 0
  走到 `fail:`——恢复被跳过、调用方直接 return、进程带着假 fops 退出。
- **consumer 活跃时先标脏再 break**，不再把「很可能已落地」的写当成未命中且所有标志
  为 0。
- **劫持判断考虑颜色位**（`main.c` 记录的写入值是 `fake_fops|color`）。
- **`pipe.c` 不再在窗口内退出**：`make_pipe_object()` 返回 `int`，失败时释放已开对象
  并返回 `(uintptr_t)-1`。
- **阻断半伪造的 `pipe_buffer`**：伪造写短写时先还原槽位，避免之后对未被引用的页
  `put_page()`。
- **OOM 路径改为返回失败**而不是 `exit()`——`prepare_ctxs()`、`try_put_blob_*`、
  `clone_child()`。
- **提权安全**：`ksyms.txt` 改为 `O_EXCL|O_NOFOLLOW` + 0600 并用 `fstat` 校验（此前
  0771 目录里的符号链接可把这次 root 写入变成任意文件覆盖）；`/data/app` 下的
  `libksud.so` 必须属于 root 或 shell、且不可被组/其他用户写入，才会被以 root 执行。
- **SELinux 恢复增加 `TERM INT HUP` trap。** 明确**拒绝**了更早恢复的方案——那会让后续
  Swordfish 缓解措施在 enforcing 下运行，破坏应用防崩溃修复。
- **成功不再仅凭 `execve` 判定**：会读回 root 脚本写在磁盘上的状态文件并如实报告。
- **launcher 不再 SIGKILL 驻留的载荷**（强杀会 panic 脏设备）：改为发 SIGTERM、等待
  `GHOSTLOCK_KILL_AFTER_TERM`（默认 30 秒），之后提示操作者重启。
- **崩溃守护补齐 `SIGSEGV/SIGBUS/SIGABRT/SIGILL/SIGFPE`**，不再只覆盖外部信号；驻留
  提示改为编译期字面量，因为 SIGSEGV handler 不能对不可信的栈调用 `strlen`。
- **`boot_id` 修复判定不再只看形状**——必须有运行前快照且 36 字节完全匹配，并且不再
  优先使用 KASLR 派生地址。
- **`root.c` 子进程等待 20 秒 → 45 秒**（其自身阶段约需 36 秒），超时则 SIGKILL 并
  回收，而不是遗留孤儿。
- **`slide.c`** 握手加上限，`slide_pselect_stack_copy()` 返回失败而非退出。

### 2026-12-12 — 加固 + 仓库整理

KernelSU **v3.3.1 → v3.3.2（32767）** 同步，已真机验证（`KERNEL_SU_UAPI_VERSION`
5 → 7 对本加载器无影响；vermagic 未变）。起因是真机事故（失败的运行损坏 `boot_id`）
的正确性改造：主流程 `exit()` 全部移除（`main.c` 可执行调用点：0）、路由线程握手改为
发布同伴依赖的标志、路由等待 150 秒 → 90 秒（低于 launcher 的 115 秒）、原语改为返回
失败而非退出、新增 `tools/start.sh` 及结构化 `boot_id` 健康检查。工具链：`.gitattributes`
固定换行、修复 `_rebuild.bat` 的静默构建失败（clang `.cmd` 包装器前缺少 `call`）、NDK
路径改为读环境变量、替换 `_verify_build.py` 里恒真的产物检查、取消跟踪
`src/build` / `src/assets` 两个 junction（336 KB 重复二进制）。

### 2026-09-25 — KernelSU v3.3.0 时期

KernelSU v3.3.0（`32601`）同步与加载器对齐。

### 2026-08-20 — 初始导入

首个公开的代码树；`boot_id` / `loggers` 根因二分定位与修复，链路稳定下来。（基于 `perf`
的泄漏实验大约在这段时间被移除——PRFM 时序与 perf IP 采样在 shell 上下文里都不可用，
详见 `src/main.c` 中的说明。）

## 安全说明

- **`su` 按设计不持久。** BL 已锁定的设备上，持久化会把可恢复状态变成不可逆状态。
  这是有意行为，不是 bug。
- **删 `su`/`ksud` 之前先检查 `boot_id`**——清理必须在健康检查**之后**
  （见[清理顺序](#清理顺序不可颠倒)）。
- **切勿 `rmmod kernelsu`**，会 panic。
- 重启前设备都处于被修改状态（secureguard hook 已清零、`persist.sys.swordfish.*` 为 0）。
  重启即可回到干净状态。

## 致谢

- [JoinChang/ghostlock-oneplus](https://github.com/joinchang/ghostlock-oneplus) ——
  本项目基于的 GhostLock 利用。fops 劫持、pipe 物理读写、UMH 提权路径与 kernelsnitch
  工具均来自该仓库。
- [NebuSec/CyberMeowfia](https://github.com/NebuSec/CyberMeowfia) —— 最初的 GhostLock
  研究（IonStack 系列文章）。

## 说明

本项目的多数工作由 AI 协助完成。

仅供授权安全研究使用，且仅限自有设备。作者不对误用承担责任。
