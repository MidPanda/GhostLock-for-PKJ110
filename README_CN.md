# CVE-2026-43499 "GhostLock" — OPPO Find X8 Ultra (PKJ110)

[English](README.md)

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
`oplus` hook 中和（6/7）和可选的 Swordfish 属性缓解是 ColorOS 特有的，UMH 提权阶段也假定
了这套 init / userspace 布局。同厂商但内核子版本不同 → 偏移需要重算；换别家厂商 →
即便内核相同，这几步也要改。因此「移植到其他设备」只在**内核不同**时才等于重做
`src/targets/`。

> **状态（PKJ110 已真机验证）：**当前源码树（`preload.so` 298488 字节，
> SHA256 `0216322e…9247`）在干净开机（`sys.boot_completed=1` 后等待 ≥197 秒、
> 内核 uptime ≥210 秒、**每次开机最多跑一次**）下执行 `GHOSTLOCK_MAGICA=1 sh start.sh 1`
> 可获得已验证 root：输出 `ROOT_VERDICT=UMH_VERIFIED`、`start.sh` 退出码 `0`，
> `getenforce=Enforcing`、Swordfish 属性保持默认 `1/1`、`/proc` 的 `boot_id`
> 与运行前快照逐字节一致（`random_table[4].data` 渲染槽指回 `sysctl_bootid`、
> `loggers[1][0]` 清为 0）、`su -c id` 为 `u:r:ksu:s0` 下的 `uid=0(root)`，
> 冷启动应用正常存活，root 脚本自删并通过驻留钉页保持内核页存活。
> `GHOSTLOCK_MAGICA=0` 纯内存模式（尤其是叠加 `GHOSTLOCK_EMBED_SU=1`）与
> cred-patch 回退不在上述已验证范围内——见[已知缺陷](#已知缺陷)。

## 攻击链

```
1/7 KASLR 泄漏      pselect + boot_id（nfnetlink logger 指针）
2/7 内核页喷射      skb 喷射，伪造 waiter/task/fops 页
3/7 FOPS 劫持       PI-walk 栈左写：*ashmem_misc.fops = fake_fops
4/7 CFI 校验        用假 fops 打开 ashmem；修复 boot_id render 槽位、
                    loggers[1][0] 与 sysctl_bootid；恢复 misc.fops
 ├ 5/7 pipe 物理读写 splice/page_cache 读写 physmap/slab
 ├ 6/7 secureguard   清零 oplus_secure_guard_new 的 kprobe handler
 └ 7/7 UMH 提权      伪造 work_struct → system_unbound_wq，内核 fork root 脚本
                     （不调用 setuid/setenforce）。
                     MAGICA=1 时：脚本用 setsid 在独立会话派生 ksud 后自删退出，
                     C（shell 上下文）验证 su、恢复 SELinux、仅在
                     GHOSTLOCK_SWORDFISH=1 时清零属性并写 RESULT/end；
                     MAGICA=0 时：脚本直接恢复 SELinux 并写 RESULT ksu=0。
                     UMH 判定后 payload 驻留钉页直至重启。
                     非 UMH 回退：cred patch。
```

## 环境要求

- **同一内核构建**（偏移是相对内核镜像的）。厂商特有阶段需要 ColorOS 用户空间；
  内核不同则需重算偏移。
- 设备可 adb 连接。构建需要 NDK r27d+（clang 18，`aarch64-linux-android35`）。
- **推荐：**KernelSU v3.3.2 的 LKM 与 `ksud`（来自管理器 APK），对应真机已验证
  的加载路径。真机验证的日常路线是 `GHOSTLOCK_MAGICA=1 sh start.sh 1`；不带环境
  变量直接跑 `sh start.sh 1` 时 `GHOSTLOCK_MAGICA` 默认为 `0`（纯内存模式，
  无 `su`），不在上述已验证范围内。
- 假定 BL 已锁定且支持锁定状态。`su`（KernelSU 加载后）在重启后失效：它由加载的
  模块在运行时提供，并不写入磁盘（`/` 是只读 erofs），每次重启后都会消失。
- 默认运行除 `/data/local/tmp` 外不写存储（推送的 `gl-aso.so` 与 `start.sh`、
  `ghostlock-run.log`、`ghostlock_swordfish.txt`、互斥目录 `.ghostlock.lockdir`、
  快照 `.ghostlock_bid_before` 以及会自删的临时 `.ghostlock_root.sh` /
  watcher 脚本）。只有 `GHOSTLOCK_MAGICA=1` 才会写别处：UMH 脚本通过 `setsid` 在独立会话中派生 `ksud late-load`
  （路径由 C 从管理器 APK 的 `lib/arm64/libksud.so` 解析），随后立即自删退出；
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

`_verify_build.py` 编译每个 `src/*.c` 编译单元，并基于内核脏窗口根节点构建
汇编级调用图 BFS 闭包（覆盖 11 个 TU、151 个函数），而非手工平铺清单。
它禁止闭包内出现 `exit`/`_Exit`/`abort` 等；`_exit` 仅允许出现在经审查的 fork
子进程分支，并受显式逐函数预算 `CHILD_EXIT_BUDGETS` 约束（`install_umh_root`
与 `run_c_cmd_timeout` 的子进程 `_exit(127)` 路径预算各为 1）。此外还检查块
作用域内 `pr_error` 回滚、`SYSCHK` 非致命以及去除注释/字符串后的括号配对。

产物与可复现性：

| | |
|---|---|
| 路径 | `build/oppo-findx8ultra/bin/preload.so` |
| 大小 | 298488 字节 |
| SHA256 | `0216322eb6d100a417ee7f347c89fd40c1b08798ccb0f9d871177274f7b59247` |
| 编译器 | clang 18.0.4（NDK r27d），`-O2 -g0 -Wall -Wextra`，零警告 |

同一源码树的构建是可复现的：从同一源码树重复构建会得到相同的 sha256。kallsyms
行流解析器的主机侧测试从 `src/magica.c` 原样抽取，并带一个必须失败的反向对照：

```bash
pwsh -File tests/magica-line-stream/run-harness.ps1
```

## 使用方法

```bash
# 1. 推送
adb push build/oppo-findx8ultra/bin/preload.so /data/local/tmp/gl-aso.so
adb push tools/start.sh                          /data/local/tmp/start.sh

# 2. 开机后至少等 3 分钟（建议 sys.boot_completed=1 后等待 >=197 秒）

# 3. 运行（已验证的 KernelSU 加载路径；每次开机只跑一次）
adb shell
cd /data/local/tmp && GHOSTLOCK_MAGICA=1 sh start.sh 1
```

`start.sh 1` 执行利用；`sh start.sh` 不带参数会显示菜单（0 退出、1 运行）。请务必显式
加上 `GHOSTLOCK_MAGICA=1`：不传时 `start.sh` 会把 `GHOSTLOCK_MAGICA` 默认为 `0`，而
真机验证路线是加载 KernelSU。它只是便利封装，不是利用的必需环节——也可以直接调用载荷
（见下）。封装**默认不开启载荷的详细日志**（传 `DEBUG=0`）；想打开完整的逐步诊断日志，
自己加上 `DEBUG=1` 即可：`DEBUG=1 GHOSTLOCK_MAGICA=1 sh start.sh 1`。

**运行一次会把设备留在被修改状态——结束后要重启。** 载荷默认超时 300 秒
（`GHOSTLOCK_TIMEOUT`，5..3600），运行在独立进程组里；超时只发 SIGTERM、绝不发
SIGKILL（被 park 的载荷还握着一页内核内存）。`start.sh` 把运行写入
`/data/local/tmp/ghostlock-run.log`，在下次运行开始时清掉过期的状态/脚本文件，并返回一个
**VERDICT** 退出码（见[退出码](#退出码)）。`rc=0` 运行结束后内核仍处于被修改状态，
用完后仍需重启；`rc=6`、`rc=10`、`rc=11` 和 `rc=124` 则需要**立刻重启**。脚本带单实例
mkdir 锁（并发运行返回 `9`；硬重启遗留的陈旧锁在记录的 pid 已退出、非 `start.sh`
进程或 PID 已被复用时会被自动回收；可用 `GHOSTLOCK_NO_LOCK=1` 关闭锁，不推荐）。

### 驻留钉页进程（`GHOSTLOCK_PINNED_RESIDENT`）——绝对不要杀它

在 `UMH_VERIFIED` 和 `UMH_UNCONFIRMED` 结果下，载荷打印判定后**不会退出**。它在恢复并
验证 `misc.fops`、修复 `boot_id` 之后打印 `GHOSTLOCK_PINNED_RESIDENT pid=...`，进入
`pin_pages_resident_forever()`（进入函数第一行即布防崩溃守卫）一直睡眠驻留到下次重启。
如果 `misc.fops` 恢复后的最终门禁无法确认 `boot_id`/loggers 修复成功，载荷会打印
`ROOT_VERDICT=BOOTID_UNREPAIRED` 并继续驻留钉页，而不是释放状态仍脏的内核页退出。

- **为什么必须保持驻留：**UMH 之后退出会关闭 `reclaim_sv` 并把喷射页释放回内核分配器，
  而工作队列、PI、文件或模块结构仍可能引用它，从而导致延迟 UAF 内核 panic（典型表现
  为退出一段时间后在 `__arm64_sys_close` 崩溃）。让进程保持驻留使喷射页与套接字/页
  钉住归属在一个活着的进程名下。
- **`start.sh` 的行为：**检测到 `GHOSTLOCK_PINNED_RESIDENT` 后立即停止轮询——不杀进程，
  也不阻塞等待它退出；按 `ROOT_VERDICT` 映射 `_rc`（`UMH_VERIFIED` → 0、
  `UMH_UNCONFIRMED` → 2、`BOOTID_UNREPAIRED` → 6）。Swordfish 属性 `1/1` 仅作
  信息打印。只有干净的 `_rc=0` 且无 boot_id/SELinux 风险时才执行 `GHOSTLOCK_CLEAN=1`
  的 `su`/`setprop`；任何风险状态下都直接跳过 CLEAN，`su` 调用次数为 0。
- **开销与 `su`：**功耗开销约为 0 CPU（`pause()` 循环睡眠），RSS 约 4.3 MB（外加被钉住
  的内核喷射页）；可能留有一个未回收的 `[sh]` 僵尸子进程表项（0 CPU、不占用户内存
  页）。当已加载 KernelSU（`GHOSTLOCK_MAGICA=1`）时，`su` 由模块提供，任意终端直接
  执行 `su -c ...` 即可，不依赖该驻留进程响应（纯内存 `MAGICA=0` 模式没有 `su`）。
- **清理方式：**正常执行 `adb reboot` 即可。**不要手动 `kill` 它**——杀掉它会释放喷射
  页并重新引入延迟 UAF 崩溃风险。

载荷的详细输出由 `DEBUG` 控制（`gl_debug()` 只在 `DEBUG` 以 `1` 开头时开启）：
`start.sh` 默认传 `DEBUG=0`（只有你在调用 `start.sh` 时自己设了 `DEBUG=1` 才传 `1`）。
默认简洁模式下 `pr_info` 诊断（如 `cfg rd:` 刷屏与逐步细节）被抑制，而
`pr_success`/`pr_warning`/`pr_error` 输出的步骤标记（`[+]`/`[-]`）、
`【boot_id修复】` 汇总、`ROOT_VERDICT=` 和 `GHOSTLOCK_PINNED_RESIDENT` 仍会打印并写入
`ghostlock-run.log`。`start.sh` 检查的标记全部来自这些始终打印的宏，所以默认关闭详细
日志**不影响**判定与退出码映射。

**动任何东西之前先看判定。** `start.sh` 会在运行前快照
`/proc/sys/kernel/random/boot_id`，结束后再检查一次：

```
[*] boot_id snapshot BEFORE: [a0afc14a-8334-4da8-b561-2ef9efad363f]
[*] boot_id OK [a0afc14a-8334-4da8-b561-2ef9efad363f]
```

正常成功时 `boot_id` 会在原地修复回运行前快照：`restore_slide_boot_id()` 在需要时从
快照恢复 16 字节 `sysctl_bootid` UUID 缓冲，把 `0` 写回 **`loggers[1][0]`**（`P + 8`，
也就是 `rb_erase` 写②真正覆盖的槽位），并把 `random_table[4].data` 渲染槽恢复指向
`sysctl_bootid`——它**绝不写 `P` 本身**（`loggers[0][1]` 仍保持原值 `&nfulnl_logger`）。
当三个内核槽位和 `/proc` `boot_id` 已经干净时走**只读快路径（0 次内核写）**；需要写时
每个不一致槽位最多重试 8 次（间隔 20 ms），一旦遇到 `EINTR`（2 秒 SIGALRM 超时）立即熔断。

如果看到 `boot_id POLLUTED or MALFORMED` 或 `ROOT_VERDICT=BOOTID_UNREPAIRED`
（**`rc=6`**），说明修复在本次开机内未获确认。**不要** kill 任何驻留载荷进程，**不要**
在同一开机内重跑 GhostLock，也**不要**删除被保留的 `.ghostlock_bid_before` 快照。请执行
**正常内核重启**（`adb reboot`）：重载内核 `.data` 会恢复 `random_table` 指针与 nfnetlink
`loggers` 并重新生成合法的 `boot_id`（重启后 UUID 与快照不同是正常的）。不需要手动删除
`/data/adb` 文件或 `su`——`su` 由模块提供，重启后即消失（见[清理](#清理)）。

### 直接调用

封装是可选的。自己调用载荷即可控制环境，包括是否设置 `DEBUG`：

```bash
cd /data/local/tmp

# 不要写成 `LD_PRELOAD=... timeout 300 ...`：那样库会先注入到 `timeout` 自身，
# 而 preload.c 的构造函数会在 `timeout` 里直接跑完利用并 `_exit()`，
# `timeout` 的计时逻辑根本不会执行。像 start.sh 一样在子 shell 里设好再 exec：

# 简洁：只输出步骤标记与判定（默认纯内存 root，无 su）
( LD_PRELOAD=./gl-aso.so exec /system/bin/true )

# 详细：完整的逐步诊断
( DEBUG=1 LD_PRELOAD=./gl-aso.so exec /system/bin/true )

# 已验证路线：加载 KernelSU（需要 v3.3.2 管理器 + ksud）
( GHOSTLOCK_MAGICA=1 LD_PRELOAD=./gl-aso.so exec /system/bin/true )

# 可选：额外把 Swordfish 属性清零为 0/0（应用安全并不需要它）
( GHOSTLOCK_MAGICA=1 GHOSTLOCK_SWORDFISH=1 LD_PRELOAD=./gl-aso.so exec /system/bin/true )
```

直接调用会跳过封装的 `setsid` 进程组隔离、墙钟超时、`boot_id` 快照以及判定/hazard
映射。尤其注意：裸 `timeout` 只给主进程发信号，而 slide 按尝试 fork 出的子进程可能比
父进程活得更久；并且在 UMH 终态（`UMH_VERIFIED`、`UMH_UNCONFIRMED` 或
`UMH_PAGE_DIRTY`）下载荷会驻留，重新布防的崩溃守卫会把 SIGTERM 转为驻留而不是退出——
所以超时 SIGTERM 不会让它退出（**切勿补发 SIGKILL**）。请自行在前后抓取
`/proc/sys/kernel/random/boot_id`，或者直接使用已验证的 `GHOSTLOCK_MAGICA=1 sh start.sh 1`，结束后重启设备。

### 退出码

载荷会打印 `ROOT_VERDICT=` 标记。三种 UMH 终态（`UMH_VERIFIED`、`UMH_UNCONFIRMED`、
`UMH_PAGE_DIRTY`）都会**驻留而不退出**——前两者经 `pin_pages_resident_forever()`
（打印 `GHOSTLOCK_PINNED_RESIDENT`），后者经 `park_forever()`。非 UMH 终态按
`FALLBACK_SU_VERIFIED` → 0 或 `FAILED` → 1 退出；UMH 之前的早期阶段失败会返回 `3`
（KASLR slide）或 `4`（KERNELSNITCH 泄漏）；slide 之后若修复未确认就提前退出，也会先打印
`ROOT_VERDICT=BOOTID_UNREPAIRED`。对驻留载荷，`start.sh` 根据 `ROOT_VERDICT` 推导初始
判定码（`UMH_VERIFIED` → 0、`UMH_UNCONFIRMED` → 2、`UMH_PAGE_DIRTY` → 11、
`BOOTID_UNREPAIRED` → 6）。

`start.sh` 把它映射为**VERDICT** 退出码。早退分支最先返回（超时或中断后仍驻留 `124`、
脏 UMH 页 `11`、载荷在 8 秒宽限内退出的 INT/TERM 中断 `130`、并发锁拒绝 `9`；其中
`124`/`11`/`130` 不做 `su` 或 CLEAN）。`78` 由 `start.sh` 内核版本预检直接返回
（或在未验证且无更高优先级码胜出时透传自载荷构造函数）。
后置检查之后的最终优先级取决于 root 是否已验证：`_verified=1` 为 `6 > 5 > 10 > 0`；
`_verified=0` 为 `6 > 10 > 5 > 2 > 载荷原始 rc`。

| rc | 含义 |
|---|---|
| 124 | 超时 `GHOSTLOCK_KILL_AFTER_TERM` 宽限期过后载荷仍活着（或 INT/TERM trap 的 8 秒宽限后仍活着、或收到信号时已经驻留）。`UMH_PAGE_DIRTY` 若经 `park_forever()` 驻留且未打印 `GHOSTLOCK_PINNED_RESIDENT`，也会在这里报出。只跑只读的 settle 轮询，不做 `su`/CLEAN：**立刻重启**。 |
| 130 | INT/TERM trap 触发，向载荷进程组发送 SIGTERM 且载荷在 8 秒宽限内退出（若 8 秒后仍活着，trap 会直接以 `124` 退出）。不做 `su`/CLEAN。 |
| 11 | 非超时驻留的运行中载荷退出码为 `11` 或日志带 `UMH_PAGE_DIRTY` 标记（脏 UMH 页）。**必须立刻重启**；在 boot_id/CLEAN 检查之前返回，不做 `su`。 |
| 9 | 另一个 `start.sh` 持有有效锁（或残留 `ghostlock-run` 进程组仍活着），或锁目录获取失败。 |
| 6 | `boot_id` 与运行前快照比对被污染/格式错误，**或本次新增日志段任意位置**出现 `ROOT_VERDICT=BOOTID_UNREPAIRED`（全段 grep，不会被靠前的其它 token 掩盖）。即使 root 成功也会被否决。不要杀驻留进程、不要在本开机重跑——正常重启即可；`.ghostlock_bid_before` 快照保留。 |
| 5 | `GHOSTLOCK_CLEAN=1` 满足干净条件并执行了恢复，但 Swordfish 属性未能恢复为 1。 |
| 10 | SELinux 未恢复为 `Enforcing` / 运行前的 enforce 值（`_selinux_bad=1`）——这是当前唯一触发 `_h1_hazard` 的条件。Swordfish 属性保持 `1/1` **绝不**导致 `rc=10`。 |
| 0 | 已验证 root 成功且无上述 hazard（Swordfish 属性 `1/1` 或 `0/0` 均可）。 |
| 1/3/4 | 载荷自身的失败码（通用 / KASLR-slide / KERNELSNITCH 泄漏失败），在未验证且未被 2/5/6/10 覆盖时原样返回。 |
| 2 | `UMH_UNCONFIRMED` / 载荷 `_rc=2`（`_unconfirmed=1`）/ 有 UMH 尝试但无新鲜 RESULT+end，或载荷返回 0 却无已验证 token（未验证且无更高优先级码胜出时）。（脚本参数用法错误同样返回 2。） |
| 78 | 内核版本不符：被 `start.sh` 启动前预检拒绝（未跑载荷），或被载荷构造函数拒绝（在未验证且无 6/10/5/2 胜出时原样透传）。 |
| 143 | 载荷在宽限期内死于超时 SIGTERM——永不算成功；仅在未验证且更高优先级的退出码（6、10、5、2）都未命中时透传。 |

**不要仅凭退出码推断内核状态**——请检查 `/proc/modules` 与 `su -c true`。已知
`ksud late-load` 会在模块**并未加载**的情况下返回 `EXIT=0`。只有 `rc=0` 且带有已验证的
`ROOT_VERDICT` 标记才算 root 成功；`setenforce` 返回 0 只表示「SELinux 是 permissive」。

### 清理

root 是临时的，重启即失效（在 UMH 驻留钉页下，载荷进程与钉住的页同样会一直保持到
重启）。简版：**重启一次**，前后各确认一件事。

```bash
# (a) 重启之前先确认 boot_id 健康
adb shell cat /proc/sys/kernel/random/boot_id

# (b) 重启
adb reboot

# (c) 回来后确认设备已干净
adb shell 'cat /proc/sys/kernel/random/boot_id; ls /system/bin/su; grep -c kernelsu /proc/modules'
#   -> 一个合法（新生成、与重启前不同）的 UUID、"No such file"、"0"
```

重启会结束驻留钉页 / 被 park 的载荷并释放所有喷射页，丢掉 `kernelsu.ko`、恢复原始
secureguard hook、重新生成 `boot_id`，并清掉 `/system/bin/su`（它由模块在运行时提供，
不是磁盘文件，无需手动删除）。重启前**切勿手动杀掉驻留进程**，也**切勿 `rmmod kernelsu`**
——两者都可能导致 panic。

(a) 放在最前面，是为了在**重启之前先看清当前这个仍被污染的活内核的状态**：如果 slide 写入
没有被修复，本次开机内 `random_table[4].data` 渲染槽（镜像偏移 `0x22294e8`）会指向
`loggers[0][1]`（镜像偏移 `0x2102698`）而不是 `sysctl_bootid`，同时 `loggers[1][0]`
（`0x21026a0`）会残留渲染槽指针 `L` 而非 NULL。正常完成的运行里两个被污染的槽位（`random_table[4].data` 与 `loggers[1][0]`）和 `sysctl_bootid` 数据都已核验修复；若修复
未获确认（`rc=6`），重启前启动新应用可能触发不稳定。**真正的内核重启**（`adb reboot`）会从
内核镜像重新加载 `.data`/`.bss`，恢复 `random_table` 指针和 nfnetlink `loggers` 并重新
生成 `boot_id`（只有不重启内核的用户态/zygote 软重启才不会重置它们）。重启后的新 UUID 与
运行前快照不同属于正常现象。

Swordfish 属性保持 `1/1` **不会**让 `start.sh` 判为 hazard，也**不会**阻止返回 `rc=0`：
只要 `boot_id`/loggers 修复且 SELinux 为 `Enforcing`，属性为 `1/1` 时应用冷启动同样正常。
Swordfish 缓解（`GHOSTLOCK_SWORDFISH=1`）纯粹是可选项；若指定了它但属性没有变成 `0/0`，
脚本只打印一条提示信息（属性本身不需要重启）。`GHOSTLOCK_CLEAN=1` 只在干净的 `rc=0` 运行中
趁活着的 `su` 把属性恢复为 `1`（风险运行会直接跳过、不调用 `su`）。这些属性属于 `persist.*`：
`0/0` 本身不影响应用启动也不需要重启，但**不要指望单靠重启**把它们恢复为 `1/1`——请用 root
执行 `setprop ... 1` 或在干净运行中加 `GHOSTLOCK_CLEAN=1`（重启后“回到干净状态”指的是内核
`.data`、hook、`boot_id` 与运行时 `su` 状态）。

`/data/adb` 下不需要手动删任何东西。在本来就装了 KernelSU 的设备上，`/data/adb/ksud`、
`ksu/bin/*`、`ksu/.allowlist` 属于 KernelSU 自己的状态（每次 late-load 都会重新解压出
helper），再加上你自己装的模块；它们不是本 exploit 的残留，删掉也没有意义。

### 环境变量

真机已验证的运行命令是 `GHOSTLOCK_MAGICA=1 sh start.sh 1`（加载 KernelSU、默认 slide 拓扑、
Swordfish 属性保持 `1/1`）。不传 `GHOSTLOCK_MAGICA=1` 时载荷默认是纯内存 root（`MAGICA=0`，
不加载 KernelSU、无 `su`），不在该已验证范围内。封装通过 `setsid sh -c` 启动载荷，子进程会
继承启动器的全部环境变量。脚本会显式覆写并 export 4 个载荷变量：`GHOSTLOCK_MAGICA`、
`GHOSTLOCK_SWORDFISH`、`GHOSTLOCK_UMH_WAIT`（默认 `90`，范围 `1..180` 秒）和 `DEBUG`
（默认 `0`，调用 `start.sh` 时设了 `DEBUG=1` 则为 `1`）。**其余**载荷变量直接预先 export
或写在 `sh start.sh 1` 命令行前缀里（如 `GHOSTLOCK_NO_UMH=1 GHOSTLOCK_MAGICA=1 sh start.sh 1`）
同样可以透传；绕过 `start.sh` 直接调用载荷时则自己设好环境。

| 变量 | 作用 |
|---|---|
| `GHOSTLOCK_MAGICA=1` | 启用 KernelSU 加载阶段（真机已验证路线）。默认 0 是纯内存 root（未验证；切勿与 `GHOSTLOCK_EMBED_SU=1` 叠加）。设为 `1` 时已验证 RESULT 必须报 `ksu=1`，并提供 `su`。 |
| `DEBUG=1` | 开启载荷的 `pr_info` 逐步详细诊断。**默认关闭**——`start.sh` 默认传 `DEBUG=0`，在命令行前加 `DEBUG=1`（`DEBUG=1 GHOSTLOCK_MAGICA=1 sh start.sh 1`）才开启；直接调用载荷时用 `( DEBUG=1 LD_PRELOAD=./gl-aso.so exec /system/bin/true )`。 |
| `GHOSTLOCK_ALLOW_KERNEL_MISMATCH=1` | 跳过 `start.sh` 预检和载荷构造函数里的 uname 内核版本门禁（两者默认都会对非目标内核构建以退出码 `78` 拒绝；只认恰好 `1`）。 |
| `GHOSTLOCK_MAGICA_MODULE` / `KSU_KMI` | 直接 `init_module` 的 `.ko` 路径 / KMI 覆盖（默认 `android15-6.6`）。 |
| `GHOSTLOCK_KEEP_MODULE=1` | 保留 `.ko` 而不是删掉。 |
| `GHOSTLOCK_MAGICA_ADB=1` | 设置 adb-root 属性（默认关闭）。 |
| `GHOSTLOCK_EMBED_SU=1` / `GHOSTLOCK_WALLPAPER=1` | 安装内置 `su` / 设置壁纸（均默认关闭）。 |
| `GHOSTLOCK_NO_UMH=1` | 跳过 UMH，强制走 cred patch。 |
| `GHOSTLOCK_NO_SECUREGUARD=1` / `GHOSTLOCK_NO_SWORDFISH=1` | 跳过 secureguard 中和（第 6 步）/ 关闭整个 Swordfish 缓解（watcher、C 后置清零属性和脚本 `SF_ENABLE` 全部跳过）。 |
| `GHOSTLOCK_SWORDFISH=1` | opt-in 的 Swordfish 缓解：C 后置 ksud 编排 / Swordfish watcher 把两个 `persist.sys.swordfish.*` 属性设为 0（只认恰好 `1`；需要 `GHOSTLOCK_MAGICA=1` 提供 `su`）。 |
| `GHOSTLOCK_KEEP_ENFORCING=1` / `GHOSTLOCK_KEEP_ADB_ROOT=1` | 保持 SELinux enforcing / 保留 adb-root 属性。 |
| `GHOSTLOCK_KILL_ADBD` | **保持不设置。** 仅在 adb-root 阶段（`GHOSTLOCK_MAGICA=1` **且** `GHOSTLOCK_MAGICA_ADB=1`）且 `setprop ctl.restart adbd` 被拒绝的分支里，`magica.c` 才只按变量是否存在来判断——因此连 `GHOSTLOCK_KILL_ADBD=0` 也会杀 `adbd` 并可能引发 CPU 风暴或重启。 |
| `GHOSTLOCK_FOPS_MAX_ATTEMPTS` / `GHOSTLOCK_FOPS_SKIP_CFI=1` | 路由尝试次数 / 跳过 CFI。正常主路径（含 `FORCE_KASLR_BASE`）未显式设置时默认 `1`；custom-write 路径无视环境变量强制为 `1`。只有非 custom 路径会读取显式取值并限幅在 `1..24`（代码兜底常量 24）。 |

**只由 `start.sh` 读取**（载荷本身不读）的封装变量：`GHOSTLOCK_TIMEOUT`（载荷超时，默认
**300**，5..3600）、`GHOSTLOCK_SETTLE`（运行结束或驻留后的只读状态文件轮询预算，默认 20，
0..120——返回 `124` 前也会执行）、`GHOSTLOCK_KILL_AFTER_TERM`（超时 SIGTERM 后的宽限，
默认 30，0..120；从不发 SIGKILL）、`GHOSTLOCK_NO_LOCK=1`（跳过单实例 mkdir 锁——不推荐）、
`GHOSTLOCK_ALLOW_OLD_SO=1`（允许在缺少 `gl-aso.so` 时回退到旧的 `/data/local/tmp/preload.so`），
以及 `GHOSTLOCK_CLEAN=1`（仅在 `_rc=0` 且无 boot_id/SELinux hazard 时才经活着的 `su` 把
swordfish 属性恢复为 1；风险状态下直接跳过，`su` 调用次数为 0）。相比之下
`GHOSTLOCK_UMH_WAIT` 是由载荷读取的（见上文）。日常运行**不要**改拓扑选择变量
`GHOSTLOCK_SLIDE_PARENT` / `GHOSTLOCK_SLIDE_BOOTID`（它们在环境变量里设置时也会经
`start.sh` 透传给载荷）——对非默认的 `P`（如 `GHOSTLOCK_SLIDE_PARENT=nfulnl`），
`restore_slide_boot_id()` 会拒绝盲目改写 `P + 8` 并 fail-closed 报告 `BOOTID_UNREPAIRED`/`rc=6`。下次运行开始时 `start.sh` 会清掉过期的 `ghostlock_swordfish.txt` / 状态与脚本
文件；`ghostlock-run.log` 作为运行记录保留。

`main.c` 在进入 FOPS/UMH root 阶段**之前提前返回**的诊断模式（它们仍会执行内核 slide/泄漏
原语，且可能弄脏 `boot_id` 或内核页而**不做修复**——绝不是无副作用的只读运行）：
`GHOSTLOCK_SLIDE_ONLY=1`、`GHOSTLOCK_BOOT_ID_LEAK_ONLY=1`、`GHOSTLOCK_KERNELSNITCH_ONLY=1`、
`GHOSTLOCK_FOPS_PI_ONLY=1`、`GHOSTLOCK_FOPS_DRYRUN=1`。相反，`GHOSTLOCK_SG_DRYRUN=1` 和
`GHOSTLOCK_ASSUME_SLIDE0=1` 是**不会终止或跳过 root 的内部子步骤旋钮**：`GHOSTLOCK_SG_DRYRUN=1`
只让 secureguard 跳过写零（`sg_ok=0`），利用流程**照样继续进入 FOPS/UMH 提权**，此时 hook 仍处于
激活状态；`GHOSTLOCK_ASSUME_SLIDE0=1` 只是允许恰好等于静态默认 `KIMAGE_TEXT_BASE` 的未加 slide
泄漏值通过 KASLR 判定，完整提权链照常执行。其它选择器与计时覆盖：`GHOSTLOCK_FORCE_KASLR_BASE=0x…`、`GHOSTLOCK_SLIDE_PARENT`、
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

两条加载路径：**ksud late-load**（UMH 脚本通过 `/system/bin/setsid` 在独立
会话中派生它——`$KSUD late-load --package-name me.weishu.kernelsu --allow-shell`，
其中 `KSUD` 解析自管理器 APK 的 `lib/arm64/libksud.so`；加载后的验证由 C 在
`u:r:shell:s0` 上下文完成），或**内存内直接 `init_module`** 回退路径（由 `magica.c`
实现，可用 `GHOSTLOCK_MAGICA_MODULE` / `KSU_KMI` 覆盖）。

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
src/umh_root.c        UMH 提权注入 + 极简 UMH 脚本 + C 后置 ksud 编排 + Swordfish watcher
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

1. **第 1 阶段 slide 与第 3 阶段 FOPS 的 pselect 竞争都存在概率性。** 在 slide PI 竞争
   窗口未命中时，可能在内核 `rt_mutex_adjust_pi` / `try_to_wake_up` 访问 `fake_task`
   时触发 panic 重启，无法进入第 2 阶段。即便 slide KASLR 已成功，第 3 阶段 custom pselect
   FOPS 劫持仍有残余竞争窗口，极小概率会在 `pselect ENTER` 后挂死并硬复位整机（表现为无
   新 oops 写入 ramoops 的快速看门狗式复位）。遇到这种情况设备会自行重启回干净内核：**不要**
   在同一开机内补跑，等 `sys.boot_completed=1` 且 uptime ≥210 秒后在新开机里跑一次即可。
   开机 `boot_completed` 后等待 ≥3 分钟（建议 ≥197 秒）是推荐基线，成功率没有固定保证。

2. **slide 失败可能污染 `boot_id`，且无法仅靠 slide 自身修复。** 进程内修复需要
   `configfs_write_once()`，而它只在 `*ashmem_misc.fops` 被劫持后才有效（位于 slide
   之后）。slide 失败会明确报告 `BOOTID_UNREPAIRED`/`rc=6` 并给出重启指示，而不是
   静默退出。在该内核继续运行期间，`loggers[1][0]` 可能残留非 logger 指针（`L`），
   `random_table[4].data` 也可能仍指向 `loggers[0][1]`。**正常内核重启**会重载
   `.data` 并重新生成新的 `boot_id`（见[清理](#清理)）；
   进程内修复只在希望保留当前开机不重启时有意义。

3. **slide 尝试预算没有与墙钟截止时间绑定。** 一旦出现异常脏 `boot_id`（`bootid_state=2`），
   立即**停止全部重试**；干净无污染的未命中（`reached_pselect == 0` 或 `bootid_state == 0`）
   不计入污染额度，在总尝试上限 `SLIDE_MAX_ATTEMPTS = 12` 内重试；预期的指针污染但泄漏失败
   的尝试则计入 `SLIDE_MAX_POLLUTED_ATTEMPTS = 3` 上限。slide 循环与启动器默认 300 秒超时之间
   不共享墙钟截止时间。

4. **已设备验证的 root 范围是默认 slide 拓扑下的 `GHOSTLOCK_MAGICA=1 sh start.sh 1`。**
   当前已验证基线使用 Swordfish 属性 `1/1`（返回 `rc=0`）；`GHOSTLOCK_SWORDFISH=1`（`0/0`）
   属于该基线之外的可选设置。不在已验证范围内的包括：默认纯内存 `GHOSTLOCK_MAGICA=0`（特别是
   `MAGICA=0` 叠加 `GHOSTLOCK_EMBED_SU=1` 这一高风险未验证组合）、非默认 slide 拓扑
   选择变量、cred-patch 回退，以及失败注入 / `EAGAIN` / `UMH_PAGE_DIRTY` 运行时路径
   （仅经过 `_verify_build.py` 对脏窗口 BFS 闭包的静态检查）。静态检查不等于运行时验证。

5. **cred patch 回退未经验证。** 设备验证通过的 root 路径是 UMH。`UMH_UNCONFIRMED`
   会驻留钉页（`GHOSTLOCK_PINNED_RESIDENT`），不是回退成功，且 UMH execve 成功
   （`umh_root_done=1`）之后不会再走回退。

6. **只验证了本机 PKJ110 的这一特定内核构建。** 偏移相对内核镜像：同内核构建的其他
   设备理论上可原样使用，不同内核重算 `src/targets/` 后也可能可用，但这些都属于
   未经设备验证的预期。在非 ColorOS 系统上，`oplus` hook 扫描（6/7）为空操作，
   Swordfish 属性清理则是 OPPO 专有的。

7. **在 slide 自身（FOPS 劫持之前）直接修复 `boot_id` 不可用。** `restore_slide_boot_id()`
   需要通过假 fops 进行 configfs 任意写，所以 Pass 1 只能在 FOPS 劫持成功后的 CFI 阶段执行
   （Pass 2 在 root 后，Pass 3 在主门禁）。在 FOPS pselect 干净返回之前，render 槽位与
   `loggers[1][0]` 仍处于 slide 污染状态；不经 FOPS 劫持在 slide 失败路径直接写回尚未实现。

8. **slide 失败特征有一个非失败的相似项。** 真正的无进展特征是 `calls=0` 且
   `last_sched_ret=-1`（consumer 未发出 `sched_setattr`，PI walk 未执行）。相反，
   `requeue rc=-1 errno=35`（`EDEADLK`）单独出现时在本内核属于预期现象，本身**不是**
   失败信号。通过 FOPS 拿到 root 并不代表 slide 成功。

9. **驻留钉页会一直持有内核页直到重启。** 重启前驻留进程与被钉住的页都会一直在内存
   中。另外 `UMH_PAGE_DIRTY` 通过 `park_forever()` 驻留且不打印
   `GHOSTLOCK_PINNED_RESIDENT`，所以 `start.sh` 通常会在 `GHOSTLOCK_TIMEOUT` +
   `GHOSTLOCK_KILL_AFTER_TERM`（外加最多 `GHOSTLOCK_SETTLE` 秒的只读轮询）后报 `rc=124` 而非 `rc=11`（两种情况都会拒绝执行
   `su`/CLEAN 并要求立即重启）。

## 更新日志

不打版本标签，按日期分组，新的在前（越旧越靠后）。每条列出当日落地的改动。

### 2027-01-02

1. `boot_id` / `loggers` 修复精度（应用不稳定的根因）：slide 的 `rb_erase` 有两笔
   8 字节写入——写①把 `P`（`loggers[0][1]` 槽位地址，镜像偏移 `0x2102698`）写进渲染槽
   `random_table[4].data`（`L`，`0x22294e8`），写②把 `L` 写进 `P + 8` =
   **`loggers[1][0]`**（`0x21026a0`）；`loggers[0][1]` 本身仍存着 `&nfulnl_logger`，
   slide 从未写过它。旧修复清的是 `P`，漏掉了 `loggers[1][0]`。现在 `restore_slide_boot_id()`
   改为清 `second_slot = parent_p + 8`（`loggers[1][0]`），必要时按运行前快照恢复 16 字节
   `sysctl_bootid` 缓冲，并把 `render_slot` 指回 `sysctl_bootid`，绝不写 `P` 本身。
2. 修复效率与安全门禁：新增只读快路径（三个槽位和 `/proc` `boot_id` 已干净时 0 次内核写）、
   单槽有界重试（最多 8 次、间隔 20 ms）并在遇到 `EINTR`（2 秒 SIGALRM 超时）时立即熔断
   （configfs 读写恢复 `errno` 后再返回，保证熔断可靠）；`run_exploit` 开头统一抓取 UUID
   快照（覆盖 `FORCE_KASLR_BASE`）；用 `slide_topo_parent`/`slide_topo_left` 跟踪实际
   拓扑，非默认 `P` 拒绝盲写 `P + 8`（fail-closed）；最终 gate 到钉页全程保持 crash guard
   armed，且 `pin_pages_resident_forever()` 入口第一行即 arm；slide 后修复未确认的早退路径
   打印 `ROOT_VERDICT=BOOTID_UNREPAIRED`。
3. 启动脚本（`tools/start.sh`）判定规则：移除 H-1 的 Swordfish 属性 `1/1` → `rc=10` 门禁
   （属性只作信息打印；`_h1_hazard`/`rc=10` 现在仅对应 SELinux enforce 未恢复）；
   `ROOT_VERDICT=BOOTID_UNREPAIRED` 改为本次新增日志全段匹配（不被首个 token 掩盖），强制
   映射 `rc=6` 并保留 `.ghostlock_bid_before` 快照；`GHOSTLOCK_CLEAN=1` 只在干净的
   `_rc=0` 时调用 `su`/`setprop`，风险状态下 0 次 `su` 直接跳过；slide 后未修复早退稳定映射为
   `6`；单实例锁核对持锁进程 `cmdline` 含 `start.sh`，避免硬重启后 PID 复用造成误报 `rc=9`；
   补齐 `set -u` 安全的参数默认值。**默认关闭详细日志**：载荷 `DEBUG` 默认传 `0`（取代
   2026-12-27 起固定为 `1` 的行为，需要时以 `DEBUG=1 sh start.sh 1` 开启），所有判定、
   驻留标记与 `boot_id` 修复汇总行均照常打印。
4. 产物与真机验证结果：`preload.so` 为 298488 字节，SHA256
   `0216322eb6d100a417ee7f347c89fd40c1b08798ccb0f9d871177274f7b59247`（通过
   `_verify_build.py`，脏窗口 151 函数 BFS 闭包校验）。干净开机（uptime ≥210 秒）执行
   `GHOSTLOCK_MAGICA=1 sh start.sh 1` 返回 `rc=0`，`ROOT_VERDICT=UMH_VERIFIED`，`boot_id`
   与运行前快照完全一致（渲染槽指回 `sysctl_bootid`、`loggers[1][0]` 为 0），
   `getenforce=Enforcing`，Swordfish 属性 `1/1`，KernelSU 模块已加载且 `su -c id` 返回
   `u:r:ksu:s0` 的 `uid=0(root)`。冷启动设置、日历、计算器、微信与文件管理器后均正常存活。

### 2026-12-27

1. 判定协议：载荷输出机器可读的 `ROOT_VERDICT=` 标记，`start.sh` 据此返回判定退出码：
   已验证 root 且无 hazard 为 `0`，`UMH_UNCONFIRMED` 为 `2`，`FAILED` 为 `1`，
   `UMH_PAGE_DIRTY` 为 `11`（若在超时前驻留则为 `124`）；必须重启的 hazard 为 `10`，
   `boot_id` 污染为 `6`，`GHOSTLOCK_CLEAN` 失败为 `5`，超时驻留为 `124`，被 INT/TERM
   中断为 `130`。
2. 极简 UMH 脚本与 C 后置编排：C 端在 shell 上下文经 `pm path` 解析管理器 APK 同级的
   `lib/arm64/libksud.so` 作为 `KSUD`。`GHOSTLOCK_MAGICA=1` 时，UMH 脚本
   （`write_root_script`）用 `/system/bin/setsid` 在独立会话中启动 `$KSUD late-load
   --package-name me.weishu.kernelsu --allow-shell`（不与模块脚本同进程组，不在
   `u:r:kernel:s0` 下执行 `pm`/`su`/`setprop`），随后自删并在 0 秒内退出。C 端后置
   编排（`umh_magica_post_ksud_c`，运行于 `u:r:shell:s0`）等待 `/proc/modules` 出现
   `kernelsu` 且 `su` 可执行、静置 5 秒等 `load_policy`、执行有超时保护的 `su -c`
   检查（`run_c_cmd_timeout`）、设置并用 `__system_property_get` 回读 Swordfish 属性、
   双读核对内核 SELinux 值与 `/sys/fs/selinux/enforce` 等于 `sel_orig`（正常路径及
   TERM/INT/HUP trap 均会恢复 SELinux），最后向已核对基线 inode 的状态文件追加带时间戳
   的 `script RESULT` / `script end` 配对交由 `umh_sf_poll` 闭环判定。`GHOSTLOCK_MAGICA=0`
   时脚本直接恢复 SELinux 并写 `RESULT ksu=0`。
3. 严格的 UMH 验证与脏页协议：`UMH_VERIFIED` 要求基线 inode 上（`O_EXCL|O_NOFOLLOW`
   创建并核对 `dev/ino`）出现新鲜 `script RESULT` 后跟 `script end`，`enforce=` 等于
   丢弃前 SELinux 值，RESULT 与 end 的 `ksu`/`sf` 一致，且 `GHOSTLOCK_MAGICA=1` 时
   `ksu=1`。有界等待内未满足则判 `UMH_UNCONFIRMED`（`rc=2`），UMH execve 之后绝不走
   cred-patch 回退。worklist link 尝试后一旦失败即把喷射页标记为 DIRTY（不复用、不回退、
   不回滚 pwq 计数器）；`SLIDE_MAX_POLLUTED_ATTEMPTS = 3` 限制 `boot_id` 被反复弄脏。
4. 驻留钉页：在 `UMH_VERIFIED` 和 `UMH_UNCONFIRMED` 下 `main.c` 调用
   `pin_pages_resident_forever()`（打印 `GHOSTLOCK_PINNED_RESIDENT` 并在崩溃守卫布防下
   永久睡眠）代替 `_exit()` 释放喷射页（后者曾导致退出后 11–45 秒的 `__arm64_sys_close`
   延迟 panic）；`UMH_PAGE_DIRTY` 经 `park_forever()` 驻留。`start.sh` 识别
   `GHOSTLOCK_PINNED_RESIDENT` 后不杀它也不干等，按判定映射 `_rc` 并执行完整后置检查。
5. Hazard 与启动器规则：secureguard 中和默认开启；Swordfish 缓解为 opt-in
   （`GHOSTLOCK_SWORDFISH=1`，需要 `GHOSTLOCK_MAGICA=1` 提供 `su`）。已验证 root 成功
   但缓解未开 / 属性仍为 `1`、SELinux 未恢复或 CLEAN 在 hook 清零时重新启用 AOT 时返回
   `10` 并提示 `REBOOT REQUIRED`。`start.sh` 使用单遍 `awk` 解析状态文件和纯 LF 行尾，
   每次运行开始时清理过期状态/脚本文件，默认超时 300 秒（5..3600）并在独立进程组运行，
   只发 SIGTERM、从不发 SIGKILL，支持 `GHOSTLOCK_SETTLE`、`GHOSTLOCK_KILL_AFTER_TERM`
   与 `GHOSTLOCK_CLEAN=1` 回读规则。
6. 审计加固与构建工具：pipe 短写槽位恢复与回滚清理、`SYSCHK` 非致命化、块作用域内
   `pr_error` 回滚修复、configfs/`boot_id` 修复核验以及审计过的子进程 `_exit` 预算
   （`CHILD_EXIT_BUDGETS`）。`_verify_build.py` 编译全部 `src/*.c` 并检查脏窗口根节点
   出发的汇编调用图 BFS 闭包（11 个 TU 共 151 个函数），`python _build.py` 输出
   `BUILD-CHECK PASS`。产物 `preload.so` 为 296584 字节，SHA256
   `df96feb4749a52ec98f3c410b4728e80e410570b3b6d4cb64ce48a3dc0977682`。
7. 验证结果（`GHOSTLOCK_MAGICA=1 GHOSTLOCK_SWORDFISH=1`，干净开机并静置 >=197 秒）：
   `ROOT_VERDICT=UMH_VERIFIED`、`start.sh rc=0`、`Enforcing`、Swordfish 属性 `0/0`、
   `boot_id` 不变、`su -c id` 处于 `u:r:ksu:s0`、root 脚本自删，无退出后的延迟内核
   panic，驻留载荷开销约为 0 CPU 与 4.3 MB RSS。第 1 阶段 slide pselect PI 竞争具有
   概率性。
8. 两份 README 已同步最终行为：产物 sha256、超时与退出码表、环境变量默认值、驻留钉页、
   `boot_id` 重启恢复语义、已知缺陷与更新日志。

### 2026-12-13

内核内存安全：

1. `dirty`、`cfi_dirty_seen` 与 `misc_fops_maybe_fake` 在观察到劫持时即赋值，不再等到
   随后的 `configfs_write_once()` 成功才赋值，避免短写（`SIGALRM` `EINTR`）到达 `fail:`
   时标志仍全为 0，导致恢复被跳过并在 `*ashmem_misc.fops` 仍指向喷射页时退出。
2. `do_pselect_fake_lock_route()` 中 consumer 活跃的中止分支在 break 前先读取
   `consumer_calls`／`consumer_success` 并赋值 dirty 标记，已落地的写入不再被当成未命中。
3. 劫持判定屏蔽低两位（rb-tree 颜色），与 `fake_fops|color` 比较而非与裸 `fake_fops`
   精确比较。
4. `make_pipe_object()` 改为返回 `int`，不再调用隐式 `exit(-1)` 的 `SYSCHK(pipe())`；
   失败时释放已打开的句柄并返回 `(uintptr_t)-1`。带 `-1` 守卫的关闭辅助函数避免误关
   stdin 或 reset 时重复关闭。
5. 伪造写短写时调用 `pipe_restore_slot()` 还原 `pipe_buffer` 字段，清理阶段不会对
   pipe 从未引用的页调用 `put_page()`。
6. 分配失败路径（`prepare_ctxs()`、`try_put_blob_no_zeros()`、`try_put_blob_zero_at()`、
   `clone_child()`）改为返回失败而不是在脏窗口内调用 `exit()`，
   `prepare_kernel_page()` 会检查返回值。

提权阶段：

7. `/data/local/tmp/ksyms.txt` 以 `O_EXCL|O_NOFOLLOW`、权限 0600 创建并在打开的句柄上
   用 `fstat()` 校验，防止 shell uid 符号链接把 root 写入重定向到任意文件。
8. `magica_find_libksud_recursive()` 只接受属主为 root 或 shell、且组和其他用户不可写的
   `libksud.so` 普通文件后才以 root 执行，与模块的已有检查一致。
9. `install_umh_root()` 通过读回 root 脚本的状态文件判定结果，不再仅凭 `kernel_execve()`。

SELinux 与 boot_id：

10. `/sys/fs/selinux/enforce` 的恢复在常规路径以及 `TERM INT HUP` trap 中都会执行，
    中断的运行不会让设备停留在 permissive。
11. `restore_slide_boot_id()` 要求存在运行前快照且 36 字节 UUID 完全匹配才确认成功
    （不再仅凭 UUID 形状判断），并使用与 KASLR 无关的 P0 physmap 别名。

进程生命周期：

12. `collect_root_child()` 等待 45 秒（覆盖子进程约 36 秒的阶段耗时），超时则杀掉并
    回收子进程，不再遗留仍在运行的子进程。
13. `slide_pselect_stack_copy()` 返回 `-1` 而不是退出；线程间握手设有边界，同伴死亡
    会让本次尝试失败，而不是阻塞在 60 秒的 `select` 超时上。

功耗：

14. `main.c` 和 `slide.c` 中的忙等轮询循环把 `yield`（arm64 上不会真正让出调度）改为
    `sleep`。
15. 最后一个观察者返回后的线程休眠从 `sleep(1)` 改为 `sleep(30)`，定时唤醒减少 30 倍。
16. `consumer_thread` 在路由结束后被回收，`punch_consume_stop` 使其循环能正常终止。
17. pipe 阶段的辅助子进程上限约 20 分钟，避免失败路径使其一直睡到重启并占用 mm_struct
    slab。

构建与工具：

18. `.gitattributes` 固定换行符（`*.bat` 为适配 `cmd.exe` 保持 CRLF）。
19. `_rebuild.bat` 用 `call` 调用 clang 的 `.cmd` 包装器，使 `cmd.exe` 正确传递构建失败
    退出码。
20. NDK 路径从 `ANDROID_NDK_HOME`、`NDK_ROOT` 或 `NDK` 读取。
21. `_verify_build.py` 把原先指向同一文件的 junction 比较改为会失败的存在性与非空检查。
22. `src/build` 与 `src/assets` 两个 junction 不再被 git 跟踪。
23. `tools/start.sh` 提供结构化 `boot_id` 检查，且超时路径不再向驻留载荷发送 SIGKILL。
24. 新增 `tests/magica-line-stream` 主机端解析器测试。
25. `start.sh` 只接受 `[0|1]`（无外部 `a.so` 模式，菜单选 0 直接退出），每次运行开始时
    清理过期的 `ghostlock_swordfish.txt` 与临时脚本文件，保留 `ghostlock-run.log` 和
    带开机时间标记的 `.ghostlock_bid_before` 快照，并移除未使用的 `GHOSTLOCK_KSU_INSTALL`
    提示。
26. 清理说明与设备实际行为一致：`/system/bin/su` 由模块运行时提供，`/data/adb/ksud`
    与 `ksu/bin/*` 属于 KernelSU 自身状态（`GHOSTLOCK_MAGICA=1` 路径下约 5 MB 解压 helper），
    `start.sh` 仅在 `GHOSTLOCK_CLEAN=1` 且 root 仍可用时恢复 swordfish 属性。
27. 文档明确封装是可选的、`DEBUG` 是载荷层面的选项（`start.sh` 固定设为 1），删去了
    `_verify_build.py` 未执行的 pthread/join 检查说法，并更正了 v3.3.1/v3.3.2 偏移说明。

KernelSU v3.3.2（32767）已支持并经真机验证。`KERNEL_SU_UAPI_VERSION` 5 到 7 不被本
加载器读取，vermagic 未变。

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
- **运行纪律：**只用 `GHOSTLOCK_MAGICA=1 sh start.sh 1`，在 `sys.boot_completed=1` 且
  uptime ≥210 秒后执行，**每次开机最多一次**。绝不在已脏或 `rc=6` 的开机内重跑；绝不用
  `GHOSTLOCK_MAGICA=0` 叠加 `GHOSTLOCK_EMBED_SU=1`；绝不设置 `GHOSTLOCK_KILL_ADBD`
  （设成 `=0` 也不行）；日常运行绝不改 `GHOSTLOCK_SLIDE_PARENT`/`GHOSTLOCK_SLIDE_BOOTID`。
- **正常内核重启可以恢复未修复的 `boot_id`——但重启前的活内核仍是脏的。** 在 `rc=6`
  （`BOOTID_UNREPAIRED`）运行后内核真正重启之前，渲染槽 / `loggers[1][0]` 未被确认干净；
  此时不要启动应用、不要杀驻留进程、也不要重跑利用。请用 `adb reboot` 重启（不要依赖
  zygote / 用户态软重启——软重启不重启内核，不会重置内核 `.data`）。真正重启后 `boot_id`
  会变成一个**新的**合法 UUID（与之前不同），这是正常现象（见[清理](#清理)）。
- **切勿 `rmmod kernelsu`**，会 panic。
- **切勿杀掉驻留钉页载荷（`GHOSTLOCK_PINNED_RESIDENT`）**。它在 `pause()` 中睡眠并钉住
  喷射页与内核引用；杀掉它会释放被钉住的页并可能引发延迟 UAF 内核 panic。请用重启代替。
- 重启前设备都处于被修改状态（secureguard hook 已清零；Swordfish 属性默认保持 `1/1`，
  若指定了 `GHOSTLOCK_SWORDFISH=1` 则为 `0/0`）。重启可把内核状态（`.data`、hook、`boot_id`、
  运行时 `su`）恢复干净；若指定 `0/0` 的持久 Swordfish 属性，重启不保证自动复原（用 root
  `setprop ... 1` 或 `GHOSTLOCK_CLEAN=1` 恢复）。

## 致谢

- [JoinChang/ghostlock-oneplus](https://github.com/joinchang/ghostlock-oneplus) ——
  本项目基于的 GhostLock 利用。fops 劫持、pipe 物理读写、UMH 提权路径与 kernelsnitch
  工具均来自该仓库。
- [NebuSec/CyberMeowfia](https://github.com/NebuSec/CyberMeowfia) —— 最初的 GhostLock
  研究（IonStack 系列文章）。

## 说明

本项目的多数工作由 AI 协助完成。

仅供授权安全研究使用，且仅限自有设备。作者不对误用承担责任。
