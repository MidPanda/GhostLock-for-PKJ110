#include "common.h"
#include <sys/mount.h>
// AUDIT R42: uname() for kernel release gate; sockaddr_un for daemon readiness.
#include <sys/utsname.h>
#include <sys/un.h>

#define SU_DST_DIR "/apex/com.android.virt/bin"
#define SU_DST SU_DST_DIR "/su"
#define SU_LOCAL "/data/local/tmp/su"
#define SU_SOCK "/data/local/tmp/temp_su.sock"
#define SU_LOG "/data/local/tmp/su_daemon.log"
#define WALLPAPER_PRIMARY "/sdcard/wallpaper.webp"
#define WALLPAPER_DATA "/data/system/users/0/wallpaper"
#define WALLPAPER_ORIG "/data/system/users/0/wallpaper_orig"
#define WALLPAPER_INFO "/data/system/users/0/wallpaper_info.xml"
#define AID_SYSTEM 1000

extern const unsigned char embedded_su_start[];
extern const unsigned char embedded_su_end[];
extern const unsigned char embedded_wallpaper_start[];
extern const unsigned char embedded_wallpaper_end[];

static int write_full(int fd, const void *buf, size_t len) {
  const unsigned char *p = buf;
  while (len) {
    ssize_t n = write(fd, p, len);
    if (n < 0 && errno == EINTR) {
      continue;
    }
    if (n <= 0) {
      return 0;
    }
    p += n;
    len -= (size_t)n;
  }
  return 1;
}

static int path_is_mounted(const char *path) {
  int fd = open("/proc/mounts", O_RDONLY | O_CLOEXEC);
  if (fd < 0) {
    return 0;
  }

  /*
   * AUDIT M (2026-12-05): two problems with the old substring search
   *   (a) `strstr(mounts, " <path> ")` also matches the SOURCE field, so a
   *       bind mount whose source is our target reported "already mounted"
   *       and we skipped creating the tmpfs, then failed to write into the
   *       read-only /apex path.
   *   (b) a single read() silently truncates /proc/mounts (>16 KiB is normal
   *       on Android 15/16 with many APEXes).
   * Read the whole file and compare the MOUNT POINT field exactly.
   */
  static char mounts[65536];
  size_t len = 0;
  while (len < sizeof(mounts) - 1) {
    ssize_t n = read(fd, mounts + len, sizeof(mounts) - 1 - len);
    if (n < 0 && errno == EINTR) {
      continue;
    }
    if (n <= 0) {
      break;
    }
    len += (size_t)n;
  }
  int saved_errno = errno;
  close(fd);
  if (len == 0) {
    errno = saved_errno;
    return 0;
  }
  mounts[len] = '\0';

  size_t want = strlen(path);
  const char *p = mounts;
  while (p && *p) {
    const char *eol = strchr(p, '\n');
    size_t line_len = eol ? (size_t)(eol - p) : strlen(p);
    /* Field 1 = source, field 2 = mount point. Skip the source, then compare
     * the mount point exactly (it is terminated by a space). */
    const char *sp1 = memchr(p, ' ', line_len);
    if (sp1) {
      const char *mp = sp1 + 1;
      size_t rest = line_len - (size_t)(mp - p);
      if (rest > want && memcmp(mp, path, want) == 0 && mp[want] == ' ') {
        return 1;
      }
    }
    p = eol ? eol + 1 : NULL;
  }
  return 0;
}

static int ensure_su_mount(void) {
  if (path_is_mounted(SU_DST_DIR)) {
    return 1;
  }
  if (mount("tmpfs", SU_DST_DIR, "tmpfs", 0, "mode=0755,size=4m") == 0) {
    return 1;
  }
  return errno == EBUSY;
}

// AUDIT R42: return verified exit status (1 only when chcon exits 0).
static int try_chcon(const char *path) {
  pid_t pid = fork();
  if (pid == 0) {
    execl("/system/bin/chcon", "chcon", "u:object_r:system_file:s0",
          path, (char *)NULL);
    _exit(127);
  }
  if (pid < 0) {
    return 0;
  }
  int status = 0;
  pid_t w;
  do {
    w = waitpid(pid, &status, 0);
  } while (w < 0 && errno == EINTR);
  if (w != pid) {
    return 0;
  }
  return WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

static int write_embedded_su_file(const char *dir, const char *dst) {
  char tmp[256];
  snprintf(tmp, sizeof(tmp), "%s/.su.new.%d", dir, getpid());
  unlink(tmp);

  size_t size = (size_t)(embedded_su_end - embedded_su_start);
  // AUDIT R42: exclusive nofollow temp creation, fchmod before rename.
  int fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0755);
  if (fd < 0) {
    return 0;
  }
  int ok = write_full(fd, embedded_su_start, size);
  int saved_errno = errno;
  if (ok) {
    ok = fchown(fd, 0, 0) == 0 && fchmod(fd, 0755) == 0;
    saved_errno = errno;
  }
  if (close(fd) != 0 && ok) {
    ok = 0;
    saved_errno = errno;
  }
  if (!ok) {
    unlink(tmp);
    errno = saved_errno;
    return 0;
  }

  if (!try_chcon(tmp)) {
    unlink(tmp);
    pr_warning("embedded su chcon failed on %s — refusing to report success\n",
               tmp);
    errno = EACCES;
    return 0;
  }
  if (rename(tmp, dst) != 0) {
    saved_errno = errno;
    unlink(tmp);
    errno = saved_errno;
    return 0;
  }
  if (!try_chcon(dst)) {
    pr_warning("embedded su chcon failed on %s — reporting failure\n", dst);
    errno = EACCES;
    return 0;
  }
  pr_info("embedded su wrote %zu bytes to %s\n", size, dst);
  return 1;
}

static int write_embedded_su(void) {
  if (!ensure_su_mount()) {
    return 0;
  }
  return write_embedded_su_file(SU_DST_DIR, SU_DST);
}

/*
 * AUDIT H (2026-12-05): comm is fully attacker-controlled via
 * prctl(PR_SET_NAME), so matching "adbd" is NOT an identity check. We use it
 * only as a cheap first filter; the real test is that /proc/<pid>/exe resolves
 * to the adbd binary. Without this, any local process could nominate itself
 * and get a root-owned su blob written into an attacker-controlled bind mount.
 */
static int pid_exe_is(pid_t pid, const char *want) {
  char path[64];
  snprintf(path, sizeof(path), "/proc/%d/exe", (int)pid);
  char target[256];
  ssize_t n = readlink(path, target, sizeof(target) - 1);
  if (n <= 0 || n >= (ssize_t)sizeof(target) - 1) {
    return 0;
  }
  target[n] = '\0';
  // AUDIT R42: strip optional " (deleted)" suffix, require exact basename and
  // reject any executable living under /data/ (forged su binary path).
  size_t len = (size_t)n;
  if (len > 10 && strcmp(target + len - 10, " (deleted)") == 0) {
    target[len - 10] = '\0';
    len -= 10;
  }
  if (len == 0 || strncmp(target, "/data/", 6) == 0 || strcmp(target, "/data") == 0) {
    return 0;
  }
  const char *slash = strrchr(target, '/');
  const char *base = slash ? slash + 1 : target;
  return base[0] != '\0' && strcmp(base, want) == 0;
}

static pid_t find_adbd_pid(void) {
  DIR *dir = opendir("/proc");
  if (!dir) {
    return -1;
  }

  pid_t fallback = -1;
  struct dirent *de;
  while ((de = readdir(dir)) != NULL) {
    char *end = NULL;
    long pid_long = strtol(de->d_name, &end, 10);
    if (!end || *end || pid_long <= 1 || pid_long > INT32_MAX) {
      continue;
    }

    char path[64];
    snprintf(path, sizeof(path), "/proc/%ld/comm", pid_long);
    char comm[32];
    read_first_line(path, comm, sizeof(comm));
    comm[strcspn(comm, "\r\n")] = '\0';
    // AUDIT R42: exact comm match + exact non-/data exe basename (no strstr).
    if (strcmp(comm, "adbd") != 0) {
      continue;
    }
    /* Verified identity: exe must be adbd itself. */
    if (pid_exe_is((pid_t)pid_long, "adbd")) {
      closedir(dir);
      return (pid_t)pid_long;
    }
    if (fallback < 0) {
      fallback = (pid_t)pid_long;
    }
  }

  closedir(dir);
  if (fallback > 0) {
    pr_warning("preload: pid %d claims comm=adbd but /proc/%d/exe is not "
               "adbd — REFUSING to setns into it\n", (int)fallback,
               (int)fallback);
  }
  return -1;
}

static int install_su_in_pid_mntns(pid_t target) {
  pid_t child = fork();
  if (child == 0) {
    char ns_path[64];
    snprintf(ns_path, sizeof(ns_path), "/proc/%d/ns/mnt", target);
    int ns_fd = open(ns_path, O_RDONLY | O_CLOEXEC);
    if (ns_fd < 0) {
      _exit(2);
    }
    if (setns(ns_fd, CLONE_NEWNS) != 0) {
      _exit(3);
    }
    close(ns_fd);
    if (!ensure_su_mount()) {
      _exit(4);
    }
    _exit(write_embedded_su_file(SU_DST_DIR, SU_DST) ? 0 : 5);
  }
  if (child < 0) {
    return 0;
  }

  int status = 0;
  // AUDIT R42: verify waitpid actually reaped OUR child before reading status.
  pid_t w;
  do {
    w = waitpid(child, &status, 0);
  } while (w < 0 && errno == EINTR);
  if (w != child) {
    return 0;
  }
  return WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

static int install_adb_visible_su(void) {
  pid_t adbd = find_adbd_pid();
  if (adbd <= 0) {
    pr_info("adb-visible su skipped: adbd pid not found\n");
    return 0;
  }
  int ok = install_su_in_pid_mntns(adbd);
  pr_info("adb-visible su install adbd=%d ok=%d path=%s\n", adbd, ok, SU_DST);
  return ok;
}

static int install_local_su_client(void) {
  int ok = write_embedded_su_file("/data/local/tmp", SU_LOCAL);
  pr_info("local su client install ok=%d path=%s\n", ok, SU_LOCAL);
  return ok;
}

static void install_extra_su_clients(void) {
  install_local_su_client();
  install_adb_visible_su();
}

static pid_t start_su_daemon(void) {
  unlink(SU_SOCK);
  unlink(SU_LOG);

  pid_t pid = fork();
  if (pid == 0) {
    setsid();
    int null_fd = open("/dev/null", O_RDONLY | O_CLOEXEC);
    if (null_fd >= 0) {
      dup2(null_fd, STDIN_FILENO);
    }
    // AUDIT R42: O_NOFOLLOW + private 0600 daemon log.
    int log_fd = open(SU_LOG, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (log_fd >= 0) {
      dup2(log_fd, STDOUT_FILENO);
      dup2(log_fd, STDERR_FILENO);
    }

    long max_fd = sysconf(_SC_OPEN_MAX);
    if (max_fd < 0 || max_fd > 65536) {
      max_fd = 65536;
    }
    for (int fd = STDERR_FILENO + 1; fd < max_fd; fd++) {
      close(fd);
    }
    execl(SU_DST, "su", "--daemon", (char *)NULL);
    _exit(127);
  }
  return pid;
}

int install_embedded_su(pid_t *daemon_pid) {
  if (daemon_pid) {
    *daemon_pid = -1;
  }
  if (!write_embedded_su()) {
    return 0;
  }
  install_extra_su_clients();

  pid_t pid = start_su_daemon();
  if (pid <= 0) {
    return 0;
  }

  // AUDIT R42: daemon is ready ONLY when connect(SU_SOCK) succeeds AND
  // SO_PEERCRED reports pid == our forked child, with WNOHANG checking that
  // the child has not exited early. Bounded to 5s total.
  for (int i = 0; i < 50; i++) {
    int wstatus = 0;
    pid_t w = waitpid(pid, &wstatus, WNOHANG);
    if (w == pid || (w < 0 && errno != EINTR)) {
      pr_warning("su daemon child=%d exited/reaped early before socket ready "
                 "(w=%d status=%d errno=%d)\n", pid, (int)w, wstatus, errno);
      if (daemon_pid) {
        *daemon_pid = -1;
      }
      errno = ECHILD;
      return 0;
    }

    int sfd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (sfd >= 0) {
      struct sockaddr_un addr;
      memset(&addr, 0, sizeof(addr));
      addr.sun_family = AF_UNIX;
      snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", SU_SOCK);
      if (connect(sfd, (struct sockaddr *)&addr, sizeof(addr)) == 0) {
        struct ucred cred;
        socklen_t clen = sizeof(cred);
        memset(&cred, 0, sizeof(cred));
        if (getsockopt(sfd, SOL_SOCKET, SO_PEERCRED, &cred, &clen) == 0 &&
            cred.pid == pid) {
          close(sfd);
          if (daemon_pid) {
            *daemon_pid = pid;
          }
          pr_info("embedded su daemon ready pid=%d socket=%s "
                  "(SO_PEERCRED verified)\n", pid, SU_SOCK);
          return 1;
        }
      }
      close(sfd);
    }
    usleep(100000);
  }

  // 5s timeout: kill and reap child before returning failure.
  if (kill(pid, SIGKILL) != 0 && errno != ESRCH) {
    pr_warning("su daemon kill on timeout pid=%d errno=%d\n", pid, errno);
  }
  int status = 0;
  pid_t w;
  do {
    w = waitpid(pid, &status, 0);
  } while (w < 0 && errno == EINTR);
  if (w != pid) {
    pr_warning("su daemon timeout waitpid(%d) returned %d errno=%d\n",
               (int)pid, (int)w, errno);
  }
  if (daemon_pid) {
    *daemon_pid = -1;
  }
  pr_warning("su daemon failed SO_PEERCRED readiness within 5s — killed and "
             "reaped pid=%d\n", pid);
  errno = ETIMEDOUT;
  return 0;
}

static int write_embedded_wallpaper_file(const char *path, mode_t mode) {
  size_t size = (size_t)(embedded_wallpaper_end - embedded_wallpaper_start);
  // AUDIT R42: atomic temp-file write + rename (never partial live file).
  char tmp[300];
  snprintf(tmp, sizeof(tmp), "%s.tmp.%d", path, (int)getpid());
  int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, mode);
  if (fd < 0) {
    return 0;
  }

  int ok = write_full(fd, embedded_wallpaper_start, size);
  int saved_errno = errno;
  fchmod(fd, mode);
  if (close(fd) != 0 && ok) {
    ok = 0;
    saved_errno = errno;
  }
  if (ok && rename(tmp, path) != 0) {
    ok = 0;
    saved_errno = errno;
  }
  if (!ok) {
    unlink(tmp);
    errno = saved_errno;
    return 0;
  }

  pr_info("embedded wallpaper wrote %zu bytes to %s\n", size, path);
  return 1;
}

static int restorecon_wallpaper_files(void) {
  pid_t pid = fork();
  if (pid == 0) {
    execl("/system/bin/restorecon", "restorecon", WALLPAPER_DATA,
          WALLPAPER_ORIG, (char *)NULL);
    _exit(127);
  }
  if (pid < 0) {
    return 0;
  }

  int status = 0;
  while (waitpid(pid, &status, 0) < 0) {
    if (errno != EINTR) {
      return 0;
    }
  }
  if (WIFEXITED(status) && WEXITSTATUS(status) == 0) {
    return 1;
  }
  errno = WIFEXITED(status) ? WEXITSTATUS(status) : ECHILD;
  return 0;
}

static pid_t find_comm_pid(const char *want) {
  DIR *dir = opendir("/proc");
  if (!dir) {
    return -1;
  }

  struct dirent *de;
  while ((de = readdir(dir)) != NULL) {
    char *end = NULL;
    long pid_long = strtol(de->d_name, &end, 10);
    if (!end || *end || pid_long <= 1 || pid_long > INT32_MAX) {
      continue;
    }

    char path[64];
    snprintf(path, sizeof(path), "/proc/%ld/comm", pid_long);
    char comm[32];
    read_first_line(path, comm, sizeof(comm));
    if (strcmp(comm, want) == 0) {
      closedir(dir);
      return (pid_t)pid_long;
    }
  }

  closedir(dir);
  return -1;
}

static int restart_wallpaper_framework(void) {
  /*
   * CRASH FIX (run50): do NOT kill system_server while misc.fops is still
   * fake_fops. The parent restores misc.fops only AFTER install_child_root
   * returns; the root child runs this concurrently — killing system_server
   * makes zygote re-spawn it while /dev/ashmem opens still resolve to the
   * fake fops table, whose unfilled slots (poll/fsync/...) are NULL →
   * NULL-pointer call → kernel panic → hard reboot (uptime=0).
   *
   * GHOSTLOCK_NO_FRAMEWORK_RESTART=1 (default) skips the kill entirely;
   * wallpaper files are still written and take effect next boot. Set it to
   * 0 only when misc.fops is known to be restored (post-collect restore).
   */
  char *no_restart = getenv("GHOSTLOCK_NO_FRAMEWORK_RESTART");
  if (!no_restart || no_restart[0] != '0') {
    pr_info("wallpaper reload SKIPPED (GHOSTLOCK_NO_FRAMEWORK_RESTART=1 "
            "default; misc.fops still fake — avoid NULL-slot panic)\n");
    fsync(STDERR_FILENO);
    errno = 0;
    return 1;
  }

  // AUDIT R42: hard gate right before killing system_server: never kill it
  // while misc.fops may be fake or the kernel-dirty crash guard is armed.
  if (misc_fops_maybe_fake != 0 || crash_guard_is_armed()) {
    pr_warning("wallpaper reload REFUSED: misc_fops_maybe_fake=%d "
               "crash_guard_is_armed=%d — system_server NOT killed\n",
               misc_fops_maybe_fake, crash_guard_is_armed());
    fsync(STDERR_FILENO);
    errno = EBUSY;
    return 0;
  }

  pid_t system_server = find_comm_pid("system_server");
  if (system_server <= 0) {
    errno = ESRCH;
    return 0;
  }
  int ok = kill(system_server, SIGKILL) == 0;
  int saved_errno = errno;
  pr_info("wallpaper reload kill system_server=%d ok=%d errno=%d\n",
          system_server, ok, saved_errno);
  errno = saved_errno;
  return ok;
}

int install_embedded_wallpaper(void) {
  int ok = write_embedded_wallpaper_file(WALLPAPER_PRIMARY, 0644);
  int saved_errno = errno;
  if (!ok) {
    // AUDIT R42: removed cwd-relative WALLPAPER_FALLBACK ("wallpaper.webp").
    pr_warning("embedded wallpaper primary write failed path=%s errno=%d\n",
               WALLPAPER_PRIMARY, saved_errno);
    errno = saved_errno;
    return 0;
  }

  ok = write_embedded_wallpaper_file(WALLPAPER_DATA, 0600) &&
       write_embedded_wallpaper_file(WALLPAPER_ORIG, 0600);
  saved_errno = errno;
  if (ok) {
    unlink(WALLPAPER_INFO);
    ok = chown(WALLPAPER_DATA, AID_SYSTEM, AID_SYSTEM) == 0 &&
         chown(WALLPAPER_ORIG, AID_SYSTEM, AID_SYSTEM) == 0 &&
         chmod(WALLPAPER_DATA, 0600) == 0 &&
         chmod(WALLPAPER_ORIG, 0600) == 0 &&
         restorecon_wallpaper_files();
    saved_errno = errno;
  }
  if (ok) {
    ok = restart_wallpaper_framework();
    saved_errno = errno;
  }

  pr_info("wallpaper install data=%s ok=%d errno=%d\n",
          WALLPAPER_DATA, ok, saved_errno);
  errno = saved_errno;
  return ok;
}

__attribute__((constructor)) static void load(void) {
  static int started;
  if (started) {
    return;
  }
  started = 1;

  unsetenv("LD_PRELOAD");

  char *argv[2] = {
    "preload.so",
    NULL,
  };

  pr_info("preload starting pid=%d\n", getpid());
  /* AUDIT M-1: propagate run_exploit's verdict to the process exit status.
   * This constructor is the only entry point (there is no main()), so
   * discarding the return value made every run exit 0 — even when
   * run_exploit returned 1/2/3/4. start.sh waits on this process, so its
   * rc= was always 0. Flush first (set_unbuffer made stdout/stderr
   * unbuffered, but fsync is the belt-and-braces for the final lines), then
   * _exit() rather than exit(): atexit handlers / stdio teardown are not
   * wanted after run_exploit has already restored the kernel state, and
   * _exit() cannot run destructors that might touch the kernel again.
   * park_forever() paths never return here, so a parked payload still
   * never reaches _exit. */
  // AUDIT R42: refuse to touch any kernel state on a non-matching kernel
  // build unless GHOSTLOCK_ALLOW_KERNEL_MISMATCH=1 is explicitly set.
  char *allow_mismatch = getenv("GHOSTLOCK_ALLOW_KERNEL_MISMATCH");
  if (!allow_mismatch || strcmp(allow_mismatch, "1") != 0) {
    struct utsname uts;
    memset(&uts, 0, sizeof(uts));
    int urc = uname(&uts);
    if (urc != 0 || strcmp(uts.release, TARGET_KERNEL_RELEASE) != 0) {
      char msg[256];
      int n = snprintf(msg, sizeof(msg),
                       "preload: kernel release mismatch (got='%s' expected='%s' "
                       "uname_rc=%d); refusing to run exploit. Set "
                       "GHOSTLOCK_ALLOW_KERNEL_MISMATCH=1 to override.\n",
                       urc == 0 ? uts.release : "(uname failed)",
                       TARGET_KERNEL_RELEASE, urc);
      if (n > 0) {
        write(STDERR_FILENO, msg, (size_t)n < sizeof(msg) ? (size_t)n : sizeof(msg) - 1);
      }
      fsync(STDERR_FILENO);
      _exit(78);
    }
  }

  int rc = run_exploit(1, argv);
  fsync(STDERR_FILENO);
  // AUDIT R42: never exit normally if crash guard already caught a fatal signal.
  if (crash_guard_fatal_signal()) {
    park_forever("fatal signal caught before preload exit");
  }
  _exit(rc);
}
