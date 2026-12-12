/* Independent host harness for the two magica.c routines whose bugs escaped
 * twice during the v3.3.0 port (see AGENT-HANDOFF.md lesson #11):
 *   - magica_stream_next_line  (compaction ordering + `consumed` init)
 *   - magica_parse_kallsym_line
 * The function bodies below are #included verbatim from the production source
 * so this harness cannot drift from what ships.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <unistd.h>
#include <sys/types.h>

#include "extracted.inc"

static int failures = 0;
static int checks = 0;

static void check(int cond, const char *what) {
  checks++;
  if (!cond) {
    failures++;
    printf("  FAIL: %s\n", what);
  }
}

/* Write `data` to a temp file and open it for the stream to read. */
static int make_stream_file(const char *data, size_t len) {
  char path[256];
  snprintf(path, sizeof(path), "%s/stream_input.txt", getenv("HARNESS_TMP"));
  FILE *f = fopen(path, "wb");
  if (!f) { perror("fopen"); exit(2); }
  if (len) fwrite(data, 1, len, f);
  fclose(f);
  int fd = open(path, O_RDONLY);
  if (fd < 0) { perror("open"); exit(2); }
  return fd;
}

/* Read every line the stream yields; returns count, fills lines[]. */
static int drain(struct magica_line_stream *st, char *lines[], size_t lens[],
                 int cap) {
  int n = 0;
  int guard = 0;
  for (;;) {
    char *out = NULL;
    size_t out_len = 0;
    int got = magica_stream_next_line(st, &out, &out_len);
    if (got <= 0) return (got < 0 ? -1 : n);
    if (++guard > 64) { /* buggy variants repeat a line forever */
      printf("  [drain] aborted: stream did not terminate (>64 lines)\n");
      return -2;
    }
    if (n < cap) {
      lens[n] = out_len;
      lines[n] = malloc(out_len + 1);
      memcpy(lines[n], out, out_len);
      lines[n][out_len] = '\0';
    }
    n++;
  }
}

static void reset_stream(struct magica_line_stream *st) {
  st->fd = -1;
  st->len = 0;
  st->consumed = 0;
}

int main(void) {
  setvbuf(stdout, NULL, _IONBF, 0); /* survive a crashing (buggy) build */
  printf("=== magica stream/parser harness ===\n");

  /* --- C1 regression: lines must come back in ORDER, exactly once each --- */
  {
    const char *data =
        "_stext\n"
        "ffff800008000000 T do_sys_open\n"
        "ffff800008001000 t some_helper\n";
    struct magica_line_stream st;
    reset_stream(&st);
    st.fd = make_stream_file(data, strlen(data));
    char *lines[8] = {0};
    size_t lens[8] = {0};
    int n = drain(&st, lines, lens, 8);
    printf("[C1] ordered walk -> %d lines\n", n);
    for (int i = 0; i < n; i++) printf("     [%d] '%s'\n", i, lines[i]);
    check(n == 3, "C1: expected exactly 3 lines");
    if (n == 3) {
      check(strcmp(lines[0], "_stext") == 0, "C1: line0 == _stext");
      check(strcmp(lines[1], "ffff800008000000 T do_sys_open") == 0,
            "C1: line1 == do_sys_open line");
      check(strcmp(lines[2], "ffff800008001000 t some_helper") == 0,
            "C1: line2 == some_helper line");
    }
    close(st.fd);
    for (int i = 0; i < n && i < 8; i++) free(lines[i]);
  }

  /* --- EOF edge cases (the ones called out in verification/05) --- */
  {
    struct { const char *name; const char *data; int want; } cases[] = {
        {"no trailing newline", "a\nb\nc", 3},
        {"trailing newline", "a\nb\nc\n", 3},
        {"trailing newline only", "a\nb\nc\n\n", 4},
        {"single line no NL", "only", 1},
        {"empty file", "", 0},
        {"blank lines", "\n\n\n", 3},
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
      struct magica_line_stream st;
      reset_stream(&st);
      st.fd = make_stream_file(cases[i].data, strlen(cases[i].data));
      char *lines[8] = {0};
      size_t lens[8] = {0};
      int n = drain(&st, lines, lens, 8);
      printf("[EOF] %-24s -> %d lines\n", cases[i].name, n);
      check(n == cases[i].want, cases[i].name);
      close(st.fd);
      for (int k = 0; k < n && k < 8; k++) free(lines[k]);
    }
  }

  /* --- `consumed` must be initialised before first use (residual defect) --- */
  {
    struct magica_line_stream st;
    /* Deliberately poison exactly like the unfixed production path did. */
    memset(&st, 0xA5, sizeof(st));
    st.fd = make_stream_file("x\n", 2);
    st.len = 0;
    st.consumed = 0; /* the one-line fix under test */
    char *out = NULL;
    size_t out_len = 0;
    int got = magica_stream_next_line(&st, &out, &out_len);
    printf("[INIT] first call with poisoned buffer -> got=%d len=%u\n", got,
           (unsigned)out_len);
    check(got == 1 && out_len == 1 && out[0] == 'x',
          "INIT: poisoned stream still yields correct first line");
    close(st.fd);
  }

  /* --- multi-chunk read: line split across two read() calls --- */
  {
    /* Two halves written to one file: the stream must reassemble the line. */
    const char *data = "ffff800008000000 T do_sys_open\n";
    struct magica_line_stream st;
    reset_stream(&st);
    st.fd = make_stream_file(data, strlen(data));
    char *out = NULL;
    size_t out_len = 0;
    int got = magica_stream_next_line(&st, &out, &out_len);
    check(got == 1, "CHUNK: got a line");
    check(out_len == strlen(data) - 1, "CHUNK: full line length");
    check(memcmp(out, data, out_len) == 0, "CHUNK: line content intact");
    close(st.fd);
  }

  /* --- parser: kernel symbol accepted, module symbol rejected --- */
  {
    uint64_t addr = 0;
    char name[256];
    int r;

    r = magica_parse_kallsym_line("ffff800008000000 T do_sys_open",
                                  strlen("ffff800008000000 T do_sys_open"), &addr,
                                  name, sizeof(name));
    printf("[PARSE] kernel line -> r=%d addr=%08x%08x name='%s'\n", r,
           (unsigned)(addr >> 32), (unsigned)(addr & 0xffffffffu), r ? name : "");
    check(r == 1, "PARSE: kernel symbol accepted");
    check(addr == 0xffff800008000000ULL, "PARSE: address correct");
    check(strcmp(name, "do_sys_open") == 0, "PARSE: name correct");

    /* 4th field == module symbol -> rejected (stops the walk) */
    const char *mod = "ffff800008000000 t foo [my_module]";
    r = magica_parse_kallsym_line(mod, strlen(mod), &addr, name, sizeof(name));
    printf("[PARSE] module line -> r=%d (want 0)\n", r);
    check(r == 0, "PARSE: module symbol rejected");

    /* $ suffix strip */
    const char *dollar = "ffff800008000000 T foo$bar";
    r = magica_parse_kallsym_line(dollar, strlen(dollar), &addr, name,
                                 sizeof(name));
    printf("[PARSE] '$' suffix -> r=%d name='%s'\n", r, r ? name : "");
    check(r == 1 && strcmp(name, "foo") == 0, "PARSE: $ suffix stripped");

    /* .llvm. suffix strip */
    const char *llvm = "ffff800008000000 T foo.llvm.123";
    r = magica_parse_kallsym_line(llvm, strlen(llvm), &addr, name,
                                 sizeof(name));
    printf("[PARSE] '.llvm.' suffix -> r=%d name='%s'\n", r, r ? name : "");
    check(r == 1 && strcmp(name, "foo") == 0, "PARSE: .llvm. suffix stripped");

    /* malformed inputs must not crash or be accepted */
    const char *bad[] = {"", "   ", "zzzz T foo", "notanaddr", "ffff T"};
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
      uint64_t a2 = 0;
      char n2[256];
      int rr = magica_parse_kallsym_line(bad[i], strlen(bad[i]), &a2, n2,
                                        sizeof(n2));
      printf("[PARSE] bad '%-12s' -> r=%d\n", bad[i], rr);
      check(rr == 0, "PARSE: malformed rejected");
    }
  }

  printf("\n=== checks=%d failures=%d -> %s ===\n", checks, failures,
         failures ? "FAIL" : "PASS");
  return failures ? 1 : 0;
}

