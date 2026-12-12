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
