#include "lvchp.h"
#include "common.h"
#include <stdlib.h>
#include <string.h>

int lvchp_cache_load_client(const char *path, lvchp_client_cache_t *cc) {
  memset(cc, 0, sizeof(*cc));
  uint8_t *b=NULL; size_t n=0;
  if (load_file(path, &b, &n) != 0) return 0; // no cache is ok
  if (n != sizeof(lvchp_client_cache_t)) { free(b); return -1; }
  memcpy(cc, b, sizeof(*cc));
  free(b);
  return 0;
}

int lvchp_cache_save_client(const char *path, const lvchp_client_cache_t *cc) {
  return save_file(path, (const uint8_t*)cc, sizeof(*cc));
}

int lvchp_cache_load_server(const char *path, lvchp_server_cache_entry_t *e) {
  uint8_t *b=NULL; size_t n=0;
  if (load_file(path, &b, &n) != 0) return -1;
  if (n != sizeof(lvchp_server_cache_entry_t)) { free(b); return -1; }
  memcpy(e, b, sizeof(*e));
  free(b);
  return 0;
}

int lvchp_cache_save_server(const char *path, const lvchp_server_cache_entry_t *e) {
  return save_file(path, (const uint8_t*)e, sizeof(*e));
}

// ------- transcript builder helpers -------
typedef struct {
  uint8_t *buf;
  size_t len;
  size_t cap;
} tbuf_t;

static int tbuf_grow(tbuf_t *t, size_t add) {
  if (t->len + add <= t->cap) return 0;
  size_t ncap = (t->cap == 0) ? 512 : t->cap;
  while (ncap < t->len + add) ncap *= 2;
  uint8_t *nb = (uint8_t*)realloc(t->buf, ncap);
  if (!nb) return -1;
  t->buf = nb; t->cap = ncap;
  return 0;
}

int lvchp_tbuf_init(void **tbuf) {
  tbuf_t *t = (tbuf_t*)calloc(1, sizeof(tbuf_t));
  if (!t) return -1;
  *tbuf = t;
  return 0;
}

void lvchp_tbuf_free(void *tbuf) {
  tbuf_t *t=(tbuf_t*)tbuf;
  if (!t) return;
  free(t->buf);
  free(t);
}

int lvchp_tbuf_add(void *tbuf, const void *data, size_t n) {
  tbuf_t *t=(tbuf_t*)tbuf;
  if (tbuf_grow(t, n) != 0) return -1;
  memcpy(t->buf + t->len, data, n);
  t->len += n;
  return 0;
}

int lvchp_tbuf_hash_sha256(void *tbuf, uint8_t out[32], int (*sha256_fn)(const uint8_t*, size_t, uint8_t[32])) {
  tbuf_t *t=(tbuf_t*)tbuf;
  return sha256_fn(t->buf, t->len, out);
}
