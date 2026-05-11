#include "rtls.h"
#include "common.h"
#include <stdlib.h>
#include <string.h>

int rtls_cache_load_client(const char *path, rtls_client_cache_t *cc) {
  memset(cc, 0, sizeof(*cc));
  uint8_t *b=NULL; size_t n=0;
  if (load_file(path, &b, &n) != 0) return 0;
  if (n != sizeof(rtls_client_cache_t)) { free(b); return -1; }
  memcpy(cc, b, sizeof(*cc));
  free(b);
  return 0;
}

int rtls_cache_save_client(const char *path, const rtls_client_cache_t *cc) {
  return save_file(path, (const uint8_t*)cc, sizeof(*cc));
}

// For simplicity, server just uses a fixed key to "encrypt" tickets in this experiment
int rtls_ticket_key_load(const char *path, rtls_server_ticket_key_t *k) {
  uint8_t *b=NULL; size_t n=0;
  if (load_file(path, &b, &n) != 0) {
    // Generate a default one if not exists
    memset(k->k_resume, 0x55, 32);
    return 0;
  }
  if (n != sizeof(rtls_server_ticket_key_t)) { free(b); return -1; }
  memcpy(k, b, sizeof(*k));
  free(b);
  return 0;
}

int rtls_ticket_key_save(const char *path, const rtls_server_ticket_key_t *k) {
  return save_file(path, (const uint8_t*)k, sizeof(*k));
}
