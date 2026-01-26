#define _POSIX_C_SOURCE 200809L
#include "common.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <time.h>
#include <unistd.h>
#include <fcntl.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>

uint64_t now_us_monotonic(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (uint64_t)ts.tv_sec * 1000000ULL + (uint64_t)ts.tv_nsec / 1000ULL;
}

static int set_reuseaddr(int fd) {
  int yes = 1;
  return setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
}

int tcp_listen(const char *bind_ip, int port) {
  int fd = socket(AF_INET, SOCK_STREAM, 0);
  if (fd < 0) { perror("socket"); return -1; }
  set_reuseaddr(fd);

  struct sockaddr_in addr;
  memset(&addr, 0, sizeof(addr));
  addr.sin_family = AF_INET;
  addr.sin_port = htons((uint16_t)port);
  addr.sin_addr.s_addr = bind_ip ? inet_addr(bind_ip) : htonl(INADDR_ANY);

  if (bind(fd, (struct sockaddr*)&addr, sizeof(addr)) < 0) { perror("bind"); close(fd); return -1; }
  if (listen(fd, 128) < 0) { perror("listen"); close(fd); return -1; }
  return fd;
}

int tcp_accept(int listen_fd) {
  struct sockaddr_in addr;
  socklen_t alen = sizeof(addr);
  int fd = accept(listen_fd, (struct sockaddr*)&addr, &alen);
  if (fd < 0) perror("accept");
  return fd;
}

int tcp_connect(const char *host, int port) {
  int fd = socket(AF_INET, SOCK_STREAM, 0);
  if (fd < 0) { perror("socket"); return -1; }

  struct sockaddr_in addr;
  memset(&addr, 0, sizeof(addr));
  addr.sin_family = AF_INET;
  addr.sin_port = htons((uint16_t)port);
  addr.sin_addr.s_addr = inet_addr(host);

  if (connect(fd, (struct sockaddr*)&addr, sizeof(addr)) < 0) {
    perror("connect");
    close(fd);
    return -1;
  }
  return fd;
}

ssize_t send_all(int fd, const void *buf, size_t len, io_stats_t *st) {
  const uint8_t *p = (const uint8_t*)buf;
  size_t off = 0;
  while (off < len) {
    ssize_t n = send(fd, p + off, len - off, 0);
    if (n < 0) {
      if (errno == EINTR) continue;
      perror("send");
      return -1;
    }
    off += (size_t)n;
    if (st) st->bytes_tx += (uint64_t)n;
  }
  return (ssize_t)off;
}

ssize_t recv_all(int fd, void *buf, size_t len, io_stats_t *st) {
  uint8_t *p = (uint8_t*)buf;
  size_t off = 0;
  while (off < len) {
    ssize_t n = recv(fd, p + off, len - off, 0);
    if (n == 0) return 0;
    if (n < 0) {
      if (errno == EINTR) continue;
      perror("recv");
      return -1;
    }
    off += (size_t)n;
    if (st) st->bytes_rx += (uint64_t)n;
  }
  return (ssize_t)off;
}

int write_u32(int fd, uint32_t v, io_stats_t *st) {
  uint32_t be = htonl(v);
  return (send_all(fd, &be, sizeof(be), st) == (ssize_t)sizeof(be)) ? 0 : -1;
}

int read_u32(int fd, uint32_t *v, io_stats_t *st) {
  uint32_t be = 0;
  ssize_t n = recv_all(fd, &be, sizeof(be), st);
  if (n <= 0) return -1;
  *v = ntohl(be);
  return 0;
}

int write_frame(int fd, const uint8_t *data, uint32_t len, io_stats_t *st) {
  if (write_u32(fd, len, st) != 0) return -1;
  if (len == 0) return 0;
  return (send_all(fd, data, len, st) == (ssize_t)len) ? 0 : -1;
}

int read_frame(int fd, uint8_t **data, uint32_t *len, io_stats_t *st) {
  uint32_t L = 0;
  if (read_u32(fd, &L, st) != 0) return -1;
  uint8_t *buf = NULL;
  if (L > 0) {
    buf = (uint8_t*)malloc(L);
    if (!buf) return -1;
    ssize_t n = recv_all(fd, buf, L, st);
    if (n <= 0) { free(buf); return -1; }
  }
  *data = buf;
  *len = L;
  return 0;
}

int load_file(const char *path, uint8_t **out, size_t *out_len) {
  FILE *f = fopen(path, "rb");
  if (!f) return -1;
  fseek(f, 0, SEEK_END);
  long sz = ftell(f);
  fseek(f, 0, SEEK_SET);
  if (sz < 0) { fclose(f); return -1; }
  uint8_t *b = (uint8_t*)malloc((size_t)sz);
  if (!b) { fclose(f); return -1; }
  if (fread(b, 1, (size_t)sz, f) != (size_t)sz) { fclose(f); free(b); return -1; }
  fclose(f);
  *out = b;
  *out_len = (size_t)sz;
  return 0;
}

int save_file(const char *path, const uint8_t *buf, size_t len) {
  FILE *f = fopen(path, "wb");
  if (!f) return -1;
  if (fwrite(buf, 1, len, f) != len) { fclose(f); return -1; }
  fclose(f);
  return 0;
}

void hex_print(const char *label, const uint8_t *b, size_t n) {
  fprintf(stderr, "%s (%zu): ", label, n);
  for (size_t i=0;i<n;i++) fprintf(stderr, "%02x", b[i]);
  fprintf(stderr, "\n");
}

static int hexval(char c) {
  if (c>='0'&&c<='9') return c-'0';
  if (c>='a'&&c<='f') return 10+(c-'a');
  if (c>='A'&&c<='F') return 10+(c-'A');
  return -1;
}

int hex_to_bytes(const char *hex, uint8_t *out, size_t outlen) {
  size_t L = strlen(hex);
  if (L % 2 != 0) return -1;
  size_t n = L/2;
  if (n > outlen) return -1;
  for (size_t i=0;i<n;i++) {
    int hi = hexval(hex[2*i]);
    int lo = hexval(hex[2*i+1]);
    if (hi<0||lo<0) return -1;
    out[i] = (uint8_t)((hi<<4)|lo);
  }
  return (int)n;
}

void bytes_to_hex(const uint8_t *in, size_t inlen, char *out_hex, size_t out_hex_len) {
  static const char *H="0123456789abcdef";
  if (out_hex_len < inlen*2+1) return;
  for (size_t i=0;i<inlen;i++) {
    out_hex[2*i]   = H[(in[i]>>4)&0xF];
    out_hex[2*i+1] = H[in[i]&0xF];
  }
  out_hex[inlen*2] = 0;
}

int csv_open_or_die(const char *path) {
  int fd = open(path, O_CREAT|O_TRUNC|O_WRONLY, 0644);
  if (fd < 0) { perror("open csv"); exit(1); }
  return fd;
}

void csv_write_line(int fd, const char *line) {
  size_t n = strlen(line);
  if (write(fd, line, n) != (ssize_t)n) { perror("write csv"); exit(1); }
}

uint64_t process_rss_kb(void) {
  FILE *f = fopen("/proc/self/status", "r");
  if (!f) return 0;
  char line[256];
  uint64_t rss_kb = 0;
  while (fgets(line, sizeof(line), f)) {
    if (strncmp(line, "VmRSS:", 6) == 0) {
      char *p = line + 6;
      while (*p == ' ' || *p == '\t') p++;
      rss_kb = (uint64_t)strtoull(p, NULL, 10);
      break;
    }
  }
  fclose(f);
  return rss_kb;
}
