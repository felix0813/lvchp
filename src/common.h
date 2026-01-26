#pragma once
#include <stdint.h>
#include <stddef.h>
#include <unistd.h>
#include <sys/types.h>

typedef struct {
  uint64_t bytes_tx;
  uint64_t bytes_rx;
} io_stats_t;

uint64_t now_us_monotonic(void);

int tcp_listen(const char *bind_ip, int port);
int tcp_accept(int listen_fd);
int tcp_connect(const char *host, int port);

ssize_t send_all(int fd, const void *buf, size_t len, io_stats_t *st);
ssize_t recv_all(int fd, void *buf, size_t len, io_stats_t *st);

int write_u32(int fd, uint32_t v, io_stats_t *st);
int read_u32(int fd, uint32_t *v, io_stats_t *st);

int write_frame(int fd, const uint8_t *data, uint32_t len, io_stats_t *st);
int read_frame(int fd, uint8_t **data, uint32_t *len, io_stats_t *st);

int load_file(const char *path, uint8_t **out, size_t *out_len);
int save_file(const char *path, const uint8_t *buf, size_t len);

void hex_print(const char *label, const uint8_t *b, size_t n);
int hex_to_bytes(const char *hex, uint8_t *out, size_t outlen);
void bytes_to_hex(const uint8_t *in, size_t inlen, char *out_hex, size_t out_hex_len);

int csv_open_or_die(const char *path);
void csv_write_line(int fd, const char *line);
uint64_t process_rss_kb(void);
