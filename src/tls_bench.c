// src/tls_bench.c
// Build:
//   make -> produces bin/tls_server (TLS_SERVER) and bin/tls_client (TLS_CLIENT)
//
// Notes (fairness + stability):
// - Server does NOT require/verify client certificate (avoid mTLS variable).
// - Client verifies server certificate with provided CA.
// - TLS1.2 uses ECDHE-RSA-AES128-GCM-SHA256
// - TLS1.3 uses TLS_AES_128_GCM_SHA256
// - Resume mode:
//     * TLS1.2: session tickets/caching enabled
//     * TLS1.3: allow NewSessionTicket; client drains post-handshake messages briefly
// - CSV output includes reused=1/0 to confirm actual resumption happened.

#include "common.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <signal.h>
#include <sys/select.h>

#include <openssl/ssl.h>
#include <openssl/err.h>

static void die_ssl(const char *msg) {
  fprintf(stderr, "%s\n", msg);
  ERR_print_errors_fp(stderr);
  exit(1);
}

static void usage(const char *p) {
#ifdef TLS_SERVER
  fprintf(stderr,
          "Usage: %s --port P --ver 12|13 --cert server.crt --key server.key --ca ca.crt [--bind IP] [--max-conns N] [--no-resume]\n",
          p);
#else
  fprintf(stderr,
          "Usage: %s --host IP --port P --ver 12|13 --ca ca.crt --rounds N [--resume|--no-resume] --csv out.csv\n",
          p);
#endif
  exit(1);
}

// Drain post-handshake messages for TLS1.3 NewSessionTicket, without blocking.
// Only call this AFTER successful SSL_connect().
static void drain_for_tickets(SSL *ssl, int fd, int ms) {
  uint8_t buf[256];
  int left = ms;

  while (left > 0) {
    fd_set rfds;
    FD_ZERO(&rfds);
    FD_SET(fd, &rfds);

    struct timeval tv;
    tv.tv_sec = 0;
    tv.tv_usec = 10 * 1000; // 10ms

    int r = select(fd + 1, &rfds, NULL, NULL, &tv);
    if (r <= 0) {
      left -= 10;
      continue;
    }

    int n = SSL_read(ssl, buf, (int)sizeof(buf));
    if (n > 0) {
      // Usually no app-data. Continue a bit to allow multiple tickets.
      continue;
    }

    int e = SSL_get_error(ssl, n);
    if (e == SSL_ERROR_WANT_READ || e == SSL_ERROR_WANT_WRITE) {
      continue;
    }

    // Peer closed or fatal error -> stop draining.
    break;
  }
}

static SSL_CTX* make_ctx(int is_server,
                         int ver,
                         const char *cert,
                         const char *key,
                         const char *ca,
                         int allow_resume) {
  SSL_CTX *ctx = SSL_CTX_new(is_server ? TLS_server_method() : TLS_client_method());
  if (!ctx) die_ssl("SSL_CTX_new failed");

  int minv = (ver == 12) ? TLS1_2_VERSION : TLS1_3_VERSION;
  int maxv = minv;
  if (SSL_CTX_set_min_proto_version(ctx, minv) != 1) die_ssl("set min proto");
  if (SSL_CTX_set_max_proto_version(ctx, maxv) != 1) die_ssl("set max proto");

  // Fairness: same AEAD strength where possible; TLS1.2 uses ECDHE-RSA + AES_128_GCM.
  if (ver == 12) {
    if (SSL_CTX_set_cipher_list(ctx, "ECDHE-RSA-AES128-GCM-SHA256") != 1)
      die_ssl("set cipher list (TLS1.2)");
  } else {
    if (SSL_CTX_set_ciphersuites(ctx, "TLS_AES_128_GCM_SHA256") != 1)
      die_ssl("set ciphersuites (TLS1.3)");
  }

  // OpenSSL 1.1.1: this is ok; OpenSSL 3.x keeps compatibility.
  SSL_CTX_set_ecdh_auto(ctx, 1);

  if (is_server) {
    if (!cert || !key) usage("tls_server");
    if (SSL_CTX_use_certificate_file(ctx, cert, SSL_FILETYPE_PEM) != 1) die_ssl("use cert");
    if (SSL_CTX_use_PrivateKey_file(ctx, key, SSL_FILETYPE_PEM) != 1) die_ssl("use key");
  }

  // Trust store and verification policy:
  // - Client verifies server.
  // - Server does NOT verify client (avoid mTLS variable).
  if (ca) {
    if (SSL_CTX_load_verify_locations(ctx, ca, NULL) != 1) die_ssl("load CA");
    if (is_server) {
      SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);
    } else {
      SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
    }
  }

  // Control resumption
  if (!allow_resume) {
    SSL_CTX_set_options(ctx, SSL_OP_NO_TICKET);
    SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_OFF);
  } else {
    // Enable session cache on server; on client OpenSSL manages sessions we store explicitly.
    SSL_CTX_set_session_cache_mode(ctx, is_server ? SSL_SESS_CACHE_SERVER : SSL_SESS_CACHE_CLIENT);
  }

  // Reasonable mode: allow partial writes and moving buffer (stability on some stacks)
  SSL_CTX_set_mode(ctx, SSL_MODE_ENABLE_PARTIAL_WRITE | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);

  return ctx;
}

#ifdef TLS_SERVER

int main(int argc, char **argv) {
  signal(SIGPIPE, SIG_IGN);

  int port = 0, ver = 0, allow_resume = 1;
  int max_conns = 0;
  const char *bind_ip = NULL;
  const char *cert = NULL, *key = NULL, *ca = NULL;

  for (int i = 1; i < argc; i++) {
    if (!strcmp(argv[i], "--port") && i + 1 < argc) port = atoi(argv[++i]);
    else if (!strcmp(argv[i], "--ver") && i + 1 < argc) ver = atoi(argv[++i]);
    else if (!strcmp(argv[i], "--cert") && i + 1 < argc) cert = argv[++i];
    else if (!strcmp(argv[i], "--key") && i + 1 < argc) key = argv[++i];
    else if (!strcmp(argv[i], "--ca") && i + 1 < argc) ca = argv[++i];
    else if (!strcmp(argv[i], "--bind") && i + 1 < argc) bind_ip = argv[++i];
    else if (!strcmp(argv[i], "--max-conns") && i + 1 < argc) max_conns = atoi(argv[++i]);
    else if (!strcmp(argv[i], "--no-resume")) allow_resume = 0;
    else usage(argv[0]);
  }
  if (!port || (ver != 12 && ver != 13) || !cert || !key || !ca) usage(argv[0]);

  SSL_library_init();
  SSL_load_error_strings();

  SSL_CTX *ctx = make_ctx(1, ver, cert, key, ca, allow_resume);

  int lfd = tcp_listen(bind_ip, port);
  if (lfd < 0) return 1;

  fprintf(stderr, "[TLS server] ver=%d listen=%s:%d resume=%d max_conns=%d\n",
          ver, bind_ip ? bind_ip : "0.0.0.0", port, allow_resume, max_conns);
  fflush(stderr);

  int conns = 0;
  for (;;) {
    int cfd = tcp_accept(lfd);
    if (cfd < 0) continue;
    conns++;

    SSL *ssl = SSL_new(ctx);
    if (!ssl) die_ssl("SSL_new");
    SSL_set_fd(ssl, cfd);

    int ret = SSL_accept(ssl);
    if (ret == 1) {
      // Bench server: close immediately after handshake
      SSL_shutdown(ssl);
    } else {
      // Don't crash; just print once per failure if you want debug:
      // ERR_print_errors_fp(stderr);
      ERR_clear_error();
    }

    SSL_free(ssl);
    close(cfd);

    if (max_conns > 0 && conns >= max_conns) break;
  }

  close(lfd);
}

#else // TLS_CLIENT

int main(int argc, char **argv) {
  signal(SIGPIPE, SIG_IGN);

  const char *host = NULL, *ca = NULL, *csv = NULL;
  int port = 0, ver = 0, rounds = 1, resume = 0;
  int resume_set = 0;

  for (int i = 1; i < argc; i++) {
    if (!strcmp(argv[i], "--host") && i + 1 < argc) host = argv[++i];
    else if (!strcmp(argv[i], "--port") && i + 1 < argc) port = atoi(argv[++i]);
    else if (!strcmp(argv[i], "--ver") && i + 1 < argc) ver = atoi(argv[++i]);
    else if (!strcmp(argv[i], "--ca") && i + 1 < argc) ca = argv[++i];
    else if (!strcmp(argv[i], "--rounds") && i + 1 < argc) rounds = atoi(argv[++i]);
    else if (!strcmp(argv[i], "--resume")) { resume = 1; resume_set = 1; }
    else if (!strcmp(argv[i], "--no-resume")) { resume = 0; resume_set = 1; }
    else if (!strcmp(argv[i], "--csv") && i + 1 < argc) csv = argv[++i];
    else usage(argv[0]);
  }
  if (!host || !port || (ver != 12 && ver != 13) || !ca || !csv || !resume_set) usage(argv[0]);

  SSL_library_init();
  SSL_load_error_strings();

  SSL_CTX *ctx = make_ctx(0, ver, NULL, NULL, ca, resume);

  int csvfd = csv_open_or_die(csv);
  csv_write_line(csvfd, "round,proto,mode,reused,handshake_time_us,bytes_tx,bytes_rx,rss_kb\n");

  SSL_SESSION *sess = NULL;

  for (int r = 1; r <= rounds; r++) {
    int fd = tcp_connect(host, port);
    if (fd < 0) {
      fprintf(stderr, "[TLS client] tcp_connect failed\n");
      return 1;
    }

    SSL *ssl = SSL_new(ctx);
    if (!ssl) die_ssl("SSL_new");
    SSL_set_fd(ssl, fd);

    if (resume && sess) {
      // Attempt resumption
      SSL_set_session(ssl, sess);
    }

    uint64_t t0 = now_us_monotonic();
    int ok = SSL_connect(ssl);
    uint64_t t1 = now_us_monotonic();

    if (ok != 1) {
      int e = SSL_get_error(ssl, ok);
      fprintf(stderr, "[TLS client] SSL_connect failed (round=%d, ver=%d): ssl_err=%d\n", r, ver, e);
      ERR_print_errors_fp(stderr);
      SSL_free(ssl);
      close(fd);
      close(csvfd);
      SSL_CTX_free(ctx);
      if (sess) SSL_SESSION_free(sess);
      return 2;
    }

    int reused = SSL_session_reused(ssl);

    // For resumption: give OpenSSL a short chance to receive TLS1.3 NewSessionTicket.
    // Only meaningful in resume mode; full mode doesn't need it.
    if (resume) {
      drain_for_tickets(ssl, fd, 200);
      SSL_SESSION *ns = SSL_get1_session(ssl);
      if (sess) SSL_SESSION_free(sess);
      sess = ns;
    }

    SSL_shutdown(ssl);
    SSL_free(ssl);
    close(fd);

    uint64_t rss_kb = process_rss_kb();
    char line[256];
    snprintf(line, sizeof(line),
             "%d,TLS%d,%s,%d,%llu,%llu,%llu,%llu\n",
             r, ver, (resume ? "resume" : "full"),
             reused,
             (unsigned long long)(t1 - t0),
             0ULL, 0ULL,
             (unsigned long long)rss_kb);
    csv_write_line(csvfd, line);
  }

  if (sess) SSL_SESSION_free(sess);
  close(csvfd);
  SSL_CTX_free(ctx);
  return 0;
}

#endif
