#include "rtls.h"
#include "common.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <openssl/evp.h>

int lvchp_sha256(const uint8_t*, size_t, uint8_t[32]);
int lvchp_hmac_sha256(const uint8_t*, size_t, const uint8_t*, size_t, uint8_t[32]);
int lvchp_x25519_keypair(EVP_PKEY **out_priv, uint8_t pub[32]);
int lvchp_x25519_derive(EVP_PKEY *priv, const uint8_t peer_pub[32], uint8_t *out, size_t *outlen);
int lvchp_derive_keys(const uint8_t*, size_t, const uint8_t[32], uint8_t[32], uint8_t[32]);
int lvchp_verify_server_cert(const uint8_t*, size_t, const char*);
int lvchp_verify_sig_from_cert(const uint8_t*, size_t, const uint8_t*, size_t, const uint8_t*, size_t);

int rtls_cache_load_client(const char*, rtls_client_cache_t*);
int rtls_cache_save_client(const char*, const rtls_client_cache_t*);

int lvchp_tbuf_init(void **tbuf);
void lvchp_tbuf_free(void *tbuf);
int lvchp_tbuf_add(void *tbuf, const void *data, size_t n);
int lvchp_tbuf_hash_sha256(void *tbuf, uint8_t out[32], int (*sha256_fn)(const uint8_t*, size_t, uint8_t[32]));

static void usage(const char *p) {
  fprintf(stderr, "Usage: %s --host <ip> --port <p> --ca <ca.crt> --mode fh|ch --rounds N --cache <client.cache> --csv out.csv\n", p);
  exit(1);
}

int main(int argc, char **argv) {
  const char *host=NULL, *ca_path=NULL, *mode=NULL, *cache_path=NULL, *csv_path=NULL;
  int port=0, rounds=1;

  for (int i=1;i<argc;i++) {
    if (!strcmp(argv[i],"--host") && i+1<argc) host=argv[++i];
    else if (!strcmp(argv[i],"--port") && i+1<argc) port=atoi(argv[++i]);
    else if (!strcmp(argv[i],"--ca") && i+1<argc) ca_path=argv[++i];
    else if (!strcmp(argv[i],"--mode") && i+1<argc) mode=argv[++i];
    else if (!strcmp(argv[i],"--rounds") && i+1<argc) rounds=atoi(argv[++i]);
    else if (!strcmp(argv[i],"--cache") && i+1<argc) cache_path=argv[++i];
    else if (!strcmp(argv[i],"--csv") && i+1<argc) csv_path=argv[++i];
    else usage(argv[0]);
  }
  if (!host || !port || !ca_path || !mode || !cache_path || !csv_path) usage(argv[0]);

  int csvfd = csv_open_or_die(csv_path);
  csv_write_line(csvfd, "round,proto,mode,handshake_time_us,bytes_tx,bytes_rx,rss_kb\n");

  rtls_client_cache_t cc;
  rtls_cache_load_client(cache_path, &cc);

  for (int r=1;r<=rounds;r++) {
    io_stats_t st={0};
    uint64_t t0 = now_us_monotonic();

    int fd = tcp_connect(host, port);
    if (fd < 0) return 1;

    void *tbuf=NULL; lvchp_tbuf_init(&tbuf);

    EVP_PKEY *c_priv=NULL; uint8_t c_pub[32];
    if (lvchp_x25519_keypair(&c_priv, c_pub) != 0) return 1;

    if (!strcmp(mode,"fh")) {
      uint8_t chlo[1 + 32];
      chlo[0]=MSG_RTLS_CHLO_FH;
      memcpy(chlo+1, c_pub, 32);

      lvchp_tbuf_add(tbuf, chlo, sizeof(chlo));
      if (write_frame(fd, chlo, sizeof(chlo), &st) != 0) return 1;

      uint8_t *shlo=NULL; uint32_t slen=0;
      if (read_frame(fd, &shlo, &slen, &st) != 0 || slen < 1+32+4+4 || shlo[0]!=MSG_RTLS_SHLO_FH) { free(shlo); return 1; }
      lvchp_tbuf_add(tbuf, shlo, slen);

      const uint8_t *p = shlo+1;
      uint8_t s_pub[32]; memcpy(s_pub, p, 32); p+=32;

      uint32_t cd=0; memcpy(&cd, p, 4); cd = ntohl(cd); p+=4;
      const uint8_t *cert_der = p; p+=cd;

      uint32_t sd=0; memcpy(&sd, p, 4); sd = ntohl(sd); p+=4;
      const uint8_t *sig = p;

      if (lvchp_verify_server_cert(cert_der, cd, ca_path) != 0) { free(shlo); return 1; }

      uint8_t sign_input[32 + 32];
      memcpy(sign_input, c_pub, 32);
      memcpy(sign_input+32, s_pub, 32);
      if (lvchp_verify_sig_from_cert(cert_der, cd, sign_input, sizeof(sign_input), sig, sd) != 0) { free(shlo); return 1; }

      uint8_t shared[64]; size_t shared_len=sizeof(shared);
      if (lvchp_x25519_derive(c_priv, s_pub, shared, &shared_len) != 0) { free(shlo); return 1; }

      uint8_t th[32];
      lvchp_tbuf_hash_sha256(tbuf, th, lvchp_sha256);

      uint8_t k_resume[32], k_hs[32];
      lvchp_derive_keys(shared, shared_len, th, k_resume, k_hs);

      free(shlo);

      uint8_t *fin_s=NULL; uint32_t fin_slen=0;
      if (read_frame(fd, &fin_s, &fin_slen, &st) != 0 || fin_slen < 1+32 || fin_s[0]!=MSG_RTLS_FIN_S) { free(fin_s); return 1; }

      memcpy(cc.ticket, fin_s + 1 + 32, RTLS_TICKET_LEN);
      // Consistent with server: k_resume is derived from ticket in this simplified exp
      lvchp_sha256(cc.ticket, RTLS_TICKET_LEN, cc.k_resume);
      cc.has_ticket = 1;
      rtls_cache_save_client(cache_path, &cc);
      free(fin_s);

      uint8_t fin_c[1+32];
      fin_c[0]=MSG_RTLS_FIN_C;
      lvchp_hmac_sha256(k_hs, 32, th, 32, fin_c+1);
      if (write_frame(fd, fin_c, sizeof(fin_c), &st) != 0) return 1;

    } else if (!strcmp(mode,"ch")) {
      if (!cc.has_ticket) { fprintf(stderr,"no rTLS ticket\n"); return 1; }

      uint8_t chlo[1 + RTLS_TICKET_LEN + 32];
      chlo[0]=MSG_RTLS_CHLO_CH;
      memcpy(chlo+1, cc.ticket, RTLS_TICKET_LEN);
      memcpy(chlo+1+RTLS_TICKET_LEN, c_pub, 32);

      if (write_frame(fd, chlo, sizeof(chlo), &st) != 0) return 1;

      uint8_t *shlo=NULL; uint32_t slen=0;
      if (read_frame(fd, &shlo, &slen, &st) != 0 || slen != 1+32+32 || shlo[0]!=MSG_RTLS_SHLO_CH) { free(shlo); return 1; }

      uint8_t s_pub[32]; memcpy(s_pub, shlo+1, 32);
      uint8_t server_proof[32]; memcpy(server_proof, shlo+1+32, 32);

      uint8_t th_in[1 + RTLS_TICKET_LEN + 32 + 32];
      memcpy(th_in, chlo, 1 + RTLS_TICKET_LEN + 32);
      memcpy(th_in + 1 + RTLS_TICKET_LEN + 32, s_pub, 32);
      uint8_t TH[32];
      lvchp_sha256(th_in, sizeof(th_in), TH);

      uint8_t expect_proof[32];
      lvchp_hmac_sha256(cc.k_resume, 32, TH, 32, expect_proof);
      if (memcmp(expect_proof, server_proof, 32)!=0) { fprintf(stderr,"rTLS proof fail\n"); free(shlo); return 1; }

      uint8_t shared[64]; size_t shared_len=sizeof(shared);
      lvchp_x25519_derive(c_priv, s_pub, shared, &shared_len);
      uint8_t k_resume_new[32], k_hs[32];
      lvchp_derive_keys(shared, shared_len, TH, k_resume_new, k_hs);
      free(shlo);

      uint8_t *fin_s=NULL; uint32_t fin_slen=0;
      read_frame(fd, &fin_s, &fin_slen, &st);
      free(fin_s);

      uint8_t fin_c[1+32];
      fin_c[0]=MSG_RTLS_FIN_C;
      lvchp_hmac_sha256(k_hs, 32, TH, 32, fin_c+1);
      write_frame(fd, fin_c, sizeof(fin_c), &st);
    }

    uint64_t t1 = now_us_monotonic();
    close(fd);
    EVP_PKEY_free(c_priv);
    lvchp_tbuf_free(tbuf);

    uint64_t rss_kb = process_rss_kb();
    char line[256];
    snprintf(line, sizeof(line),
             "%d,rTLS,%s,%llu,%llu,%llu,%llu\n",
             r, mode,
             (unsigned long long)(t1-t0),
             (unsigned long long)st.bytes_tx,
             (unsigned long long)st.bytes_rx,
             (unsigned long long)rss_kb);
    csv_write_line(csvfd, line);
  }
  close(csvfd);
  return 0;
}
