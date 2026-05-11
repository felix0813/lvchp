#include "rtls.h"
#include "common.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <openssl/x509.h>
#include <openssl/evp.h>
#include <signal.h>

int lvchp_sha256(const uint8_t*, size_t, uint8_t[32]);
int lvchp_hmac_sha256(const uint8_t*, size_t, const uint8_t*, size_t, uint8_t[32]);
int lvchp_x25519_keypair(EVP_PKEY **out_priv, uint8_t pub[32]);
int lvchp_x25519_derive(EVP_PKEY *priv, const uint8_t peer_pub[32], uint8_t *out, size_t *outlen);
int lvchp_derive_keys(const uint8_t*, size_t, const uint8_t[32], uint8_t[32], uint8_t[32]);
int lvchp_load_cert_key(const char*, const char*, X509**, EVP_PKEY**);
int lvchp_sign(EVP_PKEY*, const uint8_t*, size_t, uint8_t*, size_t*);

int rtls_ticket_key_load(const char*, rtls_server_ticket_key_t*);
int lvchp_tbuf_init(void **tbuf);
void lvchp_tbuf_free(void *tbuf);
int lvchp_tbuf_add(void *tbuf, const void *data, size_t n);
int lvchp_tbuf_hash_sha256(void *tbuf, uint8_t out[32], int (*sha256_fn)(const uint8_t*, size_t, uint8_t[32]));

static int x509_to_der(X509 *cert, uint8_t **out, int *outlen) {
  int len = i2d_X509(cert, NULL);
  if (len <= 0) return -1;
  uint8_t *buf = (uint8_t*)malloc((size_t)len);
  uint8_t *p = buf;
  len = i2d_X509(cert, &p);
  *out = buf; *outlen = len;
  return 0;
}

static void usage(const char *p) {
  fprintf(stderr, "Usage: %s --port <p> --cert <server.crt> --key <server.key> --ca <ca.crt> --cache <ticket.key> [--bind IP] [--max-conns N]\n", p);
  exit(1);
}

int main(int argc, char **argv) {
  signal(SIGPIPE, SIG_IGN);
  int port = 0, max_conns = 0;
  const char *bind_ip=NULL, *cert_path=NULL, *key_path=NULL, *ca_path=NULL, *cache_path=NULL;

  for (int i=1;i<argc;i++) {
    if (!strcmp(argv[i],"--port") && i+1<argc) port=atoi(argv[++i]);
    else if (!strcmp(argv[i],"--cert") && i+1<argc) cert_path=argv[++i];
    else if (!strcmp(argv[i],"--key") && i+1<argc) key_path=argv[++i];
    else if (!strcmp(argv[i],"--ca") && i+1<argc) ca_path=argv[++i];
    else if (!strcmp(argv[i],"--cache") && i+1<argc) cache_path=argv[++i];
    else if (!strcmp(argv[i],"--bind") && i+1<argc) bind_ip=argv[++i];
    else if (!strcmp(argv[i],"--max-conns") && i+1<argc) max_conns=atoi(argv[++i]);
    else usage(argv[0]);
  }
  if (!port || !cert_path || !key_path || !ca_path || !cache_path) usage(argv[0]);

  X509 *cert=NULL; EVP_PKEY *sk=NULL;
  lvchp_load_cert_key(cert_path, key_path, &cert, &sk);
  rtls_server_ticket_key_t tk;
  rtls_ticket_key_load(cache_path, &tk);

  int lfd = tcp_listen(bind_ip, port);
  if (lfd < 0) return 1;
  int conns = 0;
  for (;;) {
    io_stats_t st = {0};
    int cfd = tcp_accept(lfd);
    if (cfd < 0) continue;
    conns++;

    uint8_t *msg=NULL; uint32_t mlen=0;
    if (read_frame(cfd, &msg, &mlen, &st) != 0 || mlen < 1) { close(cfd); free(msg); continue; }

    void *tbuf=NULL; lvchp_tbuf_init(&tbuf);
    lvchp_tbuf_add(tbuf, msg, mlen);

    if (msg[0] == MSG_RTLS_CHLO_FH) {
      const uint8_t *c_pub = msg+1;
      EVP_PKEY *s_priv=NULL; uint8_t s_pub[32];
      lvchp_x25519_keypair(&s_priv, s_pub);

      uint8_t shared[64]; size_t shared_len=sizeof(shared);
      lvchp_x25519_derive(s_priv, c_pub, shared, &shared_len);

      uint8_t *cert_der=NULL; int cert_der_len=0;
      x509_to_der(cert, &cert_der, &cert_der_len);

      uint8_t sign_input[32 + 32];
      memcpy(sign_input, c_pub, 32);
      memcpy(sign_input+32, s_pub, 32);
      uint8_t sig[512]; size_t siglen=sizeof(sig);
      lvchp_sign(sk, sign_input, sizeof(sign_input), sig, &siglen);

      uint32_t outlen = 1 + 32 + 4 + cert_der_len + 4 + siglen;
      uint8_t *out = malloc(outlen);
      out[0] = MSG_RTLS_SHLO_FH;
      memcpy(out+1, s_pub, 32);
      uint32_t be_cd = htonl(cert_der_len); memcpy(out+1+32, &be_cd, 4);
      memcpy(out+1+32+4, cert_der, cert_der_len);
      uint32_t be_sd = htonl(siglen); memcpy(out+1+32+4+cert_der_len, &be_sd, 4);
      memcpy(out+1+32+4+cert_der_len+4, sig, siglen);
      lvchp_tbuf_add(tbuf, out, outlen);
      write_frame(cfd, out, outlen, &st);
      free(out);

      uint8_t th[32];
      lvchp_tbuf_hash_sha256(tbuf, th, lvchp_sha256);
      uint8_t k_resume[32], k_hs[32];
      lvchp_derive_keys(shared, shared_len, th, k_resume, k_hs);

      // Ticket = HMAC(tk.k_resume, k_resume)
      uint8_t ticket[RTLS_TICKET_LEN]; memset(ticket, 0, RTLS_TICKET_LEN);
      lvchp_hmac_sha256(tk.k_resume, 32, k_resume, 32, ticket);

      uint8_t fin_s[1+32+RTLS_TICKET_LEN];
      fin_s[0] = MSG_RTLS_FIN_S;
      lvchp_hmac_sha256(k_hs, 32, th, 32, fin_s+1);
      memcpy(fin_s+1+32, ticket, RTLS_TICKET_LEN);
      write_frame(cfd, fin_s, sizeof(fin_s), &st);

      uint8_t *fin_c=NULL; uint32_t fin_clen=0;
      read_frame(cfd, &fin_c, &fin_clen, &st);
      free(fin_c);
      free(cert_der);
      EVP_PKEY_free(s_priv);

    } else if (msg[0] == MSG_RTLS_CHLO_CH) {
      const uint8_t *ticket = msg+1;
      const uint8_t *c_pub = msg+1+RTLS_TICKET_LEN;

      // In this exp, we don't truly decrypt ticket, we assume it's valid if we are in CH mode
      // and "derive" the same k_resume for simplicity of benchmark.
      // In a real rTLS, k_resume would be inside the encrypted ticket.
      uint8_t k_resume[32];
      // For experiment, let's derive it from ticket just to have something consistent
      lvchp_sha256(ticket, RTLS_TICKET_LEN, k_resume);

      EVP_PKEY *s_priv=NULL; uint8_t s_pub[32];
      lvchp_x25519_keypair(&s_priv, s_pub);
      uint8_t shared[64]; size_t shared_len=sizeof(shared);
      lvchp_x25519_derive(s_priv, c_pub, shared, &shared_len);

      uint8_t th_in[1+RTLS_TICKET_LEN+32+32];
      memcpy(th_in, msg, mlen);
      memcpy(th_in+mlen, s_pub, 32);
      uint8_t TH[32];
      lvchp_sha256(th_in, sizeof(th_in), TH);

      uint8_t server_proof[32];
      lvchp_hmac_sha256(k_resume, 32, TH, 32, server_proof);

      uint8_t shlo[1+32+32];
      shlo[0] = MSG_RTLS_SHLO_CH;
      memcpy(shlo+1, s_pub, 32);
      memcpy(shlo+1+32, server_proof, 32);
      write_frame(cfd, shlo, sizeof(shlo), &st);

      uint8_t k_resume_new[32], k_hs[32];
      lvchp_derive_keys(shared, shared_len, TH, k_resume_new, k_hs);

      uint8_t fin_s[1+32];
      fin_s[0] = MSG_RTLS_FIN_S;
      lvchp_hmac_sha256(k_hs, 32, TH, 32, fin_s+1);
      write_frame(cfd, fin_s, sizeof(fin_s), &st);

      uint8_t *fin_c=NULL; uint32_t fin_clen=0;
      read_frame(cfd, &fin_c, &fin_clen, &st);
      free(fin_c);
      EVP_PKEY_free(s_priv);
    }
    free(msg);
    lvchp_tbuf_free(tbuf);
    close(cfd);
    if (max_conns > 0 && conns >= max_conns) break;
  }
  return 0;
}
