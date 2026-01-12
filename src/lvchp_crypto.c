#include "lvchp.h"
#include "common.h"
#include <string.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/hmac.h>
#include <openssl/pem.h>
#include <openssl/x509.h>

static int hkdf_sha256(const uint8_t *salt, size_t salt_len,
                       const uint8_t *ikm, size_t ikm_len,
                       const uint8_t *info, size_t info_len,
                       uint8_t *out, size_t out_len) {
  EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, NULL);
  if (!pctx) return -1;
  if (EVP_PKEY_derive_init(pctx) <= 0) { EVP_PKEY_CTX_free(pctx); return -1; }
  if (EVP_PKEY_CTX_set_hkdf_md(pctx, EVP_sha256()) <= 0) { EVP_PKEY_CTX_free(pctx); return -1; }
  if (EVP_PKEY_CTX_set1_hkdf_salt(pctx, salt, (int)salt_len) <= 0) { EVP_PKEY_CTX_free(pctx); return -1; }
  if (EVP_PKEY_CTX_set1_hkdf_key(pctx, ikm, (int)ikm_len) <= 0) { EVP_PKEY_CTX_free(pctx); return -1; }
  if (info && info_len) {
    if (EVP_PKEY_CTX_add1_hkdf_info(pctx, info, (int)info_len) <= 0) { EVP_PKEY_CTX_free(pctx); return -1; }
  }
  size_t L = out_len;
  if (EVP_PKEY_derive(pctx, out, &L) <= 0) { EVP_PKEY_CTX_free(pctx); return -1; }
  EVP_PKEY_CTX_free(pctx);
  return (L == out_len) ? 0 : -1;
}

int lvchp_sha256(const uint8_t *in, size_t inlen, uint8_t out[32]) {
  EVP_MD_CTX *ctx = EVP_MD_CTX_new();
  if (!ctx) return -1;
  if (EVP_DigestInit_ex(ctx, EVP_sha256(), NULL) <= 0) { EVP_MD_CTX_free(ctx); return -1; }
  if (EVP_DigestUpdate(ctx, in, inlen) <= 0) { EVP_MD_CTX_free(ctx); return -1; }
  unsigned int L=0;
  if (EVP_DigestFinal_ex(ctx, out, &L) <= 0) { EVP_MD_CTX_free(ctx); return -1; }
  EVP_MD_CTX_free(ctx);
  return (L==32)?0:-1;
}

int lvchp_hmac_sha256(const uint8_t *key, size_t keylen,
                      const uint8_t *msg, size_t msglen,
                      uint8_t out[32]) {
  unsigned int L=0;
  unsigned char *r = HMAC(EVP_sha256(), key, (int)keylen, msg, msglen, out, &L);
  return (r && L==32) ? 0 : -1;
}

int lvchp_x25519_keypair(EVP_PKEY **out_priv, uint8_t pub[32]) {
  EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, NULL);
  if (!pctx) return -1;
  if (EVP_PKEY_keygen_init(pctx) <= 0) { EVP_PKEY_CTX_free(pctx); return -1; }
  EVP_PKEY *pkey = NULL;
  if (EVP_PKEY_keygen(pctx, &pkey) <= 0) { EVP_PKEY_CTX_free(pctx); return -1; }
  EVP_PKEY_CTX_free(pctx);

  size_t publen = 32;
  if (EVP_PKEY_get_raw_public_key(pkey, pub, &publen) <= 0 || publen != 32) {
    EVP_PKEY_free(pkey);
    return -1;
  }
  *out_priv = pkey;
  return 0;
}

int lvchp_x25519_derive(EVP_PKEY *priv, const uint8_t peer_pub[32],
                        uint8_t *out, size_t *outlen) {
  EVP_PKEY *peer = EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, NULL, peer_pub, 32);
  if (!peer) return -1;
  EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(priv, NULL);
  if (!ctx) { EVP_PKEY_free(peer); return -1; }
  if (EVP_PKEY_derive_init(ctx) <= 0) { EVP_PKEY_CTX_free(ctx); EVP_PKEY_free(peer); return -1; }
  if (EVP_PKEY_derive_set_peer(ctx, peer) <= 0) { EVP_PKEY_CTX_free(ctx); EVP_PKEY_free(peer); return -1; }
  size_t L=0;
  if (EVP_PKEY_derive(ctx, NULL, &L) <= 0) { EVP_PKEY_CTX_free(ctx); EVP_PKEY_free(peer); return -1; }
  if (*outlen < L) { EVP_PKEY_CTX_free(ctx); EVP_PKEY_free(peer); return -1; }
  if (EVP_PKEY_derive(ctx, out, &L) <= 0) { EVP_PKEY_CTX_free(ctx); EVP_PKEY_free(peer); return -1; }
  *outlen = L;
  EVP_PKEY_CTX_free(ctx);
  EVP_PKEY_free(peer);
  return 0;
}

/*
  LVCHP 关键派生（实验实现）：

  shared = X25519(ecdh)
  th = SHA256(transcript_bytes)
  K_bind = HKDF-SHA256(salt=th, ikm=shared, info="LVCHP-KBIND", L=32)
  K_hs   = HKDF-SHA256(salt=th, ikm=shared, info="LVCHP-HS-KEY", L=32)

  CH 中的 ServerProof = HMAC-SHA256(K_bind, TH)  (TH 为 CH transcript hash)
*/
int lvchp_derive_keys(const uint8_t *shared, size_t shared_len,
                      const uint8_t th[32],
                      uint8_t k_bind[32],
                      uint8_t k_hs[32]) {
  const uint8_t info1[] = "LVCHP-KBIND";
  const uint8_t info2[] = "LVCHP-HS-KEY";
  if (hkdf_sha256(th, 32, shared, shared_len, info1, sizeof(info1)-1, k_bind, 32) != 0) return -1;
  if (hkdf_sha256(th, 32, shared, shared_len, info2, sizeof(info2)-1, k_hs, 32) != 0) return -1;
  return 0;
}

int lvchp_load_cert_key(const char *cert_path, const char *key_path, X509 **out_cert, EVP_PKEY **out_pkey) {
  FILE *fc = fopen(cert_path, "rb");
  if (!fc) return -1;
  X509 *cert = PEM_read_X509(fc, NULL, NULL, NULL);
  fclose(fc);
  if (!cert) return -1;

  FILE *fk = fopen(key_path, "rb");
  if (!fk) { X509_free(cert); return -1; }
  EVP_PKEY *pk = PEM_read_PrivateKey(fk, NULL, NULL, NULL);
  fclose(fk);
  if (!pk) { X509_free(cert); return -1; }

  *out_cert = cert;
  *out_pkey = pk;
  return 0;
}

int lvchp_verify_server_cert(const uint8_t *cert_der, size_t cert_len, const char *ca_path) {
  const uint8_t *p = cert_der;
  X509 *cert = d2i_X509(NULL, &p, (long)cert_len);
  if (!cert) return -1;

  X509_STORE *store = X509_STORE_new();
  if (!store) { X509_free(cert); return -1; }
  if (X509_STORE_load_locations(store, ca_path, NULL) != 1) { X509_STORE_free(store); X509_free(cert); return -1; }

  X509_STORE_CTX *ctx = X509_STORE_CTX_new();
  if (!ctx) { X509_STORE_free(store); X509_free(cert); return -1; }
  if (X509_STORE_CTX_init(ctx, store, cert, NULL) != 1) { X509_STORE_CTX_free(ctx); X509_STORE_free(store); X509_free(cert); return -1; }

  int ok = X509_verify_cert(ctx);
  X509_STORE_CTX_free(ctx);
  X509_STORE_free(store);
  X509_free(cert);
  return (ok == 1) ? 0 : -1;
}

int lvchp_sign(EVP_PKEY *pkey, const uint8_t *msg, size_t msglen, uint8_t *sig, size_t *siglen) {
  EVP_MD_CTX *ctx = EVP_MD_CTX_new();
  if (!ctx) return -1;
  if (EVP_DigestSignInit(ctx, NULL, EVP_sha256(), NULL, pkey) <= 0) { EVP_MD_CTX_free(ctx); return -1; }
  size_t req=0;
  if (EVP_DigestSign(ctx, NULL, &req, msg, msglen) <= 0) { EVP_MD_CTX_free(ctx); return -1; }
  if (*siglen < req) { EVP_MD_CTX_free(ctx); return -1; }
  if (EVP_DigestSign(ctx, sig, &req, msg, msglen) <= 0) { EVP_MD_CTX_free(ctx); return -1; }
  *siglen = req;
  EVP_MD_CTX_free(ctx);
  return 0;
}

int lvchp_verify_sig_from_cert(const uint8_t *cert_der, size_t cert_len,
                               const uint8_t *msg, size_t msglen,
                               const uint8_t *sig, size_t siglen) {
  const uint8_t *p = cert_der;
  X509 *cert = d2i_X509(NULL, &p, (long)cert_len);
  if (!cert) return -1;
  EVP_PKEY *pk = X509_get_pubkey(cert);
  if (!pk) { X509_free(cert); return -1; }

  EVP_MD_CTX *ctx = EVP_MD_CTX_new();
  if (!ctx) { EVP_PKEY_free(pk); X509_free(cert); return -1; }
  if (EVP_DigestVerifyInit(ctx, NULL, EVP_sha256(), NULL, pk) <= 0) { EVP_MD_CTX_free(ctx); EVP_PKEY_free(pk); X509_free(cert); return -1; }
  int ok = EVP_DigestVerify(ctx, sig, siglen, msg, msglen);

  EVP_MD_CTX_free(ctx);
  EVP_PKEY_free(pk);
  X509_free(cert);
  return (ok == 1) ? 0 : -1;
}
