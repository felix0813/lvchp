#pragma once
#include <stdint.h>
#include <stddef.h>

#define LVCHP_ID_LEN 32
#define LVCHP_KBIND_LEN 32
#define LVCHP_HASH_LEN 32
#define LVCHP_SIG_MAX 512
#define LVCHP_CERT_MAX (32*1024)

typedef enum {
  MSG_CHLO_FH = 1,   // Full handshake client hello
  MSG_SHLO_FH = 2,   // Full handshake server hello + cert + sig
  MSG_FINISH_S = 3,
  MSG_FINISH_C = 4,

  MSG_CHLO_CH = 5,   // Cached handshake client hello (cache_id)
  MSG_SHLO_CH = 6    // Cached handshake server hello + server_proof
} lvchp_msg_type_t;

typedef struct {
  uint8_t type;
  uint8_t reserved[3];
  uint32_t len;
  // followed by payload
} __attribute__((packed)) lvchp_hdr_t;

typedef struct {
  uint8_t client_id[LVCHP_ID_LEN];  // 固定设备标识（实验里用随机常量也行）
  uint8_t cache_id[LVCHP_HASH_LEN]; // HMAC(K_bind, cache_content) 的结果（实验实现）
  uint8_t k_bind[LVCHP_KBIND_LEN];  // 客户端本地持久化，CH 时用于验 ServerProof
  uint8_t has_cache;
} lvchp_client_cache_t;

typedef struct {
  uint8_t client_id[LVCHP_ID_LEN];
  uint8_t cache_id[LVCHP_HASH_LEN];
  uint8_t k_bind[LVCHP_KBIND_LEN];
} lvchp_server_cache_entry_t;
