#pragma once
#include <stdint.h>
#include <stddef.h>

#define RTLS_ID_LEN 32
#define RTLS_TICKET_LEN 128
#define RTLS_HASH_LEN 32
#define RTLS_SIG_MAX 512
#define RTLS_CERT_MAX (32*1024)

typedef enum {
  MSG_RTLS_CHLO_FH = 10,
  MSG_RTLS_SHLO_FH = 11,
  MSG_RTLS_FIN_S   = 12,
  MSG_RTLS_FIN_C   = 13,

  MSG_RTLS_CHLO_CH = 14,
  MSG_RTLS_SHLO_CH = 15
} rtls_msg_type_t;

typedef struct {
  uint8_t ticket[RTLS_TICKET_LEN];
  uint8_t k_resume[32];
  uint8_t has_ticket;
} rtls_client_cache_t;

typedef struct {
  uint8_t k_resume[32];
} rtls_server_ticket_key_t;
