CC ?= gcc
CFLAGS ?= -O2 -Wall -Wextra -pedantic
LDFLAGS ?=
OPENSSL_LIBS := -lssl -lcrypto

BIN_DIR := bin
SRC_DIR := src

all: dirs $(BIN_DIR)/tls_server $(BIN_DIR)/tls_client $(BIN_DIR)/lvchp_server $(BIN_DIR)/lvchp_client $(BIN_DIR)/rtls_server $(BIN_DIR)/rtls_client

dirs:
	mkdir -p $(BIN_DIR)

$(BIN_DIR)/tls_server: $(SRC_DIR)/tls_bench.c $(SRC_DIR)/common.c
	$(CC) $(CFLAGS) -DTLS_SERVER -o $@ $^ $(OPENSSL_LIBS) $(LDFLAGS)

$(BIN_DIR)/tls_client: $(SRC_DIR)/tls_bench.c $(SRC_DIR)/common.c
	$(CC) $(CFLAGS) -DTLS_CLIENT -o $@ $^ $(OPENSSL_LIBS) $(LDFLAGS)

$(BIN_DIR)/lvchp_server: $(SRC_DIR)/lvchp_server.c $(SRC_DIR)/lvchp_wire.c $(SRC_DIR)/lvchp_crypto.c $(SRC_DIR)/common.c
	$(CC) $(CFLAGS) -o $@ $^ $(OPENSSL_LIBS) $(LDFLAGS)

$(BIN_DIR)/lvchp_client: $(SRC_DIR)/lvchp_client.c $(SRC_DIR)/lvchp_wire.c $(SRC_DIR)/lvchp_crypto.c $(SRC_DIR)/common.c
	$(CC) $(CFLAGS) -o $@ $^ $(OPENSSL_LIBS) $(LDFLAGS)

$(BIN_DIR)/rtls_server: $(SRC_DIR)/rtls_server.c $(SRC_DIR)/rtls_wire.c $(SRC_DIR)/lvchp_wire.c $(SRC_DIR)/lvchp_crypto.c $(SRC_DIR)/common.c
	$(CC) $(CFLAGS) -o $@ $^ $(OPENSSL_LIBS) $(LDFLAGS)

$(BIN_DIR)/rtls_client: $(SRC_DIR)/rtls_client.c $(SRC_DIR)/rtls_wire.c $(SRC_DIR)/lvchp_wire.c $(SRC_DIR)/lvchp_crypto.c $(SRC_DIR)/common.c
	$(CC) $(CFLAGS) -o $@ $^ $(OPENSSL_LIBS) $(LDFLAGS)

clean:
	rm -rf $(BIN_DIR) out

.PHONY: all clean dirs
