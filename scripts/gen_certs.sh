#!/usr/bin/env bash
set -euo pipefail

mkdir -p certs
cd certs

# CA
openssl genrsa -out ca.key 2048
openssl req -x509 -new -nodes -key ca.key -sha256 -days 3650 \
  -subj "/C=CN/O=IoTBench/OU=CA/CN=IoTBench-CA" \
  -out ca.crt

# Server
openssl genrsa -out server.key 2048
openssl req -new -key server.key \
  -subj "/C=CN/O=IoTBench/OU=Server/CN=localhost" \
  -out server.csr
openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
  -out server.crt -days 3650 -sha256

# (可选) Client 证书：如你要 mutual auth，把 TLS 与 LVCHP 都设置为双向认证即可
openssl genrsa -out client.key 2048
openssl req -new -key client.key \
  -subj "/C=CN/O=IoTBench/OU=Client/CN=iot-client" \
  -out client.csr
openssl x509 -req -in client.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
  -out client.crt -days 3650 -sha256

echo "[OK] certs generated under ./certs"
