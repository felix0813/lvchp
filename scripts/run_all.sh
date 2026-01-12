#!/usr/bin/env bash
set -euo pipefail

PORT_TLS12=44330
PORT_TLS13=44331
PORT_LVCHP=44440

ROUNDS_FULL=50
ROUNDS_RESUME=200

mkdir -p out

echo "=== TLS 1.2 full ==="
./bin/tls_server --port $PORT_TLS12 --ver 12 --cert certs/server.crt --key certs/server.key --ca certs/ca.crt --no-resume &
S1=$!
sleep 0.2
./bin/tls_client --host 127.0.0.1 --port $PORT_TLS12 --ver 12 --ca certs/ca.crt --rounds $ROUNDS_FULL --no-resume --csv out/tls12_full.csv
kill $S1

echo "=== TLS 1.3 full ==="
./bin/tls_server --port $PORT_TLS13 --ver 13 --cert certs/server.crt --key certs/server.key --ca certs/ca.crt --no-resume &
S2=$!
sleep 0.2
./bin/tls_client --host 127.0.0.1 --port $PORT_TLS13 --ver 13 --ca certs/ca.crt --rounds $ROUNDS_FULL --no-resume --csv out/tls13_full.csv
kill $S2

echo "=== TLS 1.2 resume ==="
./bin/tls_server --port $PORT_TLS12 --ver 12 --cert certs/server.crt --key certs/server.key --ca certs/ca.crt &
S3=$!
sleep 0.2
./bin/tls_client --host 127.0.0.1 --port $PORT_TLS12 --ver 12 --ca certs/ca.crt --rounds $ROUNDS_RESUME --resume --csv out/tls12_resume.csv
kill $S3

echo "=== TLS 1.3 resume ==="
./bin/tls_server --port $PORT_TLS13 --ver 13 --cert certs/server.crt --key certs/server.key --ca certs/ca.crt &
S4=$!
sleep 0.2
./bin/tls_client --host 127.0.0.1 --port $PORT_TLS13 --ver 13 --ca certs/ca.crt --rounds $ROUNDS_RESUME --resume --csv out/tls13_resume.csv
kill $S4

echo "=== LVCHP full (FH) ==="
rm -f out/lvchp_client.cache out/lvchp_server.cache
./bin/lvchp_server --port $PORT_LVCHP --cert certs/server.crt --key certs/server.key --ca certs/ca.crt --cache out/lvchp_server.cache &
S5=$!
sleep 0.2
./bin/lvchp_client --host 127.0.0.1 --port $PORT_LVCHP --ca certs/ca.crt --mode fh --rounds $ROUNDS_FULL --cache out/lvchp_client.cache --csv out/lvchp_fh.csv
kill $S5

echo "=== LVCHP cached (CH) ==="
./bin/lvchp_server --port $PORT_LVCHP --cert certs/server.crt --key certs/server.key --ca certs/ca.crt --cache out/lvchp_server.cache &
S6=$!
sleep 0.2
./bin/lvchp_client --host 127.0.0.1 --port $PORT_LVCHP --ca certs/ca.crt --mode ch --rounds $ROUNDS_RESUME --cache out/lvchp_client.cache --csv out/lvchp_ch.csv
kill $S6

echo "[DONE] CSV outputs under ./out/"
ls -1 out/*.csv
