#!/usr/bin/env bash
set -euo pipefail

PORT_TLS12=44330
PORT_TLS13=44331
PORT_LVCHP=44440
PORT_RTLS=44550

ROUNDS_FULL=50
ROUNDS_RESUME=200

ROLE=all
HOST=127.0.0.1
BIND=0.0.0.0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --role) ROLE="$2"; shift 2 ;;
    --host) HOST="$2"; shift 2 ;;
    --bind) BIND="$2"; shift 2 ;;
    *) echo "Unknown arg: $1" >&2; exit 1 ;;
  esac
done

wait_for_port() {
  local host="$1"
  local port="$2"
  local timeout="${3:-10}"
  local i
  for ((i=0; i<timeout*10; i++)); do
    if (echo >"/dev/tcp/$host/$port") >/dev/null 2>&1; then
      return 0
    fi
    sleep 0.1
  done
  echo "Timed out waiting for $host:$port" >&2
  return 1
}

run_all_local() {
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

  echo "=== rTLS full (RFH) ==="
  rm -f out/rtls_client.cache out/rtls_server.cache
  ./bin/rtls_server --port $PORT_RTLS --cert certs/server.crt --key certs/server.key --ca certs/ca.crt --cache out/rtls_server.cache &
  S7=$!
  sleep 0.2
  ./bin/rtls_client --host 127.0.0.1 --port $PORT_RTLS --ca certs/ca.crt --mode fh --rounds $ROUNDS_FULL --cache out/rtls_client.cache --csv out/rtls_fh.csv
  kill $S7

  echo "=== rTLS cached (RCH) ==="
  ./bin/rtls_server --port $PORT_RTLS --cert certs/server.crt --key certs/server.key --ca certs/ca.crt --cache out/rtls_server.cache &
  S8=$!
  sleep 0.2
  ./bin/rtls_client --host 127.0.0.1 --port $PORT_RTLS --ca certs/ca.crt --mode ch --rounds $ROUNDS_RESUME --cache out/rtls_client.cache --csv out/rtls_ch.csv
  kill $S8

  echo "[DONE] CSV outputs under ./out/"
  ls -1 out/*.csv
}

run_server() {
  mkdir -p out

  echo "=== TLS 1.2 full (server) ==="
  ./bin/tls_server --bind "$BIND" --port $PORT_TLS12 --ver 12 --cert certs/server.crt --key certs/server.key --ca certs/ca.crt --no-resume --max-conns $ROUNDS_FULL

  echo "=== TLS 1.3 full (server) ==="
  ./bin/tls_server --bind "$BIND" --port $PORT_TLS13 --ver 13 --cert certs/server.crt --key certs/server.key --ca certs/ca.crt --no-resume --max-conns $ROUNDS_FULL

  echo "=== TLS 1.2 resume (server) ==="
  ./bin/tls_server --bind "$BIND" --port $PORT_TLS12 --ver 12 --cert certs/server.crt --key certs/server.key --ca certs/ca.crt --max-conns $ROUNDS_RESUME

  echo "=== TLS 1.3 resume (server) ==="
  ./bin/tls_server --bind "$BIND" --port $PORT_TLS13 --ver 13 --cert certs/server.crt --key certs/server.key --ca certs/ca.crt --max-conns $ROUNDS_RESUME

  echo "=== LVCHP full (FH) (server) ==="
  rm -f out/lvchp_server.cache
  ./bin/lvchp_server --bind "$BIND" --port $PORT_LVCHP --cert certs/server.crt --key certs/server.key --ca certs/ca.crt --cache out/lvchp_server.cache --max-conns $ROUNDS_FULL

  echo "=== LVCHP cached (CH) (server) ==="
  ./bin/lvchp_server --bind "$BIND" --port $PORT_LVCHP --cert certs/server.crt --key certs/server.key --ca certs/ca.crt --cache out/lvchp_server.cache --max-conns $ROUNDS_RESUME

  echo "=== rTLS full (RFH) (server) ==="
  rm -f out/rtls_server.cache
  ./bin/rtls_server --bind "$BIND" --port $PORT_RTLS --cert certs/server.crt --key certs/server.key --ca certs/ca.crt --cache out/rtls_server.cache --max-conns $ROUNDS_FULL

  echo "=== rTLS cached (RCH) (server) ==="
  ./bin/rtls_server --bind "$BIND" --port $PORT_RTLS --cert certs/server.crt --key certs/server.key --ca certs/ca.crt --cache out/rtls_server.cache --max-conns $ROUNDS_RESUME
}

run_client() {
  mkdir -p out

  echo "=== TLS 1.2 full (client) ==="
  wait_for_port "$HOST" "$PORT_TLS12"
  ./bin/tls_client --host "$HOST" --port $PORT_TLS12 --ver 12 --ca certs/ca.crt --rounds $ROUNDS_FULL --no-resume --csv out/tls12_full.csv

  echo "=== TLS 1.3 full (client) ==="
  wait_for_port "$HOST" "$PORT_TLS13"
  ./bin/tls_client --host "$HOST" --port $PORT_TLS13 --ver 13 --ca certs/ca.crt --rounds $ROUNDS_FULL --no-resume --csv out/tls13_full.csv

  echo "=== TLS 1.2 resume (client) ==="
  wait_for_port "$HOST" "$PORT_TLS12"
  ./bin/tls_client --host "$HOST" --port $PORT_TLS12 --ver 12 --ca certs/ca.crt --rounds $ROUNDS_RESUME --resume --csv out/tls12_resume.csv

  echo "=== TLS 1.3 resume (client) ==="
  wait_for_port "$HOST" "$PORT_TLS13"
  ./bin/tls_client --host "$HOST" --port $PORT_TLS13 --ver 13 --ca certs/ca.crt --rounds $ROUNDS_RESUME --resume --csv out/tls13_resume.csv

  echo "=== LVCHP full (FH) (client) ==="
  rm -f out/lvchp_client.cache
  wait_for_port "$HOST" "$PORT_LVCHP"
  ./bin/lvchp_client --host "$HOST" --port $PORT_LVCHP --ca certs/ca.crt --mode fh --rounds $ROUNDS_FULL --cache out/lvchp_client.cache --csv out/lvchp_fh.csv

  echo "=== LVCHP cached (CH) (client) ==="
  wait_for_port "$HOST" "$PORT_LVCHP"
  ./bin/lvchp_client --host "$HOST" --port $PORT_LVCHP --ca certs/ca.crt --mode ch --rounds $ROUNDS_RESUME --cache out/lvchp_client.cache --csv out/lvchp_ch.csv

  echo "=== rTLS full (RFH) (client) ==="
  rm -f out/rtls_client.cache
  wait_for_port "$HOST" "$PORT_RTLS"
  ./bin/rtls_client --host "$HOST" --port $PORT_RTLS --ca certs/ca.crt --mode fh --rounds $ROUNDS_FULL --cache out/rtls_client.cache --csv out/rtls_fh.csv

  echo "=== rTLS cached (RCH) (client) ==="
  wait_for_port "$HOST" "$PORT_RTLS"
  ./bin/rtls_client --host "$HOST" --port $PORT_RTLS --ca certs/ca.crt --mode ch --rounds $ROUNDS_RESUME --cache out/rtls_client.cache --csv out/rtls_ch.csv

  echo "[DONE] CSV outputs under ./out/"
  ls -1 out/*.csv
}

case "$ROLE" in
  all) run_all_local ;;
  server) run_server ;;
  client) run_client ;;
  *) echo "Invalid --role (use all|server|client)" >&2; exit 1 ;;
esac
