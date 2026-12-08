#!/usr/bin/env bash
# ==============================================================================
# v0.1 — Plain-English TLS Certificate & Cipher Inspector (Read-Only)
# Usage:
#   bash verify_tls.sh <host> [port] [ca_cert_path]
# Examples:
#   bash verify_tls.sh example.com 443
#   bash verify_tls.sh 192.0.2.20 8443 ./certs/lab-root-ca.crt
# ==============================================================================
set -euo pipefail

HOST="${1:-example.com}"
PORT="${2:-443}"
CA_FILE="${3:-}"

echo "=== TLS Certificate & Encryption Check: ${HOST}:${PORT} ==="

CA_ARGS=()
CURL_CA_ARGS=()
if [ -n "$CA_FILE" ]; then
  if [ ! -f "$CA_FILE" ]; then
    echo "[!] CA certificate not found: $CA_FILE"
    exit 1
  fi
  CA_ARGS=(-CAfile "$CA_FILE")
  CURL_CA_ARGS=(--cacert "$CA_FILE")
  echo "Trust anchor : Custom Local CA ($CA_FILE)"
else
  echo "Trust anchor : System default trust store"
fi

echo ""
echo "--- 1. Handshake Protocol, Cipher & Verification ---"
HANDSHAKE="$(echo | openssl s_client -connect "${HOST}:${PORT}" -servername "$HOST" ${CA_ARGS[@]+"${CA_ARGS[@]}"} 2>&1 || true)"
echo "$HANDSHAKE" | grep -E "Protocol|Cipher|Verify return code" | head -n 6 || true

echo ""
echo "--- 2. Certificate Identity & Expiry ---"
echo "$HANDSHAKE" | openssl x509 -noout -subject -issuer -dates -fingerprint -sha256 2>/dev/null || \
  echo "[!] Could not parse server certificate (host unreachable or non-TLS port)."

echo ""
echo "--- 3. HTTPS Reachability Check (curl) ---"
if curl -sSI --max-time 5 ${CURL_CA_ARGS[@]+"${CURL_CA_ARGS[@]}"} "https://${HOST}:${PORT}/" >/dev/null 2>&1; then
  STATUS_LINE="$(curl -sSI --max-time 5 ${CURL_CA_ARGS[@]+"${CURL_CA_ARGS[@]}"} "https://${HOST}:${PORT}/" | head -n 1 | tr -d '\r')"
  echo "HTTPS Verified : PASS ($STATUS_LINE)"
else
  echo "HTTPS Verified : Check failed (certificate untrusted, auth required, or port unreachable)"
fi
