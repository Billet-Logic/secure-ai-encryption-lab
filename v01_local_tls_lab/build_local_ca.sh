#!/usr/bin/env bash
# ==============================================================================
# v0.1 — Local Private Certificate Authority (CA) & Server TLS Cert Builder
# Works identically on macOS LibreSSL 3.3.6+ and Linux OpenSSL 3.x.
#
# Usage:
#   bash build_local_ca.sh [certs_dir] [server_cn] [server_san] [cert_prefix] [--rotate-ca]
#
# Examples:
#   bash build_local_ca.sh
#   bash build_local_ca.sh ./certs 198.51.100.20 "IP:198.51.100.20,DNS:encryption-lab.local" ct103-server
#   bash build_local_ca.sh ./certs 192.0.2.20 "IP:192.0.2.20,DNS:private-ai-node.local" ai-server
# ==============================================================================
set -euo pipefail

ROTATE_CA="false"
ARGS=()
for arg in "$@"; do
  if [ "$arg" = "--rotate-ca" ]; then
    ROTATE_CA="true"
  else
    ARGS+=("$arg")
  fi
done

CERTS_DIR="${ARGS[0]:-$(cd "$(dirname "$0")/.." && pwd)/certs}"
SERVER_CN="${ARGS[1]:-localhost}"
SERVER_SAN="${ARGS[2]:-DNS:localhost,IP:127.0.0.1}"
CERT_PREFIX="${ARGS[3]:-ai-server}"

mkdir -p "$CERTS_DIR"
chmod 700 "$CERTS_DIR"

CA_KEY="$CERTS_DIR/lab-root-ca.key"
CA_CRT="$CERTS_DIR/lab-root-ca.crt"
CA_SRL="$CERTS_DIR/lab-root-ca.srl"
SRV_KEY="$CERTS_DIR/${CERT_PREFIX}.key"
SRV_CSR="$CERTS_DIR/${CERT_PREFIX}.csr"
SRV_CRT="$CERTS_DIR/${CERT_PREFIX}.crt"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

CA_CNF="$TMP_DIR/ca.cnf"
SRV_CNF="$TMP_DIR/server.cnf"

cat > "$CA_CNF" <<'EOF'
[req]
default_bits = 4096
prompt = no
default_md = sha256
distinguished_name = dn
x509_extensions = v3_ca

[dn]
CN = Encryption-Lab-Local-Root-CA
O = Local Encryption Lab

[v3_ca]
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always,issuer
basicConstraints = critical, CA:true, pathlen:0
keyUsage = critical, digitalSignature, cRLSign, keyCertSign
EOF

cat > "$SRV_CNF" <<EOF
[req]
default_bits = 2048
prompt = no
default_md = sha256
distinguished_name = dn
req_extensions = v3_req

[dn]
CN = ${SERVER_CN}
O = Local Encryption Lab

[v3_req]
basicConstraints = critical, CA:false
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = ${SERVER_SAN}
EOF

echo "=== Local Private CA & TLS Certificate Builder ==="
echo "OpenSSL/LibreSSL : $(openssl version)"
echo "Output folder    : $CERTS_DIR"

if [ "$ROTATE_CA" = "true" ] || [ ! -f "$CA_KEY" ] || [ ! -f "$CA_CRT" ]; then
  echo "[1/3] Creating new Local Root CA (your private 'passport office')..."
  (umask 077 && openssl genrsa -out "$CA_KEY" 4096 2>/dev/null)
  openssl req -x509 -new -nodes \
    -key "$CA_KEY" \
    -sha256 -days 825 \
    -out "$CA_CRT" \
    -config "$CA_CNF"
  chmod 600 "$CA_KEY"
  chmod 644 "$CA_CRT"
else
  echo "[1/3] Reusing existing Local Root CA at $CA_CRT (pass --rotate-ca to regenerate)"
fi

echo "[2/3] Minting server certificate for CN=${SERVER_CN} (SAN: ${SERVER_SAN})..."
(umask 077 && openssl genrsa -out "$SRV_KEY" 2048 2>/dev/null)
openssl req -new \
  -key "$SRV_KEY" \
  -out "$SRV_CSR" \
  -config "$SRV_CNF"

openssl x509 -req \
  -in "$SRV_CSR" \
  -CA "$CA_CRT" \
  -CAkey "$CA_KEY" \
  -CAcreateserial \
  -CAserial "$CA_SRL" \
  -out "$SRV_CRT" \
  -days 365 \
  -sha256 \
  -extfile "$SRV_CNF" \
  -extensions v3_req 2>/dev/null

chmod 600 "$SRV_KEY"
chmod 644 "$SRV_CRT"
rm -f "$SRV_CSR"

echo "[3/3] Verifying certificate chain against Local Root CA..."
openssl verify -CAfile "$CA_CRT" "$SRV_CRT"

echo ""
echo "--- Plain-English Certificate Summary ---"
echo "Root CA (share public .crt only; keep .key secret!): $CA_CRT"
echo "Server Cert : $SRV_CRT"
echo "Server Key  : $SRV_KEY (permissions: 600 owner-only)"
openssl x509 -in "$SRV_CRT" -noout -subject -issuer -dates -fingerprint -sha256
echo "SANs        : $SERVER_SAN"
