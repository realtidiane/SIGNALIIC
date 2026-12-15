#!/bin/sh
# Certificat auto-signé de démonstration. En production, monter un certificat valide dans /etc/nginx/certs.
set -eu
dir=/etc/nginx/certs
if [ ! -s "$dir/tls.crt" ]; then
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 365 \
    -keyout "$dir/tls.key" -out "$dir/tls.crt" -subj "/CN=localhost" \
    -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" 2>/dev/null
  chmod 600 "$dir/tls.key"
fi
