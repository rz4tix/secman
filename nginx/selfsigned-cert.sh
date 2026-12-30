#!/bin/sh
# Creates a self-signed certificate on first start. To use a real one, put it in
# tls/server.crt and tls/server.key at the project root and restart.
set -eu

dir=/etc/nginx/tls
if [ -f "$dir/server.crt" ] && [ -f "$dir/server.key" ]; then
    exit 0
fi

mkdir -p "$dir"
umask 077
openssl req -x509 -newkey rsa:2048 -nodes -days 397 \
    -subj "/CN=localhost" \
    -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" \
    -keyout "$dir/server.key" -out "$dir/server.crt"
echo "Created a self-signed certificate in tls/. Browsers will warn until you replace it."
