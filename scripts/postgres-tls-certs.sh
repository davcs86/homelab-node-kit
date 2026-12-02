#!/usr/bin/env bash
# Writes into DIR a CA made now, a server certificate for IN_CERT signed by it, a random password and tls.json, for
# the TLS end-to-end test in go/store/postgres; the caller starts PostgreSQL with them and names DIR.
set -euo pipefail

DIR="${1:?usage: postgres-tls-certs.sh <dir> <in-cert host> <not-in-cert host> <server host:port> <role>}"
IN_CERT="${2:?in-cert host}"
NOT_IN_CERT="${3:?not-in-cert host}"
SERVER="${4:?server host:port}"
ROLE="${5:?role}"

mkdir -p "$DIR"
cd "$DIR"
if [[ "$IN_CERT" =~ ^[0-9.]+$ ]]; then san="IP:${IN_CERT}"; else san="DNS:${IN_CERT}"; fi

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj "/CN=nodekit test CA" \
  -keyout ca-key.pem -out ca.pem 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=nodekit test server" \
  -keyout server-key.pem -out server.csr 2>/dev/null
printf 'subjectAltName=%s\nextendedKeyUsage=serverAuth\n' "$san" >server.ext
openssl x509 -req -in server.csr -CA ca.pem -CAkey ca-key.pem -CAcreateserial -days 2 -extfile server.ext \
  -out server.pem 2>/dev/null
# A pooler in front of the server gets its own certificate, for the same host, from the same CA.
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=nodekit test pooler" \
  -keyout pooler-key.pem -out pooler.csr 2>/dev/null
openssl x509 -req -in pooler.csr -CA ca.pem -CAkey ca-key.pem -CAcreateserial -days 2 -extfile server.ext \
  -out pooler.pem 2>/dev/null
chmod 600 server-key.pem pooler-key.pem ca-key.pem
rm -f server.csr pooler.csr server.ext ca.srl

head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n' >password
printf '{"server": "%s", "in_cert": "%s", "not_in_cert": "%s", "user": "%s", "password": "%s"}\n' \
  "$SERVER" "$IN_CERT" "$NOT_IN_CERT" "$ROLE" "$(cat password)" >tls.json
echo "$DIR"
