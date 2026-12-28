#!/usr/bin/env bash
# Make a private CA plus certificates for mnz-ingest (server) and agents
# (clients), with the openssl command-line tool. FOR TESTS AND PILOTS: a real
# deployment keeps the CA key offline / in an HSM and automates renewal.
#
#   ./dev-certs.sh DIR ca                          # CA (10 years)
#   ./dev-certs.sh DIR server NAME [FILE]          # server cert for DNS NAME, FILE.pem (default server; 90 days)
#   ./dev-certs.sh DIR peer NAME FILE              # client cert for DNS NAME, FILE.pem: a log server's
#                                                  #   own, for its standby (90 days)
#   ./dev-certs.sh DIR client TENANT HOST          # client cert for HOST.TENANT.mnz (1 day)
#   ./dev-certs.sh DIR intermediate                # issuing CA for mnz-ingest (1 year, .mnz only)
#   ./dev-certs.sh DIR crl                         # (re)issue DIR/crl.pem (valid 7 days)
#   ./dev-certs.sh DIR revoke HOST                 # revoke DIR/HOST.pem, reissue DIR/crl.pem
#
# Client certificates live one day, as ARCHITECTURE.md asks ("24h certs"):
# a stolen certificate stops working by itself. Renew daily. To cut one off
# sooner, revoke it: mnz-ingest --crl DIR/crl.pem picks up the new CRL within
# seconds and drops the certificate's open connections. Reissue the CRL
# before it expires (7 days): mnz-ingest refuses everyone on a stale CRL.
#
# Or let mnz-ingest issue and renew client certificates itself: make an
# intermediate CA here, where the CA key is, and give DIR/issuer.pem and
# DIR/issuer-key.pem to mnz-ingest (--issuer-cert, --issuer-key). It can
# sign certificates only for names under .mnz, one level deep. Hosts then
# join with `mnz-agent join` and a token from `mnz-ledger join-token`.
set -euo pipefail
umask 077
D=$1; shift
mkdir -p "$D"
key() { openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$1" 2>/dev/null; }
# minimal `openssl ca` database, only for revocation and CRLs
cadb() {
  [ -f "$D/index.txt" ] || : > "$D/index.txt"
  [ -f "$D/crlnumber" ] || echo 1000 > "$D/crlnumber"
  printf '[ca]\ndefault_ca=d\n[d]\ndatabase=%s/index.txt\ncrlnumber=%s/crlnumber\ndefault_md=sha256\ndefault_crl_days=7\n' "$D" "$D" > "$D/ca.cnf"
}
gencrl() {  # write to a temp file and rename: mnz-ingest never sees half a CRL
  cadb
  openssl ca -config "$D/ca.cnf" -keyfile "$D/ca-key.pem" -cert "$D/ca.pem" -gencrl -out "$D/crl.tmp" 2>/dev/null
  chmod 644 "$D/crl.tmp"; mv "$D/crl.tmp" "$D/crl.pem"
}
case "${1:-}" in
  ca)
    key "$D/ca-key.pem"
    openssl req -x509 -new -key "$D/ca-key.pem" -sha256 -days 3650 -subj "/CN=MNZ-1996 ingest CA" \
      -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" \
      -out "$D/ca.pem"
    chmod 644 "$D/ca.pem" ;;
  server|peer)
    name=$2
    if [ "$1" = server ]; then f=${3:-server}; use=serverAuth; else f=${3:?peer NAME FILE}; use=clientAuth; fi
    [[ "$f" =~ ^[a-z0-9][a-z0-9-]*$ ]] || { echo "FILE must be a lowercase name, without .pem" >&2; exit 2; }
    key "$D/$f-key.pem"
    openssl req -new -key "$D/$f-key.pem" -subj "/CN=$name" -out "$D/$f.csr"
    openssl x509 -req -in "$D/$f.csr" -CA "$D/ca.pem" -CAkey "$D/ca-key.pem" -CAcreateserial \
      -days 90 -sha256 -out "$D/$f.pem" -extfile <(printf 'subjectAltName=DNS:%s\nextendedKeyUsage=%s\nbasicConstraints=CA:FALSE\n' "$name" "$use") 2>/dev/null
    rm -f "$D/$f.csr"; chmod 644 "$D/$f.pem" ;;
  client)
    tenant=$2; host=$3; n="$host.$tenant.mnz"
    [[ "$tenant" =~ ^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$ && "$host" =~ ^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$ ]] \
      || { echo "tenant and host must be lowercase DNS labels" >&2; exit 2; }
    key "$D/$host-key.pem"
    openssl req -new -key "$D/$host-key.pem" -subj "/CN=$n" -out "$D/$host.csr"
    openssl x509 -req -in "$D/$host.csr" -CA "$D/ca.pem" -CAkey "$D/ca-key.pem" -CAcreateserial \
      -days 1 -sha256 -out "$D/$host.pem" -extfile <(printf 'subjectAltName=DNS:%s\nextendedKeyUsage=clientAuth\nbasicConstraints=CA:FALSE\n' "$n") 2>/dev/null
    rm -f "$D/$host.csr"; chmod 644 "$D/$host.pem" ;;
  intermediate)
    key "$D/issuer-key.pem"
    openssl req -new -key "$D/issuer-key.pem" -subj "/CN=MNZ-1996 issuing CA" -out "$D/issuer.csr"
    openssl x509 -req -in "$D/issuer.csr" -CA "$D/ca.pem" -CAkey "$D/ca-key.pem" -CAcreateserial \
      -days 365 -sha256 -out "$D/issuer.pem" -extfile <(printf 'basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\nnameConstraints=critical,permitted;DNS:mnz\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n') 2>/dev/null
    rm -f "$D/issuer.csr"; chmod 644 "$D/issuer.pem" ;;
  crl)
    gencrl ;;
  revoke)
    host=$2; [ -f "$D/$host.pem" ] || { echo "no certificate $D/$host.pem" >&2; exit 2; }
    cadb
    openssl ca -config "$D/ca.cnf" -keyfile "$D/ca-key.pem" -cert "$D/ca.pem" \
      -revoke "$D/$host.pem" -crl_reason keyCompromise 2>/dev/null
    gencrl
    echo "revoked $(openssl x509 -in "$D/$host.pem" -noout -serial); $D/crl.pem reissued" ;;
  *) sed -n '2,25p' "$0"; exit 2 ;;
esac
