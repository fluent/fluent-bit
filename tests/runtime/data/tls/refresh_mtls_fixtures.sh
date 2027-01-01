#!/bin/sh
#
# Makes the certificates of the mTLS and CRL tests again. Run it when they are
# about to end, then commit the four files it writes next to itself:
#
#   ca_certificate.pem              a new CA; its key is not kept
#   client_certificate.pem          for client_private_key.pem
#   client_certificate_revoked.pem  for client_private_key_revoked.pem
#   crl.pem                         revokes client_certificate_revoked.pem
#
# The two client keys are used as they are.
#
# usage: refresh_mtls_fixtures.sh [days]    (default: 3650)

set -eu

days=${1:-3650}
case $days in
    ''|0*|*[!0-9]*)
        echo "usage: $0 [days]" >&2
        exit 2
        ;;
esac

tls=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
trap 'exit 1' HUP INT TERM
cd "$work"

cat > pki.cnf <<'END'
[req]
distinguished_name = dn
prompt = no

[dn]
CN = NMX-mTLS-CA

[v3_ca]
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
basicConstraints = critical,CA:TRUE

[v3_client]
keyUsage = critical,digitalSignature,keyEncipherment
extendedKeyUsage = serverAuth,clientAuth
basicConstraints = CA:FALSE
subjectAltName = DNS:swx-proton04,DNS:localhost,IP:127.0.0.1,IP:::1,IP:0.0.0.0
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid

[ca]
default_ca = crl_ca

[crl_ca]
database = index.txt
crlnumber = crlnumber
default_md = sha256
END

openssl req -x509 -newkey rsa:4096 -nodes -sha256 -days "$days" \
    -config pki.cnf -extensions v3_ca -subj "/CN=NMX-mTLS-CA" \
    -keyout ca.key -out ca_certificate.pem

for suffix in "" _revoked; do
    openssl req -new -config pki.cnf -subj "/CN=swx-proton04" \
        -key "$tls/client_private_key$suffix.pem" -out client.csr
    openssl x509 -req -in client.csr -CA ca_certificate.pem -CAkey ca.key \
        -CAcreateserial -sha256 -days "$days" -extfile pki.cnf \
        -extensions v3_client -out "client_certificate$suffix.pem"
done

: > index.txt
echo 01 > crlnumber
openssl ca -config pki.cnf -cert ca_certificate.pem -keyfile ca.key \
    -revoke client_certificate_revoked.pem
openssl ca -config pki.cnf -cert ca_certificate.pem -keyfile ca.key \
    -gencrl -crldays "$days" -out crl.pem

# Check the new files before they replace the old ones.
verify()
{
    openssl verify -CAfile ca_certificate.pem -CRLfile crl.pem -crl_check \
        "$1" 2>&1 || true
}

if ! verify client_certificate.pem | grep -q ': OK$'; then
    echo "client_certificate.pem does not verify, nothing was changed" >&2
    exit 1
fi
if ! verify client_certificate_revoked.pem | grep -q 'certificate revoked'; then
    echo "client_certificate_revoked.pem is not revoked, nothing was changed" >&2
    exit 1
fi

for name in ca_certificate client_certificate client_certificate_revoked crl; do
    cat "$name.pem" > "$tls/$name.pem"
done

openssl x509 -in "$tls/ca_certificate.pem" -noout -enddate
