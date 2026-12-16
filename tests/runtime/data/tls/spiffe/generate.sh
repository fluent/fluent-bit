#!/bin/sh
#
# Regenerate the SPIFFE Filesystem Delivery test folders. Requires OpenSSL 3.
#
#   server/     spiffe://example.org/server, federated with other.org
#   client/     spiffe://example.org/client
#   federated/  spiffe://other.org/client, federated with example.org
#   untrusted/  spiffe://rogue.org/client, a trust domain the server ignores
#   pathless/   spiffe://example.org, an ID with no path
#   signing/    spiffe://example.org/client on a signing (CA) certificate
#   rotated/    a second credential for spiffe://example.org/server which has
#               the same size as the one in server/
#
# Each credential bundle is a PKCS#8 private key followed by the leaf and the
# intermediate certificate. Each trust bundle holds the root of a trust domain.
#
set -e

OPENSSL=${OPENSSL:-openssl}
DAYS=36500
CRED=credential-bundle.private-key.x509.pem
BUNDLE=spiffe-trust-bundle.x509.pem

cd "$(dirname "$0")"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

new_key() {
    $OPENSSL genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$1" 2>/dev/null
}

# new_ca <trust domain>
new_ca() {
    td=$1
    cat > "$work/ca.cnf" <<CNF
[ext]
basicConstraints = critical, CA:TRUE
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
CNF
    new_key "$work/$td.root.key"
    $OPENSSL req -new -x509 -key "$work/$td.root.key" -days $DAYS \
        -subj "/O=$td/CN=$td root" -extensions ext -config "$work/ca.cnf" \
        -out "$work/$td.root.pem" 2>/dev/null

    new_key "$work/$td.int.key"
    $OPENSSL req -new -key "$work/$td.int.key" -subj "/O=$td/CN=$td intermediate" \
        -out "$work/$td.int.csr" 2>/dev/null
    $OPENSSL x509 -req -in "$work/$td.int.csr" -CA "$work/$td.root.pem" \
        -CAkey "$work/$td.root.key" -CAcreateserial -days $DAYS \
        -extfile "$work/ca.cnf" -extensions ext -out "$work/$td.int.pem" 2>/dev/null
}

# new_credential <trust domain> <path> <output file> [signing]
#
# An empty path gives an ID with no path. 'signing' gives a certificate which
# has the CA flag and the keyCertSign usage, as a signing certificate does.
# Neither is an X.509-SVID a peer can authenticate with.
new_credential() {
    td=$1
    id="spiffe://$td"
    if [ -n "$2" ]; then
        id="$id/$2"
    fi
    constraints="CA:FALSE"
    usage="digitalSignature"
    if [ "$4" = "signing" ]; then
        constraints="CA:TRUE"
        usage="digitalSignature, keyCertSign"
    fi
    cat > "$work/leaf.cnf" <<CNF
[ext]
basicConstraints = critical, $constraints
keyUsage = critical, $usage
extendedKeyUsage = serverAuth, clientAuth
subjectAltName = critical, URI:$id
CNF
    new_key "$work/leaf.key"
    $OPENSSL req -new -key "$work/leaf.key" -subj "/O=SPIFFE" \
        -out "$work/leaf.csr" 2>/dev/null
    $OPENSSL x509 -req -in "$work/leaf.csr" -CA "$work/$td.int.pem" \
        -CAkey "$work/$td.int.key" -CAcreateserial -days $DAYS \
        -extfile "$work/leaf.cnf" -extensions ext -out "$work/leaf.pem" 2>/dev/null
    cat "$work/leaf.key" "$work/leaf.pem" "$work/$td.int.pem" > "$3"
}

for td in example.org other.org rogue.org; do
    new_ca $td
done

rm -rf server client federated untrusted pathless signing rotated
mkdir server client federated untrusted pathless signing rotated

new_credential example.org server server/$CRED
cp "$work/example.org.root.pem" server/example.org.$BUNDLE
cp "$work/other.org.root.pem" server/other.org.$BUNDLE

new_credential example.org client client/$CRED
cp "$work/example.org.root.pem" client/example.org.$BUNDLE

new_credential other.org client federated/$CRED
cp "$work/other.org.root.pem" federated/other.org.$BUNDLE
cp "$work/example.org.root.pem" federated/example.org.$BUNDLE

new_credential rogue.org client untrusted/$CRED
cp "$work/rogue.org.root.pem" untrusted/rogue.org.$BUNDLE
cp "$work/example.org.root.pem" untrusted/example.org.$BUNDLE

new_credential example.org "" pathless/$CRED
cp "$work/example.org.root.pem" pathless/example.org.$BUNDLE

new_credential example.org client signing/$CRED signing
cp "$work/example.org.root.pem" signing/example.org.$BUNDLE

# Same size as the server credential: a rotation that stat(2) cannot see
size=$(wc -c < server/$CRED)
while :; do
    new_credential example.org server rotated/$CRED
    if [ "$(wc -c < rotated/$CRED)" -eq "$size" ]; then
        break
    fi
done
