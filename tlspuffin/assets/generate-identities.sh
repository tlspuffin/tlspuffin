#!/bin/bash
# The identities of the signature schemes besides RSA and P-256 (`crate::identities`): for each, a
# private key (PKCS#8, PEM and DER), a self-signed certificate (PEM and DER) and the public key
# (SubjectPublicKeyInfo, DER). generate.sh makes the identities alice, bob, eve and random-ec,
# which the witnesses of the catalogue use: this script leaves them alone.
#
# OpenSSL 3.0 or later (the one of shell.nix): RSA-PSS, Ed25519, Ed448, the brainpool curves and
# SM2. Each certificate has its own subject, `CN=tlspuffin <name>`, is a CA (the trust anchor of
# its peer) and may sign (keyUsage digitalSignature). Its validity starts when the certificates of
# generate.sh start (2023-11-13): the harnesses run with a fixed clock (wolfSSL: 2025-03-18), which
# a certificate of a later date would not have started for.
#
# An existing private key is kept: only its certificate and public key are made again. The script
# also writes the public keys of the identities of generate.sh, read from their certificates
# (`<name>-spki.der`), without touching their other files.
#
# Usage: ./generate-identities.sh [name...]   (all of them without argument)

set -e

start=20231113164652Z
end=22970828164652Z

ca=$(mktemp -d)
trap 'rm -rf "$ca"' EXIT
cat >"$ca/ca.cnf" <<EOF
[ ca ]
default_ca = tlspuffin

[ tlspuffin ]
database = $ca/index.txt
new_certs_dir = $ca
serial = $ca/serial
policy = any
default_md = default
unique_subject = no
copy_extensions = none

[ any ]
commonName = supplied
countryName = optional

[ identity ]
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always
basicConstraints = critical,CA:TRUE
keyUsage = critical,digitalSignature,keyCertSign
EOF

serial=1
# name, certificate signing options, key generation options
identity() {
    local name="$1" sign="$2"
    shift 2
    [ -f "$name-key.pem" ] || openssl genpkey "$@" -out "$name-key.pem"
    : >"$ca/index.txt"
    printf '%02X\n' "$serial" >"$ca/serial"
    serial=$((serial + 1))
    openssl req -new -key "$name-key.pem" -subj "/CN=tlspuffin $name/C=SK" -out "$ca/$name.csr"
    # shellcheck disable=SC2086
    openssl ca -batch -notext -selfsign -preserveDN -config "$ca/ca.cnf" -extensions identity \
        -keyfile "$name-key.pem" -in "$ca/$name.csr" -startdate "$start" -enddate "$end" \
        $sign -out "$name.pem" 2>/dev/null
    openssl pkcs8 -topk8 -nocrypt -in "$name-key.pem" -outform DER -out "$name-key.der"
    openssl x509 -in "$name.pem" -outform DER -out "$name.der"
    openssl pkey -in "$name-key.pem" -pubout -outform DER -out "$name-spki.der"
}

# the public key of an identity of generate.sh, from its certificate
spki_of_existing() {
    openssl x509 -in "$1.pem" -noout -pubkey | openssl pkey -pubin -outform DER -out "$1-spki.der"
}

all=(alice bob eve random-ec rsa-pss ecdsa-p384 ecdsa-p521 ed25519 ed448 brainpool-p256 brainpool-p384 brainpool-p512 sm2)
for name in "${@:-${all[@]}}"; do
    case "$name" in
    alice | bob | eve | random-ec) spki_of_existing "$name" ;;
    # salt of the length of the hash, as TLS signs (RFC 9846 §4.3.3) and as BoringSSL requires
    rsa-pss) identity "$name" "-md sha256 -sigopt rsa_pss_saltlen:digest -sigopt rsa_mgf1_md:sha256" -algorithm RSA-PSS -pkeyopt rsa_keygen_bits:2048 ;;
    ecdsa-p384) identity "$name" "-md sha384" -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -pkeyopt ec_param_enc:named_curve ;;
    ecdsa-p521) identity "$name" "-md sha512" -algorithm EC -pkeyopt ec_paramgen_curve:P-521 -pkeyopt ec_param_enc:named_curve ;;
    ed25519) identity "$name" "" -algorithm ED25519 ;;
    ed448) identity "$name" "" -algorithm ED448 ;;
    brainpool-p256) identity "$name" "-md sha256" -algorithm EC -pkeyopt ec_paramgen_curve:brainpoolP256r1 -pkeyopt ec_param_enc:named_curve ;;
    brainpool-p384) identity "$name" "-md sha384" -algorithm EC -pkeyopt ec_paramgen_curve:brainpoolP384r1 -pkeyopt ec_param_enc:named_curve ;;
    brainpool-p512) identity "$name" "-md sha512" -algorithm EC -pkeyopt ec_paramgen_curve:brainpoolP512r1 -pkeyopt ec_param_enc:named_curve ;;
    # SM2 with SM3, without identifier: wolfSSL verifies the signature of a self-signed SM2
    # certificate with an empty one, as OpenSSL 3.0 signs it (wolfcrypt/src/asn.c, ParseCertRelative:
    # SM2k), and checks the signature of a trust anchor it receives; the identifier of GM/T 0009-2012
    # (RFC 8998 §3.3.3) is for the certificates an anchor signs. OpenSSL does not check the signature
    # of an anchor.
    sm2) identity "$name" "-md sm3" -algorithm SM2 ;;
    *)
        echo "unknown identity $name" >&2
        exit 1
        ;;
    esac
done
