#!/bin/bash
# The PKI of the identities with a chain (`crate::identities`, `docs/docs/developer/identities.md`):
# two roots, intermediates and leaves, each certificate signed by its issuer. For each: a private key
# (PKCS#8, PEM and DER), the certificate (PEM and DER) and the public key (SubjectPublicKeyInfo,
# DER). The identities of ../generate.sh and ../generate-identities.sh are left alone.
#
# Every certificate has its own subject (`CN=tlspuffin <name>`), a subjectKeyIdentifier and an
# authorityKeyIdentifier (the key identifier of its issuer, its own for a root): a library finds the
# issuer by either. Validity: from 2023-11-13, when the certificates of ../generate.sh start, to 2297, but
# `server-expired`, which ends on 2024-11-13: the harnesses verify certificates at the fixed time
# 2025-03-18 14:46:13 UTC (`tls.h`), when it has expired. The leaves name `server.tlspuffin.test`
# (DNS); `server-a` also `*.wild.tlspuffin.test`, 127.0.0.1 and ::1; `client-a` the e-mail
# `client@tlspuffin.test`; `server-cn-only` has no subjectAltName, its subject's CN is the DNS name.
#
# The chains (issuer first), and what RFC 5280 §6 says of them:
#   root-a  RSA-2048, anchor
#   ├── intermediate-a  P-256, CA, pathLenConstraint 0
#   │   ├── server-a, client-a, server-cn-only  RSA-2048, valid
#   │   ├── server-expired  RSA-2048, expired at the fixed time (§6.1.3 (a)(2))
#   │   ├── intermediate-under-a  P-256, CA: one CA too many below intermediate-a
#   │   │   └── server-under-path-len  RSA-2048, invalid (§6.1.4 (l))
#   │   └── intermediate-self-issued  P-256, CA, self-issued (the subject of intermediate-a, its
#   │       own key): no count against the pathLenConstraint of 0 (§4.2.1.9, §6.1.4 (l))
#   ├── intermediate-b  P-256, CA without pathLenConstraint
#   │   └── intermediate-c  P-256, CA
#   │       ├── server-deep  RSA-2048, valid, a chain of three certificates below the anchor
#   │       └── server-ec  P-256, valid (an EC credential with its own chain)
#   ├── intermediate-not-ca  P-256, basicConstraints cA FALSE, no keyUsage (keyCertSign would
#   │   need cA, §4.2.1.3: one rule broken, not two)
#   │   └── server-under-not-ca  RSA-2048, invalid (§6.1.4 (k))
#   └── intermediate-no-cert-sign  P-256, CA, keyUsage without keyCertSign
#       └── server-under-no-cert-sign  RSA-2048, invalid (§6.1.4 (n))
#   root-b  P-256, anchor
#   └── server-b  RSA-2048, valid
#
# The private keys are those of the tests: they are published with the certificates, for tlspuffin
# to sign with them; nothing else may trust these certificates.
#
# An existing private key is kept: only the certificates and public keys are made again (a new
# signature of an ECDSA issuer differs; the RSA ones do not).
#
# Usage: ./generate.sh   (OpenSSL 3.0 or later, the one of shell.nix)

set -e
cd "$(dirname "$0")"

start=20231113164652Z
end=22970828164652Z
expired=20241113164652Z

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
default_md = sha256
unique_subject = no
copy_extensions = none

[ any ]
commonName = supplied
countryName = optional

[ root ]
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always
basicConstraints = critical,CA:TRUE
keyUsage = critical,digitalSignature,keyCertSign

[ ca_path_len_0 ]
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always
basicConstraints = critical,CA:TRUE,pathlen:0
keyUsage = critical,digitalSignature,keyCertSign

[ ca_any ]
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always
basicConstraints = critical,CA:TRUE
keyUsage = critical,digitalSignature,keyCertSign

[ not_ca ]
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always
basicConstraints = critical,CA:FALSE

[ ca_no_cert_sign ]
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always
basicConstraints = critical,CA:TRUE
keyUsage = critical,digitalSignature

[ server ]
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature,keyEncipherment
extendedKeyUsage = serverAuth,clientAuth
subjectAltName = DNS:server.tlspuffin.test

[ server_a ]
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature,keyEncipherment
extendedKeyUsage = serverAuth,clientAuth
subjectAltName = DNS:server.tlspuffin.test,DNS:*.wild.tlspuffin.test,IP:127.0.0.1,IP:::1

[ client_a ]
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature,keyEncipherment
extendedKeyUsage = serverAuth,clientAuth
subjectAltName = email:client@tlspuffin.test,DNS:client.tlspuffin.test

[ server_ec ]
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = serverAuth,clientAuth
subjectAltName = DNS:server.tlspuffin.test

[ cn_only ]
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature,keyEncipherment
extendedKeyUsage = serverAuth,clientAuth
EOF

serial=1
# name, key kind (rsa or p256), extensions, issuer ("" for a root), end date, subject (default:
# CN=tlspuffin <name>)
certificate() {
    local name="$1" kind="$2" extensions="$3" issuer="$4" until="$5"
    local subject="${6:-/CN=tlspuffin $name/C=SK}"
    if [ ! -f "$name-key.pem" ]; then
        case "$kind" in
        rsa) openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$name-key.pem" ;;
        p256) openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -pkeyopt ec_param_enc:named_curve -out "$name-key.pem" ;;
        esac
    fi
    : >"$ca/index.txt"
    printf '%02X\n' "$serial" >"$ca/serial"
    serial=$((serial + 1))
    openssl req -new -key "$name-key.pem" -subj "$subject" -out "$ca/$name.csr"
    if [ -z "$issuer" ]; then
        openssl ca -batch -notext -selfsign -preserveDN -config "$ca/ca.cnf" -extensions "$extensions" \
            -keyfile "$name-key.pem" -in "$ca/$name.csr" -startdate "$start" -enddate "$until" \
            -out "$name.pem" 2>/dev/null
    else
        openssl ca -batch -notext -preserveDN -config "$ca/ca.cnf" -extensions "$extensions" \
            -cert "$issuer.pem" -keyfile "$issuer-key.pem" -in "$ca/$name.csr" \
            -startdate "$start" -enddate "$until" -out "$name.pem" 2>/dev/null
    fi
    openssl pkcs8 -topk8 -nocrypt -in "$name-key.pem" -outform DER -out "$name-key.der"
    openssl x509 -in "$name.pem" -outform DER -out "$name.der"
    openssl pkey -in "$name-key.pem" -pubout -outform DER -out "$name-spki.der"
}

# issuers before what they issue
certificate root-a rsa root "" "$end"
certificate intermediate-a p256 ca_path_len_0 root-a "$end"
certificate server-a rsa server_a intermediate-a "$end"
certificate client-a rsa client_a intermediate-a "$end"
certificate server-cn-only rsa cn_only intermediate-a "$end" "/CN=server.tlspuffin.test/C=SK"
certificate server-expired rsa server intermediate-a "$expired"
certificate intermediate-under-a p256 ca_any intermediate-a "$end"
certificate server-under-path-len rsa server intermediate-under-a "$end"
certificate intermediate-b p256 ca_any root-a "$end"
certificate intermediate-c p256 ca_any intermediate-b "$end"
certificate server-deep rsa server intermediate-c "$end"
certificate intermediate-not-ca p256 not_ca root-a "$end"
certificate server-under-not-ca rsa server intermediate-not-ca "$end"
certificate intermediate-no-cert-sign p256 ca_no_cert_sign root-a "$end"
certificate server-under-no-cert-sign rsa server intermediate-no-cert-sign "$end"
certificate root-b p256 root "" "$end"
certificate server-b rsa server root-b "$end"
certificate server-ec p256 server_ec intermediate-c "$end"
certificate intermediate-self-issued p256 ca_any intermediate-a "$end" "/CN=tlspuffin intermediate-a/C=SK"
