use_languages(C)

# A git checkout of LibreSSL portable (libressl:upstream) has OpenBSD's sources only after its
# update.sh (a release archive has them, and configure): fetch them first.
list(APPEND PATCH_COMMANDS COMMAND sh -c "cd '<SOURCE_DIR>' && (test -f configure || ./update.sh)")

list(APPEND PATCH_COMMANDS COMMAND ${CMAKE_COMMAND} -E copy "${CMAKE_CURRENT_LIST_DIR}/common/arc4random_prng.c" "<SOURCE_DIR>/crypto/compat/arc4random.c")
list(APPEND PATCH_COMMANDS COMMAND ${CMAKE_COMMAND} -E copy "${CMAKE_CURRENT_LIST_DIR}/common/arc4random_prng.h" "<SOURCE_DIR>/crypto/compat/arc4random.h")

# Prevent LibreSSL from zeroing intermediate TLS 1.3 secrets (extracted_early,
# extracted_handshake, extracted_master) after derivation.  The `insecure` flag
# in tls13_secrets disables the explicit_bzero calls in tls13_key_schedule.c.
# We set it at creation time so the harness can read all secrets for claims.
list(APPEND PATCH_COMMANDS COMMAND ${CMAKE_COMMAND} -DFILE=<SOURCE_DIR>/ssl/tls13_key_schedule.c -P "${CMAKE_CURRENT_LIST_DIR}/common/patch_insecure.cmake")

# Reorder default signature algorithm preference to put SHA256 first (matching
# OpenSSL), since LibreSSL does not expose an API to configure sigalgs at runtime.
list(APPEND PATCH_COMMANDS COMMAND ${CMAKE_COMMAND} -DFILE=<SOURCE_DIR>/ssl/ssl_sigalgs.c -P "${CMAKE_CURRENT_LIST_DIR}/common/patch_sigalgs.cmake")

cmake_builder(
  CMAKE_FLAGS
    -DBUILD_SHARED_LIBS=OFF
    -DLIBRESSL_APPS=OFF
    -DLIBRESSL_TESTS=OFF
    -DHAVE_ARC4RANDOM_BUF=0

  CFLAGS
    -g
    -fPIC
    -fvisibility=hidden

    # SANCOV
    $<$<BOOL:${sancov}>:-fsanitize-coverage=trace-pc-guard>

    # ASAN
    $<$<BOOL:${asan}>:-fsanitize=address>
    $<$<BOOL:${asan}>:-static-libsan>

    # LLVM_COV
    $<$<BOOL:${llvm_cov}>:-fprofile-instr-generate>
    $<$<BOOL:${llvm_cov}>:-fcoverage-mapping>
    $<$<BOOL:${llvm_cov}>:-O0>

    # GCOV
    $<$<BOOL:${gcov}>:-ftest-coverage>
    $<$<BOOL:${gcov}>:-fprofile-arcs>
    $<$<BOOL:${gcov}>:-O0>
)

# Copy internal SSL headers to install prefix so the harness can access
# LibreSSL internal structures (transcript hash, TLS 1.3 secrets, etc.)
# without patching the library.
set(INTERNAL_DIR "${CMAKE_INSTALL_PREFIX}/include/libressl_internal")
list(APPEND INSTALL_COMMANDS COMMAND ${CMAKE_COMMAND} -E make_directory "${INTERNAL_DIR}")
if(VENDOR_VERSION_ORDER VERSION_GREATER_EQUAL "4.0.0")
  list(APPEND INSTALL_COMMANDS COMMAND ${CMAKE_COMMAND} -E copy
    "<SOURCE_DIR>/ssl/ssl_local.h"
    "<SOURCE_DIR>/ssl/ssl_sigalgs.h"
    "<SOURCE_DIR>/ssl/tls13_internal.h"
    "<SOURCE_DIR>/ssl/tls_internal.h"
    "<SOURCE_DIR>/ssl/tls12_internal.h"
    "<SOURCE_DIR>/ssl/tls_content.h"
    "<SOURCE_DIR>/ssl/bytestring.h"
    "${INTERNAL_DIR}/"
  )
else()
  # 3.x names the main header ssl_locl.h; it is installed as ssl_local.h to match the 4.x name
  # used by the harness.
  list(APPEND INSTALL_COMMANDS COMMAND ${CMAKE_COMMAND} -E copy
    "<SOURCE_DIR>/ssl/ssl_locl.h"
    "${INTERNAL_DIR}/ssl_local.h"
  )
  list(APPEND INSTALL_COMMANDS COMMAND ${CMAKE_COMMAND} -E copy
    "<SOURCE_DIR>/ssl/ssl_sigalgs.h"
    "<SOURCE_DIR>/ssl/ssl_tlsext.h"
    "<SOURCE_DIR>/ssl/srtp.h"
    "<SOURCE_DIR>/ssl/tls13_handshake.h"
    "<SOURCE_DIR>/ssl/tls13_internal.h"
    "<SOURCE_DIR>/ssl/tls13_record.h"
    "<SOURCE_DIR>/ssl/bytestring.h"
    "${INTERNAL_DIR}/"
  )
endif()

set(tls12 yes)
set(tls13 yes)
set(tls12_session_resumption yes)
# LibreSSL does not support TLS 1.3 session resumption, only 0-RTT
set(tls13_session_resumption no)
# max_fragment_length (RFC 6066): no implementation, up to the development branch
set(allow_setting_max_send_fragment yes)  # TLS 1.2 only: the TLS 1.3 record layer ignores it
set(transcript_extraction yes)
set(client_authentication_transcript_extraction yes)
set(allow_setting_tls12_ciphers yes)
set(allow_setting_tls13_ciphers yes)
# the security level (SSL_CTX_set_security_level), from 3.6.0 on (ssl_seclevel.c). TLS 1.3 suites:
# AES-128-GCM, AES-256-GCM, ChaCha20 only (ssl/s3_lib.c, openbsd/src included): no CCM,
# integrity-only nor SM4 suite
if(VENDOR_VERSION_ORDER VERSION_GREATER_EQUAL "3.6.0")
  set(allow_setting_security_level yes)
endif()
# Signature schemes besides RSA and ECDSA (ssl/ssl_sigalgs.c, ChangeLog): the RSASSA-PSS keys
# (rsa_pss_pss_*) from 4.3.0 on; neither ed25519 nor ed448 (libcrypto has them, libssl does not:
# openbsd/src included), nor a brainpool scheme of TLS 1.3, nor SM2
if(VENDOR_VERSION_ORDER VERSION_GREATER_EQUAL "4.3.0")
  set(sigalg_rsa_pss_pss yes)
endif()
# Several credentials: an RSA slot (RSA and RSASSA-PSS keys) and an EC slot (ssl_cert_type:
# SSL_PKEY_RSA, SSL_PKEY_ECC), chosen by the library, by a client as well
# (tls13_client_select_certificate: the EC slot, then the RSA slot, whose key has a scheme of the
# CertificateRequest); no certificate_authorities extension (the CA list of a TLS 1.2
# CertificateRequest only)
set(multiple_credentials yes)
set(multiple_client_credentials yes)
set(credentials_rsa_and_ec yes)
# A certificate of the trust store that is not self-signed ends a path (X509_V_FLAG_PARTIAL_CHAIN,
# include/openssl/x509_vfy.h), in every version of the presets (3.3.3 included)
set(partial_chain yes)
# Key-exchange groups: the curves 1 to 29 of ssl/t1_lib.c, brainpoolP256/384/512r1 (RFC 7027) among
# them; neither X448 nor an FFDHE group (tlsfuzzer's TLS 1.3 FFDHE and X448 tests are among the
# "unsupported" ones of regress/lib/libssl/tlsfuzzer, master included), nor curveSM2
set(group_brainpool yes)
# X25519MLKEM768 (TLS 1.3 only) from 4.3.0 on (ssl/t1_lib.c, ssl/ssl_kex.c), its only ML-KEM group
if(VENDOR_VERSION_ORDER VERSION_GREATER_EQUAL "4.3.0")
  set(group_x25519mlkem768 yes)
endif()
# The key exchanges of TLS 1.2 (tlspuffin fn_kx12): DHE with the DH group the harness sets
# (dh_parameters: LibreSSL has no DHE without one, SSL_CTX_set_dh_auto or SSL_CTX_set_tmp_dh), no
# group of RFC 7919 negotiated; static RSA; DH_anon and ECDH_anon (the anonymous suites at security
# level 0 from 3.6.0 on). No extended master secret in any version (RFC 7627 is not implemented).
set(kx_dhe yes)
set(kx_rsa yes)
set(kx_dh_anon yes)
set(kx_ecdh_anon yes)
set(allow_setting_dh_parameters yes)
# The record protections of TLS 1.2 (tlspuffin crypto_tables, fn_record): AES-CBC with HMAC-SHA1,
# -SHA256 and, with ECDHE, -SHA384; Triple DES; the NULL cipher (at security level 0 from 3.6.0
# on); ChaCha20-Poly1305. No AES-CCM, no encrypt-then-MAC (RFC 7366), no truncated MAC.
set(cipher_cbc yes)
set(cipher_cbc_sha384 yes)
set(cipher_3des yes)
set(cipher_null yes)
set(cipher_chacha12 yes)
