use_languages(C CXX)

patch(FILE ${CMAKE_CURRENT_LIST_DIR}/patches/no_asan.patch)
# two generations of the sources: BoringSSL 0.20261208.0 made `SSL` opaque (its state in SSLImpl)
patch(FIRST_OF ${CMAKE_CURRENT_LIST_DIR}/patches/extract_transcript.patch
               ${CMAKE_CURRENT_LIST_DIR}/patches/extract_transcript-since-20261208.patch)
patch(FIRST_OF ${CMAKE_CURRENT_LIST_DIR}/patches/reset_drbg.patch
               ${CMAKE_CURRENT_LIST_DIR}/patches/reset_drbg-since-20261208.patch)
patch(FILE ${CMAKE_CURRENT_LIST_DIR}/patches/per_message_records.patch)

# Swap TLS 1.3 cipher preference: AES-256-GCM first (matching OpenSSL default), in the file that has
# the default table (it moved in 0.20260903.0).
list(APPEND PATCH_COMMANDS COMMAND ${CMAKE_COMMAND} -DSOURCE_DIR=<SOURCE_DIR> -P "${CMAKE_CURRENT_LIST_DIR}/patch_cipher_order.cmake")

# Relax session ID validation: allow echoed synthetic session IDs (for fuzzing).
list(APPEND PATCH_COMMANDS COMMAND ${CMAKE_COMMAND} -DFILE=<SOURCE_DIR>/ssl/handshake_client.cc -P "${CMAKE_CURRENT_LIST_DIR}/patch_session_id.cmake")

cmake_builder(
  TARGETS
    ssl
    crypto

  CMAKE_FLAGS
    -DBUILD_SHARED_LIBS=OFF

    # NOTE need both flags FUZZ and NO_FUZZER_MODE
    #
    # The FUZZ flag will enable deterministic mode in BoringSSL but disables all encryption.
    # To prevent BoringSSL from disabling encryption we also pass the NO_FUZZER_MODE flag.
    #
    # See https://github.com/google/boringssl/blob/master/FUZZING.md for details
    -DFUZZ=1
    -DNO_FUZZER_MODE=1

  CFLAGS
    -g
    -fPIC
    -fvisibility=hidden
    -I${CMAKE_SOURCE_DIR}/../../tlspuffin-claims
    -Wno-error
    -Wstrict-prototypes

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

  CXXFLAGS
    -g
    -fPIC
    -fvisibility=hidden
    -I${CMAKE_SOURCE_DIR}/../../tlspuffin-claims
    -Wno-error
    -Wstrict-prototypes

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

set(tls12 yes)
set(tls13 yes)
# TLS 1.3 suites: AES-128-GCM, AES-256-GCM, ChaCha20 only (ssl/ssl_cipher.cc, main included)
set(tls12_session_resumption yes)
set(tls13_session_resumption yes)
# max_fragment_length (RFC 6066): no implementation, up to the development branch
set(allow_setting_max_send_fragment yes)
set(transcript_extraction yes)
set(client_authentication_transcript_extraction yes)
set(allow_setting_tls12_ciphers yes)
# the harness sets the TLS 1.3 suites with SSL_CTX_set1_tls13_ciphers, which 0.20260903.0 introduced
# (main, 999999, has it too); the 1.1.1g+git.… commits are older than every 0.2026….0 release
if((VENDOR_VERSION_ORDER VERSION_GREATER_EQUAL "0.20260903.0" AND VENDOR_VERSION_ORDER VERSION_LESS "1")
   OR VENDOR_VERSION_ORDER VERSION_GREATER_EQUAL "999999")
  set(allow_setting_tls13_ciphers yes)
else()
  set(allow_setting_tls13_ciphers no)
endif()
set(allow_setting_sigalgs yes)
# A certificate of the trust store that is not self-signed ends a path (X509_V_FLAG_PARTIAL_CHAIN,
# include/openssl/x509.h), in every commit (from OpenSSL 1.0.2)
set(partial_chain yes)
# Signature schemes (include/openssl/ssl.h, ssl/ssl_privkey.cc): ed25519 in every commit; neither
# ed448, nor an RSASSA-PSS key, nor a brainpool scheme, nor SM2 (main included);
# rsa_pkcs1_sha256_legacy (RFC 9963, a client's CertificateVerify in TLS 1.3) in every dated
# release from 0.20240913.0 on (the first one), not in the 1.1.1g+git.… commits
set(sigalg_ed25519 yes)
if((VENDOR_VERSION_ORDER VERSION_GREATER_EQUAL "0.20240913.0" AND VENDOR_VERSION_ORDER VERSION_LESS "1")
   OR VENDOR_VERSION_ORDER VERSION_GREATER_EQUAL "999999")
  set(sigalg_rsa_legacy13 yes)
  # Several credentials (SSL_CREDENTIAL_new_x509, SSL_CTX_add1_credential: a list, the first one
  # that suits the peer is used), the certificate_authorities extension (SSL_set0_CA_names,
  # SSL_CTX_set0_client_CAs) and the issuer matching of a credential
  # (SSL_CREDENTIAL_set_must_match_issuer), in every dated release; a client chooses as a server
  # does
  set(multiple_credentials yes)
  set(multiple_client_credentials yes)
  set(allow_setting_certificate_authorities yes)
  set(credential_issuer_matching yes)
endif()
# External PSKs of TLS 1.3 through the PSK importer of RFC 9258 only (SSL_CREDENTIAL_new_pre_shared_key,
# from 0.20260327.0 on: not in 0.20260211.0; main has it): no raw external PSK, no psk_ke (a client
# refuses a ServerHello without key_share). A client offers every PSK credential, each for SHA-256
# and SHA-384. The harness tells the releases that have it by BORINGSSL_API_VERSION >= 40, from
# 0.20260508.0 on (0.20260327.0 and 0.20260413.0 have it under API 39, as 0.20260211.0 without it).
if((VENDOR_VERSION_ORDER VERSION_GREATER_EQUAL "0.20260508.0" AND VENDOR_VERSION_ORDER VERSION_LESS "1")
   OR VENDOR_VERSION_ORDER VERSION_GREATER_EQUAL "999999")
  set(external_psks yes)
  set(tls13_psk_importer yes)
  set(multiple_client_psks yes)
endif()
# ML-KEM groups (include/openssl/ssl.h of the tags): X25519MLKEM768 in every dated release from
# 0.20240913.0 on (the first one checked), MLKEM1024 from 0.20250818.0 on (not in 0.20250807.0);
# the 1.1.1g+git.… commits have the draft Kyber only, which the model does not compute
if((VENDOR_VERSION_ORDER VERSION_GREATER_EQUAL "0.20240913.0" AND VENDOR_VERSION_ORDER VERSION_LESS "1")
   OR VENDOR_VERSION_ORDER VERSION_GREATER_EQUAL "999999")
  set(group_x25519mlkem768 yes)
endif()
if((VENDOR_VERSION_ORDER VERSION_GREATER_EQUAL "0.20250818.0" AND VENDOR_VERSION_ORDER VERSION_LESS "1")
   OR VENDOR_VERSION_ORDER VERSION_GREATER_EQUAL "999999")
  set(group_mlkem1024 yes)
endif()
# The key exchanges of TLS 1.2 (tlspuffin fn_kx12): static RSA (in the default list); no DHE nor
# anonymous key exchange in any dated release. The extended master secret (RFC 7627), always offered
# and accepted, with no setting.
set(kx_rsa yes)
set(extended_master_secret yes)
# The record protections of TLS 1.2 (tlspuffin crypto_tables, fn_record): AES-CBC with HMAC-SHA1
# (and ECDHE_RSA_WITH_AES_128_CBC_SHA256), Triple DES (deprecated: by its exact name only),
# ChaCha20-Poly1305. No HMAC-SHA384, no NULL cipher, no AES-CCM, no encrypt-then-MAC (RFC 7366),
# no truncated MAC.
set(cipher_cbc yes)
set(cipher_3des yes)
set(cipher_chacha12 yes)

list(APPEND INSTALL_COMMANDS COMMAND ${CMAKE_COMMAND} -E make_directory "<INSTALL_DIR>/${CMAKE_INSTALL_LIBDIR}/")
list(APPEND INSTALL_COMMANDS COMMAND ${CMAKE_COMMAND} -E make_directory "<INSTALL_DIR>/${CMAKE_INSTALL_INCLUDEDIR}/")
list(APPEND INSTALL_COMMANDS COMMAND ${CMAKE_COMMAND} -E copy "<BINARY_DIR>/libcrypto.a" "<INSTALL_DIR>/${CMAKE_INSTALL_LIBDIR}/")
list(APPEND INSTALL_COMMANDS COMMAND ${CMAKE_COMMAND} -E copy "<BINARY_DIR>/libssl.a"       "<INSTALL_DIR>/${CMAKE_INSTALL_LIBDIR}/")
list(APPEND INSTALL_COMMANDS COMMAND ${CMAKE_COMMAND} -E copy_directory "<SOURCE_DIR>/include"  "<INSTALL_DIR>/${CMAKE_INSTALL_INCLUDEDIR}")
# Copy internal headers for harness access to ssl/internal.h, ssl/handshake.h, etc.
list(APPEND INSTALL_COMMANDS COMMAND ${CMAKE_COMMAND} -E copy_directory "<SOURCE_DIR>/ssl"  "<INSTALL_DIR>/${CMAKE_INSTALL_INCLUDEDIR}/ssl")
# Copy crypto internal headers (required by ssl/internal.h relative includes)
list(APPEND INSTALL_COMMANDS COMMAND ${CMAKE_COMMAND} -E copy_directory "<SOURCE_DIR>/crypto"  "<INSTALL_DIR>/${CMAKE_INSTALL_INCLUDEDIR}/crypto")
