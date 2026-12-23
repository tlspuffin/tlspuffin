use_languages(C)

option(weak_ssl_ciphers "Build with enable-weak-ssl-ciphers (OpenSSL >= 1.1.0): the Triple DES suites of TLS 1.2, which OpenSSL >= 1.1.1 does not compile otherwise" ON)

# tlspuffin claims instrumentation (OpenSSL >= 1.1.1), shared by all versions:
#  - puffin_claims.h is copied next to ssl_local.h, which includes it
#  - puffin_claims.c is appended to ssl/ssl_lib.c (claim registration and extraction)
#  - apply_hooks.cmake inserts the one-line hooks (anchors are checked, the build fails on mismatch)
if(VENDOR_VERSION_ORDER VERSION_GREATER_EQUAL "1.1.1")
  set(CLAIMS_DIR "${CMAKE_CURRENT_LIST_DIR}/claims")

  list(APPEND PATCH_COMMANDS
    COMMAND ${CMAKE_COMMAND} -E copy "${CLAIMS_DIR}/puffin_claims.h" "<SOURCE_DIR>/ssl/puffin_claims.h"
    COMMAND sh -c "cat '${CLAIMS_DIR}/puffin_claims.c' >> '<SOURCE_DIR>/ssl/ssl_lib.c'"
    COMMAND ${CMAKE_COMMAND} -DSOURCE_DIR=<SOURCE_DIR> -DVENDOR_VERSION=${VENDOR_VERSION_ORDER} -P "${CLAIMS_DIR}/apply_hooks.cmake"
  )
endif()

# deterministic clock (OpenSSL >= 3.2): ossl_time_now() returns the zero time; from 3.5.0 on (the
# development branch too, a version without numbers: 999999), whose crypto/time.c the patch no
# longer fits, it is rewritten in place
if(VENDOR_VERSION_ORDER VERSION_GREATER_EQUAL "3.5.0")
  list(APPEND PATCH_COMMANDS COMMAND ${CMAKE_COMMAND} -DFILE=<SOURCE_DIR>/crypto/time.c -P "${CMAKE_CURRENT_LIST_DIR}/patch_time.cmake")
elseif(VENDOR_VERSION_ORDER VERSION_GREATER_EQUAL "3.2.0")
  patch(FILE "${CMAKE_CURRENT_LIST_DIR}/patches/deterministic-time.patch")
endif()

# NOTE we patch the vendor build system to use CC instead of `makedepend`
#
# The OpenSSL build system prior to version 1.0.2 uses `makedepend` when the
# C compiler (CC) is not gcc.
#
# The `makedepend` utility extracts source code dependencies and includes
# them automatically in a Makefile. But this utility is often missing on
# modern platforms, since the compiler usually has the capability to do the
# same dependency extraction. Worse yet, if `makedepend` is found but comes
# from a different toolchain it might select headers that are incompatible
# with the current C compiler.
#
# To avoid these problems, if the C compiler supports the `-M` option, we
# patch the vendor build system to use it instead.
include(CheckCCompilerCanPrintDeps)
check_c_compiler_can_print_deps(${CMAKE_C_COMPILER})

if(CC_CAN_PRINT_DEPS)
  list(APPEND BUILD_COMMANDS COMMAND find <SOURCE_DIR> -type f -name Makefile -exec perl -pi.bak -e "s@^MAKEDEPPROG=.*@MAKEDEPPROG= ${CMAKE_C_COMPILER}@" {} +)
  list(APPEND BUILD_COMMANDS COMMAND find <SOURCE_DIR> -type f -name domd -exec perl -pi.bak -e "s@\\.\\*gcc@.*${CMAKE_C_COMPILER}@" {} +)
endif()

if(${CMAKE_SYSTEM_NAME} STREQUAL Darwin)
    if(${CMAKE_SYSTEM_PROCESSOR} STREQUAL x86_64)
        set(OPENSSL_TARGET "darwin64-x86_64-cc")
    else()
        set(OPENSSL_TARGET "darwin64-arm64-cc")
    endif()
elseif(${CMAKE_SYSTEM_NAME} STREQUAL Linux)
    if(${CMAKE_SYSTEM_PROCESSOR} STREQUAL x86_64)
        set(OPENSSL_TARGET "linux-x86_64")
    endif()
endif()


if(DEFINED OPENSSL_TARGET)
  set(CONFIGURE_EXE <SOURCE_DIR>/Configure)
else()
  # Fallback to letting OpenSSL guess the target platform
  set(CONFIGURE_EXE <SOURCE_DIR>/config)
endif()

set(CONFIGURE_FLAGS
  no-dso
  no-shared
  no-tests
  $<$<BOOL:${asan}>:enable-asan>
  # Triple DES (and RC4, which no table names) from 1.1.0 on; before, always there
  $<$<AND:$<BOOL:${weak_ssl_ciphers}>,$<VERSION_GREATER_EQUAL:${VENDOR_VERSION_ORDER},1.1.0>>:enable-weak-ssl-ciphers>

  --prefix=<INSTALL_DIR>
  --openssldir=<INSTALL_DIR>
  --libdir=lib  # force consistent libdir across platforms
)

# Known vulnerabilities: vulnerabilities.toml

set(CFLAGS
  -g
  -fPIC
  -fvisibility=hidden
  -I${CMAKE_SOURCE_DIR}/../../tlspuffin-claims

  # SANCOV
  $<$<BOOL:${sancov}>:-fsanitize-coverage=trace-pc-guard>

  # ASAN
  $<$<BOOL:${asan}>:-DOPENSSL_NO_BUF_FREELISTS>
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
list(JOIN CFLAGS " " CFLAGS)

list(APPEND CONFIGURE_COMMANDS COMMAND
    ${CMAKE_COMMAND} -E chdir "<SOURCE_DIR>"
    ${CMAKE_COMMAND} -E env
        "CPP=${CMAKE_C_COMPILER} -E"
        "CC=${CMAKE_C_COMPILER}"
        "AR=${CMAKE_AR}"
        "RANLIB=${CMAKE_RANLIB}"
        "NM=${CMAKE_NM}"
        "STRIP=${CMAKE_STRIP}"
      ${CONFIGURE_EXE} ${CFLAGS} ${CONFIGURE_FLAGS} ${OPENSSL_TARGET}
)

# make's jobs: OpenSSL <= 1.1.0 builds with one only; later versions with CMAKE_BUILD_PARALLEL_LEVEL
# when it is set, else as many as make likes. This make runs from a recipe of the top-level build
# without its job server (make warns "jobserver unavailable"): `cmake --build`'s own limit does not
# reach it, and a bare -j started every compilation at once (a load of 23 on 12 cores for 4.1.1).
if(VENDOR_VERSION_ORDER VERSION_LESS_EQUAL "1.1.0")
  set(OPENSSL_MAKE_JOBS -j1)
elseif(NOT "$ENV{CMAKE_BUILD_PARALLEL_LEVEL}" STREQUAL "")
  set(OPENSSL_MAKE_JOBS "-j$ENV{CMAKE_BUILD_PARALLEL_LEVEL}")
else()
  set(OPENSSL_MAKE_JOBS -j)
endif()

list(APPEND BUILD_COMMANDS
  COMMAND make -C "<SOURCE_DIR>" depend
  COMMAND make -C "<SOURCE_DIR>" ${OPENSSL_MAKE_JOBS}
)

set(tls12 yes)
set(tls12_session_resumption yes)
if(VENDOR_VERSION_ORDER VERSION_GREATER_EQUAL "1.1.1")
  set(tls13 yes)
  set(tls13_session_resumption yes)
  set(psk_ke_support yes)
  # external PSKs of TLS 1.3 (SSL_set_psk_use_session_callback, SSL_set_psk_find_session_callback):
  # a client offers one; the modes with SSL_OP_ALLOW_NO_DHE_KEX (a client that allows psk_ke offers
  # both: no psk_ke alone)
  set(external_psks yes)
  set(tls13_external_psk yes)
  set(allow_setting_psk_modes yes)
  # TLS_AES_128_CCM_SHA256 and TLS_AES_128_CCM_8_SHA256 (ssl/s3_lib.c), out of the default list;
  # CCM_8 (64 bits) at security level 0 only
  set(tls13_aes_ccm yes)
endif()
# the security level (SSL_CTX_set_security_level), which keeps the suites of fewer than 80 bits
# from level 1 on
if(VENDOR_VERSION_ORDER VERSION_GREATER_EQUAL "1.1.0")
  set(allow_setting_security_level yes)
endif()
# a server that prefers psk_ke to psk_dhe_ke (SSL_OP_PREFER_NO_DHE_KEX), from 3.3.0 on
if(VENDOR_VERSION_ORDER VERSION_GREATER_EQUAL "3.3.0")
  set(psk_modes_prefer_ke yes)
endif()
# TLS_SHA256_SHA256 and TLS_SHA384_SHA384 (RFC 9150), from 3.4.0 on, at security level 0 only (no
# SM4 suite in any version, master included)
if(VENDOR_VERSION_ORDER VERSION_GREATER_EQUAL "3.4.0")
  set(tls13_integrity_only yes)
endif()
if(VENDOR_VERSION_ORDER VERSION_GREATER_EQUAL "3.4.0")
  set(allow_setting_tls12_ciphers yes)
endif()
if(VENDOR_VERSION_ORDER VERSION_GREATER_EQUAL "3.0.0")
  set(allow_setting_tls13_ciphers yes)
endif()
# RFC 6066 max_fragment_length: SSL_CTX_set_tlsext_max_fragment_length from 1.1.1 on
if(VENDOR_VERSION_ORDER VERSION_GREATER_EQUAL "1.1.1")
  set(max_fragment_length yes)
endif()
set(allow_setting_max_send_fragment yes)
set(transcript_extraction yes)
set(client_authentication_transcript_extraction yes)
# the harness sets an agent's sigalgs with SSL_CTX_set1_sigalgs_list, which 1.0.2 introduced
if(VENDOR_VERSION_ORDER VERSION_GREATER_EQUAL "1.0.2")
  set(allow_setting_sigalgs yes)
endif()
# an agent reset with SSL_clear (use_clear) may negotiate another version than its previous
# connection before 4.1.0 only: from then on, the version a connection negotiated is final
# (negotiated_version, openssl/openssl#26465; checked by ssl_set_record_protocol_version since
# openssl/openssl#26226), and SSL_clear does not reset it, as its documentation allows
if(VENDOR_VERSION_ORDER VERSION_LESS "4.1.0")
  set(clear_reuse_other_version yes)
endif()
# Signature schemes besides RSA and ECDSA over P-256, P-384 and P-521 (ssl/t1_lib.c of the tags,
# sigalg_lookup_tbl; CHANGES.md): ed25519, ed448 and the RSASSA-PSS keys (rsa_pss_pss_*) from 1.1.1
# on, the brainpool schemes of TLS 1.3 (RFC 8734) from 3.2.0 on, sm2sig_sm3 (RFC 8998) from 4.0.0 on
if(VENDOR_VERSION_ORDER VERSION_GREATER_EQUAL "1.1.1")
  set(sigalg_ed25519 yes)
  set(sigalg_ed448 yes)
  set(sigalg_rsa_pss_pss yes)
endif()
if(VENDOR_VERSION_ORDER VERSION_GREATER_EQUAL "3.2.0")
  set(sigalg_brainpool_tls13 yes)
endif()
if(VENDOR_VERSION_ORDER VERSION_GREATER_EQUAL "4.0.0")
  set(sigalg_sm2 yes)
endif()
# Several credentials (one certificate and key per key type: SSL_CTX_use_certificate fills the slot
# of its key's type, ssl_cert_lookup_by_pkey: RSA, RSASSA-PSS, EC for every curve, Ed25519, Ed448,
# and in 4.x a slot of the provider for SM2), chosen by the library (a server and a client)
# from the peer's schemes; the certificate_authorities extension (SSL_CTX_set0_CA_list: the
# ClientHello in TLS 1.3 and the CertificateRequest) from 1.1.1 on. Before 1.1.1: not enabled.
if(VENDOR_VERSION_ORDER VERSION_GREATER_EQUAL "1.1.1")
  set(multiple_credentials yes)
  set(multiple_client_credentials yes)
  set(credentials_by_key_type yes)
  set(allow_setting_certificate_authorities yes)
endif()
# Key-exchange groups besides X25519, P-256, P-384 and P-521 (providers/common/capabilities.c,
# ssl/t1_lib.c of the tags): brainpoolP256/384/512r1 in TLS 1.2 from 1.0.2 on (RFC 7027; none in
# the tag 1.0.1f), X448 from 1.1.1 on, the FFDHE groups of RFC 7919 in TLS 1.3 from 3.0.0 on,
# brainpoolP*r1tls13 (RFC 8734) from 3.2.0 on, curveSM2 (RFC 8998, TLS 1.3) from 4.0.0 on
if(VENDOR_VERSION_ORDER VERSION_GREATER_EQUAL "1.0.2")
  set(group_brainpool yes)
endif()
# A certificate of the trust store that is not self-signed ends a path (X509_V_FLAG_PARTIAL_CHAIN,
# include/openssl/x509_vfy.h) from 1.0.2 on; not in the tag 1.0.1f
if(VENDOR_VERSION_ORDER VERSION_GREATER_EQUAL "1.0.2")
  set(partial_chain yes)
endif()
if(VENDOR_VERSION_ORDER VERSION_GREATER_EQUAL "1.1.1")
  set(group_x448 yes)
endif()
if(VENDOR_VERSION_ORDER VERSION_GREATER_EQUAL "3.0.0")
  set(group_ffdhe2048 yes)
  set(group_ffdhe3072 yes)
  set(group_ffdhe4096 yes)
  set(group_ffdhe6144 yes)
  set(group_ffdhe8192 yes)
endif()
if(VENDOR_VERSION_ORDER VERSION_GREATER_EQUAL "3.2.0")
  set(group_brainpool_tls13 yes)
endif()
if(VENDOR_VERSION_ORDER VERSION_GREATER_EQUAL "4.0.0")
  set(group_curvesm2 yes)
endif()
# ML-KEM (FIPS 203) and its hybrids of RFC 10024 from 3.5.0 on (providers/common/capabilities.c),
# curveSM2MLKEM768 (draft-yang-tls-hybrid-sm2-mlkem) from 4.0.0 on
if(VENDOR_VERSION_ORDER VERSION_GREATER_EQUAL "3.5.0")
  set(group_mlkem512 yes)
  set(group_mlkem768 yes)
  set(group_mlkem1024 yes)
  set(group_x25519mlkem768 yes)
  set(group_secp256r1mlkem768 yes)
  set(group_secp384r1mlkem1024 yes)
endif()
if(VENDOR_VERSION_ORDER VERSION_GREATER_EQUAL "4.0.0")
  set(group_curvesm2mlkem768 yes)
endif()
# The key exchanges of TLS 1.2 (tlspuffin fn_kx12): DHE with the DH group the harness sets
# (dh_parameters: OpenSSL has no DHE without one), static RSA, DH_anon and ECDH_anon (the anonymous
# suites at security level 0 from 1.1.0 on); RFC 7919 groups negotiated in TLS 1.2 from 4.0.0 on
# (tls1_shared_group with FFDHE in supported_groups). The extended master secret (RFC 7627) from
# 1.1.0 on, disabled with SSL_OP_NO_EXTENDED_MASTER_SECRET from 3.0.0 on (both roles), never
# required.
set(kx_dhe yes)
set(kx_rsa yes)
set(kx_dh_anon yes)
set(kx_ecdh_anon yes)
set(allow_setting_dh_parameters yes)
if(VENDOR_VERSION_ORDER VERSION_GREATER_EQUAL "4.0.0")
  set(ffdhe_tls12 yes)
endif()
if(VENDOR_VERSION_ORDER VERSION_GREATER_EQUAL "1.1.0")
  set(extended_master_secret yes)
endif()
if(VENDOR_VERSION_ORDER VERSION_GREATER_EQUAL "3.0.0")
  set(allow_setting_ems yes)
  set(allow_disabling_ems yes)
  set(allow_disabling_ems_client yes)
endif()
# The record protections of TLS 1.2 (tlspuffin crypto_tables, fn_record): AES-CBC with HMAC-SHA1,
# -SHA256 and -SHA384; the NULL cipher (eNULL, never in a default list; at security level 0 from
# 1.1.0 on; 3.x: integrity-only-ciphers, on by default); AES-CCM and CCM_8 from 1.1.1 on (CCM_8 at
# security level 0 in 3.x); ChaCha20-Poly1305 from 1.1.0 on; Triple DES before 1.1.1, and from 1.1.1
# on with enable-weak-ssl-ciphers (the option weak_ssl_ciphers). Encrypt-then-MAC (RFC 7366) from
# 1.1.0 on, offered and accepted, disabled with SSL_OP_NO_ENCRYPT_THEN_MAC; no truncated MAC.
set(cipher_cbc yes)
set(cipher_cbc_sha384 yes)
set(cipher_null yes)
if(VENDOR_VERSION_ORDER VERSION_GREATER_EQUAL "1.1.1")
  set(cipher_ccm12 yes)
endif()
if(VENDOR_VERSION_ORDER VERSION_GREATER_EQUAL "1.1.0")
  set(cipher_chacha12 yes)
  set(encrypt_then_mac yes)
  set(allow_disabling_etm yes)
endif()
if(VENDOR_VERSION_ORDER VERSION_LESS "1.1.1" OR weak_ssl_ciphers)
  set(cipher_3des yes)
endif()

list(APPEND INSTALL_COMMANDS COMMAND make -C "<SOURCE_DIR>" install_sw "prefix=${CMAKE_INSTALL_PREFIX}")
