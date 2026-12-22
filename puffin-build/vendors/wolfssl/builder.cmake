use_languages(C)

option(postauth "Build with post-auth" ON)
option(maxfragment "Build with the max_fragment_length extension (RFC 6066 §4)" ON)
option(aesccm "Build with AES-CCM: the TLS 1.3 suites AES-128-CCM and AES-128-CCM_8, the CCM suites of TLS 1.2" ON)
option(nullcipher "Build with the NULL ciphers: the TLS 1.3 integrity-only suites (RFC 9150)" ON)
option(sm "Build with SM2, SM3 and SM4 from wolfsm: the TLS 1.3 suites SM4-GCM and SM4-CCM (RFC 8998), from 5.6.4 on" OFF)
option(curve448 "Build with X448 (RFC 7748): the group x448 in TLS 1.2 and 1.3, from 4.4.0 on" ON)
option(ffdhe "Build with the FFDHE groups ffdhe3072 to ffdhe8192 (RFC 7919) and integers of 8192 bits" ON)
option(brainpool "Build with the curves brainpoolP256/384/512r1 (RFC 7027; RFC 8734 in TLS 1.3 from 5.9.0 on)" ON)
option(mlkem "Build with ML-KEM and its hybrids with ECDHE (FIPS 203, draft-ietf-tls-mlkem, RFC 10024), under their IANA code points from 5.8.0 on" ON)
option(ed25519 "Build with Ed25519 (RFC 8032): the signature scheme ed25519 in TLS 1.2 and 1.3" ON)
option(ed448 "Build with Ed448 (RFC 8032) and SHA-3 (SHAKE256): the signature scheme ed448 in TLS 1.2 and 1.3, from 4.5.0 on" ON)
option(static_rsa "Build with the static RSA key exchange of TLS 1.2 (-DWOLFSSL_STATIC_RSA, no configure option): the suites AES128-GCM-SHA256 and AES256-GCM-SHA384" ON)
option(anon "Build with the anonymous key exchange DH_anon of TLS 1.2 (--enable-anon): the suite ADH-AES256-GCM-SHA384, offered with wolfSSL_CTX_allow_anon_cipher" ON)
option(des3 "Build with Triple DES (--enable-des3, and --enable-des3-tls-suites which 5.8.4 has): the TLS 1.2 suites *_3DES_EDE_CBC_SHA" ON)
option(truncatedhmac "Build with the truncated MAC of TLS 1.2 (--enable-truncatedhmac, RFC 6066 §7)" ON)
option(psk_multi_id "Build with WOLFSSL_PSK_MULTI_ID_PER_CS: a TLS 1.3 client offers several external PSKs per suite" ON)

# The commit of wolfsm (the code of SM2, SM3 and SM4, without releases) for each version that takes the
# option sm: the last one before the release of that version. A development branch is newer than every
# release: it takes the newest.
if(sm)
  if(VENDOR_VERSION_ORDER VERSION_LESS "5.6.4")
    message(FATAL_ERROR "the option sm needs wolfSSL 5.6.4 or later (its TLS 1.3 SM suites)")
  elseif(VENDOR_VERSION_ORDER VERSION_LESS "5.8.0")
    set(WOLFSM_COMMIT 223a5fa0aad7958eb4b60961b8508bf8ac85e6c1) # 2024-06-18, before 5.7.2
  elseif(VENDOR_VERSION_ORDER VERSION_LESS "5.8.4")
    set(WOLFSM_COMMIT 24eeb720ec8591316e93d913146b8f10ba89007e) # 2025-04-11, before 5.8.0
  elseif(VENDOR_VERSION_ORDER VERSION_LESS "5.9.4")
    set(WOLFSM_COMMIT 50e88d83b35b639235b6f37c8f10858d4a402fb9) # 2025-09-22, before 5.8.4
  else()
    set(WOLFSM_COMMIT a7650b11d30eb0e69e218ffc6fc8767cee3e6d1b) # 2026-09-24, before 5.9.4
  endif()
  list(APPEND PATCH_COMMANDS
    COMMAND ${CMAKE_COMMAND} -DSOURCE_DIR=<SOURCE_DIR> -DCOMMIT=${WOLFSM_COMMIT}
      -P "${CMAKE_CURRENT_LIST_DIR}/install_wolfsm.cmake")
endif()

# Patches of every build of a version (the claims instrumentation, AllowClaim): presets.toml's [[patches]]. Known
# vulnerabilities and their fix patches: vulnerabilities.toml. puffin-build applies both after the patches below.

set(v440_or_later "$<VERSION_GREATER_EQUAL:${VENDOR_VERSION_ORDER},4.4.0>")
set(v500_or_later "$<VERSION_GREATER_EQUAL:${VENDOR_VERSION_ORDER},5.0.0>")
# ML-KEM in TLS under the IANA code points (512-514, 4587-4589) from 5.8.0 on (5.7.x had those of
# the drafts and of OQS); SHA-3 and SHAKE, which ML-KEM needs, are off otherwise. From 5.9.0 on,
# ML-KEM alone (not in a hybrid) is a TLS group only with --enable-tls-mlkem-standalone.
set(mlkem_on "$<AND:$<BOOL:${mlkem}>,$<VERSION_GREATER_EQUAL:${VENDOR_VERSION_ORDER},5.8.0>>")
set(mlkem_standalone "$<AND:${mlkem_on},$<VERSION_GREATER_EQUAL:${VENDOR_VERSION_ORDER},5.9.0>>")
# Ed448 needs SHAKE256, so SHA-3: on with ML-KEM or Ed448. --enable-ed448 appeared in 4.4.0, whose
# compatibility layer does not compile with it (src/ssl.c calls wc_ed448_sign_msg without the
# context it took in 4.5.0): from 4.5.0 on
set(ed448_on "$<AND:$<BOOL:${ed448}>,$<VERSION_GREATER_EQUAL:${VENDOR_VERSION_ORDER},4.5.0>>")
set(sha3_on "$<OR:${mlkem_on},${ed448_on}>")
set(before_v520 "$<VERSION_LESS:${VENDOR_VERSION_ORDER},5.2.0>")
set(require_define_xtime "$<AND:$<AND:${CPUT},${v440_or_later}>,${before_v520}>")

set(require_user_ticks "${CPUT}")

# The RDSEED/RDRAND inline assembly does not mark its output as early-clobber: the compiler may
# reuse the output register to address the status flag, which crashes the library when it is
# built with ASAN. The constraint is fixed in every version that has it (present in 4.3.0 and 5.x).
patch(PATTERN [===[s/"=r"\\((\\*\\w+)\\), "=qm"\\(ok\\)/"=&r"($1), "=qm"(ok)/]===] <SOURCE_DIR>/wolfcrypt/src/random.c)

# The jobs of make: wolfSSL's configure gives its sub-makes `-j<CPUs + 1>` (AX_AM_JOBSERVER), a -j13
# that `cmake --build`'s limit does not reach (make warns "-j13 forced in submake"). With
# CMAKE_BUILD_PARALLEL_LEVEL set at configure time, its sub-makes get that number instead.
if(NOT "$ENV{CMAKE_BUILD_PARALLEL_LEVEL}" STREQUAL "")
  set(WOLFSSL_JOBSERVER "--enable-jobserver=$ENV{CMAKE_BUILD_PARALLEL_LEVEL}")
endif()

autotools_builder(
  FEATURES
    ${WOLFSSL_JOBSERVER}
    --enable-static
    --disable-shared
    --enable-debug
    --enable-opensslall
    --enable-opensslextra
    --enable-keygen  # support for RSA certs
    --enable-certgen # support x509 decoding
    --enable-tls13
    --enable-dtls
    --enable-sp
    $<IF:${sha3_on},--enable-sha3,--disable-sha3>
    $<${mlkem_on}:--enable-mlkem>
    $<${mlkem_standalone}:--enable-tls-mlkem-standalone>
    --enable-curve25519
    # Ed25519 and Ed448 are off by default
    $<$<BOOL:${ed25519}>:--enable-ed25519>
    $<${ed448_on}:--enable-ed448>
    --enable-renegotiation-indication # Adds a security layer above secure-renegotiation
    # --enable-secure-renegotiation   => cannot be used in conjunction of enable-renegotiation-indication
    --enable-psk # FIXME only 4.3.0
    --disable-examples
    --disable-crypttests # to be able to build with -DUSER_TICKS
    $<$<VERSION_GREATER_EQUAL:${VENDOR_VERSION_ORDER},4.4.0>:--enable-cryptocb>

    $<$<VERSION_GREATER_EQUAL:${VENDOR_VERSION_ORDER},5.0.0>:--enable-context-extra-user-data>
    $<$<VERSION_GREATER_EQUAL:${VENDOR_VERSION_ORDER},5.0.0>:--enable-dtls-mtu>

    $<$<STREQUAL:${CMAKE_SYSTEM_PROCESSOR},x86_64>:--enable-intelasm>
    $<$<STREQUAL:${CMAKE_SYSTEM_PROCESSOR},x86_64>:--enable-sp-asm>
    $<$<STREQUAL:${CMAKE_SYSTEM_PROCESSOR},x86_64>:--enable-aesni>

    $<IF:$<BOOL:${postauth}>,--enable-postauth,--disable-postauth>
    $<IF:$<BOOL:${maxfragment}>,--enable-maxfragment,--disable-maxfragment>
    $<IF:$<BOOL:${aesccm}>,--enable-aesccm,--disable-aesccm>
    $<IF:$<BOOL:${nullcipher}>,--enable-nullcipher,--disable-nullcipher>
    $<$<BOOL:${sm}>:--enable-sm3>
    $<$<BOOL:${sm}>:--enable-sm4-gcm>
    $<$<BOOL:${sm}>:--enable-sm4-ccm>
    $<$<BOOL:${sm}>:--enable-sm2>
    # --enable-curve448 appeared in 4.4.0: no X448 in 4.3.0
    $<$<AND:$<BOOL:${curve448}>,${v440_or_later}>:--enable-curve448>
    # 8192 bits for RSA, DH and DSA: without it, wolfSSL refuses a DH prime of more than
    # WOLFSSL_MAX_DHKEY_BITS (4096 from SP_INT_BITS, 2048 from FP_MAX_BITS before 5.0.0), ffdhe6144
    # and ffdhe8192 even when they are compiled. Before 5.0.0 (no option): FP_MAX_BITS below.
    $<$<AND:$<BOOL:${ffdhe}>,${v500_or_later}>:--with-max-rsa-bits=8192>
    $<$<BOOL:${brainpool}>:--enable-ecccustcurves>
    $<$<BOOL:${anon}>:--enable-anon>
    # --enable-des3-tls-suites is a gate of 5.8.4 (NO_DES3_TLS_SUITES); an older configure warns
    # of an unknown option and goes on
    $<$<BOOL:${des3}>:--enable-des3>
    $<$<BOOL:${des3}>:--enable-des3-tls-suites>
    $<$<BOOL:${truncatedhmac}>:--enable-truncatedhmac>

  CFLAGS
    -g
    -fPIC
    -fvisibility=hidden
    -I${CMAKE_SOURCE_DIR}/../../tlspuffin-claims

    -DHAVE_EX_DATA                # FIXME only 4.3.0
    # a client offers several external PSKs per TLS 1.3 suite (its PSK callback is called until
    # it gives none): every PSK of the agent's configuration
    $<$<BOOL:${psk_multi_id}>:-DWOLFSSL_PSK_MULTI_ID_PER_CS>
    -DWOLFSSL_CALLBACKS           # FIXME else some msg callbacks are not called
    -DHAVE_CURVE25519
    # ffdhe2048 is in every build that has TLS 1.3 (configure.ac); the others are not
    $<$<BOOL:${ffdhe}>:-DHAVE_FFDHE_3072>
    $<$<BOOL:${ffdhe}>:-DHAVE_FFDHE_4096>
    $<$<BOOL:${ffdhe}>:-DHAVE_FFDHE_6144>
    $<$<BOOL:${ffdhe}>:-DHAVE_FFDHE_8192>
    $<$<AND:$<BOOL:${ffdhe}>,$<NOT:${v500_or_later}>>:-DFP_MAX_BITS=16384>
    # --enable-ecccustcurves enables the brainpool curves by default from 5.7.2 on only
    $<$<BOOL:${brainpool}>:-DHAVE_ECC_BRAINPOOL>
    $<$<BOOL:${static_rsa}>:-DWOLFSSL_STATIC_RSA>
    $<${require_user_ticks}:-DUSER_TICKS>         # to ensure deterministic behaviour
    $<${require_define_xtime}:-DXTIME=time_cb>    # to ensure deterministic behaviour with version >= 4.4.0 and < 5.2.0
    $<$<VERSION_GREATER_EQUAL:${VENDOR_VERSION_ORDER},4.4.0>:-DHAVE_SECRET_CALLBACK>
    # FIXME broken: -DHAVE_EX_DATA_CLEANUP_HOOKS  # required for cleanup of ex data
    # FIXME broken: -DWC_RNG_SEED_CB              # makes test test_seed_cve_2022_38153 fail, but should be used when evaluating coverage to get same coverage than other fuzzers which use this flag to disable determinism
    # FIXME broken: -DWOLFSSL_GENSEED_FORTEST     # makes test test_seed_cve_2022_38153 fail, but should be used when evaluating coverage to get same coverage than other fuzzers which use this flag to disable determinism

    # sancov
    $<$<BOOL:${sancov}>:-fsanitize-coverage=trace-pc-guard>

    # ASAN
    $<$<BOOL:${asan}>:-fsanitize=address>
    $<$<BOOL:${asan}>:-static-libsan>

    # llvm_cov
    $<$<BOOL:${llvm_cov}>:-fprofile-instr-generate>
    $<$<BOOL:${llvm_cov}>:-fcoverage-mapping>
    $<$<BOOL:${llvm_cov}>:-O0>

    # gcov
    $<$<BOOL:${gcov}>:-ftest-coverage>
    $<$<BOOL:${gcov}>:-fprofile-arcs>
    $<$<BOOL:${gcov}>:-O0>
)

# Extract internal.h from source to install include location
list(APPEND INSTALL_COMMANDS
  COMMAND ${CMAKE_COMMAND} -E copy "<SOURCE_DIR>/wolfssl/internal.h" "<INSTALL_DIR>/include/wolfssl/"
)

set(tls12 yes)
set(tls13 yes)
set(transcript_extraction yes)
set(client_authentication_transcript_extraction yes)
if(VENDOR_VERSION_ORDER VERSION_GREATER_EQUAL "5.0")
  set(tls12_session_resumption yes)
  set(tls13_session_resumption yes)
  set(psk_ke_support yes)
  # external PSKs of TLS 1.3: wolfSSL_set_psk_client_cs_callback (one PSK per suite, several with
  # psk_multi_id from 5.3.0 on: WOLFSSL_PSK_MULTI_ID_PER_CS) and
  # wolfSSL_set_psk_server_tls13_callback
  set(external_psks yes)
  set(tls13_external_psk yes)
  if(psk_multi_id AND VENDOR_VERSION_ORDER VERSION_GREATER_EQUAL "5.3.0")
    set(multiple_client_psks yes)
  endif()
endif()
# the PSK modes: wolfSSL_only_dhe_psk (psk_dhe_ke alone) from 5.7.2 on (absent from 5.5.2, no
# preset between), with wolfSSL_no_dhe_psk (psk_ke alone)
if(VENDOR_VERSION_ORDER VERSION_GREATER_EQUAL "5.7.2")
  set(allow_setting_psk_modes yes)
  set(psk_modes_ke_only yes)
endif()
set(allow_setting_tls12_ciphers yes)
set(allow_setting_tls13_ciphers yes)
# the harness sets an agent's sigalgs (wolfSSL_CTX_set1_sigalgs_list) from 5.1.0 on only
if(VENDOR_VERSION_ORDER VERSION_GREATER_EQUAL "5.1.0")
  set(allow_setting_sigalgs yes)
endif()

if(maxfragment)
  set(max_fragment_length yes)
endif()
# TLS 1.3 suites (wolfssl/internal.h: BUILD_TLS_AES_128_CCM*_SHA256 with HAVE_AESCCM,
# BUILD_TLS_SHA*_SHA* with HAVE_NULL_CIPHER, BUILD_TLS_SM4_*_SM3 with WOLFSSL_SM3 and WOLFSSL_SM4_*)
if(aesccm)
  set(tls13_aes_ccm yes)
endif()
if(nullcipher)
  set(tls13_integrity_only yes)
endif()
if(sm)
  set(tls13_sm4 yes)
endif()
# Signature schemes besides RSA and ECDSA (src/internal.c, DecodeSigAlg and MatchSigAlgo of the
# tags): ed25519 and ed448 with their options; the RSASSA-PSS keys and rsa_pss_pss_* from 5.8.0 on
# (5.5.0 to 5.7.x load such a key and sign with it, but refuse a peer's certificate of one, measured
# on 5.5.2 and 5.7.2; 5.8.0 "handles RSA-PSSk" in ProcessBufferTryDecode, ChangeLog); the brainpool
# schemes of TLS 1.3 (RFC 8734) from 5.9.0 on, with brainpool; sm2sig_sm3 (RFC 8998) with sm
if(ed25519)
  set(sigalg_ed25519 yes)
endif()
if(ed448 AND VENDOR_VERSION_ORDER VERSION_GREATER_EQUAL "4.5.0")
  set(sigalg_ed448 yes)
endif()
if(VENDOR_VERSION_ORDER VERSION_GREATER_EQUAL "5.8.0")
  set(sigalg_rsa_pss_pss yes)
endif()
if(brainpool AND VENDOR_VERSION_ORDER VERSION_GREATER_EQUAL "5.9.0")
  set(sigalg_brainpool_tls13 yes)
endif()
# Several credentials: one per context in wolfSSL; the harness keeps a list and loads, in the
# certificate callback (wolfSSL_CTX_set_cert_cb), the first one whose key has a scheme the peer
# offered (wolfSSL_get_client_suites_sigalgs, wolfSSL_get_sigalg_info: in 5.7.2, not in 5.5.2, no
# preset between them). A server only: on a client the callback runs before wolfSSL reads the
# CertificateRequest (DoTls13CertificateRequest), and no API gives its schemes, so a client holds
# one credential (no multiple_client_credentials). The certificate_authorities extension of the ClientHello and the
# CertificateRequest (wolfSSL_CTX_set0_CA_list: in 5.8.4, not in 5.8.0; 5.7.2 writes it in a
# CertificateRequest only)
if(VENDOR_VERSION_ORDER VERSION_GREATER_EQUAL "5.7.2")
  set(multiple_credentials yes)
endif()
if(VENDOR_VERSION_ORDER VERSION_GREATER_EQUAL "5.8.4")
  set(allow_setting_certificate_authorities yes)
endif()
if(sm)
  set(sigalg_sm2 yes)
endif()
# Key-exchange groups (wolfssl/ssl.h, src/tls.c): ffdhe2048 in every build (HAVE_FFDHE_2048), the
# others with the options above; curveSM2 with sm (WOLFSSL_SM2)
set(group_ffdhe2048 yes)
if(curve448 AND VENDOR_VERSION_ORDER VERSION_GREATER_EQUAL "4.4.0")
  set(group_x448 yes)
endif()
if(ffdhe)
  set(group_ffdhe3072 yes)
  set(group_ffdhe4096 yes)
  set(group_ffdhe6144 yes)
  set(group_ffdhe8192 yes)
endif()
if(brainpool)
  set(group_brainpool yes)
  if(VENDOR_VERSION_ORDER VERSION_GREATER_EQUAL "5.9.0")
    set(group_brainpool_tls13 yes)
  endif()
endif()
if(sm)
  set(group_curvesm2 yes)
endif()
# ML-KEM and the hybrids of RFC 10024 (wolfssl/ssl.h, src/tls.c); no curveSM2MLKEM768
# The key exchanges of TLS 1.2 (tlspuffin fn_kx12): DHE (with the DH group the harness sets, or a
# group of RFC 7919 the client offers: WOLFSSL_HAVE_FFDHE negotiation in TLS 1.2 in every version);
# static RSA and DH_anon with their options; no ECDH_anon (not implemented). The extended master
# secret (HAVE_EXTENDED_MASTER, on by default); a client disables it
# (wolfSSL_CTX_DisableExtendedMasterSecret); a server disables or requires it from 5.9.4 on.
set(kx_dhe yes)
set(ffdhe_tls12 yes)
set(allow_setting_dh_parameters yes)
if(static_rsa)
  set(kx_rsa yes)
endif()
if(anon)
  set(kx_dh_anon yes)
endif()
# The record protections of TLS 1.2 (tlspuffin crypto_tables, fn_record; wolfssl/internal.h,
# BUILD_TLS_*): AES-CBC with HMAC-SHA1, -SHA256 and -SHA384 (ECDHE, DHE_RSA; RSA with static_rsa);
# ChaCha20-Poly1305; AES-CCM with aesccm (ECDHE_ECDSA AES-128-CCM, AES-128 and AES-256-CCM_8; RSA
# CCM_8 with static_rsa); the NULL cipher with nullcipher (ECDHE_ECDSA_WITH_NULL_SHA; RSA with
# static_rsa); Triple DES with des3. Encrypt-then-MAC (HAVE_ENCRYPT_THEN_MAC, on by default),
# disabled with wolfSSL_AllowEncryptThenMac; the truncated MAC with truncatedhmac (a client asks
# for it, a server accepts it).
set(cipher_cbc yes)
set(cipher_cbc_sha384 yes)
set(cipher_chacha12 yes)
set(encrypt_then_mac yes)
set(allow_disabling_etm yes)
if(aesccm)
  set(cipher_ccm12 yes)
endif()
if(nullcipher)
  set(cipher_null yes)
endif()
if(des3)
  set(cipher_3des yes)
endif()
if(truncatedhmac)
  set(truncated_hmac yes)
endif()
set(extended_master_secret yes)
set(allow_setting_ems yes)
set(allow_disabling_ems_client yes)
if(VENDOR_VERSION_ORDER VERSION_GREATER_EQUAL "5.9.4")
  set(allow_disabling_ems yes)
  set(allow_requiring_ems yes)
endif()
if(mlkem AND VENDOR_VERSION_ORDER VERSION_GREATER_EQUAL "5.8.0")
  set(group_mlkem512 yes)
  set(group_mlkem768 yes)
  set(group_mlkem1024 yes)
  set(group_x25519mlkem768 yes)
  set(group_secp256r1mlkem768 yes)
  set(group_secp384r1mlkem1024 yes)
endif()

if(NOT postauth)
  set(disable_postauth yes)
endif()
