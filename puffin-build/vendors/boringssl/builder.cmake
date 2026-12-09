use_languages(C CXX)

patch(FILE ${CMAKE_CURRENT_LIST_DIR}/patches/no_asan.patch)
patch(FILE ${CMAKE_CURRENT_LIST_DIR}/patches/extract_transcript.patch)
patch(FILE ${CMAKE_CURRENT_LIST_DIR}/patches/reset_drbg.patch)
patch(FILE ${CMAKE_CURRENT_LIST_DIR}/patches/per_message_records.patch)

# Swap TLS 1.3 cipher preference: AES-256-GCM first (matching OpenSSL default).
list(APPEND PATCH_COMMANDS COMMAND ${CMAKE_COMMAND} -DFILE=<SOURCE_DIR>/ssl/handshake_client.cc -P "${CMAKE_CURRENT_LIST_DIR}/patch_cipher_order.cmake")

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
set(tls12_session_resumption yes)
set(tls13_session_resumption yes)
set(transcript_extraction yes)
set(client_authentication_transcript_extraction yes)
set(allow_setting_tls12_ciphers yes)
set(allow_setting_tls13_ciphers no)
set(allow_setting_sigalgs yes)
# X509_VERIFY_PARAM_set1_host, set1_ip_asc and set1_email
set(peer_identity_dns yes)
set(peer_identity_ip yes)
set(peer_identity_email yes)

list(APPEND INSTALL_COMMANDS COMMAND ${CMAKE_COMMAND} -E make_directory "<INSTALL_DIR>/${CMAKE_INSTALL_LIBDIR}/")
list(APPEND INSTALL_COMMANDS COMMAND ${CMAKE_COMMAND} -E make_directory "<INSTALL_DIR>/${CMAKE_INSTALL_INCLUDEDIR}/")
list(APPEND INSTALL_COMMANDS COMMAND ${CMAKE_COMMAND} -E copy "<BINARY_DIR>/libcrypto.a" "<INSTALL_DIR>/${CMAKE_INSTALL_LIBDIR}/")
list(APPEND INSTALL_COMMANDS COMMAND ${CMAKE_COMMAND} -E copy "<BINARY_DIR>/libssl.a"       "<INSTALL_DIR>/${CMAKE_INSTALL_LIBDIR}/")
list(APPEND INSTALL_COMMANDS COMMAND ${CMAKE_COMMAND} -E copy_directory "<SOURCE_DIR>/include"  "<INSTALL_DIR>/${CMAKE_INSTALL_INCLUDEDIR}")
# Copy internal headers for harness access to ssl/internal.h, ssl/handshake.h, etc.
list(APPEND INSTALL_COMMANDS COMMAND ${CMAKE_COMMAND} -E copy_directory "<SOURCE_DIR>/ssl"  "<INSTALL_DIR>/${CMAKE_INSTALL_INCLUDEDIR}/ssl")
# Copy crypto internal headers (required by ssl/internal.h relative includes)
list(APPEND INSTALL_COMMANDS COMMAND ${CMAKE_COMMAND} -E copy_directory "<SOURCE_DIR>/crypto"  "<INSTALL_DIR>/${CMAKE_INSTALL_INCLUDEDIR}/crypto")
