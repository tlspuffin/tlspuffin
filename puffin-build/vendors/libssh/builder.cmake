use_languages(C)

# Expose the session id (exchange hash H of the first KEX, RFC 4253 §7.2) and the
# secrets (H, K) of each key exchange to the claim layer, so that the decryption
# recipe derives the keys of every epoch of the PUT's output from the PUT itself
# instead of reconstructing them from the wire and a (mutation-stale) hard-coded
# client KEXINIT. Pure observation; no behaviour change. instrument_claims.cmake
# handles the fields of every version in presets.toml.
list(APPEND PATCH_COMMANDS COMMAND ${CMAKE_COMMAND} -DFILE=<SOURCE_DIR>/src/packet.c -P "${CMAKE_CURRENT_LIST_DIR}/instrument_claims.cmake")
# The host-key record of the entity-authentication invariant C1: wraps the client's one host-key
# signature verification (packet_cb.c) to record that it succeeded. Pure observation; not applied
# where packet_cb.c has no single such call (libssh 0.8.x), see instrument_hostkey.cmake.
list(APPEND PATCH_COMMANDS COMMAND ${CMAKE_COMMAND} -DFILE=<SOURCE_DIR>/src/packet_cb.c -P "${CMAKE_CURRENT_LIST_DIR}/instrument_hostkey.cmake")
# The key log of the wire tap: records K, H and the session id at every key derivation, which is in
# kex.c from libssh 0.10 on and in dh.c in 0.8.x; the instrument changes only the file that defines
# ssh_generate_session_keys. Pure observation, see instrument_keylog.cmake.
list(APPEND PATCH_COMMANDS COMMAND ${CMAKE_COMMAND} -DFILE=<SOURCE_DIR>/src/kex.c -P "${CMAKE_CURRENT_LIST_DIR}/instrument_keylog.cmake")
list(APPEND PATCH_COMMANDS COMMAND ${CMAKE_COMMAND} -DFILE=<SOURCE_DIR>/src/dh.c -P "${CMAKE_CURRENT_LIST_DIR}/instrument_keylog.cmake")

cmake_builder(
  TARGETS
    install

  CMAKE_FLAGS
    -DWITH_EXAMPLES=OFF
    -DWITH_GSSAPI=OFF
    -DWITH_SFTP=OFF
    -DWITH_NACL=OFF
    -DBUILD_SHARED_LIBS=OFF
    # libssh 0.8.x builds its main target shared unconditionally and only emits a
    # static archive under these knobs; newer libssh (0.9+) ignores them and uses
    # BUILD_SHARED_LIBS=OFF. Setting both keeps every version producing libssh.a.
    -DBUILD_STATIC_LIB=ON
    -DWITH_STATIC_LIB=ON
    -DCMAKE_POLICY_DEFAULT_CMP0148:STRING=OLD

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
)
