# wolfSSH builder.
#
# wolfSSH depends on wolfSSL built with --enable-ssh (which defines
# WOLFSSL_WOLFSSH and the crypto wolfSSH needs). puffin-build has no
# cross-vendor dependency mechanism and fetches a single source (wolfSSH), so we
# build wolfSSL ourselves as the first configure step, then build wolfSSH
# against it. Both are static, with the instrumentation of the build (ASan, sancov, gcov,
# llvm_cov), as the other vendors. The
# wolfSSL archive + headers are copied into the install dir so the resulting
# vendor is self-contained for the harness link.
#
# Both projects are autotools-only, so autogen.sh needs libtoolize; we locate it
# (it may live outside /usr/bin, e.g. a Nix store) and put its dir on PATH.

use_languages(C)

include(ExternalProject)

# ── locate libtoolize (autotools dependency) ─────────────────────────────────
find_program(LIBTOOLIZE_EXE NAMES libtoolize glibtoolize)
if(NOT LIBTOOLIZE_EXE)
  message(FATAL_ERROR "wolfssh builder: libtoolize not found (needed by autogen.sh)")
endif()
get_filename_component(LIBTOOLIZE_DIR "${LIBTOOLIZE_EXE}" DIRECTORY)
set(BUILD_PATH "${LIBTOOLIZE_DIR}:$ENV{PATH}")

# ── assemble CFLAGS (instrumentation toggled by options) ─────────────────────
set(WS_CFLAGS "-g -fPIC")
if(asan)
  set(WS_CFLAGS "${WS_CFLAGS} -fsanitize=address -static-libsan")
endif()
if(sancov)
  set(WS_CFLAGS "${WS_CFLAGS} -fsanitize-coverage=trace-pc-guard")
endif()
if(llvm_cov)
  set(WS_CFLAGS "${WS_CFLAGS} -fprofile-instr-generate -fcoverage-mapping -O0")
endif()
if(gcov)
  set(WS_CFLAGS "${WS_CFLAGS} -ftest-coverage -fprofile-arcs -O0")
endif()

# Expose the session id (exchange hash H of the first KEX, RFC 4253 §7.2) and the
# secrets (H, K) of each key exchange to the claim layer, so that the decryption
# recipe derives the keys of every epoch of the PUT's output from the PUT itself
# instead of reconstructing them from the wire and a (mutation-stale) hard-coded
# client KEXINIT. Mirrors the libssh instrument. Pure observation; no behaviour
# change. src/ssh.c already includes <wolfssh/internal.h>, so the WOLFSSH struct
# is in scope.
list(APPEND PATCH_COMMANDS COMMAND ${CMAKE_COMMAND} -DFILE=<SOURCE_DIR>/src/ssh.c -P "${CMAKE_CURRENT_LIST_DIR}/instrument_claims.cmake")
# The key log of the wire tap: records K, H and the session id at every key derivation
# (GenerateKeys, src/internal.c). Pure observation, see instrument_keylog.cmake.
list(APPEND PATCH_COMMANDS COMMAND ${CMAKE_COMMAND} -DFILE=<SOURCE_DIR>/src/internal.c -P "${CMAKE_CURRENT_LIST_DIR}/instrument_keylog.cmake")

# --enable-fwd (below) builds examples/portfwd unconditionally (gated on BUILD_FWD,
# not BUILD_EXAMPLES); that example can't link against the harness RNG shim and
# would break `make install`. Suppress it so only the library is built.
list(APPEND PATCH_COMMANDS COMMAND ${CMAKE_COMMAND} -DFILE=<SOURCE_DIR>/examples/portfwd/include.am -P "${CMAKE_CURRENT_LIST_DIR}/suppress_portfwd.cmake")
# Up to 1.4.17 `make` also links the test programs, which cannot link against the harness RNG shim.
list(APPEND PATCH_COMMANDS COMMAND ${CMAKE_COMMAND} -DFILE=<SOURCE_DIR>/tests/include.am -P "${CMAKE_CURRENT_LIST_DIR}/suppress_tests.cmake")

set(WOLFSSL_PREFIX "${CMAKE_BINARY_DIR}/wolfssl_install")

# ── step 1: build wolfSSL (--enable-ssh) before configuring wolfSSH ──────────
# Delegated to a helper script (robust quoting) and run as the first CONFIGURE
# command so ordering is guaranteed within the single `vendor` ExternalProject.
list(APPEND CONFIGURE_COMMANDS COMMAND
  ${CMAKE_COMMAND} -E env "PATH=${BUILD_PATH}"
    bash "${CMAKE_CURRENT_LIST_DIR}/build_wolfssl_dep.sh"
      "${WOLFSSL_PREFIX}" "${WS_CFLAGS}" "${CMAKE_C_COMPILER}"
)

# ── step 2: build wolfSSH against that wolfSSL ───────────────────────────────
autotools_builder(
  ENV
    "PATH=${BUILD_PATH}"
  FEATURES
    --enable-static
    --disable-shared
    --disable-examples
    # TCP/IP forwarding (-DWOLFSSH_FWD): compiles in server-side direct-tcpip /
    # tcpip-forward handling + wolfSSH_CTX_SetFwdCb so the harness can wire a
    # forwarding-authorization callback (issue #1047 items 2-4). The portfwd example
    # it would otherwise pull in is suppressed by suppress_portfwd.cmake above.
    --enable-fwd
    # Keyboard-interactive authentication (RFC 4256; sshpuffin plan item A, 2026-11-30): off by
    # default in wolfSSH. Versions whose configure lacks the option ignore it (with a warning);
    # features_header.cmake records whether the library has it, for the harness.
    --enable-keyboard-interactive
    --with-wolfssl=${WOLFSSL_PREFIX}
  CFLAGS
    -g
    -fPIC
    $<$<BOOL:${asan}>:-fsanitize=address>
    $<$<BOOL:${asan}>:-static-libsan>
    $<$<BOOL:${sancov}>:-fsanitize-coverage=trace-pc-guard>
    $<$<BOOL:${llvm_cov}>:-fprofile-instr-generate>
    $<$<BOOL:${llvm_cov}>:-fcoverage-mapping>
    $<$<BOOL:${llvm_cov}>:-O0>
    $<$<BOOL:${gcov}>:-ftest-coverage>
    $<$<BOOL:${gcov}>:-fprofile-arcs>
    $<$<BOOL:${gcov}>:-O0>
)

# ── step 3: make the install self-contained (bundle wolfSSL) ─────────────────
list(APPEND INSTALL_COMMANDS
  COMMAND ${CMAKE_COMMAND} -E make_directory "${CMAKE_INSTALL_PREFIX}/lib"
  COMMAND ${CMAKE_COMMAND} -E copy "${WOLFSSL_PREFIX}/lib/libwolfssl.a" "${CMAKE_INSTALL_PREFIX}/lib/"
  COMMAND ${CMAKE_COMMAND} -E copy_directory "${WOLFSSL_PREFIX}/include/wolfssl" "${CMAKE_INSTALL_PREFIX}/include/wolfssl"
  # the library's header-affecting options, for the harness (see features_header.cmake)
  COMMAND ${CMAKE_COMMAND} -DSOURCE_DIR=<SOURCE_DIR> "-DOUT=${CMAKE_INSTALL_PREFIX}/include/wolfssh/puffin_features.h"
    -P "${CMAKE_CURRENT_LIST_DIR}/features_header.cmake"
)

# Capabilities advertised in .metadata (none special yet).
