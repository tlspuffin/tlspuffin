# Swap BoringSSL's default TLS 1.3 cipher preference: AES-256-GCM first (matching OpenSSL).
#
# usage: cmake -DSOURCE_DIR=<dir> -P patch_cipher_order.cmake
#
# BoringSSL's default kCiphersAESHardware[] puts AES-128-GCM before AES-256-GCM.
# OpenSSL defaults to AES-256-GCM first. For differential fuzzing, both PUTs
# must negotiate the same cipher. This patch swaps the order so BoringSSL's
# client prefers AES-256-GCM, matching OpenSSL.
#
# The table is in ssl/handshake_client.cc before 0.20260903.0 and in ssl/ssl_cipher.cc
# (ssl_create_default_tls13_cipher_list, shared by client and server) since: exactly one of them
# must be patched, otherwise the build fails. In the second, the table's equal-preference flags
# group AES-128 and AES-256 (and ChaCha20) for a server, which then follows the client's order:
# the swap changes the client's preference only.

if(NOT SOURCE_DIR)
  message(FATAL_ERROR "usage: cmake -DSOURCE_DIR=<dir> -P patch_cipher_order.cmake")
endif()

set(PATCHED_FILES "")

# swap the first two entries of kCiphersAESHardware[] in <file>, whose entries are indented by
# <indent>, if the file has them in the default order
function(swap_aes_order FILE INDENT)
  set(path "${SOURCE_DIR}/${FILE}")
  if(NOT EXISTS "${path}")
    return()
  endif()

  file(READ "${path}" content)
  set(before "${content}")
  string(REPLACE
    "static const uint16_t kCiphersAESHardware[] = {\n${INDENT}SSL_CIPHER_AES_128_GCM_SHA256,\n${INDENT}SSL_CIPHER_AES_256_GCM_SHA384,"
    "static const uint16_t kCiphersAESHardware[] = {\n${INDENT}SSL_CIPHER_AES_256_GCM_SHA384,\n${INDENT}SSL_CIPHER_AES_128_GCM_SHA256,"
    content "${content}")

  if(NOT "${content}" STREQUAL "${before}")
    file(WRITE "${path}" "${content}")
    set(PATCHED_FILES ${PATCHED_FILES} "${FILE}" PARENT_SCOPE)
  endif()
endfunction()

swap_aes_order("ssl/handshake_client.cc" "        ") # before 0.20260903.0
swap_aes_order("ssl/ssl_cipher.cc" "      ")         # 0.20260903.0 and later

list(LENGTH PATCHED_FILES patched)
if(NOT patched EQUAL 1)
  message(FATAL_ERROR
    "patch_cipher_order: the default TLS 1.3 cipher order was patched in ${patched} files "
    "(${PATCHED_FILES}), not in one, under '${SOURCE_DIR}'.\n"
    "BoringSSL may have moved or changed kCiphersAESHardware[]: update this patch to match.")
endif()
message(STATUS "patch_cipher_order: AES-256-GCM first in ${PATCHED_FILES}")
