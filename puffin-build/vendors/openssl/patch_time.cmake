# The deterministic clock of patches/deterministic-time.patch, for OpenSSL 3.5.0 and later and the
# development branch (openssl:upstream), whose crypto/time.c the patch no longer fits:
# ossl_time_now() returns ossl_time_zero().
file(READ "${FILE}" content)
set(before "${content}")
string(REPLACE
  "OSSL_TIME ossl_time_now(void)\n{\n"
  "OSSL_TIME ossl_time_now(void)\n{\n    return ossl_time_zero(); /* tlspuffin: a deterministic clock */\n"
  content "${content}")
if("${content}" STREQUAL "${before}")
  message(FATAL_ERROR "patch_time: no ossl_time_now() to rewrite in '${FILE}'")
endif()
file(WRITE "${FILE}" "${content}")
