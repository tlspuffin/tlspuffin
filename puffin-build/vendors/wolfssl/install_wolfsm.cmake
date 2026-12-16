# The SM2, SM3 and SM4 of wolfSSL (option sm): wolfSSL ships their build configuration but not their
# code (wolfcrypt/src/sm3.c is an `#error "See https://github.com/wolfSSL/wolfsm"`). This clones
# wolfsm at COMMIT and copies its sources into the tree at SOURCE_DIR, as wolfsm's install.sh does.
# wolfsm has no release: each wolfSSL version takes the commit pinned for it in builder.cmake.
# License: GPL-2.0-or-later (the headers of its sources), as wolfSSL.
set(WOLFSM "${SOURCE_DIR}/.wolfsm")
file(REMOVE_RECURSE "${WOLFSM}")
execute_process(
  COMMAND git clone --quiet https://github.com/wolfSSL/wolfsm.git "${WOLFSM}"
  RESULT_VARIABLE result)
if(NOT result EQUAL 0)
  message(FATAL_ERROR "install_wolfsm: cannot clone wolfsm")
endif()
execute_process(
  COMMAND git -C "${WOLFSM}" -c advice.detachedHead=false checkout --quiet "${COMMIT}"
  RESULT_VARIABLE result)
if(NOT result EQUAL 0)
  message(FATAL_ERROR "install_wolfsm: no commit ${COMMIT} in wolfsm")
endif()

file(GLOB headers "${WOLFSM}/sm2.h" "${WOLFSM}/sm3.h" "${WOLFSM}/sm4.h")
file(GLOB sources "${WOLFSM}/sm2.c" "${WOLFSM}/sm3.c" "${WOLFSM}/sm4.c" "${WOLFSM}/sp_sm2_*.c"
  "${WOLFSM}/*.S")
list(LENGTH headers n_headers)
if(NOT n_headers EQUAL 3 OR NOT EXISTS "${SOURCE_DIR}/wolfssl/wolfcrypt/sm3.h")
  message(FATAL_ERROR "install_wolfsm: wolfsm ${COMMIT} or the wolfSSL tree is not as expected")
endif()
file(COPY ${headers} DESTINATION "${SOURCE_DIR}/wolfssl/wolfcrypt")
file(COPY ${sources} DESTINATION "${SOURCE_DIR}/wolfcrypt/src")
file(REMOVE_RECURSE "${WOLFSM}")
