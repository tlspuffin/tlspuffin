use_languages(C)

include(ProcessorCount)

# OpenSSH's server, run by sshpuffin as processes (sshpuffin/harness/openssh/src/put.c). Every
# program links the harness's runtime (puffin_ossh_rt.c: coverage, settling, crashes, accounts)
# through the wraps below, and the hooks of the claims and the key log (instrument.cmake).
set(OSSH_DIR "${CMAKE_CURRENT_LIST_DIR}")
set(RT_OBJ "${CMAKE_BINARY_DIR}/puffin_ossh_rt.o")
set(WRAPS "-Wl,--wrap=ppoll,--wrap=poll,--wrap=_exit,--wrap=getpwnam,--wrap=getspnam,--wrap=dup,--wrap=dup2,--wrap=dup3,--wrap=close,--wrap=read")

set(FLAGS "")
set(OPT "-O1")
if(asan)
  string(APPEND FLAGS " -fsanitize=address")
endif()
if(sancov)
  string(APPEND FLAGS " -fsanitize-coverage=trace-pc-guard")
endif()
if(gcov)
  string(APPEND FLAGS " -ftest-coverage -fprofile-arcs")
  set(OPT "-O0")
endif()
if(llvm_cov)
  string(APPEND FLAGS " -fprofile-instr-generate -fcoverage-mapping")
  set(OPT "-O0")
endif()
ProcessorCount(JOBS)
if(JOBS EQUAL 0 OR JOBS GREATER 16)
  set(JOBS 16)
endif()

list(APPEND PATCH_COMMANDS COMMAND ${CMAKE_COMMAND} -DSOURCE_DIR=<SOURCE_DIR> -DHOOKS_DIR=${OSSH_DIR} -P "${OSSH_DIR}/instrument.cmake")
if(asan)
  list(APPEND PATCH_COMMANDS COMMAND ${CMAKE_COMMAND} -DFILE=<SOURCE_DIR>/sandbox-seccomp-filter.c -P "${OSSH_DIR}/allow_sigaltstack.cmake")
endif()

list(APPEND CONFIGURE_COMMANDS COMMAND
  ${CMAKE_C_COMPILER} -O2 -g -fPIC -DOPENSSL_API_COMPAT=0x10100000L -Wno-deprecated-declarations
    -c "${OSSH_DIR}/puffin_ossh_rt.c" "-I${OSSH_DIR}" -o "${RT_OBJ}")
list(APPEND CONFIGURE_COMMANDS COMMAND autoreconf --install --force <SOURCE_DIR>)
list(APPEND CONFIGURE_COMMANDS COMMAND
  ${CMAKE_COMMAND} -E chdir <SOURCE_DIR>
  ${CMAKE_COMMAND} -E env
    "CC=${CMAKE_C_COMPILER}"
    "CFLAGS=-g ${OPT}"
    "LDFLAGS=${WRAPS}"
    "LIBS=${RT_OBJ}"
    # crypt() is the runtime's (the harness's accounts), and libmd's SHA-2 would come from the host
    ac_cv_lib_crypt_crypt=no
    ac_cv_search_SHA256Update=no
  ./configure "--prefix=${CMAKE_INSTALL_PREFIX}" --without-pam
    "--with-privsep-path=${CMAKE_INSTALL_PREFIX}/var/empty" --with-sandbox=seccomp_filter)

list(APPEND BUILD_COMMANDS COMMAND
  ${CMAKE_COMMAND} -DSOURCE_DIR=<SOURCE_DIR> "-DHOOKS_DIR=${OSSH_DIR}" "-DCC=${CMAKE_C_COMPILER}" "-DFLAGS=${FLAGS}"
    -DJOBS=${JOBS} -P "${OSSH_DIR}/make.cmake")

list(APPEND INSTALL_COMMANDS COMMAND
  ${CMAKE_COMMAND} -DSOURCE_DIR=<SOURCE_DIR> "-DPREFIX=${CMAKE_INSTALL_PREFIX}" "-DHOOKS_DIR=${OSSH_DIR}"
    -P "${OSSH_DIR}/install.cmake")
