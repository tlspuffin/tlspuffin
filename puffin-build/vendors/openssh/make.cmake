# Build the OpenSSH programs of this version with the instrumentation: sshd, and sshd-session and
# sshd-auth where the version has them (OpenSSH 9.8 and 10.0 split them out of sshd). The sanitizer
# and coverage flags go to the compiler and linker here only, not to configure: its test programs
# would run with them (an ASan one never ends, "select and/or poll works with descriptor rlimit").
# Usage: cmake -DSOURCE_DIR=<dir> -DHOOKS_DIR=<vendors/openssh> -DCC=<compiler> -DFLAGS=<flags> -DJOBS=<n>
#   -P make.cmake
file(READ "${SOURCE_DIR}/Makefile" makefile)
set(targets sshd)
foreach(t sshd-session sshd-auth)
  string(FIND "${makefile}" "\n${t}$(EXEEXT):" at)
  if(NOT at EQUAL -1)
    list(APPEND targets ${t})
  endif()
endforeach()
execute_process(
  COMMAND make -C "${SOURCE_DIR}" -j${JOBS} "CC=${CC} ${FLAGS}" "LD=${CC} ${FLAGS}" ${targets}
  RESULT_VARIABLE rc)
if(NOT rc EQUAL 0)
  message(FATAL_ERROR "make ${targets} failed (${rc})")
endif()
# the accounts' shell (puffin_ossh_shell.c), not instrumented: it is no part of OpenSSH
execute_process(
  COMMAND ${CC} -O2 -o "${SOURCE_DIR}/puffin-shell" "${HOOKS_DIR}/puffin_ossh_shell.c"
  RESULT_VARIABLE rc)
if(NOT rc EQUAL 0)
  message(FATAL_ERROR "puffin-shell failed (${rc})")
endif()
