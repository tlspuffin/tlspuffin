# Suppress the build of wolfSSH's test programs by `make`.
#
# Up to 1.4.17, tests/include.am adds tests/unit.test, tests/api.test and tests/testsuite.test to
# noinst_PROGRAMS as well as check_PROGRAMS, so a plain `make` links them. As full executables they
# need the puffin harness RNG shim (`puffin_wolfssl_seed`, provided only by the final harness link),
# and the link fails (see suppress_portfwd.cmake). Later versions list them in check_PROGRAMS only.
# Drop the noinst_PROGRAMS entry: `make check` still builds them. Idempotent; a no-op when absent.
#
# Invoked with -DFILE=<SOURCE_DIR>/tests/include.am.

if(NOT EXISTS "${FILE}")
  return()
endif()
file(READ "${FILE}" content)
# noinst_PROGRAMS += a \<newline> b ... : the assignment and its continuation lines
string(REGEX REPLACE "noinst_PROGRAMS[ \t]*\\+=([^\n]*\\\\\n)*[^\n]*\n" "" patched "${content}")
if(patched STREQUAL content)
  message(STATUS "PUFFIN wolfssh: no test programs in noinst_PROGRAMS in ${FILE}")
else()
  file(WRITE "${FILE}" "${patched}")
  message(STATUS "PUFFIN wolfssh: test programs no longer built by make in ${FILE}")
endif()
