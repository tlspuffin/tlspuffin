# AddressSanitizer builds only: let the pre-login sandbox (seccomp) allow sigaltstack.
#
# ASan's no-return hook (__asan_handle_no_return, before exit, fatal, longjmp) queries the alternate
# signal stack with sigaltstack, which OpenSSH's filter does not allow: sshd-auth was killed with
# SIGSYS at its first exit after a login. The call changes nothing the sandbox protects.
# Usage: cmake -DFILE=<sandbox-seccomp-filter.c> -P allow_sigaltstack.cmake
file(READ "${FILE}" content)
string(FIND "${content}" "SC_ALLOW(__NR_sigaltstack)" already)
if(NOT already EQUAL -1)
  return()
endif()
set(anchor "#ifdef __NR_getpid\n\tSC_ALLOW(__NR_getpid),\n#endif")
string(FIND "${content}" "${anchor}" at)
if(at EQUAL -1)
  message(FATAL_ERROR "allow_sigaltstack.cmake: no getpid rule in ${FILE}")
endif()
string(REPLACE "${anchor}" "${anchor}\n#ifdef __NR_sigaltstack\n\tSC_ALLOW(__NR_sigaltstack), /* puffin: ASan's no-return hook */\n#endif" content "${content}")
file(WRITE "${FILE}" "${content}")
