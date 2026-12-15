# The claims and the key log of an OpenSSH build for sshpuffin: insert the hooks of
# puffin_ossh_hooks.h into kex.c and auth2.c, and build puffin_ossh_hooks.c into libssh.a. Pure
# observation. Each insertion fails the build when its anchor is gone (a new OpenSSH layout), rather
# than leaving a build without claims.
# Usage: cmake -DSOURCE_DIR=<OpenSSH sources> -DHOOKS_DIR=<this directory> -P instrument.cmake
function(insert file anchor text where)
  file(READ "${SOURCE_DIR}/${file}" content)
  string(FIND "${content}" "puffin_ossh" done)
  string(FIND "${content}" "${anchor}" at)
  if(at EQUAL -1)
    message(FATAL_ERROR "instrument.cmake: anchor not found in ${file}: ${anchor}")
  endif()
  if(where STREQUAL "before")
    string(REPLACE "${anchor}" "${text}${anchor}" content "${content}")
  else()
    string(REPLACE "${anchor}" "${anchor}${text}" content "${content}")
  endif()
  file(WRITE "${SOURCE_DIR}/${file}" "${content}")
endfunction()

file(READ "${SOURCE_DIR}/kex.c" kex)
string(FIND "${kex}" "puffin_ossh_kex_derived" already)
if(already EQUAL -1)
  insert(kex.c "#include \"kex.h\"\n" "#include \"puffin_ossh_hooks.h\"\n" after)
  insert(kex.c "\t\tkex->newkeys[mode]->mac.key = keys[ctos ? 4 : 5];\n\t}\n"
    "\tpuffin_ossh_kex_derived(kex, hash, hashlen, shared_secret);\n" after)
  insert(kex.c "\tkex_reset_dispatch(ssh);\n\tif ((r = sshpkt_start(ssh, SSH2_MSG_NEWKEYS)) != 0 ||"
    "\tpuffin_ossh_kex_newkeys(ssh->kex);\n" before)
  insert(auth2.c "#include \"kex.h\"\n" "#include \"puffin_ossh_hooks.h\"\n" after)
  insert(auth2.c "\t\tif ((r = sshpkt_start(ssh, SSH2_MSG_USERAUTH_SUCCESS)) != 0 ||"
    "\t\tpuffin_ossh_auth_success(packet_method, authctxt->user, authctxt->auth_method_key);\n" before)
  insert(Makefile.in "LIBSSH_OBJS=\${LIBOPENSSH_OBJS} \\\n" "\tpuffin_ossh_hooks.o \\\n" after)
endif()
foreach(f puffin_ossh_hooks.c puffin_ossh_hooks.h puffin_ossh_shm.h)
  configure_file("${HOOKS_DIR}/${f}" "${SOURCE_DIR}/${f}" COPYONLY)
endforeach()
