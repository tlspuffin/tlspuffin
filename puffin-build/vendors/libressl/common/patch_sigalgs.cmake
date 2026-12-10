# Patch ssl_sigalgs.c to reorder the default signature algorithm preference lists.
# LibreSSL defaults to RSA_PSS_SHA512 first, while OpenSSL defaults to RSA_PSS_SHA256.
# This reordering aligns LibreSSL with OpenSSL for differential fuzzing: the SHA-256 sigalgs move
# before the SHA-512 ones, in the layout of the releases or in that of the development branch
# (libressl:upstream), which adds the RSA-PSS-PSS sigalgs.
file(READ "${FILE}" content)

# the sigalgs of one hash, in LibreSSL's order
function(sigalgs_of out bits curve pss_pss)
  set(group "SIGALG_RSA_PSS_RSAE_SHA${bits},")
  if(pss_pss)
    string(APPEND group "\n\tSIGALG_RSA_PSS_PSS_SHA${bits},")
  endif()
  string(APPEND group "\n\tSIGALG_RSA_PKCS1_SHA${bits},\n\tSIGALG_ECDSA_${curve}_SHA${bits},")
  set(${out} "${group}" PARENT_SCOPE)
endfunction()

# Reorder the list <name>: SHA-512, SHA-384, SHA-256 becomes SHA-256, SHA-384, SHA-512
function(reorder name)
  foreach(pss_pss FALSE TRUE)
    sigalgs_of(g512 512 SECP521R1 ${pss_pss})
    sigalgs_of(g384 384 SECP384R1 ${pss_pss})
    sigalgs_of(g256 256 SECP256R1 ${pss_pss})
    set(before "${content}")
    string(REPLACE
      "const uint16_t ${name}[] = {\n\t${g512}\n\t${g384}\n\t${g256}"
      "const uint16_t ${name}[] = {\n\t${g256}\n\t${g384}\n\t${g512}"
      content "${content}")
    if(NOT "${content}" STREQUAL "${before}")
      set(content "${content}" PARENT_SCOPE)
      return()
    endif()
  endforeach()
  message(FATAL_ERROR
    "patch_sigalgs: ${name} reordering had no effect in '${FILE}'.\n"
    "The LibreSSL source may have changed (renamed variables, added/removed sigalgs, "
    "or changed whitespace). Update this patch to match the new source.")
endfunction()

reorder(tls13_sigalgs)
reorder(tls12_sigalgs)

file(WRITE "${FILE}" "${content}")
