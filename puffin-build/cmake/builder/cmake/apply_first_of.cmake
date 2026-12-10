# Applies to DIR the first of PATCHES ('|'-separated) that applies (see patch(FIRST_OF) in
# Builder.cmake). usage: cmake -DDIR=<dir> -DPATCHES=<a.patch>|<b.patch> -P apply_first_of.cmake
string(REPLACE "|" ";" patches "${PATCHES}")
foreach(patch IN LISTS patches)
  execute_process(COMMAND git -C "${DIR}" --git-dir= apply --check "${patch}"
                  RESULT_VARIABLE rc OUTPUT_QUIET ERROR_QUIET)
  if(rc EQUAL 0)
    execute_process(COMMAND git -C "${DIR}" --git-dir= apply -v --stat --apply "${patch}"
                    RESULT_VARIABLE rc)
    if(NOT rc EQUAL 0)
      message(FATAL_ERROR "cannot apply ${patch}")
    endif()
    return()
  endif()
endforeach()
message(FATAL_ERROR "none of these patches applies to ${DIR}: ${PATCHES}")
