# OpenSSH part of the vendor metadata script, sourced by
# puffin-build/cmake/builder/cmake/vendorinfo.sh.in (see there for the contract).

function detected_version() {
    header_define "${INSTALL_DIR}/include/puffin_ossh_build.h" PUFFIN_OSSH_VERSION
}

# The claims come from the hooks (puffin_ossh_hooks.c) linked into the programs, not from an archive.
if "${NM}" "${INSTALL_DIR}/libexec/sshd-session" "${INSTALL_DIR}/sbin/sshd" 2>/dev/null | grep puffin_ossh_kex_newkeys >/dev/null; then
    INSTRUMENTATION+=("claimer")
fi
