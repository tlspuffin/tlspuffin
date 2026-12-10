# wolfSSH part of the vendor metadata script, sourced by
# puffin-build/cmake/builder/cmake/vendorinfo.sh.in (see there for the contract).

# The session-id accessor added by instrument_claims.cmake: the harness's claims need it.
CLAIM_SYMBOLS=(puffin_wolfssh_get_session_id)

function detected_version() {
    header_define "${INSTALL_DIR}/include/wolfssh/version.h" LIBWOLFSSH_VERSION_STRING
}

# The PUT capabilities of this build (sshpuffin's registry, `Factory::supports`): keyboard_interactive
# when the library was compiled with it, which features_header.cmake records in the installed
# puffin_features.h. (sshpuffin's build.rs derives it the same way for builds older than this line.)
if grep -qx '#define WOLFSSH_KEYBOARD_INTERACTIVE' "${INSTALL_DIR}/include/wolfssh/puffin_features.h" 2>/dev/null; then
    CAPABILITIES+=(keyboard_interactive)
fi
