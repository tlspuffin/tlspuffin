use puffin::put::{PutDescriptor, PutOptions};
use puffin::put_registry::PutRegistry;

use crate::protocol::SshProtocolBehavior;

// Rust FFI bindings generated from sshpuffin/include/puffin/ssh.h
pub mod bindings {
    #![allow(non_snake_case)]
    #![allow(non_camel_case_types)]
    #![allow(non_upper_case_globals)]

    include!(env!("RUST_BINDINGS_FILE"));
}

pub mod registration {
    use std::sync::Mutex;

    use once_cell::sync::Lazy;
    use puffin::put_registry::Factory;

    use crate::protocol::SshProtocolBehavior;

    pub fn all() -> Vec<Box<dyn Factory<SshProtocolBehavior>>> {
        PUTS.lock()
            .unwrap()
            .iter()
            .map(|p| p.clone_factory())
            .collect()
    }

    /// Registration macro for C harnesses compiled by puffin-build.
    #[allow(unused)]
    macro_rules! registration_c {
        (
            $id:ident, $name:expr, $harness_version:expr, $library_version:expr, $capabilities:expr
        ) => {
            // PUT ids keep the case of their name (derived names, as in tlspuffin)
            #[allow(non_snake_case)]
            mod $id {
                use crate::put::CPut;
                use crate::put_registry::bindings::SSH_PUT_INTERFACE;

                pub fn register() -> Option<CPut> {
                    let interface_ptr = unsafe { $id() };
                    if interface_ptr.is_null() {
                        log::error!("SSH PUT registration failed: {} interface is NULL", &$name);
                        return None;
                    }

                    let interface = unsafe { *interface_ptr };

                    Some(CPut::new(
                        $name,
                        $harness_version,
                        $library_version,
                        $capabilities,
                        interface,
                    ))
                }

                extern "C" {
                    fn $id() -> *const SSH_PUT_INTERFACE;
                }
            }
        };
    }

    static PUTS: Lazy<Mutex<Vec<crate::put::CPut>>> = Lazy::new(|| Mutex::new(register()));

    include!(env!("RUST_PUTS_BUNDLE_FILE"));
}

pub use registration::{catalogue_states, for_puts};

/// The names of the PUTs of `vendor` (`"libssh"`, `"wolfssh"`) in this binary, in registration
/// order (the preference order of `sort_by_preference` in `build.rs`): the PUTs whose library
/// version, `"<vendor> <version>"`, is of that vendor.
pub fn put_names(vendor: &str) -> Vec<String> {
    registration::all()
        .into_iter()
        .filter(|put| {
            put.versions().iter().any(|(component, version)| {
                component == "library" && version.split(' ').next() == Some(vendor)
            })
        })
        .map(|put| put.name())
        .collect()
}

/// The version of the library of the registered PUT `put`, from its library version
/// (`"wolfssh 1.6.0"`: `[1, 6, 0]`); `None` for a PUT this binary does not have. A build of a
/// development branch (`<vendor>:upstream`, `"libssh master"`) has no number: it is newer than
/// every release, as puffin-build orders it (`[u32::MAX]`).
pub fn library_version(put: &str) -> Option<Vec<u32>> {
    let version = registration::all()
        .into_iter()
        .find(|f| f.name() == put)?
        .versions()
        .into_iter()
        .find(|(component, _)| component == "library")?
        .1;
    let number = version.split(' ').nth(1).unwrap_or_default();
    if !number.starts_with(|c: char| c.is_ascii_digit()) {
        return Some(vec![u32::MAX]);
    }
    Some(number.split('.').map(|n| n.parse().unwrap_or(0)).collect())
}

/// The capability of a PUT that serves keyboard-interactive (RFC 4256), server and client: every
/// libssh, and a wolfSSH built with it (wolfSSH 1.6.0 here). puffin-build records it in the build's
/// metadata, and `build.rs` derives it for older builds (`with_derived_capabilities`).
pub const KEYBOARD_INTERACTIVE: &str = "keyboard_interactive";

/// Whether the registered PUT `put` has `capability` (`Factory::supports`); false for a PUT this
/// binary does not have.
pub fn put_supports(put: &str, capability: &str) -> bool {
    registration::all()
        .into_iter()
        .any(|f| f.name() == put && f.supports(capability))
}

pub fn ssh_registry() -> PutRegistry<SshProtocolBehavior> {
    let puts: Vec<_> = registration::all()
        .into_iter()
        .map(|f| (f.name(), f))
        .collect();

    if puts.is_empty() {
        panic!(
            "No SSH PUT found. \
             Build libssh into the vendor directory first: \
             `just mk_vendor libssh libssh0114` (or use the -asan variant)."
        );
    }

    let default_name = puts.first().unwrap().0.clone();
    PutRegistry::new(puts, PutDescriptor::new(default_name, PutOptions::empty()))
}
