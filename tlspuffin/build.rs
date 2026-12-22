use std::path::{Path, PathBuf};

use puffin_build::harness::{Harness, Put};
use puffin_build::{harness, library, vendor_dir};

fn main() {
    // See the note in `sshpuffin/build.rs`: cargo only re-runs a build script when a declared
    // input changes, so without this a change to `VENDOR_DIR` is invisible and cargo replays the
    // previous run's link directives — silently linking the vendor tree from the last build.
    println!("cargo:rerun-if-env-changed=VENDOR_DIR");

    // `tests/term_zoo.rs` checks the mapper alone: it runs no PUT, so the jobs of the CI that
    // test one PUT each would all run the same zoo. They set `TLSPUFFIN_SKIP_TERM_ZOO`, which
    // compiles the binary empty; the `unit-tests` job, without a PUT, runs it.
    println!("cargo:rustc-check-cfg=cfg(skip_term_zoo)");
    println!("cargo:rerun-if-env-changed=TLSPUFFIN_SKIP_TERM_ZOO");
    if std::env::var_os("TLSPUFFIN_SKIP_TERM_ZOO").is_some_and(|v| !v.is_empty()) {
        println!("cargo:rustc-cfg=skip_term_zoo");
    }

    let out_dir = std::env::var("OUT_DIR").unwrap();

    let bindings_path = PathBuf::from(&out_dir).join("bindings.rs");
    bindgen::Builder::default()
        .ctypes_prefix("::libc")
        .clang_arg(format!(
            "-I{project_dir}/puffin/include",
            project_dir = puffin_build::puffin::project_dir().display()
        ))
        .allowlist_file(".*/puffin/[^/]+\\.h")
        .allowlist_recursively(false)
        .parse_callbacks(Box::new(bindgen::CargoCallbacks::new()))
        .rustified_enum(".*")
        .derive_copy(true)
        .derive_debug(true)
        .derive_eq(true)
        .derive_default(true)
        .derive_partialeq(false)
        .impl_partialeq(false)
        .impl_debug(true)
        .no_copy("^TLS_AGENT_DESCRIPTOR$")
        .blocklist_type("Claim")
        .header("include/puffin/tls.h")
        .generate()
        .expect("Unable to generate Rust bindings for tlspuffin harness")
        .write_to_file(&bindings_path)
        .expect("Couldn't write bindings!");

    println!(
        "cargo:rustc-env=RUST_BINDINGS_FILE={}",
        bindings_path.to_string_lossy()
    );

    let out_dir = Path::new(&std::env::var("OUT_DIR").unwrap()).join("harness_bundle");
    // the harness of every build of the vendor directory is linked: run again when one is added or
    // removed, not only when a build already linked changes
    let vendor_dir = vendor_dir::from_env();
    vendor_dir.print_rerun_if_changed();
    let puts: Vec<Put> = vendor_dir.all().iter().filter_map(harness).collect();

    let bundle = harness::bundle(puts).build(out_dir);
    if cfg!(target_os = "linux") {
        println!("cargo:rustc-link-arg=-no-pie");
    }
    bundle.print_cargo_metadata();
}

fn harness(library: &library::Library) -> Option<Put> {
    if !cfg!(feature = "cputs") {
        return None;
    }

    let out_dir =
        Path::new(&std::env::var("OUT_DIR").unwrap()).join(format!("harness_{}", library.id()));

    Harness::harness_for("tls", library.clone()).map(|harness| harness.wrap(out_dir).unwrap())
}
