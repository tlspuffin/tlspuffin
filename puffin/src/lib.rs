#![allow(unused_doc_comments)]

pub mod agent;
pub mod algebra;
pub mod claims;
pub mod cli;
pub mod codec;
pub mod differential;
pub mod error;
pub mod execution;
pub mod experiment;
pub mod fuzzer;
pub mod graphviz;
pub mod harness;
pub mod log;
pub mod protocol;
pub mod put;
pub mod put_registry;
pub mod stream;
pub mod test_utils;
pub mod trace;
pub mod trace_helper;

pub use {libafl, libafl_bolts, linkme, paste};

extern crate alloc;

/// `vec!` and `Vec`, which derives such as `Comparable` name bare: `#[signature]` glob-imports
/// them, so that their output also compiles in `no_std` crates.
#[doc(hidden)]
pub mod __alloc {
    pub use alloc::vec;
    pub use alloc::vec::Vec;
}
