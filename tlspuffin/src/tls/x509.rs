//! The structures of X.509 certificates (RFC 5280) that the terms build.
//!
//! A certificate in a trace used to be an opaque `Vec<u8>` read from a file (`fn_alice_cert`, ...).
//! Here every structure of a certificate is a type of the mapper, each one holding its DER
//! encoding, so that the term generation and the term mutations can build and vary certificates
//! structurally (see `fn_x509.rs` for the function symbols).
//!
//! The types do not check that their content is well-formed: they are byte strings for the
//! bit-level mutations and for the parsers of the PUTs, which is what ill-formed structures need.
//! Their `Codec` is the DER itself, with no length prefix: the bytes read are all the bytes given.
//!
//! What each type holds:
//!
//! | type | holds |
//! |------|-------|
//! | [`X509Value`], [`X509Signature`] | raw bytes: the content of a string or of a general name, the value of a signature |
//! | [`X509Oid`], [`X509String`], [`X509Time`], [`X509Rdn`], [`X509Validity`], [`X509Spki`], [`X509AlgId`], [`X509Extension`], [`X509GeneralName`], [`X509Tbs`] | one whole DER element (tag, length, content) |
//! | [`X509Name`], [`X509Extensions`], [`X509GeneralNames`] | the concatenation of the elements of a list, without the SEQUENCE around it (added where the list is used) |
//! | [`X509KeyUsage`] | the bits of a `KeyUsage` as in a BIT STRING, first byte first, bit 0 being `0x80` |

use comparable::Comparable;
use extractable_macro::Extractable;
use puffin::codec::{Codec, Reader};

use crate::tls::TLSProtocolTypes;

/// The identities that the agents' configuration and the certificates of the seeds agree on.
///
/// They use the reserved names of RFC 2606 / RFC 5737 so that a seed never depends on a real name.
pub mod identity {
    /// A DNS name that a certificate can be made for and that an agent can expect.
    pub const DNS_NAME: &str = "example.com";
    /// A DNS name that is not [`DNS_NAME`], and is not matched by a wildcard for it either.
    pub const OTHER_DNS_NAME: &str = "other.example.org";
    /// An IPv4 address (RFC 5737 TEST-NET-1), textual form.
    pub const IPV4: &str = "192.0.2.1";
    /// The same address, as in an `iPAddress` general name.
    pub const IPV4_BYTES: [u8; 4] = [192, 0, 2, 1];
    /// Another IPv4 address (TEST-NET-1), textual form.
    pub const OTHER_IPV4: &str = "192.0.2.2";
    /// The same address, as in an `iPAddress` general name.
    pub const OTHER_IPV4_BYTES: [u8; 4] = [192, 0, 2, 2];
    /// An e-mail address that a certificate can be made for and that an agent can expect.
    pub const EMAIL: &str = "alice@example.com";
    /// An e-mail address that is not [`EMAIL`].
    pub const OTHER_EMAIL: &str = "bob@example.com";
}

macro_rules! der_type {
    ($(#[$doc:meta])* $name:ident) => {
        $(#[$doc])*
        #[derive(Clone, Debug, Eq, Hash, PartialEq, Extractable, Comparable)]
        #[extractable(TLSProtocolTypes)]
        pub struct $name(#[extractable_no_recursion] pub Vec<u8>);

        impl Codec for $name {
            fn encode(&self, bytes: &mut Vec<u8>) {
                bytes.extend_from_slice(&self.0);
            }

            fn read(r: &mut Reader) -> Option<Self> {
                Some(Self(r.rest().to_vec()))
            }
        }
    };
}

der_type! {
    /// The content of a string of a `Name` or of a general name: a DNS name, an IP address (its
    /// bytes), an e-mail address, a URI. Not a `Vec<u8>`, so that the symbols which take any
    /// `Vec<u8>` (keys, signatures, payloads) do not take it, and the other way round.
    X509Value
}
der_type! {
    /// The value of a signature of a certificate (the content of its `BIT STRING`).
    X509Signature
}
der_type! {
    /// An `OBJECT IDENTIFIER`.
    X509Oid
}
der_type! {
    /// A string of a `Name` or of an `otherName`: `UTF8String`, `PrintableString`, `IA5String`, ...
    X509String
}
der_type! {
    /// A `Time`: `UTCTime` or `GeneralizedTime`.
    X509Time
}
der_type! {
    /// A `Validity`: `SEQUENCE { notBefore Time, notAfter Time }`.
    X509Validity
}
der_type! {
    /// A `SubjectPublicKeyInfo`.
    X509Spki
}
der_type! {
    /// An `AlgorithmIdentifier`.
    X509AlgId
}
der_type! {
    /// An `Extension`: `SEQUENCE { extnID, critical, extnValue }`.
    X509Extension
}
der_type! {
    /// A `GeneralName`: one of the nine alternatives of RFC 5280 section 4.2.1.6.
    X509GeneralName
}
der_type! {
    /// A `TBSCertificate`.
    X509Tbs
}
der_type! {
    /// A `RelativeDistinguishedName`: `SET { SEQUENCE { type, value } }`.
    X509Rdn
}
der_type! {
    /// The RDNs of a `Name` (a `RelativeDistinguishedName` each), without the enclosing SEQUENCE.
    X509Name
}
der_type! {
    /// The `Extension`s of a certificate, without the enclosing SEQUENCE.
    X509Extensions
}
der_type! {
    /// A list of `GeneralName`s, without the enclosing SEQUENCE.
    X509GeneralNames
}
der_type! {
    /// The bits of a `KeyUsage` (RFC 5280 section 4.2.1.3), the first byte holding bits 0 to 7.
    X509KeyUsage
}
