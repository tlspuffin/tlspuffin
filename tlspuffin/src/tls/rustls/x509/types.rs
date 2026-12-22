//! The values of the X.509 terms (RFC 5280 §4.1, §4.2): each one encodes as its DER element, and
//! reads back without loss what it encoded (the lists as the concatenation of their elements, as
//! every list of the mapper; the enclosing value gives them their SEQUENCE or SET).
//!
//! The values are as free as their encoding: a version 4, a negative or empty serial, a boolean
//! FALSE written out, a string or a time of any tag, an extension value of any bytes. Only the
//! structure (which element follows which) is fixed: that is what the receiver parses.

use comparable::Comparable;
use puffin::codec::{Codec, Reader, VecCodecWoSize};

use super::der::{self, tag};
use crate::tls::fn_impl::PublicKeyDer;

/// Reads a whole value of type `T` from `bytes` (all of it), or `None`.
fn read_all<T: Codec>(bytes: &[u8]) -> Option<T> {
    let mut r = Reader::init(bytes);
    let value = T::read(&mut r)?;
    (!r.any_left()).then_some(value)
}

/// Two values that are all of `bytes`, one after the other (the content of a SEQUENCE).
fn read_pair<A: Codec, B: Codec>(bytes: &[u8]) -> Option<(A, B)> {
    let mut r = Reader::init(bytes);
    let pair = (A::read(&mut r)?, B::read(&mut r)?);
    (!r.any_left()).then_some(pair)
}

/// A value that is a DER element of any tag: its tag and its content.
macro_rules! tagged_value {
    ($(#[$doc:meta])* $name:ident) => {
        $(#[$doc])*
        #[derive(Clone, Debug, PartialEq, Eq, Comparable)]
        pub struct $name {
            pub tag: u8,
            pub content: Vec<u8>,
        }

        impl Codec for $name {
            fn encode(&self, bytes: &mut Vec<u8>) {
                der::write(self.tag, &self.content, bytes);
            }

            fn read(r: &mut Reader) -> Option<Self> {
                let (tag, content) = der::read(r)?;
                Some(Self {
                    tag,
                    content: content.to_vec(),
                })
            }
        }
    };
}

/// A value that is the content of a DER element of tag `$tag`.
macro_rules! content_value {
    ($(#[$doc:meta])* $name:ident, $tag:expr) => {
        $(#[$doc])*
        #[derive(Clone, Debug, PartialEq, Eq, Comparable)]
        pub struct $name(pub Vec<u8>);

        impl Codec for $name {
            fn encode(&self, bytes: &mut Vec<u8>) {
                der::write($tag, &self.0, bytes);
            }

            fn read(r: &mut Reader) -> Option<Self> {
                match der::read(r)? {
                    (t, content) if t == $tag => Some(Self(content.to_vec())),
                    _ => None,
                }
            }
        }
    };
}

content_value!(
    /// An OBJECT IDENTIFIER, its content (X.690 §8.19).
    X509Oid,
    tag::OID
);

content_value!(
    /// An INTEGER, its content: a serial number (RFC 5280 §4.1.2.2: positive, at most 20 bytes;
    /// any bytes here), a length of path, a number of certificates to skip.
    X509Integer,
    tag::INTEGER
);

tagged_value!(
    /// A string of a name (DirectoryString, RFC 5280 §4.1.2.4; IA5String of `domainComponent` and
    /// `emailAddress`): its tag (UTF8String, PrintableString, IA5String, TeletexString, BMPString,
    /// UniversalString, or any other) and its bytes.
    X509String
);

tagged_value!(
    /// A time of the validity (RFC 5280 §4.1.2.5): UTCTime (`YYMMDDHHMMSSZ`) or GeneralizedTime
    /// (`YYYYMMDDHHMMSSZ`), or any other tag; its bytes as they are.
    X509Time
);

tagged_value!(
    /// A GeneralName (RFC 5280 §4.2.1.6): its context tag (`[0]` otherName to `[8]` registeredID)
    /// and its content.
    X509GeneralName
);

/// The tag of an [`X509String`] or an [`X509Time`], the first byte of its encoding.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Comparable)]
pub struct X509Tag(pub u8);

impl Codec for X509Tag {
    fn encode(&self, bytes: &mut Vec<u8>) {
        bytes.push(self.0);
    }

    fn read(r: &mut Reader) -> Option<Self> {
        r.take(1).map(|b| Self(b[0]))
    }
}

/// The version of a TBSCertificate (RFC 5280 §4.1.2.1): `[0] EXPLICIT INTEGER`, or nothing (v1,
/// the default, which DER omits). The content of its INTEGER: `[0]` is v1, `[2]` v3.
#[derive(Clone, Debug, PartialEq, Eq, Comparable)]
pub struct X509Version(pub Option<Vec<u8>>);

impl Codec for X509Version {
    fn encode(&self, bytes: &mut Vec<u8>) {
        if let Some(value) = &self.0 {
            der::write(
                tag::context_constructed(0),
                &der::element(tag::INTEGER, value),
                bytes,
            );
        }
    }

    fn read(r: &mut Reader) -> Option<Self> {
        if der::peek_tag(r) != Some(tag::context_constructed(0)) {
            return Some(Self(None));
        }
        let (_, explicit) = der::read(r)?;
        let (t, value, []) = der::split(explicit)? else {
            return None;
        };
        (t == tag::INTEGER).then(|| Self(Some(value.to_vec())))
    }
}

/// The parameters of an AlgorithmIdentifier: absent, or one DER element (NULL, RSASSA-PSS-params…).
#[derive(Clone, Debug, PartialEq, Eq, Comparable)]
pub struct X509Params(pub Option<Vec<u8>>);

impl Codec for X509Params {
    fn encode(&self, bytes: &mut Vec<u8>) {
        if let Some(element) = &self.0 {
            bytes.extend_from_slice(element);
        }
    }

    fn read(r: &mut Reader) -> Option<Self> {
        if !r.any_left() {
            return Some(Self(None));
        }
        der::read_whole(r).map(|e| Self(Some(e.to_vec())))
    }
}

/// An AlgorithmIdentifier (RFC 5280 §4.1.1.2): an OID and its parameters.
#[derive(Clone, Debug, PartialEq, Eq, Comparable)]
pub struct X509AlgorithmId {
    pub oid: X509Oid,
    pub params: X509Params,
}

impl Codec for X509AlgorithmId {
    fn encode(&self, bytes: &mut Vec<u8>) {
        let mut content = self.oid.get_encoding();
        self.params.encode(&mut content);
        der::write(tag::SEQUENCE, &content, bytes);
    }

    fn read(r: &mut Reader) -> Option<Self> {
        let (tag::SEQUENCE, content) = der::read(r)? else {
            return None;
        };
        let mut r = Reader::init(content);
        let oid = X509Oid::read(&mut r)?;
        let params = X509Params::read(&mut r)?;
        (!r.any_left()).then_some(Self { oid, params })
    }
}

/// An AttributeTypeAndValue of a name (RFC 5280 §4.1.2.4).
#[derive(Clone, Debug, PartialEq, Eq, Comparable)]
pub struct X509Attribute {
    pub typ: X509Oid,
    pub value: X509String,
}

impl Codec for X509Attribute {
    fn encode(&self, bytes: &mut Vec<u8>) {
        let mut content = self.typ.get_encoding();
        self.value.encode(&mut content);
        der::write(tag::SEQUENCE, &content, bytes);
    }

    fn read(r: &mut Reader) -> Option<Self> {
        let (tag::SEQUENCE, content) = der::read(r)? else {
            return None;
        };
        read_pair::<X509Oid, X509String>(content).map(|(typ, value)| Self { typ, value })
    }
}

/// A RelativeDistinguishedName (RFC 5280 §4.1.2.4): a SET OF attributes, in the order given (DER
/// sorts them; the order is the term's).
#[derive(Clone, Debug, PartialEq, Eq, Comparable)]
pub struct X509Rdn(pub Vec<X509Attribute>);

impl Codec for X509Rdn {
    fn encode(&self, bytes: &mut Vec<u8>) {
        der::write(tag::SET, &self.0.get_encoding(), bytes);
    }

    fn read(r: &mut Reader) -> Option<Self> {
        let (tag::SET, content) = der::read(r)? else {
            return None;
        };
        read_all(content).map(Self)
    }
}

/// A Name (RFC 5280 §4.1.2.4): the SEQUENCE of its RDNs.
#[derive(Clone, Debug, PartialEq, Eq, Comparable)]
pub struct X509Name(pub Vec<X509Rdn>);

impl Codec for X509Name {
    fn encode(&self, bytes: &mut Vec<u8>) {
        der::write(tag::SEQUENCE, &self.0.get_encoding(), bytes);
    }

    fn read(r: &mut Reader) -> Option<Self> {
        let (tag::SEQUENCE, content) = der::read(r)? else {
            return None;
        };
        read_all(content).map(Self)
    }
}

/// The validity of a certificate (RFC 5280 §4.1.2.5).
#[derive(Clone, Debug, PartialEq, Eq, Comparable)]
pub struct X509Validity {
    pub not_before: X509Time,
    pub not_after: X509Time,
}

impl Codec for X509Validity {
    fn encode(&self, bytes: &mut Vec<u8>) {
        let mut content = self.not_before.get_encoding();
        self.not_after.encode(&mut content);
        der::write(tag::SEQUENCE, &content, bytes);
    }

    fn read(r: &mut Reader) -> Option<Self> {
        let (tag::SEQUENCE, content) = der::read(r)? else {
            return None;
        };
        read_pair::<X509Time, X509Time>(content).map(|(not_before, not_after)| Self {
            not_before,
            not_after,
        })
    }
}

/// The `critical` field of an extension (RFC 5280 §4.1, §4.2): absent (FALSE, the default, which
/// DER omits), or a BOOLEAN written out with its byte (0xff TRUE, 0x00 FALSE, any other).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Comparable)]
pub struct X509Criticality(pub Option<u8>);

impl Codec for X509Criticality {
    fn encode(&self, bytes: &mut Vec<u8>) {
        if let Some(value) = self.0 {
            der::write(tag::BOOLEAN, &[value], bytes);
        }
    }

    fn read(r: &mut Reader) -> Option<Self> {
        if der::peek_tag(r) != Some(tag::BOOLEAN) {
            return Some(Self(None));
        }
        match der::read(r)? {
            (_, [value]) => Some(Self(Some(*value))),
            _ => None,
        }
    }
}

/// The value of an extension (RFC 5280 §4.1: `extnValue`), the content of its OCTET STRING: the
/// DER of the extension's own type. Encoded as its bytes alone, like `Vec<u8>`.
#[derive(Clone, Debug, PartialEq, Eq, Comparable)]
pub struct X509ExtValue(pub Vec<u8>);

impl Codec for X509ExtValue {
    fn encode(&self, bytes: &mut Vec<u8>) {
        bytes.extend_from_slice(&self.0);
    }

    fn read(r: &mut Reader) -> Option<Self> {
        Some(Self(r.rest().to_vec()))
    }
}

/// An extension (RFC 5280 §4.1, §4.2).
#[derive(Clone, Debug, PartialEq, Eq, Comparable)]
pub struct X509Extension {
    pub oid: X509Oid,
    pub critical: X509Criticality,
    pub value: X509ExtValue,
}

impl Codec for X509Extension {
    fn encode(&self, bytes: &mut Vec<u8>) {
        let mut content = self.oid.get_encoding();
        self.critical.encode(&mut content);
        der::write(tag::OCTET_STRING, &self.value.0, &mut content);
        der::write(tag::SEQUENCE, &content, bytes);
    }

    fn read(r: &mut Reader) -> Option<Self> {
        let (tag::SEQUENCE, content) = der::read(r)? else {
            return None;
        };
        let mut r = Reader::init(content);
        let oid = X509Oid::read(&mut r)?;
        let critical = X509Criticality::read(&mut r)?;
        let (tag::OCTET_STRING, value) = der::read(&mut r)? else {
            return None;
        };
        let value = X509ExtValue(value.to_vec());
        (!r.any_left()).then_some(Self {
            oid,
            critical,
            value,
        })
    }
}

/// The bits of a keyUsage (RFC 5280 §4.2.1.3): bit `n` of the RFC is `1 << n`
/// (digitalSignature 0 to decipherOnly 8). Encoded as its BIT STRING, without trailing zero bits
/// (X.690 §11.2.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Comparable)]
pub struct X509KeyUsage(pub u16);

impl X509KeyUsage {
    /// The content of its BIT STRING: the count of unused bits, then the bits.
    #[must_use]
    pub fn bit_string(self) -> Vec<u8> {
        let bits = self.0.reverse_bits().to_be_bytes();
        let used = 16 - self.0.leading_zeros() as usize;
        if used == 0 {
            return vec![0];
        }
        let bytes = (used + 7) / 8;
        let mut out = vec![(bytes * 8 - used) as u8];
        out.extend_from_slice(&bits[..bytes]);
        out
    }
}

impl Codec for X509KeyUsage {
    fn encode(&self, bytes: &mut Vec<u8>) {
        der::write(tag::BIT_STRING, &self.bit_string(), bytes);
    }

    fn read(r: &mut Reader) -> Option<Self> {
        let (tag::BIT_STRING, content) = der::read(r)? else {
            return None;
        };
        let mut padded = [0u8; 2];
        let bits = content.get(1..)?;
        if bits.len() > 2 {
            return None;
        }
        padded[..bits.len()].copy_from_slice(bits);
        let value = Self(u16::from_be_bytes(padded).reverse_bits());
        // only the minimal encoding reads back
        (value.bit_string() == content).then_some(value)
    }
}

/// A TBSCertificate (RFC 5280 §4.1.2): what the issuer signs.
#[derive(Clone, Debug, PartialEq, Eq, Comparable)]
pub struct X509Tbs {
    pub version: X509Version,
    pub serial: X509Integer,
    pub signature: X509AlgorithmId,
    pub issuer: X509Name,
    pub validity: X509Validity,
    pub subject: X509Name,
    /// The SubjectPublicKeyInfo, its whole DER
    pub spki: PublicKeyDer,
    /// `[1] IMPLICIT UniqueIdentifier`: the content of its BIT STRING (count of unused bits first)
    pub issuer_unique_id: Option<Vec<u8>>,
    /// `[2] IMPLICIT UniqueIdentifier`
    pub subject_unique_id: Option<Vec<u8>>,
    /// `[3] EXPLICIT Extensions`: absent, or the extensions (none is not DER: `SIZE (1..MAX)`)
    pub extensions: Option<Vec<X509Extension>>,
}

impl Codec for X509Tbs {
    fn encode(&self, bytes: &mut Vec<u8>) {
        let mut content = vec![];
        self.version.encode(&mut content);
        self.serial.encode(&mut content);
        self.signature.encode(&mut content);
        self.issuer.encode(&mut content);
        self.validity.encode(&mut content);
        self.subject.encode(&mut content);
        content.extend_from_slice(&self.spki.0);
        if let Some(id) = &self.issuer_unique_id {
            der::write(tag::context_primitive(1), id, &mut content);
        }
        if let Some(id) = &self.subject_unique_id {
            der::write(tag::context_primitive(2), id, &mut content);
        }
        if let Some(extensions) = &self.extensions {
            der::write(
                tag::context_constructed(3),
                &der::element(tag::SEQUENCE, &extensions.get_encoding()),
                &mut content,
            );
        }
        der::write(tag::SEQUENCE, &content, bytes);
    }

    fn read(r: &mut Reader) -> Option<Self> {
        let (tag::SEQUENCE, content) = der::read(r)? else {
            return None;
        };
        let mut r = Reader::init(content);
        let version = X509Version::read(&mut r)?;
        let serial = X509Integer::read(&mut r)?;
        let signature = X509AlgorithmId::read(&mut r)?;
        let issuer = X509Name::read(&mut r)?;
        let validity = X509Validity::read(&mut r)?;
        let subject = X509Name::read(&mut r)?;
        let rest = r.rest();
        let (spki, issuer_unique_id, subject_unique_id, extensions) =
            read_tbs_end(rest).unwrap_or_else(|| (PublicKeyDer(rest.to_vec()), None, None, None));
        Some(Self {
            version,
            serial,
            signature,
            issuer,
            validity,
            subject,
            spki,
            issuer_unique_id,
            subject_unique_id,
            extensions,
        })
    }
}

/// The end of a TBSCertificate, after its subject: the SubjectPublicKeyInfo (one SEQUENCE), the
/// unique identifiers and the extensions. `None` if they do not read: the TBS then keeps the bytes
/// as its SubjectPublicKeyInfo, which encodes them back as they are (a key of any bytes, from
/// `fn_public_key_of_bytes`, reads back so).
#[allow(clippy::type_complexity)]
fn read_tbs_end(
    bytes: &[u8],
) -> Option<(
    PublicKeyDer,
    Option<Vec<u8>>,
    Option<Vec<u8>>,
    Option<Vec<X509Extension>>,
)> {
    let mut r = Reader::init(bytes);
    let spki = der::read_whole(&mut r)?;
    if spki.first() != Some(&tag::SEQUENCE) {
        return None;
    }
    let spki = PublicKeyDer(spki.to_vec());
    let optional = |r: &mut Reader, t: u8| -> Option<Option<Vec<u8>>> {
        if der::peek_tag(r) != Some(t) {
            return Some(None);
        }
        der::read(r).map(|(_, content)| Some(content.to_vec()))
    };
    let issuer_unique_id = optional(&mut r, tag::context_primitive(1))?;
    let subject_unique_id = optional(&mut r, tag::context_primitive(2))?;
    let extensions = match optional(&mut r, tag::context_constructed(3))? {
        None => None,
        Some(explicit) => {
            let (tag::SEQUENCE, list, []) = der::split(&explicit)? else {
                return None;
            };
            Some(read_all::<Vec<X509Extension>>(list)?)
        }
    };
    (!r.any_left()).then_some((spki, issuer_unique_id, subject_unique_id, extensions))
}

/// A Certificate (RFC 5280 §4.1): the TBSCertificate, the algorithm of its signature and the
/// signature.
#[derive(Clone, Debug, PartialEq, Eq, Comparable)]
pub struct X509Certificate {
    pub tbs: X509Tbs,
    pub signature_algorithm: X509AlgorithmId,
    /// The signature, the bits of `signatureValue`
    pub signature: Vec<u8>,
    /// The count of unused bits of `signatureValue` (0 for every signature)
    pub unused_bits: u8,
}

impl Codec for X509Certificate {
    fn encode(&self, bytes: &mut Vec<u8>) {
        let mut content = self.tbs.get_encoding();
        self.signature_algorithm.encode(&mut content);
        let mut bits = vec![self.unused_bits];
        bits.extend_from_slice(&self.signature);
        der::write(tag::BIT_STRING, &bits, &mut content);
        der::write(tag::SEQUENCE, &content, bytes);
    }

    fn read(r: &mut Reader) -> Option<Self> {
        let (tag::SEQUENCE, content) = der::read(r)? else {
            return None;
        };
        let mut r = Reader::init(content);
        let tbs = X509Tbs::read(&mut r)?;
        let signature_algorithm = X509AlgorithmId::read(&mut r)?;
        let (tag::BIT_STRING, bits) = der::read(&mut r)? else {
            return None;
        };
        let (unused_bits, signature) = bits.split_first()?;
        let (unused_bits, signature) = (*unused_bits, signature.to_vec());
        (!r.any_left()).then_some(Self {
            tbs,
            signature_algorithm,
            signature,
            unused_bits,
        })
    }
}

impl X509Certificate {
    /// The certificate whose DER is `der` (all of it), if the X.509 terms read it.
    #[must_use]
    pub fn parse(der: &[u8]) -> Option<Self> {
        read_all(der)
    }
}

impl VecCodecWoSize for X509Rdn {}
impl VecCodecWoSize for X509Attribute {}
impl VecCodecWoSize for X509Extension {}
impl VecCodecWoSize for X509GeneralName {}
impl VecCodecWoSize for X509Oid {}
