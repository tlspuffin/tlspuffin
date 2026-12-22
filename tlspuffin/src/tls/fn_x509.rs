//! The X.509 terms (RFC 5280 §4.1, §4.2): certificates built field by field, signed by
//! [`fn_sign_certificate`] (the provider of [`fn_sign`](super::fn_sign)), and every field, name,
//! extension and constraint a term of its own, which the fuzzer mutates.
//!
//! A certificate: `fn_x509_certificate(tbs, alg, fn_sign_certificate(scheme, key,
//! fn_x509_tbs_bytes(tbs)))`, `tbs` = `fn_x509_tbs(version, serial, alg, issuer, validity,
//! subject, spki, extensions)`; [`fn_x509_der`] gives its DER for a Certificate message. The
//! symbols `*_of_id` give the fields of an identity's certificate ([`crate::identities`]): a
//! certificate issued by an identity names it with `fn_x509_name_of_id`, signs with
//! `fn_key_of_id`, and its subject holds any key (`fn_pk_of_id`), each argument mutable on its own.
//!
//! The values are those of [`crate::tls::rustls::x509`]. See `docs/docs/developer/x509.md`.

#![allow(clippy::ptr_arg)]

use puffin::algebra::error::FnError;
use puffin::codec::Codec;

use crate::identities;
use crate::tls::crypto;
use crate::tls::crypto::hash::HashAlg;
use crate::tls::crypto::kx::Curve;
use crate::tls::crypto::sign::SigAlg;
use crate::tls::fn_impl::fn_cert::{PrivateKeyDer, PublicKeyDer};
use crate::tls::rustls::key::Certificate;
use crate::tls::rustls::msgs::enums::{Identity, SignatureScheme};
use crate::tls::rustls::msgs::handshake::{DistinguishedName, HandshakePayload};
use crate::tls::rustls::msgs::message::{Message, MessagePayload};
use crate::tls::rustls::x509::der::{self, tag};
use crate::tls::rustls::x509::*;

// ----
// Certificates and their TBSCertificate
// ----

/// A certificate (RFC 5280 §4.1): `tbs`, the algorithm `alg` of its signature (the
/// `signatureAlgorithm`, which RFC 5280 §4.1.1.2 wants equal to the TBS's `signature`: any here),
/// and the signature `signature` (the bits of `signatureValue`).
pub fn fn_x509_certificate(
    tbs: &X509Tbs,
    alg: &X509AlgorithmId,
    signature: &Vec<u8>,
) -> Result<X509Certificate, FnError> {
    Ok(X509Certificate {
        tbs: tbs.clone(),
        signature_algorithm: alg.clone(),
        signature: signature.clone(),
        unused_bits: 0,
    })
}

/// A TBSCertificate of version 3 (RFC 5280 §4.1.2) with the extensions `extensions` (an empty list
/// gives an empty `[3] Extensions`, which DER forbids: `SIZE (1..MAX)`).
#[allow(clippy::too_many_arguments)]
pub fn fn_x509_tbs(
    version: &X509Version,
    serial: &X509Integer,
    alg: &X509AlgorithmId,
    issuer: &X509Name,
    validity: &X509Validity,
    subject: &X509Name,
    spki: &PublicKeyDer,
    extensions: &Vec<X509Extension>,
) -> Result<X509Tbs, FnError> {
    Ok(X509Tbs {
        version: version.clone(),
        serial: serial.clone(),
        signature: alg.clone(),
        issuer: issuer.clone(),
        validity: validity.clone(),
        subject: subject.clone(),
        spki: spki.clone(),
        issuer_unique_id: None,
        subject_unique_id: None,
        extensions: Some(extensions.clone()),
    })
}

/// A TBSCertificate without extensions (the form of versions 1 and 2).
pub fn fn_x509_tbs_v1(
    version: &X509Version,
    serial: &X509Integer,
    alg: &X509AlgorithmId,
    issuer: &X509Name,
    validity: &X509Validity,
    subject: &X509Name,
    spki: &PublicKeyDer,
) -> Result<X509Tbs, FnError> {
    Ok(X509Tbs {
        version: version.clone(),
        serial: serial.clone(),
        signature: alg.clone(),
        issuer: issuer.clone(),
        validity: validity.clone(),
        subject: subject.clone(),
        spki: spki.clone(),
        issuer_unique_id: None,
        subject_unique_id: None,
        extensions: None,
    })
}

/// `tbs` with the unique identifiers `issuer` and `subject` (RFC 5280 §4.1.2.8, versions 2 and 3;
/// the contents of their BIT STRINGs, the count of unused bits first).
pub fn fn_x509_tbs_with_unique_ids(
    tbs: &X509Tbs,
    issuer: &Vec<u8>,
    subject: &Vec<u8>,
) -> Result<X509Tbs, FnError> {
    let mut tbs = tbs.clone();
    tbs.issuer_unique_id = Some(issuer.clone());
    tbs.subject_unique_id = Some(subject.clone());
    Ok(tbs)
}

/// The DER of `tbs`: what its issuer signs.
pub fn fn_x509_tbs_bytes(tbs: &X509Tbs) -> Result<Vec<u8>, FnError> {
    Ok(tbs.get_encoding())
}

/// The DER of `cert`: the certificate of a CertificateEntry (TLS 1.3,
/// `fn_certificate_entry_extensions`) or of a TLS 1.2 Certificate (`fn_certificate_from_vec_u8`).
pub fn fn_x509_der(cert: &X509Certificate) -> Result<Vec<u8>, FnError> {
    Ok(cert.get_encoding())
}

/// The certificate whose DER is `der`: any certificate becomes mutable field by field. Encodes
/// back to `der` (the terms read only what they encode back).
pub fn fn_x509_parse(der: &Vec<u8>) -> Result<X509Certificate, FnError> {
    X509Certificate::parse(der)
        .ok_or_else(|| FnError::Codec("Not a certificate the X.509 terms read".to_owned()))
}

/// A certificate of a TLS 1.2 Certificate message, as the X.509 terms read it.
pub fn fn_x509_of_certificate(certificate: &Certificate) -> Result<X509Certificate, FnError> {
    fn_x509_parse(&certificate.0)
}

/// The leaf (the first certificate) of the chain of a TLS 1.2 Certificate message (its knowledge is
/// the list), as the X.509 terms read it.
pub fn fn_x509_leaf_of(chain: &Vec<Certificate>) -> Result<X509Certificate, FnError> {
    let leaf = chain
        .first()
        .ok_or_else(|| FnError::Malformed("An empty chain".to_owned()))?;
    fn_x509_of_certificate(leaf)
}

/// The leaf (the first certificate) of a Certificate message `message`, TLS 1.3 or 1.2, as the
/// X.509 terms read it. A PUT sends its TLS 1.3 Certificate encrypted: the attacker gets it as a
/// message of the flight it decrypts (`fn_decrypt_handshake_flight`, `fn_find_server_certificate`),
/// not as a knowledge.
pub fn fn_x509_leaf_of_message(message: &Message) -> Result<X509Certificate, FnError> {
    let der = match &message.payload {
        MessagePayload::Handshake(hs) => match &hs.payload {
            HandshakePayload::CertificateTLS13(p) => p.entries.0.first().map(|e| &e.cert.0),
            HandshakePayload::Certificate(p) => p.0.first().map(|c| &c.0),
            _ => None,
        },
        _ => None,
    }
    .ok_or_else(|| FnError::Malformed("Not a Certificate message with a certificate".to_owned()))?;
    fn_x509_parse(der)
}

/// The TBSCertificate of `cert`.
pub fn fn_x509_tbs_of(cert: &X509Certificate) -> Result<X509Tbs, FnError> {
    Ok(cert.tbs.clone())
}

/// The issuer of `tbs`.
pub fn fn_x509_issuer_of(tbs: &X509Tbs) -> Result<X509Name, FnError> {
    Ok(tbs.issuer.clone())
}

/// The subject of `tbs`.
pub fn fn_x509_subject_of(tbs: &X509Tbs) -> Result<X509Name, FnError> {
    Ok(tbs.subject.clone())
}

/// The SubjectPublicKeyInfo of `tbs`.
pub fn fn_x509_spki_of(tbs: &X509Tbs) -> Result<PublicKeyDer, FnError> {
    Ok(tbs.spki.clone())
}

/// The serial number of `tbs`.
pub fn fn_x509_serial_of(tbs: &X509Tbs) -> Result<X509Integer, FnError> {
    Ok(tbs.serial.clone())
}

/// The extensions of `tbs` (none for a TBS without them).
pub fn fn_x509_extensions_of(tbs: &X509Tbs) -> Result<Vec<X509Extension>, FnError> {
    Ok(tbs.extensions.clone().unwrap_or_default())
}

// ----
// The fields of the certificates of the identities
// ----

/// The certificate of `identity`, as the X.509 terms read it.
fn x509_of_id(identity: &Identity) -> Result<X509Certificate, FnError> {
    let files = identities::files_of(*identity)
        .ok_or_else(|| FnError::Malformed(format!("Unknown identity {identity:?}")))?;
    X509Certificate::parse(files.certificate.1)
        .ok_or_else(|| FnError::Malformed(format!("The certificate of {identity:?} does not read")))
}

/// The subject of the certificate of `identity` (its issuer too: it is self-signed): the name of
/// a certificate it issues.
pub fn fn_x509_name_of_id(identity: &Identity) -> Result<X509Name, FnError> {
    Ok(x509_of_id(identity)?.tbs.subject)
}

/// The serial number of the certificate of `identity`.
pub fn fn_x509_serial_of_id(identity: &Identity) -> Result<X509Integer, FnError> {
    Ok(x509_of_id(identity)?.tbs.serial)
}

/// The validity of the certificate of `identity` (2023-11-13 to 2297-08-28).
pub fn fn_x509_validity_of_id(identity: &Identity) -> Result<X509Validity, FnError> {
    Ok(x509_of_id(identity)?.tbs.validity)
}

/// The extensions of the certificate of `identity` (a CA: basicConstraints, key identifiers).
pub fn fn_x509_extensions_of_id(identity: &Identity) -> Result<Vec<X509Extension>, FnError> {
    Ok(x509_of_id(identity)?.tbs.extensions.unwrap_or_default())
}

/// The key identifier of `identity`: the subjectKeyIdentifier of its certificate (RFC 5280
/// §4.2.1.2), what the authorityKeyIdentifier of a certificate it issues names (§4.2.1.1).
pub fn fn_x509_ski_of_id(identity: &Identity) -> Result<Vec<u8>, FnError> {
    let ski = OID_SUBJECT_KEY_IDENTIFIER.to_vec();
    x509_of_id(identity)?
        .tbs
        .extensions
        .unwrap_or_default()
        .into_iter()
        .find(|e| e.oid.0 == ski)
        .and_then(|e| match der::split(&e.value.0) {
            Some((tag::OCTET_STRING, id, [])) => Some(id.to_vec()),
            _ => None,
        })
        .ok_or_else(|| FnError::Malformed(format!("No key identifier for {identity:?}")))
}

// ----
// Signature algorithms and signatures
// ----

/// The parameters of an algorithm of [`X509_SIG_ALGS`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum X509SigParams {
    /// No parameters (ECDSA, EdDSA, SM2: RFC 5758 §3.2, RFC 8410 §3)
    Absent,
    /// NULL (RSASSA-PKCS1-v1_5: RFC 4055 §5)
    Null,
    /// RSASSA-PSS-params with this hash, MGF1 of the same hash, a salt as long as the hash, as
    /// TLS signs (RFC 4055 §3.1, RFC 9846 §4.3.3)
    RsaPss(HashAlg),
}

/// The AlgorithmIdentifier of the signature of a certificate, by the scheme of TLS that names it
/// (the code points of `signature_algorithms_cert`, RFC 9846 §4.3.3): the OID, its parameters, and
/// the algorithm [`fn_sign_certificate`] signs with. RFC 5754 §3.2 and RFC 3279 §2.2.1
/// (RSASSA-PKCS1-v1_5, ECDSA, MD5), RFC 4055 §3 (RSASSA-PSS), RFC 8410 §3 (EdDSA), GM/T 0006
/// (SM2-with-SM3). `rsa_pss_rsae_*` and `rsa_pss_pss_*` name the same algorithm in a certificate;
/// `rsa_pkcs1_*_legacy` the one of `rsa_pkcs1_*`; the brainpool schemes of TLS 1.3 ECDSA with
/// their hash. A later PR adds its algorithms here (ML-DSA, SLH-DSA).
pub const X509_SIG_ALGS: &[(SignatureScheme, &[u64], X509SigParams, SigAlg)] = {
    use HashAlg::{Sha1, Sha256, Sha384, Sha512};
    use SignatureScheme as S;
    use X509SigParams::{Absent, Null, RsaPss};
    &[
        (
            S::RSA_PKCS1_MD5,
            &[1, 2, 840, 113549, 1, 1, 4],
            Null,
            SigAlg::RsaPkcs1Md5,
        ),
        (
            S::RSA_PKCS1_SHA1,
            &[1, 2, 840, 113549, 1, 1, 5],
            Null,
            SigAlg::RsaPkcs1(Sha1),
        ),
        (
            S::RSA_PKCS1_SHA256,
            &[1, 2, 840, 113549, 1, 1, 11],
            Null,
            SigAlg::RsaPkcs1(Sha256),
        ),
        (
            S::RSA_PKCS1_SHA384,
            &[1, 2, 840, 113549, 1, 1, 12],
            Null,
            SigAlg::RsaPkcs1(Sha384),
        ),
        (
            S::RSA_PKCS1_SHA512,
            &[1, 2, 840, 113549, 1, 1, 13],
            Null,
            SigAlg::RsaPkcs1(Sha512),
        ),
        (
            S::RSA_PKCS1_SHA256_LEGACY,
            &[1, 2, 840, 113549, 1, 1, 11],
            Null,
            SigAlg::RsaPkcs1(Sha256),
        ),
        (
            S::RSA_PKCS1_SHA384_LEGACY,
            &[1, 2, 840, 113549, 1, 1, 12],
            Null,
            SigAlg::RsaPkcs1(Sha384),
        ),
        (
            S::RSA_PKCS1_SHA512_LEGACY,
            &[1, 2, 840, 113549, 1, 1, 13],
            Null,
            SigAlg::RsaPkcs1(Sha512),
        ),
        (
            S::RSA_PSS_SHA256,
            &[1, 2, 840, 113549, 1, 1, 10],
            RsaPss(Sha256),
            SigAlg::RsaPss(Sha256),
        ),
        (
            S::RSA_PSS_SHA384,
            &[1, 2, 840, 113549, 1, 1, 10],
            RsaPss(Sha384),
            SigAlg::RsaPss(Sha384),
        ),
        (
            S::RSA_PSS_SHA512,
            &[1, 2, 840, 113549, 1, 1, 10],
            RsaPss(Sha512),
            SigAlg::RsaPss(Sha512),
        ),
        (
            S::RSA_PSS_PSS_SHA256,
            &[1, 2, 840, 113549, 1, 1, 10],
            RsaPss(Sha256),
            SigAlg::RsaPss(Sha256),
        ),
        (
            S::RSA_PSS_PSS_SHA384,
            &[1, 2, 840, 113549, 1, 1, 10],
            RsaPss(Sha384),
            SigAlg::RsaPss(Sha384),
        ),
        (
            S::RSA_PSS_PSS_SHA512,
            &[1, 2, 840, 113549, 1, 1, 10],
            RsaPss(Sha512),
            SigAlg::RsaPss(Sha512),
        ),
        (
            S::ECDSA_SHA1_Legacy,
            &[1, 2, 840, 10045, 4, 1],
            Absent,
            SigAlg::Ecdsa(Curve::P256, Sha1),
        ),
        (
            S::ECDSA_NISTP256_SHA256,
            &[1, 2, 840, 10045, 4, 3, 2],
            Absent,
            SigAlg::Ecdsa(Curve::P256, Sha256),
        ),
        (
            S::ECDSA_NISTP384_SHA384,
            &[1, 2, 840, 10045, 4, 3, 3],
            Absent,
            SigAlg::Ecdsa(Curve::P384, Sha384),
        ),
        (
            S::ECDSA_NISTP521_SHA512,
            &[1, 2, 840, 10045, 4, 3, 4],
            Absent,
            SigAlg::Ecdsa(Curve::P521, Sha512),
        ),
        (
            S::ECDSA_BRAINPOOLP256R1TLS13_SHA256,
            &[1, 2, 840, 10045, 4, 3, 2],
            Absent,
            SigAlg::Ecdsa(Curve::BrainpoolP256r1, Sha256),
        ),
        (
            S::ECDSA_BRAINPOOLP384R1TLS13_SHA384,
            &[1, 2, 840, 10045, 4, 3, 3],
            Absent,
            SigAlg::Ecdsa(Curve::BrainpoolP384r1, Sha384),
        ),
        (
            S::ECDSA_BRAINPOOLP512R1TLS13_SHA512,
            &[1, 2, 840, 10045, 4, 3, 4],
            Absent,
            SigAlg::Ecdsa(Curve::BrainpoolP512r1, Sha512),
        ),
        (S::ED25519, &[1, 3, 101, 112], Absent, SigAlg::Ed25519),
        (S::ED448, &[1, 3, 101, 113], Absent, SigAlg::Ed448),
        (
            S::SM2SIG_SM3,
            &[1, 2, 156, 10197, 1, 501],
            Absent,
            SigAlg::Sm2Sm3Certificate,
        ),
    ]
};

/// The OID of a hash for the parameters of RSASSA-PSS (RFC 4055 §2.1, RFC 8017 §A.2.4).
fn hash_oid(hash: HashAlg) -> &'static [u64] {
    match hash {
        HashAlg::Sha1 => &[1, 3, 14, 3, 2, 26],
        HashAlg::Sha224 => &[2, 16, 840, 1, 101, 3, 4, 2, 4],
        HashAlg::Sha256 => &[2, 16, 840, 1, 101, 3, 4, 2, 1],
        HashAlg::Sha384 => &[2, 16, 840, 1, 101, 3, 4, 2, 2],
        HashAlg::Sha512 => &[2, 16, 840, 1, 101, 3, 4, 2, 3],
        HashAlg::Sm3 => &[1, 2, 156, 10197, 1, 401],
    }
}

/// The DER of the parameters `params`, if any.
fn sig_params(params: X509SigParams) -> Option<Vec<u8>> {
    match params {
        X509SigParams::Absent => None,
        X509SigParams::Null => Some(der::element(tag::NULL, &[])),
        X509SigParams::RsaPss(hash) => {
            // AlgorithmIdentifier of the hash, with NULL parameters (as OpenSSL writes them)
            let mut hash_alg = der::element(tag::OID, &der::oid(hash_oid(hash)));
            der::write(tag::NULL, &[], &mut hash_alg);
            let hash_alg = der::element(tag::SEQUENCE, &hash_alg);
            let mut mgf = der::element(tag::OID, &der::oid(&[1, 2, 840, 113549, 1, 1, 8]));
            mgf.extend_from_slice(&hash_alg);
            let mgf = der::element(tag::SEQUENCE, &mgf);
            let mut content = der::element(tag::context_constructed(0), &hash_alg);
            der::write(tag::context_constructed(1), &mgf, &mut content);
            der::write(
                tag::context_constructed(2),
                &der::element(tag::INTEGER, &der::integer(hash.output_len() as u64)),
                &mut content,
            );
            Some(der::element(tag::SEQUENCE, &content))
        }
    }
}

fn sig_alg_of(
    scheme: &SignatureScheme,
) -> Result<&'static (SignatureScheme, &'static [u64], X509SigParams, SigAlg), FnError> {
    X509_SIG_ALGS
        .iter()
        .find(|(named, ..)| named == scheme)
        .ok_or_else(|| {
            FnError::Crypto(format!(
                "No algorithm of certificates for the scheme {scheme:?}"
            ))
        })
}

/// The AlgorithmIdentifier of the signature of a certificate in the scheme `scheme`
/// ([`X509_SIG_ALGS`]).
pub fn fn_x509_alg_of_scheme(scheme: &SignatureScheme) -> Result<X509AlgorithmId, FnError> {
    let (_, oid, params, _) = sig_alg_of(scheme)?;
    Ok(X509AlgorithmId {
        oid: X509Oid(der::oid(oid)),
        params: X509Params(sig_params(*params)),
    })
}

/// The signature of `data` (the DER of a TBSCertificate, [`fn_x509_tbs_bytes`]) with the key `key`
/// in the scheme `scheme`: [`fn_sign`](super::fn_sign) with the algorithms of certificates
/// ([`X509_SIG_ALGS`]). It differs from it for SM2 (the identifier of the signatures of
/// certificates, [`crypto::sign::SM2_CERTIFICATE_DISTID`], not TLS 1.3's) and MD5 (which only a
/// certificate is signed with). An ECDSA scheme signs over the curve of `key`.
pub fn fn_sign_certificate(
    scheme: &SignatureScheme,
    key: &PrivateKeyDer,
    data: &Vec<u8>,
) -> Result<Vec<u8>, FnError> {
    let alg = match sig_alg_of(scheme)?.3 {
        SigAlg::Ecdsa(curve, hash) => {
            SigAlg::Ecdsa(crypto::sign::ec_curve_of_key(&key.0).unwrap_or(curve), hash)
        }
        alg => alg,
    };
    Ok(crypto::sign::sign(alg, &key.0, data)?)
}

/// The certificate of `tbs` that `key` issues: [`fn_x509_certificate`] of `tbs`, the
/// AlgorithmIdentifier of `scheme` ([`fn_x509_alg_of_scheme`]) and the signature of `tbs` by
/// `key` in `scheme` ([`fn_sign_certificate`]). The TBSCertificate appears once in the term: a
/// TLS 1.2 seed repeats its certificate in its transcripts.
pub fn fn_x509_issue(
    tbs: &X509Tbs,
    scheme: &SignatureScheme,
    key: &PrivateKeyDer,
) -> Result<X509Certificate, FnError> {
    let signature = fn_sign_certificate(scheme, key, &fn_x509_tbs_bytes(tbs)?)?;
    fn_x509_certificate(tbs, &fn_x509_alg_of_scheme(scheme)?, &signature)
}

/// An AlgorithmIdentifier of any OID and parameters.
pub fn fn_x509_alg(oid: &X509Oid, params: &X509Params) -> Result<X509AlgorithmId, FnError> {
    Ok(X509AlgorithmId {
        oid: oid.clone(),
        params: params.clone(),
    })
}

pub fn fn_x509_params_absent() -> Result<X509Params, FnError> {
    Ok(X509Params(None))
}

pub fn fn_x509_params_null() -> Result<X509Params, FnError> {
    Ok(X509Params(Some(der::element(tag::NULL, &[]))))
}

// ----
// Version and integers
// ----

/// No version: v1, the default, which DER omits (RFC 5280 §4.1.2.1)
pub fn fn_x509_version_absent() -> Result<X509Version, FnError> {
    Ok(X509Version(None))
}

/// v1 written out (not DER: the default value)
pub fn fn_x509_version_v1() -> Result<X509Version, FnError> {
    Ok(X509Version(Some(vec![0])))
}

pub fn fn_x509_version_v2() -> Result<X509Version, FnError> {
    Ok(X509Version(Some(vec![1])))
}

pub fn fn_x509_version_v3() -> Result<X509Version, FnError> {
    Ok(X509Version(Some(vec![2])))
}

/// An unknown version, 4 (the value 3)
pub fn fn_x509_version_v4() -> Result<X509Version, FnError> {
    Ok(X509Version(Some(vec![3])))
}

/// The INTEGER whose content is `bytes`: a serial number, a length of path… of any bytes (RFC 5280
/// §4.1.2.2 wants a positive serial of at most 20 bytes).
pub fn fn_x509_integer(bytes: &Vec<u8>) -> Result<X509Integer, FnError> {
    Ok(X509Integer(bytes.clone()))
}

/// The INTEGER `value`.
pub fn fn_x509_integer_of(value: &u64) -> Result<X509Integer, FnError> {
    Ok(X509Integer(der::integer(*value)))
}

// ----
// Names (RFC 5280 §4.1.2.4)
// ----

pub fn fn_x509_rdns_new() -> Result<Vec<X509Rdn>, FnError> {
    Ok(vec![])
}

pub fn fn_x509_rdns_append(rdns: &Vec<X509Rdn>, rdn: &X509Rdn) -> Result<Vec<X509Rdn>, FnError> {
    let mut rdns = rdns.clone();
    rdns.push(rdn.clone());
    Ok(rdns)
}

pub fn fn_x509_attributes_new() -> Result<Vec<X509Attribute>, FnError> {
    Ok(vec![])
}

pub fn fn_x509_attributes_append(
    attributes: &Vec<X509Attribute>,
    attribute: &X509Attribute,
) -> Result<Vec<X509Attribute>, FnError> {
    let mut attributes = attributes.clone();
    attributes.push(attribute.clone());
    Ok(attributes)
}

/// The Name of the RDNs `rdns`, in order.
pub fn fn_x509_name(rdns: &Vec<X509Rdn>) -> Result<X509Name, FnError> {
    Ok(X509Name(rdns.clone()))
}

/// The RDN of the attributes `attributes` (one for a single-valued RDN).
pub fn fn_x509_rdn(attributes: &Vec<X509Attribute>) -> Result<X509Rdn, FnError> {
    Ok(X509Rdn(attributes.clone()))
}

/// The attribute of type `typ` and value `value`.
pub fn fn_x509_attribute(typ: &X509Oid, value: &X509String) -> Result<X509Attribute, FnError> {
    Ok(X509Attribute {
        typ: typ.clone(),
        value: value.clone(),
    })
}

/// The string of tag `tag` and bytes `bytes`.
pub fn fn_x509_string(tag: &X509Tag, bytes: &Vec<u8>) -> Result<X509String, FnError> {
    Ok(X509String {
        tag: tag.0,
        content: bytes.clone(),
    })
}

/// `name` in a `certificate_authorities` list (RFC 9846 §4.3.4).
pub fn fn_distinguished_name_of_x509(name: &X509Name) -> Result<DistinguishedName, FnError> {
    Ok(DistinguishedName::new(name.get_encoding()))
}

pub fn fn_x509_tag_utf8_string() -> Result<X509Tag, FnError> {
    Ok(X509Tag(tag::UTF8_STRING))
}

pub fn fn_x509_tag_printable_string() -> Result<X509Tag, FnError> {
    Ok(X509Tag(tag::PRINTABLE_STRING))
}

pub fn fn_x509_tag_ia5_string() -> Result<X509Tag, FnError> {
    Ok(X509Tag(tag::IA5_STRING))
}

pub fn fn_x509_tag_teletex_string() -> Result<X509Tag, FnError> {
    Ok(X509Tag(tag::TELETEX_STRING))
}

pub fn fn_x509_tag_bmp_string() -> Result<X509Tag, FnError> {
    Ok(X509Tag(tag::BMP_STRING))
}

pub fn fn_x509_tag_universal_string() -> Result<X509Tag, FnError> {
    Ok(X509Tag(tag::UNIVERSAL_STRING))
}

pub fn fn_x509_tag_utc_time() -> Result<X509Tag, FnError> {
    Ok(X509Tag(tag::UTC_TIME))
}

pub fn fn_x509_tag_generalized_time() -> Result<X509Tag, FnError> {
    Ok(X509Tag(tag::GENERALIZED_TIME))
}

/// The common name of the leaf certificates of the seeds
pub fn fn_x509_text_tlspuffin_leaf() -> Result<Vec<u8>, FnError> {
    Ok(b"tlspuffin leaf".to_vec())
}

/// A DNS name (RFC 6761 §6.3)
pub fn fn_x509_text_localhost() -> Result<Vec<u8>, FnError> {
    Ok(b"localhost".to_vec())
}

/// The IPv4 address 127.0.0.1, four bytes (an `iPAddress`, RFC 5280 §4.2.1.6)
pub fn fn_x509_text_loopback_ip() -> Result<Vec<u8>, FnError> {
    Ok(vec![127, 0, 0, 1])
}

// ----
// Validity (RFC 5280 §4.1.2.5)
// ----

pub fn fn_x509_validity(
    not_before: &X509Time,
    not_after: &X509Time,
) -> Result<X509Validity, FnError> {
    Ok(X509Validity {
        not_before: not_before.clone(),
        not_after: not_after.clone(),
    })
}

/// The time of tag `tag` and bytes `bytes`.
pub fn fn_x509_time(tag: &X509Tag, bytes: &Vec<u8>) -> Result<X509Time, FnError> {
    Ok(X509Time {
        tag: tag.0,
        content: bytes.clone(),
    })
}

/// 2023-11-13 16:46:52, the start of the certificates of the identities (UTCTime)
pub fn fn_x509_time_identity_start() -> Result<X509Time, FnError> {
    Ok(X509Time {
        tag: tag::UTC_TIME,
        content: b"231113164652Z".to_vec(),
    })
}

/// 2297-08-28 16:46:52, the end of the certificates of the identities (GeneralizedTime)
pub fn fn_x509_time_identity_end() -> Result<X509Time, FnError> {
    Ok(X509Time {
        tag: tag::GENERALIZED_TIME,
        content: b"22970828164652Z".to_vec(),
    })
}

/// 2000-01-01 00:00:00: past for any clock a PUT runs with
pub fn fn_x509_time_past() -> Result<X509Time, FnError> {
    Ok(X509Time {
        tag: tag::UTC_TIME,
        content: b"000101000000Z".to_vec(),
    })
}

/// 9999-12-31 23:59:59, "no well-defined expiration date" (RFC 5280 §4.1.2.5): as a start of
/// validity, a certificate not yet valid for any clock
pub fn fn_x509_time_far_future() -> Result<X509Time, FnError> {
    Ok(X509Time {
        tag: tag::GENERALIZED_TIME,
        content: b"99991231235959Z".to_vec(),
    })
}

// ----
// Extensions (RFC 5280 §4.1, §4.2)
// ----

pub fn fn_x509_extensions_new() -> Result<Vec<X509Extension>, FnError> {
    Ok(vec![])
}

pub fn fn_x509_extensions_append(
    extensions: &Vec<X509Extension>,
    extension: &X509Extension,
) -> Result<Vec<X509Extension>, FnError> {
    let mut extensions = extensions.clone();
    extensions.push(extension.clone());
    Ok(extensions)
}

/// The extension `oid` with the criticality `critical` and the value `value`: any OID with any
/// value (the OID of one extension with the value of another, an unknown OID…).
pub fn fn_x509_extension(
    oid: &X509Oid,
    critical: &X509Criticality,
    value: &X509ExtValue,
) -> Result<X509Extension, FnError> {
    Ok(X509Extension {
        oid: oid.clone(),
        critical: *critical,
        value: value.clone(),
    })
}

/// Not critical: the field absent (FALSE, the default)
pub fn fn_x509_noncritical() -> Result<X509Criticality, FnError> {
    Ok(X509Criticality(None))
}

/// Critical: TRUE
pub fn fn_x509_critical() -> Result<X509Criticality, FnError> {
    Ok(X509Criticality(Some(0xff)))
}

/// FALSE written out (not DER: the default value)
pub fn fn_x509_critical_false_explicit() -> Result<X509Criticality, FnError> {
    Ok(X509Criticality(Some(0x00)))
}

/// An extension value of any bytes.
pub fn fn_x509_ext_value(bytes: &Vec<u8>) -> Result<X509ExtValue, FnError> {
    Ok(X509ExtValue(bytes.clone()))
}

pub fn fn_x509_oids_new() -> Result<Vec<X509Oid>, FnError> {
    Ok(vec![])
}

pub fn fn_x509_oids_append(oids: &Vec<X509Oid>, oid: &X509Oid) -> Result<Vec<X509Oid>, FnError> {
    let mut oids = oids.clone();
    oids.push(oid.clone());
    Ok(oids)
}

pub fn fn_x509_general_names_new() -> Result<Vec<X509GeneralName>, FnError> {
    Ok(vec![])
}

pub fn fn_x509_general_names_append(
    names: &Vec<X509GeneralName>,
    name: &X509GeneralName,
) -> Result<Vec<X509GeneralName>, FnError> {
    let mut names = names.clone();
    names.push(name.clone());
    Ok(names)
}

/// basicConstraints (RFC 5280 §4.2.1.9): `cA` and `pathLenConstraint`.
pub fn fn_x509_basic_constraints(
    ca: &bool,
    path_len: &X509Integer,
) -> Result<X509ExtValue, FnError> {
    let mut content = basic_constraints_ca(*ca);
    path_len.encode(&mut content);
    Ok(X509ExtValue(der::element(tag::SEQUENCE, &content)))
}

/// basicConstraints without `pathLenConstraint`.
pub fn fn_x509_basic_constraints_no_path_len(ca: &bool) -> Result<X509ExtValue, FnError> {
    Ok(X509ExtValue(der::element(
        tag::SEQUENCE,
        &basic_constraints_ca(*ca),
    )))
}

/// `cA`: TRUE, or nothing (FALSE, the default)
fn basic_constraints_ca(ca: bool) -> Vec<u8> {
    if ca {
        der::element(tag::BOOLEAN, &[0xff])
    } else {
        vec![]
    }
}

/// keyUsage (RFC 5280 §4.2.1.3).
pub fn fn_x509_key_usage(usage: &X509KeyUsage) -> Result<X509ExtValue, FnError> {
    Ok(X509ExtValue(usage.get_encoding()))
}

/// The bits of `a` and `b`.
pub fn fn_x509_ku_union(a: &X509KeyUsage, b: &X509KeyUsage) -> Result<X509KeyUsage, FnError> {
    Ok(X509KeyUsage(a.0 | b.0))
}

/// No bit
pub fn fn_x509_ku_none() -> Result<X509KeyUsage, FnError> {
    Ok(X509KeyUsage(0))
}

pub fn fn_x509_ku_digital_signature() -> Result<X509KeyUsage, FnError> {
    Ok(X509KeyUsage(1 << 0))
}

/// nonRepudiation, now contentCommitment
pub fn fn_x509_ku_content_commitment() -> Result<X509KeyUsage, FnError> {
    Ok(X509KeyUsage(1 << 1))
}

pub fn fn_x509_ku_key_encipherment() -> Result<X509KeyUsage, FnError> {
    Ok(X509KeyUsage(1 << 2))
}

pub fn fn_x509_ku_data_encipherment() -> Result<X509KeyUsage, FnError> {
    Ok(X509KeyUsage(1 << 3))
}

pub fn fn_x509_ku_key_agreement() -> Result<X509KeyUsage, FnError> {
    Ok(X509KeyUsage(1 << 4))
}

pub fn fn_x509_ku_key_cert_sign() -> Result<X509KeyUsage, FnError> {
    Ok(X509KeyUsage(1 << 5))
}

pub fn fn_x509_ku_crl_sign() -> Result<X509KeyUsage, FnError> {
    Ok(X509KeyUsage(1 << 6))
}

pub fn fn_x509_ku_encipher_only() -> Result<X509KeyUsage, FnError> {
    Ok(X509KeyUsage(1 << 7))
}

pub fn fn_x509_ku_decipher_only() -> Result<X509KeyUsage, FnError> {
    Ok(X509KeyUsage(1 << 8))
}

/// extKeyUsage (RFC 5280 §4.2.1.12): the purposes `purposes`.
pub fn fn_x509_ext_key_usage(purposes: &Vec<X509Oid>) -> Result<X509ExtValue, FnError> {
    Ok(X509ExtValue(der::element(
        tag::SEQUENCE,
        &purposes.get_encoding(),
    )))
}

/// GeneralNames (RFC 5280 §4.2.1.6): the value of subjectAltName and issuerAltName (§4.2.1.7).
pub fn fn_x509_general_names(names: &Vec<X509GeneralName>) -> Result<X509ExtValue, FnError> {
    Ok(X509ExtValue(der::element(
        tag::SEQUENCE,
        &names.get_encoding(),
    )))
}

/// A GeneralName of context tag `n` and content `content`.
fn general_name(n: u8, constructed: bool, content: &[u8]) -> X509GeneralName {
    X509GeneralName {
        tag: if constructed {
            tag::context_constructed(n)
        } else {
            tag::context_primitive(n)
        },
        content: content.to_vec(),
    }
}

/// `[0] otherName`: the type `typ` and its value `value` (`[0] EXPLICIT`, the DER of the value)
pub fn fn_x509_gn_other_name(typ: &X509Oid, value: &Vec<u8>) -> Result<X509GeneralName, FnError> {
    let mut content = typ.get_encoding();
    der::write(tag::context_constructed(0), value, &mut content);
    Ok(general_name(0, true, &content))
}

/// `[1] rfc822Name`, an e-mail address
pub fn fn_x509_gn_email(address: &Vec<u8>) -> Result<X509GeneralName, FnError> {
    Ok(general_name(1, false, address))
}

/// `[2] dNSName`
pub fn fn_x509_gn_dns(name: &Vec<u8>) -> Result<X509GeneralName, FnError> {
    Ok(general_name(2, false, name))
}

/// `[4] directoryName`
pub fn fn_x509_gn_directory(name: &X509Name) -> Result<X509GeneralName, FnError> {
    Ok(general_name(4, true, &name.get_encoding()))
}

/// `[6] uniformResourceIdentifier`
pub fn fn_x509_gn_uri(uri: &Vec<u8>) -> Result<X509GeneralName, FnError> {
    Ok(general_name(6, false, uri))
}

/// `[7] iPAddress`: 4 bytes (IPv4), 16 (IPv6); 8 or 32 in a name constraint (address and mask)
pub fn fn_x509_gn_ip(address: &Vec<u8>) -> Result<X509GeneralName, FnError> {
    Ok(general_name(7, false, address))
}

/// `[8] registeredID`
pub fn fn_x509_gn_registered_id(oid: &X509Oid) -> Result<X509GeneralName, FnError> {
    Ok(general_name(8, false, &oid.0))
}

/// subjectKeyIdentifier (RFC 5280 §4.2.1.2): the key identifier `id`.
pub fn fn_x509_ski(id: &Vec<u8>) -> Result<X509ExtValue, FnError> {
    Ok(X509ExtValue(der::element(tag::OCTET_STRING, id)))
}

/// authorityKeyIdentifier (RFC 5280 §4.2.1.1) with the `keyIdentifier` `id`.
pub fn fn_x509_aki_key_id(id: &Vec<u8>) -> Result<X509ExtValue, FnError> {
    Ok(X509ExtValue(der::element(
        tag::SEQUENCE,
        &der::element(tag::context_primitive(0), id),
    )))
}

/// authorityKeyIdentifier with `authorityCertIssuer` `issuer` and
/// `authorityCertSerialNumber` `serial`.
pub fn fn_x509_aki_issuer_serial(
    issuer: &Vec<X509GeneralName>,
    serial: &X509Integer,
) -> Result<X509ExtValue, FnError> {
    let mut content = der::element(tag::context_constructed(1), &issuer.get_encoding());
    der::write(tag::context_primitive(2), &serial.0, &mut content);
    Ok(X509ExtValue(der::element(tag::SEQUENCE, &content)))
}

/// nameConstraints (RFC 5280 §4.2.1.10): the subtrees `permitted` and `excluded` (a subtree per
/// name, without minimum and maximum; an empty list leaves its field out).
pub fn fn_x509_name_constraints(
    permitted: &Vec<X509GeneralName>,
    excluded: &Vec<X509GeneralName>,
) -> Result<X509ExtValue, FnError> {
    let subtrees = |names: &Vec<X509GeneralName>| -> Vec<u8> {
        names
            .iter()
            .flat_map(|name| der::element(tag::SEQUENCE, &name.get_encoding()))
            .collect()
    };
    let mut content = vec![];
    if !permitted.is_empty() {
        der::write(
            tag::context_constructed(0),
            &subtrees(permitted),
            &mut content,
        );
    }
    if !excluded.is_empty() {
        der::write(
            tag::context_constructed(1),
            &subtrees(excluded),
            &mut content,
        );
    }
    Ok(X509ExtValue(der::element(tag::SEQUENCE, &content)))
}

/// certificatePolicies (RFC 5280 §4.2.1.4): the policies `policies`, without qualifiers.
pub fn fn_x509_certificate_policies(policies: &Vec<X509Oid>) -> Result<X509ExtValue, FnError> {
    let content: Vec<u8> = policies
        .iter()
        .flat_map(|oid| der::element(tag::SEQUENCE, &oid.get_encoding()))
        .collect();
    Ok(X509ExtValue(der::element(tag::SEQUENCE, &content)))
}

/// policyMappings (RFC 5280 §4.2.1.5): the OIDs `policies` two by two (issuerDomainPolicy,
/// subjectDomainPolicy); an odd last one maps to itself.
pub fn fn_x509_policy_mappings(policies: &Vec<X509Oid>) -> Result<X509ExtValue, FnError> {
    let content: Vec<u8> = policies
        .chunks(2)
        .flat_map(|pair| {
            let mut mapping = pair[0].get_encoding();
            pair.get(1).unwrap_or(&pair[0]).encode(&mut mapping);
            der::element(tag::SEQUENCE, &mapping)
        })
        .collect();
    Ok(X509ExtValue(der::element(tag::SEQUENCE, &content)))
}

/// policyConstraints (RFC 5280 §4.2.1.11): `requireExplicitPolicy` and `inhibitPolicyMapping`.
pub fn fn_x509_policy_constraints(
    require: &X509Integer,
    inhibit: &X509Integer,
) -> Result<X509ExtValue, FnError> {
    let mut content = der::element(tag::context_primitive(0), &require.0);
    der::write(tag::context_primitive(1), &inhibit.0, &mut content);
    Ok(X509ExtValue(der::element(tag::SEQUENCE, &content)))
}

/// inhibitAnyPolicy (RFC 5280 §4.2.1.14): `SkipCerts`.
pub fn fn_x509_inhibit_any_policy(skip: &X509Integer) -> Result<X509ExtValue, FnError> {
    Ok(X509ExtValue(skip.get_encoding()))
}

/// cRLDistributionPoints and freshestCRL (RFC 5280 §4.2.1.13, §4.2.1.15): one distribution point
/// whose `fullName` is `names`.
pub fn fn_x509_crl_distribution_points(
    names: &Vec<X509GeneralName>,
) -> Result<X509ExtValue, FnError> {
    let full_name = der::element(tag::context_constructed(0), &names.get_encoding());
    let point = der::element(tag::context_constructed(0), &full_name);
    Ok(X509ExtValue(der::element(
        tag::SEQUENCE,
        &der::element(tag::SEQUENCE, &point),
    )))
}

/// authorityInfoAccess and subjectInfoAccess (RFC 5280 §4.2.2.1, §4.2.2.2): one access
/// description, of method `method` at `location`.
pub fn fn_x509_access_description(
    method: &X509Oid,
    location: &X509GeneralName,
) -> Result<X509ExtValue, FnError> {
    let mut description = method.get_encoding();
    location.encode(&mut description);
    Ok(X509ExtValue(der::element(
        tag::SEQUENCE,
        &der::element(tag::SEQUENCE, &description),
    )))
}

// ----
// Object identifiers
// ----

/// The OID whose content is `bytes`.
pub fn fn_x509_oid(bytes: &Vec<u8>) -> Result<X509Oid, FnError> {
    Ok(X509Oid(bytes.clone()))
}

/// The content of the OID of subjectKeyIdentifier, 2.5.29.14
const OID_SUBJECT_KEY_IDENTIFIER: [u8; 3] = [0x55, 0x1d, 0x0e];

/// The constant symbols of OIDs, and the arcs of their OID.
macro_rules! oids {
    ($($(#[$doc:meta])* $name:ident => [$($arc:expr),+]),+ $(,)?) => {
        $(
            $(#[$doc])*
            pub fn $name() -> Result<X509Oid, FnError> {
                Ok(X509Oid(der::oid(&[$($arc),+])))
            }
        )+

        /// The OID constants of the X.509 terms: their symbol and their arcs.
        pub const X509_OIDS: &[(&str, &[u64])] = &[$((stringify!($name), &[$($arc),+])),+];
    };
}

oids! {
    // extensions (RFC 5280 §4.2.1, id-ce 2.5.29; §4.2.2, id-pe 1.3.6.1.5.5.7.1)
    /// authorityKeyIdentifier
    fn_x509_oid_authority_key_identifier => [2, 5, 29, 35],
    /// subjectKeyIdentifier
    fn_x509_oid_subject_key_identifier => [2, 5, 29, 14],
    /// keyUsage
    fn_x509_oid_key_usage => [2, 5, 29, 15],
    /// certificatePolicies
    fn_x509_oid_certificate_policies => [2, 5, 29, 32],
    /// policyMappings
    fn_x509_oid_policy_mappings => [2, 5, 29, 33],
    /// subjectAltName
    fn_x509_oid_subject_alt_name => [2, 5, 29, 17],
    /// issuerAltName
    fn_x509_oid_issuer_alt_name => [2, 5, 29, 18],
    /// subjectDirectoryAttributes
    fn_x509_oid_subject_directory_attributes => [2, 5, 29, 9],
    /// basicConstraints
    fn_x509_oid_basic_constraints => [2, 5, 29, 19],
    /// nameConstraints
    fn_x509_oid_name_constraints => [2, 5, 29, 30],
    /// policyConstraints
    fn_x509_oid_policy_constraints => [2, 5, 29, 36],
    /// extKeyUsage
    fn_x509_oid_ext_key_usage => [2, 5, 29, 37],
    /// cRLDistributionPoints
    fn_x509_oid_crl_distribution_points => [2, 5, 29, 31],
    /// inhibitAnyPolicy
    fn_x509_oid_inhibit_any_policy => [2, 5, 29, 54],
    /// freshestCRL
    fn_x509_oid_freshest_crl => [2, 5, 29, 46],
    /// authorityInfoAccess
    fn_x509_oid_authority_info_access => [1, 3, 6, 1, 5, 5, 7, 1, 1],
    /// subjectInfoAccess
    fn_x509_oid_subject_info_access => [1, 3, 6, 1, 5, 5, 7, 1, 11],
    // attributes of names (RFC 5280 §4.1.2.4, X.520; RFC 4519 for DC; PKCS #9 for e-mail)
    fn_x509_oid_common_name => [2, 5, 4, 3],
    fn_x509_oid_country => [2, 5, 4, 6],
    fn_x509_oid_organization => [2, 5, 4, 10],
    fn_x509_oid_organizational_unit => [2, 5, 4, 11],
    fn_x509_oid_locality => [2, 5, 4, 7],
    fn_x509_oid_state => [2, 5, 4, 8],
    fn_x509_oid_serial_number => [2, 5, 4, 5],
    fn_x509_oid_domain_component => [0, 9, 2342, 19200300, 100, 1, 25],
    fn_x509_oid_email_address => [1, 2, 840, 113549, 1, 9, 1],
    // purposes of extKeyUsage (RFC 5280 §4.2.1.12, id-kp 1.3.6.1.5.5.7.3)
    fn_x509_oid_kp_server_auth => [1, 3, 6, 1, 5, 5, 7, 3, 1],
    fn_x509_oid_kp_client_auth => [1, 3, 6, 1, 5, 5, 7, 3, 2],
    fn_x509_oid_kp_code_signing => [1, 3, 6, 1, 5, 5, 7, 3, 3],
    fn_x509_oid_kp_email_protection => [1, 3, 6, 1, 5, 5, 7, 3, 4],
    fn_x509_oid_kp_time_stamping => [1, 3, 6, 1, 5, 5, 7, 3, 8],
    fn_x509_oid_kp_ocsp_signing => [1, 3, 6, 1, 5, 5, 7, 3, 9],
    fn_x509_oid_any_extended_key_usage => [2, 5, 29, 37, 0],
    /// anyPolicy (RFC 5280 §4.2.1.4)
    fn_x509_oid_any_policy => [2, 5, 29, 32, 0],
    // access methods (RFC 5280 §4.2.2.1, id-ad 1.3.6.1.5.5.7.48)
    fn_x509_oid_ad_ocsp => [1, 3, 6, 1, 5, 5, 7, 48, 1],
    fn_x509_oid_ad_ca_issuers => [1, 3, 6, 1, 5, 5, 7, 48, 2],
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identities::IDENTITIES;
    use crate::tls::fn_impl::{fn_key_of_id, fn_pk_of_id};

    /// The scheme each identity's certificate is signed in (`assets/generate*.sh`).
    fn scheme_of(identity: Identity) -> SignatureScheme {
        use SignatureScheme as S;
        match identity {
            Identity::Alice | Identity::Bob | Identity::Eve => S::RSA_PKCS1_SHA256,
            Identity::RandomEc => S::ECDSA_NISTP256_SHA256,
            Identity::RsaPss => S::RSA_PSS_PSS_SHA256,
            Identity::EcdsaP384 => S::ECDSA_NISTP384_SHA384,
            Identity::EcdsaP521 => S::ECDSA_NISTP521_SHA512,
            Identity::Ed25519 => S::ED25519,
            Identity::Ed448 => S::ED448,
            Identity::BrainpoolP256r1 => S::ECDSA_BRAINPOOLP256R1TLS13_SHA256,
            Identity::BrainpoolP384r1 => S::ECDSA_BRAINPOOLP384R1TLS13_SHA384,
            Identity::BrainpoolP512r1 => S::ECDSA_BRAINPOOLP512R1TLS13_SHA512,
            Identity::Sm2 => S::SM2SIG_SM3,
            // the PKI (`assets/pki/generate.sh`): RSA-2048 or P-256, SHA-256
            Identity::RootA
            | Identity::ServerA
            | Identity::ClientA
            | Identity::ServerCnOnly
            | Identity::ServerExpired
            | Identity::ServerUnderPathLen
            | Identity::ServerDeep
            | Identity::ServerUnderNotCa
            | Identity::ServerUnderNoCertSign
            | Identity::ServerB => S::RSA_PKCS1_SHA256,
            Identity::IntermediateA
            | Identity::IntermediateUnderA
            | Identity::IntermediateSelfIssued
            | Identity::IntermediateB
            | Identity::IntermediateC
            | Identity::IntermediateNotCa
            | Identity::IntermediateNoCertSign
            | Identity::RootB
            | Identity::ServerEc => S::ECDSA_NISTP256_SHA256,
            Identity::Unknown(_) => unreachable!(),
        }
    }

    /// The certificate of every identity, rebuilt field by field by the symbols, has the same TBS
    /// (so the algorithms of [`X509_SIG_ALGS`], RSASSA-PSS parameters included, are the ones
    /// OpenSSL writes), and a signature that verifies; RSASSA-PKCS1-v1_5 being deterministic, the
    /// certificates of Alice and Bob are the same bytes. The signature OpenSSL made verifies too
    /// (but SM2's: OpenSSL 3.0 signs a self-signed SM2 certificate with an empty identifier,
    /// `assets/generate-identities.sh`). A certificate of the PKI names its issuer and is signed
    /// with its issuer's key.
    #[test]
    fn the_identities_rebuilt_field_by_field() {
        for files in IDENTITIES {
            let id = files.identity;
            let signer = files.profile.issuer.unwrap_or(id);
            let signer_files = crate::identities::files_of(signer).unwrap();
            let scheme = scheme_of(signer);
            let name = fn_x509_name_of_id(&id).unwrap();
            let tbs = fn_x509_tbs(
                &fn_x509_version_v3().unwrap(),
                &fn_x509_serial_of_id(&id).unwrap(),
                &fn_x509_alg_of_scheme(&scheme).unwrap(),
                &fn_x509_name_of_id(&signer).unwrap(),
                &fn_x509_validity_of_id(&id).unwrap(),
                &name,
                &fn_pk_of_id(&id).unwrap(),
                &fn_x509_extensions_of_id(&id).unwrap(),
            )
            .unwrap();
            let original = X509Certificate::parse(files.certificate.1).unwrap();
            assert_eq!(tbs, original.tbs, "{id:?}");
            let tbs_bytes = fn_x509_tbs_bytes(&tbs).unwrap();
            let alg = sig_alg_of(&scheme).unwrap().3;
            if id != Identity::Sm2 {
                assert!(
                    crypto::sign::verify(
                        alg,
                        signer_files.public_key,
                        &tbs_bytes,
                        &original.signature
                    )
                    .unwrap(),
                    "{id:?}: the signature of OpenSSL"
                );
            }
            let key = fn_key_of_id(&signer)
                .unwrap_or_else(|_| PrivateKeyDer(signer_files.private_key.1.to_vec()));
            let signature = fn_sign_certificate(&scheme, &key, &tbs_bytes).unwrap();
            assert!(
                crypto::sign::verify(alg, signer_files.public_key, &tbs_bytes, &signature).unwrap(),
                "{id:?}"
            );
            let cert =
                fn_x509_certificate(&tbs, &fn_x509_alg_of_scheme(&scheme).unwrap(), &signature)
                    .unwrap();
            if matches!(id, Identity::Alice | Identity::Bob | Identity::Eve) {
                assert_eq!(fn_x509_der(&cert).unwrap(), files.certificate.1, "{id:?}");
            }
            // the parse of the DER is the certificate
            assert_eq!(fn_x509_parse(&fn_x509_der(&cert).unwrap()).unwrap(), cert);
        }
    }

    /// The key identifier of each identity's issuer (itself when it is self-signed) is the one its
    /// authorityKeyIdentifier names, and the value of fn_x509_aki_key_id with it is that
    /// extension's value.
    #[test]
    fn the_key_identifiers_of_the_identities() {
        let aki = der::oid(&[2, 5, 29, 35]);
        for files in IDENTITIES {
            let id = files.identity;
            let ski = fn_x509_ski_of_id(&files.profile.issuer.unwrap_or(id)).unwrap();
            let extensions = fn_x509_extensions_of_id(&id).unwrap();
            let own = extensions.iter().find(|e| e.oid.0 == aki).unwrap();
            assert_eq!(fn_x509_aki_key_id(&ski).unwrap(), own.value, "{id:?}");
        }
    }

    /// The values of the typed extensions, against their DER in RFC 5280's ASN.1.
    #[test]
    fn the_values_of_the_extensions() {
        assert_eq!(
            fn_x509_basic_constraints_no_path_len(&true).unwrap().0,
            [0x30, 0x03, 0x01, 0x01, 0xff]
        );
        assert_eq!(
            fn_x509_basic_constraints_no_path_len(&false).unwrap().0,
            [0x30, 0x00]
        );
        assert_eq!(
            fn_x509_basic_constraints(&true, &fn_x509_integer_of(&0).unwrap())
                .unwrap()
                .0,
            [0x30, 0x06, 0x01, 0x01, 0xff, 0x02, 0x01, 0x00]
        );
        let ku = fn_x509_ku_union(
            &fn_x509_ku_digital_signature().unwrap(),
            &fn_x509_ku_key_encipherment().unwrap(),
        )
        .unwrap();
        assert_eq!(fn_x509_key_usage(&ku).unwrap().0, [0x03, 0x02, 0x05, 0xa0]);
        let server_auth = fn_x509_oid_kp_server_auth().unwrap();
        let mut eku = vec![0x30, 0x0a, 0x06, 0x08];
        eku.extend_from_slice(&[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01]);
        assert_eq!(
            fn_x509_ext_key_usage(&vec![server_auth.clone()]).unwrap().0,
            eku
        );
        let dns = fn_x509_gn_dns(&b"localhost".to_vec()).unwrap();
        let mut san = vec![0x30, 0x0b, 0x82, 0x09];
        san.extend_from_slice(b"localhost");
        assert_eq!(fn_x509_general_names(&vec![dns.clone()]).unwrap().0, san);
        // nameConstraints: permitted [0] { SEQUENCE { dNSName } }
        let mut nc = vec![0x30, 0x0f, 0xa0, 0x0d, 0x30, 0x0b, 0x82, 0x09];
        nc.extend_from_slice(b"localhost");
        assert_eq!(
            fn_x509_name_constraints(&vec![dns.clone()], &vec![])
                .unwrap()
                .0,
            nc
        );
        // a GeneralName reads back
        assert_eq!(X509GeneralName::read_bytes(&dns.get_encoding()), Some(dns));
        assert_eq!(
            fn_x509_inhibit_any_policy(&fn_x509_integer_of(&1).unwrap())
                .unwrap()
                .0,
            [0x02, 0x01, 0x01]
        );
    }

    #[test]
    fn the_oid_constants() {
        assert_eq!(der::oid(&[2, 5, 29, 14]), OID_SUBJECT_KEY_IDENTIFIER);
        // distinct
        for (i, (name, arcs)) in X509_OIDS.iter().enumerate() {
            for (other, other_arcs) in &X509_OIDS[i + 1..] {
                assert_ne!(arcs, other_arcs, "{name} and {other}");
            }
        }
    }
}
