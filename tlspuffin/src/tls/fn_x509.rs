//! Function symbols which build X.509 certificates (RFC 5280), see [`crate::tls::x509`] for the
//! types. A certificate is built bottom-up as a term: names, validity, public key and extensions
//! make a `TBSCertificate`, which an algorithm identifier and a signature complete.
//!
//! Every builder accepts any argument and does not check the result against the RFC: whether a
//! structure is valid is for the PUTs to say, and the fuzzer needs the invalid ones as well.

#![allow(clippy::ptr_arg)]

use puffin::algebra::error::FnError;

use crate::tls::rustls::msgs::enums::SignatureScheme;
use crate::tls::rustls::x509::{
    certificate_parts, der_bit_string, der_content_or_all, der_elements, der_tlv, der_unsigned, tag,
};
use crate::tls::sign;
use crate::tls::x509::{
    identity, X509AlgId, X509Extension, X509Extensions, X509GeneralName, X509GeneralNames,
    X509KeyUsage, X509Name, X509Oid, X509Rdn, X509Signature, X509Spki, X509String, X509Tbs,
    X509Time, X509Validity, X509Value,
};

// --- OBJECT IDENTIFIERS (content octets, without the header) ---

const OID_COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03]; // 2.5.4.3
const OID_COUNTRY: &[u8] = &[0x55, 0x04, 0x06]; // 2.5.4.6
const OID_ORGANIZATION: &[u8] = &[0x55, 0x04, 0x0a]; // 2.5.4.10
const OID_ORGANIZATIONAL_UNIT: &[u8] = &[0x55, 0x04, 0x0b]; // 2.5.4.11
const OID_EMAIL_ADDRESS: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x01]; // 1.2.840.113549.1.9.1
const OID_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x0f]; // 2.5.29.15
const OID_SUBJECT_ALT_NAME: &[u8] = &[0x55, 0x1d, 0x11]; // 2.5.29.17
const OID_BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 0x13]; // 2.5.29.19
const OID_NAME_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 0x1e]; // 2.5.29.30
const OID_EXT_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x25]; // 2.5.29.37
const OID_KP_SERVER_AUTH: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01]; // 1.3.6.1.5.5.7.3.1
const OID_KP_CLIENT_AUTH: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02]; // 1.3.6.1.5.5.7.3.2
const OID_ANY_EXT_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x25, 0x00]; // 2.5.29.37.0
const OID_ON_SMTP_UTF8_MAILBOX: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x08, 0x09]; // 1.3.6.1.5.5.7.8.9 (RFC 8398)
const OID_RSA_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];
const OID_RSA_SHA384: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0c];
const OID_RSA_SHA512: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0d];
const OID_RSA_SHA1: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x05];
const OID_RSASSA_PSS: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a];
const OID_MGF1: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x08];
const OID_SHA256: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
const OID_SHA384: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02];
const OID_SHA512: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03];
const OID_ECDSA_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
const OID_ECDSA_SHA384: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03];
const OID_ECDSA_SHA512: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x04];
const OID_ECDSA_SHA1: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x01];
/// An identifier that no algorithm has: used for the signature schemes which have no OID
const OID_NONE: &[u8] = &[0x88, 0x37]; // 2.999

fn oid(content: &[u8]) -> X509Oid {
    X509Oid(der_tlv(tag::OID, content))
}

fn sequence(parts: &[&[u8]]) -> Vec<u8> {
    der_tlv(tag::SEQUENCE, &parts.concat())
}

// --- Object identifiers ---

pub fn fn_x509_oid_common_name() -> Result<X509Oid, FnError> {
    Ok(oid(OID_COMMON_NAME))
}
pub fn fn_x509_oid_country() -> Result<X509Oid, FnError> {
    Ok(oid(OID_COUNTRY))
}
pub fn fn_x509_oid_organization() -> Result<X509Oid, FnError> {
    Ok(oid(OID_ORGANIZATION))
}
pub fn fn_x509_oid_organizational_unit() -> Result<X509Oid, FnError> {
    Ok(oid(OID_ORGANIZATIONAL_UNIT))
}
pub fn fn_x509_oid_email_address() -> Result<X509Oid, FnError> {
    Ok(oid(OID_EMAIL_ADDRESS))
}
pub fn fn_x509_oid_key_usage() -> Result<X509Oid, FnError> {
    Ok(oid(OID_KEY_USAGE))
}
pub fn fn_x509_oid_subject_alt_name() -> Result<X509Oid, FnError> {
    Ok(oid(OID_SUBJECT_ALT_NAME))
}
pub fn fn_x509_oid_basic_constraints() -> Result<X509Oid, FnError> {
    Ok(oid(OID_BASIC_CONSTRAINTS))
}
pub fn fn_x509_oid_name_constraints() -> Result<X509Oid, FnError> {
    Ok(oid(OID_NAME_CONSTRAINTS))
}
pub fn fn_x509_oid_ext_key_usage() -> Result<X509Oid, FnError> {
    Ok(oid(OID_EXT_KEY_USAGE))
}
pub fn fn_x509_oid_server_auth() -> Result<X509Oid, FnError> {
    Ok(oid(OID_KP_SERVER_AUTH))
}
pub fn fn_x509_oid_client_auth() -> Result<X509Oid, FnError> {
    Ok(oid(OID_KP_CLIENT_AUTH))
}
pub fn fn_x509_oid_any_ext_key_usage() -> Result<X509Oid, FnError> {
    Ok(oid(OID_ANY_EXT_KEY_USAGE))
}
pub fn fn_x509_oid_smtp_utf8_mailbox() -> Result<X509Oid, FnError> {
    Ok(oid(OID_ON_SMTP_UTF8_MAILBOX))
}

// --- Strings ---

pub fn fn_x509_utf8_string(value: &X509Value) -> Result<X509String, FnError> {
    Ok(X509String(der_tlv(tag::UTF8_STRING, &value.0)))
}
pub fn fn_x509_printable_string(value: &X509Value) -> Result<X509String, FnError> {
    Ok(X509String(der_tlv(tag::PRINTABLE_STRING, &value.0)))
}
pub fn fn_x509_ia5_string(value: &X509Value) -> Result<X509String, FnError> {
    Ok(X509String(der_tlv(tag::IA5_STRING, &value.0)))
}
/// Each byte of `value` is one character (UCS-2, big endian)
pub fn fn_x509_bmp_string(value: &X509Value) -> Result<X509String, FnError> {
    let ucs2: Vec<u8> = value.0.iter().flat_map(|byte| [0u8, *byte]).collect();
    Ok(X509String(der_tlv(tag::BMP_STRING, &ucs2)))
}

// --- Identities ---

pub fn fn_x509_dns_name() -> Result<X509Value, FnError> {
    Ok(X509Value(identity::DNS_NAME.as_bytes().to_vec()))
}
pub fn fn_x509_other_dns_name() -> Result<X509Value, FnError> {
    Ok(X509Value(identity::OTHER_DNS_NAME.as_bytes().to_vec()))
}
/// `*.` followed by the parent domain of [`identity::DNS_NAME`]'s subdomain `www`, i.e. the pattern
/// that matches `www.example.com` but not `example.com` itself.
pub fn fn_x509_wildcard_dns_name() -> Result<X509Value, FnError> {
    Ok(X509Value(format!("*.{}", identity::DNS_NAME).into_bytes()))
}
pub fn fn_x509_ipv4_address() -> Result<X509Value, FnError> {
    Ok(X509Value(identity::IPV4_BYTES.to_vec()))
}
pub fn fn_x509_other_ipv4_address() -> Result<X509Value, FnError> {
    Ok(X509Value(identity::OTHER_IPV4_BYTES.to_vec()))
}
pub fn fn_x509_email_address() -> Result<X509Value, FnError> {
    Ok(X509Value(identity::EMAIL.as_bytes().to_vec()))
}
pub fn fn_x509_other_email_address() -> Result<X509Value, FnError> {
    Ok(X509Value(identity::OTHER_EMAIL.as_bytes().to_vec()))
}

// --- Names ---

pub fn fn_x509_name_new() -> Result<X509Name, FnError> {
    Ok(X509Name(Vec::new()))
}

/// The RDN `attribute = value`
pub fn fn_x509_rdn(attribute: &X509Oid, value: &X509String) -> Result<X509Rdn, FnError> {
    let attribute_and_value = sequence(&[&attribute.0, &value.0]);
    Ok(X509Rdn(der_tlv(tag::SET, &attribute_and_value)))
}

/// Appends `rdn` to `name`
pub fn fn_x509_name_append(name: &X509Name, rdn: &X509Rdn) -> Result<X509Name, FnError> {
    let mut rdns = name.0.clone();
    rdns.extend_from_slice(&rdn.0);
    Ok(X509Name(rdns))
}

/// The subject of a certificate
pub fn fn_x509_get_subject(certificate: &Vec<u8>) -> Result<X509Name, FnError> {
    let parts = certificate_parts(certificate)
        .ok_or_else(|| FnError::Malformed("Not an X.509 certificate".to_owned()))?;
    Ok(X509Name(parts.subject.to_vec()))
}

// --- Validity ---

/// 2020-01-01, as a `UTCTime`
pub fn fn_x509_time_past() -> Result<X509Time, FnError> {
    Ok(X509Time(der_tlv(tag::UTC_TIME, b"200101000000Z")))
}
/// 1970-01-01, as a `GeneralizedTime`
pub fn fn_x509_time_far_past() -> Result<X509Time, FnError> {
    Ok(X509Time(der_tlv(tag::GENERALIZED_TIME, b"19700101000000Z")))
}
/// 2049-01-01, as a `UTCTime` (the last year a `UTCTime` can hold)
pub fn fn_x509_time_future() -> Result<X509Time, FnError> {
    Ok(X509Time(der_tlv(tag::UTC_TIME, b"490101000000Z")))
}
/// 2297-01-01, as a `GeneralizedTime`
pub fn fn_x509_time_far_future() -> Result<X509Time, FnError> {
    Ok(X509Time(der_tlv(tag::GENERALIZED_TIME, b"22970101000000Z")))
}

pub fn fn_x509_validity(
    not_before: &X509Time,
    not_after: &X509Time,
) -> Result<X509Validity, FnError> {
    Ok(X509Validity(sequence(&[&not_before.0, &not_after.0])))
}

// --- Keys and algorithms ---

/// The `SubjectPublicKeyInfo` of a certificate
pub fn fn_x509_get_spki(certificate: &Vec<u8>) -> Result<X509Spki, FnError> {
    let parts = certificate_parts(certificate)
        .ok_or_else(|| FnError::Malformed("Not an X.509 certificate".to_owned()))?;
    Ok(X509Spki(parts.spki.to_vec()))
}

/// The `AlgorithmIdentifier` of a signature scheme; the schemes with no identifier get an
/// identifier no algorithm has
pub fn fn_x509_sig_alg(scheme: &SignatureScheme) -> Result<X509AlgId, FnError> {
    let with_null =
        |algorithm: &[u8]| sequence(&[&der_tlv(tag::OID, algorithm), &der_tlv(tag::NULL, &[])]);
    let without_parameters = |algorithm: &[u8]| sequence(&[&der_tlv(tag::OID, algorithm)]);
    let pss = |hash: &[u8], salt_length: u64| {
        let hash_alg = sequence(&[&der_tlv(tag::OID, hash), &der_tlv(tag::NULL, &[])]);
        let mgf_alg = sequence(&[&der_tlv(tag::OID, OID_MGF1), &hash_alg]);
        let parameters = sequence(&[
            &der_tlv(tag::context_constructed(0), &hash_alg),
            &der_tlv(tag::context_constructed(1), &mgf_alg),
            &der_tlv(tag::context_constructed(2), &der_unsigned(salt_length)),
        ]);
        sequence(&[&der_tlv(tag::OID, OID_RSASSA_PSS), &parameters])
    };

    Ok(X509AlgId(match scheme {
        SignatureScheme::RSA_PKCS1_SHA1 => with_null(OID_RSA_SHA1),
        SignatureScheme::RSA_PKCS1_SHA256 => with_null(OID_RSA_SHA256),
        SignatureScheme::RSA_PKCS1_SHA384 => with_null(OID_RSA_SHA384),
        SignatureScheme::RSA_PKCS1_SHA512 => with_null(OID_RSA_SHA512),
        SignatureScheme::RSA_PSS_SHA256 => pss(OID_SHA256, 32),
        SignatureScheme::RSA_PSS_SHA384 => pss(OID_SHA384, 48),
        SignatureScheme::RSA_PSS_SHA512 => pss(OID_SHA512, 64),
        SignatureScheme::ECDSA_SHA1_Legacy => without_parameters(OID_ECDSA_SHA1),
        SignatureScheme::ECDSA_NISTP256_SHA256 => without_parameters(OID_ECDSA_SHA256),
        SignatureScheme::ECDSA_NISTP384_SHA384 => without_parameters(OID_ECDSA_SHA384),
        SignatureScheme::ECDSA_NISTP521_SHA512 => without_parameters(OID_ECDSA_SHA512),
        _ => without_parameters(OID_NONE),
    }))
}

// --- Key usage ---

/// Bit 0, `digitalSignature`
pub fn fn_x509_key_usage_digital_signature() -> Result<X509KeyUsage, FnError> {
    Ok(X509KeyUsage(vec![0x80, 0x00]))
}
/// Bit 2, `keyEncipherment`
pub fn fn_x509_key_usage_key_encipherment() -> Result<X509KeyUsage, FnError> {
    Ok(X509KeyUsage(vec![0x20, 0x00]))
}
/// Bit 5, `keyCertSign`
pub fn fn_x509_key_usage_key_cert_sign() -> Result<X509KeyUsage, FnError> {
    Ok(X509KeyUsage(vec![0x04, 0x00]))
}
/// The bits set in `a` or in `b`
pub fn fn_x509_key_usage_or(a: &X509KeyUsage, b: &X509KeyUsage) -> Result<X509KeyUsage, FnError> {
    let length = a.0.len().max(b.0.len());
    Ok(X509KeyUsage(
        (0..length)
            .map(|i| a.0.get(i).copied().unwrap_or(0) | b.0.get(i).copied().unwrap_or(0))
            .collect(),
    ))
}

/// The `BIT STRING` of key usage bits, in its minimal DER form (trailing zero bits dropped)
fn key_usage_bit_string(bits: &[u8]) -> Vec<u8> {
    let used = bits
        .iter()
        .rposition(|byte| *byte != 0)
        .map_or(0, |last| last + 1);
    let unused = bits
        .get(used.wrapping_sub(1))
        .map_or(0, |last| last.trailing_zeros() as u8);
    let mut content = vec![unused];
    content.extend_from_slice(&bits[..used]);
    der_tlv(tag::BIT_STRING, &content)
}

// --- Extensions ---

pub fn fn_x509_extensions_new() -> Result<X509Extensions, FnError> {
    Ok(X509Extensions(Vec::new()))
}

pub fn fn_x509_extensions_append(
    extensions: &X509Extensions,
    extension: &X509Extension,
) -> Result<X509Extensions, FnError> {
    let mut list = extensions.0.clone();
    list.extend_from_slice(&extension.0);
    Ok(X509Extensions(list))
}

/// `Extension ::= SEQUENCE { extnID, critical BOOLEAN DEFAULT FALSE, extnValue OCTET STRING }`
fn extension(extn_id: &[u8], critical: bool, value: &[u8]) -> X509Extension {
    let critical = if critical {
        der_tlv(tag::BOOLEAN, &[0xff])
    } else {
        Vec::new()
    };
    X509Extension(sequence(&[
        extn_id,
        &critical,
        &der_tlv(tag::OCTET_STRING, value),
    ]))
}

/// An extension with any identifier and any value (`value` is the content of `extnValue`)
pub fn fn_x509_extension(
    extn_id: &X509Oid,
    critical: &bool,
    value: &Vec<u8>,
) -> Result<X509Extension, FnError> {
    Ok(extension(&extn_id.0, *critical, value))
}

pub fn fn_x509_ext_subject_alt_name(
    critical: &bool,
    names: &X509GeneralNames,
) -> Result<X509Extension, FnError> {
    Ok(extension(
        &oid(OID_SUBJECT_ALT_NAME).0,
        *critical,
        &der_tlv(tag::SEQUENCE, &names.0),
    ))
}

/// `cA` is omitted when false, as DER requires for a default value
pub fn fn_x509_ext_basic_constraints(critical: &bool, ca: &bool) -> Result<X509Extension, FnError> {
    let ca = if *ca {
        der_tlv(tag::BOOLEAN, &[0xff])
    } else {
        Vec::new()
    };
    Ok(extension(
        &oid(OID_BASIC_CONSTRAINTS).0,
        *critical,
        &sequence(&[&ca]),
    ))
}

pub fn fn_x509_ext_basic_constraints_path_len(
    critical: &bool,
    ca: &bool,
    path_len: &u64,
) -> Result<X509Extension, FnError> {
    let ca = if *ca {
        der_tlv(tag::BOOLEAN, &[0xff])
    } else {
        Vec::new()
    };
    Ok(extension(
        &oid(OID_BASIC_CONSTRAINTS).0,
        *critical,
        &sequence(&[&ca, &der_unsigned(*path_len)]),
    ))
}

pub fn fn_x509_ext_key_usage(
    critical: &bool,
    key_usage: &X509KeyUsage,
) -> Result<X509Extension, FnError> {
    Ok(extension(
        &oid(OID_KEY_USAGE).0,
        *critical,
        &key_usage_bit_string(&key_usage.0),
    ))
}

/// An `ExtKeyUsageSyntax` with the one purpose `purpose`
pub fn fn_x509_ext_ext_key_usage(
    critical: &bool,
    purpose: &X509Oid,
) -> Result<X509Extension, FnError> {
    Ok(extension(
        &oid(OID_EXT_KEY_USAGE).0,
        *critical,
        &sequence(&[&purpose.0]),
    ))
}

/// The `GeneralSubtree`s of the constraint's subtrees: each name with no minimum or maximum (the
/// only values RFC 5280 allows)
fn general_subtrees(names: &X509GeneralNames, number: u8) -> Result<Vec<u8>, FnError> {
    if names.0.is_empty() {
        return Ok(Vec::new());
    }
    let subtrees: Vec<u8> = der_elements(&names.0)
        .ok_or_else(|| FnError::Malformed("Not a list of general names".to_owned()))?
        .iter()
        .flat_map(|name| sequence(&[name]))
        .collect();
    Ok(der_tlv(tag::context_constructed(number), &subtrees))
}

/// A `NameConstraints`: the names of `permitted` and of `excluded` become the base of a subtree
/// each; an empty list leaves the field out
pub fn fn_x509_ext_name_constraints(
    critical: &bool,
    permitted: &X509GeneralNames,
    excluded: &X509GeneralNames,
) -> Result<X509Extension, FnError> {
    Ok(extension(
        &oid(OID_NAME_CONSTRAINTS).0,
        *critical,
        &sequence(&[
            &general_subtrees(permitted, 0)?,
            &general_subtrees(excluded, 1)?,
        ]),
    ))
}

// --- General names ---

pub fn fn_x509_general_names_new() -> Result<X509GeneralNames, FnError> {
    Ok(X509GeneralNames(Vec::new()))
}

pub fn fn_x509_general_names_append(
    names: &X509GeneralNames,
    name: &X509GeneralName,
) -> Result<X509GeneralNames, FnError> {
    let mut list = names.0.clone();
    list.extend_from_slice(&name.0);
    Ok(X509GeneralNames(list))
}

/// `otherName`: `[0] SEQUENCE { type-id OBJECT IDENTIFIER, value [0] EXPLICIT ANY }`
pub fn fn_x509_gn_other_name(
    type_id: &X509Oid,
    value: &X509String,
) -> Result<X509GeneralName, FnError> {
    let explicit_value = der_tlv(tag::context_constructed(0), &value.0);
    Ok(X509GeneralName(der_tlv(
        tag::context_constructed(0),
        &[type_id.0.as_slice(), &explicit_value].concat(),
    )))
}

/// `rfc822Name`: `[1] IA5String`
pub fn fn_x509_gn_email(value: &X509Value) -> Result<X509GeneralName, FnError> {
    Ok(X509GeneralName(der_tlv(
        tag::context_primitive(1),
        &value.0,
    )))
}

/// `dNSName`: `[2] IA5String`
pub fn fn_x509_gn_dns(value: &X509Value) -> Result<X509GeneralName, FnError> {
    Ok(X509GeneralName(der_tlv(
        tag::context_primitive(2),
        &value.0,
    )))
}

/// `x400Address`: `[3] ORAddress`, whose content is `value`
pub fn fn_x509_gn_x400_address(value: &Vec<u8>) -> Result<X509GeneralName, FnError> {
    Ok(X509GeneralName(der_tlv(tag::context_constructed(3), value)))
}

/// `directoryName`: `[4] EXPLICIT Name`
pub fn fn_x509_gn_directory_name(name: &X509Name) -> Result<X509GeneralName, FnError> {
    Ok(X509GeneralName(der_tlv(
        tag::context_constructed(4),
        &der_tlv(tag::SEQUENCE, &name.0),
    )))
}

/// `ediPartyName`: `[5] EDIPartyName`, whose content is `value`
pub fn fn_x509_gn_edi_party_name(value: &Vec<u8>) -> Result<X509GeneralName, FnError> {
    Ok(X509GeneralName(der_tlv(tag::context_constructed(5), value)))
}

/// `uniformResourceIdentifier`: `[6] IA5String`
pub fn fn_x509_gn_uri(value: &X509Value) -> Result<X509GeneralName, FnError> {
    Ok(X509GeneralName(der_tlv(
        tag::context_primitive(6),
        &value.0,
    )))
}

/// `iPAddress`: `[7] OCTET STRING`, 4 or 16 bytes (8 or 32 in a name constraint)
pub fn fn_x509_gn_ip(value: &X509Value) -> Result<X509GeneralName, FnError> {
    Ok(X509GeneralName(der_tlv(
        tag::context_primitive(7),
        &value.0,
    )))
}

/// `registeredID`: `[8] OBJECT IDENTIFIER`
pub fn fn_x509_gn_registered_id(id: &X509Oid) -> Result<X509GeneralName, FnError> {
    Ok(X509GeneralName(der_tlv(
        tag::context_primitive(8),
        der_content_or_all(&id.0),
    )))
}

// --- Certificate ---

/// A `TBSCertificate` of version 3; the `extensions` field is left out when there is no extension
pub fn fn_x509_tbs(
    serial_number: &u64,
    signature: &X509AlgId,
    issuer: &X509Name,
    validity: &X509Validity,
    subject: &X509Name,
    subject_public_key_info: &X509Spki,
    extensions: &X509Extensions,
) -> Result<X509Tbs, FnError> {
    let version = der_tlv(tag::context_constructed(0), &der_unsigned(2));
    let extensions = if extensions.0.is_empty() {
        Vec::new()
    } else {
        der_tlv(
            tag::context_constructed(3),
            &der_tlv(tag::SEQUENCE, &extensions.0),
        )
    };
    Ok(X509Tbs(sequence(&[
        &version,
        &der_unsigned(*serial_number),
        &signature.0,
        &der_tlv(tag::SEQUENCE, &issuer.0),
        &validity.0,
        &der_tlv(tag::SEQUENCE, &subject.0),
        &subject_public_key_info.0,
        &extensions,
    ])))
}

/// The signature of `tbs` by an RSA key (PKCS#1 DER) with `scheme`: deterministic, so a term which
/// contains it can be evaluated several times in a trace
pub fn fn_x509_sign_rsa(
    tbs: &X509Tbs,
    private_key: &Vec<u8>,
    scheme: &SignatureScheme,
) -> Result<X509Signature, FnError> {
    sign::rsa_sign(&tbs.0, private_key, scheme).map(X509Signature)
}

/// The signature of `tbs` by a P-256 key (PKCS#8 DER): not deterministic
pub fn fn_x509_sign_ecdsa(tbs: &X509Tbs, private_key: &Vec<u8>) -> Result<X509Signature, FnError> {
    sign::ecdsa_sign(&tbs.0, private_key).map(X509Signature)
}

/// `Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue BIT STRING }`
pub fn fn_x509_certificate(
    tbs: &X509Tbs,
    signature_algorithm: &X509AlgId,
    signature: &X509Signature,
) -> Result<Vec<u8>, FnError> {
    Ok(sequence(&[
        &tbs.0,
        &signature_algorithm.0,
        &der_bit_string(&signature.0),
    ]))
}
