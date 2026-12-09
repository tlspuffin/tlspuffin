// Additional x509/asn1 functions to those provided in webpki/ring.

use ring::io::der;

pub fn wrap_in_asn1_len(bytes: &mut Vec<u8>) {
    let len = bytes.len();

    if len <= 0x7f {
        bytes.insert(0, len as u8);
    } else {
        bytes.insert(0, 0x80u8);
        let mut left = len;
        while left > 0 {
            let byte = (left & 0xff) as u8;
            bytes.insert(1, byte);
            bytes[0] += 1;
            left >>= 8;
        }
    }
}

/// Prepend stuff to `bytes` to put it in a DER SEQUENCE.
pub fn wrap_in_sequence(bytes: &mut Vec<u8>) {
    wrap_in_asn1_len(bytes);
    bytes.insert(0, der::Tag::Sequence as u8);
}

// The functions below build and take apart the DER of the structures of RFC 5280 (see
// `crate::tls::x509`). They accept any content: the builders do not check that the content is
// well-formed and the reader returns `None` rather than panicking on a malformed input, so that
// the fuzzer can build and read ill-formed structures.

/// Universal tags used when building certificates (single-byte tags only).
pub mod tag {
    pub const BOOLEAN: u8 = 0x01;
    pub const INTEGER: u8 = 0x02;
    pub const BIT_STRING: u8 = 0x03;
    pub const OCTET_STRING: u8 = 0x04;
    pub const NULL: u8 = 0x05;
    pub const OID: u8 = 0x06;
    pub const UTF8_STRING: u8 = 0x0c;
    pub const PRINTABLE_STRING: u8 = 0x13;
    pub const IA5_STRING: u8 = 0x16;
    pub const UTC_TIME: u8 = 0x17;
    pub const GENERALIZED_TIME: u8 = 0x18;
    pub const BMP_STRING: u8 = 0x1e;
    pub const SEQUENCE: u8 = 0x30;
    pub const SET: u8 = 0x31;
    /// Class "context-specific", constructed, with number `n` (< 31).
    pub const fn context_constructed(n: u8) -> u8 {
        0xa0 | n
    }
    /// Class "context-specific", primitive, with number `n` (< 31).
    pub const fn context_primitive(n: u8) -> u8 {
        0x80 | n
    }
}

/// The DER of `tag` + length + `content`.
pub fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = content.to_vec();
    wrap_in_asn1_len(&mut out);
    out.insert(0, tag);
    out
}

/// The DER INTEGER of an unsigned number (minimal encoding).
pub fn der_unsigned(value: u64) -> Vec<u8> {
    let mut bytes: Vec<u8> = value
        .to_be_bytes()
        .iter()
        .copied()
        .skip_while(|b| *b == 0)
        .collect();
    if bytes.is_empty() || bytes[0] & 0x80 != 0 {
        bytes.insert(0, 0);
    }
    der_tlv(tag::INTEGER, &bytes)
}

/// The DER BIT STRING of whole `bytes` (no unused bit).
pub fn der_bit_string(bytes: &[u8]) -> Vec<u8> {
    let mut content = vec![0u8];
    content.extend_from_slice(bytes);
    der_tlv(tag::BIT_STRING, &content)
}

/// Splits the first DER element of `input` into its tag, its content and what follows it.
///
/// Only single-byte tags and definite lengths are understood.
pub fn der_split(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = input.split_first()?;
    let (&first, rest) = rest.split_first()?;
    let (len, rest) = if first & 0x80 == 0 {
        (usize::from(first), rest)
    } else {
        let count = usize::from(first & 0x7f);
        if count == 0 || count > std::mem::size_of::<usize>() || rest.len() < count {
            return None;
        }
        let len = rest[..count]
            .iter()
            .fold(0usize, |acc, b| (acc << 8) | usize::from(*b));
        (len, &rest[count..])
    };
    if rest.len() < len {
        return None;
    }
    Some((tag, &rest[..len], &rest[len..]))
}

/// The content of the DER element `input`, or all of `input` if it is not one element.
pub fn der_content_or_all(input: &[u8]) -> &[u8] {
    match der_split(input) {
        Some((_, content, rest)) if rest.is_empty() => content,
        _ => input,
    }
}

/// The concatenated elements of `input`, as a list of whole TLVs. `None` if `input` is not a
/// concatenation of well-formed elements.
pub fn der_elements(mut input: &[u8]) -> Option<Vec<&[u8]>> {
    let mut elements = Vec::new();
    while !input.is_empty() {
        let (_, _, rest) = der_split(input)?;
        let length = input.len() - rest.len();
        elements.push(&input[..length]);
        input = rest;
    }
    Some(elements)
}

/// The parts of a certificate that its signature covers (RFC 5280 section 4.1.1).
pub struct CertificateSignature<'a> {
    /// The whole `tbsCertificate` (with its SEQUENCE header): what is signed
    pub tbs: &'a [u8],
    /// The content of the `signatureAlgorithm` `AlgorithmIdentifier` (the identifier, then its
    /// parameters if any)
    pub algorithm: &'a [u8],
    /// The `signatureValue`, without the byte of its unused bits
    pub signature: &'a [u8],
}

/// Reads the signature of a DER certificate. The certificate has to be exactly one SEQUENCE of
/// three elements (no byte after it, none after its elements) and a `signatureValue` whole bytes.
pub fn certificate_signature(certificate: &[u8]) -> Option<CertificateSignature<'_>> {
    let (tag_cert, content, rest) = der_split(certificate)?;
    if tag_cert != tag::SEQUENCE || !rest.is_empty() {
        return None;
    }
    let (_, _, after_tbs) = der_split(content)?;
    let tbs = &content[..content.len() - after_tbs.len()];
    let (tag_alg, algorithm, after_alg) = der_split(after_tbs)?;
    let (tag_sig, signature, after_sig) = der_split(after_alg)?;
    if tag_alg != tag::SEQUENCE || tag_sig != tag::BIT_STRING || !after_sig.is_empty() {
        return None;
    }
    match signature.split_first() {
        Some((0, signature)) => Some(CertificateSignature {
            tbs,
            algorithm,
            signature,
        }),
        _ => None,
    }
}

/// The parts of the `tbsCertificate` of a DER certificate which identify it.
pub struct CertificateParts<'a> {
    /// The content of the issuer `Name` (the RDNs, without the enclosing SEQUENCE)
    pub issuer: &'a [u8],
    /// The content of the subject `Name` (the RDNs, without the enclosing SEQUENCE)
    pub subject: &'a [u8],
    /// The whole `SubjectPublicKeyInfo` (with its SEQUENCE header)
    pub spki: &'a [u8],
}

/// Reads the issuer, subject and public key of a DER X.509 certificate (RFC 5280 section 4.1).
pub fn certificate_parts(certificate: &[u8]) -> Option<CertificateParts<'_>> {
    let (tag_cert, cert, _) = der_split(certificate)?;
    if tag_cert != tag::SEQUENCE {
        return None;
    }
    let (tag_tbs, tbs, _) = der_split(cert)?;
    if tag_tbs != tag::SEQUENCE {
        return None;
    }
    let mut fields = tbs;
    // [0] EXPLICIT version, absent in a v1 certificate
    if *fields.first()? == tag::context_constructed(0) {
        fields = der_split(fields)?.2;
    }
    let fields = der_split(fields)?.2; // serialNumber
    let fields = der_split(fields)?.2; // signature
    let (_, issuer, fields) = der_split(fields)?;
    let fields = der_split(fields)?.2; // validity
    let (_, subject, fields) = der_split(fields)?;
    let (_, _, after_spki) = der_split(fields)?;
    let spki_length = fields.len() - after_spki.len();
    Some(CertificateParts {
        issuer,
        subject,
        spki: &fields[..spki_length],
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test_log::test]
    fn test_empty() {
        let mut val = Vec::new();
        wrap_in_sequence(&mut val);
        assert_eq!(vec![0x30, 0x00], val);
    }

    #[test_log::test]
    fn test_small() {
        let mut val = Vec::new();
        val.insert(0, 0x00);
        val.insert(1, 0x11);
        val.insert(2, 0x22);
        val.insert(3, 0x33);
        wrap_in_sequence(&mut val);
        assert_eq!(vec![0x30, 0x04, 0x00, 0x11, 0x22, 0x33], val);
    }

    #[test_log::test]
    fn test_medium() {
        let mut val = Vec::new();
        val.resize(255, 0x12);
        wrap_in_sequence(&mut val);
        assert_eq!(vec![0x30, 0x81, 0xff, 0x12, 0x12, 0x12], val[..6].to_vec());
    }

    #[test_log::test]
    fn test_large() {
        let mut val = Vec::new();
        val.resize(4660, 0x12);
        wrap_in_sequence(&mut val);
        assert_eq!(vec![0x30, 0x82, 0x12, 0x34, 0x12, 0x12], val[..6].to_vec());
    }

    #[test_log::test]
    fn test_huge() {
        let mut val = Vec::new();
        val.resize(0xffff, 0x12);
        wrap_in_sequence(&mut val);
        assert_eq!(vec![0x30, 0x82, 0xff, 0xff, 0x12, 0x12], val[..6].to_vec());
        assert_eq!(val.len(), 0xffff + 4);
    }

    #[test_log::test]
    fn test_gigantic() {
        let mut val = Vec::new();
        val.resize(0x100000, 0x12);
        wrap_in_sequence(&mut val);
        assert_eq!(
            vec![0x30, 0x83, 0x10, 0x00, 0x00, 0x12, 0x12],
            val[..7].to_vec()
        );
        assert_eq!(val.len(), 0x100000 + 5);
    }

    #[test_log::test]
    fn test_ludicrous() {
        let mut val = Vec::new();
        val.resize(0x1000000, 0x12);
        wrap_in_sequence(&mut val);
        assert_eq!(
            vec![0x30, 0x84, 0x01, 0x00, 0x00, 0x00, 0x12, 0x12],
            val[..8].to_vec()
        );
        assert_eq!(val.len(), 0x1000000 + 6);
    }
}
