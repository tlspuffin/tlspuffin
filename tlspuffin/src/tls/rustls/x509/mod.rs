//! X.509 (RFC 5280): the values of the X.509 terms ([`X509Certificate`] and its parts), their DER
//! ([`der`]), and the helpers of the rustls fork (`wrap_in_sequence`).
//!
//! See `docs/docs/developer/x509.md`.

pub mod der;
mod types;

use puffin::codec::Codec;
pub use types::*;

use crate::tls::crypto;
use crate::tls::crypto::sign::SigAlg;

/// Whether the certificate `certificate` (DER) was issued by the certificate `issuer` (DER): its
/// signature verifies with the public key of `issuer`, in an algorithm of
/// [`X509_SIG_ALGS`](crate::tls::fn_impl::X509_SIG_ALGS) of its `signatureAlgorithm` OID (ECDSA on
/// every curve). Only the signature: not the names, the extensions, the validity (RFC 5280 §6).
/// `false` if either does not read.
#[must_use]
pub fn issued_by(certificate: &[u8], issuer: &[u8]) -> bool {
    let (Some(cert), Some(issuer)) = (
        X509Certificate::parse(certificate),
        X509Certificate::parse(issuer),
    ) else {
        return false;
    };
    let tbs = cert.tbs.get_encoding();
    let key = &issuer.tbs.spki.0;
    crate::tls::fn_impl::X509_SIG_ALGS
        .iter()
        .filter(|(_, oid, ..)| der::oid(oid) == cert.signature_algorithm.oid.0)
        .flat_map(|(.., alg)| match *alg {
            SigAlg::Ecdsa(_, hash) => crypto::kx::Curve::ALL
                .into_iter()
                .filter(|c| *c != crypto::kx::Curve::Sm2)
                .map(|curve| SigAlg::Ecdsa(curve, hash))
                .collect(),
            alg => vec![alg],
        })
        .any(|alg| {
            cert.unused_bits == 0
                && crypto::sign::verify(alg, key, &tbs, &cert.signature).unwrap_or(false)
        })
}

// Additional x509/asn1 functions to those provided in webpki/ring.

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
    // the DER tag of a SEQUENCE
    bytes.insert(0, 0x30);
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

#[cfg(test)]
mod codec_tests {
    use puffin::codec::Codec;

    use super::*;
    use crate::identities::IDENTITIES;

    /// A TLS 1.3 Certificate message gives, besides itself, each of its entries and the
    /// certificate each holds as an X509Certificate, read from the bytes of the message; the
    /// other fields of the payload (its context, its list) stay inside it, so that the knowledge
    /// of the types queried before does not move. `fn_x509_leaf_of_message` reads its leaf, and
    /// the leaf of a TLS 1.2 Certificate.
    #[test]
    fn a_certificate_message_gives_its_x509_certificates() {
        use puffin::protocol::Extractable;

        use crate::tls::fn_impl::fn_x509_leaf_of_message;
        use crate::tls::rustls::key::Certificate;
        use crate::tls::rustls::msgs::base::PayloadU8;
        use crate::tls::rustls::msgs::enums::{HandshakeType, ProtocolVersion};
        use crate::tls::rustls::msgs::handshake::{
            CertificateEntries, CertificateEntry, CertificatePayload, CertificatePayloadTLS13,
            HandshakeMessagePayload, HandshakePayload,
        };
        use crate::tls::rustls::msgs::message::{Message, MessagePayload};

        let (alice, bob) = (
            crate::static_certs::ALICE_CERT.1,
            crate::static_certs::BOB_CERT.1,
        );
        let entries = [alice.to_vec(), vec![0x30, 0x00], bob.to_vec()]
            .map(|der| CertificateEntry::new(Certificate(der)));
        let payload = CertificatePayloadTLS13 {
            context: PayloadU8::empty(),
            entries: CertificateEntries(entries.to_vec()),
        };
        // the entries of a message read from its bytes hold their certificates
        let payload = CertificatePayloadTLS13::read_bytes(&payload.get_encoding()).unwrap();
        let message = |payload: HandshakePayload| Message {
            version: ProtocolVersion::TLSv1_3,
            payload: MessagePayload::Handshake(HandshakeMessagePayload {
                typ: HandshakeType::Certificate,
                payload,
            }),
        };
        let tls13 = message(HandshakePayload::CertificateTLS13(payload));
        let source = puffin::trace::Source::Agent(puffin::agent::AgentName::first());
        let mut knowledges = vec![];
        tls13
            .extract_knowledge(&mut knowledges, None, &source)
            .unwrap();
        let x509: Vec<Vec<u8>> = knowledges
            .iter()
            .filter_map(|k| k.data.as_any().downcast_ref::<X509Certificate>())
            .map(|c| c.get_encoding())
            .collect();
        assert_eq!(x509, vec![alice.to_vec(), bob.to_vec()]);
        let entries = knowledges
            .iter()
            .filter(|k| k.data.as_any().is::<CertificateEntry>())
            .count();
        assert_eq!(entries, 3);
        for inside in [
            std::any::TypeId::of::<PayloadU8>(),
            std::any::TypeId::of::<CertificateEntries>(),
        ] {
            assert!(
                knowledges
                    .iter()
                    .all(|k| k.data.as_any().type_id() != inside),
                "a field of the payload became a knowledge"
            );
        }
        assert_eq!(
            fn_x509_leaf_of_message(&tls13).unwrap().get_encoding(),
            alice
        );
        let tls12 = message(HandshakePayload::Certificate(CertificatePayload(vec![
            Certificate(bob.to_vec()),
        ])));
        assert_eq!(fn_x509_leaf_of_message(&tls12).unwrap().get_encoding(), bob);
    }

    /// Every certificate of the identities reads, and encodes back to the same bytes; its parts
    /// are those of `identities` (subject, public key).
    #[test]
    fn the_identities_read_and_encode_back() {
        for files in IDENTITIES {
            let der = files.certificate.1;
            let cert = X509Certificate::parse(der)
                .unwrap_or_else(|| panic!("{:?} does not read", files.identity));
            assert_eq!(cert.get_encoding(), der, "{:?}", files.identity);
            assert_eq!(cert.tbs.spki.0, files.public_key, "{:?}", files.identity);
            assert_eq!(
                cert.tbs.subject.get_encoding(),
                crate::identities::subject_of(der).unwrap(),
                "{:?}",
                files.identity
            );
            assert_eq!(cert.tbs.version, X509Version(Some(vec![2])));
            assert!(cert.tbs.extensions.as_ref().is_some_and(|e| !e.is_empty()));
            // each part reads alone and encodes back
            let tbs = cert.tbs.get_encoding();
            assert_eq!(X509Tbs::read_bytes(&tbs).unwrap().get_encoding(), tbs);
            for ext in cert.tbs.extensions.unwrap() {
                let bytes = ext.get_encoding();
                assert_eq!(X509Extension::read_bytes(&bytes), Some(ext));
            }
        }
    }

    /// A certificate cut short, or with a byte more, does not read.
    #[test]
    fn a_malformed_certificate_does_not_read() {
        let der = IDENTITIES[0].certificate.1;
        for len in [0, 1, 4, 100, der.len() - 1] {
            assert!(X509Certificate::parse(&der[..len]).is_none(), "{len}");
        }
        let mut longer = der.to_vec();
        longer.push(0);
        assert!(X509Certificate::parse(&longer).is_none());
        // a non-minimal length
        let mut long_form = vec![0x30, 0x84, 0, 0];
        long_form.extend_from_slice(&der[2..]);
        assert!(X509Certificate::parse(&long_form).is_none());
    }

    /// The values the terms may give that DER forbids encode as they are and read back.
    #[test]
    fn values_outside_der_read_back() {
        for value in [
            X509Version(None),
            X509Version(Some(vec![0])),
            X509Version(Some(vec![3])),
            X509Version(Some(vec![])),
        ] {
            assert_eq!(X509Version::read_bytes(&value.get_encoding()), Some(value));
        }
        for value in [None, Some(0xff), Some(0x00), Some(0x01)] {
            let value = X509Criticality(value);
            assert_eq!(
                X509Criticality::read_bytes(&value.get_encoding()),
                Some(value)
            );
        }
        // keyUsage: digitalSignature alone is 03 02 07 80; keyCertSign | cRLSign 03 02 01 06;
        // decipherOnly 03 03 07 00 80 (RFC 5280 §4.2.1.3, X.690 §11.2.2)
        assert_eq!(X509KeyUsage(1).get_encoding(), [0x03, 0x02, 0x07, 0x80]);
        assert_eq!(
            X509KeyUsage((1 << 5) | (1 << 6)).get_encoding(),
            [0x03, 0x02, 0x01, 0x06]
        );
        assert_eq!(
            X509KeyUsage(1 << 8).get_encoding(),
            [0x03, 0x03, 0x07, 0x00, 0x80]
        );
        assert_eq!(X509KeyUsage(0).get_encoding(), [0x03, 0x01, 0x00]);
        for bits in 0..512u16 {
            let value = X509KeyUsage(bits);
            assert_eq!(X509KeyUsage::read_bytes(&value.get_encoding()), Some(value));
        }
    }
}
