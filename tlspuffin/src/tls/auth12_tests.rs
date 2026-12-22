//! Unit tests of the client authentication of TLS 1.2 in the mapper, without any PUT: the
//! CertificateRequest of RFC 5246 §7.4.4 built from terms, and what a CertificateVerify signs
//! (RFC 5246 §7.4.8).

use puffin::codec::{Codec, Reader};
use rsa::pkcs1::DecodeRsaPrivateKey;
use signature::Verifier;

use crate::tls::fn_impl::*;
use crate::tls::rustls::hash_hs::HandshakeHash;
use crate::tls::rustls::msgs::enums::{
    ClientCertificateType, HandshakeType, Identity, SignatureScheme,
};
use crate::tls::rustls::msgs::handshake::{
    CertificateRequestPayload, DistinguishedNames, HandshakeMessagePayload, HandshakePayload,
};
use crate::tls::rustls::msgs::message::{Message, MessagePayload};

fn handshake(message: &Message) -> &HandshakeMessagePayload {
    match &message.payload {
        MessagePayload::Handshake(hs) => hs,
        other => panic!("not a handshake message: {other:?}"),
    }
}

fn types(types: &[ClientCertificateType]) -> Vec<ClientCertificateType> {
    let mut list = fn_client_certificate_types_new().unwrap();
    for t in types {
        list = fn_client_certificate_types_append(&list, t).unwrap();
    }
    list
}

fn schemes(schemes: &[SignatureScheme]) -> Vec<SignatureScheme> {
    let mut list = fn_supported_signature_schemes_extension_new().unwrap();
    for s in schemes {
        list = fn_supported_signature_schemes_extension_append(&list, s).unwrap();
    }
    list
}

fn names(identities: &[Identity]) -> DistinguishedNames {
    let mut list = fn_distinguished_names_new().unwrap();
    for identity in identities {
        list = fn_distinguished_names_append(&list, &fn_subject_of_id(identity).unwrap()).unwrap();
    }
    list
}

/// The CertificateRequest of TLS 1.2 encodes as RFC 5246 §7.4.4 lays it out: the types (one byte
/// each, a one-byte length), the schemes (two bytes each, a two-byte length), the names (each with
/// a two-byte length, the list with a two-byte length); and reads back to the same terms.
#[test_log::test]
fn certificate_request12_encodes_as_the_rfc_lays_it_out() {
    let request = fn_certificate_request12(
        &types(&[
            fn_client_certificate_type_rsa_sign().unwrap(),
            fn_client_certificate_type_ecdsa_sign().unwrap(),
        ]),
        &schemes(&[
            SignatureScheme::RSA_PKCS1_SHA256,
            SignatureScheme::ECDSA_NISTP256_SHA256,
        ]),
        &names(&[Identity::Bob]),
    )
    .unwrap();
    let hs = handshake(&request);
    assert_eq!(hs.typ, HandshakeType::CertificateRequest);
    let body = match &hs.payload {
        HandshakePayload::CertificateRequest(payload) => payload.get_encoding(),
        other => panic!("not a TLS 1.2 CertificateRequest: {other:?}"),
    };
    let subject = fn_subject_of_id(&Identity::Bob).unwrap().0;
    let mut expected = vec![2, 1, 64, 0, 4, 0x04, 0x01, 0x04, 0x03];
    expected.extend_from_slice(&((subject.len() + 2) as u16).to_be_bytes());
    expected.extend_from_slice(&(subject.len() as u16).to_be_bytes());
    expected.extend_from_slice(&subject);
    assert_eq!(body, expected);

    // the whole message: type 13 and a three-byte length
    let encoded = hs.get_encoding();
    assert_eq!(encoded[0], 13);
    assert_eq!(&encoded[1..4], &(expected.len() as u32).to_be_bytes()[1..]);
    assert_eq!(&encoded[4..], &expected[..]);

    let read = CertificateRequestPayload::read(&mut Reader::init(&body)).unwrap();
    assert_eq!(
        read.certtypes.0,
        vec![
            ClientCertificateType::RSASign,
            ClientCertificateType::ECDSASign
        ]
    );
    assert_eq!(
        read.sigschemes.0,
        vec![
            SignatureScheme::RSA_PKCS1_SHA256,
            SignatureScheme::ECDSA_NISTP256_SHA256
        ]
    );
    assert_eq!(read.canames.0.len(), 1);
    assert_eq!(read.canames.0[0].0, subject);
}

/// The lists may be empty, against the lower bounds of the RFC: the mapper builds the malformed
/// CertificateRequest as it is.
#[test_log::test]
fn certificate_request12_keeps_empty_lists() {
    let request = fn_certificate_request12(&types(&[]), &schemes(&[]), &names(&[])).unwrap();
    let body = match &handshake(&request).payload {
        HandshakePayload::CertificateRequest(payload) => payload.get_encoding(),
        other => panic!("not a TLS 1.2 CertificateRequest: {other:?}"),
    };
    assert_eq!(body, vec![0, 0, 0, 0, 0]);
}

/// Every type of certificate of the mapper has its IANA value.
#[test_log::test]
fn client_certificate_types_have_their_iana_values() {
    let values: Vec<u8> = [
        fn_client_certificate_type_rsa_sign(),
        fn_client_certificate_type_dss_sign(),
        fn_client_certificate_type_rsa_fixed_dh(),
        fn_client_certificate_type_dss_fixed_dh(),
        fn_client_certificate_type_reserved(),
        fn_client_certificate_type_ecdsa_sign(),
        fn_client_certificate_type_rsa_fixed_ecdh(),
        fn_client_certificate_type_ecdsa_fixed_ecdh(),
        fn_client_certificate_type_unassigned(),
    ]
    .into_iter()
    .map(|t| t.unwrap().get_u8())
    .collect();
    assert_eq!(values, vec![1, 2, 3, 4, 5, 64, 65, 66, 0]);
}

/// A TLS 1.2 CertificateVerify signs the messages themselves, headers included, in their order
/// (RFC 5246 §7.4.8); a transcript read from a claim has no messages to sign.
#[test_log::test]
fn certificate_verify_content12_is_the_messages() {
    let messages = [
        fn_server_hello_done().unwrap(),
        fn_certificate(&fn_new_certificates().unwrap()).unwrap(),
        fn_client_key_exchange(&vec![1, 2, 3]).unwrap(),
    ];
    let mut transcript = HandshakeHash::new();
    let mut expected = vec![];
    for message in &messages {
        transcript = fn_append_transcript(&transcript, message).unwrap();
        expected.extend(handshake(message).get_encoding());
    }
    assert_eq!(
        fn_certificate_verify_content12(&transcript).unwrap(),
        expected
    );
    // ServerHelloDone (14), length 0, as its first bytes
    assert_eq!(&expected[..4], &[14, 0, 0, 0]);

    let claimed = HandshakeHash::new_override(transcript.current_hash());
    assert!(fn_certificate_verify_content12(&claimed).is_err());
}

/// The CertificateVerify of Bob with rsa_pkcs1_sha256 over the messages verifies with the public
/// key of Bob's certificate, and carries the scheme and the signature.
#[test_log::test]
fn certificate_verify12_verifies_with_the_public_key() {
    let mut transcript = HandshakeHash::new();
    transcript.add_raw(b"\x01\x00\x00\x02hi");
    let content = fn_certificate_verify_content12(&transcript).unwrap();
    let key = fn_key_of_id(&Identity::Bob).unwrap();
    let scheme = SignatureScheme::RSA_PKCS1_SHA256;
    let signature = fn_sign(&scheme, &key, &content).unwrap();
    let message = fn_certificate_verify(&scheme, &fn_payload_u16(&signature).unwrap()).unwrap();
    match &handshake(&message).payload {
        HandshakePayload::CertificateVerify(dss) => {
            assert_eq!(dss.scheme, scheme);
            assert_eq!(dss.sig.0, signature);
        }
        other => panic!("not a CertificateVerify: {other:?}"),
    }
    let public = rsa::PrivateKey::from_pkcs1_der(&key.0)
        .unwrap()
        .to_public_key();
    rsa::pkcs1v15::VerifyingKey::<sha2::Sha256>::new(public)
        .verify(
            &content,
            &rsa::pkcs1v15::Signature::try_from(&signature[..]).unwrap(),
        )
        .unwrap();
}
