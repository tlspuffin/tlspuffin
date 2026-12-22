//! Unit tests of the crypto agility of the mapper, without any PUT: the hash of a transcript
//! follows the suite of the term that uses it, and a digest read from a claim or a payload is
//! honoured everywhere.

use puffin::codec::{Codec, Reader};
use rsa::pkcs1::DecodeRsaPrivateKey;
use signature::Verifier;

use crate::tls::crypto::hash::HashAlg;
use crate::tls::crypto_tables::SCHEMES;
use crate::tls::fn_impl::*;
use crate::tls::rustls::hash_hs::HandshakeHash;
use crate::tls::rustls::msgs::base::PayloadU16;
use crate::tls::rustls::msgs::enums::{CipherSuite, NamedGroup, ProtocolVersion, SignatureScheme};
use crate::tls::rustls::msgs::handshake::{
    CipherSuites, ClientExtension, ClientExtensions, DigitallySignedStruct, ECDHEServerKeyExchange,
    HandshakePayload, PresharedKeyIdentity, PresharedKeyOffer, ServerECDHParams,
};
use crate::tls::rustls::msgs::message::MessagePayload;
use crate::tls::rustls::tls13::key_schedule::KeyScheduleEarly;

fn transcript(messages: &[&[u8]]) -> HandshakeHash {
    let mut t = HandshakeHash::new();
    for m in messages {
        t.add_raw(m);
    }
    t
}

/// The TLS 1.2 Finished hashes the transcript with the PRF hash of the suite, and takes a digest
/// read from a claim or a payload as it is (it used to hash the empty string for such a digest).
#[test_log::test]
fn tls12_finished_follows_the_suite_and_honours_a_digest() {
    let random = fn_new_random().unwrap();
    let group = NamedGroup::secp384r1;
    let peer = fn_new_pubkey12(&group).unwrap();
    let t = transcript(&[b"client hello", b"server hello"]);

    for (suite, hash) in [
        (
            CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
            HashAlg::Sha256,
        ),
        (
            CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
            HashAlg::Sha384,
        ),
    ] {
        let lazy = fn_server_sign_transcript(&random, &peer, &t, &group, &random, &suite).unwrap();
        let digest = HandshakeHash::new_override(t.hash(hash));
        let read =
            fn_server_sign_transcript(&random, &peer, &digest, &group, &random, &suite).unwrap();
        assert_eq!(lazy, read, "{suite:?}");
        let client =
            fn_client_sign_transcript(&random, &peer, &digest, &group, &random, &suite).unwrap();
        assert_ne!(lazy, client, "{suite:?}: client and server labels");
    }
}

/// The content a TLS 1.3 CertificateVerify signs (RFC 9846 §4.5.2), with the hash of the suite.
#[test_log::test]
fn certificate_verify_content_follows_the_suite() {
    let t = transcript(&[b"client hello", b"server hello", b"certificate"]);
    for (suite, hash) in [
        (CipherSuite::TLS13_AES_128_GCM_SHA256, HashAlg::Sha256),
        (CipherSuite::TLS13_AES_256_GCM_SHA384, HashAlg::Sha384),
    ] {
        for (client, context) in [
            (false, &b"TLS 1.3, server CertificateVerify"[..]),
            (true, &b"TLS 1.3, client CertificateVerify"[..]),
        ] {
            let mut expected = vec![0x20; 64];
            expected.extend_from_slice(context);
            expected.push(0);
            expected.extend_from_slice(&t.hash(hash));
            assert_eq!(
                fn_certificate_verify_content13(&t, &suite, &client).unwrap(),
                expected,
                "{suite:?} client={client}"
            );
        }
    }
    // a TLS 1.2 suite has no CertificateVerify content of TLS 1.3
    assert!(fn_certificate_verify_content13(
        &t,
        &CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        &false
    )
    .is_err());
}

/// A private key of the algorithm of `scheme` (of its curve for ECDSA).
fn key_of_scheme(scheme: SignatureScheme) -> Vec<u8> {
    use SignatureScheme as S;

    use crate::static_certs::*;
    match scheme {
        S::ECDSA_NISTP256_SHA256 | S::ECDSA_SHA1_Legacy => RANDOM_EC_PRIVATE_KEY_PKCS8.1,
        S::ECDSA_NISTP384_SHA384 => ECDSA_P384_PRIVATE_KEY.1,
        S::ECDSA_NISTP521_SHA512 => ECDSA_P521_PRIVATE_KEY.1,
        S::ED25519 => ED25519_PRIVATE_KEY.1,
        S::ED448 => ED448_PRIVATE_KEY.1,
        S::RSA_PSS_PSS_SHA256 | S::RSA_PSS_PSS_SHA384 | S::RSA_PSS_PSS_SHA512 => {
            RSA_PSS_PRIVATE_KEY.1
        }
        S::ECDSA_BRAINPOOLP256R1TLS13_SHA256 => BRAINPOOL_P256_PRIVATE_KEY.1,
        S::ECDSA_BRAINPOOLP384R1TLS13_SHA384 => BRAINPOOL_P384_PRIVATE_KEY.1,
        S::ECDSA_BRAINPOOLP512R1TLS13_SHA512 => BRAINPOOL_P512_PRIVATE_KEY.1,
        S::SM2SIG_SM3 => SM2_PRIVATE_KEY.1,
        _ => ALICE_PRIVATE_KEY.1,
    }
    .to_vec()
}

/// An ECDSA scheme signs over the curve of its key with its hash: ecdsa_secp256r1_sha256 with a
/// P-384 key is ECDSA over P-384 with SHA-256 (in TLS 1.3, a signature a peer must refuse; in
/// TLS 1.2, a valid one), a brainpool scheme with a P-256 key ECDSA over P-256.
#[test_log::test]
fn ecdsa_signs_over_the_curve_of_its_key() {
    use crate::tls::crypto::kx::Curve;
    use crate::tls::crypto::sign::{sign, SigAlg};
    let data = b"signed content".to_vec();
    let p384 = key_of_scheme(SignatureScheme::ECDSA_NISTP384_SHA384);
    assert_eq!(
        fn_sign(
            &SignatureScheme::ECDSA_NISTP256_SHA256,
            &PrivateKeyDer(p384.clone()),
            &data
        )
        .unwrap(),
        sign(SigAlg::Ecdsa(Curve::P384, HashAlg::Sha256), &p384, &data).unwrap()
    );
    let p256 = key_of_scheme(SignatureScheme::ECDSA_NISTP256_SHA256);
    assert_eq!(
        fn_sign(
            &SignatureScheme::ECDSA_BRAINPOOLP512R1TLS13_SHA512,
            &PrivateKeyDer(p256.clone()),
            &data
        )
        .unwrap(),
        sign(SigAlg::Ecdsa(Curve::P256, HashAlg::Sha512), &p256, &data).unwrap()
    );
    // a raw scalar names no curve: the scheme's
    let scalar = vec![0x2a; 48];
    assert_eq!(
        fn_sign(
            &SignatureScheme::ECDSA_NISTP384_SHA384,
            &PrivateKeyDer(scalar.clone()),
            &data
        )
        .unwrap(),
        sign(SigAlg::Ecdsa(Curve::P384, HashAlg::Sha384), &scalar, &data).unwrap()
    );
}

/// fn_sign computes every scheme of the table, the same signature each time; the deprecated
/// symbols are fn_sign over the content of the hash the transcript names.
#[test_log::test]
fn sign_every_scheme_deterministically() {
    let rsa = fn_alice_key().unwrap();
    let ec = fn_random_ec_key().unwrap();
    let data = b"signed content".to_vec();
    for (scheme, _) in SCHEMES {
        let key = key_of_scheme(*scheme);
        let sig = fn_sign(scheme, &PrivateKeyDer(key.clone()), &data)
            .unwrap_or_else(|e| panic!("{scheme:?}: {e}"));
        assert_eq!(
            sig,
            fn_sign(scheme, &PrivateKeyDer(key.clone()), &data).unwrap(),
            "{scheme:?}"
        );
        // a key of another algorithm is an error, not a panic (not of the length of a raw
        // scalar: a 48-byte Ed25519 PKCS#8 key is one of P-384)
        let other = if key == rsa || key == key_of_scheme(SignatureScheme::RSA_PSS_PSS_SHA256) {
            &ec
        } else {
            &rsa
        };
        assert!(
            fn_sign(scheme, &PrivateKeyDer(other.clone()), &data).is_err(),
            "{scheme:?}"
        );
    }
    assert!(fn_sign(
        &SignatureScheme::Unknown(0x0100),
        &PrivateKeyDer(rsa.clone()),
        &data
    )
    .is_err());

    let t = transcript(&[b"client hello", b"server hello"]);
    let suite = CipherSuite::TLS13_AES_128_GCM_SHA256;
    let content = fn_certificate_verify_content13(&t, &suite, &false).unwrap();
    let pss = SignatureScheme::RSA_PSS_SHA256;
    assert_eq!(
        fn_rsa_sign_server(&t, &rsa, &pss).unwrap(),
        fn_sign(&pss, &PrivateKeyDer(rsa.clone()), &content).unwrap()
    );
    let content = fn_certificate_verify_content13(&t, &suite, &true).unwrap();
    let ecdsa = SignatureScheme::ECDSA_NISTP256_SHA256;
    assert_eq!(
        fn_ecdsa_sign_client(&t, &ec).unwrap(),
        fn_sign(&ecdsa, &PrivateKeyDer(ec.clone()), &content).unwrap()
    );
    // deterministic, though it was marked [no_det]
    assert_eq!(
        fn_ecdsa_sign_client(&t, &ec).unwrap(),
        fn_ecdsa_sign_client(&t, &ec).unwrap()
    );
}

/// The pieces of a TLS 1.2 ServerKeyExchange give the body the deprecated all-in-one symbol gave,
/// and the signature verifies with the certificate's key (RFC 5246 §7.4.3, RFC 8422 §5.4).
#[test_log::test]
fn server_key_exchange12_pieces() {
    let client_random = fn_new_random().unwrap();
    let mut server_random = fn_new_random().unwrap();
    server_random.0[0] ^= 0xff;
    let key = fn_alice_key().unwrap();
    for group in [NamedGroup::secp384r1, NamedGroup::X25519] {
        let params = fn_ecdh_params12(&group, &fn_new_pubkey12(&group).unwrap()).unwrap();
        let content =
            fn_server_key_exchange_signed_content12(&client_random, &server_random, &params)
                .unwrap();
        for scheme in [
            SignatureScheme::RSA_PKCS1_SHA256,
            SignatureScheme::RSA_PKCS1_SHA384,
            SignatureScheme::RSA_PSS_SHA256,
        ] {
            let signature = fn_sign(&scheme, &PrivateKeyDer(key.clone()), &content).unwrap();
            let body = fn_server_key_exchange_body12(
                &params,
                &scheme,
                &PayloadU16::new(signature.clone()),
            )
            .unwrap();
            let ske = ECDHEServerKeyExchange::read(&mut Reader::init(&body)).unwrap();
            assert_eq!(ske.params.curve_params.named_group, group);
            assert_eq!(ske.dss.scheme, scheme);
            assert_eq!(ske.dss.sig.0, signature);
            if scheme == SignatureScheme::RSA_PKCS1_SHA256 {
                assert_eq!(
                    fn_sign_rsa_ecdhe_server_key_exchange12(
                        &group,
                        &client_random,
                        &server_random,
                        &key
                    )
                    .unwrap(),
                    body
                );
                let public = rsa::PrivateKey::from_pkcs1_der(&key)
                    .unwrap()
                    .to_public_key();
                rsa::pkcs1v15::VerifyingKey::<sha2::Sha256>::new(public)
                    .verify(
                        &content,
                        &rsa::pkcs1v15::Signature::try_from(&signature[..]).unwrap(),
                    )
                    .unwrap();
            }
        }
        let decoded = ServerECDHParams::read(&mut Reader::init(&params)).unwrap();
        assert_eq!(decoded.public.0, fn_new_pubkey12(&group).unwrap());
    }
    let _ = DigitallySignedStruct::new(SignatureScheme::RSA_PKCS1_SHA256, vec![]);
}

/// The binder of a PSK has the length of the suite's hash, and is the binder of the ClientHello
/// fn_fill_binder makes: the one the server checks (RFC 9846 §4.3.11.2). With a SHA-384 suite, the
/// binder used to be computed over a ClientHello with a 32-byte placeholder, whose lengths differ
/// from those of the ClientHello sent.
#[test_log::test]
fn binder_follows_the_suite() {
    let psk = vec![9u8; 48];
    let offer = ClientExtension::PresharedKey(PresharedKeyOffer::new(
        PresharedKeyIdentity::new(vec![1; 40], 7),
        vec![0; 32],
    ));
    let client_hello = fn_client_hello(
        &ProtocolVersion::TLSv1_2,
        &fn_new_random().unwrap(),
        &fn_empty_session_id().unwrap(),
        &CipherSuites(vec![CipherSuite::TLS13_AES_256_GCM_SHA384]),
        &fn_compressions().unwrap(),
        &ClientExtensions(vec![offer]),
    )
    .unwrap();
    for (suite, hash) in [
        (CipherSuite::TLS13_AES_128_GCM_SHA256, HashAlg::Sha256),
        (CipherSuite::TLS13_AES_256_GCM_SHA384, HashAlg::Sha384),
    ] {
        let binder = fn_derive_binder(&client_hello, &psk, &suite).unwrap();
        assert_eq!(binder.len(), hash.output_len(), "{suite:?}");
        let filled = fn_fill_binder(&client_hello, &binder).unwrap();
        let MessagePayload::Handshake(sent) = &filled.payload else {
            panic!("a handshake message")
        };
        let HandshakePayload::ClientHello(ch) = &sent.payload else {
            panic!("a ClientHello")
        };
        assert!(ch.check_psk_ext_is_last());
        let expected = KeyScheduleEarly::new(hash, &psk)
            .resumption_psk_binder_key_and_sign_verify_data(
                &hash.digest(&sent.get_encoding_for_binder_signing()),
            )
            .unwrap();
        assert_eq!(binder, expected, "{suite:?}");
    }
}

/// Keys have their own types: the key argument of `fn_sign` and of the RSA key exchange is drawn
/// among the symbols that produce a key, not among every producer of bytes; and the conversions
/// keep a certificate, a key or any bytes able to stand for one another.
#[test_log::test]
fn keys_have_their_own_types() {
    use puffin::algebra::TermType;
    use puffin::term;
    use puffin::trace::{Spawner, TraceContext};

    use crate::protocol::TLSProtocolBehavior;
    use crate::put_registry::tls_registry;
    use crate::tls::rustls::key::Certificate;
    use crate::tls::rustls::msgs::enums::Identity;
    use crate::tls::TLS_SIGNATURE;

    let producers = |type_name: &str| {
        let mut names: Vec<&str> = TLS_SIGNATURE
            .generatable()
            .iter()
            .filter(|(shape, _)| shape.return_type.name == type_name)
            .map(|(shape, _)| shape.name.rsplit("::").next().unwrap())
            .collect();
        names.sort_unstable();
        names
    };
    assert_eq!(
        producers(std::any::type_name::<PrivateKeyDer>()),
        ["fn_key_of_id", "fn_private_key_of_bytes"]
    );
    assert_eq!(
        producers(std::any::type_name::<PublicKeyDer>()),
        [
            "fn_cert_public_key",
            "fn_pk_of_id",
            "fn_public_key_of_bytes",
            // the SubjectPublicKeyInfo of an X.509 TBSCertificate
            "fn_x509_spki_of"
        ]
    );

    // they encode as their bytes alone and read every byte left, as Vec<u8> does
    let key = fn_key_of_id(&Identity::Alice).unwrap();
    assert_eq!(key.get_encoding(), key.0);
    assert_eq!(
        PrivateKeyDer::read_bytes(&key.get_encoding()),
        Some(key.clone())
    );
    let public = fn_pk_of_id(&Identity::Alice).unwrap();
    assert_eq!(
        PublicKeyDer::read_bytes(&public.get_encoding()),
        Some(public)
    );

    let ctx: TraceContext<TLSProtocolBehavior> = TraceContext::new(Spawner::new(tls_registry()));
    // a key where bytes are expected: in a Certificate message
    let certificate = term! {
        fn_certificate_from_vec_u8((fn_bytes_of_private_key((fn_key_of_id(fn_identity_alice)))))
    };
    let certificate = certificate.evaluate_dy(&ctx).unwrap();
    assert_eq!(
        certificate
            .as_any()
            .downcast_ref::<Certificate>()
            .unwrap()
            .0,
        key.0
    );
    // a certificate, or any bytes, where a key is expected: well typed, refused by the signer
    let content = term! { fn_empty_bytes_vec };
    let signed_by_cert = term! {
        fn_sign(
            fn_sig_scheme_rsa_pss_sha256,
            (fn_private_key_of_bytes((fn_cert_of_id(fn_identity_alice)))),
            (@content)
        )
    };
    assert!(signed_by_cert.evaluate_symbolic(&ctx).is_err());
    let signed = term! {
        fn_sign(
            fn_sig_scheme_rsa_pss_sha256,
            (fn_private_key_of_bytes((fn_bytes_of_private_key((fn_key_of_id(fn_identity_alice)))))),
            (@content)
        )
    };
    assert!(signed.evaluate_symbolic(&ctx).is_ok());
}
