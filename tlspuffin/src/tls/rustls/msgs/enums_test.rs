/// These tests are intended to provide coverage and
/// check panic-safety of relatively unused values.
use puffin::codec::Codec;

use super::enums::*;

fn get8<T: Codec>(enum_value: &T) -> u8 {
    let enc = enum_value.get_encoding();
    assert_eq!(enc.len(), 1);
    enc[0]
}

fn get16<T: Codec>(enum_value: &T) -> u16 {
    let enc = enum_value.get_encoding();
    assert_eq!(enc.len(), 2);
    (enc[0] as u16 >> 8) | (enc[1] as u16)
}

fn test_enum16<T: Codec>(first: T, last: T) {
    let first_v = get16(&first);
    let last_v = get16(&last);

    for val in first_v..last_v + 1 {
        let mut buf = Vec::new();
        val.encode(&mut buf);
        assert_eq!(buf.len(), 2);

        let t = T::read_bytes(&buf).unwrap();
        assert_eq!(val, get16(&t));
    }
}

fn test_enum8<T: Codec>(first: T, last: T) {
    let first_v = get8(&first);
    let last_v = get8(&last);

    for val in first_v..last_v + 1 {
        let mut buf = Vec::new();
        val.encode(&mut buf);
        assert_eq!(buf.len(), 1);

        let t = T::read_bytes(&buf).unwrap();
        assert_eq!(val, get8(&t));
    }
}

#[test_log::test]
fn test_enums() {
    test_enum16::<ProtocolVersion>(ProtocolVersion::SSLv2, ProtocolVersion::TLSv1_3);
    test_enum8::<HashAlgorithm>(HashAlgorithm::NONE, HashAlgorithm::SHA512);
    test_enum8::<SignatureAlgorithm>(SignatureAlgorithm::Anonymous, SignatureAlgorithm::ECDSA);
    test_enum8::<ClientCertificateType>(
        ClientCertificateType::RSASign,
        ClientCertificateType::ECDSAFixedECDH,
    );
    test_enum8::<Compression>(Compression::Null, Compression::LSZ);
    test_enum8::<ContentType>(ContentType::ChangeCipherSpec, ContentType::Heartbeat);
    test_enum8::<HandshakeType>(HandshakeType::HelloRequest, HandshakeType::MessageHash);
    test_enum8::<AlertLevel>(AlertLevel::Warning, AlertLevel::Fatal);
    test_enum8::<AlertDescription>(AlertDescription::CloseNotify, AlertDescription::EchRequired);
    test_enum8::<HeartbeatMessageType>(
        HeartbeatMessageType::Request,
        HeartbeatMessageType::Response,
    );
    test_enum16::<ExtensionType>(ExtensionType::ServerName, ExtensionType::RenegotiationInfo);
    test_enum8::<ServerNameType>(ServerNameType::HostName, ServerNameType::HostName);
    test_enum16::<NamedCurve>(
        NamedCurve::sect163k1,
        NamedCurve::arbitrary_explicit_char2_curves,
    );
    test_enum16::<NamedGroup>(NamedGroup::secp256r1, NamedGroup::FFDHE8192);
    test_enum16::<CipherSuite>(
        CipherSuite::TLS_NULL_WITH_NULL_NULL,
        CipherSuite::SSL_RSA_FIPS_WITH_3DES_EDE_CBC_SHA,
    );
    test_enum8::<ECPointFormat>(
        ECPointFormat::Uncompressed,
        ECPointFormat::ANSIX962CompressedChar2,
    );
    test_enum8::<HeartbeatMode>(
        HeartbeatMode::PeerAllowedToSend,
        HeartbeatMode::PeerNotAllowedToSend,
    );
    test_enum8::<ECCurveType>(ECCurveType::ExplicitPrime, ECCurveType::NamedCurve);
    test_enum16::<SignatureScheme>(SignatureScheme::RSA_PKCS1_SHA1, SignatureScheme::ED448);
    test_enum8::<PSKKeyExchangeMode>(PSKKeyExchangeMode::PSK_KE, PSKKeyExchangeMode::PSK_DHE_KE);
    test_enum8::<KeyUpdateRequest>(
        KeyUpdateRequest::UpdateNotRequested,
        KeyUpdateRequest::UpdateRequested,
    );
    test_enum8::<CertificateStatusType>(CertificateStatusType::OCSP, CertificateStatusType::OCSP);
}

#[test_log::test]
fn test_string_macro() {
    let suite = CipherSuite::TLS13_AES_256_GCM_SHA384;
    let s = suite.as_str().unwrap();
    assert_eq!(s, "TLS13_AES_256_GCM_SHA384")
}

/// The groups of the IANA "TLS Supported Groups" registry the mapper computes: each decodes to its
/// name (not `Unknown`) and encodes back to its code point.
#[test]
fn test_named_groups_have_their_code_points() {
    use crate::tls::rustls::msgs::enums::NamedGroup::*;
    #[rustfmt::skip]
    let groups = [
        (secp256r1, 23), (secp384r1, 24), (secp521r1, 25), (brainpoolP256r1, 26),
        (brainpoolP384r1, 27), (brainpoolP512r1, 28), (X25519, 29), (X448, 30),
        (brainpoolP256r1tls13, 31), (brainpoolP384r1tls13, 32), (brainpoolP512r1tls13, 33),
        (curveSM2, 41), (FFDHE2048, 256), (FFDHE3072, 257), (FFDHE4096, 258), (FFDHE6144, 259),
        (FFDHE8192, 260), (MLKEM512, 512), (MLKEM768, 513), (MLKEM1024, 514),
        (SecP256r1MLKEM768, 4587), (X25519MLKEM768, 4588), (SecP384r1MLKEM1024, 4589),
        (curveSM2MLKEM768, 4590),
    ];
    for (group, code_point) in groups {
        assert_eq!(group.get_u16(), code_point);
        assert_eq!(
            NamedGroup::read_bytes(&u16::to_be_bytes(code_point)),
            Some(group)
        );
        assert_eq!(group.get_encoding(), u16::to_be_bytes(code_point));
    }
}
