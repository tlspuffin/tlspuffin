use puffin::codec::Reader;

use super::enums::{AlertDescription, AlertLevel, HandshakeType};
use super::message::{Message, OpaqueMessage};

#[test_log::test]
fn alert_is_not_handshake() {
    let m = Message::build_alert(AlertLevel::Fatal, AlertDescription::DecodeError);
    assert!(!m.is_handshake_type(HandshakeType::ClientHello));
}

#[test_log::test]
fn alert_is_not_opaque() {
    let m = Message::build_alert(AlertLevel::Fatal, AlertDescription::DecodeError);
    assert!(Message::try_from(m).is_ok());
}

#[test_log::test]
fn construct_all_types() {
    let samples = [
        &b"\x14\x03\x04\x00\x01\x01"[..],
        &b"\x15\x03\x04\x00\x02\x01\x16"[..],
        &b"\x16\x03\x04\x00\x05\x18\x00\x00\x01\x00"[..],
        &b"\x17\x03\x04\x00\x04\x11\x22\x33\x44"[..],
        &b"\x18\x03\x04\x00\x04\x11\x22\x33\x44"[..],
    ];
    for &bytes in samples.iter() {
        let m = OpaqueMessage::read(&mut Reader::init(bytes)).unwrap();
        // println!("m = {:?}", m);
        let _m = Message::try_from(m.into_plain_message());
        // println!("m' = {:?}", m);
    }
}

/// A record of type alert is an alert only when its fragment is exactly one alert; any other
/// fragment (a TLS 1.2 protected alert: explicit nonce, ciphertext and tag) is kept whole, never
/// read as a level and a description.
#[test_log::test]
fn an_alert_record_of_another_length_is_kept_whole() {
    use super::base::Payload;
    use super::enums::{ContentType, ProtocolVersion};
    use super::message::MessagePayload;
    use crate::query::TlsQueryMatcher;

    let record = |fragment: &[u8]| OpaqueMessage {
        typ: ContentType::Alert,
        version: ProtocolVersion::TLSv1_2,
        payload: Payload(fragment.to_vec()),
    };
    let alert = Message::try_from(record(&[2, 40]).into_plain_message()).unwrap();
    assert!(matches!(
        &alert.payload,
        MessagePayload::Alert(a)
            if a.level == AlertLevel::Fatal && a.description == AlertDescription::HandshakeFailure
    ));
    for length in [0, 1, 3, 4, 26] {
        let fragment: Vec<u8> = (0..length as u8).map(|b| b.wrapping_mul(37)).collect();
        let message = Message::try_from(record(&fragment).into_plain_message()).unwrap();
        match &message.payload {
            MessagePayload::TLS12EncryptedAlert(payload) => assert_eq!(payload.0, fragment),
            other => panic!("{length} bytes: {other:?}"),
        }
        assert_eq!(message.payload.content_type(), ContentType::Alert);
        // the same record again: the bytes are not lost
        let again = super::message::PlainMessage::from(message.clone()).into_unencrypted_opaque();
        assert_eq!(again.payload.0, fragment);
        assert_eq!(again.typ, ContentType::Alert);
        // the knowledge of a PUT's output finds it as an alert
        use puffin::protocol::Extractable;
        let source = puffin::trace::Source::Agent(puffin::agent::AgentName::first());
        let mut knowledges = vec![];
        message
            .extract_knowledge(&mut knowledges, None, &source)
            .unwrap();
        assert_eq!(knowledges[0].matcher, Some(TlsQueryMatcher::Alert));
    }
}
