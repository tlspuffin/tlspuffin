use std::path::PathBuf;
use std::{env, fs};

use comparable::Comparable;
use jni::bind_java_type;
use jni::errors::Result as JniResult;
use jni::objects::JObject;
use jni::sys::jchar;
use jni_macros::jni_str;
use puffin::algebra::error::FnError;
use puffin::error::Error as PuffinError;
use puffin::protocol::{Extractable, ProtocolTypes};
use puffin::trace::{Knowledge, Source};
use serde::{Deserialize, Serialize};

use crate::swisspost::jni::get_jvm;
use crate::swisspost::SwissProtocolTypes;

// These bindings give the Java request and message types readable Rust APIs, hiding raw JNI
// descriptors from the send-vote flow below.
bind_java_type! { JHashable => ch.post.it.evoting.cryptoprimitives.hashing.Hashable }
bind_java_type! { JGqGroup => ch.post.it.evoting.cryptoprimitives.math.GqGroup }
bind_java_type! { JEncryptedVerifiableVote => ch.post.it.evoting.evotinglibraries.domain.common.EncryptedVerifiableVote }
bind_java_type! {
    JContextIds => ch.post.it.evoting.evotinglibraries.domain.common.ContextIds,
    methods {
        fn election_event_id() -> JString,
        fn verification_card_set_id() -> JString,
        fn verification_card_id() -> JString,
    }
}
bind_java_type! {
    JSendVotePayload => ch.post.it.evoting.votingserver.process.voting.sendvote.SendVotePayload,
    type_map = {
        JGqGroup => ch.post.it.evoting.cryptoprimitives.math.GqGroup,
        JEncryptedVerifiableVote => ch.post.it.evoting.evotinglibraries.domain.common.EncryptedVerifiableVote,
        JContextIds => ch.post.it.evoting.evotinglibraries.domain.common.ContextIds,
    },
    methods {
        fn encryption_group() -> JGqGroup,
        fn encrypted_verifiable_vote() -> JEncryptedVerifiableVote,
        fn context_ids() -> JContextIds,
    }
}
bind_java_type! {
    JObjectReader => com.fasterxml.jackson.databind.ObjectReader,
    methods {
        fn read_value(json: JString) -> JObject,
    }
}
bind_java_type! {
    JObjectMapper => com.fasterxml.jackson.databind.ObjectMapper,
    type_map = {
        JObjectReader => com.fasterxml.jackson.databind.ObjectReader,
    },
    methods {
        fn reader_for(class: JClass) -> JObjectReader,
        fn write_value_as_bytes(value: JObject) -> jbyte[],
    }
}
bind_java_type! {
    JDomainObjectMapper => ch.post.it.evoting.evotinglibraries.domain.mapper.DomainObjectMapper,
    type_map = {
        JObjectMapper => com.fasterxml.jackson.databind.ObjectMapper,
    },
    methods {
        static fn get_new_instance() -> JObjectMapper,
    }
}
bind_java_type! {
    JInputStream => java.io.InputStream,
    methods {
        fn close(),
    }
}
bind_java_type! {
    JFileInputStream => java.io.FileInputStream,
    type_map = {
        JInputStream => java.io.InputStream,
    },
    is_instance_of = {
        input_stream: JInputStream,
    },
    constructors {
        fn new(path: JString),
    }
}
bind_java_type! { JSupplier => java.util.function.Supplier }
bind_java_type! {
    JPredicate => java.util.function.Predicate,
    methods {
        static fn is_equal(value: JObject) -> JPredicate,
        fn negate() -> JPredicate,
    }
}
bind_java_type! {
    JAlias => ch.post.it.evoting.evotinglibraries.domain.signature.Alias,
    type_map = {
        JSupplier => java.util.function.Supplier,
    },
    is_instance_of = {
        supplier: JSupplier,
    },
    fields {
        static voting_server {
            sig = JAlias,
            name = "VOTING_SERVER",
            get = voting_server,
        },
    }
}
bind_java_type! {
    JImmutableByteArray => ch.post.it.evoting.cryptoprimitives.collection.ImmutableByteArray
}
bind_java_type! {
    JSignatureKeystore => ch.post.it.evoting.cryptoprimitives.signing.SignatureKeystore,
    type_map = {
        JHashable => ch.post.it.evoting.cryptoprimitives.hashing.Hashable,
        JImmutableByteArray => ch.post.it.evoting.cryptoprimitives.collection.ImmutableByteArray,
    },
    methods {
        fn generate_signature(payload: JHashable, context: JHashable) -> JImmutableByteArray,
    }
}
bind_java_type! {
    JSignatureKeystoreFactory => ch.post.it.evoting.cryptoprimitives.signing.SignatureKeystoreFactory,
    type_map = {
        JInputStream => java.io.InputStream,
        JPredicate => java.util.function.Predicate,
        JSupplier => java.util.function.Supplier,
        JSignatureKeystore => ch.post.it.evoting.cryptoprimitives.signing.SignatureKeystore,
    },
    methods {
        static fn create_signature_keystore(
            stream: JInputStream,
            store_type: JString,
            password: jchar[],
            validator: JPredicate,
            alias_supplier: JSupplier,
        ) -> JSignatureKeystore,
    }
}
bind_java_type! {
    JCryptoPrimitivesSignature => ch.post.it.evoting.evotinglibraries.domain.signature.CryptoPrimitivesSignature,
    type_map = {
        JImmutableByteArray => ch.post.it.evoting.cryptoprimitives.collection.ImmutableByteArray,
    },
    constructors {
        fn new(signature: JImmutableByteArray),
    }
}
bind_java_type! {
    JVotingServerEncryptedVotePayload => ch.post.it.evoting.domain.voting.sendvote.VotingServerEncryptedVotePayload,
    type_map = {
        JGqGroup => ch.post.it.evoting.cryptoprimitives.math.GqGroup,
        JEncryptedVerifiableVote => ch.post.it.evoting.evotinglibraries.domain.common.EncryptedVerifiableVote,
        JCryptoPrimitivesSignature => ch.post.it.evoting.evotinglibraries.domain.signature.CryptoPrimitivesSignature,
        JHashable => ch.post.it.evoting.cryptoprimitives.hashing.Hashable,
    },
    is_instance_of = {
        hashable: JHashable,
    },
    constructors {
        fn new(group: JGqGroup, vote: JEncryptedVerifiableVote),
    },
    methods {
        fn set_signature(signature: JCryptoPrimitivesSignature),
    }
}
bind_java_type! {
    JChannelSecurityContextData => ch.post.it.evoting.evotinglibraries.domain.common.ChannelSecurityContextData,
    type_map = {
        JHashable => ch.post.it.evoting.cryptoprimitives.hashing.Hashable,
    },
    methods {
        static fn voting_server_encrypted_vote(
            election_event_id: JString,
            verification_card_set_id: JString,
            verification_card_id: JString,
        ) -> JHashable,
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, Comparable)]
pub struct SendVoteRequest(Vec<u8>);

impl SendVoteRequest {
    pub fn from_fixture() -> Result<Self, FnError> {
        let json_path = env::var_os("SPP_SEND_VOTE_JSON")
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("wireshark/send_vote.json")
            });
        let json = fs::read_to_string(&json_path).map_err(|error| {
            FnError::Malformed(format!(
                "failed to read send-vote fixture {}: {error}",
                json_path.display()
            ))
        })?;
        let json = normalize_send_vote_json(&json)?;

        let keystore_path = env::var("SPP_VOTING_SERVER_KEYSTORE").map_err(|_| {
            FnError::Malformed(
                "SPP_VOTING_SERVER_KEYSTORE must point to the test voting-server PKCS12 keystore"
                    .to_string(),
            )
        })?;
        let password_path = env::var("SPP_VOTING_SERVER_KEYSTORE_PASSWORD_FILE").map_err(|_| {
            FnError::Malformed(
                "SPP_VOTING_SERVER_KEYSTORE_PASSWORD_FILE must point to its password file"
                    .to_string(),
            )
        })?;
        let password = fs::read_to_string(&password_path).map_err(|error| {
            FnError::Malformed(format!(
                "failed to read voting-server keystore password file {password_path}: {error}"
            ))
        })?;
        let password = password.trim_end_matches(['\r', '\n']);
        if password.is_empty() {
            return Err(FnError::Malformed(
                "voting-server keystore password file is empty".to_string(),
            ));
        }

        let vm = get_jvm()?;
        vm.attach_current_thread(|env| build_signed_payload(env, &json, &keystore_path, password))
            .map(Self)
            .map_err(|error| {
                FnError::Unknown(format!(
                    "failed to construct signed send-vote request: {error}"
                ))
            })
    }
}

// Convert the captured fixture to the voting-server HTTP request schema.
fn normalize_send_vote_json(json: &str) -> Result<String, FnError> {
    let mut request: serde_json::Value = serde_json::from_str(json)
        .map_err(|error| FnError::Malformed(format!("invalid send-vote JSON: {error}")))?;

    // The capture stores contextIds inside the vote, while SendVotePayload requires them at the
    // root. The abstention vector is not part of SendVotePayload and its schema forbids extra fields.
    let context_ids = request
        .pointer("/encryptedVerifiableVote/contextIds")
        .cloned()
        .ok_or_else(|| {
            FnError::Malformed(
                "send-vote fixture is missing encryptedVerifiableVote.contextIds".into(),
            )
        })?;
    let object = request
        .as_object_mut()
        .ok_or_else(|| FnError::Malformed("send-vote fixture must contain a JSON object".into()))?;
    object.entry("contextIds").or_insert(context_ids);
    object.remove("encryptedAbstentionVector");

    serde_json::to_string(&request)
        .map_err(|error| FnError::Malformed(format!("failed to prepare send-vote JSON: {error}")))
}

fn build_signed_payload<'local>(
    env: &mut jni::Env<'local>,
    json: &str,
    keystore_path: &str,
    password: &str,
) -> JniResult<Vec<u8>> {
    let mapper = JDomainObjectMapper::get_new_instance(env)?;
    let payload_class = env.find_class(jni_str!(
        "ch/post/it/evoting/votingserver/process/voting/sendvote/SendVotePayload"
    ))?;
    let reader = mapper.reader_for(env, &payload_class)?;
    let json = env.new_string(json)?;

    // Jackson uses SendVotePayload's registered deserializer to validate and parse the client JSON.
    let parsed = reader.read_value(env, &json)?;
    let request = JSendVotePayload::cast_local(env, parsed)?;
    let group = request.encryption_group(env)?;
    let vote = request.encrypted_verifiable_vote(env)?;
    let context_ids = request.context_ids(env)?;

    // The CC receives only the parsed vote and group, signed with the context IDs.
    let payload = JVotingServerEncryptedVotePayload::new(env, &group, &vote)?;
    let election_event_id = context_ids.election_event_id(env)?;
    let verification_card_set_id = context_ids.verification_card_set_id(env)?;
    let verification_card_id = context_ids.verification_card_id(env)?;
    let context = JChannelSecurityContextData::voting_server_encrypted_vote(
        env,
        &election_event_id,
        &verification_card_set_id,
        &verification_card_id,
    )?;
    let keystore = load_voting_server_keystore(env, keystore_path, password)?;
    let signature_bytes = keystore.generate_signature(env, &payload.as_hashable(), &context)?;
    let signature = JCryptoPrimitivesSignature::new(env, &signature_bytes)?;
    payload.set_signature(env, &signature)?;

    let encoded = mapper.write_value_as_bytes(env, &payload)?;
    env.convert_byte_array(encoded)
}

fn load_voting_server_keystore<'local>(
    env: &mut jni::Env<'local>,
    path: &str,
    password: &str,
) -> JniResult<JSignatureKeystore<'local>> {
    let path = env.new_string(path)?;
    let file = JFileInputStream::new(env, &path)?;
    let stream: JInputStream = file.into();

    let password: Vec<jchar> = password.encode_utf16().collect();
    let password_array = env.new_char_array(password.len())?;
    password_array.set_region(env, 0, &password)?;

    // Choose the VOTING_SERVER key and reject missing aliases.
    let null = JObject::null();
    let validator = JPredicate::is_equal(env, &null)?.negate(env)?;
    let alias = JAlias::voting_server(env)?;
    let alias: JSupplier = alias.into();
    let store_type = env.new_string("PKCS12")?;
    let keystore = JSignatureKeystoreFactory::create_signature_keystore(
        env,
        &stream,
        &store_type,
        &password_array,
        &validator,
        &alias,
    )?;
    stream.close(env)?;
    Ok(keystore)
}

impl puffin::codec::Codec for SendVoteRequest {
    fn encode(&self, bytes: &mut Vec<u8>) {
        bytes.extend_from_slice(&self.0);
    }

    fn read(reader: &mut puffin::codec::Reader) -> Option<Self> {
        let bytes = reader.rest();
        serde_json::from_slice::<serde_json::Value>(bytes).ok()?;
        Some(Self(bytes.to_vec()))
    }
}

impl Extractable<SwissProtocolTypes> for SendVoteRequest {
    fn extract_knowledge<'a>(
        &'a self,
        knowledges: &mut Vec<Knowledge<'a, SwissProtocolTypes>>,
        matcher: Option<<SwissProtocolTypes as ProtocolTypes>::Matcher>,
        source: &'a Source,
    ) -> Result<(), PuffinError> {
        knowledges.push(Knowledge {
            source,
            matcher,
            data: self,
        });
        Ok(())
    }
}

pub fn fn_send_vote_request() -> Result<SendVoteRequest, FnError> {
    SendVoteRequest::from_fixture()
}

#[cfg(test)]
mod tests {
    use puffin::codec::Codec;

    use super::*;

    #[test]
    fn codec_keeps_the_json_message_body_unframed() {
        let request = SendVoteRequest(b"{\"test\":true}".to_vec());
        assert_eq!(request.get_encoding(), b"{\"test\":true}");
        assert_eq!(
            SendVoteRequest::read_bytes(b"{\"test\":true}")
                .unwrap()
                .get_encoding(),
            b"{\"test\":true}"
        );
    }

    #[test]
    fn normalizes_captured_send_vote_fixture_for_server_deserializer() {
        let json = r#"{
            "encryptionGroup": {},
            "encryptedVerifiableVote": {"contextIds": {"electionEventId": "event"}},
            "authenticationChallenge": {},
            "encryptedAbstentionVector": {}
        }"#;

        let normalized = normalize_send_vote_json(json).unwrap();
        let value: serde_json::Value = serde_json::from_str(&normalized).unwrap();

        assert_eq!(
            value["contextIds"],
            value["encryptedVerifiableVote"]["contextIds"]
        );
        assert!(value.get("encryptedAbstentionVector").is_none());
    }

    #[test]
    #[ignore = "requires a local JVM classpath and test voting-server keystore"]
    fn signed_payload_from_client_fixture_round_trips_jms_bitstring() {
        let request =
            SendVoteRequest::from_fixture().expect("fixture should become a signed payload");
        let jms_bitstring = request.get_encoding();
        let json: serde_json::Value =
            serde_json::from_slice(&jms_bitstring).expect("payload should be JSON");

        assert!(json.get("encryptionGroup").is_some());
        assert!(json.get("encryptedVerifiableVote").is_some());
        assert!(json
            .get("signature")
            .and_then(|signature| signature.get("signatureContents"))
            .and_then(serde_json::Value::as_str)
            .is_some_and(|signature| !signature.is_empty()));

        // The encoded bytes are the JMS body; decoding and re-encoding must preserve them exactly.
        let decoded =
            SendVoteRequest::read_bytes(&jms_bitstring).expect("JMS body should decode as JSON");
        assert_eq!(decoded.get_encoding(), jms_bitstring);
    }
}
