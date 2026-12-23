#![allow(clippy::ptr_arg)]

use comparable::Comparable;
use puffin::algebra::error::FnError;
use puffin::codec::{Codec, Reader};

use crate::identities::{self, IdentityFiles};
use crate::static_certs::{
    ALICE_CERT, ALICE_PRIVATE_KEY, BOB_CERT, BOB_PRIVATE_KEY, EVE_CERT, RANDOM_EC_CERT,
    RANDOM_EC_PRIVATE_KEY_PKCS8,
};
use crate::tls::crypto;
use crate::tls::crypto::sign::SigAlg;
use crate::tls::crypto_tables::{sig_alg, SuiteParams};
use crate::tls::rustls::hash_hs::HandshakeHash;
use crate::tls::rustls::key::Certificate;
use crate::tls::rustls::msgs::enums::{CipherSuite, Identity, SignatureScheme};
use crate::tls::rustls::msgs::handshake::{
    CertificateEntry, CertificateExtensions, DistinguishedName, HandshakePayload,
};
use crate::tls::rustls::msgs::message::{Message, MessagePayload};
use crate::tls::rustls::verify::{
    construct_tls13_client_verify_message_raw, construct_tls13_server_verify_message_raw,
};

// ----
// Types
// ----

/// A private key, DER (PKCS#8; PKCS#1 for RSA, SEC1 for EC): what [`fn_sign`] signs with and
/// [`fn_rsa_decrypt_premaster12`](super::fn_rsa_decrypt_premaster12) decrypts with.
///
/// Its own type, not `Vec<u8>`, so that the key argument of these symbols is drawn among the
/// symbols that produce a key ([`fn_key_of_id`], [`fn_private_key_of_bytes`]) rather than among
/// every producer of bytes. Like `Vec<u8>`, it encodes as its bytes alone and reads every byte
/// left, so that a payload on it (`MakeMessage`, then bit mutations) reads back as another key.
#[derive(Clone, Debug, PartialEq, Eq, Comparable)]
pub struct PrivateKeyDer(pub Vec<u8>);

impl Codec for PrivateKeyDer {
    fn encode(&self, bytes: &mut Vec<u8>) {
        bytes.extend_from_slice(&self.0);
    }

    fn read(r: &mut Reader) -> Option<Self> {
        Some(Self(r.rest().to_vec()))
    }
}

/// A public key, DER (SubjectPublicKeyInfo): what
/// [`fn_rsa_encrypt_premaster12`](super::fn_rsa_encrypt_premaster12) encrypts for. Its own type
/// for the reason [`PrivateKeyDer`] gives, and encoded as it is.
#[derive(Clone, Debug, PartialEq, Eq, Comparable)]
pub struct PublicKeyDer(pub Vec<u8>);

impl Codec for PublicKeyDer {
    fn encode(&self, bytes: &mut Vec<u8>) {
        bytes.extend_from_slice(&self.0);
    }

    fn read(r: &mut Reader) -> Option<Self> {
        Some(Self(r.rest().to_vec()))
    }
}

/// Any bytes as a private key: a certificate, a public key or arbitrary bytes where a key is
/// expected, which the symbols producing a key (of type [`PrivateKeyDer`]) cannot give.
pub fn fn_private_key_of_bytes(bytes: &Vec<u8>) -> Result<PrivateKeyDer, FnError> {
    Ok(PrivateKeyDer(bytes.clone()))
}

/// Any bytes as a public key (see [`fn_private_key_of_bytes`]).
pub fn fn_public_key_of_bytes(bytes: &Vec<u8>) -> Result<PublicKeyDer, FnError> {
    Ok(PublicKeyDer(bytes.clone()))
}

/// The bytes of a private key, to put a key where bytes are expected: in a Certificate message
/// (`fn_certificate_from_vec_u8`), a ticket, an extension...
pub fn fn_bytes_of_private_key(key: &PrivateKeyDer) -> Result<Vec<u8>, FnError> {
    Ok(key.0.clone())
}

/// The bytes of a public key (see [`fn_bytes_of_private_key`]).
pub fn fn_bytes_of_public_key(key: &PublicKeyDer) -> Result<Vec<u8>, FnError> {
    Ok(key.0.clone())
}

// ----
// Deprecated: the certificates and the keys by name, kept to read the traces and the witnesses
// that use them (`[no_mutate]`); fn_cert_of_id and fn_key_of_id replace them
// ----

pub fn fn_bob_cert() -> Result<Vec<u8>, FnError> {
    Ok(BOB_CERT.1.into())
}

pub fn fn_bob_key() -> Result<Vec<u8>, FnError> {
    Ok(BOB_PRIVATE_KEY.1.into())
}

pub fn fn_alice_cert() -> Result<Vec<u8>, FnError> {
    Ok(ALICE_CERT.1.into())
}

pub fn fn_alice_key() -> Result<Vec<u8>, FnError> {
    Ok(ALICE_PRIVATE_KEY.1.into())
}

pub fn fn_eve_cert() -> Result<Vec<u8>, FnError> {
    Ok(EVE_CERT.1.into())
}

pub fn fn_random_ec_cert() -> Result<Vec<u8>, FnError> {
    Ok(RANDOM_EC_CERT.1.into())
}

pub fn fn_random_ec_key() -> Result<Vec<u8>, FnError> {
    Ok(RANDOM_EC_PRIVATE_KEY_PKCS8.1.into())
}

// ----
// Identities ([`crate::identities`]): a certificate and its private key, by identity
// ----

pub fn fn_identity_alice() -> Result<Identity, FnError> {
    Ok(Identity::Alice)
}

pub fn fn_identity_bob() -> Result<Identity, FnError> {
    Ok(Identity::Bob)
}

pub fn fn_identity_eve() -> Result<Identity, FnError> {
    Ok(Identity::Eve)
}

pub fn fn_identity_random_ec() -> Result<Identity, FnError> {
    Ok(Identity::RandomEc)
}

pub fn fn_identity_rsa_pss() -> Result<Identity, FnError> {
    Ok(Identity::RsaPss)
}

pub fn fn_identity_ecdsa_p384() -> Result<Identity, FnError> {
    Ok(Identity::EcdsaP384)
}

pub fn fn_identity_ecdsa_p521() -> Result<Identity, FnError> {
    Ok(Identity::EcdsaP521)
}

pub fn fn_identity_ed25519() -> Result<Identity, FnError> {
    Ok(Identity::Ed25519)
}

pub fn fn_identity_ed448() -> Result<Identity, FnError> {
    Ok(Identity::Ed448)
}

pub fn fn_identity_brainpool_p256() -> Result<Identity, FnError> {
    Ok(Identity::BrainpoolP256r1)
}

pub fn fn_identity_brainpool_p384() -> Result<Identity, FnError> {
    Ok(Identity::BrainpoolP384r1)
}

pub fn fn_identity_brainpool_p512() -> Result<Identity, FnError> {
    Ok(Identity::BrainpoolP512r1)
}

pub fn fn_identity_sm2() -> Result<Identity, FnError> {
    Ok(Identity::Sm2)
}

// the identities of the PKI (`assets/pki/generate.sh`)

pub fn fn_identity_root_a() -> Result<Identity, FnError> {
    Ok(Identity::RootA)
}

pub fn fn_identity_intermediate_a() -> Result<Identity, FnError> {
    Ok(Identity::IntermediateA)
}

pub fn fn_identity_server_a() -> Result<Identity, FnError> {
    Ok(Identity::ServerA)
}

pub fn fn_identity_client_a() -> Result<Identity, FnError> {
    Ok(Identity::ClientA)
}

pub fn fn_identity_server_cn_only() -> Result<Identity, FnError> {
    Ok(Identity::ServerCnOnly)
}

pub fn fn_identity_server_expired() -> Result<Identity, FnError> {
    Ok(Identity::ServerExpired)
}

pub fn fn_identity_intermediate_under_a() -> Result<Identity, FnError> {
    Ok(Identity::IntermediateUnderA)
}

pub fn fn_identity_server_under_path_len() -> Result<Identity, FnError> {
    Ok(Identity::ServerUnderPathLen)
}

pub fn fn_identity_intermediate_b() -> Result<Identity, FnError> {
    Ok(Identity::IntermediateB)
}

pub fn fn_identity_intermediate_c() -> Result<Identity, FnError> {
    Ok(Identity::IntermediateC)
}

pub fn fn_identity_server_deep() -> Result<Identity, FnError> {
    Ok(Identity::ServerDeep)
}

pub fn fn_identity_intermediate_not_ca() -> Result<Identity, FnError> {
    Ok(Identity::IntermediateNotCa)
}

pub fn fn_identity_server_under_not_ca() -> Result<Identity, FnError> {
    Ok(Identity::ServerUnderNotCa)
}

pub fn fn_identity_intermediate_no_cert_sign() -> Result<Identity, FnError> {
    Ok(Identity::IntermediateNoCertSign)
}

pub fn fn_identity_server_under_no_cert_sign() -> Result<Identity, FnError> {
    Ok(Identity::ServerUnderNoCertSign)
}

pub fn fn_identity_root_b() -> Result<Identity, FnError> {
    Ok(Identity::RootB)
}

pub fn fn_identity_server_b() -> Result<Identity, FnError> {
    Ok(Identity::ServerB)
}

pub fn fn_identity_server_ec() -> Result<Identity, FnError> {
    Ok(Identity::ServerEc)
}

pub fn fn_identity_intermediate_self_issued() -> Result<Identity, FnError> {
    Ok(Identity::IntermediateSelfIssued)
}

fn files_of_identity(identity: &Identity) -> Result<&'static IdentityFiles, FnError> {
    identities::files_of(*identity)
        .ok_or_else(|| FnError::Malformed(format!("Unknown identity {identity:?}")))
}

/// The certificate of `identity` (DER).
pub fn fn_cert_of_id(identity: &Identity) -> Result<Vec<u8>, FnError> {
    Ok(files_of_identity(identity)?.certificate.1.to_vec())
}

/// The subject of the certificate of `identity` (DER Name), the name a `certificate_authorities`
/// list gives for it: the issuer of the certificates it signs (its own, for a self-signed
/// identity; a leaf of the PKI has the subject of its intermediate as issuer).
pub fn fn_subject_of_id(identity: &Identity) -> Result<DistinguishedName, FnError> {
    let certificate = files_of_identity(identity)?.certificate.1;
    identities::subject_of(certificate)
        .map(|subject| DistinguishedName::new(subject.to_vec()))
        .ok_or_else(|| FnError::Malformed(format!("No subject in the certificate of {identity:?}")))
}

/// The public key of `identity` (SubjectPublicKeyInfo, DER).
pub fn fn_pk_of_id(identity: &Identity) -> Result<PublicKeyDer, FnError> {
    Ok(PublicKeyDer(
        files_of_identity(identity)?.public_key.to_vec(),
    ))
}

/// The private key of `identity` (DER: PKCS#8, PKCS#1 for Alice, Bob and Eve). Not Eve's: the
/// attacker may hold the key of any other identity ([`identities::attacker_may_hold`]), and a
/// trace that uses this symbol holds it ([`crate::tls::violation::TlsFacts`]).
pub fn fn_key_of_id(identity: &Identity) -> Result<PrivateKeyDer, FnError> {
    if !identities::attacker_may_hold(*identity) {
        return Err(FnError::Malformed(format!(
            "The attacker does not hold the key of {identity:?}"
        )));
    }
    Ok(PrivateKeyDer(
        files_of_identity(identity)?.private_key.1.to_vec(),
    ))
}

pub fn fn_certificate_entry_extensions(
    cert: &Vec<u8>,
    extensions: &CertificateExtensions,
) -> Result<CertificateEntry, FnError> {
    Ok(CertificateEntry::with_extensions(
        Certificate(cert.clone()),
        extensions.clone(),
    ))
}

pub fn fn_certificate_from_vec_u8(cert: &Vec<u8>) -> Result<Certificate, FnError> {
    Ok(Certificate(cert.clone()))
}

pub fn fn_empty_certificate_chain() -> Result<Vec<CertificateEntry>, FnError> {
    Ok(Vec::new())
}

pub fn fn_chain_append_certificate_entry(
    chain: &Vec<CertificateEntry>,
    cert: &CertificateEntry,
) -> Result<Vec<CertificateEntry>, FnError> {
    let mut res = chain.clone();
    res.push(cert.clone());
    Ok(res)
}

pub fn fn_get_context(certificate_request: &Message) -> Result<Vec<u8>, FnError> {
    match certificate_request.payload.clone() {
        MessagePayload::Handshake(payload) => match payload.payload {
            HandshakePayload::CertificateRequestTLS13(payload) => Some(payload.context.0),
            _ => None,
        },
        _ => None,
    }
    .ok_or_else(|| FnError::Malformed("Could not find context in message".to_owned()))
}

pub fn fn_eve_pkcs1_signature() -> Result<Vec<u8>, FnError> {
    Ok(include_bytes!("../../assets/eve-signature").to_vec())
}

// ----
// Signatures: one function for every scheme and every role
// ----

/// `sign(scheme, key, data)`: the signature of `data` with the private key `key` (DER: PKCS#8,
/// PKCS#1 for RSA, SEC1 for EC) in the scheme `scheme`, for every scheme the mapper computes
/// ([`crate::tls::crypto_tables::SCHEMES`]). An ECDSA scheme signs over the curve of `key` (the
/// scheme's for a raw scalar) with the hash of the scheme. Deterministic: the same signature
/// wherever a trace refers to it. What is signed depends on the message
/// ([`fn_certificate_verify_content13`],
/// [`fn_server_key_exchange_signed_content12`](super::fn_server_key_exchange_signed_content12)),
/// not on this function.
pub fn fn_sign(
    scheme: &SignatureScheme,
    key: &PrivateKeyDer,
    data: &Vec<u8>,
) -> Result<Vec<u8>, FnError> {
    sign_bytes(scheme, &key.0, data)
}

/// [`fn_sign`] with a key of any bytes, for the deprecated signing symbols, which take a
/// `Vec<u8>`.
pub(crate) fn sign_bytes(
    scheme: &SignatureScheme,
    key: &[u8],
    data: &[u8],
) -> Result<Vec<u8>, FnError> {
    let alg = match sig_alg(scheme)? {
        SigAlg::Ecdsa(curve, hash) => {
            SigAlg::Ecdsa(crypto::sign::ec_curve_of_key(key).unwrap_or(curve), hash)
        }
        alg => alg,
    };
    Ok(crypto::sign::sign(alg, key, data)?)
}

/// What a TLS 1.3 CertificateVerify signs (RFC 9846 §4.5.2): 64 spaces, the context string of the
/// client or the server, a zero byte, and the transcript hash with the hash of `suite`.
pub fn fn_certificate_verify_content13(
    transcript: &HandshakeHash,
    suite: &CipherSuite,
    client: &bool,
) -> Result<Vec<u8>, FnError> {
    let params = SuiteParams::tls13(suite)?;
    Ok(certificate_verify_content13(
        &transcript.hash(params.hash),
        *client,
    ))
}

/// What a TLS 1.2 CertificateVerify signs (RFC 5246 §7.4.8): the handshake messages of
/// `transcript` themselves, headers included, from the ClientHello up to the CertificateVerify
/// (which `transcript` does not hold yet). A transcript read from a claim is a digest without its
/// messages: an error.
pub fn fn_certificate_verify_content12(transcript: &HandshakeHash) -> Result<Vec<u8>, FnError> {
    if transcript.is_override() {
        return Err(FnError::Malformed(
            "[fn_certificate_verify_content12] a transcript hash has no messages to sign"
                .to_owned(),
        ));
    }
    Ok(transcript.messages(transcript.hint()))
}

fn certificate_verify_content13(transcript_hash: &[u8], client: bool) -> Vec<u8> {
    if client {
        construct_tls13_client_verify_message_raw(transcript_hash)
    } else {
        construct_tls13_server_verify_message_raw(transcript_hash)
    }
}

// ----
// Deprecated: kept to read the traces and the witnesses that use them, never generated
// (`[no_mutate]`); fn_sign and fn_certificate_verify_content13 replace them
// ----

/// Deprecated: `fn_sign(scheme, key, fn_certificate_verify_content13(transcript, suite, true))`,
/// the transcript hashed with the hash it names (see [`HandshakeHash::hint`]).
pub fn fn_rsa_sign_client(
    transcript: &HandshakeHash,
    private_key: &Vec<u8>,
    scheme: &SignatureScheme,
) -> Result<Vec<u8>, FnError> {
    sign_bytes(
        scheme,
        private_key,
        &certificate_verify_content13(&transcript.current_hash(), true),
    )
}

/// Deprecated: the server's counterpart of [`fn_rsa_sign_client`].
pub fn fn_rsa_sign_server(
    transcript: &HandshakeHash,
    private_key: &Vec<u8>,
    scheme: &SignatureScheme,
) -> Result<Vec<u8>, FnError> {
    sign_bytes(
        scheme,
        private_key,
        &certificate_verify_content13(&transcript.current_hash(), false),
    )
}

/// Deprecated: [`fn_rsa_sign_client`] with `ecdsa_secp256r1_sha256`.
pub fn fn_ecdsa_sign_client(
    transcript: &HandshakeHash,
    private_key: &Vec<u8>,
) -> Result<Vec<u8>, FnError> {
    fn_rsa_sign_client(
        transcript,
        private_key,
        &SignatureScheme::ECDSA_NISTP256_SHA256,
    )
}

/// Deprecated: [`fn_rsa_sign_server`] with `ecdsa_secp256r1_sha256`.
pub fn fn_ecdsa_sign_server(
    transcript: &HandshakeHash,
    private_key: &Vec<u8>,
) -> Result<Vec<u8>, FnError> {
    fn_rsa_sign_server(
        transcript,
        private_key,
        &SignatureScheme::ECDSA_NISTP256_SHA256,
    )
}

/// Deprecated: the value of [`fn_sig_scheme_rsa_pss_sha256`](super::fn_sig_scheme_rsa_pss_sha256).
pub fn fn_rsa_pss_signature_algorithm() -> Result<SignatureScheme, FnError> {
    Ok(SignatureScheme::RSA_PSS_SHA256)
}

/// Deprecated: the value of
/// [`fn_sig_scheme_rsa_pkcs1_sha256`](super::fn_sig_scheme_rsa_pkcs1_sha256).
pub fn fn_rsa_pkcs1_signature_algorithm() -> Result<SignatureScheme, FnError> {
    Ok(SignatureScheme::RSA_PKCS1_SHA256)
}

pub fn fn_invalid_signature_algorithm() -> Result<SignatureScheme, FnError> {
    Ok(SignatureScheme::Unknown(0x0100))
}

/// Deprecated: the value of
/// [`fn_sig_scheme_ecdsa_secp256r1_sha256`](super::fn_sig_scheme_ecdsa_secp256r1_sha256).
pub fn fn_ecdsa_signature_algorithm() -> Result<SignatureScheme, FnError> {
    Ok(SignatureScheme::ECDSA_NISTP256_SHA256)
}
