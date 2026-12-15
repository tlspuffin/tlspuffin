//! Unit tests of the crypto agility of the mapper, without any PUT: the hash of a transcript
//! follows the suite of the term that uses it, and a digest read from a claim or a payload is
//! honoured everywhere.

use crate::tls::crypto::hash::HashAlg;
use crate::tls::fn_impl::*;
use crate::tls::rustls::hash_hs::HandshakeHash;
use crate::tls::rustls::msgs::enums::{CipherSuite, NamedGroup};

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
