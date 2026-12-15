//! The transcript of a handshake (RFC 9846 §4.1), hashed with the algorithm of the term that uses
//! it.
//!
//! A transcript keeps the encodings of the messages added to it, and computes its hash only when a
//! term asks for it, with the hash of that term's cipher suite: changing the suite of a trace
//! everywhere changes the hash of every transcript with it, and changing it in one term only makes
//! that term disagree with the peer. As RFC 9846 §4.1 puts it, an implementation keeps "a running
//! transcript hash value based on the negotiated hash, once the hash has been selected in the
//! ServerHello"; the mapper selects it in each term.
//!
//! A transcript can also be a final digest (an "override"), read from a claim or from bytes: the
//! digest it gives for any hash, and adding a message changes nothing.

use std::fmt;

use comparable::Comparable;
use puffin::codec;
use puffin::codec::Reader;

use crate::tls::crypto::hash::HashAlg;
use crate::tls::crypto_tables::SuiteParams;
use crate::tls::rustls::msgs::handshake::HandshakePayload;
use crate::tls::rustls::msgs::message::{Message, MessagePayload};

/// The type of the synthetic `message_hash` handshake message (RFC 9846 §4.1)
const MESSAGE_HASH: u8 = 254;

/// A piece of a transcript.
#[derive(Clone, Debug, PartialEq, Comparable)]
pub enum TranscriptPart {
    /// The encoding of a handshake message, header included
    Message(Vec<u8>),
    /// The transcript before a HelloRetryRequest, which the transcript replaces by the synthetic
    /// message `message_hash || 00 00 Hash.length || Hash(parts)` (RFC 9846 §4.1)
    HrrRollup(Vec<TranscriptPart>),
}

/// The transcript of a handshake.
#[derive(Clone, Comparable)]
pub struct HandshakeHash {
    parts: Vec<TranscriptPart>,

    /// A final digest (read from a claim or from bytes), given whatever the hash
    override_buffer: Option<Vec<u8>>,

    /// The hash the transcript names when no term chooses one: that of the cipher suite of the
    /// last ServerHello or HelloRetryRequest added, or that of the length of an override digest
    #[comparable_ignore]
    hint: Option<HashAlg>,
}

impl fmt::Debug for HandshakeHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "HandshakeHash: {:?}", self.current_hash())
    }
}

impl codec::Codec for HandshakeHash {
    fn encode(&self, bytes: &mut Vec<u8>) {
        // the digest with the hash the transcript names (`hint`)
        bytes.extend_from_slice(&self.current_hash())
    }

    fn read(r: &mut Reader) -> Option<Self> {
        Some(HandshakeHash::new_override(r.rest().to_vec()))
    }
}

impl Default for HandshakeHash {
    fn default() -> Self {
        Self::new()
    }
}

impl HandshakeHash {
    /// An empty transcript.
    pub fn new() -> HandshakeHash {
        HandshakeHash {
            parts: vec![],
            override_buffer: None,
            hint: None,
        }
    }

    /// The final digest `digest`: the transcript gives it for any hash, and names the SHA-2 hash of
    /// its length.
    pub fn new_override(digest: Vec<u8>) -> HandshakeHash {
        HandshakeHash {
            parts: vec![],
            hint: HashAlg::of_output_len(digest.len()),
            override_buffer: Some(digest),
        }
    }

    /// Whether the transcript is a final digest.
    pub fn is_override(&self) -> bool {
        self.override_buffer.is_some()
    }

    /// Add a handshake message; anything else is ignored, as is any message added to a final
    /// digest. A ServerHello or a HelloRetryRequest makes the transcript name the hash of its
    /// cipher suite, if the mapper knows the suite.
    pub fn add_message(&mut self, m: &Message) -> &mut Self {
        if self.override_buffer.is_some() {
            return self;
        }
        if let MessagePayload::Handshake(hs) = &m.payload {
            self.parts
                .push(TranscriptPart::Message(codec::Codec::get_encoding(hs)));
            let suite = match &hs.payload {
                HandshakePayload::ServerHello(sh) => Some(sh.cipher_suite),
                HandshakePayload::HelloRetryRequest(hrr) => Some(hrr.cipher_suite),
                _ => None,
            };
            if let Some(params) = suite.and_then(|suite| SuiteParams::of(&suite).ok()) {
                self.hint = Some(params.hash);
            }
        }
        self
    }

    /// Add raw bytes, as the encoding of a message.
    pub fn add_raw(&mut self, bytes: &[u8]) -> &mut Self {
        if self.override_buffer.is_none() {
            self.parts.push(TranscriptPart::Message(bytes.to_vec()));
        }
        self
    }

    /// Replace the transcript so far (ClientHello1) by its `message_hash`, after a
    /// HelloRetryRequest (RFC 9846 §4.1). The hash is chosen when the transcript is used.
    pub fn rollup_for_hrr(&mut self) {
        if self.override_buffer.is_none() {
            let before = std::mem::take(&mut self.parts);
            self.parts.push(TranscriptPart::HrrRollup(before));
        }
    }

    /// The transcript hash with `hash`: `Hash(M1 || ... || Mn)`, or the final digest.
    pub fn hash(&self, hash: HashAlg) -> Vec<u8> {
        match &self.override_buffer {
            Some(digest) => digest.clone(),
            None => hash.digest(&Self::concatenation(hash, &self.parts)),
        }
    }

    /// The hash the transcript names when no term chooses one (see `hint`), SHA-256 by default.
    pub fn hint(&self) -> HashAlg {
        self.hint.unwrap_or(HashAlg::Sha256)
    }

    /// The transcript hash with the hash the transcript names.
    pub fn current_hash(&self) -> Vec<u8> {
        self.hash(self.hint())
    }

    /// The messages of the transcript, a `message_hash` computed with `hash` in place of the
    /// messages before a HelloRetryRequest (what a TLS 1.2 CertificateVerify signs).
    pub fn messages(&self, hash: HashAlg) -> Vec<u8> {
        Self::concatenation(hash, &self.parts)
    }

    fn concatenation(hash: HashAlg, parts: &[TranscriptPart]) -> Vec<u8> {
        let mut out = Vec::new();
        for part in parts {
            match part {
                TranscriptPart::Message(bytes) => out.extend_from_slice(bytes),
                TranscriptPart::HrrRollup(before) => {
                    let digest = hash.digest(&Self::concatenation(hash, before));
                    out.push(MESSAGE_HASH);
                    out.extend_from_slice(&(digest.len() as u32).to_be_bytes()[1..]);
                    out.extend_from_slice(&digest);
                }
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::HandshakeHash;
    use crate::tls::crypto::hash::HashAlg;
    use crate::tls::rustls::msgs::handshake::HandshakeMessagePayload;

    #[test_log::test]
    fn hashes_correctly() {
        let mut hh = HandshakeHash::new();
        hh.add_raw(b"hello");
        hh.add_raw(b"world");
        let h = hh.hash(HashAlg::Sha256);
        assert_eq!(&h[..4], &[0x93, 0x6a, 0x18, 0x5c]);
        assert_eq!(h, HashAlg::Sha256.digest(b"helloworld"));
        assert_eq!(
            hh.hash(HashAlg::Sha384),
            HashAlg::Sha384.digest(b"helloworld")
        );
        assert_eq!(hh.current_hash(), h);
    }

    /// RFC 9846 §4.1: after a HelloRetryRequest, ClientHello1 becomes `message_hash` with the hash
    /// the transcript is used with, as the former running hash computed it in SHA-256.
    #[test_log::test]
    fn hrr_rollup_follows_the_hash() {
        let mut hh = HandshakeHash::new();
        hh.add_raw(b"client hello 1");
        hh.rollup_for_hrr();
        hh.add_raw(b"hello retry request");
        for hash in [HashAlg::Sha256, HashAlg::Sha384] {
            let message_hash =
                HandshakeMessagePayload::build_handshake_hash(&hash.digest(b"client hello 1"));
            let mut expected = puffin::codec::Codec::get_encoding(&message_hash);
            expected.extend_from_slice(b"hello retry request");
            assert_eq!(hh.hash(hash), hash.digest(&expected), "{hash:?}");
        }
    }

    #[test_log::test]
    fn override_is_final() {
        let mut hh = HandshakeHash::new_override(vec![7; 48]);
        hh.add_raw(b"ignored");
        hh.rollup_for_hrr();
        assert_eq!(hh.hash(HashAlg::Sha256), vec![7; 48]);
        assert_eq!(hh.hint(), HashAlg::Sha384);
        assert!(hh.is_override());
        assert_eq!(
            HandshakeHash::new_override(vec![1; 5]).hint(),
            HashAlg::Sha256
        );
    }
}
