//! fn_crypto.rs — DY mapper functions for SSH key exchange cryptography.
//!
//! Implements curve25519-sha256 ECDH, RFC 4253 key derivation, and
//! ChaCha20-Poly1305@openssh.com packet encryption using pure Rust crates.
//! All values are returned as DY terms the fuzzer can extract, mutate and
//! compose.
//!
//! **The wire oracle reads what this mapper writes, and only that.** The wire oracle
//! (`crate::wire_crypto`, `crate::wire_auth`; plan `hunt/ENTITY-AUTH-GENERALISATION-PLAN.md`)
//! decrypts and verifies, on its own, the cryptography this mapper produces:
//! - the key exchange: curve25519-sha256, with the RFC 4253 §7.2 KDF over SHA-256;
//! - packet protection: chacha20-poly1305@openssh.com (`fn_encrypt_packet`), aes256-gcm@openssh.com
//!   (`fn_encrypt_packet_aesgcm`), and aes256-ctr with hmac-sha2-256 (`fn_encrypt_packet_ctr`);
//! - signatures: rsa-sha2-256, by the RSA keys of the identities
//!   (hunt/PLAN-2026-12-01-ONE-IDENTITY-MODEL.md).
//!
//! A session using anything else is inconclusive for the oracle (it cannot see it), by design
//! (decision of 2026-11-26). **Extending this mapper requires extending the oracle accordingly:** a
//! new cipher or MAC goes into `wire_crypto::Opener`, a new KEX method into `wire_crypto::Hash` and
//! `kex_candidates`, a new signature or key type into `wire_auth::verify`. Then add a case to
//! `wire_crypto::tests::the_oracle_opens_everything_the_mapper_seals`.

#![allow(clippy::ptr_arg)]

use std::sync::OnceLock;

use puffin::algebra::error::FnError;
use puffin::codec::Codec;
use sha2::{Digest, Sha256, Sha384, Sha512};
use x25519_dalek::{PublicKey, StaticSecret};

use crate::claim::{KexSecret, SshClaimInner};
use crate::protocol::{RawSshMessageFlight, SshMessageFlight};
use crate::ssh::message::{
    AlgoName, ChannelId, ExchangeHash, KexEcdhInitMessage, KexEcdhReplyMessage, OnWireData,
    RawMessage, RawSshMessage, ServiceName, SessionId, SharedSecret, SshBytes, SshMessage,
    SshMsgNumber, SshMsgOrdinal, SshPublicKey, SshPublicKeyBlob, SshSecretKey, SshSignature,
    Username, VersionString,
};
use crate::ssh::transcript::AlignedTranscript;

// ── Deterministic client ECDH seed ───────────────────────────────────────────
//
// Fixed 32-byte seed so the fuzzer can construct the exchange hash from terms
// without any hidden RNG state.

const CLIENT_ECDH_SEED: [u8; 32] = [
    0xde, 0xad, 0xbe, 0xef, 0xca, 0xfe, 0xba, 0xbe, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
    0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18,
];

// ── ECDH ─────────────────────────────────────────────────────────────────────

/// Fixed X25519 private key (seed) for the DY fuzzer's client role.
pub fn fn_client_ecdh_privkey() -> Result<SshSecretKey, FnError> {
    Ok(SshSecretKey::new(CLIENT_ECDH_SEED.to_vec()))
}

/// X25519 public key corresponding to `fn_client_ecdh_privkey`.
pub fn fn_client_ecdh_pubkey() -> Result<SshBytes, FnError> {
    let sk = StaticSecret::from(CLIENT_ECDH_SEED);
    let pk = PublicKey::from(&sk);
    Ok(SshBytes::new(pk.as_bytes().to_vec()))
}

/// X25519 Diffie-Hellman: ECDH(priv, peer_pub) → 32 raw bytes.
///
/// The output is in the same byte order that OpenSSL's EVP_PKEY_derive
/// returns (and that libssh passes to `bignum_bin2bn` treating it as
/// big-endian), so it can be fed directly into `fn_kex_exchange_hash`.
pub fn fn_ecdh_shared_secret(
    priv_key: &SshSecretKey,
    peer_pub: &SshBytes,
) -> Result<SharedSecret, FnError> {
    if priv_key.0.len() != 32 {
        return Err(FnError::Malformed("private key must be 32 bytes".into()));
    }
    if peer_pub.0.len() != 32 {
        return Err(FnError::Malformed(
            "peer public key must be 32 bytes".into(),
        ));
    }
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&priv_key.0);
    let sk = StaticSecret::from(seed);

    let mut pub_bytes = [0u8; 32];
    pub_bytes.copy_from_slice(&peer_pub.0);
    let pk = PublicKey::from(pub_bytes);

    let shared = sk.diffie_hellman(&pk);
    Ok(SharedSecret::new(shared.as_bytes().to_vec()))
}

// ── Message extraction helpers ────────────────────────────────────────────────

/// Extract the banner identification string without the trailing `\r\n`.
pub fn fn_banner_id(raw: &RawSshMessage) -> Result<VersionString, FnError> {
    match raw {
        RawSshMessage::Banner(s) => {
            let trimmed = s.trim_end_matches('\n').trim_end_matches('\r');
            Ok(VersionString::new(trimmed.as_bytes().to_vec()))
        }
        _ => Err(FnError::Malformed("Expected RawSshMessage::Banner".into())),
    }
}

/// Encode a `KexInit` message to its SSH wire payload (type byte 20 + fields).
/// This matches what libssh stores in its internal `in_hashbuf` / `out_hashbuf`.
pub fn fn_kexinit_payload(msg: &SshMessage) -> Result<SshBytes, FnError> {
    match msg {
        SshMessage::KexInit(_) => Ok(SshBytes::new(msg.get_encoding())),
        _ => Err(FnError::Malformed("Expected SshMessage::KexInit".into())),
    }
}

/// Extract the server's ephemeral X25519 public key (Q_S) from a KexEcdhReply.
pub fn fn_server_ecdh_pubkey(msg: &SshMessage) -> Result<SshBytes, FnError> {
    match msg {
        SshMessage::KexEcdhReply(KexEcdhReplyMessage {
            ephemeral_public_key,
            ..
        }) => Ok(ephemeral_public_key.clone()),
        _ => Err(FnError::Malformed(
            "Expected SshMessage::KexEcdhReply".into(),
        )),
    }
}

/// Extract the client's ephemeral X25519 public key (Q_C) from a KexEcdhInit, e.g. a rekey's,
/// decrypted from the client's stream (`fn_decrypted_message`).
pub fn fn_kex_ecdh_init_pubkey(msg: &SshMessage) -> Result<SshBytes, FnError> {
    match msg {
        SshMessage::KexEcdhInit(KexEcdhInitMessage {
            ephemeral_public_key,
        }) => Ok(ephemeral_public_key.clone()),
        _ => Err(FnError::Malformed(
            "Expected SshMessage::KexEcdhInit".into(),
        )),
    }
}

/// Extract the server's host public key (K_S) from a KexEcdhReply.
pub fn fn_server_hostkey(msg: &SshMessage) -> Result<SshPublicKey, FnError> {
    match msg {
        SshMessage::KexEcdhReply(KexEcdhReplyMessage {
            public_host_key, ..
        }) => Ok(public_host_key.clone()),
        _ => Err(FnError::Malformed(
            "Expected SshMessage::KexEcdhReply".into(),
        )),
    }
}

/// Extract the raw K_S wire bytes from a KexEcdhReply `RawSshMessage::Packet`.
///
/// K_S is an SSH outer string (`[u32 len][inner blob]`) where the inner blob
/// contains `[string algo][key material...]`.  This function returns the full
/// outer-string bytes (length prefix included), which is what libssh appends
/// verbatim to the exchange hash buffer.
pub fn fn_server_hostkey_raw(raw: &RawSshMessage) -> Result<SshBytes, FnError> {
    use puffin::codec::Reader;

    match raw {
        RawSshMessage::Packet(packet) => {
            let payload = packet.payload();
            // payload[0] = message type (31 = SSH_MSG_KEX_ECDH_REPLY)
            if payload.is_empty() || payload[0] != 31 {
                return Err(FnError::Malformed(
                    "Expected KexEcdhReply packet (type 31)".into(),
                ));
            }
            let mut reader = Reader::init(&payload[1..]); // skip type byte
            let ks_len = u32::read(&mut reader)
                .ok_or_else(|| FnError::Malformed("Failed to read K_S length".into()))?
                as usize;
            // The K_S outer string starts at payload[1] and spans 4 + ks_len bytes.
            let raw_start = 1usize;
            if raw_start + 4 + ks_len > payload.len() {
                return Err(FnError::Malformed("K_S truncated in KexEcdhReply".into()));
            }
            Ok(SshBytes::new(
                payload[raw_start..raw_start + 4 + ks_len].to_vec(),
            ))
        }
        _ => Err(FnError::Malformed(
            "Expected RawSshMessage::Packet for KexEcdhReply".into(),
        )),
    }
}

// ── Exchange hash ─────────────────────────────────────────────────────────────

/// Encode bytes as an SSH string: `[u32 BE length][data]`.
fn push_ssh_string(buf: &mut Vec<u8>, data: &[u8]) {
    buf.extend_from_slice(&(data.len() as u32).to_be_bytes());
    buf.extend_from_slice(data);
}

/// Encode the X25519 shared secret as an SSH mpint (RFC 4251 §5).
///
/// The 32-byte output from x25519-dalek is in the same format as OpenSSL's
/// EVP_PKEY_derive output.  libssh passes this directly to `bignum_bin2bn`
/// which interprets it as big-endian, so we do the same: strip leading
/// zeros (big-endian perspective), prepend 0x00 if the high bit is set, then
/// prepend the 4-byte BE length.
fn to_mpint(raw: &[u8]) -> Vec<u8> {
    let start = raw.iter().position(|&b| b != 0).unwrap_or(raw.len());
    let stripped = &raw[start..];

    let mut data = Vec::with_capacity(stripped.len() + 1);
    if !stripped.is_empty() && (stripped[0] & 0x80) != 0 {
        data.push(0x00);
    }
    data.extend_from_slice(stripped);

    let mut out = Vec::with_capacity(4 + data.len());
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(&data);
    out
}

/// Compute the SSH exchange hash for `curve25519-sha256`:
///
/// ```text
/// H = SHA-256(V_C || V_S || I_C || I_S || K_S || Q_C || Q_S || K)
/// ```
///
/// * `v_c` — client banner WITHOUT `\r\n` (use `fn_banner_id`)
/// * `v_s` — server banner WITHOUT `\r\n`
/// * `i_c` — client kexinit payload (type byte + fields; use `fn_kexinit_payload`)
/// * `i_s` — server kexinit payload
/// * `k_s` — server host key as raw SSH outer-string bytes (use `fn_server_hostkey_raw` OR
///   `fn_host_attacker_trusted_pubkey_bytes` for the server-attacker seeds)
/// * `q_c` — client ephemeral X25519 public key (32 bytes)
/// * `q_s` — server ephemeral X25519 public key (32 bytes)
/// * `shared_secret` — 32-byte output of `fn_ecdh_shared_secret`
pub fn fn_kex_exchange_hash(
    v_c: &VersionString,
    v_s: &VersionString,
    i_c: &SshBytes,
    i_s: &SshBytes,
    k_s: &SshBytes, // raw outer SSH-string bytes (includes 4-byte length prefix)
    q_c: &SshBytes,
    q_s: &SshBytes,
    shared_secret: &SharedSecret,
) -> Result<ExchangeHash, FnError> {
    let mut buf = Vec::new();

    push_ssh_string(&mut buf, &v_c.0); // V_C
    push_ssh_string(&mut buf, &v_s.0); // V_S
    push_ssh_string(&mut buf, &i_c.0); // I_C
    push_ssh_string(&mut buf, &i_s.0); // I_S
    buf.extend_from_slice(&k_s.0); // K_S (already outer-string encoded)
    push_ssh_string(&mut buf, &q_c.0); // Q_C
    push_ssh_string(&mut buf, &q_s.0); // Q_S
    buf.extend_from_slice(&to_mpint(&shared_secret.0)); // K

    let hash = Sha256::digest(&buf);
    Ok(ExchangeHash::new(hash.to_vec()))
}

/// Derive the SESSION ID from an exchange hash.
///
/// On the first key exchange the session id equals the exchange hash H (RFC 4253
/// §7.2), so this is a byte-for-byte copy. But the two are semantically distinct
/// and this conversion is EXPLICIT so the DY fuzzer can express the confusion: the
/// session id MUST stay the first H for the whole connection, whereas H changes on
/// every rekey. Feeding the NEW (rekey) `ExchangeHash` here yields a wrong-but-
/// well-typed `SessionId` — the session-id-confusion / Terrapin-shaped mutation,
/// now reachable in a single typed step.
pub fn fn_session_id_from_hash(h: &ExchangeHash) -> Result<SessionId, FnError> {
    Ok(SessionId::new(h.0.clone()))
}

/// Exchange hash H sourced from the server's completion CLAIM (its SSH session
/// id) instead of reconstructed from the wire. The PUT computed H from the
/// KEXINIT it ACTUALLY negotiated, so this is correct for every seed — including
/// ext_info (curve25519 + ext-info-c), whose KEXINIT differs from the plain
/// AES-GCM offer — and, crucially, it stays correct under negotiation/downgrade
/// mutation, where a hard-coded reconstructed `I_C` would desync from the mutated
/// KEXINIT and silently break s2c decryption. `session_id` is the first-KEX H
/// (== session id, RFC 4253 §7.2), exactly what the auth-complete s2c key
/// schedule needs. An empty `session_id` (PUT not built with claimer
/// instrumentation, so no H is exposed) is an error, so the fold fails loudly
/// rather than decrypting with a wrong key and producing garbage.
///
/// The argument is `&Box<SshClaimInner>` (not `&SshClaimInner`) ON PURPOSE: a
/// decryption-recipe `Variable` resolves against a claim via
/// `TraceContext::find_claim`, which matches on `SshClaim::id()` and yields
/// `SshClaim::inner()` — both of which are `Box<SshClaimInner>` (the registered
/// `EvaluatedTerm` type). The DY function's parameter type must equal that
/// concrete type exactly or the term fails its type-shape check. Hence the box.
#[allow(clippy::borrowed_box)]
pub fn fn_claim_exchange_hash(claim: &Box<SshClaimInner>) -> Result<ExchangeHash, FnError> {
    if claim.session_id.is_empty() {
        return Err(FnError::Malformed(
            "claim carries no session_id (PUT not built with claimer instrumentation?)".into(),
        ));
    }
    Ok(ExchangeHash::new(claim.session_id.clone()))
}

// ── Key derivation (RFC 4253 §7) ─────────────────────────────────────────────

// Takes raw byte slices (not the role newtypes) so every caller — AES-GCM, CTR,
// MAC, ChaCha — passes its own `.0` and the derived bytes are identical to before
// the type-directed refactor.
fn derive_key(shared: &[u8], h: &[u8], sid: &[u8], id: u8, needed: usize) -> SshBytes {
    let k_mpint = to_mpint(shared);

    // K1 = SHA-256(K || H || id || session_id)
    let k1: Vec<u8> = Sha256::new()
        .chain_update(&k_mpint)
        .chain_update(h)
        .chain_update([id])
        .chain_update(sid)
        .finalize()
        .to_vec();

    if needed <= 32 {
        return SshBytes::new(k1[..needed].to_vec());
    }

    let mut out = k1;
    while out.len() < needed {
        let kn: Vec<u8> = Sha256::new()
            .chain_update(&k_mpint)
            .chain_update(h)
            .chain_update(&out)
            .finalize()
            .to_vec();
        out.extend_from_slice(&kn);
    }
    out.truncate(needed);
    SshBytes::new(out)
}

/// Client-to-server encryption key (id = `'C'`), 64 bytes for ChaCha20-Poly1305.
pub fn fn_derive_enc_key_c2s(
    shared: &SharedSecret,
    h: &ExchangeHash,
    sid: &SessionId,
) -> Result<SshBytes, FnError> {
    Ok(derive_key(&shared.0, &h.0, &sid.0, b'C', 64))
}

/// Server-to-client encryption key (id = `'D'`), 64 bytes for ChaCha20-Poly1305.
pub fn fn_derive_enc_key_s2c(
    shared: &SharedSecret,
    h: &ExchangeHash,
    sid: &SessionId,
) -> Result<SshBytes, FnError> {
    Ok(derive_key(&shared.0, &h.0, &sid.0, b'D', 64))
}

// ── AES-256-GCM key/IV derivation (RFC 5647) ─────────────────────────────────
//
// aes256-gcm@openssh.com uses a 32-byte encryption key (id 'C'/'D') and a
// 12-byte initial IV (id 'A'/'B'). The IV is fixed_salt(4) || invocation
// counter(8); the counter starts at the derived value and increments per packet.

/// Client-to-server AES-256-GCM key (id `'C'`, 32 bytes).
pub fn fn_derive_aes_key_c2s(
    s: &SharedSecret,
    h: &ExchangeHash,
    sid: &SessionId,
) -> Result<SshBytes, FnError> {
    Ok(derive_key(&s.0, &h.0, &sid.0, b'C', 32))
}
/// Server-to-client AES-256-GCM key (id `'D'`, 32 bytes).
pub fn fn_derive_aes_key_s2c(
    s: &SharedSecret,
    h: &ExchangeHash,
    sid: &SessionId,
) -> Result<SshBytes, FnError> {
    Ok(derive_key(&s.0, &h.0, &sid.0, b'D', 32))
}
/// Client-to-server initial IV (id `'A'`, 12 bytes).
pub fn fn_derive_iv_c2s(
    s: &SharedSecret,
    h: &ExchangeHash,
    sid: &SessionId,
) -> Result<SshBytes, FnError> {
    Ok(derive_key(&s.0, &h.0, &sid.0, b'A', 12))
}
/// Server-to-client initial IV (id `'B'`, 12 bytes).
pub fn fn_derive_iv_s2c(
    s: &SharedSecret,
    h: &ExchangeHash,
    sid: &SessionId,
) -> Result<SshBytes, FnError> {
    Ok(derive_key(&s.0, &h.0, &sid.0, b'B', 12))
}

// ── AES-256-GCM packet encryption (aes256-gcm@openssh.com, RFC 5647) ──────────
//
// Wire format: [uint32 packet_length (cleartext, used as AAD)]
//              [AES-GCM ciphertext of: padding_length(1) || payload || padding]
//              [16-byte GCM tag]
// The encrypted plaintext length (1 + payload + padding) MUST be a multiple of
// 16 (the AES block size); the 4-byte length field is NOT counted. Nonce =
// iv[0..4] || be64(be64(iv[4..12]) + invocation_counter).

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes128Gcm, Aes256Gcm, Key as AesKey, Nonce as AesNonce};

fn aesgcm_nonce(iv: &[u8], counter: u64) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[0..4].copy_from_slice(&iv[0..4]);
    let base = u64::from_be_bytes(iv[4..12].try_into().unwrap());
    nonce[4..12].copy_from_slice(&base.wrapping_add(counter).to_be_bytes());
    nonce
}

/// Encrypt one SSH message as an aes256-gcm@openssh.com binary packet.
/// `iv` is the 12-byte initial IV; `counter` is the per-direction packet index
/// since NewKeys (0 for the first encrypted packet). Returns `RawSshMessage::OnWire`.
pub fn fn_encrypt_packet_aesgcm(
    msg: &SshMessage,
    key: &SshBytes,
    iv: &SshBytes,
    counter: &u32,
) -> Result<RawSshMessage, FnError> {
    if key.0.len() != 32 {
        return Err(FnError::Malformed("AES-GCM key must be 32 bytes".into()));
    }
    if iv.0.len() != 12 {
        return Err(FnError::Malformed("AES-GCM IV must be 12 bytes".into()));
    }

    let plaintext = msg.get_encoding();
    // (1 + payload + pad) % 16 == 0, pad >= 4
    let block = 16usize;
    let unpadded = 1 + plaintext.len();
    let mut pad = block - (unpadded % block);
    if pad < 4 {
        pad += block;
    }
    let enc_len = 1 + plaintext.len() + pad; // length field value (== plaintext to encrypt)

    let mut pt = Vec::with_capacity(enc_len);
    pt.push(pad as u8);
    pt.extend_from_slice(&plaintext);
    pt.resize(enc_len, 0u8);

    let nonce = aesgcm_nonce(&iv.0, *counter as u64);
    let cipher = Aes256Gcm::new(AesKey::<Aes256Gcm>::from_slice(&key.0));
    let len_be = (enc_len as u32).to_be_bytes();
    let ct = cipher
        .encrypt(
            AesNonce::from_slice(&nonce),
            Payload {
                msg: &pt,
                aad: &len_be,
            },
        )
        .map_err(|_| FnError::Malformed("AES-GCM encryption failed".into()))?;
    // ct = ciphertext || 16-byte tag (the aes-gcm crate appends the tag)

    let mut out = Vec::with_capacity(4 + ct.len());
    out.extend_from_slice(&len_be);
    out.extend_from_slice(&ct);
    Ok(RawSshMessage::OnWire(OnWireData(out)))
}

/// Decrypt an aes256-gcm@openssh.com packet back into an `SshMessage`.
pub fn fn_decrypt_packet_aesgcm(
    data: &OnWireData,
    key: &SshBytes,
    iv: &SshBytes,
    counter: &u32,
) -> Result<SshMessage, FnError> {
    use puffin::codec::Reader;

    if key.0.len() != 32 || iv.0.len() != 12 {
        return Err(FnError::Malformed("AES-GCM key/IV size".into()));
    }
    let wire = &data.0;
    if wire.len() < 4 + 16 {
        return Err(FnError::Malformed("packet too short".into()));
    }
    let len_be: [u8; 4] = wire[0..4].try_into().unwrap();
    let enc_len = u32::from_be_bytes(len_be) as usize;
    if wire.len() < 4 + enc_len + 16 {
        return Err(FnError::Malformed("declared length exceeds packet".into()));
    }
    let ct_and_tag = &wire[4..4 + enc_len + 16];

    let nonce = aesgcm_nonce(&iv.0, *counter as u64);
    let cipher = Aes256Gcm::new(AesKey::<Aes256Gcm>::from_slice(&key.0));
    let pt = cipher
        .decrypt(
            AesNonce::from_slice(&nonce),
            Payload {
                msg: ct_and_tag,
                aad: &len_be,
            },
        )
        .map_err(|_| FnError::Malformed("AES-GCM tag mismatch".into()))?;

    if pt.is_empty() {
        return Err(FnError::Malformed("empty plaintext".into()));
    }
    let pad = pt[0] as usize;
    if 1 + pad > pt.len() {
        return Err(FnError::Malformed("invalid padding".into()));
    }
    let payload = &pt[1..pt.len() - pad];
    let mut reader = Reader::init(payload);
    let msg = SshMessage::read(&mut reader)
        .ok_or_else(|| FnError::Malformed("failed to parse decrypted SshMessage".into()))?;
    // The stripped payload must be consumed in full: if the message model decodes
    // fewer bytes than the payload holds, the trailing bytes are a real framing
    // divergence (or an incomplete message model), not something to silently drop.
    if reader.left() != 0 {
        return Err(FnError::Malformed(
            "trailing bytes after the decrypted SshMessage in the SSH payload".into(),
        ));
    }
    Ok(msg)
}

/// Concatenate two raw s2c flights (drains) into one. Puffin captures the
/// server's output as a separate `RawSshMessageFlight` after every input step,
/// so a single logical message sequence is spread across many drains. Chaining
/// this lets a recipe merge all drains into ONE flight and decrypt the whole
/// post-NewKeys s2c stream from counter 0 in a single peel — recovering every
/// encrypted packet regardless of how the peer batched them across drains. This
/// removes the under-decoding that a per-drain, fixed-counter-window recipe
/// suffers (which could miss e.g. a rekey KEXINIT and manufacture a spurious
/// presence divergence).
pub fn fn_concat_raw_flights(
    a: &RawSshMessageFlight,
    b: &RawSshMessageFlight,
) -> Result<RawSshMessageFlight, FnError> {
    let mut messages = Vec::with_capacity(a.messages.len() + b.messages.len());
    messages.extend_from_slice(&a.messages);
    messages.extend_from_slice(&b.messages);
    Ok(RawSshMessageFlight { messages })
}

/// Decrypt an ENTIRE AES-256-GCM s2c FLIGHT into a flight of messages.
///
/// This mirrors the TLS `fn_decrypt_handshake_flight`: it takes the whole
/// `RawSshMessageFlight` a server produced (one OutputAction's worth of raw
/// output) and recovers ALL its plaintext messages, independent of how the peer
/// framed them. The server's post-NewKeys output is opaque `OnWire` chunks, and
/// two implementations chop the same message sequence into chunks/socket-writes
/// differently (libssh batches, wolfSSH does not). We therefore CONCATENATE every
/// `OnWire` chunk in the flight into one byte stream and peel BPP packets off it
/// one at a time, decrypting each with a consecutive GCM counter starting at
/// `start_counter` (the s2c sequence number of the flight's first packet, which
/// resets to 0 at NewKeys). The recovered message sequence is thus independent of
/// the peer's chunking — the SSH analogue of "decrypt(flight) == flight of
/// decrypt(packet)". If the FIRST packet fails its tag the whole flight errors
/// (wrong `start_counter` guess, skipped by the engine); a later failure stops
/// the peel and returns the successfully decrypted prefix.
pub fn fn_decrypt_flight_aesgcm(
    flight: &RawSshMessageFlight,
    key: &SshBytes,
    iv: &SshBytes,
    start_counter: &u32,
) -> Result<SshMessageFlight, FnError> {
    use puffin::codec::Reader;

    if key.0.len() != 32 || iv.0.len() != 12 {
        return Err(FnError::Malformed("AES-GCM key/IV size".into()));
    }

    // Concatenate every opaque OnWire chunk in the flight into one ciphertext
    // stream, so packets that the peer split across chunks/writes are recovered.
    let mut wire: Vec<u8> = Vec::new();
    for m in &flight.messages {
        if let RawSshMessage::OnWire(od) = m {
            wire.extend_from_slice(&od.0);
        }
    }

    let cipher = Aes256Gcm::new(AesKey::<Aes256Gcm>::from_slice(&key.0));
    let mut messages = Vec::new();
    let mut off = 0usize;
    let mut counter = *start_counter;

    while off + 4 + 16 <= wire.len() {
        let len_be: [u8; 4] = wire[off..off + 4].try_into().unwrap();
        let enc_len = u32::from_be_bytes(len_be) as usize;
        if off + 4 + enc_len + 16 > wire.len() {
            break; // truncated / not a packet boundary
        }
        let ct_and_tag = &wire[off + 4..off + 4 + enc_len + 16];
        let nonce = aesgcm_nonce(&iv.0, counter as u64);
        let pt = match cipher.decrypt(
            AesNonce::from_slice(&nonce),
            Payload {
                msg: ct_and_tag,
                aad: &len_be,
            },
        ) {
            Ok(pt) => pt,
            Err(_) => {
                if messages.is_empty() {
                    return Err(FnError::Malformed("AES-GCM tag mismatch".into()));
                }
                break;
            }
        };
        if !pt.is_empty() {
            let pad = pt[0] as usize;
            if 1 + pad <= pt.len() {
                let payload = &pt[1..pt.len() - pad];
                if let Some(msg) = SshMessage::read(&mut Reader::init(payload)) {
                    messages.push(msg);
                }
            }
        }
        off += 4 + enc_len + 16;
        counter += 1;
    }

    if messages.is_empty() {
        return Err(FnError::Malformed("no packet decrypted in flight".into()));
    }
    Ok(SshMessageFlight { messages })
}

/// Fold an ENTIRE server flight into one [`AlignedTranscript`] for differential
/// comparison.
///
/// This is the single comparison recipe of the AES-GCM decryption differential
/// (it replaces the per-message decryption recipes + the puffin `alignment_key`
/// bucketing hook). It recovers the server's *whole* transcript, plaintext and
/// encrypted alike, in emission order:
///
///   * `RawSshMessage::Packet` — the pre-NewKeys plaintext packets (KEXINIT, KEX_ECDH_REPLY,
///     NEWKEYS). Parsed directly; carries the negotiation / downgrade signal.
///   * `RawSshMessage::OnWire` — the post-NewKeys AES-256-GCM or AES-128-GCM ciphertext. Every
///     opaque chunk in the flight is concatenated and peeled packet-by-packet from GCM counter 0
///     (which is where the s2c sequence resets at NewKeys), so capture is independent of how the
///     peer batched its socket writes.
///
/// The recovered in-order message list is then folded into the key-aligned map
/// (see [`AlignedTranscript::from_messages`]). Decryption is BEST-EFFORT: the
/// plaintext prefix is always captured even if the key/IV are wrong (e.g. a
/// mutated handshake), and GCM peeling stops at the first packet that fails its
/// tag, keeping whatever decrypted cleanly. Only a completely empty transcript is
/// an error (so the term is skipped by the differential engine).
///
/// Supports AES-256-GCM AND AES-128-GCM: both are offered by `uniformise_put_config`, so either
/// can be negotiated. A 16-byte key is AES-128-GCM. A 32-byte key (the full RFC 4253 §7.2 KDF
/// output the recipes pass) is tried as AES-256-GCM first, then as AES-128-GCM over its first 16
/// bytes; whichever authenticates packet 0 is locked in for the rest of the stream. A packet that
/// decrypts but is malformed (invalid padding, or a payload that does not parse in full) is
/// recorded as an explicit `Raw(0)` marker rather than silently dropped, so the transcript reflects
/// that a packet was present there (see [`malformed_packet_marker`]).
///
/// Epochs: with `key`/`iv` alone (the first key exchange's keys), packets sent after a rekey
/// (epoch >= 1, under re-derived keys) do not decrypt, and the peel stops at the first such packet.
/// `fn_fold_s2c_transcript_epochs` and `fn_fold_c2s_transcript_epochs` go on: after each NEWKEYS of
/// the stream, with the next epoch's keys, derived from the key-exchange secrets of the PUT's
/// claim. The differential uses them whenever the claim carries such secrets. The negotiation /
/// plaintext-prefix signal never depends on decryption.
// A 2-variant cipher built once per fold on a cold path; the ~256-byte size gap between the
// AES-128 and AES-256 states does not warrant boxing here.
#[allow(clippy::large_enum_variant)]
enum GcmStreamCipher {
    Aes128(Aes128Gcm),
    Aes256(Aes256Gcm),
}

impl GcmStreamCipher {
    /// Candidate ciphers for a KDF key whose negotiated algorithm the recipe does not carry. An
    /// AES-256-GCM session uses all 32 bytes; an AES-128-GCM session uses `K1 = key[..16]` (RFC
    /// 4253 §7.2) — and `*_decryption_recipes_aesgcm` always pass the full 32-byte KDF output, so
    /// BOTH must be tried. Order: the full-length key first (16 -> AES-128, 32 -> AES-256), then,
    /// for a 32-byte key, AES-128 over its first 16 bytes. The caller locks onto whichever
    /// authenticates the leading packet. All use a 12-byte nonce.
    fn candidates(key: &[u8]) -> Vec<Self> {
        let mut out = Vec::new();
        match key.len() {
            16 => {
                if let Ok(c) = Aes128Gcm::new_from_slice(key) {
                    out.push(Self::Aes128(c));
                }
            }
            32 => {
                if let Ok(c) = Aes256Gcm::new_from_slice(key) {
                    out.push(Self::Aes256(c));
                }
                if let Ok(c) = Aes128Gcm::new_from_slice(&key[..16]) {
                    out.push(Self::Aes128(c)); // AES-128-GCM over K1 = key[..16]
                }
            }
            _ => {}
        }
        out
    }

    fn decrypt(&self, nonce: &[u8], ct_and_tag: &[u8], aad: &[u8]) -> Option<Vec<u8>> {
        let payload = Payload {
            msg: ct_and_tag,
            aad,
        };
        match self {
            Self::Aes128(c) => c.decrypt(AesNonce::from_slice(nonce), payload).ok(),
            Self::Aes256(c) => c.decrypt(AesNonce::from_slice(nonce), payload).ok(),
        }
    }
}

/// The payload of a decrypted packet, `[padding_length(1)][payload][padding]` (RFC 4253 §6), or
/// `None` if its padding length is invalid: under the required 4 bytes, or past the packet.
fn gcm_packet_payload(pt: &[u8]) -> Option<&[u8]> {
    let pad = usize::from(*pt.first()?);
    if pad < 4 {
        return None;
    }
    pt.get(1..pt.len().checked_sub(pad)?)
}

/// The message `payload` holds, if it parses and is consumed in full. Type 0 is no SSH message:
/// `SshMessage::read` only accepts it to read back the marker of [`malformed_packet_marker`], so a
/// packet that really carries it is malformed too.
fn parse_whole_payload(payload: &[u8]) -> Option<SshMessage> {
    let mut reader = puffin::codec::Reader::init(payload);
    let msg = SshMessage::read(&mut reader)?;
    let is_type_0 = matches!(&msg, SshMessage::Raw(raw) if raw.number == 0);
    (reader.left() == 0 && !is_type_0).then_some(msg)
}

/// The `Raw(0)` transcript entry of a packet that decrypted but is malformed, so that it is
/// neither dropped nor collapsed with a different malformed packet, and still round-trips
/// through `SshMessage::read`. The body is a tag followed by what can be compared:
/// `0x01 || payload` when the padding is valid (without the padding, which is random), and
/// `0x00 || plaintext` when it is not. The tag keeps the two kinds from colliding.
fn malformed_packet_marker(pt: &[u8], payload: Option<&[u8]>) -> SshMessage {
    let (tag, bytes) = match payload {
        Some(payload) => (0x01, payload),
        None => (0x00, pt),
    };
    let mut body = Vec::with_capacity(1 + bytes.len());
    body.push(tag);
    body.extend_from_slice(bytes);
    SshMessage::Raw(RawMessage {
        number: 0,
        body: SshBytes::new(body),
    })
}

pub fn fn_fold_s2c_transcript(
    flight: &RawSshMessageFlight,
    key: &SshBytes,
    iv: &SshBytes,
) -> Result<AlignedTranscript, FnError> {
    fold_transcript_epochs(flight, &[(key.0.clone(), iv.0.clone())])
}

/// [`fn_fold_s2c_transcript`] over every epoch of a server PUT's output, with the keys of each
/// epoch derived from the secrets of its key exchange that `claim` carries (the PUT's last claim,
/// the one `find_claim` resolves to): the first epoch's, then, after each NEWKEYS the PUT sent, the
/// next one's. Nothing comes from the wire, so it also decrypts after the attacker's ECDH key or
/// the key-exchange algorithm was mutated. An error when the claim carries no such secrets (a
/// vendor built with an older instrumentation): [`fn_fold_transcript_first_epoch`] folds the first
/// epoch then. The c2s mirror is [`fn_fold_c2s_transcript_epochs`].
#[allow(clippy::borrowed_box)] // the claim type, see `fn_claim_exchange_hash`
pub fn fn_fold_s2c_transcript_epochs(
    flight: &RawSshMessageFlight,
    claim: &Box<SshClaimInner>,
) -> Result<AlignedTranscript, FnError> {
    let epochs = claim_epochs(claim, b'D', b'B').ok_or_else(no_kex_secrets)?;
    fold_transcript_epochs(flight, &epochs)
}

/// [`fn_fold_s2c_transcript_epochs`] for a client PUT's output (c2s: key `'C'`, IV `'A'`).
#[allow(clippy::borrowed_box)] // the claim type, see `fn_claim_exchange_hash`
pub fn fn_fold_c2s_transcript_epochs(
    flight: &RawSshMessageFlight,
    claim: &Box<SshClaimInner>,
) -> Result<AlignedTranscript, FnError> {
    let epochs = claim_epochs(claim, b'C', b'A').ok_or_else(no_kex_secrets)?;
    fold_transcript_epochs(flight, &epochs)
}

/// [`fn_fold_s2c_transcript`]: the first epoch, with the recipe's keys from the wire, for a PUT
/// whose `claim` carries no key-exchange secrets, and an error otherwise. With the epochs folds,
/// it gives each PUT exactly one transcript: the differential compares the PUTs' transcripts as
/// they come, and two of one PUT would not pair with one of the other.
#[allow(clippy::borrowed_box)] // the claim type, see `fn_claim_exchange_hash`
pub fn fn_fold_transcript_first_epoch(
    flight: &RawSshMessageFlight,
    claim: &Box<SshClaimInner>,
    key: &SshBytes,
    iv: &SshBytes,
) -> Result<AlignedTranscript, FnError> {
    if claim_has_epochs(claim) {
        return Err(FnError::Malformed(
            "the claim carries key-exchange secrets: the epochs fold decrypts".into(),
        ));
    }
    fold_transcript_epochs(flight, &[(key.0.clone(), iv.0.clone())])
}

/// Whether keys derive from `kex`: it has a shared secret, and an exchange hash as long as the
/// output of a key exchange's hash (SHA-256, SHA-384, SHA-512).
fn derivable(kex: &KexSecret) -> bool {
    !kex.shared_secret.is_empty() && matches!(kex.exchange_hash.len(), 32 | 48 | 64)
}

/// Whether `claim` gives the keys of its first epoch at least: what decides between the epochs
/// folds and the first-epoch fold, which therefore never both decrypt, nor both refuse, for a
/// claim. It derives no key (the first-epoch fold runs on every execution).
fn claim_has_epochs(claim: &SshClaimInner) -> bool {
    !claim.session_id.is_empty() && claim.kex_secrets.first().is_some_and(derivable)
}

fn no_kex_secrets() -> FnError {
    FnError::Malformed("claim carries no key-exchange secrets (older instrumentation?)".into())
}

/// RFC 4253 §7.2 key derivation with the hash `D` of the key exchange: `K1 = D(K || H || id ||
/// session_id)`, extended with `Kn = D(K || H || K1 || ... || Kn-1)`, K encoded as an mpint.
fn derive_key_with<D: Digest>(
    shared: &[u8],
    h: &[u8],
    sid: &[u8],
    id: u8,
    needed: usize,
) -> Vec<u8> {
    let k_mpint = to_mpint(shared);
    let mut out = D::new()
        .chain_update(&k_mpint)
        .chain_update(h)
        .chain_update([id])
        .chain_update(sid)
        .finalize()
        .to_vec();
    while out.len() < needed {
        let kn = D::new()
            .chain_update(&k_mpint)
            .chain_update(h)
            .chain_update(&out)
            .finalize()
            .to_vec();
        out.extend_from_slice(&kn);
    }
    out.truncate(needed);
    out
}

/// The key (32 bytes: AES-256-GCM, or AES-128-GCM over its first 16, see
/// `GcmStreamCipher::candidates`) and IV (12 bytes) of the epoch of `kex`, in the direction of the
/// letters `key_id` and `iv_id`. The hash is the key exchange's, the one whose output is as long as
/// H: SHA-256, SHA-384 or SHA-512. `None` when keys do not derive from `kex` ([`derivable`]).
fn epoch_key_iv(kex: &KexSecret, sid: &[u8], key_id: u8, iv_id: u8) -> Option<(Vec<u8>, Vec<u8>)> {
    if !derivable(kex) {
        return None;
    }
    let (h, k) = (kex.exchange_hash.as_slice(), kex.shared_secret.as_slice());
    let derive = |id: u8, needed: usize| match h.len() {
        32 => Some(derive_key_with::<Sha256>(k, h, sid, id, needed)),
        48 => Some(derive_key_with::<Sha384>(k, h, sid, id, needed)),
        64 => Some(derive_key_with::<Sha512>(k, h, sid, id, needed)),
        _ => None,
    };
    Some((derive(key_id, 32)?, derive(iv_id, 12)?))
}

/// The keys of the epochs whose key exchange `claim` carries the secrets of, in order, up to the
/// first it cannot derive keys for; `None` when there is none ([`claim_has_epochs`]).
fn claim_epochs(claim: &SshClaimInner, key_id: u8, iv_id: u8) -> Option<Vec<(Vec<u8>, Vec<u8>)>> {
    if !claim_has_epochs(claim) {
        return None;
    }
    let epochs: Vec<_> = claim
        .kex_secrets
        .iter()
        .map_while(|kex| epoch_key_iv(kex, &claim.session_id, key_id, iv_id))
        .collect();
    (!epochs.is_empty()).then_some(epochs)
}

/// The transcript of a PUT's outbound stream: its plaintext packets, then its encrypted packets,
/// peeled from the start of the stream, epoch by epoch. `epochs` holds the key and IV of each, in
/// order. After a NEWKEYS of the stream (the PUT switched its keys), the next packet is decrypted
/// with the next epoch's keys, from counter 0, and the cipher (AES-256-GCM or AES-128-GCM) is
/// chosen anew, since a rekey may negotiate another one. Without a next epoch, the peel goes on
/// with the same keys, which stop at the first packet they do not authenticate.
fn fold_transcript_epochs(
    flight: &RawSshMessageFlight,
    epochs: &[(Vec<u8>, Vec<u8>)],
) -> Result<AlignedTranscript, FnError> {
    let mut messages: Vec<SshMessage> = Vec::new();
    let mut wire: Vec<u8> = Vec::new();
    for m in &flight.messages {
        match m {
            // Pre-NewKeys plaintext packet: parse directly (key-independent).
            RawSshMessage::Packet(bp) => {
                if let Ok(msg) = SshMessage::try_from(bp) {
                    messages.push(msg);
                }
            }
            // Post-NewKeys ciphertext: accumulate for one GCM peel below.
            RawSshMessage::OnWire(od) => wire.extend_from_slice(&od.0),
            RawSshMessage::Banner(_) => {}
        }
    }

    // Peel the encrypted stream from counter 0, best-effort (AES-256-GCM or AES-128-GCM; see the
    // doc comment). A wrong key/IV or a truncated packet stops the peel; the plaintext prefix
    // already gathered above is kept, so the negotiation signal never depends on decryption. A
    // packet that decrypts but is malformed is recorded as a `Raw(0)` marker, not dropped.
    let mut epoch = 0usize;
    let mut off = 0usize;
    let mut counter = 0u64;
    // The negotiated cipher is unknown until the first packet of an epoch authenticates;
    // `selected` locks onto the candidate index that works and reuses it for the rest of the epoch.
    let mut selected: Option<usize> = None;
    let mut candidates = epochs
        .first()
        .map_or_else(Vec::new, |(key, _)| GcmStreamCipher::candidates(key));
    while !wire.is_empty() && off + 4 + 16 <= wire.len() {
        let Some((_, iv)) = epochs.get(epoch) else {
            break;
        };
        if iv.len() != 12 || candidates.is_empty() {
            break;
        }
        let len_be: [u8; 4] = wire[off..off + 4].try_into().unwrap();
        let enc_len = u32::from_be_bytes(len_be) as usize;
        if off + 4 + enc_len + 16 > wire.len() {
            break; // truncated / not a packet boundary
        }
        let ct_and_tag = &wire[off + 4..off + 4 + enc_len + 16];
        let nonce = aesgcm_nonce(iv, counter);
        let decrypted = match selected {
            Some(i) => candidates[i].decrypt(&nonce, ct_and_tag, &len_be),
            None => {
                let mut found = None;
                for (i, cand) in candidates.iter().enumerate() {
                    if let Some(pt) = cand.decrypt(&nonce, ct_and_tag, &len_be) {
                        selected = Some(i);
                        found = Some(pt);
                        break;
                    }
                }
                found
            }
        };
        // Authentication/tag failure (no candidate on the first packet of the epoch, or the
        // locked-in cipher afterwards): the stream is desynced, stop peeling.
        let Some(pt) = decrypted else { break };
        let payload = gcm_packet_payload(&pt);
        let msg = payload
            .and_then(parse_whole_payload)
            .unwrap_or_else(|| malformed_packet_marker(&pt, payload));
        let switches_keys = matches!(msg, SshMessage::NewKeys) && epoch + 1 < epochs.len();
        messages.push(msg);
        off += 4 + enc_len + 16;
        counter += 1;
        if switches_keys {
            epoch += 1;
            counter = 0;
            selected = None;
            candidates = GcmStreamCipher::candidates(&epochs[epoch].0);
        }
    }

    if messages.is_empty() {
        return Err(FnError::Malformed("empty s2c transcript".into()));
    }
    Ok(AlignedTranscript::from_messages(messages))
}

/// Extract the channel number the SERVER assigned, from its (decrypted)
/// CHANNEL_OPEN_CONFIRMATION `sender_channel`, so a client can address subsequent
/// connection-protocol messages to the channel THIS server actually owns.
///
/// libssh and wolfSSH pick different channel numbers (e.g. 43 vs 0), so a seed
/// that hard-codes `recipient_channel = 0` is only routed correctly by the stack
/// that happened to pick 0 — the other silently drops the traffic. Evaluated
/// per-PUT in the differential (the term resolves against each PUT's own s2c
/// output), this yields each stack's real channel number, so the SAME trace
/// routes to libssh's channel on the libssh run and wolfSSH's on the wolfSSH run.
/// Decrypts with the s2c key/iv via the same peel as `fn_fold_s2c_transcript`.
pub fn fn_s2c_confirmation_sender_channel(
    flight: &RawSshMessageFlight,
    key: &SshBytes,
    iv: &SshBytes,
) -> Result<ChannelId, FnError> {
    let transcript = fn_fold_s2c_transcript(flight, key, iv)?;
    transcript
        .by_key
        .values()
        .find_map(|m| match m {
            SshMessage::ChannelOpenConfirmation(c) => Some(ChannelId::new(c.sender_channel)),
            _ => None,
        })
        .ok_or_else(|| {
            FnError::Malformed("no CHANNEL_OPEN_CONFIRMATION in decrypted s2c flight".into())
        })
}

/// Decrypt a whole AES-256-GCM flight (the same peel as `fn_fold_s2c_transcript`,
/// direction-agnostic) and return its `ordinal`-th message of type `msg_number`.
/// This lets a seed build its NEXT message from what the peer actually said after
/// the key exchange (a real round-trip dependency): e.g. derive the post-rekey keys
/// from the server's second KEX_ECDH_REPLY, or answer a client's CHANNEL_OPEN on the
/// channel number it chose. Channel-scoped messages are looked up on the first
/// channel the transcript saw; non-channel messages on channel 0.
pub fn fn_decrypted_message(
    flight: &RawSshMessageFlight,
    key: &SshBytes,
    iv: &SshBytes,
    msg_number: &SshMsgNumber,
    ordinal: &SshMsgOrdinal,
) -> Result<SshMessage, FnError> {
    let transcript = fn_fold_s2c_transcript(flight, key, iv)?;
    transcript
        .by_key
        .iter()
        .find(|(k, _)| k.msg_number == msg_number.0 && k.ordinal == ordinal.0)
        .map(|(_, m)| m.clone())
        .ok_or_else(|| {
            FnError::Malformed(format!(
                "no message {} (ordinal {}) in the decrypted flight",
                msg_number.0, ordinal.0
            ))
        })
}

// ── AES-256-CTR + HMAC-SHA2-256 (RFC 4253 §6, Encrypt-and-MAC) ────────────────
//
// The classic non-AEAD SSH suite, supported by both libssh and wolfSSH. Unlike
// the AEAD ciphers, this exercises the separate-cipher + separate-MAC code path:
//   * AES-256-CTR over the WHOLE cleartext packet (the 4-byte length field is encrypted too), with
//     a 128-bit big-endian counter that starts at the IV and increments per 16-byte block,
//     continuously across packets.
//   * HMAC-SHA-256 computed over (uint32 sequence_number || cleartext packet), appended after the
//     ciphertext (Encrypt-and-MAC).
//
// Key material (RFC 4253 §7.2): IV id 'A'/'B' (16 B), enc key 'C'/'D' (32 B),
// integrity/MAC key 'E'/'F' (32 B).

use aes::Aes256;
use hmac::{Hmac, Mac};
// AES-CTR uses the same `cipher` crate traits (KeyIvInit / StreamCipher /
// StreamCipherSeek) that the ChaCha20 section imports below from
// `chacha20::cipher`; they are re-exports of the same crate, so we reuse them
// rather than importing aliases (which would make the trait methods ambiguous).

type Aes256Ctr = ctr::Ctr128BE<Aes256>;
type HmacSha256 = Hmac<Sha256>;

/// Client-to-server AES-CTR encryption key (id `'C'`, 32 bytes).
pub fn fn_derive_ctr_key_c2s(
    s: &SharedSecret,
    h: &ExchangeHash,
    sid: &SessionId,
) -> Result<SshBytes, FnError> {
    Ok(derive_key(&s.0, &h.0, &sid.0, b'C', 32))
}
/// Server-to-client AES-CTR encryption key (id `'D'`, 32 bytes).
pub fn fn_derive_ctr_key_s2c(
    s: &SharedSecret,
    h: &ExchangeHash,
    sid: &SessionId,
) -> Result<SshBytes, FnError> {
    Ok(derive_key(&s.0, &h.0, &sid.0, b'D', 32))
}
/// Client-to-server AES-CTR initial counter / IV (id `'A'`, 16 bytes).
pub fn fn_derive_ctr_iv_c2s(
    s: &SharedSecret,
    h: &ExchangeHash,
    sid: &SessionId,
) -> Result<SshBytes, FnError> {
    Ok(derive_key(&s.0, &h.0, &sid.0, b'A', 16))
}
/// Server-to-client AES-CTR initial counter / IV (id `'B'`, 16 bytes).
pub fn fn_derive_ctr_iv_s2c(
    s: &SharedSecret,
    h: &ExchangeHash,
    sid: &SessionId,
) -> Result<SshBytes, FnError> {
    Ok(derive_key(&s.0, &h.0, &sid.0, b'B', 16))
}
/// Client-to-server HMAC integrity key (id `'E'`, 32 bytes for hmac-sha2-256).
pub fn fn_derive_mac_key_c2s(
    s: &SharedSecret,
    h: &ExchangeHash,
    sid: &SessionId,
) -> Result<SshBytes, FnError> {
    Ok(derive_key(&s.0, &h.0, &sid.0, b'E', 32))
}
/// Server-to-client HMAC integrity key (id `'F'`, 32 bytes for hmac-sha2-256).
pub fn fn_derive_mac_key_s2c(
    s: &SharedSecret,
    h: &ExchangeHash,
    sid: &SessionId,
) -> Result<SshBytes, FnError> {
    Ok(derive_key(&s.0, &h.0, &sid.0, b'F', 32))
}

/// Encrypt one SSH message as an aes256-ctr + hmac-sha2-256 binary packet.
/// `block_offset` = number of 16-byte cipher blocks already consumed on this
/// direction since NewKeys (0 for the first encrypted packet); `seqno` = the
/// packet's SSH sequence number (counts every packet since the start, so the
/// first post-NewKeys packet is usually 3). Returns `RawSshMessage::OnWire`.
pub fn fn_encrypt_packet_ctr(
    msg: &SshMessage,
    enc_key: &SshBytes,
    iv: &SshBytes,
    mac_key: &SshBytes,
    block_offset: &u32,
    seqno: &u32,
) -> Result<RawSshMessage, FnError> {
    if enc_key.0.len() != 32 {
        return Err(FnError::Malformed("AES-CTR key must be 32 bytes".into()));
    }
    if iv.0.len() != 16 {
        return Err(FnError::Malformed("AES-CTR IV must be 16 bytes".into()));
    }

    let plaintext = msg.get_encoding();
    // (length_field(4) + padlen(1) + payload + pad) % 16 == 0, pad >= 4
    let block = 16usize;
    let unpadded = 4 + 1 + plaintext.len();
    let mut pad = block - (unpadded % block);
    if pad < 4 {
        pad += block;
    }
    let packet_len = 1 + plaintext.len() + pad; // value of the length field

    let mut clear = Vec::with_capacity(4 + packet_len);
    clear.extend_from_slice(&(packet_len as u32).to_be_bytes());
    clear.push(pad as u8);
    clear.extend_from_slice(&plaintext);
    clear.resize(4 + packet_len, 0u8);

    // AES-256-CTR over the whole cleartext, starting at the right block.
    let mut ct = clear.clone();
    let mut cipher = Aes256Ctr::new_from_slices(&enc_key.0, &iv.0)
        .map_err(|_| FnError::Malformed("AES-CTR init failed".into()))?;
    cipher.seek((*block_offset as u64) * block as u64);
    cipher.apply_keystream(&mut ct);

    // HMAC-SHA-256(mac_key, seqno || cleartext) appended after the ciphertext.
    let mut mac = <HmacSha256 as Mac>::new_from_slice(&mac_key.0)
        .map_err(|_| FnError::Malformed("HMAC key error".into()))?;
    mac.update(&seqno.to_be_bytes());
    mac.update(&clear);
    let tag = mac.finalize().into_bytes();

    let mut out = ct;
    out.extend_from_slice(&tag);
    Ok(RawSshMessage::OnWire(OnWireData(out)))
}

/// Decrypt an aes256-ctr + hmac-sha2-256 packet back into an `SshMessage`,
/// verifying the HMAC. Inverse of `fn_encrypt_packet_ctr`.
pub fn fn_decrypt_packet_ctr(
    data: &OnWireData,
    enc_key: &SshBytes,
    iv: &SshBytes,
    mac_key: &SshBytes,
    block_offset: &u32,
    seqno: &u32,
) -> Result<SshMessage, FnError> {
    use puffin::codec::Reader;

    if enc_key.0.len() != 32 || iv.0.len() != 16 {
        return Err(FnError::Malformed("AES-CTR key/IV size".into()));
    }
    let wire = &data.0;
    let mac_len = 32usize;
    if wire.len() < 16 + mac_len {
        return Err(FnError::Malformed("packet too short".into()));
    }
    let ct = &wire[..wire.len() - mac_len];
    let tag = &wire[wire.len() - mac_len..];
    if ct.len() % 16 != 0 {
        return Err(FnError::Malformed("ciphertext not block-aligned".into()));
    }

    let mut clear = ct.to_vec();
    let mut cipher = Aes256Ctr::new_from_slices(&enc_key.0, &iv.0)
        .map_err(|_| FnError::Malformed("AES-CTR init failed".into()))?;
    cipher.seek((*block_offset as u64) * 16u64);
    cipher.apply_keystream(&mut clear);

    // Verify HMAC over seqno || cleartext.
    let mut mac = <HmacSha256 as Mac>::new_from_slice(&mac_key.0)
        .map_err(|_| FnError::Malformed("HMAC key error".into()))?;
    mac.update(&seqno.to_be_bytes());
    mac.update(&clear);
    mac.verify_slice(tag)
        .map_err(|_| FnError::Malformed("HMAC verification failed".into()))?;

    let packet_len = u32::from_be_bytes(clear[0..4].try_into().unwrap()) as usize;
    if 4 + packet_len > clear.len() || packet_len < 2 {
        return Err(FnError::Malformed("invalid packet length".into()));
    }
    let pad = clear[4] as usize;
    if 1 + pad > packet_len {
        return Err(FnError::Malformed("invalid padding".into()));
    }
    let payload = &clear[5..4 + packet_len - pad];
    let mut reader = Reader::init(payload);
    SshMessage::read(&mut reader)
        .ok_or_else(|| FnError::Malformed("failed to parse decrypted SshMessage".into()))
}

// ── ChaCha20-Poly1305@openssh.com packet encryption ──────────────────────────
//
// Two 32-byte keys (per PROTOCOL.chacha20poly1305 from OpenSSH):
//   k2 = key[0..32]  — body key (encryption + MAC key generation)
//   k1 = key[32..64] — length key (encrypts the 4-byte packet_length field)
//
// Nonce: 8-byte big-endian sequence number (libssh uses CHACHA_NONCELEN=8).
// libssh's chacha20 uses an 8-byte nonce and an 8-byte counter.
// x25519-dalek's chacha20 crate uses a 12-byte nonce (RFC 8439); we construct
// the OpenSSH variant by using the legacy 64-bit nonce interface.

use chacha20::cipher::{KeyIvInit, StreamCipher, StreamCipherSeek};
use chacha20::{ChaCha20Legacy, LegacyNonce}; // 64-bit nonce, matching OpenSSH

/// Encrypt one SSH message as a complete ChaCha20-Poly1305 binary packet.
/// Returns `RawSshMessage::OnWire` with the full encrypted packet bytes.
pub fn fn_encrypt_packet(
    msg: &SshMessage,
    key: &SshBytes,
    seqno: &u32,
) -> Result<RawSshMessage, FnError> {
    if key.0.len() != 64 {
        return Err(FnError::Malformed("encryption key must be 64 bytes".into()));
    }

    let plaintext = msg.get_encoding(); // type byte + fields, no framing

    // Compute padding: (1 + payload_len + pad) % 8 == 0, pad >= 4
    let block = 8usize;
    let unpadded = 1 + plaintext.len();
    let mut pad = block - (unpadded % block);
    if pad < 4 {
        pad += block;
    }
    let packet_len = 1 + plaintext.len() + pad; // excludes the 4-byte length field

    // Build plaintext body: [pad_len: u8][payload][zero padding]
    let mut body = Vec::with_capacity(packet_len);
    body.push(pad as u8);
    body.extend_from_slice(&plaintext);
    body.resize(packet_len, 0u8);

    // Keys
    let k2 = chacha20::Key::from_slice(&key.0[0..32]);
    let k1 = chacha20::Key::from_slice(&key.0[32..64]);

    // Nonce: 8-byte big-endian seqno
    let nonce_bytes: [u8; 8] = (*seqno as u64).to_be_bytes();
    let nonce = LegacyNonce::from_slice(&nonce_bytes);

    // Step 1: generate 32-byte Poly1305 key from k2, counter=0
    let mut cipher_k2 = ChaCha20Legacy::new(k2, nonce);
    let mut poly_key = [0u8; 32];
    cipher_k2.apply_keystream(&mut poly_key);

    // Step 2: encrypt the 4-byte packet_length with k1, counter=0
    let mut cipher_k1 = ChaCha20Legacy::new(k1, nonce);
    let mut enc_len = (packet_len as u32).to_be_bytes();
    cipher_k1.apply_keystream(&mut enc_len);

    // Step 3: encrypt body with k2 starting at counter=1 (byte offset 64).
    // OpenSSH reserves block 0 of k2 for the Poly1305 key and encrypts the
    // payload from block 1 onward.
    let mut enc_body = body;
    cipher_k2.seek(64u64);
    cipher_k2.apply_keystream(&mut enc_body);

    // Step 4: Poly1305 MAC over [enc_len || enc_body]
    use poly1305::universal_hash::KeyInit;
    use poly1305::{Key as Poly1305Key, Poly1305};
    let poly = Poly1305::new(Poly1305Key::from_slice(&poly_key));
    let mut mac_input = Vec::with_capacity(4 + enc_body.len());
    mac_input.extend_from_slice(&enc_len);
    mac_input.extend_from_slice(&enc_body);
    let tag = poly.compute_unpadded(&mac_input);

    // Assemble output
    let mut out = Vec::with_capacity(4 + enc_body.len() + 16);
    out.extend_from_slice(&enc_len);
    out.extend_from_slice(&enc_body);
    out.extend_from_slice(&tag);

    Ok(RawSshMessage::OnWire(OnWireData(out)))
}

/// Decrypt a ChaCha20-Poly1305@openssh packet (the inverse of
/// `fn_encrypt_packet`) and parse the plaintext payload back into an
/// `SshMessage`.
///
/// Used by differential fuzzing's `terms_to_eval`: a PUT's encrypted
/// record-layer output is opaque `OnWire` bytes, so to compare two PUTs
/// structurally we decrypt with the derived key + sequence number and parse
/// the cleartext into a typed `SshMessage`.
///
/// `data` is the raw on-wire packet: `[enc_len(4)][enc_body(packet_len)][tag(16)]`.
pub fn fn_decrypt_packet(
    data: &OnWireData,
    key: &SshBytes,
    seqno: &u32,
) -> Result<SshMessage, FnError> {
    use puffin::codec::Reader;

    if key.0.len() != 64 {
        return Err(FnError::Malformed("decryption key must be 64 bytes".into()));
    }
    let wire = &data.0;
    if wire.len() < 4 + 16 {
        return Err(FnError::Malformed("packet too short to decrypt".into()));
    }

    let k2 = chacha20::Key::from_slice(&key.0[0..32]);
    let k1 = chacha20::Key::from_slice(&key.0[32..64]);

    let nonce_bytes: [u8; 8] = (*seqno as u64).to_be_bytes();
    let nonce = LegacyNonce::from_slice(&nonce_bytes);

    // Step 1: regenerate the Poly1305 key from k2 at counter 0.
    let mut cipher_k2 = ChaCha20Legacy::new(k2, nonce);
    let mut poly_key = [0u8; 32];
    cipher_k2.apply_keystream(&mut poly_key);

    // Step 2: decrypt the 4-byte length field with k1 at counter 0.
    let mut cipher_k1 = ChaCha20Legacy::new(k1, nonce);
    let mut len_buf = [0u8; 4];
    len_buf.copy_from_slice(&wire[0..4]);
    cipher_k1.apply_keystream(&mut len_buf);
    let packet_len = u32::from_be_bytes(len_buf) as usize;

    // Bounds: wire must hold enc_len(4) + enc_body(packet_len) + tag(16).
    if wire.len() < 4 + packet_len + 16 {
        return Err(FnError::Malformed(
            "declared packet length exceeds available bytes".into(),
        ));
    }
    let enc_body = &wire[4..4 + packet_len];
    let tag_bytes = &wire[4 + packet_len..4 + packet_len + 16];

    // Step 3: verify the Poly1305 tag over [enc_len || enc_body].
    use poly1305::universal_hash::KeyInit;
    use poly1305::{Key as Poly1305Key, Poly1305};
    let poly = Poly1305::new(Poly1305Key::from_slice(&poly_key));
    let mut mac_input = Vec::with_capacity(4 + packet_len);
    mac_input.extend_from_slice(&wire[0..4]);
    mac_input.extend_from_slice(enc_body);
    let expected = poly.compute_unpadded(&mac_input);
    if expected.as_slice() != tag_bytes {
        return Err(FnError::Malformed("Poly1305 tag mismatch".into()));
    }

    // Step 4: decrypt the body with k2 at counter 1 (byte offset 64).
    let mut body = enc_body.to_vec();
    cipher_k2.seek(64u64);
    cipher_k2.apply_keystream(&mut body);

    // body = [pad_len: u8][payload][padding]; strip framing and parse payload.
    if body.is_empty() {
        return Err(FnError::Malformed("empty decrypted body".into()));
    }
    let pad_len = body[0] as usize;
    if 1 + pad_len > body.len() {
        return Err(FnError::Malformed("invalid padding length".into()));
    }
    let payload = &body[1..body.len() - pad_len];

    let mut reader = Reader::init(payload);
    SshMessage::read(&mut reader)
        .ok_or_else(|| FnError::Malformed("failed to parse decrypted SshMessage".into()))
}

// ── Server-attacker helpers ───────────────────────────────────────────────────

/// hostHonest: the server PUTs' host key in OpenSSH format (the harnesses embed the same key).
const HOST_HONEST_KEY_OPENSSH: &str = "-----BEGIN OPENSSH PRIVATE KEY-----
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
-----END OPENSSH PRIVATE KEY-----";

// ── Client identity keys ─────────────────────────────────────────────────────
//
// The users' keys (hunt/PLAN-2026-12-01-ONE-IDENTITY-MODEL.md), each its own RSA-3072 keypair. The
// harness allow-list (both PUTs) grants keyHonest to userHonest and the attacker's authorized key
// to userAttackerAuthorized; the key of userAttackerUnauthorized is deliberately NOT authorized, so
// presenting it is the "unauthorized key" attack. Mutations that swap a username, a pubkey blob,
// and/or a signature across identities are the credential-confusion / impersonation surface.

/// The key of userAttackerUnauthorized (RSA-3072).

const KEY_ATTACKER_UNAUTHORIZED_OPENSSH: &str = "-----BEGIN OPENSSH PRIVATE KEY-----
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
-----END OPENSSH PRIVATE KEY-----";

/// hostAttackerTrusted (RSA-3072): the attacker's host key that a client facing the fuzzer trusts.
/// The server-attacker seeds sign their KEX replies with it; a client trusting hostHonest must
/// refuse it.
const HOST_ATTACKER_TRUSTED_KEY_OPENSSH: &str = "-----BEGIN OPENSSH PRIVATE KEY-----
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
-----END OPENSSH PRIVATE KEY-----";

/// hostAttackerUntrusted (RSA-3072, generated 2026-12-01): a host key the attacker holds and no
/// client trusts (hunt/PLAN-2026-12-01-ONE-IDENTITY-MODEL.md).
const HOST_ATTACKER_UNTRUSTED_KEY_OPENSSH: &str = "-----BEGIN OPENSSH PRIVATE KEY-----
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
75MDkFuCYUozsAAAAAAQID
-----END OPENSSH PRIVATE KEY-----
";

/// keyHonest: userHonest's own key (RSA-3072), separate from hostHonest, so that a signature by the
/// host key can only come from the host. Authorized for userHonest.
const KEY_HONEST_OPENSSH: &str = "-----BEGIN OPENSSH PRIVATE KEY-----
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
-----END OPENSSH PRIVATE KEY-----";

/// The key of userAttackerAuthorized (RSA-3072): the attacker's own authorized account (it makes
/// the rogue-session class expressible).
const KEY_ATTACKER_AUTHORIZED_OPENSSH: &str = "-----BEGIN OPENSSH PRIVATE KEY-----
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
-----END OPENSSH PRIVATE KEY-----";

/// An embedded private key, parsed once: every signature and public-key blob of a trace needs
/// one, and parsing the PEM and rebuilding the RSA key are the slowest part of those recipes.
struct EmbeddedKey {
    pem: &'static str,
    label: &'static str,
    parsed: OnceLock<ssh_key::PrivateKey>,
    rsa: OnceLock<rsa::RsaPrivateKey>,
}

impl EmbeddedKey {
    const fn new(pem: &'static str, label: &'static str) -> Self {
        Self {
            pem,
            label,
            parsed: OnceLock::new(),
            rsa: OnceLock::new(),
        }
    }

    fn parsed(&self) -> Result<&ssh_key::PrivateKey, FnError> {
        if let Some(key) = self.parsed.get() {
            return Ok(key);
        }
        let key = ssh_key::PrivateKey::from_openssh(self.pem)
            .map_err(|e| FnError::Malformed(format!("failed to parse {} key: {e}", self.label)))?;
        Ok(self.parsed.get_or_init(|| key))
    }

    /// The key for the `rsa` crate, built from the raw mpint components (`BigUint` tolerates
    /// their leading zero bytes).
    fn rsa(&self) -> Result<&rsa::RsaPrivateKey, FnError> {
        use rsa::{BigUint, RsaPrivateKey};

        if let Some(key) = self.rsa.get() {
            return Ok(key);
        }
        let ssh_key::private::KeypairData::Rsa(keypair) = self.parsed()?.key_data() else {
            return Err(FnError::Malformed(format!("{} key is not RSA", self.label)));
        };
        let n = BigUint::from_bytes_be(keypair.public.n.as_bytes());
        let e = BigUint::from_bytes_be(keypair.public.e.as_bytes());
        let d = BigUint::from_bytes_be(keypair.private.d.as_bytes());
        let p = BigUint::from_bytes_be(keypair.private.p.as_bytes());
        let q = BigUint::from_bytes_be(keypair.private.q.as_bytes());
        let key = RsaPrivateKey::from_components(n, e, d, vec![p, q])
            .map_err(|e| FnError::Malformed(format!("RSA key conversion failed: {e}")))?;
        Ok(self.rsa.get_or_init(|| key))
    }
}

// The identities' keys (hunt/PLAN-2026-12-01-ONE-IDENTITY-MODEL.md). The honest ones' private
// halves are the PUTs' (the server harnesses embed hostHonest; the honest client logs in by
// password): no symbol of the signature uses them, only tests building honest wire logs.
static HOST_HONEST_KEY: EmbeddedKey = EmbeddedKey::new(HOST_HONEST_KEY_OPENSSH, "hostHonest");
static HOST_ATTACKER_TRUSTED_KEY: EmbeddedKey =
    EmbeddedKey::new(HOST_ATTACKER_TRUSTED_KEY_OPENSSH, "hostAttackerTrusted");
static HOST_ATTACKER_UNTRUSTED_KEY: EmbeddedKey =
    EmbeddedKey::new(HOST_ATTACKER_UNTRUSTED_KEY_OPENSSH, "hostAttackerUntrusted");
static KEY_HONEST: EmbeddedKey = EmbeddedKey::new(KEY_HONEST_OPENSSH, "keyHonest");
static KEY_ATTACKER_AUTHORIZED: EmbeddedKey =
    EmbeddedKey::new(KEY_ATTACKER_AUTHORIZED_OPENSSH, "keyAttackerAuthorized");
static KEY_ATTACKER_UNAUTHORIZED: EmbeddedKey =
    EmbeddedKey::new(KEY_ATTACKER_UNAUTHORIZED_OPENSSH, "keyAttackerUnauthorized");

/// hostHonest's public key as a `SshPublicKey` (for use in `fn_kex_ecdh_reply`).
pub fn fn_host_honest_pubkey() -> Result<SshPublicKey, FnError> {
    host_pubkey(&HOST_HONEST_KEY)
}

/// hostAttackerTrusted's public key as a `SshPublicKey`.
pub fn fn_host_attacker_trusted_pubkey() -> Result<SshPublicKey, FnError> {
    host_pubkey(&HOST_ATTACKER_TRUSTED_KEY)
}

/// hostAttackerUntrusted's public key as a `SshPublicKey`.
pub fn fn_host_attacker_untrusted_pubkey() -> Result<SshPublicKey, FnError> {
    host_pubkey(&HOST_ATTACKER_UNTRUSTED_KEY)
}

fn host_pubkey(embedded: &EmbeddedKey) -> Result<SshPublicKey, FnError> {
    let key = embedded.parsed()?;
    // Encode using ssh-key's wire format then parse into our SshPublicKey
    let pubkey = key.public_key();
    let wire = pubkey
        .to_bytes()
        .map_err(|e| FnError::Malformed(format!("pubkey encoding failed: {e}")))?;

    // ssh-key's to_bytes() returns the key blob WITHOUT an outer length prefix:
    //   wire = [string algo]["ssh-rsa"][mpint e][mpint n]
    // Parse into SshPublicKey { algorithm, key_data = raw [e][n] }.
    use puffin::codec::Reader;
    let mut r = Reader::init(&wire);
    let algorithm = SshBytes::read(&mut r).ok_or_else(|| FnError::Malformed("bad algo".into()))?;
    let key_data = SshBytes::new(r.rest().to_vec());

    Ok(SshPublicKey {
        algorithm,
        key_data,
    })
}

/// hostHonest's public key as raw outer-SSH-string bytes, for the K_S position of the exchange
/// hash.
pub fn fn_host_honest_pubkey_bytes() -> Result<SshBytes, FnError> {
    host_pubkey_bytes(&HOST_HONEST_KEY)
}

/// hostAttackerTrusted's K_S (the outer SSH string).
pub fn fn_host_attacker_trusted_pubkey_bytes() -> Result<SshBytes, FnError> {
    host_pubkey_bytes(&HOST_ATTACKER_TRUSTED_KEY)
}

/// hostAttackerUntrusted's K_S (the outer SSH string).
pub fn fn_host_attacker_untrusted_pubkey_bytes() -> Result<SshBytes, FnError> {
    host_pubkey_bytes(&HOST_ATTACKER_UNTRUSTED_KEY)
}

fn host_pubkey_bytes(embedded: &EmbeddedKey) -> Result<SshBytes, FnError> {
    let key = embedded.parsed()?;
    let wire = key
        .public_key()
        .to_bytes()
        .map_err(|e| FnError::Malformed(format!("pubkey encoding failed: {e}")))?;
    // K_S in the exchange hash is the full outer SSH string: [u32 len][blob].
    // ssh-key's to_bytes() omits the outer length, so we prepend it here to
    // match what SshPublicKey::encode produces when we send the KexEcdhReply.
    let mut out = Vec::with_capacity(4 + wire.len());
    out.extend_from_slice(&(wire.len() as u32).to_be_bytes());
    out.extend_from_slice(&wire);
    Ok(SshBytes::new(out))
}

/// Sign the exchange hash with hostHonest (rsa-sha2-256), as the honest server does: for tests that
/// build honest wire logs only. Not a symbol: the attacker does not hold hostHonest.
/// Returns the raw PKCS#1v1.5 signature bytes (without algorithm wrapper).
pub fn sign_exchange_hash_honest(h: &ExchangeHash) -> Result<SshBytes, FnError> {
    sign_exchange_hash_with(&HOST_HONEST_KEY, h)
}

/// Sign the exchange hash with hostAttackerTrusted (rsa-sha2-256).
pub fn fn_sign_exchange_hash_attacker_trusted(h: &ExchangeHash) -> Result<SshBytes, FnError> {
    sign_exchange_hash_with(&HOST_ATTACKER_TRUSTED_KEY, h)
}

/// Sign the exchange hash with hostAttackerUntrusted (rsa-sha2-256).
pub fn fn_sign_exchange_hash_attacker_untrusted(h: &ExchangeHash) -> Result<SshBytes, FnError> {
    sign_exchange_hash_with(&HOST_ATTACKER_UNTRUSTED_KEY, h)
}

fn sign_exchange_hash_with(key: &EmbeddedKey, h: &ExchangeHash) -> Result<SshBytes, FnError> {
    use rsa::pkcs1v15::SigningKey;
    use rsa::signature::{SignatureEncoding, Signer};
    use sha2::Sha256;

    // rsa-sha2-256 = RSASSA-PKCS1-v1_5 over SHA-256.
    let signing_key = SigningKey::<Sha256>::new(key.rsa()?.clone());
    let signature = signing_key
        .try_sign(h.0.as_slice())
        .map_err(|e| FnError::Malformed(format!("signing failed: {e}")))?;

    Ok(SshBytes::new(signature.to_bytes().to_vec()))
}

/// Build a `SshSignature` with algorithm `"rsa-sha2-256"` and the given signature bytes.
pub fn fn_rsa_sha2_256_signature(sig_data: &SshBytes) -> Result<SshSignature, FnError> {
    Ok(SshSignature {
        algorithm: SshBytes::new(b"rsa-sha2-256".to_vec()),
        signature_data: sig_data.clone(),
    })
}

/// Encode a private key's public half as the publickey blob carried in a
/// USERAUTH_REQUEST (`["ssh-rsa"][mpint e][mpint n]`, no outer length prefix).
fn pubkey_blob_of(key: &ssh_key::PrivateKey) -> Result<SshBytes, FnError> {
    // ssh-key's to_bytes() returns the inner blob without an outer length prefix,
    // which is exactly the publickey-blob format used in USERAUTH_REQUEST.
    let wire = key
        .public_key()
        .to_bytes()
        .map_err(|e| FnError::Malformed(format!("pubkey encoding failed: {e}")))?;
    Ok(SshBytes::new(wire))
}

/// Sign a publickey USERAUTH_REQUEST with the given RSA private key. Produces the
/// raw RSASSA-PKCS1-v1_5 signature over the RFC 4252 §7 blob:
///   string session id, byte 50, string user, string service, string "publickey",
///   boolean TRUE, string `algorithm`, string public-key blob.
///
/// `algorithm` also selects the hash (RFC 8332 §3): SHA-512 for `rsa-sha2-512`, SHA-256
/// otherwise. So the signature is valid for `rsa-sha2-256` and `rsa-sha2-512`, and any other
/// name yields one a verifier must reject.
fn sign_userauth_with(
    key: &EmbeddedKey,
    algorithm: &AlgoName,
    session_id: &SessionId,
    user: &Username,
    service: &ServiceName,
    pubkey_blob: &SshPublicKeyBlob,
) -> Result<SshBytes, FnError> {
    sign_userauth_data(key, algorithm, session_id, user, service, pubkey_blob, None)
}

/// The RFC 4252 §7 signature of a publickey request, or with `host_key` (K_S, already an SSH
/// string) of a host-bound one (OpenSSH `PROTOCOL` §2.5), whose signed data ends with it.
fn sign_userauth_data(
    key: &EmbeddedKey,
    algorithm: &AlgoName,
    session_id: &SessionId,
    user: &Username,
    service: &ServiceName,
    pubkey_blob: &SshPublicKeyBlob,
    host_key: Option<&[u8]>,
) -> Result<SshBytes, FnError> {
    use rsa::pkcs1v15::SigningKey;
    use rsa::signature::{SignatureEncoding, Signer};
    use sha2::{Sha256, Sha512};

    let mut data = Vec::new();
    push_ssh_string(&mut data, &session_id.0);
    data.push(50u8); // SSH_MSG_USERAUTH_REQUEST
    push_ssh_string(&mut data, &user.0);
    push_ssh_string(&mut data, &service.0);
    push_ssh_string(
        &mut data,
        if host_key.is_some() {
            b"publickey-hostbound-v00@openssh.com".as_slice()
        } else {
            b"publickey"
        },
    );
    data.push(0x01); // has-signature = TRUE
    push_ssh_string(&mut data, &algorithm.0);
    push_ssh_string(&mut data, &pubkey_blob.0);
    data.extend_from_slice(host_key.unwrap_or_default());

    let priv_key = key.rsa()?.clone();
    let signature = if algorithm.0 == b"rsa-sha2-512" {
        SigningKey::<Sha512>::new(priv_key)
            .try_sign(&data)
            .map(|signature| signature.to_bytes())
    } else {
        SigningKey::<Sha256>::new(priv_key)
            .try_sign(&data)
            .map(|signature| signature.to_bytes())
    }
    .map_err(|e| FnError::Malformed(format!("userauth signing failed: {e}")))?;
    Ok(SshBytes::new(signature.to_vec()))
}

/// userHonest's public key blob (keyHonest): the blob of a publickey USERAUTH_REQUEST, whose
/// SHA-256 is the fingerprint the server allow-list authorizes for userHonest. The attacker can
/// present it, not sign with it.
pub fn fn_client_honest_pubkey_blob() -> Result<SshPublicKeyBlob, FnError> {
    Ok(SshPublicKeyBlob::new(
        pubkey_blob_of(KEY_HONEST.parsed()?)?.0,
    ))
}

/// userAttackerAuthorized's public key blob: the attacker's own authorized account.
pub fn fn_client_attacker_authorized_pubkey_blob() -> Result<SshPublicKeyBlob, FnError> {
    Ok(SshPublicKeyBlob::new(
        pubkey_blob_of(KEY_ATTACKER_AUTHORIZED.parsed()?)?.0,
    ))
}

/// userAttackerUnauthorized's public key blob: deliberately NOT in the harness allow-list.
pub fn fn_client_attacker_unauthorized_pubkey_blob() -> Result<SshPublicKeyBlob, FnError> {
    Ok(SshPublicKeyBlob::new(
        pubkey_blob_of(KEY_ATTACKER_UNAUTHORIZED.parsed()?)?.0,
    ))
}

/// Sign a publickey USERAUTH_REQUEST with keyHonest, as the honest client could: for tests that
/// build honest wire logs only. Not a symbol: the attacker does not hold keyHonest.
pub fn sign_userauth_honest(
    algorithm: &AlgoName,
    session_id: &SessionId,
    user: &Username,
    service: &ServiceName,
    pubkey_blob: &SshPublicKeyBlob,
) -> Result<SshBytes, FnError> {
    sign_userauth_with(
        &KEY_HONEST,
        algorithm,
        session_id,
        user,
        service,
        pubkey_blob,
    )
}

/// Sign a publickey USERAUTH_REQUEST with the key of userAttackerAuthorized.
pub fn fn_sign_userauth_attacker_authorized(
    algorithm: &AlgoName,
    session_id: &SessionId,
    user: &Username,
    service: &ServiceName,
    pubkey_blob: &SshPublicKeyBlob,
) -> Result<SshBytes, FnError> {
    sign_userauth_with(
        &KEY_ATTACKER_AUTHORIZED,
        algorithm,
        session_id,
        user,
        service,
        pubkey_blob,
    )
}

/// Sign a host-bound publickey USERAUTH_REQUEST (OpenSSH `PROTOCOL` §2.5) with the key of
/// userAttackerAuthorized, bound to the server host key `host_key` (K_S, an SSH string).
pub fn fn_sign_userauth_hostbound_attacker_authorized(
    algorithm: &AlgoName,
    session_id: &SessionId,
    user: &Username,
    service: &ServiceName,
    pubkey_blob: &SshPublicKeyBlob,
    host_key: &SshBytes,
) -> Result<SshBytes, FnError> {
    sign_userauth_data(
        &KEY_ATTACKER_AUTHORIZED,
        algorithm,
        session_id,
        user,
        service,
        pubkey_blob,
        Some(&host_key.0),
    )
}

/// Sign a publickey USERAUTH_REQUEST with the key of userAttackerUnauthorized.
pub fn fn_sign_userauth_attacker_unauthorized(
    algorithm: &AlgoName,
    session_id: &SessionId,
    user: &Username,
    service: &ServiceName,
    pubkey_blob: &SshPublicKeyBlob,
) -> Result<SshBytes, FnError> {
    sign_userauth_with(
        &KEY_ATTACKER_UNAUTHORIZED,
        algorithm,
        session_id,
        user,
        service,
        pubkey_blob,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ssh::message::{ServiceAcceptMessage, ServiceRequestMessage, SshMessage};

    /// The client harnesses' copy of keyHonest (`include/puffin/ssh_honest_client_key.h`, for the
    /// two-PUT publickey seed) is this key: the same OpenSSH text and public-key blob. (The PKCS#1
    /// form is checked by the seed itself: a wolfSSH client signing with another key is refused.)
    #[test]
    fn the_harnesses_hold_key_honest() {
        let header = include_str!("../../include/puffin/ssh_honest_client_key.h");
        let array = |name: &str| -> Vec<u8> {
            let start = header.find(&format!("{name}[]")).expect(name);
            let body = &header[start..];
            let body = &body[body.find('{').unwrap() + 1..body.find("};").unwrap()];
            body.split(',')
                .map(str::trim)
                .filter(|t| !t.is_empty())
                .map(|t| u8::from_str_radix(t.trim_start_matches("0x"), 16).unwrap())
                .collect()
        };
        let start = header.find("SSH_HONEST_CLIENT_KEY_OPENSSH[]").unwrap();
        let text: String = header[start..header[start..].find(';').unwrap() + start]
            .lines()
            .skip(1)
            .map(|l| {
                l.trim()
                    .trim_start_matches('"')
                    .trim_end_matches('"')
                    .trim_end_matches("\\n")
                    .to_string()
                    + "\n"
            })
            .collect();
        assert_eq!(text.trim_end(), KEY_HONEST_OPENSSH.trim_end());
        assert_eq!(
            array("SSH_HONEST_CLIENT_KEY_BLOB"),
            fn_client_honest_pubkey_blob().unwrap().0
        );
        assert!(
            array("SSH_HONEST_CLIENT_KEY_DER").len() > 1000,
            "an RSA-3072 PKCS#1 key"
        );
    }

    #[test]
    fn client_identities_load_and_are_distinct() {
        // Guards against a copy-paste error in the embedded PEMs: each key must parse, yield an
        // ssh-rsa publickey blob, and be distinct from the others.
        let honest = fn_client_honest_pubkey_blob().expect("keyHonest");
        let authorized =
            fn_client_attacker_authorized_pubkey_blob().expect("keyAttackerAuthorized");
        let unauthorized =
            fn_client_attacker_unauthorized_pubkey_blob().expect("keyAttackerUnauthorized");
        for (name, blob) in [
            ("honest", &honest),
            ("authorized", &authorized),
            ("unauthorized", &unauthorized),
        ] {
            assert!(
                blob.0.windows(7).any(|w| w == b"ssh-rsa"),
                "{name} blob is not an ssh-rsa key"
            );
        }
        assert_ne!(honest.0, authorized.0);
        assert_ne!(honest.0, unauthorized.0);
        assert_ne!(authorized.0, unauthorized.0);
        // the three host keys too
        let hosts = [
            fn_host_honest_pubkey_bytes().unwrap(),
            fn_host_attacker_trusted_pubkey_bytes().unwrap(),
            fn_host_attacker_untrusted_pubkey_bytes().unwrap(),
        ];
        assert!(hosts[0] != hosts[1] && hosts[0] != hosts[2] && hosts[1] != hosts[2]);
        // Each identity signs the RFC 4252 §7 blob with its own key without error.
        let sid = SessionId::new(vec![7u8; 32]);
        let user = Username::new(b"userAttackerAuthorized".to_vec());
        let svc = ServiceName::new(b"ssh-connection".to_vec());
        let algorithm = AlgoName::new(b"rsa-sha2-256".to_vec());
        assert!(sign_userauth_honest(&algorithm, &sid, &user, &svc, &honest).is_ok());
        assert!(
            fn_sign_userauth_attacker_authorized(&algorithm, &sid, &user, &svc, &authorized)
                .is_ok()
        );
        assert!(fn_sign_userauth_attacker_unauthorized(
            &algorithm,
            &sid,
            &user,
            &svc,
            &unauthorized
        )
        .is_ok());
    }

    /// The signed data names the algorithm, and the algorithm selects the hash (RFC 8332 §3).
    #[test]
    fn userauth_signature_follows_its_algorithm() {
        use rsa::pkcs1v15::{Signature, VerifyingKey};
        use rsa::signature::Verifier;
        use rsa::{BigUint, RsaPublicKey};
        use sha2::Sha512;

        let key = KEY_ATTACKER_AUTHORIZED.parsed().unwrap();
        let ssh_key::private::KeypairData::Rsa(rsa_key) = key.key_data() else {
            panic!("the test key is RSA");
        };
        let public = RsaPublicKey::new(
            BigUint::from_bytes_be(rsa_key.public.n.as_bytes()),
            BigUint::from_bytes_be(rsa_key.public.e.as_bytes()),
        )
        .unwrap();
        let (v256, v512) = (
            VerifyingKey::<Sha256>::new(public.clone()),
            VerifyingKey::<Sha512>::new(public),
        );

        let sid = SessionId::new(vec![7u8; 32]);
        let user = Username::new(b"userAttackerAuthorized".to_vec());
        let svc = ServiceName::new(b"ssh-connection".to_vec());
        let blob = fn_client_attacker_authorized_pubkey_blob().unwrap();
        let signed_data = |algorithm: &[u8]| {
            let mut data = Vec::new();
            push_ssh_string(&mut data, &sid.0);
            data.push(50);
            push_ssh_string(&mut data, &user.0);
            push_ssh_string(&mut data, &svc.0);
            push_ssh_string(&mut data, b"publickey");
            data.push(1);
            push_ssh_string(&mut data, algorithm);
            push_ssh_string(&mut data, &blob.0);
            data
        };
        let sign = |algorithm: &[u8]| {
            let name = AlgoName::new(algorithm.to_vec());
            let signature =
                fn_sign_userauth_attacker_authorized(&name, &sid, &user, &svc, &blob).unwrap();
            Signature::try_from(&signature.0[..]).unwrap()
        };

        let (sig256, sig512) = (sign(b"rsa-sha2-256"), sign(b"rsa-sha2-512"));
        assert!(v256.verify(&signed_data(b"rsa-sha2-256"), &sig256).is_ok());
        assert!(v512.verify(&signed_data(b"rsa-sha2-512"), &sig512).is_ok());
        // the wrong hash
        assert!(v512.verify(&signed_data(b"rsa-sha2-256"), &sig256).is_err());
        assert!(v256.verify(&signed_data(b"rsa-sha2-512"), &sig512).is_err());
        // the right hash, but another name in the signed data
        assert!(v256.verify(&signed_data(b"rsa-sha2-512"), &sig256).is_err());
    }

    /// The announced algorithm and the signature's own are written independently.
    #[test]
    fn publickey_auth_data_carries_both_algorithms() {
        use crate::ssh::fn_impl::fn_publickey_auth_data;

        let data = fn_publickey_auth_data(
            &AlgoName::new(b"rsa-sha2-512".to_vec()),
            &SshPublicKeyBlob::new(b"blob".to_vec()),
            &AlgoName::new(b"rsa-sha2-256".to_vec()),
            &SshBytes::new(b"raw".to_vec()),
        )
        .unwrap();

        let mut signature = Vec::new();
        push_ssh_string(&mut signature, b"rsa-sha2-256");
        push_ssh_string(&mut signature, b"raw");
        let mut expected = vec![1];
        push_ssh_string(&mut expected, b"rsa-sha2-512");
        push_ssh_string(&mut expected, b"blob");
        push_ssh_string(&mut expected, &signature);
        assert_eq!(data, expected);
    }

    /// Byte-identity guard for the type-directed crypto refactor: wrapping the KEX
    /// quantities in role newtypes (SharedSecret / ExchangeHash / SessionId) must
    /// NOT change any derived byte — otherwise the handshake would break. The typed
    /// derivation must equal the raw `derive_key` over the same bytes, and
    /// `fn_session_id_from_hash` must be a byte-copy of the (first) exchange hash.
    #[test]
    fn crypto_newtypes_preserve_derived_bytes() {
        let shared_raw = vec![0x11u8; 32];
        let h_raw = vec![0x22u8; 32];
        let shared = SharedSecret::new(shared_raw.clone());
        let h = ExchangeHash::new(h_raw.clone());

        let sid = fn_session_id_from_hash(&h).unwrap();
        assert_eq!(
            sid.0, h_raw,
            "session id must be a byte-copy of the first H"
        );

        // Typed key/IV derivation == raw derive_key over the identical bytes.
        let key = fn_derive_aes_key_s2c(&shared, &h, &sid).unwrap();
        assert_eq!(
            key.0,
            derive_key(&shared_raw, &h_raw, &h_raw, b'D', 32).0,
            "typed AES-GCM key derivation changed the derived bytes"
        );
        let iv = fn_derive_iv_s2c(&shared, &h, &sid).unwrap();
        assert_eq!(
            iv.0,
            derive_key(&shared_raw, &h_raw, &h_raw, b'B', 12).0,
            "typed AES-GCM IV derivation changed the derived bytes"
        );
    }

    #[test]
    fn test_encrypt_decrypt_roundtrip() {
        // A 64-byte key (two ChaCha20 keys) and a couple of sequence numbers.
        let key = SshBytes::new((0u8..64).collect::<Vec<u8>>());
        let msg = SshMessage::ServiceRequest(ServiceRequestMessage {
            service_name: SshBytes::new(b"ssh-userauth".to_vec()),
        });

        for seqno in [0u32, 1, 7, 42] {
            let encrypted = fn_encrypt_packet(&msg, &key, &seqno).expect("encrypt");
            let onwire = match encrypted {
                RawSshMessage::OnWire(d) => d,
                _ => panic!("expected OnWire"),
            };
            let decrypted = fn_decrypt_packet(&onwire, &key, &seqno).expect("decrypt");
            assert_eq!(decrypted, msg, "roundtrip mismatch at seqno {seqno}");
        }
    }

    #[test]
    fn test_aesgcm_encrypt_decrypt_roundtrip() {
        let key = SshBytes::new((0u8..32).collect::<Vec<u8>>()); // 32-byte AES-256 key
        let iv = SshBytes::new((0u8..12).collect::<Vec<u8>>()); // 12-byte IV
        let msg = SshMessage::ServiceRequest(ServiceRequestMessage {
            service_name: SshBytes::new(b"ssh-userauth".to_vec()),
        });
        for counter in [0u32, 1, 5, 99] {
            let enc = fn_encrypt_packet_aesgcm(&msg, &key, &iv, &counter).expect("aesgcm encrypt");
            let onwire = match enc {
                RawSshMessage::OnWire(d) => d,
                _ => panic!("expected OnWire"),
            };
            let dec =
                fn_decrypt_packet_aesgcm(&onwire, &key, &iv, &counter).expect("aesgcm decrypt");
            assert_eq!(dec, msg, "aes-gcm roundtrip mismatch at counter {counter}");
        }
        // Wrong counter (nonce) must fail the GCM tag.
        let enc = fn_encrypt_packet_aesgcm(&msg, &key, &iv, &0).unwrap();
        let onwire = match enc {
            RawSshMessage::OnWire(d) => d,
            _ => unreachable!(),
        };
        assert!(fn_decrypt_packet_aesgcm(&onwire, &key, &iv, &1).is_err());
    }

    #[test]
    fn test_decrypt_wrong_key_fails() {
        let key = SshBytes::new((0u8..64).collect::<Vec<u8>>());
        let wrong = SshBytes::new((1u8..65).collect::<Vec<u8>>());
        let msg = SshMessage::NewKeys;
        let encrypted = fn_encrypt_packet(&msg, &key, &0).expect("encrypt");
        let onwire = match encrypted {
            RawSshMessage::OnWire(d) => d,
            _ => panic!("expected OnWire"),
        };
        // Wrong key must fail the Poly1305 tag check.
        assert!(fn_decrypt_packet(&onwire, &wrong, &0).is_err());
    }

    /// One RFC 4253 §6 binary-packet plaintext for `payload`: `padding_length || payload ||
    /// padding`, padded to a 16-byte multiple with at least 4 padding bytes.
    fn gcm_plaintext(payload: &[u8]) -> Vec<u8> {
        let unpadded = 1 + payload.len();
        let mut pad = 16 - unpadded % 16;
        if pad < 4 {
            pad += 16;
        }
        let mut pt = vec![pad as u8];
        pt.extend_from_slice(payload);
        pt.resize(unpadded + pad, 0x5a);
        pt
    }

    /// Seal one packet plaintext as an AES-128-GCM binary packet (`len || ciphertext || tag`).
    fn seal_aes128_gcm(key16: &[u8], iv: &[u8], counter: u64, pt: &[u8]) -> Vec<u8> {
        let len_be = (pt.len() as u32).to_be_bytes();
        let nonce = aesgcm_nonce(iv, counter);
        let ct = Aes128Gcm::new_from_slice(key16)
            .unwrap()
            .encrypt(
                AesNonce::from_slice(&nonce),
                Payload {
                    msg: pt,
                    aad: &len_be,
                },
            )
            .unwrap();
        [&len_be[..], &ct[..]].concat()
    }

    /// F-08 end-to-end. The decryption recipes pass the full 32-byte KDF output as the key, so an
    /// AES-128-GCM session is sealed with K1 = key[..16] (RFC 4253 §7.2). The fold must recover
    /// that stream under the 32-byte key exactly as under the bare 16-byte key, across `OnWire`
    /// chunks that split packets. A packet that authenticates but does not parse becomes a
    /// `Raw(0)` marker, and the peel continues past it. The cipher is
    /// locked on packet 0, so a later packet sealed with AES-256-GCM under the same 32-byte key
    /// stops the peel even though the AES-256 candidate would open it.
    #[test]
    fn fold_s2c_aes128_gcm_under_32_byte_kdf_key() {
        let key32 = SshBytes::new((0u8..32).collect::<Vec<u8>>());
        let key16 = SshBytes::new(key32.0[..16].to_vec());
        let iv = SshBytes::new((100u8..112).collect::<Vec<u8>>());
        let service = |name: &[u8]| {
            SshMessage::ServiceRequest(ServiceRequestMessage {
                service_name: SshBytes::new(name.to_vec()),
            })
        };
        let m0 = service(b"ssh-userauth");
        let m1 = service(b"ssh-connection");
        let m3 = service(b"ssh-x");
        // Authenticates, but its padding_length (0xff) exceeds the packet: malformed.
        let bad_pt = vec![0xffu8; 16];

        let mut wire = Vec::new();
        let sealed_128 = [
            gcm_plaintext(&m0.get_encoding()),
            gcm_plaintext(&m1.get_encoding()),
            bad_pt.clone(),
            gcm_plaintext(&m3.get_encoding()),
        ];
        for (counter, pt) in sealed_128.iter().enumerate() {
            wire.extend(seal_aes128_gcm(&key16.0, &iv.0, counter as u64, pt));
        }
        // Packet 4 is sealed with AES-256-GCM under the full key: a mid-stream cipher switch.
        match fn_encrypt_packet_aesgcm(&service(b"ssh-late"), &key32, &iv, &4).unwrap() {
            RawSshMessage::OnWire(d) => wire.extend(d.0),
            _ => unreachable!(),
        }

        // Chunk boundaries at 7 and 50 cut the first two packets (52 bytes each) in half.
        let flight = RawSshMessageFlight {
            messages: [&wire[..7], &wire[7..50], &wire[50..]]
                .iter()
                .map(|chunk| RawSshMessage::OnWire(OnWireData(chunk.to_vec())))
                .collect(),
        };

        // tag 0x00: invalid padding, so the marker keeps the whole plaintext
        let mut marker = vec![0x00];
        marker.extend_from_slice(&bad_pt);
        let expected = AlignedTranscript::from_messages(vec![
            m0,
            m1,
            SshMessage::Raw(RawMessage {
                number: 0,
                body: SshBytes::new(marker),
            }),
            m3,
        ]);
        for key in [&key32, &key16] {
            assert_eq!(
                fn_fold_s2c_transcript(&flight, key, &iv).expect("fold"),
                expected,
                "{}-byte key: the fold must recover exactly the 4 AES-128-GCM packets",
                key.0.len()
            );
        }
    }

    /// F-08: what the `Raw(0)` marker of a malformed decrypted packet holds. Random padding does
    /// not count, trailing bytes after a modeled message are malformed, and a packet that really
    /// has type 0 cannot collide with a packet of invalid padding.
    #[test]
    fn fold_markers_of_malformed_packets() {
        let key = SshBytes::new(vec![9u8; 16]);
        let iv = SshBytes::new(vec![3u8; 12]);
        let fold = |pt: &[u8]| {
            let wire = seal_aes128_gcm(&key.0, &iv.0, 0, pt);
            let flight = RawSshMessageFlight {
                messages: vec![RawSshMessage::OnWire(OnWireData(wire))],
            };
            fn_fold_s2c_transcript(&flight, &key, &iv).expect("fold")
        };
        let marker = |tag: u8, bytes: &[u8]| {
            AlignedTranscript::from_messages(vec![SshMessage::Raw(RawMessage {
                number: 0,
                body: SshBytes::new([&[tag][..], bytes].concat()),
            })])
        };
        let with_padding = |payload: &[u8], fill: u8| {
            let mut pt = gcm_plaintext(payload);
            let start = pt.len() - usize::from(pt[0]);
            pt[start..].fill(fill);
            pt
        };

        // An unmodeled type, valid padding: the payload alone, whatever the padding bytes.
        let unmodeled = [0xc8, 1, 2, 3];
        assert_eq!(fold(&with_padding(&unmodeled, 0x11)), marker(1, &unmodeled));
        assert_eq!(fold(&with_padding(&unmodeled, 0x22)), marker(1, &unmodeled));

        // A modeled message followed by a stray byte does not pass as that message.
        let service = SshMessage::ServiceRequest(ServiceRequestMessage {
            service_name: SshBytes::new(b"ssh-userauth".to_vec()),
        })
        .get_encoding();
        let trailing = [&service[..], &[0xee]].concat();
        assert_eq!(fold(&with_padding(&trailing, 0x11)), marker(1, &trailing));

        // A real type-0 packet whose body equals the plaintext of a bad-padding packet.
        let bad_padding = vec![0xffu8; 16];
        let type_0 = [&[0x00][..], &bad_padding].concat();
        assert_eq!(fold(&with_padding(&type_0, 0x11)), marker(1, &type_0));
        assert_eq!(fold(&bad_padding), marker(0, &bad_padding));
        assert_ne!(fold(&with_padding(&type_0, 0x11)), fold(&bad_padding));

        // Fewer than the 4 padding bytes RFC 4253 §6 requires: invalid, even if it would parse.
        let short_padding = [&[3][..], &service, &[0x5a; 3]].concat();
        assert_eq!(fold(&short_padding), marker(0, &short_padding));
    }

    /// A claim carrying the secrets of `n` distinct key exchanges with `h_len`-byte exchange
    /// hashes; its session id is the first one's H.
    fn claim_with_kex_secrets(n: usize, h_len: usize) -> Box<SshClaimInner> {
        let secrets: Vec<KexSecret> = (0..n)
            .map(|i| KexSecret {
                exchange_hash: (0..h_len)
                    .map(|b| (b as u8).wrapping_mul(7).wrapping_add(31 * i as u8))
                    .collect(),
                shared_secret: (0..32)
                    .map(|b| (b as u8).wrapping_add(0x40 + i as u8))
                    .collect(),
            })
            .collect();
        Box::new(SshClaimInner {
            session_id: secrets[0].exchange_hash.clone(),
            kex_secrets: secrets,
            ..Default::default()
        })
    }

    fn service_accept() -> SshMessage {
        SshMessage::ServiceAccept(ServiceAcceptMessage {
            service_name: SshBytes::new(b"ssh-userauth".to_vec()),
        })
    }

    /// What a server PUT sends: the messages of `epochs[i]` encrypted with the s2c keys of the
    /// claim's i-th key exchange, each epoch from counter 0.
    fn s2c_flight(claim: &SshClaimInner, epochs: &[Vec<SshMessage>]) -> RawSshMessageFlight {
        let mut messages = Vec::new();
        for (i, msgs) in epochs.iter().enumerate() {
            let (key, iv) =
                epoch_key_iv(&claim.kex_secrets[i], &claim.session_id, b'D', b'B').unwrap();
            let (key, iv) = (SshBytes::new(key), SshBytes::new(iv));
            for (counter, msg) in msgs.iter().enumerate() {
                messages.push(fn_encrypt_packet_aesgcm(msg, &key, &iv, &(counter as u32)).unwrap());
            }
        }
        RawSshMessageFlight { messages }
    }

    #[test]
    fn the_epochs_fold_switches_to_the_next_keys_after_each_newkeys() {
        let claim = claim_with_kex_secrets(3, 32);
        let epochs = vec![
            vec![service_accept(), SshMessage::NewKeys],
            vec![service_accept(), SshMessage::NewKeys],
            vec![service_accept()],
        ];
        let flight = s2c_flight(&claim, &epochs);
        assert_eq!(
            fn_fold_s2c_transcript_epochs(&flight, &claim).unwrap(),
            AlignedTranscript::from_messages(epochs.concat())
        );

        // The secrets of the first two key exchanges only: the peel stops at the third epoch.
        let mut first_two = claim.clone();
        first_two.kex_secrets.truncate(2);
        assert_eq!(
            fn_fold_s2c_transcript_epochs(&flight, &first_two).unwrap(),
            AlignedTranscript::from_messages(epochs[..2].concat())
        );

        // The c2s fold derives other keys: it decrypts none of this s2c stream.
        assert!(fn_fold_c2s_transcript_epochs(&flight, &claim).is_err());
    }

    #[test]
    fn exactly_one_of_the_two_folds_decrypts_for_a_claim() {
        let claim = claim_with_kex_secrets(1, 32);
        let flight = s2c_flight(&claim, &[vec![service_accept(), SshMessage::NewKeys]]);
        let (key, iv) = epoch_key_iv(&claim.kex_secrets[0], &claim.session_id, b'D', b'B').unwrap();
        let (key, iv) = (SshBytes::new(key), SshBytes::new(iv));
        let decrypted =
            AlignedTranscript::from_messages(vec![service_accept(), SshMessage::NewKeys]);

        // With key-exchange secrets: the epochs fold, not the first-epoch one.
        assert_eq!(
            fn_fold_s2c_transcript_epochs(&flight, &claim).unwrap(),
            decrypted
        );
        assert!(fn_fold_transcript_first_epoch(&flight, &claim, &key, &iv).is_err());

        // Without (a vendor with the older instrumentation): the first-epoch fold, with the
        // recipe's keys.
        let older = Box::new(SshClaimInner {
            session_id: claim.session_id.clone(),
            ..Default::default()
        });
        assert!(fn_fold_s2c_transcript_epochs(&flight, &older).is_err());
        assert_eq!(
            fn_fold_transcript_first_epoch(&flight, &older, &key, &iv).unwrap(),
            decrypted
        );
    }

    #[test]
    fn the_epoch_keys_derive_with_the_hash_of_the_key_exchange() {
        // SHA-256 (a 32-byte H): the derivation of the AES-GCM key and IV functions.
        let claim = claim_with_kex_secrets(1, 32);
        let secret = &claim.kex_secrets[0];
        let (key, iv) = epoch_key_iv(secret, &claim.session_id, b'D', b'B').unwrap();
        let shared = SharedSecret::new(secret.shared_secret.clone());
        let h = ExchangeHash::new(secret.exchange_hash.clone());
        let sid = SessionId::new(claim.session_id.clone());
        assert_eq!(key, fn_derive_aes_key_s2c(&shared, &h, &sid).unwrap().0);
        assert_eq!(iv, fn_derive_iv_s2c(&shared, &h, &sid).unwrap().0);

        // SHA-512 (a 64-byte H): K1 = SHA-512(K || H || id || session_id), cut to length.
        let claim = claim_with_kex_secrets(1, 64);
        let secret = &claim.kex_secrets[0];
        let (key, iv) = epoch_key_iv(secret, &claim.session_id, b'D', b'B').unwrap();
        let k1 = |id: u8| {
            Sha512::new()
                .chain_update(to_mpint(&secret.shared_secret))
                .chain_update(&secret.exchange_hash)
                .chain_update([id])
                .chain_update(&claim.session_id)
                .finalize()
                .to_vec()
        };
        assert_eq!(key, k1(b'D')[..32]);
        assert_eq!(iv, k1(b'B')[..12]);

        // K given with a leading zero (wolfSSH may keep one, BN_bn2bin never does): the same keys.
        let mut padded = secret.clone();
        padded.shared_secret.insert(0, 0);
        assert_eq!(
            epoch_key_iv(&padded, &claim.session_id, b'D', b'B'),
            Some((key, iv))
        );

        // An exchange hash of no key-exchange hash's length: no keys.
        let claim = claim_with_kex_secrets(1, 20);
        assert_eq!(
            epoch_key_iv(&claim.kex_secrets[0], &claim.session_id, b'D', b'B'),
            None
        );
    }
}
