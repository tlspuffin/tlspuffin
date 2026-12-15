//! Decryption of a wire log.
//!
//! The tap (`crate::wiretap`) keeps each direction's bytes after its first NEWKEYS raw, and records
//! every key derivation of the PUT's library: K exactly as its KDF hashes it, H and the session id.
//! This module opens those bytes the way the receiving peer must, using only the wire and RFC 4253.
//! - The algorithms are negotiated from the two KEXINITs on the wire (§7.1): the first client
//!   choice the server also offers.
//! - The keys are derived from the key record (§7.2): HASH(K || H || letter || session_id).
//! - The tap counts each direction's sequence numbers itself (§6.4). Strict KEX resets them at
//!   every NEWKEYS (OpenSSH `PROTOCOL`, `kex-strict-*-v00@openssh.com`).
//! - At each NEWKEYS a direction moves on to the next key record, with the algorithms negotiated by
//!   that epoch's (sealed) KEXINITs, so rekeys are followed. A NEWKEYS delivered to the PUT before
//!   any key-exchange method message of its epoch does not: the PUT has no keys to switch to (as in
//!   the clear, `crate::wiretap`).
//!
//! Supported: `aes128-gcm@openssh.com`, `aes256-gcm@openssh.com`, `chacha20-poly1305@openssh.com`,
//! and `aes{128,192,256}-ctr` with `hmac-sha2-{256,512}` (plain or `-etm@openssh.com`). Anything
//! else, a missing key record or a packet that does not authenticate ends that direction with a
//! status saying why: never a guess.
//!
//! **Scope.** This module must read at least what sshpuffin's mapper can
//! write (`crate::ssh::fn_impl::fn_crypto`, whose module docs list it): curve25519-sha256,
//! ChaCha20-Poly1305, AES-256-GCM, AES-256-CTR with HMAC-SHA2-256. **Extending the mapper requires
//! extending this module (and `wire_auth` for signatures) accordingly**; the guard is
//! `tests::the_oracle_opens_everything_the_mapper_seals`. Beyond that, it covers what an attacker
//! can make a PUT negotiate by naming it, i.e. the PUTs' default offers: the
//! one-round methods (ECDH, curve25519, the hybrid post-quantum ones, fixed-group DH) and DH group
//! exchange (RFC 4419, offered by default by libssh 0.12.2 and wolfSSH 1.6.0). A method it does not
//! know is inconclusive for the checks that need its transcript.
//!
//! [`exchange_hashes`] recomputes each key exchange's H from the wire (§8, and RFC 5656 §4 / RFC
//! 8731 §3.1, whose fields have the same wire layout) and compares it with the library's record.

use aes_gcm::aead::{Aead, Payload};
use chacha20::cipher::{KeyIvInit, StreamCipher, StreamCipherSeek};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256, Sha384, Sha512};

use crate::wiretap::{Dir, Frame, KeyRecord, Role, WireEvent, WireLog};

const KEXINIT: u8 = 20;
const NEWKEYS: u8 = 21;
const KEX_INIT_30: u8 = 30;
const KEX_REPLY_31: u8 = 31;
const MAX_PACKET: usize = 256 * 1024;

// ── KEXINIT and negotiation (RFC 4253 §7.1) ──────────────────────────────────

/// The name-lists of a KEXINIT.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Kexinit {
    pub kex: Vec<String>,
    pub host_key: Vec<String>,
    pub enc: [Vec<String>; 2],
    pub mac: [Vec<String>; 2],
    pub comp: [Vec<String>; 2],
    /// `first_kex_packet_follows` (RFC 4253 §7.1): a guessed key-exchange packet follows. False if
    /// the fields after the name-lists are missing.
    pub first_kex_follows: bool,
}

/// The message layout of a key-exchange method (RFC 4253 §8, RFC 4419, RFC 5656, RFC 8731; the
/// hybrid post-quantum methods have RFC 5656's one-round layout).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KexFamily {
    /// One init from the client (30), one reply from the server (31).
    OneRound,
    /// RFC 4419: the request (34, or 30 for the old one) and the init (32) from the client, the
    /// group (31) and the reply (33) from the server.
    GroupExchange,
    /// No method in common: none of 30–49 is expected.
    NoMethod,
    /// A method not known here (GSS-API, RFC 4462, or another): any of 30–49 may belong to it.
    Unknown,
}

impl KexFamily {
    /// The layout of the negotiated method `method` (`None`: no method in common).
    pub fn of(method: Option<&str>) -> Self {
        const ONE_ROUND: [&str; 6] = [
            "curve25519-",
            "curve448-",
            "ecdh-sha2-",
            "diffie-hellman-group",
            "mlkem",
            "sntrup",
        ];
        match method {
            None => KexFamily::NoMethod,
            Some(m) if m.contains("group-exchange") => KexFamily::GroupExchange,
            Some(m) if ONE_ROUND.iter().any(|p| m.starts_with(p)) => KexFamily::OneRound,
            Some(_) => KexFamily::Unknown,
        }
    }

    /// Whether a party of `role` sends type `t` in this method.
    pub fn sends(self, role: Role, t: u8) -> bool {
        match (self, role) {
            (KexFamily::OneRound, Role::Client) => t == KEX_INIT_30,
            (KexFamily::OneRound, Role::Server) => t == KEX_REPLY_31,
            (KexFamily::GroupExchange, Role::Client) => matches!(t, 30 | 32 | 34),
            (KexFamily::GroupExchange, Role::Server) => matches!(t, 31 | 33),
            (KexFamily::NoMethod, _) => false,
            (KexFamily::Unknown, _) => (30..=49).contains(&t),
        }
    }
}

/// Read an SSH `string` (RFC 4251 §5) off the front of `r`.
fn take_string<'a>(r: &mut &'a [u8]) -> Option<&'a [u8]> {
    let len = u32::from_be_bytes(r.get(..4)?.try_into().ok()?) as usize;
    let s = r.get(4..4usize.checked_add(len)?)?;
    *r = &r[4 + len..];
    Some(s)
}

/// The same field with its length prefix, as it appears on the wire.
fn take_field<'a>(r: &mut &'a [u8]) -> Option<&'a [u8]> {
    let whole = *r;
    let s = take_string(r)?;
    Some(&whole[..4 + s.len()])
}

impl Kexinit {
    /// Parse a KEXINIT payload (message number 20 first).
    pub fn parse(payload: &[u8]) -> Option<Self> {
        if payload.first() != Some(&KEXINIT) {
            return None;
        }
        let mut r = payload.get(17..)?; // the message number and the 16-byte cookie
        let mut list = || -> Option<Vec<String>> {
            let s = take_string(&mut r)?;
            Some(
                String::from_utf8_lossy(s)
                    .split(',')
                    .filter(|n| !n.is_empty())
                    .map(str::to_owned)
                    .collect(),
            )
        };
        let (kex, host_key) = (list()?, list()?);
        let (enc, mac, comp) = ([list()?, list()?], [list()?, list()?], [list()?, list()?]);
        // the two language lists, then the boolean
        let first_kex_follows = (|| {
            take_string(&mut r)?;
            take_string(&mut r)?;
            r.first().map(|b| *b != 0)
        })()
        .unwrap_or(false);
        Some(Self {
            kex,
            host_key,
            enc,
            mac,
            comp,
            first_kex_follows,
        })
    }
}

/// What one key exchange negotiated. Index 0 is client to server, 1 is server to client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Algorithms {
    pub kex: String,
    pub enc: [String; 2],
    pub mac: [String; 2],
    pub comp: [String; 2],
}

fn first_match(client: &[String], server: &[String]) -> Option<String> {
    client.iter().find(|c| server.contains(c)).cloned()
}

/// Names in the KEX list that signal an extension and are never negotiated as a method (RFC 8308
/// §2.1, OpenSSH `PROTOCOL` §1.9, and the IETF draft names wolfSSH also announces).
fn pseudo_kex(name: &str) -> bool {
    matches!(
        name,
        "ext-info-c" | "ext-info-s" | "kex-strict-c" | "kex-strict-s"
    ) || name.starts_with("kex-strict-")
        || name.starts_with("ext-info-")
}

/// The key-exchange method RFC 4253 §7.1 negotiates: the first client method the server supports,
/// pseudo-algorithms left out.
pub fn negotiate_kex(client: &Kexinit, server: &Kexinit) -> Option<String> {
    client
        .kex
        .iter()
        .find(|c| !pseudo_kex(c) && server.kex.contains(c))
        .cloned()
}

/// The negotiation of RFC 4253 §7.1: per list, the first client algorithm the server supports.
pub fn negotiate(client: &Kexinit, server: &Kexinit) -> Option<Algorithms> {
    let pick =
        |i: usize, f: fn(&Kexinit) -> &[Vec<String>; 2]| first_match(&f(client)[i], &f(server)[i]);
    Some(Algorithms {
        kex: negotiate_kex(client, server)?,
        enc: [pick(0, |k| &k.enc)?, pick(1, |k| &k.enc)?],
        // An AEAD cipher has no MAC: the MAC list may then have no common entry.
        mac: [
            pick(0, |k| &k.mac).unwrap_or_default(),
            pick(1, |k| &k.mac).unwrap_or_default(),
        ],
        comp: [pick(0, |k| &k.comp)?, pick(1, |k| &k.comp)?],
    })
}

/// Strict KEX: both peers announced it in their first KEXINIT, under the OpenSSH name or the IETF
/// draft one (which wolfSSH 1.6.0 also accepts).
pub fn strict_kex(client: &Kexinit, server: &Kexinit) -> bool {
    client
        .kex
        .iter()
        .any(|k| k == "kex-strict-c-v00@openssh.com" || k == "kex-strict-c")
        && server
            .kex
            .iter()
            .any(|k| k == "kex-strict-s-v00@openssh.com" || k == "kex-strict-s")
}

// ── Key derivation (RFC 4253 §7.2) ───────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Hash {
    Sha256,
    Sha384,
    Sha512,
}

impl Hash {
    /// The hash of a key-exchange method, from its name (RFC 4253 §8, RFC 5656 §6.2, RFC 8731, RFC
    /// 9142 and the hybrid post-quantum methods).
    fn of_kex(kex: &str) -> Option<Self> {
        let name = kex.split('@').next().unwrap_or(kex);
        if name.ends_with("sha512") {
            Some(Hash::Sha512)
        } else if name.ends_with("sha384") || name == "ecdh-sha2-nistp384" {
            Some(Hash::Sha384)
        } else if name.ends_with("sha256") || name == "ecdh-sha2-nistp256" {
            Some(Hash::Sha256)
        } else if name == "ecdh-sha2-nistp521" {
            Some(Hash::Sha512)
        } else {
            None
        }
    }

    fn digest(self, parts: &[&[u8]]) -> Vec<u8> {
        fn run<D: Digest>(parts: &[&[u8]]) -> Vec<u8> {
            let mut d = D::new();
            for p in parts {
                d.update(p);
            }
            d.finalize().to_vec()
        }
        match self {
            Hash::Sha256 => run::<Sha256>(parts),
            Hash::Sha384 => run::<Sha384>(parts),
            Hash::Sha512 => run::<Sha512>(parts),
        }
    }
}

/// HASH(K || H || letter || session_id), extended with HASH(K || H || K1 || ... ) to `needed`
/// bytes.
fn kdf(hash: Hash, rec: &KeyRecord, letter: u8, needed: usize) -> Vec<u8> {
    let mut out = hash.digest(&[&rec.k, &rec.h, &[letter], &rec.session_id]);
    while out.len() < needed {
        let next = hash.digest(&[&rec.k, &rec.h, &out]);
        out.extend_from_slice(&next);
    }
    out.truncate(needed);
    out
}

// ── Packet openers ───────────────────────────────────────────────────────────

#[derive(Clone)]
enum CtrCipher {
    A128(ctr::Ctr128BE<aes::Aes128>),
    A192(ctr::Ctr128BE<aes::Aes192>),
    A256(ctr::Ctr128BE<aes::Aes256>),
}

impl CtrCipher {
    fn name(&self) -> &'static str {
        match self {
            CtrCipher::A128(_) => "aes128-ctr",
            CtrCipher::A192(_) => "aes192-ctr",
            CtrCipher::A256(_) => "aes256-ctr",
        }
    }

    fn apply(&mut self, buf: &mut [u8]) {
        match self {
            CtrCipher::A128(c) => c.apply_keystream(buf),
            CtrCipher::A192(c) => c.apply_keystream(buf),
            CtrCipher::A256(c) => c.apply_keystream(buf),
        }
    }
}

#[derive(Clone, Copy)]
enum MacAlg {
    Sha256,
    Sha512,
}

impl MacAlg {
    fn len(self) -> usize {
        match self {
            MacAlg::Sha256 => 32,
            MacAlg::Sha512 => 64,
        }
    }

    fn compute(self, key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
        macro_rules! run {
            ($h:ty) => {{
                let mut m = <Hmac<$h> as Mac>::new_from_slice(key).expect("HMAC takes any key");
                for p in parts {
                    m.update(p);
                }
                m.finalize().into_bytes().to_vec()
            }};
        }
        match self {
            MacAlg::Sha256 => run!(Sha256),
            MacAlg::Sha512 => run!(Sha512),
        }
    }
}

enum Opener {
    Gcm {
        key: Vec<u8>,
        iv: [u8; 12],
    },
    /// OpenSSH's chacha20-poly1305, under either of its names
    ChaCha {
        name: &'static str,
        main: [u8; 32],
        header: [u8; 32],
    },
    Ctr {
        cipher: CtrCipher,
        mac: MacAlg,
        mac_key: Vec<u8>,
        etm: bool,
    },
}

/// The payload of a decrypted `padding_length || payload || padding`, and its padding_length.
fn unpad(body: &[u8]) -> Result<(Vec<u8>, u8), String> {
    let pad = *body.first().ok_or("empty packet")?;
    if usize::from(pad) + 1 > body.len() {
        return Err("invalid padding length".into());
    }
    Ok((body[1..body.len() - usize::from(pad)].to_vec(), pad))
}

/// A sealed packet opened: its length on the wire, its payload and how it was framed.
type OpenedPacket = (usize, Vec<u8>, Frame);

fn length(bytes: &[u8]) -> Result<usize, String> {
    let len = u32::from_be_bytes(bytes[..4].try_into().unwrap()) as usize;
    if len > MAX_PACKET {
        return Err(format!("implausible packet length {len}"));
    }
    Ok(len)
}

impl Opener {
    fn new(enc: &str, mac: &str, hash: Hash, rec: &KeyRecord, c2s: bool) -> Result<Self, String> {
        let (iv_l, key_l, mac_l) = if c2s {
            (b'A', b'C', b'E')
        } else {
            (b'B', b'D', b'F')
        };
        let ctr = |key_size: usize| -> Result<CtrCipher, String> {
            let key = kdf(hash, rec, key_l, key_size);
            let iv = kdf(hash, rec, iv_l, 16);
            let err = |_| "AES-CTR init".to_string();
            Ok(match key_size {
                16 => CtrCipher::A128(KeyIvInit::new_from_slices(&key, &iv).map_err(err)?),
                24 => CtrCipher::A192(KeyIvInit::new_from_slices(&key, &iv).map_err(err)?),
                _ => CtrCipher::A256(KeyIvInit::new_from_slices(&key, &iv).map_err(err)?),
            })
        };
        let gcm = |key_size: usize| {
            let iv: [u8; 12] = kdf(hash, rec, iv_l, 12).try_into().unwrap();
            Opener::Gcm {
                key: kdf(hash, rec, key_l, key_size),
                iv,
            }
        };
        match enc {
            "aes128-gcm@openssh.com" => Ok(gcm(16)),
            "aes256-gcm@openssh.com" => Ok(gcm(32)),
            // wolfSSH's development branch offers it under both names, the one without the domain
            // first (wolfSSL/wolfssh#1396): the same cipher
            "chacha20-poly1305@openssh.com" | "chacha20-poly1305" => {
                let key = kdf(hash, rec, key_l, 64);
                Ok(Opener::ChaCha {
                    name: if enc == "chacha20-poly1305" {
                        "chacha20-poly1305"
                    } else {
                        "chacha20-poly1305@openssh.com"
                    },
                    main: key[..32].try_into().unwrap(),
                    header: key[32..].try_into().unwrap(),
                })
            }
            "aes128-ctr" | "aes192-ctr" | "aes256-ctr" => {
                let key_size = match enc {
                    "aes128-ctr" => 16,
                    "aes192-ctr" => 24,
                    _ => 32,
                };
                let (alg, etm) = match mac {
                    "hmac-sha2-256" => (MacAlg::Sha256, false),
                    "hmac-sha2-512" => (MacAlg::Sha512, false),
                    "hmac-sha2-256-etm@openssh.com" => (MacAlg::Sha256, true),
                    "hmac-sha2-512-etm@openssh.com" => (MacAlg::Sha512, true),
                    other => return Err(format!("unsupported MAC {other}")),
                };
                Ok(Opener::Ctr {
                    cipher: ctr(key_size)?,
                    mac: alg,
                    mac_key: kdf(hash, rec, mac_l, alg.len()),
                    etm,
                })
            }
            other => Err(format!("unsupported cipher {other}")),
        }
    }

    /// How this cipher frames a packet (RFC 4253 §6, for FR2): its name, the block size a packet
    /// aligns to (the cipher's, or 8), and whether the packet_length is outside the alignment
    /// (AEAD, EtM). AES-GCM aligns on 16 bytes without the length (RFC 5647 §7.2);
    /// ChaCha20-Poly1305 on 8 (OpenSSH, its block size); AES-CTR on 16, the length included
    /// unless the MAC is encrypt-then-MAC.
    fn framing(&self) -> (&'static str, u8, bool) {
        match self {
            Opener::Gcm { key, .. } if key.len() == 16 => ("aes128-gcm@openssh.com", 16, true),
            Opener::Gcm { .. } => ("aes256-gcm@openssh.com", 16, true),
            Opener::ChaCha { name, .. } => (*name, 8, true),
            Opener::Ctr { cipher, etm, .. } => (cipher.name(), 16, *etm),
        }
    }

    /// The frame of an opened packet of `body` (its packet_length bytes) and padding `padding`.
    fn frame(&self, body_len: usize, padding: u8) -> Frame {
        let (cipher, block, length_outside) = self.framing();
        Frame {
            length: body_len as u32,
            padding,
            block,
            length_outside,
            cipher: Some(cipher),
        }
    }

    /// Open the packet at the front of `buf`, sequence number `seq`: its length on the wire, its
    /// payload and its frame, `Ok(None)` if `buf` does not hold all of it yet, or why it does not
    /// authenticate.
    fn open(&mut self, buf: &[u8], seq: u32) -> Result<Option<OpenedPacket>, String> {
        let opened =
            |this: &Self, total: usize, body: &[u8]| -> Result<Option<OpenedPacket>, String> {
                let (payload, pad) = unpad(body)?;
                Ok(Some((total, payload, this.frame(body.len(), pad))))
            };
        match self {
            Opener::Gcm { key, iv } => {
                if buf.len() < 4 {
                    return Ok(None);
                }
                let len = length(buf)?;
                let total = 4 + len + 16;
                if buf.len() < total {
                    return Ok(None);
                }
                let payload = Payload {
                    msg: &buf[4..total],
                    aad: &buf[..4],
                };
                let nonce = aes_gcm::Nonce::from_slice(iv.as_slice());
                let body = match key.len() {
                    16 => aes_gcm::KeyInit::new_from_slice(key)
                        .map(|c: aes_gcm::Aes128Gcm| c.decrypt(nonce, payload)),
                    _ => aes_gcm::KeyInit::new_from_slice(key)
                        .map(|c: aes_gcm::Aes256Gcm| c.decrypt(nonce, payload)),
                }
                .map_err(|_| "AES-GCM key".to_string())?
                .map_err(|_| "AES-GCM tag does not verify".to_string())?;
                // RFC 5647 §7.1: the invocation counter (the IV's last 8 bytes) increments per
                // packet.
                let counter = u64::from_be_bytes(iv[4..].try_into().unwrap()).wrapping_add(1);
                iv[4..].copy_from_slice(&counter.to_be_bytes());
                opened(self, total, &body)
            }
            Opener::ChaCha { main, header, .. } => {
                if buf.len() < 4 {
                    return Ok(None);
                }
                let nonce_bytes = (seq as u64).to_be_bytes();
                let nonce = chacha20::LegacyNonce::from_slice(&nonce_bytes);
                let mut len_bytes: [u8; 4] = buf[..4].try_into().unwrap();
                chacha20::ChaCha20Legacy::new(header.as_slice().into(), nonce)
                    .apply_keystream(&mut len_bytes);
                let len = length(&len_bytes)?;
                let total = 4 + len + 16;
                if buf.len() < total {
                    return Ok(None);
                }
                let mut payload_cipher =
                    chacha20::ChaCha20Legacy::new(main.as_slice().into(), nonce);
                let mut poly_key = [0u8; 32];
                payload_cipher.apply_keystream(&mut poly_key);
                use poly1305::universal_hash::KeyInit as _;
                let tag = poly1305::Poly1305::new(poly1305::Key::from_slice(&poly_key))
                    .compute_unpadded(&buf[..4 + len]);
                if tag.as_slice() != &buf[4 + len..total] {
                    return Err("Poly1305 tag does not verify".into());
                }
                let mut body = buf[4..4 + len].to_vec();
                payload_cipher.seek(64u64);
                payload_cipher.apply_keystream(&mut body);
                opened(self, total, &body)
            }
            Opener::Ctr {
                cipher,
                mac,
                mac_key,
                etm,
            } => {
                let mac_len = mac.len();
                if *etm {
                    if buf.len() < 4 {
                        return Ok(None);
                    }
                    let len = length(buf)?;
                    let total = 4 + len + mac_len;
                    if buf.len() < total {
                        return Ok(None);
                    }
                    let expected = mac.compute(mac_key, &[&seq.to_be_bytes(), &buf[..4 + len]]);
                    if expected != buf[4 + len..total] {
                        return Err("HMAC (EtM) does not verify".into());
                    }
                    let mut body = buf[4..4 + len].to_vec();
                    cipher.apply(&mut body);
                    opened(self, total, &body)
                } else {
                    if buf.len() < 16 {
                        return Ok(None);
                    }
                    // The length is encrypted: decrypt the first block on a copy of the keystream,
                    // and commit it only once the whole packet is there and authenticates.
                    let mut trial = cipher.clone();
                    let mut first: [u8; 16] = buf[..16].try_into().unwrap();
                    trial.apply(&mut first);
                    let len = length(&first)?;
                    // the packet must cover the first block the length came from: otherwise the tap
                    // cannot know where the PUT cuts it. A packet that covers it but is not a
                    // multiple of 16 bytes frames the same however it is read (a stream cipher): it
                    // is opened, and FR2 judges its alignment
                    if len < 12 {
                        return Err(format!("packet length {len} shorter than the first block"));
                    }
                    let total = 4 + len + mac_len;
                    if buf.len() < total {
                        return Ok(None);
                    }
                    let mut clear = first.to_vec();
                    let mut rest = buf[16..4 + len].to_vec();
                    trial.apply(&mut rest);
                    clear.extend(rest);
                    let expected = mac.compute(mac_key, &[&seq.to_be_bytes(), &clear]);
                    if expected != buf[4 + len..total] {
                        return Err("HMAC does not verify".into());
                    }
                    *cipher = trial;
                    opened(self, total, &clear[4..])
                }
            }
        }
    }
}

// ── Decrypting a log ─────────────────────────────────────────────────────────

/// A sealed packet the tap opened.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Opened {
    pub dir: Dir,
    /// 0 for the first keys, then one more per NEWKEYS.
    pub epoch: usize,
    pub seq: u32,
    /// The index in `WireLog::events()` of the sealed chunk holding the packet's last byte.
    pub event: usize,
    pub payload: Vec<u8>,
    /// How it was framed (FR2).
    pub frame: Frame,
}

/// How a direction's sealed bytes ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Tail {
    /// Every sealed byte was opened (or there was none).
    Complete,
    /// The last packet is not all there yet: these bytes are left.
    Incomplete(usize),
    /// No keys for these bytes: no key record, or no KEXINIT pair to negotiate with.
    NoKeys { bytes: usize, why: String },
    /// A packet did not open: why, and the bytes left from it.
    Failed { why: String, bytes: usize },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decrypted {
    /// Both directions' opened packets, in event order.
    pub packets: Vec<Opened>,
    pub tail_in: Tail,
    pub tail_out: Tail,
    /// Where a direction stopped being decryptable (`Failed` or `NoKeys`): the index of the event
    /// holding its first unopened byte. What the PUT got or sent from there is unknown to the tap.
    pub stop_in: Option<usize>,
    pub stop_out: Option<usize>,
    /// The algorithms of each key exchange, as negotiated on the wire.
    pub algorithms: Vec<Algorithms>,
    pub strict: bool,
}

impl Decrypted {
    pub fn tail(&self, dir: Dir) -> &Tail {
        match dir {
            Dir::In => &self.tail_in,
            Dir::Out => &self.tail_out,
        }
    }

    pub fn stop(&self, dir: Dir) -> Option<usize> {
        match dir {
            Dir::In => self.stop_in,
            Dir::Out => self.stop_out,
        }
    }
}

/// One direction's sealed byte stream, with where each chunk ends.
struct Stream {
    bytes: Vec<u8>,
    /// (end offset, event index) of each chunk.
    ends: Vec<(usize, usize)>,
}

impl Stream {
    fn of(log: &WireLog, dir: Dir) -> Self {
        let mut bytes = Vec::new();
        let mut ends = Vec::new();
        for (i, e) in log.events().iter().enumerate() {
            if let WireEvent::Sealed { dir: d, bytes: b } = e {
                if *d == dir {
                    bytes.extend_from_slice(b);
                    ends.push((bytes.len(), i));
                }
            }
        }
        Self { bytes, ends }
    }

    /// The event holding the byte at `offset`.
    fn event_at(&self, offset: usize) -> usize {
        self.ends
            .iter()
            .find(|(end, _)| *end > offset)
            .map_or(usize::MAX, |(_, e)| *e)
    }
}

/// The cleartext packets of a direction.
fn plain(log: &WireLog, dir: Dir) -> impl Iterator<Item = &[u8]> {
    log.events().iter().filter_map(move |e| match e {
        WireEvent::Plain {
            dir: d, payload, ..
        } if *d == dir => Some(payload.as_slice()),
        _ => None,
    })
}

/// The two directions of the PUT, client-to-server first.
fn c2s_s2c(role: Role) -> [Dir; 2] {
    match role {
        Role::Client => [Dir::Out, Dir::In],
        Role::Server => [Dir::In, Dir::Out],
    }
}

struct DirDecrypt {
    dir: Dir,
    c2s: bool,
    stream: Stream,
    pos: usize,
    seq: u32,
    epoch: usize,
    opener: Option<Opener>,
    /// Waiting at a NEWKEYS for the next epoch's keys.
    at_newkeys: bool,
    /// The epoch's KEXINIT was opened, then a key-exchange method message.
    kexinit: bool,
    kex_method: bool,
    end: Option<Tail>,
}

/// [`decrypt`], remembered per log until it records another event or key record.
pub fn decrypt_cached(log: &WireLog) -> std::rc::Rc<Decrypted> {
    let key = (log.events().len(), log.keys().len());
    if let Some((events, keys, d)) = &*log.decrypt_cache.borrow() {
        if (*events, *keys) == key {
            return d.clone();
        }
    }
    let d = std::rc::Rc::new(decrypt(log));
    *log.decrypt_cache.borrow_mut() = Some((key.0, key.1, d.clone()));
    d
}

/// The message numbers `dir` carried, in the order of the log: the cleartext packets, then those
/// [`decrypt`] opened. A message the tap could not open (see [`Decrypted::tail`]) is not there.
pub fn message_types(log: &WireLog, decrypted: &Decrypted, dir: Dir) -> Vec<u8> {
    let mut types: Vec<(usize, u8)> = log
        .events()
        .iter()
        .enumerate()
        .filter_map(|(event, e)| match e {
            WireEvent::Plain {
                dir: d, payload, ..
            } if *d == dir => payload.first().map(|t| (event, *t)),
            _ => None,
        })
        .collect();
    types.extend(
        decrypted
            .packets
            .iter()
            .filter(|p| p.dir == dir)
            .filter_map(|p| p.payload.first().map(|t| (p.event, *t))),
    );
    types.sort_by_key(|(event, _)| *event);
    types.into_iter().map(|(_, t)| t).collect()
}

/// Decrypt everything the tap sealed, both directions.
pub fn decrypt(log: &WireLog) -> Decrypted {
    let dirs = c2s_s2c(log.role());
    // the cleartext KEXINITs: [client, server]
    let first: Vec<Option<Kexinit>> = dirs
        .iter()
        .map(|d| plain(log, *d).find_map(Kexinit::parse))
        .collect();
    let strict = matches!((&first[0], &first[1]), (Some(c), Some(s)) if strict_kex(c, s));
    // the KEXINITs of each epoch, client and server: epoch 0's are the cleartext ones
    let mut kexinits: Vec<[Option<Kexinit>; 2]> = vec![[first[0].clone(), first[1].clone()]];
    let mut algorithms: Vec<Algorithms> = Vec::new();

    let mut state: Vec<DirDecrypt> = dirs
        .iter()
        .enumerate()
        .map(|(i, &dir)| DirDecrypt {
            dir,
            c2s: i == 0,
            stream: Stream::of(log, dir),
            pos: 0,
            seq: if strict {
                0
            } else {
                plain(log, dir).count() as u32
            },
            epoch: 0,
            opener: None,
            at_newkeys: true, // waiting for epoch 0's keys
            kexinit: false,
            kex_method: false,
            end: None,
        })
        .collect();
    let mut packets = Vec::new();

    loop {
        let mut progress = false;
        for s in state.iter_mut().filter(|s| s.end.is_none() && s.at_newkeys) {
            // the keys and algorithms of the epoch this direction enters
            let epoch = if s.opener.is_none() { 0 } else { s.epoch + 1 };
            if s.pos == s.stream.bytes.len() {
                continue; // nothing sealed (yet) under the epoch it would enter
            }
            let Some([Some(c), Some(sv)]) = kexinits.get(epoch).cloned() else {
                continue; // the epoch's KEXINITs are not both known yet
            };
            if algorithms.len() <= epoch {
                match negotiate(&c, &sv) {
                    Some(a) => algorithms.push(a),
                    None => {
                        s.end = Some(Tail::NoKeys {
                            bytes: s.stream.bytes.len() - s.pos,
                            why: format!("epoch {epoch}: no common algorithms"),
                        });
                        continue;
                    }
                }
            }
            let algs = &algorithms[epoch];
            let Some(rec) = log.keys().get(epoch) else {
                continue; // no key record for this epoch (yet)
            };
            let i = usize::from(!s.c2s);
            let opener = Hash::of_kex(&algs.kex)
                .ok_or_else(|| format!("unknown KEX hash of {}", algs.kex))
                .and_then(|hash| {
                    if algs.comp[i] != "none" {
                        return Err(format!("compression {}", algs.comp[i]));
                    }
                    Opener::new(&algs.enc[i], &algs.mac[i], hash, rec, s.c2s)
                });
            match opener {
                Ok(o) => {
                    s.opener = Some(o);
                    s.epoch = epoch;
                    s.at_newkeys = false;
                    s.kexinit = false;
                    s.kex_method = false;
                    progress = true;
                }
                Err(why) => {
                    s.end = Some(Tail::NoKeys {
                        bytes: s.stream.bytes.len() - s.pos,
                        why,
                    })
                }
            }
        }
        for s in state
            .iter_mut()
            .filter(|s| s.end.is_none() && !s.at_newkeys)
        {
            let opener = s.opener.as_mut().unwrap();
            while !s.at_newkeys {
                match opener.open(&s.stream.bytes[s.pos..], s.seq) {
                    Ok(Some((n, payload, frame))) => {
                        let event = s.stream.event_at(s.pos + n - 1);
                        match payload.first() {
                            Some(&KEXINIT) => {
                                s.kexinit = true;
                                if kexinits.len() <= s.epoch + 1 {
                                    kexinits.resize(s.epoch + 2, [None, None]);
                                }
                                let slot = &mut kexinits[s.epoch + 1][usize::from(!s.c2s)];
                                if slot.is_none() {
                                    *slot = Kexinit::parse(&payload); // the first valid one counts
                                }
                            }
                            // one before the epoch's KEXINIT is out of order: not acted on
                            Some(t)
                                if s.kexinit && crate::wiretap::KEX_METHOD_MESSAGES.contains(t) =>
                            {
                                s.kex_method = true
                            }
                            // the PUT's own NEWKEYS says it switched; one delivered to it before
                            // any key-exchange method message of the epoch cannot switch it
                            Some(&NEWKEYS) if s.dir == Dir::Out || s.kex_method => {
                                s.at_newkeys = true
                            }
                            _ => {}
                        }
                        packets.push(Opened {
                            dir: s.dir,
                            epoch: s.epoch,
                            seq: s.seq,
                            event,
                            payload,
                            frame,
                        });
                        s.pos += n;
                        s.seq = if strict && s.at_newkeys {
                            0
                        } else {
                            s.seq.wrapping_add(1)
                        };
                        progress = true;
                    }
                    Ok(None) => break,
                    Err(why) => {
                        s.end = Some(Tail::Failed {
                            why: format!("epoch {}, seq {}: {why}", s.epoch, s.seq),
                            bytes: s.stream.bytes.len() - s.pos,
                        });
                        break;
                    }
                }
            }
        }
        if !progress {
            break;
        }
    }

    let mut tails = state.into_iter().map(|s| {
        let left = s.stream.bytes.len() - s.pos;
        let tail = match s.end {
            Some(t) => t,
            None if left == 0 => Tail::Complete,
            None if s.at_newkeys => Tail::NoKeys {
                bytes: left,
                why: if log.keys().len() <= usize::from(s.opener.is_some()) + s.epoch {
                    "no key record".into()
                } else {
                    "the epoch's KEXINITs were not both seen".into()
                },
            },
            None => Tail::Incomplete(left),
        };
        let stop = matches!(tail, Tail::Failed { .. } | Tail::NoKeys { .. })
            .then(|| s.stream.event_at(s.pos));
        (s.dir, tail, stop)
    });
    let (a, b) = (tails.next().unwrap(), tails.next().unwrap());
    let ((_, tail_in, stop_in), (_, tail_out, stop_out)) =
        if a.0 == Dir::In { (a, b) } else { (b, a) };
    packets.sort_by_key(|p| p.event);
    Decrypted {
        packets,
        tail_in,
        tail_out,
        stop_in,
        stop_out,
        algorithms,
        strict,
    }
}

// ── The exchange hash (RFC 4253 §8) ──────────────────────────────────────────

/// One key exchange's H, recomputed from the wire, against the library's record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HashCheck {
    /// The recomputed H equals the library's.
    Agrees,
    /// They differ.
    Differs { wire: Vec<u8>, library: Vec<u8> },
    /// Not recomputed: why.
    Unchecked(String),
}

fn ssh_string(bytes: &[u8]) -> Vec<u8> {
    [&(bytes.len() as u32).to_be_bytes()[..], bytes].concat()
}

/// One key exchange as the wire shows it: its H recomputed from the wire (with K from the library's
/// record), and the server's host key and signature from its reply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KexTranscript {
    pub h: Vec<u8>,
    /// K_S: the host key blob (RFC 4253 §6.6).
    pub host_key: Vec<u8>,
    /// The signature blob over H.
    pub signature: Vec<u8>,
}

/// The (init, reply) pairs of key exchange `epoch` as the wire shows them, each with its H
/// recomputed from the wire (with K from the library's record), its host key and its signature.
/// Only messages of events before `before_event` count (`usize::MAX`: all), so that a reply
/// delivered after a commitment cannot justify it. Every init and every reply is a candidate: a
/// guessed init (RFC 4253 §7.1, `first_kex_packet_follows`) or a stray reply is one too, and the
/// caller picks the pair whose H is the library's.
///
/// Covers:
/// - the methods whose init and reply carry one public value each (ECDH, curve25519, the hybrid
///   post-quantum methods, the fixed-group DH ones): H = HASH(V_C || V_S || I_C || I_S || K_S ||
///   Q_C || Q_S || K), with Q_C, Q_S and K as their wire fields;
/// - DH group exchange (RFC 4419 §3): H = HASH(V_C || V_S || I_C || I_S || K_S || min || n || max
///   || p || g || e || f || K), with only n for the old request (message 30); the init is the
///   client's 32, the reply the server's 33 (K_S, f, signature).
///
/// `Err` for a method not known here. `Ok` with `replies_seen` and no pair when the replies did not
/// parse.
pub fn kex_candidates(
    log: &WireLog,
    decrypted: &Decrypted,
    epoch: usize,
    before_event: usize,
) -> Result<KexCandidates, String> {
    let dirs = c2s_s2c(log.role());
    let id_line = |dir: Dir| {
        log.events().iter().find_map(|e| match e {
            WireEvent::Banner { dir: d, line } if *d == dir && line.starts_with(b"SSH-") => {
                let end = line.len()
                    - line
                        .iter()
                        .rev()
                        .take_while(|b| **b == b'\n' || **b == b'\r')
                        .count();
                Some(line[..end].to_vec())
            }
            _ => None,
        })
    };
    let (Some(v_c), Some(v_s)) = (id_line(dirs[0]), id_line(dirs[1])) else {
        return Err("no identification strings".into());
    };
    let rec = log
        .keys()
        .get(epoch)
        .ok_or_else(|| format!("epoch {epoch}: no key record"))?;
    // The payloads of the epoch, per direction (client first), with their events: epoch 0 is
    // cleartext, epoch e+1 is what was sealed under epoch e's keys.
    let payloads = |dir: Dir| -> Vec<(usize, Vec<u8>)> {
        if epoch == 0 {
            log.events()
                .iter()
                .enumerate()
                .filter_map(|(i, e)| match e {
                    WireEvent::Plain {
                        dir: d, payload, ..
                    } if *d == dir => Some((i, payload.clone())),
                    _ => None,
                })
                .collect()
        } else {
            decrypted
                .packets
                .iter()
                .filter(|p| p.dir == dir && p.epoch == epoch - 1)
                .map(|p| (p.event, p.payload.clone()))
                .collect()
        }
    };
    let c = payloads(dirs[0]);
    let s = payloads(dirs[1]);
    let first = |ps: &[(usize, Vec<u8>)], t: u8| {
        ps.iter()
            .find(|(_, p)| p.first() == Some(&t))
            .map(|(_, p)| p.clone())
    };
    let all = |ps: &[(usize, Vec<u8>)], t: u8| -> Vec<Vec<u8>> {
        ps.iter()
            .filter(|(e, p)| *e < before_event && p.first() == Some(&t))
            .map(|(_, p)| p.clone())
            .collect()
    };
    let (Some(i_c), Some(i_s)) = (first(&c, KEXINIT), first(&s, KEXINIT)) else {
        return Err(format!("epoch {epoch}: KEXINITs not seen"));
    };
    let algs = decrypted
        .algorithms
        .get(epoch)
        .cloned()
        .or_else(|| negotiate(&Kexinit::parse(&i_c)?, &Kexinit::parse(&i_s)?))
        .ok_or_else(|| format!("epoch {epoch}: not negotiated"))?;
    let family = KexFamily::of(Some(&algs.kex));
    if !matches!(family, KexFamily::OneRound | KexFamily::GroupExchange) {
        return Err(format!(
            "epoch {epoch}: {} is not a method known here",
            algs.kex
        ));
    }
    let hash =
        Hash::of_kex(&algs.kex).ok_or_else(|| format!("unknown KEX hash of {}", algs.kex))?;
    let gex = family == KexFamily::GroupExchange;
    let (inits, replies) = if gex {
        (all(&c, 32), all(&s, 33))
    } else {
        (all(&c, KEX_INIT_30), all(&s, KEX_REPLY_31))
    };
    let mut pairs = Vec::new();
    if gex {
        // at most four of each, against fuzzed floods: an honest exchange has one
        let requests: Vec<Vec<u8>> = all(&c, 34)
            .into_iter()
            .chain(all(&c, KEX_INIT_30))
            .take(4)
            .collect();
        let groups: Vec<Vec<u8>> = all(&s, KEX_REPLY_31).into_iter().take(4).collect();
        for request in &requests {
            // min || n || max (34), or n alone (30): uint32s, hashed as they are
            let sizes = match (request[0], request.len()) {
                (34, l) if l >= 13 => &request[1..13],
                (KEX_INIT_30, l) if l >= 5 => &request[1..5],
                _ => continue,
            };
            for group in &groups {
                let mut rg = &group[1..];
                let (Some(p), Some(g)) = (take_field(&mut rg), take_field(&mut rg)) else {
                    continue;
                };
                for init in inits.iter().take(4) {
                    let mut ri = &init[1..];
                    let Some(e) = take_field(&mut ri) else {
                        continue;
                    };
                    for reply in replies.iter().take(4) {
                        let mut rr = &reply[1..];
                        let (Some(k_s), Some(f), Some(sig)) = (
                            take_field(&mut rr),
                            take_field(&mut rr),
                            take_field(&mut rr),
                        ) else {
                            continue;
                        };
                        // the mpints as on the wire, and re-encoded canonically
                        let wire = [p, g, e, f].map(|x| x.to_vec());
                        let canonical = [p, g, e, f].map(canonical_mpint_field);
                        let mut variants = vec![wire];
                        if canonical != variants[0] {
                            variants.push(canonical);
                        }
                        for [p, g, e, f] in variants {
                            let h = hash.digest(&[
                                &ssh_string(&v_c),
                                &ssh_string(&v_s),
                                &ssh_string(&i_c),
                                &ssh_string(&i_s),
                                k_s,
                                sizes,
                                &p,
                                &g,
                                &e,
                                &f,
                                &rec.k,
                            ]);
                            pairs.push(KexTranscript {
                                h,
                                host_key: k_s[4..].to_vec(),
                                signature: sig[4..].to_vec(),
                            });
                        }
                    }
                }
            }
        }
    }
    for init in inits.iter().filter(|_| !gex) {
        for reply in &replies {
            let mut ri = &init[1..];
            let mut rr = &reply[1..];
            let (Some(q_c), Some(k_s), Some(q_s), Some(sig)) = (
                take_field(&mut ri),
                take_field(&mut rr),
                take_field(&mut rr),
                take_field(&mut rr),
            ) else {
                continue;
            };
            // the public values as on the wire, and for the fixed-group DH methods (whose e and f
            // are mpints) also re-encoded canonically
            let mut publics = vec![(q_c.to_vec(), q_s.to_vec())];
            if algs.kex.starts_with("diffie-hellman-group") && !algs.kex.contains("group-exchange")
            {
                let canonical = (canonical_mpint_field(q_c), canonical_mpint_field(q_s));
                if canonical != publics[0] {
                    publics.push(canonical);
                }
            }
            for (q_c, q_s) in publics {
                let h = hash.digest(&[
                    &ssh_string(&v_c),
                    &ssh_string(&v_s),
                    &ssh_string(&i_c),
                    &ssh_string(&i_s),
                    k_s,
                    &q_c,
                    &q_s,
                    &rec.k,
                ]);
                pairs.push(KexTranscript {
                    h,
                    host_key: k_s[4..].to_vec(),
                    signature: sig[4..].to_vec(),
                });
            }
        }
    }
    Ok(KexCandidates {
        replies_seen: replies.len(),
        inits_seen: inits.len(),
        pairs,
        library_h: rec.h.clone(),
    })
}

/// The canonical encoding (RFC 4251 §5) of an mpint field (length and bytes): no superfluous
/// leading zero, for a non-negative value. A library hashes the value it parsed, re-encoded: a wire
/// field with extra leading zeros hashes differently.
fn canonical_mpint_field(field: &[u8]) -> Vec<u8> {
    let v = &field[4..];
    let mut start = 0;
    while start + 1 < v.len() && v[start] == 0 && v[start + 1] & 0x80 == 0 {
        start += 1;
    }
    if v.len() == 1 && v[0] == 0 {
        start = 1; // zero is the empty mpint
    }
    ssh_string(&v[start..])
}

/// What [`kex_candidates`] found for one key exchange.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KexCandidates {
    pub replies_seen: usize,
    pub inits_seen: usize,
    pub pairs: Vec<KexTranscript>,
    /// The H the library recorded for this key exchange.
    pub library_h: Vec<u8>,
}

impl KexCandidates {
    /// The pair whose recomputed H is the library's.
    pub fn matching(&self) -> Option<&KexTranscript> {
        self.pairs.iter().find(|p| p.h == self.library_h)
    }
}

/// Key exchange `epoch`'s transcript: the pair of [`kex_candidates`] (all events) whose H is the
/// library's, else the first pair.
pub fn kex_transcript(
    log: &WireLog,
    decrypted: &Decrypted,
    epoch: usize,
) -> Result<KexTranscript, String> {
    let c = kex_candidates(log, decrypted, epoch, usize::MAX)?;
    if c.inits_seen == 0 || c.replies_seen == 0 {
        return Err(format!("epoch {epoch}: KEX init or reply not seen"));
    }
    c.matching()
        .or(c.pairs.first())
        .cloned()
        .ok_or_else(|| format!("epoch {epoch}: KEX init or reply did not parse"))
}

/// Recompute the H of each key exchange the library recorded, from the wire, against its record.
pub fn exchange_hashes(log: &WireLog, decrypted: &Decrypted) -> Vec<HashCheck> {
    (0..log.keys().len())
        .map(|epoch| match kex_transcript(log, decrypted, epoch) {
            Ok(t) if t.h == log.keys()[epoch].h => HashCheck::Agrees,
            Ok(t) => HashCheck::Differs {
                wire: t.h,
                library: log.keys()[epoch].h.clone(),
            },
            Err(why) => HashCheck::Unchecked(why),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wiretap::test_packet;

    fn name_list(names: &str) -> Vec<u8> {
        ssh_string(names.as_bytes())
    }

    fn kexinit(kex: &str, enc: &str, mac: &str) -> Vec<u8> {
        let mut p = vec![KEXINIT];
        p.extend([7u8; 16]);
        for l in [
            kex,
            "rsa-sha2-256",
            enc,
            enc,
            mac,
            mac,
            "none",
            "none",
            "",
            "",
        ] {
            p.extend(name_list(l));
        }
        p.extend([0, 0, 0, 0, 0]);
        p
    }

    #[test]
    fn negotiation_takes_the_first_client_choice_the_server_has() {
        let c = Kexinit::parse(&kexinit(
            "curve25519-sha256,ext-info-c,kex-strict-c-v00@openssh.com",
            "chacha20-poly1305@openssh.com,aes256-gcm@openssh.com",
            "hmac-sha2-256",
        ))
        .unwrap();
        let s = Kexinit::parse(&kexinit(
            "ecdh-sha2-nistp256,curve25519-sha256,kex-strict-s-v00@openssh.com",
            "aes256-gcm@openssh.com",
            "hmac-sha2-512",
        ))
        .unwrap();
        let a = negotiate(&c, &s).unwrap();
        assert_eq!(a.kex, "curve25519-sha256");
        assert_eq!(a.enc[0], "aes256-gcm@openssh.com");
        assert_eq!(a.mac[0], ""); // no common MAC: fine with an AEAD cipher
        assert!(strict_kex(&c, &s));
        assert!(!strict_kex(&s, &c));
    }

    #[test]
    fn kex_hashes() {
        for (kex, h) in [
            ("curve25519-sha256", Some(Hash::Sha256)),
            ("curve25519-sha256@libssh.org", Some(Hash::Sha256)),
            ("ecdh-sha2-nistp256", Some(Hash::Sha256)),
            ("ecdh-sha2-nistp384", Some(Hash::Sha384)),
            ("ecdh-sha2-nistp521", Some(Hash::Sha512)),
            ("diffie-hellman-group16-sha512", Some(Hash::Sha512)),
            ("sntrup761x25519-sha512@openssh.com", Some(Hash::Sha512)),
            ("mlkem768x25519-sha256", Some(Hash::Sha256)),
            ("mlkem768nistp256-sha256", Some(Hash::Sha256)),
            ("mlkem1024nistp384-sha384", Some(Hash::Sha384)),
            ("diffie-hellman-group-exchange-sha256", Some(Hash::Sha256)),
            ("diffie-hellman-group14-sha1", None),
        ] {
            assert_eq!(Hash::of_kex(kex), h, "{kex}");
        }
    }

    /// The guard of the oracle's scope: every packet protection the mapper (`fn_crypto`) can seal,
    /// the oracle opens, with keys derived from the same K, H and session id. Extend this test with
    /// every cipher added to the mapper (and the oracle with it).
    #[test]
    fn the_oracle_opens_everything_the_mapper_seals() {
        use puffin::codec::{Codec, Reader};

        use crate::ssh::fn_impl::fn_crypto::{
            fn_derive_aes_key_s2c, fn_derive_ctr_iv_s2c, fn_derive_ctr_key_s2c,
            fn_derive_enc_key_s2c, fn_derive_iv_s2c, fn_derive_mac_key_s2c, fn_encrypt_packet,
            fn_encrypt_packet_aesgcm, fn_encrypt_packet_ctr,
        };
        use crate::ssh::message::{ExchangeHash, SessionId, SharedSecret, SshMessage};

        let shared = vec![0x42u8; 32];
        let h = vec![0x11u8; 32];
        let (k, eh, sid) = (
            SharedSecret::new(shared.clone()),
            ExchangeHash::new(h.clone()),
            SessionId::new(h.clone()),
        );
        // The mapper hashes K as an mpint of the shared secret: the key record holds that encoding.
        let mut mpint = shared.clone();
        if mpint[0] & 0x80 != 0 {
            mpint.insert(0, 0);
        }
        let rec = KeyRecord {
            k: ssh_string(&mpint),
            h: h.clone(),
            session_id: h.clone(),
        };
        // SERVICE_ACCEPT "ssh-userauth"
        let payload = [vec![6u8], ssh_string(b"ssh-userauth")].concat();
        let msg = SshMessage::read(&mut Reader::init(&payload)).unwrap();
        let seq0 = 3u32; // the first sealed packet after banner, KEXINIT, reply and NEWKEYS

        let check = |name: &str, mac: &str, wire: Vec<u8>, first_len: usize| {
            let mut opener = Opener::new(name, mac, Hash::Sha256, &rec, false).unwrap();
            let (n, first, frame) = opener
                .open(&wire, seq0)
                .unwrap()
                .unwrap_or_else(|| panic!("{name}: incomplete"));
            assert_eq!(
                (n, first),
                (first_len, payload.clone()),
                "{name}: first packet"
            );
            // the mapper's packets are within RFC 4253 §6's bounds for each cipher (FR2)
            assert_eq!(frame.faults(), None, "{name}: {frame:?}");
            assert_eq!(frame.cipher, Some(name), "{name}");
            let (_, second, _) = opener.open(&wire[n..], seq0 + 1).unwrap().unwrap();
            assert_eq!(second, payload, "{name}: second packet");
            assert_eq!(
                opener.open(&wire[n..n + 10], seq0 + 1),
                Ok(None),
                "{name}: partial"
            );
        };

        // aes256-gcm@openssh.com
        let key = fn_derive_aes_key_s2c(&k, &eh, &sid).unwrap();
        let iv = fn_derive_iv_s2c(&k, &eh, &sid).unwrap();
        let mut wire = Vec::new();
        let mut first_len = 0;
        for counter in 0..2u32 {
            fn_encrypt_packet_aesgcm(&msg, &key, &iv, &counter)
                .unwrap()
                .encode(&mut wire);
            if counter == 0 {
                first_len = wire.len();
            }
        }
        check("aes256-gcm@openssh.com", "", wire, first_len);

        // chacha20-poly1305@openssh.com
        let key = fn_derive_enc_key_s2c(&k, &eh, &sid).unwrap();
        let mut wire = Vec::new();
        for seq in [seq0, seq0 + 1] {
            fn_encrypt_packet(&msg, &key, &seq)
                .unwrap()
                .encode(&mut wire);
            if seq == seq0 {
                first_len = wire.len();
            }
        }
        check("chacha20-poly1305@openssh.com", "", wire.clone(), first_len);
        check("chacha20-poly1305", "", wire, first_len);

        // aes256-ctr with hmac-sha2-256 (the keystream runs on across packets)
        let (key, iv, mac) = (
            fn_derive_ctr_key_s2c(&k, &eh, &sid).unwrap(),
            fn_derive_ctr_iv_s2c(&k, &eh, &sid).unwrap(),
            fn_derive_mac_key_s2c(&k, &eh, &sid).unwrap(),
        );
        let mut wire = Vec::new();
        fn_encrypt_packet_ctr(&msg, &key, &iv, &mac, &0, &seq0)
            .unwrap()
            .encode(&mut wire);
        first_len = wire.len();
        let blocks = ((first_len - 32) / 16) as u32;
        fn_encrypt_packet_ctr(&msg, &key, &iv, &mac, &blocks, &(seq0 + 1))
            .unwrap()
            .encode(&mut wire);
        check("aes256-ctr", "hmac-sha2-256", wire, first_len);
    }

    #[test]
    fn mpints_are_canonicalised() {
        assert_eq!(
            canonical_mpint_field(&ssh_string(&[0, 0, 0x12])),
            ssh_string(&[0x12])
        );
        assert_eq!(
            canonical_mpint_field(&ssh_string(&[0, 0x80])),
            ssh_string(&[0, 0x80])
        );
        assert_eq!(
            canonical_mpint_field(&ssh_string(&[0, 0, 0x80])),
            ssh_string(&[0, 0x80])
        );
        assert_eq!(canonical_mpint_field(&ssh_string(&[0])), ssh_string(&[]));
        assert_eq!(
            canonical_mpint_field(&ssh_string(&[0x7f, 0])),
            ssh_string(&[0x7f, 0])
        );
    }

    #[test]
    fn a_log_without_keys_says_so() {
        let mut log = WireLog::new(Role::Client);
        let mut out = b"SSH-2.0-c\r\n".to_vec();
        out.extend(test_packet(&kexinit(
            "curve25519-sha256",
            "aes256-gcm@openssh.com",
            "",
        )));
        out.extend(test_packet(&[NEWKEYS]));
        out.extend([0u8; 40]);
        log.record_outbound(&out);
        let mut inb = b"SSH-2.0-s\r\n".to_vec();
        inb.extend(test_packet(&kexinit(
            "curve25519-sha256",
            "aes256-gcm@openssh.com",
            "",
        )));
        log.record_inbound(&inb);
        let d = decrypt(&log);
        assert!(
            matches!(d.tail_out, Tail::NoKeys { bytes: 40, .. }),
            "{:?}",
            d.tail_out
        );
        assert_eq!(d.tail_in, Tail::Complete);
        assert!(d.packets.is_empty());
    }
}
