//! What the wire oracle needs to judge a proof of identity on its own (plan §5.1–§5.2): the
//! credentials the servers authorize, and signature verification independent of the PUT's library.
//!
//! - The allow-list is read from `sshpuffin/include/puffin/ssh_authorized_creds.h`, the header both
//!   harnesses enforce, so there is one source of truth.
//! - Signatures: RSA with rsa-sha2-256 / rsa-sha2-512 (RFC 8332), over the exchange hash H (RFC 4253
//!   §8) or the user-authentication data (RFC 4252 §7). Other key or signature types are
//!   `Unsupported`, which makes the check that needs them inconclusive, never a violation.

use once_cell::sync::Lazy;
use rsa::signature::Verifier;
use sha2::{Digest, Sha256, Sha512};

/// The header both harnesses compile in.
const CREDS_HEADER: &str = include_str!("../include/puffin/ssh_authorized_creds.h");

/// The servers' allow-list: (user, SHA-256 of the public-key blob) and (user, password).
#[derive(Debug, Default)]
pub struct Authorized {
    pub keys: Vec<(String, [u8; 32])>,
    pub passwords: Vec<(String, Vec<u8>)>,
}

impl Authorized {
    pub fn key(&self, user: &[u8], key_blob: &[u8]) -> bool {
        let fp: [u8; 32] = Sha256::digest(key_blob).into();
        self.keys.iter().any(|(u, f)| u.as_bytes() == user && *f == fp)
    }

    pub fn password(&self, user: &[u8], password: &[u8]) -> bool {
        self.passwords
            .iter()
            .any(|(u, p)| u.as_bytes() == user && p == password)
    }
}

/// Strip C comments, so that the quoted words inside them are not read as entries.
fn strip_comments(c: &str) -> String {
    let mut out = String::with_capacity(c.len());
    let mut rest = c;
    while let Some(i) = rest.find("/*") {
        out.push_str(&rest[..i]);
        rest = rest[i + 2..].split_once("*/").map_or("", |(_, after)| after);
    }
    out.push_str(rest);
    out.lines()
        .map(|l| l.split("//").next().unwrap_or(""))
        .collect::<Vec<_>>()
        .join("\n")
}

/// The initializer of `name[] = { ... };`.
fn array_body<'a>(c: &'a str, name: &str) -> Option<&'a str> {
    let open = format!("{name}[] = {{");
    let start = c.find(&open)? + open.len();
    let end = start + c[start..].find("};")?;
    Some(&c[start..end])
}

/// The quoted strings of `s`, in order.
fn quoted(s: &str) -> Vec<String> {
    s.split('"').skip(1).step_by(2).map(str::to_owned).collect()
}

fn parse_authorized(header: &str) -> Authorized {
    let c = strip_comments(header);
    let mut auth = Authorized::default();
    if let Some(body) = array_body(&c, "SSH_AUTHORIZED_KEYS") {
        // entries: {"user", {0x.., ...}}
        for entry in body.split("}}").filter(|e| e.contains('"')) {
            let (Some(user), Some((_, bytes))) = (quoted(entry).into_iter().next(), entry.rsplit_once('{')) else {
                continue;
            };
            let fp: Vec<u8> = bytes
                .split(',')
                .filter_map(|b| u8::from_str_radix(b.trim().trim_start_matches("0x"), 16).ok())
                .collect();
            if let Ok(fp) = fp.try_into() {
                auth.keys.push((user, fp));
            }
        }
    }
    if let Some(body) = array_body(&c, "SSH_AUTHORIZED_PW") {
        // entries: {"user", "password"}
        for entry in body.split('}').filter(|e| e.contains('"')) {
            if let [user, pw] = quoted(entry).as_slice() {
                auth.passwords.push((user.clone(), pw.as_bytes().to_vec()));
            }
        }
    }
    auth
}

/// The allow-list of the harnesses, parsed once.
pub static AUTHORIZED: Lazy<Authorized> = Lazy::new(|| parse_authorized(CREDS_HEADER));

/// Read an SSH `string` (RFC 4251 §5) off the front of `r`.
pub(crate) fn take_string<'a>(r: &mut &'a [u8]) -> Option<&'a [u8]> {
    let len = u32::from_be_bytes(r.get(..4)?.try_into().ok()?) as usize;
    let s = r.get(4..4usize.checked_add(len)?)?;
    *r = &r[4 + len..];
    Some(s)
}

/// The outcome of verifying a signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SigCheck {
    Valid,
    Invalid,
    /// A key or signature type this module does not verify.
    Unsupported,
}

/// Verify `signature` (an SSH signature blob: string algorithm, string signature) by `key_blob` (an
/// SSH public-key blob) over `data`. Only "ssh-rsa" keys with rsa-sha2-256 or rsa-sha2-512.
pub fn verify(key_blob: &[u8], signature: &[u8], data: &[u8]) -> SigCheck {
    let mut k = key_blob;
    let mut sg = signature;
    let (Some(key_type), Some(sig_alg), Some(sig)) =
        (take_string(&mut k), take_string(&mut sg), take_string(&mut sg))
    else {
        return SigCheck::Invalid;
    };
    if key_type != b"ssh-rsa" {
        return SigCheck::Unsupported;
    }
    let (Some(e), Some(n)) = (take_string(&mut k), take_string(&mut k)) else {
        return SigCheck::Invalid;
    };
    let Ok(public) = rsa::RsaPublicKey::new(
        rsa::BigUint::from_bytes_be(n),
        rsa::BigUint::from_bytes_be(e),
    ) else {
        return SigCheck::Invalid;
    };
    let Ok(sig) = rsa::pkcs1v15::Signature::try_from(sig) else {
        return SigCheck::Invalid;
    };
    let ok = match sig_alg {
        b"rsa-sha2-256" => rsa::pkcs1v15::VerifyingKey::<Sha256>::new(public)
            .verify(data, &sig)
            .is_ok(),
        b"rsa-sha2-512" => rsa::pkcs1v15::VerifyingKey::<Sha512>::new(public)
            .verify(data, &sig)
            .is_ok(),
        _ => return SigCheck::Unsupported,
    };
    if ok {
        SigCheck::Valid
    } else {
        SigCheck::Invalid
    }
}

/// A USERAUTH_REQUEST (RFC 4252 §5), as far as the oracle reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserauthRequest {
    pub user: Vec<u8>,
    pub service: Vec<u8>,
    pub method: Vec<u8>,
    pub credential: Credential,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Credential {
    /// "none", or a method that carries no secret the oracle checks.
    None,
    /// "password": the password (RFC 4252 §8; a change request is read as its old password).
    Password(Vec<u8>),
    /// "publickey" without a signature: a query (RFC 4252 §7).
    KeyQuery { key_blob: Vec<u8> },
    /// "publickey" with a signature, and the data it must sign (RFC 4252 §7).
    KeySignature {
        key_blob: Vec<u8>,
        signature: Vec<u8>,
        /// The request without its signature field: the signed data is the session id (as a
        /// string) followed by this.
        signed_suffix: Vec<u8>,
    },
}

impl UserauthRequest {
    /// Parse a USERAUTH_REQUEST payload (message number 50 first).
    pub fn parse(payload: &[u8]) -> Option<Self> {
        if payload.first() != Some(&50) {
            return None;
        }
        let mut r = &payload[1..];
        let user = take_string(&mut r)?.to_vec();
        let service = take_string(&mut r)?.to_vec();
        let method = take_string(&mut r)?.to_vec();
        let credential = match method.as_slice() {
            b"password" => {
                let _change = *r.first()?;
                r = &r[1..];
                Credential::Password(take_string(&mut r)?.to_vec())
            }
            b"publickey" => {
                let has_sig = *r.first()? != 0;
                r = &r[1..];
                let _alg = take_string(&mut r)?;
                let key_blob = take_string(&mut r)?.to_vec();
                if has_sig {
                    let signed_len = payload.len() - r.len();
                    let signature = take_string(&mut r)?.to_vec();
                    Credential::KeySignature {
                        key_blob,
                        signature,
                        signed_suffix: payload[..signed_len].to_vec(),
                    }
                } else {
                    Credential::KeyQuery { key_blob }
                }
            }
            _ => Credential::None,
        };
        Some(Self {
            user,
            service,
            method,
            credential,
        })
    }

    /// Whether this request proves an authorized identity in the session `session_id`: an
    /// authorized password, or a signature that verifies over this session's RFC 4252 §7 data by a
    /// key authorized for the user. `Unsupported` if the signature is of a type not verified here.
    pub fn proves(&self, session_id: &[u8]) -> SigCheck {
        match &self.credential {
            Credential::Password(pw) if AUTHORIZED.password(&self.user, pw) => SigCheck::Valid,
            Credential::KeySignature {
                key_blob,
                signature,
                signed_suffix,
            } if AUTHORIZED.key(&self.user, key_blob) => {
                let data = [&(session_id.len() as u32).to_be_bytes()[..], session_id, signed_suffix].concat();
                verify(key_blob, signature, &data)
            }
            _ => SigCheck::Invalid,
        }
    }

    /// The SHA-256 fingerprint of the public key, for a publickey request.
    pub fn key_fingerprint(&self) -> Option<[u8; 32]> {
        match &self.credential {
            Credential::KeyQuery { key_blob } | Credential::KeySignature { key_blob, .. } => {
                Some(Sha256::digest(key_blob).into())
            }
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_allow_list_is_the_headers() {
        let a = &*AUTHORIZED;
        assert_eq!(a.keys.len(), 2, "{a:?}");
        assert_eq!(a.keys[0].0, "user");
        assert_eq!(a.keys[0].1[..2], [0xa4, 0x9e]);
        assert_eq!(a.keys[1].0, "userb");
        assert_eq!(a.keys[1].1[31], 0x0a);
        assert!(a.password(b"user", b"test"));
        assert!(a.password(b"userb", b"testb"));
        assert!(!a.password(b"userc", b"testc"), "identity C is not authorized");
        assert!(!a.password(b"user", b"testb"));
    }

    /// The seeds' own signing (key A = the embedded server host key) verifies, and a changed byte
    /// does not.
    #[test]
    fn verifies_the_seed_signatures() {
        use crate::ssh::fn_impl::fn_crypto::{fn_server_rsa_pubkey_bytes, fn_sign_exchange_hash};
        use crate::ssh::message::ExchangeHash;
        let h = vec![9u8; 32];
        let raw = fn_sign_exchange_hash(&ExchangeHash::new(h.clone())).unwrap();
        // without the outer length that the K_S position adds
        let key_blob = fn_server_rsa_pubkey_bytes().unwrap().0[4..].to_vec();
        let blob = |s: &[u8]| [&(s.len() as u32).to_be_bytes()[..], s].concat();
        let sig = [blob(b"rsa-sha2-256"), blob(&raw.0)].concat();
        assert_eq!(verify(&key_blob, &sig, &h), SigCheck::Valid);
        assert_eq!(verify(&key_blob, &sig, &[8u8; 32]), SigCheck::Invalid);
        let ed = [blob(b"ssh-ed25519"), blob(&[1; 32])].concat();
        assert_eq!(verify(&ed, &sig, &h), SigCheck::Unsupported);
    }

    #[test]
    fn parses_userauth_requests() {
        let s = |b: &[u8]| [&(b.len() as u32).to_be_bytes()[..], b].concat();
        let pw = [vec![50], s(b"user"), s(b"ssh-connection"), s(b"password"), vec![0], s(b"test")].concat();
        let r = UserauthRequest::parse(&pw).unwrap();
        assert_eq!(r.credential, Credential::Password(b"test".to_vec()));
        assert_eq!(r.proves(b"sid"), SigCheck::Valid);
        let q = [vec![50], s(b"user"), s(b"ssh-connection"), s(b"publickey"), vec![0], s(b"rsa-sha2-256"), s(b"blob")].concat();
        assert!(matches!(UserauthRequest::parse(&q).unwrap().credential, Credential::KeyQuery { .. }));
        let signed = [&q[..], &s(b"sig")].concat();
        let mut signed = signed;
        // the "has signature" boolean is after the method
        let flag = 1 + 4 + 4 + 4 + 14 + 4 + 9;
        signed[flag] = 1;
        match UserauthRequest::parse(&signed).unwrap().credential {
            Credential::KeySignature { signature, signed_suffix, .. } => {
                assert_eq!(signature, b"sig");
                assert_eq!(signed_suffix.len(), signed.len() - 4 - 3);
            }
            other => panic!("{other:?}"),
        }
    }
}
