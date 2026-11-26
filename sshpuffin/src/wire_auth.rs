//! What the wire oracle needs to judge a proof of identity on its own (plan §5.1–§5.2): the
//! credentials the servers authorize, and signature verification independent of the PUT's library.
//!
//! - The allow-list is read from `sshpuffin/include/puffin/ssh_authorized_creds.h`, the header both
//!   harnesses enforce, so there is one source of truth. It is tokenized like C (comments, string
//!   literals, braces), and a header this module cannot read makes every proof `Unsupported`, never a
//!   violation.
//! - Signatures: RSA with rsa-sha2-256 / rsa-sha2-512 (RFC 8332), over the exchange hash H (RFC 4253
//!   §8) or the user-authentication data (RFC 4252 §7). Other real SSH key or signature types are
//!   `Unsupported` (the check that needs them is inconclusive). A malformed blob or a name that is no
//!   SSH algorithm is `Invalid`.
//! - **Scope: the mapper's signatures.** The mapper (`crate::ssh::fn_impl::fn_crypto`) signs with
//!   rsa-sha2-256 only, by RSA keys. Extending the mapper to another signature or key type requires
//!   extending `verify` accordingly.

use once_cell::sync::Lazy;
use rsa::signature::Verifier;
use sha2::{Digest, Sha256, Sha512};

/// The header both harnesses compile in.
const CREDS_HEADER: &str = include_str!("../include/puffin/ssh_authorized_creds.h");

/// The servers' allow-list: (user, SHA-256 of the public-key blob) and (user, password).
#[derive(Debug, Default, PartialEq, Eq)]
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

// ── A small C tokenizer for the header ───────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq)]
enum Tok {
    Str(String),
    Num(u64),
    Ident(String),
    Punct(char),
}

/// Tokenize C: comments (`//`, `/* */`) and string literals (with `\` escapes) are honoured, so a
/// `//` inside a string or a `/*` inside a line comment cannot swallow entries. `None` on an
/// unterminated string or comment, or a malformed number.
fn tokenize(c: &str) -> Option<Vec<Tok>> {
    let b = c.as_bytes();
    let mut i = 0;
    let mut out = Vec::new();
    while i < b.len() {
        let ch = b[i];
        if ch.is_ascii_whitespace() {
            i += 1;
        } else if b[i..].starts_with(b"//") {
            while i < b.len() && b[i] != b'\n' {
                i += 1;
            }
        } else if b[i..].starts_with(b"/*") {
            let end = c[i + 2..].find("*/")?;
            i += 2 + end + 2;
        } else if ch == b'#' {
            // a preprocessor line: skip it (with its continuations)
            while i < b.len() && b[i] != b'\n' {
                if b[i] == b'\\' && i + 1 < b.len() {
                    i += 1;
                }
                i += 1;
            }
        } else if ch == b'"' {
            let mut s = Vec::new();
            i += 1;
            loop {
                match *b.get(i)? {
                    b'"' => break,
                    b'\\' => {
                        let e = *b.get(i + 1)?;
                        s.push(match e {
                            b'n' => b'\n',
                            b't' => b'\t',
                            b'0' => 0,
                            other => other,
                        });
                        i += 2;
                    }
                    other => {
                        s.push(other);
                        i += 1;
                    }
                }
            }
            i += 1;
            out.push(Tok::Str(String::from_utf8(s).ok()?));
        } else if ch.is_ascii_digit() {
            let start = i;
            while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
                i += 1;
            }
            let lit = c[start..i].trim_end_matches(['u', 'U', 'l', 'L']);
            let n = if let Some(hex) = lit.strip_prefix("0x").or_else(|| lit.strip_prefix("0X")) {
                u64::from_str_radix(hex, 16).ok()?
            } else {
                lit.parse().ok()?
            };
            out.push(Tok::Num(n));
        } else if ch.is_ascii_alphabetic() || ch == b'_' {
            let start = i;
            while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
                i += 1;
            }
            out.push(Tok::Ident(c[start..i].to_owned()));
        } else {
            out.push(Tok::Punct(ch as char));
            i += 1;
        }
    }
    Some(out)
}

/// The tokens of the initializer of `name [ ] = { ... } ;`, without its outer braces.
fn initializer<'a>(toks: &'a [Tok], name: &str) -> Option<&'a [Tok]> {
    let at = toks.windows(5).position(|w| {
        w[0] == Tok::Ident(name.into())
            && w[1] == Tok::Punct('[')
            && w[2] == Tok::Punct(']')
            && w[3] == Tok::Punct('=')
            && w[4] == Tok::Punct('{')
    })?;
    let body = &toks[at + 5..];
    let mut depth = 1usize;
    for (i, t) in body.iter().enumerate() {
        match t {
            Tok::Punct('{') => depth += 1,
            Tok::Punct('}') => {
                depth -= 1;
                if depth == 0 {
                    return (body.get(i + 1) == Some(&Tok::Punct(';'))).then_some(&body[..i]);
                }
            }
            _ => {}
        }
    }
    None
}

/// Split an initializer into its top-level `{ ... }` entries (their inner tokens).
fn entries(body: &[Tok]) -> Option<Vec<&[Tok]>> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < body.len() {
        match &body[i] {
            Tok::Punct(',') => i += 1,
            Tok::Punct('{') => {
                let mut depth = 1usize;
                let start = i + 1;
                i += 1;
                while depth > 0 {
                    match body.get(i)? {
                        Tok::Punct('{') => depth += 1,
                        Tok::Punct('}') => depth -= 1,
                        _ => {}
                    }
                    i += 1;
                }
                out.push(&body[start..i - 1]);
            }
            _ => return None,
        }
    }
    Some(out)
}

fn parse_authorized(header: &str) -> Option<Authorized> {
    let toks = tokenize(header)?;
    let mut auth = Authorized::default();
    for entry in entries(initializer(&toks, "SSH_AUTHORIZED_KEYS")?)? {
        // "user" , { n , n , ... }
        let [Tok::Str(user), Tok::Punct(','), Tok::Punct('{'), bytes @ .., Tok::Punct('}')] = entry else {
            return None;
        };
        let fp: Vec<u8> = bytes
            .iter()
            .filter(|t| **t != Tok::Punct(','))
            .map(|t| match t {
                Tok::Num(n) if *n <= 0xff => Some(*n as u8),
                _ => None,
            })
            .collect::<Option<_>>()?;
        auth.keys.push((user.clone(), fp.try_into().ok()?));
    }
    for entry in entries(initializer(&toks, "SSH_AUTHORIZED_PW")?)? {
        let [Tok::Str(user), Tok::Punct(','), Tok::Str(pw)] = entry else {
            return None;
        };
        auth.passwords.push((user.clone(), pw.as_bytes().to_vec()));
    }
    Some(auth)
}

/// The allow-list of the harnesses, parsed once: `None` if the header could not be read.
pub static AUTHORIZED: Lazy<Option<Authorized>> = Lazy::new(|| parse_authorized(CREDS_HEADER));

// ── Signatures ───────────────────────────────────────────────────────────────

/// Read an SSH `string` (RFC 4251 §5) off the front of `r`.
pub(crate) fn take_string<'a>(r: &mut &'a [u8]) -> Option<&'a [u8]> {
    let len = u32::from_be_bytes(r.get(..4)?.try_into().ok()?) as usize;
    let s = r.get(4..4usize.checked_add(len)?)?;
    *r = &r[4 + len..];
    Some(s)
}

/// A non-negative mpint (RFC 4251 §5): `None` if empty or negative.
fn positive_mpint(m: &[u8]) -> Option<rsa::BigUint> {
    (!m.is_empty() && m[0] & 0x80 == 0).then(|| rsa::BigUint::from_bytes_be(m))
}

/// The outcome of verifying a signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SigCheck {
    Valid,
    Invalid,
    /// A real SSH key or signature type this module does not verify, or an unreadable allow-list.
    Unsupported,
}

/// SSH key and signature algorithm names this module does not verify but are real (RFC 4253 §6.6,
/// RFC 5656, RFC 8709, OpenSSH `PROTOCOL.certkeys` and `PROTOCOL.u2f`): `Unsupported`, not `Invalid`.
fn known_unverified(name: &[u8]) -> bool {
    let name = String::from_utf8_lossy(name);
    name == "ssh-rsa"
        || name == "ssh-dss"
        || name.starts_with("ssh-ed25519")
        || name.starts_with("ssh-ed448")
        || name.starts_with("ecdsa-sha2-")
        || name.starts_with("sk-")
        || name.starts_with("rsa-sha2-") && name.contains("-cert-")
        || name.contains("-cert-v01@openssh.com")
        || name.starts_with("x509v3-")
}

/// Verify `signature` (an SSH signature blob: string algorithm, string signature) by `key_blob` (an
/// SSH public-key blob) over `data`. Only "ssh-rsa" keys with rsa-sha2-256 or rsa-sha2-512; a
/// signature shorter than the modulus is left-padded with zeros, as RFC 8332 §3 requires of
/// verifiers. Blobs with trailing bytes or negative integers are `Invalid`.
pub fn verify(key_blob: &[u8], signature: &[u8], data: &[u8]) -> SigCheck {
    let mut k = key_blob;
    let mut sg = signature;
    let (Some(key_type), Some(sig_alg), Some(sig)) =
        (take_string(&mut k), take_string(&mut sg), take_string(&mut sg))
    else {
        return SigCheck::Invalid;
    };
    if !sg.is_empty() {
        return SigCheck::Invalid;
    }
    if key_type != b"ssh-rsa" {
        return if known_unverified(key_type) { SigCheck::Unsupported } else { SigCheck::Invalid };
    }
    let (Some(e), Some(n)) = (take_string(&mut k), take_string(&mut k)) else {
        return SigCheck::Invalid;
    };
    if !k.is_empty() {
        return SigCheck::Invalid;
    }
    let (Some(e), Some(n)) = (positive_mpint(e), positive_mpint(n)) else {
        return SigCheck::Invalid;
    };
    let Ok(public) = rsa::RsaPublicKey::new(n, e) else {
        return SigCheck::Invalid;
    };
    let size = rsa::traits::PublicKeyParts::size(&public);
    if sig.len() > size {
        return SigCheck::Invalid;
    }
    let padded = [vec![0u8; size - sig.len()], sig.to_vec()].concat();
    let Ok(sig) = rsa::pkcs1v15::Signature::try_from(padded.as_slice()) else {
        return SigCheck::Invalid;
    };
    let ok = match sig_alg {
        b"rsa-sha2-256" => rsa::pkcs1v15::VerifyingKey::<Sha256>::new(public)
            .verify(data, &sig)
            .is_ok(),
        b"rsa-sha2-512" => rsa::pkcs1v15::VerifyingKey::<Sha512>::new(public)
            .verify(data, &sig)
            .is_ok(),
        other if known_unverified(other) => return SigCheck::Unsupported,
        _ => return SigCheck::Invalid,
    };
    if ok {
        SigCheck::Valid
    } else {
        SigCheck::Invalid
    }
}

// ── User-authentication requests ─────────────────────────────────────────────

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
    /// "password" (RFC 4252 §8): the password, and the new one of a change request.
    Password { password: Vec<u8>, new: Option<Vec<u8>> },
    /// "publickey" without a signature: a query (RFC 4252 §7).
    KeyQuery { algorithm: Vec<u8>, key_blob: Vec<u8> },
    /// "publickey" with a signature, and the data it must sign (RFC 4252 §7).
    KeySignature {
        algorithm: Vec<u8>,
        key_blob: Vec<u8>,
        signature: Vec<u8>,
        /// The request without its signature field, with the "has signature" boolean as TRUE (1),
        /// which is what RFC 4252 §7 signs. The signed data is the session id (as a string) and this.
        signed_suffix: Vec<u8>,
    },
}

impl UserauthRequest {
    /// Parse a USERAUTH_REQUEST payload (message number 50 first). `None` if malformed, trailing
    /// bytes included.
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
                let change = *r.first()? != 0;
                r = &r[1..];
                let password = take_string(&mut r)?.to_vec();
                let new = if change { Some(take_string(&mut r)?.to_vec()) } else { None };
                Credential::Password { password, new }
            }
            b"publickey" => {
                let flag_at = payload.len() - r.len();
                let has_sig = *r.first()? != 0;
                r = &r[1..];
                let algorithm = take_string(&mut r)?.to_vec();
                let key_blob = take_string(&mut r)?.to_vec();
                if has_sig {
                    let signed_len = payload.len() - r.len();
                    let signature = take_string(&mut r)?.to_vec();
                    let mut signed_suffix = payload[..signed_len].to_vec();
                    signed_suffix[flag_at] = 1;
                    Credential::KeySignature {
                        algorithm,
                        key_blob,
                        signature,
                        signed_suffix,
                    }
                } else {
                    Credential::KeyQuery { algorithm, key_blob }
                }
            }
            _ => {
                r = &[]; // the method-specific fields are not read
                Credential::None
            }
        };
        if !r.is_empty() {
            return None;
        }
        Some(Self {
            user,
            service,
            method,
            credential,
        })
    }

    /// Whether this request proves an authorized identity in the session `session_id`, for the
    /// connection service: an authorized password (the old one of a change request), or a
    /// signature over this session's RFC 4252 §7 data, by a key authorized for the user, of the
    /// algorithm the request names.
    pub fn proves(&self, session_id: &[u8]) -> SigCheck {
        let Some(authorized) = &*AUTHORIZED else {
            return SigCheck::Unsupported;
        };
        if self.service != b"ssh-connection" {
            return SigCheck::Invalid;
        }
        match &self.credential {
            Credential::Password { password, .. } if authorized.password(&self.user, password) => {
                SigCheck::Valid
            }
            Credential::KeySignature {
                algorithm,
                key_blob,
                signature,
                signed_suffix,
            } if authorized.key(&self.user, key_blob) => {
                let mut sg = signature.as_slice();
                if take_string(&mut sg) != Some(algorithm.as_slice()) {
                    return SigCheck::Invalid; // the signature is not of the algorithm named
                }
                let data = [&(session_id.len() as u32).to_be_bytes()[..], session_id, signed_suffix].concat();
                verify(key_blob, signature, &data)
            }
            _ => SigCheck::Invalid,
        }
    }

    /// The SHA-256 fingerprint of the public key, for a publickey request.
    pub fn key_fingerprint(&self) -> Option<[u8; 32]> {
        match &self.credential {
            Credential::KeyQuery { key_blob, .. } | Credential::KeySignature { key_blob, .. } => {
                Some(Sha256::digest(key_blob).into())
            }
            _ => None,
        }
    }

    /// Whether the request carries a secret: a password, or a signature.
    pub fn carries_credential(&self) -> bool {
        matches!(self.credential, Credential::Password { .. } | Credential::KeySignature { .. })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(b: &[u8]) -> Vec<u8> {
        [&(b.len() as u32).to_be_bytes()[..], b].concat()
    }

    #[test]
    fn the_allow_list_is_the_headers() {
        let a = AUTHORIZED.as_ref().expect("the header parses");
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

    /// The parser honours C: comments that look like comment openers, strings with `//`, spaced
    /// braces, decimal and upper-case hex bytes. Anything it cannot read is refused whole.
    #[test]
    fn the_header_parser_reads_c_not_patterns() {
        let fp: Vec<String> = (0..32).map(|i| if i % 2 == 0 { format!("0X{i:02X}") } else { i.to_string() }).collect();
        let header = format!(
            "// a line comment with /* in it\n\
             static const SshAuthorizedKey SSH_AUTHORIZED_KEYS [ ] = {{\n\
               /* one */ {{ \"usere\" , {{ {} }} }} ,\n\
             }} ;\n\
             static const SshAuthorizedPassword SSH_AUTHORIZED_PW[] = {{ {{\"u\", \"p//ss\"}}, }};\n",
            fp.join(", ")
        );
        let a = parse_authorized(&header).expect("parses");
        assert_eq!(a.keys.len(), 1);
        assert_eq!(a.keys[0].0, "usere");
        assert_eq!(a.keys[0].1[0], 0);
        assert_eq!(a.keys[0].1[31], 31);
        assert_eq!(a.passwords, vec![("u".to_string(), b"p//ss".to_vec())]);
        // 31 bytes: refused, not truncated
        let short = header.replace(&format!("{}, ", fp[0]), "");
        assert_eq!(parse_authorized(&short), None);
    }

    fn seed_key_and_sig(data: &[u8]) -> (Vec<u8>, Vec<u8>) {
        use crate::ssh::fn_impl::fn_crypto::{fn_server_rsa_pubkey_bytes, fn_sign_exchange_hash};
        use crate::ssh::message::ExchangeHash;
        let raw = fn_sign_exchange_hash(&ExchangeHash::new(data.to_vec())).unwrap();
        // without the outer length that the K_S position adds
        let key_blob = fn_server_rsa_pubkey_bytes().unwrap().0[4..].to_vec();
        (key_blob, raw.0)
    }

    #[test]
    fn verifies_the_seed_signatures_and_refuses_malformed_blobs() {
        let h = vec![9u8; 32];
        let (key_blob, raw) = seed_key_and_sig(&h);
        let sig = [s(b"rsa-sha2-256"), s(&raw)].concat();
        assert_eq!(verify(&key_blob, &sig, &h), SigCheck::Valid);
        assert_eq!(verify(&key_blob, &sig, &[8u8; 32]), SigCheck::Invalid);
        let ed = [s(b"ssh-ed25519"), s(&[1; 32])].concat();
        assert_eq!(verify(&ed, &sig, &h), SigCheck::Unsupported);
        assert_eq!(verify(&[s(b"no-such-key"), s(&[1])].concat(), &sig, &h), SigCheck::Invalid);
        assert_eq!(verify(&key_blob, &[s(b"ssh-rsa"), s(&raw)].concat(), &h), SigCheck::Unsupported);
        assert_eq!(verify(&key_blob, &[s(b"bogus-alg"), s(&raw)].concat(), &h), SigCheck::Invalid);
        // trailing bytes
        assert_eq!(verify(&[&key_blob[..], b"junk"].concat(), &sig, &h), SigCheck::Invalid);
        assert_eq!(verify(&key_blob, &[&sig[..], b"junk"].concat(), &h), SigCheck::Invalid);
    }

    /// RFC 8332 §3: a signature with its leading zero byte stripped must verify.
    #[test]
    fn a_short_rsa_signature_is_left_padded() {
        let (key_blob, _) = seed_key_and_sig(&[0u8; 32]);
        for i in 0u32..4096 {
            let mut msg = [0u8; 32];
            msg[..4].copy_from_slice(&i.to_be_bytes());
            let (_, raw) = seed_key_and_sig(&msg);
            if raw[0] == 0 {
                let short = [s(b"rsa-sha2-256"), s(&raw[1..])].concat();
                assert_eq!(verify(&key_blob, &short, &msg), SigCheck::Valid);
                return;
            }
        }
        panic!("no signature with a leading zero in 4096 tries");
    }

    #[test]
    fn parses_userauth_requests() {
        let pw = [vec![50], s(b"user"), s(b"ssh-connection"), s(b"password"), vec![0], s(b"test")].concat();
        let r = UserauthRequest::parse(&pw).unwrap();
        assert_eq!(r.credential, Credential::Password { password: b"test".to_vec(), new: None });
        assert_eq!(r.proves(b"sid"), SigCheck::Valid);
        // the wrong service proves nothing
        let other = [vec![50], s(b"user"), s(b"bogus-service"), s(b"password"), vec![0], s(b"test")].concat();
        assert_eq!(UserauthRequest::parse(&other).unwrap().proves(b"sid"), SigCheck::Invalid);
        // a change request carries both passwords; one without its new password is malformed
        let change = [vec![50], s(b"user"), s(b"ssh-connection"), s(b"password"), vec![1], s(b"test"), s(b"new")].concat();
        assert!(matches!(UserauthRequest::parse(&change).unwrap().credential, Credential::Password { new: Some(_), .. }));
        assert_eq!(UserauthRequest::parse(&change[..change.len() - 7]), None);
        let q = [vec![50], s(b"user"), s(b"ssh-connection"), s(b"publickey"), vec![0], s(b"rsa-sha2-256"), s(b"blob")].concat();
        assert!(matches!(UserauthRequest::parse(&q).unwrap().credential, Credential::KeyQuery { .. }));
        // a non-canonical TRUE is signed as 1
        let mut signed = [&q[..], &s(b"sig")].concat();
        let flag = 1 + 8 + 18 + 13;
        signed[flag] = 2;
        match UserauthRequest::parse(&signed).unwrap().credential {
            Credential::KeySignature { signature, signed_suffix, .. } => {
                assert_eq!(signature, b"sig");
                assert_eq!(signed_suffix.len(), signed.len() - 7);
                assert_eq!(signed_suffix[flag], 1);
            }
            other => panic!("{other:?}"),
        }
    }

    /// The outer algorithm must be the signature's (RFC 8332 §3, RFC 4252 §7).
    #[test]
    fn a_signature_of_another_algorithm_proves_nothing() {
        use crate::ssh::fn_impl::fn_crypto::{fn_client_a_pubkey_blob, fn_sign_userauth};
        use crate::ssh::message::{AlgoName, ServiceName, SessionId, SshPublicKeyBlob, Username};
        let sid = vec![0x11u8; 32];
        let key_a = fn_client_a_pubkey_blob().unwrap().0;
        let sign = |alg: &[u8]| {
            fn_sign_userauth(
                &AlgoName::new(alg.to_vec()),
                &SessionId::new(sid.clone()),
                &Username::new(b"user".to_vec()),
                &ServiceName::new(b"ssh-connection".to_vec()),
                &SshPublicKeyBlob::new(key_a.clone()),
            )
            .unwrap()
            .0
        };
        let req = |outer: &[u8], raw: &[u8]| {
            [vec![50], s(b"user"), s(b"ssh-connection"), s(b"publickey"), vec![1], s(outer), s(&key_a),
             s(&[s(b"rsa-sha2-256"), s(raw)].concat())].concat()
        };
        let good = req(b"rsa-sha2-256", &sign(b"rsa-sha2-256"));
        assert_eq!(UserauthRequest::parse(&good).unwrap().proves(&sid), SigCheck::Valid);
        let mismatched = req(b"wrong-outer-alg", &sign(b"wrong-outer-alg"));
        assert_eq!(UserauthRequest::parse(&mismatched).unwrap().proves(&sid), SigCheck::Invalid);
    }
}
