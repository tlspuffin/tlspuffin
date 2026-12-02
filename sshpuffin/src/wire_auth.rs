//! What the wire oracle needs to judge a proof of identity on its own (plan §5.1–§5.2): the
//! credentials the servers authorize, and signature verification independent of the PUT's library.
//!
//! - The allow-list is read from `sshpuffin/include/puffin/ssh_authorized_creds.h`, the header both
//!   harnesses enforce, so there is one source of truth. It is tokenized like C (comments, string
//!   literals, braces), and a header this module cannot read makes every proof `Unsupported`, never
//!   a violation.
//! - Signatures over the exchange hash H (RFC 4253 §8) or the user-authentication data (RFC 4252
//!   §7): RSA with rsa-sha2-256 / rsa-sha2-512 (RFC 8332), Ed25519 (RFC 8709, verified as RFC 8032
//!   §5.1.7 and OpenSSH's ref10 do: S canonical, [S]B = R + [k]A), and ECDSA on P-256, P-384 and
//!   P-521 (RFC 5656 §3.1). Other real SSH key or signature types (`ssh-rsa` with SHA-1, DSA,
//!   Ed448, other curves, certificates, security keys, X.509) are `Unsupported`: the check that
//!   needs them is inconclusive. A malformed blob, a signature of another algorithm than its key's,
//!   or a name that is no SSH algorithm is `Invalid`.
//! - **Scope: what the PUTs offer by default** (user decision D6 of 2026-11-26, which replaced "the
//!   mapper's signatures"). An attacker can name any key type a PUT accepts and send any signature
//!   without being able to sign: a bypass needs no valid signature. So the oracle verifies the
//!   types of the PUTs' default offers (libssh 0.12.2: Ed25519, ECDSA, RSA; wolfSSH 1.6.0: ECDSA,
//!   Ed25519, RSA), not only rsa-sha2-256, the mapper's. `ssh-rsa` (SHA-1) stays unverified: no
//!   SHA-1 implementation is available offline, and libssh's default list leaves it out.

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
        self.keys
            .iter()
            .any(|(u, f)| u.as_bytes() == user && *f == fp)
    }

    pub fn password(&self, user: &[u8], password: &[u8]) -> bool {
        self.passwords
            .iter()
            .any(|(u, p)| u.as_bytes() == user && p == password)
    }

    /// Whether `user` has any authorized credential.
    pub fn user(&self, user: &[u8]) -> bool {
        self.keys.iter().any(|(u, _)| u.as_bytes() == user)
            || self.passwords.iter().any(|(u, _)| u.as_bytes() == user)
    }
}

/// Who holds an identity's secret (hunt/PLAN-2026-12-01-ONE-IDENTITY-MODEL.md), from the header's
/// `SSH_IDENTITIES`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ownership {
    /// `hostHonest`, `hostAttackerTrusted`, … (host keys), `userHonest`, `userAttackerAuthorized`,
    /// … (users: their key and password).
    pub id: String,
    /// The holders: "attacker" (the trace), "server" or "client" (the honest PUTs).
    pub held_by: Vec<String>,
}

/// The header's ownership table; `None` if it does not parse.
pub static IDENTITIES: Lazy<Option<Vec<Ownership>>> = Lazy::new(|| parse_identities(CREDS_HEADER));

fn parse_identities(header: &str) -> Option<Vec<Ownership>> {
    let toks = tokenize(header)?;
    let holders = |s: &str| s.split(',').map(str::to_string).collect::<Vec<_>>();
    entries(initializer(&toks, "SSH_IDENTITIES")?)?
        .into_iter()
        .map(|e| match e {
            [Tok::Str(id), Tok::Punct(','), Tok::Str(held_by)] => Some(Ownership {
                id: id.clone(),
                held_by: holders(held_by),
            }),
            _ => None,
        })
        .collect()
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
        let [Tok::Str(user), Tok::Punct(','), Tok::Punct('{'), bytes @ .., Tok::Punct('}')] = entry
        else {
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
/// RFC 5656, RFC 8709, OpenSSH `PROTOCOL.certkeys` and `PROTOCOL.u2f`): `Unsupported`, not
/// `Invalid`. (`verify` matches the plain Ed25519 and NIST ECDSA names before; the prefixes here
/// catch their certificates, other curves and the security-key variants.)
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
/// SSH public-key blob) over `data`: RSA, Ed25519 and ECDSA (see the module docs). Blobs with
/// trailing bytes or negative integers are `Invalid`, and so is a signature of another algorithm
/// than the key's.
pub fn verify(key_blob: &[u8], signature: &[u8], data: &[u8]) -> SigCheck {
    let mut k = key_blob;
    let mut sg = signature;
    let (Some(key_type), Some(sig_alg), Some(sig)) = (
        take_string(&mut k),
        take_string(&mut sg),
        take_string(&mut sg),
    ) else {
        return SigCheck::Invalid;
    };
    if !sg.is_empty() {
        return SigCheck::Invalid;
    }
    match key_type {
        b"ssh-rsa" => verify_rsa(k, sig_alg, sig, data),
        b"ssh-ed25519" => {
            let Some(public) = take_string(&mut k) else {
                return SigCheck::Invalid;
            };
            valid_if(k.is_empty() && sig_alg == b"ssh-ed25519" && verify_ed25519(public, sig, data))
        }
        b"ecdsa-sha2-nistp256" | b"ecdsa-sha2-nistp384" | b"ecdsa-sha2-nistp521" => {
            let (Some(curve), Some(q)) = (take_string(&mut k), take_string(&mut k)) else {
                return SigCheck::Invalid;
            };
            let named = curve == &key_type[b"ecdsa-sha2-".len()..];
            valid_if(
                k.is_empty() && named && sig_alg == key_type && verify_ecdsa(curve, q, sig, data),
            )
        }
        other if known_unverified(other) => SigCheck::Unsupported,
        _ => SigCheck::Invalid,
    }
}

fn valid_if(ok: bool) -> SigCheck {
    if ok {
        SigCheck::Valid
    } else {
        SigCheck::Invalid
    }
}

/// Ed25519 (RFC 8032 §5.1.7), as OpenSSH's ref10 checks it: the 32-byte key decodes, S is canonical
/// (below L), and the encoding of [S]B − [k]A, with k = SHA-512(R || A || M) mod L, is R.
fn verify_ed25519(public: &[u8], sig: &[u8], data: &[u8]) -> bool {
    use curve25519_dalek::edwards::{CompressedEdwardsY, EdwardsPoint};
    use curve25519_dalek::scalar::Scalar;
    let (Ok(a), Ok(sig)) = (<[u8; 32]>::try_from(public), <[u8; 64]>::try_from(sig)) else {
        return false;
    };
    let Some(a_point) = CompressedEdwardsY(a).decompress() else {
        return false;
    };
    let mut s_bytes = [0u8; 32];
    s_bytes.copy_from_slice(&sig[32..]);
    let Some(s) = Option::<Scalar>::from(Scalar::from_canonical_bytes(s_bytes)) else {
        return false;
    };
    let mut k = Sha512::new();
    k.update(&sig[..32]);
    k.update(a);
    k.update(data);
    let mut wide = [0u8; 64];
    wide.copy_from_slice(&k.finalize());
    let k = Scalar::from_bytes_mod_order_wide(&wide);
    let r = EdwardsPoint::vartime_double_scalar_mul_basepoint(&k, &(-a_point), &s);
    r.compress().as_bytes() == &sig[..32]
}

/// ECDSA (RFC 5656 §3.1.2): the signature holds mpint r and mpint s, the point Q is SEC1-encoded,
/// and the hash is the curve's (SHA-256, SHA-384, SHA-512).
fn verify_ecdsa(curve: &[u8], q: &[u8], sig: &[u8], data: &[u8]) -> bool {
    use signature::Verifier;
    let mut rs = sig;
    let (Some(r), Some(s)) = (take_string(&mut rs), take_string(&mut rs)) else {
        return false;
    };
    let size = match curve {
        b"nistp256" => 32,
        b"nistp384" => 48,
        b"nistp521" => 66,
        _ => return false,
    };
    // a non-negative mpint as the curve's fixed-width big-endian bytes
    let fixed = |m: &[u8]| -> Option<Vec<u8>> {
        if m.first().is_some_and(|b| b & 0x80 != 0) {
            return None;
        }
        let v = &m[m.iter().take_while(|b| **b == 0).count()..];
        (v.len() <= size).then(|| [vec![0; size - v.len()], v.to_vec()].concat())
    };
    let (true, Some(r), Some(s)) = (rs.is_empty(), fixed(r), fixed(s)) else {
        return false;
    };
    let rs = [r, s].concat();
    match curve {
        b"nistp256" => match (
            p256::ecdsa::VerifyingKey::from_sec1_bytes(q),
            p256::ecdsa::Signature::from_slice(&rs),
        ) {
            (Ok(key), Ok(sig)) => key.verify(data, &sig).is_ok(),
            _ => false,
        },
        b"nistp384" => match (
            p384::ecdsa::VerifyingKey::from_sec1_bytes(q),
            p384::ecdsa::Signature::from_slice(&rs),
        ) {
            (Ok(key), Ok(sig)) => key.verify(data, &sig).is_ok(),
            _ => false,
        },
        _ => match (
            p521::ecdsa::VerifyingKey::from_sec1_bytes(q),
            p521::ecdsa::Signature::from_slice(&rs),
        ) {
            (Ok(key), Ok(sig)) => key.verify(data, &sig).is_ok(),
            _ => false,
        },
    }
}

/// RSA (RFC 8332): rsa-sha2-256 and rsa-sha2-512; a signature shorter than the modulus is
/// left-padded with zeros, as RFC 8332 §3 requires of verifiers. `ssh-rsa` (SHA-1) is not verified
/// here.
fn verify_rsa(mut k: &[u8], sig_alg: &[u8], sig: &[u8], data: &[u8]) -> SigCheck {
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
        b"ssh-rsa" => return SigCheck::Unsupported,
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
    /// Bytes after the fields RFC 4252 defines for the method. They do not touch the credential
    /// and no RFC rule refuses them: counted, not refused (R3 of
    /// `hunt/WIRE-ORACLE-REFINEMENT-RESPONSE.md`).
    pub trailing: usize,
    /// A host-bound publickey request's server host key (its key blob, as K_S carries it), which
    /// the server must check is its own (OpenSSH `PROTOCOL` §2.5; UA7).
    pub bound_host_key: Option<Vec<u8>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Credential {
    /// "none", or a method that carries no secret the oracle checks.
    None,
    /// "password" (RFC 4252 §8): the password, and the new one of a change request. `change`: the
    /// request's boolean is TRUE, a change request, even if its new password is cut short.
    Password {
        password: Vec<u8>,
        new: Option<Vec<u8>>,
        change: bool,
    },
    /// "keyboard-interactive" (RFC 4256 §3.1): the request carries no secret. The answers come in
    /// INFO_RESPONSEs ([`InfoResponse`]), which the server solicits with INFO_REQUESTs.
    Interactive { submethods: Vec<u8> },
    /// "publickey" without a signature: a query (RFC 4252 §7).
    KeyQuery {
        algorithm: Vec<u8>,
        key_blob: Vec<u8>,
    },
    /// "publickey" with a signature, and the data it must sign (RFC 4252 §7). Also
    /// "publickey-hostbound-v00@openssh.com" (OpenSSH `PROTOCOL` §2.5, libssh 0.12's client
    /// default), whose server host key, after the public key, is signed with the rest.
    KeySignature {
        algorithm: Vec<u8>,
        key_blob: Vec<u8>,
        signature: Vec<u8>,
        /// The request without its signature field, with the "has signature" boolean as TRUE (1),
        /// which is what RFC 4252 §7 signs. The signed data is the session id (as a string) and
        /// this.
        signed_suffix: Vec<u8>,
    },
}

/// OpenSSH's host-bound publickey method (`PROTOCOL` §2.5): "publickey" with the server's host key
/// after the public key, signed with the rest. libssh 0.12's client uses it where the server
/// announces `publickey-hostbound@openssh.com` in EXT_INFO, as libssh 0.12's server does.
pub const HOSTBOUND: &[u8] = b"publickey-hostbound-v00@openssh.com";

impl UserauthRequest {
    /// Parse a USERAUTH_REQUEST payload (message number 50 first). `None` if malformed: a field
    /// missing or cut short. Bytes after the method's fields are counted in `trailing`.
    pub fn parse(payload: &[u8]) -> Option<Self> {
        if payload.first() != Some(&50) {
            return None;
        }
        let mut r = &payload[1..];
        let user = take_string(&mut r)?.to_vec();
        let service = take_string(&mut r)?.to_vec();
        let method = take_string(&mut r)?.to_vec();
        let mut bound_host_key = None;
        let credential = match method.as_slice() {
            b"password" => {
                let change = *r.first()? != 0;
                r = &r[1..];
                let password = take_string(&mut r)?.to_vec();
                // a change request's new password cut short leaves the old one, which is what
                // proves the identity (libssh authenticates on it): the rest is
                // counted in `trailing` (R3)
                let new = if change {
                    take_string(&mut r).map(<[u8]>::to_vec)
                } else {
                    None
                };
                Credential::Password {
                    password,
                    new,
                    change,
                }
            }
            b"publickey" | HOSTBOUND => {
                let flag_at = payload.len() - r.len();
                let has_sig = *r.first()? != 0;
                r = &r[1..];
                let algorithm = take_string(&mut r)?.to_vec();
                let key_blob = take_string(&mut r)?.to_vec();
                if method == HOSTBOUND {
                    // the server host key, signed with the rest
                    bound_host_key = Some(take_string(&mut r)?.to_vec());
                }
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
                    Credential::KeyQuery {
                        algorithm,
                        key_blob,
                    }
                }
            }
            b"keyboard-interactive" => {
                // the language tag, then the submethods. A request cut short is still this
                // method's: no field of it is a secret, and what follows is read by
                // the method (the rest is counted)
                let submethods = take_string(&mut r)
                    .and_then(|_language| take_string(&mut r))
                    .map(<[u8]>::to_vec)
                    .unwrap_or_default();
                Credential::Interactive { submethods }
            }
            _ => {
                r = &[]; // the method-specific fields are not read
                Credential::None
            }
        };
        Some(Self {
            user,
            service,
            method,
            credential,
            trailing: r.len(),
            bound_host_key,
        })
    }

    /// Whether this request proves an authorized identity in the session `session_id`, for the
    /// connection service: an authorized password (the old one of a change request), or a
    /// signature over this session's RFC 4252 §7 data, by a key authorized for the user. The data
    /// signed includes the algorithm name the request gives, so a signature of another algorithm
    /// still proves the key holder sent it: that mismatch is [`Self::algorithm_mismatch`]'s, a
    /// conformance question (R3).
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
                key_blob,
                signature,
                signed_suffix,
                ..
            } if authorized.key(&self.user, key_blob) => {
                let data = [
                    &(session_id.len() as u32).to_be_bytes()[..],
                    session_id,
                    signed_suffix,
                ]
                .concat();
                verify(key_blob, signature, &data)
            }
            _ => SigCheck::Invalid,
        }
    }

    /// The method of the identity the request is for: "publickey" for the host-bound variant, whose
    /// identity is the same (the user and the key), and which the harnesses' completion claims name
    /// so. The method itself otherwise.
    pub fn identity_method(&self) -> Vec<u8> {
        match self.method.as_slice() {
            HOSTBOUND => b"publickey".to_vec(),
            m => m.to_vec(),
        }
    }

    /// For a signed publickey request whose public-key algorithm name is not its signature's: (the
    /// name given, the signature's). RFC 4252 §7: a server rejects an algorithm it does not
    /// support.
    pub fn algorithm_mismatch(&self) -> Option<(Vec<u8>, Vec<u8>)> {
        match &self.credential {
            Credential::KeySignature {
                algorithm,
                signature,
                ..
            } => {
                let mut sg = signature.as_slice();
                let signed = take_string(&mut sg).unwrap_or_default();
                (signed != algorithm.as_slice()).then(|| (algorithm.clone(), signed.to_vec()))
            }
            _ => None,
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
        matches!(
            self.credential,
            Credential::Password { .. } | Credential::KeySignature { .. }
        )
    }

    /// Whether this is a password-change request (RFC 4252 §8: the boolean is TRUE).
    pub fn password_change(&self) -> bool {
        matches!(self.credential, Credential::Password { change: true, .. })
    }

    /// Whether this is a keyboard-interactive request (RFC 4256 §3.1).
    pub fn interactive(&self) -> bool {
        matches!(self.credential, Credential::Interactive { .. })
    }
}

// ── Keyboard-interactive (RFC 4256) ──────────────────────────────────────────

/// The message number a server's INFO_REQUEST and a client's INFO_RESPONSE share with other
/// methods' messages: 60 is also USERAUTH_PK_OK and PASSWD_CHANGEREQ (RFC 4252 §7, §8), 61 also a
/// GSSAPI token (RFC 4462). The oracle reads a 60 as an INFO_REQUEST only where it answers a
/// keyboard-interactive request (and parses as one) or a response of the exchange; it reads every
/// 61 as an INFO_RESPONSE, since no PUT has GSSAPI (libssh is built with WITH_GSSAPI=OFF, wolfSSH
/// has none; Gemini audit F-12).
pub const INFO_REQUEST: u8 = 60;
pub const INFO_RESPONSE: u8 = 61;

/// The number of prompts of an INFO_REQUEST payload (RFC 4256 §3.2: name, instruction, language
/// tag, num-prompts, then each prompt and its echo flag). `None` if it does not parse that far.
pub fn info_request_prompts(payload: &[u8]) -> Option<u32> {
    if payload.first() != Some(&INFO_REQUEST) {
        return None;
    }
    let mut r = &payload[1..];
    for _ in 0..3 {
        take_string(&mut r)?;
    }
    Some(u32::from_be_bytes(r.get(..4)?.try_into().ok()?))
}

/// An INFO_RESPONSE (RFC 4256 §3.4), as far as the oracle reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InfoResponse {
    pub answers: Vec<Vec<u8>>,
    /// Bytes after the answers: counted, as a request's.
    pub trailing: usize,
}

impl InfoResponse {
    /// Parse an INFO_RESPONSE payload (message number 61 first): num-responses, then each response.
    /// `None` if malformed: fewer responses than it announces.
    pub fn parse(payload: &[u8]) -> Option<Self> {
        if payload.first() != Some(&INFO_RESPONSE) {
            return None;
        }
        let mut r = &payload[1..];
        let n = u32::from_be_bytes(r.get(..4)?.try_into().ok()?);
        r = &r[4..];
        // each response takes at least its 4 length bytes: a count beyond that cannot parse
        if n as usize > r.len() / 4 {
            return None;
        }
        let answers = (0..n)
            .map(|_| take_string(&mut r).map(<[u8]>::to_vec))
            .collect::<Option<Vec<_>>>()?;
        Some(Self {
            answers,
            trailing: r.len(),
        })
    }

    /// Whether these answers prove `user`'s authorized identity: one of them is the user's
    /// authorized password. The harnesses' keyboard-interactive exchange asks one prompt, the
    /// password, so that is the identity's only secret on this method. The service is the
    /// request's, judged by the caller.
    pub fn proves(&self, user: &[u8]) -> SigCheck {
        let Some(authorized) = &*AUTHORIZED else {
            return SigCheck::Unsupported;
        };
        valid_if(self.answers.iter().any(|a| authorized.password(user, a)))
    }

    /// Whether the response carries a secret: any non-empty answer (the oracle cannot tell a secret
    /// answer from another, so it counts each as one, on the safe side).
    pub fn carries_credential(&self) -> bool {
        self.answers.iter().any(|a| !a.is_empty())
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
        assert_eq!(
            (a.keys[0].0.as_str(), a.keys[1].0.as_str()),
            ("userHonest", "userAttackerAuthorized")
        );
        assert_eq!(a.keys[0].1[..2], [0x38, 0x45]);
        assert_eq!(a.keys[1].1[..2], [0x10, 0xed]);
        assert!(a.password(b"userHonest", b"passwordHonest"));
        assert!(a.password(b"userAttackerAuthorized", b"passwordAttackerAuthorized"));
        // the ownership table (hunt/PLAN-2026-12-01-ONE-IDENTITY-MODEL.md)
        let ids = IDENTITIES.as_ref().expect("SSH_IDENTITIES parses");
        let row = |id: &str| ids.iter().find(|o| o.id == id).unwrap().clone();
        assert_eq!(ids.len(), 6);
        assert_eq!(row("hostHonest").held_by, vec!["server".to_string()]);
        assert_eq!(row("userHonest").held_by, vec!["client".to_string()]);
        assert_eq!(
            row("userAttackerAuthorized").held_by,
            vec!["attacker".to_string()]
        );
        assert!(
            !a.password(b"userAttackerUnauthorized", b"passwordAttackerUnauthorized"),
            "not authorized"
        );
        assert!(!a.password(b"userHonest", b"passwordAttackerAuthorized"));
    }

    /// The parser honours C: comments that look like comment openers, strings with `//`, spaced
    /// braces, decimal and upper-case hex bytes. Anything it cannot read is refused whole.
    #[test]
    fn the_header_parser_reads_c_not_patterns() {
        let fp: Vec<String> = (0..32)
            .map(|i| {
                if i % 2 == 0 {
                    format!("0X{i:02X}")
                } else {
                    i.to_string()
                }
            })
            .collect();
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
        use crate::ssh::fn_impl::fn_crypto::{
            fn_host_honest_pubkey_bytes, sign_exchange_hash_honest,
        };
        use crate::ssh::message::ExchangeHash;
        let raw = sign_exchange_hash_honest(&ExchangeHash::new(data.to_vec())).unwrap();
        // without the outer length that the K_S position adds
        let key_blob = fn_host_honest_pubkey_bytes().unwrap().0[4..].to_vec();
        (key_blob, raw.0)
    }

    #[test]
    fn verifies_the_seed_signatures_and_refuses_malformed_blobs() {
        let h = vec![9u8; 32];
        let (key_blob, raw) = seed_key_and_sig(&h);
        let sig = [s(b"rsa-sha2-256"), s(&raw)].concat();
        assert_eq!(verify(&key_blob, &sig, &h), SigCheck::Valid);
        assert_eq!(verify(&key_blob, &sig, &[8u8; 32]), SigCheck::Invalid);
        // an RSA signature by an Ed25519 key, an Ed25519 signature by an RSA key: of another
        // algorithm
        let ed = [s(b"ssh-ed25519"), s(&[1; 32])].concat();
        assert_eq!(verify(&ed, &sig, &h), SigCheck::Invalid);
        assert_eq!(
            verify(&key_blob, &[s(b"ssh-ed25519"), s(&[0; 64])].concat(), &h),
            SigCheck::Invalid
        );
        // certificates and other real types stay unverified
        let cert = [s(b"ssh-ed25519-cert-v01@openssh.com"), s(&[1; 32])].concat();
        assert_eq!(verify(&cert, &sig, &h), SigCheck::Unsupported);
        assert_eq!(
            verify(&[s(b"no-such-key"), s(&[1])].concat(), &sig, &h),
            SigCheck::Invalid
        );
        assert_eq!(
            verify(&key_blob, &[s(b"ssh-rsa"), s(&raw)].concat(), &h),
            SigCheck::Unsupported
        );
        assert_eq!(
            verify(&key_blob, &[s(b"bogus-alg"), s(&raw)].concat(), &h),
            SigCheck::Invalid
        );
        // trailing bytes
        assert_eq!(
            verify(&[&key_blob[..], b"junk"].concat(), &sig, &h),
            SigCheck::Invalid
        );
        assert_eq!(
            verify(&key_blob, &[&sig[..], b"junk"].concat(), &h),
            SigCheck::Invalid
        );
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
    fn parses_keyboard_interactive() {
        // the request: no secret, read as this method even cut short
        let kbd = [
            vec![50],
            s(b"userHonest"),
            s(b"ssh-connection"),
            s(b"keyboard-interactive"),
            s(b""),
            s(b"pam"),
        ]
        .concat();
        let r = UserauthRequest::parse(&kbd).unwrap();
        assert_eq!(
            r.credential,
            Credential::Interactive {
                submethods: b"pam".to_vec()
            }
        );
        assert!(r.interactive() && !r.carries_credential());
        assert_eq!(r.proves(b"sid"), SigCheck::Invalid);
        let cut = UserauthRequest::parse(&kbd[..kbd.len() - 9]).unwrap();
        assert!(cut.interactive());
        assert_eq!(
            cut.credential,
            Credential::Interactive { submethods: vec![] }
        );
        // the INFO_REQUEST's prompt count
        let req = [
            vec![60],
            s(b"name"),
            s(b""),
            s(b""),
            2u32.to_be_bytes().to_vec(),
            s(b"a"),
            vec![0],
            s(b"b"),
            vec![1],
        ]
        .concat();
        assert_eq!(info_request_prompts(&req), Some(2));
        assert_eq!(info_request_prompts(&req[..10]), None);
        assert_eq!(info_request_prompts(&[61]), None);
        // the INFO_RESPONSE: its answers prove the user's password, trailing bytes counted
        let resp = [
            vec![61],
            1u32.to_be_bytes().to_vec(),
            s(b"passwordHonest"),
            vec![7, 7],
        ]
        .concat();
        let r = InfoResponse::parse(&resp).unwrap();
        assert_eq!(
            (r.answers.clone(), r.trailing),
            (vec![b"passwordHonest".to_vec()], 2)
        );
        assert_eq!(r.proves(b"userHonest"), SigCheck::Valid);
        assert_eq!(r.proves(b"userAttackerAuthorized"), SigCheck::Invalid);
        assert!(r.carries_credential());
        // a count beyond the payload, or a response cut short, does not parse
        assert_eq!(InfoResponse::parse(&[61, 0xff, 0xff, 0xff, 0xff]), None);
        assert_eq!(InfoResponse::parse(&resp[..8]), None);
        // no answers: no credential
        let empty = InfoResponse::parse(&[61, 0, 0, 0, 0]).unwrap();
        assert!(!empty.carries_credential() && empty.answers.is_empty());
    }

    #[test]
    fn parses_userauth_requests() {
        let pw = [
            vec![50],
            s(b"userHonest"),
            s(b"ssh-connection"),
            s(b"password"),
            vec![0],
            s(b"passwordHonest"),
        ]
        .concat();
        let r = UserauthRequest::parse(&pw).unwrap();
        assert_eq!(
            r.credential,
            Credential::Password {
                password: b"passwordHonest".to_vec(),
                new: None,
                change: false
            }
        );
        assert_eq!((r.proves(b"sid"), r.trailing), (SigCheck::Valid, 0));
        assert!(!r.password_change());
        // bytes after the password (the 4669-byte objective of 2026-11-26): the same credential
        let padded = UserauthRequest::parse(&[&pw[..], &[0u8; 4600][..]].concat()).unwrap();
        assert_eq!(
            (padded.proves(b"sid"), padded.trailing),
            (SigCheck::Valid, 4600)
        );
        // a password cut short is no request
        assert_eq!(UserauthRequest::parse(&pw[..pw.len() - 1]), None);
        // the wrong service proves nothing
        let other = [
            vec![50],
            s(b"userHonest"),
            s(b"bogus-service"),
            s(b"password"),
            vec![0],
            s(b"passwordHonest"),
        ]
        .concat();
        assert_eq!(
            UserauthRequest::parse(&other).unwrap().proves(b"sid"),
            SigCheck::Invalid
        );
        // a change request carries both passwords; one with its new password cut short still
        // carries the old one, which proves the identity (the bit-level objectives of
        // 2026-11-26)
        let change = [
            vec![50],
            s(b"userHonest"),
            s(b"ssh-connection"),
            s(b"password"),
            vec![1],
            s(b"passwordHonest"),
            s(b"new"),
        ]
        .concat();
        assert!(matches!(
            UserauthRequest::parse(&change).unwrap().credential,
            Credential::Password { new: Some(_), .. }
        ));
        assert!(UserauthRequest::parse(&change).unwrap().password_change());
        let cut = UserauthRequest::parse(&change[..change.len() - 1]).unwrap();
        assert_eq!(
            cut.credential,
            Credential::Password {
                password: b"passwordHonest".to_vec(),
                new: None,
                change: true
            }
        );
        assert!(cut.password_change());
        assert_eq!((cut.proves(b"sid"), cut.trailing), (SigCheck::Valid, 6));
        // the old password cut short is no request
        assert_eq!(UserauthRequest::parse(&change[..change.len() - 8]), None);
        let q = [
            vec![50],
            s(b"userHonest"),
            s(b"ssh-connection"),
            s(b"publickey"),
            vec![0],
            s(b"rsa-sha2-256"),
            s(b"blob"),
        ]
        .concat();
        assert!(matches!(
            UserauthRequest::parse(&q).unwrap().credential,
            Credential::KeyQuery { .. }
        ));
        // a non-canonical TRUE is signed as 1
        let mut signed = [&q[..], &s(b"sig")].concat();
        let flag = 1 + 14 + 18 + 13;
        signed[flag] = 2;
        match UserauthRequest::parse(&signed).unwrap().credential {
            Credential::KeySignature {
                signature,
                signed_suffix,
                ..
            } => {
                assert_eq!(signature, b"sig");
                assert_eq!(signed_suffix.len(), signed.len() - 7);
                assert_eq!(signed_suffix[flag], 1);
            }
            other => panic!("{other:?}"),
        }
    }

    /// The identities (hunt/PLAN-2026-12-01-ONE-IDENTITY-MODEL.md): the mapper's keyHonest and the
    /// key of userAttackerAuthorized are the header's grants for those two users (no
    /// cross-identity grant), requests they sign prove those identities, hostAttackerTrusted is
    /// no user credential, and its exchange-hash signature verifies under it, not under
    /// hostHonest.
    #[test]
    fn the_identity_model_keys_match_the_header() {
        use crate::ssh::fn_impl::fn_crypto::*;
        use crate::ssh::message::{
            AlgoName, ExchangeHash, ServiceName, SessionId, SshPublicKeyBlob, Username,
        };
        let a = AUTHORIZED.as_ref().unwrap();
        let a2 = fn_client_honest_pubkey_blob().unwrap().0;
        let e = fn_client_attacker_authorized_pubkey_blob().unwrap().0;
        let d = fn_host_attacker_trusted_pubkey_bytes().unwrap().0[4..].to_vec();
        let host_a = fn_host_honest_pubkey_bytes().unwrap().0[4..].to_vec();
        assert!(a.key(b"userHonest", &a2) && a.key(b"userAttackerAuthorized", &e));
        assert!(
            !a.key(b"userAttackerAuthorized", &a2) && !a.key(b"userHonest", &e),
            "no cross-identity grant"
        );
        assert!(
            !a.key(b"userHonest", &d) && !a.key(b"userAttackerAuthorized", &d),
            "a host key only"
        );
        assert!(a2 != host_a && d != host_a && e != a2, "four distinct keys");
        let sid = vec![0x22u8; 32];
        type Signer = fn(
            &AlgoName,
            &SessionId,
            &Username,
            &ServiceName,
            &SshPublicKeyBlob,
        )
            -> Result<crate::ssh::message::SshBytes, puffin::algebra::error::FnError>;
        let request = |user: &[u8], blob: &[u8], signer: Signer| {
            let sig = signer(
                &AlgoName::new(b"rsa-sha2-256".to_vec()),
                &SessionId::new(sid.clone()),
                &Username::new(user.to_vec()),
                &ServiceName::new(b"ssh-connection".to_vec()),
                &SshPublicKeyBlob::new(blob.to_vec()),
            )
            .unwrap()
            .0;
            let payload = [
                vec![50],
                s(user),
                s(b"ssh-connection"),
                s(b"publickey"),
                vec![1],
                s(b"rsa-sha2-256"),
                s(blob),
                s(&[s(b"rsa-sha2-256"), s(&sig)].concat()),
            ]
            .concat();
            UserauthRequest::parse(&payload).unwrap().proves(&sid)
        };
        assert_eq!(
            request(b"userHonest", &a2, sign_userauth_honest),
            SigCheck::Valid
        );
        assert_eq!(
            request(
                b"userAttackerAuthorized",
                &e,
                fn_sign_userauth_attacker_authorized
            ),
            SigCheck::Valid
        );
        assert_eq!(
            request(b"userHonest", &a2, fn_sign_userauth_attacker_authorized),
            SigCheck::Invalid,
            "the attacker's signature on keyHonest's blob"
        );
        let h = ExchangeHash::new(vec![7u8; 32]);
        let sig = [
            s(b"rsa-sha2-256"),
            s(&fn_sign_exchange_hash_attacker_trusted(&h).unwrap().0),
        ]
        .concat();
        assert_eq!(verify(&d, &sig, &h.0), SigCheck::Valid);
        assert_eq!(verify(&host_a, &sig, &h.0), SigCheck::Invalid);
    }

    /// The host-bound publickey method (OpenSSH `PROTOCOL` §2.5, libssh 0.12's client): the server
    /// host key after the public key is read and signed with the rest, so a plain publickey
    /// signature does not prove it; its identity's method is "publickey", as the harnesses
    /// claim. (A valid host-bound signature is checked on libssh 0.12.2 by the two-PUT
    /// publickey seed, `tests/wiretap.rs`.)
    #[test]
    fn the_host_bound_publickey_method() {
        use crate::ssh::fn_impl::fn_crypto::*;
        use crate::ssh::message::{AlgoName, ServiceName, SessionId, SshPublicKeyBlob, Username};
        let blob = fn_client_attacker_authorized_pubkey_blob().unwrap().0;
        let sid = vec![0x22u8; 32];
        let sig = fn_sign_userauth_attacker_authorized(
            &AlgoName::new(b"rsa-sha2-256".to_vec()),
            &SessionId::new(sid.clone()),
            &Username::new(b"userAttackerAuthorized".to_vec()),
            &ServiceName::new(b"ssh-connection".to_vec()),
            &SshPublicKeyBlob::new(blob.clone()),
        )
        .unwrap()
        .0;
        let request = |method: &[u8], host_key: Option<&[u8]>| {
            [
                vec![50],
                s(b"userAttackerAuthorized"),
                s(b"ssh-connection"),
                s(method),
                vec![1],
                s(b"rsa-sha2-256"),
                s(&blob),
                host_key.map(s).unwrap_or_default(),
                s(&[s(b"rsa-sha2-256"), s(&sig)].concat()),
            ]
            .concat()
        };
        let plain = UserauthRequest::parse(&request(b"publickey", None)).unwrap();
        assert_eq!(
            (plain.proves(&sid), plain.identity_method()),
            (SigCheck::Valid, b"publickey".to_vec())
        );
        let bound = UserauthRequest::parse(&request(HOSTBOUND, Some(b"hostkey"))).unwrap();
        assert_eq!(bound.trailing, 0, "the host key is read");
        assert_eq!(
            bound.bound_host_key.as_deref(),
            Some(b"hostkey".as_slice()),
            "the key blob it is bound to"
        );
        let Credential::KeySignature { signed_suffix, .. } = &bound.credential else {
            panic!("{bound:?}")
        };
        assert!(
            signed_suffix.ends_with(&s(b"hostkey")),
            "the host key is signed"
        );
        assert_eq!(
            bound.proves(&sid),
            SigCheck::Invalid,
            "a plain publickey signature proves no host-bound request"
        );
        assert_eq!(
            (bound.identity_method(), bound.key_fingerprint()),
            (b"publickey".to_vec(), plain.key_fingerprint())
        );
        // cut short before the host key: malformed
        assert_eq!(
            UserauthRequest::parse(&request(HOSTBOUND, None)[..60]),
            None
        );
    }

    /// A signature of another algorithm than the name the request gives still proves the identity
    /// (the name is in the signed data); the mismatch is named for UA4 (RFC 4252 §7).
    #[test]
    fn a_signature_of_another_algorithm_proves_the_identity_and_names_the_mismatch() {
        use crate::ssh::fn_impl::fn_crypto::{fn_client_honest_pubkey_blob, sign_userauth_honest};
        use crate::ssh::message::{AlgoName, ServiceName, SessionId, SshPublicKeyBlob, Username};
        let sid = vec![0x11u8; 32];
        let key_a = fn_client_honest_pubkey_blob().unwrap().0;
        let sign = |alg: &[u8]| {
            sign_userauth_honest(
                &AlgoName::new(alg.to_vec()),
                &SessionId::new(sid.clone()),
                &Username::new(b"userHonest".to_vec()),
                &ServiceName::new(b"ssh-connection".to_vec()),
                &SshPublicKeyBlob::new(key_a.clone()),
            )
            .unwrap()
            .0
        };
        let req = |outer: &[u8], raw: &[u8]| {
            [
                vec![50],
                s(b"userHonest"),
                s(b"ssh-connection"),
                s(b"publickey"),
                vec![1],
                s(outer),
                s(&key_a),
                s(&[s(b"rsa-sha2-256"), s(raw)].concat()),
            ]
            .concat()
        };
        let good = req(b"rsa-sha2-256", &sign(b"rsa-sha2-256"));
        assert_eq!(
            UserauthRequest::parse(&good).unwrap().proves(&sid),
            SigCheck::Valid
        );
        assert_eq!(
            UserauthRequest::parse(&good).unwrap().algorithm_mismatch(),
            None
        );
        let mismatched =
            UserauthRequest::parse(&req(b"wrong-outer-alg", &sign(b"wrong-outer-alg"))).unwrap();
        assert_eq!(mismatched.proves(&sid), SigCheck::Valid);
        assert_eq!(
            mismatched.algorithm_mismatch(),
            Some((b"wrong-outer-alg".to_vec(), b"rsa-sha2-256".to_vec()))
        );
        // signed over another name than the one sent: proves nothing
        let resent =
            UserauthRequest::parse(&req(b"wrong-outer-alg", &sign(b"rsa-sha2-256"))).unwrap();
        assert_eq!(resent.proves(&sid), SigCheck::Invalid);
    }

    fn hex(x: &str) -> Vec<u8> {
        (0..x.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&x[i..i + 2], 16).unwrap())
            .collect()
    }

    /// RFC 8032 §5.1.6 signing, for the tests: (public key, signature).
    fn ed25519_sign(seed: &[u8], msg: &[u8]) -> (Vec<u8>, Vec<u8>) {
        use curve25519_dalek::edwards::EdwardsPoint;
        use curve25519_dalek::scalar::Scalar;
        let wide = |d: &[u8]| -> [u8; 64] { d.try_into().unwrap() };
        let h = Sha512::digest(seed);
        let mut a = [0u8; 32];
        a.copy_from_slice(&h[..32]);
        a[0] &= 248;
        a[31] &= 127;
        a[31] |= 64;
        let a = Scalar::from_bytes_mod_order(a);
        let public = EdwardsPoint::mul_base(&a).compress().to_bytes();
        let r = Scalar::from_bytes_mod_order_wide(&wide(
            &Sha512::new()
                .chain_update(&h[32..])
                .chain_update(msg)
                .finalize(),
        ));
        let big_r = EdwardsPoint::mul_base(&r).compress().to_bytes();
        let k = Scalar::from_bytes_mod_order_wide(&wide(
            &Sha512::new()
                .chain_update(big_r)
                .chain_update(public)
                .chain_update(msg)
                .finalize(),
        ));
        let sig_s = r + k * a;
        (
            public.to_vec(),
            [big_r.to_vec(), sig_s.to_bytes().to_vec()].concat(),
        )
    }

    #[test]
    fn verifies_ed25519_as_rfc_8032_and_refuses_forgeries() {
        let vectors = [
            (
                "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
                "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
                "",
                "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
            ),
            (
                "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
                "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
                "72",
                "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
            ),
            (
                "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
                "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
                "af82",
                "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
            ),
        ];
        for (seed, public, msg, sig) in vectors {
            let (seed, public, msg, sig) = (hex(seed), hex(public), hex(msg), hex(sig));
            assert_eq!(
                ed25519_sign(&seed, &msg),
                (public.clone(), sig.clone()),
                "the test signer is RFC 8032's"
            );
            let key = [s(b"ssh-ed25519"), s(&public)].concat();
            let blob = |sig: &[u8]| [s(b"ssh-ed25519"), s(sig)].concat();
            assert_eq!(verify(&key, &blob(&sig), &msg), SigCheck::Valid);
            assert_eq!(
                verify(&key, &blob(&sig), &[&msg[..], b"x"].concat()),
                SigCheck::Invalid
            );
            for bit in [0, 255, 256, 511] {
                let mut bad = sig.clone();
                bad[bit / 8] ^= 1 << (bit % 8);
                assert_eq!(
                    verify(&key, &blob(&bad), &msg),
                    SigCheck::Invalid,
                    "bit {bit}"
                );
            }
            // S + L: the same point equation, but S not canonical
            let l = hex("edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010");
            let mut bad = sig.clone();
            let mut carry = 0u16;
            for i in 0..32 {
                let v = bad[32 + i] as u16 + l[i] as u16 + carry;
                bad[32 + i] = v as u8;
                carry = v >> 8;
            }
            assert_eq!(verify(&key, &blob(&bad), &msg), SigCheck::Invalid, "S + L");
            // a short signature, trailing key bytes, another algorithm name
            assert_eq!(verify(&key, &blob(&sig[..63]), &msg), SigCheck::Invalid);
            assert_eq!(
                verify(&[&key[..], b"x"].concat(), &blob(&sig), &msg),
                SigCheck::Invalid
            );
            assert_eq!(
                verify(&key, &[s(b"rsa-sha2-256"), s(&sig)].concat(), &msg),
                SigCheck::Invalid
            );
        }
    }

    /// A deterministic generator, for the P-521 test signature's nonce.
    struct TestRng(u64);

    impl p521::elliptic_curve::rand_core::RngCore for TestRng {
        fn next_u32(&mut self) -> u32 {
            self.next_u64() as u32
        }

        fn next_u64(&mut self) -> u64 {
            self.0 = self
                .0
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            self.0
        }

        fn fill_bytes(&mut self, dest: &mut [u8]) {
            for b in dest.iter_mut() {
                *b = (self.next_u64() >> 32) as u8;
            }
        }

        fn try_fill_bytes(
            &mut self,
            dest: &mut [u8],
        ) -> Result<(), p521::elliptic_curve::rand_core::Error> {
            self.fill_bytes(dest);
            Ok(())
        }
    }

    impl p521::elliptic_curve::rand_core::CryptoRng for TestRng {}

    #[test]
    fn verifies_ecdsa_on_the_three_nist_curves() {
        use signature::Signer;
        // a non-negative mpint (RFC 4251 §5) of big-endian bytes
        fn mpint(b: &[u8]) -> Vec<u8> {
            let v = &b[b.iter().take_while(|x| **x == 0).count()..];
            if v.first().is_some_and(|x| x & 0x80 != 0) {
                [&[0u8][..], v].concat()
            } else {
                v.to_vec()
            }
        }
        let data = b"the exchange hash".to_vec();
        let p256_key = p256::ecdsa::SigningKey::from_slice(&[7u8; 32]).unwrap();
        let p384_key = p384::ecdsa::SigningKey::from_slice(&[7u8; 48]).unwrap();
        let p521_key = p521::ecdsa::SigningKey::from_slice(&[1u8; 66]).unwrap();
        let signed: Vec<(&str, Vec<u8>, Vec<u8>, Vec<u8>)> = vec![
            {
                let sig: p256::ecdsa::Signature = p256_key.sign(&data);
                let (r, s_) = sig.split_bytes();
                (
                    "nistp256",
                    p256_key
                        .verifying_key()
                        .to_encoded_point(false)
                        .as_bytes()
                        .to_vec(),
                    r.to_vec(),
                    s_.to_vec(),
                )
            },
            {
                let sig: p384::ecdsa::Signature = p384_key.sign(&data);
                let (r, s_) = sig.split_bytes();
                (
                    "nistp384",
                    p384_key
                        .verifying_key()
                        .to_encoded_point(false)
                        .as_bytes()
                        .to_vec(),
                    r.to_vec(),
                    s_.to_vec(),
                )
            },
            {
                // P-521 signs with a random nonce only (no RFC 6979 in this crate version)
                use signature::RandomizedSigner;
                let sig: p521::ecdsa::Signature = p521_key.sign_with_rng(&mut TestRng(1), &data);
                let (r, s_) = sig.split_bytes();
                let q = p521::ecdsa::VerifyingKey::from(&p521_key).to_encoded_point(false);
                ("nistp521", q.as_bytes().to_vec(), r.to_vec(), s_.to_vec())
            },
        ];
        for (curve, q, r, sig_s) in signed {
            let name = format!("ecdsa-sha2-{curve}");
            let key = [s(name.as_bytes()), s(curve.as_bytes()), s(&q)].concat();
            let blob = |name: &str, r: &[u8], sig_s: &[u8]| {
                [s(name.as_bytes()), s(&[s(r), s(sig_s)].concat())].concat()
            };
            let good = blob(&name, &mpint(&r), &mpint(&sig_s));
            assert_eq!(verify(&key, &good, &data), SigCheck::Valid, "{curve}");
            assert_eq!(
                verify(&key, &good, b"another hash"),
                SigCheck::Invalid,
                "{curve}"
            );
            // leading zeros an mpint does not need are tolerated, a negative one is not
            assert_eq!(
                verify(
                    &key,
                    &blob(&name, &[&[0u8, 0][..], &mpint(&r)].concat(), &mpint(&sig_s)),
                    &data
                ),
                SigCheck::Valid
            );
            assert_eq!(
                verify(&key, &blob(&name, &[0x80], &mpint(&sig_s)), &data),
                SigCheck::Invalid
            );
            assert_eq!(
                verify(&key, &blob(&name, &[], &mpint(&sig_s)), &data),
                SigCheck::Invalid,
                "r = 0"
            );
            // another curve's signature name, another curve in the key, trailing bytes
            let other = if curve == "nistp256" {
                "ecdsa-sha2-nistp384"
            } else {
                "ecdsa-sha2-nistp256"
            };
            assert_eq!(
                verify(&key, &blob(other, &mpint(&r), &mpint(&sig_s)), &data),
                SigCheck::Invalid
            );
            let wrong_curve = [s(name.as_bytes()), s(b"nistp999"), s(&q)].concat();
            assert_eq!(verify(&wrong_curve, &good, &data), SigCheck::Invalid);
            let trailing = [
                s(name.as_bytes()),
                s(&[s(&mpint(&r)), s(&mpint(&sig_s)), vec![0]].concat()),
            ]
            .concat();
            assert_eq!(verify(&key, &trailing, &data), SigCheck::Invalid);
            let mut bad_q = q.clone();
            bad_q[5] ^= 1;
            assert_eq!(
                verify(
                    &[s(name.as_bytes()), s(curve.as_bytes()), s(&bad_q)].concat(),
                    &good,
                    &data
                ),
                SigCheck::Invalid
            );
        }
    }
}
