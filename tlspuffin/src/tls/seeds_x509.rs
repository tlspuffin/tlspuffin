//! The seeds of the X.509 terms ([`crate::tls::fn_impl::fn_x509`]): the attacker presents a
//! certificate it builds field by field and signs with the key of an identity the PUT trusts, in
//! TLS 1.3 and 1.2, as a server and as a client; it reuses the subject and the key of the
//! certificate a TLS 1.3 server sent, read from the flight it decrypts; and, between two PUTs
//! (TLS 1.2), it relays the server's certificate through the terms.
//!
//! Each seed is an existing seed whose certificate (`fn_alice_cert`, `fn_bob_cert`) becomes a
//! built one. A leaf is issued by **ecdsa-p384** (its own subject, a CA every agent trusts) and
//! names it by its key identifier (authorityKeyIdentifier): Alice, Bob, Eve and random_ec share a
//! subject, and a library that picks one of them by name does not try the next one after a failed
//! signature. Its key is the one the seed signs with (Alice's for a server, Bob's for a client).
//!
//! The failure seeds break one rule each: a signature by another key, dates past, an unknown
//! critical extension (RFC 5280 §4.2), a keyUsage without the bit the use of the key needs
//! (RFC 9846 §4.5.1.2, RFC 5280 §4.2.1.3, RFC 5246 §7.4.2), keyCertSign in a leaf that is no CA
//! (RFC 5280 §4.2.1.9), MD5 (RFC 9846 §4.5.1.3, with its control in SHA-256). Where a library
//! does not check the rule, the predicates below say so, as measured.

use puffin::algebra::{Term, TermType};
use puffin::term;
use puffin::trace::{Action, InputAction, Trace};

use crate::protocol::{TLSProtocolBehavior, TLSProtocolTypes};
use crate::query::TlsQueryMatcher;
use crate::tls::fn_impl::*;
use crate::tls::rustls::key::Certificate;
use crate::tls::rustls::msgs::enums::{HandshakeType, Identity, SignatureScheme};
use crate::tls::seeds::{
    seed_client_attacker_auth, seed_server_attacker, seed_server_attacker12, seed_successful12,
    seed_successful12_with_tickets,
};
use crate::tls::seeds_groups::find;
use crate::tls::seeds_kx12::{server_attacker12_kx, Kx12};
use crate::tls::seeds_record::{library_of, replace_everywhere};
use crate::tls::seeds_sigalgs::{identity_term, scheme_term};

type T = Term<TLSProtocolTypes>;

/// The issuer of the leaves of the seeds, and the scheme it signs them with.
pub const ISSUER: Identity = Identity::EcdsaP384;
pub const ISSUER_SCHEME: SignatureScheme = SignatureScheme::ECDSA_NISTP384_SHA384;

/// What makes a leaf (its fields but the key and the issuer).
#[derive(Clone)]
pub struct Leaf {
    pub subject: T,
    pub validity: T,
    pub extensions: T,
    /// The identity whose key signs it (the issuer's, unless the seed forges it)
    pub signer: Identity,
    /// The scheme of its signature (the issuer's, unless the seed changes it)
    pub scheme: SignatureScheme,
}

/// The subject of the leaves: `CN=tlspuffin leaf`.
#[must_use]
pub fn leaf_subject() -> T {
    term! {
        fn_x509_name(
            (fn_x509_rdns_append(
                fn_x509_rdns_new,
                (fn_x509_rdn(
                    (fn_x509_attributes_append(
                        fn_x509_attributes_new,
                        (fn_x509_attribute(
                            fn_x509_oid_common_name,
                            (fn_x509_string(fn_x509_tag_utf8_string, fn_x509_text_tlspuffin_leaf))
                        ))
                    ))
                ))
            ))
        )
    }
}

/// The extension `oid` with the value `value`, critical or not.
#[must_use]
pub fn extension(oid: T, critical: bool, value: T) -> T {
    let critical = if critical {
        term! { fn_x509_critical }
    } else {
        term! { fn_x509_noncritical }
    };
    term! { fn_x509_extension((@oid), (@critical), (@value)) }
}

/// The list of `extensions`, in order.
#[must_use]
pub fn extensions(extensions: &[T]) -> T {
    extensions
        .iter()
        .fold(term! { fn_x509_extensions_new }, |list, ext| {
            term! { fn_x509_extensions_append((@list), (@ext)) }
        })
}

/// The authorityKeyIdentifier of a leaf `issuer` issued: its key identifier.
#[must_use]
pub fn aki_of(issuer: Identity) -> T {
    let id = identity_term(issuer);
    extension(
        term! { fn_x509_oid_authority_key_identifier },
        false,
        term! { fn_x509_aki_key_id((fn_x509_ski_of_id((@id)))) },
    )
}

/// keyUsage with the bits `usage` (a term of X509KeyUsage), critical.
#[must_use]
pub fn key_usage(usage: T) -> T {
    extension(
        term! { fn_x509_oid_key_usage },
        true,
        term! { fn_x509_key_usage((@usage)) },
    )
}

/// The extensions of a leaf: the key identifier of `issuer`, not a CA, keyUsage `usage`, the
/// purpose `purpose` (an extKeyUsage OID), the DNS name `localhost` (last).
#[must_use]
pub fn leaf_extensions(issuer: Identity, usage: T, purpose: T) -> Vec<T> {
    vec![
        aki_of(issuer),
        extension(
            term! { fn_x509_oid_basic_constraints },
            true,
            term! { fn_x509_basic_constraints_no_path_len(fn_false) },
        ),
        key_usage(usage),
        extension(
            term! { fn_x509_oid_ext_key_usage },
            false,
            term! { fn_x509_ext_key_usage((fn_x509_oids_append(fn_x509_oids_new, (@purpose)))) },
        ),
        extension(
            term! { fn_x509_oid_subject_alt_name },
            false,
            term! {
                fn_x509_general_names(
                    (fn_x509_general_names_append(
                        fn_x509_general_names_new,
                        (fn_x509_gn_dns(fn_x509_text_localhost))
                    ))
                )
            },
        ),
    ]
}

impl Leaf {
    /// A leaf of a server (`server`) or a client: digitalSignature, serverAuth or clientAuth.
    #[must_use]
    pub fn new(server: bool) -> Self {
        let purpose = if server {
            term! { fn_x509_oid_kp_server_auth }
        } else {
            term! { fn_x509_oid_kp_client_auth }
        };
        Self {
            subject: leaf_subject(),
            validity: term! { fn_x509_validity_of_id(fn_identity_ecdsa_p384) },
            extensions: extensions(&leaf_extensions(
                ISSUER,
                term! { fn_x509_ku_digital_signature },
                purpose,
            )),
            signer: ISSUER,
            scheme: ISSUER_SCHEME,
        }
    }

    /// The DER of the leaf of the key of `holder` (`fn_x509_der`), issued by [`ISSUER`].
    #[must_use]
    pub fn der(&self, holder: Identity) -> T {
        let holder = identity_term(holder);
        let issuer = identity_term(ISSUER);
        let signer = identity_term(self.signer);
        let scheme = scheme_term(self.scheme);
        let (subject, validity, extensions) = (&self.subject, &self.validity, &self.extensions);
        let tbs = term! {
            fn_x509_tbs(
                fn_x509_version_v3,
                (fn_x509_integer_of(fn_seq_7)),
                (fn_x509_alg_of_scheme((@scheme))),
                (fn_x509_name_of_id((@issuer))),
                (@validity),
                (@subject),
                (fn_pk_of_id((@holder))),
                (@extensions)
            )
        };
        term! { fn_x509_der((fn_x509_issue((@tbs), (@scheme), (fn_key_of_id((@signer)))))) }
    }
}

/// The certificate of `identity`, rebuilt field by field from its parts (`*_of_id`), self-signed
/// in `scheme`: the same TBS, the same bytes for an RSA identity (deterministic signature).
#[must_use]
pub fn rebuilt(identity: Identity, scheme: SignatureScheme) -> T {
    let id = identity_term(identity);
    let scheme = scheme_term(scheme);
    let tbs = term! {
        fn_x509_tbs(
            fn_x509_version_v3,
            (fn_x509_serial_of_id((@id))),
            (fn_x509_alg_of_scheme((@scheme))),
            (fn_x509_name_of_id((@id))),
            (fn_x509_validity_of_id((@id))),
            (fn_x509_name_of_id((@id))),
            (fn_pk_of_id((@id))),
            (fn_x509_extensions_of_id((@id)))
        )
    };
    term! {
        fn_x509_der(
            (fn_x509_certificate(
                (@tbs),
                (fn_x509_alg_of_scheme((@scheme))),
                (fn_sign_certificate((@scheme), (fn_key_of_id((@id))), (fn_x509_tbs_bytes((@tbs)))))
            ))
        )
    }
}

/// `trace` whose certificate `old` (`fn_alice_cert`, `fn_bob_cert`) is `new`.
fn with_certificate(
    mut trace: Trace<TLSProtocolTypes>,
    old: &T,
    new: &T,
) -> Trace<TLSProtocolTypes> {
    replace_everywhere(&mut trace, old, new);
    trace
}

fn alice_cert() -> T {
    term! { fn_alice_cert }
}

fn bob_cert() -> T {
    term! { fn_bob_cert }
}

/// The variants of a leaf the failure seeds use.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Flaw {
    /// A well-formed leaf
    None,
    /// Signed by random_ec's key (P-256), while it names ecdsa-p384
    Signature,
    /// Valid from 2000-01-01 to 2000-01-01 (RFC 5280 §6.1.3 (a)(2))
    Expired,
    /// One more extension, of an unknown OID and critical (RFC 5280 §4.2: "MUST reject")
    UnknownCritical,
    /// keyUsage keyEncipherment alone, a valid usage of an RSA key: no digitalSignature, which
    /// the key of a certificate that signs needs (RFC 9846 §4.5.1.2: "MUST be set"; RFC 5280
    /// §4.2.1.3 for the ServerKeyExchange of TLS 1.2)
    NoDigitalSignature,
    /// keyUsage keyCertSign alone in a leaf whose basicConstraints say cA FALSE (RFC 5280
    /// §4.2.1.9: keyCertSign "MUST NOT be asserted" if cA is not)
    KeyCertSignNotCa,
    /// keyUsage digitalSignature only: no keyEncipherment for the RSA key exchange (RFC 5246
    /// §7.4.2)
    NoKeyEncipherment,
    /// keyUsage keyEncipherment alone: what the RSA key exchange needs, without digitalSignature
    KeyEnciphermentAlone,
    /// Issued by Alice (the client trusts it), signed with MD5 (RFC 9846 §4.5.1.3: "MUST abort")
    Md5,
    /// [`Flaw::Md5`] signed with SHA-256: the control of the MD5 seed
    Sha256,
}

impl Leaf {
    /// The leaf of a server (`server`) or a client, with `flaw`.
    #[must_use]
    pub fn with_flaw(server: bool, flaw: Flaw) -> Self {
        let mut leaf = Self::new(server);
        let purpose = if server {
            term! { fn_x509_oid_kp_server_auth }
        } else {
            term! { fn_x509_oid_kp_client_auth }
        };
        let with_usage = |usage: T| extensions(&leaf_extensions(ISSUER, usage, purpose.clone()));
        match flaw {
            Flaw::None => {}
            Flaw::Signature => leaf.signer = Identity::RandomEc,
            Flaw::Expired => {
                leaf.validity = term! { fn_x509_validity(fn_x509_time_past, fn_x509_time_past) }
            }
            Flaw::UnknownCritical => {
                let mut list = leaf_extensions(
                    ISSUER,
                    term! { fn_x509_ku_digital_signature },
                    purpose.clone(),
                );
                list.push(extension(
                    term! { fn_x509_oid(fn_x509_text_tlspuffin_leaf) },
                    true,
                    term! { fn_x509_ext_value(fn_empty_bytes_vec) },
                ));
                leaf.extensions = extensions(&list);
            }
            Flaw::NoDigitalSignature => {
                leaf.extensions = with_usage(term! { fn_x509_ku_key_encipherment })
            }
            Flaw::KeyCertSignNotCa => {
                leaf.extensions = with_usage(term! { fn_x509_ku_key_cert_sign })
            }
            Flaw::NoKeyEncipherment => {
                leaf.extensions = with_usage(term! { fn_x509_ku_digital_signature })
            }
            Flaw::KeyEnciphermentAlone => {
                leaf.extensions = with_usage(term! { fn_x509_ku_key_encipherment })
            }
            Flaw::Md5 | Flaw::Sha256 => {}
        }
        leaf
    }
}

// ----
// The seeds
// ----

/// [`seed_server_attacker`] (TLS 1.3) presenting the leaf of Alice's key with `flaw`.
#[must_use]
pub fn server_attacker_x509(
    client: puffin::agent::AgentName,
    flaw: Flaw,
) -> Trace<TLSProtocolTypes> {
    let leaf = match flaw {
        Flaw::Md5 => issued_by_alice(term! { fn_sig_scheme_rsa_pkcs1_md5 }),
        Flaw::Sha256 => issued_by_alice(term! { fn_sig_scheme_rsa_pkcs1_sha256 }),
        _ => Leaf::with_flaw(true, flaw).der(Identity::Alice),
    };
    with_certificate(seed_server_attacker(client), &alice_cert(), &leaf)
}

/// A leaf of Alice's key that Alice issued, signed in the scheme `scheme` (the client trusts
/// Alice, a CA; a leaf of ecdsa-p384 cannot be RSA-signed): MD5, and SHA-256 for the control.
fn issued_by_alice(scheme: T) -> T {
    let holder = Identity::Alice;
    let issuer = identity_term(holder);
    let tbs = {
        let leaf = Leaf::new(true);
        let (subject, validity) = (&leaf.subject, &leaf.validity);
        let ext = extensions(&leaf_extensions(
            holder,
            term! { fn_x509_ku_digital_signature },
            term! { fn_x509_oid_kp_server_auth },
        ));
        term! {
            fn_x509_tbs(
                fn_x509_version_v3,
                (fn_x509_integer_of(fn_seq_7)),
                (fn_x509_alg_of_scheme((@scheme))),
                (fn_x509_name_of_id((@issuer))),
                (@validity),
                (@subject),
                (fn_pk_of_id((@issuer))),
                (@ext)
            )
        }
    };
    term! { fn_x509_der((fn_x509_issue((@tbs), (@scheme), (fn_key_of_id((@issuer)))))) }
}

/// [`seed_client_attacker_auth`] (TLS 1.3, the server requires a certificate) presenting the leaf
/// of Bob's key with `flaw`.
#[must_use]
pub fn client_attacker_auth_x509(
    server: puffin::agent::AgentName,
    flaw: Flaw,
) -> Trace<TLSProtocolTypes> {
    let leaf = Leaf::with_flaw(false, flaw).der(Identity::Bob);
    with_certificate(seed_client_attacker_auth(server), &bob_cert(), &leaf)
}

/// [`seed_client_attacker_auth`] presenting a leaf issued by ecdsa-p384 for the subject and the
/// key of the certificate the server sent: the attacker reads it from the server's flight, which
/// it decrypts (`fn_find_server_certificate`, `fn_x509_leaf_of_message`), and signs its
/// CertificateVerify with the matching key (Alice's, the server's identity).
#[must_use]
pub fn client_attacker_auth_x509_reused(
    server: puffin::agent::AgentName,
) -> Trace<TLSProtocolTypes> {
    let mut trace = seed_client_attacker_auth(server);
    let flight = find(&trace, "fn_decrypt_handshake_flight");
    let received = term! { fn_x509_tbs_of((fn_x509_leaf_of_message((fn_find_server_certificate((@flight)))))) };
    let scheme = scheme_term(ISSUER_SCHEME);
    let issuer = identity_term(ISSUER);
    let ext = extensions(&leaf_extensions(
        ISSUER,
        term! { fn_x509_ku_digital_signature },
        term! { fn_x509_oid_kp_client_auth },
    ));
    let tbs = term! {
        fn_x509_tbs(
            fn_x509_version_v3,
            (fn_x509_integer_of(fn_seq_7)),
            (fn_x509_alg_of_scheme((@scheme))),
            (fn_x509_name_of_id((@issuer))),
            (fn_x509_validity_of_id((@issuer))),
            (fn_x509_subject_of((@received))),
            (fn_x509_spki_of((@received))),
            (@ext)
        )
    };
    let leaf = term! { fn_x509_der((fn_x509_issue((@tbs), (@scheme), (fn_key_of_id((@issuer)))))) };
    replace_everywhere(&mut trace, &bob_cert(), &leaf);
    replace_everywhere(
        &mut trace,
        &term! { fn_key_of_id(fn_identity_bob) },
        &term! { fn_key_of_id(fn_identity_alice) },
    );
    trace
}

/// [`seed_server_attacker12`] (TLS 1.2, ECDHE_RSA) presenting the leaf of Alice's key with `flaw`.
#[must_use]
pub fn server_attacker12_x509(
    client: puffin::agent::AgentName,
    flaw: Flaw,
) -> Trace<TLSProtocolTypes> {
    let leaf = Leaf::with_flaw(true, flaw).der(Identity::Alice);
    with_certificate(seed_server_attacker12(client), &alice_cert(), &leaf)
}

/// The RSA key exchange of TLS 1.2 (`ems`: with the extended master secret) presenting the leaf
/// of Alice's key with `flaw`: the client encrypts its premaster secret for the leaf's key.
#[must_use]
pub fn server_attacker12_rsa_x509(
    client: puffin::agent::AgentName,
    ems: bool,
    flaw: Flaw,
) -> Trace<TLSProtocolTypes> {
    let mut leaf = Leaf::with_flaw(true, flaw);
    // the RSA key exchange encrypts with the key: keyEncipherment (RFC 5246 §7.4.2), with
    // digitalSignature as most RSA server certificates (wolfSSL before 5.5.2 requires it); no
    // subjectAltName: the certificate is four times in the seed (its transcripts), which stays
    // below 400 nodes so
    let usage = match flaw {
        Flaw::NoKeyEncipherment => term! { fn_x509_ku_digital_signature },
        Flaw::KeyEnciphermentAlone => term! { fn_x509_ku_key_encipherment },
        _ => term! { fn_x509_ku_union(fn_x509_ku_digital_signature, fn_x509_ku_key_encipherment) },
    };
    let mut list = leaf_extensions(ISSUER, usage, term! { fn_x509_oid_kp_server_auth });
    list.pop();
    leaf.extensions = extensions(&list);
    with_certificate(
        server_attacker12_kx(client, Kx12::Rsa, ems),
        &alice_cert(),
        &leaf.der(Identity::Alice),
    )
}

/// [`seed_successful12`] (`tickets`: [`seed_successful12_with_tickets`]) whose Certificate of the
/// server goes through the X.509 terms: the
/// attacker reads it (`fn_x509_leaf_of`) and relays its DER (`reissued`: issued anew by
/// ecdsa-p384, the same key and subject, no extensions: the server, whose transcript holds its own,
/// refuses the client's Finished).
#[must_use]
pub fn successful12_x509(
    client: puffin::agent::AgentName,
    server: puffin::agent::AgentName,
    tickets: bool,
    reissued: bool,
) -> Trace<TLSProtocolTypes> {
    let mut trace = if tickets {
        seed_successful12_with_tickets(client, server)
    } else {
        seed_successful12(client, server)
    };
    let received = term! {
        fn_x509_leaf_of(((server, 0)[Some(TlsQueryMatcher::Handshake(Some(HandshakeType::Certificate)))]/Vec<Certificate>))
    };
    let der = if reissued {
        let tbs = term! {
            fn_x509_tbs_v1(
                fn_x509_version_v3,
                (fn_x509_integer_of(fn_seq_7)),
                (fn_x509_alg_of_scheme(fn_sig_scheme_ecdsa_secp384r1_sha384)),
                (fn_x509_name_of_id(fn_identity_ecdsa_p384)),
                (fn_x509_validity_of_id(fn_identity_ecdsa_p384)),
                (fn_x509_subject_of((fn_x509_tbs_of((@received))))),
                (fn_x509_spki_of((fn_x509_tbs_of((@received)))))
            )
        };
        term! { fn_x509_der((fn_x509_issue((@tbs), fn_sig_scheme_ecdsa_secp384r1_sha384, (fn_key_of_id(fn_identity_ecdsa_p384))))) }
    } else {
        term! { fn_x509_der((@received)) }
    };
    let certificate = term! {
        fn_certificate((fn_append_certificate(fn_new_certificates, (fn_certificate_from_vec_u8((@der))))))
    };
    let step = trace
        .steps
        .iter_mut()
        .find(|s| {
            matches!(&s.action, Action::Input(i) if i.recipe.name().ends_with("fn_certificate"))
        })
        .expect("seed_successful12 relays the Certificate");
    *step = InputAction::new_step(client, certificate);
    trace
}

type Put<'a> = &'a dyn puffin::put_registry::Factory<TLSProtocolBehavior>;

// ----
// What the PUTs do (measured with the tests below)
// ----

/// Whether a TLS 1.2 client of `put` refuses, in the RSA key exchange, a server certificate whose
/// keyUsage lacks keyEncipherment (RFC 5246 §7.4.2: "the keyEncipherment bit MUST be set if the
/// key usage extension is present"; [`seed_server_attacker12_rsa_x509_no_key_encipherment`]).
/// OpenSSL and LibreSSL do not check it (measured: every OpenSSL, 1.0.1f to 4.1.1, and LibreSSL,
/// 3.3.3 to 4.4.1, of the `fast` matrix complete); BoringSSL (20260508, 20261208) and wolfSSL
/// (4.3.0 to 5.9.4, and 5.5.2, 5.7.2, 5.8.0, measured outside the matrix) refuse.
#[must_use]
pub fn checks_key_encipherment12(put: Put) -> bool {
    matches!(library_of(put).0.as_str(), "boringssl" | "wolfssl")
}

/// Whether a TLS 1.2 client of `put` accepts, in the RSA key exchange, a server certificate whose
/// keyUsage is keyEncipherment alone (what RFC 5246 §7.4.2 asks). wolfSSL before 5.5.2 requires
/// digitalSignature too ("Key Use digitalSignature not set"; measured: 4.3.0 to 5.4.0 refuse,
/// 5.5.2, 5.7.2, 5.8.0, 5.8.4 and 5.9.4 accept; no preset between 5.4.0 and 5.5.2).
#[must_use]
pub fn accepts_key_encipherment_alone12(put: Put) -> bool {
    let (name, version) = library_of(put);
    name != "wolfssl" || version.as_slice() >= &[5, 5, 2][..]
}

/// Whether a TLS 1.3 client of `put` refuses a server certificate signed with MD5 (RFC 9846
/// §4.5.1.3: it "MUST abort the handshake with a bad_certificate alert";
/// [`seed_server_attacker_x509_md5`]). wolfSSL before 5.9.4 does not (measured: 4.3.0 to 5.8.4
/// complete, 5.5.2, 5.7.2 and 5.8.0 too; 5.9.4 refuses; no preset between 5.8.4 and 5.9.4), nor
/// LibreSSL 3.3.3 (4.2.1 and 4.4.1 refuse; no preset between them); OpenSSL (1.1.1k to 4.1.1) and
/// BoringSSL refuse.
#[must_use]
pub fn refuses_md5_certificates13(put: Put) -> bool {
    let (name, version) = library_of(put);
    match name.as_str() {
        "wolfssl" => version.as_slice() >= &[5, 9, 4][..],
        "libressl" => version.as_slice() >= &[4, 2, 1][..],
        _ => true,
    }
}

/// Whether a TLS 1.3 client of `put` refuses a server certificate whose keyUsage lacks
/// digitalSignature (RFC 9846 §4.5.1.2: it "MUST be set";
/// [`seed_server_attacker_x509_no_digital_signature`], keyUsage keyEncipherment alone, a valid
/// usage of an RSA key). BoringSSL refuses (`ssl_cert_check_key_usage`), wolfSSL from 5.9.4;
/// OpenSSL and LibreSSL do not: their check of the purpose of a TLS certificate accepts any of
/// digitalSignature, keyEncipherment and keyAgreement (`KU_TLS`, `crypto/x509/v3_purp.c`).
/// Measured on the `fast` matrix: every OpenSSL (1.1.1k to 4.1.1) and LibreSSL (3.3.3 to 4.4.1),
/// wolfSSL 4.3.0 to 5.8.4 (and 5.5.2, 5.7.2, 5.8.0, measured outside the matrix) complete;
/// BoringSSL 20260508, 20261208 and wolfSSL 5.9.4 refuse (no preset between 5.8.4 and 5.9.4).
#[must_use]
pub fn checks_digital_signature13(put: Put) -> bool {
    let (name, version) = library_of(put);
    match name.as_str() {
        "boringssl" => true,
        "wolfssl" => version.as_slice() >= &[5, 9, 4][..],
        _ => false,
    }
}

/// Whether a TLS 1.3 client of `put` refuses a leaf whose keyUsage is keyCertSign while its
/// basicConstraints cA is FALSE (RFC 5280 §4.2.1.9: "the keyCertSign bit in the key usage
/// extension MUST NOT be asserted"; [`seed_server_attacker_x509_key_cert_sign_not_ca`]). Measured
/// on the `fast` matrix and on 5.5.2, 5.7.2, 5.8.0: wolfSSL 4.3.0 to 5.5.2 complete (5.7.2, 5.8.0,
/// 5.8.4 and 5.9.4 refuse, "Key Usage value error"; no preset between 5.5.2 and 5.7.2); every
/// OpenSSL, LibreSSL and BoringSSL refuses.
#[must_use]
pub fn checks_key_cert_sign_not_ca13(put: Put) -> bool {
    let (name, version) = library_of(put);
    name != "wolfssl" || version.as_slice() >= &[5, 7, 2][..]
}

/// Whether a TLS 1.2 client of `put` refuses, in ECDHE_RSA, a server certificate whose keyUsage
/// lacks digitalSignature (keyEncipherment alone), with which the server signs its
/// ServerKeyExchange (RFC 5280 §4.2.1.3; [`seed_server_attacker12_x509_no_digital_signature`]).
/// BoringSSL and wolfSSL refuse; OpenSSL and LibreSSL do not (`KU_TLS`). Measured on the `fast`
/// matrix: every OpenSSL (1.0.1f to 4.1.1) and LibreSSL (3.3.3 to 4.4.1) completes; BoringSSL
/// 20260508, 20261208 and every wolfSSL (4.3.0 to 5.9.4) refuse.
#[must_use]
pub fn checks_digital_signature12(put: Put) -> bool {
    matches!(library_of(put).0.as_str(), "boringssl" | "wolfssl")
}

macro_rules! x509_seeds {
    ($($(#[$doc:meta])* $seed:ident($($agent:ident),*) => $body:expr;)*) => {$(
        $(#[$doc])*
        #[must_use]
        pub fn $seed($($agent: puffin::agent::AgentName),*) -> Trace<TLSProtocolTypes> {
            $body
        }
    )*};
}

x509_seeds! {
    // the `default` corpus: the handshakes succeed
    /// A server attacker (TLS 1.3) presenting a leaf of Alice's key issued by ecdsa-p384.
    seed_server_attacker_x509(client) => server_attacker_x509(client, Flaw::None);
    /// A server attacker (TLS 1.3) presenting Alice's certificate rebuilt field by field.
    seed_server_attacker_x509_rebuilt(client) => with_certificate(
        seed_server_attacker(client),
        &alice_cert(),
        &rebuilt(Identity::Alice, SignatureScheme::RSA_PKCS1_SHA256),
    );
    /// A client attacker (TLS 1.3, the server requires a certificate) presenting a leaf of Bob's
    /// key issued by ecdsa-p384.
    seed_client_attacker_auth_x509(server) => client_attacker_auth_x509(server, Flaw::None);
    /// A server attacker (TLS 1.2, ECDHE_RSA) presenting a leaf of Alice's key.
    seed_server_attacker12_x509(client) => server_attacker12_x509(client, Flaw::None);
    /// A server attacker of the RSA key exchange presenting a leaf of Alice's key
    /// (keyEncipherment).
    seed_server_attacker12_rsa_x509(client) => server_attacker12_rsa_x509(client, false, Flaw::None);
    /// [`seed_server_attacker12_rsa_x509`] with the extended master secret.
    seed_server_attacker12_rsa_ems_x509(client) => server_attacker12_rsa_x509(client, true, Flaw::None);
    /// [`seed_client_attacker_auth_x509`] whose leaf has the subject and the key of the
    /// certificate the server sent.
    seed_client_attacker_auth_x509_reused(server) => client_attacker_auth_x509_reused(server);
    /// [`seed_server_attacker_x509_md5`] signed with SHA-256: the control of the MD5 seed.
    seed_server_attacker_x509_alice_issued(client) => server_attacker_x509(client, Flaw::Sha256);
    /// Two PUTs (TLS 1.2): the server's certificate relayed through the X.509 terms.
    seed_successful12_x509(client, server) => successful12_x509(client, server, false, false);
    /// [`seed_successful12_x509`] for PUTs that send a NewSessionTicket.
    seed_successful12_with_tickets_x509(client, server) => successful12_x509(client, server, true, false);

    // the `extra` corpus: the PUT refuses the certificate
    /// [`seed_server_attacker_x509`] signed by another key (random_ec's).
    seed_server_attacker_x509_bad_signature(client) => server_attacker_x509(client, Flaw::Signature);
    /// [`seed_server_attacker_x509`] expired.
    seed_server_attacker_x509_expired(client) => server_attacker_x509(client, Flaw::Expired);
    /// [`seed_server_attacker_x509`] with an unknown critical extension.
    seed_server_attacker_x509_unknown_critical(client) => server_attacker_x509(client, Flaw::UnknownCritical);
    /// [`seed_server_attacker_x509`] whose keyUsage is keyEncipherment: no digitalSignature.
    seed_server_attacker_x509_no_digital_signature(client) => server_attacker_x509(client, Flaw::NoDigitalSignature);
    /// [`seed_server_attacker_x509`] whose keyUsage is keyCertSign while cA is FALSE.
    seed_server_attacker_x509_key_cert_sign_not_ca(client) => server_attacker_x509(client, Flaw::KeyCertSignNotCa);
    /// A leaf of Alice's key issued by Alice, signed with MD5.
    seed_server_attacker_x509_md5(client) => server_attacker_x509(client, Flaw::Md5);
    /// [`seed_client_attacker_auth_x509`] signed by another key (random_ec's).
    seed_client_attacker_auth_x509_bad_signature(server) => client_attacker_auth_x509(server, Flaw::Signature);
    /// [`seed_server_attacker12_x509`] whose keyUsage is keyEncipherment: no digitalSignature.
    seed_server_attacker12_x509_no_digital_signature(client) => server_attacker12_x509(client, Flaw::NoDigitalSignature);
    /// [`seed_server_attacker12_x509`] whose keyUsage is keyCertSign while cA is FALSE.
    seed_server_attacker12_x509_key_cert_sign_not_ca(client) => server_attacker12_x509(client, Flaw::KeyCertSignNotCa);
    /// [`seed_server_attacker12_rsa_x509`] whose keyUsage lacks keyEncipherment.
    seed_server_attacker12_rsa_x509_no_key_encipherment(client) => server_attacker12_rsa_x509(client, false, Flaw::NoKeyEncipherment);
    /// [`seed_server_attacker12_rsa_ems_x509`] whose keyUsage lacks keyEncipherment.
    seed_server_attacker12_rsa_ems_x509_no_key_encipherment(client) => server_attacker12_rsa_x509(client, true, Flaw::NoKeyEncipherment);
    /// [`seed_successful12_x509`] whose certificate the attacker issued anew.
    seed_successful12_x509_reissued(client, server) => successful12_x509(client, server, false, true);
    /// [`seed_successful12_with_tickets_x509`] whose certificate the attacker issued anew.
    seed_successful12_with_tickets_x509_reissued(client, server) => successful12_x509(client, server, true, true);
}

#[cfg(test)]
mod tests {
    use puffin::agent::AgentName;
    use puffin::algebra::dynamic_function::TypeShape;
    use puffin::trace::TraceContext;

    use super::*;
    use crate::claims::HandshakeDone;
    use crate::protocol::TLSProtocolBehavior;
    use crate::test_utils::prelude::*;
    use crate::tls::seeds_record12::claims_the_end;

    type Ctx = TraceContext<TLSProtocolBehavior>;
    type Seed = fn(AgentName) -> Trace<TLSProtocolTypes>;

    const A: AgentName = AgentName::first();
    const B: AgentName = A.next();

    /// What a seed does on a PUT.
    #[derive(Clone, Debug, PartialEq)]
    enum Outcome {
        /// The handshake completes; the PUT that verified the certificate holds in its claim the
        /// one the attacker sent (`true`), or not (`false`: a PUT that claims nothing)
        Completes(bool),
        /// The PUT ends the handshake with an error (`Error::Put`): its message, or, expected,
        /// the reason the message must hold
        Refused(String),
        /// The trace runs to its end without an error and an agent has not completed: the state
        /// of the agents. Never expected.
        Stalls(String),
        /// Another error: the attacker could not compute a term, an agent was not created...
        /// Never expected.
        Fails(String),
        /// The conversation oracle reports this violation
        Oracle(&'static str),
    }

    impl Outcome {
        /// Whether `self` is the expected `expected`: the same, but for a refusal, whose message
        /// must hold the expected reason.
        fn is(&self, expected: &Self) -> bool {
            match (self, expected) {
                (Self::Refused(message), Self::Refused(reason)) => {
                    message.contains(reason.as_str())
                }
                (Self::Stalls(_) | Self::Fails(_), _) => false,
                _ => self == expected,
            }
        }
    }

    fn done(ctx: &Ctx, agent: AgentName) -> Option<HandshakeDone> {
        ctx.find_claim(agent, TypeShape::of::<HandshakeDone>())
            .and_then(|c| c.as_any().downcast_ref::<HandshakeDone>().cloned())
    }

    /// The DER of the certificate the attacker sends in `trace` (its term `fn_x509_der`, or the
    /// certificate of the seed), evaluated in `ctx`.
    fn sent_certificate(ctx: &Ctx, trace: &Trace<TLSProtocolTypes>) -> Option<Vec<u8>> {
        for step in &trace.steps {
            if let Action::Input(input) = &step.action {
                for sub in &input.recipe {
                    if sub.name().ends_with("fn_x509_der") {
                        let value = sub.evaluate(ctx).ok()?;
                        return Some(value.to_vec());
                    }
                }
            }
        }
        None
    }

    /// What `trace` does on `put`; `verifier`: the agent that verifies the certificate.
    fn outcome(put: &str, trace: Trace<TLSProtocolTypes>, verifier: AgentName) -> Outcome {
        let sent = trace.clone();
        let agents: Vec<AgentName> = trace.descriptors.iter().map(|d| d.name).collect();
        match default_runner_for(put).execute(trace, &mut 0) {
            Ok(ctx) if ctx.agents_successful() => {
                let held = done(&ctx, verifier).and_then(|d| d.peer_certificate);
                let sent = sent_certificate(&ctx, &sent);
                Outcome::Completes(held.is_some() && held == sent)
            }
            Ok(ctx) => Outcome::Stalls(
                agents
                    .iter()
                    .filter_map(|a| ctx.find_agent(*a).ok().map(|x| x.describe_state()))
                    .collect::<Vec<_>>()
                    .join("; "),
            ),
            Err(puffin::error::Error::Put(message))
                if !message.contains("agent creation failed") =>
            {
                Outcome::Refused(message)
            }
            Err(puffin::error::Error::SecurityClaim(v)) => Outcome::Oracle(v),
            Err(e) => Outcome::Fails(e.to_string()),
        }
    }

    /// `expected` on `put`: a PUT whose agents claim nothing (OpenSSL before 1.1.1,
    /// [`claims_the_end`]) completes without holding the certificate sent.
    fn claimed(put: &str, expected: Outcome) -> Outcome {
        let registry = crate::put_registry::tls_registry();
        match expected {
            Outcome::Completes(true)
                if !claims_the_end(registry.find_by_id(put).expect("PUT not found")) =>
            {
                Outcome::Completes(false)
            }
            other => other,
        }
    }

    /// What a failure seed breaks.
    #[derive(Clone, Copy, Debug)]
    enum Fault {
        /// The server's leaf signed by another key than its issuer's
        Signature,
        /// The client's leaf signed by another key than its issuer's (the server verifies it)
        ClientSignature,
        /// Expired
        Expired,
        /// An unknown critical extension
        UnknownCritical,
        /// keyUsage without digitalSignature (keyEncipherment)
        NoDigitalSignature,
        /// keyUsage keyCertSign while cA is FALSE, in TLS 1.3
        KeyCertSignNotCa,
        /// keyUsage keyCertSign while cA is FALSE, in TLS 1.2
        KeyCertSignNotCa12,
        /// keyUsage without keyEncipherment in the RSA key exchange
        NoKeyEncipherment,
        /// keyUsage keyEncipherment alone in the RSA key exchange (wolfSSL before 5.5.2)
        KeyEnciphermentAlone,
        /// Signed with MD5
        Md5,
        /// The server's certificate issued anew between two PUTs: the Finished of the client
        /// does not verify at the server
        Reissued,
    }

    /// The PUT refuses the seed: the reason its library gives, as its error message holds it
    /// (OpenSSL and LibreSSL put the reason of the TLS layer only, `certificate verify failed`,
    /// not the result of the verification of the certificate: the control seeds, which differ
    /// in the broken rule only and complete, say what the refusal is about), as measured.
    fn refused(put: &str, fault: Fault) -> Outcome {
        let registry = crate::put_registry::tls_registry();
        let (library, version) = library_of(registry.find_by_id(put).expect("PUT not found"));
        let at_least = |v: &[u32]| version.as_slice() >= v;
        use Fault as F;
        let reason = match (library.as_str(), fault) {
            // the client's Finished does not verify at the server: its MAC (no extended master
            // secret: OpenSSL 1.0, LibreSSL), or its record, under keys of another master secret
            // (the session hash covers the certificate)
            ("openssl", F::Reissued) if at_least(&[3]) => "cipher operation failed",
            ("openssl", F::Reissued) if at_least(&[1, 1]) => "decryption failed or bad record mac",
            ("openssl" | "libressl", F::Reissued) => "digest check failed",
            ("openssl" | "libressl", _) => "certificate verify failed",
            ("boringssl", F::Signature | F::ClientSignature) => "BAD_SIGNATURE",
            ("boringssl", F::Md5) => "DIGEST_AND_KEY_TYPE_NOT_SUPPORTED",
            ("boringssl", F::NoDigitalSignature | F::NoKeyEncipherment | F::KeyCertSignNotCa) => {
                "KEY_USAGE_BIT_INCORRECT"
            }
            ("boringssl", F::Reissued) => "BAD_DECRYPT",
            ("boringssl", F::Expired | F::UnknownCritical | F::KeyCertSignNotCa12) => {
                "CERTIFICATE_VERIFY_FAILED"
            }
            ("wolfssl", F::Signature | F::ClientSignature) => "ASN sig error, confirm failure",
            ("wolfssl", F::Expired) => "ASN date error, current date",
            ("wolfssl", F::UnknownCritical) => "X.509 Critical extension ignored or invalid",
            // the same leaf, keyCertSign alone: before 5.7.2 (measured 4.3.0 to 5.5.2), TLS 1.2
            // refuses it for the digitalSignature it lacks, not for the rule of CAs
            ("wolfssl", F::KeyCertSignNotCa12) if !at_least(&[5, 7, 2]) => {
                "Key Use digitalSignature not set"
            }
            ("wolfssl", F::NoDigitalSignature | F::KeyEnciphermentAlone) => {
                "Key Use digitalSignature not set"
            }
            ("wolfssl", F::KeyCertSignNotCa | F::KeyCertSignNotCa12) => "Key Usage value error",
            ("wolfssl", F::NoKeyEncipherment) => "Key Use keyEncipherment not set",
            // the build has no MD5: wolfSSL cannot verify the signature, it does not apply the
            // rule of RFC 9846
            ("wolfssl", F::Md5) => "Hash type not enabled/available",
            ("wolfssl", F::Reissued) if at_least(&[5, 5, 2]) => "verify mac problem",
            ("wolfssl", F::Reissued) => "error during decryption",
            (library, fault) => {
                return Outcome::Refused(format!("<no reason of {library} known for {fault:?}>"))
            }
        };
        Outcome::Refused(reason.to_owned())
    }

    /// The refusal of `fault` where `put` checks it (`checks`), else the handshake completes with
    /// the certificate sent (a deviation, measured: the predicate says where).
    fn when(put: &str, checks: fn(Put) -> bool, fault: Fault) -> Outcome {
        let registry = crate::put_registry::tls_registry();
        if checks(registry.find_by_id(put).expect("PUT not found")) {
            refused(put, fault)
        } else {
            Outcome::Completes(true)
        }
    }

    /// Every seed of `seeds` on `put`: what `expected` says (printed: `--nocapture`).
    fn check(put: &str, seeds: &[(&str, Seed, AgentName, Outcome)]) {
        let mut failures = vec![];
        for (name, seed, verifier, expected) in seeds {
            let expected = &claimed(put, expected.clone());
            let got = outcome(put, seed(A), *verifier);
            println!("X509 {put} {name}: {got:?}");
            if !got.is(expected) {
                failures.push(format!("{name}: {got:?}, expected {expected:?}"));
            }
        }
        assert!(failures.is_empty(), "{put}: {failures:#?}");
    }

    /// TLS 1.3: the leaves the attacker issues are accepted, as they were sent (the claim holds
    /// the certificate sent: no false authentication bypass); a flawed leaf is refused, for the
    /// reason of its flaw.
    #[apply(test_puts, filter = tls13)]
    fn x509_tls13(put: &str) {
        use Outcome::Completes;
        let mut seeds: Vec<(&str, Seed, AgentName, Outcome)> = vec![
            (
                "server_attacker",
                seed_server_attacker_x509,
                A,
                Completes(true),
            ),
            (
                "server_attacker_rebuilt",
                seed_server_attacker_x509_rebuilt,
                A,
                Completes(true),
            ),
            (
                "bad_signature",
                seed_server_attacker_x509_bad_signature,
                A,
                refused(put, Fault::Signature),
            ),
            (
                "expired",
                seed_server_attacker_x509_expired,
                A,
                refused(put, Fault::Expired),
            ),
            (
                "unknown_critical",
                seed_server_attacker_x509_unknown_critical,
                A,
                refused(put, Fault::UnknownCritical),
            ),
            (
                "no_digital_signature",
                seed_server_attacker_x509_no_digital_signature,
                A,
                when(put, checks_digital_signature13, Fault::NoDigitalSignature),
            ),
            (
                "key_cert_sign_not_ca",
                seed_server_attacker_x509_key_cert_sign_not_ca,
                A,
                when(put, checks_key_cert_sign_not_ca13, Fault::KeyCertSignNotCa),
            ),
            // the control of the MD5 seed: the same leaf, signed with SHA-256
            (
                "alice_issued",
                seed_server_attacker_x509_alice_issued,
                A,
                Completes(true),
            ),
            (
                "md5",
                seed_server_attacker_x509_md5,
                A,
                when(put, refuses_md5_certificates13, Fault::Md5),
            ),
        ];
        if supports!(put, "client_authentication_transcript_extraction") {
            seeds.push((
                "client_attacker_auth",
                seed_client_attacker_auth_x509,
                A,
                Completes(true),
            ));
            seeds.push((
                "client_attacker_auth_reused",
                seed_client_attacker_auth_x509_reused,
                A,
                Completes(true),
            ));
            seeds.push((
                "client_attacker_auth_bad_signature",
                seed_client_attacker_auth_x509_bad_signature,
                A,
                refused(put, Fault::ClientSignature),
            ));
        }
        check(put, &seeds);
    }

    /// TLS 1.2: the same, for ECDHE_RSA and the RSA key exchange (keyEncipherment).
    #[apply(test_puts, filter = tls12)]
    fn x509_tls12(put: &str) {
        use Outcome::Completes;
        let mut seeds: Vec<(&str, Seed, AgentName, Outcome)> = vec![
            (
                "server_attacker12",
                seed_server_attacker12_x509,
                A,
                Completes(true),
            ),
            (
                "server_attacker12_no_digital_signature",
                seed_server_attacker12_x509_no_digital_signature,
                A,
                when(put, checks_digital_signature12, Fault::NoDigitalSignature),
            ),
            (
                "server_attacker12_key_cert_sign_not_ca",
                seed_server_attacker12_x509_key_cert_sign_not_ca,
                A,
                refused(put, Fault::KeyCertSignNotCa12),
            ),
        ];
        if supports!(put, "kx_rsa") {
            let ems = supports!(put, "extended_master_secret");
            let (seed, alone, no_ke): (Seed, Seed, Seed) = if ems {
                (
                    seed_server_attacker12_rsa_ems_x509,
                    |a| server_attacker12_rsa_x509(a, true, Flaw::KeyEnciphermentAlone),
                    seed_server_attacker12_rsa_ems_x509_no_key_encipherment,
                )
            } else {
                (
                    seed_server_attacker12_rsa_x509,
                    |a| server_attacker12_rsa_x509(a, false, Flaw::KeyEnciphermentAlone),
                    seed_server_attacker12_rsa_x509_no_key_encipherment,
                )
            };
            seeds.push(("rsa", seed, A, Completes(true)));
            seeds.push((
                "rsa_key_encipherment_alone",
                alone,
                A,
                when(
                    put,
                    |p| !accepts_key_encipherment_alone12(p),
                    Fault::KeyEnciphermentAlone,
                ),
            ));
            seeds.push((
                "rsa_no_key_encipherment",
                no_ke,
                A,
                when(put, checks_key_encipherment12, Fault::NoKeyEncipherment),
            ));
        }
        check(put, &seeds);
    }

    /// Two PUTs (TLS 1.2): the server's certificate relayed through the terms completes; issued
    /// anew, the server refuses the client's Finished, which covers another certificate.
    #[apply(test_puts, filter = tls12)]
    fn x509_successful12(put: &str) {
        let tickets = supports!(put, "tls12_session_resumption");
        for (name, reissued, expected) in [
            ("relayed", false, Outcome::Completes(true)),
            ("reissued", true, refused(put, Fault::Reissued)),
        ] {
            let expected = claimed(put, expected);
            let got = outcome(put, successful12_x509(A, B, tickets, reissued), A);
            println!("X509 {put} successful12 {name}: {got:?}");
            assert!(
                got.is(&expected),
                "{put} {name}: {got:?}, expected {expected:?}"
            );
        }
    }

    /// The seeds of this file are in the corpora of the PUTs that have what they need: the
    /// success seeds in `default`, the others in `extra`.
    #[apply(test_puts, filter = all(tls12, tls13))]
    fn seeds_are_in_the_corpora(put: &str) {
        let registry = crate::put_registry::tls_registry();
        let factory = registry.find_by_id(put).expect("PUT not found");
        let names = |corpus: Vec<(Trace<TLSProtocolTypes>, &'static str)>| -> Vec<&'static str> {
            corpus.into_iter().map(|(_, name)| name).collect()
        };
        let default = names(crate::tls::seeds::create_corpus(factory));
        let extra = names(crate::tls::seeds::create_extra_corpus(factory));
        let tickets = supports!(put, "tls12_session_resumption");
        let mut in_default = vec![
            "seed_server_attacker_x509",
            "seed_server_attacker_x509_rebuilt",
            "seed_server_attacker_x509_alice_issued",
            "seed_server_attacker12_x509",
            if tickets {
                "seed_successful12_with_tickets_x509"
            } else {
                "seed_successful12_x509"
            },
        ];
        let mut in_extra = vec![
            "seed_server_attacker_x509_bad_signature",
            "seed_server_attacker_x509_expired",
            "seed_server_attacker_x509_unknown_critical",
            "seed_server_attacker_x509_no_digital_signature",
            "seed_server_attacker_x509_key_cert_sign_not_ca",
            "seed_server_attacker_x509_md5",
            "seed_server_attacker12_x509_no_digital_signature",
            "seed_server_attacker12_x509_key_cert_sign_not_ca",
            if tickets {
                "seed_successful12_with_tickets_x509_reissued"
            } else {
                "seed_successful12_x509_reissued"
            },
        ];
        if supports!(put, "client_authentication_transcript_extraction") {
            in_default.push("seed_client_attacker_auth_x509");
            in_default.push("seed_client_attacker_auth_x509_reused");
            in_extra.push("seed_client_attacker_auth_x509_bad_signature");
        }
        if supports!(put, "kx_rsa") {
            if supports!(put, "extended_master_secret") {
                in_default.push("seed_server_attacker12_rsa_ems_x509");
                in_extra.push("seed_server_attacker12_rsa_ems_x509_no_key_encipherment");
            } else {
                in_default.push("seed_server_attacker12_rsa_x509");
                in_extra.push("seed_server_attacker12_rsa_x509_no_key_encipherment");
            }
        }
        for seed in in_default {
            assert!(
                default.iter().any(|n| n.ends_with(&format!("::{seed}"))),
                "{put}: {seed} not in default"
            );
        }
        for seed in in_extra {
            assert!(
                extra.iter().any(|n| n.ends_with(&format!("::{seed}"))),
                "{put}: {seed} not in extra"
            );
        }
    }

    /// `fn_x509_issue` is `[get]`: a bit-level mutation of a field of its TBSCertificate (a
    /// payload under it) changes the certificate already signed, whose signature then fails; a
    /// mutation of the terms (another subject) evaluates the signature anew.
    #[test]
    fn a_bit_mutation_under_fn_x509_issue_breaks_the_signature() {
        use puffin::codec::Codec;
        use puffin::fuzzer::utils::find_term_by_term_path_mut;

        let ctx: Ctx = TraceContext::new(puffin::trace::Spawner::new(
            crate::put_registry::tls_registry(),
        ));
        let issuer = crate::identities::files_of(ISSUER).unwrap().certificate.1;
        let verifies = |term: &T| -> (bool, Vec<u8>) {
            let der = term.evaluate(&ctx).unwrap();
            let cert = crate::tls::rustls::x509::X509Certificate::parse(&der).unwrap();
            (
                crate::tls::rustls::x509::issued_by(&der, issuer),
                cert.tbs.subject.get_encoding(),
            )
        };
        let leaf = Leaf::new(true).der(Identity::Alice);
        let (ok, subject) = verifies(&leaf);
        assert!(ok);
        // fn_x509_der(fn_x509_issue(fn_x509_tbs(_, _, _, _, _, subject, ..), _, _))
        let path = [0, 0, 5];
        let mut mutated = leaf.clone();
        let sub = find_term_by_term_path_mut(&mut mutated, &path).unwrap();
        sub.make_payload(&ctx).unwrap();
        let mut bytes = sub.evaluate_symbolic(&ctx).unwrap();
        let payloads = sub.payloads.as_mut().unwrap();
        *bytes.last_mut().unwrap() ^= 0x20; // "tlspuffin leaf" -> "tlspuffin leaF"
        payloads.payload = bytes.clone().into();
        let (ok, mutated_subject) = verifies(&mutated);
        assert_eq!(
            mutated_subject, bytes,
            "the bits changed in the certificate"
        );
        assert!(!ok, "the signature still verifies");
        // the same subject, as terms: signed anew
        let mut leaf = Leaf::new(true);
        leaf.subject =
            term! { fn_x509_subject_of((fn_x509_tbs_of((fn_x509_parse(fn_alice_cert))))) };
        let (ok, other) = verifies(&leaf.der(Identity::Alice));
        assert!(ok && other != subject);
    }

    /// The seeds stay below half of `max_term_size` (`puffin::fuzzer::utils`).
    #[test]
    fn the_seeds_are_small_enough() {
        let max = puffin::fuzzer::utils::TermConstraints::default().max_term_size;
        let seeds: [Seed; 10] = [
            seed_server_attacker_x509,
            seed_client_attacker_auth_x509_reused,
            seed_server_attacker_x509_rebuilt,
            seed_server_attacker_x509_unknown_critical,
            seed_server_attacker_x509_md5,
            seed_client_attacker_auth_x509,
            seed_server_attacker12_x509,
            seed_server_attacker12_rsa_x509,
            seed_server_attacker12_rsa_ems_x509,
            |a| successful12_x509(a, a.next(), true, true),
        ];
        for seed in seeds {
            for step in seed(A).steps {
                if let Action::Input(input) = step.action {
                    let size = input.recipe.size();
                    assert!(2 * size <= max, "{size} nodes");
                }
            }
        }
    }
}
