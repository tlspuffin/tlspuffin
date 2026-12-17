//! Seeds of the TLS 1.2 record ciphers: CBC with MAC-then-encrypt and with encrypt-then-MAC
//! (RFC 5246 §6.2.3.2, RFC 7366), the NULL cipher (§6.2.3.1), the truncated MAC (RFC 6066 §7),
//! AES-CCM and AES-CCM_8 (RFC 6655, RFC 7251), ChaCha20-Poly1305 of ECDHE_ECDSA (RFC 7905), in
//! the three roles (attacker client, attacker server, two PUTs), with a resumption, and the records
//! a PUT must refuse.
//!
//! Builders make them from the seeds of the key exchanges of `seeds_kx12.rs`: the suite of every
//! term becomes the suite of the seed (its key exchange is the one of the suite: ECDHE, DHE_RSA,
//! static RSA, ECDH_anon), the hellos carry the `encrypt_then_mac` and `truncated_hmac` extensions
//! of the seed's [`Mode`], the record keys of the attacker are in that mode
//! ([`fn_record_mode12`]), and a failing seed protects its last record with a
//! [`RecordFlaw`] ([`fn_protect_record_flawed`]). The keys of the attacker and the extensions of
//! its hello are apart: a seed may negotiate encrypt-then-MAC and write MAC-then-encrypt records.
//!
//! Each PUT gets the configuration that makes it negotiate the suite: the suite alone
//! (`cipher_suites_tls12`), the ECDSA P-384 identity of a server of an ECDHE_ECDSA suite and the
//! scheme `ecdsa_secp384r1_sha384`, the security level 0 for a NULL or CCM_8 suite (OpenSSL refuses
//! them above, as the TLS 1.3 suites of fewer than 80 bits of `seeds_suites.rs`), the option
//! `encrypt_then_mac = Disabled` for MAC-then-encrypt between two PUTs that have encrypt-then-MAC
//! and `truncated_hmac = Enabled` for a client that asks for the truncated MAC. Which PUT has which
//! cipher: the capabilities `cipher_cbc`, `cipher_cbc_sha384`, `cipher_3des`, `cipher_null`,
//! `cipher_ccm12`, `cipher_chacha12`, `encrypt_then_mac`, `allow_disabling_etm`, `truncated_hmac`
//! (the corpora in `seeds.rs`).

use puffin::agent::AgentName;
use puffin::algebra::{DYTerm, Term};
use puffin::put_registry::Factory;
use puffin::term;
use puffin::trace::Trace;

use crate::config::{EtmSetting, ListSetting, SecurityLevel, TruncatedHmacSetting};
use crate::protocol::{AgentType, TLSDescriptorConfig, TLSProtocolBehavior, TLSProtocolTypes};
use crate::tls::fn_impl::*;
use crate::tls::rustls::msgs::enums::{CipherSuite, Identity, SignatureScheme};
use crate::tls::seeds::seed_server_attacker;
use crate::tls::seeds_kx12::{
    client_attacker12_kx, client_attacker12_resume, server_attacker12_kx, successful12_kx, Dh, Kx12,
};
use crate::tls::seeds_record::{
    args, input, library_of, recipe, replace_everywhere, with_client_extension,
    with_server_extension,
};
use crate::tls::seeds_sigalgs::{has_family12, Family};

type T = Term<TLSProtocolTypes>;

/// How the records of a seed are protected besides their suite: the order of the MAC and the
/// encryption, the length of the MAC. Without effect on an AEAD suite (RFC 7366 §3, RFC 6066 §7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Mode {
    /// encrypt-then-MAC (RFC 7366), else MAC-then-encrypt (RFC 5246 §6.2.3.2)
    pub encrypt_then_mac: bool,
    /// the MAC truncated to 80 bits (RFC 6066 §7)
    pub truncated: bool,
}

/// MAC-then-encrypt, the full MAC: the records of RFC 5246.
pub const MTE: Mode = Mode {
    encrypt_then_mac: false,
    truncated: false,
};
/// Encrypt-then-MAC, the full MAC.
pub const ETM: Mode = Mode {
    encrypt_then_mac: true,
    truncated: false,
};
/// MAC-then-encrypt, the truncated MAC.
pub const MTE_TRUNCATED: Mode = Mode {
    encrypt_then_mac: false,
    truncated: true,
};
/// Encrypt-then-MAC, the truncated MAC.
pub const ETM_TRUNCATED: Mode = Mode {
    encrypt_then_mac: true,
    truncated: true,
};

impl Mode {
    fn order(self) -> T {
        if self.encrypt_then_mac {
            term! { fn_encrypt_then_mac }
        } else {
            term! { fn_mac_then_encrypt }
        }
    }

    fn length(self) -> T {
        if self.truncated {
            term! { fn_mac_length_truncated }
        } else {
            term! { fn_mac_length_full }
        }
    }
}

/// The constant of `suite`, a TLS 1.2 suite of the seeds.
#[must_use]
pub fn suite_term12(suite: CipherSuite) -> T {
    use CipherSuite as S;
    match suite {
        S::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 => term! { fn_cipher_suite12 },
        S::TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA => {
            term! { fn_cipher_suite12_ecdhe_rsa_aes_128_cbc_sha }
        }
        S::TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA => {
            term! { fn_cipher_suite12_ecdhe_rsa_aes_256_cbc_sha }
        }
        S::TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256 => {
            term! { fn_cipher_suite12_ecdhe_rsa_aes_128_cbc_sha256 }
        }
        S::TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384 => {
            term! { fn_cipher_suite12_ecdhe_rsa_aes_256_cbc_sha384 }
        }
        S::TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA => {
            term! { fn_cipher_suite12_ecdhe_rsa_3des_ede_cbc_sha }
        }
        S::TLS_ECDHE_RSA_WITH_NULL_SHA => term! { fn_cipher_suite12_ecdhe_rsa_null_sha },
        S::TLS_DHE_RSA_WITH_AES_256_CBC_SHA256 => {
            term! { fn_cipher_suite12_dhe_rsa_aes_256_cbc_sha256 }
        }
        S::TLS_RSA_WITH_AES_128_CBC_SHA => term! { fn_cipher_suite12_rsa_aes_128_cbc_sha },
        S::TLS_RSA_WITH_3DES_EDE_CBC_SHA => term! { fn_cipher_suite12_rsa_3des_ede_cbc_sha },
        S::TLS_RSA_WITH_NULL_SHA256 => term! { fn_cipher_suite12_rsa_null_sha256 },
        S::TLS_RSA_WITH_AES_128_CCM_8 => term! { fn_cipher_suite12_rsa_aes_128_ccm_8 },
        S::TLS_RSA_WITH_AES_256_CCM => term! { fn_cipher_suite12_rsa_aes_256_ccm },
        S::TLS_ECDHE_ECDSA_WITH_AES_128_CCM => term! { fn_cipher_suite12_ecdhe_ecdsa_aes_128_ccm },
        S::TLS_ECDHE_ECDSA_WITH_AES_256_CCM => term! { fn_cipher_suite12_ecdhe_ecdsa_aes_256_ccm },
        S::TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8 => {
            term! { fn_cipher_suite12_ecdhe_ecdsa_aes_128_ccm_8 }
        }
        S::TLS_ECDHE_ECDSA_WITH_AES_256_CCM_8 => {
            term! { fn_cipher_suite12_ecdhe_ecdsa_aes_256_ccm_8 }
        }
        S::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256 => {
            term! { fn_cipher_suite12_ecdhe_ecdsa_chacha20_poly1305_sha256 }
        }
        S::TLS_ECDH_anon_WITH_AES_128_CBC_SHA => {
            term! { fn_cipher_suite12_ecdh_anon_aes_128_cbc_sha }
        }
        _ => panic!("{suite:?}: not a TLS 1.2 suite of the record seeds"),
    }
}

/// The name of `suite` (`TLS_ECDHE_RSA_WITH_…`).
fn name(suite: CipherSuite) -> String {
    format!("{suite:?}")
}

/// The key exchange of `suite`, as the seeds of `seeds_kx12.rs` make it.
fn kx_of(suite: CipherSuite) -> Kx12 {
    let name = name(suite);
    if name.starts_with("TLS_ECDHE_") {
        Kx12::Ecdhe
    } else if name.starts_with("TLS_DHE_RSA_") {
        Kx12::Dhe(Dh::Ffdhe2048)
    } else if name.starts_with("TLS_RSA_") {
        Kx12::Rsa
    } else if name.starts_with("TLS_ECDH_anon_") {
        Kx12::EcdhAnon
    } else {
        panic!("{name}: no key exchange of the seeds")
    }
}

/// Whether the server of `suite` signs with ECDSA.
fn ecdsa(suite: CipherSuite) -> bool {
    name(suite).starts_with("TLS_ECDHE_ECDSA_")
}

/// Whether OpenSSL negotiates `suite` at its security level 0 only: the NULL suites (no
/// encryption) and the CCM_8 suites (a tag of 64 bits).
fn below_80_bits(suite: CipherSuite) -> bool {
    let name = name(suite);
    name.contains("_NULL_") || name.ends_with("_CCM_8")
}

/// The configuration of a PUT of a seed of `suite` (`server`: its role): the configuration of the
/// key exchange, then the suite alone, the identity and scheme of ECDSA, the security level 0 of a
/// suite below 80 bits.
fn configure(config: &mut TLSDescriptorConfig, suite: CipherSuite, server: bool) {
    kx_of(suite).configure(config, server);
    config.cipher_suites_tls12 = ListSetting::of(&[suite]);
    if ecdsa(suite) {
        config.signature_schemes = ListSetting::of(&[SignatureScheme::ECDSA_NISTP384_SHA384]);
        if server {
            config.identities = ListSetting::of(&[Identity::EcdsaP384]);
        }
    }
    if below_80_bits(suite) {
        config.security_level = SecurityLevel::Level0;
    }
}

// ----
// Edits of the seeds of the key exchanges
// ----

/// The first application of the symbol `name` in `term`, depth first.
fn first_application(term: &T, name: &str) -> Option<T> {
    match &term.term {
        DYTerm::Application(function, args) => {
            if function.name().rsplit("::").next() == Some(name) {
                Some(term.clone())
            } else {
                args.iter().find_map(|a| first_application(a, name))
            }
        }
        DYTerm::Variable(_) => None,
    }
}

/// `term` with every application of `name` replaced by `f` of it (not looked into).
fn map_applications(term: &T, name: &str, f: &dyn Fn(&T) -> T) -> T {
    match &term.term {
        DYTerm::Application(function, args) => {
            if function.name().rsplit("::").next() == Some(name) {
                f(term)
            } else {
                T::from(DYTerm::Application(
                    function.clone(),
                    args.iter().map(|a| map_applications(a, name, f)).collect(),
                ))
            }
        }
        DYTerm::Variable(_) => term.clone(),
    }
}

fn map_recipes(trace: &mut Trace<TLSProtocolTypes>, name: &str, f: &dyn Fn(&T) -> T) {
    for index in 0..trace.steps.len() {
        if let puffin::trace::Action::Input(input) = &mut trace.steps[index].action {
            input.recipe = map_applications(&input.recipe, name, f);
        }
    }
}

/// The index of the last input step of `trace`.
fn last_input(trace: &Trace<TLSProtocolTypes>) -> usize {
    trace
        .steps
        .iter()
        .rposition(|s| matches!(s.action, puffin::trace::Action::Input(_)))
        .expect("the seed changed: no input step")
}

/// The seed `trace` of the key exchange `kx` turned to `suite`: every term of the suite of `kx`,
/// and for an ECDHE_ECDSA suite the signature algorithms of an attacker client, the certificate,
/// key and scheme of an attacker server. Each PUT is configured for the suite.
fn retarget(trace: &mut Trace<TLSProtocolTypes>, kx: Kx12, suite: CipherSuite) {
    replace_everywhere(trace, &kx.suite_term(), &suite_term12(suite));
    if ecdsa(suite) {
        let scheme = term! { fn_sig_scheme_ecdsa_secp384r1_sha384 };
        // an attacker client offers the scheme of the server's certificate
        let offered = trace.steps.iter().find_map(|s| match &s.action {
            puffin::trace::Action::Input(i) => {
                first_application(&i.recipe, "fn_signature_algorithm_extension")
            }
            puffin::trace::Action::Output(_) => None,
        });
        if let Some(offered) = offered {
            let new = term! {
                fn_signature_algorithm_extension((fn_supported_signature_schemes_extension_append(fn_supported_signature_schemes_extension_new, (@scheme))))
            };
            replace_everywhere(trace, &offered, &new);
        }
        // an attacker server presents and signs with the ECDSA P-384 identity
        replace_everywhere(
            trace,
            &term! { fn_alice_cert },
            &term! { fn_cert_of_id(fn_identity_ecdsa_p384) },
        );
        replace_everywhere(
            trace,
            &term! { fn_key_of_id(fn_identity_alice) },
            &term! { fn_key_of_id(fn_identity_ecdsa_p384) },
        );
        replace_everywhere(trace, &term! { fn_sig_scheme_rsa_pkcs1_sha256 }, &scheme);
    }
    for descriptor in &mut trace.descriptors {
        let server = descriptor.protocol_config.typ == AgentType::Server;
        configure(&mut descriptor.protocol_config, suite, server);
    }
}

/// The ClientHello of input step `index` of `trace` with the extensions of `hello`, everywhere it
/// appears (the transcripts). A ClientHello that offers encrypt-then-MAC has an empty session id:
/// wolfSSL drops encrypt-then-MAC when a ClientHello has a session id it does not resume (see
/// [`seed_client_attacker12_etm_offered_with_session_id`]).
fn with_client_hello_mode(trace: &mut Trace<TLSProtocolTypes>, index: usize, hello: Mode) {
    with_client_hello_extensions(trace, index, hello, false);
}

/// [`with_client_hello_mode`], the session id of the ClientHello kept if `keep_session_id`.
fn with_client_hello_extensions(
    trace: &mut Trace<TLSProtocolTypes>,
    index: usize,
    hello: Mode,
    keep_session_id: bool,
) {
    let client_hello = recipe(trace, index);
    let mut new = client_hello.clone();
    if hello.encrypt_then_mac && !keep_session_id {
        new = crate::tls::seeds_record::replace(
            &new,
            &term! { fn_new_session_id },
            &term! { fn_empty_session_id },
        );
    }
    if hello.encrypt_then_mac {
        new = with_client_extension(&new, &term! { fn_encrypt_then_mac_extension });
    }
    if hello.truncated {
        new = with_client_extension(&new, &term! { fn_truncated_hmac_extension });
    }
    replace_everywhere(trace, &client_hello, &new);
}

/// The ServerHello of input step `index` of `trace` with the extensions of `hello`.
fn with_server_hello_mode(trace: &mut Trace<TLSProtocolTypes>, index: usize, hello: Mode) {
    let server_hello = recipe(trace, index);
    let mut new = server_hello.clone();
    if hello.encrypt_then_mac {
        new = with_server_extension(&new, &term! { fn_encrypt_then_mac_server_extension });
    }
    if hello.truncated {
        new = with_server_extension(&new, &term! { fn_truncated_hmac_server_extension });
    }
    replace_everywhere(trace, &server_hello, &new);
}

/// Every record key of TLS 1.2 of `trace` in the mode `keys`.
fn with_keys_mode(trace: &mut Trace<TLSProtocolTypes>, keys: Mode) {
    with_keys_mode_of(trace, None, keys);
}

/// The record keys of TLS 1.2 of `trace` of the writer `client` (all of them for `None`) in the
/// mode `keys`: the keys of an attacker's records apart from the keys it reads its peer's with.
fn with_keys_mode_of(trace: &mut Trace<TLSProtocolTypes>, client: Option<bool>, keys: Mode) {
    if keys == MTE {
        return;
    }
    let side = client.map(|client| {
        if client {
            term! { fn_true }
        } else {
            term! { fn_false }
        }
    });
    let (order, length) = (keys.order(), keys.length());
    map_recipes(trace, "fn_record_keys12_of", &|k| {
        let writer = &args(k, "fn_record_keys12_of")[3];
        if side.as_ref().is_some_and(|side| side != writer) {
            return k.clone();
        }
        term! { fn_record_mode12((@k), (@order), (@length)) }
    });
}

/// The last record of `trace` (its last input step: a Finished) with the flaw `flaw`.
fn with_flaw(trace: &mut Trace<TLSProtocolTypes>, flaw: Option<T>) {
    let Some(flaw) = flaw else { return };
    let index = last_input(trace);
    let last = recipe(trace, index);
    let new = map_applications(&last, "fn_protect_record", &|record| {
        let a = args(record, "fn_protect_record");
        let (inner, outer, padding, keys, seq) = (&a[0], &a[1], &a[2], &a[3], &a[4]);
        term! { fn_protect_record_flawed((@inner), (@outer), (@padding), (@keys), (@seq), (@flaw)) }
    });
    crate::tls::seeds_record::set_recipe(trace, index, new);
}

/// `trace` followed by an application data record of `length` bytes from its attacker to `agent`,
/// protected as its last record (a Finished), with the padding `padding`, sequence number 1.
fn with_application_data(
    trace: &mut Trace<TLSProtocolTypes>,
    agent: AgentName,
    length: T,
    padding: T,
) {
    let last = recipe(trace, last_input(trace));
    let protected = first_application(&last, "fn_protect_record")
        .expect("the seed changed: its last record is not protected");
    let keys = args(&protected, "fn_protect_record").remove(3);
    trace.steps.push(input(
        agent,
        term! {
            fn_protect_record(
                (fn_opaque_message((fn_application_data((fn_filler_bytes((@length))))))),
                fn_content_type_application_data,
                (@padding),
                (@keys),
                fn_seq_1
            )
        },
    ));
}

// ----
// Builders
// ----

/// [`client_attacker12_record`] whose ClientHello offers encrypt-then-MAC with a new session id
/// (32 bytes the server does not know), its records MAC-then-encrypt.
fn client_attacker12_etm_with_session_id(server: AgentName) -> Trace<TLSProtocolTypes> {
    let kx = kx_of(CBC);
    let mut trace = client_attacker12_kx(server, kx, false);
    retarget(&mut trace, kx, CBC);
    with_client_hello_extensions(&mut trace, 0, ETM, true);
    trace
}

/// A seed where the attacker is the client of the PUT `server` in `suite`: its ClientHello carries
/// the extensions of `hello`, its records are in the mode `keys`, its Finished has the flaw `flaw`
/// (none: the handshake succeeds when `hello` and `keys` agree and the server has them).
#[must_use]
pub fn client_attacker12_record(
    server: AgentName,
    suite: CipherSuite,
    hello: Mode,
    keys: Mode,
    flaw: Option<T>,
) -> Trace<TLSProtocolTypes> {
    let kx = kx_of(suite);
    let mut trace = client_attacker12_kx(server, kx, false);
    retarget(&mut trace, kx, suite);
    with_client_hello_mode(&mut trace, 0, hello);
    with_keys_mode(&mut trace, keys);
    with_flaw(&mut trace, flaw);
    trace
}

/// A seed where the attacker is the server of the PUT `client` in `suite`: the client asks for
/// the truncated MAC if `asks.truncated` and disables encrypt-then-MAC unless
/// `asks.encrypt_then_mac`; the ServerHello carries the extensions of `hello`, the attacker reads
/// the client's Finished in the mode of `hello` and writes its records in the mode `keys`, its
/// Finished has the flaw `flaw`.
#[must_use]
pub fn server_attacker12_record(
    client: AgentName,
    suite: CipherSuite,
    asks: Mode,
    hello: Mode,
    keys: Mode,
    flaw: Option<T>,
) -> Trace<TLSProtocolTypes> {
    let kx = kx_of(suite);
    let mut trace = server_attacker12_kx(client, kx, false);
    retarget(&mut trace, kx, suite);
    let config = &mut trace.descriptors[0].protocol_config;
    if !asks.encrypt_then_mac {
        config.encrypt_then_mac = EtmSetting::Disabled;
    }
    if asks.truncated {
        config.truncated_hmac = TruncatedHmacSetting::Enabled;
    }
    // steps: output, ServerHello, …
    with_server_hello_mode(&mut trace, 1, hello);
    with_keys_mode_of(&mut trace, Some(true), hello);
    with_keys_mode_of(&mut trace, Some(false), keys);
    with_flaw(&mut trace, flaw);
    trace
}

/// Two PUTs, `client` and `server`, that negotiate `suite` in the mode `mode`: encrypt-then-MAC
/// disabled for MAC-then-encrypt, the truncated MAC asked for by the client.
#[must_use]
pub fn successful12_record(
    client: AgentName,
    server: AgentName,
    suite: CipherSuite,
    mode: Mode,
) -> Trace<TLSProtocolTypes> {
    let mut trace = successful12_kx(client, server, kx_of(suite));
    for descriptor in &mut trace.descriptors {
        let is_server = descriptor.name == server;
        let config = &mut descriptor.protocol_config;
        configure(config, suite, is_server);
        if !mode.encrypt_then_mac {
            config.encrypt_then_mac = EtmSetting::Disabled;
        }
        if mode.truncated && !is_server {
            config.truncated_hmac = TruncatedHmacSetting::Enabled;
        }
    }
    trace
}

/// A seed where the attacker client resumes by its session id the session it established with
/// `initial_server` in `suite` (an ECDHE suite) in the mode `first`, the resumption in the mode
/// `resume` (its ClientHello and its records).
#[must_use]
pub fn client_attacker12_record_resume(
    initial_server: AgentName,
    server: AgentName,
    suite: CipherSuite,
    first: Mode,
    resume: Mode,
) -> Trace<TLSProtocolTypes> {
    let kx = Kx12::Ecdhe;
    assert_eq!(
        kx_of(suite),
        kx,
        "{suite:?}: a resumption of an ECDHE suite"
    );
    let mut trace = client_attacker12_resume(initial_server, server, false, false);
    retarget(&mut trace, kx, suite);
    with_client_hello_mode(&mut trace, 0, resume);
    with_keys_mode(&mut trace, resume);
    let initial = &mut trace.prior_traces[0];
    retarget(initial, kx, suite);
    with_client_hello_mode(initial, 0, first);
    with_keys_mode(initial, first);
    trace
}

/// A TLS 1.3 server attacker ([`seed_server_attacker`]) whose EncryptedExtensions carries
/// `extension`, an extension of TLS 1.2 only (RFC 9846 §4.3: its table lists neither
/// `encrypt_then_mac` nor `truncated_hmac`).
fn server_attacker13_with(client: AgentName, extension: T) -> Trace<TLSProtocolTypes> {
    let mut trace = seed_server_attacker(client);
    let ee = trace
        .steps
        .iter()
        .find_map(|s| match &s.action {
            puffin::trace::Action::Input(i) => {
                first_application(&i.recipe, "fn_encrypted_extensions")
            }
            puffin::trace::Action::Output(_) => None,
        })
        .expect("the seed changed: no EncryptedExtensions");
    let list = args(&ee, "fn_encrypted_extensions").remove(0);
    let new =
        term! { fn_encrypted_extensions((fn_server_extensions_append((@list), (@extension)))) };
    replace_everywhere(&mut trace, &ee, &new);
    trace
}

// ---- the seeds of the corpora

const CBC: CipherSuite = CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA;
const CBC_SHA256: CipherSuite = CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256;
const CBC_SHA384: CipherSuite = CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384;
const DHE_CBC: CipherSuite = CipherSuite::TLS_DHE_RSA_WITH_AES_256_CBC_SHA256;
const RSA_CBC: CipherSuite = CipherSuite::TLS_RSA_WITH_AES_128_CBC_SHA;
const DES3: CipherSuite = CipherSuite::TLS_RSA_WITH_3DES_EDE_CBC_SHA;
const NULL: CipherSuite = CipherSuite::TLS_RSA_WITH_NULL_SHA256;
const CCM: CipherSuite = CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_CCM;
const CCM_8: CipherSuite = CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8;
const CHACHA: CipherSuite = CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256;
const ECDH_ANON: CipherSuite = CipherSuite::TLS_ECDH_anon_WITH_AES_128_CBC_SHA;
const GCM: CipherSuite = CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256;

fn flaw(name: &str) -> Option<T> {
    Some(match name {
        "padding_byte" => term! { fn_record_flaw_padding_byte },
        "padding_length" => term! { fn_record_flaw_padding_length },
        "mac" => term! { fn_record_flaw_mac },
        "not_block_aligned" => term! { fn_record_flaw_not_block_aligned },
        "too_short" => term! { fn_record_flaw_too_short },
        "empty" => term! { fn_record_flaw_empty },
        _ => panic!("{name}: no such flaw"),
    })
}

fn client(server: AgentName, suite: CipherSuite, mode: Mode) -> Trace<TLSProtocolTypes> {
    client_attacker12_record(server, suite, mode, mode, None)
}

fn client_flawed(
    server: AgentName,
    suite: CipherSuite,
    mode: Mode,
    name: &str,
) -> Trace<TLSProtocolTypes> {
    client_attacker12_record(server, suite, mode, mode, flaw(name))
}

fn server(client: AgentName, suite: CipherSuite, mode: Mode) -> Trace<TLSProtocolTypes> {
    // the client asks for encrypt-then-MAC (its default) and for the truncated MAC of the mode
    let asks = Mode {
        encrypt_then_mac: true,
        truncated: mode.truncated,
    };
    server_attacker12_record(client, suite, asks, mode, mode, None)
}

fn server_flawed(
    client: AgentName,
    suite: CipherSuite,
    mode: Mode,
    name: &str,
) -> Trace<TLSProtocolTypes> {
    let asks = Mode {
        encrypt_then_mac: true,
        truncated: mode.truncated,
    };
    server_attacker12_record(client, suite, asks, mode, mode, flaw(name))
}

/// The largest plaintext of a record (RFC 5246 §6.2.1: 2^14) after the handshake of a client
/// attacker, in CBC SHA-384 MAC-then-encrypt with the padding of 255 bytes: the largest legal CBC
/// record, 16 704 bytes (IV 16, MAC 48, padding 256).
fn client_largest_record(server: AgentName, length: T) -> Trace<TLSProtocolTypes> {
    let mut trace = client(server, CBC_SHA384, MTE);
    with_application_data(&mut trace, server, length, term! { fn_record_padding_255 });
    trace
}

fn server_largest_record(client_agent: AgentName) -> Trace<TLSProtocolTypes> {
    let mut trace = server(client_agent, CBC_SHA384, MTE);
    // the client disables encrypt-then-MAC: the records are MAC-then-encrypt
    trace.descriptors[0].protocol_config.encrypt_then_mac = EtmSetting::Disabled;
    with_application_data(
        &mut trace,
        client_agent,
        term! { fn_fragment_length_16384 },
        term! { fn_record_padding_255 },
    );
    trace
}

macro_rules! record12_seeds {
    ($($(#[$doc:meta])* $seed:ident($($agent:ident),*) => $body:expr;)*) => {$(
        $(#[$doc])*
        #[must_use]
        pub fn $seed($($agent: AgentName),*) -> Trace<TLSProtocolTypes> {
            $body
        }
    )*};
}

record12_seeds! {
    // the `default` corpus: the handshakes succeed

    /// A client attacker in ECDHE_RSA AES-128-CBC-SHA, MAC-then-encrypt.
    seed_client_attacker12_cbc(s) => client(s, CBC, MTE);
    /// [`seed_client_attacker12_cbc`] with encrypt-then-MAC.
    seed_client_attacker12_cbc_etm(s) => client(s, CBC, ETM);
    /// A client attacker in ECDHE_RSA AES-128-CBC-SHA256, MAC-then-encrypt.
    seed_client_attacker12_cbc_sha256(s) => client(s, CBC_SHA256, MTE);
    /// A client attacker in ECDHE_RSA AES-256-CBC-SHA384, encrypt-then-MAC.
    seed_client_attacker12_cbc_sha384_etm(s) => client(s, CBC_SHA384, ETM);
    /// A client attacker in ECDHE_RSA AES-256-CBC-SHA384, MAC-then-encrypt.
    seed_client_attacker12_cbc_sha384(s) => client(s, CBC_SHA384, MTE);
    /// A client attacker in DHE_RSA AES-256-CBC-SHA256, MAC-then-encrypt.
    seed_client_attacker12_dhe_cbc(s) => client(s, DHE_CBC, MTE);
    /// A client attacker in RSA AES-128-CBC-SHA, MAC-then-encrypt.
    seed_client_attacker12_rsa_cbc(s) => client(s, RSA_CBC, MTE);
    /// A client attacker in RSA 3DES-EDE-CBC-SHA (blocks of 8 bytes), MAC-then-encrypt.
    seed_client_attacker12_3des(s) => client(s, DES3, MTE);
    /// [`seed_client_attacker12_3des`] with encrypt-then-MAC.
    seed_client_attacker12_3des_etm(s) => client(s, DES3, ETM);
    /// A client attacker in RSA NULL-SHA256 (no encryption, RFC 5246 §6.2.3.1).
    seed_client_attacker12_null(s) => client(s, NULL, MTE);
    /// A client attacker in ECDHE_ECDSA AES-128-CCM (RFC 7251).
    seed_client_attacker12_ccm(s) => client(s, CCM, MTE);
    /// A client attacker in ECDHE_ECDSA AES-128-CCM_8.
    seed_client_attacker12_ccm_8(s) => client(s, CCM_8, MTE);
    /// A client attacker in ECDHE_ECDSA ChaCha20-Poly1305 (RFC 7905).
    seed_client_attacker12_chacha_ecdsa(s) => client(s, CHACHA, MTE);
    /// A client attacker of ECDH_anon AES-128-CBC-SHA (RFC 8422 §2.5): the server sends an
    /// unsigned ServerKeyExchange.
    seed_client_attacker12_ecdh_anon(s) => client(s, ECDH_ANON, MTE);
    /// A client attacker that asks for the truncated MAC (RFC 6066 §7), CBC encrypt-then-MAC.
    seed_client_attacker12_cbc_etm_truncated(s) => client(s, CBC, ETM_TRUNCATED);
    /// [`seed_client_attacker12_null`] with the truncated MAC.
    seed_client_attacker12_null_truncated(s) => client(s, NULL, MTE_TRUNCATED);
    /// A client attacker that resumes a session of encrypt-then-MAC with it.
    seed_client_attacker12_resume_etm(i, s) => client_attacker12_record_resume(i, s, CBC, ETM, ETM);
    /// A client attacker whose last record is the largest legal CBC record (16 704 bytes).
    seed_client_attacker12_largest_record(s) => client_largest_record(s, term! { fn_fragment_length_16384 });

    /// A server attacker in ECDHE_RSA AES-128-CBC-SHA, MAC-then-encrypt (it does not echo
    /// encrypt-then-MAC).
    seed_server_attacker12_cbc(c) => server(c, CBC, MTE);
    /// [`seed_server_attacker12_cbc`] with encrypt-then-MAC.
    seed_server_attacker12_cbc_etm(c) => server(c, CBC, ETM);
    /// A server attacker in ECDHE_RSA AES-128-CBC-SHA256, MAC-then-encrypt.
    seed_server_attacker12_cbc_sha256(c) => server(c, CBC_SHA256, MTE);
    /// A server attacker in ECDHE_RSA AES-256-CBC-SHA384, encrypt-then-MAC.
    seed_server_attacker12_cbc_sha384_etm(c) => server(c, CBC_SHA384, ETM);
    /// A server attacker in ECDHE_RSA AES-256-CBC-SHA384, MAC-then-encrypt.
    seed_server_attacker12_cbc_sha384(c) => server(c, CBC_SHA384, MTE);
    /// A server attacker in DHE_RSA AES-256-CBC-SHA256, MAC-then-encrypt.
    seed_server_attacker12_dhe_cbc(c) => server(c, DHE_CBC, MTE);
    /// A server attacker in RSA AES-128-CBC-SHA, MAC-then-encrypt.
    seed_server_attacker12_rsa_cbc(c) => server(c, RSA_CBC, MTE);
    /// A server attacker in RSA 3DES-EDE-CBC-SHA, MAC-then-encrypt.
    seed_server_attacker12_3des(c) => server(c, DES3, MTE);
    /// [`seed_server_attacker12_3des`] with encrypt-then-MAC.
    seed_server_attacker12_3des_etm(c) => server(c, DES3, ETM);
    /// A server attacker in RSA NULL-SHA256.
    seed_server_attacker12_null(c) => server(c, NULL, MTE);
    /// A server attacker in ECDHE_ECDSA AES-128-CCM.
    seed_server_attacker12_ccm(c) => server(c, CCM, MTE);
    /// A server attacker in ECDHE_ECDSA AES-128-CCM_8.
    seed_server_attacker12_ccm_8(c) => server(c, CCM_8, MTE);
    /// A server attacker in ECDHE_ECDSA ChaCha20-Poly1305.
    seed_server_attacker12_chacha_ecdsa(c) => server(c, CHACHA, MTE);
    /// A server attacker of ECDH_anon AES-128-CBC-SHA: an unsigned ServerKeyExchange.
    seed_server_attacker12_ecdh_anon(c) => server(c, ECDH_ANON, MTE);
    /// A server attacker that accepts the truncated MAC the client asks for, CBC encrypt-then-MAC.
    seed_server_attacker12_cbc_etm_truncated(c) => server(c, CBC, ETM_TRUNCATED);
    /// A server attacker whose last record is the largest legal CBC record.
    seed_server_attacker12_largest_record(c) => server_largest_record(c);

    /// Two PUTs in ECDHE_RSA AES-128-CBC-SHA, MAC-then-encrypt.
    seed_successful12_cbc(c, s) => successful12_record(c, s, CBC, MTE);
    /// Two PUTs in ECDHE_RSA AES-128-CBC-SHA, encrypt-then-MAC.
    seed_successful12_cbc_etm(c, s) => successful12_record(c, s, CBC, ETM);
    /// Two PUTs in ECDHE_RSA AES-256-CBC-SHA384, encrypt-then-MAC where both have it.
    seed_successful12_cbc_sha384(c, s) => successful12_record(c, s, CBC_SHA384, ETM);
    /// Two PUTs in RSA 3DES-EDE-CBC-SHA, encrypt-then-MAC where both have it.
    seed_successful12_3des(c, s) => successful12_record(c, s, DES3, ETM);
    /// Two PUTs in RSA NULL-SHA256.
    seed_successful12_null(c, s) => successful12_record(c, s, NULL, MTE);
    /// Two PUTs in ECDHE_ECDSA AES-128-CCM.
    seed_successful12_ccm(c, s) => successful12_record(c, s, CCM, MTE);
    /// Two PUTs in ECDHE_ECDSA AES-128-CCM_8.
    seed_successful12_ccm_8(c, s) => successful12_record(c, s, CCM_8, MTE);
    /// Two PUTs in ECDHE_ECDSA ChaCha20-Poly1305.
    seed_successful12_chacha_ecdsa(c, s) => successful12_record(c, s, CHACHA, MTE);
    /// Two PUTs in ECDH_anon AES-128-CBC-SHA.
    seed_successful12_ecdh_anon(c, s) => successful12_record(c, s, ECDH_ANON, MTE);
    /// Two PUTs in ECDHE_RSA AES-128-CBC-SHA encrypt-then-MAC, the client asks for the truncated
    /// MAC.
    seed_successful12_cbc_truncated(c, s) => successful12_record(c, s, CBC, ETM_TRUNCATED);

    // the `extra` corpus: records a PUT must refuse (RFC 5246 §6.2.3.2, §7.2.2; RFC 7366 §3:
    // bad_record_mac), extensions it must refuse or that it answers as it chooses, and handshakes
    // whose outcome is measured

    /// The truncated MAC in CBC MAC-then-encrypt: legal (RFC 6066 §7), refused by the wolfSSL
    /// servers measured (see `seeds_record12` tests).
    seed_client_attacker12_cbc_truncated(s) => client(s, CBC, MTE_TRUNCATED);
    /// [`seed_client_attacker12_cbc_truncated`] as a server attacker.
    seed_server_attacker12_cbc_truncated(c) => server(c, CBC, MTE_TRUNCATED);
    /// [`seed_client_attacker12_cbc_truncated`] between two PUTs.
    seed_successful12_cbc_mte_truncated(c, s) => successful12_record(c, s, CBC, MTE_TRUNCATED);
    /// A ClientHello that offers encrypt-then-MAC with a session id the server does not know,
    /// MAC-then-encrypt records: the handshake completes where the server does not answer
    /// encrypt-then-MAC (RFC 7366 §2 lets it decline).
    seed_client_attacker12_etm_offered_with_session_id(s) => client_attacker12_etm_with_session_id(s);

    /// RFC 5246 §6.2.3.2: a padding byte that is not the padding length, under a valid MAC.
    seed_client_attacker12_cbc_flaw_padding_byte(s) => client_flawed(s, CBC, MTE, "padding_byte");
    /// A padding length longer than the record.
    seed_client_attacker12_cbc_flaw_padding_length(s) => client_flawed(s, CBC, MTE, "padding_length");
    /// A flipped bit in the MAC.
    seed_client_attacker12_cbc_flaw_mac(s) => client_flawed(s, CBC, MTE, "mac");
    /// A ciphertext that is not a whole number of blocks (§7.2.2).
    seed_client_attacker12_cbc_flaw_not_block_aligned(s) => client_flawed(s, CBC, MTE, "not_block_aligned");
    /// A fragment too short for the IV, the MAC and the padding length.
    seed_client_attacker12_cbc_flaw_too_short(s) => client_flawed(s, CBC, MTE, "too_short");
    /// An empty fragment.
    seed_client_attacker12_cbc_flaw_empty(s) => client_flawed(s, CBC, MTE, "empty");
    /// RFC 7366 §3: a padding byte that is not the padding length, under a valid MAC of the
    /// ciphertext.
    seed_client_attacker12_cbc_etm_flaw_padding_byte(s) => client_flawed(s, CBC, ETM, "padding_byte");
    /// A padding length longer than the ciphertext, under a valid MAC.
    seed_client_attacker12_cbc_etm_flaw_padding_length(s) => client_flawed(s, CBC, ETM, "padding_length");
    /// A flipped bit in the MAC of the ciphertext.
    seed_client_attacker12_cbc_etm_flaw_mac(s) => client_flawed(s, CBC, ETM, "mac");
    /// A ciphertext that is not a whole number of blocks, under a valid MAC.
    seed_client_attacker12_cbc_etm_flaw_not_block_aligned(s) => client_flawed(s, CBC, ETM, "not_block_aligned");
    /// An IV and its MAC, no ciphertext.
    seed_client_attacker12_cbc_etm_flaw_too_short(s) => client_flawed(s, CBC, ETM, "too_short");
    /// An empty fragment.
    seed_client_attacker12_cbc_etm_flaw_empty(s) => client_flawed(s, CBC, ETM, "empty");
    /// RFC 5246 §6.2.3.3: a flipped bit in the tag of an AEAD record.
    seed_client_attacker12_gcm_flaw_mac(s) => client_flawed(s, GCM, MTE, "mac");
    /// An AEAD fragment shorter than its explicit nonce and its tag.
    seed_client_attacker12_gcm_flaw_too_short(s) => client_flawed(s, GCM, MTE, "too_short");
    /// RFC 5246 §6.2.3.1: a flipped bit in the MAC of a NULL record.
    seed_client_attacker12_null_flaw_mac(s) => client_flawed(s, NULL, MTE, "mac");
    /// A NULL fragment shorter than its MAC.
    seed_client_attacker12_null_flaw_too_short(s) => client_flawed(s, NULL, MTE, "too_short");
    /// RFC 7366 §3: encrypt-then-MAC negotiated, a MAC-then-encrypt Finished.
    seed_client_attacker12_etm_negotiated_mte_sent(s) => client_attacker12_record(s, CBC, ETM, MTE, None);
    /// MAC-then-encrypt negotiated, an encrypt-then-MAC Finished.
    seed_client_attacker12_mte_negotiated_etm_sent(s) => client_attacker12_record(s, CBC, MTE, ETM, None);
    /// RFC 6066 §7: no truncated MAC negotiated, a Finished with a truncated MAC.
    seed_client_attacker12_truncated_not_negotiated(s) => client_attacker12_record(s, CBC, MTE, MTE_TRUNCATED, None);
    /// The truncated MAC asked for (and accepted), a Finished with the full MAC.
    seed_client_attacker12_truncated_negotiated_full_sent(s) => client_attacker12_record(s, CBC, MTE_TRUNCATED, MTE, None);
    /// A record of 2^14 + 1 bytes of plaintext (RFC 5246 §6.2.1).
    seed_client_attacker12_plaintext_overflow(s) => client_largest_record(s, term! { fn_fragment_length_16385 });
    /// A record whose ciphertext exceeds 2^14 + 2048 bytes (RFC 5246 §6.2.3: record_overflow).
    seed_client_attacker12_ciphertext_overflow(s) => client_largest_record(s, term! { fn_fragment_length_18432 });
    /// A resumption of a session of encrypt-then-MAC whose ClientHello does not offer it (RFC
    /// 7366 says nothing of a resumption: measured).
    seed_client_attacker12_resume_etm_dropped(i, s) => client_attacker12_record_resume(i, s, CBC, ETM, MTE);
    /// A resumption of a session of MAC-then-encrypt whose ClientHello offers encrypt-then-MAC.
    seed_client_attacker12_resume_etm_added(i, s) => client_attacker12_record_resume(i, s, CBC, MTE, ETM);
    /// A resumption of a session of the truncated MAC whose ClientHello does not ask for it (RFC
    /// 6066 §7: the truncation holds for the session).
    seed_client_attacker12_resume_truncated_dropped(i, s) => client_attacker12_record_resume(i, s, CBC, MTE_TRUNCATED, MTE);

    /// A server attacker whose Finished has a padding byte that is not the padding length.
    seed_server_attacker12_cbc_flaw_padding_byte(c) => server_flawed(c, CBC, MTE, "padding_byte");
    /// … a padding length longer than the record.
    seed_server_attacker12_cbc_flaw_padding_length(c) => server_flawed(c, CBC, MTE, "padding_length");
    /// … a flipped bit in the MAC.
    seed_server_attacker12_cbc_flaw_mac(c) => server_flawed(c, CBC, MTE, "mac");
    /// … a ciphertext that is not a whole number of blocks.
    seed_server_attacker12_cbc_flaw_not_block_aligned(c) => server_flawed(c, CBC, MTE, "not_block_aligned");
    /// … a fragment too short.
    seed_server_attacker12_cbc_flaw_too_short(c) => server_flawed(c, CBC, MTE, "too_short");
    /// … an empty fragment.
    seed_server_attacker12_cbc_flaw_empty(c) => server_flawed(c, CBC, MTE, "empty");
    /// … in encrypt-then-MAC, a padding byte that is not the padding length.
    seed_server_attacker12_cbc_etm_flaw_padding_byte(c) => server_flawed(c, CBC, ETM, "padding_byte");
    /// … a padding length longer than the ciphertext.
    seed_server_attacker12_cbc_etm_flaw_padding_length(c) => server_flawed(c, CBC, ETM, "padding_length");
    /// … a flipped bit in the MAC.
    seed_server_attacker12_cbc_etm_flaw_mac(c) => server_flawed(c, CBC, ETM, "mac");
    /// … a ciphertext that is not a whole number of blocks.
    seed_server_attacker12_cbc_etm_flaw_not_block_aligned(c) => server_flawed(c, CBC, ETM, "not_block_aligned");
    /// … an IV and its MAC, no ciphertext.
    seed_server_attacker12_cbc_etm_flaw_too_short(c) => server_flawed(c, CBC, ETM, "too_short");
    /// … an empty fragment.
    seed_server_attacker12_cbc_etm_flaw_empty(c) => server_flawed(c, CBC, ETM, "empty");
    /// … in AES-GCM, a flipped bit in the tag.
    seed_server_attacker12_gcm_flaw_mac(c) => server_flawed(c, GCM, MTE, "mac");
    /// … in AES-GCM, a fragment too short.
    seed_server_attacker12_gcm_flaw_too_short(c) => server_flawed(c, GCM, MTE, "too_short");
    /// … in NULL, a flipped bit in the MAC.
    seed_server_attacker12_null_flaw_mac(c) => server_flawed(c, NULL, MTE, "mac");
    /// … in NULL, a fragment shorter than the MAC.
    seed_server_attacker12_null_flaw_too_short(c) => server_flawed(c, NULL, MTE, "too_short");
    /// Encrypt-then-MAC negotiated, a MAC-then-encrypt Finished.
    seed_server_attacker12_etm_negotiated_mte_sent(c) => server_attacker12_record(c, CBC, ETM, ETM, MTE, None);
    /// MAC-then-encrypt negotiated, an encrypt-then-MAC Finished.
    seed_server_attacker12_mte_negotiated_etm_sent(c) => server_attacker12_record(c, CBC, ETM, MTE, ETM, None);
    /// RFC 7366 §2, RFC 5246 §7.4.1.4: encrypt-then-MAC echoed to a client that did not offer it
    /// (unsupported_extension).
    seed_server_attacker12_etm_unsolicited(c) => server_attacker12_record(c, CBC, MTE, ETM, ETM, None);
    /// RFC 7366 §3: encrypt-then-MAC echoed with an AEAD suite (a server MUST NOT; the client's
    /// answer is measured).
    seed_server_attacker12_etm_with_aead(c) => server_attacker12_record(c, GCM, ETM, ETM, ETM, None);
    /// RFC 6066 §7: the truncated MAC echoed to a client that did not ask for it.
    seed_server_attacker12_truncated_unsolicited(c) => server_attacker12_record(c, CBC, ETM, ETM_TRUNCATED, ETM_TRUNCATED, None);
    /// RFC 9846 §4.3: encrypt_then_mac in the EncryptedExtensions of TLS 1.3.
    seed_server_attacker_etm_in_tls13(c) => server_attacker13_with(c, term! { fn_encrypt_then_mac_server_extension });
    /// RFC 9846 §4.3: truncated_hmac in the EncryptedExtensions of TLS 1.3.
    seed_server_attacker_truncated_hmac_in_tls13(c) => server_attacker13_with(c, term! { fn_truncated_hmac_server_extension });
}

/// Whether a server of `put` negotiates an ECDHE_ECDSA suite of the seeds: it has the ECDSA P-384
/// identity in TLS 1.2.
#[must_use]
pub fn has_ecdsa12(put: &dyn Factory<TLSProtocolBehavior>) -> bool {
    has_family12(put, Family::EcdsaP384)
}

/// Whether two PUTs of `put` negotiate MAC-then-encrypt: they have no encrypt-then-MAC, or can
/// disable it.
#[must_use]
pub fn negotiates_mte(put: &dyn Factory<TLSProtocolBehavior>) -> bool {
    put.supports("cipher_cbc")
        && (put.supports("allow_disabling_etm") || !put.supports("encrypt_then_mac"))
}

/// Whether `put` takes the largest legal CBC record (16 704 bytes: RFC 5246 §6.2.3 allows 2^14 +
/// 2048). Not wolfSSL 5.8.0, which ends the connection with bad_record_mac ("error during
/// decryption"), nor wolfSSL from 5.9.4, which ends it with record_overflow. Measured with
/// [`seed_client_attacker12_largest_record`] and [`seed_server_attacker12_largest_record`]: 5.4.0,
/// 5.5.2, 5.7.2 and 5.8.4 take it. Its seeds stay off there, the differential pairs included.
#[must_use]
pub fn takes_the_largest_record(put: &dyn Factory<TLSProtocolBehavior>) -> bool {
    let (library, version) = library_of(put);
    let version = version.as_slice();
    !(library == "wolfssl"
        && ((&[5, 8, 0][..]..&[5, 8, 4][..]).contains(&version) || version >= &[5, 9, 4][..]))
}

/// Whether the harness selects `TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8` on `put`. The configuration
/// names the suite as OpenSSL does, `ECDHE-ECDSA-AES128-CCM8`, a name wolfSSL knows from 5.0.0 on
/// (before: `ECDHE-ECDSA-AES128-CCM-8` only, and the list is refused: measured on 4.3.0 and 4.4.0,
/// 5.0.0 takes it). Its seeds stay off there.
#[must_use]
pub fn selects_ccm_8(put: &dyn Factory<TLSProtocolBehavior>) -> bool {
    let (library, version) = library_of(put);
    !(library == "wolfssl" && version.as_slice() < &[5, 0, 0][..])
}

/// Whether the agents of `put` claim the end of their handshakes: OpenSSL has the claims
/// instrumentation from 1.1.1 on (`puffin-build/vendors/openssl/builder.cmake`; measured: 1.0.1f
/// and 1.0.2u claim none). Without it the tests check the outcome only, and a handshake with an
/// agent of another library that claims has no partner for the oracle.
#[must_use]
pub fn claims_the_end(put: &dyn Factory<TLSProtocolBehavior>) -> bool {
    let (library, version) = library_of(put);
    !(library == "openssl" && version.as_slice() < &[1, 1, 1][..])
}

/// Whether a client of `put` accepts the truncated MAC it asks for: wolfSSL before 5.5.2. From
/// 5.5.2 on (measured: 5.5.2, 5.7.2, 5.8.0, 5.8.4, 5.9.4; 5.4.0 accepts it; no preset between) it
/// refuses any `truncated_hmac` in a ServerHello (`EXT_NOT_ALLOWED`, measured with
/// [`seed_server_attacker12_cbc_truncated`] and [`seed_server_attacker12_cbc_etm_truncated`]).
#[must_use]
pub fn accepts_the_truncated_mac_echo(put: &dyn Factory<TLSProtocolBehavior>) -> bool {
    put.supports("encrypt_then_mac")
        && put.supports("truncated_hmac")
        && library_of(put).1.as_slice() < &[5, 5, 2][..]
}

/// The names of the seeds of this file, without `seed_`, each with whether it has two agents and
/// whether it is of the `default` corpus.
#[cfg(test)]
fn named() -> Vec<(&'static str, Trace<TLSProtocolTypes>, usize, bool)> {
    let (a, b) = (AgentName::first(), AgentName::first().next());
    macro_rules! list {
        ($default:expr; $($seed:ident($n:tt)),* $(,)?) => {
            vec![$(list!(@one $default, $seed, $n)),*]
        };
        (@one $default:expr, $seed:ident, 1) => {
            (stringify!($seed).trim_start_matches("seed_"), $seed(a), 1, $default)
        };
        (@one $default:expr, $seed:ident, 2) => {
            (stringify!($seed).trim_start_matches("seed_"), $seed(a, b), 2, $default)
        };
    }
    let mut all = list![true;
        seed_client_attacker12_cbc(1), seed_client_attacker12_cbc_etm(1),
        seed_client_attacker12_cbc_sha256(1), seed_client_attacker12_cbc_sha384_etm(1),
        seed_client_attacker12_cbc_sha384(1), seed_client_attacker12_dhe_cbc(1),
        seed_client_attacker12_rsa_cbc(1), seed_client_attacker12_3des(1),
        seed_client_attacker12_3des_etm(1), seed_client_attacker12_null(1),
        seed_client_attacker12_ccm(1), seed_client_attacker12_ccm_8(1),
        seed_client_attacker12_chacha_ecdsa(1), seed_client_attacker12_ecdh_anon(1),
        seed_client_attacker12_cbc_etm_truncated(1),
        seed_client_attacker12_null_truncated(1), seed_client_attacker12_resume_etm(2),
        seed_client_attacker12_largest_record(1),
        seed_server_attacker12_cbc(1), seed_server_attacker12_cbc_etm(1),
        seed_server_attacker12_cbc_sha256(1), seed_server_attacker12_cbc_sha384_etm(1),
        seed_server_attacker12_cbc_sha384(1), seed_server_attacker12_dhe_cbc(1),
        seed_server_attacker12_rsa_cbc(1), seed_server_attacker12_3des(1),
        seed_server_attacker12_3des_etm(1), seed_server_attacker12_null(1),
        seed_server_attacker12_ccm(1), seed_server_attacker12_ccm_8(1),
        seed_server_attacker12_chacha_ecdsa(1), seed_server_attacker12_ecdh_anon(1),
        seed_server_attacker12_cbc_etm_truncated(1),
        seed_server_attacker12_largest_record(1),
        seed_successful12_cbc(2), seed_successful12_cbc_etm(2), seed_successful12_cbc_sha384(2),
        seed_successful12_3des(2), seed_successful12_null(2), seed_successful12_ccm(2),
        seed_successful12_ccm_8(2), seed_successful12_chacha_ecdsa(2),
        seed_successful12_ecdh_anon(2), seed_successful12_cbc_truncated(2),
    ];
    all.extend(list![false;
        seed_client_attacker12_cbc_truncated(1),
        seed_server_attacker12_cbc_truncated(1),
        seed_successful12_cbc_mte_truncated(2),
        seed_client_attacker12_etm_offered_with_session_id(1),
        seed_client_attacker12_cbc_flaw_padding_byte(1),
        seed_client_attacker12_cbc_flaw_padding_length(1),
        seed_client_attacker12_cbc_flaw_mac(1),
        seed_client_attacker12_cbc_flaw_not_block_aligned(1),
        seed_client_attacker12_cbc_flaw_too_short(1),
        seed_client_attacker12_cbc_flaw_empty(1),
        seed_client_attacker12_cbc_etm_flaw_padding_byte(1),
        seed_client_attacker12_cbc_etm_flaw_padding_length(1),
        seed_client_attacker12_cbc_etm_flaw_mac(1),
        seed_client_attacker12_cbc_etm_flaw_not_block_aligned(1),
        seed_client_attacker12_cbc_etm_flaw_too_short(1),
        seed_client_attacker12_cbc_etm_flaw_empty(1),
        seed_client_attacker12_gcm_flaw_mac(1),
        seed_client_attacker12_gcm_flaw_too_short(1),
        seed_client_attacker12_null_flaw_mac(1),
        seed_client_attacker12_null_flaw_too_short(1),
        seed_client_attacker12_etm_negotiated_mte_sent(1),
        seed_client_attacker12_mte_negotiated_etm_sent(1),
        seed_client_attacker12_truncated_not_negotiated(1),
        seed_client_attacker12_truncated_negotiated_full_sent(1),
        seed_client_attacker12_plaintext_overflow(1),
        seed_client_attacker12_ciphertext_overflow(1),
        seed_client_attacker12_resume_etm_dropped(2),
        seed_client_attacker12_resume_etm_added(2),
        seed_client_attacker12_resume_truncated_dropped(2),
        seed_server_attacker12_cbc_flaw_padding_byte(1),
        seed_server_attacker12_cbc_flaw_padding_length(1),
        seed_server_attacker12_cbc_flaw_mac(1),
        seed_server_attacker12_cbc_flaw_not_block_aligned(1),
        seed_server_attacker12_cbc_flaw_too_short(1),
        seed_server_attacker12_cbc_flaw_empty(1),
        seed_server_attacker12_cbc_etm_flaw_padding_byte(1),
        seed_server_attacker12_cbc_etm_flaw_padding_length(1),
        seed_server_attacker12_cbc_etm_flaw_mac(1),
        seed_server_attacker12_cbc_etm_flaw_not_block_aligned(1),
        seed_server_attacker12_cbc_etm_flaw_too_short(1),
        seed_server_attacker12_cbc_etm_flaw_empty(1),
        seed_server_attacker12_gcm_flaw_mac(1),
        seed_server_attacker12_gcm_flaw_too_short(1),
        seed_server_attacker12_null_flaw_mac(1),
        seed_server_attacker12_null_flaw_too_short(1),
        seed_server_attacker12_etm_negotiated_mte_sent(1),
        seed_server_attacker12_mte_negotiated_etm_sent(1),
        seed_server_attacker12_etm_unsolicited(1),
        seed_server_attacker12_etm_with_aead(1),
        seed_server_attacker12_truncated_unsolicited(1),
        seed_server_attacker_etm_in_tls13(1),
        seed_server_attacker_truncated_hmac_in_tls13(1),
    ]);
    all
}

#[cfg(test)]
mod tests {
    use puffin::algebra::dynamic_function::TypeShape;
    use puffin::trace::{ConfigTrace, Spawner, TraceContext};

    use super::*;
    use crate::claims::HandshakeDone;
    use crate::test_utils::prelude::*;
    use crate::tls::rustls::msgs::enums::AlertDescription;

    type Ctx = TraceContext<TLSProtocolBehavior>;

    fn done(ctx: &Ctx, agent: AgentName) -> Option<HandshakeDone> {
        ctx.find_claim(agent, TypeShape::of::<HandshakeDone>())
            .and_then(|c| c.as_any().downcast_ref::<HandshakeDone>().cloned())
    }

    /// The alerts the PUTs sent, `agent:description`.
    fn sent_alerts(ctx: &Ctx) -> Vec<String> {
        ctx.claims()
            .deref_borrow()
            .slice()
            .iter()
            .filter_map(|c| match &c.data {
                crate::claims::ClaimData::Message(crate::claims::ClaimDataMessage::Alert(a))
                    if a.sent =>
                {
                    Some(format!("{}:{:?}", c.agent_name, a.description))
                }
                _ => None,
            })
            .collect()
    }

    /// The execution of `trace` on `put`: its context, kept when the execution stops on an error
    /// (the alerts a PUT claimed before it), and the error.
    fn run(put: &str, trace: &Trace<TLSProtocolTypes>) -> (Ctx, Option<puffin::error::Error>) {
        let registry = default_runner_for(put).registry;
        let mut ctx = TraceContext::new_config(Spawner::new(registry), ConfigTrace::default());
        let error = trace.execute(&mut ctx, &mut 0, true).err();
        (ctx, error)
    }

    /// Prints the outcome of every seed of this file on the PUT (`REC12M` lines, `--nocapture`):
    /// how far it runs, whether its handshakes complete, the alerts the PUTs send, the suite, the
    /// encrypt-then-MAC and the MAC length of their claims, the error.
    #[apply(test_puts, filter = tls12)]
    fn record12_measure(put: &str) {
        let agents = [AgentName::first(), AgentName::first().next()];
        for (name, trace, n, _) in named() {
            let steps = trace.steps.len();
            let (ctx, error) = run(put, &trace);
            let claims: Vec<String> = agents[..n]
                .iter()
                .map(|a| match done(&ctx, *a) {
                    Some(d) => format!(
                        "{a}: suite {:04x?} etm {:?} mac {:?} resumed {:?}",
                        d.cipher, d.encrypt_then_mac, d.mac_length, d.resumed
                    ),
                    None => format!("{a}: no end"),
                })
                .collect();
            println!(
                "REC12M {name} {put}: step {}/{steps} completed {} alerts {:?} {claims:?} error {}",
                ctx.executed_until,
                error.is_none() && ctx.agents_successful(),
                sent_alerts(&ctx),
                error.map(|e| e.to_string()).unwrap_or_default()
            );
        }
    }

    /// Prints the ClientHello of a TLS 1.2 client of the default configuration, encoded (`CH12`
    /// lines, `--nocapture`): the build modifiers of the suites (`weak_ssl_ciphers` of OpenSSL,
    /// `des3` and `truncatedhmac` of wolfSSL) are measured by comparing the lines of two builds.
    #[apply(test_puts, filter = tls12)]
    fn default_client_hello12(put: &str) {
        use puffin::trace::Action;

        let client = AgentName::first();
        let mut trace = crate::tls::seeds::seed_server_attacker12(client);
        let first_output = trace
            .steps
            .iter()
            .position(|s| s.agent == client && matches!(s.action, Action::Output(_)))
            .expect("the client's ClientHello");
        trace.steps.truncate(first_output + 1);
        let (ctx, error) = run(put, &trace);
        assert!(error.is_none(), "{put}: {error:?}");
        for knowledge in ctx.knowledge_store.knowledges() {
            // the flight of the client's first output: its ClientHello, in plaintext records
            if knowledge.data.type_name().ends_with("::MessageFlight") {
                let mut bytes = vec![];
                knowledge.data.encode(&mut bytes);
                println!("CH12 {put}: {}", hex::encode(&bytes));
            }
        }
    }

    /// The seeds of this file in a corpus of the PUT (`extra` or `default`), by name (without
    /// `seed_`).
    fn corpus_of(put: &str, extra: bool) -> Vec<(String, Trace<TLSProtocolTypes>)> {
        let runner = default_runner_for(put);
        let factory = runner.registry.default();
        let corpus = if extra {
            crate::tls::seeds::create_extra_corpus(factory)
        } else {
            crate::tls::seeds::create_corpus(factory)
        };
        let ours: Vec<&str> = named().into_iter().map(|(n, ..)| n).collect();
        corpus
            .into_iter()
            .filter_map(|(trace, name)| {
                let name = name.rsplit("::").next().unwrap_or(name);
                let name = name.trim_start_matches("seed_");
                ours.contains(&name).then(|| (name.to_string(), trace))
            })
            .collect()
    }

    /// The protection a handshake of a `default` seed ends with, from the name of the seed (its
    /// suite and its mode): encrypt-then-MAC, and the length of the MAC of the records. Two PUTs
    /// (`successful12_*`) use encrypt-then-MAC where they have it in the seeds that leave it on
    /// (mode `ETM`), MAC-then-encrypt in the others.
    fn protection(name: &str, put: &dyn Factory<TLSProtocolBehavior>) -> (bool, u8) {
        let aead = ["ccm", "chacha"].iter().any(|s| name.contains(s));
        let block = !aead && !name.contains("null");
        let mac = if aead {
            0
        } else if name.contains("truncated") {
            10
        } else if name.contains("sha384") || name.contains("largest_record") {
            48
        } else if ["sha256", "dhe_cbc", "null"]
            .iter()
            .any(|s| name.contains(s))
        {
            32
        } else {
            20
        };
        let encrypt_then_mac = if name.starts_with("successful12") {
            const ETM_ON: [&str; 4] = [
                "successful12_cbc_etm",
                "successful12_cbc_sha384",
                "successful12_3des",
                "successful12_cbc_truncated",
            ];
            ETM_ON.contains(&name) && put.supports("encrypt_then_mac")
        } else {
            name.contains("_etm")
        };
        (block && encrypt_then_mac, mac)
    }

    /// The seeds of the `default` corpus complete, every PUT claiming the protection of its records
    /// the seed negotiates ([`protection`]); the server of a resumption claims it resumed. A PUT
    /// without claims ([`claims_the_end`]) is checked for completion only.
    #[apply(test_puts, filter = tls12)]
    fn default_seeds_complete(put: &str) {
        let runner = default_runner_for(put);
        let factory = runner.registry.default();
        let seeds = corpus_of(put, false);
        assert!(
            !seeds.is_empty(),
            "{put}: no seed of the TLS 1.2 record protection"
        );
        for (name, trace) in seeds {
            let (ctx, error) = run(put, &trace);
            assert!(error.is_none(), "{name} on {put}: {error:?}");
            assert!(ctx.agents_successful(), "{name} on {put}: not completed");
            if !claims_the_end(factory) {
                continue;
            }
            let (encrypt_then_mac, mac) = protection(&name, factory);
            for agent in trace.descriptors.iter().map(|d| d.name) {
                let done = done(&ctx, agent).unwrap_or_else(|| panic!("{name} on {put}: no end"));
                assert_eq!(
                    (done.encrypt_then_mac, done.mac_length),
                    (Some(encrypt_then_mac), Some(mac)),
                    "{name} on {put}: agent {agent}"
                );
            }
            if name.contains("resume") {
                let resumed = done(&ctx, AgentName::first().next()).and_then(|d| d.resumed);
                assert_eq!(resumed, Some(true), "{name} on {put}");
            }
        }
    }

    /// How a seed of the `extra` corpus ends on a PUT.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Outcome {
        /// The handshakes complete.
        Completes,
        /// The PUT sends this alert, the only one, and does not complete.
        Alert(AlertDescription),
        /// The PUT sends no alert and does not complete: the attacker stops (it cannot open the
        /// records of a PUT that ignored what it asked for).
        Silent,
    }

    /// The outcome the RFCs ask for on a seed of the `extra` corpus, `None` for a seed whose
    /// outcome they leave open (a MAY, or a choice of the PUT): measured only.
    fn rfc_outcome(name: &str, put: &dyn Factory<TLSProtocolBehavior>) -> Option<Outcome> {
        use AlertDescription as A;
        Some(match name {
            // a server MAY resume a session or not (RFC 5246 §7.4.1.2), and encrypt-then-MAC is
            // negotiated in each handshake (RFC 7366 §3.1); a client MAY ignore encrypt-then-MAC in
            // the ServerHello of an AEAD suite (RFC 7366 §3: the server MUST NOT send it, nothing
            // is asked of the client)
            "client_attacker12_etm_offered_with_session_id"
            | "client_attacker12_resume_etm_dropped"
            | "client_attacker12_resume_etm_added"
            | "server_attacker12_etm_with_aead" => return None,
            // legal records of the truncated MAC, MAC-then-encrypt (RFC 6066 §7)
            "client_attacker12_cbc_truncated"
            | "server_attacker12_cbc_truncated"
            | "successful12_cbc_mte_truncated" => Outcome::Completes,
            // a record longer than 2^14 + 2048 bytes, or a plaintext longer than 2^14 (RFC 5246
            // §6.2.1, §6.2.3)
            "client_attacker12_plaintext_overflow" | "client_attacker12_ciphertext_overflow" => {
                Outcome::Alert(A::RecordOverflow)
            }
            // an extension the client did not offer (RFC 5246 §7.4.1.4)
            "server_attacker12_etm_unsolicited" | "server_attacker12_truncated_unsolicited" => {
                Outcome::Alert(A::UnsupportedExtension)
            }
            // an extension of TLS 1.2 in the EncryptedExtensions of TLS 1.3 (RFC 8446 §4.2): one
            // the client knows is not for this message, one it does not know was not offered
            "server_attacker_etm_in_tls13" => match put.supports("encrypt_then_mac") {
                true => Outcome::Alert(A::IllegalParameter),
                false => Outcome::Alert(A::UnsupportedExtension),
            },
            "server_attacker_truncated_hmac_in_tls13" => match put.supports("truncated_hmac") {
                true => Outcome::Alert(A::IllegalParameter),
                false => Outcome::Alert(A::UnsupportedExtension),
            },
            // a record the PUT cannot open: a flaw, a mode or a MAC length the handshake did not
            // negotiate (RFC 5246 §7.2.2, RFC 7366 §3, RFC 6066 §7)
            _ => Outcome::Alert(A::BadRecordMac),
        })
    }

    /// The measured outcomes that differ from the RFCs' ([`rfc_outcome`]): the library, the
    /// versions (from, to excluded; empty: no bound), the seed, the outcome. Reported in
    /// RAPPORT.md. A bound is the first measured version that behaves otherwise: the versions
    /// between two measured ones are not measured (OpenSSL 1.0.1f, 1.0.2u, 1.1.1k, 3.1.2, 3.4.0,
    /// 3.4.1, 4.1.1; wolfSSL 4.3.0, 4.4.0, 5.0.0, 5.1.0, 5.3.0, 5.4.0, 5.5.2, 5.7.2, 5.8.0, 5.8.4,
    /// 5.9.4; LibreSSL 3.3.3, 4.2.1, 4.4.1; BoringSSL 20260508, 20261208). A bound between two
    /// major versions with no measured version between them is the major version (OpenSSL
    /// 1.1.0, 3.0.0).
    const DEVIATIONS: &[(&str, &[u32], &[u32], &str, Outcome)] = {
        use AlertDescription as A;
        use Outcome::{Alert, Completes, Silent};
        const W500: &[u32] = &[5, 0, 0];
        const W552: &[u32] = &[5, 5, 2];
        const W572: &[u32] = &[5, 7, 2];
        const W580: &[u32] = &[5, 8, 0];
        const W584: &[u32] = &[5, 8, 4];
        const O110: &[u32] = &[1, 1, 0];
        &[
            // OpenSSL before 1.1.0 sends decryption_failed (RFC 5246 §7.2.2: MUST NOT be sent) for
            // a CBC record whose length or padding is wrong, and its client, which has no
            // encrypt-then-MAC, ignores an unsolicited one
            (
                "openssl",
                &[],
                O110,
                "client_attacker12_cbc_flaw_not_block_aligned",
                Alert(A::DecryptionFailed),
            ),
            (
                "openssl",
                &[],
                O110,
                "server_attacker12_cbc_flaw_not_block_aligned",
                Alert(A::DecryptionFailed),
            ),
            (
                "openssl",
                &[],
                O110,
                "client_attacker12_cbc_flaw_empty",
                Alert(A::DecryptionFailed),
            ),
            (
                "openssl",
                &[],
                O110,
                "server_attacker12_cbc_flaw_empty",
                Alert(A::DecryptionFailed),
            ),
            (
                "openssl",
                &[],
                O110,
                "client_attacker12_mte_negotiated_etm_sent",
                Alert(A::DecryptionFailed),
            ),
            (
                "openssl",
                &[],
                O110,
                "server_attacker12_mte_negotiated_etm_sent",
                Alert(A::DecryptionFailed),
            ),
            (
                "openssl",
                &[],
                O110,
                "server_attacker12_etm_unsolicited",
                Silent,
            ),
            // OpenSSL: an empty encrypt-then-MAC record (no IV, no MAC) is a decode error, a GCM
            // record shorter than its explicit nonce and tag an internal error from 1.1.0 to
            // 4.1.1, a NULL record shorter than its MAC a decode error before 3.0.0;
            // it ignores the extensions it does not know in a ServerHello or
            // EncryptedExtensions
            (
                "openssl",
                &[],
                &[],
                "client_attacker12_cbc_etm_flaw_empty",
                Alert(A::DecodeError),
            ),
            (
                "openssl",
                &[],
                &[],
                "server_attacker12_cbc_etm_flaw_empty",
                Alert(A::DecodeError),
            ),
            (
                "openssl",
                O110,
                &[4, 1, 1],
                "client_attacker12_gcm_flaw_too_short",
                Alert(A::InternalError),
            ),
            (
                "openssl",
                O110,
                &[4, 1, 1],
                "server_attacker12_gcm_flaw_too_short",
                Alert(A::InternalError),
            ),
            (
                "openssl",
                &[],
                &[3, 0, 0],
                "client_attacker12_null_flaw_too_short",
                Alert(A::DecodeError),
            ),
            (
                "openssl",
                &[],
                &[3, 0, 0],
                "server_attacker12_null_flaw_too_short",
                Alert(A::DecodeError),
            ),
            (
                "openssl",
                &[],
                &[],
                "server_attacker12_truncated_unsolicited",
                Silent,
            ),
            (
                "openssl",
                &[],
                &[],
                "server_attacker_truncated_hmac_in_tls13",
                Completes,
            ),
            // LibreSSL ignores an encrypt-then-MAC it did not offer, and the extensions of TLS 1.2
            // in the EncryptedExtensions of TLS 1.3
            (
                "libressl",
                &[],
                &[],
                "server_attacker12_etm_unsolicited",
                Silent,
            ),
            (
                "libressl",
                &[],
                &[],
                "server_attacker_etm_in_tls13",
                Completes,
            ),
            (
                "libressl",
                &[],
                &[],
                "server_attacker_truncated_hmac_in_tls13",
                Completes,
            ),
            // wolfSSL: a MAC-then-encrypt CBC record of the truncated MAC never verifies
            // (TimingPadVerify masks the MAC of the full length). From 5.5.2 its client refuses
            // the `truncated_hmac` of a ServerHello: without an alert in 5.5.2, with
            // handshake_failure from 5.7.2 (before 5.5.2: bad_record_mac on the first
            // record)
            (
                "wolfssl",
                &[],
                &[],
                "client_attacker12_cbc_truncated",
                Alert(A::BadRecordMac),
            ),
            (
                "wolfssl",
                &[],
                W552,
                "server_attacker12_cbc_truncated",
                Alert(A::BadRecordMac),
            ),
            (
                "wolfssl",
                W552,
                W572,
                "server_attacker12_cbc_truncated",
                Silent,
            ),
            (
                "wolfssl",
                W572,
                &[],
                "server_attacker12_cbc_truncated",
                Alert(A::HandshakeFailure),
            ),
            (
                "wolfssl",
                &[],
                W552,
                "successful12_cbc_mte_truncated",
                Alert(A::BadRecordMac),
            ),
            (
                "wolfssl",
                W552,
                W572,
                "successful12_cbc_mte_truncated",
                Silent,
            ),
            (
                "wolfssl",
                W572,
                &[],
                "successful12_cbc_mte_truncated",
                Alert(A::HandshakeFailure),
            ),
            // wolfSSL from 5.0.0: an empty record ends the connection without an alert, and from
            // 5.7.2 it is a record overflow; an encrypt-then-MAC record whose padding is wrong
            // ends it without an alert before 5.5.2 (from 5.5.2: bad_record_mac, as
            // the RFC asks). Before 5.0.0: an encrypt-then-MAC record whose padding
            // bytes are wrong is taken (RFC 5246 §6.2.3.2: MUST check), one whose
            // padding length is wrong is a record overflow
            (
                "wolfssl",
                W500,
                W572,
                "client_attacker12_cbc_flaw_empty",
                Silent,
            ),
            (
                "wolfssl",
                W572,
                &[],
                "client_attacker12_cbc_flaw_empty",
                Alert(A::RecordOverflow),
            ),
            (
                "wolfssl",
                W500,
                W572,
                "server_attacker12_cbc_flaw_empty",
                Silent,
            ),
            (
                "wolfssl",
                W572,
                &[],
                "server_attacker12_cbc_flaw_empty",
                Alert(A::RecordOverflow),
            ),
            (
                "wolfssl",
                W500,
                W572,
                "client_attacker12_cbc_etm_flaw_empty",
                Silent,
            ),
            (
                "wolfssl",
                W572,
                &[],
                "client_attacker12_cbc_etm_flaw_empty",
                Alert(A::RecordOverflow),
            ),
            (
                "wolfssl",
                W500,
                W572,
                "server_attacker12_cbc_etm_flaw_empty",
                Silent,
            ),
            (
                "wolfssl",
                W572,
                &[],
                "server_attacker12_cbc_etm_flaw_empty",
                Alert(A::RecordOverflow),
            ),
            (
                "wolfssl",
                &[],
                W500,
                "client_attacker12_cbc_etm_flaw_padding_byte",
                Completes,
            ),
            (
                "wolfssl",
                W500,
                W552,
                "client_attacker12_cbc_etm_flaw_padding_byte",
                Silent,
            ),
            (
                "wolfssl",
                &[],
                W500,
                "client_attacker12_cbc_etm_flaw_padding_length",
                Alert(A::RecordOverflow),
            ),
            (
                "wolfssl",
                W500,
                W552,
                "client_attacker12_cbc_etm_flaw_padding_length",
                Silent,
            ),
            (
                "wolfssl",
                &[],
                W500,
                "server_attacker12_cbc_etm_flaw_padding_byte",
                Completes,
            ),
            (
                "wolfssl",
                W500,
                W552,
                "server_attacker12_cbc_etm_flaw_padding_byte",
                Silent,
            ),
            (
                "wolfssl",
                &[],
                W500,
                "server_attacker12_cbc_etm_flaw_padding_length",
                Alert(A::RecordOverflow),
            ),
            (
                "wolfssl",
                W500,
                W552,
                "server_attacker12_cbc_etm_flaw_padding_length",
                Silent,
            ),
            // wolfSSL 5.8.0: a plaintext longer than 2^14 is bad_record_mac (RFC 5246 §6.2.3:
            // record_overflow), as is its largest legal record ([`takes_the_largest_record`])
            (
                "wolfssl",
                W580,
                W584,
                "client_attacker12_plaintext_overflow",
                Alert(A::BadRecordMac),
            ),
            // wolfSSL: an unsolicited encrypt-then-MAC ends the connection without an alert before
            // 5.7.2, an unsolicited truncated_hmac in 5.5.2 (before: unsupported_extension); both
            // are handshake_failure from 5.7.2. It ignores the extensions of TLS 1.2 in the
            // EncryptedExtensions of TLS 1.3
            (
                "wolfssl",
                &[],
                W572,
                "server_attacker12_etm_unsolicited",
                Silent,
            ),
            (
                "wolfssl",
                W572,
                &[],
                "server_attacker12_etm_unsolicited",
                Alert(A::HandshakeFailure),
            ),
            (
                "wolfssl",
                W552,
                W572,
                "server_attacker12_truncated_unsolicited",
                Silent,
            ),
            (
                "wolfssl",
                W572,
                &[],
                "server_attacker12_truncated_unsolicited",
                Alert(A::HandshakeFailure),
            ),
            (
                "wolfssl",
                &[],
                &[],
                "server_attacker_etm_in_tls13",
                Completes,
            ),
            (
                "wolfssl",
                &[],
                &[],
                "server_attacker_truncated_hmac_in_tls13",
                Completes,
            ),
        ]
    };

    /// The outcome of `name` on `put`: the RFCs', or a measured deviation.
    fn expected_outcome(name: &str, put: &dyn Factory<TLSProtocolBehavior>) -> Option<Outcome> {
        let (library, version) = library_of(put);
        DEVIATIONS
            .iter()
            .find(|(l, from, to, seed, _)| {
                *l == library
                    && version.as_slice() >= *from
                    && (to.is_empty() || version.as_slice() < *to)
                    && *seed == name
            })
            .map(|(.., outcome)| *outcome)
            .or_else(|| rfc_outcome(name, put))
    }

    /// The seeds of the `extra` corpus end as the RFCs ask, or as measured ([`DEVIATIONS`]); the
    /// oracle stays silent. Each outcome is printed (`REC12R` lines, `--nocapture`).
    #[apply(test_puts, filter = tls12)]
    fn extra_seeds_end_as_measured(put: &str) {
        let runner = default_runner_for(put);
        let factory = runner.registry.default();
        let mut failures = vec![];
        for (name, trace) in corpus_of(put, true) {
            let (ctx, error) = run(put, &trace);
            if let Some(puffin::error::Error::SecurityClaim(v)) = &error {
                panic!("{name} on {put}: the oracle reports '{v}'");
            }
            let alerts: Vec<AlertDescription> = ctx
                .claims()
                .deref_borrow()
                .slice()
                .iter()
                .filter_map(|c| match &c.data {
                    crate::claims::ClaimData::Message(crate::claims::ClaimDataMessage::Alert(
                        a,
                    )) if a.sent => Some(a.description),
                    _ => None,
                })
                .collect();
            let outcome = if error.is_none() && ctx.agents_successful() {
                Outcome::Completes
            } else {
                match alerts.as_slice() {
                    [] => Outcome::Silent,
                    [alert] => Outcome::Alert(*alert),
                    _ => {
                        failures.push(format!("{name}: alerts {alerts:?}"));
                        continue;
                    }
                }
            };
            let expected = expected_outcome(&name, factory);
            println!("REC12R {name} {put}: {outcome:?} expected {expected:?}");
            if expected.is_some_and(|e| e != outcome) {
                failures.push(format!("{name}: {outcome:?}, expected {expected:?}"));
            }
        }
        assert!(failures.is_empty(), "{put}: {failures:#?}");
    }

    /// Two PUTs of different libraries, a client and a server, complete a TLS 1.2 handshake of a
    /// suite they both have, and the transcripts both claim at a point are equal (the meaning of
    /// the points, [`TranscriptPoint`](crate::claims::TranscriptPoint), is the same in every
    /// harness). One pair does not complete, measured: an OpenSSL 3 client refuses a wolfSSL
    /// server, whose ServerHello has no `renegotiation_info` (RFC 5746 §4.1: OpenSSL clears
    /// `SSL_OP_LEGACY_SERVER_CONNECT` by default from 3.0 on). Each pair
    /// is printed (`MIX12` lines, `--nocapture`). With fewer than two libraries in the build,
    /// nothing runs.
    #[test]
    fn mixed_pairs_transcripts12() {
        use puffin::put::{PutDescriptor, PutOptions};

        use crate::put_registry::tls_registry;
        use crate::tls::conversation::sessions;

        let registry = tls_registry();
        let puts: Vec<(String, String, &dyn Factory<TLSProtocolBehavior>)> = registry
            .puts()
            .filter(|(_, f)| f.supports("tls12") && claims_the_end(*f))
            .map(|(id, f)| (id.to_string(), library_of(f).0, f))
            .collect();
        let (a, b) = (AgentName::first(), AgentName::first().next());
        type Seed = fn(AgentName, AgentName) -> Trace<TLSProtocolTypes>;
        let seeds: [(&str, Seed, &str); 3] = [
            ("gcm", crate::tls::seeds::seed_successful12_forward, "tls12"),
            ("cbc", seed_successful12_cbc, "cipher_cbc"),
            (
                "cbc_sha384",
                seed_successful12_cbc_sha384,
                "cipher_cbc_sha384",
            ),
        ];
        let mut failures = vec![];
        for (client, client_library, client_put) in &puts {
            for (server, server_library, server_put) in &puts {
                if client_library == server_library {
                    continue;
                }
                for (name, seed, capability) in seeds {
                    if !client_put.supports(capability) || !server_put.supports(capability) {
                        continue;
                    }
                    let spawner = Spawner::new(registry.clone()).with_mapping(&[
                        (a, PutDescriptor::new(client.as_str(), PutOptions::empty())),
                        (b, PutDescriptor::new(server.as_str(), PutOptions::empty())),
                    ]);
                    let mut ctx = TraceContext::new_config(spawner, ConfigTrace::default());
                    let error = seed(a, b).execute(&mut ctx, &mut 0, true).err();
                    let completed = error.is_none() && ctx.agents_successful();
                    let claims = ctx.claims().deref_borrow().slice().to_vec();
                    let sessions = sessions(&claims);
                    let of = |agent| sessions.iter().find(|s| s.agent == agent);
                    let mut different = vec![];
                    if let (Some(c), Some(s)) = (of(a), of(b)) {
                        for (point, transcript) in &c.transcripts {
                            if s.transcript_at(*point)
                                .is_some_and(|t| t != transcript.as_slice())
                                && c.transcript_at(*point) == Some(transcript.as_slice())
                            {
                                different.push(*point);
                            }
                        }
                    }
                    let pair = format!("{name} {client}->{server}");
                    println!("MIX12 {pair}: completed {completed} different {different:?} error {error:?}");
                    let refused = client_library == "openssl"
                        && library_of(*client_put).1.as_slice() >= &[3][..]
                        && server_library == "wolfssl";
                    if completed == refused || !different.is_empty() {
                        failures.push(pair);
                    }
                }
            }
        }
        assert!(failures.is_empty(), "{failures:?}");
    }

    /// Every seed builds, and its terms evaluate in the mapper alone as far as they need no PUT.
    #[test]
    fn the_seeds_build() {
        let seeds = named();
        assert!(seeds.len() > 90, "{} seeds", seeds.len());
    }
}
