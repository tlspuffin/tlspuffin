//! Seeds of the TLS 1.3 cipher suites besides AES-GCM: ChaCha20-Poly1305, AES-128-CCM,
//! AES-128-CCM_8 (RFC 9846 §B.4) and the integrity-only suites `TLS_SHA256_SHA256` and
//! `TLS_SHA384_SHA384` (RFC 9150).
//!
//! The SM4 suites (RFC 8998) have builders but no seed: the one PUT that has them, wolfSSL (option
//! `sm`), negotiates them with a key share of curveSM2 only (`TLSX_KeyShare_Choose`), which the
//! mapper computes (`seeds_groups.rs`), and signs with SM2 only (`SetCipherList`), which the
//! certificates of the seeds (RSA) cannot: their seeds come with the SM profile.
//!
//! Three builders make them from the seeds of `seeds.rs`, whose suite is AES-128-GCM: the suite
//! of every term (the list of the ClientHello, the suite of the ServerHello, the keys, the
//! Finished, the CertificateVerify) becomes the suite of the seed, and the PUT's list of TLS 1.3
//! suites holds it. A suite of fewer than 80 bits (`TLS_AES_128_CCM_8_SHA256`, the integrity-only
//! suites) needs the security level 0 on OpenSSL: the builders set it (the option
//! `security_level`, ignored by the libraries that have none).
//!
//! The seeds that succeed go into the `default` corpus. Each has a variant that breaks one rule of
//! the suites, in the `extra` corpus: the PUT must end the handshake.
//! - client attacker: the attacker protects its Finished with the keys of a sibling suite (same
//!   hash): the server cannot open it (RFC 9846 §5.2, bad_record_mac);
//! - server attacker: the ServerHello picks a sibling suite the client did not offer (RFC 9846
//!   §4.1.3, illegal_parameter);
//! - between two PUTs: the client and the server have no suite in common (RFC 9846 §4.1.1,
//!   handshake_failure).
//!
//! Four seeds of the `extra` corpus check rules of the suites themselves: a TLS 1.2 ClientHello
//! that offers a TLS 1.3 suite only, a TLS 1.2 ServerHello that picks a TLS 1.3 suite, a
//! ServerHello whose suite is not the one of the HelloRetryRequest (RFC 9846 §4.1.4) and a
//! resumption whose suite does not have the hash of the PSK (RFC 9846 §4.2.11).

use puffin::agent::AgentName;
use puffin::algebra::{DYTerm, Term};
use puffin::term;
use puffin::trace::{Action, Trace};

use crate::config::SecurityLevel;
use crate::protocol::{TLSDescriptorConfig, TLSProtocolBehavior, TLSProtocolTypes};
use crate::tls::fn_impl::*;
use crate::tls::rustls::msgs::enums::CipherSuite;
use crate::tls::seeds::{
    _seed_client_attacker12, _seed_server_attacker12, seed_client_attacker, seed_server_attacker,
    seed_server_attacker_with_hello_retry_request, seed_session_resumption_dhe, seed_successful,
};
use crate::tls::seeds_record::{args, library_of, recipe, replace, replace_everywhere, set_recipe};

type T = Term<TLSProtocolTypes>;

/// The constant of `suite`, a TLS 1.3 suite.
#[must_use]
pub fn suite_term(suite: CipherSuite) -> T {
    match suite {
        CipherSuite::TLS13_AES_128_GCM_SHA256 => term! { fn_cipher_suite13_aes_128_gcm_sha256 },
        CipherSuite::TLS13_AES_256_GCM_SHA384 => term! { fn_cipher_suite13_aes_256_gcm_sha384 },
        CipherSuite::TLS13_CHACHA20_POLY1305_SHA256 => {
            term! { fn_cipher_suite13_chacha20_poly1305_sha256 }
        }
        CipherSuite::TLS13_AES_128_CCM_SHA256 => term! { fn_cipher_suite13_aes_128_ccm_sha256 },
        CipherSuite::TLS13_AES_128_CCM_8_SHA256 => {
            term! { fn_cipher_suite13_aes_128_ccm_8_sha256 }
        }
        CipherSuite::TLS_SHA256_SHA256 => term! { fn_cipher_suite13_sha256_sha256 },
        CipherSuite::TLS_SHA384_SHA384 => term! { fn_cipher_suite13_sha384_sha384 },
        CipherSuite::TLS_SM4_GCM_SM3 => term! { fn_cipher_suite13_sm4_gcm_sm3 },
        CipherSuite::TLS_SM4_CCM_SM3 => term! { fn_cipher_suite13_sm4_ccm_sm3 },
        _ => panic!("{suite:?}: not a TLS 1.3 suite of the seeds"),
    }
}

/// The suite of the same hash a failing seed uses in place of `suite`.
#[must_use]
pub fn sibling(suite: CipherSuite) -> CipherSuite {
    match suite {
        CipherSuite::TLS13_CHACHA20_POLY1305_SHA256 | CipherSuite::TLS_SHA256_SHA256 => {
            CipherSuite::TLS13_AES_128_GCM_SHA256
        }
        CipherSuite::TLS13_AES_128_CCM_SHA256 => CipherSuite::TLS13_AES_128_CCM_8_SHA256,
        CipherSuite::TLS13_AES_128_CCM_8_SHA256 => CipherSuite::TLS13_AES_128_CCM_SHA256,
        CipherSuite::TLS_SHA384_SHA384 => CipherSuite::TLS13_AES_256_GCM_SHA384,
        CipherSuite::TLS_SM4_GCM_SM3 => CipherSuite::TLS_SM4_CCM_SM3,
        CipherSuite::TLS_SM4_CCM_SM3 => CipherSuite::TLS_SM4_GCM_SM3,
        _ => CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
    }
}

/// Whether `put` protects the records of the integrity-only suites as RFC 9150 §6 says: an IV of
/// the length of the hash (32 or 48 bytes), and the nonce of RFC 9846 §5.3 of that length.
///
/// wolfSSL before 5.9.0 takes an IV of 12 bytes (`specs->iv_size = HMAC_NONCE_SZ` in
/// `src/keys.c`, 4.3.0 to 5.8.4; the length of the hash from 5.9.0 on, read in the sources of the
/// tags): it negotiates these suites with itself but not with the mapper, nor with OpenSSL.
/// Measured on 5.8.4: the mapper's record does not open (`error during decryption`), and it does
/// with an IV of 12 bytes; 5.9.4 opens the mapper's record. The seeds of these suites against such
/// a PUT are off its corpora.
#[must_use]
pub fn integrity_only_as_rfc9150(
    put: &dyn puffin::put_registry::Factory<TLSProtocolBehavior>,
) -> bool {
    let (name, version) = library_of(put);
    !(name == "wolfssl" && version.as_slice() < &[5, 9, 0][..])
}

/// Whether `put` protects with AES-CCM the TLS 1.3 records of 64 bytes or more as RFC 9846 §5.2
/// and RFC 3610 do.
///
/// wolfSSL 4.4.0 does not: neither the mapper nor OpenSSL open its CCM records of a server flight,
/// nor does it open theirs (`error during decryption`), while its short records (a Finished) and
/// its records between two wolfSSL agents go through. 4.4.0 added a path for four blocks at a time
/// with AES-NI to `wc_AesCcmEncrypt` (`AesCcmCtrIncSet4`, `wolfcrypt/src/aes.c`), which the builder
/// enables (`--enable-aesni` on x86_64). Measured on 4.4.0 (with and without ASan); 4.3.0 and 5.1.0
/// interoperate; the versions between are in no build of the matrix.
#[must_use]
pub fn aes_ccm_as_the_rfc(put: &dyn puffin::put_registry::Factory<TLSProtocolBehavior>) -> bool {
    let (name, version) = library_of(put);
    !(name == "wolfssl"
        && version.as_slice() >= &[4, 4, 0][..]
        && version.as_slice() < &[5, 1, 0][..])
}

/// Whether `put` exchanges records of `suite` with the mapper (an attacker): the integrity-only
/// suites where it protects them as RFC 9150 does ([`integrity_only_as_rfc9150`]), AES-CCM where
/// its long records are those of the RFC ([`aes_ccm_as_the_rfc`]), the others everywhere.
#[must_use]
pub fn with_the_mapper(
    put: &dyn puffin::put_registry::Factory<TLSProtocolBehavior>,
    suite: CipherSuite,
) -> bool {
    match suite {
        CipherSuite::TLS_SHA256_SHA256 | CipherSuite::TLS_SHA384_SHA384 => {
            integrity_only_as_rfc9150(put)
        }
        CipherSuite::TLS13_AES_128_CCM_SHA256 | CipherSuite::TLS13_AES_128_CCM_8_SHA256 => {
            aes_ccm_as_the_rfc(put)
        }
        _ => true,
    }
}

/// Whether a client of `put` checks that the ServerHello picks the suite of the
/// HelloRetryRequest (RFC 9846 §4.1.4); before, it completes the handshake of
/// [`seed_server_attacker_hrr_suite_changed`]. wolfSSL from 5.8.4 on (`hrrCipherSuite` in
/// `src/tls13.c`, absent from the sources of the tags up to 5.8.2; measured: 4.3.0, 4.4.0, 5.1.0 to
/// 5.4.0, 5.8.0 complete, 5.8.4 and 5.9.4 refuse). LibreSSL from 3.4.0 on (`tls13_client.c`, absent
/// from the tag 3.3.6; measured: 3.3.3 completes, 4.2.1 and 4.4.1 refuse).
#[must_use]
pub fn checks_the_hello_retry_request_suite(
    put: &dyn puffin::put_registry::Factory<TLSProtocolBehavior>,
) -> bool {
    let (name, version) = library_of(put);
    let since: &[u32] = match name.as_str() {
        "wolfssl" => &[5, 8, 4],
        "libressl" => &[3, 4, 0],
        _ => return true,
    };
    version.as_slice() >= since
}

/// Whether a client of `put` refuses a ServerHello whose suite it did not offer (RFC 9846 §4.1.3).
/// wolfSSL 4.3.0 and 4.4.0 do not, when the suite is one they have: they complete the handshake
/// of [`seed_server_attacker_suite`] with a sibling suite, and the conversation oracle reports a
/// suite outside the agent's list. Measured on 4.3.0, 4.4.0 (accept) and 5.1.0 and later (refuse);
/// the versions between are in no build of the matrix.
#[must_use]
pub fn refuses_an_unoffered_suite(
    put: &dyn puffin::put_registry::Factory<TLSProtocolBehavior>,
) -> bool {
    let (name, version) = library_of(put);
    !(name == "wolfssl" && version.as_slice() < &[5, 1, 0][..])
}

/// Whether `suite` has fewer than 80 bits of security for OpenSSL, which refuses it from the
/// security level 1 on: the integrity-only suites, and CCM_8 from 3.2.0 on (its strength in
/// `ssl/s3_lib.c` is 64 bits there, 128 before; see [`refused_at_the_default_level`]). The seeds
/// that negotiate one set the level 0, which every version accepts.
#[must_use]
pub fn below_80_bits(suite: CipherSuite) -> bool {
    matches!(
        suite,
        CipherSuite::TLS13_AES_128_CCM_8_SHA256
            | CipherSuite::TLS_SHA256_SHA256
            | CipherSuite::TLS_SHA384_SHA384
    )
}

/// Whether `put` refuses `suite` at its default security level ([`below_80_bits`]): OpenSSL from
/// 3.2.0 on for CCM_8 (measured: 1.1.1j, 1.1.1k and 3.1.2 negotiate it, 3.2.0 and later refuse it),
/// every OpenSSL that has the integrity-only suites (3.4.0 on).
#[must_use]
pub fn refused_at_the_default_level(
    put: &dyn puffin::put_registry::Factory<TLSProtocolBehavior>,
    suite: CipherSuite,
) -> bool {
    let (name, version) = library_of(put);
    name == "openssl"
        && below_80_bits(suite)
        && (suite != CipherSuite::TLS13_AES_128_CCM_8_SHA256
            || version.as_slice() >= &[3, 2, 0][..])
}

/// The list of TLS 1.3 suites of a PUT that should negotiate `suite`: `suite`, and AES-128-GCM
/// after an SM4 suite. wolfSSL takes the signature algorithms of an agent from its list of suites,
/// and a list of SM4 suites only gives it SM2 only (`SetCipherList`: `SIG_SM2`), which the
/// certificates of the seeds (RSA) cannot sign; the profile of RFC 8998 with SM2 is out of these
/// seeds. The peer offers `suite` only, so the PUT picks it.
#[must_use]
pub fn put_suites(suite: CipherSuite) -> Vec<CipherSuite> {
    match suite {
        CipherSuite::TLS_SM4_GCM_SM3 | CipherSuite::TLS_SM4_CCM_SM3 => {
            vec![suite, CipherSuite::TLS13_AES_128_GCM_SHA256]
        }
        _ => vec![suite],
    }
}

/// The list of TLS 1.3 suites of a server that has no suite in common with a client of
/// [`put_suites`]`(suite)`: the sibling of `suite` (and AES-256-GCM after an SM4 suite).
#[must_use]
pub fn put_suites_disjoint(suite: CipherSuite) -> Vec<CipherSuite> {
    let other = sibling(suite);
    match other {
        CipherSuite::TLS_SM4_GCM_SM3 | CipherSuite::TLS_SM4_CCM_SM3 => {
            vec![other, CipherSuite::TLS13_AES_256_GCM_SHA384]
        }
        _ => vec![other],
    }
}

/// The descriptor of `agent` in `trace` with the TLS 1.3 suites `suites`, and the security level
/// 0 when one of them has fewer than 80 bits.
fn set_suites(trace: &mut Trace<TLSProtocolTypes>, agent: AgentName, suites: &[CipherSuite]) {
    let descriptor = trace
        .descriptors
        .iter_mut()
        .find(|d| d.name == agent)
        .expect("the seed changed: no descriptor for the agent");
    set_config_suites(&mut descriptor.protocol_config, suites);
}

fn set_config_suites(config: &mut TLSDescriptorConfig, suites: &[CipherSuite]) {
    config.cipher_suites_tls13 = crate::config::ListSetting::of(suites);
    if suites.iter().any(|s| below_80_bits(*s)) {
        config.security_level = SecurityLevel::Level0;
    }
}

/// The first sub-term of the recipes of `trace` that applies the symbol `name`.
fn find(trace: &Trace<TLSProtocolTypes>, name: &str) -> T {
    fn find_in(term: &T, name: &str) -> Option<T> {
        match &term.term {
            DYTerm::Application(function, args) => {
                if function.name().rsplit("::").next() == Some(name) {
                    return Some(term.clone());
                }
                args.iter().find_map(|a| find_in(a, name))
            }
            DYTerm::Variable(_) => None,
        }
    }
    trace
        .steps
        .iter()
        .find_map(|step| match &step.action {
            Action::Input(input) => find_in(&input.recipe, name),
            Action::Output(_) => None,
        })
        .unwrap_or_else(|| panic!("the seed changed: no {name}"))
}

/// In `trace`, the sub-term `whole` with `from` replaced by `to` in it only.
fn replace_inside(trace: &mut Trace<TLSProtocolTypes>, whole: &T, from: &T, to: &T) {
    replace_everywhere(trace, whole, &replace(whole, from, to));
}

fn aes_128_gcm() -> T {
    suite_term(CipherSuite::TLS13_AES_128_GCM_SHA256)
}

// ----
// The three builders
// ----

/// A TLS 1.3 client attacker (`seed_client_attacker`) that offers `suite` only, to a server of
/// [`put_suites`]`(suite)`.
#[must_use]
pub fn seed_client_attacker_suite(
    server: AgentName,
    suite: CipherSuite,
) -> Trace<TLSProtocolTypes> {
    let mut trace = seed_client_attacker(server);
    replace_everywhere(&mut trace, &aes_128_gcm(), &suite_term(suite));
    set_suites(&mut trace, server, &put_suites(suite));
    trace
}

/// [`seed_client_attacker_suite`] whose Finished is protected with the keys of the sibling of
/// `suite`: the server cannot open it.
#[must_use]
pub fn seed_client_attacker_suite_wrong_keys(
    server: AgentName,
    suite: CipherSuite,
) -> Trace<TLSProtocolTypes> {
    let mut trace = seed_client_attacker_suite(server, suite);
    // fn_encrypt_handshake(finished, sh, key share, psk, group, client, seq, random, suite)
    let mut a = args(&recipe(&trace, 1), "fn_encrypt_handshake");
    a[8] = suite_term(sibling(suite));
    let (a0, a1, a2, a3, a4, a5, a6, a7, a8) = (
        &a[0], &a[1], &a[2], &a[3], &a[4], &a[5], &a[6], &a[7], &a[8],
    );
    set_recipe(
        &mut trace,
        1,
        term! { fn_encrypt_handshake((@a0), (@a1), (@a2), (@a3), (@a4), (@a5), (@a6), (@a7), (@a8)) },
    );
    trace
}

/// A TLS 1.3 server attacker (`seed_server_attacker`) that picks `suite`, to a client whose list
/// is `client_suites`.
#[must_use]
pub fn seed_server_attacker_suite(
    client: AgentName,
    suite: CipherSuite,
    client_suites: &[CipherSuite],
) -> Trace<TLSProtocolTypes> {
    let mut trace = seed_server_attacker(client);
    replace_everywhere(&mut trace, &aes_128_gcm(), &suite_term(suite));
    set_suites(&mut trace, client, client_suites);
    trace
}

/// A TLS 1.3 handshake between two PUTs (`seed_successful`) whose lists are `client_suites` and
/// `server_suites`.
#[must_use]
pub fn seed_successful_suite(
    client: AgentName,
    server: AgentName,
    client_suites: &[CipherSuite],
    server_suites: &[CipherSuite],
) -> Trace<TLSProtocolTypes> {
    let mut trace = seed_successful(client, server);
    set_suites(&mut trace, client, client_suites);
    set_suites(&mut trace, server, server_suites);
    trace
}

// ----
// The seeds of the corpora: one function per suite (a seed takes agent names only)
// ----

macro_rules! client_attacker_seeds {
    ($($suite:ident: $seed:ident, $wrong_keys:ident;)*) => {$(
        #[doc = concat!("A client attacker that negotiates `", stringify!($suite), "`.")]
        pub fn $seed(server: AgentName) -> Trace<TLSProtocolTypes> {
            seed_client_attacker_suite(server, CipherSuite::$suite)
        }
        #[doc = concat!("[`", stringify!($seed), "`] whose Finished has the keys of another suite.")]
        pub fn $wrong_keys(server: AgentName) -> Trace<TLSProtocolTypes> {
            seed_client_attacker_suite_wrong_keys(server, CipherSuite::$suite)
        }
    )*};
}

macro_rules! server_attacker_seeds {
    ($($suite:ident: $seed:ident, $unoffered:ident;)*) => {$(
        #[doc = concat!("A server attacker that picks `", stringify!($suite), "`.")]
        pub fn $seed(client: AgentName) -> Trace<TLSProtocolTypes> {
            seed_server_attacker_suite(client, CipherSuite::$suite, &put_suites(CipherSuite::$suite))
        }
        #[doc = concat!("A server attacker that picks the sibling of `", stringify!($suite),
                        "`, which the client, offering `", stringify!($suite), "` only, did not offer.")]
        pub fn $unoffered(client: AgentName) -> Trace<TLSProtocolTypes> {
            seed_server_attacker_suite(client, sibling(CipherSuite::$suite), &put_suites(CipherSuite::$suite))
        }
    )*};
}

macro_rules! successful_seeds {
    ($($suite:ident: $seed:ident, $no_common:ident;)*) => {$(
        #[doc = concat!("Two PUTs that negotiate `", stringify!($suite), "`.")]
        pub fn $seed(client: AgentName, server: AgentName) -> Trace<TLSProtocolTypes> {
            let suites = put_suites(CipherSuite::$suite);
            seed_successful_suite(client, server, &suites, &suites)
        }
        #[doc = concat!("A client offering `", stringify!($suite),
                        "` only, a server having its sibling only: no suite in common.")]
        pub fn $no_common(client: AgentName, server: AgentName) -> Trace<TLSProtocolTypes> {
            seed_successful_suite(
                client,
                server,
                &put_suites(CipherSuite::$suite),
                &put_suites_disjoint(CipherSuite::$suite),
            )
        }
    )*};
}

client_attacker_seeds! {
    TLS13_CHACHA20_POLY1305_SHA256: seed_client_attacker_chacha20, seed_client_attacker_chacha20_wrong_keys;
    TLS13_AES_128_CCM_8_SHA256: seed_client_attacker_ccm8, seed_client_attacker_ccm8_wrong_keys;
    TLS_SHA384_SHA384: seed_client_attacker_sha384_sha384, seed_client_attacker_sha384_sha384_wrong_keys;
}

server_attacker_seeds! {
    TLS13_CHACHA20_POLY1305_SHA256: seed_server_attacker_chacha20, seed_server_attacker_chacha20_unoffered;
    TLS13_AES_128_CCM_SHA256: seed_server_attacker_ccm, seed_server_attacker_ccm_unoffered;
    TLS_SHA256_SHA256: seed_server_attacker_sha256_sha256, seed_server_attacker_sha256_sha256_unoffered;
}

successful_seeds! {
    TLS13_CHACHA20_POLY1305_SHA256: seed_successful_chacha20, seed_successful_chacha20_no_common;
    TLS13_AES_128_CCM_8_SHA256: seed_successful_ccm8, seed_successful_ccm8_no_common;
    TLS_SHA384_SHA384: seed_successful_sha384_sha384, seed_successful_sha384_sha384_no_common;
}

// ----
// Four rules of the suites
// ----

/// A TLS 1.2 client attacker whose ClientHello offers the TLS 1.3 suite `suite` only: a TLS 1.2
/// server has no suite to pick (RFC 5246 §7.4.1.3, handshake_failure; RFC 9846 §B.4).
#[must_use]
pub fn seed_client_attacker12_offering(
    server: AgentName,
    suite: CipherSuite,
) -> Trace<TLSProtocolTypes> {
    let mut trace = _seed_client_attacker12(server).0;
    let client_hello = find(&trace, "fn_client_hello");
    replace_inside(
        &mut trace,
        &client_hello,
        &term! { fn_cipher_suite12 },
        &suite_term(suite),
    );
    trace
}

/// [`seed_client_attacker12_offering`] `TLS_SHA256_SHA256`, a TLS 1.3 suite outside 0x13xx.
pub fn seed_client_attacker12_tls13_suite_only(server: AgentName) -> Trace<TLSProtocolTypes> {
    seed_client_attacker12_offering(server, CipherSuite::TLS_SHA256_SHA256)
}

/// A TLS 1.2 server attacker whose ServerHello (TLS 1.2, no supported_versions) picks
/// `TLS_AES_128_GCM_SHA256`, which the client offered for TLS 1.3 only: the client must refuse it
/// (RFC 5246 §7.4.1.3: a suite of the client's list; RFC 9846 §B.4: TLS 1.3 suites are not for
/// TLS 1.2).
pub fn seed_server_attacker12_tls13_suite(client: AgentName) -> Trace<TLSProtocolTypes> {
    let mut trace = _seed_server_attacker12(client).0;
    let server_hello = find(&trace, "fn_server_hello");
    replace_inside(
        &mut trace,
        &server_hello,
        &term! { fn_cipher_suite12 },
        &aes_128_gcm(),
    );
    trace
}

/// A server attacker whose HelloRetryRequest picks `TLS_AES_128_GCM_SHA256` and whose ServerHello
/// then picks `TLS_CHACHA20_POLY1305_SHA256`, both offered by the client: the client must refuse
/// the ServerHello (RFC 9846 §4.1.4, illegal_parameter).
pub fn seed_server_attacker_hrr_suite_changed(client: AgentName) -> Trace<TLSProtocolTypes> {
    let chacha = suite_term(CipherSuite::TLS13_CHACHA20_POLY1305_SHA256);
    let mut trace = seed_server_attacker_with_hello_retry_request(client);
    replace_everywhere(&mut trace, &aes_128_gcm(), &chacha);
    let hrr = find(&trace, "fn_hello_retry_request");
    replace_inside(&mut trace, &hrr, &chacha, &aes_128_gcm());
    set_suites(
        &mut trace,
        client,
        &[
            CipherSuite::TLS13_AES_128_GCM_SHA256,
            CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
        ],
    );
    trace
}

/// A resumption (`seed_session_resumption_dhe`) whose second ClientHello offers
/// `TLS_AES_256_GCM_SHA384` only with the PSK of a session of `TLS_AES_128_GCM_SHA256`: the server
/// must not resume with a PSK of another hash (RFC 9846 §4.2.11), and the Finished of the attacker,
/// computed with the PSK, does not verify.
pub fn seed_session_resumption_dhe_other_hash(
    initial_server: AgentName,
    server: AgentName,
) -> Trace<TLSProtocolTypes> {
    let mut trace = seed_session_resumption_dhe(initial_server, server);
    let psk = find(&trace, "fn_derive_psk");
    let ticket = find(&trace, "fn_decrypt_application_flight");
    let aes_256 = suite_term(CipherSuite::TLS13_AES_256_GCM_SHA384);
    replace_everywhere(&mut trace, &aes_128_gcm(), &aes_256);
    // the PSK and the ticket stay those of the first session
    replace_everywhere(&mut trace, &replace(&psk, &aes_128_gcm(), &aes_256), &psk);
    replace_everywhere(
        &mut trace,
        &replace(&ticket, &aes_128_gcm(), &aes_256),
        &ticket,
    );
    trace
}

#[cfg(test)]
mod tests {
    use puffin::agent::AgentName;
    use puffin::algebra::dynamic_function::TypeShape;
    use puffin::trace::TraceContext;
    use puffin::trace_helper::TraceHelper;

    use super::*;
    use crate::claims::Finished;
    use crate::protocol::TLSProtocolBehavior;
    use crate::test_utils::prelude::*;

    type Ctx = TraceContext<TLSProtocolBehavior>;

    const A: AgentName = AgentName::first();

    /// The TLS 1.3 suites besides AES-GCM that the PUT `put` has (its capabilities), but SM4 (see
    /// [`sm4_needs_curve_sm2`]).
    fn suites_of(put: &str) -> Vec<CipherSuite> {
        let mut suites = vec![CipherSuite::TLS13_CHACHA20_POLY1305_SHA256];
        if supports!(put, "tls13_aes_ccm") {
            suites.extend([
                CipherSuite::TLS13_AES_128_CCM_SHA256,
                CipherSuite::TLS13_AES_128_CCM_8_SHA256,
            ]);
        }
        if supports!(put, "tls13_integrity_only") {
            suites.extend([
                CipherSuite::TLS_SHA256_SHA256,
                CipherSuite::TLS_SHA384_SHA384,
            ]);
        }
        suites
    }

    /// Whether the PUT `put` negotiates `suite` with the mapper: not the integrity-only suites on a
    /// PUT that does not protect them as RFC 9150 does ([`integrity_only_as_rfc9150`]).
    fn factory_holds<T>(
        put: &str,
        f: impl FnOnce(&dyn puffin::put_registry::Factory<TLSProtocolBehavior>) -> T,
    ) -> T {
        let registry = crate::put_registry::tls_registry();
        f(registry.find_by_id(put).expect("PUT not found"))
    }

    /// [`super::with_the_mapper`] for the records a client attacker's server sends and reads: its
    /// own records are short (the attacker reads the claims, not its flight), so AES-CCM goes
    /// through on every version.
    fn short_records_with_the_mapper(put: &str, suite: CipherSuite) -> bool {
        !matches!(
            suite,
            CipherSuite::TLS_SHA256_SHA256 | CipherSuite::TLS_SHA384_SHA384
        ) || factory_holds(put, integrity_only_as_rfc9150)
    }

    fn long_records_with_the_mapper(put: &str, suite: CipherSuite) -> bool {
        factory_holds(put, |f| super::with_the_mapper(f, suite))
    }

    fn run(put: &str, trace: Trace<TLSProtocolTypes>) -> Result<Ctx, puffin::error::Error> {
        default_runner_for(put).execute(trace, &mut 0)
    }

    /// The suite of the Finished claim of `agent`, if any.
    fn chosen(ctx: &Ctx, agent: AgentName) -> Option<u16> {
        ctx.find_claim(agent, TypeShape::of::<Finished>())
            .map(|c| c.as_any().downcast_ref::<Finished>().unwrap().chosen_cipher)
    }

    /// Whether the handshake completes and the PUTs `agents` claim `suite`; else why not.
    fn try_negotiates(
        put: &str,
        trace: Trace<TLSProtocolTypes>,
        agents: &[AgentName],
        suite: CipherSuite,
    ) -> Result<(), String> {
        let ctx = run(put, trace).map_err(|e| format!("{suite:?} on {put}: {e}"))?;
        let states: Vec<String> = agents
            .iter()
            .filter_map(|a| ctx.find_agent(*a).ok())
            .map(|a| format!("{}: {}", a.name(), a.describe_state()))
            .collect();
        if !ctx.agents_successful() {
            return Err(format!(
                "{suite:?}: the handshake did not complete on {put}: {states:?}"
            ));
        }
        for agent in agents {
            let claimed = chosen(&ctx, *agent);
            if claimed != Some(suite.get_u16()) {
                return Err(format!(
                    "{suite:?} on {put}: {agent} claims the suite {claimed:04x?}"
                ));
            }
        }
        Ok(())
    }

    fn negotiates(
        put: &str,
        trace: Trace<TLSProtocolTypes>,
        agents: &[AgentName],
        suite: CipherSuite,
    ) {
        if let Err(e) = try_negotiates(put, trace, agents, suite) {
            panic!("{e}")
        }
    }

    /// For every suite of the PUT, `trace(suite)` succeeds if `expected(suite)`, else fails; the
    /// outcomes are printed (`--nocapture`), the unexpected ones make the test panic at the end.
    fn each_negotiates(
        put: &str,
        role: &str,
        agents: &[AgentName],
        trace: impl Fn(CipherSuite) -> Trace<TLSProtocolTypes>,
        expected: impl Fn(CipherSuite) -> bool,
    ) {
        let unexpected: Vec<String> = suites_of(put)
            .into_iter()
            .filter_map(|suite| {
                let result = try_negotiates(put, trace(suite), agents, suite);
                println!("SUITES {role} {suite:?} {put}: {result:?}");
                match (result, expected(suite)) {
                    (Ok(()), true) | (Err(_), false) => None,
                    (Err(e), true) => Some(e),
                    (Ok(()), false) => {
                        Some(format!("{suite:?} on {put}: negotiated, not expected"))
                    }
                }
            })
            .collect();
        assert!(unexpected.is_empty(), "{unexpected:#?}");
    }

    /// The handshake does not complete, no oracle reports, nothing crashed. The outcome is printed
    /// for the report (`--nocapture`).
    fn fails_cleanly(put: &str, name: &str, trace: Trace<TLSProtocolTypes>) {
        fails_cleanly_or(put, name, trace, None);
    }

    /// [`fails_cleanly`], or, where `deviation` is given (a measured deviation of the PUT), the
    /// conversation oracle reports it, printed for the report.
    fn fails_cleanly_or(
        put: &str,
        name: &str,
        trace: Trace<TLSProtocolTypes>,
        deviation: Option<&str>,
    ) {
        match run(put, trace) {
            Ok(ctx) => {
                assert!(
                    !ctx.agents_successful(),
                    "{name}: the handshake completed on {put}"
                );
                println!("SUITES {name} {put}: not completed");
            }
            Err(puffin::error::Error::SecurityClaim(violation)) if Some(violation) == deviation => {
                println!("SUITES {name} {put}: the oracle reports '{violation}' (a deviation)");
            }
            Err(puffin::error::Error::SecurityClaim(violation)) => {
                panic!("{name} on {put}: the oracle reports '{violation}'")
            }
            Err(error) => println!("SUITES {name} {put}: error {error}"),
        }
    }

    // ---- every suite the PUT has, in each role

    #[apply(test_puts, filter = all(tls13, transcript_extraction))]
    fn client_attacker_suites(put: &str) {
        each_negotiates(
            put,
            "client_attacker",
            &[A],
            |suite| seed_client_attacker_suite(A, suite),
            |suite| short_records_with_the_mapper(put, suite),
        );
    }

    #[apply(test_puts, filter = tls13)]
    fn server_attacker_suites(put: &str) {
        each_negotiates(
            put,
            "server_attacker",
            &[A],
            |suite| seed_server_attacker_suite(A, suite, &put_suites(suite)),
            |suite| long_records_with_the_mapper(put, suite),
        );
    }

    /// Between two PUTs: each must restrict its list (`allow_setting_tls13_ciphers`), else they
    /// negotiate their default.
    #[apply(test_puts, filter = all(tls13, allow_setting_tls13_ciphers))]
    fn successful_suites(put: &str) {
        each_negotiates(
            put,
            "successful",
            &[A, A.next()],
            |suite| seed_successful_suite(A, A.next(), &put_suites(suite), &put_suites(suite)),
            |_| true,
        );
    }

    // ---- the failing variants

    #[apply(test_puts, filter = all(tls13, transcript_extraction))]
    fn client_attacker_suites_wrong_keys(put: &str) {
        for suite in suites_of(put) {
            fails_cleanly(
                put,
                &format!("client_attacker_wrong_keys {suite:?}"),
                seed_client_attacker_suite_wrong_keys(A, suite),
            );
        }
    }

    /// The client offers one suite and the ServerHello picks another: the PUT must restrict its
    /// list (`allow_setting_tls13_ciphers`).
    #[apply(test_puts, filter = all(tls13, allow_setting_tls13_ciphers))]
    fn server_attacker_suites_unoffered(put: &str) {
        // wolfSSL before 5.1.0 accepts the suite (refuses_an_unoffered_suite): the oracle sees it
        let deviation = (!factory_holds(put, refuses_an_unoffered_suite))
            .then_some("Negotiated cipher is not in agent's configured ciphers list");
        for suite in suites_of(put) {
            fails_cleanly_or(
                put,
                &format!("server_attacker_unoffered {suite:?}"),
                seed_server_attacker_suite(A, sibling(suite), &put_suites(suite)),
                deviation,
            );
        }
    }

    #[apply(test_puts, filter = all(tls13, allow_setting_tls13_ciphers))]
    fn successful_suites_no_common(put: &str) {
        for suite in suites_of(put) {
            fails_cleanly(
                put,
                &format!("successful_no_common {suite:?}"),
                seed_successful_suite(A, A.next(), &put_suites(suite), &put_suites_disjoint(suite)),
            );
        }
    }

    // ---- the four rules

    /// For each of the nine TLS 1.3 suites: never a TLS 1.2 session with it.
    #[apply(test_puts, filter = tls12)]
    fn tls12_client_hello_with_a_tls13_suite_only(put: &str) {
        for suite in [
            CipherSuite::TLS13_AES_128_GCM_SHA256,
            CipherSuite::TLS13_AES_256_GCM_SHA384,
            CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
            CipherSuite::TLS13_AES_128_CCM_SHA256,
            CipherSuite::TLS13_AES_128_CCM_8_SHA256,
            CipherSuite::TLS_SHA256_SHA256,
            CipherSuite::TLS_SHA384_SHA384,
            CipherSuite::TLS_SM4_GCM_SM3,
            CipherSuite::TLS_SM4_CCM_SM3,
        ] {
            fails_cleanly(
                put,
                &format!("client_attacker12_offering {suite:?}"),
                seed_client_attacker12_offering(A, suite),
            );
        }
    }

    #[apply(test_puts, filter = all(tls12, tls13))]
    fn tls12_server_hello_with_a_tls13_suite(put: &str) {
        fails_cleanly(
            put,
            "server_attacker12_tls13_suite",
            seed_server_attacker12_tls13_suite(A),
        );
    }

    #[apply(test_puts, filter = all(tls13, allow_setting_tls13_ciphers))]
    fn server_hello_suite_not_the_hello_retry_request_one(put: &str) {
        let trace = seed_server_attacker_hrr_suite_changed(A);
        if factory_holds(put, checks_the_hello_retry_request_suite) {
            fails_cleanly(put, "server_attacker_hrr_suite_changed", trace);
        } else {
            // a deviation of the PUT (RFC 9846 §4.1.4), measured: its client completes
            let ctx = run(put, trace).unwrap();
            assert!(ctx.agents_successful(), "{put}: no longer completes");
            println!("SUITES server_attacker_hrr_suite_changed {put}: completed (a deviation)");
        }
    }

    #[apply(test_puts, filter = all(tls13, tls13_session_resumption))]
    fn resumption_with_a_suite_of_another_hash(put: &str) {
        fails_cleanly(
            put,
            "session_resumption_dhe_other_hash",
            seed_session_resumption_dhe_other_hash(A, A.next()),
        );
    }

    /// The seeds of the corpora are the builders' (one per suite and role).
    #[apply(test_puts, filter = all(tls13, transcript_extraction))]
    fn corpus_seeds(put: &str) {
        negotiates(
            put,
            seed_client_attacker_chacha20.build_trace(),
            &[A],
            CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
        );
        negotiates(
            put,
            seed_server_attacker_chacha20.build_trace(),
            &[A],
            CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
        );
        if supports!(put, "allow_setting_tls13_ciphers") {
            negotiates(
                put,
                seed_successful_chacha20.build_trace(),
                &[A, A.next()],
                CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
            );
        }
    }

    /// wolfSSL negotiates its TLS 1.3 SM4 suites with a key share of curveSM2 only, as a server
    /// (`TLSX_KeyShare_Choose`: a HelloRetryRequest, then `INVALID_PARAMETER`) and as a client:
    /// with the groups of these seeds and of the default configurations (no curveSM2), the
    /// handshake fails. Measured on wolfSSL 5.8.4 (`wolfssl:5.8.4,sm`).
    #[apply(test_puts, filter = all(tls13, tls13_sm4))]
    fn sm4_needs_curve_sm2(put: &str) {
        for suite in [CipherSuite::TLS_SM4_GCM_SM3, CipherSuite::TLS_SM4_CCM_SM3] {
            fails_cleanly(
                put,
                &format!("sm4 client_attacker {suite:?}"),
                seed_client_attacker_suite(A, suite),
            );
            fails_cleanly(
                put,
                &format!("sm4 server_attacker {suite:?}"),
                seed_server_attacker_suite(A, suite, &put_suites(suite)),
            );
            fails_cleanly(
                put,
                &format!("sm4 successful {suite:?}"),
                seed_successful_suite(A, A.next(), &put_suites(suite), &put_suites(suite)),
            );
        }
    }

    // ---- the security level

    /// OpenSSL refuses the suites of fewer than 80 bits at its default level (2 for 3.x) and
    /// negotiates them at level 0 (the builders set it).
    #[apply(test_puts, filter = all(tls13, allow_setting_security_level, tls13_aes_ccm))]
    fn security_level_decides_the_weak_suites(put: &str) {
        let mut weak = vec![CipherSuite::TLS13_AES_128_CCM_8_SHA256];
        if supports!(put, "tls13_integrity_only") {
            weak.extend([
                CipherSuite::TLS_SHA256_SHA256,
                CipherSuite::TLS_SHA384_SHA384,
            ]);
        }
        for suite in weak {
            let level0 = seed_successful_suite(A, A.next(), &[suite], &[suite]);
            assert!(level0
                .descriptors
                .iter()
                .all(|d| d.protocol_config.security_level == SecurityLevel::Level0));
            negotiates(put, level0.clone(), &[A, A.next()], suite);

            let mut default = level0;
            for d in &mut default.descriptors {
                d.protocol_config.security_level = SecurityLevel::Default;
            }
            if factory_holds(put, |f| refused_at_the_default_level(f, suite)) {
                fails_cleanly(put, &format!("security_level_default {suite:?}"), default);
            } else {
                // OpenSSL before 3.2.0 counts 128 bits for CCM_8
                negotiates(put, default, &[A, A.next()], suite);
            }
        }
    }
}
