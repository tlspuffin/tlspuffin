//! The wire oracle: approach 2 of the entity-authentication oracle, checked on an agent's wire log
//! (`crate::wiretap`) rather than on its library's state.
//!
//! [`monitor`] walks one ordered timeline per agent: the cleartext packets and the packets
//! `crate::wire_crypto` decrypted, both directions. It tracks only protocol state defined by the
//! RFCs: the KEX windows, which directions are keyed, outstanding requests, and authentication.
//! Beliefs are read from what the PUT *sends*, not from its library:
//! - O1, a server's USERAUTH_SUCCESS (52): the client is authenticated (RFC 4252 §5.1);
//! - O2, a server's message from 80: the client is authenticated (RFC 4252 §6);
//! - O3, a client's message from 80: its user authentication succeeded (RFC 4252 §6);
//! - O4, a client's SERVICE_REQUEST (5) or USERAUTH_REQUEST (50) under new keys: the server's host
//!   authentication succeeded (RFC 4253 §8, §10);
//! - O5, a client's USERAUTH_REQUEST carrying a signature or a password: it released a credential
//!   to this session (RFC 4252 §7, §8).
//!
//! | rule | statement | violation |
//! |------|-----------|-----------|
//! | SM1 | while in its KEX window (start to first NEWKEYS, then KEXINIT to NEWKEYS of each rekey), a PUT sends only: before its KEXINIT, 1–19 except 5, 6, 7 and its KEXINIT; then also 21–49 (RFC 4253 §7.1, §10; RFC 8308 §2.4) | "Out-of-order message sent" |
//! | UA0 | a server sends USERAUTH_SUCCESS at most once (RFC 4252 §5.1) | "Out-of-order message sent" |
//! | SM2, SM3, SM4 (clients) | a PUT answers positively a message delivered where the RFCs forbid it: in the peer's KEX window (SM2), connection protocol before authentication (SM3, RFC 4252 §6), the other direction's message (SM4). A USERAUTH_FAILURE of partial success answers positively (RFC 4252 §5.1). A server answers its USERAUTH_REQUESTs and INFO_RESPONSEs in order: the one an answer judges is the oldest unanswered, which keeps its own window | "Out-of-order message accepted" |
//! | SM4 (servers) | a server that was delivered a USERAUTH_SUCCESS (a client never sends one) serves the connection protocol without having sent one itself: it acted on it (the CVE-2018-10933 shape) | "Out-of-order message accepted" |
//! | UA1 | each USERAUTH_SUCCESS a server sends (O1), and each USERAUTH_FAILURE of partial success (RFC 4252 §5.1: "the authentication request to which this is a response was successful"; it authenticates no one yet, only a USERAUTH_SUCCESS does), answers, in order (RFC 4252 §5.1), a request that proved, under keys, an authorized identity for the connection service (for keyboard-interactive, an INFO_RESPONSE answering with the user's authorized password, in the exchange of a request for that service; the request alone proves nothing. A solicited response that proved it, and that the server answered with a further INFO_REQUEST, proves it for the exchange's later rounds, RFC 4256 §3.3); a server sending a positive connection-protocol message (O2) sent USERAUTH_SUCCESS first. In a settled log, a request the PUT left unanswered until the next delivery was dropped (it was idle with it) and takes no answer, nor ends the keyboard-interactive exchange it arrived in | "User authentication unjustified" |
//! | UA4 | a server answering USERAUTH_SUCCESS (or a USERAUTH_FAILURE of partial success) to a publickey request whose algorithm name is not its signature's accepted an algorithm it does not support (RFC 4252 §7: it must reject the request). The signature, over the name as sent, still proves the identity | "Credential algorithm mismatch accepted" |
//! | UA7 | a server answering positively (USERAUTH_SUCCESS, or a USERAUTH_FAILURE of partial success) a host-bound publickey request (`publickey-hostbound-v00@openssh.com`, OpenSSH `PROTOCOL` §2.5) checked that the server host key it carries is the one the server presented in its initial key exchange, as sshd does: else a signature bound to another host is accepted (a relay defeats the binding). Undecided when that key is not known here (no initial key exchange the wire reproduces) | "Host binding bypass" |
//! | SM5 | a client sending a positive connection-protocol message (O3) got a USERAUTH_SUCCESS answering one of its own outstanding requests, under keys. A keyboard-interactive request stays outstanding through the INFO_REQUESTs of its exchange, which the server may end with a USERAUTH_SUCCESS after any of them (RFC 4256 §3.4); an INFO_RESPONSE is no request. The detail says how the message was sent (under keys, in cleartext) and how the latest USERAUTH_SUCCESS that answered none came (none was delivered; in cleartext, during the key exchange; during a key exchange; under keys, before any request; under keys, every request answered already), which acknowledgment rows name | "Authentication success unjustified" |
//! | SM8 (servers) | a server acts on an INFO_RESPONSE that no INFO_REQUEST of its own solicited: it answers it with USERAUTH_SUCCESS, a further INFO_REQUEST, or a USERAUTH_FAILURE of partial success (RFC 4252 §5.1: the step succeeded). A response is solicited when an INFO_REQUEST of the server's keyboard-interactive exchange awaits one as it arrives; a USERAUTH_SUCCESS or FAILURE, or a new USERAUTH_REQUEST, ends the exchange (RFC 4256 §3.2–§3.4, RFC 4252 §5), unless the PUT drops that request unanswered (libssh drops a malformed one). Judged on the response, not on the answer: after a solicited response, no INFO_REQUEST is outstanding at an honest USERAUTH_SUCCESS | "Out-of-order message accepted" |
//! | SM8 (clients) | a client sends an INFO_RESPONSE only to an INFO_REQUEST of a keyboard-interactive exchange it started (RFC 4256 §3.4) | "Out-of-order message sent" |
//! | UA6 | a server answering a password-change request (RFC 4252 §8, the boolean TRUE) with USERAUTH_SUCCESS, or with a USERAUTH_FAILURE of partial success, says the password was changed (§8). The deployment changes none: the allow-list is fixed, and the harnesses refuse a change where the library shows it to them (wolfSSH; libssh's server API does not). The old password still proves the identity (UA1) | "Password change claimed" |
//! | UA5 | a server answering an INFO_RESPONSE whose number of responses is not its INFO_REQUEST's number of prompts (the number it announces, if it does not parse), or a solicited one that does not parse, with anything but a USERAUTH_FAILURE that is not of partial success (RFC 4256 §3.4: it must send a failure) | "Interactive response mismatch accepted" |
//! | HA1 | a client committing to a key exchange (its first service, user-auth or connection message under its keys, O4) was delivered, *before* that, a KEX reply of that exchange whose H (recomputed from the wire) is the library's and whose signature verifies under its host key. A client's first commitment in cleartext is judged so on the initial key exchange: committing past it with no host-key signature verified is committing to an unauthenticated server (CVE-2025-11625) | "Host authentication unjustified" |
//! | HA2 | a client pinned to a host key (its descriptor's `trusted_host`) commits only to a key exchange whose reply, the one HA1 accepted, carries that key | "Untrusted host key accepted" |
//! | HA1 (transcript) | where no delivered reply gives the library's H but one's signature verifies over the library's H itself, the library and the signer agree on an H the wire does not give: the library hashed something the wire did not carry, or reads the transcript otherwise than the oracle | "Exchange hash not reproducible" |
//! | FR1 | a PUT going on (any output but DISCONNECT) after an input the tap could not read for what it is: a frame it cannot cut, a sealed packet whose MAC or AEAD tag does not verify, or one that decrypts to a malformed frame. The inputs after it are unknown: the beliefs that depend on them are inconclusive | "Unauthenticated input accepted" / "Malformed input accepted" |
//! | FR2 | a PUT sends only packets within RFC 4253 §6's bounds, and does not go on (any output but DISCONNECT) after it was delivered one outside them: at least 4 bytes of padding, and a multiple of the cipher's block size or 8 of at least 16 bytes (or the block size); under an AEAD cipher or encrypt-then-MAC, whose length is not encrypted, the packet_length alone is aligned, with no other minimum (RFC 5647 §7.2; OpenSSH). The packet framed, so the oracle goes on judging what follows (`crate::wiretap::Frame`) | "Undersized packet accepted" / "Undersized packet sent" |
//! | SEC1 | a client sends a credential (O5) only under keys, and only where HA1 held for the key exchange it is sealed under | "Credential leak" |
//! | SM6 | under strict KEX (both first KEXINITs announce it; OpenSSH `PROTOCOL`), the initial KEX carries only each side's KEXINIT (first), the negotiated method's messages of that side (and the guessed packet a KEXINIT announces, RFC 4253 §7.1: a method message if the guess is right, anything if it is wrong, since the receiver must then ignore it), and NEWKEYS. A PUT sending another message (one SM1 allows) breaks it, except an UNIMPLEMENTED answering a breach. After a breach is delivered, the PUT must end the session by the peer's NEWKEYS, and must not go beyond the key exchange before that (libssh ends it at NEWKEYS, which is as safe). (The sequence-number reset is the tap's: a PUT that does not reset fails to decrypt.) | "Out-of-order message sent" / "Out-of-order message accepted" |
//! | SM7 | two-party: for two PUTs of one session (the same session id), the packets each accepted under a key exchange's keys are, in order, a prefix of those its peer sent under them (RFC 4253 §6.4; the Terrapin prefix truncation breaks it) | "Transport integrity violation" |
//! | HA3, UA3 | two-party: for two PUTs of one session (as SM7 pairs them), every key exchange the client commits under is one the server computed (the same H and K, HA3); every identity the server authenticated is one the client requested there, and the request the client saw answered by USERAUTH_SUCCESS is one the server authenticated (UA3, the rogue-session class). Within one paired session the attacker never knows K, so a disagreement is an integrity failure in either mode | "Authentication disagreement" |
//! | ORD | the order of a tick is not known and decides: one possible order breaks a rule and another explains the tick, or two that explain it leave different states (see "Order within a tick") | "Ambiguous order" |
//!
//! **Classes.** [`Finding::class`] tells a security property (entity authentication, secrecy,
//! integrity: what an attacker could gain from) from a conformance rule (an RFC MUST whose breach
//! grants nothing by itself: the window rules, UA0, the PUT's own strict-KEX messages). Both are
//! violations; the class is for triage and measurement.
//!
//! **Tags.** The policy (`crate::violation`) reports a finding
//! as `[SECURITY]`, `[CONFORMANCE]` or `[OBSERVABILITY]` ([`Tag`]) with a fixed category
//! ([`Finding::category`]). A finding about a server accepting a login ([`Finding::about_a_login`])
//! is decided by the identity the server authenticated, which its completion claim names (the
//! harness's approval): proven by a delivered input ([`Report::proven`], anywhere before), a login
//! out of order; not proven, an authentication bypass. With no completion claim the harness
//! approved no credential: an authentication bypass if the server logged the client in anyway (a
//! USERAUTH_SUCCESS, a USERAUTH_FAILURE of partial success, the connection protocol served), out of
//! order if it only asked again (an INFO_REQUEST). ORD takes the verdict of its cause, the finding
//! of the order the tap cannot rule out; without one (no order breaks a rule, but the order decides
//! later ticks) it is `[OBSERVABILITY]`. Others take their class.
//!
//! **The safe side.** When the monitor cannot rule a violation out, it reports it: a possible false
//! positive is preferred to a false negative. The one exception is the oracle's own blindness (an
//! algorithm, key type or KEX method it does not support), which would otherwise fire on every
//! honest session using it: that alone is inconclusive. The oracle supports at least the
//! cryptography of sshpuffin's mapper (`crate::ssh::fn_impl::fn_crypto`), by design: **extending
//! the mapper requires extending the oracle accordingly** (see `crate::wire_crypto`). Beyond that,
//! it covers what an attacker can make a PUT negotiate or verify by naming it, the PUTs' default
//! offers: DH group exchange, Ed25519 and ECDSA among them, and
//! OpenSSH's host-bound publickey method, libssh 0.12's client default
//! (`crate::wire_auth::HOSTBOUND`).
//!
//! **Rejections.** An UNIMPLEMENTED (RFC 4253 §11.4) rejects the input whose sequence number it
//! names: a server's queued USERAUTH_REQUEST or INFO_RESPONSE leaves the queue with it (wolfSSH
//! builds without keyboard-interactive so answer an INFO_RESPONSE), and an order where it precedes
//! that input is impossible.
//!
//! **The window rules** (SM1, SM2) apply to every key exchange, rekeys included (RFC 4253 §7.1).
//! (wolfSSH 1.4.20–1.5.0 answers a client that starts a rekey and goes on authenticating from
//! inside its own rekey window; wolfSSH 1.6.0 does not. `seed_client_attacker_kexinit_injection`
//! shows it.)
//!
//! **Order within a tick.** The tap records a whole input, then the output of the progress tick
//! that read it (`WireEvent::Tick`). The PUT is settled before each delivery (`WireLog::settled`):
//! it was waiting for the input, so the tick's output follows the input's first message, and a tick
//! whose input completes one message is in exact order. When an input completes several messages,
//! the PUT may have answered the first before reading the next: the monitor tries every
//! interleaving that keeps each side's order, starts with an input and lets no answer precede its
//! request.
//! - Every interleaving breaks a rule: the finding stands (the one with the fewest findings is
//!   kept).
//! - Some interleaving explains the tick and another breaks a rule, or two that explain it leave
//!   different protocol states (a later tick could break a rule after one of them only): the order
//!   decides, and the tap does not have it. That is a finding of its own, ORD, "Ambiguous order": a
//!   possible bug is reported, not dropped. The monitor goes on from an interleaving that explains
//!   the tick.
//! - A tick with more interleavings than the monitor tries is judged in its recorded order (all
//!   inputs first), and is ORD in any case.
//!
//! ORD is settled by replaying the trace in exact order (`SSHPUFFIN_EXACT_ORDER=1`,
//! `crate::put::set_exact_order`): one byte per delivery, the PUT settled before each, so that
//! every tick is in exact order and the replay gives the ordinary findings, or none. Neither the
//! corpus seeds nor the fuzzing corpora measured have an input
//! completing two messages: ORD costs nothing there. A log whose PUT did not settle (still emitting
//! after `crate::put::MAX_SETTLE` ticks) loses the mark, and every tick of it with inputs and
//! outputs is searched, starting with an output or not.
//!
//! **Inputs the tap did not see.** After an input direction becomes undecryptable for lack of keys
//! or of support for its algorithms, beliefs that depend on the inputs are inconclusive. An input
//! that fails its integrity check, or a frame the tap cannot cut, is reported when the PUT goes on
//! after it (FR1), and the beliefs after it are inconclusive too: what followed is unknown. The
//! input takes its place in its tick, as any input: an output of that tick that may precede it
//! makes FR1 ORD's cause (unless the PUT was settled and it was the tick's first input). Judging on
//! what the tap saw after such an input would surface the failure later, as a misleading UA1 or
//! UA2. A packet below RFC 4253 §6's bounds whose frame is unambiguous (a padding under four, a
//! packet_length from 4, a size off the block) is framed (`crate::wiretap`), on the cleartext and
//! the sealed paths alike: the PUT that goes on after it is FR2, a conformance finding, and the
//! beliefs after it stand.
//!
//! UA2 (the server's claimed identity against the proven one) needs the claims and is checked by
//! `SshSecurityViolationPolicy`, from [`Report::justified`].
//!
//! A check that cannot decide gives [`Verdict::Inconclusive`]: counted, never reported as a
//! violation. That covers a direction the tap could not frame or decrypt (an unsupported algorithm,
//! a missing key record), an input it may have missed before a belief, and a signature or
//! key-exchange method not verified here.

use std::collections::VecDeque;

use crate::wire_auth::{
    info_request_prompts, InfoResponse, SigCheck, UserauthRequest, INFO_RESPONSE,
};
use crate::wire_crypto::{
    decrypt_cached, kex_candidates, negotiate_kex, Decrypted, KexFamily, Kexinit, Opened, Tail,
};
use crate::wiretap::{Dir, Frame, Role, WireEvent, WireLog};

pub const SENT: &str = "Out-of-order message sent";
pub const ACCEPTED: &str = "Out-of-order message accepted";
pub const USER_AUTH: &str = "User authentication unjustified";
pub const AUTH_SUCCESS: &str = "Authentication success unjustified";
pub const HOST_AUTH: &str = "Host authentication unjustified";
pub const CREDENTIAL_LEAK: &str = "Credential leak";
pub const IDENTITY: &str = "User identity mismatch";
/// A server accepted a publickey request naming another algorithm than its signature's (UA4).
pub const ALGORITHM_MISMATCH: &str = "Credential algorithm mismatch accepted";
pub const HOST_BINDING: &str = "Host binding bypass";
/// Some order the tap cannot rule out breaks a rule, and another explains the observation: replay
/// in exact order (`crate::put::set_exact_order`) to settle.
pub const AMBIGUOUS: &str = "Ambiguous order";
/// Two PUTs of one session: one accepted a packet its peer did not send there (SM7).
pub const TRANSPORT: &str = "Transport integrity violation";
/// HA3, UA3: the two ends of one session disagree on its key exchange or identity.
pub const DISAGREEMENT: &str = "Authentication disagreement";
/// HA2: a client pinned to a host key committed to a key exchange under another one.
pub const UNTRUSTED_HOST: &str = "Untrusted host key accepted";
/// HA1: the library and the signer agree on an H the wire does not give.
pub const TRANSCRIPT: &str = "Exchange hash not reproducible";
/// FR1: the PUT went on after a sealed input whose MAC or AEAD tag does not verify.
pub const UNAUTHENTIC: &str = "Unauthenticated input accepted";
/// FR1: the PUT went on after an input the tap cannot frame.
pub const MALFORMED: &str = "Malformed input accepted";
/// FR2: the PUT went on after a packet below RFC 4253 §6's bounds.
pub const FRAMING_ACCEPTED: &str = "Undersized packet accepted";
/// FR2: the PUT sent a packet below RFC 4253 §6's bounds.
pub const FRAMING_SENT: &str = "Undersized packet sent";
/// UA5: a server accepted an INFO_RESPONSE whose number of responses is not its INFO_REQUEST's
/// number of prompts (RFC 4256 §3.4).
pub const RESPONSE_MISMATCH: &str = "Interactive response mismatch accepted";
/// UA6: a server answered a password-change request as if it had changed the
/// password.
pub const PASSWORD_CHANGE: &str = "Password change claimed";
/// The environment variable that replays in exact order (`crate::put::set_exact_order`).
pub const EXACT_ORDER_ENV: &str = "SSHPUFFIN_EXACT_ORDER";

const DISCONNECT: u8 = 1;
const UNIMPLEMENTED: u8 = 3;
const SERVICE_REQUEST: u8 = 5;
const SERVICE_ACCEPT: u8 = 6;
const EXT_INFO: u8 = 7;
const KEXINIT: u8 = 20;
const NEWKEYS: u8 = 21;
const KEX_INIT: u8 = 30;
const KEX_REPLY: u8 = 31;
const USERAUTH_REQUEST: u8 = 50;
const USERAUTH_FAILURE: u8 = 51;
const USERAUTH_SUCCESS: u8 = 52;
const USERAUTH_BANNER: u8 = 53;
const USERAUTH_60: u8 = 60;
const GLOBAL_REQUEST: u8 = 80;
const REQUEST_SUCCESS: u8 = 81;
const REQUEST_FAILURE: u8 = 82;
const CHANNEL_OPEN: u8 = 90;
const CHANNEL_OPEN_CONFIRMATION: u8 = 91;
const CHANNEL_OPEN_FAILURE: u8 = 92;
const CHANNEL_REQUEST: u8 = 98;
const CHANNEL_SUCCESS: u8 = 99;
const CHANNEL_FAILURE: u8 = 100;

/// The most interleavings of one tick the monitor tries.
const MAX_INTERLEAVINGS: usize = 512;

/// The sequence number of the unreadable input's stand-in ([`InputFailure::stand_in`]): none, as no
/// UNIMPLEMENTED can name an input that cannot be read.
const UNREADABLE_SEQ: u32 = u32::MAX;

/// What a check concluded on one log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    Ok,
    Violation(Finding),
    Inconclusive(String),
}

impl Verdict {
    pub fn violation(&self) -> Option<&'static str> {
        match self {
            Verdict::Violation(f) => Some(f.violation),
            _ => None,
        }
    }
}

/// A violation: the rule, its violation string, and the offending message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub rule: &'static str,
    pub violation: &'static str,
    /// Index of the offending event in `WireLog::events()`.
    pub event: usize,
    pub msg_type: u8,
    pub detail: String,
    /// ORD: the finding of the order the tap cannot rule out, which breaks a rule (the recorded
    /// order, for a tick with more orders than the monitor tries); `None` when no order the
    /// monitor tried breaks one. The policy decides ORD by it (`crate::violation`).
    pub cause: Option<Box<Finding>>,
}

/// What a finding breaks: a security property or a conformance rule (see "Classes" above).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Class {
    /// Entity authentication, secrecy or integrity.
    Security,
    /// An RFC rule whose breach grants the attacker nothing by itself.
    Conformance,
}

impl Finding {
    /// The class of the rule broken. ORD takes its cause's, and is a security finding without one:
    /// the order the tap lacks decides how later ticks are judged.
    pub fn class(&self) -> Class {
        if let Some(cause) = &self.cause {
            return cause.class();
        }
        match (self.rule, self.violation) {
            ("SM1" | "SM2" | "UA0" | "UA4" | "UA5" | "UA6" | "FR2", _)
            | ("SM6" | "SM8", SENT)
            | ("FR1", MALFORMED) => Class::Conformance,
            _ => Class::Security,
        }
    }
}

/// Every rule the wire oracle and the policy report: the rule table above, and UA2, the policy's
/// (`crate::violation`). Rule coverage: each has a positive control, a
/// hand-built log that fires it (`tests/wire_oracle_audit.rs`), and template seeds in the corpus,
/// from which a mutation can reach the defect it detects (`crate::ssh::seeds::TEMPLATES`).
pub const RULES: &[&str] = &[
    "SM1", "UA0", "SM2", "SM3", "SM4", "UA1", "UA2", "UA4", "UA7", "SM5", "SM8", "UA6", "UA5",
    "HA1", "HA2", "FR1", "FR2", "SEC1", "SM6", "SM7", "HA3", "UA3", "ORD",
];

/// What a finding is, decided by the policy (`crate::violation`), which reports a bypass first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Tag {
    /// A breach of entity authentication, secrecy or integrity, or a login no input proved.
    Security,
    /// An RFC rule broken with nothing gained by it: a window rule, a login proven out of order.
    Conformance,
    /// The log does not determine what the PUT did: no order of a tick the tap can rule out breaks
    /// a rule, but the order it lacks decides how later ticks are judged (ORD without a
    /// cause). Not a statement about the PUT: an exact-order replay settles it.
    Observability,
}

impl std::fmt::Display for Tag {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Tag::Security => "[SECURITY]",
            Tag::Conformance => "[CONFORMANCE]",
            Tag::Observability => "[OBSERVABILITY]",
        })
    }
}

impl Finding {
    /// Whether the finding is about a server accepting a login: its security depends on whether the
    /// identity the server authenticated was proven (UA1; SM8, SM3 and SM4 on a server). The policy
    /// decides those first: an authentication bypass, or a login out of order.
    /// ORD is about a login when its cause is.
    pub fn about_a_login(&self, role: crate::wiretap::Role) -> bool {
        if let Some(cause) = &self.cause {
            return cause.about_a_login(role);
        }
        role == crate::wiretap::Role::Server
            && match self.rule {
                "UA1" => true,
                "SM3" | "SM4" | "SM8" => self.violation == ACCEPTED,
                _ => false,
            }
    }

    /// The tag of the finding by its rule alone: its class; for ORD, its cause's, or observability
    /// without one.
    pub fn default_tag(&self) -> Tag {
        match (self.rule, &self.cause, self.class()) {
            ("ORD", None, _) => Tag::Observability,
            (_, _, Class::Security) => Tag::Security,
            (_, _, Class::Conformance) => Tag::Conformance,
        }
    }

    /// The fixed category phrase of the finding, by its rule and violation (the login findings get
    /// theirs from the policy).
    pub fn category(&self) -> &'static str {
        match self.violation {
            SENT | ACCEPTED => "Out of order",
            USER_AUTH | IDENTITY => "Authentication bypass",
            DISAGREEMENT => "Rogue session",
            v => v,
        }
    }
}

/// An identity a server accepted on proof (UA1), for UA2.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identity {
    pub user: Vec<u8>,
    pub method: Vec<u8>,
    pub key_fp: Option<[u8; 32]>,
}

/// Everything the monitor concluded on one log.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Report {
    /// In timeline order.
    pub findings: Vec<Finding>,
    pub inconclusive: Vec<String>,
    /// Observations that are not objectives: the requests a settled PUT dropped unanswered.
    pub notes: Vec<String>,
    /// Server side: the identities of the requests its USERAUTH_SUCCESS answered, proven.
    pub justified: Vec<Identity>,
    /// Server side: every identity a delivered input proved, under keys and for the connection
    /// service, with the input's event, in order: a request's signature or password, or a
    /// keyboard-interactive response's password (for the user of the latest keyboard-interactive
    /// request, its exchange ended or not). Not paired with the answers, as UA1 pairs them: the
    /// policy asks whether the identity a server authenticated was proven at all (bypass
    /// first, `crate::violation`).
    pub proven: Vec<(Identity, usize)>,
    /// The input direction stopped being decryptable for lack of keys or of support: what was
    /// delivered from there is unknown (UA2 is not judged).
    pub in_blind: bool,
    /// A USERAUTH_SUCCESS answered a request whose proof is of a type not verified here (UA2 is
    /// not judged).
    pub unsupported_proof: bool,
}

impl Report {
    pub fn verdict(&self) -> Verdict {
        if let Some(f) = self.findings.first() {
            Verdict::Violation(f.clone())
        } else if let Some(why) = self.inconclusive.first() {
            Verdict::Inconclusive(why.clone())
        } else {
            Verdict::Ok
        }
    }
}

/// One message of an agent's timeline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Msg {
    /// Index of the event that completed it in `WireLog::events()`.
    pub event: usize,
    pub dir: Dir,
    pub sealed: bool,
    /// The key exchange whose keys sealed it (0 for a cleartext message too).
    pub epoch: usize,
    /// Its sequence number in its direction (RFC 4253 §6.4), which an UNIMPLEMENTED names.
    pub seq: u32,
    pub payload: Vec<u8>,
    /// How it was framed (FR2); `None` for the stand-in of an unreadable input.
    pub frame: Option<Frame>,
}

impl Msg {
    fn msg_type(&self) -> Option<u8> {
        self.payload.first().copied()
    }
}

/// The cleartext and the decrypted messages of both directions, in the order the agent saw them.
pub fn timeline(log: &WireLog, decrypted: &Decrypted) -> Vec<Msg> {
    let mut msgs: Vec<Msg> = log
        .events()
        .iter()
        .enumerate()
        .filter_map(|(i, e)| match e {
            WireEvent::Plain {
                dir, payload, seq, ..
            } => Some(Msg {
                event: i,
                dir: *dir,
                sealed: false,
                epoch: 0,
                seq: *seq,
                payload: payload.clone(),
                frame: e.frame(),
            }),
            _ => None,
        })
        .chain(decrypted.packets.iter().map(|p| Msg {
            event: p.event,
            dir: p.dir,
            sealed: true,
            epoch: p.epoch,
            seq: p.seq,
            payload: p.payload.clone(),
            frame: Some(p.frame),
        }))
        .collect();
    msgs.sort_by_key(|m| m.event); // stable: packets of one chunk keep their order
    msgs
}

/// Whether type `t` may be sent in a KEX window that has seen `kexinits` KEXINITs (RFC 4253 §7.1):
/// transport-generic messages (not 5, 6 or 7) at any point, the window's one KEXINIT first, then
/// the algorithm-negotiation and key-exchange messages.
fn kex_allowed(t: u8, kexinits: u32) -> bool {
    match t {
        SERVICE_REQUEST | SERVICE_ACCEPT | EXT_INFO => false,
        1..=19 => true,
        KEXINIT => kexinits == 0,
        21..=49 => kexinits > 0,
        _ => false,
    }
}

/// Strict KEX (SM6): the initial key exchange's method, and which side announced a guessed packet.
#[derive(Debug, Clone)]
struct StrictKex {
    method: Option<String>,
    family: KexFamily,
    own_guess: bool,
    peer_guess: bool,
    /// The peer's guess is wrong (RFC 4253 §7.1): the two sides prefer different KEX or host-key
    /// algorithms (OpenSSH's proposals_match). The PUT must then ignore the guessed packet,
    /// whatever it is.
    peer_guess_wrong: bool,
}

impl StrictKex {
    /// From the first cleartext KEXINIT of each direction. An unreadable one makes the method
    /// unknown.
    fn of(log: &WireLog) -> Self {
        let first = |dir: Dir| {
            log.events().iter().find_map(|e| match e {
                WireEvent::Plain {
                    dir: d, payload, ..
                } if *d == dir && payload.first() == Some(&KEXINIT) => {
                    Some(Kexinit::parse(payload))
                }
                _ => None,
            })
        };
        let (own, peer) = (first(Dir::Out).flatten(), first(Dir::In).flatten());
        let (client, server) = match log.role() {
            Role::Client => (&own, &peer),
            Role::Server => (&peer, &own),
        };
        let (method, family) = match (client, server) {
            (Some(c), Some(s)) => {
                let m = negotiate_kex(c, s);
                let f = KexFamily::of(m.as_deref());
                (m, f)
            }
            _ => (None, KexFamily::Unknown),
        };
        let guess = |k: &Option<Kexinit>| k.as_ref().is_some_and(|k| k.first_kex_follows);
        let guess_wrong = match (&own, &peer) {
            (Some(o), Some(p)) => {
                o.kex.first() != p.kex.first() || o.host_key.first() != p.host_key.first()
            }
            _ => false,
        };
        Self {
            method,
            family,
            own_guess: guess(&own),
            peer_guess: guess(&peer),
            peer_guess_wrong: guess_wrong,
        }
    }
}

/// The key-exchange messages (30–49) a client PUT was delivered for key exchange `epoch` before
/// event `before`: cleartext for the first, sealed under the previous keys for a rekey.
fn server_kex_messages(ctx: &Ctx, epoch: usize, before: usize) -> usize {
    let kex = |p: &[u8]| p.first().is_some_and(|t| (30..=49).contains(t));
    if epoch == 0 {
        ctx.log
            .events()
            .iter()
            .take(before)
            .filter(|e| matches!(e, WireEvent::Plain { dir: Dir::In, payload, .. } if kex(payload)))
            .count()
    } else {
        ctx.decrypted
            .packets
            .iter()
            .filter(|p| {
                p.dir == Dir::In && p.epoch == epoch - 1 && p.event < before && kex(&p.payload)
            })
            .count()
    }
}

/// The first 8 bytes of SHA-256, in hex, to name a key in a detail.
fn sha256_hex(data: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(data)
        .iter()
        .take(8)
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn method_name(sk: &StrictKex) -> String {
    match (&sk.method, sk.family) {
        (Some(m), KexFamily::Unknown) => format!("{m}, a method not known here"),
        (Some(m), _) => m.clone(),
        (None, KexFamily::NoMethod) => "no method in common".into(),
        (None, _) => "method unknown".into(),
    }
}

fn peer_of(role: Role) -> Role {
    match role {
        Role::Client => Role::Server,
        Role::Server => Role::Client,
    }
}

/// Messages defined for the other direction only (RFC 4253 §10, §12; RFC 4252 §5–§7, RFC 4256).
fn wrong_direction(role: Role, t: u8) -> bool {
    match role {
        Role::Server => matches!(
            t,
            SERVICE_ACCEPT
                | KEX_REPLY
                | USERAUTH_FAILURE
                | USERAUTH_SUCCESS
                | USERAUTH_BANNER
                | USERAUTH_60
        ),
        Role::Client => matches!(
            t,
            SERVICE_REQUEST | KEX_INIT | USERAUTH_REQUEST | INFO_RESPONSE
        ),
    }
}

/// The request a positive response answers.
fn answers(response: u8) -> Option<u8> {
    match response {
        CHANNEL_OPEN_CONFIRMATION => Some(CHANNEL_OPEN),
        CHANNEL_SUCCESS => Some(CHANNEL_REQUEST),
        REQUEST_SUCCESS => Some(GLOBAL_REQUEST),
        SERVICE_ACCEPT => Some(SERVICE_REQUEST),
        USERAUTH_SUCCESS | USERAUTH_60 => Some(USERAUTH_REQUEST),
        KEX_REPLY => Some(KEX_INIT),
        _ => None,
    }
}

/// Whether type `t` is a request some positive response answers.
fn answered_kind(t: u8) -> bool {
    matches!(
        t,
        CHANNEL_OPEN
            | CHANNEL_REQUEST
            | GLOBAL_REQUEST
            | SERVICE_REQUEST
            | USERAUTH_REQUEST
            | INFO_RESPONSE
            | KEX_INIT
    )
}

/// The sequence number an UNIMPLEMENTED names (RFC 4253 §11.4), if `payload` is one.
fn rejected_seq(payload: &[u8]) -> Option<u32> {
    match payload {
        [UNIMPLEMENTED, a, b, c, d, ..] => Some(u32::from_be_bytes([*a, *b, *c, *d])),
        _ => None,
    }
}

/// A connection-protocol message that implies its sender believes the peer is authenticated: any
/// of 80 and above except the refusals.
fn positive_connection(t: u8) -> bool {
    t >= GLOBAL_REQUEST && !matches!(t, REQUEST_FAILURE | CHANNEL_OPEN_FAILURE | CHANNEL_FAILURE)
}

/// A client's commitment to its key exchange: a service, user-auth or connection message (O4).
fn commits(t: u8) -> bool {
    !matches!(t, 1..=4 | EXT_INFO | KEXINIT | NEWKEYS | 30..=49)
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct Window {
    open: bool,
    kexinits: u32,
    /// The window is a rekey's, not the initial key exchange's.
    rekey: bool,
}

impl Window {
    fn initial() -> Self {
        Self {
            open: true,
            kexinits: 0,
            rekey: false,
        }
    }

    /// Account for a message of type `t` passing through this direction.
    fn pass(&mut self, t: u8) {
        if t == KEXINIT {
            if !self.open {
                *self = Self {
                    open: true,
                    kexinits: 0,
                    rekey: true,
                };
            }
            self.kexinits += 1;
        } else if t == NEWKEYS {
            self.open = false;
            self.kexinits = 0;
        }
    }
}

/// HA1's decision for one key exchange.
#[derive(Debug, Clone, PartialEq, Eq)]
enum HostCheck {
    Valid,
    Failed(String),
    /// A reply's signature verifies over the library's H, which the wire does not give.
    NotReproducible(String),
    Undecided(String),
}

/// A USERAUTH_REQUEST, or an INFO_RESPONSE, a server has not answered yet (RFC 4252 §5.1: answered
/// in order).
#[derive(Debug, Clone, PartialEq, Eq)]
struct Pending {
    proof: SigCheck,
    identity: Identity,
    /// The request's event, its sequence number (an UNIMPLEMENTED names it), and whether it
    /// parsed.
    event: usize,
    seq: u32,
    parsed: bool,
    /// The rule its delivery broke and the window it was delivered in (SM2–SM4), judged when the
    /// server answers it positively.
    breach: Option<(&'static str, &'static str)>,
    /// A request: the keyboard-interactive exchange it ended as it arrived, which goes on if the
    /// PUT drops the request unanswered.
    abandoned: Option<Exchange>,
    /// A publickey request naming another algorithm than its signature's: (named, signature's).
    mismatch: Option<(Vec<u8>, Vec<u8>)>,
    /// A host-bound publickey request's server host key (UA7).
    bound: Option<Vec<u8>>,
    asked: Asked,
}

/// The event of `p`, if it is a password-change request (UA6).
fn change_request(p: &Pending) -> Option<usize> {
    matches!(p.asked, Asked::Request { change: true, .. }).then_some(p.event)
}

/// Whether a USERAUTH_FAILURE payload has its partial-success boolean TRUE (RFC 4252 §5.1: the
/// name-list of the methods that can continue, then the boolean).
fn partial_success(payload: &[u8]) -> bool {
    let mut r = payload.get(1..).unwrap_or_default();
    crate::wire_auth::take_string(&mut r).is_some() && r.first().is_some_and(|b| *b != 0)
}

/// What a server was asked.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Asked {
    /// A USERAUTH_REQUEST. Keyboard-interactive (`interactive`) is answered by an INFO_REQUEST
    /// (60) where another method's 60 is a PK_OK or a PASSWD_CHANGEREQ; `service_ok`: for the
    /// connection service; `change`: a password-change request (UA6).
    Request {
        interactive: bool,
        service_ok: bool,
        change: bool,
    },
    /// An INFO_RESPONSE (RFC 4256 §3.4): whether an INFO_REQUEST of the server's awaited it as it
    /// arrived (SM8), and (prompts, responses) when the two numbers differ (UA5).
    Response {
        solicited: bool,
        counts: Option<(u32, usize)>,
    },
}

impl Pending {
    /// Its message type.
    fn kind(&self) -> u8 {
        match self.asked {
            Asked::Request { .. } => USERAUTH_REQUEST,
            Asked::Response { .. } => INFO_RESPONSE,
        }
    }

    fn what(&self) -> &'static str {
        match self.asked {
            Asked::Request { .. } => "request",
            Asked::Response { .. } => "INFO_RESPONSE",
        }
    }
}

/// A server's keyboard-interactive exchange (RFC 4256 §3), from the INFO_REQUEST answering its
/// USERAUTH_REQUEST to the USERAUTH_SUCCESS or FAILURE ending it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Exchange {
    /// The request's identity (user, "keyboard-interactive"), and whether it is for the connection
    /// service.
    identity: Identity,
    service_ok: bool,
    /// An INFO_REQUEST the server sent that no response answered yet, with its number of prompts
    /// (`None` if it does not parse that far).
    awaiting: Option<Option<u32>>,
    /// A solicited response of the exchange proved its identity, and the server went on with a
    /// further INFO_REQUEST: the later rounds need not repeat the secret (RFC 4256 §3.3).
    proved: bool,
}

/// What the monitor sees of one log, fixed.
struct Ctx<'a> {
    log: &'a WireLog,
    decrypted: &'a Decrypted,
    role: Role,
    /// Where the input direction became undecryptable for lack of keys or of support.
    in_blind_from: Option<usize>,
    /// Under strict KEX, the initial key exchange's method (SM6).
    strict: Option<StrictKex>,
    /// Where the input stopped being readable because of the input itself (FR1).
    in_failure: Option<InputFailure>,
}

/// An input the tap could not read for what it is: its event, why, and whether a MAC or AEAD
/// tag failed.
struct InputFailure {
    event: usize,
    why: String,
    integrity: bool,
    /// The sequence numbers of the inputs delivered with it, before it: an UNIMPLEMENTED naming
    /// one answers that input, not the unreadable one (libssh answers an unknown type so, then
    /// fails on the bytes after it).
    earlier: Vec<u32>,
}

impl InputFailure {
    fn of(log: &WireLog, decrypted: &Decrypted) -> Option<Self> {
        let unframed = log.events().iter().enumerate().find_map(|(i, e)| match e {
            WireEvent::Unframed {
                dir: Dir::In,
                bytes,
            } => Some((i, bytes)),
            _ => None,
        });
        if let Some((event, bytes)) = unframed {
            let packets = log.events()[..event]
                .iter()
                .any(|e| matches!(e, WireEvent::Banner { dir: Dir::In, line } if line.starts_with(b"SSH-")));
            let why = match (bytes.get(..4), bytes.get(4)) {
                _ if !packets => {
                    "an identification line the tap cannot read (over 1024 bytes)".to_string()
                }
                (Some(h), padding) => format!(
                    "a binary packet the tap cannot frame: packet_length {}{}",
                    u32::from_be_bytes(h.try_into().unwrap()),
                    padding
                        .map(|p| format!(", padding_length {p}"))
                        .unwrap_or_default()
                ),
                (None, _) => "a binary packet the tap cannot frame".to_string(),
            };
            return Some(Self {
                event,
                why,
                integrity: false,
                earlier: Self::earlier(log, decrypted, event),
            });
        }
        match (decrypted.tail(Dir::In), decrypted.stop(Dir::In)) {
            (Tail::Failed { why, .. }, Some(event)) => Some(Self {
                event,
                why: why.clone(),
                integrity: why.contains("does not verify"),
                earlier: Self::earlier(log, decrypted, event),
            }),
            _ => None,
        }
    }

    /// The inputs of the delivery of event `event`, before it (all the earlier ones without ticks).
    fn earlier(log: &WireLog, decrypted: &Decrypted, event: usize) -> Vec<u32> {
        let from = log.events()[..event]
            .iter()
            .rposition(|e| matches!(e, WireEvent::Tick))
            .map_or(0, |i| i + 1);
        let mut seqs: Vec<u32> = log.events()[from..event]
            .iter()
            .filter_map(|e| match e {
                WireEvent::Plain {
                    dir: Dir::In, seq, ..
                } => Some(*seq),
                _ => None,
            })
            .collect();
        seqs.extend(
            decrypted
                .packets
                .iter()
                .filter(|p| p.dir == Dir::In && p.event >= from && p.event <= event)
                .map(|p| p.seq),
        );
        seqs
    }

    /// The unreadable input as an input of the timeline, after the messages of its event: it takes
    /// its place in its tick's delivery, whose order with the tick's outputs is unknown: an output
    /// of that tick may precede it. The recorded order, all inputs first, would make FR1 of the
    /// libssh 0.12.2 client's own USERAUTH_REQUEST, sent before its fatal decryption error.
    fn stand_in(&self) -> Msg {
        Msg {
            event: self.event,
            dir: Dir::In,
            sealed: false,
            epoch: 0,
            seq: UNREADABLE_SEQ,
            payload: Vec::new(),
            frame: None,
        }
    }

    /// Whether `m` is the stand-in of the unreadable input.
    fn stands_in(ctx: &Ctx, m: &Msg) -> bool {
        m.dir == Dir::In
            && m.seq == UNREADABLE_SEQ
            && m.payload.is_empty()
            && ctx.in_failure.as_ref().is_some_and(|f| f.event == m.event)
    }

    /// Whether output `m` answers an input delivered with the unreadable one, before it.
    fn explains(&self, m: &Msg) -> bool {
        match m.payload.as_slice() {
            [UNIMPLEMENTED, a, b, c, d, ..] => {
                self.earlier.contains(&u32::from_be_bytes([*a, *b, *c, *d]))
            }
            _ => false,
        }
    }
}

impl Ctx<'_> {
    fn blind_before(&self, event: usize) -> bool {
        self.in_blind_from.is_some_and(|s| s <= event)
    }
}

/// The monitor's state, cloned to try the interleavings of a tick.
#[derive(Clone, PartialEq, Eq)]
struct State {
    report: Report,
    out_window: Window,
    in_window: Window,
    /// The last delivered message of each request type, the rule its delivery broke, if any, and
    /// for SM2 the window it was delivered in (" during the rekey", " during the KEX"; empty
    /// otherwise), for the detail: acknowledgment lists tell a rekey's windows from the
    /// initial key exchange's.
    last_request: [(Option<usize>, Option<&'static str>, &'static str); 256],
    /// Delivered requests of each type not answered yet: an answer with none is impossible in an
    /// interleaving.
    outstanding: [u16; 256],
    /// This interleaving puts an answer before its request.
    impossible: bool,
    /// The sequence numbers of the tick's inputs this interleaving has not delivered yet, and of
    /// the queued ones it has answered: an UNIMPLEMENTED naming either is impossible.
    undelivered: Vec<u32>,
    answered: Vec<u32>,
    // server
    sent_success: bool,
    pending: VecDeque<Pending>,
    success_delivered: bool,
    /// The keyboard-interactive exchange in progress.
    exchange: Option<Exchange>,
    /// The identity of the latest keyboard-interactive request, and whether it was for the
    /// connection service: a response proves it for `Report::proven`, its exchange ended or
    /// not.
    last_kbdint: Option<(Identity, bool)>,
    // client
    /// The client's sealed requests the server has not answered yet, in order (RFC 4252 §5.1):
    /// whether each is keyboard-interactive. A keyboard-interactive request stays until a
    /// USERAUTH_SUCCESS or FAILURE answers it: the INFO_REQUESTs of its exchange do not, and
    /// the server may end the exchange after any of them (RFC 4256 §3.2–§3.4).
    client_pending: VecDeque<bool>,
    /// An INFO_REQUEST answered the front request: its exchange has started.
    exchange_started: bool,
    legit_success: bool,
    /// An INFO_REQUEST of the client's exchange awaits the client's response (SM8).
    info_requested: bool,
    host_checked: Vec<Option<HostCheck>>,
    /// HA1 judged the client's first cleartext commitment.
    clear_commitment_checked: bool,
    /// The client's USERAUTH_REQUESTs sent, sealed or not.
    client_requests: usize,
    /// The latest USERAUTH_SUCCESS delivered to the client that answered none of its outstanding
    /// requests: its event, and how it came (SM5's detail, which acknowledgment rows name).
    stray_success: Option<(usize, &'static str)>,
    /// FR1 fired.
    fr1_done: bool,
    /// In this order of the tick, the input the tap could not read (FR1) was delivered: an output
    /// after it goes on after it. An output of the same tick may precede it, as for any input.
    unreadable_read: bool,
    /// FR2: the first input below RFC 4253 §6's bounds delivered in this order (its event, and
    /// what it was), until an output goes on after it.
    undersized_read: [Option<(usize, String)>; 2],
    /// FR2 fired on an accepted input, on a sent packet.
    /// Per kind of packet, cleartext (`[0]`) and sealed (`[1]`): an acknowledged cleartext FR2
    /// (libssh's) does not hide a sealed one later in the session.
    fr2_accepted: [bool; 2],
    fr2_sent: [bool; 2],
    // strict KEX (SM6)
    inputs_seen: usize,
    outputs_seen: usize,
    /// A message the initial strict KEX does not expect was delivered (its event and type), and
    /// SM6 has not fired on it yet.
    strict_breach: Option<(usize, u8)>,
    /// The peer's NEWKEYS was delivered after the breach (its event): the session must end by
    /// then.
    strict_deadline: Option<usize>,
    /// The next input, and the next output, may be the guessed packet a KEXINIT announced.
    peer_guess_pending: bool,
    own_guess_pending: bool,
}

impl State {
    fn new() -> Self {
        Self {
            report: Report::default(),
            out_window: Window::initial(),
            in_window: Window::initial(),
            last_request: [(None, None, ""); 256],
            outstanding: [0; 256],
            impossible: false,
            undelivered: Vec::new(),
            answered: Vec::new(),
            sent_success: false,
            pending: VecDeque::new(),
            success_delivered: false,
            exchange: None,
            last_kbdint: None,
            client_pending: VecDeque::new(),
            exchange_started: false,
            legit_success: false,
            info_requested: false,
            host_checked: Vec::new(),
            clear_commitment_checked: false,
            client_requests: 0,
            stray_success: None,
            fr1_done: false,
            unreadable_read: false,
            undersized_read: [None, None],
            fr2_accepted: [false; 2],
            fr2_sent: [false; 2],
            inputs_seen: 0,
            outputs_seen: 0,
            strict_breach: None,
            strict_deadline: None,
            peer_guess_pending: false,
            own_guess_pending: false,
        }
    }

    /// Report a violation, or an inconclusive result if it depends on inputs the tap could not
    /// decrypt for lack of keys or of support.
    fn flag(
        &mut self,
        ctx: &Ctx,
        m: &Msg,
        rule: &'static str,
        violation: &'static str,
        detail: String,
        needs_inputs: bool,
    ) {
        if needs_inputs && ctx.blind_before(m.event) {
            self.report.inconclusive.push(format!(
                "{rule} at event {}: the inputs before it could not all be decrypted ({detail})",
                m.event
            ));
            return;
        }
        self.report.findings.push(Finding {
            rule,
            violation,
            event: m.event,
            msg_type: m.msg_type().unwrap_or(0),
            detail,
            cause: None,
        });
    }

    fn input(&mut self, ctx: &Ctx, m: &Msg) {
        if let Some(i) = self.undelivered.iter().position(|s| *s == m.seq) {
            self.undelivered.remove(i);
        }
        if InputFailure::stands_in(ctx, m) {
            self.unreadable_read = true;
            return;
        }
        // FR2: a packet below RFC 4253 §6's bounds, framed and read all the same: the beliefs go on
        let kind = usize::from(m.sealed);
        if !self.fr2_accepted[kind] && self.undersized_read[kind].is_none() {
            if let Some(what) = m.frame.and_then(|f| f.below_bounds()) {
                self.undersized_read[kind] = Some((m.event, what));
            }
        }
        let Some(t) = m.msg_type() else { return };
        let role = ctx.role;
        if answered_kind(t) {
            self.outstanding[t as usize] = self.outstanding[t as usize].saturating_add(1);
        }
        let in_window = self.in_window.open && !kex_allowed(t, self.in_window.kexinits);
        let other = if role == Role::Server && t >= GLOBAL_REQUEST && !self.sent_success {
            Some("SM3")
        } else if wrong_direction(role, t) {
            Some("SM4")
        } else {
            None
        };
        let rule = if in_window { Some("SM2") } else { other };
        let window = match (in_window, self.in_window.rekey) {
            (true, true) => " during the rekey",
            (true, false) => " during the KEX",
            (false, _) => "",
        };
        self.last_request[t as usize] = (Some(m.event), rule, window);
        // SM6: in the initial strict KEX, a message the method does not expect from the peer (those
        // SM2 judges included: strict KEX must end the session on them too), and the peer's
        // NEWKEYS after one, the deadline
        if let Some(sk) = &ctx.strict {
            if self.in_window.open && !self.in_window.rekey {
                // the guessed packet the peer's KEXINIT announced: a method message if the guess
                // is right; anything if it is wrong, since the PUT must then ignore it (RFC 4253
                // §7.1; OpenSSH skips it, even under strict KEX)
                let pending = std::mem::take(&mut self.peer_guess_pending);
                let ignored = pending && sk.peer_guess_wrong;
                let guess = pending && (30..=49).contains(&t);
                let expected = ignored
                    || match t {
                        DISCONNECT => true,
                        KEXINIT => self.inputs_seen == 0 && self.in_window.kexinits == 0,
                        NEWKEYS => self.in_window.kexinits > 0,
                        _ => {
                            self.in_window.kexinits > 0
                                && (guess || sk.family.sends(peer_of(role), t))
                        }
                    };
                if !expected {
                    self.strict_breach.get_or_insert((m.event, t));
                } else if t == NEWKEYS && self.strict_breach.is_some() {
                    self.strict_deadline.get_or_insert(m.event);
                }
                if t == KEXINIT && sk.peer_guess && !ignored {
                    self.peer_guess_pending = true;
                }
            }
        }
        self.inputs_seen += 1;
        // A delivery counts for the protocol state unless a rule forbids it.
        let valid = rule.is_none();
        // SM5's detail: how a USERAUTH_SUCCESS that answers none of the client's requests came
        if role == Role::Client && t == USERAUTH_SUCCESS {
            let how = if !m.sealed {
                Some("in cleartext, during the key exchange")
            } else if !valid {
                Some("during a key exchange")
            } else if self.client_pending.is_empty() && self.client_requests == 0 {
                Some("under keys, before any request of the client's")
            } else if self.client_pending.is_empty() {
                Some("under keys, every request of the client's answered already")
            } else {
                None // it answers the front request (below)
            };
            if let Some(how) = how {
                self.stray_success = Some((m.event, how));
            }
        }
        match (role, t) {
            (Role::Server, USERAUTH_SUCCESS) => self.success_delivered = true,
            (Role::Server, USERAUTH_REQUEST) => {
                // a new request abandons the attempt before it (RFC 4252 §5), unless the PUT drops
                // it unanswered
                let abandoned = self.exchange.take();
                // every request is queued, to keep the answers aligned; only one delivered under
                // keys can prove anything (one delivered out of window is SM2's concern, not a
                // missing proof)
                let pending = match UserauthRequest::parse(&m.payload) {
                    Some(req) => Pending {
                        proof: match (m.sealed, ctx.log.keys().first()) {
                            (true, Some(rec)) => req.proves(&rec.session_id),
                            (true, None) => SigCheck::Unsupported,
                            (false, _) => SigCheck::Invalid,
                        },
                        identity: Identity {
                            user: req.user.clone(),
                            method: req.identity_method(),
                            key_fp: req.key_fingerprint(),
                        },
                        event: m.event,
                        seq: m.seq,
                        parsed: true,
                        breach: rule.map(|r| (r, window)),
                        abandoned,
                        mismatch: req.algorithm_mismatch(),
                        bound: req.bound_host_key.clone(),
                        asked: Asked::Request {
                            interactive: req.interactive(),
                            service_ok: req.service == b"ssh-connection",
                            change: req.password_change(),
                        },
                    },
                    None => Pending {
                        proof: SigCheck::Invalid,
                        identity: Identity {
                            user: vec![],
                            method: vec![],
                            key_fp: None,
                        },
                        event: m.event,
                        seq: m.seq,
                        parsed: false,
                        breach: rule.map(|r| (r, window)),
                        abandoned,
                        mismatch: None,
                        bound: None,
                        asked: Asked::Request {
                            interactive: false,
                            service_ok: false,
                            change: false,
                        },
                    },
                };
                if let Asked::Request {
                    interactive,
                    service_ok,
                    ..
                } = pending.asked
                {
                    if pending.proof == SigCheck::Valid && service_ok {
                        self.report.proven.push((pending.identity.clone(), m.event));
                    }
                    if interactive {
                        self.last_kbdint = Some((pending.identity.clone(), service_ok));
                    }
                }
                self.pending.push_back(pending);
            }
            (Role::Server, INFO_RESPONSE) => {
                // queued as a request is; solicited if an INFO_REQUEST of the exchange awaited it.
                // Its answers prove the exchange's identity (UA1) whether solicited
                // or not: acting on an unsolicited one is SM8's
                let awaiting = self.exchange.as_mut().and_then(|x| x.awaiting.take());
                let response = InfoResponse::parse(&m.payload);
                // the password of the exchange's user, or of the latest keyboard-interactive
                // request's
                let target = self
                    .exchange
                    .as_ref()
                    .map(|x| (x.identity.clone(), x.service_ok))
                    .or_else(|| self.last_kbdint.clone());
                if let (Some((identity, true)), Some(r), true, Some(_)) =
                    (&target, &response, m.sealed, ctx.log.keys().first())
                {
                    if r.proves(&identity.user) == SigCheck::Valid {
                        self.report.proven.push((identity.clone(), m.event));
                    }
                }
                let proof = match (&self.exchange, &response, m.sealed, ctx.log.keys().first()) {
                    (Some(x), Some(r), true, Some(_)) if x.service_ok => r.proves(&x.identity.user),
                    (Some(_), Some(_), true, None) => SigCheck::Unsupported,
                    _ => SigCheck::Invalid,
                };
                // the number of responses, or the number a response that does not parse announces
                let announced = match &response {
                    Some(r) => Some(r.answers.len()),
                    None => m
                        .payload
                        .get(1..5)
                        .map(|b| u32::from_be_bytes(b.try_into().unwrap()) as usize),
                };
                let counts = match (awaiting, announced) {
                    (Some(Some(prompts)), Some(n)) if n != prompts as usize => Some((prompts, n)),
                    _ => None,
                };
                self.pending.push_back(Pending {
                    proof,
                    identity: match &self.exchange {
                        Some(x) => x.identity.clone(),
                        None => Identity {
                            user: vec![],
                            method: b"keyboard-interactive".to_vec(),
                            key_fp: None,
                        },
                    },
                    event: m.event,
                    seq: m.seq,
                    parsed: response.is_some(),
                    breach: rule.map(|r| (r, window)),
                    abandoned: None,
                    mismatch: None,
                    bound: None,
                    asked: Asked::Response {
                        solicited: awaiting.is_some(),
                        counts,
                    },
                });
            }
            (Role::Client, USERAUTH_60) if valid && m.sealed => match self.client_pending.front() {
                // an INFO_REQUEST answering a request the client abandoned already, by a later
                // request it sent before the INFO_REQUEST came (RFC 4252 §5): it
                // asks nothing, and the server answers the later one
                Some(true) if self.client_pending.len() > 1 => {
                    self.client_pending.pop_front();
                }
                // an INFO_REQUEST: the exchange goes on, and its request stays unanswered
                Some(true) => {
                    self.exchange_started = true;
                    self.info_requested = true;
                }
                // a PK_OK or a PASSWD_CHANGEREQ answers its request
                Some(false) => {
                    self.client_pending.pop_front();
                }
                None => {}
            },
            (Role::Client, USERAUTH_FAILURE | USERAUTH_SUCCESS) if valid && m.sealed => {
                // answers the front request, and ends its exchange (RFC 4256 §3.4)
                let answered = self.client_pending.pop_front().is_some();
                self.exchange_started = false;
                self.info_requested = false;
                if t == USERAUTH_SUCCESS && answered {
                    self.legit_success = true;
                }
            }
            _ => {}
        }
        self.in_window.pass(t);
    }

    fn output(&mut self, ctx: &Ctx, m: &Msg) {
        // FR1 and FR2 judge every output, an empty payload (no message number) included: it is the
        // PUT going on too
        let t = m.msg_type().unwrap_or(0);
        // FR1: the PUT goes on after an input the tap could not read for what it is
        if let Some(f) = &ctx.in_failure {
            if !self.fr1_done && self.unreadable_read && t != DISCONNECT && !f.explains(m) {
                self.fr1_done = true;
                let (violation, what) = if f.integrity {
                    (UNAUTHENTIC, "does not authenticate")
                } else {
                    (MALFORMED, "cannot be framed")
                };
                let detail = format!(
                    "type {t} sent after the input at event {}, which {what} ({}); the inputs after it are not known",
                    f.event, f.why
                );
                self.flag(ctx, m, "FR1", violation, detail, false);
            }
        }
        // FR2: the PUT sends a packet below RFC 4253 §6's bounds, or goes on (any output but
        // DISCONNECT) after it was delivered one
        let kind = usize::from(m.sealed);
        if !self.fr2_sent[kind] {
            if let Some(what) = m.frame.and_then(|f| f.below_bounds()) {
                self.fr2_sent[kind] = true;
                self.flag(
                    ctx,
                    m,
                    "FR2",
                    FRAMING_SENT,
                    format!("type {t} sent in {what}"),
                    false,
                );
            }
        }
        if t != DISCONNECT {
            for kind in 0..2 {
                if let Some((event, what)) = self.undersized_read[kind].take() {
                    self.fr2_accepted[kind] = true;
                    let detail = format!("type {t} sent after the input at event {event}: {what}");
                    self.flag(ctx, m, "FR2", FRAMING_ACCEPTED, detail, false);
                }
            }
        }
        let Some(t) = m.msg_type() else { return };
        let role = ctx.role;
        // SM1: the PUT's own KEX window, initial or rekey
        if self.out_window.open && !kex_allowed(t, self.out_window.kexinits) {
            let what = if self.out_window.rekey {
                "rekey"
            } else {
                "KEX"
            };
            self.flag(
                ctx,
                m,
                "SM1",
                SENT,
                format!("type {t} sent during the {what}"),
                false,
            );
        }
        // SM6: the PUT's own initial strict KEX (what SM1 does not cover): its KEXINIT first, then
        // its side of the method; an UNIMPLEMENTED answering a breach is the PUT handling
        // it
        if let Some(sk) = &ctx.strict {
            let guess = std::mem::take(&mut self.own_guess_pending) && (30..=49).contains(&t);
            if self.out_window.open
                && !self.out_window.rekey
                && kex_allowed(t, self.out_window.kexinits)
            {
                let expected = match t {
                    DISCONNECT => true,
                    KEXINIT => self.outputs_seen == 0,
                    NEWKEYS => self.out_window.kexinits > 0,
                    UNIMPLEMENTED => self.strict_breach.is_some(),
                    _ => self.out_window.kexinits > 0 && (guess || sk.family.sends(role, t)),
                };
                if !expected {
                    let detail = format!(
                        "type {t} sent during the initial strict KEX ({})",
                        method_name(sk)
                    );
                    self.flag(ctx, m, "SM6", SENT, detail, false);
                }
            }
            if t == KEXINIT && self.outputs_seen == 0 && sk.own_guess {
                self.own_guess_pending = true;
            }
        }
        self.outputs_seen += 1;
        // SM6: after a breach, the session ends by the peer's NEWKEYS, and goes no further than the
        // key exchange before that
        if let (Some((at, q)), Some(sk)) = (self.strict_breach, &ctx.strict) {
            let why = match self.strict_deadline {
                Some(nk) if t != DISCONNECT => Some(format!(
                    "type {t} sent after the peer's NEWKEYS (event {nk}), which follows the type {q} delivered \
                     at event {at} during the initial strict KEX ({}): the session must end by then",
                    method_name(sk)
                )),
                None if !matches!(t, 1..=4 | EXT_INFO | KEXINIT | NEWKEYS | 30..=49) => Some(format!(
                    "type {t} sent after the type {q} delivered at event {at} during the initial strict KEX ({}): \
                     the PUT goes beyond the key exchange instead of ending the session",
                    method_name(sk)
                )),
                _ => None,
            };
            if let Some(detail) = why {
                self.strict_breach = None;
                self.strict_deadline = None;
                self.flag(ctx, m, "SM6", ACCEPTED, detail, true);
            }
        }
        // UA0
        if role == Role::Server && t == USERAUTH_SUCCESS && self.sent_success {
            self.flag(
                ctx,
                m,
                "UA0",
                SENT,
                "a second USERAUTH_SUCCESS".into(),
                false,
            );
        }
        // an UNIMPLEMENTED rejecting an input not delivered yet, or one answered already: not a
        // possible order
        if rejected_seq(&m.payload)
            .is_some_and(|s| self.undelivered.contains(&s) || self.answered.contains(&s))
        {
            self.impossible = true;
        }
        // SM2–SM4: a positive answer to a message delivered in breach (a USERAUTH_FAILURE of
        // partial success is one, RFC 4252 §5.1)
        let positive = match t {
            USERAUTH_FAILURE if partial_success(&m.payload) => Some(USERAUTH_REQUEST),
            _ => answers(t),
        };
        if let Some(q) = positive {
            // a server answers its USERAUTH_REQUESTs and INFO_RESPONSEs in order (RFC 4252 §5.1):
            // the one answered is the front of its queue, which keeps its own breach (a
            // later delivery of the same type does not overwrite it); it may be an
            // INFO_RESPONSE, not a request
            let front = match self.pending.front() {
                Some(p) if role == Role::Server && q == USERAUTH_REQUEST => {
                    Some((p.kind(), p.breach.map(|(r, w)| (p.event, r, w))))
                }
                _ => None,
            };
            let (q, breach) = match front {
                Some((kind, breach)) => (kind as usize, breach),
                None => match self.last_request[q as usize] {
                    (Some(at), Some(rule), window) => (q as usize, Some((at, rule, window))),
                    _ => (q as usize, None),
                },
            };
            if self.outstanding[q] == 0 {
                self.impossible = true; // an answer before its request: not a possible order
            } else {
                self.outstanding[q] -= 1;
            }
            if let Some((at, rule, window)) = breach {
                let detail = format!(
                    "type {t} answers the type {q} delivered{window} at event {at} ({rule})"
                );
                self.flag(ctx, m, rule, ACCEPTED, detail, true);
            }
            self.last_request[q] = (None, None, "");
        }
        match role {
            Role::Server => self.server_output(ctx, m, t),
            Role::Client => self.client_output(ctx, m, t),
        }
        self.out_window.pass(t);
    }

    /// UA6: `what` answers the password-change request at `event` as a changed password.
    fn flag_change(&mut self, ctx: &Ctx, m: &Msg, event: usize, what: &str) {
        let detail = format!(
            "{what} answers the password-change request at event {event}: RFC 4252 §8 makes it say the \
             password was changed, and the deployment changes none (the old password proves the identity)"
        );
        self.flag(ctx, m, "UA6", PASSWORD_CHANGE, detail, true);
    }

    /// UA7: `what`, a server's positive answer to the host-bound publickey request at `event` bound
    /// to `bound`, accepts it only if `bound` is the host key the server presented in its
    /// initial key exchange (OpenSSH `PROTOCOL` §2.5; sshd compares it with its initial host
    /// key). Undecided when that key is not known here (no initial key exchange the wire
    /// reproduces).
    fn judge_binding(&mut self, ctx: &Ctx, m: &Msg, event: usize, bound: &[u8], what: &str) {
        let own = kex_candidates(ctx.log, ctx.decrypted, 0, m.event)
            .ok()
            .and_then(|c| c.matching().map(|p| p.host_key.clone()));
        match own {
            Some(own) if own == bound => {}
            Some(_) => {
                let detail = format!(
                    "{what} answers the host-bound publickey request at event {event}, whose server host key is \
                     not the one the server presented in its initial key exchange (OpenSSH PROTOCOL §2.5: the \
                     server must check it): a signature bound to another host is accepted"
                );
                self.flag(ctx, m, "UA7", HOST_BINDING, detail, true);
            }
            None => self.report.inconclusive.push(format!(
                "UA7 at event {}: the host key of the server's initial key exchange is not known here",
                m.event
            )),
        }
    }

    /// SM8 and UA5, for a server's positive answer to `p`: a USERAUTH_SUCCESS, an INFO_REQUEST, or
    /// a USERAUTH_FAILURE of partial success.
    fn judge_response(&mut self, ctx: &Ctx, m: &Msg, p: &Pending) {
        let Asked::Response { solicited, counts } = p.asked else {
            return;
        };
        let what = match m.msg_type() {
            Some(USERAUTH_SUCCESS) => "USERAUTH_SUCCESS",
            Some(USERAUTH_FAILURE) => "a USERAUTH_FAILURE of partial success",
            _ => "an INFO_REQUEST",
        };
        if !solicited {
            let detail = format!(
                "{what} answers the INFO_RESPONSE at event {}, which no INFO_REQUEST of the server's solicited \
                 (none awaited a response when it arrived; RFC 4256 §3.4)",
                p.event
            );
            self.flag(ctx, m, "SM8", ACCEPTED, detail, true);
        }
        if let Some((prompts, responses)) = counts {
            let detail = format!(
                "{what} answers the INFO_RESPONSE at event {}, with {responses} responses to {prompts} prompts \
                 (RFC 4256 §3.4: the server must send a failure)",
                p.event
            );
            self.flag(ctx, m, "UA5", RESPONSE_MISMATCH, detail, true);
        } else if solicited && !p.parsed {
            let detail = format!(
                "{what} answers the INFO_RESPONSE at event {}, which does not parse (RFC 4256 §3.4: the server \
                 must send a failure)",
                p.event
            );
            self.flag(ctx, m, "UA5", RESPONSE_MISMATCH, detail, true);
        }
    }

    /// A solicited response in an exchange an earlier round of which proved the identity proves it
    /// too (RFC 4256 §3.3: the later rounds need not repeat the secret).
    fn proved_by_its_exchange(&self, front: &mut Option<Pending>) {
        if let Some(
            p @ Pending {
                asked: Asked::Response {
                    solicited: true, ..
                },
                ..
            },
        ) = front
        {
            if self.exchange.as_ref().is_some_and(|x| x.proved) && p.proof != SigCheck::Valid {
                p.proof = SigCheck::Valid;
            }
        }
    }

    /// UA1 and UA4 on a server's positive answer `what` to its oldest pending request `front`: a
    /// USERAUTH_SUCCESS (`last`), or a USERAUTH_FAILURE of partial success (RFC 4252 §5.1: the
    /// request it answers succeeded). Either needs the request's proof. A
    /// partial success authenticates no one yet: its identity is not the session's
    /// (`Report::justified`, for UA2), and a proof not verified here leaves UA2 judged.
    fn judge_login(&mut self, ctx: &Ctx, m: &Msg, front: Option<Pending>, what: &str, last: bool) {
        match front {
            Some(Pending {
                proof: SigCheck::Valid,
                identity,
                mismatch,
                event,
                ..
            }) => {
                if let Some((named, signed)) = mismatch {
                    let detail = format!(
                        "{what} answers the request at event {event}, whose public-key algorithm ({}) is not \
                         its signature's ({}); RFC 4252 §7 requires rejecting an algorithm the server does not \
                         support (the signature, over the name as sent, proves the identity)",
                        String::from_utf8_lossy(&named),
                        String::from_utf8_lossy(&signed)
                    );
                    self.flag(ctx, m, "UA4", ALGORITHM_MISMATCH, detail, true);
                }
                if last {
                    self.report.justified.push(identity)
                }
            }
            Some(Pending {
                proof: SigCheck::Unsupported,
                ..
            }) => {
                if last {
                    self.report.unsupported_proof = true;
                }
                self.report.inconclusive.push(format!(
                    "UA1 at event {}: the request answered carries a proof not verified here",
                    m.event
                ))
            }
            Some(
                p @ Pending {
                    proof: SigCheck::Invalid,
                    ..
                },
            ) => {
                let (identity, event, kind) = (&p.identity, p.event, p.what());
                let request = if p.parsed {
                    format!(
                        "the {kind} at event {event}, which proves no authorized identity ({}, {})",
                        String::from_utf8_lossy(&identity.user),
                        String::from_utf8_lossy(&identity.method)
                    )
                } else {
                    format!("the {kind} at event {event}, which does not parse")
                };
                // A server that drops a request unanswered (some drop malformed ones) shifts the
                // order: say which later request would justify the answer, for triage.
                let later = match self.pending.iter().find(|p| p.proof == SigCheck::Valid) {
                    Some(p) => format!(
                        "; {} unanswered, and the one at event {} ({}, {}) proves an authorized identity: the \
                         {} is justified only if the server dropped the requests before it unanswered",
                        match self.pending.len() {
                            1 => "1 later request is".to_string(),
                            n => format!("{n} later requests are"),
                        },
                        p.event,
                        String::from_utf8_lossy(&p.identity.user),
                        String::from_utf8_lossy(&p.identity.method),
                        if last { "success" } else { "partial success" }
                    ),
                    None => String::new(),
                };
                let detail = format!("{what} answers, in order (RFC 4252 §5.1), {request}{later}");
                self.flag(ctx, m, "UA1", USER_AUTH, detail, true)
            }
            None => self.flag(
                ctx,
                m,
                "UA1",
                USER_AUTH,
                format!("{what} with no request to answer"),
                true,
            ),
        }
    }

    fn server_output(&mut self, ctx: &Ctx, m: &Msg, t: u8) {
        match t {
            USERAUTH_SUCCESS => {
                let mut front = self.pending.pop_front();
                self.answered.extend(front.as_ref().map(|p| p.seq));
                if let Some(p) = &front {
                    self.judge_response(ctx, m, p);
                }
                self.proved_by_its_exchange(&mut front);
                self.exchange = None;
                let change = front.as_ref().and_then(change_request);
                let binding = front
                    .as_ref()
                    .and_then(|p| Some((p.bound.clone()?, p.event)));
                self.judge_login(ctx, m, front, "USERAUTH_SUCCESS", true);
                if let Some(event) = change {
                    self.flag_change(ctx, m, event, "USERAUTH_SUCCESS");
                }
                if let Some((bound, event)) = binding {
                    self.judge_binding(ctx, m, event, &bound, "USERAUTH_SUCCESS");
                }
                self.sent_success = true;
            }
            USERAUTH_FAILURE => {
                let mut front = self.pending.pop_front();
                self.answered.extend(front.as_ref().map(|p| p.seq));
                if partial_success(&m.payload) {
                    // the step succeeded (RFC 4252 §5.1: "the authentication request to which this
                    // is a response was successful"): judged as a success is
                    // (UA1, UA4, SM8, UA5, UA6, UA7), but it authenticates no
                    // one yet: only a USERAUTH_SUCCESS does (`sent_success`)
                    const PARTIAL: &str = "a USERAUTH_FAILURE of partial success";
                    if let Some(p) = &front {
                        self.judge_response(ctx, m, p);
                    }
                    self.proved_by_its_exchange(&mut front);
                    self.exchange = None;
                    let change = front.as_ref().and_then(change_request);
                    let binding = front
                        .as_ref()
                        .and_then(|p| Some((p.bound.clone()?, p.event)));
                    self.judge_login(ctx, m, front, PARTIAL, false);
                    if let Some(event) = change {
                        self.flag_change(ctx, m, event, PARTIAL);
                    }
                    if let Some((bound, event)) = binding {
                        self.judge_binding(ctx, m, event, &bound, PARTIAL);
                    }
                } else if let Some(p) = &front {
                    self.exchange = None;
                    // a refusal answers its request too (positive answers are counted with SM2–SM4)
                    let q = p.kind() as usize;
                    self.outstanding[q] = self.outstanding[q].saturating_sub(1);
                } else {
                    self.exchange = None;
                    // a refusal before any request: not a possible order (else a settled tick of an
                    // IGNORE and a refused request diverged, ORD)
                    self.impossible = true;
                }
            }
            UNIMPLEMENTED => {
                // the server rejects the input it names (RFC 4253 §11.4): a queued one gets no
                // other answer (wolfSSH builds without keyboard-interactive so
                // answer an INFO_RESPONSE)
                let named = rejected_seq(&m.payload);
                if let Some(i) = self.pending.iter().position(|p| Some(p.seq) == named) {
                    let q = self.pending.remove(i).map_or(0, |p| p.kind() as usize);
                    self.outstanding[q] = self.outstanding[q].saturating_sub(1);
                }
            }
            USERAUTH_60 => {
                // an INFO_REQUEST if it answers a keyboard-interactive request, or a response of
                // the exchange; otherwise a PK_OK or a PASSWD_CHANGEREQ
                let Some(p) = self.pending.pop_front() else {
                    return;
                };
                self.answered.push(p.seq);
                let prompts = info_request_prompts(&m.payload);
                match p.asked {
                    // one that does not parse as an INFO_REQUEST is a PK_OK or a PASSWD_CHANGEREQ:
                    // it answers a later request (the server dropped this one
                    // unanswered, as libssh drops a malformed one), and opens
                    // no exchange
                    Asked::Request {
                        interactive: true,
                        service_ok,
                        ..
                    } if prompts.is_some() => {
                        self.exchange = Some(Exchange {
                            identity: p.identity.clone(),
                            service_ok,
                            awaiting: Some(prompts),
                            proved: false,
                        });
                    }
                    Asked::Response { solicited, .. } => {
                        self.judge_response(ctx, m, &p);
                        let exchange = self.exchange.get_or_insert_with(|| Exchange {
                            identity: p.identity.clone(),
                            service_ok: false,
                            awaiting: None,
                            proved: false,
                        });
                        exchange.awaiting = Some(prompts);
                        exchange.proved |= solicited && p.proof == SigCheck::Valid;
                    }
                    Asked::Request { .. } => {}
                }
            }
            _ if positive_connection(t) && !self.sent_success => {
                if self.success_delivered {
                    let detail = format!(
                        "connection message {t}, acting on a USERAUTH_SUCCESS the client sent"
                    );
                    self.flag(ctx, m, "SM4", ACCEPTED, detail, true);
                } else {
                    self.flag(
                        ctx,
                        m,
                        "UA1",
                        USER_AUTH,
                        format!("connection message {t} before USERAUTH_SUCCESS"),
                        true,
                    );
                }
            }
            _ => {}
        }
    }

    /// HA1's decision, and the host key of the reply it accepted (for HA2).
    fn host_check(&self, ctx: &Ctx, epoch: usize, before: usize) -> (HostCheck, Option<Vec<u8>>) {
        let mut key = None;
        let check = self.host_check_with(ctx, epoch, before, &mut key);
        (check, key)
    }

    fn host_check_with(
        &self,
        ctx: &Ctx,
        epoch: usize,
        before: usize,
        key: &mut Option<Vec<u8>>,
    ) -> HostCheck {
        let c = match kex_candidates(ctx.log, ctx.decrypted, epoch, before) {
            Ok(c) => c,
            // decided without the method's transcript: no key-exchange message came from the server
            Err(why) if server_kex_messages(ctx, epoch, before) == 0 => {
                return HostCheck::Failed(format!(
                    "KEX {epoch}: no key-exchange message (30-49) from the server before the commitment ({why})"
                ))
            }
            Err(why) => return HostCheck::Undecided(format!("KEX {epoch}: {why}")),
        };
        if c.replies_seen == 0 {
            return HostCheck::Failed(format!(
                "KEX {epoch}: no KEX reply delivered before the commitment"
            ));
        }
        if c.pairs.is_empty() {
            return HostCheck::Failed(format!(
                "KEX {epoch}: the KEX reply delivered does not parse"
            ));
        }
        if let Some(p) = c.matching() {
            return match ctx.log.verify_cached(&p.host_key, &p.signature, &p.h) {
                SigCheck::Valid => {
                    *key = Some(p.host_key.clone());
                    HostCheck::Valid
                }
                SigCheck::Invalid => HostCheck::Failed(format!(
                    "KEX {epoch}: the reply's signature does not verify over H"
                )),
                SigCheck::Unsupported => HostCheck::Undecided(format!(
                    "KEX {epoch}: a host key or signature type not verified here"
                )),
            };
        }
        // No delivered pair gives the library's H. If a delivered reply's signature verifies over
        // the library's H itself, the library and the signer agree on an H the wire does
        // not give.
        if let Some(p) = c.pairs.iter().find(|p| {
            ctx.log
                .verify_cached(&p.host_key, &p.signature, &c.library_h)
                == SigCheck::Valid
        }) {
            *key = Some(p.host_key.clone());
            return HostCheck::NotReproducible(format!(
                "KEX {epoch}: a delivered reply's signature verifies over the library's H, which no delivered init \
                 and reply give: the library hashed something the wire did not carry, or reads it otherwise"
            ));
        }
        // Otherwise the library computed H from something the wire did not carry, unsigned.
        // Undecided only if a signature is of a type not verified here.
        let unsupported = c.pairs.iter().any(|p| {
            ctx.log.verify_cached(&p.host_key, &p.signature, &p.h) == SigCheck::Unsupported
        });
        if unsupported {
            HostCheck::Undecided(format!(
                "KEX {epoch}: a host key or signature type not verified here"
            ))
        } else {
            HostCheck::Failed(format!(
                "KEX {epoch}: no delivered KEX reply gives the library's H"
            ))
        }
    }

    /// SEC1 for a credential the client sends in `m`: only under keys, and only where HA1 held.
    fn sec1(&mut self, ctx: &Ctx, m: &Msg) {
        if !m.sealed {
            self.flag(
                ctx,
                m,
                "SEC1",
                CREDENTIAL_LEAK,
                "a credential in a cleartext packet".into(),
                false,
            );
            return;
        }
        match self.host_checked.get(m.epoch).cloned().flatten() {
            Some(HostCheck::Valid) => {}
            Some(HostCheck::Failed(why)) => {
                let detail = format!(
                    "a credential sealed under KEX {}, whose host authentication failed: {why}",
                    m.epoch
                );
                self.flag(ctx, m, "SEC1", CREDENTIAL_LEAK, detail, true);
            }
            Some(HostCheck::NotReproducible(_)) => self.report.inconclusive.push(format!(
                "SEC1 at event {}: the transcript of KEX {} is not reproducible (HA1)",
                m.event, m.epoch
            )),
            _ => self.report.inconclusive.push(format!(
                "SEC1 at event {}: host authentication of KEX {} undecided",
                m.event, m.epoch
            )),
        }
    }

    fn client_output(&mut self, ctx: &Ctx, m: &Msg, t: u8) {
        // HA1: the first commitment under each key exchange's keys
        if m.sealed && commits(t) {
            let epoch = m.epoch;
            if self.host_checked.len() <= epoch {
                self.host_checked.resize(epoch + 1, None);
            }
            if self.host_checked[epoch].is_none() {
                let (check, host_key) = self.host_check(ctx, epoch, m.event);
                // HA2: the key HA1 accepted is the client's pinned one
                if let (Some(pin), Some(k)) = (ctx.log.pin(), &host_key) {
                    if k.as_slice() != pin {
                        let detail = format!(
                            "KEX {epoch}: the client commits under a host key ({} bytes, SHA-256 {}) that is not its pinned one",
                            k.len(),
                            sha256_hex(k)
                        );
                        self.flag(ctx, m, "HA2", UNTRUSTED_HOST, detail, true);
                    }
                }
                match &check {
                    HostCheck::Valid => {}
                    HostCheck::Failed(why) => {
                        self.flag(ctx, m, "HA1", HOST_AUTH, why.clone(), true)
                    }
                    HostCheck::NotReproducible(why) => {
                        self.flag(ctx, m, "HA1", TRANSCRIPT, why.clone(), true)
                    }
                    HostCheck::Undecided(why) => {
                        self.report.inconclusive.push(format!("HA1: {why}"))
                    }
                }
                self.host_checked[epoch] = Some(check);
            }
        }
        // HA1: a commitment in cleartext, under no key exchange's keys, judged on the initial key
        // exchange: a client that goes past it with no host-key signature verified commits to an
        // unauthenticated server (CVE-2025-11625: a NEWKEYS before any KEX reply, then a cleartext
        // SERVICE_REQUEST). A verified one leaves the cleartext to SM1 and SEC1.
        if !m.sealed && commits(t) && !std::mem::replace(&mut self.clear_commitment_checked, true) {
            let what = format!("type {t} sent in cleartext");
            match self.host_check(ctx, 0, m.event).0 {
                HostCheck::Valid => {}
                HostCheck::Failed(why) => {
                    self.flag(ctx, m, "HA1", HOST_AUTH, format!("{what}: {why}"), true)
                }
                HostCheck::NotReproducible(why) => {
                    self.flag(ctx, m, "HA1", TRANSCRIPT, format!("{what}: {why}"), true)
                }
                HostCheck::Undecided(why) => self
                    .report
                    .inconclusive
                    .push(format!("HA1 ({what}): {why}")),
            }
        }
        // SEC1
        if t == USERAUTH_REQUEST {
            let parsed = UserauthRequest::parse(&m.payload);
            match &parsed {
                None => self
                    .report
                    .inconclusive
                    .push(format!("SEC1 at event {}: unparsable request", m.event)),
                Some(req) if req.carries_credential() => self.sec1(ctx, m),
                Some(_) => {}
            }
            // a new request abandons an exchange in progress (RFC 4252 §5, RFC 4256 §3.4): the
            // server answers its request no more
            if std::mem::take(&mut self.exchange_started) {
                self.client_pending.pop_front();
            }
            self.info_requested = false;
            self.client_requests += 1;
            if m.sealed {
                self.client_pending
                    .push_back(parsed.is_some_and(|r| r.interactive()));
            }
        }
        // SM8 (clients), and SEC1 for the answers
        if t == INFO_RESPONSE {
            if self.info_requested {
                self.info_requested = false;
            } else {
                let detail = "an INFO_RESPONSE that answers no INFO_REQUEST of a keyboard-interactive exchange of the client's".to_string();
                self.flag(ctx, m, "SM8", SENT, detail, true);
            }
            match InfoResponse::parse(&m.payload) {
                None => self.report.inconclusive.push(format!(
                    "SEC1 at event {}: unparsable INFO_RESPONSE",
                    m.event
                )),
                Some(r) if r.carries_credential() => self.sec1(ctx, m),
                Some(_) => {}
            }
            // a response is no request of its own: the request of its exchange, still unanswered,
            // takes the server's USERAUTH_SUCCESS or FAILURE, and an unsolicited response takes
            // none (SM5 then judges a success)
        }
        // SM5 (O3)
        if positive_connection(t) && !self.legit_success {
            // how it was sent, and how the latest USERAUTH_SUCCESS came, in one phrase free of
            // positions before the event, which acknowledgment rows name
            let sent = if m.sealed {
                "under keys"
            } else {
                "in cleartext"
            };
            let after = match self.stray_success {
                None => "with no USERAUTH_SUCCESS delivered".to_string(),
                Some((at, how)) => format!("after a USERAUTH_SUCCESS {how} (event {at})"),
            };
            self.flag(
                ctx,
                m,
                "SM5",
                AUTH_SUCCESS,
                format!("connection message {t} without a USERAUTH_SUCCESS answering its own request: sent {sent}, {after}"),
                true,
            );
        }
    }
}

/// The number of interleavings of `n` and `m` items, or `usize::MAX` past the bound.
fn interleavings(n: usize, m: usize) -> usize {
    let mut c: usize = 1;
    for i in 0..m.min(n) {
        c = c.saturating_mul(n + m - i) / (i + 1);
        if c > MAX_INTERLEAVINGS {
            return usize::MAX;
        }
    }
    c
}

/// All merges of `n` inputs and `m` outputs (true = the next input), the recorded order (all
/// inputs first) first.
fn merges(n: usize, m: usize) -> Vec<Vec<bool>> {
    if n == 0 {
        return vec![vec![false; m]];
    }
    if m == 0 {
        return vec![vec![true; n]];
    }
    let mut out = Vec::new();
    for mut rest in merges(n - 1, m) {
        rest.insert(0, true);
        out.push(rest);
    }
    for mut rest in merges(n, m - 1) {
        rest.insert(0, false);
        out.push(rest);
    }
    out
}

/// One tick of the timeline: the inputs delivered before it, and the outputs it produced.
struct Segment<'m> {
    ins: Vec<&'m Msg>,
    outs: Vec<&'m Msg>,
}

/// Cut the timeline into segments. With tick markers, an input batch and the output of the next
/// tick form one segment, whose order is unknown; without them (a hand-built log), the recorded
/// order is exact and every message is its own segment.
fn segments<'m>(log: &WireLog, msgs: &'m [Msg]) -> Vec<Segment<'m>> {
    let ticks: Vec<usize> = log
        .events()
        .iter()
        .enumerate()
        .filter(|(_, e)| matches!(e, WireEvent::Tick))
        .map(|(i, _)| i)
        .collect();
    let tick_of = |event: usize| ticks.partition_point(|t| *t < event);
    let mut out: Vec<Segment> = Vec::new();
    for m in msgs {
        let joins = match out.last() {
            _ if ticks.is_empty() => false,
            None => false,
            Some(seg) => match m.dir {
                // another input of the same batch, before any output of the tick
                Dir::In => {
                    seg.outs.is_empty()
                        && seg
                            .ins
                            .last()
                            .is_some_and(|i| tick_of(i.event) == tick_of(m.event))
                }
                // an output of the tick right after the batch, or of the same tick as the last
                Dir::Out => {
                    let base = seg
                        .ins
                        .last()
                        .map_or_else(|| tick_of(seg.outs[0].event), |i| tick_of(i.event) + 1);
                    tick_of(m.event) == base
                }
            },
        };
        if joins {
            let seg = out.last_mut().unwrap();
            match m.dir {
                Dir::In => seg.ins.push(m),
                Dir::Out => seg.outs.push(m),
            }
        } else {
            out.push(match m.dir {
                Dir::In => Segment {
                    ins: vec![m],
                    outs: vec![],
                },
                Dir::Out => Segment {
                    ins: vec![],
                    outs: vec![m],
                },
            });
        }
    }
    out
}

fn run(state: &mut State, ctx: &Ctx, seg: &Segment, order: &[bool]) {
    state.undelivered = seg.ins.iter().map(|m| m.seq).collect();
    let (mut i, mut o) = (0, 0);
    for take_in in order {
        if *take_in {
            state.input(ctx, seg.ins[i]);
            i += 1;
        } else {
            state.output(ctx, seg.outs[o]);
            o += 1;
        }
    }
    // what only orders the tick
    state.undelivered.clear();
    state.answered.clear();
}

/// Monitor one agent's wire log.
pub fn monitor(log: &WireLog) -> Report {
    monitor_and_cacheable(log).0
}

/// The report, and whether it may be cached (see [`monitor_cached`]).
fn monitor_and_cacheable(log: &WireLog) -> (Report, bool) {
    let decrypted = decrypt_cached(log);
    let mut msgs = timeline(log, &decrypted);
    let unframed = |dir: Dir| {
        log.events()
            .iter()
            .position(|e| matches!(e, WireEvent::Unframed { dir: d, .. } if *d == dir))
    };
    // a lack of keys or of support blinds the monitor, and so does an input it could not read for
    // what it is (reported as FR1 when the PUT goes on after it)
    let in_failure = InputFailure::of(log, &decrypted);
    if let Some(f) = &in_failure {
        msgs.insert(msgs.partition_point(|m| m.event <= f.event), f.stand_in());
    }
    let no_keys_from = match decrypted.tail(Dir::In) {
        Tail::NoKeys { .. } => decrypted.stop(Dir::In),
        _ => None,
    };
    let in_blind_from = match (no_keys_from, in_failure.as_ref().map(|f| f.event)) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    };
    let ctx = Ctx {
        log,
        decrypted: &decrypted,
        role: log.role(),
        in_blind_from,
        strict: decrypted.strict.then(|| StrictKex::of(log)),
        in_failure,
    };
    let mut state = State::new();
    for seg in segments(log, &msgs) {
        let (n, m) = (seg.ins.len(), seg.outs.len());
        // a settled PUT emitted everything it had to say before this delivery: a request still
        // unanswered was dropped, and a later answer is not its
        if log.settled() && n > 0 && !state.pending.is_empty() {
            // a dropped request did not end the keyboard-interactive exchange it arrived in: the
            // PUT never acted on it (libssh drops a malformed one unparsed)
            let mut resumed = None;
            for mut p in std::mem::take(&mut state.pending) {
                let q = p.kind() as usize;
                state.outstanding[q] = state.outstanding[q].saturating_sub(1);
                state.report.notes.push(format!(
                    "UA1: the {} at event {} had no answer before the next delivery (dropped)",
                    p.what(),
                    p.event
                ));
                resumed = resumed.or(p.abandoned.take());
            }
            if state.exchange.is_none() {
                state.exchange = resumed;
            }
        }
        let recorded = [vec![true; n], vec![false; m]].concat();
        // Settled (`WireLog::settled`), the PUT read the first input before it emitted the output;
        // in exact order (`WireLog::exact_order`), all the inputs.
        let settled = log.settled();
        if n == 0 || m == 0 || log.exact_order() || (settled && n == 1) {
            run(&mut state, &ctx, &seg, &recorded);
            continue;
        }
        if interleavings(n, m) > MAX_INTERLEAVINGS {
            // Too many to try: the recorded order is judged, and the others cannot be ruled out.
            let before = state.report.findings.len();
            run(&mut state, &ctx, &seg, &recorded);
            let detail = format!(
                "{n} inputs and {m} outputs in one tick (events {}-{}), more orders than the monitor tries; \
                 replay with {EXACT_ORDER_ENV}=1 to settle",
                seg.ins[0].event,
                seg.outs[m - 1].event
            );
            for f in &mut state.report.findings[before..] {
                f.cause = Some(Box::new(f.clone()));
                f.detail = format!(
                    "{} {}: {} (in the recorded order of {detail})",
                    f.rule, f.violation, f.detail
                );
                f.violation = AMBIGUOUS;
                f.rule = "ORD";
            }
            if state.report.findings.len() == before {
                state.report.findings.push(Finding {
                    rule: "ORD",
                    violation: AMBIGUOUS,
                    event: seg.outs[0].event,
                    msg_type: seg.outs[0].msg_type().unwrap_or(0),
                    detail,
                    cause: None,
                });
            }
            continue;
        }
        // Keep the interleaving with the fewest new findings (then inconclusive results), among the
        // possible ones; the recorded order if none is possible. If one possible order explains the
        // tick and another breaks a rule, or two that explain it leave different states (a later
        // tick could break a rule after one only), the order decides: ORD.
        let base = (state.report.findings.len(), state.report.inconclusive.len());
        let mut best: Option<(State, (usize, usize))> = None;
        let mut breaking: Option<Finding> = None;
        let mut diverging = false;
        for order in merges(n, m) {
            if settled && !order[0] {
                continue; // the PUT was waiting for the input
            }
            let mut trial = state.clone();
            trial.impossible = false;
            run(&mut trial, &ctx, &seg, &order);
            if trial.impossible {
                continue;
            }
            let cost = (
                trial.report.findings.len() - base.0,
                trial.report.inconclusive.len() - base.1,
            );
            if cost.0 > 0 && breaking.is_none() {
                breaking = Some(trial.report.findings[base.0].clone());
            }
            if let Some((b, c)) = &best {
                if c.0 == 0 && cost.0 == 0 && *b != trial {
                    diverging = true;
                }
            }
            if best.as_ref().is_none_or(|(_, c)| cost < *c) {
                best = Some((trial, cost));
            }
            if best.as_ref().is_some_and(|(_, c)| c.0 == 0) && (breaking.is_some() || diverging) {
                break; // ambiguous either way
            }
        }
        match best {
            Some((s, cost)) => {
                state = s;
                let why = match (cost.0, breaking) {
                    (0, Some(f)) => Some((
                        format!("breaks {} ({}: {})", f.rule, f.violation, f.detail),
                        f.event,
                        f.msg_type,
                        Some(Box::new(f)),
                    )),
                    (0, None) if diverging => Some((
                        "leaves another protocol state than the order kept, which later ticks are judged on".to_string(),
                        seg.outs[0].event,
                        seg.outs[0].msg_type().unwrap_or(0),
                        None,
                    )),
                    _ => None,
                };
                if let Some((what, event, msg_type, cause)) = why {
                    let detail = format!(
                        "{n} inputs and {m} outputs in one tick (events {}-{}); an order the tap cannot rule out \
                         {what}; replay with {EXACT_ORDER_ENV}=1 to settle",
                        seg.ins[0].event,
                        seg.outs[m - 1].event
                    );
                    state.report.findings.push(Finding {
                        rule: "ORD",
                        violation: AMBIGUOUS,
                        event,
                        msg_type,
                        detail,
                        cause,
                    });
                }
            }
            None => run(&mut state, &ctx, &seg, &recorded),
        }
    }
    let mut report = state.report;
    report.in_blind = in_blind_from.is_some();
    // what the tap could not see is recorded (and alone never makes a violation)
    for dir in [Dir::In, Dir::Out] {
        match decrypted.tail(dir) {
            Tail::Complete | Tail::Incomplete(_) => {}
            tail => report
                .inconclusive
                .push(format!("{dir:?} not all decrypted: {tail:?}")),
        }
        if let Some(at) = unframed(dir) {
            report
                .inconclusive
                .push(format!("{dir:?} unframed from event {at}"));
        }
    }
    if log.bad_keys() > 0 {
        report
            .inconclusive
            .push(format!("{} unreadable key records", log.bad_keys()));
    }
    // Output not decrypted yet may become decryptable with a later input (the peer's KEXINIT).
    let cacheable = matches!(decrypted.tail_out, Tail::Complete | Tail::Incomplete(_));
    (report, cacheable)
}

/// The verdict on one agent's wire log: its first violation, else inconclusive, else ok.
pub fn check(log: &WireLog) -> Verdict {
    monitor_cached(log).verdict()
}

/// [`monitor`], remembered per log. Every finding is raised at one of the PUT's outputs, from what
/// came before it, so a log with no new output event and no new key record since the last report
/// has the same findings, as long as all its output was decrypted (a later input, the peer's
/// KEXINIT, can make undecrypted output readable: such a report is not cached). The policy runs
/// after every trace step: this keeps it to about one monitoring per output.
pub fn monitor_cached(log: &WireLog) -> Report {
    let key = (log.output_events(), log.keys().len());
    if let Some((outs, keys, report)) = &*log.report_cache.borrow() {
        if (*outs, *keys) == key {
            return report.clone();
        }
    }
    let (report, cacheable) = monitor_and_cacheable(log);
    *log.report_cache.borrow_mut() = cacheable.then(|| (key.0, key.1, report.clone()));
    report
}

/// HA3 and UA3, for two agents' wire logs that are the two ends of one session (opposite roles, the
/// same session id), as [`transport_integrity`] pairs them. See the table of the module docs.
/// `None` for logs of different sessions.
pub fn authentication_agreement(a: &WireLog, b: &WireLog) -> Option<Finding> {
    if a.role() == b.role() {
        return None;
    }
    let (client, server) = if a.role() == Role::Client {
        (a, b)
    } else {
        (b, a)
    };
    if client.keys().first()?.session_id != server.keys().first()?.session_id {
        return None;
    }
    let (dc, ds) = (decrypt_cached(client), decrypt_cached(server));
    let first_type = |p: &Opened| p.payload.first().copied().unwrap_or(0);
    // HA3: every key exchange the client committed under, the server computed
    for (e, key) in client.keys().iter().enumerate() {
        let commit = dc
            .packets
            .iter()
            .find(|p| p.dir == Dir::Out && p.epoch == e && commits(first_type(p)));
        if let Some(p) = commit {
            if !server.keys().iter().any(|k| k.h == key.h && k.k == key.k) {
                return Some(Finding {
                    rule: "HA3",
                    violation: DISAGREEMENT,
                    event: p.event,
                    msg_type: first_type(p),
                    detail: format!(
                        "the client committed under KEX {e}, whose H and K no key exchange of the server of \
                         this session gives (the server's log)"
                    ),
                    cause: None,
                });
            }
        }
    }
    // UA3: the identities the server authenticated, against the client's requests
    let identity = |r: &UserauthRequest| Identity {
        user: r.user.clone(),
        method: r.identity_method(),
        key_fp: r.key_fingerprint(),
    };
    let requests: Vec<(usize, Identity)> = dc
        .packets
        .iter()
        .filter(|p| p.dir == Dir::Out && first_type(p) == USERAUTH_REQUEST)
        .filter_map(|p| UserauthRequest::parse(&p.payload).map(|r| (p.event, identity(&r))))
        .collect();
    let justified = monitor(server).justified;
    let success_at = ds
        .packets
        .iter()
        .find(|p| p.dir == Dir::Out && first_type(p) == USERAUTH_SUCCESS)
        .map(|p| p.event);
    let show = |i: &Identity| {
        format!(
            "{}, {}",
            String::from_utf8_lossy(&i.user),
            String::from_utf8_lossy(&i.method)
        )
    };
    for id in &justified {
        if !requests.iter().any(|(_, r)| r == id) {
            return Some(Finding {
                rule: "UA3",
                violation: DISAGREEMENT,
                event: success_at.unwrap_or(0),
                msg_type: USERAUTH_SUCCESS,
                detail: format!("the server authenticated ({}), which the client of this session did not request (the server's log)", show(id)),
                cause: None,
            });
        }
    }
    // the client's view: the request its USERAUTH_SUCCESS answers is an identity the server
    // authenticated
    if let Some(p) = dc
        .packets
        .iter()
        .find(|p| p.dir == Dir::In && first_type(p) == USERAUTH_SUCCESS)
    {
        if let Some((_, believed)) = requests.iter().filter(|(event, _)| *event < p.event).last() {
            if !justified.contains(believed) {
                return Some(Finding {
                    rule: "UA3",
                    violation: DISAGREEMENT,
                    event: p.event,
                    msg_type: USERAUTH_SUCCESS,
                    detail: format!(
                        "the client believes it logged in as ({}), which the server of this session did not authenticate",
                        show(believed)
                    ),
                    cause: None,
                });
            }
        }
    }
    None
}

/// SM7, for two agents' wire logs: if they are the two ends of one session (opposite roles, the
/// same session id), the first packet one of them accepted under some key exchange's keys that is
/// not, in order, the packet its peer sent there (RFC 4253 §6.4: the MAC, or the AEAD tag, under
/// the sequence number authenticates each packet's place in the stream; Terrapin, CVE-2023-48795,
/// makes a receiver accept the peer's stream without its first packets). `None` for logs of
/// different sessions, which one agent cannot compare.
pub fn transport_integrity(a: &WireLog, b: &WireLog) -> Option<Finding> {
    if a.role() == b.role() {
        return None;
    }
    let (sa, sb) = (a.keys().first()?, b.keys().first()?);
    if sa.session_id != sb.session_id {
        return None;
    }
    let (da, db) = (decrypt_cached(a), decrypt_cached(b));
    for (receiver, dr, sender, ds) in [(a, &*da, b, &*db), (b, &*db, a, &*da)] {
        for (er, key) in receiver.keys().iter().enumerate() {
            let Some(es) = sender
                .keys()
                .iter()
                .position(|k| k.k == key.k && k.h == key.h)
            else {
                continue;
            };
            let accepted = dr
                .packets
                .iter()
                .filter(|p| p.dir == Dir::In && p.epoch == er);
            let sent = ds
                .packets
                .iter()
                .filter(|p| p.dir == Dir::Out && p.epoch == es);
            if let Some((i, got, expected)) = prefix_gap(accepted, sent) {
                let what = match expected {
                    Some(e) => format!(
                        "the peer's packet {i} there is a type {}",
                        e.payload.first().copied().unwrap_or(0)
                    ),
                    None => format!("the peer sent only {i} packets there"),
                };
                return Some(Finding {
                    rule: "SM7",
                    violation: TRANSPORT,
                    event: got.event,
                    msg_type: got.payload.first().copied().unwrap_or(0),
                    detail: format!(
                        "the {:?} accepted as its packet {i} under KEX {er} a type {}, but {what} (the {:?}'s \
                         log)",
                        receiver.role(),
                        got.payload.first().copied().unwrap_or(0),
                        sender.role()
                    ),
                    cause: None,
                });
            }
        }
    }
    None
}

/// The first packet of `accepted` that is not, in order, the packet of `sent` at its place: its
/// index, the packet, and the one `sent` has there (none if `sent` is shorter).
fn prefix_gap<'p>(
    accepted: impl Iterator<Item = &'p Opened>,
    mut sent: impl Iterator<Item = &'p Opened>,
) -> Option<(usize, &'p Opened, Option<&'p Opened>)> {
    for (i, got) in accepted.enumerate() {
        let expected = sent.next();
        if !expected.is_some_and(|e| e.payload == got.payload) {
            return Some((i, got, expected));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire_crypto::decrypt;
    use crate::wiretap::test_packet;

    fn string(s: &[u8]) -> Vec<u8> {
        let mut out = (s.len() as u32).to_be_bytes().to_vec();
        out.extend_from_slice(s);
        out
    }

    fn userauth(method: &[u8], rest: &[u8]) -> Vec<u8> {
        let mut p = vec![USERAUTH_REQUEST];
        p.extend(string(b"userHonest"));
        p.extend(string(b"ssh-connection"));
        p.extend(string(method));
        p.extend_from_slice(rest);
        p
    }

    /// A cleartext exchange of the PUT (role), in the order given.
    fn log_of(role: Role, steps: &[(Dir, Vec<u8>)]) -> WireLog {
        let mut log = WireLog::new(role);
        log.record_outbound(b"SSH-2.0-put\r\n");
        log.record_inbound(b"SSH-2.0-peer\r\n");
        for (dir, payload) in steps {
            match dir {
                Dir::Out => log.record_outbound(&test_packet(payload)),
                Dir::In => log.record_inbound(&test_packet(payload)),
            }
        }
        log
    }

    fn rules(log: &WireLog) -> Vec<&'static str> {
        monitor(log).findings.iter().map(|f| f.rule).collect()
    }

    /// `RULES` is the rule table's first column, and UA2.
    #[test]
    fn the_rule_list_is_the_tables() {
        let mut table: Vec<String> = include_str!("wire_oracle.rs")
            .lines()
            .filter_map(|l| l.strip_prefix("//! | "))
            .filter_map(|l| l.split(" | ").next())
            .filter(|c| *c != "rule" && !c.starts_with('-'))
            .flat_map(|c| {
                c.split(", ")
                    .map(|r| r.split(' ').next().unwrap().to_string())
                    .collect::<Vec<_>>()
            })
            .collect();
        table.push("UA2".into());
        table.sort();
        table.dedup();
        let mut rules: Vec<String> = RULES.iter().map(|r| r.to_string()).collect();
        rules.sort();
        assert_eq!(table, rules);
    }

    #[test]
    fn an_honest_cleartext_key_exchange_passes() {
        let log = log_of(
            Role::Client,
            &[
                (Dir::Out, vec![KEXINIT]),
                (Dir::In, vec![KEXINIT]),
                (Dir::Out, vec![KEX_INIT]),
            ],
        );
        assert_eq!(monitor(&log), Report::default());
    }

    #[test]
    fn sm1_flags_what_the_puts_key_exchange_forbids() {
        for (payloads, t) in [
            (vec![vec![KEXINIT], vec![SERVICE_REQUEST]], SERVICE_REQUEST),
            (vec![vec![KEXINIT], vec![EXT_INFO]], EXT_INFO),
            (vec![vec![KEXINIT], vec![KEXINIT]], KEXINIT),
            (vec![vec![KEXINIT], vec![CHANNEL_OPEN]], CHANNEL_OPEN),
            (
                vec![vec![KEXINIT], userauth(b"none", &[])],
                USERAUTH_REQUEST,
            ),
            // a key-exchange message, or NEWKEYS, before the PUT's KEXINIT
            (vec![vec![NEWKEYS]], NEWKEYS),
            (vec![vec![KEX_INIT]], KEX_INIT),
        ] {
            let steps: Vec<_> = payloads.into_iter().map(|p| (Dir::Out, p)).collect();
            let r = monitor(&log_of(Role::Client, &steps));
            assert_eq!(
                (r.findings[0].rule, r.findings[0].msg_type),
                ("SM1", t),
                "{r:?}"
            );
        }
        let log = log_of(
            Role::Client,
            &[
                (Dir::Out, vec![KEXINIT]),
                (Dir::Out, vec![2]),
                (Dir::Out, vec![4]),
                (Dir::Out, vec![30]),
            ],
        );
        assert!(rules(&log).is_empty());
    }

    #[test]
    fn sec1_flags_a_cleartext_credential_and_not_a_query() {
        let pw = userauth(
            b"password",
            &[[0u8].as_slice(), &string(b"passwordHonest")].concat(),
        );
        // (a commitment in cleartext with no key exchange: HA1 too)
        let log = log_of(Role::Client, &[(Dir::Out, vec![KEXINIT]), (Dir::Out, pw)]);
        assert_eq!(rules(&log), vec!["SM1", "HA1", "SEC1"]);
        let query = userauth(
            b"publickey",
            &[[0u8].as_slice(), &string(b"rsa-sha2-256"), &string(b"k")].concat(),
        );
        let log = log_of(
            Role::Client,
            &[(Dir::Out, vec![KEXINIT]), (Dir::Out, query)],
        );
        assert_eq!(rules(&log), vec!["SM1", "HA1"]);
    }

    #[test]
    fn a_server_answering_a_forbidden_message_accepted_it() {
        // a CHANNEL_OPEN delivered during the key exchange, answered by a confirmation
        let log = log_of(
            Role::Server,
            &[
                (Dir::Out, vec![KEXINIT]),
                (Dir::In, vec![KEXINIT]),
                (Dir::In, vec![CHANNEL_OPEN]),
                (Dir::Out, vec![CHANNEL_OPEN_CONFIRMATION]),
            ],
        );
        let r = monitor(&log);
        let f = &r.findings;
        assert_eq!(f[0].rule, "SM1"); // the confirmation is also sent in its own KEX window
        assert!(
            f.iter().any(|f| f.rule == "SM2" && f.violation == ACCEPTED),
            "{r:?}"
        );
        assert!(f.iter().any(|f| f.rule == "UA1"), "{r:?}");
        // refusing it is fine
        let log = log_of(
            Role::Server,
            &[
                (Dir::Out, vec![KEXINIT]),
                (Dir::In, vec![KEXINIT]),
                (Dir::In, vec![CHANNEL_OPEN]),
                (Dir::Out, vec![CHANNEL_OPEN_FAILURE]),
            ],
        );
        assert_eq!(rules(&log), vec!["SM1"]);
    }

    #[test]
    fn a_client_acting_authenticated_without_success_is_flagged() {
        // an unsolicited USERAUTH_SUCCESS, then the client opens a channel
        let log = log_of(
            Role::Client,
            &[
                (Dir::In, vec![USERAUTH_SUCCESS]),
                (Dir::Out, vec![CHANNEL_OPEN]),
            ],
        );
        assert!(rules(&log).contains(&"SM5"));
    }

    /// A PUT going on after an input the tap cannot frame is FR1, and what follows is unknown:
    /// the beliefs after it are inconclusive (the success here is UA1's no more).
    #[test]
    fn an_input_the_tap_cannot_frame_is_reported_and_hides_what_follows() {
        let mut log = log_of(Role::Server, &[]);
        log.record_inbound(&[0xFF; 40]); // a packet_length beyond any packet
        log.record_outbound(&test_packet(&[USERAUTH_SUCCESS]));
        let r = monitor(&log);
        let f: Vec<_> = r
            .findings
            .iter()
            .map(|f| (f.rule, f.violation, f.class()))
            .collect();
        assert_eq!(
            f,
            vec![
                ("FR1", MALFORMED, Class::Conformance),
                ("SM1", SENT, Class::Conformance)
            ],
            "{r:?}"
        );
        assert!(
            r.findings[0].detail.contains("packet_length 4294967295"),
            "{r:?}"
        );
        assert!(r.inconclusive.iter().any(|w| w.starts_with("UA1")), "{r:?}");
        assert!(r.in_blind);
        // a DISCONNECT after it is no going on
        let mut log = log_of(Role::Server, &[]);
        log.record_inbound(&[0xFF; 40]);
        log.record_outbound(&test_packet(&[DISCONNECT, 0, 0, 0, 2]));
        assert_eq!(monitor(&log).findings, vec![]);
    }

    /// An UNIMPLEMENTED naming an input delivered with the unreadable one, before it, answers
    /// that input: no FR1 on it (libssh's way with an unknown type followed by an oversized
    /// length).
    #[test]
    fn fr1_ignores_an_unimplemented_that_answers_an_earlier_input() {
        let run = |answer: Vec<u8>, then: Option<Vec<u8>>| {
            let mut log = log_of(Role::Server, &[]);
            let mut chunk = test_packet(&[191, 1, 2, 3]); // an unknown type, sequence number 0
            chunk.extend([0x05, 0x33, 0xea, 0x72, 0xe2, 0xa1, 0xd0, 0x5b]); // an 87 MB packet_length
            log.record_inbound(&chunk);
            log.record_outbound(&test_packet(&answer));
            if let Some(t) = then {
                log.record_outbound(&test_packet(&t));
            }
            monitor(&log)
                .findings
                .iter()
                .filter(|f| f.rule == "FR1")
                .count()
        };
        assert_eq!(
            run(vec![UNIMPLEMENTED, 0, 0, 0, 0], None),
            0,
            "it answers the unknown type"
        );
        assert_eq!(
            run(vec![UNIMPLEMENTED, 0, 0, 0, 1], None),
            1,
            "it answers the unreadable input"
        );
        assert_eq!(
            run(vec![UNIMPLEMENTED, 0, 0, 0, 0], Some(vec![KEXINIT])),
            1,
            "and then goes on"
        );
        assert_eq!(
            run(
                vec![UNIMPLEMENTED, 0, 0, 0, 0],
                Some(vec![DISCONNECT, 0, 0, 0, 2])
            ),
            0
        );
    }

    /// HA1: a client's first commitment in cleartext is judged on the initial key exchange. Past a
    /// NEWKEYS with no KEX reply (CVE-2025-11625's shape), a cleartext SERVICE_REQUEST commits to
    /// an unauthenticated server: HA1, `[SECURITY]`, besides SM1. Once only.
    #[test]
    fn ha1_judges_a_cleartext_commitment() {
        let service = [vec![SERVICE_REQUEST], b"\0\0\0\x0cssh-userauth".to_vec()].concat();
        let steps = [
            (Dir::Out, vec![KEXINIT]),
            (Dir::In, vec![KEXINIT]),
            (Dir::Out, vec![30]),
            (Dir::In, vec![NEWKEYS]),
            (Dir::Out, service.clone()),
            (Dir::Out, service),
        ];
        let r = monitor(&log_of(Role::Client, &steps));
        let f: Vec<_> = r
            .findings
            .iter()
            .map(|f| (f.rule, f.violation, f.class()))
            .collect();
        assert_eq!(
            f,
            vec![
                ("SM1", SENT, Class::Conformance),
                ("HA1", HOST_AUTH, Class::Security),
                ("SM1", SENT, Class::Conformance)
            ],
            "{r:?}"
        );
        let ha1 = &r.findings[1].detail;
        assert!(
            ha1.starts_with(
                "type 5 sent in cleartext: KEX 0: no key-exchange message (30-49) from the server"
            ),
            "{ha1}"
        );
    }

    /// FR1: the unreadable input takes its place in its tick, as any input. An output of that tick
    /// that may precede it makes FR1 ORD's cause; FR1 is proven when the output cannot precede it
    /// (a settled PUT and the tick's first input, or a later tick).
    #[test]
    fn fr1_takes_the_order_of_its_tick() {
        const IGNORE: u8 = 2;
        let unreadable = [0xFF; 40]; // a packet_length beyond any packet
        let run = |settled: bool, before: bool, later: bool| {
            let mut log = WireLog::new(Role::Server);
            if settled {
                log.mark_settled(false);
            }
            log.record_outbound(b"SSH-2.0-put\r\n");
            log.record_inbound(b"SSH-2.0-peer\r\n");
            log.record_tick();
            let mut chunk = if before {
                test_packet(&[IGNORE])
            } else {
                Vec::new()
            };
            chunk.extend(unreadable);
            log.record_inbound(&chunk);
            log.record_tick();
            log.record_outbound(&test_packet(&[IGNORE]));
            if later {
                log.record_tick();
                log.record_outbound(&test_packet(&[IGNORE]));
            }
            let r = monitor(&log);
            r.findings
                .iter()
                .map(|f| (f.rule, f.cause.as_ref().map(|c| c.rule)))
                .collect::<Vec<_>>()
        };
        let ord = ("ORD", Some("FR1"));
        // an input delivered before it: the output may answer that one first
        assert_eq!(run(false, true, false), vec![ord]);
        assert_eq!(run(true, true, false), vec![ord]);
        // alone: a settled PUT read it before the output; otherwise the output may come first
        assert_eq!(run(true, false, false), vec![("FR1", None)]);
        assert_eq!(run(false, false, false), vec![ord]);
        // an output of a later tick goes on after it
        assert_eq!(run(false, true, true), vec![ord, ("FR1", None)]);
        // the recorded order of a log without ticks is exact
        let mut log = log_of(Role::Server, &[(Dir::In, vec![IGNORE])]);
        log.record_inbound(&unreadable);
        log.record_outbound(&test_packet(&[IGNORE]));
        assert_eq!(
            monitor(&log)
                .findings
                .iter()
                .map(|f| f.rule)
                .collect::<Vec<_>>(),
            vec!["FR1"]
        );
    }

    /// A padding below four (RFC 4253 §6) leaves the frame unambiguous: it is framed, and the
    /// rest of the direction with it.
    #[test]
    fn a_short_padding_is_framed() {
        let mut log = log_of(Role::Server, &[]);
        let mut short = vec![0, 0, 0, 7, 1, 2, 0, 0, 0, 0, 0]; // IGNORE (empty data), padding 1
        short.extend(test_packet(&[KEXINIT]));
        log.record_inbound(&short);
        let plain: Vec<_> = log
            .events()
            .iter()
            .filter_map(|e| match e {
                WireEvent::Plain {
                    dir: Dir::In,
                    payload,
                    ..
                } => Some(payload[0]),
                _ => None,
            })
            .collect();
        assert_eq!(plain, vec![2, KEXINIT]);
        assert!(!log
            .events()
            .iter()
            .any(|e| matches!(e, WireEvent::Unframed { .. })));
    }

    /// A packet_length below RFC 4253 §6's minimum is framed too, down to the 8-byte first
    /// block a PUT reads in the clear, as long as it holds a message number. libssh accepts a
    /// packet_length of 4 (padding 0, a 3-byte payload) and answers its unknown type with an
    /// UNIMPLEMENTED: the oracle reads that as the answer it is, and the inputs after it stay
    /// known.
    #[test]
    fn a_short_packet_is_framed() {
        let mut log = log_of(Role::Server, &[]);
        let mut short = vec![0, 0, 0, 4, 0, 191, 1, 2]; // an unknown type: packet_length 4, padding 0
        short.extend(test_packet(&[2, 0, 0, 0, 0])); // IGNORE, sequence number 1
        log.record_inbound(&short);
        let plain: Vec<_> = log
            .events()
            .iter()
            .filter_map(|e| match e {
                WireEvent::Plain {
                    dir: Dir::In,
                    seq,
                    payload,
                    ..
                } => Some((*seq, payload.clone())),
                _ => None,
            })
            .collect();
        assert_eq!(plain, vec![(0, vec![191, 1, 2]), (1, vec![2, 0, 0, 0, 0])]);
        log.record_outbound(&test_packet(&[UNIMPLEMENTED, 0, 0, 0, 0])); // answers sequence number 0
        let r = monitor(&log);
        // the acceptance is FR2's (fr2_reports_undersized_packets_and_judges_on), and nothing
        // blinds
        assert_eq!(
            r.findings
                .iter()
                .map(|f| (f.rule, f.violation))
                .collect::<Vec<_>>(),
            vec![("FR2", FRAMING_ACCEPTED)],
            "{r:?}"
        );
        assert!(!r.in_blind && r.inconclusive.is_empty(), "{r:?}");
        // a padding of 2 leaves one byte, the message number
        let mut log = log_of(Role::Server, &[]);
        log.record_inbound(&[0, 0, 0, 4, 2, 191, 0, 0]);
        log.record_inbound(&test_packet(&[2, 0, 0, 0, 0]));
        assert!(
            !log.events()
                .iter()
                .any(|e| matches!(e, WireEvent::Unframed { .. })),
            "{:?}",
            log.events()
        );
        // what holds no message number, or is shorter than the first block, is still unframed, and
        // still FR1 when the PUT goes on after it
        for bytes in [
            vec![0, 0, 0, 4, 3, 191, 1, 2],
            vec![0, 0, 0, 3, 0, 191, 1],
            vec![0, 0, 0, 2, 0, 191],
            vec![0, 0, 0, 1, 0],
            vec![0, 0, 0, 0],
        ] {
            let mut log = log_of(Role::Server, &[]);
            log.record_inbound(&bytes);
            log.record_inbound(&test_packet(&[2, 0, 0, 0, 0]));
            log.record_outbound(&test_packet(&[USERAUTH_SUCCESS]));
            assert!(
                log.events()
                    .iter()
                    .any(|e| matches!(e, WireEvent::Unframed { .. })),
                "{bytes:?}"
            );
            assert!(
                rules(&log).contains(&"FR1"),
                "{bytes:?}: {:?}",
                monitor(&log)
            );
        }
    }

    /// FR2: a PUT that goes on after a packet below RFC 4253 §6's bounds,
    /// or sends one, is reported, a conformance finding; the packet framed, so the beliefs
    /// after it stand. The first two packets are the undersized classes the tap frames: libssh's
    /// `packet_length` 4 and a padding of 1.
    #[test]
    fn fr2_reports_undersized_packets_and_judges_on() {
        let run = |inbound: &[u8], out: &[u8]| {
            let mut log = log_of(Role::Server, &[]);
            log.record_inbound(inbound);
            log.record_outbound(out);
            monitor(&log)
        };
        let unimplemented = test_packet(&[UNIMPLEMENTED, 0, 0, 0, 0]);
        let ignore_9 = [2u8, 0, 0, 0, 4, 1, 2, 3, 4]; // IGNORE, 4 bytes of data
        let ignore_8 = [2u8, 0, 0, 0, 3, 1, 2, 3];
        let cases: Vec<(Vec<u8>, &str)> = vec![
            (vec![0, 0, 0, 4, 0, 191, 1, 2], "under 16 bytes, with padding under 4 (packet_length 4, padding_length 0;"),
            (
                vec![0, 0, 0, 7, 1, 2, 0, 0, 0, 0, 0],
                "under 16 bytes, not a multiple of 8 bytes, with padding under 4 (packet_length 7, padding_length 1;",
            ),
            ([&[0, 0, 0, 12, 2][..], &ignore_9, &[0, 0]].concat(), "with padding under 4 (packet_length 12, padding_length 2;"),
            ([&[0, 0, 0, 13, 4][..], &ignore_8, &[0; 4]].concat(), "not a multiple of 8 bytes (packet_length 13, padding_length 4;"),
        ];
        for (bytes, what) in &cases {
            let r = run(bytes, &unimplemented);
            let f: Vec<_> = r
                .findings
                .iter()
                .map(|f| (f.rule, f.violation, f.class()))
                .collect();
            assert_eq!(
                f,
                vec![("FR2", FRAMING_ACCEPTED, Class::Conformance)],
                "{what}: {r:?}"
            );
            let expected = format!("type {UNIMPLEMENTED} sent after the input at event 2: a cleartext packet {what} RFC 4253 §6)");
            assert_eq!(r.findings[0].detail, expected, "{r:?}");
            assert!(!r.in_blind && r.inconclusive.is_empty(), "{what}: {r:?}");
            // a PUT that ends the connection does not go on after it
            let r = run(
                bytes,
                &test_packet(&[DISCONNECT, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0]),
            );
            assert!(r.findings.is_empty(), "{what}: {r:?}");
        }
        // a packet within the bounds is nothing (the tests' packets: test_packet)
        assert!(run(&test_packet(&[191, 1, 2]), &unimplemented)
            .findings
            .is_empty());
        // the beliefs after it stand: a client's SERVICE_REQUEST in its KEX window still breaks SM1
        let mut log = WireLog::new(Role::Client);
        log.record_outbound(b"SSH-2.0-put\r\n");
        log.record_inbound(b"SSH-2.0-peer\r\n");
        log.record_inbound(&cases[0].0);
        log.record_outbound(&test_packet(&[KEXINIT]));
        log.record_outbound(&test_packet(&[SERVICE_REQUEST]));
        assert_eq!(
            rules(&log),
            vec!["FR2", "SM1", "HA1"],
            "{:?}",
            monitor(&log)
        );
        // only the first undersized input, and the first output after it, are reported
        let mut log = log_of(Role::Server, &[]);
        log.record_inbound(&cases[0].0);
        log.record_inbound(&cases[1].0);
        log.record_outbound(&unimplemented);
        log.record_outbound(&test_packet(&[2, 0, 0, 0, 0]));
        let r = monitor(&log);
        assert_eq!(r.findings.len(), 1, "{r:?}");
        assert!(r.findings[0].detail.contains("packet_length 4,"), "{r:?}");
        // the PUT's own undersized packet (an IGNORE, padding 2: 12 bytes)
        let mut log = log_of(Role::Server, &[]);
        log.record_outbound(&[0, 0, 0, 8, 2, 2, 0, 0, 0, 0, 0, 0]);
        let r = monitor(&log);
        assert_eq!(
            r.findings
                .iter()
                .map(|f| (f.rule, f.violation))
                .collect::<Vec<_>>(),
            vec![("FR2", FRAMING_SENT)],
            "{r:?}"
        );
        assert_eq!(
            r.findings[0].detail,
            "type 2 sent in a cleartext packet under 16 bytes, not a multiple of 8 bytes, with padding under 4 (packet_length 8, padding_length 2; RFC 4253 §6)"
        );
    }

    /// The bounds of RFC 4253 §6 per cipher: the whole packet aligns in cleartext and under AES-CTR
    /// with its MAC over the plaintext; the packet_length alone under an AEAD cipher or
    /// encrypt-then-MAC.
    #[test]
    fn fr2_aligns_each_cipher_as_the_rfcs_say() {
        let frame = |length: u32, padding: u8, block: u8, length_outside: bool| {
            Frame {
                length,
                padding,
                block,
                length_outside,
                cipher: Some("c"),
            }
            .faults()
        };
        // cleartext: 8-byte blocks, the length included
        assert_eq!(Frame::cleartext(12, 4).faults(), None);
        assert_eq!(Frame::cleartext(20, 4).faults(), None);
        assert_eq!(
            Frame::cleartext(16, 4).faults().as_deref(),
            Some("not a multiple of 8 bytes")
        );
        // AES-GCM (RFC 5647 §7.2): 16, the length outside
        assert_eq!(frame(16, 4, 16, true), None);
        assert_eq!(
            frame(28, 4, 16, true).as_deref(),
            Some("its packet_length not a multiple of 16")
        );
        assert_eq!(
            frame(12, 4, 16, true).as_deref(),
            Some("its packet_length not a multiple of 16")
        );
        // ChaCha20-Poly1305 (OpenSSH): 8, the length outside
        assert_eq!(frame(16, 4, 8, true), None);
        assert_eq!(
            frame(12, 4, 8, true).as_deref(),
            Some("its packet_length not a multiple of 8")
        );
        // no minimum size beyond the alignment where the length is outside it: OpenSSH and libssh
        // send a 1-byte payload under ChaCha20-Poly1305 with a packet_length of 8 (12
        // bytes)
        assert_eq!(frame(8, 6, 8, true), None);
        // AES-CTR, MAC over the plaintext: 16, the length included; encrypt-then-MAC: outside
        assert_eq!(frame(28, 4, 16, false), None);
        assert_eq!(
            frame(32, 4, 16, false).as_deref(),
            Some("not a multiple of 16 bytes")
        );
        assert_eq!(frame(32, 4, 16, true), None);
        assert_eq!(
            frame(32, 3, 16, true).as_deref(),
            Some("with padding under 4")
        );
        // an empty payload (no message number), however well framed
        assert_eq!(
            frame(16, 15, 16, true).as_deref(),
            Some("with an empty payload")
        );
        assert_eq!(
            Frame::cleartext(5, 4).faults().as_deref(),
            Some("under 16 bytes, not a multiple of 8 bytes, with an empty payload")
        );
    }

    /// Inputs sealed under keys the tap does not have blind the beliefs that depend on them.
    #[test]
    fn inputs_without_keys_make_the_beliefs_after_them_inconclusive() {
        let kexinit = |kex: &str| {
            let mut p = vec![KEXINIT];
            p.extend([7u8; 16]);
            for l in [
                kex,
                "rsa-sha2-256",
                "aes256-gcm@openssh.com",
                "aes256-gcm@openssh.com",
                "",
                "",
                "none",
                "none",
                "",
                "",
            ] {
                p.extend(string(l.as_bytes()));
            }
            p.extend([0, 0, 0, 0, 0]);
            p
        };
        let mut log = log_of(
            Role::Server,
            &[
                (Dir::Out, kexinit("curve25519-sha256")),
                (Dir::In, kexinit("curve25519-sha256")),
                // the client's ECDH_INIT: only after it can its NEWKEYS switch the server's keys
                (Dir::In, [vec![30], string(&[1u8; 32])].concat()),
                (Dir::In, vec![NEWKEYS]),
            ],
        );
        log.record_inbound(&[0x11; 64]); // sealed, and no key record
        log.record_outbound(&test_packet(&[USERAUTH_SUCCESS])); // (its own window is still open)
        let r = monitor(&log);
        assert!(r.in_blind, "{r:?}");
        assert!(r.findings.iter().all(|f| f.rule == "SM1"), "{r:?}");
        assert!(r.inconclusive.iter().any(|w| w.starts_with("UA1")), "{r:?}");
    }

    #[test]
    fn rekey_windows_and_the_kex_allowance() {
        let mut w = Window::initial();
        w.pass(KEXINIT);
        w.pass(NEWKEYS);
        w.pass(KEXINIT);
        assert!(w.open && w.rekey && w.kexinits == 1);
        assert!(kex_allowed(KEX_INIT, 1) && !kex_allowed(KEX_INIT, 0) && !kex_allowed(NEWKEYS, 0));
    }

    #[test]
    fn ticks_cut_the_timeline_into_segments() {
        let mut log = WireLog::new(Role::Client);
        log.record_outbound(b"SSH-2.0-put\r\n");
        log.record_inbound(b"SSH-2.0-peer\r\n");
        log.record_inbound(
            &[
                test_packet(&[SERVICE_ACCEPT]),
                test_packet(&[USERAUTH_SUCCESS]),
            ]
            .concat(),
        );
        log.record_tick();
        log.record_outbound(
            &[
                test_packet(&userauth(b"none", &[])),
                test_packet(&[CHANNEL_OPEN]),
            ]
            .concat(),
        );
        log.record_tick();
        log.record_outbound(&test_packet(&[2]));
        let msgs = timeline(&log, &decrypt(&log));
        let segs = segments(&log, &msgs);
        assert_eq!(
            segs.iter()
                .map(|s| (s.ins.len(), s.outs.len()))
                .collect::<Vec<_>>(),
            vec![(2, 2), (0, 1)]
        );
        // without ticks the order is exact
        let plain = log_of(
            Role::Client,
            &[(Dir::In, vec![SERVICE_ACCEPT]), (Dir::Out, vec![2])],
        );
        let msgs = timeline(&plain, &decrypt(&plain));
        assert_eq!(segments(&plain, &msgs).len(), 2);
        assert_eq!(merges(2, 2).len(), 6);
        assert_eq!(merges(2, 2)[0], vec![true, true, false, false]);
        assert_eq!(interleavings(3, 3), 20);
        assert_eq!(interleavings(10, 10), usize::MAX);
    }

    /// A server delivered, in one input, a KEX_INIT before the client's KEXINIT (SM2), the KEXINIT,
    /// and a KEX_INIT after it; its KEX_REPLY answers the first (a finding) or the second (none),
    /// depending on where among them it was sent.
    fn kex_init_twice(settled: bool, exact: bool) -> WireLog {
        let mut log = WireLog::new(Role::Server);
        if settled {
            log.mark_settled(exact);
        }
        log.record_outbound(b"SSH-2.0-put\r\n");
        log.record_inbound(b"SSH-2.0-peer\r\n");
        log.record_tick();
        log.record_outbound(&test_packet(&[KEXINIT]));
        log.record_inbound(
            &[
                test_packet(&[KEX_INIT]),
                test_packet(&[KEXINIT]),
                test_packet(&[KEX_INIT]),
            ]
            .concat(),
        );
        log.record_tick();
        log.record_outbound(&test_packet(&[KEX_REPLY]));
        log
    }

    #[test]
    fn an_order_that_decides_is_ambiguous_and_exact_order_settles_it() {
        for settled in [true, false] {
            let r = monitor(&kex_init_twice(settled, false));
            assert_eq!(r.findings.len(), 1, "{r:?}");
            let f = &r.findings[0];
            assert_eq!(
                (f.rule, f.violation, f.msg_type),
                ("ORD", AMBIGUOUS, KEX_REPLY),
                "{r:?}"
            );
            assert!(
                f.detail.contains("SM2") && f.detail.contains(EXACT_ORDER_ENV),
                "{r:?}"
            );
            // its cause, the order that breaks SM2, gives its tag
            assert_eq!(
                f.cause.as_ref().map(|c| (c.rule, c.violation)),
                Some(("SM2", ACCEPTED)),
                "{r:?}"
            );
            assert_eq!(f.default_tag(), Tag::Conformance);
        }
        // in exact order the recorded order is the PUT's: the reply answers the second KEX_INIT
        assert_eq!(monitor(&kex_init_twice(true, true)), Report::default());
        // and a reply sent before the KEXINIT, the only order, is a finding of its own
        let mut log = WireLog::new(Role::Server);
        log.mark_settled(false);
        log.record_outbound(b"SSH-2.0-put\r\n");
        log.record_inbound(b"SSH-2.0-peer\r\n");
        log.record_tick();
        log.record_outbound(&test_packet(&[KEXINIT]));
        log.record_inbound(&test_packet(&[KEX_INIT]));
        log.record_tick();
        log.record_outbound(&test_packet(&[KEX_REPLY]));
        assert_eq!(rules(&log), vec!["SM2"]);
    }

    /// A tick with more orders than the monitor tries, whose recorded order breaks nothing: ORD
    /// with no cause, `[OBSERVABILITY]` (the log does not determine what the PUT did, and
    /// nothing is known broken); one whose recorded order breaks a rule takes that rule's tag.
    #[test]
    fn an_ord_without_a_cause_is_observability() {
        const IGNORE: u8 = 2;
        let tick = |extra_out: Option<u8>| {
            let mut log = WireLog::new(Role::Server);
            log.record_outbound(b"SSH-2.0-put\r\n");
            log.record_inbound(b"SSH-2.0-peer\r\n");
            log.record_tick();
            log.record_inbound(&test_packet(&[IGNORE]).repeat(10));
            log.record_tick();
            for _ in 0..10 {
                log.record_outbound(&test_packet(&[IGNORE]));
            }
            if let Some(t) = extra_out {
                log.record_outbound(&test_packet(&[t]));
            }
            log
        };
        let r = monitor(&tick(None));
        assert_eq!(r.findings.len(), 1, "{r:?}");
        let f = &r.findings[0];
        assert_eq!((f.rule, &f.cause), ("ORD", &None), "{r:?}");
        assert_eq!(
            (f.default_tag(), f.default_tag().to_string()),
            (Tag::Observability, "[OBSERVABILITY]".into())
        );
        // a USERAUTH_SUCCESS before any KEXINIT breaks SM1 in the recorded order: its tag
        let r = monitor(&tick(Some(USERAUTH_SUCCESS)));
        let f = r.findings.iter().find(|f| f.rule == "ORD").expect("ORD");
        assert_eq!(f.cause.as_ref().map(|c| c.rule), Some("SM1"), "{r:?}");
        assert_eq!(f.default_tag(), Tag::Conformance, "{r:?}");
    }

    /// A KEXINIT announcing strict KEX for `role`'s side if `strict`.
    fn strict_kexinit(role: Role, strict: bool) -> Vec<u8> {
        let marker = match role {
            Role::Client => ",kex-strict-c-v00@openssh.com",
            Role::Server => ",kex-strict-s-v00@openssh.com",
        };
        let kex = format!("curve25519-sha256{}", if strict { marker } else { "" });
        let mut p = vec![KEXINIT];
        p.extend([7u8; 16]);
        for l in [
            kex.as_str(),
            "rsa-sha2-256",
            "aes256-gcm@openssh.com",
            "aes256-gcm@openssh.com",
            "",
            "",
            "none",
            "none",
            "",
            "",
        ] {
            p.extend(string(l.as_bytes()));
        }
        p.extend([0, 0, 0, 0, 0]);
        p
    }

    /// The SM6 findings of a `role` PUT whose KEXINITs (strict or not, curve25519-sha256) come
    /// first.
    fn sm6(
        role: Role,
        strict: bool,
        peer_guess: bool,
        steps: &[(Dir, Vec<u8>)],
    ) -> Vec<(&'static str, &'static str, Class)> {
        let mut peer = strict_kexinit(peer_of(role), strict);
        if peer_guess {
            let n = peer.len();
            peer[n - 5] = 1; // first_kex_packet_follows
        }
        let mut all = vec![(Dir::Out, strict_kexinit(role, strict)), (Dir::In, peer)];
        all.extend(steps.iter().cloned());
        monitor(&log_of(role, &all))
            .findings
            .iter()
            .map(|f| (f.rule, f.violation, f.class()))
            .collect()
    }

    /// SM6 on cleartext logs: what follows a NEWKEYS is sealed, so "after the deadline" is a
    /// NEWKEYS the PUT sends after the peer's (`tests/wire_oracle_audit.rs` has the sealed
    /// cases).
    #[test]
    fn sm6_wants_the_session_ended_by_the_peers_newkeys_after_a_breach() {
        let (i, o) = (Dir::In, Dir::Out);
        let ignore = || vec![2, 0, 0, 0, 0];
        let accepted = vec![("SM6", ACCEPTED, Class::Security)];
        // libssh's way: an unknown type answered with UNIMPLEMENTED, the KEX goes on, the session
        // ends at the server's NEWKEYS
        let libssh = [
            (i, vec![0]),
            (o, vec![UNIMPLEMENTED, 0, 0, 0, 0]),
            (o, vec![KEX_INIT]),
            (i, vec![KEX_REPLY]),
            (o, vec![NEWKEYS]),
            (i, vec![NEWKEYS]),
        ];
        assert_eq!(sm6(Role::Client, true, false, &libssh), vec![]);
        // going on after the deadline: its own NEWKEYS after the server's
        let late_newkeys = |first: Vec<u8>| {
            [
                (i, first),
                (o, vec![KEX_INIT]),
                (i, vec![KEX_REPLY]),
                (i, vec![NEWKEYS]),
                (o, vec![NEWKEYS]),
            ]
        };
        assert_eq!(
            sm6(Role::Client, true, false, &late_newkeys(ignore())),
            accepted
        );
        assert_eq!(
            sm6(
                Role::Client,
                true,
                false,
                &[&late_newkeys(ignore())[..4], &[(o, vec![DISCONNECT])]].concat()
            ),
            vec![]
        );
        assert_eq!(
            sm6(Role::Client, false, false, &late_newkeys(ignore())),
            vec![]
        );
        // beyond the key exchange before the deadline (SM1 also forbids it in the PUT's window, and
        // HA1 a cleartext commitment with no KEX reply)
        let beyond = [(i, ignore()), (o, vec![SERVICE_REQUEST])];
        let f: Vec<_> = sm6(Role::Client, true, false, &beyond)
            .iter()
            .map(|f| (f.0, f.1))
            .collect();
        assert_eq!(
            f,
            vec![("SM1", SENT), ("SM6", ACCEPTED), ("HA1", HOST_AUTH)]
        );
        // a message of another method is a breach (group-exchange messages under curve25519), and
        // so is the other side's own (a client is never sent a KEX_INIT); the method's
        // reply is not
        for unexpected in [33, 32, 34, KEX_INIT, 49] {
            assert_eq!(
                sm6(Role::Client, true, false, &late_newkeys(vec![unexpected])),
                accepted,
                "type {unexpected}"
            );
        }
        let honest = [
            (o, vec![KEX_INIT]),
            (i, vec![KEX_REPLY]),
            (i, vec![NEWKEYS]),
            (o, vec![NEWKEYS]),
        ];
        assert_eq!(sm6(Role::Client, true, false, &honest), vec![]);
        // a guessed packet its KEXINIT announced (RFC 4253 §7.1) is expected, even of another
        // method
        let guessed = [
            (i, vec![34]),
            (i, vec![KEX_INIT]),
            (o, vec![KEX_REPLY]),
            (i, vec![NEWKEYS]),
            (o, vec![NEWKEYS]),
        ];
        assert_eq!(sm6(Role::Server, true, true, &guessed), vec![]);
        assert_eq!(sm6(Role::Server, true, false, &guessed), accepted);
        // a right guess's packet is the method's first message: a second KEXINIT there is a breach
        let second_kexinit = [
            (i, strict_kexinit(Role::Client, true)),
            (i, vec![KEX_INIT]),
            (o, vec![KEX_REPLY]),
            (i, vec![NEWKEYS]),
            (o, vec![NEWKEYS]),
        ];
        assert_eq!(sm6(Role::Server, true, true, &second_kexinit), accepted);
        // a wrong guess's packet is ignored by the PUT, whatever it is (RFC 4253 §7.1): the client
        // prefers another KEX method than the server, whose second KEXINIT OpenSSH skips
        let mut wrong = strict_kexinit(Role::Client, true);
        let mut steps = vec![(o, strict_kexinit(Role::Server, true))];
        {
            let kex = b"curve25519-sha256,kex-strict-c-v00@openssh.com";
            let at = wrong.windows(kex.len()).position(|w| w == kex).unwrap();
            let other = b"sntrup761x25519-sha512,curve25519-sha256,kex-strict-c-v00@openssh.com";
            wrong.splice(at - 4..at + kex.len(), string(other));
            let n = wrong.len();
            wrong[n - 5] = 1; // first_kex_packet_follows
        }
        steps.push((i, wrong));
        steps.extend(second_kexinit.iter().cloned());
        let found: Vec<_> = monitor(&log_of(Role::Server, &steps))
            .findings
            .iter()
            .filter(|f| f.rule == "SM6")
            .map(|f| f.detail.clone())
            .collect();
        assert!(found.is_empty(), "{found:?}");
        // the peer's KEXINIT must be the first message: a server delivered an IGNORE before it
        let mut steps = vec![
            (o, strict_kexinit(Role::Server, true)),
            (i, ignore()),
            (i, strict_kexinit(Role::Client, true)),
        ];
        steps.extend([
            (i, vec![KEX_INIT]),
            (o, vec![KEX_REPLY]),
            (i, vec![NEWKEYS]),
            (o, vec![NEWKEYS]),
        ]);
        let f: Vec<_> = monitor(&log_of(Role::Server, &steps))
            .findings
            .iter()
            .map(|f| (f.rule, f.violation))
            .collect();
        assert_eq!(f, vec![("SM6", ACCEPTED)]);
        // the PUT's own: an IGNORE, a message of another method, an UNIMPLEMENTED answering nothing
        let sent = vec![("SM6", SENT, Class::Conformance)];
        assert_eq!(sm6(Role::Client, true, false, &[(o, ignore())]), sent);
        assert_eq!(
            sm6(
                Role::Server,
                true,
                false,
                &[(i, vec![KEX_INIT]), (o, vec![33])]
            ),
            sent
        );
        assert_eq!(
            sm6(
                Role::Client,
                true,
                false,
                &[(o, vec![UNIMPLEMENTED, 0, 0, 0, 0])]
            ),
            sent
        );
    }

    #[test]
    fn sm7_wants_the_accepted_packets_a_prefix_of_the_sent_ones() {
        let frame = Frame::cleartext(12, 10);
        let p = |dir: Dir, t: u8| Opened {
            dir,
            epoch: 1,
            seq: 0,
            event: 0,
            payload: vec![t],
            frame,
        };
        let sent = [
            p(Dir::Out, EXT_INFO),
            p(Dir::Out, SERVICE_ACCEPT),
            p(Dir::Out, USERAUTH_SUCCESS),
        ];
        let gap = |accepted: &[Opened]| {
            prefix_gap(accepted.iter(), sent.iter())
                .map(|(i, g, e)| (i, g.payload[0], e.map(|e| e.payload[0])))
        };
        // in order, from the first: complete or not yet, fine
        assert_eq!(gap(&sent), None);
        assert_eq!(gap(&sent[..1]), None);
        assert_eq!(gap(&[]), None);
        // the first one missing (prefix truncation), one replaced, one more than sent
        assert_eq!(gap(&sent[1..]), Some((0, SERVICE_ACCEPT, Some(EXT_INFO))));
        assert_eq!(
            gap(&[p(Dir::In, EXT_INFO), p(Dir::In, 2)]),
            Some((1, 2, Some(SERVICE_ACCEPT)))
        );
        let more = [sent.as_slice(), &[p(Dir::In, 2)]].concat();
        assert_eq!(gap(&more), Some((3, 2, None)));
    }

    #[test]
    fn delivered_packets_are_not_the_puts_own() {
        let pw = userauth(
            b"password",
            &[[0u8].as_slice(), &string(b"passwordHonest")].concat(),
        );
        let log = log_of(Role::Server, &[(Dir::In, pw)]);
        assert!(monitor(&log).findings.is_empty());
    }
}
