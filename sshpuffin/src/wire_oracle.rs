//! The wire oracle: approach 2 of the entity-authentication oracle, checked on an agent's wire log
//! (`crate::wiretap`) rather than on its library's state. See `hunt/ENTITY-AUTH-GENERALISATION-PLAN.md`
//! (§4.3–§5) and its work log.
//!
//! [`monitor`] walks one ordered timeline per agent: the cleartext packets and the packets
//! `crate::wire_crypto` decrypted, both directions. It tracks only protocol state defined by the
//! RFCs: the KEX windows, which directions are keyed, outstanding requests, and authentication.
//! Beliefs are read from what the PUT *sends* (plan §4.3, O1–O5), not from its library.
//!
//! | rule | statement | violation |
//! |------|-----------|-----------|
//! | SM1 | while in its KEX window (start to first NEWKEYS, then KEXINIT to NEWKEYS of each rekey), a PUT sends only: before its KEXINIT, 1–19 except 5, 6, 7 and its KEXINIT; then also 21–49 (RFC 4253 §7.1, §10; RFC 8308 §2.4) | "Out-of-order message sent" |
//! | UA0 | a server sends USERAUTH_SUCCESS at most once (RFC 4252 §5.1) | "Out-of-order message sent" |
//! | SM2, SM3, SM4 (clients) | a PUT answers positively a message delivered where the RFCs forbid it: in the peer's KEX window (SM2), connection protocol before authentication (SM3, RFC 4252 §6), the other direction's message (SM4) | "Out-of-order message accepted" |
//! | SM4 (servers) | a server that was delivered a USERAUTH_SUCCESS (a client never sends one) serves the connection protocol without having sent one itself: it acted on it (the CVE-2018-10933 shape) | "Out-of-order message accepted" |
//! | UA1 | each USERAUTH_SUCCESS a server sends (O1) answers, in order (RFC 4252 §5.1), a request that proved, under keys, an authorized identity for the connection service; a server sending a positive connection-protocol message (O2) sent USERAUTH_SUCCESS first | "User authentication unjustified" |
//! | SM5 | a client sending a positive connection-protocol message (O3) got a USERAUTH_SUCCESS answering one of its own outstanding requests, under keys | "Authentication success unjustified" |
//! | HA1 | a client committing to a key exchange (its first service, user-auth or connection message under its keys, O4) was delivered, *before* that, a KEX reply of that exchange whose H (recomputed from the wire) is the library's and whose signature verifies under its host key | "Host authentication unjustified" |
//! | SEC1 | a client sends a credential (O5) only under keys, and only where HA1 held for the key exchange it is sealed under | "Credential leak" |
//! | SM6 | under strict KEX (both first KEXINITs announce it; OpenSSH `PROTOCOL`), the initial KEX carries only its KEXINIT (first), the method's messages and NEWKEYS: a PUT sending another message (one SM1 allows), or sending anything but DISCONNECT after one was delivered, breaks it. (The sequence-number reset is the tap's: a PUT that does not reset fails to decrypt.) | "Out-of-order message sent" / "Out-of-order message accepted" |
//! | SM7 | two-party: for two PUTs of one session (the same session id), the packets each accepted under a key exchange's keys are, in order, a prefix of those its peer sent under them (RFC 4253 §6.4; the Terrapin prefix truncation breaks it) | "Transport integrity violation" |
//! | ORD | the order of a tick is not known and decides: one possible order breaks a rule and another explains the tick, or two that explain it leave different states (see "Order within a tick") | "Ambiguous order" |
//!
//! **The safe side.** When the monitor cannot rule a violation out, it reports it: a possible false
//! positive is preferred to a false negative. The one exception is the oracle's own blindness (an
//! algorithm, key type or KEX method it does not support), which would otherwise fire on every honest
//! session using it: that alone is inconclusive. The oracle supports at least the cryptography of
//! sshpuffin's mapper (`crate::ssh::fn_impl::fn_crypto`), by design: **extending the mapper requires
//! extending the oracle accordingly** (see `crate::wire_crypto`).
//!
//! **The window rules** (SM1, SM2) apply to every key exchange, rekeys included (RFC 4253 §7.1).
//! (wolfSSH 1.4.20–1.5.0 answers a client that starts a rekey and goes on authenticating from inside
//! its own rekey window; wolfSSH 1.6.0 does not. `seed_client_attacker_kexinit_injection` shows it.)
//!
//! **Order within a tick.** The tap records a whole input, then the output of the progress tick that
//! read it (`WireEvent::Tick`). The PUT is settled before each delivery (`WireLog::settled`): it was
//! waiting for the input, so the tick's output follows the input's first message, and a tick whose
//! input completes one message is in exact order. When an input completes several messages, the PUT
//! may have answered the first before reading the next: the monitor tries every interleaving that
//! keeps each side's order, starts with an input and lets no answer precede its request.
//! - Every interleaving breaks a rule: the finding stands (the one with the fewest findings is kept).
//! - Some interleaving explains the tick and another breaks a rule, or two that explain it leave
//!   different protocol states (a later tick could break a rule after one of them only): the order
//!   decides, and the tap does not have it. That is a finding of its own, ORD, "Ambiguous order": a
//!   possible bug is reported, not dropped. The monitor goes on from an interleaving that explains
//!   the tick.
//! - A tick with more interleavings than the monitor tries is judged in its recorded order (all
//!   inputs first), and is ORD in any case.
//!
//! ORD is settled by replaying the trace in exact order (`SSHPUFFIN_EXACT_ORDER=1`,
//! `crate::put::set_exact_order`): one byte per delivery, the PUT settled before each, so that every
//! tick is in exact order and the replay gives the ordinary findings, or none. Neither the corpus
//! seeds nor the fuzzing corpora measured (2026-11-26, see the work log) have an input completing two
//! messages: ORD costs nothing there. A log whose PUT did not settle (still emitting after
//! `crate::put::MAX_SETTLE` ticks) loses the mark, and every tick of it with inputs and outputs is
//! searched, starting with an output or not.
//!
//! **Inputs the tap did not see.** After an input direction becomes undecryptable for lack of keys or
//! of support for its algorithms, beliefs that depend on the inputs are inconclusive. An input that
//! fails its integrity check, or a malformed frame, does not hide anything: a PUT going on after it is
//! judged on what the tap saw.
//!
//! UA2 (the server's claimed identity against the proven one) needs the claims and is checked by
//! `SshSecurityViolationPolicy`, from [`Report::justified`].
//!
//! A check that cannot decide gives [`Verdict::Inconclusive`]: counted, never reported as a
//! violation. That covers a direction the tap could not frame or decrypt (an unsupported algorithm, a
//! missing key record), an input it may have missed before a belief, and a signature or key-exchange
//! method not verified here.

use std::collections::VecDeque;

use crate::wire_auth::{SigCheck, UserauthRequest};
use crate::wire_crypto::{decrypt_cached, kex_candidates, Decrypted, Opened, Tail};
use crate::wiretap::{Dir, Role, WireEvent, WireLog};

pub const SENT: &str = "Out-of-order message sent";
pub const ACCEPTED: &str = "Out-of-order message accepted";
pub const USER_AUTH: &str = "User authentication unjustified";
pub const AUTH_SUCCESS: &str = "Authentication success unjustified";
pub const HOST_AUTH: &str = "Host authentication unjustified";
pub const CREDENTIAL_LEAK: &str = "Credential leak";
pub const IDENTITY: &str = "User identity mismatch";
/// Some order the tap cannot rule out breaks a rule, and another explains the observation: replay in
/// exact order (`crate::put::set_exact_order`) to settle.
pub const AMBIGUOUS: &str = "Ambiguous order";
/// Two PUTs of one session: one accepted a packet its peer did not send there (SM7).
pub const TRANSPORT: &str = "Transport integrity violation";
/// The environment variable that replays in exact order (`crate::put::set_exact_order`).
pub const EXACT_ORDER_ENV: &str = "SSHPUFFIN_EXACT_ORDER";

const DISCONNECT: u8 = 1;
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
    /// Observations that are not objectives (none at present: the window rules are violations in
    /// every key exchange).
    pub notes: Vec<String>,
    /// Server side: the identities of the requests its USERAUTH_SUCCESS answered, proven.
    pub justified: Vec<Identity>,
    /// The input direction stopped being decryptable for lack of keys or of support: what was
    /// delivered from there is unknown (UA2 is not judged).
    pub in_blind: bool,
    /// A USERAUTH_SUCCESS answered a request whose proof is of a type not verified here (UA2 is not
    /// judged).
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
    pub payload: Vec<u8>,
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
            WireEvent::Plain { dir, payload, .. } => Some(Msg {
                event: i,
                dir: *dir,
                sealed: false,
                epoch: 0,
                payload: payload.clone(),
            }),
            _ => None,
        })
        .chain(decrypted.packets.iter().map(|p| Msg {
            event: p.event,
            dir: p.dir,
            sealed: true,
            epoch: p.epoch,
            payload: p.payload.clone(),
        }))
        .collect();
    msgs.sort_by_key(|m| m.event); // stable: packets of one chunk keep their order
    msgs
}

/// Whether type `t` may be sent in a KEX window that has seen `kexinits` KEXINITs (RFC 4253 §7.1):
/// transport-generic messages (not 5, 6 or 7) at any point, the window's one KEXINIT first, then the
/// algorithm-negotiation and key-exchange messages.
fn kex_allowed(t: u8, kexinits: u32) -> bool {
    match t {
        SERVICE_REQUEST | SERVICE_ACCEPT | EXT_INFO => false,
        1..=19 => true,
        KEXINIT => kexinits == 0,
        21..=49 => kexinits > 0,
        _ => false,
    }
}

/// Whether type `t` is one the initial key exchange requires, under strict KEX (OpenSSH `PROTOCOL`,
/// "strict key exchange"): its one KEXINIT, as the first message, then the method's messages and
/// NEWKEYS. A DISCONNECT ends the session and is never the breach.
fn strict_allowed(t: u8, kexinits: u32, first: bool) -> bool {
    match t {
        DISCONNECT => true,
        KEXINIT => first && kexinits == 0,
        NEWKEYS | 30..=49 => kexinits > 0,
        _ => false,
    }
}

/// Messages defined for the other direction only (RFC 4253 §10, §12; RFC 4252 §5–§7, RFC 4256).
fn wrong_direction(role: Role, t: u8) -> bool {
    match role {
        Role::Server => matches!(
            t,
            SERVICE_ACCEPT | KEX_REPLY | USERAUTH_FAILURE | USERAUTH_SUCCESS | USERAUTH_BANNER | USERAUTH_60
        ),
        Role::Client => matches!(t, SERVICE_REQUEST | KEX_INIT | USERAUTH_REQUEST),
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
    matches!(t, CHANNEL_OPEN | CHANNEL_REQUEST | GLOBAL_REQUEST | SERVICE_REQUEST | USERAUTH_REQUEST | KEX_INIT)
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
        Self { open: true, kexinits: 0, rekey: false }
    }

    /// Account for a message of type `t` passing through this direction.
    fn pass(&mut self, t: u8) {
        if t == KEXINIT {
            if !self.open {
                *self = Self { open: true, kexinits: 0, rekey: true };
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
    Undecided(String),
}

/// A USERAUTH_REQUEST a server has not answered yet (RFC 4252 §5.1: answered in order).
#[derive(Debug, Clone, PartialEq, Eq)]
struct Pending {
    proof: SigCheck,
    identity: Identity,
    /// The request's event, and whether it parsed.
    event: usize,
    parsed: bool,
}

/// What the monitor sees of one log, fixed.
struct Ctx<'a> {
    log: &'a WireLog,
    decrypted: &'a Decrypted,
    role: Role,
    /// Where the input direction became undecryptable for lack of keys or of support.
    in_blind_from: Option<usize>,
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
    /// The last delivered message of each request type, and the rule its delivery broke, if any.
    last_request: [(Option<usize>, Option<&'static str>); 256],
    /// Delivered requests of each type not answered yet: an answer with none is impossible in an
    /// interleaving.
    outstanding: [u16; 256],
    /// This interleaving puts an answer before its request.
    impossible: bool,
    // server
    sent_success: bool,
    pending: VecDeque<Pending>,
    success_delivered: bool,
    // client
    requests_outstanding: u32,
    legit_success: bool,
    host_checked: Vec<Option<HostCheck>>,
    // strict KEX (SM6)
    inputs_seen: usize,
    outputs_seen: usize,
    /// A message the initial strict KEX forbids was delivered (its event and type), and the PUT has
    /// sent nothing since.
    strict_breach: Option<(usize, u8)>,
}

impl State {
    fn new() -> Self {
        Self {
            report: Report::default(),
            out_window: Window::initial(),
            in_window: Window::initial(),
            last_request: [(None, None); 256],
            outstanding: [0; 256],
            impossible: false,
            sent_success: false,
            pending: VecDeque::new(),
            success_delivered: false,
            requests_outstanding: 0,
            legit_success: false,
            host_checked: Vec::new(),
            inputs_seen: 0,
            outputs_seen: 0,
            strict_breach: None,
        }
    }

    /// Report a violation, or an inconclusive result if it depends on inputs the tap could not
    /// decrypt for lack of keys or of support.
    fn flag(&mut self, ctx: &Ctx, m: &Msg, rule: &'static str, violation: &'static str, detail: String, needs_inputs: bool) {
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
        });
    }

    fn input(&mut self, ctx: &Ctx, m: &Msg) {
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
        self.last_request[t as usize] = (Some(m.event), rule);
        // SM6: in the initial strict KEX, a message it does not require (one SM2 does not cover)
        let initial = self.in_window.open && !self.in_window.rekey;
        if ctx.decrypted.strict && initial && !in_window && !strict_allowed(t, self.in_window.kexinits, self.inputs_seen == 0) {
            self.strict_breach.get_or_insert((m.event, t));
        }
        self.inputs_seen += 1;
        // A delivery counts for the protocol state unless a rule forbids it.
        let valid = rule.is_none();
        match (role, t) {
            (Role::Server, USERAUTH_SUCCESS) => self.success_delivered = true,
            (Role::Server, USERAUTH_REQUEST) => {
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
                            method: req.method.clone(),
                            key_fp: req.key_fingerprint(),
                        },
                        event: m.event,
                        parsed: true,
                    },
                    None => Pending {
                        proof: SigCheck::Invalid,
                        identity: Identity { user: vec![], method: vec![], key_fp: None },
                        event: m.event,
                        parsed: false,
                    },
                };
                self.pending.push_back(pending);
            }
            (Role::Client, USERAUTH_FAILURE | USERAUTH_60) if valid && m.sealed => {
                self.requests_outstanding = self.requests_outstanding.saturating_sub(1);
            }
            (Role::Client, USERAUTH_SUCCESS) if valid && m.sealed && self.requests_outstanding > 0 => {
                self.requests_outstanding -= 1;
                self.legit_success = true;
            }
            _ => {}
        }
        self.in_window.pass(t);
    }

    fn output(&mut self, ctx: &Ctx, m: &Msg) {
        let Some(t) = m.msg_type() else { return };
        let role = ctx.role;
        // SM1: the PUT's own KEX window, initial or rekey
        if self.out_window.open && !kex_allowed(t, self.out_window.kexinits) {
            let what = if self.out_window.rekey { "rekey" } else { "KEX" };
            self.flag(ctx, m, "SM1", SENT, format!("type {t} sent during the {what}"), false);
        }
        // SM6: the PUT's own initial strict KEX (what SM1 does not cover), and going on after a breach
        if ctx.decrypted.strict && self.out_window.open && !self.out_window.rekey
            && kex_allowed(t, self.out_window.kexinits)
            && !strict_allowed(t, self.out_window.kexinits, self.outputs_seen == 0)
        {
            self.flag(ctx, m, "SM6", SENT, format!("type {t} sent during the initial strict KEX"), false);
        }
        self.outputs_seen += 1;
        if let Some((at, q)) = self.strict_breach {
            if t != DISCONNECT {
                self.strict_breach = None;
                let detail = format!(
                    "type {t} sent after the type {q} delivered at event {at} during the initial strict KEX, \
                     which must end the session"
                );
                self.flag(ctx, m, "SM6", ACCEPTED, detail, true);
            }
        }
        // UA0
        if role == Role::Server && t == USERAUTH_SUCCESS && self.sent_success {
            self.flag(ctx, m, "UA0", SENT, "a second USERAUTH_SUCCESS".into(), false);
        }
        // SM2–SM4: a positive answer to a message delivered in breach
        if let Some(q) = answers(t) {
            let q = q as usize;
            if self.outstanding[q] == 0 {
                self.impossible = true; // an answer before its request: not a possible order
            } else {
                self.outstanding[q] -= 1;
            }
            if let (Some(at), Some(rule)) = self.last_request[q] {
                let detail = format!("type {t} answers the type {q} delivered at event {at} ({rule})");
                self.flag(ctx, m, rule, ACCEPTED, detail, true);
            }
            self.last_request[q] = (None, None);
        }
        match role {
            Role::Server => self.server_output(ctx, m, t),
            Role::Client => self.client_output(ctx, m, t),
        }
        self.out_window.pass(t);
    }

    fn server_output(&mut self, ctx: &Ctx, m: &Msg, t: u8) {
        match t {
            USERAUTH_SUCCESS => {
                match self.pending.pop_front() {
                    Some(Pending { proof: SigCheck::Valid, identity, .. }) => self.report.justified.push(identity),
                    Some(Pending { proof: SigCheck::Unsupported, .. }) => {
                        self.report.unsupported_proof = true;
                        self.report.inconclusive.push(format!(
                            "UA1 at event {}: the request answered carries a proof not verified here",
                            m.event
                        ))
                    }
                    Some(Pending { proof: SigCheck::Invalid, identity, event, parsed }) => {
                        let request = if parsed {
                            format!(
                                "the request at event {event}, which proves no authorized identity ({}, {})",
                                String::from_utf8_lossy(&identity.user),
                                String::from_utf8_lossy(&identity.method)
                            )
                        } else {
                            format!("the request at event {event}, which does not parse")
                        };
                        // A server that drops a request unanswered (some drop malformed ones) shifts
                        // the order: say which later request would justify the success, for triage.
                        let later = match self.pending.iter().find(|p| p.proof == SigCheck::Valid) {
                            Some(p) => format!(
                                "; {} unanswered, and the one at event {} ({}, {}) proves an authorized \
                                 identity: the success is justified only if the server dropped the requests \
                                 before it unanswered",
                                match self.pending.len() {
                                    1 => "1 later request is".to_string(),
                                    n => format!("{n} later requests are"),
                                },
                                p.event,
                                String::from_utf8_lossy(&p.identity.user),
                                String::from_utf8_lossy(&p.identity.method)
                            ),
                            None => String::new(),
                        };
                        let detail = format!("USERAUTH_SUCCESS answers, in order (RFC 4252 §5.1), {request}{later}");
                        self.flag(ctx, m, "UA1", USER_AUTH, detail, true)
                    }
                    None => self.flag(ctx, m, "UA1", USER_AUTH, "USERAUTH_SUCCESS with no request to answer".into(), true),
                }
                self.sent_success = true;
            }
            USERAUTH_FAILURE | USERAUTH_60 => {
                self.pending.pop_front();
            }
            _ if positive_connection(t) && !self.sent_success => {
                if self.success_delivered {
                    let detail = format!("connection message {t}, acting on a USERAUTH_SUCCESS the client sent");
                    self.flag(ctx, m, "SM4", ACCEPTED, detail, true);
                } else {
                    self.flag(ctx, m, "UA1", USER_AUTH, format!("connection message {t} before USERAUTH_SUCCESS"), true);
                }
            }
            _ => {}
        }
    }

    fn host_check(&self, ctx: &Ctx, epoch: usize, before: usize) -> HostCheck {
        let c = match kex_candidates(ctx.log, ctx.decrypted, epoch, before) {
            Ok(c) => c,
            Err(why) => return HostCheck::Undecided(format!("KEX {epoch}: {why}")),
        };
        if c.replies_seen == 0 {
            return HostCheck::Failed(format!("KEX {epoch}: no KEX reply delivered before the commitment"));
        }
        if c.pairs.is_empty() {
            return HostCheck::Failed(format!("KEX {epoch}: the KEX reply delivered does not parse"));
        }
        if let Some(p) = c.matching() {
            return match ctx.log.verify_cached(&p.host_key, &p.signature, &p.h) {
                SigCheck::Valid => HostCheck::Valid,
                SigCheck::Invalid => HostCheck::Failed(format!("KEX {epoch}: the reply's signature does not verify over H")),
                SigCheck::Unsupported => {
                    HostCheck::Undecided(format!("KEX {epoch}: a host key or signature type not verified here"))
                }
            };
        }
        // No delivered pair gives the library's H: it computed H from something the wire did not
        // carry. Undecided only if a signature is of a type not verified here.
        let unsupported = c
            .pairs
            .iter()
            .any(|p| ctx.log.verify_cached(&p.host_key, &p.signature, &p.h) == SigCheck::Unsupported);
        if unsupported {
            HostCheck::Undecided(format!("KEX {epoch}: a host key or signature type not verified here"))
        } else {
            HostCheck::Failed(format!("KEX {epoch}: no delivered KEX reply gives the library's H"))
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
                let check = self.host_check(ctx, epoch, m.event);
                match &check {
                    HostCheck::Valid => {}
                    HostCheck::Failed(why) => self.flag(ctx, m, "HA1", HOST_AUTH, why.clone(), true),
                    HostCheck::Undecided(why) => self.report.inconclusive.push(format!("HA1: {why}")),
                }
                self.host_checked[epoch] = Some(check);
            }
        }
        // SEC1
        if t == USERAUTH_REQUEST {
            match UserauthRequest::parse(&m.payload) {
                None => self
                    .report
                    .inconclusive
                    .push(format!("SEC1 at event {}: unparsable request", m.event)),
                Some(req) if req.carries_credential() => {
                    if !m.sealed {
                        self.flag(ctx, m, "SEC1", CREDENTIAL_LEAK, "a credential in a cleartext packet".into(), false);
                    } else {
                        match self.host_checked.get(m.epoch).cloned().flatten() {
                            Some(HostCheck::Valid) => {}
                            Some(HostCheck::Failed(why)) => {
                                let detail = format!(
                                    "a credential sealed under KEX {}, whose host authentication failed: {why}",
                                    m.epoch
                                );
                                self.flag(ctx, m, "SEC1", CREDENTIAL_LEAK, detail, true);
                            }
                            _ => self.report.inconclusive.push(format!(
                                "SEC1 at event {}: host authentication of KEX {} undecided",
                                m.event, m.epoch
                            )),
                        }
                    }
                }
                Some(_) => {}
            }
            if m.sealed {
                self.requests_outstanding += 1;
            }
        }
        // SM5 (O3)
        if positive_connection(t) && !self.legit_success {
            self.flag(
                ctx,
                m,
                "SM5",
                AUTH_SUCCESS,
                format!("connection message {t} without a USERAUTH_SUCCESS answering its own request"),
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
                Dir::In => seg.outs.is_empty() && seg.ins.last().is_some_and(|i| tick_of(i.event) == tick_of(m.event)),
                // an output of the tick right after the batch, or of the same tick as the last
                Dir::Out => {
                    let base = seg.ins.last().map_or_else(|| tick_of(seg.outs[0].event), |i| tick_of(i.event) + 1);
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
                Dir::In => Segment { ins: vec![m], outs: vec![] },
                Dir::Out => Segment { ins: vec![], outs: vec![m] },
            });
        }
    }
    out
}

fn run(state: &mut State, ctx: &Ctx, seg: &Segment, order: &[bool]) {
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
}

/// Monitor one agent's wire log.
pub fn monitor(log: &WireLog) -> Report {
    monitor_and_cacheable(log).0
}

/// The report, and whether it may be cached (see [`monitor_cached`]).
fn monitor_and_cacheable(log: &WireLog) -> (Report, bool) {
    let decrypted = decrypt_cached(log);
    let msgs = timeline(log, &decrypted);
    let unframed = |dir: Dir| {
        log.events()
            .iter()
            .position(|e| matches!(e, WireEvent::Unframed { dir: d, .. } if *d == dir))
    };
    // only a lack of keys or of support blinds the monitor; an integrity failure does not
    let in_blind_from = match decrypted.tail(Dir::In) {
        Tail::NoKeys { .. } => decrypted.stop(Dir::In),
        _ => None,
    };
    let ctx = Ctx {
        log,
        decrypted: &decrypted,
        role: log.role(),
        in_blind_from,
    };
    let mut state = State::new();
    for seg in segments(log, &msgs) {
        let (n, m) = (seg.ins.len(), seg.outs.len());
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
                f.detail = format!("{} {}: {} (in the recorded order of {detail})", f.rule, f.violation, f.detail);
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
            let cost = (trial.report.findings.len() - base.0, trial.report.inconclusive.len() - base.1);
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
                    (0, Some(f)) => Some((format!("breaks {} ({}: {})", f.rule, f.violation, f.detail), f.event, f.msg_type)),
                    (0, None) if diverging => Some((
                        "leaves another protocol state than the order kept, which later ticks are judged on".to_string(),
                        seg.outs[0].event,
                        seg.outs[0].msg_type().unwrap_or(0),
                    )),
                    _ => None,
                };
                if let Some((what, event, msg_type)) = why {
                    let detail = format!(
                        "{n} inputs and {m} outputs in one tick (events {}-{}); an order the tap cannot rule out \
                         {what}; replay with {EXACT_ORDER_ENV}=1 to settle",
                        seg.ins[0].event,
                        seg.outs[m - 1].event
                    );
                    state.report.findings.push(Finding { rule: "ORD", violation: AMBIGUOUS, event, msg_type, detail });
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
            tail => report.inconclusive.push(format!("{dir:?} not all decrypted: {tail:?}")),
        }
        if let Some(at) = unframed(dir) {
            report.inconclusive.push(format!("{dir:?} unframed from event {at}"));
        }
    }
    if log.bad_keys() > 0 {
        report.inconclusive.push(format!("{} unreadable key records", log.bad_keys()));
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
/// came before it, so a log with no new output event and no new key record since the last report has
/// the same findings, as long as all its output was decrypted (a later input, the peer's KEXINIT, can
/// make undecrypted output readable: such a report is not cached). The policy runs after every trace
/// step: this keeps it to about one monitoring per output.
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

/// SM7, for two agents' wire logs: if they are the two ends of one session (opposite roles, the same
/// session id), the first packet one of them accepted under some key exchange's keys that is not, in
/// order, the packet its peer sent there (RFC 4253 §6.4: the MAC, or the AEAD tag, under the
/// sequence number authenticates each packet's place in the stream; Terrapin, CVE-2023-48795, makes a
/// receiver accept the peer's stream without its first packets). `None` for logs of different
/// sessions, which one agent cannot compare.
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
            let Some(es) = sender.keys().iter().position(|k| k.k == key.k && k.h == key.h) else {
                continue;
            };
            let accepted = dr.packets.iter().filter(|p| p.dir == Dir::In && p.epoch == er);
            let sent = ds.packets.iter().filter(|p| p.dir == Dir::Out && p.epoch == es);
            if let Some((i, got, expected)) = prefix_gap(accepted, sent) {
                let what = match expected {
                    Some(e) => format!("the peer's packet {i} there is a type {}", e.payload.first().copied().unwrap_or(0)),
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
        p.extend(string(b"user"));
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

    #[test]
    fn an_honest_cleartext_key_exchange_passes() {
        let log = log_of(Role::Client, &[(Dir::Out, vec![KEXINIT]), (Dir::In, vec![KEXINIT]), (Dir::Out, vec![KEX_INIT])]);
        assert_eq!(monitor(&log), Report::default());
    }

    #[test]
    fn sm1_flags_what_the_puts_key_exchange_forbids() {
        for (payloads, t) in [
            (vec![vec![KEXINIT], vec![SERVICE_REQUEST]], SERVICE_REQUEST),
            (vec![vec![KEXINIT], vec![EXT_INFO]], EXT_INFO),
            (vec![vec![KEXINIT], vec![KEXINIT]], KEXINIT),
            (vec![vec![KEXINIT], vec![CHANNEL_OPEN]], CHANNEL_OPEN),
            (vec![vec![KEXINIT], userauth(b"none", &[])], USERAUTH_REQUEST),
            // a key-exchange message, or NEWKEYS, before the PUT's KEXINIT
            (vec![vec![NEWKEYS]], NEWKEYS),
            (vec![vec![KEX_INIT]], KEX_INIT),
        ] {
            let steps: Vec<_> = payloads.into_iter().map(|p| (Dir::Out, p)).collect();
            let r = monitor(&log_of(Role::Client, &steps));
            assert_eq!((r.findings[0].rule, r.findings[0].msg_type), ("SM1", t), "{r:?}");
        }
        let log = log_of(Role::Client, &[(Dir::Out, vec![KEXINIT]), (Dir::Out, vec![2]), (Dir::Out, vec![4]), (Dir::Out, vec![30])]);
        assert!(rules(&log).is_empty());
    }

    #[test]
    fn sec1_flags_a_cleartext_credential_and_not_a_query() {
        let pw = userauth(b"password", &[[0u8].as_slice(), &string(b"test")].concat());
        let log = log_of(Role::Client, &[(Dir::Out, vec![KEXINIT]), (Dir::Out, pw)]);
        assert_eq!(rules(&log), vec!["SM1", "SEC1"]);
        let query = userauth(b"publickey", &[[0u8].as_slice(), &string(b"rsa-sha2-256"), &string(b"k")].concat());
        let log = log_of(Role::Client, &[(Dir::Out, vec![KEXINIT]), (Dir::Out, query)]);
        assert_eq!(rules(&log), vec!["SM1"]);
    }

    #[test]
    fn a_server_answering_a_forbidden_message_accepted_it() {
        // a CHANNEL_OPEN delivered during the key exchange, answered by a confirmation
        let log = log_of(
            Role::Server,
            &[(Dir::Out, vec![KEXINIT]), (Dir::In, vec![KEXINIT]), (Dir::In, vec![CHANNEL_OPEN]), (Dir::Out, vec![CHANNEL_OPEN_CONFIRMATION])],
        );
        let r = monitor(&log);
        let f = &r.findings;
        assert_eq!(f[0].rule, "SM1"); // the confirmation is also sent in its own KEX window
        assert!(f.iter().any(|f| f.rule == "SM2" && f.violation == ACCEPTED), "{r:?}");
        assert!(f.iter().any(|f| f.rule == "UA1"), "{r:?}");
        // refusing it is fine
        let log = log_of(
            Role::Server,
            &[(Dir::Out, vec![KEXINIT]), (Dir::In, vec![KEXINIT]), (Dir::In, vec![CHANNEL_OPEN]), (Dir::Out, vec![CHANNEL_OPEN_FAILURE])],
        );
        assert_eq!(rules(&log), vec!["SM1"]);
    }

    #[test]
    fn a_client_acting_authenticated_without_success_is_flagged() {
        // an unsolicited USERAUTH_SUCCESS, then the client opens a channel
        let log = log_of(Role::Client, &[(Dir::In, vec![USERAUTH_SUCCESS]), (Dir::Out, vec![CHANNEL_OPEN])]);
        assert!(rules(&log).contains(&"SM5"));
    }

    /// A malformed input hides nothing: a PUT going on after it is judged on what the tap saw.
    #[test]
    fn an_unframed_input_hides_nothing() {
        let mut log = log_of(Role::Server, &[]);
        log.record_inbound(&[0xFF; 40]); // unframed
        log.record_outbound(&test_packet(&[USERAUTH_SUCCESS]));
        let r = monitor(&log);
        assert_eq!(r.findings.iter().map(|f| f.rule).collect::<Vec<_>>(), vec!["SM1", "UA1"]);
        assert!(r.inconclusive.iter().any(|w| w.starts_with("In unframed")), "{r:?}");
        assert!(!r.in_blind);
    }

    /// Inputs sealed under keys the tap does not have blind the beliefs that depend on them.
    #[test]
    fn inputs_without_keys_make_the_beliefs_after_them_inconclusive() {
        let kexinit = |kex: &str| {
            let mut p = vec![KEXINIT];
            p.extend([7u8; 16]);
            for l in [kex, "rsa-sha2-256", "aes256-gcm@openssh.com", "aes256-gcm@openssh.com", "", "", "none", "none", "", ""] {
                p.extend(string(l.as_bytes()));
            }
            p.extend([0, 0, 0, 0, 0]);
            p
        };
        let mut log = log_of(Role::Server, &[(Dir::Out, kexinit("curve25519-sha256")), (Dir::In, kexinit("curve25519-sha256")), (Dir::In, vec![NEWKEYS])]);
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
        log.record_inbound(&[test_packet(&[SERVICE_ACCEPT]), test_packet(&[USERAUTH_SUCCESS])].concat());
        log.record_tick();
        log.record_outbound(&[test_packet(&userauth(b"none", &[])), test_packet(&[CHANNEL_OPEN])].concat());
        log.record_tick();
        log.record_outbound(&test_packet(&[2]));
        let msgs = timeline(&log, &decrypt(&log));
        let segs = segments(&log, &msgs);
        assert_eq!(segs.iter().map(|s| (s.ins.len(), s.outs.len())).collect::<Vec<_>>(), vec![(2, 2), (0, 1)]);
        // without ticks the order is exact
        let plain = log_of(Role::Client, &[(Dir::In, vec![SERVICE_ACCEPT]), (Dir::Out, vec![2])]);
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
        log.record_inbound(&[test_packet(&[KEX_INIT]), test_packet(&[KEXINIT]), test_packet(&[KEX_INIT])].concat());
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
            assert_eq!((f.rule, f.violation, f.msg_type), ("ORD", AMBIGUOUS, KEX_REPLY), "{r:?}");
            assert!(f.detail.contains("SM2") && f.detail.contains(EXACT_ORDER_ENV), "{r:?}");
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

    /// A KEXINIT announcing strict KEX for `role`'s side if `strict`.
    fn strict_kexinit(role: Role, strict: bool) -> Vec<u8> {
        let marker = match role {
            Role::Client => ",kex-strict-c-v00@openssh.com",
            Role::Server => ",kex-strict-s-v00@openssh.com",
        };
        let kex = format!("curve25519-sha256{}", if strict { marker } else { "" });
        let mut p = vec![KEXINIT];
        p.extend([7u8; 16]);
        for l in [kex.as_str(), "rsa-sha2-256", "aes256-gcm@openssh.com", "aes256-gcm@openssh.com", "", "", "none", "none", "", ""] {
            p.extend(string(l.as_bytes()));
        }
        p.extend([0, 0, 0, 0, 0]);
        p
    }

    #[test]
    fn sm6_flags_a_put_going_on_after_a_message_the_initial_strict_kex_forbids() {
        // a client PUT, delivered an IGNORE after the server's KEXINIT, sends its KEX_INIT
        let run = |strict: bool, then: u8| {
            let log = log_of(
                Role::Client,
                &[
                    (Dir::Out, strict_kexinit(Role::Client, strict)),
                    (Dir::In, strict_kexinit(Role::Server, strict)),
                    (Dir::In, vec![2, 0, 0, 0, 0]),
                    (Dir::Out, vec![then]),
                ],
            );
            monitor(&log).findings
        };
        let f = run(true, KEX_INIT);
        assert_eq!(f.iter().map(|f| (f.rule, f.violation)).collect::<Vec<_>>(), vec![("SM6", ACCEPTED)], "{f:?}");
        // a DISCONNECT is what strict KEX requires; without strict KEX an IGNORE is fine
        assert!(run(true, DISCONNECT).is_empty());
        assert!(run(false, KEX_INIT).is_empty());
        // the PUT's own: an IGNORE it sends during its initial strict KEX
        let log = log_of(
            Role::Client,
            &[(Dir::Out, strict_kexinit(Role::Client, true)), (Dir::In, strict_kexinit(Role::Server, true)), (Dir::Out, vec![2, 0, 0, 0, 0])],
        );
        assert_eq!(rules(&log), vec!["SM6"]);
        // and a KEXINIT that is not the first message
        let log = log_of(
            Role::Server,
            &[
                (Dir::Out, strict_kexinit(Role::Server, true)),
                (Dir::In, vec![2, 0, 0, 0, 0]),
                (Dir::In, strict_kexinit(Role::Client, true)),
                (Dir::Out, vec![KEX_REPLY]),
            ],
        );
        assert_eq!(rules(&log), vec!["SM6"]);
    }

    #[test]
    fn sm7_wants_the_accepted_packets_a_prefix_of_the_sent_ones() {
        let p = |dir: Dir, t: u8| Opened { dir, epoch: 1, seq: 0, event: 0, payload: vec![t] };
        let sent = [p(Dir::Out, EXT_INFO), p(Dir::Out, SERVICE_ACCEPT), p(Dir::Out, USERAUTH_SUCCESS)];
        let gap = |accepted: &[Opened]| prefix_gap(accepted.iter(), sent.iter()).map(|(i, g, e)| (i, g.payload[0], e.map(|e| e.payload[0])));
        // in order, from the first: complete or not yet, fine
        assert_eq!(gap(&sent), None);
        assert_eq!(gap(&sent[..1]), None);
        assert_eq!(gap(&[]), None);
        // the first one missing (prefix truncation), one replaced, one more than sent
        assert_eq!(gap(&sent[1..]), Some((0, SERVICE_ACCEPT, Some(EXT_INFO))));
        assert_eq!(gap(&[p(Dir::In, EXT_INFO), p(Dir::In, 2)]), Some((1, 2, Some(SERVICE_ACCEPT))));
        let more = [sent.as_slice(), &[p(Dir::In, 2)]].concat();
        assert_eq!(gap(&more), Some((3, 2, None)));
    }

    #[test]
    fn delivered_packets_are_not_the_puts_own() {
        let pw = userauth(b"password", &[[0u8].as_slice(), &string(b"test")].concat());
        let log = log_of(Role::Server, &[(Dir::In, pw)]);
        assert!(monitor(&log).findings.is_empty());
    }
}
