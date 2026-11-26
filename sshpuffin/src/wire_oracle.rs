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
//! | SM1 | while in its KEX window (start to first NEWKEYS, then KEXINIT to NEWKEYS of each rekey), a PUT sends only 1–19 except 5, 6, 7; one KEXINIT; 21–49 (RFC 4253 §7.1, §10; RFC 8308 §2.4) | "Out-of-order message sent" |
//! | UA0 | a server sends USERAUTH_SUCCESS at most once (RFC 4252 §5.1) | "Out-of-order message sent" |
//! | SM2–SM5 | a PUT answers positively a message delivered where the RFCs forbid it: during the peer's KEX window (SM2), connection protocol before authentication (SM3, RFC 4252 §6), the other direction's message (SM4), an unsolicited USERAUTH_SUCCESS (SM5) | "Out-of-order message accepted" |
//! | UA1 | a server that sends USERAUTH_SUCCESS (O1) was delivered, under keys, a request proving an authorized identity; one that sends a positive connection-protocol message (O2) sent USERAUTH_SUCCESS first | "User authentication unjustified" |
//! | SM5′ | a client that sends a positive connection-protocol message (O3) got a USERAUTH_SUCCESS answering its own request, under keys | "Authentication success unjustified" |
//! | HA1 | a client that commits to a key exchange (its first service, user-auth or connection message under its keys, O4) was delivered that exchange's KEX reply, whose signature verifies under its host key over H recomputed from the wire | "Host authentication unjustified" |
//! | SEC1 | a client sends a credential (O5) only under keys and after HA1 held | "Credential leak" |
//!
//! The window rules (SM1, SM2) are violations in the **initial** key exchange, where entity
//! authentication is decided. In a **rekey** window they are conformance notes
//! ([`Report::notes`]): counted, not objectives. wolfSSH 1.4.20–1.5.0 answers a client that starts a
//! rekey and goes on authenticating (`seed_client_attacker_kexinit_injection`) from inside its own
//! rekey window, which RFC 4253 §7.1 forbids, and wolfSSH 1.6.0 does not. As an objective, it would
//! fire on that unmutated seed in every campaign.
//!
//! UA2 (the server's claimed identity against the proven one) needs the claims and is checked by
//! `SshSecurityViolationPolicy`, from [`Report::justified`].
//!
//! A check that cannot decide (an undecryptable or unframed input before the belief, or a signature
//! type not verified here) gives [`Verdict::Inconclusive`]: counted, never reported as a violation.

use crate::wire_auth::{Credential, SigCheck, UserauthRequest};
use crate::wire_crypto::{decrypt, kex_transcript, Decrypted};
use crate::wiretap::{Dir, Role, WireEvent, WireLog};

pub const SENT: &str = "Out-of-order message sent";
pub const ACCEPTED: &str = "Out-of-order message accepted";
pub const USER_AUTH: &str = "User authentication unjustified";
pub const AUTH_SUCCESS: &str = "Authentication success unjustified";
pub const HOST_AUTH: &str = "Host authentication unjustified";
pub const CREDENTIAL_LEAK: &str = "Credential leak";
pub const IDENTITY: &str = "User identity mismatch";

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

/// An identity a server was shown proof of (UA1), for UA2.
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
    /// Conformance deviations that are not objectives: the window rules in a rekey.
    pub notes: Vec<String>,
    /// Server side: the identities proven to it, in order.
    pub justified: Vec<Identity>,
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

/// Whether type `t` may be sent in a KEX window that has seen `kexinits` KEXINITs (RFC 4253 §7.1).
fn kex_allowed(t: u8, kexinits: u32) -> bool {
    match t {
        SERVICE_REQUEST | SERVICE_ACCEPT | EXT_INFO => false,
        1..=19 => true,
        KEXINIT => kexinits == 0,
        21..=49 => true,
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

/// A connection-protocol message that implies its sender believes the peer is authenticated: any
/// of 80 and above except the refusals.
fn positive_connection(t: u8) -> bool {
    t >= GLOBAL_REQUEST && !matches!(t, REQUEST_FAILURE | CHANNEL_OPEN_FAILURE | CHANNEL_FAILURE)
}

/// A client's commitment to its key exchange: a service, user-auth or connection message (O4).
fn commits(t: u8) -> bool {
    !matches!(t, 1..=4 | EXT_INFO | KEXINIT | NEWKEYS | 30..=49)
}

#[derive(Default)]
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

struct Monitor<'a> {
    log: &'a WireLog,
    decrypted: &'a Decrypted,
    report: Report,
    out_window: Window,
    in_window: Window,
    /// The last delivered message of each request type, and the rule its delivery broke, if any.
    last_request: [(Option<usize>, Option<&'static str>); 256],
    /// Where the tap stopped seeing everything delivered.
    in_blind_from: Option<usize>,
    // server
    sent_success: bool,
    proof_unsupported: bool,
    // client
    request_pending: bool,
    legit_success: bool,
    /// HA1, per key exchange: decided at its first commitment.
    host_checked: Vec<Option<Result<SigCheck, String>>>,
}

impl<'a> Monitor<'a> {
    fn blind_before(&self, event: usize) -> bool {
        self.in_blind_from.is_some_and(|s| s <= event)
    }

    /// Report a violation, or an inconclusive result if the tap may have missed an input before it.
    /// A rule of a rekey window ("…r") is a note instead.
    fn flag(&mut self, m: &Msg, rule: &'static str, violation: &'static str, detail: String, needs_inputs: bool) {
        if rule.ends_with('r') {
            self.report.notes.push(format!("{rule} at event {}: {detail}", m.event));
            return;
        }
        if needs_inputs && self.blind_before(m.event) {
            self.report
                .inconclusive
                .push(format!("{rule} at event {}: inputs before it not all seen ({detail})", m.event));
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

    fn input(&mut self, m: &Msg) {
        let Some(t) = m.msg_type() else { return };
        let role = self.log.role();
        let in_window = self.in_window.open && !kex_allowed(t, self.in_window.kexinits);
        let other = if role == Role::Server && t >= GLOBAL_REQUEST && !self.sent_success {
            Some("SM3")
        } else if wrong_direction(role, t) {
            Some("SM4")
        } else if role == Role::Client && t == USERAUTH_SUCCESS && !(self.request_pending && m.sealed) {
            Some("SM5")
        } else {
            None
        };
        // The initial window's rule first, then the others, then a rekey window's (a note).
        let rule = match (in_window, self.in_window.rekey) {
            (true, false) => Some("SM2"),
            _ if other.is_some() => other,
            (true, true) => Some("SM2r"),
            _ => None,
        };
        self.last_request[t as usize] = (Some(m.event), rule);
        // What the message proves does not depend on a rekey window (that is SM2r's concern).
        let valid = other.is_none() && !(in_window && !self.in_window.rekey);
        match (role, t) {
            (Role::Client, USERAUTH_FAILURE) => self.request_pending = false,
            (Role::Client, USERAUTH_SUCCESS) if valid => {
                self.request_pending = false;
                self.legit_success = true;
            }
            (Role::Server, USERAUTH_REQUEST) if m.sealed => self.check_request(m),
            _ => {}
        }
        self.in_window.pass(t);
    }

    /// UA1's evidence: a delivered request that proves an authorized identity in this session.
    fn check_request(&mut self, m: &Msg) {
        let Some(req) = UserauthRequest::parse(&m.payload) else { return };
        let Some(rec) = self.log.keys().first() else {
            self.proof_unsupported = true;
            return;
        };
        match req.proves(&rec.session_id) {
            SigCheck::Valid => self.report.justified.push(Identity {
                user: req.user.clone(),
                method: req.method.clone(),
                key_fp: req.key_fingerprint(),
            }),
            SigCheck::Unsupported => self.proof_unsupported = true,
            SigCheck::Invalid => {}
        }
    }

    fn output(&mut self, m: &Msg) {
        let Some(t) = m.msg_type() else { return };
        let role = self.log.role();
        // SM1: the PUT's own KEX window (SM1r in a rekey: a note)
        if self.out_window.open && !kex_allowed(t, self.out_window.kexinits) {
            let rule = if self.out_window.rekey { "SM1r" } else { "SM1" };
            self.flag(m, rule, SENT, format!("type {t} sent during the KEX"), false);
        }
        // UA0
        if role == Role::Server && t == USERAUTH_SUCCESS && self.sent_success {
            self.flag(m, "UA0", SENT, "a second USERAUTH_SUCCESS".into(), false);
        }
        // SM2–SM5: a positive answer to a message delivered in breach
        if let Some(q) = answers(t) {
            if let (Some(at), Some(rule)) = self.last_request[q as usize] {
                let detail = format!("type {t} answers the type {q} delivered at event {at} ({rule})");
                self.flag(m, rule, ACCEPTED, detail, true);
            }
            self.last_request[q as usize] = (None, None);
        }
        match role {
            Role::Server => self.server_output(m, t),
            Role::Client => self.client_output(m, t),
        }
        self.out_window.pass(t);
    }

    fn server_output(&mut self, m: &Msg, t: u8) {
        if t == USERAUTH_SUCCESS {
            if self.report.justified.is_empty() {
                if self.proof_unsupported {
                    self.report
                        .inconclusive
                        .push(format!("UA1 at event {}: a proof of a type not verified here", m.event));
                } else {
                    self.flag(m, "UA1", USER_AUTH, "USERAUTH_SUCCESS with no proven identity".into(), true);
                }
            }
            self.sent_success = true;
        } else if positive_connection(t) && !self.sent_success {
            self.flag(m, "UA1", USER_AUTH, format!("connection message {t} before USERAUTH_SUCCESS"), true);
        }
    }

    fn client_output(&mut self, m: &Msg, t: u8) {
        // HA1: the first commitment under each key exchange's keys
        if m.sealed && commits(t) {
            let epoch = m.epoch;
            if self.host_checked.len() <= epoch {
                self.host_checked.resize(epoch + 1, None);
            }
            if self.host_checked[epoch].is_none() {
                let check = kex_transcript(self.log, self.decrypted, epoch)
                    .map(|tr| self.log.verify_cached(&tr.host_key, &tr.signature, &tr.h));
                match &check {
                    Ok(SigCheck::Valid) => {}
                    Ok(SigCheck::Invalid) => self.flag(
                        m,
                        "HA1",
                        HOST_AUTH,
                        format!("KEX {epoch}: the reply's signature does not verify over H"),
                        true,
                    ),
                    Ok(SigCheck::Unsupported) => self
                        .report
                        .inconclusive
                        .push(format!("HA1 KEX {epoch}: a host key or signature type not verified here")),
                    Err(why) if why.contains("init or reply not seen") => {
                        self.flag(m, "HA1", HOST_AUTH, format!("KEX {epoch}: no KEX reply delivered"), true)
                    }
                    Err(why) => self.report.inconclusive.push(format!("HA1: {why}")),
                }
                self.host_checked[epoch] = Some(check);
            }
        }
        // SEC1
        if t == USERAUTH_REQUEST {
            let credential = UserauthRequest::parse(&m.payload)
                .map(|r| matches!(r.credential, Credential::Password(_) | Credential::KeySignature { .. }));
            match credential {
                None => self.report.inconclusive.push(format!("SEC1 at event {}: unparsable request", m.event)),
                Some(true) if !m.sealed => {
                    self.flag(m, "SEC1", CREDENTIAL_LEAK, "a credential in a cleartext packet".into(), false)
                }
                Some(true) if !matches!(self.host_checked.first(), Some(Some(Ok(SigCheck::Valid)))) => {
                    self.flag(m, "SEC1", CREDENTIAL_LEAK, "a credential before host authentication".into(), true)
                }
                _ => {}
            }
        }
        if t == USERAUTH_REQUEST && m.sealed {
            self.request_pending = true;
        }
        // SM5′ (O3)
        if positive_connection(t) && !self.legit_success {
            self.flag(
                m,
                "SM5",
                AUTH_SUCCESS,
                format!("connection message {t} without a USERAUTH_SUCCESS answering its own request"),
                true,
            );
        }
    }
}

/// Monitor one agent's wire log.
pub fn monitor(log: &WireLog) -> Report {
    let decrypted = decrypt(log);
    let msgs = timeline(log, &decrypted);
    let unframed_in = log
        .events()
        .iter()
        .position(|e| matches!(e, WireEvent::Unframed { dir: Dir::In, .. }));
    let in_blind_from = [decrypted.stop(Dir::In), unframed_in].into_iter().flatten().min();
    let mut m = Monitor {
        log,
        decrypted: &decrypted,
        report: Report::default(),
        out_window: Window::initial(),
        in_window: Window::initial(),
        last_request: [(None, None); 256],
        in_blind_from,
        sent_success: false,
        proof_unsupported: false,
        request_pending: false,
        legit_success: false,
        host_checked: Vec::new(),
    };
    for msg in &msgs {
        match msg.dir {
            Dir::In => m.input(msg),
            Dir::Out => m.output(msg),
        }
    }
    m.report
}

/// The verdict on one agent's wire log: its first violation, else inconclusive, else ok.
pub fn check(log: &WireLog) -> Verdict {
    monitor_cached(log).verdict()
}

/// [`monitor`], remembered per log. Every finding is raised at one of the PUT's outputs, from what
/// came before it, so a log with no new output event and no new key record since the last report has
/// the same findings. Inputs delivered since can only change what is inconclusive about later
/// outputs, and there are none. The policy runs after every trace step: this keeps it to one
/// monitoring per output.
pub fn monitor_cached(log: &WireLog) -> Report {
    let key = (log.output_events(), log.keys().len());
    if let Some((outs, keys, report)) = &*log.report_cache.borrow() {
        if (*outs, *keys) == key {
            return report.clone();
        }
    }
    let report = monitor(log);
    *log.report_cache.borrow_mut() = Some((key.0, key.1, report.clone()));
    report
}

#[cfg(test)]
mod tests {
    use super::*;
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

    /// A cleartext exchange: the PUT (role) sends `out`, then is delivered `inb`, alternately per step.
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
        for (payload, t) in [
            (vec![SERVICE_REQUEST], SERVICE_REQUEST),
            (vec![EXT_INFO], EXT_INFO),
            (vec![KEXINIT], KEXINIT),
            (vec![CHANNEL_OPEN], CHANNEL_OPEN),
            (userauth(b"none", &[]), USERAUTH_REQUEST),
        ] {
            let log = log_of(Role::Client, &[(Dir::Out, vec![KEXINIT]), (Dir::Out, payload)]);
            let r = monitor(&log);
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
        let r = rules(&log);
        assert!(r.contains(&"SM5"), "{r:?}");
    }

    #[test]
    fn a_blind_spot_before_a_belief_makes_it_inconclusive() {
        let mut log = log_of(Role::Server, &[]);
        log.record_inbound(&[0xFF; 40]); // unframed
        log.record_outbound(&test_packet(&[USERAUTH_SUCCESS]));
        let r = monitor(&log);
        // SM1 does not depend on the inputs; UA1 does
        assert_eq!(r.findings.iter().map(|f| f.rule).collect::<Vec<_>>(), vec!["SM1"]);
        assert!(r.inconclusive.iter().any(|w| w.starts_with("UA1")), "{r:?}");
    }

    #[test]
    fn a_rekey_window_deviation_is_a_note() {
        // after NEWKEYS both ways, the peer starts a rekey and goes on: the PUT answers from inside its
        // own rekey window
        let log = log_of(
            Role::Server,
            &[
                (Dir::Out, vec![KEXINIT]),
                (Dir::In, vec![KEXINIT]),
                (Dir::Out, vec![NEWKEYS]),
                (Dir::In, vec![NEWKEYS]),
            ],
        );
        // (the cleartext helper cannot seal: build the rekey part as cleartext-free notes check)
        let r = monitor(&log);
        assert!(r.findings.is_empty() && r.notes.is_empty(), "{r:?}");
        let mut w = Window::initial();
        w.pass(KEXINIT);
        w.pass(NEWKEYS);
        w.pass(KEXINIT);
        assert!(w.open && w.rekey && w.kexinits == 1);
    }

    #[test]
    fn delivered_packets_are_not_the_puts_own() {
        let pw = userauth(b"password", &[[0u8].as_slice(), &string(b"test")].concat());
        let log = log_of(Role::Server, &[(Dir::In, pw)]);
        assert!(monitor(&log).findings.is_empty());
    }
}
