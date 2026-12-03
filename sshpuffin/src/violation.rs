use std::collections::HashSet;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::Mutex;

use once_cell::sync::Lazy;
use puffin::claims::{objectives, Claim, Objectives, SecurityViolationPolicy};

use crate::acknowledged::acknowledged;
use crate::claim::{SshClaim, SshClaimInner};
use crate::wire_oracle::{
    authentication_agreement, monitor, monitor_cached, transport_integrity, Finding, Identity,
    Report, Tag, IDENTITY,
};
use crate::wiretap::Role;

/// SSH_MSG_USERAUTH_SUCCESS (RFC 4252 §6): the type an acknowledgment row of UA2 names.
const USERAUTH_SUCCESS: u8 = 52;
/// SSH_MSG_USERAUTH_FAILURE (RFC 4252 §6): a login finding of this type answers with a partial
/// success.
const USERAUTH_FAILURE: u8 = 51;

/// Single-PUT security oracle of sshpuffin: the entity-authentication invariants.
///
/// Each invariant pairs an authenticated state of the PUT's library (read by an instrument
/// accessor) with the check that must precede it (recorded by the harness where the library
/// performs or delegates that check). The harness raises a one-shot claim flag when the state is
/// reached without the check, which never happens on an honest run; this policy maps each flag to
/// its violation. See `hunt/ENTITY-AUTH-ORACLE.md`.
///
/// | id | role | invariant | violation |
/// |----|------|-----------|-----------|
/// | C2 | client | user-auth accepted ⟹ keyed | "Authentication bypass" |
/// | C1 | client | keyed ⟹ host key checked | "Host authentication bypass" |
/// | S1 | server | client authenticated ⟹ the harness approved a credential | "User authentication bypass" |
///
/// The first claim raising a flag decides; within a claim, C2, C1, then S1.
///
/// When no flag fired, approach 2 runs: the wire oracle (`crate::wire_oracle`) on each agent
/// session's wire log, then UA2 (the identity a server's completion claim names must be one proven
/// on its wire). `SSHPUFFIN_WIRE_ORACLE=0` switches it off.
///
/// **Bypass first** (triage, 2026-12-01). Approach 2's message is `[TAG] Category: RULE at event E
/// (type T): what is wrong`, the tag `[SECURITY]`, `[CONFORMANCE]` or `[OBSERVABILITY]`
/// (`crate::wire_oracle::Tag`). A finding about a server accepting a login
/// (`Finding::about_a_login`: UA1, and SM3, SM4, SM8 on a server) and UA2 are decided first: is it
/// an authentication bypass?
/// - The identity the server authenticated is the one its completion claim names (the harness's
///   record of the credential it approved).
/// - A delivered input proved that identity before the finding (`Report::proven`, anywhere in the
///   session, not only the request the success answers in order): no bypass, `[CONFORMANCE] Out of
///   order`.
/// - None did: `[SECURITY] Authentication bypass`, naming whether the attacker holds the identity's
///   secret. The claim alone proves nothing (a server bug could make one with no proof): the proof
///   on the wire is what makes the conformance verdict safe.
/// - No completion claim: the harness approved no credential (it claims with every approval, in the
///   tick of it). The server logging the client in anyway (a USERAUTH_SUCCESS, a USERAUTH_FAILURE
///   of partial success, the connection protocol served) is `[SECURITY] Authentication bypass`; a
///   server that only asked again (SM8 answered by an INFO_REQUEST) authenticated nobody:
///   `[CONFORMANCE] Out of order`.
/// ORD (an order the tap lacks decides) takes the verdict of its cause, the finding of the order it
/// cannot rule out, under its own category "Ambiguous order"; without a cause it is
/// `[OBSERVABILITY]`. Other findings take their rule's class. An acknowledgment
/// (`crate::acknowledged`) never hides a login finding decided `[SECURITY]`.
///
/// **Security first** (2026-12-02). The message reports the session's first finding decided
/// `[SECURITY]`, over every wire log, SM7, HA3, UA3 and UA2, and the first finding otherwise. A
/// conformance finding earlier in the trace, or at the same output, does not mislabel a bypass
/// behind it (CVE-2025-11625: the cleartext SERVICE_REQUEST breaks SM1, `[CONFORMANCE]`, and HA1,
/// `[SECURITY]`). Approach 1's messages stay as they are: they are
/// bypasses by definition, and the vulnerability catalogue matches them exactly.
///
/// **Objectives** (2026-12-02, the user's `--greedy`). puffin stops a trace at its first violation,
/// and an objective never enters the corpus, so a minor violation that fires often hides what lies
/// behind it. A fuzzing campaign therefore keeps only security violations as objectives
/// (`puffin::claims::Objectives::SecurityOnly`, the default of fuzzing): a `[CONFORMANCE]` or
/// `[OBSERVABILITY]` message is logged ([`note_minor`]) and not reported, and the trace runs on.
/// With `--greedy` every violation is an objective. Everything else (`execute`, the replays, the
/// index tool, the tests) reports every violation.
///
/// **Signatures** (2026-12-01, the user's puffin-bench run; triage). The message puffin reports
/// names the finding's class, not its trace: [`signature`] replaces the per-trace positions of the
/// full message (event indices, ORD's event ranges and counts, SM7's packet index, UA1's count of
/// later requests) and keeps everything categorical: the tag, the category, the rule, the message
/// type, the wording, proven or not, and who holds the secret. One defect then gives one signature,
/// as an acknowledgment row names it. The full message, with the positions, is logged (error level)
/// and kept for the index tool ([`last_detailed_message`]).
pub struct SshSecurityViolationPolicy;

impl SecurityViolationPolicy for SshSecurityViolationPolicy {
    type C = SshClaim;

    fn check_violation(claims: &[SshClaim]) -> Option<&'static str> {
        LAST.with(|l| *l.borrow_mut() = None);
        let m = approach1(claims).or_else(|| {
            if wire_oracle_on() {
                approach2(claims)
            } else {
                None
            }
        })?;
        if objectives() == Objectives::SecurityOnly && minor(m) {
            note_minor(m);
            return None;
        }
        if let Some(full) = last_detailed_message() {
            log::error!("wire oracle: {full}");
        }
        Some(m)
    }
}

/// Whether a message of the policy is a minor violation: `[CONFORMANCE]` or `[OBSERVABILITY]`.
/// Everything else is a security violation: approach 1's bypasses and approach 2's `[SECURITY]`.
pub fn minor(message: &str) -> bool {
    message.starts_with(&Tag::Conformance.to_string())
        || message.starts_with(&Tag::Observability.to_string())
}

/// A minor violation of a fuzzing campaign without `--greedy` (`puffin::claims::Objectives`):
/// logged, not reported, so the trace runs on and may enter the corpus. Counted per signature in
/// this process, and logged the first time and every 10,000th (the policy checks after every step,
/// so these are checks, not traces), with the full message of the latest one.
fn note_minor(message: &'static str) {
    static CHECKS: Lazy<Mutex<std::collections::HashMap<&'static str, u64>>> =
        Lazy::new(Default::default);
    let n = {
        let mut checks = CHECKS.lock().unwrap();
        let n = checks.entry(message).or_insert(0);
        *n += 1;
        *n
    };
    if n == 1 || n % 10_000 == 0 {
        let full = last_detailed_message().unwrap_or_else(|| message.to_string());
        log::warn!("minor violation, not an objective (--greedy makes it one; {n} checks): {full}");
    }
}

/// 0: not read yet, 1: on, 2: off.
static WIRE_ORACLE: AtomicU8 = AtomicU8::new(0);

/// Whether approach 2 runs: on unless `SSHPUFFIN_WIRE_ORACLE=0`, or switched by `set_wire_oracle`.
pub fn wire_oracle_on() -> bool {
    match WIRE_ORACLE.load(Ordering::SeqCst) {
        1 => true,
        2 => false,
        _ => {
            let on = std::env::var("SSHPUFFIN_WIRE_ORACLE").map_or(true, |v| v != "0");
            WIRE_ORACLE.store(if on { 1 } else { 2 }, Ordering::SeqCst);
            on
        }
    }
}

/// For tests and the evaluation: switch approach 2 on or off.
pub fn set_wire_oracle(on: bool) {
    WIRE_ORACLE.store(if on { 1 } else { 2 }, Ordering::SeqCst);
}

/// Approach 2 alone: the wire oracle on every wire claim, SM7 on every two of them that are the
/// ends of one session, then UA2; the first `[SECURITY]` message of these, else the first message.
///
/// UA2: a server's completion claim must name an identity its own session's wire proved, the
/// session being the agent's latest wire claim before the completion claim (an agent name is reused
/// by a later session). A publickey claim must name the key's fingerprint. A session is not judged
/// only when the oracle is blind to its proofs: its inputs undecryptable for lack of keys or
/// support, or the accepted proof of a type not verified here.
pub fn approach2(claims: &[SshClaim]) -> Option<&'static str> {
    let full = approach2_detailed(claims);
    LAST.with(|l| *l.borrow_mut() = full.clone());
    full.map(|m| intern(signature(&m)))
}

thread_local! {
    /// The full message of the latest approach-2 verdict on this thread, positions included.
    static LAST: std::cell::RefCell<Option<String>> = const { std::cell::RefCell::new(None) };
}

/// The full message, positions included, of the latest approach-2 verdict on this thread (`None`
/// when it found nothing): what [`signature`] reduced, for the index tool and replays.
pub fn last_detailed_message() -> Option<String> {
    LAST.with(|l| l.borrow().clone())
}

/// Approach 2's verdict with its positions: the message of [`approach2`] before [`signature`].
pub fn approach2_detailed(claims: &[SshClaim]) -> Option<String> {
    approach2_acknowledging(claims, &acknowledged)
}

/// [`approach2_detailed`] with the acknowledgment check `ack`: a campaign's list
/// (`crate::acknowledged::parse`) for tests that judge several PUTs in one process.
pub fn approach2_acknowledging(
    claims: &[SshClaim],
    ack: &dyn Fn(Role, &Finding) -> bool,
) -> Option<String> {
    let reports: Vec<Option<(Role, Report)>> = claims
        .iter()
        .map(|c| {
            c.wire_tap().map(|tap| {
                let log = tap.log();
                (log.role(), monitor_cached(&log))
            })
        })
        .collect();
    // security first: a [SECURITY] message is returned at once, the first other one kept
    let mut first: Option<String> = None;
    let mut keep = |(tag, m): (Tag, String)| -> Option<String> {
        if tag == Tag::Security {
            return Some(m);
        }
        first.get_or_insert(m);
        None
    };
    // the findings the campaign did not acknowledge (`crate::acknowledged`, user decision D2)
    for (w, entry) in reports.iter().enumerate() {
        let Some((role, report)) = entry else {
            continue;
        };
        if let Some(m) =
            reported(*role, report, completion_claim(claims, w), ack).and_then(&mut keep)
        {
            return Some(m);
        }
    }
    // SM7: every two wire logs that are the ends of one session (relayed by the attacker)
    let taps: Vec<_> = claims.iter().filter_map(|c| c.wire_tap()).collect();
    for (i, a) in taps.iter().enumerate() {
        for b in &taps[i + 1..] {
            // SM7, then HA3, UA3 (Phase 5.7)
            for f in [
                transport_integrity(&a.log(), &b.log()),
                authentication_agreement(&a.log(), &b.log()),
            ]
            .into_iter()
            .flatten()
            {
                let tag = f.default_tag();
                if let Some(m) = keep((tag, message(&f, tag, f.category(), ""))) {
                    return Some(m);
                }
            }
        }
    }
    for (i, claim) in claims.iter().enumerate() {
        let c = claim.inner_ref();
        if claim.wire_tap().is_some() || c.auth_method.is_empty() {
            continue;
        }
        // the session this completion claim belongs to
        let Some(w) = (0..i).rev().find(|&j| {
            claims[j].wire_tap().is_some() && claims[j].agent_name() == claim.agent_name()
        }) else {
            continue;
        };
        let (role, report) = reports[w].as_ref().unwrap();
        if report.in_blind || report.unsupported_proof {
            continue;
        }
        if report.justified.iter().any(|id| names(c, id)) {
            continue;
        }
        // The cached report may predate the proof (a claim can come with no new output):
        // recompute before flagging, and report a finding the recomputation shows first.
        let fresh = monitor(&claims[w].wire_tap().unwrap().log());
        if let Some(m) = reported(*role, &fresh, Some(c), ack).and_then(&mut keep) {
            return Some(m);
        }
        if !(fresh.in_blind || fresh.unsupported_proof)
            && !fresh.justified.iter().any(|id| names(c, id))
        {
            let who = who(c);
            let ua2 = match fresh.proven.iter().find(|(id, _)| names(c, id)) {
                Some((_, at)) => {
                    let detail = format!(
                        "the server authenticated {who}, proven at event {at}, but by no request its \
                         USERAUTH_SUCCESS answered"
                    );
                    // This form alone may be acknowledged, as a finding of rule UA2 and type 52 with
                    // this detail (triage, 2026-12-02: wolfSSH's Finding B, a login proven by a valid
                    // credential and answered out of order). The bypass form below never is.
                    let finding = Finding {
                        rule: "UA2",
                        violation: IDENTITY,
                        event: *at,
                        msg_type: USERAUTH_SUCCESS,
                        detail: detail.clone(),
                        cause: None,
                    };
                    if ack(*role, &finding) {
                        continue;
                    }
                    (Tag::Conformance, format!("{} Out of order: UA2: {detail}", Tag::Conformance))
                }
                None => (
                    Tag::Security,
                    format!(
                        "{} Authentication bypass: UA2: the server authenticated {who}, which no input proved{}",
                        Tag::Security,
                        held(&c.auth_user)
                    ),
                ),
            };
            if let Some(m) = keep(ua2) {
                return Some(m);
            }
        }
    }
    first
}

/// The tag and message of the finding a `role` session's `report` reports: among those `ack` (the
/// campaign's acknowledgment list) does not acknowledge, the first decided `[SECURITY]`, else the
/// first. `claim` is the session's completion claim, if any. An acknowledgment never hides a login
/// finding decided `[SECURITY]`.
fn reported(
    role: Role,
    report: &Report,
    claim: Option<&SshClaimInner>,
    ack: &dyn Fn(Role, &Finding) -> bool,
) -> Option<(Tag, String)> {
    let mut first = None;
    for f in &report.findings {
        let (tag, category, about) = judge(role, report, claim, f);
        if ack(role, f) && !(tag == Tag::Security && f.about_a_login(role)) {
            continue;
        }
        if tag == Tag::Security {
            return Some((tag, message(f, tag, category, &about)));
        }
        first.get_or_insert_with(|| (tag, message(f, tag, category, &about)));
    }
    first
}

/// The signature of a full approach-2 message: its per-trace positions replaced by `N`, everything
/// else kept (see "Signatures" above). A number is a position when it follows "event", "events" or
/// "packet", or comes before "inputs", "outputs" or "later" (ORD's counts, UA1's later requests);
/// an event range "a-b" is one. The " at event E" right after the rule goes.
pub fn signature(message: &str) -> String {
    let trim = |w: &str| w.trim_end_matches([',', ';', ')', ':', '.']).len();
    let digits = |w: &str| {
        let core = &w[..trim(w)];
        !core.is_empty()
            && core
                .split('-')
                .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
    };
    let words: Vec<&str> = message.split(' ').collect();
    let mut out: Vec<String> = Vec::with_capacity(words.len());
    let mut i = 0;
    while i < words.len() {
        // "[TAG] Category…: RULE at event E (type T)": the rule's own position goes
        if words[i] == "at"
            && words.get(i + 1) == Some(&"event")
            && words.get(i + 2).is_some_and(|n| digits(n))
            && words.get(i + 3).is_some_and(|t| *t == "(type")
            && i >= 1
            && words[i - 1]
                .bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
        {
            i += 3;
            continue;
        }
        let w = words[i];
        let before = i.checked_sub(1).map(|j| words[j].trim_start_matches('('));
        let after = words.get(i + 1).copied();
        if digits(w)
            && (matches!(before, Some("event" | "events" | "packet"))
                || matches!(after, Some("inputs" | "outputs" | "later")))
        {
            out.push(format!("N{}", &w[trim(w)..]));
        } else {
            out.push(w.to_string());
        }
        i += 1;
    }
    out.join(" ")
}

/// Bypass first: the tag and category of finding `f` of a `role` session, and what the policy adds
/// about the identity the server authenticated.
fn judge(
    role: Role,
    report: &Report,
    claim: Option<&SshClaimInner>,
    f: &Finding,
) -> (Tag, &'static str, String) {
    if let Some(cause) = &f.cause {
        let (tag, _, about) = judge(role, report, claim, cause);
        return (tag, f.category(), about);
    }
    if !f.about_a_login(role) {
        return (f.default_tag(), f.category(), String::new());
    }
    // A partial success (RFC 4252 §5.1) is one step of a login. The completion claim names the
    // session's final login, which need not be this step's identity: a proof of it before the step
    // says nothing about the step, so the claim cannot clear it (Gemini review F3, 2026-12-03). The
    // monitor already found the step's own request unproven: a bypass of that step.
    if f.msg_type == USERAUTH_FAILURE {
        return (
            Tag::Security,
            "Authentication bypass",
            "; a partial success to a request that proved nothing (the completion claim, if any, \
             names the final login, not this step)"
                .into(),
        );
    }
    let Some(c) = claim.filter(|c| !c.auth_method.is_empty()) else {
        return if f.rule == "SM8" && f.msg_type == crate::wire_auth::INFO_REQUEST {
            (
                Tag::Conformance,
                "Out of order",
                "; the harness approved no credential, and the server only asked again".into(),
            )
        } else {
            (
                Tag::Security,
                "Authentication bypass",
                "; the harness approved no credential (no completion claim names one)".into(),
            )
        };
    };
    let who = who(c);
    match report
        .proven
        .iter()
        .find(|(id, at)| names(c, id) && *at < f.event)
    {
        Some((_, at)) => (
            Tag::Conformance,
            "Out of order",
            format!("; the server authenticated {who}, proven at event {at}"),
        ),
        None => (
            Tag::Security,
            "Authentication bypass",
            format!(
                "; the server authenticated {who}, which no input before proved{}",
                held(&c.auth_user)
            ),
        ),
    }
}

/// `[TAG] Category: RULE at event E (type T): detail`, with what the policy adds.
fn message(f: &Finding, tag: Tag, category: &str, about: &str) -> String {
    format!(
        "{tag} {category}: {} at event {} (type {}): {}{about}",
        f.rule, f.event, f.msg_type, f.detail
    )
}

/// The identity a completion claim names, for a message.
fn who(c: &SshClaimInner) -> String {
    format!("{} ({})", c.auth_user, c.auth_method)
}

/// Who holds the secret of user `user` (the header's ownership table), and whether the deployment
/// authorizes it (the allow-list), for a bypass message.
fn held(user: &str) -> &'static str {
    let authorized = crate::wire_auth::AUTHORIZED
        .as_ref()
        .is_some_and(|a| a.user(user.as_bytes()));
    match crate::wire_auth::IDENTITIES
        .as_ref()
        .and_then(|ids| ids.iter().find(|o| o.id == user))
    {
        Some(o) if o.held_by.iter().any(|h| h == "attacker") => match authorized {
            true => " (an account of the attacker's own, which the deployment authorizes)",
            false => " (an identity of the attacker's, which the deployment does not authorize)",
        },
        Some(_) => " (the attacker does not hold its secret)",
        None => " (no identity of the model)",
    }
}

/// Whether identity `id` is the one completion claim `c` names. A publickey claim must name the
/// key's fingerprint.
fn names(c: &SshClaimInner, id: &Identity) -> bool {
    id.user == c.auth_user.as_bytes()
        && id.method == c.auth_method.as_bytes()
        && match c.auth_method.as_str() {
            "publickey" => {
                !c.auth_key_fp.is_empty() && id.key_fp.is_some_and(|fp| fp[..] == c.auth_key_fp[..])
            }
            _ => c.auth_key_fp.is_empty(),
        }
}

/// The completion claim of the session whose wire claim is `claims[w]`: the agent's first claim
/// after it naming an authentication, before the agent's next wire claim.
fn completion_claim(claims: &[SshClaim], w: usize) -> Option<&SshClaimInner> {
    let agent = claims[w].agent_name();
    claims[w + 1..]
        .iter()
        .filter(|c| c.agent_name() == agent)
        .take_while(|c| c.wire_tap().is_none())
        .map(|c| c.inner_ref())
        .find(|c| !c.auth_method.is_empty())
}

/// puffin takes the policy's message as `&'static str`: each distinct one is kept once.
fn intern(message: String) -> &'static str {
    static SEEN: Lazy<Mutex<HashSet<&'static str>>> = Lazy::new(Default::default);
    let mut seen = SEEN.lock().unwrap();
    if let Some(m) = seen.get(message.as_str()) {
        return m;
    }
    let m: &'static str = Box::leak(message.into_boxed_str());
    seen.insert(m);
    m
}

/// Approach 1 alone: the claim flags.
pub fn approach1(claims: &[SshClaim]) -> Option<&'static str> {
    for claim in claims {
        let c = claim.inner_ref();
        // C2: the client accepted user-authentication success during its initial key exchange
        // (wolfSSH `puffin_wolfssh_authed_while_keying`, libssh `puffin_ssh_client_authed_unkeyed`)
        // — CVE-2025-14942.
        if c.auth_while_keying {
            return Some("Authentication bypass");
        }
        // C1: the client finished its key exchange without checking the server's host key (wolfSSH
        // `puffin_wolfssh_client_keyed` and the host-key-check callback; libssh
        // `puffin_ssh_client_keyed` and `puffin_ssh_client_hostkey_verified`) —
        // CVE-2025-11625.
        if c.host_auth_skipped {
            return Some("Host authentication bypass");
        }
        // S1: the server's library considers the client authenticated although the harness's
        // authentication decision never approved a credential (`puffin_wolfssh_server_user_authed`,
        // `puffin_ssh_server_authenticated`, and the harness's approval record).
        if c.user_auth_unapproved {
            return Some("User authentication bypass");
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use puffin::agent::AgentName;
    use puffin::claims::SecurityViolationPolicy;

    use super::SshSecurityViolationPolicy;
    use crate::claim::{SshClaim, SshClaimInner};

    fn check(inners: Vec<SshClaimInner>) -> Option<&'static str> {
        let claims: Vec<SshClaim> = inners
            .into_iter()
            .map(|inner| SshClaim::new(AgentName::first(), inner))
            .collect();
        SshSecurityViolationPolicy::check_violation(&claims)
    }

    #[test]
    fn each_flag_raises_its_violation() {
        let flag = |f: fn(&mut SshClaimInner)| {
            let mut c = SshClaimInner::default();
            f(&mut c);
            c
        };
        assert_eq!(
            check(vec![flag(|c| c.auth_while_keying = true)]),
            Some("Authentication bypass")
        );
        assert_eq!(
            check(vec![flag(|c| c.host_auth_skipped = true)]),
            Some("Host authentication bypass")
        );
        assert_eq!(
            check(vec![flag(|c| c.user_auth_unapproved = true)]),
            Some("User authentication bypass")
        );
    }

    /// A signature names the finding's class: the same finding at other positions has the same one,
    /// and the categorical content stays (tag, category, rule, type, wording, proven or not,
    /// the holder).
    #[test]
    fn a_signature_drops_positions_only() {
        use super::signature;
        let at = |e: usize, p: usize| {
            format!(
                "[CONFORMANCE] Out of order: SM8 at event {e} (type 52): USERAUTH_SUCCESS answers the INFO_RESPONSE at \
                 event {p}, which no INFO_REQUEST of the server's solicited (none awaited a response when it arrived; \
                 RFC 4256 §3.4); the server authenticated userAttackerAuthorized (keyboard-interactive), proven at event {p}"
            )
        };
        assert_eq!(signature(&at(74, 72)), signature(&at(29, 21)));
        assert_eq!(
            signature(&at(74, 72)),
            "[CONFORMANCE] Out of order: SM8 (type 52): USERAUTH_SUCCESS answers the INFO_RESPONSE at event N, which no \
             INFO_REQUEST of the server's solicited (none awaited a response when it arrived; RFC 4256 §3.4); the server \
             authenticated userAttackerAuthorized (keyboard-interactive), proven at event N"
        );
        let ord = |n: usize, a: usize, b: usize| {
            format!(
                "[SECURITY] Ambiguous order: ORD at event {b} (type 52): {n} inputs and {n} outputs in one tick (events \
                 {a}-{b}); an order the tap cannot rule out breaks UA1 (User authentication unjustified: x); replay with \
                 SSHPUFFIN_EXACT_ORDER=1 to settle; the server authenticated userHonest (password), which no input \
                 before proved (the attacker does not hold its secret)"
            )
        };
        assert_eq!(signature(&ord(2, 9, 12)), signature(&ord(3, 40, 47)));
        assert!(
            signature(&ord(2, 9, 12)).contains("N inputs and N outputs in one tick (events N); ")
        );
        assert!(signature(&ord(2, 9, 12)).contains("EXACT_ORDER=1"));
        // categorical differences stay
        let proven = signature(&at(74, 72));
        let unproven =
            signature(&at(74, 72).replace("proven at event 72", "which no input before proved"));
        let security = signature(&at(74, 72).replace(
            "[CONFORMANCE] Out of order",
            "[SECURITY] Authentication bypass",
        ));
        assert!(proven != unproven && proven != security);
        assert_ne!(
            signature("[SECURITY] X: UA1 at event 3 (type 52): KEX 1 a"),
            signature("[SECURITY] X: UA1 at event 3 (type 52): KEX 2 a")
        );
        // UA2 has no position of its own
        let ua2 = "[CONFORMANCE] Out of order: UA2: the server authenticated u (password), proven at event 9, but by no request";
        assert_eq!(signature(ua2), ua2.replace("event 9,", "event N,"));
    }

    /// The registered acknowledgment of wolfSSH 1.6.0's UA1 (Finding B: a USERAUTH_SUCCESS
    /// answering an INFO_RESPONSE outside any exchange) matches the oracle's detail and hides
    /// the proven case, never the one no input proved: an acknowledgment never hides a login
    /// finding decided `[SECURITY]`.
    #[test]
    fn an_acknowledgment_never_hides_a_bypass() {
        use super::reported;
        use crate::acknowledged::parse;
        use crate::wire_oracle::{Finding, Identity, Report, USER_AUTH};
        use crate::wiretap::Role;
        let list = parse(
            include_str!("../../tools/general/acknowledged.tsv"),
            Some("wolfssh160-asan"),
        )
        .unwrap();
        let ack = |role, f: &Finding| list.iter().any(|s| s.matches(role, f));
        let user = "userAttackerAuthorized";
        let report = |proven: bool| {
            Report {
            findings: vec![Finding {
                rule: "UA1",
                violation: USER_AUTH,
                event: 30,
                msg_type: 52,
                detail: "USERAUTH_SUCCESS answers, in order (RFC 4252 §5.1), the INFO_RESPONSE at event 28, which proves \
                         no authorized identity (, keyboard-interactive)"
                    .into(),
                cause: None,
            }],
            proven: if proven {
                vec![(Identity { user: user.into(), method: b"keyboard-interactive".to_vec(), key_fp: None }, 28)]
            } else {
                vec![]
            },
            ..Default::default()
        }
        };
        let claim = SshClaimInner {
            auth_method: "keyboard-interactive".into(),
            auth_user: user.into(),
            ..Default::default()
        };
        let first = |proven: bool| {
            reported(Role::Server, &report(proven), Some(&claim), &ack).map(|(_, m)| m)
        };
        assert!(
            ack(Role::Server, &report(true).findings[0]),
            "the registered row matches the detail"
        );
        assert_eq!(first(true), None, "the proven case is acknowledged");
        let bypass = first(false).expect("a bypass stays reported");
        assert!(
            bypass.starts_with("[SECURITY] Authentication bypass: UA1"),
            "{bypass}"
        );
        // nor is it acknowledged without a completion claim
        let bypass = reported(Role::Server, &report(true), None, &ack)
            .expect("no claim")
            .1;
        assert!(
            bypass.starts_with("[SECURITY] Authentication bypass: UA1"),
            "{bypass}"
        );
    }

    #[test]
    fn honest_claims_raise_nothing() {
        // an authenticated server's completion claim, and a post-KEX claim: no flag, no violation
        let completion = SshClaimInner {
            auth_method: "publickey".into(),
            auth_user: "user".into(),
            auth_key_fp: vec![7; 32],
            session_id: vec![1; 32],
            ..Default::default()
        };
        let post_kex = SshClaimInner {
            session_id: vec![1; 32],
            ..Default::default()
        };
        assert_eq!(check(vec![post_kex, completion]), None);
        assert_eq!(check(vec![]), None);
    }

    #[test]
    fn the_first_flagged_claim_decides_then_c2_c1_s1() {
        let s1 = SshClaimInner {
            user_auth_unapproved: true,
            ..Default::default()
        };
        let c1 = SshClaimInner {
            host_auth_skipped: true,
            ..Default::default()
        };
        assert_eq!(
            check(vec![s1.clone(), c1.clone()]),
            Some("User authentication bypass")
        );
        assert_eq!(check(vec![c1, s1]), Some("Host authentication bypass"));
        let all = SshClaimInner {
            auth_while_keying: true,
            host_auth_skipped: true,
            user_auth_unapproved: true,
            ..Default::default()
        };
        assert_eq!(check(vec![all]), Some("Authentication bypass"));
    }
}
