use std::sync::atomic::{AtomicU8, Ordering};

use puffin::claims::{Claim, SecurityViolationPolicy};

use std::collections::HashSet;
use std::sync::Mutex;

use once_cell::sync::Lazy;

use crate::acknowledged::acknowledged;
use crate::claim::{SshClaim, SshClaimInner};
use crate::wire_oracle::{authentication_agreement, monitor, monitor_cached, transport_integrity, Finding, Identity, Report, Tag};
use crate::wiretap::Role;

/// Single-PUT security oracle of sshpuffin: the entity-authentication invariants.
///
/// Each invariant pairs an authenticated state of the PUT's library (read by an instrument accessor)
/// with the check that must precede it (recorded by the harness where the library performs or
/// delegates that check). The harness raises a one-shot claim flag when the state is reached without
/// the check, which never happens on an honest run; this policy maps each flag to its violation.
/// See `hunt/ENTITY-AUTH-ORACLE.md`.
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
/// (`crate::wire_oracle::Tag`). A finding about a server accepting a login (`Finding::about_a_login`:
/// UA1, and SM3, SM4, SM8 on a server) and UA2 are decided first: is it an authentication bypass?
/// - The identity the server authenticated is the one its completion claim names (the harness's
///   record of the credential it approved).
/// - A delivered input proved that identity before the finding (`Report::proven`, anywhere in the
///   session, not only the request the success answers in order): no bypass, `[CONFORMANCE] Out of
///   order`.
/// - None did: `[SECURITY] Authentication bypass`, naming whether the attacker holds the identity's
///   secret. The claim alone proves nothing (a server bug could make one with no proof): the proof on
///   the wire is what makes the conformance verdict safe.
/// - No completion claim: the harness approved no credential (it claims with every approval, in the
///   tick of it). The server logging the client in anyway (a USERAUTH_SUCCESS, a USERAUTH_FAILURE of
///   partial success, the connection protocol served) is `[SECURITY] Authentication bypass`; a server
///   that only asked again (SM8 answered by an INFO_REQUEST) authenticated nobody: `[CONFORMANCE] Out
///   of order`.
/// ORD (an order the tap lacks decides) takes the verdict of its cause, the finding of the order it
/// cannot rule out, under its own category "Ambiguous order"; without a cause it is
/// `[OBSERVABILITY]`. Other findings take their rule's class. An acknowledgment (`crate::acknowledged`) never hides a
/// login finding decided `[SECURITY]`. Approach 1's messages stay as they are: they are bypasses by
/// definition, and the vulnerability catalogue matches them exactly.
pub struct SshSecurityViolationPolicy;

impl SecurityViolationPolicy for SshSecurityViolationPolicy {
    type C = SshClaim;

    fn check_violation(claims: &[SshClaim]) -> Option<&'static str> {
        approach1(claims).or_else(|| if wire_oracle_on() { approach2(claims) } else { None })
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

/// Approach 2 alone: the wire oracle on every wire claim, SM7 on every two of them that are the ends
/// of one session, then UA2.
///
/// UA2: a server's completion claim must name an identity its own session's wire proved, the
/// session being the agent's latest wire claim before the completion claim (an agent name is reused
/// by a later session). A publickey claim must name the key's fingerprint. A session is not judged
/// only when the oracle is blind to its proofs: its inputs undecryptable for lack of keys or support,
/// or the accepted proof of a type not verified here.
pub fn approach2(claims: &[SshClaim]) -> Option<&'static str> {
    let reports: Vec<Option<(Role, Report)>> = claims
        .iter()
        .map(|c| {
            c.wire_tap().map(|tap| {
                let log = tap.log();
                (log.role(), monitor_cached(&log))
            })
        })
        .collect();
    // the first finding the campaign did not acknowledge (`crate::acknowledged`, user decision D2)
    for (w, entry) in reports.iter().enumerate() {
        let Some((role, report)) = entry else { continue };
        if let Some(message) = first_message(*role, report, completion_claim(claims, w)) {
            return Some(message);
        }
    }
    // SM7: every two wire logs that are the ends of one session (relayed by the attacker)
    let taps: Vec<_> = claims.iter().filter_map(|c| c.wire_tap()).collect();
    for (i, a) in taps.iter().enumerate() {
        for b in &taps[i + 1..] {
            if let Some(f) = transport_integrity(&a.log(), &b.log()) {
                return Some(intern(message(&f, f.default_tag(), f.category(), "")));
            }
            // HA3, UA3 (Phase 5.7)
            if let Some(f) = authentication_agreement(&a.log(), &b.log()) {
                return Some(intern(message(&f, f.default_tag(), f.category(), "")));
            }
        }
    }
    for (i, claim) in claims.iter().enumerate() {
        let c = claim.inner_ref();
        if claim.wire_tap().is_some() || c.auth_method.is_empty() {
            continue;
        }
        // the session this completion claim belongs to
        let Some(w) = (0..i)
            .rev()
            .find(|&j| claims[j].wire_tap().is_some() && claims[j].agent_name() == claim.agent_name())
        else {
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
        if let Some(message) = first_message(*role, &fresh, Some(c)) {
            return Some(message);
        }
        if !(fresh.in_blind || fresh.unsupported_proof) && !fresh.justified.iter().any(|id| names(c, id)) {
            let who = who(c);
            return Some(intern(match fresh.proven.iter().find(|(id, _)| names(c, id)) {
                Some((_, at)) => format!(
                    "{} Out of order: UA2: the server authenticated {who}, proven at event {at}, but by no request \
                     its USERAUTH_SUCCESS answered",
                    Tag::Conformance
                ),
                None => format!(
                    "{} Authentication bypass: UA2: the server authenticated {who}, which no input proved{}",
                    Tag::Security,
                    held(&c.auth_user)
                ),
            }));
        }
    }
    None
}

/// The message of the first finding of a `role` session's `report` the campaign did not
/// acknowledge, `claim` being the session's completion claim, if any.
fn first_message(role: Role, report: &Report, claim: Option<&SshClaimInner>) -> Option<&'static str> {
    for f in &report.findings {
        let (tag, category, about) = judge(role, report, claim, f);
        if acknowledged(role, f) && !(tag == Tag::Security && f.about_a_login(role)) {
            continue;
        }
        return Some(intern(message(f, tag, category, &about)));
    }
    None
}

/// Bypass first: the tag and category of finding `f` of a `role` session, and what the policy adds
/// about the identity the server authenticated.
fn judge(role: Role, report: &Report, claim: Option<&SshClaimInner>, f: &Finding) -> (Tag, &'static str, String) {
    if let Some(cause) = &f.cause {
        let (tag, _, about) = judge(role, report, claim, cause);
        return (tag, f.category(), about);
    }
    if !f.about_a_login(role) {
        return (f.default_tag(), f.category(), String::new());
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
    match report.proven.iter().find(|(id, at)| names(c, id) && *at < f.event) {
        Some((_, at)) => (Tag::Conformance, "Out of order", format!("; the server authenticated {who}, proven at event {at}")),
        None => (
            Tag::Security,
            "Authentication bypass",
            format!("; the server authenticated {who}, which no input before proved{}", held(&c.auth_user)),
        ),
    }
}

/// `[TAG] Category: RULE at event E (type T): detail`, with what the policy adds.
fn message(f: &Finding, tag: Tag, category: &str, about: &str) -> String {
    format!("{tag} {category}: {} at event {} (type {}): {}{about}", f.rule, f.event, f.msg_type, f.detail)
}

/// The identity a completion claim names, for a message.
fn who(c: &SshClaimInner) -> String {
    format!("{} ({})", c.auth_user, c.auth_method)
}

/// Who holds the secret of user `user` (the header's ownership table), and whether the deployment
/// authorizes it (the allow-list), for a bypass message.
fn held(user: &str) -> &'static str {
    let authorized = crate::wire_auth::AUTHORIZED.as_ref().is_some_and(|a| a.user(user.as_bytes()));
    match crate::wire_auth::IDENTITIES.as_ref().and_then(|ids| ids.iter().find(|o| o.id == user)) {
        Some(o) if o.held_by.iter().any(|h| h == "attacker") => match authorized {
            true => " (an account of the attacker's own, which the deployment authorizes)",
            false => " (an identity of the attacker's, which the deployment does not authorize)",
        },
        Some(_) => " (the attacker does not hold its secret)",
        None => " (no identity of the model)",
    }
}

/// Whether identity `id` is the one completion claim `c` names. A publickey claim must name the key's
/// fingerprint.
fn names(c: &SshClaimInner, id: &Identity) -> bool {
    id.user == c.auth_user.as_bytes()
        && id.method == c.auth_method.as_bytes()
        && match c.auth_method.as_str() {
            "publickey" => !c.auth_key_fp.is_empty() && id.key_fp.is_some_and(|fp| fp[..] == c.auth_key_fp[..]),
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
            // `puffin_wolfssh_client_keyed` and the host-key-check callback; libssh `puffin_ssh_client_keyed`
            // and `puffin_ssh_client_hostkey_verified`) — CVE-2025-11625.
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
