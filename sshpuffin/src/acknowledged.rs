//! Acknowledged findings: user decision D2 of 2026-11-27 (`hunt/WIRE-ORACLE-REFINEMENT-RESPONSE.md`
//! §5 and §8).
//!
//! A violation stops the trace and keeps the input out of the corpus (the response's §2). So a
//! finding already triaged as real, that fires on a common state, hides everything behind it. Per
//! campaign, the exact signatures of such findings can be acknowledged:
//! - the policy no longer reports them, and a later finding of the trace that is not acknowledged
//!   still fires;
//! - the monitor's report keeps them, so triage tools still see them;
//! - they are counted in the log: the first check that skips each signature, then every 10,000th
//!   (the policy checks after every step, so these are checks, not traces).
//!
//! **The list:** `SSHPUFFIN_ACKNOWLEDGED=<file>`, `#` comments, one tab-separated line per
//! signature: `put role rule type detail`.
//! - `put` is a prefix of the campaign's PUT name. With `SSHPUFFIN_ACKNOWLEDGED_PUT` set (the
//!   campaign's PUT), the lines of other PUTs are left out.
//! - `role` is `Client` or `Server`.
//! - `type` is the finding's message type, or `*` for any (FR2, 2026-12-02: a PUT goes on after an
//!   undersized packet with whatever comes next; the detail then names the packet's shape).
//! - `detail` is a fixed piece of its detail.
//!
//! UA2, the policy's (`crate::violation`), is matched as a finding of rule `UA2` and type 52 whose
//! detail is its message after "UA2: ", and only in its `[CONFORMANCE]` form ("..., proven at event
//! N, but by no request its USERAUTH_SUCCESS answered"): the `[SECURITY]` form ("which no input
//! proved") is never checked against the list (triage, 2026-12-02).
//!
//! All must match. A different bug behind the same signature is the price, so the signatures are
//! narrow. A list that does not parse stops the campaign at its first check (a panic), not
//! silently.

use std::sync::Mutex;

use once_cell::sync::Lazy;

use crate::wire_oracle::Finding;
use crate::wiretap::Role;

/// One acknowledged finding: all fields must match.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signature {
    pub role: Role,
    pub rule: String,
    /// `None` for any type (`*`).
    pub msg_type: Option<u8>,
    /// A fixed piece of the finding's detail.
    pub detail: String,
}

impl Signature {
    pub fn matches(&self, role: Role, f: &Finding) -> bool {
        self.role == role
            && self.rule == f.rule
            && self.msg_type.is_none_or(|t| t == f.msg_type)
            && f.detail.contains(&self.detail)
    }
}

/// Parse a list, keeping the lines whose PUT prefix `put` starts with (all of them for `None`).
pub fn parse(text: &str, put: Option<&str>) -> Result<Vec<Signature>, String> {
    let mut out = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let n = i + 1;
        if line.trim().is_empty() || line.trim_start().starts_with('#') {
            continue;
        }
        let cols: Vec<&str> = line.trim_end_matches(['\r', '\n']).split('\t').collect();
        let [prefix, role, rule, msg_type, detail] = cols[..] else {
            return Err(format!(
                "line {n}: 5 tab-separated fields expected, {} found",
                cols.len()
            ));
        };
        let role = match role {
            "Client" => Role::Client,
            "Server" => Role::Server,
            other => return Err(format!("line {n}: role {other:?}, not Client or Server")),
        };
        let msg_type: Option<u8> = match msg_type {
            "*" => None,
            t => Some(
                t.parse()
                    .map_err(|_| format!("line {n}: type {msg_type:?}"))?,
            ),
        };
        if prefix.is_empty() || rule.is_empty() || detail.is_empty() {
            return Err(format!("line {n}: an empty PUT, rule or detail"));
        }
        if put.is_none_or(|p| p.starts_with(prefix)) {
            out.push(Signature {
                role,
                rule: rule.to_string(),
                msg_type,
                detail: detail.to_string(),
            });
        }
    }
    Ok(out)
}

static LIST: Lazy<Vec<Signature>> = Lazy::new(|| {
    let Ok(path) = std::env::var("SSHPUFFIN_ACKNOWLEDGED") else {
        return Vec::new();
    };
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("SSHPUFFIN_ACKNOWLEDGED={path}: {e}"));
    let put = std::env::var("SSHPUFFIN_ACKNOWLEDGED_PUT").ok();
    let list = parse(&text, put.as_deref())
        .unwrap_or_else(|e| panic!("SSHPUFFIN_ACKNOWLEDGED={path}: {e}"));
    log::info!(
        "acknowledged findings: {} signatures from {path} (PUT {put:?})",
        list.len()
    );
    list
});

static CHECKS: Lazy<Mutex<Vec<u64>>> = Lazy::new(|| Mutex::new(vec![0; LIST.len()]));

/// Whether finding `f`, raised on a wire log of `role`, is acknowledged by the campaign's list; the
/// check is counted, and logged the first time and every 10,000th.
pub fn acknowledged(role: Role, f: &Finding) -> bool {
    acknowledged_in(&LIST, &CHECKS, role, f)
}

fn acknowledged_in(list: &[Signature], checks: &Mutex<Vec<u64>>, role: Role, f: &Finding) -> bool {
    let Some(i) = list.iter().position(|s| s.matches(role, f)) else {
        return false;
    };
    let mut checks = checks.lock().unwrap();
    checks[i] += 1;
    if checks[i] == 1 || checks[i] % 10_000 == 0 {
        log::info!(
            "acknowledged ({} checks): {role:?} {} type {}: {}",
            checks[i],
            f.rule,
            f.msg_type,
            f.detail
        );
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    fn finding(rule: &'static str, msg_type: u8, detail: &str) -> Finding {
        Finding {
            rule,
            violation: "x",
            event: 0,
            msg_type,
            detail: detail.into(),
            cause: None,
        }
    }

    #[test]
    fn signatures_are_narrow() {
        let text = "# a comment\nwolfssh\tServer\tSM1\t51\tsent during the rekey\nlibssh\tServer\tUA6\t52\tthe password-change request\n";
        let list = parse(text, Some("wolfssh160-asan")).unwrap();
        assert_eq!(list.len(), 1, "the libssh line is left out");
        let checks = Mutex::new(vec![0; list.len()]);
        let ack = |role, f: &Finding| acknowledged_in(&list, &checks, role, f);
        assert!(ack(
            Role::Server,
            &finding("SM1", 51, "type 51 sent during the rekey")
        ));
        // another role, rule, type, or detail: not acknowledged
        assert!(!ack(
            Role::Client,
            &finding("SM1", 51, "type 51 sent during the rekey")
        ));
        assert!(!ack(
            Role::Server,
            &finding("SM2", 51, "type 51 sent during the rekey")
        ));
        assert!(!ack(
            Role::Server,
            &finding("SM1", 52, "type 52 sent during the rekey")
        ));
        assert!(!ack(
            Role::Server,
            &finding("SM1", 51, "type 51 sent during the KEX")
        ));
        assert_eq!(checks.lock().unwrap()[0], 1);
        assert_eq!(parse(text, None).unwrap().len(), 2);
        // malformed lists are refused
        assert!(parse("wolfssh\tServer\tSM1\t51", None).is_err());
        assert!(parse("wolfssh\tPeer\tSM1\t51\tx", None).is_err());
        assert!(parse("wolfssh\tServer\tSM1\t300\tx", None).is_err());
        assert!(parse("wolfssh\tServer\tSM1\t51\t", None).is_err());
        assert!(parse("wolfssh\tServer\tSM1\t**\tx", None).is_err());
        // `*`: any type, the rest as narrow
        let list = parse(
            "libssh\tServer\tFR2\t*\t: a cleartext packet with padding under 4 (\n",
            None,
        )
        .unwrap();
        let checks = Mutex::new(vec![0; list.len()]);
        let ack = |role, f: &Finding| acknowledged_in(&list, &checks, role, f);
        let accepted = |t| {
            finding("FR2", t, &format!("type {t} sent after the input at event 2: a cleartext packet with padding under 4 (packet_length 12, padding_length 2; RFC 4253 §6)"))
        };
        assert!(ack(Role::Server, &accepted(3)) && ack(Role::Server, &accepted(52)));
        assert!(!ack(Role::Client, &accepted(3)));
        assert!(!ack(
            Role::Server,
            &finding("FR1", 3, ": a cleartext packet with padding under 4 (")
        ));
        let sent = finding("FR2", 2, "type 2 sent in a cleartext packet with padding under 4 (packet_length 12, padding_length 2; RFC 4253 §6)");
        assert!(
            !ack(Role::Server, &sent),
            "the PUT's own undersized packet is another class"
        );
        let misaligned = finding("FR2", 3, "type 3 sent after the input at event 2: a cleartext packet not a multiple of 8 bytes, with padding under 4 (packet_length 13, padding_length 2; RFC 4253 §6)");
        assert!(!ack(Role::Server, &misaligned), "another shape");
    }

    /// The registered SM2 signatures are a rekey's: an answer to a message delivered during the
    /// initial key exchange is not acknowledged (D2 acknowledges only rekey windows).
    #[test]
    fn registered_sm2_signatures_are_rekey_windows_only() {
        let list = parse(
            include_str!("../../tools/general/acknowledged.tsv"),
            Some("wolfssh160-asan"),
        )
        .unwrap();
        let checks = Mutex::new(vec![0; list.len()]);
        let ack = |f: &Finding| acknowledged_in(&list, &checks, Role::Server, f);
        assert!(ack(&finding(
            "SM2",
            52,
            "type 52 answers the type 50 delivered during the rekey at event 26 (SM2)"
        )));
        assert!(!ack(&finding(
            "SM2",
            52,
            "type 52 answers the type 50 delivered during the KEX at event 26 (SM2)"
        )));
        let all = parse(include_str!("../../tools/general/acknowledged.tsv"), None).unwrap();
        assert!(
            all.iter()
                .filter(|s| s.rule == "SM2")
                .all(|s| s.detail.ends_with("during the rekey")),
            "{all:?}"
        );
        assert!(
            all.iter()
                .filter(|s| s.rule == "SM1")
                .all(|s| s.detail.ends_with("during the rekey")),
            "{all:?}"
        );
    }

    /// The registered list (`tools/general/acknowledged.tsv`) parses, and holds only rules it may:
    /// the conformance rules (SM1, SM2, UA4, UA6: `Finding::class`) and SM5, as registered for
    /// D2 and for libssh's UA6; and SM8 (triage, 2026-12-01: wolfSSH's
    /// keyboard-interactive Finding B) and UA1 (triage, 2026-12-02: Finding B again). A
    /// client's SM8 is conformance; a server's SM8 and UA1 are about a login, which an
    /// acknowledgment never hides when the policy decides it `[SECURITY]` (bypass first,
    /// `crate::violation`). FR2 (2026-12-02, plan item D): libssh 0.12.2's acceptance of
    /// undersized cleartext packets, the class R6 and R10 framed; only FR2's rows may
    /// take any type, and only for an accepted cleartext packet.
    #[test]
    fn the_registered_list_parses() {
        let list = parse(include_str!("../../tools/general/acknowledged.tsv"), None).unwrap();
        assert!(!list.is_empty());
        for s in &list {
            assert!(
                matches!(
                    s.rule.as_str(),
                    "SM1" | "SM2" | "SM5" | "SM8" | "UA1" | "UA2" | "UA4" | "UA6" | "FR2"
                ),
                "{s:?}"
            );
            // UA2: a server's, and the proven form only (the policy never checks the bypass form)
            if s.rule == "UA2" {
                assert!(
                    s.role == Role::Server && s.detail.contains(", proven at event"),
                    "{s:?}"
                );
            }
            if s.msg_type.is_none() || s.rule == "FR2" {
                assert!(
                    s.rule == "FR2"
                        && s.detail.starts_with(": a cleartext packet ")
                        && s.detail.ends_with(" ("),
                    "{s:?}"
                );
            }
        }
    }
}
