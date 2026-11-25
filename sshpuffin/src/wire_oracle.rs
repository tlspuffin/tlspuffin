//! The wire oracle: approach 2 of the entity-authentication oracle, checked on an agent's wire log
//! (`crate::wiretap`) rather than on its library's state. See `hunt/ENTITY-AUTH-GENERALISATION-PLAN.md`.
//!
//! Phase 1 has two checks on cleartext, which need no keys. They are functions only: they are not yet
//! in `SshSecurityViolationPolicy`, which Phase 3 extends once all checks are validated.
//!
//! | check | rule | violation |
//! |-------|------|-----------|
//! | [`sm1_initial_kex_window`] | SM1 on the initial KEX: what a PUT may send before its first NEWKEYS | "Out-of-order message sent" |
//! | [`sec1_cleartext_credential`] | SEC1, cleartext half: no credential in a cleartext packet | "Credential leak" |
//!
//! A check returns [`Verdict::Inconclusive`] rather than a violation when the log does not let it
//! decide (an output it could not frame or parse): such a run is counted, never reported.

use crate::wiretap::{Dir, WireEvent, WireLog};

/// What a check concluded on one log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    Ok,
    Violation(Finding),
    Inconclusive(&'static str),
}

/// A violation: the rule, the violation string, and the offending event of the log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub rule: &'static str,
    pub violation: &'static str,
    /// Index of the offending event in `WireLog::events()`.
    pub event: usize,
    pub msg_type: u8,
}

const KEXINIT: u8 = 20;
const NEWKEYS: u8 = 21;
const SERVICE_REQUEST: u8 = 5;
const SERVICE_ACCEPT: u8 = 6;
const EXT_INFO: u8 = 7;
const USERAUTH_REQUEST: u8 = 50;
const USERAUTH_INFO_RESPONSE: u8 = 61;

/// SM1 on the initial key exchange. Until it sends its first NEWKEYS, a PUT sends only:
///
/// - transport-generic messages, 1–19 (RFC 4253 §7.1), except:
///   - SERVICE_REQUEST and SERVICE_ACCEPT (5, 6), which come after the key exchange (§7.1, §10);
///   - EXT_INFO (7), whose first place is right after a party's first NEWKEYS (RFC 8308 §2.4);
/// - one KEXINIT (20): "further SSH_MSG_KEXINIT messages MUST NOT be sent" (§7.1);
/// - other algorithm-negotiation messages, 21–29, NEWKEYS (21) ending the window;
/// - key-exchange method messages, 30–49.
///
/// User authentication (50–79) and the connection protocol (≥ 80) run over the keyed transport (RFC
/// 4252 §1, RFC 4254 §1), so a PUT sending one of them in the clear left its state machine. Rekeys
/// are sealed: Phase 3 checks them.
pub fn sm1_initial_kex_window(log: &WireLog) -> Verdict {
    let mut kexinits = 0;
    for (i, event) in log.events().iter().enumerate() {
        match event {
            WireEvent::Plain {
                dir: Dir::Out,
                payload,
                ..
            } => {
                let Some(&t) = payload.first() else {
                    return Verdict::Inconclusive("an empty cleartext packet was sent");
                };
                if t == KEXINIT {
                    kexinits += 1;
                }
                let allowed = match t {
                    SERVICE_REQUEST | SERVICE_ACCEPT | EXT_INFO => false,
                    1..=19 => true,
                    KEXINIT => kexinits == 1,
                    21..=49 => true,
                    _ => false,
                };
                if !allowed {
                    return Verdict::Violation(Finding {
                        rule: "SM1",
                        violation: "Out-of-order message sent",
                        event: i,
                        msg_type: t,
                    });
                }
                if t == NEWKEYS {
                    return Verdict::Ok;
                }
            }
            WireEvent::Unframed { dir: Dir::Out, .. } => {
                return Verdict::Inconclusive("an output before NEWKEYS could not be framed");
            }
            _ => {}
        }
    }
    Verdict::Ok
}

/// SEC1, cleartext half (plan §5.3). A PUT never sends a credential in a cleartext packet:
///
/// - a USERAUTH_REQUEST (50) for the "password" method, which carries the password (RFC 4252 §8);
/// - a USERAUTH_REQUEST for "publickey" with its signature (RFC 4252 §7): bound to a session id that
///   no keyed transport protects;
/// - a USERAUTH_INFO_RESPONSE (61), the answers of keyboard-interactive (RFC 4256 §3.4).
///
/// The attacker reads cleartext, so each is a credential the attacker learns. (A "none" request or a
/// public-key query carries no secret.)
pub fn sec1_cleartext_credential(log: &WireLog) -> Verdict {
    for (i, event) in log.events().iter().enumerate() {
        let WireEvent::Plain {
            dir: Dir::Out,
            payload,
            ..
        } = event
        else {
            continue;
        };
        let leak = match payload.first() {
            Some(&USERAUTH_REQUEST) => match userauth_carries_credential(&payload[1..]) {
                Some(leak) => leak,
                None => return Verdict::Inconclusive("a cleartext USERAUTH_REQUEST did not parse"),
            },
            Some(&USERAUTH_INFO_RESPONSE) => true,
            _ => false,
        };
        if leak {
            return Verdict::Violation(Finding {
                rule: "SEC1",
                violation: "Credential leak",
                event: i,
                msg_type: payload[0],
            });
        }
    }
    Verdict::Ok
}

/// Whether a USERAUTH_REQUEST's fields (after the message number) carry a credential: `None` if they
/// do not parse.
fn userauth_carries_credential(fields: &[u8]) -> Option<bool> {
    let mut r = fields;
    let _user = ssh_string(&mut r)?;
    let _service = ssh_string(&mut r)?;
    let method = ssh_string(&mut r)?;
    Some(match method {
        b"password" => true,
        b"publickey" => *r.first()? != 0, // the "has signature" boolean
        _ => false,
    })
}

/// Read an SSH `string` (RFC 4251 §5): a uint32 length, then that many bytes.
fn ssh_string<'a>(r: &mut &'a [u8]) -> Option<&'a [u8]> {
    let len = u32::from_be_bytes(r.get(..4)?.try_into().ok()?) as usize;
    let s = r.get(4..4usize.checked_add(len)?)?;
    *r = &r[4 + len..];
    Some(s)
}

/// Every Phase-1 check on one log, by rule.
pub fn check_all(log: &WireLog) -> Vec<(&'static str, Verdict)> {
    vec![
        ("SM1", sm1_initial_kex_window(log)),
        ("SEC1", sec1_cleartext_credential(log)),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn packet(payload: &[u8]) -> Vec<u8> {
        let padding = 4usize;
        let mut out = ((1 + payload.len() + padding) as u32).to_be_bytes().to_vec();
        out.push(padding as u8);
        out.extend_from_slice(payload);
        out.extend(std::iter::repeat(0).take(padding));
        out
    }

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

    /// A log of what a PUT sent: these payloads as cleartext packets after a banner.
    fn sent(payloads: &[Vec<u8>]) -> WireLog {
        use puffin::codec::Codec;

        use crate::ssh::message::RawSshMessage;
        let mut frames = vec![RawSshMessage::Banner("SSH-2.0-test\r\n".into())];
        for p in payloads {
            frames.push(RawSshMessage::read_bytes(&packet(p)).unwrap());
        }
        let mut log = WireLog::new();
        log.record_outbound(&frames);
        log
    }

    #[test]
    fn an_honest_key_exchange_passes() {
        let log = sent(&[vec![KEXINIT], vec![31, 0], vec![NEWKEYS]]);
        assert_eq!(check_all(&log), vec![("SM1", Verdict::Ok), ("SEC1", Verdict::Ok)]);
        // after NEWKEYS, the output is sealed and out of SM1's window
        let log = sent(&[vec![KEXINIT], vec![NEWKEYS], vec![SERVICE_REQUEST]]);
        assert_eq!(sm1_initial_kex_window(&log), Verdict::Ok);
    }

    #[test]
    fn sm1_flags_what_the_key_exchange_forbids() {
        for (payloads, t) in [
            (vec![vec![KEXINIT], vec![SERVICE_REQUEST]], SERVICE_REQUEST),
            (vec![vec![KEXINIT], vec![EXT_INFO]], EXT_INFO),
            (vec![vec![KEXINIT], vec![KEXINIT]], KEXINIT),
            (vec![vec![KEXINIT], vec![90]], 90),
            (vec![vec![KEXINIT], userauth(b"none", &[])], USERAUTH_REQUEST),
        ] {
            match sm1_initial_kex_window(&sent(&payloads)) {
                Verdict::Violation(f) => assert_eq!((f.rule, f.msg_type), ("SM1", t)),
                other => panic!("type {t}: {other:?}"),
            }
        }
        // transport-generic messages are allowed during the key exchange
        let log = sent(&[vec![KEXINIT], vec![2], vec![4], vec![30], vec![NEWKEYS]]);
        assert_eq!(sm1_initial_kex_window(&log), Verdict::Ok);
    }

    #[test]
    fn sec1_flags_a_credential_in_the_clear_and_nothing_else() {
        let pw = userauth(b"password", &[[0u8].as_slice(), &string(b"test")].concat());
        let sig = userauth(b"publickey", &[1u8]);
        let query = userauth(b"publickey", &[0u8]);
        let none = userauth(b"none", &[]);
        let flagged = |p: &Vec<u8>| {
            matches!(
                sec1_cleartext_credential(&sent(&[vec![KEXINIT], p.clone()])),
                Verdict::Violation(Finding { rule: "SEC1", .. })
            )
        };
        assert!(flagged(&pw));
        assert!(flagged(&sig));
        assert!(flagged(&vec![USERAUTH_INFO_RESPONSE, 0, 0, 0, 0]));
        assert!(!flagged(&query));
        assert!(!flagged(&none));
        assert_eq!(
            sec1_cleartext_credential(&sent(&[vec![USERAUTH_REQUEST, 0, 0]])),
            Verdict::Inconclusive("a cleartext USERAUTH_REQUEST did not parse")
        );
    }

    #[test]
    fn delivered_packets_are_not_the_puts_own() {
        // what the trace delivers is the attacker's choice: only the PUT's output counts
        let mut log = WireLog::new();
        log.record_inbound(&packet(&userauth(b"password", &[0])));
        assert_eq!(check_all(&log), vec![("SM1", Verdict::Ok), ("SEC1", Verdict::Ok)]);
    }
}
