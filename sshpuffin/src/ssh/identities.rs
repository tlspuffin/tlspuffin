//! The identity model's two modes (hunt/ENTITY-AUTH-GENERALISATION-PLAN.md §3, Phase 5).
//!
//! - **Owned mode**, the default and today's mode, gives the attacker every secret: campaigns,
//!   catalogue and corpora are unchanged.
//! - **Withheld mode** (`SSHPUFFIN_WITHHELD=1`) drops from the signature the mapper symbols of every
//!   identity whose secret the attacker does not hold then. The header's ownership table
//!   (`SSH_IDENTITIES`, `crate::wire_auth::IDENTITIES`) decides which identities those are; this
//!   module maps identities to symbols.
//!
//! The Phase-5 symbols (host key D, identities A′ and E) are `no_mutate` in the owned signature, so
//! that owned-mode generation is unchanged. The withheld signature opens those the attacker holds.
//! A trace that uses a withheld symbol does not even deserialize in withheld mode.

use std::collections::HashMap;

use once_cell::sync::Lazy;
use puffin::algebra::signature::Signature;

use crate::protocol::SshProtocolTypes;
use crate::ssh::SSH_SIGNATURE;

/// The mapper symbols that use each identity's secret: its private key's signers and its password.
/// Key A signs as the host and, in owned mode, as user `user` (`fn_sign_userauth`), so it is under
/// both H_A and U_A.
pub const SECRET_SYMBOLS: &[(&str, &[&str])] = &[
    ("H_A", &["fn_sign_exchange_hash", "fn_sign_userauth"]),
    ("H_D", &["fn_sign_exchange_hash_d"]),
    ("U_A", &["fn_sign_userauth", "fn_sign_userauth_a2", "fn_password"]),
    ("U_B", &["fn_sign_userauth_b", "fn_password_b"]),
    ("U_C", &["fn_sign_userauth_c", "fn_password_c"]),
    ("U_E", &["fn_sign_userauth_e", "fn_password_e"]),
];

/// The Phase-5 symbols the withheld signature opens to the fuzzer, if they are not withheld, with
/// their `no_gen` there. D's exchange-hash signer stays `no_mutate`, as A's is in owned mode: in
/// withheld mode it has no sibling to swap with.
const OPENED: &[(&str, bool)] = &[
    ("fn_username_e", false),
    ("fn_password_e", false),
    ("fn_client_e_pubkey_blob", false),
    ("fn_client_a2_pubkey_blob", false), // a public key: the attacker can present it, not sign with it
    ("fn_server_d_rsa_pubkey", false),
    ("fn_server_d_rsa_pubkey_bytes", false),
    ("fn_sign_userauth_e", true), // like the other user-auth signers: swapped, not generated
];

/// A symbol's bare name: the signature keys symbols by their full path (`std::any::type_name`), the
/// tables of this module by their bare name.
pub fn bare(name: &str) -> &str {
    name.rsplit("::").next().unwrap_or(name)
}

/// The full name of the symbol `bare_name` in `sig`, if it has it.
pub fn full_name(sig: &Signature<SshProtocolTypes>, bare_name: &str) -> Option<&'static str> {
    sig.functions_by_name.keys().find(|k| bare(k) == bare_name).copied()
}

/// Whether withheld mode is on (`SSHPUFFIN_WITHHELD=1`), read once.
pub fn withheld() -> bool {
    static ON: Lazy<bool> = Lazy::new(|| std::env::var("SSHPUFFIN_WITHHELD").is_ok_and(|v| v == "1"));
    *ON
}

/// The symbols withheld mode drops: those of every identity whose secret the attacker does not hold
/// in withheld mode.
pub fn withheld_symbols() -> Vec<&'static str> {
    let table = crate::wire_auth::IDENTITIES
        .as_ref()
        .expect("the header's ownership table (SSH_IDENTITIES) parses");
    let ids: Vec<&str> = table
        .iter()
        .filter(|o| !o.withheld.iter().any(|h| h == "attacker"))
        .map(|o| o.id.as_str())
        .collect();
    let mut out: Vec<&'static str> = SECRET_SYMBOLS
        .iter()
        .filter(|(id, _)| ids.contains(id))
        .flat_map(|(_, symbols)| symbols.iter().copied())
        .collect();
    out.sort_unstable();
    out.dedup();
    out
}

/// The signature of withheld mode: [`SSH_SIGNATURE`] without [`withheld_symbols`], with the
/// attacker's Phase-5 symbols opened.
pub fn withheld_signature() -> Signature<SshProtocolTypes> {
    let drop = withheld_symbols();
    let opened: HashMap<&str, bool> = OPENED.iter().copied().collect();
    Signature::new(
        SSH_SIGNATURE
            .functions
            .iter()
            .filter(|(shape, _)| !drop.contains(&bare(shape.name)))
            .map(|fd| {
                let mut attrs = SSH_SIGNATURE.attrs_by_name[fd.0.name];
                if let Some(no_gen) = opened.get(bare(fd.0.name)) {
                    attrs.no_mutate = false;
                    attrs.no_gen = *no_gen;
                }
                (fd.clone(), attrs)
            })
            .collect(),
    )
}

/// The bare names of the function symbols a trace uses, in its recipes and precomputations, prior
/// traces included: what withheld mode must not see.
pub fn symbols_of(trace: &puffin::trace::Trace<SshProtocolTypes>) -> Vec<&'static str> {
    use puffin::algebra::{DYTerm, Term};
    use puffin::trace::Action;
    fn walk(t: &Term<SshProtocolTypes>, out: &mut Vec<&'static str>) {
        if let DYTerm::Application(f, args) = &t.term {
            out.push(bare(f.name()));
            for a in args {
                walk(a, out);
            }
        }
    }
    let mut out = Vec::new();
    for t in trace.prior_traces.iter().chain(std::iter::once(trace)) {
        for step in &t.steps {
            if let Action::Input(input) = &step.action {
                walk(&input.recipe, &mut out);
                for p in &input.precomputations {
                    walk(&p.recipe, &mut out);
                }
            }
        }
    }
    out.sort_unstable();
    out.dedup();
    out
}

/// The withheld forms of the owned seeds (Phase 5): the same trace with the symbols of the honest
/// identities replaced by the attacker's own, so that a withheld campaign starts from sessions that
/// complete. A client-attacker seed logs in as E (the attacker's account) where it logged in as A or B:
/// user name, password, key and signer.
pub const AS_E: &[(&str, &str)] = &[
    ("fn_username", "fn_username_e"),
    ("fn_password", "fn_password_e"),
    ("fn_sign_userauth", "fn_sign_userauth_e"),
    ("fn_client_a_pubkey_blob", "fn_client_e_pubkey_blob"),
    ("fn_username_b", "fn_username_e"),
    ("fn_password_b", "fn_password_e"),
    ("fn_sign_userauth_b", "fn_sign_userauth_e"),
    ("fn_client_b_pubkey_blob", "fn_client_e_pubkey_blob"),
];

/// A seed that claims an identity with someone else's key keeps its claim, and presents E's key
/// instead: the attacker's own key for user A, which a correct server refuses.
pub const KEY_E: &[(&str, &str)] = &[
    ("fn_sign_userauth_b", "fn_sign_userauth_e"),
    ("fn_client_b_pubkey_blob", "fn_client_e_pubkey_blob"),
];

/// A server-attacker seed presents host key D (the attacker's own) where it presented A, and signs
/// the exchange hash with it: what a client pinned to D (`SSHPUFFIN_INTENDED_SERVER=D`) trusts.
pub const HOST_D: &[(&str, &str)] = &[
    ("fn_server_rsa_pubkey", "fn_server_d_rsa_pubkey"),
    ("fn_server_rsa_pubkey_bytes", "fn_server_d_rsa_pubkey_bytes"),
    ("fn_sign_exchange_hash", "fn_sign_exchange_hash_d"),
];

/// `trace` with every application of a symbol of `map` replaced by its image, in its recipes and
/// precomputations, prior traces included. An image has the shape of what it replaces (it panics
/// otherwise): the trace stays well typed, and runs as before but for the identity.
pub fn rewrite(
    trace: &puffin::trace::Trace<SshProtocolTypes>,
    map: &[(&str, &str)],
) -> puffin::trace::Trace<SshProtocolTypes> {
    use puffin::algebra::atoms::Function;
    use puffin::algebra::{DYTerm, Term};
    use puffin::trace::Action;
    fn walk(t: &mut Term<SshProtocolTypes>, map: &[(&str, &str)]) {
        if let DYTerm::Application(f, args) = &mut t.term {
            if let Some((_, to)) = map.iter().find(|(from, _)| *from == bare(f.name())) {
                let full = full_name(&SSH_SIGNATURE, to).unwrap_or_else(|| panic!("{to} is no symbol"));
                let (shape, dynamic_fn) = &SSH_SIGNATURE.functions_by_name[full];
                assert!(
                    shape.argument_types == f.shape().argument_types && shape.return_type == f.shape().return_type,
                    "{to} has not the shape of {}",
                    f.name()
                );
                *f = Function::new(shape.clone(), dynamic_fn.clone_box());
            }
            for a in args {
                walk(a, map);
            }
        }
    }
    fn trace_walk(t: &mut puffin::trace::Trace<SshProtocolTypes>, map: &[(&str, &str)]) {
        for prior in &mut t.prior_traces {
            trace_walk(prior, map);
        }
        for step in &mut t.steps {
            if let Action::Input(input) = &mut step.action {
                walk(&mut input.recipe, map);
                for p in &mut input.precomputations {
                    walk(&mut p.recipe, map);
                }
            }
        }
    }
    let mut out = trace.clone();
    trace_walk(&mut out, map);
    out
}

/// [`withheld_signature`], built once.
pub static SSH_SIGNATURE_WITHHELD: Lazy<Signature<SshProtocolTypes>> = Lazy::new(withheld_signature);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_tables_agree() {
        let table = crate::wire_auth::IDENTITIES.as_ref().unwrap();
        // every identity has its symbols, and every symbol is the signature's
        for o in table {
            assert!(SECRET_SYMBOLS.iter().any(|(id, _)| *id == o.id), "{} has no symbols", o.id);
        }
        for (id, symbols) in SECRET_SYMBOLS {
            assert!(table.iter().any(|o| o.id == *id), "{id} is not in SSH_IDENTITIES");
            for s in *symbols {
                assert!(full_name(&SSH_SIGNATURE, s).is_some(), "{s}");
            }
        }
        // no signer or identity password is left out: a new one must be listed
        let listed: Vec<&str> = SECRET_SYMBOLS.iter().flat_map(|(_, s)| s.iter().copied()).collect();
        for name in SSH_SIGNATURE.functions_by_name.keys().map(|k| bare(k)) {
            let signer = name.starts_with("fn_sign_exchange_hash") || name.starts_with("fn_sign_userauth");
            let password = name == "fn_password" || (name.starts_with("fn_password_") && name.len() == "fn_password_b".len());
            assert!(!(signer || password) || listed.contains(&name), "{name} uses a secret: list it in SECRET_SYMBOLS");
        }
    }

    /// The rewrite maps name symbols of the signature, of the same shape, and HOST_D turns the owned
    /// server-attacker session seed into the D seed of Phase 5.5, symbol for symbol.
    #[test]
    fn the_withheld_forms_are_well_typed_and_host_d_gives_the_d_seed() {
        for (from, to) in AS_E.iter().chain(KEY_E).chain(HOST_D) {
            let (a, b) = (full_name(&SSH_SIGNATURE, from).unwrap(), full_name(&SSH_SIGNATURE, to).unwrap());
            let (sa, sb) = (&SSH_SIGNATURE.functions_by_name[a].0, &SSH_SIGNATURE.functions_by_name[b].0);
            assert!(sa.argument_types == sb.argument_types && sa.return_type == sb.return_type, "{from} -> {to}");
        }
        let client = puffin::agent::AgentName::first();
        let d = rewrite(&crate::ssh::seeds::seed_server_attacker_session_aesgcm(client), HOST_D);
        assert_eq!(symbols_of(&d), symbols_of(&crate::ssh::seeds::seed_server_attacker_session_aesgcm_d(client)));
    }

    #[test]
    fn withheld_mode_drops_the_honest_secrets_and_opens_the_attackers() {
        let mut dropped = withheld_symbols();
        dropped.sort_unstable();
        let mut expected = vec![
            "fn_password", "fn_password_b", "fn_sign_exchange_hash", "fn_sign_userauth", "fn_sign_userauth_a2",
            "fn_sign_userauth_b",
        ];
        expected.sort_unstable();
        assert_eq!(dropped, expected, "H_A, U_A and U_B");
        let w = withheld_signature();
        for s in &dropped {
            assert!(full_name(&w, s).is_none(), "{s}");
        }
        assert_eq!(w.functions.len(), SSH_SIGNATURE.functions.len() - dropped.len());
        for (s, no_gen) in OPENED {
            let full = full_name(&w, s).unwrap();
            assert!(!w.attrs_by_name[full].no_mutate && w.attrs_by_name[full].no_gen == *no_gen, "{s}");
            assert!(SSH_SIGNATURE.attrs_by_name[full].no_mutate, "{s} stays no_mutate in owned mode");
        }
        // the attacker keeps D's and C's signers
        assert!(full_name(&w, "fn_sign_exchange_hash_d").is_some());
        assert!(full_name(&w, "fn_sign_userauth_c").is_some());
    }
}
