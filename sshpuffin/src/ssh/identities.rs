//! The identity model (hunt/PLAN-2026-12-01-ONE-IDENTITY-MODEL.md). The honest identities' secrets
//! exist only in the PUTs' setup; the attacker's signature has their public data and its own
//! identities, one the honest parties trust or authorize and one they do not, for each role. The
//! header's table (`SSH_IDENTITIES`, `crate::wire_auth::IDENTITIES`) says who holds each secret.
//!
//! The functions that use an honest secret ([`HONEST_SECRETS`]) are no symbols: tests use them to
//! build honest wire logs. A seed cannot use them: its trace would not serialize.

use puffin::algebra::signature::Signature;

use crate::protocol::SshProtocolTypes;
use crate::ssh::SSH_SIGNATURE;

/// The mapper functions that use an honest identity's secret: hostHonest's signer and keyHonest's.
/// (userHonest's password is `fn_constants::PASSWORD_HONEST`, no function.)
pub const HONEST_SECRETS: &[&str] = &["sign_exchange_hash_honest", "sign_userauth_honest"];

/// A symbol's bare name: the signature keys symbols by their full path (`std::any::type_name`), the
/// tables of this module by their bare name.
pub fn bare(name: &str) -> &str {
    name.rsplit("::").next().unwrap_or(name)
}

/// The full name of the symbol `bare_name` in `sig`, if it has it.
pub fn full_name(sig: &Signature<SshProtocolTypes>, bare_name: &str) -> Option<&'static str> {
    sig.functions_by_name
        .keys()
        .find(|k| bare(k) == bare_name)
        .copied()
}

/// The bare names of the function symbols a trace uses, in its recipes and precomputations, prior
/// traces included.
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
                let full =
                    full_name(&SSH_SIGNATURE, to).unwrap_or_else(|| panic!("{to} is no symbol"));
                let (shape, dynamic_fn) = &SSH_SIGNATURE.functions_by_name[full];
                assert!(
                    shape.argument_types == f.shape().argument_types
                        && shape.return_type == f.shape().return_type,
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

#[cfg(test)]
mod tests {
    use super::*;

    /// No symbol of the signature uses an honest identity's secret.
    #[test]
    fn the_signature_holds_no_honest_secret() {
        for name in SSH_SIGNATURE.functions_by_name.keys() {
            assert!(
                !HONEST_SECRETS.contains(&bare(name)),
                "{name} uses an honest secret"
            );
        }
    }
}
