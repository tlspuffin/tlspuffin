//! The identities of the agents: the certificate and key an agent holds and the certificates it
//! trusts, as its configuration gives them, and the identities whose private key the attacker can
//! use.
//!
//! The harness receives what these functions give ([`crate::put`]) and the security policy expects
//! what they give ([`crate::tls::violation`]): the two cannot disagree. Today the identity follows
//! the role (Alice for a server, Bob for a client) and an agent trusts the identity of the other
//! role and Eve's. A later configuration option (`identity`) replaces their bodies.

use crate::protocol::{AgentType, TLSDescriptorConfig};
use crate::static_certs::{
    ALICE_CERT, ALICE_PRIVATE_KEY, BOB_CERT, BOB_PRIVATE_KEY, EVE_CERT, PEMDER, RANDOM_EC_CERT,
};

/// The certificate the agent presents.
#[must_use]
pub fn own_certificate(config: &TLSDescriptorConfig) -> &'static PEMDER {
    match config.typ {
        AgentType::Server => &ALICE_CERT,
        AgentType::Client => &BOB_CERT,
    }
}

/// The private key of [`own_certificate`].
#[must_use]
pub fn own_private_key(config: &TLSDescriptorConfig) -> &'static PEMDER {
    match config.typ {
        AgentType::Server => &ALICE_PRIVATE_KEY,
        AgentType::Client => &BOB_PRIVATE_KEY,
    }
}

/// The certificates the agent trusts: a peer that presents another one fails its authentication.
#[must_use]
pub fn trusted_certificates(config: &TLSDescriptorConfig) -> Vec<&'static PEMDER> {
    match config.typ {
        AgentType::Server => vec![&BOB_CERT, &EVE_CERT],
        AgentType::Client => vec![&ALICE_CERT, &EVE_CERT],
    }
}

/// Whether the agent requires its peer to authenticate: a client that requires the server to, a
/// server that requires a certificate of the client.
#[must_use]
pub fn authenticates_peer(config: &TLSDescriptorConfig) -> bool {
    match config.typ {
        AgentType::Client => config.server_authentication,
        AgentType::Server => config.client_authentication,
    }
}

/// The symbols of the mapper that produce a private key, and the certificate of that key: a trace
/// that uses one of them gives the attacker that identity (it can sign as its holder). Eve's key
/// has no symbol on purpose: an agent that accepts Eve as its peer, while no agent of the trace
/// holds that identity, accepted a peer that did not prove it.
///
/// A symbol added to the mapper that produces a private key needs its line here
/// (`tests::every_key_symbol_is_listed`).
pub const KEY_SYMBOLS: &[(&str, &PEMDER)] = &[
    ("fn_alice_key", &ALICE_CERT),
    ("fn_bob_key", &BOB_CERT),
    ("fn_random_ec_key", &RANDOM_EC_CERT),
];

/// The name of a symbol without its path: `fn_alice_key` for
/// `tlspuffin::tls::fn_impl::fn_cert::fn_alice_key`.
#[must_use]
pub fn short_name(name: &str) -> &str {
    name.rsplit("::").next().unwrap_or(name)
}

/// The certificate of the key the symbol `name` (its short name, `fn_alice_key`) produces, if it
/// produces one.
#[must_use]
pub fn certificate_of_key_symbol(name: &str) -> Option<&'static PEMDER> {
    KEY_SYMBOLS
        .iter()
        .find(|(symbol, _)| *symbol == name)
        .map(|(_, cert)| *cert)
}

#[cfg(test)]
mod tests {
    use puffin::algebra::signature::Signature;

    use super::*;
    use crate::protocol::TLSProtocolTypes;
    use crate::static_certs::{EVE_PRIVATE_KEY, RANDOM_EC_PRIVATE_KEY_PKCS8};
    use crate::tls::TLS_SIGNATURE;

    /// Every symbol of the signature without argument that produces a private key of the static
    /// identities is listed in [`KEY_SYMBOLS`], with the certificate of that key; and every line
    /// names such a symbol. The guard of the identities of later PRs: a key the attacker can use
    /// without the policy knowing it would make it report a legitimate attacker as a bypass, and a
    /// key it believes the attacker has would hide bypasses.
    #[test]
    fn every_key_symbol_is_listed() {
        let keys: Vec<(&[u8], &PEMDER)> = vec![
            (ALICE_PRIVATE_KEY.1, &ALICE_CERT),
            (BOB_PRIVATE_KEY.1, &BOB_CERT),
            (RANDOM_EC_PRIVATE_KEY_PKCS8.1, &RANDOM_EC_CERT),
            (EVE_PRIVATE_KEY.1.unwrap(), &EVE_CERT),
        ];
        let signature: &Signature<TLSProtocolTypes> = &TLS_SIGNATURE;
        let mut found = vec![];
        for (shape, dynamic_fn) in signature.functions.iter() {
            if !shape.argument_types.is_empty() {
                continue;
            }
            let Ok(value) = dynamic_fn(&Vec::new()) else {
                continue;
            };
            let Some(bytes) = value.as_any().downcast_ref::<Vec<u8>>() else {
                continue;
            };
            if let Some((_, cert)) = keys.iter().find(|(key, _)| *key == bytes.as_slice()) {
                let name = short_name(shape.name).to_string();
                assert_eq!(
                    certificate_of_key_symbol(&name).map(|c| c.1),
                    Some(cert.1),
                    "{name} produces a private key: it needs its line in KEY_SYMBOLS"
                );
                assert_ne!(cert.1, EVE_CERT.1, "{name} gives Eve's key to the attacker");
                found.push(name);
            }
        }
        for (symbol, _) in KEY_SYMBOLS {
            assert!(
                found.iter().any(|f| f == symbol),
                "{symbol} is in KEY_SYMBOLS but produces no private key"
            );
        }
    }
}
