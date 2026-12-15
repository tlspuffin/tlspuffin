//! The configurations serialized before the stable format (before the configuration became
//! typed): a tuple of the role, the TLS version, three booleans and four strings of names in the
//! format of OpenSSL.
//!
//! The strings become lists of code points: a name of a table (IANA name or alias) is kept, any
//! other is dropped, as the libraries did; a list that names no value of its kind becomes the
//! default (the libraries kept theirs when they refused a list). `try_reuse`, which nothing read,
//! becomes [`AgentReuse::IfCompatible`], what the reuse did.

use serde::de::{Error as _, SeqAccess};

use super::options::{CodePoint, ListSetting, ListSpec};
use super::{
    AgentReuse, CipherSuites12, CipherSuites13, Groups, SignatureSchemes, TLSDescriptorConfig,
};
use crate::protocol::{AgentType, TLSVersion};

/// The values of `S` that `names` (separated by `:`) names, in order, each once; the default when
/// it names none.
pub fn list_of_names<S: ListSpec>(names: &str) -> ListSetting<S::Value> {
    let domain = S::domain();
    let mut values: Vec<S::Value> = Vec::new();
    for name in names.split(':').filter(|n| !n.is_empty()) {
        if let Some(value) = S::Value::from_name(name) {
            if domain.contains(&value) && !values.contains(&value) {
                values.push(value);
            }
        }
    }
    if values.is_empty() {
        ListSetting::Default
    } else if S::default_values() == Some(values.as_slice()) {
        ListSetting::Default
    } else {
        ListSetting::Explicit(values)
    }
}

/// Reads the elements that follow the role `typ` (0: server, 1: client) of a legacy
/// configuration.
pub fn read<'de, A: SeqAccess<'de>>(
    typ: u32,
    seq: &mut A,
) -> Result<TLSDescriptorConfig, A::Error> {
    let missing = || A::Error::custom("truncated legacy TLS agent configuration");
    let tls_version: u32 = seq.next_element()?.ok_or_else(missing)?;
    let client_authentication: bool = seq.next_element()?.ok_or_else(missing)?;
    let server_authentication: bool = seq.next_element()?.ok_or_else(missing)?;
    let _try_reuse: bool = seq.next_element()?.ok_or_else(missing)?;
    let ciphers13: String = seq.next_element()?.ok_or_else(missing)?;
    let ciphers12: String = seq.next_element()?.ok_or_else(missing)?;
    let groups: Option<String> = seq.next_element()?.ok_or_else(missing)?;
    let sigalgs: Option<String> = seq.next_element()?.ok_or_else(missing)?;

    Ok(TLSDescriptorConfig {
        typ: if typ == 0 {
            AgentType::Server
        } else {
            AgentType::Client
        },
        tls_version: match tls_version {
            0 => TLSVersion::V1_3,
            1 => TLSVersion::V1_2,
            2 => TLSVersion::Both,
            other => return Err(A::Error::custom(format!("unknown TLS version {other}"))),
        },
        client_authentication,
        server_authentication,
        reuse: AgentReuse::IfCompatible,
        cipher_suites_tls13: list_of_names::<CipherSuites13>(&ciphers13),
        cipher_suites_tls12: list_of_names::<CipherSuites12>(&ciphers12),
        groups: groups.map_or(ListSetting::Default, |g| list_of_names::<Groups>(&g)),
        signature_schemes: sigalgs.map_or(ListSetting::Default, |s| {
            list_of_names::<SignatureSchemes>(&s)
        }),
        ..TLSDescriptorConfig::default()
    })
}
