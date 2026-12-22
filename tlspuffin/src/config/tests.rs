//! Unit tests of the agent configuration: serialization (stable format, legacy format, readable
//! form), reuse, roles, and the kinds of options, on `TLSDescriptorConfig` and on a fictive
//! configuration declared the same way.

use puffin::agent::{AgentDescriptor, AgentName, ProtocolDescriptorConfig};
use puffin::codec::Codec;
use puffin::fuzzer::config_mutations::config_local_mutation;
use puffin::libafl::mutators::MutationResult;
use puffin::libafl_bolts::rands::StdRand;
use puffin::options::{ConfigOption, OptionKind};
use puffin::trace::Trace;
use serde::Serialize;

use super::*;
use crate::protocol::TLSProtocolTypes;
use crate::tls::rustls::msgs::enums::NamedGroup;

/// The default cipher string of the configurations serialized before the stable format.
const LEGACY_DEFAULT_CIPHERS: &str = "\
TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256:\
TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384:TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384:\
TLS_DHE_DSS_WITH_AES_256_GCM_SHA384:TLS_DHE_RSA_WITH_AES_256_GCM_SHA384:\
TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256:\
TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256_EXCLUDED:\
TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256:TLS_ECDHE_ECDSA_WITH_AES_256_CCM_8:\
TLS_ECDHE_ECDSA_WITH_AES_256_CCM:TLS_DHE_RSA_WITH_AES_256_CCM_8:\
TLS_DHE_RSA_WITH_AES_256_CCM:TLS_ECDHE_ECDSA_WITH_ARIA_256_GCM_SHA384:\
TLS_ECDHE_RSA_WITH_ARIA_256_GCM_SHA384:TLS_DHE_DSS_WITH_ARIA_256_GCM_SHA384:\
TLS_DHE_RSA_WITH_ARIA_256_GCM_SHA384:TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256:\
TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256:TLS_DHE_DSS_WITH_AES_128_GCM_SHA256:\
TLS_DHE_RSA_WITH_AES_128_GCM_SHA256:TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8:\
TLS_ECDHE_ECDSA_WITH_AES_128_CCM:TLS_DHE_RSA_WITH_AES_128_CCM_8:\
TLS_DHE_RSA_WITH_AES_128_CCM:TLS_ECDHE_ECDSA_WITH_ARIA_128_GCM_SHA256:\
TLS_ECDHE_RSA_WITH_ARIA_128_GCM_SHA256:TLS_DHE_DSS_WITH_ARIA_128_GCM_SHA256:\
TLS_DHE_RSA_WITH_ARIA_128_GCM_SHA256:TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384:\
TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384:TLS_DHE_RSA_WITH_AES_256_CBC_SHA256:\
TLS_DHE_DSS_WITH_AES_256_CBC_SHA256:TLS_ECDHE_ECDSA_WITH_CAMELLIA_256_CBC_SHA384:\
TLS_ECDHE_RSA_WITH_CAMELLIA_256_CBC_SHA384:TLS_DHE_RSA_WITH_CAMELLIA_256_CBC_SHA256:\
TLS_DHE_DSS_WITH_CAMELLIA_256_CBC_SHA256:TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256:\
TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256:TLS_DHE_RSA_WITH_AES_128_CBC_SHA256:\
TLS_DHE_DSS_WITH_AES_128_CBC_SHA256:TLS_ECDHE_ECDSA_WITH_CAMELLIA_128_CBC_SHA256:\
TLS_ECDHE_RSA_WITH_CAMELLIA_128_CBC_SHA256:TLS_DHE_RSA_WITH_CAMELLIA_128_CBC_SHA256:\
TLS_DHE_DSS_WITH_CAMELLIA_128_CBC_SHA256:TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA:\
TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA:TLS_DHE_RSA_WITH_AES_256_CBC_SHA:\
TLS_DHE_DSS_WITH_AES_256_CBC_SHA:TLS_DHE_RSA_WITH_CAMELLIA_256_CBC_SHA:\
TLS_DHE_DSS_WITH_CAMELLIA_256_CBC_SHA:TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA:\
TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA:TLS_DHE_RSA_WITH_AES_128_CBC_SHA:\
TLS_DHE_PSK_WITH_AES_256_GCM_SHA384:TLS_DHE_PSK_WITH_AES_128_GCM_SHA256:\
TLS_DHE_PSK_WITH_AES_256_CBC_SHA384:TLS_DHE_PSK_WITH_AES_128_CBC_SHA256:\
TLS_DHE_DSS_WITH_AES_128_CBC_SHA:TLS_DHE_RSA_WITH_SEED_CBC_SHA:\
TLS_DHE_DSS_WITH_SEED_CBC_SHA:TLS_DHE_RSA_WITH_CAMELLIA_128_CBC_SHA:\
TLS_DHE_DSS_WITH_CAMELLIA_128_CBC_SHA:TLS_RSA_WITH_AES_256_GCM_SHA384:\
TLS_RSA_WITH_AES_256_CCM_8:TLS_RSA_WITH_AES_256_CCM:TLS_RSA_WITH_ARIA_256_GCM_SHA384:\
TLS_RSA_WITH_AES_128_GCM_SHA256:TLS_RSA_WITH_AES_128_CCM_8:TLS_RSA_WITH_AES_128_CCM:\
TLS_RSA_WITH_ARIA_128_GCM_SHA256:TLS_RSA_WITH_AES_256_CBC_SHA256:\
TLS_RSA_WITH_CAMELLIA_256_CBC_SHA256:TLS_RSA_WITH_AES_128_CBC_SHA256:\
TLS_RSA_WITH_CAMELLIA_128_CBC_SHA256:TLS_RSA_WITH_AES_256_CBC_SHA:\
TLS_RSA_WITH_CAMELLIA_256_CBC_SHA:TLS_RSA_WITH_AES_128_CBC_SHA:TLS_RSA_WITH_SEED_CBC_SHA:\
TLS_RSA_WITH_CAMELLIA_128_CBC_SHA:TLS_ECDHE_PSK_WITH_AES_128_CBC_SHA256:\
TLS_PSK_WITH_CHACHA20_POLY1305_SHA256:TLS_ECDHE_PSK_WITH_CHACHA20_POLY1305_SHA256:\
TLS_DHE_PSK_WITH_CHACHA20_POLY1305_SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:\
ECDHE-RSA-AES256-GCM-SHA384:DHE-DSS-AES256-GCM-SHA384:DHE-RSA-AES256-GCM-SHA384:\
ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305-EXCLUDED:\
DHE-RSA-CHACHA20-POLY1305:ECDHE-ECDSA-AES256-CCM8:ECDHE-ECDSA-AES256-CCM:\
DHE-RSA-AES256-CCM8:DHE-RSA-AES256-CCM:ECDHE-ECDSA-ARIA256-GCM-SHA384:\
ECDHE-ARIA256-GCM-SHA384:DHE-DSS-ARIA256-GCM-SHA384:DHE-RSA-ARIA256-GCM-SHA384:\
ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:DHE-DSS-AES128-GCM-SHA256:\
DHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES128-CCM8:ECDHE-ECDSA-AES128-CCM:\
DHE-RSA-AES128-CCM8:DHE-RSA-AES128-CCM:ECDHE-ECDSA-ARIA128-GCM-SHA256:\
ECDHE-ARIA128-GCM-SHA256:DHE-DSS-ARIA128-GCM-SHA256:DHE-RSA-ARIA128-GCM-SHA256:\
ECDHE-ECDSA-AES256-SHA384:ECDHE-RSA-AES256-SHA384:DHE-RSA-AES256-SHA256:\
DHE-DSS-AES256-SHA256:ECDHE-ECDSA-CAMELLIA256-SHA384:ECDHE-RSA-CAMELLIA256-SHA384:\
DHE-RSA-CAMELLIA256-SHA256:DHE-DSS-CAMELLIA256-SHA256:ECDHE-ECDSA-AES128-SHA256:\
ECDHE-RSA-AES128-SHA256:DHE-RSA-AES128-SHA256:DHE-DSS-AES128-SHA256:\
ECDHE-ECDSA-CAMELLIA128-SHA256:ECDHE-RSA-CAMELLIA128-SHA256:DHE-RSA-CAMELLIA128-SHA256:\
DHE-DSS-CAMELLIA128-SHA256:ECDHE-ECDSA-AES256-SHA:ECDHE-RSA-AES256-SHA:DHE-RSA-AES256-SHA:\
DHE-DSS-AES256-SHA:DHE-RSA-CAMELLIA256-SHA:DHE-DSS-CAMELLIA256-SHA:ECDHE-ECDSA-AES128-SHA:\
ECDHE-RSA-AES128-SHA:DHE-RSA-AES128-SHA:DHE-PSK-AES256-GCM-SHA384:\
DHE-PSK-AES128-GCM-SHA256:DHE-PSK-AES256-CBC-SHA384:DHE-PSK-AES128-CBC-SHA256:\
DHE-DSS-AES128-SHA:DHE-RSA-SEED-SHA:DHE-DSS-SEED-SHA:DHE-RSA-CAMELLIA128-SHA:\
DHE-DSS-CAMELLIA128-SHA:AES256-GCM-SHA384:AES256-CCM8:AES256-CCM:ARIA256-GCM-SHA384:\
AES128-GCM-SHA256:AES128-CCM8:AES128-CCM:ARIA128-GCM-SHA256:AES256-SHA256:\
CAMELLIA256-SHA256:AES128-SHA256:CAMELLIA128-SHA256:AES256-SHA:CAMELLIA256-SHA:AES128-SHA:\
SEED-SHA:CAMELLIA128-SHA:ECDHE-PSK-AES128-CBC-SHA256:PSK-CHACHA20-POLY1305:\
ECDHE-PSK-CHACHA20-POLY1305:DHE-PSK-CHACHA20-POLY1305::";

/// The layout of a configuration before the stable format.
#[derive(Serialize)]
struct LegacyConfig {
    typ: AgentType,
    tls_version: TLSVersion,
    client_authentication: bool,
    server_authentication: bool,
    try_reuse: bool,
    ciphers13: String,
    ciphers12: String,
    groups: Option<String>,
    sigalgs: Option<String>,
}

impl LegacyConfig {
    fn default_of(typ: AgentType, tls_version: TLSVersion) -> Self {
        Self {
            typ,
            tls_version,
            client_authentication: false,
            server_authentication: true,
            try_reuse: false,
            ciphers13: LEGACY_DEFAULT_CIPHERS.into(),
            ciphers12: LEGACY_DEFAULT_CIPHERS.into(),
            groups: None,
            sigalgs: None,
        }
    }
}

/// The layout of a descriptor and of a trace before the stable format.
#[derive(Serialize)]
struct LegacyDescriptor {
    name: AgentName,
    protocol_config: LegacyConfig,
}

#[derive(Serialize)]
struct LegacyTrace {
    descriptors: Vec<LegacyDescriptor>,
    steps: Vec<puffin::trace::Step<TLSProtocolTypes>>,
    prior_traces: Vec<LegacyTrace>,
    metadata_trace: puffin::trace::MetadataTrace,
}

fn postcard_round_trip(config: &TLSDescriptorConfig) -> TLSDescriptorConfig {
    let bytes = postcard::to_allocvec(config).unwrap();
    postcard::from_bytes(&bytes).unwrap()
}

fn json_round_trip(config: &TLSDescriptorConfig) -> TLSDescriptorConfig {
    serde_json::from_str(&serde_json::to_string(config).unwrap()).unwrap()
}

/// Configurations reached by local mutations from the defaults of both roles.
fn mutated_configs() -> Vec<TLSDescriptorConfig> {
    let mut trace: Trace<TLSProtocolTypes> = Trace {
        descriptors: vec![
            TLSDescriptorConfig::new_client(AgentName::first(), TLSVersion::V1_3),
            TLSDescriptorConfig::new_server(AgentName::first().next(), TLSVersion::V1_2),
        ],
        steps: vec![],
        prior_traces: vec![],
        metadata_trace: Default::default(),
    };
    let mut configs = vec![];
    let mut rand = StdRand::with_seed(1);
    for _ in 0..400 {
        if config_local_mutation(&mut trace, &mut rand) == MutationResult::Mutated {
            configs.extend(trace.descriptors.iter().map(|d| d.protocol_config.clone()));
        }
    }
    configs
}

#[test_log::test]
fn tags_and_names_are_unique() {
    let options = TLSDescriptorConfig::OPTIONS;
    let mut tags: Vec<u16> = options.iter().map(|o| o.tag).collect();
    let mut names: Vec<&str> = options.iter().map(|o| o.name).collect();
    tags.sort_unstable();
    tags.dedup();
    names.sort_unstable();
    names.dedup();
    assert_eq!(tags.len(), options.len());
    assert_eq!(names.len(), options.len());
}

/// A configuration reads back the same, in the stable format and in the readable form.
#[test_log::test]
fn configurations_round_trip() {
    let configs = mutated_configs();
    assert!(configs.len() > 300);
    for config in configs {
        assert_eq!(postcard_round_trip(&config), config);
        assert_eq!(json_round_trip(&config), config);
    }
}

/// An option a trace does not name takes its default: a later option breaks no trace. An unknown
/// tag (a trace of a newer version) is an error.
#[test_log::test]
fn a_missing_option_takes_its_default() {
    let mut config =
        TLSDescriptorConfig::new_client(AgentName::first(), TLSVersion::Both).protocol_config;
    config.groups = ListSetting::of(&[NamedGroup::X25519]);
    config.client_authentication = true;
    for info in TLSDescriptorConfig::OPTIONS {
        let entries: Vec<(u16, Vec<u8>)> = config
            .encode_options()
            .into_iter()
            .filter(|(tag, _)| *tag != info.tag)
            .collect();
        let read = TLSDescriptorConfig::decode_options(&entries).unwrap();
        let mut expected = config.clone();
        let default = TLSDescriptorConfig::default();
        match info.name {
            "typ" => expected.typ = default.typ,
            "tls_version" => expected.tls_version = default.tls_version,
            "client_authentication" => expected.client_authentication = false,
            "groups" => expected.groups = ListSetting::Default,
            _ => {}
        }
        assert_eq!(read, expected, "without {}", info.name);
    }
    let mut entries = config.encode_options();
    entries.push((999, vec![0]));
    assert!(TLSDescriptorConfig::decode_options(&entries).is_err());
    assert!(
        postcard::from_bytes::<TLSDescriptorConfig>(&[7, 0]).is_err(),
        "unknown format"
    );
}

/// The legacy default reads as the default: the typed default is the same configuration.
#[test_log::test]
fn the_legacy_default_reads_as_the_default() {
    for (typ, version) in [
        (AgentType::Client, TLSVersion::V1_3),
        (AgentType::Server, TLSVersion::V1_2),
        (AgentType::Server, TLSVersion::Both),
    ] {
        let bytes = postcard::to_allocvec(&LegacyConfig::default_of(typ, version)).unwrap();
        let read: TLSDescriptorConfig = postcard::from_bytes(&bytes).unwrap();
        assert_eq!(
            read,
            TLSDescriptorConfig {
                typ,
                tls_version: version,
                ..TLSDescriptorConfig::default()
            }
        );
    }
}

/// Legacy strings become lists of code points; names no table has are dropped; a list that names
/// no value of its kind is the default.
#[test_log::test]
fn legacy_strings_become_code_points() {
    let legacy = LegacyConfig {
        typ: AgentType::Client,
        tls_version: TLSVersion::Both,
        client_authentication: true,
        server_authentication: false,
        try_reuse: true,
        ciphers13: "TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384".into(),
        ciphers12: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256:ECDHE-RSA-AES256-GCM-SHA384:NOPE".into(),
        groups: Some("P-256:x25519:P-384".into()),
        sigalgs: Some(
            "RSA-PSS+SHA256:RSA-PSS+SHA384:RSA-PSS+SHA512:RSA+SHA256:RSA+SHA384:RSA+SHA512".into(),
        ),
    };
    let read: TLSDescriptorConfig =
        postcard::from_bytes(&postcard::to_allocvec(&legacy).unwrap()).unwrap();
    assert_eq!(
        read,
        TLSDescriptorConfig {
            typ: AgentType::Client,
            tls_version: TLSVersion::Both,
            client_authentication: true,
            server_authentication: false,
            reuse: AgentReuse::IfCompatible,
            cipher_suites_tls13: ListSetting::of(&[
                CipherSuite::TLS13_AES_128_GCM_SHA256,
                CipherSuite::TLS13_AES_256_GCM_SHA384,
            ]),
            cipher_suites_tls12: ListSetting::of(&[
                CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
                CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
            ]),
            groups: ListSetting::of(&[
                NamedGroup::secp256r1,
                NamedGroup::X25519,
                NamedGroup::secp384r1,
            ]),
            signature_schemes: ListSetting::of(&[
                SignatureScheme::RSA_PSS_SHA256,
                SignatureScheme::RSA_PSS_SHA384,
                SignatureScheme::RSA_PSS_SHA512,
                SignatureScheme::RSA_PKCS1_SHA256,
                SignatureScheme::RSA_PKCS1_SHA384,
                SignatureScheme::RSA_PKCS1_SHA512,
            ]),
            ..TLSDescriptorConfig::default()
        }
    );
    let none = LegacyConfig {
        ciphers13: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256".into(),
        groups: Some("prime256v1".into()),
        ..LegacyConfig::default_of(AgentType::Server, TLSVersion::V1_3)
    };
    let read: TLSDescriptorConfig =
        postcard::from_bytes(&postcard::to_allocvec(&none).unwrap()).unwrap();
    assert_eq!(read.cipher_suites_tls13, ListSetting::Default);
    assert_eq!(read.groups, ListSetting::Default);
}

/// A whole trace serialized before the stable format reads back (a seed with a prior trace), with
/// its steps, and then round-trips in the stable format.
#[test_log::test]
fn a_legacy_trace_reads_back() {
    use crate::tls::seeds::seed_session_resumption_dhe;
    let seed = seed_session_resumption_dhe(AgentName::first(), AgentName::first().next());
    fn legacy(trace: &Trace<TLSProtocolTypes>) -> LegacyTrace {
        LegacyTrace {
            descriptors: trace
                .descriptors
                .iter()
                .map(|d| LegacyDescriptor {
                    name: d.name,
                    protocol_config: LegacyConfig::default_of(
                        d.protocol_config.typ,
                        d.protocol_config.tls_version,
                    ),
                })
                .collect(),
            steps: trace.steps.clone(),
            prior_traces: trace.prior_traces.iter().map(legacy).collect(),
            metadata_trace: Default::default(),
        }
    }
    let bytes = postcard::to_allocvec(&legacy(&seed)).unwrap();
    let read = Trace::<TLSProtocolTypes>::deserialize_postcard(&bytes).unwrap();
    assert_eq!(read.to_string(), seed.to_string());
    let descriptors = |t: &Trace<TLSProtocolTypes>| -> Vec<AgentDescriptor<TLSDescriptorConfig>> {
        t.all_descriptors().into_iter().cloned().collect()
    };
    assert_eq!(descriptors(&read), descriptors(&seed));
    let again =
        Trace::<TLSProtocolTypes>::deserialize_postcard(&read.serialize_postcard().unwrap())
            .unwrap();
    assert_eq!(descriptors(&again), descriptors(&seed));
}

/// Two configurations that differ in one option are reusable for one another only if the reuse
/// ignores that option or it does not apply to their role.
#[test_log::test]
fn reuse_compares_the_declared_options() {
    for role in [AgentType::Client, AgentType::Server] {
        let base = TLSDescriptorConfig {
            typ: role,
            ..TLSDescriptorConfig::default()
        };
        for info in TLSDescriptorConfig::OPTIONS.iter().filter(|o| o.mutable) {
            let mut other = base.clone();
            let changed = {
                let mut options = other.mutable_options();
                match options.iter_mut().find(|o| o.name == info.name) {
                    None => false,
                    Some(option) => {
                        change(option);
                        true
                    }
                }
            };
            if !changed {
                assert!(!info.roles.applies_to(role), "{} on {role:?}", info.name);
                continue;
            }
            assert_ne!(other, base, "{}", info.name);
            assert_eq!(
                base.is_reusable_with(&other),
                !info.in_reuse,
                "{} on {role:?}",
                info.name
            );
        }
    }
}

/// Changes an option to another value.
fn change(option: &mut ConfigOption<'_>) {
    match &mut option.kind {
        OptionKind::Choice(choice) => {
            let other = (choice.index() + 1) % choice.cardinality();
            choice.set_index(other);
        }
        OptionKind::List(list) => {
            let domain = list.domain();
            list.set_values(Some(vec![domain.last().unwrap().clone()]));
        }
        OptionKind::Value(value) => {
            let domain = value.domain();
            value.set_value(Some(domain.last().unwrap().clone()));
        }
    }
}

/// An option of the other role (`server_authentication` applies to clients only) is not mutable
/// on a server, and the reuse of servers ignores it.
#[test_log::test]
fn server_authentication_applies_to_clients_only() {
    let mut server = TLSDescriptorConfig::default();
    assert!(!server
        .mutable_options()
        .iter()
        .any(|o| o.name == "server_authentication"));
    let other = TLSDescriptorConfig {
        server_authentication: false,
        ..server.clone()
    };
    assert!(server.is_reusable_with(&other));
    let mut client = TLSDescriptorConfig {
        typ: AgentType::Client,
        ..TLSDescriptorConfig::default()
    };
    assert!(client
        .mutable_options()
        .iter()
        .any(|o| o.name == "server_authentication"));
    // and the mutator never changes it on a server
    let mut trace: Trace<TLSProtocolTypes> = Trace {
        descriptors: vec![AgentDescriptor::from_config(
            AgentName::first(),
            server.clone(),
        )],
        steps: vec![],
        prior_traces: vec![],
        metadata_trace: Default::default(),
    };
    let mut rand = StdRand::with_seed(5);
    for _ in 0..300 {
        config_local_mutation(&mut trace, &mut rand);
        assert!(trace.descriptors[0].protocol_config.server_authentication);
    }
}

/// The client certificate policy is an option of servers: mutable on a server, which a server of
/// the other policy does not reuse; not on a client, whose reuse ignores it. A trace before the
/// option (no entry of its tag) reads as `Required`, the behaviour it had.
#[test_log::test]
fn the_client_certificate_policy_is_a_server_option() {
    let mut server = TLSDescriptorConfig {
        client_authentication: true,
        ..TLSDescriptorConfig::default()
    };
    assert_eq!(
        server.client_certificate_policy,
        ClientCertificatePolicy::Required
    );
    assert!(server
        .mutable_options()
        .iter()
        .any(|o| o.name == "client_certificate_policy"));
    let optional = TLSDescriptorConfig {
        client_certificate_policy: ClientCertificatePolicy::Optional,
        ..server.clone()
    };
    assert!(!server.is_reusable_with(&optional));
    assert_eq!(postcard_round_trip(&optional), optional);
    assert_eq!(json_round_trip(&optional), optional);
    let without: Vec<(u16, Vec<u8>)> = optional
        .encode_options()
        .into_iter()
        .filter(|(tag, _)| *tag != 22)
        .collect();
    assert_eq!(
        TLSDescriptorConfig::decode_options(&without)
            .unwrap()
            .client_certificate_policy,
        ClientCertificatePolicy::Required
    );

    let mut client = TLSDescriptorConfig {
        typ: AgentType::Client,
        ..TLSDescriptorConfig::default()
    };
    assert!(!client
        .mutable_options()
        .iter()
        .any(|o| o.name == "client_certificate_policy"));
    let other = TLSDescriptorConfig {
        client_certificate_policy: ClientCertificatePolicy::Optional,
        ..client.clone()
    };
    assert!(client.is_reusable_with(&other));
}

/// The cipher suites of the legacy default (TLS 1.2 half, IANA names) are those of the table,
/// in the same order: the typed default is the configuration the agents had.
#[test_log::test]
fn the_default_lists_are_the_legacy_lists() {
    use options::{effective_list, CipherSuites12, CipherSuites13};
    let config = TLSDescriptorConfig::default();
    let legacy13 = legacy::list_of_names::<CipherSuites13>(LEGACY_DEFAULT_CIPHERS);
    let legacy12 = legacy::list_of_names::<CipherSuites12>(LEGACY_DEFAULT_CIPHERS);
    assert_eq!(legacy13, ListSetting::Default);
    assert_eq!(legacy12, ListSetting::Default);
    assert_eq!(
        effective_list::<CipherSuites13>(&config.cipher_suites_tls13)
            .unwrap()
            .len(),
        3
    );
    assert_eq!(
        effective_list::<CipherSuites12>(&config.cipher_suites_tls12)
            .unwrap()
            .len(),
        81
    );
}

// ---------------------------------------------------------------------------------------------
// A fictive configuration: a single-value option of a term type, for clients only.

/// The domain of the fictive option.
pub struct OneGroup;
impl ValueSpec for OneGroup {
    type Value = NamedGroup;

    fn domain() -> Vec<NamedGroup> {
        vec![NamedGroup::secp256r1, NamedGroup::X25519]
    }
}

crate::tls_config! {
    /// A configuration declared only for these tests.
    pub struct ExampleConfig {
        1 => typ: AgentType = AgentType::Server,
            kind = fixed, roles = Both, reuse = true, c = true, capability = None;
        2 => groups: ListSetting<NamedGroup> = ListSetting::Default,
            kind = list(Groups), roles = Both, reuse = true, c = true, capability = None;
        3 => preferred_group: Option<NamedGroup> = None,
            kind = value(OneGroup), roles = Client, reuse = true, c = false, capability = None;
    }
}

impl HasRole for ExampleConfig {
    fn role(&self) -> AgentType {
        self.typ
    }
}

/// A single-value option: its view, its encodings, and a coherent replacement of its value.
#[test_log::test]
fn a_single_value_option() {
    let mut client = ExampleConfig {
        typ: AgentType::Client,
        ..ExampleConfig::default()
    };
    {
        let mut options = client.mutable_options();
        let option = options
            .iter_mut()
            .find(|o| o.name == "preferred_group")
            .expect("a client has it");
        let OptionKind::Value(value) = &mut option.kind else {
            panic!("a single value")
        };
        assert_eq!(value.value(), None);
        assert_eq!(value.domain().len(), 2);
        value.set_value(Some(NamedGroup::X25519.get_encoding()));
        value.set_value(Some(vec![1, 2, 3])); // does not decode: unchanged
    }
    assert_eq!(client.preferred_group, Some(NamedGroup::X25519));
    // a coherent replacement of X25519 by secp256r1 reaches it
    let changed: usize = client
        .mutable_options()
        .iter_mut()
        .map(|o| {
            o.replace_value(
                std::any::TypeId::of::<NamedGroup>(),
                &NamedGroup::X25519.get_encoding(),
                &NamedGroup::secp256r1.get_encoding(),
            )
        })
        .sum();
    assert_eq!(changed, 1);
    assert_eq!(client.preferred_group, Some(NamedGroup::secp256r1));
    // stable and readable encodings
    let read = ExampleConfig::decode_options(&client.encode_options()).unwrap();
    assert_eq!(read, client);
    assert_eq!(ExampleConfig::from_json(&client.to_json()).unwrap(), client);
    assert_eq!(
        client.to_json()["preferred_group"],
        serde_json::Value::String("secp256r1".into())
    );
    // not an option of a server; the reuse of servers ignores it, that of clients does not
    let server = ExampleConfig::default();
    assert!(!server
        .clone()
        .mutable_options()
        .iter()
        .any(|o| o.name == "preferred_group"));
    let other_server = ExampleConfig {
        preferred_group: Some(NamedGroup::X25519),
        ..server.clone()
    };
    assert!(server.options_reusable_with(&other_server));
    let other_client = ExampleConfig {
        preferred_group: None,
        ..client.clone()
    };
    assert!(!client.options_reusable_with(&other_client));
}

/// The options of the external PSKs need their capabilities (`options_not_applicable`): a PUT
/// without `external_psks` applies no PSK of its configuration, one without
/// `allow_setting_psk_modes` no PSK mode; and each value of `psk_modes` names the capability of
/// the PUTs that apply it, by role.
#[test_log::test]
fn the_psk_options_need_their_capabilities() {
    let not_applied = |supports: &dyn Fn(&str) -> bool| {
        TLSDescriptorConfig::options_not_applicable(supports)
            .iter()
            .map(|o| o.name)
            .filter(|n| ["external_psks", "psk_modes"].contains(n))
            .collect::<Vec<_>>()
    };
    assert_eq!(not_applied(&|_| false), ["external_psks", "psk_modes"]);
    assert_eq!(not_applied(&|c| c == "external_psks"), ["psk_modes"]);
    assert_eq!(
        not_applied(&|c| c == "external_psks" || c == "allow_setting_psk_modes"),
        Vec::<&str>::new()
    );

    use AgentType::{Client, Server};
    for (modes, client, server) in [
        (PskModes::Default, None, None),
        (
            PskModes::DheKeOnly,
            Some("allow_setting_psk_modes"),
            Some("allow_setting_psk_modes"),
        ),
        (
            PskModes::KeOnly,
            Some("psk_modes_ke_only"),
            Some("psk_modes_ke_only"),
        ),
        (
            PskModes::Both,
            Some("allow_setting_psk_modes"),
            Some("allow_setting_psk_modes"),
        ),
        (
            PskModes::BothPreferKe,
            Some("allow_setting_psk_modes"),
            Some("psk_modes_prefer_ke"),
        ),
    ] {
        assert_eq!(modes.capability(Client), client, "{modes:?}");
        assert_eq!(modes.capability(Server), server, "{modes:?}");
    }
}
