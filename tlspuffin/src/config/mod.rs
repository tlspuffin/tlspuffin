//! The configuration of a TLS agent: typed, mutable options, declared once.
//!
//! [`TLSDescriptorConfig`] is declared by [`tls_config!`](crate::tls_config): one line per option
//! gives its stable tag, its field, its type and default, its kind (fixed, choice, list of code
//! points, single value), the roles it applies to, whether the reuse of agents compares it, whether
//! it is passed to the harness, and the capability of a PUT that can apply it. From that line come:
//! - the field and its default;
//! - the reuse rule: two agents are reusable for one another if every option that applies to their
//!   role and that the reuse compares is equal;
//! - the views the configuration mutators use (`puffin::options`);
//! - the stable serialization: a trace stores `(2, [(tag, bytes)])`; an option absent from a trace
//!   takes its default, so adding an option breaks no trace; an unknown tag is an error. Traces
//!   written before this format (a tuple of strings) are still read (see [`legacy`]);
//! - the description of the option ([`OptionInfo`]), for the tests and the oracles.
//!
//! See `docs/docs/developer/agent-configuration.md`, and the recipe to add an option there.

pub mod legacy;
pub mod options;
pub mod probes;
pub mod tables;
#[cfg(test)]
mod tests;

use std::marker::PhantomData;

use puffin::agent::ProtocolDescriptorConfig;
use puffin::options::ConfigOption;
use serde::de::{Error as _, SeqAccess, Visitor};
use serde::ser::SerializeTuple;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

pub use self::options::{
    Choice, CipherSuites12, CipherSuites13, CodePoint, ExternalPsks, Groups, Identities,
    ListSetting, ListSpec, MaxFragmentLengths, OptionInfo, Roles, SignatureSchemes, ValueSpec,
};
use crate::protocol::{AgentType, TLSVersion};
use crate::tls::rustls::msgs::enums::{
    CipherSuite, Identity, MaxFragmentLength, NamedGroup, PskId, SignatureScheme,
};

/// The first element of a serialized configuration: the format. The configurations serialized
/// before the format had a number started with the role, 0 or 1.
pub const FORMAT: u32 = 2;

/// Whether a later sub-trace may take over the agent of this descriptor (see
/// `puffin::trace::Trace::spawn_agents`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum AgentReuse {
    /// An agent of an earlier sub-trace whose configuration is equal (the options that the reuse
    /// compares) serves the descriptor: what a session resumption needs, the same server.
    IfCompatible,
    /// The descriptor always gets a new agent.
    Never,
}

impl Choice for AgentReuse {
    const ALL: &'static [Self] = &[Self::IfCompatible, Self::Never];
}

/// The largest record an agent sends (`max_send_fragment` of OpenSSL, BoringSSL and LibreSSL):
/// its own records only, nothing is negotiated. `Default`: the library's (2^14).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum MaxSendFragment {
    Default,
    Bytes512,
    Bytes1024,
    Bytes4096,
}

impl MaxSendFragment {
    /// The number of bytes, 0 for the library's default.
    #[must_use]
    pub fn bytes(self) -> u16 {
        match self {
            Self::Default => 0,
            Self::Bytes512 => 512,
            Self::Bytes1024 => 1024,
            Self::Bytes4096 => 4096,
        }
    }
}

impl Choice for MaxSendFragment {
    const ALL: &'static [Self] = &[
        Self::Default,
        Self::Bytes512,
        Self::Bytes1024,
        Self::Bytes4096,
    ];
}

/// When the harness closes the agent's side of the connection, which makes its library send
/// close_notify (RFC 9846 §6.1, RFC 5246 §7.2.1): libraries send it only when the application shuts
/// the connection down. `Never`: the behaviour before the option.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CloseNotify {
    /// The agent never closes: it sends no closure alert.
    Never,
    /// The agent closes once it has received close_notify (RFC 5246 §7.2.1: the other party MUST
    /// respond with a close_notify of its own; RFC 9846 §6.1: MAY).
    Reply,
    /// The agent closes as soon as its handshake is done, and keeps reading.
    AfterHandshake,
}

impl CloseNotify {
    /// The value of the harness (`TLS_CLOSE_NOTIFY`).
    #[must_use]
    pub fn code(self) -> u8 {
        match self {
            Self::Never => 0,
            Self::Reply => 1,
            Self::AfterHandshake => 2,
        }
    }
}

impl Choice for CloseNotify {
    const ALL: &'static [Self] = &[Self::Never, Self::Reply, Self::AfterHandshake];
}

/// Which credentials of a BoringSSL agent are used only for a peer that names their issuer in its
/// `certificate_authorities` extension (`SSL_CREDENTIAL_set_must_match_issuer`: the issuer of a
/// certificate of its chain). `Off`: the library's
/// default. `All`: with a peer that names no authority, no credential applies and the handshake
/// fails, as the library documents it (expected, not a deviation).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum IssuerMatching {
    /// No credential needs its issuer named.
    Off,
    /// Every credential but the last one: the specific ones first, a general one last (the use
    /// BoringSSL's documentation describes).
    AllButLast,
    /// Every credential.
    All,
}

impl IssuerMatching {
    /// The value of the harness (`TLS_ISSUER_MATCHING_*`).
    #[must_use]
    pub fn code(self) -> u8 {
        match self {
            Self::Off => 0,
            Self::AllButLast => 1,
            Self::All => 2,
        }
    }
}

impl Choice for IssuerMatching {
    const ALL: &'static [Self] = &[Self::Off, Self::AllButLast, Self::All];
}

/// The security level of OpenSSL-style libraries (`SSL_CTX_set_security_level`, OpenSSL >= 1.1.0,
/// LibreSSL >= 3.6.0): the suites, groups, keys, signatures and versions below a level are refused.
/// At level 1 and above OpenSSL refuses every suite of fewer than 80 bits, among them
/// `TLS_AES_128_CCM_8_SHA256` (64) and the integrity-only suites of RFC 9150 (0): they are
/// negotiable at level 0 only. `Default`: the library's (2 for OpenSSL 3.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SecurityLevel {
    Default,
    Level0,
    Level1,
    Level2,
    Level3,
    Level4,
    Level5,
}

impl SecurityLevel {
    /// The value of the harness: the level, or -1 for the library's default.
    #[must_use]
    pub fn code(self) -> i8 {
        match self {
            Self::Default => -1,
            Self::Level0 => 0,
            Self::Level1 => 1,
            Self::Level2 => 2,
            Self::Level3 => 3,
            Self::Level4 => 4,
            Self::Level5 => 5,
        }
    }
}

impl Choice for SecurityLevel {
    const ALL: &'static [Self] = &[
        Self::Default,
        Self::Level0,
        Self::Level1,
        Self::Level2,
        Self::Level3,
        Self::Level4,
        Self::Level5,
    ];
}

/// The extended master secret of TLS 1.2 (RFC 7627) of an agent. `Default`: the library's (every
/// library of the presets but LibreSSL offers and accepts it). `Disabled`: the agent neither
/// offers nor accepts it (OpenSSL >= 3.0 `SSL_OP_NO_EXTENDED_MASTER_SECRET`; wolfSSL: a client from
/// 4.3, a server from 5.9.4). `Required`: the agent refuses a handshake without it (wolfSSL >=
/// 5.9.4; RFC 7627 §5.2-5.3 let an implementation abort). A value the PUT cannot apply is logged
/// and left out: its capability (`allow_disabling_ems`, `allow_disabling_ems_client`,
/// `allow_requiring_ems`) says which apply ([`EmsSetting::capability`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum EmsSetting {
    Default,
    Disabled,
    Required,
}

impl EmsSetting {
    /// The value of the harness (`TLS_EMS_*`).
    #[must_use]
    pub fn code(self) -> u8 {
        match self {
            Self::Default => 0,
            Self::Disabled => 1,
            Self::Required => 2,
        }
    }

    /// The capability of a PUT whose agent of role `role` applies this value; `None`: every PUT.
    #[must_use]
    pub fn capability(self, role: AgentType) -> Option<&'static str> {
        match (self, role) {
            (Self::Default, _) => None,
            (Self::Disabled, AgentType::Client) => Some("allow_disabling_ems_client"),
            (Self::Disabled, AgentType::Server) => Some("allow_disabling_ems"),
            (Self::Required, _) => Some("allow_requiring_ems"),
        }
    }
}

impl Choice for EmsSetting {
    const ALL: &'static [Self] = &[Self::Default, Self::Disabled, Self::Required];
}

/// The Diffie-Hellman group of a TLS 1.2 server for DHE and DH_anon (RFC 5246 §7.4.3).
/// `Default`: nothing set, the library's own behaviour (OpenSSL and LibreSSL then have no DHE,
/// wolfSSL takes a group of RFC 7919 the client offers). `Auto`: the library chooses by the
/// strength of the suite (OpenSSL, LibreSSL `SSL_CTX_set_dh_auto`). `Ffdhe*`: the groups of RFC
/// 7919 Appendix A, `Modp*`: those of RFC 2409 §6.2 and RFC 3526 §3, set as parameters.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum DhParameters {
    Default,
    Auto,
    Ffdhe2048,
    Ffdhe3072,
    Ffdhe4096,
    Ffdhe6144,
    Ffdhe8192,
    Modp1024,
    Modp2048,
}

impl DhParameters {
    /// The value of the harness (`TLS_DH_*`).
    #[must_use]
    pub fn code(self) -> u8 {
        match self {
            Self::Default => 0,
            Self::Auto => 1,
            Self::Ffdhe2048 => 2,
            Self::Ffdhe3072 => 3,
            Self::Ffdhe4096 => 4,
            Self::Ffdhe6144 => 5,
            Self::Ffdhe8192 => 6,
            Self::Modp1024 => 7,
            Self::Modp2048 => 8,
        }
    }

    /// The named group of RFC 7919 of these parameters, if they are one.
    #[must_use]
    pub fn named_group(self) -> Option<NamedGroup> {
        match self {
            Self::Ffdhe2048 => Some(NamedGroup::FFDHE2048),
            Self::Ffdhe3072 => Some(NamedGroup::FFDHE3072),
            Self::Ffdhe4096 => Some(NamedGroup::FFDHE4096),
            Self::Ffdhe6144 => Some(NamedGroup::FFDHE6144),
            Self::Ffdhe8192 => Some(NamedGroup::FFDHE8192),
            _ => None,
        }
    }
}

/// Encrypt-then-MAC (RFC 7366) of an agent. `Default`: the library's (OpenSSL >= 1.1.0 and
/// wolfSSL offer and accept it; BoringSSL and LibreSSL do not implement it). `Disabled`: the agent
/// neither offers nor accepts it (OpenSSL `SSL_OP_NO_ENCRYPT_THEN_MAC`, wolfSSL
/// `wolfSSL_AllowEncryptThenMac(ssl, 0)`; capability `allow_disabling_etm`). No library can require
/// it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum EtmSetting {
    Default,
    Disabled,
}

impl EtmSetting {
    /// The value of the harness (`TLS_ETM_*`).
    #[must_use]
    pub fn code(self) -> u8 {
        match self {
            Self::Default => 0,
            Self::Disabled => 1,
        }
    }
}

impl Choice for EtmSetting {
    const ALL: &'static [Self] = &[Self::Default, Self::Disabled];
}

/// The truncated MAC of a client (RFC 6066 §7). `Default`: none asked for. `Enabled`: the client
/// asks for a MAC of 80 bits (wolfSSL `wolfSSL_UseTruncatedHMAC`, built with
/// `--enable-truncatedhmac`: capability `truncated_hmac`). A wolfSSL server so built accepts it
/// whatever its configuration: there is no option of a server.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TruncatedHmacSetting {
    Default,
    Enabled,
}

impl TruncatedHmacSetting {
    /// The value of the harness (`TLS_TRUNCATED_HMAC_*`).
    #[must_use]
    pub fn code(self) -> u8 {
        match self {
            Self::Default => 0,
            Self::Enabled => 1,
        }
    }
}

impl Choice for TruncatedHmacSetting {
    const ALL: &'static [Self] = &[Self::Default, Self::Enabled];
}

/// What a server that authenticates its client (`client_authentication`) does with a client that
/// sends no certificate (RFC 5246 §7.4.6, RFC 9846 §4.5.2.4: the server MAY continue the handshake
/// without client authentication or abort). `Required`: it aborts (`SSL_VERIFY_PEER |
/// SSL_VERIFY_FAIL_IF_NO_PEER_CERT`), the value of the traces before the option. `Optional`: it
/// requests a certificate and continues without one (`SSL_VERIFY_PEER` alone), the client then
/// unauthenticated; a certificate it receives is verified all the same. Every library of the
/// presets applies both, in TLS 1.2 and 1.3.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ClientCertificatePolicy {
    Required,
    Optional,
}

impl ClientCertificatePolicy {
    /// The value of the harness (`TLS_CLIENT_CERTIFICATE_*`).
    #[must_use]
    pub fn code(self) -> u8 {
        match self {
            Self::Required => 0,
            Self::Optional => 1,
        }
    }
}

/// The PSK key exchange modes of TLS 1.3 an agent offers (client) or accepts (server) (RFC 9846
/// §4.3.9). `Default`: the library's, as the harness sets it (OpenSSL: a client offers
/// `psk_dhe_ke` alone, a server takes both, with `SSL_OP_ALLOW_NO_DHE_KEX`; wolfSSL: both, a server
/// preferring `psk_dhe_ke`; BoringSSL: `psk_dhe_ke` alone). `DheKeOnly`:
/// `psk_dhe_ke` alone. `KeOnly`: `psk_ke` alone (wolfSSL `wolfSSL_no_dhe_psk`). `Both`: both, a
/// server preferring `psk_dhe_ke`. `BothPreferKe`: both, a server preferring `psk_ke` (OpenSSL >=
/// 3.3 `SSL_OP_PREFER_NO_DHE_KEX`; a client offers both). A value the PUT cannot apply is logged
/// and left out ([`PskModes::capability`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PskModes {
    Default,
    DheKeOnly,
    KeOnly,
    Both,
    BothPreferKe,
}

impl PskModes {
    /// The value of the harness (`TLS_PSK_MODES_*`).
    #[must_use]
    pub fn code(self) -> u8 {
        match self {
            Self::Default => 0,
            Self::DheKeOnly => 1,
            Self::KeOnly => 2,
            Self::Both => 3,
            Self::BothPreferKe => 4,
        }
    }

    /// The capability of a PUT whose agent of role `role` applies this value; `None`: every PUT.
    #[must_use]
    pub fn capability(self, role: AgentType) -> Option<&'static str> {
        match (self, role) {
            (Self::Default, _) => None,
            (Self::DheKeOnly | Self::Both, _) | (Self::BothPreferKe, AgentType::Client) => {
                Some("allow_setting_psk_modes")
            }
            (Self::KeOnly, _) => Some("psk_modes_ke_only"),
            (Self::BothPreferKe, AgentType::Server) => Some("psk_modes_prefer_ke"),
        }
    }
}

impl Choice for ClientCertificatePolicy {
    const ALL: &'static [Self] = &[Self::Required, Self::Optional];
}

impl Choice for PskModes {
    const ALL: &'static [Self] = &[
        Self::Default,
        Self::DheKeOnly,
        Self::KeOnly,
        Self::Both,
        Self::BothPreferKe,
    ];
}

/// The certificates an agent sends after its own (RFC 9846 §4.5.1, RFC 5246 §7.4.2): those of the
/// path of each of its credentials to its root ([`crate::identities::chain_of`]). `Default`: the
/// intermediates, issuer after issuee, the root left out (a peer has it). `LeafOnly`: none.
/// `WithRoot`: the intermediates and the self-signed root. `Reversed`: the intermediates in the
/// reverse order (the root first when there are several; RFC 9846 asks a receiver to tolerate any
/// order after the leaf). A credential issued by no other identity sends none whatever the value.
/// Every library applies it (OpenSSL < 1.0.2 with `SSL_CTX_add_extra_chain_cert`: one chain for
/// the context, and it holds one credential).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ChainSetting {
    Default,
    LeafOnly,
    WithRoot,
    Reversed,
}

impl Choice for ChainSetting {
    const ALL: &'static [Self] = &[
        Self::Default,
        Self::LeafOnly,
        Self::WithRoot,
        Self::Reversed,
    ];
}

/// Whether an agent takes a certificate of its trust store that is not self-signed as a trust
/// anchor (an intermediate or a leaf ends the path: RFC 5280 §6.1.1 (d) lets the relying party
/// choose its anchors). `Default`: the library's (OpenSSL, LibreSSL, BoringSSL: only a self-signed
/// certificate of the store ends a path; wolfSSL: any certificate of its store that is a CA).
/// `Allowed`: `X509_V_FLAG_PARTIAL_CHAIN` (capability `partial_chain`: wolfSSL has the flag for
/// `X509_STORE_CTX` only, not for its handshakes).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PartialChain {
    Default,
    Allowed,
}

impl PartialChain {
    /// The value of the harness (`TLS_PARTIAL_CHAIN_*`).
    #[must_use]
    pub fn code(self) -> u8 {
        match self {
            Self::Default => 0,
            Self::Allowed => 1,
        }
    }
}

impl Choice for PartialChain {
    const ALL: &'static [Self] = &[Self::Default, Self::Allowed];
}

/// The verification depth of an agent (`SSL_CTX_set_verify_depth`): how many intermediate
/// certificates may come between the peer's certificate and the anchor in the path it verifies.
/// OpenSSL, BoringSSL and wolfSSL from 5.0.0 so count, the anchor not counted; LibreSSL counts the
/// anchor (one intermediate fewer), and from 4.2.1 takes 0 for no limit; wolfSSL before 5.0.0
/// accepts one intermediate at a depth of 1 or 2 (not two), and no path at 0 (measured: the test
/// `the_verification_depth`). `Default`: the library's (100 for OpenSSL, LibreSSL and BoringSSL;
/// wolfSSL's `MAX_CHAIN_DEPTH`, 9). Every library applies it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum VerifyDepth {
    Default,
    Zero,
    One,
    Two,
}

impl VerifyDepth {
    /// The value of the harness: the depth, -1 for the library's default.
    #[must_use]
    pub fn code(self) -> i8 {
        match self {
            Self::Default => -1,
            Self::Zero => 0,
            Self::One => 1,
            Self::Two => 2,
        }
    }
}

impl Choice for VerifyDepth {
    const ALL: &'static [Self] = &[Self::Default, Self::Zero, Self::One, Self::Two];
}

impl Choice for DhParameters {
    const ALL: &'static [Self] = &[
        Self::Default,
        Self::Auto,
        Self::Ffdhe2048,
        Self::Ffdhe3072,
        Self::Ffdhe4096,
        Self::Ffdhe6144,
        Self::Ffdhe8192,
        Self::Modp1024,
        Self::Modp2048,
    ];
}

impl Choice for TLSVersion {
    const ALL: &'static [Self] = &[Self::V1_3, Self::V1_2, Self::Both];
}

impl Choice for AgentType {
    const ALL: &'static [Self] = &[Self::Server, Self::Client];
}

/// The role of an agent configuration, which decides the options that apply to it.
pub trait HasRole {
    fn role(&self) -> AgentType;
}

/// What `tls_config!` gives a configuration, for the code (tests, oracles) that works on any
/// declared configuration.
pub trait Declared: Sized + Default + Clone + PartialEq + std::fmt::Debug + HasRole {
    /// The options, as declared.
    fn options_info() -> &'static [OptionInfo];
    /// Whether every option that applies to the role of `self` and that the reuse compares is
    /// equal in `other`.
    fn options_reusable_with(&self, other: &Self) -> bool;
    /// The views of the mutable options that apply to the role of `self`.
    fn mutable_options(&mut self) -> Vec<ConfigOption<'_>>;
    /// The stable encoding of every option, by tag.
    fn encode_options(&self) -> Vec<(u16, Vec<u8>)>;
    /// The configuration of `entries`; an option without an entry takes its default.
    fn decode_options(entries: &[(u16, Vec<u8>)]) -> Result<Self, String>;
    /// The readable form: the options by name.
    fn to_json(&self) -> serde_json::Value;
    /// The configuration of a readable form; an option it does not name takes its default.
    fn from_json(value: &serde_json::Value) -> Result<Self, String>;
}

#[doc(hidden)]
#[macro_export]
macro_rules! __tls_option_view {
    (fixed, $field:expr) => {
        None
    };
    (choice, $field:expr) => {
        Some(puffin::options::OptionKind::Choice(Box::new(
            $crate::config::options::ChoiceRef($field),
        )))
    };
    (list($spec:ty), $field:expr) => {
        Some(puffin::options::OptionKind::List(Box::new(
            $crate::config::options::ListRef::<$spec>($field, std::marker::PhantomData),
        )))
    };
    (value($spec:ty), $field:expr) => {
        Some(puffin::options::OptionKind::Value(Box::new(
            $crate::config::options::ValueRef::<$spec>($field, std::marker::PhantomData),
        )))
    };
}

#[doc(hidden)]
#[macro_export]
macro_rules! __tls_option_codec {
    (encode,fixed, $v:expr) => {
        $crate::config::options::encode_choice($v)
    };
    (encode,choice, $v:expr) => {
        $crate::config::options::encode_choice($v)
    };
    (encode,list($spec:ty), $v:expr) => {
        $crate::config::options::encode_list($v)
    };
    (encode,value($spec:ty), $v:expr) => {
        $crate::config::options::encode_value($v)
    };
    (decode,fixed, $b:expr) => {
        $crate::config::options::decode_choice($b)
    };
    (decode,choice, $b:expr) => {
        $crate::config::options::decode_choice($b)
    };
    (decode,list($spec:ty), $b:expr) => {
        $crate::config::options::decode_list($b)
    };
    (decode,value($spec:ty), $b:expr) => {
        $crate::config::options::decode_value($b)
    };
    (to_json,fixed, $v:expr) => {
        serde_json::to_value($v).unwrap_or_default()
    };
    (to_json,choice, $v:expr) => {
        serde_json::to_value($v).unwrap_or_default()
    };
    (to_json,list($spec:ty), $v:expr) => {
        $crate::config::options::list_to_json($v)
    };
    (to_json,value($spec:ty), $v:expr) => {
        $crate::config::options::value_to_json($v)
    };
    (from_json,fixed, $j:expr) => {
        serde_json::from_value($j.clone()).ok()
    };
    (from_json,choice, $j:expr) => {
        serde_json::from_value($j.clone()).ok()
    };
    (from_json,list($spec:ty), $j:expr) => {
        $crate::config::options::list_from_json($j)
    };
    (from_json,value($spec:ty), $j:expr) => {
        $crate::config::options::value_from_json($j)
    };
    (mutable,fixed) => {
        false
    };
    (mutable, $($kind:tt)*) => {
        true
    };
}

/// Declares an agent configuration, see the [module documentation](self).
///
/// ```text
/// tls_config! {
///     pub struct Name {
///         /// documentation
///         <tag> => <field>: <type> = <default>,
///             kind = fixed | choice | list(<ListSpec>) | value(<ValueSpec>),
///             roles = Both | Client | Server,
///             reuse = true | false,
///             c = true | false,
///             capability = None | Some("<capability>");
///     }
/// }
/// ```
#[macro_export]
macro_rules! tls_config {
    (
        $(#[$smeta:meta])*
        pub struct $name:ident {
            $(
                $(#[$fmeta:meta])*
                $tag:literal => $field:ident : $ty:ty = $default:expr,
                    kind = $kind:ident $( ( $spec:ty ) )?,
                    roles = $roles:ident,
                    reuse = $reuse:literal,
                    c = $c:literal,
                    capability = $cap:expr;
            )*
        }
    ) => {
        $(#[$smeta])*
        #[derive(Clone, Debug, PartialEq, Eq, Hash)]
        pub struct $name {
            $( $(#[$fmeta])* pub $field: $ty, )*
        }

        impl Default for $name {
            fn default() -> Self {
                Self { $( $field: $default, )* }
            }
        }

        impl $name {
            /// The options, as declared.
            pub const OPTIONS: &'static [$crate::config::OptionInfo] = &[
                $( $crate::config::OptionInfo {
                    tag: $tag,
                    name: stringify!($field),
                    roles: $crate::config::Roles::$roles,
                    in_reuse: $reuse,
                    in_c: $c,
                    mutable: $crate::__tls_option_codec!(mutable, $kind $(($spec))?),
                    capability: $cap,
                }, )*
            ];
        }

        impl $crate::config::Declared for $name {
            fn options_info() -> &'static [$crate::config::OptionInfo] {
                Self::OPTIONS
            }

            /// Whether every option that applies to the role of `self` and that the reuse
            /// compares is equal in `other`.
            fn options_reusable_with(&self, other: &Self) -> bool {
                let role = $crate::config::HasRole::role(self);
                true $(
                    && (!$reuse
                        || !$crate::config::Roles::$roles.applies_to(role)
                        || self.$field == other.$field)
                )*
            }

            /// The views of the mutable options that apply to the role of `self`.
            fn mutable_options(&mut self) -> Vec<puffin::options::ConfigOption<'_>> {
                let role = $crate::config::HasRole::role(self);
                let mut options = Vec::new();
                $(
                    if $crate::config::Roles::$roles.applies_to(role) {
                        let kind: Option<puffin::options::OptionKind<'_>> =
                            $crate::__tls_option_view!($kind $(($spec))?, &mut self.$field);
                        if let Some(kind) = kind {
                            options.push(puffin::options::ConfigOption {
                                name: stringify!($field),
                                kind,
                            });
                        }
                    }
                )*
                options
            }

            /// The stable encoding of every option, by tag.
            fn encode_options(&self) -> Vec<(u16, Vec<u8>)> {
                vec![ $( ($tag, $crate::__tls_option_codec!(encode, $kind $(($spec))?, &self.$field)), )* ]
            }

            /// The configuration of `entries`; an option without an entry takes its default.
            fn decode_options(entries: &[(u16, Vec<u8>)]) -> Result<Self, String> {
                let mut config = Self::default();
                for (tag, bytes) in entries {
                    match *tag {
                        $( $tag => {
                            config.$field = $crate::__tls_option_codec!(decode, $kind $(($spec))?, bytes)
                                .ok_or_else(|| format!(
                                    "option {} (tag {}) does not decode: {:?}",
                                    stringify!($field), $tag, bytes
                                ))?;
                        } )*
                        other => return Err(format!("unknown option tag {other}")),
                    }
                }
                Ok(config)
            }

            /// The readable form: the options by name.
            fn to_json(&self) -> serde_json::Value {
                let mut map = serde_json::Map::new();
                $( map.insert(
                    stringify!($field).to_string(),
                    $crate::__tls_option_codec!(to_json, $kind $(($spec))?, &self.$field),
                ); )*
                serde_json::Value::Object(map)
            }

            /// The configuration of a readable form; an option it does not name takes its
            /// default.
            fn from_json(value: &serde_json::Value) -> Result<Self, String> {
                let map = value.as_object().ok_or("a configuration is an object")?;
                let mut config = Self::default();
                for (name, value) in map {
                    match name.as_str() {
                        $( stringify!($field) => {
                            config.$field = $crate::__tls_option_codec!(from_json, $kind $(($spec))?, value)
                                .ok_or_else(|| format!("option {name}: {value}"))?;
                        } )*
                        other => return Err(format!("unknown option {other}")),
                    }
                }
                Ok(config)
            }
        }
    };
}

tls_config! {
    /// The configuration of a TLS agent. See the [module documentation](self).
    pub struct TLSDescriptorConfig {
        /// Whether the agent is a server or a client. Not mutable: a server's steps make no sense
        /// to a client.
        1 => typ: AgentType = AgentType::Server,
            kind = fixed, roles = Both, reuse = true, c = true, capability = None;
        /// The versions of TLS the agent accepts.
        2 => tls_version: TLSVersion = TLSVersion::V1_3,
            kind = choice, roles = Both, reuse = true, c = true, capability = None;
        /// A server requires a certificate of the client; a client sends its certificate.
        3 => client_authentication: bool = false,
            kind = choice, roles = Both, reuse = true, c = true, capability = None;
        /// A client requires the server to authenticate (servers always send a certificate).
        4 => server_authentication: bool = true,
            kind = choice, roles = Client, reuse = true, c = true, capability = None;
        /// Whether a later sub-trace may take over the agent.
        5 => reuse: AgentReuse = AgentReuse::IfCompatible,
            kind = choice, roles = Both, reuse = false, c = false, capability = None;
        /// The TLS 1.3 cipher suites, in order of preference.
        6 => cipher_suites_tls13: ListSetting<CipherSuite> = ListSetting::Default,
            kind = list(CipherSuites13), roles = Both, reuse = true, c = true,
            capability = Some("allow_setting_tls13_ciphers");
        /// The TLS 1.2 cipher suites, in order of preference.
        7 => cipher_suites_tls12: ListSetting<CipherSuite> = ListSetting::Default,
            kind = list(CipherSuites12), roles = Both, reuse = true, c = true,
            capability = Some("allow_setting_tls12_ciphers");
        /// The supported groups, in order of preference; default: the library's.
        8 => groups: ListSetting<NamedGroup> = ListSetting::Default,
            kind = list(Groups), roles = Both, reuse = true, c = true, capability = None;
        /// The signature schemes, in order of preference; default: the library's.
        9 => signature_schemes: ListSetting<SignatureScheme> = ListSetting::Default,
            kind = list(SignatureSchemes), roles = Both, reuse = true, c = true,
            capability = Some("allow_setting_sigalgs");
        /// The maximum fragment length a client requests (RFC 6066 §4); `None`: no request. A
        /// server accepts what a client requests: OpenSSL and wolfSSL have no setting for it.
        10 => max_fragment_length: Option<MaxFragmentLength> = None,
            kind = value(MaxFragmentLengths), roles = Client, reuse = true, c = true,
            capability = Some("max_fragment_length");
        /// The largest record the agent sends.
        11 => max_send_fragment: MaxSendFragment = MaxSendFragment::Default,
            kind = choice, roles = Both, reuse = true, c = true,
            capability = Some("allow_setting_max_send_fragment");
        /// When the agent closes its side of the connection (sends close_notify).
        12 => close_notify: CloseNotify = CloseNotify::Never,
            kind = choice, roles = Both, reuse = true, c = true, capability = None;
        /// The security level of the agent's library.
        13 => security_level: SecurityLevel = SecurityLevel::Default,
            kind = choice, roles = Both, reuse = true, c = true,
            capability = Some("allow_setting_security_level");
        /// The identities of the agent, a certificate and its private key each, in order of
        /// preference ([`crate::identities`]); default: the identity of its role (Alice for a
        /// server, Bob for a client). The harness receives those the PUT can hold
        /// ([`crate::identities::effective_identities`]: one without `multiple_credentials`), and
        /// its library chooses the one it presents from what the peer offers.
        14 => identities: ListSetting<Identity> = ListSetting::Default,
            kind = list(Identities), roles = Both, reuse = true, c = true, capability = None;
        /// The schemes of the signatures of certificates the agent accepts, sent in the
        /// `signature_algorithms_cert` extension (RFC 9846 §4.3.3: a client's ClientHello, a
        /// server's CertificateRequest); default: the library's (none of the presets sends it).
        15 => signature_schemes_cert: ListSetting<SignatureScheme> = ListSetting::Default,
            kind = list(SignatureSchemes), roles = Both, reuse = true, c = true,
            capability = Some("allow_setting_sigalgs_cert");
        /// The certificate authorities the agent names in the `certificate_authorities` extension
        /// (RFC 9846 §4.3.4: a client's ClientHello, a server's CertificateRequest), by identity:
        /// the subject of its certificate; default: none.
        16 => certificate_authorities: ListSetting<Identity> = ListSetting::Default,
            kind = list(Identities), roles = Both, reuse = true, c = true,
            capability = Some("allow_setting_certificate_authorities");
        /// Which credentials are used only for a peer that names their issuer (BoringSSL).
        17 => issuer_matching: IssuerMatching = IssuerMatching::Off,
            kind = choice, roles = Both, reuse = true, c = true,
            capability = Some("credential_issuer_matching");
        /// The extended master secret of TLS 1.2 (RFC 7627): the library's, disabled or
        /// required. The capability is that of the PUTs that apply a value at least; which values
        /// each applies, [`EmsSetting::capability`].
        18 => extended_master_secret: EmsSetting = EmsSetting::Default,
            kind = choice, roles = Both, reuse = true, c = true,
            capability = Some("allow_setting_ems");
        /// The Diffie-Hellman group of a TLS 1.2 server (DHE, DH_anon).
        19 => dh_parameters: DhParameters = DhParameters::Default,
            kind = choice, roles = Server, reuse = true, c = true,
            capability = Some("allow_setting_dh_parameters");
        /// Encrypt-then-MAC of TLS 1.2 CBC records (RFC 7366): the library's or disabled.
        20 => encrypt_then_mac: EtmSetting = EtmSetting::Default,
            kind = choice, roles = Both, reuse = true, c = true,
            capability = Some("allow_disabling_etm");
        /// The truncated MAC a client asks for (RFC 6066 §7).
        21 => truncated_hmac: TruncatedHmacSetting = TruncatedHmacSetting::Default,
            kind = choice, roles = Client, reuse = true, c = true,
            capability = Some("truncated_hmac");
        /// Whether a server that authenticates its client (`client_authentication`) requires a
        /// certificate or continues without one ([`ClientCertificatePolicy`]).
        22 => client_certificate_policy: ClientCertificatePolicy = ClientCertificatePolicy::Required,
            kind = choice, roles = Server, reuse = true, c = true, capability = None;
        /// The external PSKs of TLS 1.3 the agent holds ([`crate::psks`]), in order of preference:
        /// a client offers them, a server accepts them (RFC 9846 Â§4.3.11, RFC 9258); default:
        /// none. The harness receives those the PUT can hold ([`crate::psks::effective_psks`]).
        /// A client that holds one accepts a server authenticated by its certificate only with
        /// `server_authentication` (BoringSSL).
        23 => external_psks: ListSetting<PskId> = ListSetting::Default,
            kind = list(ExternalPsks), roles = Both, reuse = true, c = true,
            capability = Some("external_psks");
        /// The PSK key exchange modes of TLS 1.3 (RFC 9846 Â§4.3.9).
        24 => psk_modes: PskModes = PskModes::Default,
            kind = choice, roles = Both, reuse = true, c = true,
            capability = Some("allow_setting_psk_modes");
        /// The trust store of the agent, by identity: a peer's certificate must chain to one of
        /// them (RFC 5280 Â§6). Default: the identity of the other role, Eve's, those of the
        /// signature schemes and the root `RootA` of the PKI ([`crate::identities::trust_anchors`]).
        25 => trust_anchors: ListSetting<Identity> = ListSetting::Default,
            kind = list(Identities), roles = Both, reuse = true, c = true, capability = None;
        /// The certificates the agent sends after its own.
        26 => chain: ChainSetting = ChainSetting::Default,
            kind = choice, roles = Both, reuse = true, c = true, capability = None;
        /// Whether a certificate of the store that is not self-signed ends a path.
        27 => partial_chain: PartialChain = PartialChain::Default,
            kind = choice, roles = Both, reuse = true, c = true,
            capability = Some("partial_chain");
        /// The verification depth of the agent.
        28 => verify_depth: VerifyDepth = VerifyDepth::Default,
            kind = choice, roles = Both, reuse = true, c = true, capability = None;
    }
}

impl HasRole for TLSDescriptorConfig {
    fn role(&self) -> AgentType {
        self.typ
    }
}

impl ProtocolDescriptorConfig for TLSDescriptorConfig {
    fn is_reusable_with(&self, other: &Self) -> bool {
        self.options_reusable_with(other)
    }

    fn allows_reuse(&self) -> bool {
        self.reuse == AgentReuse::IfCompatible
    }

    fn is_peer_of(&self, other: &Self) -> bool {
        self.typ != other.typ
    }

    fn options_mut(&mut self) -> Vec<ConfigOption<'_>> {
        self.mutable_options()
    }
}

impl TLSDescriptorConfig {
    pub fn new_client(
        name: puffin::agent::AgentName,
        tls_version: TLSVersion,
    ) -> puffin::agent::AgentDescriptor<Self> {
        puffin::agent::AgentDescriptor {
            name,
            protocol_config: Self {
                tls_version,
                typ: AgentType::Client,
                ..Self::default()
            },
        }
    }

    pub fn new_server(
        name: puffin::agent::AgentName,
        tls_version: TLSVersion,
    ) -> puffin::agent::AgentDescriptor<Self> {
        puffin::agent::AgentDescriptor {
            name,
            protocol_config: Self {
                tls_version,
                typ: AgentType::Server,
                ..Self::default()
            },
        }
    }

    /// Sets the cipher suites of the agent to exactly `suites`: the TLS 1.3 suites of `suites` and
    /// the others, in their order (a version of which `suites` names none gets an empty list).
    pub fn set_cipher_suites(&mut self, suites: &[CipherSuite]) {
        let (tls13, tls12): (Vec<CipherSuite>, Vec<CipherSuite>) = suites
            .iter()
            .partition(|s| options::CipherSuites13::domain().contains(s));
        self.cipher_suites_tls13 = ListSetting::Explicit(tls13);
        self.cipher_suites_tls12 = ListSetting::Explicit(tls12);
    }

    /// The options of the configuration that a PUT with these capabilities cannot apply (their
    /// capability is declared and the PUT does not have it): those of its effective configuration
    /// are their defaults.
    pub fn options_not_applicable(supports: impl Fn(&str) -> bool) -> Vec<&'static OptionInfo> {
        Self::OPTIONS
            .iter()
            .filter(|o| o.capability.is_some_and(|c| !supports(c)))
            .collect()
    }
}

impl Serialize for TLSDescriptorConfig {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if serializer.is_human_readable() {
            return self.to_json().serialize(serializer);
        }
        let mut tuple = serializer.serialize_tuple(2)?;
        tuple.serialize_element(&FORMAT)?;
        tuple.serialize_element(&self.encode_options())?;
        tuple.end()
    }
}

impl<'de> Deserialize<'de> for TLSDescriptorConfig {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        if deserializer.is_human_readable() {
            let value = serde_json::Value::deserialize(deserializer)?;
            return Self::from_json(&value).map_err(D::Error::custom);
        }
        // the longest of the two formats: the legacy one, 9 elements
        deserializer.deserialize_tuple(9, CompactVisitor(PhantomData))
    }
}

struct CompactVisitor(PhantomData<TLSDescriptorConfig>);

impl<'de> Visitor<'de> for CompactVisitor {
    type Value = TLSDescriptorConfig;

    fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "a TLS agent configuration")
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let missing = || A::Error::custom("truncated TLS agent configuration");
        let first: u32 = seq.next_element()?.ok_or_else(missing)?;
        match first {
            FORMAT => {
                let entries: Vec<(u16, Vec<u8>)> = seq.next_element()?.ok_or_else(missing)?;
                TLSDescriptorConfig::decode_options(&entries).map_err(A::Error::custom)
            }
            0 | 1 => legacy::read(first, &mut seq),
            other => Err(A::Error::custom(format!(
                "unknown format {other} of a TLS agent configuration"
            ))),
        }
    }
}
