//! The kinds of options of an agent configuration, their views for the configuration mutators
//! (`puffin::options`), and their stable encodings.

use std::any::TypeId;
use std::fmt::Debug;
use std::hash::Hash;
use std::marker::PhantomData;

use puffin::codec::{Codec, Reader};
use puffin::options::{ChoiceOption, Encoded, ListOption, ValueOption};
use serde::de::DeserializeOwned;
use serde::Serialize;

use super::tables::{
    NameRow, CIPHER_SUITES_TLS12, CIPHER_SUITES_TLS13, DEFAULT_CIPHER_SUITES_TLS12,
    DEFAULT_CIPHER_SUITES_TLS13, GROUPS, IDENTITY_NAMES, MAX_FRAGMENT_LENGTHS, PSK_NAMES,
    SIGNATURE_SCHEMES,
};
use crate::tls::rustls::msgs::enums::{
    CipherSuite, Identity, MaxFragmentLength, NamedGroup, PskId, SignatureScheme,
};

/// The roles an option applies to. For the other role, the configuration mutators never change
/// it and the reuse of agents ignores it; it is still serialized.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Roles {
    Both,
    Client,
    Server,
}

impl Roles {
    #[must_use]
    pub fn applies_to(self, role: crate::protocol::AgentType) -> bool {
        use crate::protocol::AgentType;
        match self {
            Self::Both => true,
            Self::Client => role == AgentType::Client,
            Self::Server => role == AgentType::Server,
        }
    }
}

/// What a declaration says of an option (see `tls_config!`).
#[derive(Clone, Copy, Debug)]
pub struct OptionInfo {
    /// The stable tag of the option in serialized traces: never reused, never renumbered.
    pub tag: u16,
    pub name: &'static str,
    pub roles: Roles,
    /// Whether two agents must agree on it to be reusable for one another.
    pub in_reuse: bool,
    /// Whether it is passed to the harness (a field of `TLS_AGENT_DESCRIPTOR`).
    pub in_c: bool,
    /// Whether the configuration mutators change it.
    pub mutable: bool,
    /// The capability of a PUT that can apply it, `None` if every PUT can.
    pub capability: Option<&'static str>,
}

// ---------------------------------------------------------------------------------------------
// Choices

/// An option with finitely many values. New values only go at the end of `ALL`: a trace stores the
/// index.
pub trait Choice: Copy + Eq + Debug + Serialize + DeserializeOwned + 'static {
    const ALL: &'static [Self];

    fn index(&self) -> usize {
        Self::ALL.iter().position(|v| v == self).unwrap_or(0)
    }
}

impl Choice for bool {
    const ALL: &'static [Self] = &[false, true];
}

/// The view of a choice for the configuration mutators.
pub struct ChoiceRef<'a, C: Choice>(pub &'a mut C);

impl<C: Choice> ChoiceOption for ChoiceRef<'_, C> {
    fn cardinality(&self) -> usize {
        C::ALL.len()
    }

    fn index(&self) -> usize {
        self.0.index()
    }

    fn set_index(&mut self, index: usize) {
        if let Some(value) = C::ALL.get(index) {
            *self.0 = *value;
        }
    }
}

pub fn encode_choice<C: Choice>(value: &C) -> Vec<u8> {
    vec![value.index() as u8]
}

pub fn decode_choice<C: Choice>(bytes: &[u8]) -> Option<C> {
    match bytes {
        [index] => C::ALL.get(usize::from(*index)).copied(),
        _ => None,
    }
}

// ---------------------------------------------------------------------------------------------
// Code points

/// A value with a TLS code point, of a term type: the configuration hands it to the harness as its
/// code point and names, and to the mutators as its `Codec` encoding (the encoding of the terms).
pub trait CodePoint: Codec + Copy + Eq + Hash + Debug + 'static {
    fn code(&self) -> u16;
    fn from_code(code: u16) -> Self;
    /// Its row in the tables, if tlspuffin has one.
    fn row(&self) -> Option<&'static NameRow<Self>>;
    /// The rows of the tables of that type, to read a value by name.
    fn rows() -> Vec<&'static NameRow<Self>>;

    /// The IANA name, or the code point in hexadecimal.
    fn display_name(&self) -> String {
        self.row().map_or_else(
            || format!("0x{:04x}", self.code()),
            |row| row.name.to_string_lossy().into_owned(),
        )
    }

    /// The value named `name` (IANA name or alias), or written as a code point `0x....`.
    fn from_name(name: &str) -> Option<Self> {
        if let Some(hex) = name.strip_prefix("0x") {
            return u16::from_str_radix(hex, 16).ok().map(Self::from_code);
        }
        Self::rows()
            .into_iter()
            .find(|row| {
                row.name.to_str() == Ok(name) || row.alias.map(|a| a.to_str()) == Some(Ok(name))
            })
            .map(|row| row.value)
    }
}

fn find_row<T: CodePoint>(
    tables: &[&'static [NameRow<T>]],
    value: &T,
) -> Option<&'static NameRow<T>> {
    tables
        .iter()
        .flat_map(|t| t.iter())
        .find(|row| row.value == *value)
}

impl CodePoint for CipherSuite {
    fn code(&self) -> u16 {
        self.get_u16()
    }

    fn from_code(code: u16) -> Self {
        Self::from(code)
    }

    fn row(&self) -> Option<&'static NameRow<Self>> {
        find_row(&[CIPHER_SUITES_TLS13, CIPHER_SUITES_TLS12], self)
    }

    fn rows() -> Vec<&'static NameRow<Self>> {
        CIPHER_SUITES_TLS13
            .iter()
            .chain(CIPHER_SUITES_TLS12)
            .collect()
    }
}

impl CodePoint for NamedGroup {
    fn code(&self) -> u16 {
        self.get_u16()
    }

    fn from_code(code: u16) -> Self {
        Self::from(code)
    }

    fn row(&self) -> Option<&'static NameRow<Self>> {
        find_row(&[GROUPS], self)
    }

    fn rows() -> Vec<&'static NameRow<Self>> {
        GROUPS.iter().collect()
    }
}

impl CodePoint for SignatureScheme {
    fn code(&self) -> u16 {
        self.get_u16()
    }

    fn from_code(code: u16) -> Self {
        Self::from(code)
    }

    fn row(&self) -> Option<&'static NameRow<Self>> {
        find_row(&[SIGNATURE_SCHEMES], self)
    }

    fn rows() -> Vec<&'static NameRow<Self>> {
        SIGNATURE_SCHEMES.iter().collect()
    }
}

impl CodePoint for Identity {
    fn code(&self) -> u16 {
        self.get_u16()
    }

    fn from_code(code: u16) -> Self {
        Self::from(code)
    }

    fn row(&self) -> Option<&'static NameRow<Self>> {
        find_row(&[IDENTITY_NAMES], self)
    }

    fn rows() -> Vec<&'static NameRow<Self>> {
        IDENTITY_NAMES.iter().collect()
    }
}

impl CodePoint for PskId {
    fn code(&self) -> u16 {
        self.get_u16()
    }

    fn from_code(code: u16) -> Self {
        Self::from(code)
    }

    fn row(&self) -> Option<&'static NameRow<Self>> {
        find_row(&[PSK_NAMES], self)
    }

    fn rows() -> Vec<&'static NameRow<Self>> {
        PSK_NAMES.iter().collect()
    }
}

impl CodePoint for MaxFragmentLength {
    fn code(&self) -> u16 {
        u16::from(self.get_u8())
    }

    fn from_code(code: u16) -> Self {
        Self::from(code as u8)
    }

    fn row(&self) -> Option<&'static NameRow<Self>> {
        find_row(&[MAX_FRAGMENT_LENGTHS], self)
    }

    fn rows() -> Vec<&'static NameRow<Self>> {
        MAX_FRAGMENT_LENGTHS.iter().collect()
    }
}

// ---------------------------------------------------------------------------------------------
// Lists

/// The setting of a list option: its default, or an explicit list in order of preference.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Default)]
pub enum ListSetting<T> {
    #[default]
    Default,
    Explicit(Vec<T>),
}

impl<T: Clone> ListSetting<T> {
    #[must_use]
    pub fn of(values: &[T]) -> Self {
        Self::Explicit(values.to_vec())
    }
}

/// What a list option holds: its type of values, its domain and its default.
pub trait ListSpec: 'static {
    type Value: CodePoint;
    /// The values the mutations may introduce.
    fn domain() -> Vec<Self::Value>;
    /// The list the default stands for; `None`: the default of the library under test.
    fn default_values() -> Option<&'static [Self::Value]>;
}

/// The values a list setting stands for: the explicit list, its default, or `None` for the
/// library's default.
pub fn effective_list<S: ListSpec>(setting: &ListSetting<S::Value>) -> Option<Vec<S::Value>> {
    match setting {
        ListSetting::Explicit(values) => Some(values.clone()),
        ListSetting::Default => S::default_values().map(<[S::Value]>::to_vec),
    }
}

/// The TLS 1.3 cipher suites of an agent.
pub struct CipherSuites13;
impl ListSpec for CipherSuites13 {
    type Value = CipherSuite;

    fn domain() -> Vec<CipherSuite> {
        CIPHER_SUITES_TLS13.iter().map(|r| r.value).collect()
    }

    fn default_values() -> Option<&'static [CipherSuite]> {
        Some(DEFAULT_CIPHER_SUITES_TLS13)
    }
}

/// The TLS 1.2 cipher suites of an agent.
pub struct CipherSuites12;
impl ListSpec for CipherSuites12 {
    type Value = CipherSuite;

    fn domain() -> Vec<CipherSuite> {
        CIPHER_SUITES_TLS12.iter().map(|r| r.value).collect()
    }

    fn default_values() -> Option<&'static [CipherSuite]> {
        Some(DEFAULT_CIPHER_SUITES_TLS12)
    }
}

/// The supported groups of an agent (default: the library's).
pub struct Groups;
impl ListSpec for Groups {
    type Value = NamedGroup;

    fn domain() -> Vec<NamedGroup> {
        GROUPS.iter().map(|r| r.value).collect()
    }

    fn default_values() -> Option<&'static [NamedGroup]> {
        None
    }
}

/// The signature schemes of an agent (default: the library's).
pub struct SignatureSchemes;
impl ListSpec for SignatureSchemes {
    type Value = SignatureScheme;

    fn domain() -> Vec<SignatureScheme> {
        SIGNATURE_SCHEMES.iter().map(|r| r.value).collect()
    }

    fn default_values() -> Option<&'static [SignatureScheme]> {
        None
    }
}

/// The identities of an agent, a certificate and its key each ([`crate::identities`]); default:
/// the identity of its role (Alice for a server, Bob for a client). The agent presents the first
/// one.
pub struct Identities;
impl ListSpec for Identities {
    type Value = Identity;

    fn domain() -> Vec<Identity> {
        IDENTITY_NAMES.iter().map(|r| r.value).collect()
    }

    /// The identity of the role: not one list for both roles.
    fn default_values() -> Option<&'static [Identity]> {
        None
    }
}

/// The external PSKs of an agent ([`crate::psks`]), in order of preference; default: none.
pub struct ExternalPsks;
impl ListSpec for ExternalPsks {
    type Value = PskId;

    fn domain() -> Vec<PskId> {
        PSK_NAMES.iter().map(|r| r.value).collect()
    }

    fn default_values() -> Option<&'static [PskId]> {
        Some(&[])
    }
}

// ---------------------------------------------------------------------------------------------
// Single values

/// The maximum fragment lengths a client may request (RFC 6066 §4).
pub struct MaxFragmentLengths;
impl ValueSpec for MaxFragmentLengths {
    type Value = MaxFragmentLength;

    fn domain() -> Vec<MaxFragmentLength> {
        MAX_FRAGMENT_LENGTHS.iter().map(|r| r.value).collect()
    }
}

fn decode_one<T: Codec>(bytes: &[u8]) -> Option<T> {
    let mut reader = Reader::init(bytes);
    let value = T::read(&mut reader)?;
    (!reader.any_left()).then_some(value)
}

/// The view of a list option for the configuration mutators.
pub struct ListRef<'a, S: ListSpec>(pub &'a mut ListSetting<S::Value>, pub PhantomData<S>);

impl<S: ListSpec> ListOption for ListRef<'_, S> {
    fn value_type(&self) -> TypeId {
        TypeId::of::<S::Value>()
    }

    fn values(&self) -> Option<Vec<Encoded>> {
        match &self.0 {
            ListSetting::Default => None,
            ListSetting::Explicit(values) => Some(values.iter().map(Codec::get_encoding).collect()),
        }
    }

    fn default_values(&self) -> Vec<Encoded> {
        S::default_values()
            .unwrap_or_default()
            .iter()
            .map(Codec::get_encoding)
            .collect()
    }

    fn set_values(&mut self, values: Option<Vec<Encoded>>) {
        *self.0 = match values {
            None => ListSetting::Default,
            Some(values) => ListSetting::Explicit(
                values
                    .iter()
                    .filter_map(|v| decode_one::<S::Value>(v))
                    .collect(),
            ),
        };
    }

    fn domain(&self) -> Vec<Encoded> {
        S::domain().iter().map(Codec::get_encoding).collect()
    }
}

/// Stable encoding: `0` for the default, or `1`, the number of values (`u16`), their encodings.
pub fn encode_list<T: Codec>(setting: &ListSetting<T>) -> Vec<u8> {
    match setting {
        ListSetting::Default => vec![0],
        ListSetting::Explicit(values) => {
            let mut bytes = vec![1];
            (values.len() as u16).encode(&mut bytes);
            for value in values {
                value.encode(&mut bytes);
            }
            bytes
        }
    }
}

pub fn decode_list<T: Codec>(bytes: &[u8]) -> Option<ListSetting<T>> {
    let mut reader = Reader::init(bytes);
    let setting = match u8::read(&mut reader)? {
        0 => ListSetting::Default,
        1 => {
            let count = u16::read(&mut reader)?;
            let mut values = Vec::with_capacity(usize::from(count));
            for _ in 0..count {
                values.push(T::read(&mut reader)?);
            }
            ListSetting::Explicit(values)
        }
        _ => return None,
    };
    (!reader.any_left()).then_some(setting)
}

pub fn list_to_json<T: CodePoint>(setting: &ListSetting<T>) -> serde_json::Value {
    match setting {
        ListSetting::Default => serde_json::Value::Null,
        ListSetting::Explicit(values) => serde_json::Value::Array(
            values
                .iter()
                .map(|v| serde_json::Value::String(v.display_name()))
                .collect(),
        ),
    }
}

pub fn list_from_json<T: CodePoint>(value: &serde_json::Value) -> Option<ListSetting<T>> {
    match value {
        serde_json::Value::Null => Some(ListSetting::Default),
        serde_json::Value::Array(values) => values
            .iter()
            .map(|v| v.as_str().and_then(T::from_name))
            .collect::<Option<Vec<T>>>()
            .map(ListSetting::Explicit),
        _ => None,
    }
}

// ---------------------------------------------------------------------------------------------
// Single values

/// What a single-value option holds: its type of value and its domain. The field is an
/// `Option<Value>`: `None` is no value.
pub trait ValueSpec: 'static {
    type Value: CodePoint;
    fn domain() -> Vec<Self::Value>;
}

/// The view of a single-value option for the configuration mutators.
pub struct ValueRef<'a, S: ValueSpec>(pub &'a mut Option<S::Value>, pub PhantomData<S>);

impl<S: ValueSpec> ValueOption for ValueRef<'_, S> {
    fn value_type(&self) -> TypeId {
        TypeId::of::<S::Value>()
    }

    fn value(&self) -> Option<Encoded> {
        self.0.as_ref().map(Codec::get_encoding)
    }

    fn set_value(&mut self, value: Option<Encoded>) {
        match value {
            None => *self.0 = None,
            Some(bytes) => {
                if let Some(value) = decode_one::<S::Value>(&bytes) {
                    *self.0 = Some(value);
                }
            }
        }
    }

    fn domain(&self) -> Vec<Encoded> {
        S::domain().iter().map(Codec::get_encoding).collect()
    }
}

/// Stable encoding: `0` for none, or `1` and the value's encoding.
pub fn encode_value<T: Codec>(value: &Option<T>) -> Vec<u8> {
    match value {
        None => vec![0],
        Some(value) => {
            let mut bytes = vec![1];
            value.encode(&mut bytes);
            bytes
        }
    }
}

pub fn decode_value<T: Codec>(bytes: &[u8]) -> Option<Option<T>> {
    match bytes.split_first()? {
        (0, []) => Some(None),
        (1, rest) => decode_one(rest).map(Some),
        _ => None,
    }
}

pub fn value_to_json<T: CodePoint>(value: &Option<T>) -> serde_json::Value {
    value.as_ref().map_or(serde_json::Value::Null, |v| {
        serde_json::Value::String(v.display_name())
    })
}

pub fn value_from_json<T: CodePoint>(value: &serde_json::Value) -> Option<Option<T>> {
    match value {
        serde_json::Value::Null => Some(None),
        serde_json::Value::String(name) => T::from_name(name).map(Some),
        _ => None,
    }
}
