//! The mutable options of an agent configuration, as the configuration mutators see them.
//!
//! A protocol's configuration ([`crate::agent::ProtocolDescriptorConfig`]) lists its mutable
//! options through [`crate::agent::ProtocolDescriptorConfig::options_mut`]. Puffin does not know
//! their types: it sees three kinds of options through object-safe views.
//!
//! - A [`ChoiceOption`] takes one of finitely many values (a protocol version, a flag).
//! - A [`ListOption`] is an ordered list of values of a *term type* (e.g. the cipher suites an
//!   agent accepts, of the same Rust type as the cipher suite constants of the terms), or the
//!   option's default.
//! - A [`ValueOption`] is a single value of a term type, or none.
//!
//! The values of lists and single values are handed over as their encodings (the `Codec` encoding
//! of the value, the one [`crate::protocol::EvaluatedTerm`] gives): Puffin compares a value of a
//! configuration with the value of a constant of the terms without knowing their type, which is how
//! a mutation changes a value coherently in the configurations and in the terms.

use std::any::TypeId;

/// The encoding of a value of a term type.
pub type Encoded = Vec<u8>;

/// An option that takes one of `cardinality()` values, indexed from 0.
pub trait ChoiceOption {
    fn cardinality(&self) -> usize;
    fn index(&self) -> usize;
    /// Sets the value of index `index`; an index out of range leaves the option unchanged.
    fn set_index(&mut self, index: usize);
}

/// An ordered list of values of a term type, or the option's default.
pub trait ListOption {
    /// The type of the values: the [`TypeId`] of the evaluated terms of that type.
    fn value_type(&self) -> TypeId;
    /// The values, in order; `None` when the option has its default.
    fn values(&self) -> Option<Vec<Encoded>>;
    /// What the default stands for, when it is a list the protocol knows (otherwise empty: the
    /// default is left to the implementation under test).
    fn default_values(&self) -> Vec<Encoded>;
    /// Sets the values (`None`: back to the default). A value that does not decode is dropped.
    fn set_values(&mut self, values: Option<Vec<Encoded>>);
    /// The values a mutation may introduce.
    fn domain(&self) -> Vec<Encoded>;
}

/// A single value of a term type, or none.
pub trait ValueOption {
    /// The type of the value: the [`TypeId`] of the evaluated terms of that type.
    fn value_type(&self) -> TypeId;
    fn value(&self) -> Option<Encoded>;
    /// Sets the value (`None`: no value). A value that does not decode leaves the option unchanged.
    fn set_value(&mut self, value: Option<Encoded>);
    /// The values a mutation may introduce.
    fn domain(&self) -> Vec<Encoded>;
}

/// The view of one mutable option.
pub enum OptionKind<'a> {
    Choice(Box<dyn ChoiceOption + 'a>),
    List(Box<dyn ListOption + 'a>),
    Value(Box<dyn ValueOption + 'a>),
}

/// One mutable option of a configuration, see the [module documentation](self).
pub struct ConfigOption<'a> {
    pub name: &'static str,
    pub kind: OptionKind<'a>,
}

impl ConfigOption<'_> {
    /// The type of the values of a list or single-value option, `None` for a choice.
    #[must_use]
    pub fn value_type(&self) -> Option<TypeId> {
        match &self.kind {
            OptionKind::Choice(_) => None,
            OptionKind::List(list) => Some(list.value_type()),
            OptionKind::Value(value) => Some(value.value_type()),
        }
    }

    /// The values the option holds: the list (its default when it has its default), the single
    /// value, nothing for a choice.
    #[must_use]
    pub fn held_values(&self) -> Vec<Encoded> {
        match &self.kind {
            OptionKind::Choice(_) => vec![],
            OptionKind::List(list) => list.values().unwrap_or_else(|| list.default_values()),
            OptionKind::Value(value) => value.value().into_iter().collect(),
        }
    }

    /// Replaces each value encoded as `old` by `new`, if the option holds values of type `ty`.
    /// In a list that already holds `new`, `old` is removed instead (no value twice). Returns how
    /// many values changed.
    pub fn replace_value(&mut self, ty: TypeId, old: &[u8], new: &[u8]) -> usize {
        if self.value_type() != Some(ty) || old == new {
            return 0;
        }
        match &mut self.kind {
            OptionKind::Choice(_) => 0,
            OptionKind::List(list) => {
                let Some(values) = list.values() else {
                    // the default is a list the configuration mutators leave alone: a coherent
                    // replacement makes it explicit only when it holds the value
                    let defaults = list.default_values();
                    if !defaults.iter().any(|v| v == old) {
                        return 0;
                    }
                    let replaced = replace_in_list(defaults, old, new);
                    list.set_values(Some(replaced));
                    return 1;
                };
                if !values.iter().any(|v| v == old) {
                    return 0;
                }
                let count = values.iter().filter(|v| *v == old).count();
                list.set_values(Some(replace_in_list(values, old, new)));
                count
            }
            OptionKind::Value(value) => {
                if value.value().as_deref() == Some(old) {
                    value.set_value(Some(new.to_vec()));
                    1
                } else {
                    0
                }
            }
        }
    }
}

/// `old` replaced by `new` in `values`, keeping the position of the first of them; no value twice.
#[must_use]
pub fn replace_in_list(values: Vec<Encoded>, old: &[u8], new: &[u8]) -> Vec<Encoded> {
    let mut result: Vec<Encoded> = Vec::with_capacity(values.len());
    for value in values {
        let value = if value == old { new.to_vec() } else { value };
        if !result.contains(&value) {
            result.push(value);
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replace_in_list_keeps_order_and_no_duplicate() {
        let v = |x: u8| vec![x];
        assert_eq!(
            replace_in_list(vec![v(1), v(2), v(3)], &[2], &[9]),
            vec![v(1), v(9), v(3)]
        );
        assert_eq!(
            replace_in_list(vec![v(1), v(2), v(3)], &[1], &[3]),
            vec![v(3), v(2)]
        );
        assert_eq!(replace_in_list(vec![v(1)], &[5], &[6]), vec![v(1)]);
    }
}
