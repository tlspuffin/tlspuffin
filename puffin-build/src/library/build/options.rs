use std::collections::HashMap;

use serde::{Deserialize, Serialize};

use crate::utils::Value;

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Options(HashMap<String, Value>);

impl Options {
    pub fn insert(&mut self, name: impl Into<String>, value: impl Into<Value>) {
        self.0.insert(name.into(), value.into());
    }

    pub fn get(&self, name: &str) -> Option<&Value> {
        self.0.get(name)
    }

    pub fn remove(&mut self, name: &str) -> Option<Value> {
        self.0.remove(name)
    }

    /// The options as booleans (CMake `option()`s of the builders), as CMake reads the values it is
    /// given (`if(<variable>)`, `$<BOOL:>`): `0`, `OFF`, `NO`, `FALSE`, `N`, `IGNORE`, `NOTFOUND`
    /// (in any case), `*-NOTFOUND` (the suffix in upper case only) and the empty string are
    /// false, any other number or string true.
    pub fn booleans(&self) -> std::collections::BTreeMap<String, bool> {
        self.0
            .iter()
            .filter(|(name, value)| *name != "fix" && !matches!(value, Value::Array(_)))
            .map(|(name, value)| (name.clone(), cmake_bool(&value.to_cmake_value())))
            .collect()
    }

    /// The ids of the `fix` option (the known vulnerabilities to patch).
    pub fn fix(&self) -> Vec<String> {
        match self.0.get("fix") {
            Some(Value::Array(ids)) => ids
                .iter()
                .map(|id| match id {
                    Value::String(s) => s.clone(),
                    other => other.to_cmake_value(),
                })
                .collect(),
            Some(Value::String(s)) => s.split(',').map(String::from).collect(),
            _ => vec![],
        }
    }
}

fn cmake_bool(value: &str) -> bool {
    // CMake compares the named constants in any case, but the -NOTFOUND suffix as it is
    let upper = value.to_ascii_uppercase();
    !(["", "0", "OFF", "NO", "FALSE", "N", "IGNORE", "NOTFOUND"].contains(&upper.as_str())
        || value.ends_with("-NOTFOUND"))
}

impl<'a> IntoIterator for &'a Options {
    type IntoIter = std::collections::hash_map::Iter<'a, String, Value>;
    type Item = (&'a String, &'a Value);

    fn into_iter(self) -> Self::IntoIter {
        self.0.iter()
    }
}

impl AsRef<Options> for Options {
    fn as_ref(&self) -> &Options {
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_boolean_option_is_what_cmake_reads() {
        let mut options = Options::default();
        for (name, value) in [("a", Value::Integer(0)), ("b", Value::Integer(2))] {
            options.insert(name, value);
        }
        for (name, value) in [("c", "OFF"), ("d", "no"), ("e", ""), ("f", "x-NOTFOUND")] {
            options.insert(name, value.to_string());
        }
        for (name, value) in [("g", "ON"), ("h", "1"), ("i", "yes"), ("j", "anything")] {
            options.insert(name, value.to_string());
        }
        options.insert("k", true);
        options.insert("fix", "CVE-A".to_string());
        options.insert("l", Value::Array(vec![]));
        let booleans = options.booleans();
        let truths: Vec<_> = booleans
            .iter()
            .filter(|(_, b)| **b)
            .map(|(n, _)| n.as_str())
            .collect();
        assert_eq!(truths, ["b", "g", "h", "i", "j", "k"]);
        assert_eq!(booleans.len(), 11);
    }

    /// As CMake 3.27 reads them (audit F-11): the suffix `-NOTFOUND` is case-sensitive, the
    /// constant `NOTFOUND` is not.
    #[test]
    fn only_an_upper_case_notfound_suffix_is_false() {
        let mut options = Options::default();
        for (name, value) in [
            ("upper_suffix", "FOO-NOTFOUND"),
            ("lower_suffix", "foo-notfound"),
            ("mixed_suffix", "foo-NotFound"),
            ("lower_constant", "notfound"),
        ] {
            options.insert(name, value.to_string());
        }
        let booleans = options.booleans();
        assert!(!booleans["upper_suffix"]);
        assert!(booleans["lower_suffix"]);
        assert!(booleans["mixed_suffix"]);
        assert!(!booleans["lower_constant"]);
    }
}
