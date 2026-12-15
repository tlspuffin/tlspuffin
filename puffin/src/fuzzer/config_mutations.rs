//! Mutations of the agent configurations of a trace (see [`crate::options`]).
//!
//! [`ConfigMutator`] draws one of three operations:
//! - **local**: one option of one agent changes (another choice, one entry of a list replaced,
//!   added, removed or moved, the list reduced to one value or back to its default, another single
//!   value): the agents of a session no longer agree, which is the point: a mismatch;
//! - **pair**: one list option of an agent and of the other end of its connection follows a pattern
//!   of agreement. When the other end is an agent (two PUTs), the patterns are *aligned* `{X}/{X}`,
//!   *overlapping* `{X,Y}/{Y,Z}`, *disjoint* `{X}/{Z}` and *crossed* `{X,Y}/{Y,X}`. When it is the
//!   attacker, the other end is the set `V` of the values of the option's domain that the constants
//!   of the session's terms hold: *aligned* (the list becomes `{X}` and every constant of `V`
//!   becomes `X`), *overlapping* (`{Z, v}` for a `v` of `V`), *disjoint* (`{Z}`, `Z` outside `V`);
//! - **coherent**: a value `a` an agent holds becomes `b` in every configuration *and* every
//!   constant of the terms, of the whole trace or of one session (the scopes
//!   [`MutationScope::Global`] and [`MutationScope::Session`]).
//!
//! The values of a type a constant of the terms can take are found by evaluating once the symbols
//! without argument of the signature (see [`ConstantTable`]): the constants the protocol adds later
//! join without anything to declare.

use std::any::TypeId;
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};

use libafl::prelude::*;
use libafl_bolts::prelude::*;

use super::mutations::{MutationConfig, MutationScope, ScopeWeights};
use super::utils::{
    find_all_precomputation_term_filtered, find_all_term_filtered, find_precomputation_term_mut,
    find_term_mut, PrecomputationPath, TermConstraints, TracePath,
};
use crate::agent::ProtocolDescriptorConfig;
use crate::algebra::atoms::Function;
use crate::algebra::signature::{FunctionDefinition, Signature};
use crate::algebra::{DYTerm, Term, TermType};
use crate::options::{ConfigOption, Encoded, OptionKind};
use crate::protocol::ProtocolTypes;
use crate::trace::Trace;

/// A constant of the signature: a symbol without argument, and the encoding of its value.
#[derive(Clone)]
pub struct Constant<PT: ProtocolTypes> {
    pub definition: FunctionDefinition<PT>,
    pub value: Encoded,
    /// Whether the fuzzer may introduce it (not `no_mutate`).
    pub generatable: bool,
}

impl<PT: ProtocolTypes> Constant<PT> {
    #[must_use]
    pub fn term(&self) -> Term<PT> {
        let (shape, dynamic_fn) = &self.definition;
        Term::from(DYTerm::Application(
            Function::new(shape.clone(), dynamic_fn.clone()),
            Vec::new(),
        ))
    }
}

/// The constants of a signature by type, evaluated on first use of the type.
pub struct ConstantTable<PT: ProtocolTypes> {
    signature: &'static Signature<PT>,
    by_type: HashMap<TypeId, Vec<Constant<PT>>>,
}

impl<PT: ProtocolTypes> ConstantTable<PT> {
    #[must_use]
    pub fn new(signature: &'static Signature<PT>) -> Self {
        Self {
            signature,
            by_type: HashMap::new(),
        }
    }

    /// The constants whose value has type `ty`, `no_mutate` ones included.
    pub fn of_type(&mut self, ty: TypeId) -> &[Constant<PT>] {
        let signature = self.signature;
        self.by_type.entry(ty).or_insert_with(|| {
            let generatable: HashSet<&'static str> = signature
                .generatable()
                .iter()
                .map(|(shape, _)| shape.name)
                .collect();
            signature
                .functions
                .iter()
                .filter(|(shape, _)| {
                    shape.is_constant() && TypeId::from(shape.return_type.clone()) == ty
                })
                .filter_map(|(shape, dynamic_fn)| {
                    let value = (dynamic_fn)(&vec![]).ok()?;
                    Some(Constant {
                        definition: (shape.clone(), dynamic_fn.clone()),
                        value: crate::codec::CodecP::get_encoding(value.as_ref()),
                        generatable: generatable.contains(shape.name),
                    })
                })
                .collect()
        })
    }

    /// A constant the fuzzer may introduce whose value is `value`.
    pub fn generatable_with_value(&mut self, ty: TypeId, value: &[u8]) -> Option<Constant<PT>> {
        self.of_type(ty)
            .iter()
            .find(|c| c.generatable && c.value == value)
            .cloned()
    }

    /// The symbolic occurrences, in the recipes and precomputations of the sub-traces
    /// `sub_traces`, of a constant of type `ty` whose value satisfies `wanted`.
    fn occurrences(
        &mut self,
        trace: &Trace<PT>,
        sub_traces: &[usize],
        ty: TypeId,
        wanted: impl Fn(&[u8]) -> bool,
    ) -> (
        Vec<(TracePath, Encoded)>,
        Vec<(PrecomputationPath, Encoded)>,
    ) {
        // the names of the matching constants, so that the search filter is a plain lookup
        let names: HashMap<&'static str, Encoded> = self
            .of_type(ty)
            .iter()
            .filter(|c| wanted(&c.value))
            .map(|c| (c.definition.0.name, c.value.clone()))
            .collect();
        let filter = |term: &Term<PT>| match &term.term {
            DYTerm::Application(function, arguments) => {
                arguments.is_empty() && term.is_symbolic() && names.contains_key(function.name())
            }
            DYTerm::Variable(_) => false,
        };
        let constraints = TermConstraints::no_constraint();
        let value = |term: Option<&Term<PT>>| match term.map(|t| &t.term) {
            Some(DYTerm::Application(function, _)) => names.get(function.name()).cloned(),
            _ => None,
        };
        let recipes = find_all_term_filtered(trace, filter, &constraints)
            .into_iter()
            .filter(|(number, _)| sub_traces.contains(&number.trace))
            .filter_map(|path| {
                let v = value(super::utils::find_term(trace, &path))?;
                Some((path, v))
            })
            .collect();
        let precomputations = find_all_precomputation_term_filtered(trace, filter, &constraints)
            .into_iter()
            .filter(|(number, _, _)| sub_traces.contains(&number.trace))
            .filter_map(|path| {
                let v = value(super::utils::find_precomputation_term(trace, &path))?;
                Some((path, v))
            })
            .collect();
        (recipes, precomputations)
    }

    /// The distinct values of type `ty` that the constants of the terms of `sub_traces` hold.
    pub fn values_in_terms(
        &mut self,
        trace: &Trace<PT>,
        sub_traces: &[usize],
        ty: TypeId,
    ) -> Vec<Encoded> {
        let (recipes, precomputations) = self.occurrences(trace, sub_traces, ty, |_| true);
        let mut values: Vec<Encoded> = Vec::new();
        for value in recipes
            .into_iter()
            .map(|(_, v)| v)
            .chain(precomputations.into_iter().map(|(_, v)| v))
        {
            if !values.contains(&value) {
                values.push(value);
            }
        }
        values
    }

    /// Replaces each symbolic constant of value `old` of the terms of `sub_traces` by a generatable
    /// constant of value `new`. Returns how many terms changed (none when `new` has no such
    /// constant).
    pub fn replace_in_terms(
        &mut self,
        trace: &mut Trace<PT>,
        sub_traces: &[usize],
        ty: TypeId,
        old: &[u8],
        new: &[u8],
    ) -> usize {
        let Some(constant) = self.generatable_with_value(ty, new) else {
            return 0;
        };
        let (recipes, precomputations) = self.occurrences(trace, sub_traces, ty, |v| v == old);
        let replacement = constant.term();
        let mut changed = 0;
        for (path, _) in &recipes {
            if let Some(term) = find_term_mut(trace, path) {
                term.mutate(replacement.clone());
                changed += 1;
            }
        }
        for (path, _) in &precomputations {
            if let Some(term) = find_precomputation_term_mut(trace, path) {
                term.mutate(replacement.clone());
                changed += 1;
            }
        }
        changed
    }
}

/// The address of a descriptor: the number of its sub-trace and its index there.
pub type DescriptorPath = (usize, usize);

fn all_descriptors<PT: ProtocolTypes>(trace: &Trace<PT>) -> Vec<DescriptorPath> {
    trace
        .sub_traces()
        .iter()
        .enumerate()
        .flat_map(|(number, sub_trace)| (0..sub_trace.descriptors.len()).map(move |i| (number, i)))
        .collect()
}

fn options_of<PT: ProtocolTypes>(
    trace: &mut Trace<PT>,
    (number, index): DescriptorPath,
) -> Vec<ConfigOption<'_>> {
    trace
        .sub_trace_mut(number)
        .and_then(|sub_trace| sub_trace.descriptors.get_mut(index))
        .map(|descriptor| descriptor.protocol_config.options_mut())
        .unwrap_or_default()
}

/// The option `name` of the descriptor at `path`, if it exists there.
fn option_named<'a, PT: ProtocolTypes>(
    trace: &'a mut Trace<PT>,
    path: DescriptorPath,
    name: &str,
) -> Option<ConfigOption<'a>> {
    options_of(trace, path)
        .into_iter()
        .find(|option| option.name == name)
}

fn pick<'a, T, R: Rand>(items: &'a [T], rand: &mut R) -> Option<&'a T> {
    if items.is_empty() {
        None
    } else {
        Some(&items[rand.below(core::num::NonZeroUsize::new(items.len())?)])
    }
}

fn below<R: Rand>(n: usize, rand: &mut R) -> usize {
    core::num::NonZeroUsize::new(n).map_or(0, |n| rand.below(n))
}

/// Draws `count` distinct values of `domain`.
fn distinct<R: Rand>(domain: &[Encoded], count: usize, rand: &mut R) -> Option<Vec<Encoded>> {
    if domain.len() < count {
        return None;
    }
    let mut left: Vec<Encoded> = domain.to_vec();
    let mut drawn = Vec::with_capacity(count);
    for _ in 0..count {
        drawn.push(left.swap_remove(below(left.len(), rand)));
    }
    Some(drawn)
}

/// The local operation: one option of one agent changes. Returns `Skipped` when the drawn agent
/// has no option the drawn operation can change.
pub fn config_local_mutation<PT: ProtocolTypes, R: Rand>(
    trace: &mut Trace<PT>,
    rand: &mut R,
) -> MutationResult {
    let descriptors = all_descriptors(trace);
    let Some(path) = pick(&descriptors, rand).copied() else {
        return MutationResult::Skipped;
    };
    let mut options = options_of(trace, path);
    if options.is_empty() {
        return MutationResult::Skipped;
    }
    let index = below(options.len(), rand);
    let option = &mut options[index];
    let changed = match &mut option.kind {
        OptionKind::Choice(choice) => {
            let cardinality = choice.cardinality();
            if cardinality < 2 {
                false
            } else {
                let other = (choice.index() + 1 + below(cardinality - 1, rand)) % cardinality;
                choice.set_index(other);
                true
            }
        }
        OptionKind::Value(value) => {
            let current = value.value();
            let mut candidates: Vec<Option<Encoded>> = value
                .domain()
                .into_iter()
                .filter(|v| Some(v) != current.as_ref())
                .map(Some)
                .collect();
            if current.is_some() {
                candidates.push(None);
            }
            match pick(&candidates, rand) {
                Some(new) => {
                    value.set_value(new.clone());
                    true
                }
                None => false,
            }
        }
        OptionKind::List(list) => {
            let explicit = list.values();
            let base = explicit.clone().unwrap_or_else(|| list.default_values());
            let outside: Vec<Encoded> = list
                .domain()
                .into_iter()
                .filter(|v| !base.contains(v))
                .collect();
            let new = match below(6, rand) {
                // one entry replaced by a value it does not hold
                0 if !base.is_empty() && !outside.is_empty() => {
                    let mut new = base.clone();
                    new[below(base.len(), rand)] = pick(&outside, rand).cloned().unwrap();
                    Some(Some(new))
                }
                // a value added
                1 if !outside.is_empty() => {
                    let mut new = base.clone();
                    new.insert(
                        below(base.len() + 1, rand),
                        pick(&outside, rand).cloned().unwrap(),
                    );
                    Some(Some(new))
                }
                // an entry removed (an explicit list keeps one value at least: an empty list
                // configures nothing)
                2 if base.len() >= 2 => {
                    let mut new = base.clone();
                    new.remove(below(base.len(), rand));
                    Some(Some(new))
                }
                // two entries swapped (an order of preference)
                3 if base.len() >= 2 => {
                    let mut new = base.clone();
                    let i = below(base.len(), rand);
                    let j = (i + 1 + below(base.len() - 1, rand)) % base.len();
                    new.swap(i, j);
                    Some(Some(new))
                }
                // one value only
                4 => pick(&list.domain(), rand).map(|v| Some(vec![v.clone()])),
                // back to the default
                5 if explicit.is_some() => Some(None),
                _ => None,
            };
            match new {
                Some(new) if new != explicit => {
                    list.set_values(new);
                    true
                }
                _ => false,
            }
        }
    };
    if changed {
        log::debug!(
            "[Mutation] config: option {} of agent {path:?} changed",
            option.name
        );
        MutationResult::Mutated
    } else {
        MutationResult::Skipped
    }
}

/// The patterns of [`config_pair_mutation`] (see the [module documentation](self)).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PairPattern {
    Aligned,
    Overlapping,
    Disjoint,
    Crossed,
}

/// The pair operation: one list option of an agent and of the other end of its connection follows
/// a [`PairPattern`]. Returns the pattern applied.
pub fn config_pair_mutation<PT: ProtocolTypes, R: Rand>(
    trace: &mut Trace<PT>,
    constants: &mut ConstantTable<PT>,
    rand: &mut R,
) -> Option<PairPattern> {
    let descriptors = all_descriptors(trace);
    let path = *pick(&descriptors, rand)?;
    let (number, index) = path;

    // the list options of the agent: name, value type, domain
    let lists: Vec<(&'static str, TypeId, Vec<Encoded>)> = options_of(trace, path)
        .into_iter()
        .filter_map(|option| match &option.kind {
            OptionKind::List(list) => Some((option.name, list.value_type(), list.domain())),
            _ => None,
        })
        .collect();
    let (name, ty, domain) = pick(&lists, rand)?.clone();

    let sub_trace = trace.sub_trace(number)?;
    let me = &sub_trace.descriptors[index].protocol_config;
    let peers: Vec<usize> = (0..sub_trace.descriptors.len())
        .filter(|&i| i != index && me.is_peer_of(&sub_trace.descriptors[i].protocol_config))
        .collect();

    let set = |trace: &mut Trace<PT>, path: DescriptorPath, values: Vec<Encoded>| {
        if let Some(ConfigOption {
            kind: OptionKind::List(mut list),
            ..
        }) = option_named(trace, path, name)
        {
            list.set_values(Some(values));
        }
    };

    if let Some(&peer) = pick(&peers, rand) {
        // the peer must have the option too (an option may apply to one role only)
        if !matches!(
            option_named(trace, (number, peer), name).map(|o| o.kind),
            Some(OptionKind::List(_))
        ) {
            return None;
        }
        let pattern = *pick(
            &[
                PairPattern::Aligned,
                PairPattern::Overlapping,
                PairPattern::Disjoint,
                PairPattern::Crossed,
            ],
            rand,
        )?;
        let (mine, theirs) = match pattern {
            PairPattern::Aligned => {
                let x = distinct(&domain, 1, rand)?;
                (x.clone(), x)
            }
            PairPattern::Overlapping => {
                let v = distinct(&domain, 3, rand)?;
                (
                    vec![v[0].clone(), v[1].clone()],
                    vec![v[1].clone(), v[2].clone()],
                )
            }
            PairPattern::Disjoint => {
                let v = distinct(&domain, 2, rand)?;
                (vec![v[0].clone()], vec![v[1].clone()])
            }
            PairPattern::Crossed => {
                let v = distinct(&domain, 2, rand)?;
                (
                    vec![v[0].clone(), v[1].clone()],
                    vec![v[1].clone(), v[0].clone()],
                )
            }
        };
        set(trace, path, mine);
        set(trace, (number, peer), theirs);
        log::debug!("[Mutation] config: {pattern:?} pair on option {name} of sub-trace {number}");
        return Some(pattern);
    }

    // the other end is the attacker: the values of the option's domain that the constants of the
    // terms of the session hold (a TLS 1.3 suite is no value of the TLS 1.2 suites)
    let in_terms: Vec<Encoded> = constants
        .values_in_terms(trace, &[number], ty)
        .into_iter()
        .filter(|v| domain.contains(v))
        .collect();
    let pattern = *pick(
        &[
            PairPattern::Aligned,
            PairPattern::Overlapping,
            PairPattern::Disjoint,
        ],
        rand,
    )?;
    let outside: Vec<Encoded> = domain
        .iter()
        .filter(|v| !in_terms.contains(v))
        .cloned()
        .collect();
    match pattern {
        PairPattern::Aligned => {
            // a value the terms can hold: one with a constant the fuzzer may introduce
            let candidates: Vec<Encoded> = domain
                .iter()
                .filter(|v| constants.generatable_with_value(ty, v).is_some())
                .cloned()
                .collect();
            let x = pick(&candidates, rand)?.clone();
            for v in &in_terms {
                constants.replace_in_terms(trace, &[number], ty, v, &x);
            }
            set(trace, path, vec![x]);
        }
        PairPattern::Overlapping => {
            let v = pick(&in_terms, rand)?.clone();
            let z = pick(&outside, rand)?.clone();
            set(trace, path, vec![z, v]);
        }
        PairPattern::Disjoint | PairPattern::Crossed => {
            let z = pick(&outside, rand)?.clone();
            set(trace, path, vec![z]);
        }
    }
    log::debug!(
        "[Mutation] config: {pattern:?} with the attacker on option {name} of sub-trace {number}"
    );
    Some(pattern)
}

/// The coherent operation: a value an agent holds is replaced by another one of its option's domain
/// in the configurations and in the constants of the terms, of the whole trace or of the agent's
/// session (drawn with the global and session weights of `weights`). Returns the scope applied.
pub fn config_coherent_mutation<PT: ProtocolTypes, R: Rand>(
    trace: &mut Trace<PT>,
    constants: &mut ConstantTable<PT>,
    weights: ScopeWeights,
    rand: &mut R,
) -> Option<MutationScope> {
    let descriptors = all_descriptors(trace);
    let path = *pick(&descriptors, rand)?;
    let held: Vec<(TypeId, Encoded, Vec<Encoded>)> = options_of(trace, path)
        .into_iter()
        .filter_map(|option| {
            let ty = option.value_type()?;
            let domain = match &option.kind {
                OptionKind::List(list) => list.domain(),
                OptionKind::Value(value) => value.domain(),
                OptionKind::Choice(_) => return None,
            };
            Some(
                option
                    .held_values()
                    .into_iter()
                    .map(move |v| (ty, v, domain.clone()))
                    .collect::<Vec<_>>(),
            )
        })
        .flatten()
        .collect();
    let (ty, old, domain) = pick(&held, rand)?.clone();
    let others: Vec<Encoded> = domain.into_iter().filter(|v| *v != old).collect();
    let new = pick(&others, rand)?.clone();

    let scope = match MutationScope::choose(
        ScopeWeights {
            step: 0,
            individual: 0,
            ..weights
        },
        trace.sub_trace_count(),
        rand,
    ) {
        MutationScope::Session => MutationScope::Session,
        _ => MutationScope::Global,
    };
    let sub_traces: Vec<usize> = match scope {
        MutationScope::Session => vec![path.0],
        _ => (0..trace.sub_trace_count()).collect(),
    };
    let in_configs = super::mutations::replace_value_in_configs(trace, &sub_traces, ty, &old, &new);
    let in_terms = constants.replace_in_terms(trace, &sub_traces, ty, &old, &new);
    log::debug!(
        "[Mutation] config: coherent {scope:?} replacement, {in_configs} configuration value(s), \
         {in_terms} term(s)"
    );
    (in_configs + in_terms > 0).then_some(scope)
}

/// CONFIG: mutates the agent configurations of the trace and of its prior traces, see the
/// [module documentation](self). One mutator among the DY mutators: the configurations should not
/// dilute the mutations of the terms. Its operations are drawn with the weights local 3, pair 2,
/// coherent 1.
pub struct ConfigMutator<S, PT: ProtocolTypes>
where
    S: HasRand,
{
    config: MutationConfig,
    constants: ConstantTable<PT>,
    phantom_s: std::marker::PhantomData<S>,
}

impl<S, PT: ProtocolTypes> ConfigMutator<S, PT>
where
    S: HasRand,
{
    #[must_use]
    pub fn new(config: MutationConfig, signature: &'static Signature<PT>) -> Self {
        Self {
            config,
            constants: ConstantTable::new(signature),
            phantom_s: std::marker::PhantomData,
        }
    }
}

impl<S, PT: ProtocolTypes> Mutator<Trace<PT>, S> for ConfigMutator<S, PT>
where
    S: HasRand,
{
    fn mutate(&mut self, state: &mut S, trace: &mut Trace<PT>) -> Result<MutationResult, Error> {
        if !self.config.with_dy || !self.config.with_config {
            return Ok(MutationResult::Skipped);
        }
        let rand = state.rand_mut();
        let result = match below(6, rand) {
            0..=2 => config_local_mutation(trace, rand),
            3 | 4 => config_pair_mutation(trace, &mut self.constants, rand)
                .map_or(MutationResult::Skipped, |_| MutationResult::Mutated),
            _ => config_coherent_mutation(
                trace,
                &mut self.constants,
                self.config.scope_weights,
                rand,
            )
            .map_or(MutationResult::Skipped, |_| MutationResult::Mutated),
        };
        Ok(result)
    }

    fn post_exec(&mut self, _state: &mut S, _new_corpus_id: Option<CorpusId>) -> Result<(), Error> {
        Ok(())
    }
}

impl<S, PT: ProtocolTypes> Named for ConfigMutator<S, PT>
where
    S: HasRand,
{
    fn name(&self) -> &Cow<'static, str> {
        &Cow::Borrowed("ConfigMutator")
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use libafl_bolts::rands::StdRand;

    use super::*;
    use crate::agent::{AgentDescriptor, AgentName};
    use crate::algebra::test_signature::{
        fn_encrypt12, fn_finished, fn_seq_0, fn_seq_1, TestPUTConfig, TestProtocolTypes, TestTrace,
        TEST_DOMAIN, TEST_SIGNATURE,
    };
    use crate::fuzzer::mutations::{apply_to_targets, scoped_targets, ScopedTargets};
    use crate::fuzzer::utils::find_term;
    use crate::term;
    use crate::trace::{Action, InputAction, Precomputation, Step, StepNumber};

    fn config(client: bool, seqs: Option<Vec<u32>>) -> TestPUTConfig {
        TestPUTConfig {
            client,
            seqs,
            ..TestPUTConfig::default()
        }
    }

    /// A session: a step whose recipe and precomputation use `fn_seq_0`, and the given agents.
    fn session(descriptors: Vec<TestPUTConfig>) -> TestTrace {
        let mut name = AgentName::first();
        let descriptors = descriptors
            .into_iter()
            .map(|c| {
                let d = AgentDescriptor::from_config(name, c);
                name = name.next();
                d
            })
            .collect();
        Trace {
            descriptors,
            steps: vec![Step {
                agent: AgentName::first(),
                action: Action::Input(InputAction {
                    precomputations: vec![Precomputation {
                        label: Some("p".into()),
                        recipe: term! { fn_encrypt12(fn_finished, fn_seq_0) },
                    }],
                    recipe: term! { fn_encrypt12(fn_finished, fn_seq_0) },
                }),
            }],
            prior_traces: vec![],
            metadata_trace: Default::default(),
        }
    }

    /// A prior session and the trace itself, each with one server agent holding `[0]`.
    fn two_sessions() -> TestTrace {
        let mut trace = session(vec![config(false, Some(vec![0]))]);
        trace.prior_traces = vec![session(vec![config(false, Some(vec![0]))])];
        trace
    }

    fn seqs(trace: &TestTrace, number: usize, index: usize) -> Vec<u32> {
        trace.sub_trace(number).unwrap().descriptors[index]
            .protocol_config
            .seqs
            .clone()
            .unwrap_or_else(|| vec![0, 1])
    }

    /// The recipes and precomputations of the trace and of its prior traces, displayed.
    fn steps(trace: &TestTrace) -> Vec<String> {
        trace
            .numbered_steps()
            .flat_map(|(_, step)| match &step.action {
                Action::Input(input) => std::iter::once(input.recipe.to_string())
                    .chain(input.precomputations.iter().map(|p| p.recipe.to_string()))
                    .collect(),
                Action::Output(_) => vec![],
            })
            .collect()
    }

    fn u32_type() -> TypeId {
        TypeId::of::<u32>()
    }

    fn encode(v: u32) -> Encoded {
        crate::codec::CodecP::get_encoding(&v)
    }

    /// The values of the `u32` constants of the terms of sub-trace `number`.
    fn term_values(trace: &TestTrace, number: usize) -> Vec<Encoded> {
        ConstantTable::new(&TEST_SIGNATURE).values_in_terms(trace, &[number], u32_type())
    }

    /// A local mutation changes one option of one agent.
    #[test_log::test]
    fn a_local_mutation_changes_one_option() {
        let seed = two_sessions();
        let mut mutated = 0;
        for s in 0..500 {
            let mut trace = seed.clone();
            let mut rand = StdRand::with_seed(s);
            if config_local_mutation(&mut trace, &mut rand) == MutationResult::Mutated {
                mutated += 1;
                let before: Vec<&TestPUTConfig> = seed
                    .sub_traces()
                    .iter()
                    .flat_map(|t| t.descriptors.iter().map(|d| &d.protocol_config))
                    .collect();
                let after: Vec<&TestPUTConfig> = trace
                    .sub_traces()
                    .iter()
                    .flat_map(|t| t.descriptors.iter().map(|d| &d.protocol_config))
                    .collect();
                let changed: Vec<_> = before.iter().zip(&after).filter(|(b, a)| b != a).collect();
                assert_eq!(changed.len(), 1, "seed {s}");
                let (b, a) = changed[0];
                let fields = usize::from(b.flag != a.flag)
                    + usize::from(b.seqs != a.seqs)
                    + usize::from(b.one != a.one);
                assert_eq!(fields, 1, "seed {s}: {b:?} -> {a:?}");
                assert_eq!(steps(&trace), steps(&seed), "the terms are left alone");
            }
        }
        // some draws change nothing (e.g. "back to the default" on an option at its default):
        // 388 of 500 mutate with these seeds
        assert!(mutated > 300, "{mutated} of 500 mutated");
    }

    /// An option that does not apply to an agent's role (`one`: clients only) is never mutated
    /// on that role, and the reuse of a server ignores it.
    #[test_log::test]
    fn an_option_of_the_other_role_is_left_alone() {
        let mut seed = session(vec![config(false, None)]);
        seed.descriptors[0].protocol_config.one = Some(3);
        for s in 0..300 {
            let mut trace = seed.clone();
            config_local_mutation(&mut trace, &mut StdRand::with_seed(s));
            assert_eq!(trace.descriptors[0].protocol_config.one, Some(3));
        }
        let server = seed.descriptors[0].protocol_config.clone();
        let other = TestPUTConfig {
            one: Some(1),
            ..server.clone()
        };
        assert!(server.is_reusable_with(&other));
        let client = TestPUTConfig {
            client: true,
            ..server
        };
        let other_client = TestPUTConfig {
            one: Some(1),
            ..client.clone()
        };
        assert!(!client.is_reusable_with(&other_client));
        // and a client's single value is reachable
        let seed = session(vec![config(true, None)]);
        let reached = (0..300).any(|s| {
            let mut trace = seed.clone();
            config_local_mutation(&mut trace, &mut StdRand::with_seed(s));
            trace.descriptors[0].protocol_config.one.is_some()
        });
        assert!(reached);
    }

    /// Between two agents of a session, the pair mutations produce the four patterns, and the
    /// aligned one for every value of the domain.
    #[test_log::test]
    fn pairs_of_agents_follow_the_four_patterns() {
        let seed = session(vec![config(true, None), config(false, None)]);
        let mut constants = ConstantTable::new(&TEST_SIGNATURE);
        let mut patterns = HashMap::new();
        let mut aligned = HashSet::new();
        for s in 0..2000 {
            let mut trace = seed.clone();
            let Some(pattern) =
                config_pair_mutation(&mut trace, &mut constants, &mut StdRand::with_seed(s))
            else {
                continue;
            };
            *patterns.entry(pattern).or_insert(0) += 1;
            let (a, b) = (seqs(&trace, 0, 0), seqs(&trace, 0, 1));
            let common = a.iter().filter(|v| b.contains(v)).count();
            match pattern {
                PairPattern::Aligned => {
                    assert!(a.len() == 1 && a == b, "{a:?} {b:?}");
                    aligned.insert(a[0]);
                }
                PairPattern::Overlapping => {
                    assert!(a.len() == 2 && b.len() == 2 && common == 1);
                    assert!(a[1] == b[0] || b[1] == a[0], "{a:?} {b:?}");
                }
                PairPattern::Disjoint => assert!(common == 0, "{a:?} {b:?}"),
                PairPattern::Crossed => {
                    assert!(a.len() == 2 && a[0] == b[1] && a[1] == b[0]);
                }
            }
            assert_eq!(
                steps(&trace),
                steps(&seed),
                "two agents: the terms are left alone"
            );
        }
        assert_eq!(patterns.len(), 4, "{patterns:?}");
        for count in patterns.values() {
            assert!(*count > 300, "{patterns:?}");
        }
        assert_eq!(aligned, TEST_DOMAIN.iter().copied().collect());
    }

    /// With the attacker as the other end, aligned makes the agent and the constants of the terms
    /// agree, overlapping keeps the attacker's value among others, disjoint leaves it out.
    #[test_log::test]
    fn pairs_with_the_attacker() {
        let seed = session(vec![config(false, None)]);
        let mut constants = ConstantTable::new(&TEST_SIGNATURE);
        let mut aligned = HashSet::new();
        let mut patterns = HashSet::new();
        for s in 0..600 {
            let mut trace = seed.clone();
            let Some(pattern) =
                config_pair_mutation(&mut trace, &mut constants, &mut StdRand::with_seed(s))
            else {
                continue;
            };
            patterns.insert(pattern);
            let list = seqs(&trace, 0, 0);
            let terms = term_values(&trace, 0);
            match pattern {
                PairPattern::Aligned => {
                    assert_eq!(list.len(), 1);
                    assert_eq!(terms, vec![encode(list[0])], "recipe and precomputation");
                    aligned.insert(list[0]);
                }
                PairPattern::Overlapping => {
                    assert_eq!(list.len(), 2);
                    assert_eq!(list[1], 0);
                    assert_ne!(list[0], 0);
                    assert_eq!(terms, vec![encode(0)]);
                }
                PairPattern::Disjoint => {
                    assert_eq!(list.len(), 1);
                    assert_ne!(list[0], 0);
                    assert_eq!(terms, vec![encode(0)]);
                }
                PairPattern::Crossed => unreachable!("no crossed pattern with the attacker"),
            }
        }
        assert_eq!(patterns.len(), 3);
        // the values the terms can hold: those of fn_seq_0 and fn_seq_1
        assert_eq!(aligned, HashSet::from([0, 1]));
    }

    /// A coherent mutation replaces a value in the configurations and the constants of the whole
    /// trace or of one session.
    #[test_log::test]
    fn a_coherent_mutation_changes_configurations_and_terms() {
        let seed = two_sessions();
        let mut constants = ConstantTable::new(&TEST_SIGNATURE);
        let mut scopes = HashSet::new();
        for s in 0..300 {
            let mut trace = seed.clone();
            let Some(scope) = config_coherent_mutation(
                &mut trace,
                &mut constants,
                ScopeWeights::default(),
                &mut StdRand::with_seed(s),
            ) else {
                continue;
            };
            scopes.insert(scope);
            let changed: Vec<usize> = (0..2).filter(|&n| seqs(&trace, n, 0) != vec![0]).collect();
            match scope {
                MutationScope::Global => assert_eq!(changed, vec![0, 1]),
                MutationScope::Session => assert_eq!(changed.len(), 1),
                _ => unreachable!(),
            }
            for n in &changed {
                let new = seqs(&trace, *n, 0);
                assert_eq!(new.len(), 1);
                // the terms follow when the new value has a constant
                if new[0] == 1 {
                    assert_eq!(term_values(&trace, *n), vec![encode(1)]);
                }
            }
            for n in (0..2).filter(|n| !changed.contains(n)) {
                assert_eq!(term_values(&trace, n), vec![encode(0)]);
            }
        }
        assert_eq!(
            scopes,
            HashSet::from([MutationScope::Global, MutationScope::Session])
        );
    }

    /// A replacement of a constant by another one of the same type rewrites the configurations of
    /// the sub-traces in scope too.
    #[test_log::test]
    fn replacing_a_constant_rewrites_the_configurations_in_scope() {
        let seed = two_sessions();
        let old = term! { fn_seq_0 };
        let new = term! { fn_seq_1 };
        let anchor = (StepNumber::new(1, 0), vec![1]);
        assert_eq!(find_term(&seed, &anchor), Some(&old));
        for (weights, expected) in [
            (ScopeWeights::new(1, 0, 0), vec![vec![1], vec![1]]),
            (
                ScopeWeights::new(0, 0, 0).with_session(1),
                vec![vec![0], vec![1]],
            ),
            (ScopeWeights::new(0, 1, 0), vec![vec![0], vec![0]]),
            (ScopeWeights::new(0, 0, 1), vec![vec![0], vec![0]]),
        ] {
            let mut trace = seed.clone();
            let targets = scoped_targets(
                &trace,
                &anchor,
                &old,
                &MutationConfig {
                    scope_weights: weights,
                    ..MutationConfig::default()
                },
                &mut StdRand::with_seed(0),
            );
            apply_to_targets(
                &mut trace,
                &targets,
                &new,
                &old,
                false,
                &TermConstraints::default(),
            );
            assert_eq!(
                vec![seqs(&trace, 0, 0), seqs(&trace, 1, 0)],
                expected,
                "{weights:?}"
            );
        }
        // a term that is no constant moves no configuration
        let mut trace = seed.clone();
        let targets = ScopedTargets {
            recipes: vec![(StepNumber::new(1, 0), vec![])],
            precomputations: vec![],
            descriptors: vec![0, 1],
        };
        apply_to_targets(
            &mut trace,
            &targets,
            &term! { fn_encrypt12(fn_finished, fn_seq_1) },
            &term! { fn_encrypt12(fn_finished, fn_seq_0) },
            false,
            &TermConstraints::default(),
        );
        assert_eq!(seqs(&trace, 1, 0), vec![0]);
    }

    /// The session scope is drawn only in a trace with prior traces; without, the draws are those
    /// of the other three weights, as before the session scope existed.
    #[test_log::test]
    fn the_session_scope_needs_prior_traces() {
        let weights = ScopeWeights::default();
        let mut a = StdRand::with_seed(7);
        let mut b = StdRand::with_seed(7);
        let mut seen = HashSet::new();
        for _ in 0..500 {
            let one = MutationScope::choose(weights, 1, &mut a);
            assert_ne!(one, MutationScope::Session);
            assert_eq!(
                one,
                MutationScope::choose(weights.with_session(0), 3, &mut b)
            );
            seen.insert(MutationScope::choose(
                weights,
                2,
                &mut StdRand::with_seed(seen.len() as u64 * 31 + 1),
            ));
        }
        let mut rand = StdRand::with_seed(3);
        let drawn: HashSet<MutationScope> = (0..500)
            .map(|_| MutationScope::choose(weights, 2, &mut rand))
            .collect();
        assert!(drawn.contains(&MutationScope::Session), "{drawn:?}");
        assert_eq!(drawn.len(), 4);
        let _ = seen;
    }

    /// The configuration mutator does nothing when configuration mutations are disabled.
    #[test_log::test]
    fn the_mutator_can_be_disabled() {
        use libafl::state::NopState;
        let mut state: NopState<TestTrace> = NopState::new();
        let mut mutator: ConfigMutator<NopState<TestTrace>, TestProtocolTypes> = ConfigMutator::new(
            MutationConfig {
                with_config: false,
                ..MutationConfig::default()
            },
            &TEST_SIGNATURE,
        );
        let mut trace = two_sessions();
        for _ in 0..50 {
            assert_eq!(
                mutator.mutate(&mut state, &mut trace).unwrap(),
                MutationResult::Skipped
            );
        }
        let mut mutator: ConfigMutator<NopState<TestTrace>, TestProtocolTypes> =
            ConfigMutator::new(MutationConfig::default(), &TEST_SIGNATURE);
        let mutated = (0..50)
            .filter(|_| mutator.mutate(&mut state, &mut trace).unwrap() == MutationResult::Mutated)
            .count();
        assert!(mutated > 0);
    }
}
